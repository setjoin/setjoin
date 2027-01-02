//! Structural preflight of one complete OLE2 attachment before extraction.
//! Accept a conservative CFB v3/v4 subset with minimal FAT/DIFAT coverage,
//! printable ASCII names and no orphan allocations. Stream payloads remain
//! opaque. A pass clears only this check, never macro scanning or delivery.
#![forbid(unsafe_code)]

pub const MAX_BYTES: usize = 20 << 20;
pub const MAX_SECTORS: usize = MAX_BYTES / 512 - 1;
pub const MAX_DIRECTORY_ENTRIES: usize = 4_096;
pub const MAX_DEPTH: usize = 64;
const MAX_MINIFAT_ENTRIES: usize = 65_536;

const SIGNATURE: &[u8; 8] = b"\xd0\xcf\x11\xe0\xa1\xb1\x1a\xe1";
const FREE: u32 = 0xffff_ffff;
const END: u32 = 0xffff_fffe;
const FAT: u32 = 0xffff_fffd;
const DIFAT: u32 = 0xffff_fffc;
const HEADER_IDS: usize = 109;
const ENTRY_BYTES: usize = 128;
const MINI_BYTES: usize = 64;
const CUTOFF: u32 = 4096;

/// Trusted effective limits, positive and inclusive. The byte count includes
/// the header sector. The physical sector count excludes it.
#[derive(Clone, Copy)]
pub struct TenantPolicy {
    pub tenant_id: i64,
    pub max_bytes: usize,
    pub max_sectors: usize,
    pub max_chain_sectors: usize,
    /// Includes unused slots.
    pub max_directory_entries: usize,
    /// Root is level one. Both sibling and child edges increase depth.
    pub max_depth: usize,
}

/// Fixed diagnostics only. Never expose names, payloads or parser input.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Denial {
    InvalidScope,
    InvalidPolicy,
    ByteLimit,
    SectorLimit,
    ChainLimit,
    DirectoryLimit,
    DepthLimit,
    InvalidHeader,
    InvalidAllocation,
    SectorReuse,
    InvalidDirectory,
    InvalidName,
    DangerousName,
    Capacity,
}

pub struct OleCfbFatLoopGuard {
    policy: TenantPolicy,
}

impl OleCfbFatLoopGuard {
    pub fn new(tenant_id: i64, policy: TenantPolicy) -> Result<Self, Denial> {
        if tenant_id <= 0 || policy.tenant_id != tenant_id {
            return Err(Denial::InvalidScope);
        }
        if !(1..=MAX_BYTES).contains(&policy.max_bytes)
            || !(1..=MAX_SECTORS).contains(&policy.max_sectors)
            || !(1..=MAX_SECTORS).contains(&policy.max_chain_sectors)
            || !(1..=MAX_DIRECTORY_ENTRIES).contains(&policy.max_directory_entries)
            || !(1..=MAX_DEPTH).contains(&policy.max_depth)
        {
            return Err(Denial::InvalidPolicy);
        }
        Ok(Self { policy })
    }

    /// Supply the independently authenticated tenant and the entire immutable file.
    pub fn inspect(&self, tenant_id: i64, bytes: &[u8]) -> Result<(), Denial> {
        if tenant_id != self.policy.tenant_id {
            return Err(Denial::InvalidScope);
        }
        let file = File::parse(bytes, self.policy)?;
        let mut fat = file.read_fat()?;
        let directory = file.read_directory(&mut fat)?;
        file.check_tree(directory, &mut fat)?;
        fat.finish()
    }
}

fn field<const N: usize>(data: &[u8], offset: usize) -> Result<[u8; N], Denial> {
    data.get(offset..)
        .and_then(|rest| rest.first_chunk())
        .copied()
        .ok_or(Denial::InvalidHeader)
}

fn word(data: &[u8], offset: usize) -> Result<u16, Denial> {
    Ok(u16::from_le_bytes(field(data, offset)?))
}

fn dword(data: &[u8], offset: usize) -> Result<u32, Denial> {
    Ok(u32::from_le_bytes(field(data, offset)?))
}

fn index(id: u32) -> Result<usize, Denial> {
    usize::try_from(id).map_err(|_| Denial::InvalidAllocation)
}

struct File<'a> {
    header: &'a [u8],
    body: &'a [u8],
    sectors: usize,
    policy: TenantPolicy,
}

impl<'a> File<'a> {
    fn parse(bytes: &'a [u8], policy: TenantPolicy) -> Result<Self, Denial> {
        if bytes.len() > policy.max_bytes {
            return Err(Denial::ByteLimit);
        }
        if !bytes.starts_with(SIGNATURE)
            || field::<16>(bytes, 8)? != [0; 16]
            || word(bytes, 28)? != 0xfffe
            || word(bytes, 32)? != 6
            || field::<6>(bytes, 34)? != [0; 6]
            || dword(bytes, 56)? != CUTOFF
        {
            return Err(Denial::InvalidHeader);
        }
        let size = match (word(bytes, 26)?, word(bytes, 30)?, dword(bytes, 40)?) {
            (3, 9, 0) => 512,
            (4, 12, 1..) => 4096,
            _ => return Err(Denial::InvalidHeader),
        };
        let (header, body) = bytes.split_at_checked(size).ok_or(Denial::InvalidHeader)?;
        if !body.len().is_multiple_of(size) || header.iter().skip(512).any(|&byte| byte != 0) {
            return Err(Denial::InvalidHeader);
        }
        let sectors = body.len() / size;
        if sectors < 2 || sectors > policy.max_sectors {
            return Err(Denial::SectorLimit);
        }
        Ok(Self {
            header,
            body,
            sectors,
            policy,
        })
    }

    fn sector(&self, id: u32) -> Result<&'a [u8], Denial> {
        let size = self.header.len();
        let offset = index(id)?
            .checked_mul(size)
            .ok_or(Denial::InvalidAllocation)?;
        self.body
            .get(offset..)
            .and_then(|rest| rest.get(..size))
            .ok_or(Denial::InvalidAllocation)
    }

    fn read_fat(&self) -> Result<Table, Denial> {
        // Derive all loop bounds from the actual aligned input before trusting
        // header counts. Each continuation reserves its last word for a link.
        let per_sector = self.header.len() / 4;
        let count = self.sectors.div_ceil(per_sector);
        let extra = count.saturating_sub(HEADER_IDS);
        let continuation = per_sector.checked_sub(1).ok_or(Denial::InvalidHeader)?;
        let extensions = extra.div_ceil(continuation);
        if index(dword(self.header, 44)?)? != count || index(dword(self.header, 72)?)? != extensions
        {
            return Err(Denial::InvalidAllocation);
        }
        if extensions > self.policy.max_chain_sectors {
            return Err(Denial::ChainLimit);
        }
        let mut roles = Vec::new();
        roles
            .try_reserve_exact(self.sectors)
            .map_err(|_| Denial::Capacity)?;
        roles.resize(self.sectors, FREE);
        let mut claim = |id, role| {
            let slot = roles.get_mut(index(id)?).ok_or(Denial::InvalidAllocation)?;
            if *slot != FREE {
                return Err(Denial::SectorReuse);
            }
            *slot = role;
            self.sector(id)
        };

        let mut fat = Table::new(self.policy.max_chain_sectors);
        let mut remaining = count;
        let mut next = dword(self.header, 68)?;
        let mut ids = self.header.get(76..512).ok_or(Denial::InvalidHeader)?;
        for block in 0..=extensions {
            if block != 0 {
                let (entries, link) = claim(next, DIFAT)?
                    .split_last_chunk::<4>()
                    .ok_or(Denial::InvalidAllocation)?;
                next = u32::from_le_bytes(*link);
                ids = entries;
            }
            for raw in ids.as_chunks::<4>().0 {
                let id = u32::from_le_bytes(*raw);
                if remaining == 0 {
                    if id != FREE {
                        return Err(Denial::InvalidAllocation);
                    }
                    continue;
                }
                fat.append(claim(id, FAT)?)?;
                remaining = remaining.checked_sub(1).ok_or(Denial::InvalidAllocation)?;
            }
        }
        if next != END || remaining != 0 {
            return Err(Denial::InvalidAllocation);
        }
        fat.check_padding(self.sectors)?;
        for (link, role) in fat.links.iter_mut().zip(roles) {
            if role != FREE {
                if *link != Some(role) {
                    return Err(Denial::InvalidAllocation);
                }
                *link = None;
            }
        }
        Ok(fat)
    }

    fn read_directory(&self, fat: &mut Table) -> Result<Vec<Option<&'a [u8]>>, Denial> {
        let declared = index(dword(self.header, 40)?)?;
        let per_sector = self.header.len() / ENTRY_BYTES;
        if declared > self.policy.max_directory_entries / per_sector {
            return Err(Denial::DirectoryLimit);
        }
        // v3 has no directory sector count. Charge complete sectors as visited.
        let mut slots = Vec::new();
        fat.walk(
            dword(self.header, 48)?,
            (declared != 0).then_some(declared),
            |id| {
                if slots
                    .len()
                    .checked_add(per_sector)
                    .ok_or(Denial::DirectoryLimit)?
                    > self.policy.max_directory_entries
                {
                    return Err(Denial::DirectoryLimit);
                }
                slots
                    .try_reserve(per_sector)
                    .map_err(|_| Denial::Capacity)?;
                for entry in self.sector(id)?.as_chunks::<ENTRY_BYTES>().0 {
                    slots.push(directory_slot(entry, slots.is_empty())?);
                }
                Ok(())
            },
        )?;
        Ok(slots)
    }

    fn read_mini_fat(&self, root: &[u8], fat: &mut Table) -> Result<Table, Denial> {
        let count = index(dword(self.header, 64)?)?;
        let size = stream_size(root)?;
        let backed = size / MINI_BYTES;
        let per_sector = self.header.len() / 4;
        if count > self.sectors
            || count > MAX_MINIFAT_ENTRIES / per_sector
            || !size.is_multiple_of(MINI_BYTES)
            || backed
                > count
                    .checked_mul(per_sector)
                    .ok_or(Denial::InvalidAllocation)?
        {
            return Err(Denial::InvalidAllocation);
        }
        // The root mini stream itself always uses physical sectors.
        fat.stream(dword(root, 116)?, size, self.header.len())?;
        let mut mini = Table::new(self.policy.max_chain_sectors);
        fat.walk(dword(self.header, 60)?, Some(count), |id| {
            mini.append(self.sector(id)?)
        })?;
        mini.check_padding(backed)?;
        Ok(mini)
    }

    fn check_tree(&self, mut slots: Vec<Option<&[u8]>>, fat: &mut Table) -> Result<(), Denial> {
        let root = slots
            .first_mut()
            .and_then(Option::take)
            .ok_or(Denial::InvalidDirectory)?;
        if dword(root, 68)? != FREE || dword(root, 72)? != FREE {
            return Err(Denial::InvalidDirectory);
        }
        let mut mini = self.read_mini_fat(root, fat)?;
        let mut stack = Vec::new();
        stack
            .try_reserve_exact(slots.len())
            .map_err(|_| Denial::Capacity)?;
        stack.push((root, 1usize, None, None));
        while let Some((entry, depth, lower, upper)) = stack.pop() {
            let name = entry
                .get(..usize::from(word(entry, 64)?))
                .ok_or(Denial::InvalidName)?;
            if lower.is_some_and(|bound| !precedes(bound, name))
                || upper.is_some_and(|bound| !precedes(name, bound))
            {
                return Err(Denial::InvalidDirectory);
            }
            let start = dword(entry, 116)?;
            let bytes = stream_size(entry)?;
            let [kind, color] = field(entry, 66)?;
            match kind {
                1 if start != 0 || bytes != 0 => return Err(Denial::InvalidDirectory),
                2 => {
                    if dword(entry, 76)? != FREE {
                        return Err(Denial::InvalidDirectory);
                    }
                    if bytes < index(CUTOFF)? {
                        mini.stream(start, bytes, MINI_BYTES)?;
                    } else {
                        fat.stream(start, bytes, self.header.len())?;
                    }
                }
                _ => {}
            }
            for offset in [68, 72, 76] {
                let id = dword(entry, offset)?;
                if id == FREE {
                    continue;
                }
                let level = depth.checked_add(1).ok_or(Denial::DepthLimit)?;
                if level > self.policy.max_depth {
                    return Err(Denial::DepthLimit);
                }
                // Take on enqueue so two pending paths cannot share a node.
                let node = slots
                    .get_mut(index(id)?)
                    .and_then(Option::take)
                    .ok_or(Denial::InvalidDirectory)?;
                if offset != 76 && color == 0 && field::<1>(node, 67)? == [0] {
                    return Err(Denial::InvalidDirectory);
                }
                let (lower, upper) = match offset {
                    68 => (lower, Some(name)),
                    72 => (Some(name), upper),
                    _ => (None, None), // A child starts a separate sibling tree.
                };
                stack.push((node, level, lower, upper));
            }
        }
        if slots.iter().any(Option::is_some) {
            return Err(Denial::InvalidDirectory);
        }
        mini.finish()
    }
}

// MS-CFB 2.6.4 orders siblings by length, then uppercase UTF-16 units.
// check_name has already restricted each unit to ASCII.
fn precedes(left: &[u8], right: &[u8]) -> bool {
    let uppercase = u8::to_ascii_uppercase;
    left.len() < right.len()
        || (left.len() == right.len() && left.iter().map(uppercase).lt(right.iter().map(uppercase)))
}

fn directory_slot(entry: &[u8], root: bool) -> Result<Option<&[u8]>, Denial> {
    let [kind, color] = field(entry, 66)?;
    if !root && kind == 0 {
        // Empty slots may be zero-filled or have NOSTREAM links.
        if word(entry, 64)? != 0
            || entry.iter().take(64).any(|&b| b != 0)
            || !matches!(dword(entry, 68)?, 0 | FREE)
            || !matches!(dword(entry, 72)?, 0 | FREE)
            || !matches!(dword(entry, 76)?, 0 | FREE)
            || dword(entry, 116)? != 0
            || stream_size(entry)? != 0
        {
            return Err(Denial::InvalidDirectory);
        }
        return Ok(None);
    }
    if !matches!((root, kind, color), (true, 5, 1) | (false, 1 | 2, 0 | 1)) {
        return Err(Denial::InvalidDirectory);
    }
    check_name(entry, root)?;
    Ok(Some(entry))
}

fn stream_size(entry: &[u8]) -> Result<usize, Denial> {
    usize::try_from(u64::from_le_bytes(field(entry, 120)?)).map_err(|_| Denial::ChainLimit)
}

// One consumable link per sector. Physical metadata, directory, MiniFAT,
// root and regular streams all compete for the same physical links. Only
// mini streams have a separate address space.
struct Table {
    links: Vec<Option<u32>>,
    limit: usize,
}

impl Table {
    fn new(limit: usize) -> Self {
        Self {
            links: Vec::new(),
            limit,
        }
    }

    fn append(&mut self, sector: &[u8]) -> Result<(), Denial> {
        let (words, _) = sector.as_chunks::<4>();
        self.links
            .try_reserve(words.len())
            .map_err(|_| Denial::Capacity)?;
        self.links
            .extend(words.iter().map(|raw| Some(u32::from_le_bytes(*raw))));
        Ok(())
    }

    fn check_padding(&mut self, backed: usize) -> Result<(), Denial> {
        let padding = self.links.get(backed..).ok_or(Denial::InvalidAllocation)?;
        if padding.iter().any(|&link| link != Some(FREE)) {
            return Err(Denial::InvalidAllocation);
        }
        self.links.truncate(backed);
        Ok(())
    }

    fn stream(&mut self, start: u32, bytes: usize, unit: usize) -> Result<(), Denial> {
        self.walk(start, Some(bytes.div_ceil(unit)), |_| Ok(()))
    }

    fn walk(
        &mut self,
        mut id: u32,
        expected: Option<usize>,
        mut visit: impl FnMut(u32) -> Result<(), Denial>,
    ) -> Result<(), Denial> {
        if expected.is_some_and(|n| n > self.limit) {
            return Err(Denial::ChainLimit);
        }
        let mut count = 0usize;
        while id != END {
            let next = self
                .links
                .get_mut(index(id)?)
                .ok_or(Denial::InvalidAllocation)?
                .take()
                .ok_or(Denial::SectorReuse)?;
            if matches!(next, FREE | FAT | DIFAT) || expected == Some(count) {
                return Err(Denial::InvalidAllocation);
            }
            count = count.checked_add(1).ok_or(Denial::ChainLimit)?;
            if count > self.limit {
                return Err(Denial::ChainLimit);
            }
            visit(id)?;
            id = next;
        }
        if expected.is_some_and(|n| n != count) {
            return Err(Denial::InvalidAllocation);
        }
        Ok(())
    }

    fn finish(self) -> Result<(), Denial> {
        if self.links.into_iter().flatten().any(|link| link != FREE) {
            return Err(Denial::InvalidAllocation);
        }
        Ok(())
    }
}

fn check_name(entry: &[u8], root: bool) -> Result<(), Denial> {
    // Length includes one UTF-16LE NUL. Decode only printable ASCII, rejecting
    // embedded NULs, controls, surrogates and all Unicode formatting characters.
    let len = usize::from(word(entry, 64)?);
    if !(4..=64).contains(&len) || !len.is_multiple_of(2) {
        return Err(Denial::InvalidName);
    }
    let Some((text, [0, 0])) = entry.get(..len).and_then(|s| s.split_last_chunk::<2>()) else {
        return Err(Denial::InvalidName);
    };
    let mut buf = [0u8; 31];
    let name = buf.get_mut(..text.len() / 2).ok_or(Denial::InvalidName)?;
    for (out, &[lo, hi]) in name.iter_mut().zip(text.as_chunks::<2>().0) {
        if hi != 0 || !(b' '..=b'~').contains(&lo) || matches!(lo, b'/' | b'\\' | b':' | b'!') {
            return Err(Denial::InvalidName);
        }
        *out = lo;
    }
    if name.starts_with(b" ") || name.ends_with(b" ") || (root && name != b"Root Entry") {
        return Err(Denial::InvalidName);
    }
    for blocked in [
        b"Macros".as_slice(),
        b"_VBA_PROJECT",
        b"Package",
        b"Ole10Native",
        b"Equation Native",
    ] {
        if name.eq_ignore_ascii_case(blocked) {
            return Err(Denial::DangerousName);
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    const POLICY: TenantPolicy = TenantPolicy {
        tenant_id: 7,
        max_bytes: MAX_BYTES,
        max_sectors: MAX_SECTORS,
        max_chain_sectors: MAX_SECTORS,
        max_directory_entries: MAX_DIRECTORY_ENTRIES,
        max_depth: MAX_DEPTH,
    };
    const DIR: usize = 1024;
    const MAIN: usize = DIR + 128;
    const SMALL: usize = DIR + 256;
    const AUX: usize = DIR + 384;
    const MINI: usize = 1536;

    fn inspect(bytes: &[u8], policy: TenantPolicy) -> Result<(), Denial> {
        OleCfbFatLoopGuard::new(7, policy)?.inspect(7, bytes)
    }

    fn set16(data: &mut [u8], offset: usize, value: u16) {
        data[offset..offset + 2].copy_from_slice(&value.to_le_bytes());
    }

    fn set(data: &mut [u8], offset: usize, value: u32) {
        data[offset..offset + 4].copy_from_slice(&value.to_le_bytes());
    }

    fn name(data: &mut [u8], offset: usize, text: &str) {
        data[offset..offset + 64].fill(0);
        let mut end = offset;
        for unit in text.encode_utf16() {
            set16(data, end, unit);
            end += 2;
        }
        set16(data, offset + 64, (end - offset + 2) as u16);
    }

    fn entry(data: &mut [u8], offset: usize, text: &str, kind: u8, start: u32, bytes: u32) {
        name(data, offset, text);
        data[offset + 66] = kind;
        data[offset + 67] = 1;
        data[offset + 68..offset + 80].fill(0xff);
        set(data, offset + 116, start);
        set(data, offset + 120, bytes);
    }

    fn empty(size: usize, sectors: usize) -> Vec<u8> {
        let mut data = vec![0; size * (sectors + 1)];
        data[..8].copy_from_slice(&[0xd0, 0xcf, 0x11, 0xe0, 0xa1, 0xb1, 0x1a, 0xe1]);
        set16(&mut data, 24, 0x3e);
        set16(&mut data, 26, if size == 512 { 3 } else { 4 });
        set16(&mut data, 28, 0xfffe);
        set16(&mut data, 30, if size == 512 { 9 } else { 12 });
        set16(&mut data, 32, 6);
        set(&mut data, 40, u32::from(size == 4096));
        set(&mut data, 44, 1);
        set(&mut data, 48, 1);
        set(&mut data, 56, 4096);
        set(&mut data, 60, END);
        set(&mut data, 68, END);
        data[80..512].fill(0xff);
        data[size..2 * size].fill(0xff);
        set(&mut data, size, FAT);
        set(&mut data, size + 4, END);
        entry(&mut data, size * 2, "Root Entry", 5, END, 0);
        data
    }

    // Physical sectors 0..3 hold FAT, directory, MiniFAT and root mini stream.
    // One regular stream starts at 4. Two mini streams start at 0 and 2.
    fn mixed() -> Vec<u8> {
        let mut data = empty(512, 12);
        set(&mut data, 60, 2);
        set(&mut data, 64, 1);
        for (i, link) in [END, END, 5, 6, 7, 8, 9, 10, 11, END]
            .into_iter()
            .enumerate()
        {
            set(&mut data, 520 + 4 * i, link);
        }
        set(&mut data, DIR + 76, 1);
        set(&mut data, DIR + 116, 3);
        set(&mut data, DIR + 120, 192);
        entry(&mut data, MAIN, "Main", 2, 4, 4096);
        set(&mut data, MAIN + 68, 3);
        set(&mut data, MAIN + 72, 2);
        entry(&mut data, SMALL, "Small", 2, 0, 65);
        entry(&mut data, AUX, "Aux", 2, 2, 64);
        data[MINI..MINI + 512].fill(0xff);
        set(&mut data, MINI, 1);
        set(&mut data, MINI + 4, END);
        set(&mut data, MINI + 8, END);
        data
    }

    #[test]
    fn scope_and_policy_precede_any_input_access() {
        for tenant in [-1, 0, 8] {
            assert!(matches!(
                OleCfbFatLoopGuard::new(tenant, POLICY),
                Err(Denial::InvalidScope)
            ));
            let guard = OleCfbFatLoopGuard::new(7, POLICY).unwrap();
            assert_eq!(guard.inspect(tenant, &[]), Err(Denial::InvalidScope));
        }
        for n in [0, usize::MAX] {
            for policy in [
                TenantPolicy {
                    max_bytes: n,
                    ..POLICY
                },
                TenantPolicy {
                    max_sectors: n,
                    ..POLICY
                },
                TenantPolicy {
                    max_chain_sectors: n,
                    ..POLICY
                },
                TenantPolicy {
                    max_directory_entries: n,
                    ..POLICY
                },
                TenantPolicy {
                    max_depth: n,
                    ..POLICY
                },
            ] {
                assert_eq!(inspect(&[], policy), Err(Denial::InvalidPolicy));
            }
        }
    }

    #[test]
    fn all_limits_are_inclusive_and_unused_slots_count() {
        let data = mixed();
        let exact = TenantPolicy {
            max_bytes: data.len(),
            max_sectors: 12,
            max_chain_sectors: 8,
            max_directory_entries: 4,
            max_depth: 3,
            ..POLICY
        };
        assert_eq!(inspect(&data, exact), Ok(()));
        for (policy, reason) in [
            (
                TenantPolicy {
                    max_bytes: data.len() - 1,
                    ..exact
                },
                Denial::ByteLimit,
            ),
            (
                TenantPolicy {
                    max_sectors: 11,
                    ..exact
                },
                Denial::SectorLimit,
            ),
            (
                TenantPolicy {
                    max_chain_sectors: 7,
                    ..exact
                },
                Denial::ChainLimit,
            ),
            (
                TenantPolicy {
                    max_directory_entries: 3,
                    ..exact
                },
                Denial::DirectoryLimit,
            ),
            (
                TenantPolicy {
                    max_depth: 2,
                    ..exact
                },
                Denial::DepthLimit,
            ),
        ] {
            assert_eq!(inspect(&data, policy), Err(reason));
        }
        assert_eq!(inspect(&empty(4096, 2), exact), Err(Denial::ByteLimit));
        assert_eq!(
            inspect(
                &empty(4096, 2),
                TenantPolicy {
                    max_directory_entries: 31,
                    ..POLICY
                }
            ),
            Err(Denial::DirectoryLimit)
        );
    }

    #[test]
    fn requires_complete_v3_or_v4_geometry_and_exact_signature() {
        for size in [512, 4096] {
            let mut data = empty(size, 2);
            assert_eq!(inspect(&data, POLICY), Ok(()));
            for len in 0..data.len() {
                assert!(inspect(&data[..len], POLICY).is_err());
            }
            for offset in (0..8).chain([8, 26, 28, 30, 32, 34, 40, 56]) {
                data[offset] ^= 1;
                assert_eq!(inspect(&data, POLICY), Err(Denial::InvalidHeader));
                data[offset] ^= 1;
            }
            set16(&mut data, 30, if size == 512 { 12 } else { 9 });
            assert_eq!(inspect(&data, POLICY), Err(Denial::InvalidHeader));
        }
        let mut data = empty(4096, 2);
        data[4095] = 1;
        assert_eq!(inspect(&data, POLICY), Err(Denial::InvalidHeader));
        data[4095] = 0;
        set(&mut data, 40, 2);
        assert_eq!(inspect(&data, POLICY), Err(Denial::InvalidAllocation));
    }

    #[test]
    fn v4_cutoff_selects_the_right_table_and_payloads_are_opaque() {
        let mut data = empty(4096, 5);
        let root = 8192;
        let mini_fat = 12288;
        set(&mut data, 60, 2);
        set(&mut data, 64, 1);
        for id in 2..=4 {
            set(&mut data, 4096 + 4 * id, END);
        }
        set(&mut data, root + 76, 1);
        set(&mut data, root + 116, 3);
        set(&mut data, root + 120, 4096);
        entry(&mut data, root + 128, "Mini", 2, 0, 4095);
        set(&mut data, root + 128 + 72, 2);
        entry(&mut data, root + 256, "Large", 2, 4, 4096);
        data[mini_fat..mini_fat + 4096].fill(0xff);
        for id in 0..63 {
            set(&mut data, mini_fat + 4 * id, id as u32 + 1);
        }
        set(&mut data, mini_fat + 4 * 63, END);
        data[16384..].fill(0xff);
        data[20480..20487].copy_from_slice(b"Package");
        assert_eq!(inspect(&data, POLICY), Ok(()));
        let short = TenantPolicy {
            max_chain_sectors: 63,
            ..POLICY
        };
        assert_eq!(inspect(&data, short), Err(Denial::ChainLimit));
        set(&mut data, root + 128 + 120, 4096);
        assert_eq!(inspect(&data, POLICY), Err(Denial::SectorReuse));
    }

    #[test]
    fn fat_and_mini_fat_reject_reuse_even_on_final_links() {
        for (offset, value) in [
            (516, 1),
            (520, 2),
            (524, 3),
            (528, 4),
            (556, 5),
            (MINI, 0),
            (MINI + 4, 0),
            (MINI + 8, 2),
            (AUX + 116, 1),
            (MAIN + 116, 0),
            (MAIN + 116, 1),
            (MAIN + 116, 2),
            (MAIN + 116, 3),
            (60, 3),
        ] {
            let mut data = mixed();
            set(&mut data, offset, value);
            assert_eq!(inspect(&data, POLICY), Err(Denial::SectorReuse));
        }
        // Distinct first sectors merge into the same tail.
        let mut data = mixed();
        data.resize(14 * 512, 0);
        set(&mut data, 512 + 12 * 4, 5);
        entry(&mut data, SMALL, "Other", 2, 12, 4096);
        assert_eq!(inspect(&data, POLICY), Err(Denial::SectorReuse));
        let mut data = mixed();
        set(&mut data, MINI + 8, 1);
        assert_eq!(inspect(&data, POLICY), Err(Denial::SectorReuse));
    }

    #[test]
    fn rejects_unbacked_reserved_orphaned_short_and_excess_links() {
        for (offset, value) in [
            (44, 0),
            (44, u32::MAX),
            (48, 12),
            (60, 12),
            (64, u32::MAX),
            (68, 0),
            (72, u32::MAX),
            (76, 12),
            (80, 0),
            (512, END),
            (528, END),
            (528, FREE),
            (528, FAT),
            (528, DIFAT),
            (528, 0xffff_fffa),
            (528, 12),
            (560, END),
            (MINI, END),
            (MINI, FREE),
            (MINI, 3),
            (MINI + 12, END),
            (DIR + 120, 128),
            (DIR + 120, 193),
            (DIR + 120, 129 * 64),
            (SMALL + 120, 64),
            (AUX + 116, 3),
            (AUX + 120, 0),
            (MAIN + 120, 4097),
            (MAIN + 120, 4095),
        ] {
            let mut data = mixed();
            set(&mut data, offset, value);
            assert!(inspect(&data, POLICY).is_err(), "field {offset}");
        }
        let mut data = mixed();
        data[MAIN + 120..MAIN + 128].fill(0xff);
        assert_eq!(inspect(&data, POLICY), Err(Denial::ChainLimit));
        let mut data = empty(512, 3);
        set(&mut data, 520, 2);
        assert_eq!(inspect(&data, POLICY), Err(Denial::InvalidAllocation));
        let mut data = mixed();
        set(&mut data, AUX + 116, END);
        set(&mut data, AUX + 120, 0);
        assert_eq!(inspect(&data, POLICY), Err(Denial::InvalidAllocation));
        set(&mut data, MINI + 8, FREE);
        assert_eq!(inspect(&data, POLICY), Ok(()));
    }

    #[test]
    fn extended_difat_must_be_disjoint_complete_and_terminated() {
        // 237 FAT sectors need 109 inline IDs, 127 in the first continuation
        // and one in the second. The directory is in the last covered sector.
        const SECTORS: usize = 237 * 128;
        const FIRST: usize = 238 * 512;
        const SECOND: usize = 239 * 512;
        let mut data = empty(512, SECTORS);
        data[512..SECOND + 512].fill(0xff);
        set(&mut data, 44, 237);
        set(&mut data, 48, (SECTORS - 1) as u32);
        set(&mut data, 68, 237);
        set(&mut data, 72, 2);
        for id in 0..237 {
            let pos = match id {
                0..109 => 76 + 4 * id,
                109..236 => FIRST + 4 * (id - 109),
                _ => SECOND,
            };
            set(&mut data, pos, id as u32);
            set(&mut data, 512 + 4 * id, FAT);
        }
        set(&mut data, 512 + 4 * 237, DIFAT);
        set(&mut data, 512 + 4 * 238, DIFAT);
        set(&mut data, FIRST + 508, 238);
        set(&mut data, SECOND + 508, END);
        set(&mut data, 512 + 4 * (SECTORS - 1), END);
        entry(&mut data, SECTORS * 512, "Root Entry", 5, END, 0);
        assert_eq!(inspect(&data, POLICY), Ok(()));
        for (offset, value) in [
            (44, 236),
            (72, 1),
            (68, END),
            (68, 0),
            (80, 0),
            (FIRST, 237),
            (FIRST + 508, 237),
            (FIRST + 508, END),
            (FIRST + 508, SECTORS as u32),
            (SECOND, 0),
            (SECOND, FREE),
            (SECOND + 4, 1),
            (SECOND + 508, 237),
            (SECOND + 508, 238),
            (512 + 4 * 237, FAT),
            (512 + 4 * 236, DIFAT),
        ] {
            let saved = dword(&data, offset).unwrap();
            set(&mut data, offset, value);
            assert!(inspect(&data, POLICY).is_err(), "field {offset}");
            set(&mut data, offset, saved);
        }
    }

    #[test]
    fn directory_rejects_cycles_shared_nodes_orphans_and_invalid_kinds() {
        for (offset, id) in [
            (DIR + 68, 1),
            (DIR + 76, 0),
            (DIR + 76, 4),
            (MAIN + 68, 1),
            (MAIN + 72, 3),
            (MAIN + 76, 2),
            (SMALL + 68, 1),
            (MAIN + 72, FREE),
            (AUX + 72, 2),
        ] {
            let mut data = mixed();
            set(&mut data, offset, id);
            assert_eq!(inspect(&data, POLICY), Err(Denial::InvalidDirectory));
        }
        for (offset, kind) in [(DIR, 1), (MAIN, 0), (MAIN, 1), (SMALL, 5), (AUX, 3)] {
            let mut data = mixed();
            data[offset + 66] = kind;
            assert_eq!(inspect(&data, POLICY), Err(Denial::InvalidDirectory));
        }
        let mut data = empty(512, 2);
        set(&mut data, MAIN + 116, 9000);
        assert_eq!(inspect(&data, POLICY), Err(Denial::InvalidDirectory));
        set(&mut data, MAIN + 116, 0);
        set(&mut data, DIR + 76, 1);
        assert_eq!(inspect(&data, POLICY), Err(Denial::InvalidDirectory));
    }

    #[test]
    fn siblings_require_strict_length_then_case_insensitive_order_across_ancestors() {
        let mut data = mixed();
        name(&mut data, AUX, "ZZZ");
        name(&mut data, SMALL, "AAAAA");
        assert_eq!(inspect(&data, POLICY), Ok(()));
        for text in ["Main", "mAiN", "Zest"] {
            name(&mut data, AUX, text);
            assert_eq!(inspect(&data, POLICY), Err(Denial::InvalidDirectory));
        }
        name(&mut data, AUX, "able");
        assert_eq!(inspect(&data, POLICY), Ok(()));
        set(&mut data, MAIN + 72, FREE);
        set(&mut data, AUX + 72, 2);
        assert_eq!(inspect(&data, POLICY), Err(Denial::InvalidDirectory));
    }

    #[test]
    fn storage_children_start_a_new_name_scope() {
        let mut data = empty(512, 2);
        set(&mut data, DIR + 76, 1);
        entry(&mut data, MAIN, "Leaf", 2, END, 0);
        set(&mut data, MAIN + 68, 2);
        entry(&mut data, SMALL, "Box", 1, 0, 0);
        set(&mut data, SMALL + 76, 3);
        entry(&mut data, AUX, "Leaf", 2, END, 0);
        assert_eq!(inspect(&data, POLICY), Ok(()));
    }

    #[test]
    fn directory_requires_black_root_and_no_consecutive_red_siblings() {
        let mut data = mixed();
        data[DIR + 67] = 0;
        assert_eq!(inspect(&data, POLICY), Err(Denial::InvalidDirectory));
        data[DIR + 67] = 1;
        data[AUX + 67] = 0;
        assert_eq!(inspect(&data, POLICY), Ok(()));
        data[MAIN + 67] = 0;
        assert_eq!(inspect(&data, POLICY), Err(Denial::InvalidDirectory));
    }

    #[test]
    fn v4_counts_child_edges_across_directory_sectors_at_depth_ceiling() {
        let mut data = empty(4096, 4);
        set(&mut data, 40, 3);
        set(&mut data, 4100, 2);
        set(&mut data, 4104, 3);
        set(&mut data, 4108, END);
        for i in 1..=64 {
            let offset = 8192 + i * 128;
            set(&mut data, offset - 128 + 76, i as u32);
            entry(&mut data, offset, "Folder", 1, 0, 0);
            if i == 63 {
                assert_eq!(inspect(&data, POLICY), Ok(()));
            }
        }
        assert_eq!(inspect(&data, POLICY), Err(Denial::DepthLimit));
    }

    #[test]
    fn dangerous_stream_and_storage_names_are_case_insensitive_and_redacted() {
        for text in [
            "mAcROs",
            "_VbA_pRoJeCt",
            "PACKAGE",
            "ole10NATIVE",
            "Equation Native",
        ] {
            for kind in [1, 2] {
                let mut data = mixed();
                entry(
                    &mut data,
                    AUX,
                    text,
                    kind,
                    if kind == 1 { 0 } else { END },
                    0,
                );
                name(&mut data, MAIN, "Private-file.doc");
                data[2560..2575].copy_from_slice(b"private-payload");
                assert_eq!(
                    format!("{:?}", inspect(&data, POLICY)),
                    "Err(DangerousName)"
                );
            }
        }
    }

    #[test]
    fn names_require_printable_ascii_and_exact_utf16_framing() {
        let mut data = mixed();
        name(&mut data, SMALL, &"a".repeat(31));
        assert_eq!(inspect(&data, POLICY), Ok(()));
        for len in [0, 2, 3, 62, 63, 65, 66, u16::MAX] {
            set16(&mut data, SMALL + 64, len);
            assert_eq!(inspect(&data, POLICY), Err(Denial::InvalidName));
        }
        for c in [
            '\0',
            '\t',
            '\u{c}',
            '\u{1}',
            '\u{7f}',
            '\u{80}',
            '\u{a0}',
            'é',
            '文',
            '\u{115f}',
            '\u{1160}',
            '\u{3164}',
            '\u{ffa0}',
            '\u{202e}',
            '\u{2066}',
            '\u{fe00}',
            '\u{fe0f}',
            '\u{e0100}',
            '\u{e01ef}',
            '/',
            '\\',
            ':',
            '!',
        ] {
            name(&mut data, SMALL, &format!("private{c}stream"));
            assert_eq!(format!("{:?}", inspect(&data, POLICY)), "Err(InvalidName)");
        }
        for text in ["", " ", " Macros", "Package ", "\u{1}Ole10Native"] {
            name(&mut data, SMALL, text);
            assert_eq!(inspect(&data, POLICY), Err(Denial::InvalidName));
        }
    }
}
