//! Validate ICS2 and ICS3 receipts against http-wire's mapi_ics_sync_state.
//! Keep the complete sparse sets. A replica's highest counter cannot prove
//! coverage, and a retired message need not have been deleted.

use super::Error;

const MAX_RANGES: usize = 512;
const MAX_IDS: u64 = 1_048_576;
const MAX_BYTES: usize = 32 * 1024;
// mapi_rop::MAX_ROPS. The server can choose a smaller limit for a page.
const MAX_PAGE: u64 = 256;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
struct Range {
    replica: [u8; 16],
    first: u64,
    last: u64,
}

// Sets are sorted, disjoint and coalesced. Skip earlier ranges even when
// counters on another replica happen to match.
fn overlaps(ranges: &[Range], target: Range) -> impl Iterator<Item = &Range> {
    let start = ranges.partition_point(|r| (r.replica, r.last) < (target.replica, target.first));
    ranges[start..]
        .iter()
        .take_while(move |r| r.replica == target.replica && r.first <= target.last)
}

fn covers(superset: &[Range], subset: &[Range]) -> bool {
    subset.iter().all(|&wanted| {
        overlaps(superset, wanted)
            .next()
            .is_some_and(|r| r.first <= wanted.first && r.last >= wanted.last)
    })
}

// A subtraction can fragment a short input into more than MAX_RANGES.
// Bound intermediate sets just like the wire implementation.
fn difference(source: &[Range], cuts: &[Range]) -> Result<Vec<Range>, Error> {
    let mut out = Vec::new();
    let mut append = |range| {
        if out.len() >= MAX_RANGES {
            return Err(Error::Overflow);
        }
        out.push(range);
        Ok(())
    };
    'source: for &range in source {
        let mut first = range.first;
        for cut in overlaps(cuts, range) {
            if first < cut.first {
                append(Range {
                    first,
                    last: cut.first - 1,
                    ..range
                })?;
            }
            if cut.last >= range.last {
                continue 'source;
            }
            first = cut.last + 1;
        }
        append(Range { first, ..range })?;
    }
    Ok(out)
}

// Even four sets of 512 full 48-bit intervals fit in u64.
fn count(ranges: &[Range]) -> u64 {
    ranges.iter().map(|r| r.last - r.first + 1).sum()
}

pub(super) struct Checkpoint {
    changes: Vec<Range>,
    live: Vec<Range>,
    retired: Vec<Range>,
    read: Vec<Range>,
    deleted: Vec<Range>,
    read_revision: i64,
}

impl Checkpoint {
    pub(super) fn check_successor(&self, old: &Self) -> Result<(), Error> {
        let read_progress = self.read_revision > old.read_revision;
        if !covers(&self.changes, &old.changes)
            || self.read_revision < old.read_revision
            || (self.changes == old.changes
                && (!read_progress
                    || self.live != old.live
                    || self.retired != old.retired
                    || self.deleted != old.deleted))
        {
            return Err(Error::NonMonotonic);
        }

        // A removal must retire the ID. Confirm a deletion on that same
        // removal, and drop either kind of evidence only on a return.
        let removed = difference(&old.live, &self.live)?;
        let added = difference(&self.live, &old.live)?;
        if difference(&self.retired, &old.retired)? != removed
            || !covers(&added, &difference(&old.retired, &self.retired)?)
            || !covers(&removed, &difference(&self.deleted, &old.deleted)?)
            || !covers(&added, &difference(&old.deleted, &self.deleted)?)
        {
            return Err(Error::NonMonotonic);
        }

        // Added IDs carry their flags with the content. The first read
        // revision refreshes both flag values on every retained legacy ID.
        let previous = if read_progress && old.read_revision == 0 {
            &old.live
        } else {
            &old.read
        };
        let read = difference(&difference(&self.read, &old.read)?, &added)?;
        let unread = difference(&difference(previous, &self.read)?, &removed)?;
        if !read_progress && (!read.is_empty() || !unread.is_empty()) {
            return Err(Error::NonMonotonic);
        }
        // Delivered pages have independent budgets for CNs and objects.
        if count(&difference(&self.changes, &old.changes)?) > MAX_PAGE
            || count(&added) + count(&removed) + count(&read) + count(&unread) > MAX_PAGE
        {
            return Err(Error::Overflow);
        }
        Ok(())
    }
}

pub(super) fn crc32(bytes: &[u8]) -> u32 {
    let mut crc = u32::MAX;
    for &byte in bytes {
        crc ^= u32::from(byte);
        for _ in 0..8 {
            let polynomial = if crc & 1 != 0 { 0xedb8_8320 } else { 0 };
            crc = (crc >> 1) ^ polynomial;
        }
    }
    !crc
}

pub(super) fn decode(
    bytes: &[u8],
    tenant: i64,
    mailbox: i64,
    folder: u64,
) -> Result<Checkpoint, Error> {
    if bytes.len() > MAX_BYTES || tenant <= 0 || mailbox <= 0 || folder == 0 {
        return Err(Error::ResetRequired);
    }
    let (body, checksum) = bytes.split_last_chunk::<4>().ok_or(Error::ResetRequired)?;
    if crc32(body).to_le_bytes() != *checksum {
        return Err(Error::ResetRequired);
    }
    let mut data = body;
    let extended = match &take::<4>(&mut data)? {
        b"ICS2" => false,
        b"ICS3" => true,
        _ => return Err(Error::ResetRequired),
    };
    if take::<8>(&mut data)? != tenant.to_le_bytes()
        || take::<8>(&mut data)? != mailbox.to_le_bytes()
        || take::<8>(&mut data)? != folder.to_le_bytes()
    {
        return Err(Error::ResetRequired);
    }
    let changes = read_set(&mut data)?;
    let live = read_set(&mut data)?;
    let retired = read_set(&mut data)?;
    if live.len() + retired.len() > MAX_RANGES
        || count(&live) + count(&retired) > MAX_IDS
        || live.iter().any(|&r| overlaps(&retired, r).next().is_some())
    {
        return Err(Error::ResetRequired);
    }
    let (read, deleted, read_revision) = if extended {
        let read = read_set(&mut data)?;
        let deleted = read_set(&mut data)?;
        let revision = i64::from_le_bytes(take(&mut data)?);
        // A zero revision is canonical only for deletion-only ICS3.
        if revision < 0
            || (revision == 0 && (!read.is_empty() || deleted.is_empty()))
            || !covers(&live, &read)
            || !covers(&retired, &deleted)
        {
            return Err(Error::ResetRequired);
        }
        (read, deleted, revision)
    } else {
        (Vec::new(), Vec::new(), 0)
    };
    if !data.is_empty() {
        return Err(Error::ResetRequired);
    }
    Ok(Checkpoint {
        changes,
        live,
        retired,
        read,
        deleted,
        read_revision,
    })
}

fn take<const N: usize>(input: &mut &[u8]) -> Result<[u8; N], Error> {
    let (head, rest) = input.split_first_chunk::<N>().ok_or(Error::ResetRequired)?;
    *input = rest;
    Ok(*head)
}

fn counter(input: &mut &[u8]) -> Result<u64, Error> {
    let [a, b, c, d, e, f] = take(input)?;
    Ok(u64::from_be_bytes([0, 0, a, b, c, d, e, f]))
}

fn read_set(input: &mut &[u8]) -> Result<Vec<Range>, Error> {
    let len = usize::from(u16::from_le_bytes(take(input)?));
    let (mut group, rest) = input.split_at_checked(len).ok_or(Error::ResetRequired)?;
    *input = rest;
    let mut ranges: Vec<Range> = Vec::new();
    while !group.is_empty() {
        let replica = take::<16>(&mut group)?;
        if replica == [0; 16] || ranges.last().is_some_and(|r| r.replica >= replica) {
            return Err(Error::ResetRequired);
        }
        let mut previous = None;
        loop {
            match take::<1>(&mut group)? {
                [0] if previous.is_some() => break,
                [0x52] if ranges.len() < MAX_RANGES => {
                    let first = counter(&mut group)?;
                    let last = counter(&mut group)?;
                    // Counters are 48-bit, so testing adjacency cannot wrap.
                    if first == 0 || first > last || previous.is_some_and(|end| first <= end + 1) {
                        return Err(Error::ResetRequired);
                    }
                    ranges.push(Range {
                        replica,
                        first,
                        last,
                    });
                    previous = Some(last);
                }
                _ => return Err(Error::ResetRequired),
            }
        }
    }
    Ok(ranges)
}
