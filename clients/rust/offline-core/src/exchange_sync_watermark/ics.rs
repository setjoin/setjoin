//! Validate the server's ICS2 receipt (http-wire, #1557) without expanding
//! counter intervals or treating a replica's largest counter as its coverage.

use super::Error;

const MAX_RANGES: usize = 512;
const MAX_IDS: u64 = 1_048_576;
const MAX_BYTES: usize = 32 * 1024;

#[derive(Clone, Copy, Debug, Eq, Ord, PartialEq, PartialOrd)]
struct Range {
    replica: [u8; 16],
    first: u64,
    last: u64,
}

// All inputs are canonical: sorted, disjoint and adjacent intervals merged.
fn covers(superset: &[Range], subset: &[Range]) -> bool {
    subset.iter().all(|wanted| {
        let i = superset.partition_point(|r| (r.replica, r.last) < (wanted.replica, wanted.first));
        superset.get(i).is_some_and(|r| {
            r.replica == wanted.replica && r.first <= wanted.first && r.last >= wanted.last
        })
    })
}

pub(super) struct Checkpoint {
    changes: Vec<Range>,
    known: Vec<Range>,
    retired: Vec<Range>,
}

impl Checkpoint {
    pub(super) fn check_successor(&self, old: &Self) -> Result<(), Error> {
        // Every old ID remains live or retired. A newly retired ID must
        // have been live before, and retired IDs can return to live use.
        if self.changes == old.changes
            || !covers(&self.changes, &old.changes)
            || !covers(&self.known, &old.known)
            || !covers(&old.known, &self.retired)
        {
            return Err(Error::NonMonotonic);
        }
        Ok(())
    }
}

fn known_ids(mut live: Vec<Range>, retired: &[Range]) -> Result<Vec<Range>, Error> {
    if live.len() + retired.len() > MAX_RANGES {
        return Err(Error::ResetRequired);
    }
    live.extend_from_slice(retired);
    live.sort_unstable();
    let mut merged: Vec<Range> = Vec::new();
    let mut budget = MAX_IDS;
    for r in live {
        budget = budget
            .checked_sub(r.last - r.first + 1)
            .ok_or(Error::ResetRequired)?;
        if let Some(prev) = merged.last_mut().filter(|p| p.replica == r.replica) {
            if r.first <= prev.last {
                return Err(Error::ResetRequired);
            }
            if prev.last + 1 == r.first {
                prev.last = r.last;
                continue;
            }
        }
        merged.push(r);
    }
    Ok(merged)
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
    if bytes.len() > MAX_BYTES {
        return Err(Error::ResetRequired);
    }
    let (body, checksum) = bytes.split_last_chunk::<4>().ok_or(Error::ResetRequired)?;
    if crc32(body).to_le_bytes() != *checksum {
        return Err(Error::ResetRequired);
    }
    let mut data = body.strip_prefix(b"ICS2").ok_or(Error::ResetRequired)?;
    if take::<8>(&mut data)? != tenant.to_le_bytes()
        || take::<8>(&mut data)? != mailbox.to_le_bytes()
        || take::<8>(&mut data)? != folder.to_le_bytes()
    {
        return Err(Error::ResetRequired);
    }
    let changes = read_set(&mut data)?;
    let live = read_set(&mut data)?;
    let retired = read_set(&mut data)?;
    if !data.is_empty() {
        return Err(Error::ResetRequired);
    }
    Ok(Checkpoint {
        changes,
        known: known_ids(live, &retired)?,
        retired,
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
