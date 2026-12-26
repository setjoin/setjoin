//! MS-OXOPFFB Schedule+ free/busy month values for one status at a time.
//! The paired Months and FreeBusy properties carry the status. Each month
//! has one binary value containing consecutive four-byte UTC intervals.
//! The caller handles MAPI multivalue counts and binary length prefixes.
#![forbid(unsafe_code)]

/// Local publication limits per property pair.
pub const MAX_BLOCKS: usize = 36;
pub const MAX_ENTRIES: usize = 16_384;
/// Maximum intervals in a single binary value.
pub const MAX_ENTRIES_PER_BLOCK: usize = 4_096;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Error {
    InvalidPropertyPair,
    InvalidYearMonth,
    MonthOrder,
    CountMismatch,
    Truncated,
    InvalidInterval,
    OutOfOrderOrOverlapping,
    TooManyBlocks,
    TooManyEntries,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum BusyStatus {
    Tentative,
    Busy,
    OOF,
}

impl BusyStatus {
    /// PidTagScheduleInfoMonths* (PtypMultipleInteger32) and
    /// PidTagScheduleInfoFreeBusy* (PtypMultipleBinary), respectively.
    pub fn property_tags(self) -> (u32, u32) {
        match self {
            Self::Tentative => (0x6851_1003, 0x6852_1102),
            Self::Busy => (0x6853_1003, 0x6854_1102),
            Self::OOF => (0x6855_1003, 0x6856_1102),
        }
    }
}

/// Half-open minute offsets from midnight UTC on the first of the month.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Entry {
    pub start_min: u16,
    pub end_min: u16,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MonthBlock {
    /// Packed with [`pack_year_month`].
    pub year_month: u32,
    pub entries: Vec<Entry>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FreeBusy {
    pub status: BusyStatus,
    /// Strictly increasing months. Gaps are allowed.
    pub blocks: Vec<MonthBlock>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct EncodedFreeBusy {
    pub months_tag: u32,
    /// Consecutive little-endian yearMonth integers.
    pub months: Vec<u8>,
    pub events_tag: u32,
    /// One binary value per month, in the same order.
    pub events: Vec<Vec<u8>>,
}

fn validate_date(year: u32, month: u32) -> Result<(), Error> {
    if !(1601..=9999).contains(&year) || !(1..=12).contains(&month) {
        return Err(Error::InvalidYearMonth);
    }
    Ok(())
}

/// Pack `year * 16 + month` for years 1601 through 9999 and a one-based month.
pub fn pack_year_month(year: u32, month: u32) -> Result<u32, Error> {
    validate_date(year, month)?;
    year.checked_mul(16)
        .and_then(|value| value.checked_add(month))
        .ok_or(Error::InvalidYearMonth)
}

pub fn unpack_year_month(year_month: u32) -> Result<(u32, u32), Error> {
    let year = year_month >> 4;
    let month = year_month & 0xf;
    validate_date(year, month)?;
    Ok((year, month))
}

fn month_minutes(year_month: u32) -> Result<u16, Error> {
    let (year, month) = unpack_year_month(year_month)?;
    let leap = year.is_multiple_of(4) && (!year.is_multiple_of(100) || year.is_multiple_of(400));
    let days: u16 = match month {
        2 if leap => 29,
        2 => 28,
        4 | 6 | 9 | 11 => 30,
        _ => 31,
    };
    days.checked_mul(1440).ok_or(Error::InvalidYearMonth)
}

impl Entry {
    fn validate(self, previous_end: u16, limit: u16) -> Result<(), Error> {
        if self.start_min >= self.end_min || self.end_min > limit {
            return Err(Error::InvalidInterval);
        }
        if self.start_min < previous_end {
            return Err(Error::OutOfOrderOrOverlapping);
        }
        Ok(())
    }
}

/// Encode one FreeBusy binary value, without its companion yearMonth.
pub fn encode_month(block: &MonthBlock) -> Result<Vec<u8>, Error> {
    let limit = month_minutes(block.year_month)?;
    if block.entries.len() > MAX_ENTRIES_PER_BLOCK {
        return Err(Error::TooManyEntries);
    }
    let len = block
        .entries
        .len()
        .checked_mul(4)
        .ok_or(Error::TooManyEntries)?;
    let mut bytes = Vec::with_capacity(len);
    let mut previous_end = 0;
    for entry in &block.entries {
        entry.validate(previous_end, limit)?;
        bytes.extend_from_slice(&entry.start_min.to_le_bytes());
        bytes.extend_from_slice(&entry.end_min.to_le_bytes());
        previous_end = entry.end_min;
    }
    Ok(bytes)
}

/// Decode a FreeBusy binary value using its companion yearMonth.
pub fn decode_month(year_month: u32, bytes: &[u8]) -> Result<MonthBlock, Error> {
    let limit = month_minutes(year_month)?;
    let (records, tail) = bytes.as_chunks::<4>();
    if !tail.is_empty() {
        return Err(Error::Truncated);
    }
    if records.len() > MAX_ENTRIES_PER_BLOCK {
        return Err(Error::TooManyEntries);
    }
    let mut entries = Vec::with_capacity(records.len());
    let mut previous_end = 0;
    for &[a, b, c, d] in records {
        let entry = Entry {
            start_min: u16::from_le_bytes([a, b]),
            end_min: u16::from_le_bytes([c, d]),
        };
        entry.validate(previous_end, limit)?;
        entries.push(entry);
        previous_end = entry.end_min;
    }
    Ok(MonthBlock {
        year_month,
        entries,
    })
}

fn check_blocks(blocks: impl ExactSizeIterator<Item = (u32, usize)>) -> Result<(), Error> {
    if blocks.len() > MAX_BLOCKS {
        return Err(Error::TooManyBlocks);
    }
    let mut previous = None;
    let mut remaining = MAX_ENTRIES;
    for (month, count) in blocks {
        if previous.is_some_and(|last| month <= last) {
            return Err(Error::MonthOrder);
        }
        remaining = remaining.checked_sub(count).ok_or(Error::TooManyEntries)?;
        previous = Some(month);
    }
    Ok(())
}

pub fn encode(value: &FreeBusy) -> Result<EncodedFreeBusy, Error> {
    check_blocks(value.blocks.iter().map(|b| (b.year_month, b.entries.len())))?;
    let (months_tag, events_tag) = value.status.property_tags();
    let mut months = Vec::new();
    let mut events = Vec::with_capacity(value.blocks.len());
    for block in &value.blocks {
        months.extend_from_slice(&block.year_month.to_le_bytes());
        events.push(encode_month(block)?);
    }
    Ok(EncodedFreeBusy {
        months_tag,
        months,
        events_tag,
        events,
    })
}

pub fn decode(value: &EncodedFreeBusy) -> Result<FreeBusy, Error> {
    let status = [BusyStatus::Tentative, BusyStatus::Busy, BusyStatus::OOF]
        .into_iter()
        .find(|status| status.property_tags() == (value.months_tag, value.events_tag))
        .ok_or(Error::InvalidPropertyPair)?;
    let (months, tail) = value.months.as_chunks::<4>();
    if !tail.is_empty() {
        return Err(Error::Truncated);
    }
    if months.len() != value.events.len() {
        return Err(Error::CountMismatch);
    }
    let pairs = months
        .iter()
        .copied()
        .map(u32::from_le_bytes)
        .zip(&value.events);
    check_blocks(
        pairs
            .clone()
            .map(|(month, bytes)| (month, bytes.as_chunks::<4>().0.len())),
    )?;
    let blocks = pairs
        .map(|(month, bytes)| decode_month(month, bytes))
        .collect::<Result<_, _>>()?;
    Ok(FreeBusy { status, blocks })
}

#[cfg(test)]
mod tests {
    use super::*;

    const FEB: u32 = 0x7e82; // February 2024
    const MAR: u32 = 0x7e83;

    fn entry(start_min: u16, end_min: u16) -> Entry {
        Entry { start_min, end_min }
    }

    fn block(year_month: u32, entries: Vec<Entry>) -> MonthBlock {
        MonthBlock {
            year_month,
            entries,
        }
    }

    #[test]
    fn schedule_properties_have_parallel_little_endian_values() -> Result<(), Error> {
        for (status, months_tag, events_tag) in [
            (BusyStatus::Tentative, 0x6851_1003, 0x6852_1102),
            (BusyStatus::Busy, 0x6853_1003, 0x6854_1102),
            (BusyStatus::OOF, 0x6855_1003, 0x6856_1102),
        ] {
            let value = FreeBusy {
                status,
                blocks: vec![
                    block(FEB, vec![entry(0, 300), entry(300, 41_760)]),
                    block(MAR, vec![entry(44_639, 44_640)]),
                ],
            };
            let wire = EncodedFreeBusy {
                months_tag,
                months: vec![0x82, 0x7e, 0, 0, 0x83, 0x7e, 0, 0],
                events_tag,
                events: vec![
                    vec![0, 0, 0x2c, 1, 0x2c, 1, 0x20, 0xa3],
                    vec![0x5f, 0xae, 0x60, 0xae],
                ],
            };
            assert_eq!(encode(&value)?, wire);
            assert_eq!(decode(&wire)?, value);
        }
        Ok(())
    }

    #[test]
    fn year_month_rejects_aliases_and_out_of_range_dates() -> Result<(), Error> {
        assert_eq!(pack_year_month(2024, 2)?, FEB);
        assert_eq!(unpack_year_month(0x1_7e82)?, (6120, 2));
        for (year, month) in [(1601, 1), (2024, 2), (9999, 12)] {
            assert_eq!(
                unpack_year_month(pack_year_month(year, month)?)?,
                (year, month)
            );
        }
        for (year, month) in [
            (0, 1),
            (1600, 12),
            (10000, 1),
            (2024, 0),
            (2024, 13),
            (2024, 17),
            (u32::MAX, 1),
        ] {
            assert_eq!(pack_year_month(year, month), Err(Error::InvalidYearMonth));
        }
        for packed in [0, 1, 0x7e80, 0x7e8d, 0x7e8f, 0x0010_7e82, u32::MAX] {
            assert_eq!(decode_month(packed, &[]), Err(Error::InvalidYearMonth));
            assert_eq!(
                encode_month(&block(packed, vec![])),
                Err(Error::InvalidYearMonth)
            );
        }
        Ok(())
    }

    #[test]
    fn gregorian_month_ends_are_exclusive() -> Result<(), Error> {
        for (year, february) in [
            (1900, 40_320),
            (2000, 41_760),
            (2023, 40_320),
            (2024, 41_760),
            (2100, 40_320),
        ] {
            for month in 1..=12 {
                let packed = pack_year_month(year, month)?;
                let limit = match month {
                    1 | 3 | 5 | 7 | 8 | 10 | 12 => 44_640,
                    2 => february,
                    _ => 43_200,
                };
                let full = block(packed, vec![entry(0, limit)]);
                assert_eq!(decode_month(packed, &encode_month(&full)?)?, full);
                let past = entry(limit, limit.checked_add(1).ok_or(Error::InvalidInterval)?);
                let bytes = [past.start_min.to_le_bytes(), past.end_min.to_le_bytes()].concat();
                assert_eq!(
                    encode_month(&block(packed, vec![past])),
                    Err(Error::InvalidInterval)
                );
                assert_eq!(decode_month(packed, &bytes), Err(Error::InvalidInterval));
            }
        }
        Ok(())
    }

    #[test]
    fn invalid_intervals_are_never_sorted_or_merged() {
        for (start, end, error) in [
            (20, 20, Error::InvalidInterval),
            (22, 21, Error::InvalidInterval),
            (19, 30, Error::OutOfOrderOrOverlapping),
            (0, 5, Error::OutOfOrderOrOverlapping),
            (10, 20, Error::OutOfOrderOrOverlapping),
        ] {
            let input = block(MAR, vec![entry(10, 20), entry(start.into(), end.into())]);
            assert_eq!(encode_month(&input), Err(error));
            assert_eq!(
                decode_month(MAR, &[10, 0, 20, 0, start, 0, end, 0]),
                Err(error)
            );
        }
    }

    #[test]
    fn rejects_partial_values_and_mismatched_properties() -> Result<(), Error> {
        let mut wire = encode(&FreeBusy {
            status: BusyStatus::Busy,
            blocks: vec![block(FEB, vec![])],
        })?;
        let mut partial = wire.clone();
        let mut events = vec![0, 0, 1, 0];
        for _ in 1..=3 {
            events.push(0);
            assert_eq!(decode_month(FEB, &events), Err(Error::Truncated));
            partial.months.push(0);
            assert_eq!(decode(&partial), Err(Error::Truncated));
        }
        wire.events_tag = BusyStatus::OOF.property_tags().1;
        assert_eq!(decode(&wire), Err(Error::InvalidPropertyPair));
        wire.events_tag = BusyStatus::Busy.property_tags().1;
        wire.events.clear();
        assert_eq!(decode(&wire), Err(Error::CountMismatch));
        Ok(())
    }

    #[test]
    fn rejects_duplicate_and_decreasing_months() {
        for month in [MAR, FEB] {
            let input = FreeBusy {
                status: BusyStatus::Busy,
                blocks: vec![block(MAR, vec![]), block(month, vec![])],
            };
            assert_eq!(encode(&input), Err(Error::MonthOrder));
            let wire = EncodedFreeBusy {
                months_tag: 0x6853_1003,
                months: [MAR.to_le_bytes(), month.to_le_bytes()].concat(),
                events_tag: 0x6854_1102,
                events: vec![vec![], vec![]],
            };
            assert_eq!(decode(&wire), Err(Error::MonthOrder));
        }
    }

    #[test]
    fn block_limit_allows_sparse_and_empty_months() -> Result<(), Error> {
        let mut value = FreeBusy {
            status: BusyStatus::OOF,
            blocks: vec![],
        };
        assert_eq!(decode(&encode(&value)?)?, value);
        for year in (2000..).take(MAX_BLOCKS) {
            value.blocks.push(block(pack_year_month(year, 1)?, vec![]));
        }
        let mut wire = encode(&value)?;
        assert_eq!(decode(&wire)?, value);
        value.blocks.push(block(pack_year_month(9999, 1)?, vec![]));
        wire.months.extend(pack_year_month(9999, 1)?.to_le_bytes());
        wire.events.push(vec![]);
        assert_eq!(encode(&value), Err(Error::TooManyBlocks));
        assert_eq!(decode(&wire), Err(Error::TooManyBlocks));
        Ok(())
    }

    #[test]
    fn per_month_and_aggregate_entry_limits() -> Result<(), Error> {
        let entries: Vec<_> = (0..)
            .zip(1..)
            .take(MAX_ENTRIES_PER_BLOCK)
            .map(|(start, end)| entry(start, end))
            .collect();
        let mut full = block(FEB, entries);
        let mut bytes = encode_month(&full)?;
        assert_eq!(decode_month(FEB, &bytes)?, full);
        let mut value = FreeBusy {
            status: BusyStatus::Tentative,
            blocks: (1..)
                .take(MAX_ENTRIES / MAX_ENTRIES_PER_BLOCK)
                .map(|month| Ok(block(pack_year_month(2024, month)?, full.entries.clone())))
                .collect::<Result<_, Error>>()?,
        };
        let mut wire = encode(&value)?;
        assert_eq!(decode(&wire)?, value);
        let extra = block(pack_year_month(2025, 1)?, vec![entry(0, 1)]);
        wire.months.extend(extra.year_month.to_le_bytes());
        wire.events.push(encode_month(&extra)?);
        value.blocks.push(extra);
        assert_eq!(encode(&value), Err(Error::TooManyEntries));
        assert_eq!(decode(&wire), Err(Error::TooManyEntries));

        full.entries.push(entry(41_759, 41_760));
        bytes.extend([0x1f, 0xa3, 0x20, 0xa3]);
        assert_eq!(encode_month(&full), Err(Error::TooManyEntries));
        assert_eq!(decode_month(FEB, &bytes), Err(Error::TooManyEntries));
        Ok(())
    }
}
