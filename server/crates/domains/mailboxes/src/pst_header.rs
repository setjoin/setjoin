//! Bounded MS-PST HEADER and NDB ROOT validation. No page reads or decoding
//! of message data. All offsets refer to the start of the archive.
#![forbid(unsafe_code)]

const ANSI_HEADER_BYTES: usize = 512;

// MS-PST reserves the prefix and fixed AMap and PMap slots in 512-byte layouts.
const FIRST_AMAP: u64 = 0x4400;
const AMAP_INTERVAL: u64 = 0x3e000;
const FIRST_PMAP: u64 = 0x4600;
const PMAP_INTERVAL: u64 = 0x1f0000;

/// A prefix this long covers the largest supported HEADER, including its
/// reserved tail. ANSI archives need only the first 512 bytes.
pub const MAX_HEADER_BYTES: usize = 564;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Format {
    Ansi,
    Unicode,
    Pst4K,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum CryptMethod {
    None,
    Permute,
    Cyclic,
}

/// A BREF for a root page. The page trailer and contents remain unverified.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct PageRef {
    pub bid: u64,
    pub offset: u64,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct PstHeader {
    pub version: u16,
    pub format: Format,
    pub crypt_method: CryptMethod,
    pub ib_file_eof: u64,
    pub nbt: PageRef,
    pub bbt: PageRef,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Error {
    Truncated,
    InvalidMagic,
    UnsupportedVersion(u16),
    PartialCrcMismatch,
    FullCrcMismatch,
    InvalidSentinel,
    UnsupportedCryptMethod(u8),
    InvalidFileEof,
    InvalidRoot,
}

/// MS-PST ComputeCRC uses the reflected IEEE polynomial with a zero seed
/// and no final complement. Only the two fixed HEADER ranges are hashed.
fn crc32(bytes: &[u8]) -> u32 {
    let mut crc = 0u32;
    for &byte in bytes {
        crc ^= u32::from(byte);
        for _ in 0..8 {
            crc = if crc & 1 == 0 {
                crc >> 1
            } else {
                (crc >> 1) ^ 0xedb8_8320
            };
        }
    }
    crc
}

fn field<const N: usize>(bytes: &[u8], offset: usize) -> Result<[u8; N], Error> {
    bytes
        .get(offset..)
        .and_then(<[u8]>::first_chunk)
        .copied()
        .ok_or(Error::Truncated)
}

/// Parse a prefix starting at byte zero. Supply the independently measured
/// archive length, even when only the header is buffered. Trailing bytes
/// beyond the logical EOF never extend the range of valid root pointers.
pub fn parse_header(prefix: &[u8], file_len: u64) -> Result<PstHeader, Error> {
    let common = prefix
        .first_chunk::<ANSI_HEADER_BYTES>()
        .ok_or(Error::Truncated)?;
    if &common[..4] != b"!BDN" || &common[8..10] != b"SM" {
        return Err(Error::InvalidMagic);
    }
    let version = u16::from_le_bytes(field(common, 10)?);
    let format = match version {
        14..=15 => Format::Ansi,
        23..=35 => Format::Unicode,
        36.. => Format::Pst4K,
        _ => return Err(Error::UnsupportedVersion(version)),
    };

    // Both CRCs start at wMagicClient. dwCRCPartial covers exactly 471
    // bytes, dwCRCFull covers 516 and ends just before its own field.
    if crc32(&common[8..479]) != u32::from_le_bytes(field(common, 4)?) {
        return Err(Error::PartialCrcMismatch);
    }
    let (header_len, sentinel, method, ib_file_eof, nbt, bbt) = match format {
        Format::Ansi => {
            let word = |at| field(common, at).map(u32::from_le_bytes).map(u64::from);
            (
                ANSI_HEADER_BYTES,
                common[460],
                common[461],
                word(168)?,
                PageRef {
                    bid: word(184)?,
                    offset: word(188)?,
                },
                PageRef {
                    bid: word(192)?,
                    offset: word(196)?,
                },
            )
        }
        Format::Unicode | Format::Pst4K => {
            let header = prefix
                .first_chunk::<MAX_HEADER_BYTES>()
                .ok_or(Error::Truncated)?;
            if crc32(&header[8..524]) != u32::from_le_bytes(field(header, 524)?) {
                return Err(Error::FullCrcMismatch);
            }
            let word = |at| field(header, at).map(u64::from_le_bytes);
            (
                MAX_HEADER_BYTES,
                header[512],
                header[513],
                word(184)?,
                PageRef {
                    bid: word(216)?,
                    offset: word(224)?,
                },
                PageRef {
                    bid: word(232)?,
                    offset: word(240)?,
                },
            )
        }
    };
    if sentinel != 0x80 {
        return Err(Error::InvalidSentinel);
    }
    let crypt_method = match method {
        0 => CryptMethod::None,
        1 => CryptMethod::Permute,
        2 => CryptMethod::Cyclic,
        _ => return Err(Error::UnsupportedCryptMethod(method)),
    };

    let page_size = if format == Format::Pst4K { 4096 } else { 512 };
    if ib_file_eof < header_len as u64 + 2 * page_size || ib_file_eof > file_len {
        return Err(Error::InvalidFileEof);
    }
    let valid_page = |page: PageRef| {
        page.bid != 0
            && page.offset >= header_len as u64
            && page.offset.is_multiple_of(page_size)
            && page.offset <= ib_file_eof - page_size
            && (format == Format::Pst4K
                || (page.offset >= FIRST_PMAP
                    && !(page.offset - FIRST_AMAP).is_multiple_of(AMAP_INTERVAL)
                    && !(page.offset - FIRST_PMAP).is_multiple_of(PMAP_INTERVAL)))
    };
    if nbt.bid == bbt.bid || nbt.offset == bbt.offset || !valid_page(nbt) || !valid_page(bbt) {
        return Err(Error::InvalidRoot);
    }
    Ok(PstHeader {
        version,
        format,
        crypt_method,
        ib_file_eof,
        nbt,
        bbt,
    })
}

#[cfg(test)]
pub(crate) mod fixtures {
    // CRC values computed independently with zlib.crc32(range, 0xffffffff)
    // followed by a bitwise complement. Keep fixture offsets literal.
    pub(crate) fn ansi() -> [u8; 512] {
        let mut h = [0; 512];
        h[..14].copy_from_slice(b"!BDN\xa6\x6e\x44\xe1SM\x0e\0\x13\0");
        h[168..172].copy_from_slice(&0x10000u32.to_le_bytes());
        h[184] = 5;
        h[188..192].copy_from_slice(&0x8000u32.to_le_bytes());
        h[192] = 6;
        h[196..200].copy_from_slice(&0x9000u32.to_le_bytes());
        h[460] = 0x80;
        h
    }
}

#[cfg(test)]
mod tests {
    use super::fixtures::ansi;
    use super::*;

    const LARGE_EOF: u64 = 0x1_0001_0000;

    fn unicode() -> [u8; 564] {
        let mut h = [0; 564];
        h[..14].copy_from_slice(b"!BDN\x1f\x6e\x03\xabSM\x17\0\x13\0");
        h[184..192].copy_from_slice(&LARGE_EOF.to_le_bytes());
        h[216] = 5;
        h[224..232].copy_from_slice(&0x1_0000_8000u64.to_le_bytes());
        h[232] = 6;
        h[240..248].copy_from_slice(&0x1_0000_9000u64.to_le_bytes());
        h[512] = 0x80;
        h[513] = 2;
        h[524..528].copy_from_slice(&0x3ffa_b85fu32.to_le_bytes());
        h
    }

    fn pst4k() -> [u8; 564] {
        let mut h = unicode();
        h[10] = 36;
        h[513] = 1;
        h[4..8].copy_from_slice(&0xdae3_e0d9u32.to_le_bytes());
        h[524..528].copy_from_slice(&0x51ca_d698u32.to_le_bytes());
        h
    }

    // Recompute checksums only for mutations that must reach semantic checks.
    fn reseal(h: &mut [u8]) {
        let partial = crc32(&h[8..479]);
        h[4..8].copy_from_slice(&partial.to_le_bytes());
        if h.len() == 564 {
            let full = crc32(&h[8..524]);
            h[524..528].copy_from_slice(&full.to_le_bytes());
        }
    }

    #[test]
    fn reads_both_root_widths_and_all_crypt_methods() {
        for (bytes, version, format, crypt_method, high) in [
            (&ansi()[..], 14, Format::Ansi, CryptMethod::None, 0),
            (
                &unicode()[..],
                23,
                Format::Unicode,
                CryptMethod::Cyclic,
                1u64 << 32,
            ),
            (
                &pst4k()[..],
                36,
                Format::Pst4K,
                CryptMethod::Permute,
                1u64 << 32,
            ),
        ] {
            let ib_file_eof = high + 0x10000;
            assert_eq!(
                parse_header(bytes, ib_file_eof),
                Ok(PstHeader {
                    version,
                    format,
                    crypt_method,
                    ib_file_eof,
                    nbt: PageRef {
                        bid: 5,
                        offset: high + 0x8000
                    },
                    bbt: PageRef {
                        bid: 6,
                        offset: high + 0x9000
                    },
                })
            );
        }
    }

    #[test]
    fn classifies_version_boundaries_and_rejects_other_signatures() {
        let mut h = ansi();
        h[10] = 15;
        h[461] = 1;
        reseal(&mut h);
        assert_eq!(parse_header(&h, 65536).map(|p| p.format), Ok(Format::Ansi));
        for v in [0, 13, 16, 22] {
            h[10] = v;
            assert_eq!(
                parse_header(&h, 65536),
                Err(Error::UnsupportedVersion(v.into()))
            );
        }
        for (version, format) in [
            (35u16, Format::Unicode),
            (37, Format::Pst4K),
            (256, Format::Pst4K),
        ] {
            let mut h = unicode();
            h[10..12].copy_from_slice(&version.to_le_bytes());
            reseal(&mut h);
            assert_eq!(parse_header(&h, LARGE_EOF).map(|p| p.format), Ok(format));
        }
        for at in [0, 8] {
            let mut h = unicode();
            h[at] ^= 1;
            assert_eq!(parse_header(&h, LARGE_EOF), Err(Error::InvalidMagic));
        }
    }

    #[test]
    fn checks_both_crc_fields_and_exact_coverage() {
        for at in [4, 12, 478, 479, 523, 524] {
            let mut h = unicode();
            h[at] ^= 1;
            let error = if at < 479 {
                Error::PartialCrcMismatch
            } else {
                Error::FullCrcMismatch
            };
            assert_eq!(parse_header(&h, LARGE_EOF), Err(error));
        }
        let mut h = ansi();
        h[479..].fill(0xff);
        assert!(parse_header(&h, 65536).is_ok());
        h[461] = 2;
        assert_eq!(parse_header(&h, 65536), Err(Error::PartialCrcMismatch));
        let mut h = unicode();
        h[4..8].fill(0);
        assert_eq!(parse_header(&h, LARGE_EOF), Err(Error::PartialCrcMismatch));
        let mut h = pst4k();
        h[524..528].fill(0);
        assert_eq!(parse_header(&h, LARGE_EOF), Err(Error::FullCrcMismatch));
        let mut h = unicode();
        h[528..].fill(0xff);
        assert!(parse_header(&h, LARGE_EOF).is_ok());
    }

    #[test]
    fn rejects_unknown_encoding_and_bad_sentinel_with_valid_crcs() {
        let mut h = ansi();
        h[461] = 0xff;
        reseal(&mut h);
        assert_eq!(
            parse_header(&h, 65536),
            Err(Error::UnsupportedCryptMethod(0xff))
        );
        let mut h = unicode();
        h[512] = 0;
        reseal(&mut h);
        assert_eq!(parse_header(&h, LARGE_EOF), Err(Error::InvalidSentinel));
    }

    #[test]
    fn bounds_eof_and_whole_root_pages_without_offset_overflow() {
        assert_eq!(parse_header(&ansi(), 65535), Err(Error::InvalidFileEof));
        for eof in [0, 563, LARGE_EOF + 1, u64::MAX] {
            let mut h = unicode();
            h[184..192].copy_from_slice(&eof.to_le_bytes());
            reseal(&mut h);
            assert_eq!(parse_header(&h, LARGE_EOF), Err(Error::InvalidFileEof));
        }
        for (at, value) in [
            (216, 0),
            (216, 6),
            (224, 0),
            (224, 0x1_0000_9000),
            (240, 0x8200),
            (240, LARGE_EOF),
            (240, u64::MAX - 4095),
        ] {
            let mut h = pst4k();
            h[at..at + 8].copy_from_slice(&value.to_le_bytes());
            reseal(&mut h);
            assert_eq!(parse_header(&h, LARGE_EOF + 4096), Err(Error::InvalidRoot));
        }
        let mut h = pst4k();
        h[240..248].copy_from_slice(&(LARGE_EOF - 4096).to_le_bytes());
        reseal(&mut h);
        assert!(parse_header(&h, LARGE_EOF).is_ok());
        h[184..192].copy_from_slice(&(LARGE_EOF - 1).to_le_bytes());
        reseal(&mut h);
        assert_eq!(parse_header(&h, LARGE_EOF), Err(Error::InvalidRoot));
    }

    #[test]
    fn roots_cannot_occupy_reserved_prefix_or_allocation_maps() {
        for offset in [0x4200u32, 0x4400, 0x4600] {
            let mut h = ansi();
            h[188..192].copy_from_slice(&offset.to_le_bytes());
            reseal(&mut h);
            assert_eq!(parse_header(&h, 65536), Err(Error::InvalidRoot));
        }
        for offset in [0x42400u64, 0x1f4600] {
            let mut h = unicode();
            h[240..248].copy_from_slice(&offset.to_le_bytes());
            reseal(&mut h);
            assert_eq!(parse_header(&h, LARGE_EOF), Err(Error::InvalidRoot));
            h[240..248].copy_from_slice(&(offset + 512).to_le_bytes());
            reseal(&mut h);
            assert!(parse_header(&h, LARGE_EOF).is_ok());
        }
    }

    #[test]
    fn every_truncated_prefix_fails_and_extra_input_is_ignored() {
        for h in [&ansi()[..], &unicode()[..], &pst4k()[..]] {
            for end in 0..h.len() {
                assert_eq!(parse_header(&h[..end], LARGE_EOF), Err(Error::Truncated));
            }
            let mut extended = h.to_vec();
            extended.resize(8192, 0xff);
            assert_eq!(
                parse_header(&extended, LARGE_EOF),
                parse_header(h, LARGE_EOF)
            );
        }
    }

    #[test]
    fn arbitrary_bytes_and_checksum_valid_random_roots_are_panic_free() {
        let mut seed = 0x1234_5678u32;
        for _ in 0..256 {
            let mut h = [0; 564];
            for byte in &mut h {
                seed = seed.wrapping_mul(1664525).wrapping_add(1013904223);
                *byte = (seed >> 24) as u8;
            }
            let _ = parse_header(&h, u64::MAX);
            h[..12].copy_from_slice(&unicode()[..12]);
            h[512..514].copy_from_slice(&[0x80, 0]);
            reseal(&mut h);
            let _ = parse_header(&h, u64::MAX);
        }
    }
}
