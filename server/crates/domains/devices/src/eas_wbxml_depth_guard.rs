//! Allocation-free admission before ActiveSync WBXML decoding. Apply the
//! wire body cap while reading the request, then pass the same bytes through
//! this guard and the command decoder. Tag dictionaries, protocol versions
//! and authorization remain the caller's responsibility.
#![forbid(unsafe_code)]

use setjoin_http_wire::wbxml;

/// Charge every body token, including SWITCH_PAGE and END. This also bounds
/// the number of nodes the wire decoder can construct.
pub const MAX_TOKENS: usize = wbxml::MAX_NODES;
/// One mobile transfer (8 MiB) in aggregate, even across multiple elements.
pub const MAX_OPAQUE_BYTES: usize = 8 * 1024 * 1024;

const HEADER: &[u8] = &[0x03, 0x01, 0x6a]; // WBXML 1.3, public ID 1, UTF-8
const SWITCH_PAGE: u8 = 0x00;
const END: u8 = 0x01;
const STR_I: u8 = 0x03;
const STR_T: u8 = 0x83;
const OPAQUE: u8 = 0xc3;
const CONTENT: u8 = 0x40;

/// Fixed audit codes only. No input, offsets or parser diagnostics escape.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Denial {
    BodyTooLarge,
    TableTooLarge,
    OpaqueTooLarge,
    TooManyTokens,
    TooDeep,
    Truncated,
    InvalidHeader,
    InvalidInteger,
    InvalidString,
    InvalidOffset,
    InvalidPageSwitch,
    InvalidToken,
    UnclosedTag,
    TrailingData,
}

struct Reader<'a> {
    rest: &'a [u8],
}

impl<'a> Reader<'a> {
    fn byte(&mut self) -> Result<u8, Denial> {
        let (&byte, rest) = self.rest.split_first().ok_or(Denial::Truncated)?;
        self.rest = rest;
        Ok(byte)
    }

    fn take(&mut self, len: usize) -> Result<&'a [u8], Denial> {
        let (bytes, rest) = self.rest.split_at_checked(len).ok_or(Denial::Truncated)?;
        self.rest = rest;
        Ok(bytes)
    }

    fn mb_u_int32(&mut self) -> Result<usize, Denial> {
        let mut value = 0_u32;
        for group in 0..5 {
            let byte = self.byte()?;
            if group == 0 && byte == 0x80 {
                return Err(Denial::InvalidInteger);
            }
            value = value
                .checked_mul(128)
                .and_then(|n| n.checked_add(u32::from(byte & 0x7f)))
                .ok_or(Denial::InvalidInteger)?;
            if byte & 0x80 == 0 {
                return usize::try_from(value).map_err(|_| Denial::InvalidInteger);
            }
        }
        Err(Denial::InvalidInteger)
    }

    fn header(&mut self) -> Result<&'a str, Denial> {
        if self.take(HEADER.len())? != HEADER {
            return Err(Denial::InvalidHeader);
        }
        let len = self.mb_u_int32()?;
        if len > wbxml::MAX_STRING_TABLE_BYTES {
            return Err(Denial::TableTooLarge);
        }
        let table = std::str::from_utf8(self.take(len)?).map_err(|_| Denial::InvalidString)?;
        if !table.is_empty() && !table.ends_with('\0') {
            return Err(Denial::InvalidString);
        }
        Ok(table)
    }

    fn inline(&mut self) -> Result<(), Denial> {
        let len = self
            .rest
            .iter()
            .position(|&b| b == 0)
            .ok_or(Denial::Truncated)?;
        std::str::from_utf8(self.take(len)?).map_err(|_| Denial::InvalidString)?;
        self.byte()?; // NUL
        Ok(())
    }

    fn switch_page(&mut self) -> Result<(), Denial> {
        // MS-ASWBXML through Find (25). AirNotify (3) is obsolete. A
        // switch must introduce a tag, including before the root.
        if !matches!(self.byte()?, 0..=2 | 4..=25)
            || !self.rest.first().copied().is_some_and(is_tag)
        {
            return Err(Denial::InvalidPageSwitch);
        }
        Ok(())
    }
}

fn is_tag(token: u8) -> bool {
    // Keep the attribute bit set so attribute-bearing tags fail closed.
    (0x05..=0x3f).contains(&(token & !CONTENT))
}

/// Check exactly one bounded document in linear time and constant space.
/// The root and empty elements count toward depth. Text and binary data
/// consume tokens without opening elements.
pub fn admit(bytes: &[u8]) -> Result<(), Denial> {
    if bytes.len() > wbxml::MAX_BODY_BYTES {
        return Err(Denial::BodyTooLarge);
    }
    let mut input = Reader { rest: bytes };
    let table = input.header()?;
    let mut depth = 0_usize;
    let mut tokens_left = MAX_TOKENS;
    let mut opaque_left = MAX_OPAQUE_BYTES;
    while !input.rest.is_empty() {
        tokens_left = tokens_left.checked_sub(1).ok_or(Denial::TooManyTokens)?;
        match input.byte()? {
            SWITCH_PAGE => {
                input.switch_page()?;
                continue;
            }
            token if is_tag(token) => {
                let level = depth.checked_add(1).ok_or(Denial::TooDeep)?;
                if level > wbxml::MAX_DEPTH {
                    return Err(Denial::TooDeep);
                }
                if token & CONTENT != 0 {
                    depth = level;
                }
            }
            END => depth = depth.checked_sub(1).ok_or(Denial::InvalidToken)?,
            STR_I if depth > 0 => input.inline()?,
            STR_T if depth > 0 => {
                let offset = input.mb_u_int32()?;
                // NUL termination was checked once. Suffix references need
                // only a UTF-8 boundary check, even for overlapping strings.
                if offset >= table.len() || !table.is_char_boundary(offset) {
                    return Err(Denial::InvalidOffset);
                }
            }
            OPAQUE if depth > 0 => {
                let len = input.mb_u_int32()?;
                opaque_left = opaque_left.checked_sub(len).ok_or(Denial::OpaqueTooLarge)?;
                input.take(len)?;
            }
            _ => return Err(Denial::InvalidToken),
        }
        if depth == 0 {
            return if input.rest.is_empty() {
                Ok(())
            } else {
                Err(Denial::TrailingData)
            };
        }
    }
    if depth == 0 {
        Err(Denial::Truncated)
    } else {
        Err(Denial::UnclosedTag)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::TryReserveError;

    // FolderHierarchy root, inline text, a table suffix, opaque token-like
    // bytes and a return to AirSync. Independent of the wire encoder.
    const MIXED: &[u8] = b"\x03\x01\x6a\x04x\xc3\xa9\0\0\x07\x56\x52\x03a\t\r\n\0\x01\x83\x01\xc3\x05\0\xff\x01\x45\xc3\0\0\x05\x01";

    #[test]
    fn complete_frame_only_and_no_payload_framing() {
        assert_eq!(admit(MIXED), Ok(()));
        assert!(wbxml::decode(MIXED).is_ok());
        for len in 0..MIXED.len() {
            assert!(admit(&MIXED[..len]).is_err(), "accepted prefix {len}");
        }
        assert_eq!(admit(&[3, 1, 106, 0, 5]), Ok(()));
        assert_eq!(admit(&[3, 1, 106, 0, 0x45, 0xc3, 0, 1]), Ok(()));
        for suffix in [&[5][..], &[1], &[0, 7, 5]] {
            assert_eq!(admit(&[MIXED, suffix].concat()), Err(Denial::TrailingData));
        }
        assert_eq!(
            admit(&[3, 1, 106, 0, 0x45, 0x46, 1]),
            Err(Denial::UnclosedTag)
        );
    }

    #[test]
    fn rejects_bad_headers_non_element_roots_and_unsupported_tokens() {
        for header in [[2, 1, 106], [3, 0, 106], [3, 1, 4]] {
            assert_eq!(admit(&header), Err(Denial::InvalidHeader));
        }
        for token in [END, STR_I, STR_T, OPAQUE] {
            assert_eq!(admit(&[3, 1, 106, 0, token, 0]), Err(Denial::InvalidToken));
        }
        for token in [
            2, 4, 0x40, 0x41, 0x42, 0x43, 0x44, 0x80, 0x84, 0x85, 0xc0, 0xc5, 0xff,
        ] {
            assert_eq!(
                admit(&[3, 1, 106, 0, 0x45, token, 1]),
                Err(Denial::InvalidToken)
            );
        }
    }

    #[test]
    fn only_assigned_pages_followed_by_a_tag() {
        for page in 0..=u8::MAX {
            let expected = if page == 3 || page > 25 {
                Err(Denial::InvalidPageSwitch)
            } else {
                Ok(())
            };
            assert_eq!(admit(&[3, 1, 106, 0, 0, page, 5]), expected);
            assert_eq!(admit(&[3, 1, 106, 0, 0x45, 0, page, 5, 1]), expected);
        }
        assert_eq!(admit(&[3, 1, 106, 0, 0]), Err(Denial::Truncated));
        for tail in [&[][..], &[1], &[0, 2, 5, 1], &[3, 0, 1], &[0xc3, 0, 1]] {
            let bytes = [&[3, 1, 106, 0, 0x45, 0, 7][..], tail].concat();
            assert_eq!(admit(&bytes), Err(Denial::InvalidPageSwitch));
        }
    }

    #[test]
    fn depth_includes_root_and_empty_leaves_but_excludes_text() {
        let mut bytes = vec![3, 1, 106, 0];
        bytes.extend([0x45; wbxml::MAX_DEPTH - 1]);
        let leaf = bytes.len();
        bytes.push(5);
        bytes.extend([END; wbxml::MAX_DEPTH - 1]);
        assert_eq!(admit(&bytes), Ok(()));
        bytes.splice(leaf..=leaf, [0x45, STR_I, 0, END]);
        assert_eq!(admit(&bytes), Ok(()));
        for child in [5, 0x45] {
            bytes.insert(leaf + 1, child);
            assert_eq!(admit(&bytes), Err(Denial::TooDeep));
            bytes.remove(leaf + 1);
        }
    }

    #[test]
    fn token_budget_charges_switches_content_and_end() -> Result<(), TryReserveError> {
        let mut bytes = vec![3, 1, 106, 2, b'x', 0, 0x45];
        bytes.try_reserve_exact(MAX_TOKENS + 4)?;
        // Six tokens besides the root. Page numbers and lengths are operands.
        bytes.extend(std::iter::repeat_n(5, MAX_TOKENS - 7));
        bytes.extend([SWITCH_PAGE, 7, 5, STR_I, 0, STR_T, 0, OPAQUE, 0, END]);
        assert_eq!(admit(&bytes), Ok(()));
        bytes.insert(7, 5);
        assert_eq!(admit(&bytes), Err(Denial::TooManyTokens));
        Ok(())
    }

    #[test]
    fn every_integer_field_rejects_truncation_overlong_and_overflow() {
        for prefix in [
            HEADER,
            &[3, 1, 106, 0, 0x45, STR_T],
            &[3, 1, 106, 0, 0x45, OPAQUE],
        ] {
            for len in 1..=4 {
                assert_eq!(
                    admit(&[prefix, &vec![0x81; len]].concat()),
                    Err(Denial::Truncated)
                );
            }
            for invalid in [
                &[0x80, 0][..],
                &[0x90, 0x80, 0x80, 0x80, 0],
                &[0x81, 0x80, 0x80, 0x80, 0x80, 0],
            ] {
                assert_eq!(
                    admit(&[prefix, invalid].concat()),
                    Err(Denial::InvalidInteger)
                );
            }
        }
    }

    #[test]
    fn table_byte_cap_and_utf8_offset_boundaries() -> Result<(), TryReserveError> {
        let mut bytes = vec![3, 1, 106, 0x84, 0x80, 0];
        bytes.try_reserve_exact(wbxml::MAX_STRING_TABLE_BYTES + 6)?;
        bytes.extend(std::iter::repeat_n(b'a', wbxml::MAX_STRING_TABLE_BYTES - 1));
        bytes.extend([0, 0x45, STR_T, 0x83, 0xff, 0x7e, END]);
        assert_eq!(admit(&bytes), Ok(()));
        assert_eq!(
            admit(&[3, 1, 106, 0x84, 0x80, 1]),
            Err(Denial::TableTooLarge)
        );
        assert_eq!(admit(&[3, 1, 106, 2, 0]), Err(Denial::Truncated));
        for offset in [1, 3] {
            let bad = [3, 1, 106, 3, 0xc3, 0xa9, 0, 0x45, STR_T, offset, END];
            assert_eq!(admit(&bad), Err(Denial::InvalidOffset));
        }
        for bad in [
            &[3, 1, 106, 1, b'x', 5][..],
            &[3, 1, 106, 2, 0xff, 0, 5],
            &[3, 1, 106, 0, 0x45, STR_I, 0xff, 0, END],
        ] {
            assert_eq!(admit(bad), Err(Denial::InvalidString));
        }
        Ok(())
    }

    #[test]
    fn aggregate_opaque_and_whole_body_caps() -> Result<(), TryReserveError> {
        let mut bytes = vec![3, 1, 106, 0, 0x45, OPAQUE, 0x84, 0x80, 0x80, 0];
        bytes.try_reserve_exact(wbxml::MAX_BODY_BYTES + 1 - bytes.len())?;
        bytes.resize(bytes.len() + MAX_OPAQUE_BYTES, 0xff);
        bytes.push(END);
        assert_eq!(admit(&bytes), Ok(()));
        bytes.pop();
        let after_payload = bytes.len();
        bytes.extend([0x46, OPAQUE, 1, 0, END, END]);
        assert_eq!(admit(&bytes), Err(Denial::OpaqueTooLarge));
        bytes.truncate(after_payload);
        bytes.push(STR_I);
        bytes.resize(wbxml::MAX_BODY_BYTES - 2, b'x');
        bytes.extend([0, END]);
        assert_eq!(admit(&bytes), Ok(()));
        bytes.push(0);
        assert_eq!(admit(&bytes), Err(Denial::BodyTooLarge));
        Ok(())
    }

    #[test]
    fn opaque_length_checked_before_skip_and_denials_are_payload_free() {
        let huge = [3, 1, 106, 0, 0x45, OPAQUE, 0x8f, 0xff, 0xff, 0xff, 0x7f];
        assert_eq!(admit(&huge), Err(Denial::OpaqueTooLarge));
        let bad = b"\x03\x01\x6a\x06table\0\x45\x03inline\0\xc3\x10private";
        assert_eq!(format!("{:?}", admit(bad)), "Err(Truncated)");
    }

    #[test]
    fn every_admitted_single_byte_mutation_decodes() {
        let mut bytes = MIXED.to_vec();
        for (index, &original) in MIXED.iter().enumerate() {
            for byte in 0..=u8::MAX {
                bytes[index] = byte;
                if admit(&bytes).is_ok() {
                    assert!(
                        wbxml::decode(&bytes).is_ok(),
                        "decoder disagreed at {index}"
                    );
                }
            }
            bytes[index] = original;
        }
    }
}
