//! Identify OLE compound files from bounded directory records, not an
//! extension or an arbitrary UTF-16 substring in a document stream.

use std::collections::BTreeSet;

use super::{package::markers, Format, Inspection, Risk};

const OLE: &[u8] = b"\xd0\xcf\x11\xe0\xa1\xb1\x1a\xe1";
const END: u32 = 0xffff_fffe;

pub(super) fn scan(bytes: &[u8], report: &mut Inspection) -> Result<(), Risk> {
    if bytes.starts_with(OLE) {
        directory(bytes, report)?;
        if report.risks.iter().any(|risk| {
            matches!(
                risk,
                Risk::EncryptedPackage | Risk::EncryptionInfo | Risk::RightsManagement
            )
        }) {
            report.format = Format::Encrypted;
        }
    } else if matches!(bytes, [9, 0 | 2 | 4 | 8, ..]) {
        biff(bytes, report)?;
    }
    Ok(())
}

fn word(bytes: &[u8], at: usize) -> Result<u32, Risk> {
    let field = bytes.get(at..at + 4).ok_or(Risk::Malformed)?;
    Ok(u32::from_le_bytes([field[0], field[1], field[2], field[3]]))
}

fn directory(bytes: &[u8], report: &mut Inspection) -> Result<(), Risk> {
    let size = match bytes.get(28..32) {
        Some([0xfe, 0xff, 9, 0]) => 512,
        Some([0xfe, 0xff, 12, 0]) => 4096,
        _ => return Err(Risk::Malformed),
    };
    let sector = |id: u32| {
        let index = (id as usize).checked_add(1).ok_or(Risk::Malformed)?;
        let end = index
            .checked_add(1)
            .and_then(|n| n.checked_mul(size))
            .ok_or(Risk::Malformed)?;
        bytes.get(end - size..end).ok_or(Risk::Malformed)
    };
    let mut id = word(bytes, 48)?;
    let mut visited = BTreeSet::new();
    // Read only directory sectors using FAT pointers in the header DIFAT.
    // Extended DIFAT chains and mini-streams are outside this profile.
    while id != END {
        if visited.len() >= 128 {
            return Err(Risk::LimitExceeded);
        }
        if !visited.insert(id) {
            return Err(Risk::Malformed);
        }
        for entry in sector(id)?.as_chunks::<128>().0 {
            if !matches!(entry[66], 1 | 2) {
                continue;
            }
            let len = usize::from(u16::from_le_bytes([entry[64], entry[65]]));
            if !(2..=64).contains(&len) || !len.is_multiple_of(2) || entry[len - 2..len] != [0, 0] {
                return Err(Risk::Malformed);
            }
            let units: Vec<_> = entry[..len - 2]
                .as_chunks::<2>()
                .0
                .iter()
                .map(|c| u16::from_le_bytes([c[0], c[1]]))
                .collect();
            let name = String::from_utf16(&units)
                .map_err(|_| Risk::Malformed)?
                .to_ascii_lowercase();
            markers(&name, report);
            match name.as_str() {
                "book" | "workbook" if entry[66] == 2 => {
                    report.format = Format::Xls;
                    report.risks.insert(Risk::LegacyBinary);
                }
                "vba" | "_vba_project" | "_vba_project_cur" | "macros" => {
                    report.risks.insert(Risk::Vba);
                }
                _ => {}
            }
        }
        let per_sector = size / 4;
        let fat = id as usize / per_sector;
        if fat >= 109 {
            return Err(Risk::LimitExceeded);
        }
        let table = sector(word(bytes, 76 + 4 * fat)?)?;
        id = word(table, 4 * (id as usize % per_sector))?;
    }
    Ok(())
}

fn biff(mut bytes: &[u8], report: &mut Inspection) -> Result<(), Risk> {
    let mut first = true;
    for _ in 0..65_536 {
        let [lo, hi, a, b, rest @ ..] = bytes else {
            return Err(Risk::Malformed);
        };
        let size = usize::from(u16::from_le_bytes([*a, *b]));
        let (record, tail) = rest.split_at_checked(size).ok_or(Risk::Malformed)?;
        if first {
            if !matches!(record, [_, _, 5 | 0x10 | 0x40, 0, ..]) {
                return Err(Risk::Malformed);
            }
            report.format = Format::Xls;
            report.risks.insert(Risk::LegacyBinary);
            if record[2] == 0x40 {
                report.risks.insert(Risk::Xlm);
            }
            first = false;
        }
        match u16::from_le_bytes([*lo, *hi]) {
            0x000a => return Ok(()),
            0x002f => {
                report.risks.insert(Risk::EncryptionInfo);
                return Ok(());
            }
            0x00d3 => {
                report.risks.insert(Risk::Vba);
            }
            0x0085 => {
                // BoundSheet8 visibility and sheet type are independent.
                if matches!(record.get(4), Some(1 | 2)) {
                    report.risks.insert(Risk::UnsupportedProtection);
                }
                match record.get(5) {
                    Some(1) => {
                        report.risks.insert(Risk::Xlm);
                    }
                    Some(6) => {
                        report.risks.insert(Risk::Vba);
                    }
                    _ => {}
                }
            }
            0x0012 | 0x0086 => {
                report.risks.insert(Risk::UnsupportedProtection);
            }
            _ => {}
        }
        bytes = tail;
    }
    Err(Risk::LimitExceeded)
}
