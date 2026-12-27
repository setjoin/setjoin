//! Preflight for one immutable Office compound file, including an embedded
//! vbaProject.bin. The trusted scanner validates the CFB header, DIFAT, directory
//! tree and VBA project, and supplies every slot and complete module. It must
//! enforce the same limits during extraction and reject partial scans.
//! A pass clears only this check. Retain macro and OLE findings for document
//! policy even when no literal indicator matched.
#![forbid(unsafe_code)]

pub const MAX_DIRECTORY_ENTRIES: usize = 4_096;
pub const MAX_STREAMS: usize = 1_024;
pub const MAX_CHAIN_SECTORS: usize = 65_536;
pub const MAX_VBA_BYTES: usize = 8 * 1024 * 1024;
pub const MAX_FAT_ENTRIES: usize = 131_072;
pub const MAX_MINIFAT_ENTRIES: usize = 65_536;

const FREE: u32 = 0xffff_ffff;
const END: u32 = 0xffff_fffe;
const FAT_SECTOR: u32 = 0xffff_fffd;
const DIFAT_SECTOR: u32 = 0xffff_fffc;
const MINI_SECTOR_BYTES: u64 = 64;
const MINI_CUTOFF: u64 = 4096;

/// Effective server limits, positive and inclusive. Count unused directory
/// slots too. The VBA budget is shared by all modules in this file.
#[derive(Clone, Copy)]
pub struct Policy {
    pub max_directory_entries: usize,
    pub max_streams: usize,
    pub max_chain_sectors: usize,
    pub max_vba_bytes: usize,
}

/// Unmodified CFB sector identifier and on-disk stream size. Empty chains
/// start at ENDOFCHAIN. Storage is determined by the CFB size cutoff.
#[derive(Clone, Copy)]
pub struct Chain {
    pub start: u32,
    pub bytes: u64,
}

pub struct CompoundFile<'a> {
    pub sector_bytes: usize,
    /// One raw link per physical sector, excluding padding beyond EOF.
    pub fat: &'a [u32],
    /// Complete MiniFAT, including FREESECT padding to the sector boundary.
    pub mini_fat: &'a [u32],
    pub mini_fat_start: u32,
    pub directory_start: u32,
    pub directory: &'a [Entry<'a>],
}

/// Supply names decoded strictly from UTF-16, excluding the final terminator.
#[derive(Clone, Copy)]
pub enum Entry<'a> {
    Root {
        mini_stream: Chain,
    },
    Storage {
        name: &'a str,
    },
    Stream {
        name: &'a str,
        chain: Chain,
        content: Content<'a>,
    },
    Unused,
}

#[derive(Clone, Copy)]
pub enum Content<'a> {
    /// Positively identified by the scanner, independent of stream name.
    NonVba,
    /// Complete decompressed module in an ASCII-compatible code page and
    /// the decoder's independent output count, before filtering or trimming.
    Vba {
        source: &'a [u8],
        uncompressed_bytes: usize,
    },
    /// Includes ambiguous, encrypted, incomplete and unsupported streams.
    Unscannable,
}

/// Fixed diagnostics only. Never attach input, names or decoder errors.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Denial {
    InvalidPolicy,
    DirectoryLimit,
    StreamLimit,
    ChainLimit,
    VbaLimit,
    InvalidDirectory,
    InvalidName,
    InvalidAllocation,
    SectorLoop,
    SectorOverlap,
    Unscannable,
    AutoExec,
    ShellOrScript,
    AtCapacity,
}

/// Check budgets before allocating ownership maps or reading module text.
pub fn inspect(policy: Policy, file: &CompoundFile<'_>) -> Result<(), Denial> {
    if !(1..=MAX_DIRECTORY_ENTRIES).contains(&policy.max_directory_entries)
        || !(1..=MAX_STREAMS).contains(&policy.max_streams)
        || policy.max_streams > policy.max_directory_entries
        || !(1..=MAX_CHAIN_SECTORS).contains(&policy.max_chain_sectors)
        || !(1..=MAX_VBA_BYTES).contains(&policy.max_vba_bytes)
    {
        return Err(Denial::InvalidPolicy);
    }
    if file.directory.len() > policy.max_directory_entries {
        return Err(Denial::DirectoryLimit);
    }
    if !matches!(file.sector_bytes, 512 | 4096)
        || file.fat.is_empty()
        || file.fat.len() > MAX_FAT_ENTRIES
        || file.mini_fat.len() > MAX_MINIFAT_ENTRIES
    {
        return Err(Denial::InvalidAllocation);
    }
    let [Entry::Root { mini_stream }, entries @ ..] = file.directory else {
        return Err(Denial::InvalidDirectory);
    };
    check_entries(policy, entries)?;

    let directory_sectors = whole_sectors(file.directory.len(), 128, file.sector_bytes)?;
    let mini_fat_sectors = whole_sectors(file.mini_fat.len(), 4, file.sector_bytes)?;
    // Each FAT sector holds one 32-bit link per covered physical sector,
    // including links for the FAT sectors themselves.
    let fat_sectors = file.fat.iter().filter(|&&link| link == FAT_SECTOR).count();
    if fat_sectors < file.fat.len().div_ceil(file.sector_bytes / 4) {
        return Err(Denial::InvalidAllocation);
    }
    let sector_bytes = u64::try_from(file.sector_bytes).map_err(|_| Denial::InvalidAllocation)?;
    let mini_count = usize::try_from(mini_stream.bytes / MINI_SECTOR_BYTES)
        .map_err(|_| Denial::InvalidAllocation)?;
    if !mini_stream.bytes.is_multiple_of(MINI_SECTOR_BYTES)
        || mini_count > file.mini_fat.len()
        || file.mini_fat.iter().skip(mini_count).any(|&id| id != FREE)
    {
        return Err(Denial::InvalidAllocation);
    }

    // Metadata and ordinary streams compete for the same physical sectors.
    // Mini-sector numbers are offsets within the root mini stream, so their
    // ownership map is independent and stops before MiniFAT padding.
    let mut fat = Table::new(file.fat, policy.max_chain_sectors)?;
    fat.claim(file.directory_start, directory_sectors)?;
    fat.claim(file.mini_fat_start, mini_fat_sectors)?;
    fat.claim_stream(*mini_stream, sector_bytes)?;
    let links = file
        .mini_fat
        .get(..mini_count)
        .ok_or(Denial::InvalidAllocation)?;
    let mut mini = Table::new(links, policy.max_chain_sectors)?;
    for entry in entries {
        if let Entry::Stream { chain, .. } = entry {
            if chain.bytes < MINI_CUTOFF {
                mini.claim_stream(*chain, MINI_SECTOR_BYTES)?;
            } else {
                fat.claim_stream(*chain, sector_bytes)?;
            }
        }
    }
    fat.finish(true)?;
    mini.finish(false)?;

    for entry in entries {
        if let Entry::Stream {
            content: Content::Vba { source, .. },
            ..
        } = entry
        {
            if source.contains(&0) {
                return Err(Denial::Unscannable);
            }
            check_indicators(source)?;
        }
    }
    Ok(())
}

fn check_entries(policy: Policy, entries: &[Entry<'_>]) -> Result<(), Denial> {
    let mut streams = policy.max_streams;
    let mut remaining = policy.max_vba_bytes;
    for entry in entries {
        match entry {
            Entry::Root { .. } => return Err(Denial::InvalidDirectory),
            Entry::Unused => continue,
            Entry::Storage { name } => check_name(name)?,
            Entry::Stream {
                name,
                chain,
                content,
            } => {
                streams = streams.checked_sub(1).ok_or(Denial::StreamLimit)?;
                check_name(name)?;
                match content {
                    Content::Unscannable => return Err(Denial::Unscannable),
                    Content::NonVba => {}
                    Content::Vba {
                        source,
                        uncompressed_bytes,
                    } => {
                        remaining = remaining
                            .checked_sub(source.len())
                            .ok_or(Denial::VbaLimit)?;
                        if chain.bytes == 0
                            || source.is_empty()
                            || source.len() != *uncompressed_bytes
                        {
                            return Err(Denial::Unscannable);
                        }
                    }
                }
            }
        }
    }
    Ok(())
}

fn whole_sectors(count: usize, width: usize, sector_bytes: usize) -> Result<usize, Denial> {
    let bytes = count.checked_mul(width).ok_or(Denial::InvalidAllocation)?;
    if !bytes.is_multiple_of(sector_bytes) {
        return Err(Denial::InvalidAllocation);
    }
    Ok(bytes / sector_bytes)
}

struct Table<'a> {
    links: &'a [u32],
    owners: Vec<usize>,
    chain_id: usize,
    limit: usize,
}

impl<'a> Table<'a> {
    fn new(links: &'a [u32], limit: usize) -> Result<Self, Denial> {
        let mut owners = Vec::new();
        owners
            .try_reserve_exact(links.len())
            .map_err(|_| Denial::AtCapacity)?;
        owners.resize(links.len(), 0);
        Ok(Self {
            links,
            owners,
            chain_id: 0,
            limit,
        })
    }

    fn claim_stream(&mut self, chain: Chain, sector_bytes: u64) -> Result<(), Denial> {
        let count =
            usize::try_from(chain.bytes.div_ceil(sector_bytes)).map_err(|_| Denial::ChainLimit)?;
        self.claim(chain.start, count)
    }

    fn claim(&mut self, mut id: u32, mut needed: usize) -> Result<(), Denial> {
        if needed > self.limit {
            return Err(Denial::ChainLimit);
        }
        self.chain_id = self.chain_id.checked_add(1).ok_or(Denial::AtCapacity)?;
        while id != END {
            let index = usize::try_from(id).map_err(|_| Denial::InvalidAllocation)?;
            let owner = self
                .owners
                .get_mut(index)
                .ok_or(Denial::InvalidAllocation)?;
            // Check the final link too, even at the exact declared size.
            if *owner == self.chain_id {
                return Err(Denial::SectorLoop);
            }
            if *owner != 0 {
                return Err(Denial::SectorOverlap);
            }
            needed = needed.checked_sub(1).ok_or(Denial::InvalidAllocation)?;
            *owner = self.chain_id;
            id = *self.links.get(index).ok_or(Denial::InvalidAllocation)?;
            if matches!(id, FREE | FAT_SECTOR | DIFAT_SECTOR) {
                return Err(Denial::InvalidAllocation);
            }
        }
        if needed != 0 {
            return Err(Denial::InvalidAllocation);
        }
        Ok(())
    }

    // An orphan allocation could hide a stream omitted from the inventory.
    fn finish(&self, physical: bool) -> Result<(), Denial> {
        for (&link, &owner) in self.links.iter().zip(&self.owners) {
            if owner == 0
                && link != FREE
                && !(physical && matches!(link, FAT_SECTOR | DIFAT_SECTOR))
            {
                return Err(Denial::InvalidAllocation);
            }
        }
        Ok(())
    }
}

fn check_name(name: &str) -> Result<(), Denial> {
    // The 64-byte CFB name field includes a terminating UTF-16 NUL.
    if name.len() > 31 * 3
        || name.encode_utf16().count() > 31
        || name.trim().is_empty()
        || name.chars().any(|c| {
            c.is_control()
                || (c.is_whitespace() && c != ' ')
                || matches!(c,
                    '/' | '\\' | ':' | '!' | '\u{ad}' | '\u{34f}' | '\u{600}'..='\u{605}'
                    | '\u{61c}' | '\u{6dd}' | '\u{70f}' | '\u{890}'..='\u{891}' | '\u{8e2}'
                    | '\u{115f}'..='\u{1160}' | '\u{17b4}'..='\u{17b5}' | '\u{180b}'..='\u{180f}'
                    | '\u{200b}'..='\u{200f}' | '\u{2028}'..='\u{202e}' | '\u{2060}'..='\u{206f}'
                    | '\u{2800}' | '\u{3164}' | '\u{fe00}'..='\u{fe0f}' | '\u{feff}' | '\u{ffa0}'
                    | '\u{fff0}'..='\u{fffb}' | '\u{110bd}' | '\u{110cd}' | '\u{13430}'..='\u{1343f}'
                    | '\u{1bca0}'..='\u{1bca3}' | '\u{1d173}'..='\u{1d17a}' | '\u{e0000}'..='\u{e0fff}'
                )
        })
    {
        return Err(Denial::InvalidName);
    }
    check_indicators(name.as_bytes())
}

// Deliberately conservative substring matches, including strings and comments.
fn check_indicators(bytes: &[u8]) -> Result<(), Denial> {
    let contains = |needle: &[u8]| {
        bytes
            .windows(needle.len())
            .any(|w| w.eq_ignore_ascii_case(needle))
    };
    for trigger in [
        b"AutoOpen".as_slice(),
        b"Document_Open",
        b"Workbook_Open",
        b"Auto_Open",
        b"AutoExec",
    ] {
        if contains(trigger) {
            return Err(Denial::AutoExec);
        }
    }
    if contains(b"Shell") || contains(b"WScript") {
        return Err(Denial::ShellOrScript);
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    const LIMITS: Policy = Policy {
        max_directory_entries: 4,
        max_streams: 3,
        max_chain_sectors: 8,
        max_vba_bytes: 8,
    };
    const EMPTY: Chain = Chain {
        start: END,
        bytes: 0,
    };
    const FAT: [u32; 12] = [FAT_SECTOR, END, END, END, 5, 6, 7, 8, 9, 10, 11, END];
    const MINI: [u32; 128] = {
        let mut links = [FREE; 128];
        links[0] = 1;
        links[1] = END;
        links[2] = END;
        links
    };

    const fn module(source: &[u8]) -> Content<'_> {
        Content::Vba {
            source,
            uncompressed_bytes: source.len(),
        }
    }

    const DIRECTORY: [Entry<'static>; 4] = [
        Entry::Root {
            mini_stream: Chain {
                start: 3,
                bytes: 192,
            },
        },
        Entry::Stream {
            name: "Data",
            chain: Chain {
                start: 4,
                bytes: 4096,
            },
            content: Content::NonVba,
        },
        Entry::Stream {
            name: "Reports",
            chain: Chain {
                start: 0,
                bytes: 65,
            },
            content: module(b"Safe"),
        },
        Entry::Stream {
            name: "Module",
            chain: Chain {
                start: 2,
                bytes: 64,
            },
            content: module(b"Text"),
        },
    ];
    const FILE: CompoundFile<'static> = CompoundFile {
        sector_bytes: 512,
        fat: &FAT,
        mini_fat: &MINI,
        mini_fat_start: 2,
        directory_start: 1,
        directory: &DIRECTORY,
    };

    fn check_last(name: &str, content: Content<'_>) -> Result<(), Denial> {
        let mut directory = DIRECTORY;
        directory[3] = Entry::Stream {
            name,
            chain: Chain {
                start: 2,
                bytes: 64,
            },
            content,
        };
        inspect(
            Policy {
                max_vba_bytes: 1024,
                ..LIMITS
            },
            &CompoundFile {
                directory: &directory,
                ..FILE
            },
        )
    }

    #[test]
    fn invalid_policy_precedes_malformed_input_and_is_never_clamped() {
        for policy in [
            Policy {
                max_directory_entries: 0,
                ..LIMITS
            },
            Policy {
                max_directory_entries: MAX_DIRECTORY_ENTRIES + 1,
                ..LIMITS
            },
            Policy {
                max_streams: 0,
                ..LIMITS
            },
            Policy {
                max_streams: 5,
                ..LIMITS
            },
            Policy {
                max_streams: MAX_STREAMS + 1,
                max_directory_entries: MAX_DIRECTORY_ENTRIES,
                ..LIMITS
            },
            Policy {
                max_chain_sectors: 0,
                ..LIMITS
            },
            Policy {
                max_chain_sectors: MAX_CHAIN_SECTORS + 1,
                ..LIMITS
            },
            Policy {
                max_vba_bytes: 0,
                ..LIMITS
            },
            Policy {
                max_vba_bytes: MAX_VBA_BYTES + 1,
                ..LIMITS
            },
        ] {
            assert_eq!(
                inspect(
                    policy,
                    &CompoundFile {
                        directory: &[],
                        ..FILE
                    }
                ),
                Err(Denial::InvalidPolicy)
            );
        }
    }

    #[test]
    fn inclusive_limits_count_all_streams_and_share_the_decoded_budget() {
        assert_eq!(inspect(LIMITS, &FILE), Ok(()));
        for (policy, expected) in [
            (
                Policy {
                    max_directory_entries: 3,
                    ..LIMITS
                },
                Denial::DirectoryLimit,
            ),
            (
                Policy {
                    max_streams: 2,
                    ..LIMITS
                },
                Denial::StreamLimit,
            ),
            (
                Policy {
                    max_chain_sectors: 7,
                    ..LIMITS
                },
                Denial::ChainLimit,
            ),
            (
                Policy {
                    max_vba_bytes: 7,
                    ..LIMITS
                },
                Denial::VbaLimit,
            ),
        ] {
            assert_eq!(inspect(policy, &FILE), Err(expected));
        }
        assert_eq!(
            check_last("Large", module(&[b'x'; 1025])),
            Err(Denial::VbaLimit)
        );
        assert_eq!(inspect(LIMITS, &FILE), Ok(()));
    }

    #[test]
    fn version_four_empty_stream_and_unused_slots_have_distinct_costs() {
        let mut directory = [Entry::Unused; 32];
        directory[0] = Entry::Root { mini_stream: EMPTY };
        directory[1] = Entry::Storage { name: "Items" };
        directory[2] = Entry::Stream {
            name: "Blank",
            chain: EMPTY,
            content: Content::NonVba,
        };
        let file = CompoundFile {
            sector_bytes: 4096,
            directory: &directory,
            directory_start: 1,
            mini_fat: &[],
            mini_fat_start: END,
            fat: &[FAT_SECTOR, END],
        };
        let policy = Policy {
            max_directory_entries: 32,
            max_streams: 1,
            max_chain_sectors: 1,
            ..LIMITS
        };
        assert_eq!(inspect(policy, &file), Ok(()));
        assert_eq!(
            inspect(
                Policy {
                    max_directory_entries: 31,
                    ..policy
                },
                &file
            ),
            Err(Denial::DirectoryLimit)
        );
    }

    #[test]
    fn mini_chains_have_their_own_length_and_backing_bounds() {
        let mut directory = DIRECTORY;
        directory[1] = Entry::Unused;
        let file = CompoundFile {
            fat: &[FAT_SECTOR, END, END, END],
            directory: &directory,
            ..FILE
        };
        assert_eq!(inspect(LIMITS, &file), Ok(()));
        let short = Policy {
            max_chain_sectors: 1,
            ..LIMITS
        };
        assert_eq!(inspect(short, &file), Err(Denial::ChainLimit));

        // The root mini stream only backs sectors 0 and 1. Sector 2 still
        // has a valid-looking link in the padded MiniFAT.
        directory[0] = Entry::Root {
            mini_stream: Chain {
                start: 3,
                bytes: 128,
            },
        };
        let truncated = CompoundFile {
            fat: &[FAT_SECTOR, END, END, END],
            directory: &directory,
            ..FILE
        };
        assert_eq!(inspect(LIMITS, &truncated), Err(Denial::InvalidAllocation));
    }

    #[test]
    fn loops_include_self_links_and_back_edges_at_the_exact_limit() {
        for (index, next) in [(4, 4), (11, 6), (1, 1), (2, 2), (3, 3)] {
            let mut fat = FAT;
            fat[index] = next;
            assert_eq!(
                inspect(LIMITS, &CompoundFile { fat: &fat, ..FILE }),
                Err(Denial::SectorLoop)
            );
        }
        for (index, next) in [(0, 0), (1, 0), (2, 2)] {
            let mut mini = MINI;
            mini[index] = next;
            assert_eq!(
                inspect(
                    LIMITS,
                    &CompoundFile {
                        mini_fat: &mini,
                        ..FILE
                    }
                ),
                Err(Denial::SectorLoop)
            );
        }
    }

    #[test]
    fn shared_tails_and_metadata_aliases_block_in_both_tables() {
        let mut fat = FAT.to_vec();
        fat.push(5);
        for start in [1, 2, 3, 4, 12] {
            let mut directory = DIRECTORY;
            directory[3] = Entry::Stream {
                name: "Copy",
                chain: Chain { start, bytes: 4096 },
                content: Content::NonVba,
            };
            assert_eq!(
                inspect(
                    LIMITS,
                    &CompoundFile {
                        fat: &fat,
                        directory: &directory,
                        ..FILE
                    }
                ),
                Err(Denial::SectorOverlap)
            );
        }
        let mut mini = MINI;
        mini[2] = 1;
        assert_eq!(
            inspect(
                LIMITS,
                &CompoundFile {
                    mini_fat: &mini,
                    ..FILE
                }
            ),
            Err(Denial::SectorOverlap)
        );
    }

    #[test]
    fn truncated_extended_reserved_out_of_range_and_orphan_links_block() {
        for link in [FREE, FAT_SECTOR, DIFAT_SECTOR, END, 12, 0xffff_fffa] {
            let mut fat = FAT;
            fat[4] = link;
            assert_eq!(
                inspect(LIMITS, &CompoundFile { fat: &fat, ..FILE }),
                Err(Denial::InvalidAllocation)
            );
        }
        for (index, link) in [(0, END), (0, 3), (0, FREE), (1, 2), (3, END)] {
            let mut mini = MINI;
            mini[index] = link;
            assert_eq!(
                inspect(
                    LIMITS,
                    &CompoundFile {
                        mini_fat: &mini,
                        ..FILE
                    }
                ),
                Err(Denial::InvalidAllocation)
            );
        }
        let mut fat = FAT.to_vec();
        fat.push(END);
        assert_eq!(
            inspect(LIMITS, &CompoundFile { fat: &fat, ..FILE }),
            Err(Denial::InvalidAllocation)
        );
    }

    #[test]
    fn malformed_geometry_and_huge_lengths_fail_closed() {
        let mut missing_fat = FAT;
        missing_fat[0] = FREE;
        let mut directory = DIRECTORY;
        directory[1] = Entry::Stream {
            name: "Huge",
            chain: Chain {
                start: 4,
                bytes: u64::MAX,
            },
            content: Content::NonVba,
        };
        assert_eq!(
            inspect(
                LIMITS,
                &CompoundFile {
                    directory: &directory,
                    ..FILE
                }
            ),
            Err(Denial::ChainLimit)
        );
        directory[1] = DIRECTORY[0];
        assert_eq!(
            inspect(
                LIMITS,
                &CompoundFile {
                    directory: &directory,
                    ..FILE
                }
            ),
            Err(Denial::InvalidDirectory)
        );
        for file in [
            CompoundFile {
                fat: &missing_fat,
                ..FILE
            },
            CompoundFile {
                sector_bytes: 0,
                ..FILE
            },
            CompoundFile {
                directory: &DIRECTORY[..3],
                ..FILE
            },
            CompoundFile {
                mini_fat: &MINI[..127],
                ..FILE
            },
            CompoundFile {
                fat: &vec![FREE; MAX_FAT_ENTRIES + 1],
                ..FILE
            },
            CompoundFile {
                mini_fat: &vec![FREE; MAX_MINIFAT_ENTRIES + 1],
                ..FILE
            },
        ] {
            assert_eq!(inspect(LIMITS, &file), Err(Denial::InvalidAllocation));
        }
    }

    #[test]
    fn cannot_pass_partial_unknown_or_nul_interleaved_source() {
        for content in [
            Content::Unscannable,
            module(b""),
            module(b"A\0u\0t\0o\0"),
            Content::Vba {
                source: b"part",
                uncompressed_bytes: 7,
            },
            Content::Vba {
                source: b"full",
                uncompressed_bytes: 1,
            },
        ] {
            assert_eq!(check_last("Module", content), Err(Denial::Unscannable));
        }
    }

    #[test]
    fn indicators_ignore_case_and_never_echo_source_or_names() {
        for trigger in [
            "aUtOoPeN",
            "DOCUMENT_open",
            "Workbook_Open",
            "auto_OPEN",
            "AutoExec",
        ] {
            let source = format!("Private Sub {trigger}()\r\nEnd Sub");
            assert_eq!(
                check_last("Notes", module(source.as_bytes())),
                Err(Denial::AutoExec)
            );
            assert_eq!(check_last(trigger, Content::NonVba), Err(Denial::AutoExec));
        }
        for indicator in ["sHeLl", "PowerShell", "WScRiPt.Shell", "wscript.exe"] {
            let source = format!("confidential-source {indicator}");
            let result = check_last("private-stream", module(source.as_bytes()));
            assert_eq!(format!("{result:?}"), "Err(ShellOrScript)");
        }
    }

    #[test]
    fn names_are_bounded_in_utf16_and_reject_controls_and_invisibles() {
        assert_eq!(check_last(&"文".repeat(31), Content::NonVba), Ok(()));
        for name in ["", "   ", "a/b", &"文".repeat(32), &"🙂".repeat(16)] {
            assert_eq!(check_last(name, Content::NonVba), Err(Denial::InvalidName));
        }
        for c in [
            '\0',
            '\t',
            '\u{c}',
            '\u{1f}',
            '\u{7f}',
            '\u{80}',
            '\u{9f}',
            '\u{ad}',
            '\u{34f}',
            '\u{61c}',
            '\u{115f}',
            '\u{1160}',
            '\u{200b}',
            '\u{200e}',
            '\u{202e}',
            '\u{2066}',
            '\u{3164}',
            '\u{fe00}',
            '\u{fe0f}',
            '\u{feff}',
            '\u{ffa0}',
            '\u{e0100}',
            '\u{e0fff}',
        ] {
            let result = check_last(&format!("private{c}stream"), Content::NonVba);
            assert_eq!(format!("{result:?}"), "Err(InvalidName)");
        }
    }
}
