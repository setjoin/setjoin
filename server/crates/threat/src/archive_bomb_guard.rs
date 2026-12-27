//! Metadata preflight for one immutable archive attachment. Supply the effective
//! server policy and a complete, bounded server inspection of that attachment.
//! The scanner must enforce limits during decoding, verify sizes and disjoint
//! spans, and report ambiguous, incomplete or unsupported content as uninspected.
//! A pass clears only this check. It cannot authorize extraction or delivery.
#![forbid(unsafe_code)]

// Match the transport sandbox ceilings. The outer archive is level one.
pub const MAX_ARCHIVE_DEPTH: u8 = 3;
pub const MAX_ENTRIES: usize = 256;
pub const MAX_COMPRESSED_BYTES: u64 = 20 << 20;
pub const MAX_EXPANDED_BYTES: u64 = 32 << 20;
pub const MAX_COMPRESSION_RATIO: u64 = 100;
pub const MAX_NAME_BYTES: usize = 1024;
const MAX_COMPONENT_BYTES: usize = 255;

/// All numeric limits are positive and inclusive. Each member, including
/// a nested container, counts once against the shared entry and byte budgets.
#[derive(Clone, Copy)]
pub struct Policy {
    pub max_depth: u8,
    pub max_entries: usize,
    /// Caps both the attachment itself and the sum of compressed member sizes.
    pub max_compressed_bytes: u64,
    pub max_expanded_bytes: u64,
    /// Maximum expanded bytes per compressed byte, including descendants.
    pub max_compression_ratio: u64,
    /// Only for content the scanner successfully decrypted and inspected.
    pub allow_protected: bool,
}

impl Default for Policy {
    fn default() -> Self {
        Self {
            max_depth: MAX_ARCHIVE_DEPTH,
            max_entries: MAX_ENTRIES,
            max_compressed_bytes: MAX_COMPRESSED_BYTES,
            max_expanded_bytes: MAX_EXPANDED_BYTES,
            max_compression_ratio: MAX_COMPRESSION_RATIO,
            allow_protected: false,
        }
    }
}

impl Policy {
    fn validate(self) -> Result<(), Denial> {
        if !(1..=MAX_ARCHIVE_DEPTH).contains(&self.max_depth)
            || !(1..=MAX_ENTRIES).contains(&self.max_entries)
            || !(1..=MAX_COMPRESSED_BYTES).contains(&self.max_compressed_bytes)
            || !(1..=MAX_EXPANDED_BYTES).contains(&self.max_expanded_bytes)
            || !(1..=MAX_COMPRESSION_RATIO).contains(&self.max_compression_ratio)
        {
            return Err(Denial::InvalidPolicy);
        }
        Ok(())
    }

    fn check_protection(self, protection: Protection) -> Result<(), Denial> {
        match protection {
            Protection::Plain => Ok(()),
            Protection::Uninspected => Err(Denial::InvalidInventory),
            Protection::Encrypted | Protection::PasswordProtected => {
                if self.allow_protected {
                    Ok(())
                } else {
                    Err(Denial::Protected)
                }
            }
        }
    }
}

#[derive(Clone, Copy)]
pub enum Protection {
    Plain,
    Encrypted,
    PasswordProtected,
    /// Unknown status, missing password or failed inspection.
    Uninspected,
}

#[derive(Clone, Copy)]
pub struct Archive<'a> {
    /// Container protection, independent of individual member protection.
    pub protection: Protection,
    /// Verified direct member count before filtering, including directories.
    pub entry_count: usize,
    pub entries: &'a [Entry<'a>],
}

// Keep names borrowed and out of Debug, errors and the public result.
#[derive(Clone, Copy)]
pub struct Entry<'a> {
    /// Effective decoded path before cleanup or filesystem normalization.
    pub name: &'a str,
    pub kind: EntryKind<'a>,
    pub protection: Protection,
    pub compressed_bytes: u64,
    pub expanded_bytes: u64,
}

#[derive(Clone, Copy)]
pub enum EntryKind<'a> {
    File,
    Directory,
    Archive(Archive<'a>),
    Symlink,
    Hardlink,
    Device,
    /// Includes special files, unknown types and incomplete scans.
    Unsupported,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Denial {
    InvalidPolicy,
    InvalidInventory,
    DepthLimit,
    EntryLimit,
    CompressedLimit,
    ExpandedLimit,
    RatioLimit,
    Protected,
    UnsafeKind,
    UnsafePath,
    PathConflict,
    Capacity,
}

/// Use the measured length of the decoded attachment, including archive headers.
/// Each call has independent budgets and retains no state or identifiers.
pub fn inspect(policy: Policy, attachment_bytes: u64, archive: Archive<'_>) -> Result<(), Denial> {
    policy.validate()?;
    if attachment_bytes > policy.max_compressed_bytes {
        return Err(Denial::CompressedLimit);
    }
    Budget {
        policy,
        entries_left: policy.max_entries,
        compressed_left: policy.max_compressed_bytes,
        expanded_left: policy.max_expanded_bytes,
    }
    .walk(archive, attachment_bytes, 1)
}

struct Budget {
    policy: Policy,
    entries_left: usize,
    compressed_left: u64,
    expanded_left: u64,
}

impl Budget {
    fn walk(
        &mut self,
        archive: Archive<'_>,
        mut container_bytes: u64,
        depth: u8,
    ) -> Result<(), Denial> {
        if depth > self.policy.max_depth {
            return Err(Denial::DepthLimit);
        }
        self.policy.check_protection(archive.protection)?;
        if container_bytes == 0
            || archive.entry_count == 0
            || archive.entry_count != archive.entries.len()
        {
            return Err(Denial::InvalidInventory);
        }
        self.entries_left = self
            .entries_left
            .checked_sub(archive.entry_count)
            .ok_or(Denial::EntryLimit)?;
        // Paths share a namespace only within their immediate container.
        let mut paths: Vec<(&str, bool)> = Vec::new();
        paths
            .try_reserve(archive.entry_count)
            .map_err(|_| Denial::Capacity)?;
        for entry in archive.entries {
            self.policy.check_protection(entry.protection)?;
            let (path, directory) = checked_path(*entry)?;
            if paths.iter().any(|&(prior, is_dir)| {
                path.eq_ignore_ascii_case(prior)
                    || (!is_dir && below(path, prior))
                    || (!directory && below(prior, path))
            }) {
                return Err(Denial::PathConflict);
            }
            paths.push((path, directory));

            self.compressed_left = self
                .compressed_left
                .checked_sub(entry.compressed_bytes)
                .ok_or(Denial::CompressedLimit)?;
            // Direct members must fit within the actual enclosing archive.
            container_bytes = container_bytes
                .checked_sub(entry.compressed_bytes)
                .ok_or(Denial::InvalidInventory)?;
            let before = self.expanded_left;
            self.expanded_left = before
                .checked_sub(entry.expanded_bytes)
                .ok_or(Denial::ExpandedLimit)?;

            // Exact integer comparison, including 0 -> 0 for empty members.
            let allowance = entry
                .compressed_bytes
                .checked_mul(self.policy.max_compression_ratio)
                .ok_or(Denial::RatioLimit)?;
            if entry.expanded_bytes > allowance {
                return Err(Denial::RatioLimit);
            }
            if let EntryKind::Archive(nested) = entry.kind {
                let next = depth.checked_add(1).ok_or(Denial::DepthLimit)?;
                self.walk(nested, entry.expanded_bytes, next)?;
                // Charge the entire subtree to its compressed parent. Per-entry
                // checks alone would allow ratios to multiply across levels.
                let expanded = before
                    .checked_sub(self.expanded_left)
                    .ok_or(Denial::InvalidInventory)?;
                if expanded > allowance {
                    return Err(Denial::RatioLimit);
                }
            }
        }
        Ok(())
    }
}

fn below(path: &str, parent: &str) -> bool {
    path.as_bytes().get(parent.len()) == Some(&b'/')
        && path
            .get(..parent.len())
            .is_some_and(|prefix| prefix.eq_ignore_ascii_case(parent))
}

fn checked_path(entry: Entry<'_>) -> Result<(&str, bool), Denial> {
    let directory = match entry.kind {
        EntryKind::Directory => {
            if entry.compressed_bytes != 0 || entry.expanded_bytes != 0 {
                return Err(Denial::InvalidInventory);
            }
            true
        }
        EntryKind::File | EntryKind::Archive(_) => false,
        EntryKind::Symlink | EntryKind::Hardlink | EntryKind::Device | EntryKind::Unsupported => {
            return Err(Denial::UnsafeKind);
        }
    };
    let name = entry.name;
    if name.len() > MAX_NAME_BYTES || name.chars().any(forbidden) {
        return Err(Denial::UnsafePath);
    }
    let path = if directory {
        name.strip_suffix('/').unwrap_or(name)
    } else {
        name
    };
    // Empty components catch rooted paths, repeated separators and trailing
    // slashes. A final dot also rejects both "." and "..".
    for part in path.split('/') {
        if part.is_empty()
            || part.len() > MAX_COMPONENT_BYTES
            || part.trim() != part
            || part.ends_with('.')
            || device_name(part)
        {
            return Err(Denial::UnsafePath);
        }
    }
    Ok((path, directory))
}

fn device_name(part: &str) -> bool {
    let stem = part
        .split_once('.')
        .map_or(part, |(base, _)| base)
        .trim_end();
    if ["CON", "PRN", "AUX", "NUL", "CONIN$", "CONOUT$"]
        .iter()
        .any(|name| stem.eq_ignore_ascii_case(name))
    {
        return true;
    }
    let Some((prefix, suffix)) = stem.split_at_checked(3) else {
        return false;
    };
    (prefix.eq_ignore_ascii_case("COM") || prefix.eq_ignore_ascii_case("LPT"))
        && matches!(
            suffix,
            "0" | "1" | "2" | "3" | "4" | "5" | "6" | "7" | "8" | "9" | "¹" | "²" | "³"
        )
}

fn forbidden(c: char) -> bool {
    c.is_control()
        || (c.is_whitespace() && c != ' ')
        // Also exclude compatibility spellings of dots, separators and colons.
        || matches!(c, '\u{2024}'..='\u{2026}' | '\u{fe13}' | '\u{fe19}' | '\u{fe52}'
            | '\u{fe55}' | '\u{fe68}' | '\u{ff0e}' | '\u{ff0f}' | '\u{ff1a}' | '\u{ff3c}')
        || matches!(c,
            '\\' | ':' | '<' | '>' | '"' | '|' | '?' | '*'
            | '\u{ad}' | '\u{34f}' | '\u{600}'..='\u{605}' | '\u{61c}' | '\u{6dd}'
            | '\u{70f}' | '\u{890}'..='\u{891}' | '\u{8e2}' | '\u{115f}' | '\u{1160}'
            | '\u{17b4}'..='\u{17b5}' | '\u{180b}'..='\u{180f}' | '\u{200b}'..='\u{200f}'
            | '\u{2028}'..='\u{202e}' | '\u{2060}'..='\u{206f}' | '\u{2800}' | '\u{3164}'
            | '\u{fe00}'..='\u{fe0f}' | '\u{feff}' | '\u{ffa0}' | '\u{fff0}'..='\u{fffb}'
            | '\u{110bd}' | '\u{110cd}' | '\u{13430}'..='\u{1343f}' | '\u{1bca0}'..='\u{1bca3}'
            | '\u{1d173}'..='\u{1d17a}' | '\u{e0000}'..='\u{e0fff}'
        )
}

#[cfg(test)]
mod tests {
    use super::*;

    const FILE: Entry<'static> = Entry {
        name: "report",
        kind: EntryKind::File,
        protection: Protection::Plain,
        compressed_bytes: 2,
        expanded_bytes: 5,
    };

    fn archive<'a>(entries: &'a [Entry<'a>]) -> Archive<'a> {
        Archive {
            protection: Protection::Plain,
            entry_count: entries.len(),
            entries,
        }
    }

    fn nested<'a>(entries: &'a [Entry<'a>]) -> Entry<'a> {
        Entry {
            kind: EntryKind::Archive(archive(entries)),
            ..FILE
        }
    }

    fn check(entries: &[Entry<'_>]) -> Result<(), Denial> {
        inspect(Policy::default(), MAX_COMPRESSED_BYTES, archive(entries))
    }

    #[test]
    fn policy_bounds_are_checked_before_inventory() {
        let p = Policy::default();
        for policy in [
            Policy { max_depth: 0, ..p },
            Policy {
                max_depth: MAX_ARCHIVE_DEPTH + 1,
                ..p
            },
            Policy {
                max_entries: 0,
                ..p
            },
            Policy {
                max_entries: MAX_ENTRIES + 1,
                ..p
            },
            Policy {
                max_compressed_bytes: 0,
                ..p
            },
            Policy {
                max_compressed_bytes: MAX_COMPRESSED_BYTES + 1,
                ..p
            },
            Policy {
                max_expanded_bytes: 0,
                ..p
            },
            Policy {
                max_expanded_bytes: MAX_EXPANDED_BYTES + 1,
                ..p
            },
            Policy {
                max_compression_ratio: 0,
                ..p
            },
            Policy {
                max_compression_ratio: MAX_COMPRESSION_RATIO + 1,
                ..p
            },
        ] {
            assert_eq!(inspect(policy, 0, archive(&[])), Err(Denial::InvalidPolicy));
        }
    }

    #[test]
    fn rejects_missing_inconsistent_and_impossible_inventories() {
        let p = Policy::default();
        assert_eq!(check(&[]), Err(Denial::InvalidInventory));
        assert_eq!(check(&[nested(&[])]), Err(Denial::InvalidInventory));
        for entry_count in [0, 2, usize::MAX] {
            let incomplete = Archive {
                entry_count,
                ..archive(&[FILE])
            };
            assert_eq!(inspect(p, 10, incomplete), Err(Denial::InvalidInventory));
        }
        assert_eq!(
            inspect(p, 0, archive(&[FILE])),
            Err(Denial::InvalidInventory)
        );
        let pair = [
            FILE,
            Entry {
                name: "other",
                ..FILE
            },
        ];
        assert_eq!(inspect(p, 3, archive(&pair)), Err(Denial::InvalidInventory));
        let small = Entry {
            expanded_bytes: 3,
            ..nested(&pair)
        };
        assert_eq!(check(&[small]), Err(Denial::InvalidInventory));
    }

    #[test]
    fn derives_depth_from_containers_including_the_outer_archive() {
        let inner = [nested(&[FILE])];
        let outer = [nested(&inner)];
        assert_eq!(check(&outer), Ok(()));
        assert_eq!(check(&[nested(&outer)]), Err(Denial::DepthLimit));
        let policy = Policy {
            max_depth: 1,
            ..Policy::default()
        };
        assert_eq!(inspect(policy, 2, archive(&[FILE])), Ok(()));
        assert_eq!(inspect(policy, 2, archive(&inner)), Err(Denial::DepthLimit));
    }

    #[test]
    fn sibling_archives_share_all_budgets_but_have_separate_paths() {
        let entries = [
            nested(&[FILE]),
            Entry {
                name: "second",
                ..nested(&[FILE])
            },
        ];
        let p = Policy {
            max_entries: 4,
            max_compressed_bytes: 8,
            max_expanded_bytes: 20,
            max_compression_ratio: 5,
            ..Policy::default()
        };
        let run = |policy| inspect(policy, 6, archive(&entries));
        assert_eq!(run(p), Ok(()));
        assert_eq!(
            run(Policy {
                max_entries: 3,
                ..p
            }),
            Err(Denial::EntryLimit)
        );
        assert_eq!(
            run(Policy {
                max_compressed_bytes: 7,
                ..p
            }),
            Err(Denial::CompressedLimit)
        );
        assert_eq!(
            run(Policy {
                max_expanded_bytes: 19,
                ..p
            }),
            Err(Denial::ExpandedLimit)
        );
        assert_eq!(
            inspect(p, 9, archive(&entries)),
            Err(Denial::CompressedLimit)
        );
    }

    #[test]
    fn hard_limits_and_extreme_lengths_fail_without_wrapping() {
        let full = Entry {
            compressed_bytes: MAX_COMPRESSED_BYTES,
            expanded_bytes: MAX_EXPANDED_BYTES,
            ..FILE
        };
        assert_eq!(check(&[full]), Ok(()));
        let other = Entry {
            name: "other",
            ..FILE
        };
        for compressed_bytes in [MAX_COMPRESSED_BYTES, u64::MAX] {
            assert_eq!(
                check(&[
                    other,
                    Entry {
                        compressed_bytes,
                        ..FILE
                    }
                ]),
                Err(Denial::CompressedLimit)
            );
        }
        for expanded_bytes in [MAX_EXPANDED_BYTES, u64::MAX] {
            assert_eq!(
                check(&[
                    other,
                    Entry {
                        expanded_bytes,
                        ..FILE
                    }
                ]),
                Err(Denial::ExpandedLimit)
            );
        }
        assert_eq!(check(&[FILE; MAX_ENTRIES + 1]), Err(Denial::EntryLimit));
    }

    #[test]
    fn ratios_are_exact_even_for_empty_and_tiny_entries() {
        let empty = Entry {
            compressed_bytes: 0,
            expanded_bytes: 0,
            ..FILE
        };
        assert_eq!(check(&[empty]), Ok(()));
        assert_eq!(
            check(&[Entry {
                expanded_bytes: 1,
                ..empty
            }]),
            Err(Denial::RatioLimit)
        );
        assert_eq!(
            check(&[Entry {
                expanded_bytes: 200,
                ..FILE
            }]),
            Ok(())
        );
        let padding = Entry {
            name: "other",
            compressed_bytes: 1000,
            ..FILE
        };
        assert_eq!(
            check(&[
                padding,
                Entry {
                    expanded_bytes: 201,
                    ..FILE
                }
            ]),
            Err(Denial::RatioLimit)
        );
    }

    #[test]
    fn descendants_cannot_multiply_ratios_or_borrow_from_siblings() {
        let policy = Policy {
            max_compression_ratio: 5,
            ..Policy::default()
        };
        let inner = [Entry {
            expanded_bytes: 6,
            ..FILE
        }];
        let entries = [
            Entry {
                name: "other",
                ..FILE
            },
            nested(&inner),
        ];
        // Each entry fits 5x, but the nested container costs (5 + 6) / 2.
        assert_eq!(
            inspect(policy, 4, archive(&entries)),
            Err(Denial::RatioLimit)
        );
    }

    #[test]
    fn protection_policy_never_allows_a_failed_scan() {
        let p = Policy::default();
        let allow = Policy {
            allow_protected: true,
            ..p
        };
        for protection in [Protection::Encrypted, Protection::PasswordProtected] {
            let member = [Entry { protection, ..FILE }];
            let entries = [nested(&member)];
            let container = Archive {
                protection,
                ..archive(&[FILE])
            };
            for report in [container, archive(&entries)] {
                assert_eq!(inspect(p, 2, report), Err(Denial::Protected));
                assert_eq!(inspect(allow, 2, report), Ok(()));
            }
        }
        let unknown = Entry {
            protection: Protection::Uninspected,
            ..FILE
        };
        assert_eq!(
            inspect(allow, 2, archive(&[unknown])),
            Err(Denial::InvalidInventory)
        );
    }

    #[test]
    fn rejects_special_members_and_directory_payloads() {
        for kind in [
            EntryKind::Symlink,
            EntryKind::Hardlink,
            EntryKind::Device,
            EntryKind::Unsupported,
        ] {
            assert_eq!(
                check(&[nested(&[Entry { kind, ..FILE }])]),
                Err(Denial::UnsafeKind)
            );
        }
        let dir = Entry {
            kind: EntryKind::Directory,
            name: "docs/",
            ..FILE
        };
        assert_eq!(check(&[dir]), Err(Denial::InvalidInventory));
        let dir = Entry {
            compressed_bytes: 0,
            expanded_bytes: 0,
            ..dir
        };
        let child = Entry {
            name: "docs/报告 v1.txt",
            ..FILE
        };
        assert_eq!(check(&[dir, child]), Ok(()));
        assert_eq!(check(&[child, dir]), Ok(()));
        assert_eq!(
            check(&[
                dir,
                Entry {
                    name: "DOCS",
                    ..FILE
                }
            ]),
            Err(Denial::PathConflict)
        );
    }

    #[test]
    fn rejects_aliases_and_file_ancestors_in_either_order() {
        for name in ["report", "Report", "REPORT/data"] {
            let other = Entry { name, ..FILE };
            assert_eq!(check(&[FILE, other]), Err(Denial::PathConflict));
            assert_eq!(check(&[other, FILE]), Err(Denial::PathConflict));
        }
        assert_eq!(
            check(&[
                FILE,
                Entry {
                    name: "reports/data",
                    ..FILE
                }
            ]),
            Ok(())
        );
    }

    #[test]
    fn paths_are_portable_relative_and_diagnostics_are_opaque() {
        for name in [
            "",
            " ",
            ".",
            "..",
            "../x",
            "x/../y",
            "x/..",
            "x/./y",
            "x/.. /y",
            "/etc",
            "//host/a",
            r"\root",
            r"\\host\share",
            r"x\..\y",
            r"C:\x",
            "C:x",
            "x/D:/y",
            "x/file:stream",
            "x/\u{2025}/y",
            "\u{ff0f}root",
            "d\u{ff1a}stream",
            "x\u{ff3c}..",
            "x//y",
            "file/",
            "x./y",
            "nul.txt",
            "x/CON .txt",
            "Com1",
            "lpt².log",
            "x/../private@example.invalid",
        ] {
            let result = check(&[Entry { name, ..FILE }]);
            assert_eq!(result, Err(Denial::UnsafePath));
            assert_eq!(format!("{result:?}"), "Err(UnsafePath)");
        }
        let long = "a".repeat(MAX_COMPONENT_BYTES);
        let over = format!("{long}/{long}/{long}/{long}/x");
        let bounded = format!(
            "{long}/{long}/{long}/{}/x",
            "a".repeat(MAX_COMPONENT_BYTES - 1)
        );
        assert_eq!(bounded.len(), MAX_NAME_BYTES);
        assert_eq!(
            check(&[Entry {
                name: &bounded,
                ..FILE
            }]),
            Ok(())
        );
        assert_eq!(
            check(&[Entry {
                name: &over,
                ..FILE
            }]),
            Err(Denial::UnsafePath)
        );
        assert_eq!(
            check(&[Entry {
                name: &format!("{long}x"),
                ..FILE
            }]),
            Err(Denial::UnsafePath)
        );
    }

    #[test]
    fn rejects_controls_invisibles_and_variation_selectors_inside_names() {
        for c in [
            '\0',
            '\t',
            '\r',
            '\n',
            '\u{1f}',
            '\u{7f}',
            '\u{80}',
            '\u{85}',
            '\u{9f}',
            '\u{a0}',
            '\u{ad}',
            '\u{34f}',
            '\u{61c}',
            '\u{115f}',
            '\u{1160}',
            '\u{180e}',
            '\u{200b}',
            '\u{200f}',
            '\u{2028}',
            '\u{2029}',
            '\u{202e}',
            '\u{2066}',
            '\u{2069}',
            '\u{2800}',
            '\u{3164}',
            '\u{fe00}',
            '\u{fe0f}',
            '\u{feff}',
            '\u{ffa0}',
            '\u{1d173}',
            '\u{e0001}',
            '\u{e0100}',
            '\u{e01ef}',
            '\u{e0fff}',
        ] {
            let name = &format!("a{c}b/c");
            assert_eq!(check(&[Entry { name, ..FILE }]), Err(Denial::UnsafePath));
        }
    }
}
