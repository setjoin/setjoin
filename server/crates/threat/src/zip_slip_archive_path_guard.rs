//! Screen one immutable archive inventory before extraction. The scanner must
//! reconcile local and central headers, decode names strictly without cleanup,
//! and verify kinds, disjoint spans and actual sizes under the same limits.
//! Report unknown or incomplete scans as uninspected. A pass does not authorize
//! extraction. The writer must still enforce root confinement and no-clobber
//! semantics on the target filesystem, without following existing links.
#![forbid(unsafe_code)]

use std::collections::HashMap;

pub use crate::archive_bomb_guard::{
    Archive, Denial, Entry, EntryKind, Policy, Protection, MAX_ARCHIVE_DEPTH, MAX_COMPRESSED_BYTES,
    MAX_COMPRESSION_RATIO, MAX_ENTRIES, MAX_EXPANDED_BYTES, MAX_NAME_BYTES,
};

/// For Unix ZIP attributes, check the upper 16 bits against the independently
/// decoded kind before building the inventory. Hard links can have regular
/// file mode bits. A mode alone can never establish a safe kind.
pub fn check_unix_mode(mode: u16, kind: EntryKind<'_>) -> Result<(), Denial> {
    const TYPE_MASK: u16 = 0o170000;
    const REGULAR: u16 = 0o100000;
    const DIRECTORY: u16 = 0o040000;

    match (mode & TYPE_MASK, kind) {
        (REGULAR, EntryKind::File | EntryKind::Archive(_)) | (DIRECTORY, EntryKind::Directory) => {
            Ok(())
        }
        // Includes FIFOs, devices, sockets, links and missing file type bits.
        _ => Err(Denial::UnsafeKind),
    }
}

/// Use the measured attachment length and every member, including directories.
/// Supply FIFOs, sockets and unknown kinds as `EntryKind::Unsupported`.
/// Only fully decrypted and inspected content may use the protection opt-in.
pub fn inspect(policy: Policy, attachment_bytes: u64, archive: Archive<'_>) -> Result<(), Denial> {
    // Establish the global count, depth, byte and subtree ratio bounds before
    // allocating keys. This also rejects unsafe kinds, roots, backslashes,
    // traversal, device names, controls, invisible characters and ASCII aliases.
    crate::archive_bomb_guard::inspect(policy, attachment_bytes, archive)?;
    check_aliases(archive)
}

// A nested container owns a separate namespace. Only the validated inventory
// reaches this walk, with at most MAX_ENTRIES names across all levels.
fn check_aliases(archive: Archive<'_>) -> Result<(), Denial> {
    for entry in archive.entries {
        if let EntryKind::Archive(child) = entry.kind {
            check_aliases(child)?;
        }
    }
    if archive.entries.iter().all(|entry| entry.name.is_ascii()) {
        return Ok(());
    }

    let mut paths = HashMap::new();
    paths
        .try_reserve(archive.entries.len())
        .map_err(|_| Denial::Capacity)?;
    for entry in archive.entries {
        let directory = matches!(entry.kind, EntryKind::Directory);
        if paths
            .insert(collision_key(entry.name)?, directory)
            .is_some()
        {
            return Err(Denial::PathConflict);
        }
    }
    // Resolve parents after collecting the whole namespace so member order
    // cannot hide a file used as a directory.
    for path in paths.keys() {
        let mut current = path.as_str();
        while let Some((parent, _)) = current.rsplit_once('/') {
            if paths.get(parent) == Some(&false) {
                return Err(Denial::PathConflict);
            }
            current = parent;
        }
    }
    Ok(())
}

// A conservative comparison key, never an extraction path. Lower then upper
// catches both forms of sharp S and the two lowercase Greek sigmas. Refuse
// ambiguous decomposed accents and separator lookalikes instead of repairing
// them. Filesystem-specific Unicode normalization still belongs to the writer.
fn collision_key(name: &str) -> Result<String, Denial> {
    let path = name.strip_suffix('/').unwrap_or(name);
    let mut key = String::new();
    key.try_reserve(path.len()).map_err(|_| Denial::Capacity)?;
    for c in path.chars() {
        if matches!(c,
            '\u{0300}'..='\u{036f}' | '\u{1ab0}'..='\u{1aff}' | '\u{1dc0}'..='\u{1dff}'
            | '\u{20d0}'..='\u{20ff}' | '\u{fe20}'..='\u{fe2f}' | '\u{2044}' | '\u{2215}'
            | '\u{2216}' | '\u{29f5}' | '\u{29f8}' | '\u{29f9}' | '\u{fffd}'..='\u{ffff}'
        ) {
            return Err(Denial::UnsafePath);
        }
        for folded in c.to_lowercase().flat_map(char::to_uppercase) {
            let size = folded.len_utf8();
            if key
                .len()
                .checked_add(size)
                .is_none_or(|n| n > MAX_NAME_BYTES)
            {
                return Err(Denial::UnsafePath);
            }
            key.try_reserve(size).map_err(|_| Denial::Capacity)?;
            key.push(folded);
        }
    }
    Ok(key)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn file(name: &str) -> Entry<'_> {
        Entry {
            name,
            kind: EntryKind::File,
            protection: Protection::Plain,
            compressed_bytes: 2,
            expanded_bytes: 4,
        }
    }

    fn inventory<'a>(entries: &'a [Entry<'a>]) -> Archive<'a> {
        Archive {
            entries,
            entry_count: entries.len(),
            protection: Protection::Plain,
        }
    }

    fn nested<'a>(name: &'a str, entries: &'a [Entry<'a>]) -> Entry<'a> {
        Entry {
            kind: EntryKind::Archive(inventory(entries)),
            ..file(name)
        }
    }

    fn check(entries: &[Entry<'_>]) -> Result<(), Denial> {
        inspect(Policy::default(), MAX_COMPRESSED_BYTES, inventory(entries))
    }

    #[test]
    fn refuses_roots_traversal_and_windows_aliases_without_disclosing_names() {
        for name in [
            "",
            ".",
            "..",
            "/root",
            "//share/x",
            r"\root",
            r"\\host\share",
            r"\\?\C:\a",
            "D:x",
            "c:/x",
            r"C:\x",
            "dir/E:x",
            "../x",
            "a/..",
            "a/../b",
            r"..\x",
            r"a\..\b",
            r"a\../x",
            r"a/..\x",
            "a/.. /x",
            "a/./x",
            "a//x",
            "a/x.",
            "a/x ",
            "x:stream",
            "nul.txt",
            "a/COM1",
            "a/Lpt².log",
            "a/\u{2025}/x",
            "a\u{ff0f}../x",
            "a\u{2215}../x",
            "a\u{2216}../x",
            "a\u{fffd}b",
        ] {
            let result = check(&[file(name)]);
            assert_eq!(result, Err(Denial::UnsafePath));
            assert_eq!(format!("{result:?}"), "Err(UnsafePath)");
        }
    }

    #[test]
    fn controls_fillers_and_variation_selectors_fail_inside_components() {
        let controls = ('\0'..='\u{1f}').chain('\u{7f}'..='\u{9f}');
        let selectors = ('\u{fe00}'..='\u{fe0f}').chain('\u{e0100}'..='\u{e01ef}');
        for c in controls.chain(selectors).chain([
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
            '\u{202e}',
            '\u{2066}',
            '\u{2069}',
            '\u{2800}',
            '\u{3000}',
            '\u{3164}',
            '\u{feff}',
            '\u{ffa0}',
            '\u{e0001}',
        ]) {
            let name = format!("a/b{c}c");
            assert_eq!(check(&[file(&name)]), Err(Denial::UnsafePath));
        }
    }

    #[test]
    fn unix_attributes_must_agree_with_the_scanned_kind() {
        assert_eq!(check_unix_mode(0o100644, EntryKind::File), Ok(()));
        assert_eq!(check_unix_mode(0o040755, EntryKind::Directory), Ok(()));
        assert_eq!(check_unix_mode(0o100600, nested("a", &[]).kind), Ok(()));
        // No type, FIFO, character device, directory, block device, symlink, socket.
        for mode in [
            0o644, 0o010600, 0o020600, 0o040755, 0o060600, 0o120777, 0o140600,
        ] {
            assert_eq!(
                check_unix_mode(mode, EntryKind::File),
                Err(Denial::UnsafeKind)
            );
        }
        for kind in [
            EntryKind::Symlink,
            EntryKind::Hardlink,
            EntryKind::Device,
            EntryKind::Unsupported,
        ] {
            assert_eq!(check_unix_mode(0o100644, kind), Err(Denial::UnsafeKind));
            let inner = [Entry { kind, ..file("a") }];
            assert_eq!(check(&[nested("b", &inner)]), Err(Denial::UnsafeKind));
        }
    }

    #[test]
    fn normalized_collisions_and_file_parents_fail_in_either_order() {
        for (a, b) in [
            ("a", "a"),
            ("Report", "REPORT"),
            ("Résumé", "RÉSUMÉ"),
            ("Straße", "STRASSE"),
            ("ß", "ẞ"),
            ("ς", "σ"),
            ("Ä", "ä/b/c"),
        ] {
            for pair in [[file(a), file(b)], [file(b), file(a)]] {
                assert_eq!(check(&[nested("outer", &pair)]), Err(Denial::PathConflict));
            }
        }
        assert_eq!(
            check(&[file("é"), file("e\u{301}")]),
            Err(Denial::UnsafePath)
        );
    }

    #[test]
    fn directories_and_independent_containers_keep_distinct_namespaces() {
        let dir = Entry {
            kind: EntryKind::Directory,
            compressed_bytes: 0,
            expanded_bytes: 0,
            ..file("Ä/")
        };
        assert_eq!(check(&[dir, file("ä")]), Err(Denial::PathConflict));
        assert_eq!(check(&[file("Ä/report 1"), dir, file("Ä2")]), Ok(()));
        let inner = [file("报告.txt")];
        let outer = [file("报告.txt"), nested("a", &inner), nested("b", &inner)];
        assert_eq!(check(&outer), Ok(()));
    }

    #[test]
    fn raw_and_folded_names_are_bounded() {
        assert_eq!(check(&[file(&"x".repeat(256))]), Err(Denial::UnsafePath));
        let component = "x".repeat(255);
        let long = format!("{component}/{component}/{component}/{component}/x");
        assert_eq!(long.len(), MAX_NAME_BYTES + 1);
        assert_eq!(check(&[file(&long)]), Err(Denial::UnsafePath));
        // Capital dotted I expands to I plus a combining dot in the key.
        let part = "İ".repeat(100);
        let expanded = format!("{part}/{part}/{part}/{part}");
        assert!(expanded.len() < MAX_NAME_BYTES);
        assert_eq!(check(&[file(&expanded)]), Err(Denial::UnsafePath));
    }

    #[test]
    fn encryption_opt_in_does_not_admit_missing_inspection() {
        let allow = Policy {
            allow_protected: true,
            ..Policy::default()
        };
        for protection in [Protection::Encrypted, Protection::PasswordProtected] {
            let inner = [Entry {
                protection,
                ..file("a")
            }];
            let entries = [nested("b", &inner)];
            assert_eq!(check(&entries), Err(Denial::Protected));
            assert_eq!(inspect(allow, 8, inventory(&entries)), Ok(()));
            let archive = Archive {
                protection,
                ..inventory(&entries)
            };
            assert_eq!(
                inspect(Policy::default(), 8, archive),
                Err(Denial::Protected)
            );
        }
        let entries = [Entry {
            protection: Protection::Uninspected,
            ..file("a")
        }];
        assert_eq!(
            inspect(allow, 8, inventory(&entries)),
            Err(Denial::InvalidInventory)
        );
    }

    #[test]
    fn invalid_limits_fail_before_inventory_access() {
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
            assert_eq!(
                inspect(policy, u64::MAX, inventory(&[])),
                Err(Denial::InvalidPolicy)
            );
        }
    }

    #[test]
    fn nested_limits_are_inclusive_and_shared_across_levels() {
        let inner = [file("a")];
        let entries = [nested("a", &inner), file("b")];
        let policy = Policy {
            max_depth: 2,
            max_entries: 3,
            max_compressed_bytes: 6,
            max_expanded_bytes: 12,
            max_compression_ratio: 4,
            allow_protected: false,
        };
        let run = |p| inspect(p, 6, inventory(&entries));
        assert_eq!(run(policy), Ok(()));
        assert_eq!(
            run(Policy {
                max_depth: 1,
                ..policy
            }),
            Err(Denial::DepthLimit)
        );
        assert_eq!(
            run(Policy {
                max_entries: 2,
                ..policy
            }),
            Err(Denial::EntryLimit)
        );
        assert_eq!(
            inspect(
                Policy {
                    max_compressed_bytes: 5,
                    ..policy
                },
                4,
                inventory(&entries)
            ),
            Err(Denial::CompressedLimit)
        );
        assert_eq!(
            run(Policy {
                max_expanded_bytes: 11,
                ..policy
            }),
            Err(Denial::ExpandedLimit)
        );
        assert_eq!(
            run(Policy {
                max_compression_ratio: 3,
                ..policy
            }),
            Err(Denial::RatioLimit)
        );
    }

    #[test]
    fn zero_extreme_and_fractional_sizes_do_not_bypass_limits() {
        let empty = Entry {
            compressed_bytes: 0,
            expanded_bytes: 0,
            ..file("a")
        };
        assert_eq!(check(&[empty]), Ok(()));
        assert_eq!(
            check(&[Entry {
                expanded_bytes: 1,
                ..empty
            }]),
            Err(Denial::RatioLimit)
        );
        let member = file("b");
        assert_eq!(
            check(&[Entry {
                compressed_bytes: u64::MAX,
                ..member
            }]),
            Err(Denial::CompressedLimit)
        );
        assert_eq!(
            check(&[Entry {
                expanded_bytes: u64::MAX,
                ..member
            }]),
            Err(Denial::ExpandedLimit)
        );
        assert_eq!(
            check(&[Entry {
                expanded_bytes: 201,
                ..member
            }]),
            Err(Denial::RatioLimit)
        );
    }
}
