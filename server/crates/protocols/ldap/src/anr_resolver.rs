//! Ambiguous Name Resolution over authorized directory rows. The caller must
//! obtain the viewer's address book policy (ABP) segment from the bound identity.
#![forbid(unsafe_code)]

use std::collections::BTreeSet;

pub const MAX_QUERY_BYTES: usize = 256;
pub const MAX_RESULTS: usize = 100;

/// Trusted directory metadata and searchable values. Use empty strings for
/// missing single-valued attributes and a canonical DN for each object.
#[derive(Clone, Copy)]
pub struct AnrEntry<'a> {
    pub dn: &'a str,
    pub segment: Option<&'a str>,
    pub hidden: bool,
    pub display_name: &'a str,
    pub cn: &'a str,
    pub given_name: &'a str,
    pub sn: &'a str,
    pub mail: &'a str,
    pub proxy_addresses: &'a [&'a str],
    pub alias: &'a str,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum AnrError {
    InvalidSegment,
    QueryTooLong,
    InvalidQuery,
}

#[derive(Clone, Copy, Debug, Eq, Ord, PartialEq, PartialOrd)]
pub enum MatchRank {
    Exact,
    Prefix,
}

/// Sort by strongest match first, then by the canonical DN in byte order.
#[derive(Clone, Copy, Debug, Eq, Ord, PartialEq, PartialOrd)]
pub struct AnrMatch<'a> {
    pub rank: MatchRank,
    pub dn: &'a str,
}

/// Resolve a literal, case-insensitive name within one case-sensitive segment.
/// The raw query must fit within MAX_QUERY_BYTES. Zero requests no results.
/// Only the best MAX_RESULTS distinct visible DNs can be retained.
pub fn resolve_anr<'a>(
    viewer_segment: Option<&str>,
    query: &str,
    entries: &[AnrEntry<'a>],
    limit: usize,
) -> Result<Vec<AnrMatch<'a>>, AnrError> {
    let segment = viewer_segment.ok_or(AnrError::InvalidSegment)?;
    if segment.is_empty()
        || segment.trim() != segment
        || segment.contains('*')
        || segment.contains(char::is_control)
    {
        return Err(AnrError::InvalidSegment);
    }
    if query.len() > MAX_QUERY_BYTES {
        return Err(AnrError::QueryTooLong);
    }
    if query.trim().is_empty() || query.contains(char::is_control) || query.contains('*') {
        return Err(AnrError::InvalidQuery);
    }
    let limit = limit.min(MAX_RESULTS);
    if limit == 0 {
        return Ok(Vec::new());
    }

    let query: String = query.trim().chars().flat_map(char::to_lowercase).collect();
    let mut best = BTreeSet::new();
    for entry in entries {
        if entry.hidden || entry.segment != Some(segment) {
            continue;
        }
        let dn = entry.dn;
        if dn.trim().is_empty() || dn.contains(char::is_control) {
            continue;
        }
        let Some(rank) = entry.rank(&query) else {
            continue;
        };
        // A later exact match can replace a prefix even after reaching the cap.
        let exact = AnrMatch {
            rank: MatchRank::Exact,
            dn,
        };
        if best.contains(&exact) {
            continue;
        }
        if rank == MatchRank::Exact {
            best.remove(&AnrMatch {
                rank: MatchRank::Prefix,
                dn,
            });
        }
        best.insert(AnrMatch { rank, dn });
        if best.len() > limit {
            best.pop_last();
        }
    }
    Ok(best.into_iter().collect())
}

impl AnrEntry<'_> {
    fn rank(&self, query: &str) -> Option<MatchRank> {
        let fields = [
            self.display_name,
            self.cn,
            self.given_name,
            self.sn,
            self.mail,
            self.alias,
        ];
        let proxies = self.proxy_addresses.iter().flat_map(|&address| {
            // Exchange stores both primary SMTP: and secondary smtp: addresses.
            let bare = address
                .split_once(':')
                .and_then(|(kind, value)| kind.eq_ignore_ascii_case("smtp").then_some(value));
            std::iter::once(address).chain(bare)
        });
        let mut best = None;
        for value in fields.into_iter().chain(proxies) {
            if let Some(rank) = match_value(value, query) {
                if rank == MatchRank::Exact {
                    return Some(rank);
                }
                best = Some(rank);
            }
        }
        // A two-part name may also match givenName and sn in either order.
        if let Some((first, rest)) = query.split_once(' ') {
            let rest = rest.trim_start();
            for (given, surname) in [(first, rest), (rest, first)] {
                if let (Some(a), Some(b)) = (
                    match_value(self.given_name, given),
                    match_value(self.sn, surname),
                ) {
                    return Some(a.max(b));
                }
            }
        }
        best
    }
}

fn match_value(value: &str, query: &str) -> Option<MatchRank> {
    // Compare lazily so a short lookup never allocates a folded directory row.
    let mut chars = value.chars().flat_map(char::to_lowercase);
    for expected in query.chars() {
        if chars.next() != Some(expected) {
            return None;
        }
    }
    if value.contains(char::is_control) {
        return None;
    }
    Some(if chars.next().is_none() {
        MatchRank::Exact
    } else {
        MatchRank::Prefix
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use MatchRank::{Exact, Prefix};

    const NORTH: Option<&str> = Some("north");
    const PERSON: AnrEntry<'static> = AnrEntry {
        dn: "cn=person",
        segment: NORTH,
        hidden: false,
        display_name: "Éva Example",
        cn: "Common",
        given_name: "Alice",
        sn: "Smith",
        mail: "primary@example.test",
        proxy_addresses: &["SMTP:one@example.test", "smtp:two+tag@example.test"],
        alias: "asmith",
    };

    #[test]
    fn matches_each_attribute_as_a_literal_exact_or_prefix() {
        for (query, rank) in [
            (" éVA Example ", Exact),
            ("COMMON", Exact),
            ("Ali", Prefix),
            ("smiTH", Exact),
            ("Primary@EXAMPLE.test", Exact),
            ("one@", Prefix),
            ("TWO+tag@example.test", Exact),
            ("Smtp:two+", Prefix),
            ("asm", Prefix),
        ] {
            assert_eq!(
                resolve_anr(NORTH, query, &[PERSON], 5),
                Ok(vec![AnrMatch {
                    rank,
                    dn: PERSON.dn
                }]),
                "{query}"
            );
        }
        for query in [
            "ample",
            "erson",
            "^Alice$",
            "A.ice",
            "[a-z]",
            "Alice|Smith",
            r"\w+",
        ] {
            assert_eq!(
                resolve_anr(NORTH, query, &[PERSON], 5),
                Ok(vec![]),
                "{query}"
            );
        }
    }

    #[test]
    fn requires_both_parts_of_a_split_name_in_either_order() {
        for (query, rank) in [("Alice Smith", Exact), ("smi  AL", Prefix)] {
            assert_eq!(
                resolve_anr(NORTH, query, &[PERSON], 1),
                Ok(vec![AnrMatch {
                    rank,
                    dn: PERSON.dn
                }])
            );
        }
        assert_eq!(resolve_anr(NORTH, "Alice Jones", &[PERSON], 1), Ok(vec![]));
    }

    #[test]
    fn rejects_missing_or_malformed_viewer_scope_even_for_identical_row_scope() {
        for segment in [
            None,
            Some(""),
            Some(" north"),
            Some("north "),
            Some("*"),
            Some("n\0rth"),
            Some("n\nrth"),
        ] {
            let row = AnrEntry { segment, ..PERSON };
            assert_eq!(
                resolve_anr(segment, "ali", &[row], 1),
                Err(AnrError::InvalidSegment)
            );
        }
    }

    #[test]
    fn invisible_exact_matches_never_displace_or_upgrade_visible_prefixes() {
        let visible = AnrEntry {
            dn: "cn=z",
            alias: "shared-team",
            ..PERSON
        };
        let exact = AnrEntry {
            dn: "cn=a",
            alias: "shared",
            ..PERSON
        };
        let rows = [
            AnrEntry {
                hidden: true,
                ..exact
            },
            AnrEntry {
                segment: None,
                ..exact
            },
            AnrEntry {
                segment: Some("North"),
                ..exact
            },
            AnrEntry {
                segment: Some("north/east"),
                ..exact
            },
            AnrEntry {
                segment: Some("south"),
                dn: visible.dn,
                ..exact
            },
            visible,
        ];
        assert_eq!(resolve_anr(NORTH, "shared", &rows[..5], 10), Ok(vec![]));
        assert_eq!(
            resolve_anr(NORTH, "shared", &rows, 1),
            Ok(vec![AnrMatch {
                rank: Prefix,
                dn: visible.dn
            }])
        );
    }

    #[test]
    fn ranks_the_best_attribute_once_per_dn_independent_of_input_order() {
        let prefix = AnrEntry {
            dn: "cn=b",
            cn: "Alice B",
            ..PERSON
        };
        let mut rows = [
            prefix,
            AnrEntry {
                dn: "cn=a",
                ..prefix
            },
            AnrEntry {
                dn: "cn=z",
                display_name: "Alice Z",
                alias: "ali",
                ..PERSON
            },
            AnrEntry {
                proxy_addresses: &["smtp:ali"],
                ..prefix
            },
        ];
        let expected = vec![
            AnrMatch {
                rank: Exact,
                dn: "cn=b",
            },
            AnrMatch {
                rank: Exact,
                dn: "cn=z",
            },
            AnrMatch {
                rank: Prefix,
                dn: "cn=a",
            },
        ];
        assert_eq!(
            resolve_anr(NORTH, "ali", &rows, 2),
            Ok(expected[..2].to_vec())
        );
        assert_eq!(resolve_anr(NORTH, "ali", &rows, 10), Ok(expected.clone()));
        rows.reverse();
        assert_eq!(resolve_anr(NORTH, "ali", &rows, 10), Ok(expected));
    }

    #[test]
    fn caps_results_even_for_an_unbounded_request_and_keeps_late_exact_hits() {
        let dns: Vec<_> = (0..=MAX_RESULTS).map(|i| format!("cn={i:04}")).collect();
        let mut rows: Vec<_> = dns.iter().map(|dn| AnrEntry { dn, ..PERSON }).collect();
        rows.push(AnrEntry {
            dn: "cn=z",
            alias: "ali",
            ..PERSON
        });
        assert_eq!(resolve_anr(NORTH, "Ali", &rows, 0), Ok(vec![]));
        let matches = resolve_anr(NORTH, "Ali", &rows, usize::MAX).unwrap();
        assert_eq!(matches.len(), MAX_RESULTS);
        assert_eq!(
            matches[0],
            AnrMatch {
                rank: Exact,
                dn: "cn=z"
            }
        );
        assert_eq!(matches[MAX_RESULTS - 1].dn, dns[MAX_RESULTS - 2]);
    }

    #[test]
    fn checks_raw_utf8_bytes_and_controls_before_trimming() {
        let query = "é".repeat(MAX_QUERY_BYTES / 2);
        let row = AnrEntry {
            alias: &query,
            ..PERSON
        };
        assert_eq!(resolve_anr(NORTH, &query, &[row], 1).unwrap().len(), 1);
        assert_eq!(
            resolve_anr(NORTH, &format!("{query} "), &[row], 1),
            Err(AnrError::QueryTooLong)
        );
        for query in [
            "",
            "   ",
            "*",
            "ali*",
            "ali\0ce",
            "\tali",
            "ali\r\n",
            "a\u{85}li",
            "a\u{7f}",
        ] {
            assert_eq!(
                resolve_anr(NORTH, query, &[PERSON], 1),
                Err(AnrError::InvalidQuery)
            );
        }
    }

    #[test]
    fn skips_malformed_dns_and_attribute_values() {
        let rows = [
            AnrEntry {
                dn: "cn=bad\nname",
                ..PERSON
            },
            AnrEntry { dn: "", ..PERSON },
            AnrEntry {
                given_name: "Alice\0",
                ..PERSON
            },
        ];
        assert_eq!(resolve_anr(NORTH, "ali", &rows, 5), Ok(vec![]));
    }
}
