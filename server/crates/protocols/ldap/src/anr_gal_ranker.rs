//! Bounded ANR over one authorized GAL snapshot. Obtain the tenant and ABP
//! identifier (abp_segment) from the bound principal. Apply visibility at the
//! directory source before any fetch limit, and recheck it here on admission.
//! A global row limit could let another ABP crowd out a visible match.
#![forbid(unsafe_code)]

use std::borrow::Cow;

use crate::ad_schema_map::MAX_PROXY_ADDRESSES;
pub use crate::address_list_eval::Scope;
use crate::address_list_eval::MAX_LITERAL_BYTES;
use crate::anr_resolver::{self, AnrError};
pub use crate::anr_resolver::{AnrEntry, MatchRank, MAX_QUERY_BYTES, MAX_RESULTS};
use crate::proxy_address_resolver::{MAX_SEGMENT_BYTES, MAX_TOTAL_PROXIES};
use crate::vlv_sort_plan::MAX_DN_BYTES;

pub const MAX_CANDIDATES: usize = 1_000;

#[derive(Debug, Eq, PartialEq)]
pub struct GalMatch {
    pub rank: MatchRank,
    pub dn: String,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum RankError {
    InvalidScope,
    TooManyCandidates,
    TooManyProxies,
    InvalidEntry,
    Anr(AnrError),
}

/// A snapshot belongs to one viewer and policy assignment. Discard it on
/// rebind or policy change. Only visible rows count against the scan budget.
pub struct AnrGalRanker<'a> {
    viewer: Scope<'a>,
    rows: Result<Vec<Candidate<'a>>, RankError>,
    remaining_proxies: usize,
}

impl<'a> AnrGalRanker<'a> {
    pub fn new(viewer: Scope<'a>) -> Result<Self, RankError> {
        let segment = viewer.abp_segment.ok_or(RankError::InvalidScope)?;
        if viewer.tenant_id <= 0
            || segment.is_empty()
            || segment.len() > MAX_SEGMENT_BYTES
            || segment.trim() != segment
            || segment.contains('*')
            || segment.contains(char::is_control)
        {
            return Err(RankError::InvalidScope);
        }
        Ok(Self {
            viewer,
            rows: Ok(Vec::new()),
            remaining_proxies: MAX_TOTAL_PROXIES,
        })
    }

    /// Supply the row's own tenant and directory metadata. An admission
    /// failure invalidates the entire snapshot, even if the caller ignores it.
    pub fn add(&mut self, tenant_id: i64, row: &AnrEntry<'a>) -> Result<(), RankError> {
        let rows = self.rows.as_mut().map_err(|error| *error)?;
        if row.hidden
            || tenant_id != self.viewer.tenant_id
            || row.segment != self.viewer.abp_segment
        {
            return Ok(());
        }
        let candidate = if rows.len() >= MAX_CANDIDATES {
            Err(RankError::TooManyCandidates)
        } else {
            Candidate::new(row, &mut self.remaining_proxies)
        };
        match candidate {
            Ok(candidate) => {
                rows.push(candidate);
                Ok(())
            }
            Err(error) => {
                self.rows = Err(error);
                Err(error)
            }
        }
    }

    /// Literal Unicode lowercase matching. Exact hits precede prefixes, with
    /// one best hit per canonical DN and bytewise DN order for ties. A zero
    /// limit still validates the query. Larger requests stop at MAX_RESULTS.
    pub fn resolve_anr(&self, query: &str, limit: usize) -> Result<Vec<GalMatch>, RankError> {
        if query.len() > MAX_QUERY_BYTES {
            return Err(RankError::Anr(AnrError::QueryTooLong));
        }
        let query = strip_controls(query);
        let segment = self.viewer.abp_segment;
        let rows = self.rows.as_ref().map_err(|error| *error)?;
        // Validate before building any borrowed views of the directory.
        anr_resolver::resolve_anr(segment, &query, &[], 0).map_err(RankError::Anr)?;
        if limit == 0 {
            return Ok(Vec::new());
        }
        let proxies: Vec<Vec<&str>> = rows
            .iter()
            .map(|row| row.proxies.iter().map(AsRef::as_ref).collect())
            .collect();
        let entries: Vec<_> = rows
            .iter()
            .zip(&proxies)
            .map(|(row, addresses)| row.entry(segment, addresses))
            .collect();
        let hits =
            anr_resolver::resolve_anr(segment, &query, &entries, limit).map_err(RankError::Anr)?;
        Ok(hits
            .into_iter()
            .map(|hit| GalMatch {
                rank: hit.rank,
                dn: hit.dn.to_owned(),
            })
            .collect())
    }
}

// Never rewrite identifiers. Only searchable text may lose controls.
struct Candidate<'a> {
    dn: &'a str,
    display_name: Cow<'a, str>,
    cn: Cow<'a, str>,
    given_name: Cow<'a, str>,
    sn: Cow<'a, str>,
    mail: Cow<'a, str>,
    alias: Cow<'a, str>,
    proxies: Vec<Cow<'a, str>>,
}

impl<'a> Candidate<'a> {
    fn new(row: &AnrEntry<'a>, remaining: &mut usize) -> Result<Self, RankError> {
        if row.dn.len() > MAX_DN_BYTES
            || row.dn.trim().is_empty()
            || row.dn.contains(char::is_control)
        {
            return Err(RankError::InvalidEntry);
        }
        if row.proxy_addresses.len() > MAX_PROXY_ADDRESSES {
            return Err(RankError::TooManyProxies);
        }
        *remaining = remaining
            .checked_sub(row.proxy_addresses.len())
            .ok_or(RankError::TooManyProxies)?;
        Ok(Self {
            dn: row.dn,
            display_name: field(row.display_name)?,
            cn: field(row.cn)?,
            given_name: field(row.given_name)?,
            sn: field(row.sn)?,
            mail: field(row.mail)?,
            alias: field(row.alias)?,
            proxies: row
                .proxy_addresses
                .iter()
                .map(|value| field(value))
                .collect::<Result<_, _>>()?,
        })
    }

    fn entry<'r>(&'r self, segment: Option<&'r str>, proxies: &'r [&'r str]) -> AnrEntry<'r> {
        AnrEntry {
            dn: self.dn,
            segment,
            hidden: false,
            display_name: &self.display_name,
            cn: &self.cn,
            given_name: &self.given_name,
            sn: &self.sn,
            mail: &self.mail,
            alias: &self.alias,
            proxy_addresses: proxies,
        }
    }
}

fn field(value: &str) -> Result<Cow<'_, str>, RankError> {
    if value.len() > MAX_LITERAL_BYTES {
        return Err(RankError::InvalidEntry);
    }
    Ok(strip_controls(value))
}

fn strip_controls(value: &str) -> Cow<'_, str> {
    if value.contains(char::is_control) {
        Cow::Owned(value.chars().filter(|c| !c.is_control()).collect())
    } else {
        Cow::Borrowed(value)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use MatchRank::{Exact, Prefix};

    const VIEWER: Scope<'static> = Scope {
        tenant_id: 7,
        abp_segment: Some("north"),
    };
    const PERSON: AnrEntry<'static> = AnrEntry {
        dn: "cn=person",
        segment: VIEWER.abp_segment,
        hidden: false,
        display_name: "Éva Example",
        cn: "Common",
        given_name: "İpek",
        sn: "Smith",
        mail: "primary@example.test",
        alias: "team-one",
        proxy_addresses: &["SMTP:other@example.test", "smtp:two+tag@example.test"],
    };

    fn hit(rank: MatchRank, dn: &str) -> GalMatch {
        GalMatch {
            rank,
            dn: dn.to_owned(),
        }
    }

    #[test]
    fn requires_positive_tenant_and_explicit_opaque_abp() {
        let long = "x".repeat(MAX_SEGMENT_BYTES + 1);
        for segment in [
            None,
            Some(""),
            Some(" "),
            Some(" north"),
            Some("*"),
            Some("no\0rth"),
            Some(&long),
        ] {
            assert!(matches!(
                AnrGalRanker::new(Scope {
                    abp_segment: segment,
                    ..VIEWER
                }),
                Err(RankError::InvalidScope)
            ));
        }
        for tenant_id in [0, -1] {
            assert!(matches!(
                AnrGalRanker::new(Scope {
                    tenant_id,
                    ..VIEWER
                }),
                Err(RankError::InvalidScope)
            ));
        }
    }

    #[test]
    fn denied_rows_cannot_change_results_errors_or_budget() -> Result<(), RankError> {
        let mut gal = AnrGalRanker::new(VIEWER)?;
        let exact = AnrEntry {
            alias: "team",
            ..PERSON
        };
        let oversized = ["x"; MAX_PROXY_ADDRESSES + 1];
        for (tenant, segment, hidden) in [
            (8, Some("north"), false),
            (7, Some("north"), true),
            (7, Some("North"), false),
            (7, Some("south"), false),
            (7, None, false),
        ] {
            let denied = AnrEntry {
                segment,
                hidden,
                ..exact
            };
            gal.add(tenant, &denied)?;
            gal.add(
                tenant,
                &AnrEntry {
                    dn: "cn=bad\n",
                    proxy_addresses: &oversized,
                    ..denied
                },
            )?;
            gal.add(
                tenant,
                &AnrEntry {
                    dn: "cn=other",
                    ..denied
                },
            )?;
        }
        assert!(gal.resolve_anr("team", 1)?.is_empty());
        for _ in 0..MAX_CANDIDATES {
            gal.add(7, &PERSON)?;
        }
        gal.add(8, &exact)?;
        assert_eq!(gal.resolve_anr("team", 1)?, [hit(Prefix, PERSON.dn)]);
        // Count all visible rows, including duplicates and non-matches.
        let non_match = AnrEntry {
            alias: "other",
            ..PERSON
        };
        assert_eq!(gal.add(7, &non_match), Err(RankError::TooManyCandidates));
        assert_eq!(
            gal.resolve_anr("team", 1),
            Err(RankError::TooManyCandidates)
        );
        Ok(())
    }

    #[test]
    fn strips_controls_and_matches_literal_unicode_prefixes() -> Result<(), RankError> {
        let mut gal = AnrGalRanker::new(VIEWER)?;
        gal.add(
            7,
            &AnrEntry {
                display_name: "É\u{85}va Exa\0mple",
                proxy_addresses: &["smtp:tw\ro+tag@example.test"],
                ..PERSON
            },
        )?;
        for (query, rank) in [
            (" éV\na eXAMPle ", Exact),
            ("i\u{307}PEK", Exact),
            ("smi İp", Prefix),
            ("PRIM", Prefix),
            ("co\u{7f}mmon", Exact),
            ("two+TAG@", Prefix),
            ("SMTP:two+tag@example.test", Exact),
            ("TEA", Prefix),
        ] {
            assert_eq!(
                gal.resolve_anr(query, 1)?,
                [hit(rank, PERSON.dn)],
                "{query:?}"
            );
        }
        for query in ["xample", "eam", "mith", "t.o", "^Common", "example.test"] {
            assert!(gal.resolve_anr(query, 1)?.is_empty());
        }
        Ok(())
    }

    #[test]
    fn caps_raw_query_before_cleanup_even_for_zero_limit() -> Result<(), RankError> {
        let query = "é".repeat(MAX_QUERY_BYTES / 2);
        let mut gal = AnrGalRanker::new(VIEWER)?;
        gal.add(
            7,
            &AnrEntry {
                alias: &query,
                ..PERSON
            },
        )?;
        assert_eq!(gal.resolve_anr(&query, 1)?, [hit(Exact, PERSON.dn)]);
        assert!(gal.resolve_anr(&query, 0)?.is_empty());
        assert_eq!(
            gal.resolve_anr(&format!("{query}\n"), 0),
            Err(RankError::Anr(AnrError::QueryTooLong))
        );
        for input in ["", "  ", "\n\0\u{85}", " * ", "team*"] {
            assert_eq!(
                gal.resolve_anr(input, 0),
                Err(RankError::Anr(AnrError::InvalidQuery))
            );
        }
        Ok(())
    }

    #[test]
    fn result_cap_keeps_late_exact_upgrades_and_breaks_ties_by_dn() -> Result<(), RankError> {
        let dns: Vec<_> = (0..=MAX_RESULTS).map(|i| format!("cn={i:04}")).collect();
        let mut gal = AnrGalRanker::new(VIEWER)?;
        for dn in dns.iter().rev() {
            gal.add(7, &AnrEntry { dn, ..PERSON })?;
        }
        gal.add(
            7,
            &AnrEntry {
                dn: "cn=0001",
                alias: "team",
                ..PERSON
            },
        )?;
        gal.add(
            7,
            &AnrEntry {
                dn: "cn=z",
                alias: "team",
                ..PERSON
            },
        )?;
        let best = [
            hit(Exact, "cn=0001"),
            hit(Exact, "cn=z"),
            hit(Prefix, "cn=0000"),
        ];
        assert_eq!(gal.resolve_anr("team", 3)?, best);
        let all = gal.resolve_anr("team", usize::MAX)?;
        assert_eq!(all.len(), MAX_RESULTS);
        assert_eq!(all.iter().filter(|m| m.dn == "cn=0001").count(), 1);
        assert_eq!(all.last(), Some(&hit(Prefix, "cn=0098")));
        Ok(())
    }

    #[test]
    fn invalid_visible_data_never_publishes_a_partial_snapshot() -> Result<(), RankError> {
        let long = "x".repeat(MAX_LITERAL_BYTES + 1);
        let long_dn = "x".repeat(MAX_DN_BYTES + 1);
        let proxies = [long.as_str()];
        for row in [
            AnrEntry {
                dn: "cn=bad\n",
                ..PERSON
            },
            AnrEntry { dn: " ", ..PERSON },
            AnrEntry {
                dn: &long_dn,
                ..PERSON
            },
            AnrEntry {
                cn: &long,
                ..PERSON
            },
            AnrEntry {
                proxy_addresses: &proxies,
                ..PERSON
            },
        ] {
            let mut gal = AnrGalRanker::new(VIEWER)?;
            gal.add(7, &PERSON)?;
            assert_eq!(gal.add(7, &row), Err(RankError::InvalidEntry));
            assert_eq!(gal.resolve_anr("team", 1), Err(RankError::InvalidEntry));
        }
        Ok(())
    }

    #[test]
    fn bounds_proxy_work_per_row_and_across_the_snapshot() -> Result<(), RankError> {
        let mut gal = AnrGalRanker::new(VIEWER)?;
        let oversized = ["x"; MAX_PROXY_ADDRESSES + 1];
        let row = AnrEntry {
            proxy_addresses: &oversized,
            ..PERSON
        };
        assert_eq!(gal.add(7, &row), Err(RankError::TooManyProxies));

        let proxies = ["smtp:one@example.test"; MAX_PROXY_ADDRESSES];
        let row = AnrEntry {
            proxy_addresses: &proxies,
            ..PERSON
        };
        let mut gal = AnrGalRanker::new(VIEWER)?;
        for _ in 0..MAX_TOTAL_PROXIES / MAX_PROXY_ADDRESSES {
            gal.add(7, &row)?;
        }
        gal.add(8, &row)?;
        assert_eq!(gal.resolve_anr("one@", 1)?, [hit(Prefix, PERSON.dn)]);
        assert_eq!(gal.add(7, &row), Err(RankError::TooManyProxies));
        assert_eq!(gal.resolve_anr("one@", 1), Err(RankError::TooManyProxies));
        Ok(())
    }
}
