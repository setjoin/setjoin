//! Plan one literal ANR lookup before reading the directory. Derive the scope
//! from the bound principal and pass only attributes authorized for searching.
//! Apply tenant, ABP and hidden-from-GAL predicates at the source before any
//! fetch limit. The ranker rechecks them before charging the visible row budget.
#![forbid(unsafe_code)]

pub use crate::anr_gal_ranker::{
    AnrEntry, GalMatch, Scope, MAX_CANDIDATES, MAX_QUERY_BYTES, MAX_RESULTS,
};
use crate::anr_gal_ranker::{AnrGalRanker, RankError};

pub const MIN_PREFIX_CHARS: usize = 3;

/// Only scalar name and mailbox fields. Raw proxy values have shared prefixes
/// such as "SMTP:" that could match almost the entire directory.
pub const SEARCH_ATTRIBUTES: [&str; 6] = [
    "displayName",
    "cn",
    "givenName",
    "sn",
    "mail",
    "mailNickname",
];

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum PlanError {
    QueryTooLong,
    InvalidPrefix,
    PrefixTooShort,
    InvalidAttributes,
    Rank(RankError),
}

/// A single query and one shared budget across all selected attributes.
/// Discard on rebind, policy change or incomplete directory read.
pub struct AnrQueryPlan<'a> {
    viewer: Scope<'a>,
    prefix: &'a str,
    attributes: Vec<&'static str>,
    limit: usize,
    ranker: AnrGalRanker<'a>,
}

impl<'a> AnrQueryPlan<'a> {
    /// Validate even a zero-result request. As in the ANR resolver, zero
    /// requests no results. The prefix is decoded text without a wildcard.
    pub fn new(
        viewer: Scope<'a>,
        query: &'a str,
        attributes: &[&str],
        limit: usize,
    ) -> Result<Self, PlanError> {
        let ranker = AnrGalRanker::new(viewer).map_err(PlanError::Rank)?;
        if query.len() > MAX_QUERY_BYTES {
            return Err(PlanError::QueryTooLong);
        }
        if query.chars().any(|c| {
            c.is_control()
                || matches!(
                    c,
                    '*' | '?' | '(' | ')' | '\\' | '%' | '_' | '\u{061c}' | '\u{200e}' | '\u{200f}'
                        | '\u{2028}'..='\u{202e}' | '\u{2066}'..='\u{206f}' | '\u{feff}'
                )
        }) {
            return Err(PlanError::InvalidPrefix);
        }
        let prefix = query.trim();
        // Count before lowercasing so a single expanding scalar cannot pad
        // the prefix. Whitespace and punctuation contribute nothing.
        if prefix.chars().filter(|c| c.is_alphanumeric()).count() < MIN_PREFIX_CHARS {
            return Err(PlanError::PrefixTooShort);
        }
        if attributes.is_empty() || attributes.len() > SEARCH_ATTRIBUTES.len() {
            return Err(PlanError::InvalidAttributes);
        }
        let mut selected = Vec::with_capacity(attributes.len());
        for name in attributes {
            let canonical = SEARCH_ATTRIBUTES
                .into_iter()
                .find(|allowed| allowed.eq_ignore_ascii_case(name))
                .ok_or(PlanError::InvalidAttributes)?;
            if selected.contains(&canonical) {
                return Err(PlanError::InvalidAttributes);
            }
            selected.push(canonical);
        }
        Ok(Self {
            viewer,
            prefix,
            attributes: selected,
            limit: limit.min(MAX_RESULTS),
            ranker,
        })
    }

    pub fn viewer(&self) -> Scope<'a> {
        self.viewer
    }

    pub fn prefix(&self) -> &str {
        self.prefix
    }

    pub fn attributes(&self) -> &[&'static str] {
        &self.attributes
    }

    pub fn limit(&self) -> usize {
        self.limit
    }

    /// Supply the directory object's own tenant and visibility metadata.
    /// Mask unselected values before validation, split-name matching or ranking.
    /// A failed admission invalidates the whole result, even if ignored.
    pub fn add(&mut self, tenant_id: i64, row: &AnrEntry<'a>) -> Result<(), PlanError> {
        if self.limit == 0 {
            return Ok(());
        }
        let selected = |name, value| {
            if self.attributes.contains(&name) {
                value
            } else {
                ""
            }
        };
        let candidate = AnrEntry {
            dn: row.dn,
            segment: row.segment,
            hidden: row.hidden,
            display_name: selected("displayName", row.display_name),
            cn: selected("cn", row.cn),
            given_name: selected("givenName", row.given_name),
            sn: selected("sn", row.sn),
            mail: selected("mail", row.mail),
            alias: selected("mailNickname", row.alias),
            proxy_addresses: &[],
        };
        self.ranker
            .add(tenant_id, &candidate)
            .map_err(PlanError::Rank)
    }

    /// Return only the best distinct visible DNs, with exact hits first.
    pub fn finish(self) -> Result<Vec<GalMatch>, PlanError> {
        self.ranker
            .resolve_anr(self.prefix, self.limit)
            .map_err(PlanError::Rank)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::address_list_eval::MAX_LITERAL_BYTES;
    use crate::anr_gal_ranker::MatchRank;

    const VIEWER: Scope<'static> = Scope {
        tenant_id: 7,
        abp_segment: Some("north"),
    };
    const PERSON: AnrEntry<'static> = AnrEntry {
        dn: "cn=person",
        segment: VIEWER.abp_segment,
        hidden: false,
        display_name: "Alice Smith",
        cn: "Common",
        given_name: "Alice",
        sn: "Smith",
        mail: "primary@example.test",
        alias: "team",
        proxy_addresses: &["SMTP:private@example.test"],
    };

    #[test]
    fn counts_letters_and_digits_before_case_expansion_and_after_trimming() -> Result<(), PlanError>
    {
        for query in ["", "    ", " a ", "张三", "İx", "A  B", "...", "ab\u{200b}"] {
            assert_eq!(
                AnrQueryPlan::new(VIEWER, query, &["cn"], 0).err(),
                Some(PlanError::PrefixTooShort)
            );
        }
        let mut plan = AnrQueryPlan::new(VIEWER, " 张三丰 ", &["cn"], 1)?;
        assert_eq!(plan.prefix(), "张三丰");
        plan.add(
            7,
            &AnrEntry {
                cn: "张三丰",
                ..PERSON
            },
        )?;
        assert_eq!(plan.finish()?.len(), 1);
        Ok(())
    }

    #[test]
    fn rejects_patterns_controls_and_oversize_raw_input_even_at_zero_limit() -> Result<(), PlanError>
    {
        for query in [
            "*", "ali*", "?ali", "ali%", "_ali", "(ali)", r"ali\2a", "ali\0", "\tali",
        ] {
            assert_eq!(
                AnrQueryPlan::new(VIEWER, query, &["cn"], 0).err(),
                Some(PlanError::InvalidPrefix)
            );
        }
        let query = "é".repeat(MAX_QUERY_BYTES / 2);
        let mut plan = AnrQueryPlan::new(VIEWER, &query, &["cn"], 0)?;
        plan.add(
            7,
            &AnrEntry {
                cn: &query,
                ..PERSON
            },
        )?;
        assert!(plan.finish()?.is_empty());
        assert_eq!(
            AnrQueryPlan::new(VIEWER, &format!("{query} "), &["cn"], 0).err(),
            Some(PlanError::QueryTooLong)
        );
        Ok(())
    }

    #[test]
    fn rejects_separators_and_direction_controls_before_trimming() {
        for c in ['\u{061c}', '\u{200e}', '\u{200f}', '\u{feff}']
            .into_iter()
            .chain('\u{2028}'..='\u{202e}')
            .chain('\u{2066}'..='\u{206f}')
        {
            for query in [format!("al{c}i"), format!("ali{c}")] {
                assert_eq!(
                    AnrQueryPlan::new(VIEWER, &query, &["cn"], 0).err(),
                    Some(PlanError::InvalidPrefix)
                );
            }
        }
    }

    #[test]
    fn requires_explicit_distinct_search_attributes() {
        for attributes in [
            &[][..],
            &["*"],
            &["mail", "MAIL"],
            &["cn", "userPassword"],
            &["mail;binary"],
            &["proxyAddresses"],
            &["cn"; SEARCH_ATTRIBUTES.len() + 1],
        ] {
            assert_eq!(
                AnrQueryPlan::new(VIEWER, "ali", attributes, 1).err(),
                Some(PlanError::InvalidAttributes)
            );
        }
    }

    #[test]
    fn matches_only_selected_fields_including_split_names() -> Result<(), PlanError> {
        for (attribute, query) in [
            ("displayName", "alice sm"),
            ("cn", "com"),
            ("givenName", "ALI"),
            ("sn", "smi"),
            ("mail", "pri"),
            ("mailNickname", "tea"),
        ] {
            let mut plan = AnrQueryPlan::new(VIEWER, query, &[&attribute.to_uppercase()], 1)?;
            assert_eq!(plan.attributes(), [attribute]);
            plan.add(7, &PERSON)?;
            assert_eq!(plan.finish()?.len(), 1, "{attribute}");
        }
        for (query, attributes) in [
            ("smi ali", &["givenName"][..]),
            ("ali", &["mail"]),
            ("ice", &SEARCH_ATTRIBUTES),
            ("smtp", &SEARCH_ATTRIBUTES),
            ("private", &SEARCH_ATTRIBUTES),
        ] {
            let mut plan = AnrQueryPlan::new(VIEWER, query, attributes, 1)?;
            plan.add(7, &PERSON)?;
            assert!(plan.finish()?.is_empty());
        }
        let mut plan = AnrQueryPlan::new(VIEWER, "smi ali", &["sn", "givenName"], 1)?;
        plan.add(7, &PERSON)?;
        assert_eq!(plan.finish()?.len(), 1);
        Ok(())
    }

    #[test]
    fn requires_bound_tenant_and_exact_abp_before_admission() -> Result<(), PlanError> {
        for (tenant_id, abp_segment) in [
            (0, Some("north")),
            (-1, Some("north")),
            (7, None),
            (7, Some("*")),
        ] {
            let viewer = Scope {
                tenant_id,
                abp_segment,
            };
            assert_eq!(
                AnrQueryPlan::new(viewer, "ali", &["cn"], 1).err(),
                Some(PlanError::Rank(RankError::InvalidScope))
            );
        }
        let mut plan = AnrQueryPlan::new(VIEWER, "ali", &["givenName"], 1)?;
        assert_eq!(plan.viewer(), VIEWER);
        for (tenant, segment, hidden) in [
            (8, Some("north"), false),
            (7, Some("North"), false),
            (7, None, false),
            (7, Some("north"), true),
        ] {
            let denied = AnrEntry {
                segment,
                hidden,
                given_name: "ali",
                ..PERSON
            };
            plan.add(tenant, &denied)?;
            plan.add(tenant, &AnrEntry { dn: "", ..denied })?;
        }
        for _ in 0..MAX_CANDIDATES {
            plan.add(7, &PERSON)?;
        }
        assert_eq!(
            plan.finish()?,
            [GalMatch {
                rank: MatchRank::Prefix,
                dn: PERSON.dn.to_owned()
            }]
        );
        Ok(())
    }

    #[test]
    fn one_result_cap_across_attributes_preserves_late_exact_matches() -> Result<(), PlanError> {
        let dns: Vec<_> = (0..=MAX_RESULTS).map(|i| format!("cn={i:03}")).collect();
        for (requested, expected) in [(1, 1), (usize::MAX, MAX_RESULTS)] {
            let mut plan = AnrQueryPlan::new(VIEWER, "ali", &SEARCH_ATTRIBUTES, requested)?;
            assert_eq!(plan.limit(), expected);
            for dn in &dns {
                plan.add(7, &AnrEntry { dn, ..PERSON })?;
            }
            plan.add(
                7,
                &AnrEntry {
                    alias: "ali",
                    ..PERSON
                },
            )?;
            let hits = plan.finish()?;
            assert_eq!(hits.len(), expected);
            assert_eq!(
                hits.first(),
                Some(&GalMatch {
                    rank: MatchRank::Exact,
                    dn: PERSON.dn.to_owned()
                })
            );
        }
        Ok(())
    }

    #[test]
    fn visible_overflow_or_invalid_data_cannot_publish_partial_hits() -> Result<(), PlanError> {
        let oversized = "a".repeat(MAX_LITERAL_BYTES + 1);
        let row = AnrEntry {
            cn: &oversized,
            ..PERSON
        };
        let mut plan = AnrQueryPlan::new(VIEWER, "ali", &["givenName"], 1)?;
        for _ in 0..MAX_CANDIDATES {
            plan.add(7, &row)?;
        }
        let overflow = PlanError::Rank(RankError::TooManyCandidates);
        assert_eq!(plan.add(7, &PERSON), Err(overflow));
        assert_eq!(plan.finish(), Err(overflow));

        let mut plan = AnrQueryPlan::new(VIEWER, "ali", &["givenName", "cn"], 1)?;
        plan.add(7, &PERSON)?;
        let invalid = PlanError::Rank(RankError::InvalidEntry);
        assert_eq!(plan.add(7, &row), Err(invalid));
        assert_eq!(plan.finish(), Err(invalid));
        Ok(())
    }
}
