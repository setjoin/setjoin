//! In-memory Exchange directory queries for one authenticated viewer.
//! Obtain the scope from the bound identity and policy assignment, never from
//! search input. Supply trusted directory metadata and already authorized
//! candidates. The listener remains responsible for the LDAP base and scope.
#![forbid(unsafe_code)]

pub use crate::address_list_eval::Scope;
use crate::{
    address_list_eval as list, anr_resolver as anr, dynamic_dl_eval as dl, gal_filter as gal,
};
use ldap3_proto::proto::{
    LdapFilter, LdapPartialAttribute, LdapSearchRequest, LdapSearchResultEntry, LdapSubstringFilter,
};
use std::collections::BTreeSet;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum DirectoryError {
    InvalidTenant,
    InvalidSegment,
    ListNotVisible,
    Gal(gal::GalSearchError),
    Anr(anr::AnrError),
    AddressList(list::EvalError),
    DynamicList(dl::ExpansionError),
}

/// GAL and ANR rows carry a segment but lack a tenant. Bind each row (including
/// each referenced group) to its own directory tenant before querying.
pub struct TenantRow<T> {
    pub tenant_id: i64,
    pub row: T,
}

pub struct GalEntry<'a> {
    pub object: TenantRow<gal::GalObject<'a>>,
    pub attributes: &'a [LdapPartialAttribute],
    pub member_of: &'a [TenantRow<gal::GalObject<'a>>],
}

pub struct AddressList<'a> {
    pub scope: Scope<'a>,
    pub hidden: bool,
    pub kind: list::ListKind,
    pub filter: list::RecipientFilter<'a>,
}

pub struct DynamicList<'a> {
    /// Group and recipient tenant IDs must use the canonical decimal spelling
    /// of the directory tenant ID. For example, "07" is distinct from "7".
    pub group: &'a dl::DynamicGroup<'a>,
    pub hidden: bool,
}

/// All four operations share the same immutable, validated viewer scope.
pub struct AbpDirectoryEngine<'a> {
    viewer: Scope<'a>,
    dl_tenant: String,
}

impl<'a> AbpDirectoryEngine<'a> {
    pub fn new(viewer: Scope<'a>) -> Result<Self, DirectoryError> {
        if viewer.tenant_id <= 0 {
            return Err(DirectoryError::InvalidTenant);
        }
        let segment = viewer.abp_segment.ok_or(DirectoryError::InvalidSegment)?;
        if segment.is_empty()
            || segment.trim() != segment
            || segment.contains('*')
            || segment.contains(char::is_control)
        {
            return Err(DirectoryError::InvalidSegment);
        }
        Ok(Self {
            viewer,
            dl_tenant: viewer.tenant_id.to_string(),
        })
    }

    fn visible(&self, tenant_id: i64, segment: Option<&str>, hidden: bool) -> bool {
        !hidden && tenant_id == self.viewer.tenant_id && segment == self.viewer.abp_segment
    }

    /// Match UTF-8 text case-insensitively before projecting, so selectors and
    /// types-only requests cannot change membership. A positive LDAP size
    /// limit can lower the page cap. A negative size returns no entries.
    pub fn search_gal(
        &self,
        request: &LdapSearchRequest,
        candidates: &[GalEntry<'_>],
        limit: usize,
    ) -> Result<Vec<LdapSearchResultEntry>, DirectoryError> {
        let search =
            gal::GalSearch::new(self.viewer.abp_segment, request).map_err(DirectoryError::Gal)?;
        let limit = limit.min(list::MAX_PAGE_SIZE);
        let limit = match usize::try_from(request.sizelimit) {
            Ok(0) => limit,
            Ok(size) => limit.min(size),
            Err(_) => 0,
        };
        let visible = |object: &TenantRow<gal::GalObject<'_>>| {
            self.visible(object.tenant_id, object.row.segment, object.row.hidden)
        };
        Ok(candidates
            .iter()
            .filter(|entry| visible(&entry.object))
            .filter_map(|entry| {
                let groups: Vec<_> = entry
                    .member_of
                    .iter()
                    .filter(|group| visible(group))
                    .map(|group| gal::GalObject {
                        dn: group.row.dn,
                        segment: group.row.segment,
                        hidden: group.row.hidden,
                    })
                    .collect();
                if !matches_filter(&request.filter, entry.attributes, &groups) {
                    return None;
                }
                search.project_entry(&entry.object.row, entry.attributes, &groups)
            })
            .take(limit)
            .collect())
    }

    /// Restrict candidates before ranking, deduplication or truncation.
    pub fn resolve_anr<'r>(
        &self,
        query: &str,
        candidates: &[TenantRow<anr::AnrEntry<'r>>],
        limit: usize,
    ) -> Result<Vec<anr::AnrMatch<'r>>, DirectoryError> {
        let segment = self.viewer.abp_segment;
        let limit = limit.min(anr::MAX_RESULTS);
        // Validate even an empty directory or a zero limit before scanning.
        let mut best = anr::resolve_anr(segment, query, &[], limit).map_err(DirectoryError::Anr)?;
        if limit == 0 {
            return Ok(best);
        }
        let mut visible = candidates
            .iter()
            .filter(|entry| self.visible(entry.tenant_id, entry.row.segment, entry.row.hidden))
            .map(|entry| entry.row);
        // The resolver takes a slice. Bound the temporary copy and merge only
        // the best distinct DNs from each batch, including late rank upgrades.
        let mut batch = Vec::new();
        loop {
            batch.extend(visible.by_ref().take(anr::MAX_RESULTS));
            if batch.is_empty() {
                break;
            }
            let matches =
                anr::resolve_anr(segment, query, &batch, limit).map_err(DirectoryError::Anr)?;
            batch.clear();
            if best.is_empty() {
                best = matches;
                continue;
            }
            if matches.is_empty() {
                continue;
            }
            best.extend(matches);
            best.sort_unstable();
            let mut seen = BTreeSet::new();
            best.retain(|entry| seen.insert(entry.dn));
            best.truncate(limit);
        }
        Ok(best)
    }

    pub fn evaluate_address_list<'r>(
        &self,
        address_list: &AddressList<'_>,
        recipients: &[list::Recipient<'r>],
        limit: usize,
    ) -> Result<Vec<list::Recipient<'r>>, DirectoryError> {
        if address_list.hidden || address_list.scope != self.viewer {
            return Err(DirectoryError::ListNotVisible);
        }
        list::evaluate(
            self.viewer,
            address_list.kind,
            &address_list.filter,
            recipients,
            limit,
        )
        .map_err(DirectoryError::AddressList)
    }

    pub fn expand_dynamic_dl<'r>(
        &self,
        dynamic_list: &DynamicList<'_>,
        recipients: &[dl::Recipient<'r>],
        limit: usize,
    ) -> Result<Vec<&'r str>, DirectoryError> {
        let viewer = dl::Scope {
            tenant_id: &self.dl_tenant,
            abp_segment: self.viewer.abp_segment,
        };
        if dynamic_list.hidden || dynamic_list.group.scope != viewer {
            return Err(DirectoryError::ListNotVisible);
        }
        dl::expand(viewer, dynamic_list.group, recipients, limit)
            .map_err(DirectoryError::DynamicList)
    }
}

// GalSearch validates the entire tree and bounds recursion before matching.
// Raw memberOf attributes cannot be trusted even for a presence test.
fn matches_filter(
    filter: &LdapFilter,
    attributes: &[LdapPartialAttribute],
    groups: &[gal::GalObject<'_>],
) -> bool {
    let matches = |child| matches_filter(child, attributes, groups);
    let name = match filter {
        LdapFilter::And(children) => return children.iter().all(matches),
        LdapFilter::Or(children) => return children.iter().any(matches),
        LdapFilter::Not(child) => return !matches(child),
        LdapFilter::Present(name)
        | LdapFilter::Equality(name, _)
        | LdapFilter::Substring(name, _) => name,
        _ => return false,
    };
    let matches_value = |value: &str| match filter {
        LdapFilter::Substring(_, parts) => matches_substring(value, parts),
        LdapFilter::Equality(_, expected) => value.to_lowercase() == expected.to_lowercase(),
        _ => matches!(filter, LdapFilter::Present(_)),
    };
    if name.eq_ignore_ascii_case("memberOf") {
        return groups.iter().any(|group| matches_value(group.dn));
    }
    attributes
        .iter()
        .filter(|attr| attr.atype.eq_ignore_ascii_case(name))
        .flat_map(|attr| &attr.vals)
        .filter_map(|value| std::str::from_utf8(value).ok())
        .any(matches_value)
}

fn matches_substring(value: &str, parts: &LdapSubstringFilter) -> bool {
    let folded = value.to_lowercase();
    let mut rest = folded.as_str();
    if let Some(initial) = &parts.initial {
        let Some(suffix) = rest.strip_prefix(&initial.to_lowercase()) else {
            return false;
        };
        rest = suffix;
    }
    for part in &parts.any {
        let Some((_, suffix)) = rest.split_once(&part.to_lowercase()) else {
            return false;
        };
        rest = suffix;
    }
    parts
        .final_
        .as_ref()
        .is_none_or(|end| rest.ends_with(&end.to_lowercase()))
}

#[cfg(test)]
mod tests {
    use super::*;
    use ldap3_proto::proto::{LdapDerefAliases, LdapSearchScope};

    const VIEWER: Scope<'static> = Scope {
        tenant_id: 7,
        abp_segment: Some("east"),
    };
    // Change only one dimension at a time. Reuse the same segment across
    // tenants, and include a case-only policy difference within the tenant.
    const DENIED: [(Scope<'static>, bool); 4] = [
        (
            Scope {
                tenant_id: 8,
                ..VIEWER
            },
            false,
        ),
        (
            Scope {
                abp_segment: Some("East"),
                ..VIEWER
            },
            false,
        ),
        (
            Scope {
                abp_segment: None,
                ..VIEWER
            },
            false,
        ),
        (VIEWER, true),
    ];

    #[test]
    fn no_engine_without_a_valid_viewer() {
        for tenant_id in [0, -1] {
            assert!(matches!(
                AbpDirectoryEngine::new(Scope {
                    tenant_id,
                    ..VIEWER
                }),
                Err(DirectoryError::InvalidTenant)
            ));
        }
        for abp_segment in [
            None,
            Some(""),
            Some(" east"),
            Some("east "),
            Some("e*"),
            Some("ea\tst"),
        ] {
            assert!(matches!(
                AbpDirectoryEngine::new(Scope {
                    abp_segment,
                    ..VIEWER
                }),
                Err(DirectoryError::InvalidSegment)
            ));
        }
    }

    fn request(filter: LdapFilter) -> LdapSearchRequest {
        LdapSearchRequest {
            base: String::new(),
            scope: LdapSearchScope::Subtree,
            aliases: LdapDerefAliases::Never,
            sizelimit: 0,
            timelimit: 0,
            typesonly: false,
            filter,
            attrs: vec!["memberOf".into()],
        }
    }

    fn object(
        scope: Scope<'static>,
        hidden: bool,
        dn: &'static str,
    ) -> TenantRow<gal::GalObject<'static>> {
        TenantRow {
            tenant_id: scope.tenant_id,
            row: gal::GalObject {
                dn,
                segment: scope.abp_segment,
                hidden,
            },
        }
    }

    #[test]
    fn gal_scopes_entries_and_memberships_before_matching() -> Result<(), DirectoryError> {
        let engine = AbpDirectoryEngine::new(VIEWER)?;
        let attributes = [
            LdapPartialAttribute {
                atype: "CN".into(),
                vals: vec![b"Ada Lovelace".to_vec()],
            },
            LdapPartialAttribute {
                atype: "memberOf".into(),
                vals: vec![b"cn=private".to_vec()],
            },
        ];
        for (scope, hidden) in DENIED {
            let groups = [
                object(scope, hidden, "cn=private"),
                object(VIEWER, false, "cn=staff"),
            ];
            let entries = [
                GalEntry {
                    object: object(scope, hidden, "cn=other"),
                    attributes: &attributes,
                    member_of: &groups,
                },
                GalEntry {
                    object: object(VIEWER, false, "cn=ada"),
                    attributes: &attributes,
                    member_of: &groups,
                },
            ];
            let private = LdapFilter::Equality("MEMBEROF".into(), "cn=private".into());
            let mut query = request(LdapFilter::And(vec![
                LdapFilter::Substring("cn".into(), "a*love*ce".into()),
                LdapFilter::Present("memberOf".into()),
                LdapFilter::Not(Box::new(private.clone())),
            ]));
            for limit in [1, usize::MAX] {
                assert_eq!(
                    engine.search_gal(&query, &entries, limit)?,
                    [LdapSearchResultEntry {
                        dn: "cn=ada".into(),
                        attributes: vec![LdapPartialAttribute {
                            atype: "memberOf".into(),
                            vals: vec![b"cn=staff".to_vec()],
                        }],
                    }]
                );
            }
            query.filter = private;
            query.attrs = vec!["1.1".into()];
            assert!(engine.search_gal(&query, &entries, 1)?.is_empty());
        }
        Ok(())
    }

    #[test]
    fn gal_presence_and_types_only_ignore_invisible_groups() -> Result<(), DirectoryError> {
        let engine = AbpDirectoryEngine::new(VIEWER)?;
        let groups = DENIED.map(|(scope, hidden)| object(scope, hidden, "cn=private"));
        let attributes = [
            LdapPartialAttribute {
                atype: "memberOf".into(),
                vals: vec![b"cn=private".to_vec()],
            },
            LdapPartialAttribute {
                atype: "cn".into(),
                vals: vec![b"Ada".to_vec()],
            },
        ];
        let entries = ["cn=first", "cn=second"].map(|dn| GalEntry {
            object: object(VIEWER, false, dn),
            attributes: &attributes,
            member_of: &groups,
        });
        let mut query = request(LdapFilter::Present("memberOf".into()));
        query.typesonly = true;
        query.sizelimit = 1;
        assert!(engine.search_gal(&query, &entries, 2)?.is_empty());
        query.filter = LdapFilter::Or(vec![
            query.filter,
            LdapFilter::Equality("CN".into(), "ada".into()),
        ]);
        assert_eq!(
            engine.search_gal(&query, &entries, 2)?,
            [LdapSearchResultEntry {
                dn: "cn=first".into(),
                attributes: vec![],
            }]
        );
        Ok(())
    }

    const PERSON: anr::AnrEntry<'static> = anr::AnrEntry {
        dn: "cn=ada",
        segment: VIEWER.abp_segment,
        hidden: false,
        display_name: "Ada Lovelace",
        cn: "",
        given_name: "",
        sn: "",
        mail: "",
        proxy_addresses: &[],
        alias: "",
    };

    #[test]
    fn anr_invisible_matches_cannot_change_rank() -> Result<(), DirectoryError> {
        let engine = AbpDirectoryEngine::new(VIEWER)?;
        let person = PERSON;
        for (scope, hidden) in DENIED {
            for dn in ["cn=other", person.dn] {
                let entries = [
                    TenantRow {
                        tenant_id: scope.tenant_id,
                        row: anr::AnrEntry {
                            dn,
                            segment: scope.abp_segment,
                            hidden,
                            alias: "ada",
                            ..person
                        },
                    },
                    TenantRow {
                        tenant_id: VIEWER.tenant_id,
                        row: person,
                    },
                ];
                for limit in [1, usize::MAX] {
                    assert_eq!(
                        engine.resolve_anr("ada", &entries, limit)?,
                        [anr::AnrMatch {
                            rank: anr::MatchRank::Prefix,
                            dn: person.dn,
                        }]
                    );
                }
            }
        }
        Ok(())
    }

    #[test]
    fn anr_merges_late_exact_matches_by_dn() -> Result<(), DirectoryError> {
        let engine = AbpDirectoryEngine::new(VIEWER)?;
        let mut entries: Vec<_> = (0..anr::MAX_RESULTS)
            .map(|_| TenantRow {
                tenant_id: VIEWER.tenant_id,
                row: PERSON,
            })
            .collect();
        for (tenant_id, dn) in [(8, "cn=foreign"), (7, "cn=zoe"), (7, PERSON.dn)] {
            entries.push(TenantRow {
                tenant_id,
                row: anr::AnrEntry {
                    dn,
                    alias: "ada",
                    ..PERSON
                },
            });
        }
        let ada = anr::AnrMatch {
            rank: anr::MatchRank::Exact,
            dn: PERSON.dn,
        };
        assert_eq!(engine.resolve_anr("ada", &entries, 1)?, [ada]);
        assert_eq!(
            engine.resolve_anr("ada", &entries, usize::MAX)?,
            [
                ada,
                anr::AnrMatch {
                    dn: "cn=zoe",
                    ..ada
                }
            ]
        );
        Ok(())
    }

    #[test]
    fn address_list_checks_definition_and_recipients_before_paging() -> Result<(), DirectoryError> {
        let engine = AbpDirectoryEngine::new(VIEWER)?;
        let room = list::Recipient {
            display_name: "West",
            primary_smtp_address: "west@example.test",
            id: 2,
            scope: VIEWER,
            hidden: false,
            recipient_type: list::RecipientType::RoomMailbox,
            department: None,
            office: Some("HQ"),
        };
        for (scope, hidden) in DENIED {
            let rows = [
                list::Recipient {
                    display_name: "First",
                    id: 1,
                    scope,
                    hidden,
                    ..room
                },
                room,
            ];
            let mut rooms = AddressList {
                scope: VIEWER,
                hidden: false,
                kind: list::ListKind::RoomList,
                filter: list::RecipientFilter::Office("hq"),
            };
            for limit in [1, usize::MAX] {
                assert_eq!(engine.evaluate_address_list(&rooms, &rows, limit)?, [room]);
            }
            rooms.scope = scope;
            rooms.hidden = hidden;
            rooms.filter = list::RecipientFilter::Or(&[]);
            assert_eq!(
                engine.evaluate_address_list(&rooms, &rows, 1),
                Err(DirectoryError::ListNotVisible)
            );
        }
        Ok(())
    }

    #[test]
    fn dynamic_overrides_cannot_bypass_visibility() -> Result<(), DirectoryError> {
        let engine = AbpDirectoryEngine::new(VIEWER)?;
        let viewer = dl::Scope {
            tenant_id: "7",
            abp_segment: VIEWER.abp_segment,
        };
        let person = dl::Recipient {
            id: "ada",
            scope: viewer,
            hidden: false,
            kind: dl::RecipientKind::Individual,
            ou: "",
            department: "Research",
            company: "",
            title: "",
            custom_attributes: &[],
        };
        for (scope, hidden) in DENIED {
            let tenant = scope.tenant_id.to_string();
            let denied = dl::Scope {
                tenant_id: &tenant,
                abp_segment: scope.abp_segment,
            };
            let mut group = dl::DynamicGroup {
                id: "team",
                scope: viewer,
                predicates: &[dl::Predicate::Exact(dl::Attribute::Department, "Research")],
                include: ["other", "nested"].into(),
                exclude: Default::default(),
            };
            let other = dl::Recipient {
                id: "other",
                scope: denied,
                hidden,
                ..person
            };
            let rows = [
                other,
                dl::Recipient {
                    id: "nested",
                    kind: dl::RecipientKind::Group,
                    ..other
                },
                person,
            ];
            let list = DynamicList {
                group: &group,
                hidden: false,
            };
            assert_eq!(engine.expand_dynamic_dl(&list, &rows, 1)?, ["ada"]);
            assert_eq!(
                engine.expand_dynamic_dl(&list, &rows, 0),
                Err(DirectoryError::DynamicList(
                    dl::ExpansionError::MemberLimitExceeded
                ))
            );

            group.scope = denied;
            group.include.insert("team");
            assert_eq!(
                engine.expand_dynamic_dl(
                    &DynamicList {
                        group: &group,
                        hidden
                    },
                    &rows,
                    1
                ),
                Err(DirectoryError::ListNotVisible)
            );
        }
        Ok(())
    }

    #[test]
    fn dynamic_group_tenant_ids_are_not_coerced() -> Result<(), DirectoryError> {
        let engine = AbpDirectoryEngine::new(VIEWER)?;
        let group = dl::DynamicGroup {
            id: "team",
            scope: dl::Scope {
                tenant_id: "07",
                abp_segment: VIEWER.abp_segment,
            },
            predicates: &[],
            include: Default::default(),
            exclude: Default::default(),
        };
        let list = DynamicList {
            group: &group,
            hidden: false,
        };
        assert_eq!(
            engine.expand_dynamic_dl(&list, &[], 1),
            Err(DirectoryError::ListNotVisible)
        );
        Ok(())
    }

    #[test]
    fn validation_errors_survive_empty_inputs_and_zero_limits() -> Result<(), DirectoryError> {
        let engine = AbpDirectoryEngine::new(VIEWER)?;
        let query = request(LdapFilter::Present("tenant".into()));
        assert_eq!(
            engine.search_gal(&query, &[], 0),
            Err(DirectoryError::Gal(
                gal::GalSearchError::UnsupportedAttribute
            ))
        );
        assert_eq!(
            engine.resolve_anr("*", &[], 0),
            Err(DirectoryError::Anr(anr::AnrError::InvalidQuery))
        );
        let list = AddressList {
            scope: VIEWER,
            hidden: false,
            kind: list::ListKind::GlobalAddressList,
            filter: list::RecipientFilter::Or(&[]),
        };
        assert_eq!(
            engine.evaluate_address_list(&list, &[], 0),
            Err(DirectoryError::AddressList(list::EvalError::EmptyGroup))
        );
        Ok(())
    }
}
