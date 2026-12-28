//! LDAP projection of one live, resolved directory-sync AbpSegment (#1566).
//! The host supplies the bound identity and directory-authorized rows from
//! the same snapshot. Never derive policy, list IDs or grants from LDAP.
#![forbid(unsafe_code)]

use crate::{
    abp_directory_engine::{GalEntry, TenantRow},
    address_list_eval::{RecipientType, Scope, MAX_PAGE_SIZE},
    attr_redaction_acl::{AclError, ReadGrants, RedactionAcl, MAX_GROUPS},
    gal_filter::GalObject,
    search_base_scope_guard::{SearchBaseScopeGuard, SearchTarget},
    search_timeout_guard::SearchPrincipal,
};
use ldap3_proto::proto::{
    LdapPartialAttribute, LdapSearchRequest, LdapSearchResultEntry, LdapSearchScope,
};

/// The three list references from the successfully resolved policy.
#[derive(Clone, Copy)]
pub struct AddressBookPolicy {
    pub tenant_id: i64,
    pub id: i64,
    pub global_address_list_id: i64,
    pub room_list_id: i64,
    pub offline_address_book_id: i64,
}

/// The server selects the view independently of the LDAP base and filter.
/// A publication must carry its own scope even when policies share a book.
#[derive(Clone, Copy)]
pub enum View {
    Gal,
    /// Only rooms qualify. Distribution groups are outside this view, so
    /// `memberOf` is absent for both filtering and projection.
    RoomList {
        list_id: i64,
    },
    OfflineAddressBook {
        tenant_id: i64,
        abp_id: i64,
        book_id: i64,
    },
}

/// Project only positive decisions from the resolved segment. Raw directory
/// list IDs have not passed enabled-list and recipient-filter checks.
#[derive(Clone, Copy, Default)]
pub struct Membership {
    /// GAL ID for a filter_gal result.
    pub gal: Option<i64>,
    /// Room list ID for a filter_room_list result.
    pub room_list: Option<i64>,
    /// Publication's book ID after can_view_oab succeeds.
    pub oab: Option<i64>,
}

#[derive(Clone, Copy)]
pub struct Recipient<'a> {
    pub tenant_id: i64,
    pub id: i64,
    pub abp_id: Option<i64>,
    /// Supply a canonical CN or UID leaf under a public OU, including for groups.
    pub dn: &'a str,
    pub hidden: bool,
    pub kind: RecipientType,
    pub membership: Membership,
}

pub struct Entry<'a> {
    pub recipient: Recipient<'a>,
    pub attributes: &'a [LdapPartialAttribute],
    pub member_of: &'a [Recipient<'a>],
    pub grants: ReadGrants,
}

/// Keep references lazy so generation checks can precede the visible group
/// limit without allocating a second directory or truncating raw links.
pub(super) struct SearchRow<'a, G> {
    pub recipient: Recipient<'a>,
    pub attributes: &'a [LdapPartialAttribute],
    pub member_of: G,
    pub grants: ReadGrants,
}

pub struct AbpFilter<'a> {
    principal: SearchPrincipal,
    policy: AddressBookPolicy,
    segment: String,
    scope: SearchBaseScopeGuard<'a>,
}

impl<'a> AbpFilter<'a> {
    /// Bind once per operation. Missing or unresolved assignments deny access.
    pub fn new(
        principal: Option<SearchPrincipal>,
        assigned_policy_id: Option<i64>,
        policy: AddressBookPolicy,
        domain: &'a str,
    ) -> Result<Self, AclError> {
        Self::with_root(principal, assigned_policy_id, policy, domain, domain)
    }

    pub(super) fn with_root(
        principal: Option<SearchPrincipal>,
        assigned_policy_id: Option<i64>,
        policy: AddressBookPolicy,
        domain: &'a str,
        root: &'a str,
    ) -> Result<Self, AclError> {
        let principal = principal.ok_or(AclError::InvalidScope)?;
        let gal = policy.global_address_list_id;
        let rooms = policy.room_list_id;
        let book = policy.offline_address_book_id;
        if principal.user_id <= 0
            || principal.tenant_id != policy.tenant_id
            || assigned_policy_id != Some(policy.id)
            || policy.id <= 0
            || gal <= 0
            || rooms <= 0
            || book <= 0
            || gal == rooms
            || gal == book
            || rooms == book
        {
            return Err(AclError::InvalidScope);
        }
        let scope = SearchBaseScopeGuard::new(policy.tenant_id, domain, root)
            .map_err(|_| AclError::InvalidScope)?;
        Ok(Self {
            principal,
            policy,
            segment: policy.id.to_string(),
            scope,
        })
    }

    fn visible(&self, view: View, row: Recipient<'_>) -> bool {
        let policy = self.policy;
        if row.tenant_id != policy.tenant_id
            || row.abp_id != Some(policy.id)
            || row.id <= 0
            || row.hidden
            || row.membership.gal != Some(policy.global_address_list_id)
        {
            return false;
        }
        match view {
            View::Gal => true,
            View::RoomList { list_id } => {
                list_id == policy.room_list_id
                    && row.kind == RecipientType::RoomMailbox
                    && row.membership.room_list == Some(list_id)
            }
            View::OfflineAddressBook {
                tenant_id,
                abp_id,
                book_id,
            } => {
                tenant_id == policy.tenant_id
                    && abp_id == policy.id
                    && book_id == policy.offline_address_book_id
                    && row.membership.oab == Some(book_id)
            }
        }
    }

    /// Only attach the engine's opaque segment after checking this row's
    /// tenant, assignment and effective memberships.
    fn object<'r>(&'r self, view: View, row: Recipient<'r>) -> Option<TenantRow<GalObject<'r>>> {
        self.visible(view, row).then_some(TenantRow {
            tenant_id: row.tenant_id,
            row: GalObject {
                dn: row.dn,
                segment: Some(&self.segment),
                hidden: row.hidden,
            },
        })
    }

    /// Apply all visibility checks before matching, projection and limiting.
    /// Supply one row per canonical DN, in directory order, before paging.
    pub fn search(
        &self,
        view: View,
        request: &LdapSearchRequest,
        entries: &[Entry<'_>],
        limit: usize,
    ) -> Result<Vec<LdapSearchResultEntry>, AclError> {
        let rows = entries.iter().map(|entry| SearchRow {
            recipient: entry.recipient,
            attributes: entry.attributes,
            member_of: entry.member_of.iter().copied(),
            grants: entry.grants,
        });
        self.search_rows(view, request, rows, limit)
    }

    pub(super) fn search_rows<'r, G: Iterator<Item = Recipient<'r>>>(
        &self,
        view: View,
        request: &LdapSearchRequest,
        mut entries: impl Iterator<Item = SearchRow<'r, G>>,
        limit: usize,
    ) -> Result<Vec<LdapSearchResultEntry>, AclError> {
        // Request errors must be independent of whether the base DN is in scope.
        let viewer = Scope {
            tenant_id: self.principal.tenant_id,
            abp_segment: Some(&self.segment),
        };
        let acl = RedactionAcl::new(viewer, request)?;
        let Ok(SearchTarget::Directory(window)) = self.scope.admit(Some(self.principal), request)
        else {
            return Ok(Vec::new());
        };
        let mut cap = limit.min(MAX_PAGE_SIZE);
        if let Ok(size @ 1..) = usize::try_from(request.sizelimit) {
            cap = cap.min(size);
        }
        if request.scope == LdapSearchScope::Base {
            cap = cap.min(1);
        }
        let mut matches = Vec::new();
        while matches.len() < cap {
            let Some(entry) = entries.next() else {
                break;
            };
            let Some(object) = self.object(view, entry.recipient) else {
                continue;
            };
            if !window.contains_leaf(object.tenant_id, object.row.dn) {
                continue;
            }
            // Invisible links must not consume the ACL budget or cause an
            // error. Pass one excess visible link so the ACL rejects overflow.
            let groups: Vec<_> = entry
                .member_of
                .filter(|group| group.kind == RecipientType::DistributionGroup)
                .filter_map(|group| self.object(view, group))
                .filter(|group| self.scope.contains_leaf(group.tenant_id, group.row.dn))
                .take(if entry.grants.member_of {
                    MAX_GROUPS + 1
                } else {
                    0
                })
                .collect();
            let candidate = GalEntry {
                object,
                attributes: entry.attributes,
                member_of: &groups,
            };
            if let Some(result) = acl.evaluate(candidate, entry.grants)? {
                matches.push(result);
            }
        }
        Ok(matches)
    }

    /// Base-object probes use the same search and projection as enumeration.
    /// Map None to the ordinary absent response with no matched DN or hint.
    pub fn lookup_dn(
        &self,
        view: View,
        request: &LdapSearchRequest,
        entries: &[Entry<'_>],
    ) -> Result<Option<LdapSearchResultEntry>, AclError> {
        if request.scope != LdapSearchScope::Base {
            return Ok(None);
        }
        Ok(self.search(view, request, entries, 1)?.pop())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::gal_filter::MAX_REQUESTED_ATTRIBUTES;
    use ldap3_proto::proto::{LdapDerefAliases, LdapFilter};
    use LdapSearchScope::{Base, OneLevel, Subtree};

    const DOMAIN: &str = "dc=example,dc=test";
    const PEOPLE: &str = "ou=People,dc=example,dc=test";
    const USER: SearchPrincipal = SearchPrincipal {
        tenant_id: 7,
        user_id: 42,
    };
    const EAST: AddressBookPolicy = AddressBookPolicy {
        tenant_id: 7,
        id: 10,
        global_address_list_id: 100,
        room_list_id: 101,
        offline_address_book_id: 102,
    };
    // Shared list IDs alone must never authorize a different assignment.
    const WEST: AddressBookPolicy = AddressBookPolicy { id: 20, ..EAST };
    const ADA: Recipient<'static> = Recipient {
        tenant_id: 7,
        id: 1,
        abp_id: Some(10),
        dn: r"cn=Smith\, Ada,ou=People,dc=example,dc=test",
        hidden: false,
        kind: RecipientType::UserMailbox,
        membership: Membership {
            gal: Some(100),
            room_list: None,
            oab: Some(102),
        },
    };
    const BOB: Recipient<'static> = Recipient {
        id: 2,
        abp_id: Some(20),
        dn: "cn=Bob,ou=People,dc=example,dc=test",
        ..ADA
    };
    const ROOM: Recipient<'static> = Recipient {
        id: 3,
        dn: "cn=A,ou=Resources,dc=example,dc=test",
        kind: RecipientType::RoomMailbox,
        membership: Membership {
            room_list: Some(101),
            ..ADA.membership
        },
        ..ADA
    };

    fn bind(policy: AddressBookPolicy) -> Result<AbpFilter<'static>, AclError> {
        AbpFilter::new(Some(USER), Some(policy.id), policy, DOMAIN)
    }

    fn request(base: &str, scope: LdapSearchScope) -> LdapSearchRequest {
        LdapSearchRequest {
            base: base.into(),
            scope,
            aliases: LdapDerefAliases::Never,
            sizelimit: 0,
            timelimit: 0,
            typesonly: false,
            filter: LdapFilter::Present("cn".into()),
            attrs: vec!["*".into()],
        }
    }

    fn attr(name: &str, value: &str) -> LdapPartialAttribute {
        LdapPartialAttribute {
            atype: name.into(),
            vals: vec![value.as_bytes().to_vec()],
        }
    }

    fn entry<'a>(recipient: Recipient<'a>, attributes: &'a [LdapPartialAttribute]) -> Entry<'a> {
        Entry {
            recipient,
            attributes,
            member_of: &[],
            grants: ReadGrants {
                cn: true,
                member_of: true,
                ..ReadGrants::default()
            },
        }
    }

    #[test]
    fn missing_assignment_anonymous_and_mismatched_bindings_deny_access() {
        for (principal, assignment, policy) in [
            (None, Some(10), EAST),
            (Some(USER), None, EAST),
            (Some(USER), Some(20), EAST),
            (Some(SearchPrincipal { user_id: 0, ..USER }), Some(10), EAST),
            (
                Some(USER),
                Some(10),
                AddressBookPolicy {
                    tenant_id: 8,
                    ..EAST
                },
            ),
            (
                Some(USER),
                Some(10),
                AddressBookPolicy {
                    room_list_id: 100,
                    ..EAST
                },
            ),
            (
                Some(USER),
                Some(10),
                AddressBookPolicy {
                    offline_address_book_id: 0,
                    ..EAST
                },
            ),
        ] {
            assert_eq!(
                AbpFilter::new(principal, assignment, policy, DOMAIN).err(),
                Some(AclError::InvalidScope)
            );
        }
    }

    #[test]
    fn invalid_requests_fail_regardless_of_base_dn_scope() -> Result<(), AclError> {
        let filter = bind(EAST)?;
        for base in [DOMAIN, "dc=foreign,dc=test"] {
            for query in [
                LdapSearchRequest {
                    filter: LdapFilter::Present("objectSid".into()),
                    ..request(base, Subtree)
                },
                LdapSearchRequest {
                    sizelimit: -1,
                    ..request(base, Subtree)
                },
                LdapSearchRequest {
                    timelimit: -1,
                    ..request(base, Subtree)
                },
                LdapSearchRequest {
                    attrs: vec!["cn".into(); MAX_REQUESTED_ATTRIBUTES + 1],
                    ..request(base, Subtree)
                },
            ] {
                assert_eq!(
                    filter.search(View::Gal, &query, &[], 1),
                    Err(AclError::InvalidRequest),
                    "base {base}, request {query:?}"
                );
            }
        }
        Ok(())
    }

    #[test]
    fn shared_gal_still_isolates_assignments_and_search_scopes() -> Result<(), AclError> {
        let attrs = [attr("cn", "public")];
        let rows = [BOB, ADA, ROOM].map(|row| entry(row, &attrs));
        let east = bind(EAST)?;
        let west = bind(WEST)?;
        for (filter, base, scope, dns) in [
            (&east, DOMAIN, Subtree, vec![ADA.dn, ROOM.dn]),
            (&west, DOMAIN, Subtree, vec![BOB.dn]),
            (&east, PEOPLE, OneLevel, vec![ADA.dn]),
            (&east, DOMAIN, OneLevel, vec![]),
            (&east, PEOPLE, Base, vec![]),
            (&east, "", Subtree, vec![]),
            (&east, "dc=foreign,dc=test", Subtree, vec![]),
        ] {
            let results = filter.search(View::Gal, &request(base, scope), &rows, 10)?;
            assert!(results.iter().map(|row| row.dn.as_str()).eq(dns));
        }
        let mut query = request(DOMAIN, Subtree);
        query.aliases = LdapDerefAliases::Always;
        assert!(east.search(View::Gal, &query, &rows, 10)?.is_empty());
        Ok(())
    }

    #[test]
    fn room_list_and_oab_intersect_the_current_gal() -> Result<(), AclError> {
        let filter = bind(EAST)?;
        let attrs = [attr("cn", "A")];
        let query = request(ROOM.dn, Base);
        let rooms = View::RoomList { list_id: 101 };
        let publication = |tenant_id, abp_id, book_id| View::OfflineAddressBook {
            tenant_id,
            abp_id,
            book_id,
        };
        let book = publication(7, 10, 102);
        let lookup = |view, recipient| filter.lookup_dn(view, &query, &[entry(recipient, &attrs)]);
        for view in [rooms, book] {
            assert!(lookup(view, ROOM)?.is_some());
            for gal in [None, Some(200)] {
                let mut stale = ROOM;
                stale.membership.gal = gal;
                assert!(lookup(view, stale)?.is_none());
            }
        }
        for view in [
            View::RoomList { list_id: 201 },
            publication(8, 10, 102),
            publication(7, 20, 102),
            publication(7, 10, 202),
        ] {
            assert!(lookup(view, ROOM)?.is_none());
        }
        let mut other = ROOM;
        other.membership.room_list = Some(201);
        other.membership.oab = None;
        assert!(lookup(View::Gal, other)?.is_some());
        assert!(lookup(rooms, other)?.is_none());
        assert!(lookup(book, other)?.is_none());

        let equipment = Recipient {
            id: 4,
            dn: "cn=Projector,ou=Resources,dc=example,dc=test",
            kind: RecipientType::EquipmentMailbox,
            ..ROOM
        };
        let rows = [equipment, ADA, ROOM].map(|row| entry(row, &attrs));
        let matches = filter.search(rooms, &request(DOMAIN, Subtree), &rows, 1)?;
        assert!(matches.iter().map(|row| row.dn.as_str()).eq([ROOM.dn]));
        Ok(())
    }

    #[test]
    fn room_list_omits_gal_groups_from_projection_and_matching() -> Result<(), AclError> {
        let filter = bind(EAST)?;
        let rooms = View::RoomList { list_id: 101 };
        let group = Recipient {
            id: 4,
            dn: "cn=Staff,ou=Groups,dc=example,dc=test",
            kind: RecipientType::DistributionGroup,
            ..ADA
        };
        let attrs = [attr("cn", "A"), attr("memberOf", group.dn)];
        let rows = [Entry {
            member_of: &[group],
            ..entry(ROOM, &attrs)
        }];
        let mut query = request(ROOM.dn, Base);
        assert_eq!(
            filter.lookup_dn(rooms, &query, &rows)?,
            Some(LdapSearchResultEntry {
                dn: ROOM.dn.into(),
                attributes: vec![attr("cn", "A")],
            })
        );
        query.filter = LdapFilter::Present("memberOf".into());
        assert!(filter.lookup_dn(View::Gal, &query, &rows)?.is_some());
        assert!(filter.lookup_dn(rooms, &query, &rows)?.is_none());
        Ok(())
    }

    #[test]
    fn direct_probe_of_invisible_or_foreign_dn_equals_absence() -> Result<(), AclError> {
        let filter = bind(EAST)?;
        let mut query = request(&ADA.dn.to_ascii_uppercase(), Base);
        query.attrs = vec!["1.1".into()];
        let attrs = [attr("cn", "Ada")];
        assert_eq!(
            filter.lookup_dn(View::Gal, &query, &[entry(ADA, &attrs)])?,
            Some(LdapSearchResultEntry {
                dn: ADA.dn.into(),
                attributes: vec![]
            })
        );
        let absent = filter.lookup_dn(View::Gal, &query, &[])?;
        assert_eq!(absent, None);
        // Even a malformed value would expose existence if decoded first.
        let malformed = [attr("cn", "")];
        for row in [
            Recipient {
                tenant_id: 8,
                ..ADA
            },
            Recipient {
                abp_id: Some(20),
                ..ADA
            },
            Recipient {
                abp_id: None,
                ..ADA
            },
            Recipient {
                hidden: true,
                ..ADA
            },
            Recipient {
                membership: Membership::default(),
                ..ADA
            },
            Recipient {
                dn: "cn=Ada,ou=People,dc=other,dc=test",
                ..ADA
            },
        ] {
            for values in [&attrs, &malformed] {
                let rows = [entry(row, values)];
                assert_eq!(filter.lookup_dn(View::Gal, &query, &rows)?, absent);
                assert!(filter
                    .search(View::Gal, &request(DOMAIN, Subtree), &rows, 1)?
                    .is_empty());
            }
        }
        Ok(())
    }

    #[test]
    fn only_visible_groups_affect_filters_and_projected_attributes() -> Result<(), AclError> {
        let filter = bind(EAST)?;
        let group = Recipient {
            id: 4,
            dn: "cn=Staff,ou=Groups,dc=example,dc=test",
            kind: RecipientType::DistributionGroup,
            membership: Membership {
                oab: None,
                ..ADA.membership
            },
            ..ADA
        };
        let private = Recipient {
            id: 5,
            dn: "cn=Private,ou=Groups,dc=example,dc=test",
            abp_id: Some(20),
            ..group
        };
        let attrs = [
            attr("cn", "Ada"),
            attr("manager", BOB.dn),
            attr("memberOf", private.dn),
            attr("addressBookPolicy", "West"),
            attr("title", "denied"),
        ];
        let mut groups = vec![private; MAX_GROUPS + 1];
        groups.push(Recipient {
            tenant_id: 8,
            abp_id: Some(10),
            ..private
        });
        groups.push(group);
        let entries = [Entry {
            member_of: &groups,
            ..entry(ADA, &attrs)
        }];
        let mut query = request(ADA.dn, Base);
        let probe = LdapFilter::Equality("memberOf".into(), private.dn.into());
        query.filter = probe.clone();
        assert!(filter.lookup_dn(View::Gal, &query, &entries)?.is_none());
        query.filter = LdapFilter::Not(Box::new(probe));
        assert_eq!(
            filter.lookup_dn(View::Gal, &query, &entries)?,
            Some(LdapSearchResultEntry {
                dn: ADA.dn.into(),
                attributes: vec![attr("cn", "Ada"), attr("memberOf", group.dn)],
            })
        );
        query.attrs = vec!["memberOf".into()];
        query.typesonly = true;
        query.filter = LdapFilter::Present("memberOf".into());
        assert_eq!(
            filter.lookup_dn(View::Gal, &query, &entries)?,
            Some(LdapSearchResultEntry {
                dn: ADA.dn.into(),
                attributes: vec![LdapPartialAttribute {
                    atype: "memberOf".into(),
                    vals: vec![],
                }],
            })
        );
        let book = View::OfflineAddressBook {
            tenant_id: 7,
            abp_id: 10,
            book_id: 102,
        };
        assert!(filter.lookup_dn(book, &query, &entries)?.is_none());
        let hidden = [Entry {
            member_of: &[private],
            ..entry(ADA, &attrs)
        }];
        assert!(filter.lookup_dn(View::Gal, &query, &hidden)?.is_none());
        Ok(())
    }

    #[test]
    fn limits_count_visible_matches_only() -> Result<(), AclError> {
        let filter = bind(EAST)?;
        let attrs = [attr("cn", "public")];
        let dns: Vec<_> = (0..=MAX_PAGE_SIZE)
            .map(|i| format!("cn={i},{PEOPLE}"))
            .collect();
        let mut rows = vec![entry(BOB, &attrs)];
        for (id, dn) in (3_i64..).zip(&dns) {
            rows.push(entry(Recipient { id, dn, ..ADA }, &attrs));
        }
        let mut query = request(PEOPLE, OneLevel);
        for (size, cap, count) in [
            (0, usize::MAX, MAX_PAGE_SIZE),
            (0, 0, 0),
            (2, 5, 2),
            (5, 1, 1),
        ] {
            query.sizelimit = size;
            let results = filter.search(View::Gal, &query, &rows, cap)?;
            assert_eq!(results.len(), count);
            assert!(results.iter().map(|row| &row.dn).eq(dns.iter().take(count)));
        }
        query.sizelimit = -1;
        assert_eq!(
            filter.search(View::Gal, &query, &rows, 1),
            Err(AclError::InvalidRequest)
        );
        Ok(())
    }
}
