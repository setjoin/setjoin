//! One queued EX13-18 GAL search (#1566). The host resolves the live policy
//! and directory under the same snapshot and holds it through dispatch.
//! Never stamp cached data with the current binding or retry outside this view.
#![forbid(unsafe_code)]

use crate::abp_filter::{AbpFilter, AddressBookPolicy, Recipient, SearchRow, View};
use crate::attr_redaction_acl::{AclError, ReadGrants};
use crate::ldap_modify_dn_move_guard::State;
use crate::search_timeout_guard::SearchPrincipal;
use ldap3_proto::proto::{LdapPartialAttribute, LdapSearchRequest, LdapSearchResultEntry};
use setjoin_authz::principals::UserPrincipal;
use std::fmt;

/// Server evidence captured at enqueue and independently resolved at dispatch.
/// The owner is the bound reader of the projection.
/// Rotate the directory generation on changes to scope, visibility or grants.
#[derive(Clone, Copy, Eq, PartialEq)]
pub struct Binding {
    pub tenant_id: i64,
    pub owner_id: i64,
    pub bind_id: u64,
    pub auth_generation: u64,
    pub directory_generation: u64,
    pub abp_id: i64,
    pub gal_id: i64,
}

impl fmt::Debug for Binding {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("Binding([redacted])")
    }
}

/// Supply only after successful Stage A resolution. The root is the configured
/// domain or an authorized public OU. Neither DN comes from the search request.
#[derive(Clone, Copy)]
pub struct Live<'a> {
    pub binding: Binding,
    pub state: State,
    pub quarantined: bool,
    pub policy: AddressBookPolicy,
    pub domain: &'a str,
    pub root: &'a str,
}

/// Preserve both the provenance of the visibility decision and the original
/// directory tenant, policy, hidden flag and effective membership.
#[derive(Clone, Copy)]
pub struct ScopedRecipient<'a> {
    pub binding: Binding,
    pub recipient: Recipient<'a>,
}

/// Attributes and grants belong to the same snapshot as the recipient.
/// Group links carry independent visibility evidence. Omit sensitive Debug.
pub struct Entry<'a> {
    pub subject: ScopedRecipient<'a>,
    pub attributes: &'a [LdapPartialAttribute],
    pub grants: ReadGrants,
    pub member_of: &'a [ScopedRecipient<'a>],
}

#[derive(Clone, Copy)]
struct Viewer {
    tenant_id: Option<i64>,
    user_id: i64,
    generation: u64,
    direct: bool,
}

impl From<&UserPrincipal> for Viewer {
    fn from(user: &UserPrincipal) -> Self {
        Self {
            tenant_id: user.domain_id(),
            user_id: user.user().get(),
            generation: user.generation().0,
            direct: !user.is_guest()
                && user.impersonator().is_none()
                && user.agent_grant_id().is_none(),
        }
    }
}

#[derive(Debug)]
pub struct LdapAbpGalGuard {
    queued: Binding,
}

impl LdapAbpGalGuard {
    pub fn new(queued: Binding) -> Result<Self, AclError> {
        if queued.tenant_id <= 0
            || queued.owner_id <= 0
            || queued.bind_id == 0
            || queued.auth_generation == 0
            || queued.directory_generation == 0
            || queued.abp_id <= 0
            || queued.gal_id <= 0
        {
            return Err(AclError::InvalidScope);
        }
        Ok(Self { queued })
    }

    /// Consume the pin for one operation, including base-object lookups. Use
    /// the current sealed principal. Map invisible DNs to ordinary absence.
    pub fn search(
        self,
        user: Option<&UserPrincipal>,
        live: Option<Live<'_>>,
        request: &LdapSearchRequest,
        entries: &[Entry<'_>],
        limit: usize,
    ) -> Result<Vec<LdapSearchResultEntry>, AclError> {
        self.search_as(user.map(Viewer::from), live, request, entries, limit)
    }

    fn search_as(
        self,
        viewer: Option<Viewer>,
        live: Option<Live<'_>>,
        request: &LdapSearchRequest,
        entries: &[Entry<'_>],
        limit: usize,
    ) -> Result<Vec<LdapSearchResultEntry>, AclError> {
        let viewer = viewer.ok_or(AclError::InvalidScope)?;
        let live = live.ok_or(AclError::InvalidScope)?;
        let pin = self.queued;
        if !viewer.direct
            || viewer.tenant_id != Some(pin.tenant_id)
            || viewer.user_id != pin.owner_id
            || viewer.generation != pin.auth_generation
            || live.binding != pin
            || live.state != State::Active
            || live.quarantined
            || live.policy.global_address_list_id != pin.gal_id
        {
            return Err(AclError::InvalidScope);
        }
        let principal = SearchPrincipal {
            tenant_id: pin.tenant_id,
            user_id: pin.owner_id,
        };
        let filter = AbpFilter::with_root(
            Some(principal),
            Some(pin.abp_id),
            live.policy,
            live.domain,
            live.root,
        )?;

        // The caller's decoded AST can only narrow the authorized set.
        // Never concatenate, interpolate or reparse assertion strings. The
        // shared ACL validates all branches before inspecting any candidate.
        let rows = entries
            .iter()
            .filter(|entry| entry.subject.binding == pin)
            .map(|entry| SearchRow {
                recipient: entry.subject.recipient,
                attributes: entry.attributes,
                grants: entry.grants,
                member_of: entry
                    .member_of
                    .iter()
                    .filter(|group| group.binding == pin)
                    .map(|group| group.recipient),
            });
        filter.search_rows(View::Gal, request, rows, limit)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::abp_filter::Membership;
    use crate::address_list_eval::RecipientType;
    use crate::attr_redaction_acl::MAX_GROUPS;
    use crate::gal_filter::{MAX_ASSERTION_BYTES, MAX_DEPTH, MAX_NODES};
    use ldap3_proto::proto::{LdapDerefAliases, LdapFilter, LdapSearchScope, LdapSubstringFilter};
    use LdapFilter::{And, Equality, Not, Or, Present, Substring};
    use LdapSearchScope::{Base, Children, OneLevel, Subtree};

    const DOMAIN: &str = "dc=example,dc=test";
    const PEOPLE: &str = "ou=People,dc=example,dc=test";
    const PIN: Binding = Binding {
        tenant_id: 7,
        owner_id: 42,
        bind_id: 123,
        auth_generation: 5,
        directory_generation: 17,
        abp_id: 10,
        gal_id: 100,
    };
    const VIEWER: Viewer = Viewer {
        tenant_id: Some(7),
        user_id: 42,
        generation: 5,
        direct: true,
    };
    const LIVE: Live<'static> = Live {
        binding: PIN,
        state: State::Active,
        quarantined: false,
        policy: AddressBookPolicy {
            tenant_id: 7,
            id: 10,
            global_address_list_id: 100,
            room_list_id: 101,
            offline_address_book_id: 102,
        },
        domain: DOMAIN,
        root: DOMAIN,
    };
    const PERSON: Recipient<'static> = Recipient {
        tenant_id: 7,
        id: 1,
        abp_id: Some(10),
        dn: r"cn=Smith\, Ada,ou=People,dc=example,dc=test",
        hidden: false,
        kind: RecipientType::UserMailbox,
        membership: Membership {
            gal: Some(100),
            room_list: None,
            oab: None,
        },
    };
    const GROUP: Recipient<'static> = Recipient {
        id: 2,
        dn: "cn=Staff,ou=Groups,dc=example,dc=test",
        kind: RecipientType::DistributionGroup,
        ..PERSON
    };

    fn request(base: &str, scope: LdapSearchScope) -> LdapSearchRequest {
        LdapSearchRequest {
            base: base.into(),
            scope,
            aliases: LdapDerefAliases::Never,
            sizelimit: 0,
            timelimit: 0,
            typesonly: false,
            filter: Present("cn".into()),
            attrs: vec!["*".into()],
        }
    }

    fn attribute(name: &str, value: &str) -> LdapPartialAttribute {
        LdapPartialAttribute {
            atype: name.into(),
            vals: vec![value.as_bytes().to_vec()],
        }
    }

    fn scoped(recipient: Recipient<'_>) -> ScopedRecipient<'_> {
        ScopedRecipient {
            binding: PIN,
            recipient,
        }
    }

    fn entry<'a>(recipient: Recipient<'a>, attributes: &'a [LdapPartialAttribute]) -> Entry<'a> {
        Entry {
            subject: scoped(recipient),
            attributes,
            grants: ReadGrants {
                cn: true,
                member_of: true,
                ..ReadGrants::default()
            },
            member_of: &[],
        }
    }

    fn search(
        live: Live<'_>,
        query: &LdapSearchRequest,
        rows: &[Entry<'_>],
        limit: usize,
    ) -> Result<Vec<LdapSearchResultEntry>, AclError> {
        LdapAbpGalGuard::new(PIN)?.search_as(Some(VIEWER), Some(live), query, rows, limit)
    }

    #[test]
    fn positive_pins_and_redacted_diagnostics() -> Result<(), AclError> {
        for id in [i64::MIN, -1, 0] {
            for invalid in [
                Binding {
                    tenant_id: id,
                    ..PIN
                },
                Binding {
                    owner_id: id,
                    ..PIN
                },
                Binding { abp_id: id, ..PIN },
                Binding { gal_id: id, ..PIN },
            ] {
                assert!(matches!(
                    LdapAbpGalGuard::new(invalid),
                    Err(AclError::InvalidScope)
                ));
            }
        }
        for invalid in [
            Binding { bind_id: 0, ..PIN },
            Binding {
                auth_generation: 0,
                ..PIN
            },
            Binding {
                directory_generation: 0,
                ..PIN
            },
        ] {
            assert!(matches!(
                LdapAbpGalGuard::new(invalid),
                Err(AclError::InvalidScope)
            ));
        }
        let guard = LdapAbpGalGuard::new(PIN)?;
        assert_eq!(
            format!("{guard:?}"),
            "LdapAbpGalGuard { queued: Binding([redacted]) }"
        );
        Ok(())
    }

    #[test]
    fn missing_authority_and_changed_or_indirect_viewers_fail_closed() -> Result<(), AclError> {
        let query = request(DOMAIN, Subtree);
        assert_eq!(
            LdapAbpGalGuard::new(PIN)?.search(None, Some(LIVE), &query, &[], 0),
            Err(AclError::InvalidScope)
        );
        assert_eq!(
            LdapAbpGalGuard::new(PIN)?.search_as(Some(VIEWER), None, &query, &[], 0),
            Err(AclError::InvalidScope)
        );
        for viewer in [
            Viewer {
                tenant_id: None,
                ..VIEWER
            },
            Viewer {
                tenant_id: Some(8),
                ..VIEWER
            },
            Viewer {
                user_id: 43,
                ..VIEWER
            },
            Viewer {
                generation: 6,
                ..VIEWER
            },
            Viewer {
                direct: false,
                ..VIEWER
            },
        ] {
            assert_eq!(
                LdapAbpGalGuard::new(PIN)?.search_as(Some(viewer), Some(LIVE), &query, &[], 0),
                Err(AclError::InvalidScope)
            );
        }
        Ok(())
    }

    #[test]
    fn inactive_binds_and_unresolved_or_foreign_policies_deny_empty_searches() {
        let query = request(DOMAIN, Subtree);
        let deny = |live| {
            assert_eq!(search(live, &query, &[], 0), Err(AclError::InvalidScope));
        };
        for state in [
            State::Aborted,
            State::Revoked,
            State::Disabled,
            State::Compromised,
            State::Locked,
            State::Immutable,
            State::LegalHold,
        ] {
            deny(Live { state, ..LIVE });
        }
        deny(Live {
            quarantined: true,
            ..LIVE
        });
        for policy in [
            AddressBookPolicy {
                tenant_id: 8,
                ..LIVE.policy
            },
            AddressBookPolicy {
                id: 11,
                ..LIVE.policy
            },
            AddressBookPolicy {
                global_address_list_id: 103,
                ..LIVE.policy
            },
            AddressBookPolicy {
                room_list_id: 0,
                ..LIVE.policy
            },
            AddressBookPolicy {
                offline_address_book_id: 100,
                ..LIVE.policy
            },
        ] {
            deny(Live { policy, ..LIVE });
        }
        for root in [
            "",
            PERSON.dn,
            "dc=foreign,dc=test",
            "ou=Admin,dc=example,dc=test",
        ] {
            deny(Live { root, ..LIVE });
        }
        deny(Live {
            domain: PEOPLE,
            root: PEOPLE,
            ..LIVE
        });
    }

    #[test]
    fn same_pin_required_at_dispatch_on_each_row_and_on_every_link() -> Result<(), AclError> {
        let attrs = [attribute("cn", "Ada")];
        let query = request(PERSON.dn, Base);
        for binding in [
            Binding {
                tenant_id: 8,
                ..PIN
            },
            Binding {
                owner_id: 43,
                ..PIN
            },
            Binding {
                bind_id: 124,
                ..PIN
            },
            Binding {
                auth_generation: 4,
                ..PIN
            },
            Binding {
                directory_generation: 0,
                ..PIN
            },
            Binding {
                directory_generation: 16,
                ..PIN
            },
            Binding {
                directory_generation: 18,
                ..PIN
            },
            Binding {
                directory_generation: u64::MAX,
                ..PIN
            },
            Binding { abp_id: 11, ..PIN },
            Binding { gal_id: 103, ..PIN },
        ] {
            let mut row = entry(PERSON, &attrs);
            row.subject.binding = binding;
            let rows = [row];
            assert_eq!(
                search(Live { binding, ..LIVE }, &query, &rows, 1),
                Err(AclError::InvalidScope)
            );
            assert!(search(LIVE, &query, &rows, 1)?.is_empty());
            let links = [ScopedRecipient {
                binding,
                recipient: GROUP,
            }];
            let rows = [Entry {
                member_of: &links,
                ..entry(PERSON, &attrs)
            }];
            let result = search(LIVE, &query, &rows, 1)?;
            assert_eq!(result.len(), 1);
            assert_eq!(result[0].attributes, attrs);
            let probe = LdapSearchRequest {
                filter: Present("memberOf".into()),
                ..request(PERSON.dn, Base)
            };
            assert!(search(LIVE, &probe, &rows, 1)?.is_empty());
        }
        Ok(())
    }

    #[test]
    fn stale_rows_cannot_restore_a_hidden_dn_or_consume_the_page() -> Result<(), AclError> {
        let attrs = [attribute("cn", "Ada")];
        let malformed = [attribute("cn", "")];
        let mut stale = entry(PERSON, &attrs);
        stale.subject.binding.directory_generation -= 1;
        let rows = [
            stale,
            entry(
                Recipient {
                    hidden: true,
                    ..PERSON
                },
                &malformed,
            ),
            entry(GROUP, &attrs),
        ];
        assert!(search(LIVE, &request(PERSON.dn, Base), &rows, 1)?.is_empty());
        let results = search(LIVE, &request(DOMAIN, Subtree), &rows, 1)?;
        assert_eq!(results.len(), 1);
        assert_eq!(results[0].dn, GROUP.dn);
        Ok(())
    }

    #[test]
    fn base_and_candidate_must_both_be_inside_the_authorized_tree() -> Result<(), AclError> {
        let attrs = [attribute("cn", "Ada")];
        let rows = [entry(PERSON, &attrs)];
        let people = Live {
            root: PEOPLE,
            ..LIVE
        };
        for (base, scope, count) in [
            (DOMAIN, Subtree, 0),
            (PEOPLE, Base, 0),
            (PEOPLE, OneLevel, 1),
            (PEOPLE, Subtree, 1),
            (PEOPLE, Children, 0),
            (PERSON.dn, Base, 1),
            (PERSON.dn, Subtree, 0),
            (GROUP.dn, Base, 0),
            ("", Subtree, 0),
        ] {
            assert_eq!(
                search(people, &request(base, scope), &rows, 10)?.len(),
                count
            );
        }
        let uppercase = request(&PERSON.dn.to_ascii_uppercase(), Base);
        assert_eq!(search(people, &uppercase, &rows, 1)?[0].dn, PERSON.dn);
        for aliases in [
            LdapDerefAliases::Always,
            LdapDerefAliases::FindingBaseObj,
            LdapDerefAliases::InSearching,
        ] {
            let query = LdapSearchRequest {
                aliases,
                ..request(PEOPLE, OneLevel)
            };
            assert!(search(LIVE, &query, &rows, 1)?.is_empty());
        }
        for dn in [
            "cn=A,ou=People,dc=foreign,dc=test",
            "cn=A,ou=People,dc=sub,dc=example,dc=test",
            "cn=A,ou=Admin,dc=example,dc=test",
            "cn=A,ou=Admin,ou=People,dc=example,dc=test",
            "cn=A+uid=B,ou=People,dc=example,dc=test",
            r"cn=A\,ou=People,dc=example,dc=test",
            r"cn=A,ou=People\2cdc=example,dc=test",
            r"cn=A\00,ou=People,dc=example,dc=test",
            "cn=A,ou=People,dc=example,dc=test,dc=foreign",
        ] {
            let invalid = [entry(Recipient { dn, ..PERSON }, &attrs)];
            assert!(search(LIVE, &request(dn, Base), &invalid, 1)?.is_empty());
            assert!(search(LIVE, &request(DOMAIN, Subtree), &invalid, 1)?.is_empty());
        }
        for dn in [DOMAIN, PEOPLE] {
            let container = [entry(Recipient { dn, ..PERSON }, &attrs)];
            assert!(search(LIVE, &request(dn, Base), &container, 1)?.is_empty());
        }
        Ok(())
    }

    #[test]
    fn broad_filters_and_direct_probes_cannot_recover_invisible_rows() -> Result<(), AclError> {
        let attrs = [attribute("cn", "Ada")];
        let denied = [
            Recipient { id: 0, ..PERSON },
            Recipient { id: -1, ..PERSON },
            Recipient {
                tenant_id: 8,
                ..PERSON
            },
            Recipient {
                hidden: true,
                ..PERSON
            },
            Recipient {
                abp_id: None,
                ..PERSON
            },
            Recipient {
                abp_id: Some(11),
                ..PERSON
            },
            Recipient {
                membership: Membership::default(),
                ..PERSON
            },
            Recipient {
                membership: Membership {
                    gal: Some(103),
                    ..PERSON.membership
                },
                ..PERSON
            },
        ];
        let mut broad = request(DOMAIN, Subtree);
        broad.filter = Or(vec![
            Present("cn".into()),
            Not(Box::new(Equality("cn".into(), "Nobody".into()))),
        ]);
        broad.sizelimit = 1;
        let mut rows = Vec::new();
        for recipient in denied {
            let row = entry(recipient, &attrs);
            let mut probe = request(recipient.dn, Base);
            probe.typesonly = true;
            probe.attrs = vec!["1.1".into()];
            assert!(search(LIVE, &probe, std::slice::from_ref(&row), 1)?.is_empty());
            rows.push(row);
        }
        assert!(search(LIVE, &broad, &rows, 10)?.is_empty());
        rows.push(entry(PERSON, &attrs));
        rows.push(entry(GROUP, &attrs));
        assert!(search(LIVE, &broad, &rows, 0)?.is_empty());
        let matches = search(LIVE, &broad, &rows, usize::MAX)?;
        assert_eq!(matches.len(), 1);
        assert_eq!(matches[0].dn, PERSON.dn);
        Ok(())
    }

    #[test]
    fn assertions_are_literals_and_denied_operands_cannot_be_inverted() -> Result<(), AclError> {
        let attrs = [attribute("cn", "Ada"), attribute("title", "Restricted")];
        let rows = [entry(PERSON, &attrs)];
        let mut query = request(DOMAIN, Subtree);
        for text in ["Ada)(|(cn=Ada)", r"\2a", "%", "_", "Ada\0suffix"] {
            query.filter = Equality("cn".into(), text.into());
            if text.contains('\0') {
                assert_eq!(
                    search(LIVE, &query, &rows, 1),
                    Err(AclError::InvalidRequest)
                );
            } else {
                assert!(search(LIVE, &query, &rows, 1)?.is_empty());
            }
        }
        query.filter = Or(vec![
            Present("cn".into()),
            Not(Box::new(Present("title".into()))),
        ]);
        assert!(search(LIVE, &query, &rows, 1)?.is_empty());
        query.filter = And(vec![
            Equality("CN".into(), "ada".into()),
            Substring(
                "cn".into(),
                LdapSubstringFilter {
                    initial: Some("Ad".into()),
                    ..Default::default()
                },
            ),
        ]);
        let result = search(LIVE, &query, &rows, 1)?;
        assert_eq!(result.len(), 1);
        assert_eq!(result[0].attributes, vec![attribute("cn", "Ada")]);
        Ok(())
    }

    #[test]
    fn reject_invalid_branches_even_with_an_empty_or_inaccessible_base() {
        let invalid = [
            Equality("cn".into(), "*)(|(cn=*))".into()),
            Equality("cn)(|(mail".into(), "Ada".into()),
            Present("hiddenFromAddressListsEnabled".into()),
            Present("addressBookPolicy".into()),
            Present("tenantId".into()),
            LdapFilter::Approx("cn".into(), "Ada".into()),
            Substring(
                "cn".into(),
                LdapSubstringFilter {
                    any: vec!["*)(".into()],
                    ..Default::default()
                },
            ),
            And(vec![]),
        ];
        for base in [DOMAIN, "dc=foreign,dc=test", ""] {
            for branch in &invalid {
                let mut query = request(base, Subtree);
                query.filter = Or(vec![Present("cn".into()), Not(Box::new(branch.clone()))]);
                assert_eq!(search(LIVE, &query, &[], 0), Err(AclError::InvalidRequest));
            }
        }
    }

    #[test]
    fn filter_budgets_are_inclusive_and_apply_before_scanning() -> Result<(), AclError> {
        let mut query = request(DOMAIN, Subtree);
        let leaf = Equality("cn".into(), "Ada".into());
        let mut deep = leaf.clone();
        for _ in 1..MAX_DEPTH {
            deep = Not(Box::new(deep));
        }
        for (at_limit, beyond) in [
            (deep.clone(), Not(Box::new(deep))),
            (
                Or(vec![leaf.clone(); MAX_NODES - 1]),
                Or(vec![leaf; MAX_NODES]),
            ),
            (
                Equality("cn".into(), "a".repeat(MAX_ASSERTION_BYTES)),
                Equality("cn".into(), "a".repeat(MAX_ASSERTION_BYTES + 1)),
            ),
        ] {
            query.filter = at_limit;
            assert!(search(LIVE, &query, &[], 1)?.is_empty());
            query.filter = beyond;
            assert_eq!(search(LIVE, &query, &[], 1), Err(AclError::InvalidRequest));
        }
        Ok(())
    }

    #[test]
    fn group_links_require_visible_leaves_inside_the_policy_root() -> Result<(), AclError> {
        let attrs = [attribute("cn", "Ada"), attribute("memberOf", GROUP.dn)];
        let mut links = vec![
            scoped(Recipient {
                hidden: true,
                ..GROUP
            });
            MAX_GROUPS + 1
        ];
        links.extend([
            scoped(Recipient {
                tenant_id: 8,
                ..GROUP
            }),
            scoped(Recipient {
                abp_id: Some(11),
                ..GROUP
            }),
            scoped(Recipient {
                dn: PEOPLE,
                ..GROUP
            }),
            scoped(Recipient {
                dn: "cn=A,ou=Groups,dc=foreign,dc=test",
                ..GROUP
            }),
            scoped(PERSON),
        ]);
        let mut query = request(PEOPLE, OneLevel);
        query.filter = Equality("memberOf".into(), GROUP.dn.into());
        query.attrs = vec!["memberOf".into()];
        let rows = [Entry {
            member_of: &links,
            ..entry(PERSON, &attrs)
        }];
        assert!(search(LIVE, &query, &rows, 1)?.is_empty());
        links.push(scoped(GROUP));
        let rows = [Entry {
            member_of: &links,
            ..entry(PERSON, &attrs)
        }];
        let result = search(LIVE, &query, &rows, 1)?;
        assert_eq!(result.len(), 1);
        assert_eq!(result[0].attributes, vec![attribute("memberOf", GROUP.dn)]);
        let restricted = Live {
            root: PEOPLE,
            ..LIVE
        };
        assert!(search(restricted, &query, &rows, 1)?.is_empty());
        query.filter = Present("cn".into());
        assert!(search(restricted, &query, &rows, 1)?[0]
            .attributes
            .is_empty());
        Ok(())
    }
}
