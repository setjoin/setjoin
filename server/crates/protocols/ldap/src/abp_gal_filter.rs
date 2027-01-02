//! Complete, referral-free LDAP GAL searches for one resolved ABP (#1566).
//!
//! Resolve the bound reader, assignment, policy and authorized root independently
//! of the request. Keep the same directory snapshot through projection. Disable
//! alias and referral chasing at the source and preserve all continuation events.
//! Map denials to a generic response without a matched DN, diagnostic or retry.
#![forbid(unsafe_code)]

use crate::abp_filter::{AbpFilter, AddressBookPolicy, Entry, View};
use crate::address_list_eval::{RecipientType, MAX_PAGE_SIZE};
use crate::attr_redaction_acl::{AclError, MAX_GROUPS};
use crate::schema_attr_validator::validate_attributes;
use crate::search_base_scope_guard::{SearchBaseScopeGuard, SearchTarget};
use crate::search_timeout_guard::{SearchPrincipal, MAX_SIZE_LIMIT, MAX_TIME_LIMIT_SECONDS};
use crate::vlv_sort_plan::MAX_CANDIDATES;
use ldap3_proto::proto::{
    LdapResult, LdapResultCode, LdapSearchRequest, LdapSearchResultEntry, LdapSearchResultReference,
};
use std::collections::{BTreeMap, BTreeSet};

/// Server evidence for a single reader's directory projection. Assignment and
/// policy generations come from address_book_policy_resolve. The directory
/// generation also changes when membership, visibility or read grants change.
#[derive(Clone, Copy, Eq, PartialEq)]
pub struct GalRevision {
    pub reader_id: i64,
    pub mailbox_id: i64,
    pub assignment_generation: i64,
    pub policy_generation: i64,
    pub directory_generation: u64,
}

/// A complete source read in directory order. Preserve its own scope even
/// when there are no rows. Never stamp the request's scope onto source data.
/// Supply canonical leaf DNs under the authorized root and the selected
/// textual GAL attributes for each row. Links carry their own ABP evidence.
pub struct GalSnapshot<'a> {
    pub revision: GalRevision,
    pub tenant_id: i64,
    pub abp_id: i64,
    pub gal_id: i64,
    pub entries: &'a [Entry<'a>],
    pub references: &'a [LdapSearchResultReference],
    pub done: &'a LdapResult,
}

/// Internal outcomes only. No source DN, URI or LDAP diagnostic is retained.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum GalError {
    InvalidScope,
    InvalidRequest,
    InvalidEntry,
    Referral,
    Incomplete,
    SizeLimitExceeded,
}

impl From<AclError> for GalError {
    fn from(error: AclError) -> Self {
        match error {
            AclError::InvalidScope => Self::InvalidScope,
            AclError::InvalidRequest => Self::InvalidRequest,
            AclError::InvalidEntry => Self::InvalidEntry,
        }
    }
}

pub struct AbpGalFilter<'a> {
    reader: SearchPrincipal,
    revision: GalRevision,
    policy: AddressBookPolicy,
    scope: SearchBaseScopeGuard<'a>,
    filter: AbpFilter<'a>,
}

impl<'a> AbpGalFilter<'a> {
    /// Bind for one operation with a freshly resolved mailbox revision.
    /// The root must be the configured DC naming context or an authorized public OU.
    pub fn new(
        reader: Option<SearchPrincipal>,
        assigned_abp_id: Option<i64>,
        policy: AddressBookPolicy,
        revision: GalRevision,
        domain: &'a str,
        root: &'a str,
    ) -> Result<Self, GalError> {
        let reader = reader.ok_or(GalError::InvalidScope)?;
        if revision.reader_id != reader.user_id
            || revision.mailbox_id <= 0
            || revision.assignment_generation <= 0
            || revision.policy_generation <= 0
            || revision.directory_generation == 0
        {
            return Err(GalError::InvalidScope);
        }
        let filter = AbpFilter::with_root(Some(reader), assigned_abp_id, policy, domain, root)?;
        let scope = SearchBaseScopeGuard::new(reader.tenant_id, domain, root)
            .map_err(|_| GalError::InvalidScope)?;
        Ok(Self {
            reader,
            revision,
            policy,
            scope,
            filter,
        })
    }

    /// Return every visible match or an error. A zero LDAP size limit leaves
    /// the server limit (1 to 1,000) in force. The caller enforces the deadline.
    /// A successful empty read is distinct from a missing or incomplete read.
    pub fn search(
        self,
        request: &LdapSearchRequest,
        source: GalSnapshot<'_>,
        limit: usize,
    ) -> Result<Vec<LdapSearchResultEntry>, GalError> {
        if source.revision != self.revision
            || source.tenant_id != self.policy.tenant_id
            || source.abp_id != self.policy.id
            || source.gal_id != self.policy.global_address_list_id
        {
            return Err(GalError::InvalidScope);
        }
        if !source.references.is_empty()
            || source.done.code == LdapResultCode::Referral
            || !source.done.referral.is_empty()
        {
            return Err(GalError::Referral);
        }
        if source.done.code != LdapResultCode::Success || !source.done.matcheddn.is_empty() {
            return Err(GalError::Incomplete);
        }
        if !(1..=MAX_PAGE_SIZE).contains(&limit)
            || !(0..=MAX_SIZE_LIMIT).contains(&request.sizelimit)
            || !(0..=MAX_TIME_LIMIT_SECONDS).contains(&request.timelimit)
        {
            return Err(GalError::InvalidRequest);
        }
        // Validate every AST branch and selector before probing the base, even
        // for an empty snapshot. RootDSE is never a GAL search.
        self.filter.search(View::Gal, request, &[], 0)?;
        if !matches!(
            self.scope.admit(Some(self.reader), request),
            Ok(SearchTarget::Directory(_))
        ) {
            return Err(GalError::InvalidScope);
        }
        self.validate_entries(source.entries)?;

        let size = usize::try_from(request.sizelimit).map_err(|_| GalError::InvalidRequest)?;
        let cap = if size == 0 { limit } else { limit.min(size) };
        let mut results = Vec::new();
        // A chunk cannot contain more matches than its length. Unique DNs
        // also guarantee the shared Base search's one-row cap loses nothing.
        for chunk in source.entries.chunks(cap) {
            let matches = self.filter.search(View::Gal, request, chunk, cap)?;
            if matches.len() > cap - results.len() {
                return Err(GalError::SizeLimitExceeded);
            }
            results.extend(matches);
        }
        Ok(results)
    }

    fn validate_entries(&self, entries: &[Entry<'_>]) -> Result<(), GalError> {
        if entries.len() > MAX_CANDIDATES {
            return Err(GalError::InvalidEntry);
        }
        let mut ids = BTreeSet::new();
        let mut recipients = BTreeMap::new();
        let mut dns = BTreeSet::new();
        for entry in entries {
            if !ids.insert(entry.recipient.id) || entry.member_of.len() > MAX_GROUPS {
                return Err(GalError::InvalidEntry);
            }
            validate_local_entry(entry)?;
            let mut groups = BTreeSet::new();
            for group in entry.member_of {
                if group.kind != RecipientType::DistributionGroup || !groups.insert(group.id) {
                    return Err(GalError::InvalidEntry);
                }
            }
            // A group can recur across rows, but conflicting identity or
            // visibility evidence must never be resolved by input order.
            for &row in std::iter::once(&entry.recipient).chain(entry.member_of) {
                if row.tenant_id != self.policy.tenant_id
                    || row.abp_id != Some(self.policy.id)
                    || row
                        .membership
                        .gal
                        .is_some_and(|id| id != self.policy.global_address_list_id)
                {
                    return Err(GalError::InvalidScope);
                }
                if let Some(previous) = recipients.insert(row.id, row) {
                    if previous.dn != row.dn
                        || previous.kind != row.kind
                        || previous.hidden != row.hidden
                        || previous.membership.gal != row.membership.gal
                    {
                        return Err(GalError::InvalidEntry);
                    }
                } else if row.id <= 0
                    || recipients.len() > MAX_CANDIDATES
                    || !self.scope.contains_leaf(row.tenant_id, row.dn)
                    || !dns.insert(collision_key(row.dn)?)
                {
                    return Err(GalError::InvalidEntry);
                }
            }
        }
        Ok(())
    }
}

fn validate_local_entry(entry: &Entry<'_>) -> Result<(), GalError> {
    // The schema excludes ref and aliasedObjectName. Also reject continuation
    // objects whose target attribute was omitted by the source projection.
    validate_attributes(entry.attributes).map_err(|_| GalError::InvalidEntry)?;
    for attr in entry.attributes {
        if (attr.atype.eq_ignore_ascii_case("objectClass") || attr.atype == "2.5.4.0")
            && attr.vals.iter().any(|v| {
                v.eq_ignore_ascii_case(b"referral")
                    || v.as_slice() == b"2.16.840.1.113730.3.2.6"
                    || v.eq_ignore_ascii_case(b"alias")
                    || v.as_slice() == b"2.5.6.1"
            })
        {
            return Err(GalError::InvalidEntry);
        }
    }
    Ok(())
}

// Only for rejecting collisions between already validated leaf DNs. Never
// use the decoded bytes for containment or as a new LDAP name.
fn collision_key(dn: &str) -> Result<String, GalError> {
    let mut decoded = Vec::with_capacity(dn.len());
    let mut input = dn.bytes();
    while let Some(byte) = input.next() {
        if byte != b'\\' {
            decoded.push(byte);
            continue;
        }
        let high = input.next().ok_or(GalError::InvalidEntry)?;
        if high.is_ascii_hexdigit() {
            let pair = [high, input.next().ok_or(GalError::InvalidEntry)?];
            let hex = std::str::from_utf8(&pair).map_err(|_| GalError::InvalidEntry)?;
            decoded.push(u8::from_str_radix(hex, 16).map_err(|_| GalError::InvalidEntry)?);
        } else {
            decoded.push(high);
        }
    }
    let text = std::str::from_utf8(&decoded).map_err(|_| GalError::InvalidEntry)?;
    Ok(text.to_lowercase())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::abp_filter::{Membership, Recipient};
    use crate::attr_redaction_acl::ReadGrants;
    use ldap3_proto::proto::{LdapDerefAliases, LdapFilter, LdapPartialAttribute, LdapSearchScope};
    use GalError::*;
    use LdapSearchScope::{Base, OneLevel, Subtree};

    const DOMAIN: &str = "dc=example,dc=test";
    const PEOPLE: &str = "ou=People,dc=example,dc=test";
    const READER: SearchPrincipal = SearchPrincipal {
        tenant_id: 7,
        user_id: 42,
    };
    const REVISION: GalRevision = GalRevision {
        reader_id: READER.user_id,
        mailbox_id: 84,
        assignment_generation: 2,
        policy_generation: 3,
        directory_generation: 7,
    };
    const POLICY: AddressBookPolicy = AddressBookPolicy {
        tenant_id: 7,
        id: 20,
        global_address_list_id: 30,
        room_list_id: 31,
        offline_address_book_id: 32,
    };
    const ADA: Recipient<'static> = Recipient {
        tenant_id: 7,
        id: 1,
        abp_id: Some(20),
        dn: r"cn=Smith\, Ada,ou=People,dc=example,dc=test",
        hidden: false,
        kind: RecipientType::UserMailbox,
        membership: Membership {
            gal: Some(30),
            room_list: None,
            oab: None,
        },
    };
    const LEE: Recipient<'static> = Recipient {
        id: 2,
        dn: "uid=Lee,ou=People,dc=example,dc=test",
        ..ADA
    };
    const GROUP: Recipient<'static> = Recipient {
        id: 3,
        dn: "cn=Team,ou=Groups,dc=example,dc=test",
        kind: RecipientType::DistributionGroup,
        ..ADA
    };

    fn bind(root: &str) -> Result<AbpGalFilter<'_>, GalError> {
        let assigned = Some(POLICY.id);
        AbpGalFilter::new(Some(READER), assigned, POLICY, REVISION, DOMAIN, root)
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

    fn snapshot<'a>(entries: &'a [Entry<'a>], done: &'a LdapResult) -> GalSnapshot<'a> {
        GalSnapshot {
            revision: REVISION,
            tenant_id: 7,
            abp_id: 20,
            gal_id: 30,
            entries,
            references: &[],
            done,
        }
    }

    fn search(
        query: &LdapSearchRequest,
        rows: &[Entry<'_>],
        limit: usize,
    ) -> Result<Vec<LdapSearchResultEntry>, GalError> {
        let done = crate::result(LdapResultCode::Success);
        bind(DOMAIN)?.search(query, snapshot(rows, &done), limit)
    }

    #[test]
    fn requires_an_authenticated_assignment_and_a_configured_root() {
        for (reader, assignment, policy) in [
            (None, Some(20), POLICY),
            (
                Some(SearchPrincipal {
                    user_id: 0,
                    ..READER
                }),
                Some(20),
                POLICY,
            ),
            (Some(READER), None, POLICY),
            (Some(READER), Some(21), POLICY),
            (
                Some(READER),
                Some(20),
                AddressBookPolicy {
                    tenant_id: 8,
                    ..POLICY
                },
            ),
            (
                Some(READER),
                Some(20),
                AddressBookPolicy {
                    global_address_list_id: 0,
                    ..POLICY
                },
            ),
            (
                Some(READER),
                Some(20),
                AddressBookPolicy {
                    room_list_id: 30,
                    ..POLICY
                },
            ),
        ] {
            assert_eq!(
                AbpGalFilter::new(reader, assignment, policy, REVISION, DOMAIN, DOMAIN).err(),
                Some(InvalidScope)
            );
        }
        for root in [
            "",
            "dc=other,dc=test",
            "ou=Private,dc=example,dc=test",
            ADA.dn,
        ] {
            assert_eq!(bind(root).err(), Some(InvalidScope));
        }
    }

    #[test]
    fn rejects_missing_generations_and_wrong_mailbox_owner() {
        for revision in [
            GalRevision {
                reader_id: READER.user_id + 1,
                ..REVISION
            },
            GalRevision {
                mailbox_id: 0,
                ..REVISION
            },
            GalRevision {
                assignment_generation: 0,
                ..REVISION
            },
            GalRevision {
                policy_generation: -1,
                ..REVISION
            },
            GalRevision {
                directory_generation: 0,
                ..REVISION
            },
        ] {
            assert_eq!(
                AbpGalFilter::new(Some(READER), Some(20), POLICY, revision, DOMAIN, DOMAIN).err(),
                Some(InvalidScope)
            );
        }
    }

    #[test]
    fn validates_source_evidence_even_without_matches() -> Result<(), GalError> {
        let done = crate::result(LdapResultCode::Success);
        let query = request(PEOPLE, Subtree);
        assert!(search(&query, &[], 1)?.is_empty());
        for source in [
            GalSnapshot {
                revision: GalRevision {
                    directory_generation: REVISION.directory_generation + 1,
                    ..REVISION
                },
                ..snapshot(&[], &done)
            },
            GalSnapshot {
                tenant_id: 8,
                ..snapshot(&[], &done)
            },
            GalSnapshot {
                abp_id: 21,
                ..snapshot(&[], &done)
            },
            GalSnapshot {
                gal_id: 31,
                ..snapshot(&[], &done)
            },
        ] {
            assert_eq!(bind(DOMAIN)?.search(&query, source, 1), Err(InvalidScope));
        }
        Ok(())
    }

    #[test]
    fn deterministic_projection_filters_before_limiting() -> Result<(), GalError> {
        let attrs = [
            attr("cn", "Ada"),
            attr("title", "Engineer"),
            attr("memberOf", GROUP.dn),
        ];
        let hidden = Recipient {
            hidden: true,
            ..LEE
        };
        let unlisted = Recipient {
            membership: Membership::default(),
            ..GROUP
        };
        let rows = [
            entry(hidden, &attrs),
            entry(unlisted, &attrs),
            entry(ADA, &attrs),
        ];
        let mut query = request(DOMAIN, Subtree);
        query.filter = LdapFilter::Equality("CN".into(), "ada".into());
        let expected = vec![LdapSearchResultEntry {
            dn: ADA.dn.into(),
            attributes: vec![attr("cn", "Ada")],
        }];
        for _ in 0..3 {
            assert_eq!(search(&query, &rows, 1)?, expected);
        }
        query.filter = LdapFilter::Not(Box::new(LdapFilter::Present("title".into())));
        assert!(search(&query, &rows, 1)?.is_empty());
        query.filter = LdapFilter::Present("memberOf".into());
        assert!(search(&query, &rows, 1)?.is_empty());
        Ok(())
    }

    #[test]
    fn escaped_leaf_and_scope_distances_respect_the_authorized_ou() -> Result<(), GalError> {
        let attrs = [attr("cn", "Ada")];
        let rows = [entry(ADA, &attrs)];
        let done = crate::result(LdapResultCode::Success);
        let run = |base: &str, scope| {
            bind(PEOPLE)?.search(&request(base, scope), snapshot(&rows, &done), 1)
        };
        assert_eq!(run(&ADA.dn.to_ascii_uppercase(), Base)?.len(), 1);
        assert_eq!(run(PEOPLE, OneLevel)?.len(), 1);
        assert_eq!(run(PEOPLE, Subtree)?.len(), 1);
        assert!(run(PEOPLE, Base)?.is_empty());
        assert!(run(LEE.dn, Base)?.is_empty());
        assert!(search(&request(DOMAIN, OneLevel), &rows, 1)?.is_empty());
        for base in [
            "",
            DOMAIN,
            "ou=Groups,dc=example,dc=test",
            "ou=People,dc=other,dc=test",
            "ou=People,dc=example,dc=test,dc=extra",
            "ou=Otherou=People,dc=example,dc=test",
            r"cn=Name\,ou=People,dc=example,dc=test",
            "cn=x+uid=y,ou=People,dc=example,dc=test",
        ] {
            assert_eq!(run(base, Base), Err(InvalidScope));
        }
        let mut query = request(PEOPLE, OneLevel);
        query.aliases = LdapDerefAliases::Always;
        assert_eq!(search(&query, &rows, 1), Err(InvalidScope));
        Ok(())
    }

    #[test]
    fn mixed_tenants_or_policies_reject_the_entire_read() {
        let attrs = [attr("cn", "Ada")];
        let query = request(ADA.dn, Base);
        for other in [
            Recipient {
                tenant_id: 8,
                ..GROUP
            },
            Recipient {
                abp_id: None,
                ..GROUP
            },
            Recipient {
                abp_id: Some(21),
                ..GROUP
            },
            Recipient {
                membership: Membership {
                    gal: Some(31),
                    ..GROUP.membership
                },
                ..GROUP
            },
        ] {
            let rows = [entry(ADA, &attrs), entry(other, &attrs)];
            assert_eq!(search(&query, &rows, 1), Err(InvalidScope));
            let links = [other];
            let linked = Entry {
                member_of: &links,
                ..entry(ADA, &attrs)
            };
            assert_eq!(search(&query, &[linked], 1), Err(InvalidScope));
        }
    }

    #[test]
    fn only_authorized_groups_can_match_or_be_projected() -> Result<(), GalError> {
        let attrs = [attr("cn", "Ada")];
        let links = [GROUP];
        let rows = [Entry {
            member_of: &links,
            ..entry(ADA, &attrs)
        }];
        let mut query = request(PEOPLE, OneLevel);
        query.attrs = vec!["memberOf".into()];
        query.filter = LdapFilter::Equality("memberOf".into(), GROUP.dn.into());
        assert_eq!(
            search(&query, &rows, 1)?,
            vec![LdapSearchResultEntry {
                dn: ADA.dn.into(),
                attributes: vec![attr("memberOf", GROUP.dn)],
            }]
        );
        let done = crate::result(LdapResultCode::Success);
        assert_eq!(
            bind(PEOPLE)?.search(&query, snapshot(&rows, &done), 1),
            Err(InvalidEntry)
        );
        let hidden = [Recipient {
            hidden: true,
            ..GROUP
        }];
        let rows = [Entry {
            member_of: &hidden,
            ..entry(ADA, &attrs)
        }];
        assert!(search(&query, &rows, 1)?.is_empty());
        Ok(())
    }

    #[test]
    fn referrals_and_incomplete_reads_never_return_local_entries() -> Result<(), GalError> {
        let attrs = [attr("cn", "Ada")];
        let rows = [entry(ADA, &attrs)];
        let query = request(PEOPLE, OneLevel);
        let done = crate::result(LdapResultCode::Success);
        let uri = "ldaps://directory.example.test/ou=People,dc=example,dc=test";
        let run = |source: GalSnapshot<'_>| bind(DOMAIN)?.search(&query, source, 1);
        for uris in [vec![], vec![uri.to_owned()]] {
            let references = [LdapSearchResultReference { uris }];
            assert_eq!(
                run(GalSnapshot {
                    references: &references,
                    ..snapshot(&rows, &done)
                }),
                Err(Referral)
            );
        }
        let mut referred = crate::result(LdapResultCode::Referral);
        assert_eq!(run(snapshot(&rows, &referred)), Err(Referral));
        referred.code = LdapResultCode::Success;
        referred.referral.push(uri.into());
        assert_eq!(run(snapshot(&rows, &referred)), Err(Referral));
        let partial = crate::result(LdapResultCode::SizeLimitExceeded);
        assert_eq!(run(snapshot(&rows, &partial)), Err(Incomplete));
        let mut hinted = crate::result(LdapResultCode::Success);
        hinted.matcheddn = GROUP.dn.into();
        assert_eq!(run(snapshot(&rows, &hinted)), Err(Incomplete));
        for marker in [
            attr("objectClass", "ReFeRrAl"),
            attr("2.5.4.0", "2.16.840.1.113730.3.2.6"),
            attr("objectClass", "alias"),
            attr("ref", uri),
        ] {
            let attrs = [attr("cn", "Ada"), marker];
            assert_eq!(search(&query, &[entry(ADA, &attrs)], 1), Err(InvalidEntry));
        }
        Ok(())
    }

    #[test]
    fn rejects_ambiguous_identities_and_malformed_rows() {
        let attrs = [attr("cn", "Ada")];
        let query = request(ADA.dn, Base);
        let same_dn = ADA.dn.to_ascii_uppercase();
        for other in [
            Recipient { id: ADA.id, ..LEE },
            Recipient {
                dn: &same_dn,
                ..LEE
            },
            Recipient {
                dn: r"cn=Smith\2C Ada,ou=People,dc=example,dc=test",
                ..LEE
            },
            Recipient { id: 0, ..LEE },
            Recipient { dn: "", ..LEE },
            Recipient {
                dn: "cn=Lee,ou=People,dc=other,dc=test",
                ..LEE
            },
        ] {
            assert_eq!(
                search(&query, &[entry(ADA, &attrs), entry(other, &attrs)], 1),
                Err(InvalidEntry)
            );
        }
        let duplicate = [attr("cn", "Ada"), attr("CN", "Lee")];
        assert_eq!(
            search(&query, &[entry(ADA, &duplicate)], 1),
            Err(InvalidEntry)
        );
        let links = [GROUP];
        let linked = Entry {
            member_of: &links,
            ..entry(ADA, &attrs)
        };
        let conflicting = entry(
            Recipient {
                hidden: true,
                ..GROUP
            },
            &attrs,
        );
        assert_eq!(search(&query, &[linked, conflicting], 1), Err(InvalidEntry));
    }

    #[test]
    fn exact_limit_preserves_order_and_one_more_match_fails() -> Result<(), GalError> {
        let attrs = [attr("cn", "Ada")];
        let rows = [entry(LEE, &attrs), entry(ADA, &attrs)];
        let mut query = request(PEOPLE, OneLevel);
        let hits = search(&query, &rows, 2)?;
        assert_eq!(
            hits.iter().map(|hit| hit.dn.as_str()).collect::<Vec<_>>(),
            [LEE.dn, ADA.dn]
        );
        assert_eq!(search(&query, &rows, 1), Err(SizeLimitExceeded));
        query.sizelimit = 1;
        assert_eq!(search(&query, &rows, MAX_PAGE_SIZE), Err(SizeLimitExceeded));
        query.sizelimit = MAX_SIZE_LIMIT;
        query.timelimit = MAX_TIME_LIMIT_SECONDS;
        assert_eq!(search(&query, &rows, MAX_PAGE_SIZE)?, hits);
        Ok(())
    }

    #[test]
    fn shared_page_cap_never_silently_truncates_a_snapshot() -> Result<(), GalError> {
        let attrs = [attr("cn", "Person")];
        let dns: Vec<_> = (0..=MAX_PAGE_SIZE)
            .map(|n| format!("uid=person{n},{PEOPLE}"))
            .collect();
        let rows: Vec<_> = dns
            .iter()
            .zip(1_i64..)
            .map(|(dn, id)| entry(Recipient { dn, id, ..ADA }, &attrs))
            .collect();
        let query = request(PEOPLE, OneLevel);
        assert_eq!(
            search(&query, &rows[..MAX_PAGE_SIZE], MAX_PAGE_SIZE)?.len(),
            MAX_PAGE_SIZE
        );
        assert_eq!(search(&query, &rows, MAX_PAGE_SIZE), Err(SizeLimitExceeded));
        Ok(())
    }

    #[test]
    fn rejects_duplicate_non_group_and_excess_links_even_without_a_grant() {
        let attrs = [attr("cn", "Ada")];
        let query = request(PEOPLE, Subtree);
        for links in [vec![GROUP, GROUP], vec![LEE], vec![GROUP; MAX_GROUPS + 1]] {
            let mut row = entry(ADA, &attrs);
            row.grants.member_of = false;
            row.member_of = &links;
            assert_eq!(search(&query, &[row], 1), Err(InvalidEntry));
        }
    }

    #[test]
    fn invalid_limits_and_filters_fail_even_for_empty_sources() {
        let mut query = request(DOMAIN, Subtree);
        for limit in [0, MAX_PAGE_SIZE + 1, usize::MAX] {
            assert_eq!(search(&query, &[], limit), Err(InvalidRequest));
        }
        for (size, time) in [(-1, 0), (0, -1), (MAX_SIZE_LIMIT + 1, 0), (0, i32::MAX)] {
            query.sizelimit = size;
            query.timelimit = time;
            assert_eq!(search(&query, &[], 1), Err(InvalidRequest));
        }
        let mut query = request("dc=other,dc=test", Subtree);
        query.filter = LdapFilter::And(vec![]);
        assert_eq!(search(&query, &[], 1), Err(InvalidRequest));
    }
}
