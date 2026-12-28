//! EX13-18 Stage B (#1566). One GAL search over batches from a single directory snapshot.
//! Pin the full assignment at enqueue. Resolve the live bind, policy and usable substring
//! indexes independently at dispatch and hold that snapshot until the search completes.
//! Batches are internal reads, never client-controlled pages or continuation tokens.
#![forbid(unsafe_code)]

use crate::abp_filter::AddressBookPolicy;
use crate::address_list_eval::MAX_PAGE_SIZE;
use crate::attr_redaction_acl::AclError;
use crate::filter_ast_depth_guard::{FilterAstDepthGuard, SubstringIndexes};
use crate::ldap_abp_gal_guard::{Binding, Entry, LdapAbpGalGuard, Live};
use crate::search_base_scope_guard::{SearchBaseScopeGuard, SearchTarget};
use crate::search_timeout_guard::SearchPrincipal;
use ldap3_proto::proto::{LdapSearchRequest, LdapSearchResultEntry, LdapSearchScope};
use setjoin_authz::principals::UserPrincipal;
use std::fmt;

/// Preserve the source binding even for an empty batch. Rows and group links
/// retain their own visibility evidence for the existing projection guard.
pub struct GalBatch<'a> {
    pub binding: Binding,
    pub entries: &'a [Entry<'a>],
}

impl fmt::Debug for GalBatch<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("GalBatch([redacted])")
    }
}

/// A single-use pin on the reader and all three list references.
pub struct LdapAbpGalFilterGuard {
    queued: Binding,
    room_list_id: i64,
    book_id: i64,
}

impl fmt::Debug for LdapAbpGalFilterGuard {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("LdapAbpGalFilterGuard([redacted])")
    }
}

impl LdapAbpGalFilterGuard {
    /// Use the server's resolved assignment. A shared GAL never implies a shared ABP.
    pub fn new(queued: Binding, policy: AddressBookPolicy) -> Result<Self, AclError> {
        LdapAbpGalGuard::new(queued)?;
        let room_list_id = policy.room_list_id;
        let book_id = policy.offline_address_book_id;
        let guard = Self {
            queued,
            room_list_id,
            book_id,
        };
        if !guard.matches_policy(policy)
            || room_list_id <= 0
            || book_id <= 0
            || room_list_id == book_id
            || [room_list_id, book_id].contains(&queued.gal_id)
        {
            return Err(AclError::InvalidScope);
        }
        Ok(guard)
    }

    fn matches_policy(&self, policy: AddressBookPolicy) -> bool {
        policy.tenant_id == self.queued.tenant_id
            && policy.id == self.queued.abp_id
            && policy.global_address_list_id == self.queued.gal_id
            && policy.room_list_id == self.room_list_id
            && policy.offline_address_book_id == self.book_id
    }

    /// Supply disjoint batches in directory order. Only visible matches spend the limit.
    /// A failed read or changed scope discards the entire buffered result. Map scope
    /// refusals to ordinary absence without returning a matched DN or retrying.
    pub fn search<'a>(
        self,
        user: Option<&UserPrincipal>,
        live: Option<Live<'_>>,
        request: &LdapSearchRequest,
        indexes: SubstringIndexes,
        batches: impl IntoIterator<Item = Result<GalBatch<'a>, AclError>>,
        limit: usize,
    ) -> Result<Vec<LdapSearchResultEntry>, AclError> {
        let live = live.ok_or(AclError::InvalidScope)?;
        let project = |entries: &[Entry<'_>], remaining| {
            LdapAbpGalGuard::new(self.queued)?.search(user, Some(live), request, entries, remaining)
        };
        // Authenticate and validate the ACL before opening the source, including
        // for an empty directory or a zero output budget.
        project(&[], 0)?;
        let cap = self.result_limit(live, request, indexes, limit)?;
        self.collect_batches(batches, cap, project)
    }

    fn result_limit(
        &self,
        live: Live<'_>,
        request: &LdapSearchRequest,
        indexes: SubstringIndexes,
        limit: usize,
    ) -> Result<usize, AclError> {
        if live.binding != self.queued || !self.matches_policy(live.policy) {
            return Err(AclError::InvalidScope);
        }
        let reader = SearchPrincipal {
            tenant_id: self.queued.tenant_id,
            user_id: self.queued.owner_id,
        };
        FilterAstDepthGuard::new(reader.tenant_id, indexes)
            .map_err(|_| AclError::InvalidScope)?
            .admit_gal(Some(reader), &request.filter)
            .map_err(|_| AclError::InvalidRequest)?;
        let scope = SearchBaseScopeGuard::new(reader.tenant_id, live.domain, live.root)
            .map_err(|_| AclError::InvalidScope)?;
        if !matches!(
            scope.admit(Some(reader), request),
            Ok(SearchTarget::Directory(_))
        ) {
            return Err(AclError::InvalidScope);
        }

        let size = usize::try_from(request.sizelimit).map_err(|_| AclError::InvalidRequest)?;
        let mut cap = limit.min(MAX_PAGE_SIZE);
        if size != 0 {
            cap = cap.min(size);
        }
        if request.scope == LdapSearchScope::Base {
            cap = cap.min(1);
        }
        Ok(cap)
    }

    fn collect_batches<'a>(
        &self,
        batches: impl IntoIterator<Item = Result<GalBatch<'a>, AclError>>,
        cap: usize,
        project: impl Fn(&[Entry<'a>], usize) -> Result<Vec<LdapSearchResultEntry>, AclError>,
    ) -> Result<Vec<LdapSearchResultEntry>, AclError> {
        let mut results = Vec::new();
        let mut source = batches.into_iter();
        while results.len() < cap {
            let Some(batch) = source.next() else {
                break;
            };
            let batch = batch?;
            if batch.binding != self.queued {
                return Err(AclError::InvalidScope);
            }
            let remaining = cap - results.len();
            let matches = project(batch.entries, remaining)?;
            if matches.len() > remaining {
                return Err(AclError::InvalidEntry);
            }
            results.extend(matches);
        }
        Ok(results)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::attr_filter_depth_guard::MAX_LEADING_WILDCARDS;
    use crate::filter_ast_depth_guard::MAX_SUBSTRING_WILDCARDS;
    use crate::gal_filter::{MAX_DEPTH, MAX_WILDCARDS};
    use crate::ldap_modify_dn_move_guard::State;
    use ldap3_proto::proto::{LdapDerefAliases, LdapFilter, LdapSubstringFilter};
    use AclError::{InvalidEntry, InvalidRequest, InvalidScope};
    use LdapFilter::{And, Equality, Not, Or, Present, Substring};

    const PIN: Binding = Binding {
        tenant_id: 7,
        owner_id: 23,
        bind_id: 42,
        auth_generation: 2,
        directory_generation: 3,
        abp_id: 10,
        gal_id: 11,
    };
    const POLICY: AddressBookPolicy = AddressBookPolicy {
        tenant_id: 7,
        id: 10,
        global_address_list_id: 11,
        room_list_id: 12,
        offline_address_book_id: 13,
    };
    const LIVE: Live<'static> = Live {
        binding: PIN,
        policy: POLICY,
        state: State::Active,
        quarantined: false,
        domain: "dc=example,dc=test",
        root: "ou=People,dc=example,dc=test",
    };

    fn request() -> LdapSearchRequest {
        LdapSearchRequest {
            base: LIVE.root.into(),
            scope: LdapSearchScope::Subtree,
            aliases: LdapDerefAliases::Never,
            sizelimit: 0,
            timelimit: 0,
            typesonly: false,
            filter: Present("cn".into()),
            attrs: vec!["cn".into()],
        }
    }

    fn guard() -> Result<LdapAbpGalFilterGuard, AclError> {
        LdapAbpGalFilterGuard::new(PIN, POLICY)
    }

    fn batch(binding: Binding) -> GalBatch<'static> {
        GalBatch {
            binding,
            entries: &[],
        }
    }

    #[test]
    fn missing_authority_denies_before_polling_even_at_zero() -> Result<(), AclError> {
        for live in [None, Some(LIVE)] {
            for limit in [0, 1] {
                let source = std::iter::once(Err(InvalidEntry)).inspect(|_| unreachable!());
                let indexes = SubstringIndexes::default();
                assert_eq!(
                    guard()?.search(None, live, &request(), indexes, source, limit),
                    Err(InvalidScope)
                );
            }
        }
        assert_eq!(
            format!("{:?}", guard()?),
            "LdapAbpGalFilterGuard([redacted])"
        );
        assert_eq!(format!("{:?}", batch(PIN)), "GalBatch([redacted])");
        Ok(())
    }

    #[test]
    fn invalid_ids_or_colliding_lists_cannot_be_pinned() {
        let deny = |pin, policy| {
            assert!(matches!(
                LdapAbpGalFilterGuard::new(pin, policy),
                Err(InvalidScope)
            ));
        };
        for id in [i64::MIN, -1, 0] {
            let mut tenant = POLICY;
            tenant.tenant_id = id;
            deny(
                Binding {
                    tenant_id: id,
                    ..PIN
                },
                tenant,
            );
            deny(
                Binding {
                    owner_id: id,
                    ..PIN
                },
                POLICY,
            );
            deny(
                Binding { abp_id: id, ..PIN },
                AddressBookPolicy { id, ..POLICY },
            );
            let mut gal = POLICY;
            gal.global_address_list_id = id;
            deny(Binding { gal_id: id, ..PIN }, gal);
            let mut rooms = POLICY;
            rooms.room_list_id = id;
            deny(PIN, rooms);
            let mut book = POLICY;
            book.offline_address_book_id = id;
            deny(PIN, book);
        }
        deny(Binding { bind_id: 0, ..PIN }, POLICY);
        deny(
            Binding {
                auth_generation: 0,
                ..PIN
            },
            POLICY,
        );
        deny(
            Binding {
                directory_generation: 0,
                ..PIN
            },
            POLICY,
        );
        deny(
            PIN,
            AddressBookPolicy {
                room_list_id: 11,
                ..POLICY
            },
        );
        for id in [11, 12] {
            deny(
                PIN,
                AddressBookPolicy {
                    offline_address_book_id: id,
                    ..POLICY
                },
            );
        }
    }

    #[test]
    fn a_shared_gal_does_not_authorize_a_changed_assignment() -> Result<(), AclError> {
        let guard = guard()?;
        for policy in [
            AddressBookPolicy {
                tenant_id: 8,
                ..POLICY
            },
            AddressBookPolicy { id: 20, ..POLICY },
            AddressBookPolicy {
                global_address_list_id: 21,
                ..POLICY
            },
            AddressBookPolicy {
                room_list_id: 22,
                ..POLICY
            },
            AddressBookPolicy {
                offline_address_book_id: 23,
                ..POLICY
            },
        ] {
            let live = Live { policy, ..LIVE };
            assert_eq!(
                guard.result_limit(live, &request(), SubstringIndexes::default(), 1),
                Err(InvalidScope)
            );
        }
        Ok(())
    }

    #[test]
    fn changed_bind_or_batch_discards_already_buffered_matches() -> Result<(), AclError> {
        let guard = guard()?;
        for binding in [
            Binding {
                tenant_id: 8,
                ..PIN
            },
            Binding {
                owner_id: 24,
                ..PIN
            },
            Binding { bind_id: 43, ..PIN },
            Binding {
                auth_generation: 3,
                ..PIN
            },
            Binding {
                directory_generation: 4,
                ..PIN
            },
            Binding { abp_id: 20, ..PIN },
            Binding { gal_id: 21, ..PIN },
        ] {
            let live = Live { binding, ..LIVE };
            assert_eq!(
                guard.result_limit(live, &request(), SubstringIndexes::default(), 1),
                Err(InvalidScope)
            );
            let batches = [Ok(batch(PIN)), Ok(batch(binding))];
            assert_eq!(
                guard.collect_batches(batches, 2, |_, _| Ok(vec![result()])),
                Err(InvalidScope)
            );
        }
        Ok(())
    }

    #[test]
    fn invalid_filters_take_precedence_over_inaccessible_bases() -> Result<(), AclError> {
        let guard = guard()?;
        let indexes = SubstringIndexes::default();
        for base in [
            "",
            LIVE.domain,
            "ou=Groups,dc=example,dc=test",
            "dc=other,dc=test",
        ] {
            let mut query = request();
            query.base = base.into();
            assert_eq!(
                guard.result_limit(LIVE, &query, indexes, 0),
                Err(InvalidScope)
            );
            query.filter = Or(vec![
                Present("cn".into()),
                Not(Box::new(Present("tenantId".into()))),
            ]);
            assert_eq!(
                guard.result_limit(LIVE, &query, indexes, 0),
                Err(InvalidRequest)
            );
        }
        let mut query = request();
        query.aliases = LdapDerefAliases::Always;
        assert_eq!(
            guard.result_limit(LIVE, &query, indexes, 1),
            Err(InvalidScope)
        );
        Ok(())
    }

    #[test]
    fn depth_and_wildcards_include_negative_and_late_branches() -> Result<(), AclError> {
        let guard = guard()?;
        let check = |filter| {
            let query = LdapSearchRequest {
                filter,
                ..request()
            };
            guard.result_limit(LIVE, &query, SubstringIndexes::default(), 1)
        };
        let mut deep = Equality("cn".into(), "Ada".into());
        for _ in 1..MAX_DEPTH {
            deep = Not(Box::new(deep));
        }
        assert_eq!(check(deep.clone()), Ok(1));
        assert_eq!(check(Not(Box::new(deep))), Err(InvalidRequest));

        let leaf = Present("cn".into());
        let full = And(vec![leaf.clone(); MAX_WILDCARDS]);
        assert_eq!(check(full.clone()), Ok(1));
        assert_eq!(
            check(Or(vec![full, Not(Box::new(leaf))])),
            Err(InvalidRequest)
        );
        let pattern = |gaps: usize| {
            Substring(
                "cn".into(),
                LdapSubstringFilter {
                    initial: Some("A".into()),
                    any: vec!["d".into(); gaps - 1],
                    final_: Some("a".into()),
                },
            )
        };
        assert_eq!(check(pattern(MAX_SUBSTRING_WILDCARDS)), Ok(1));
        assert_eq!(
            check(pattern(MAX_SUBSTRING_WILDCARDS + 1)),
            Err(InvalidRequest)
        );
        Ok(())
    }

    #[test]
    fn leading_wildcards_require_a_scoped_index_and_share_a_budget() -> Result<(), AclError> {
        let guard = guard()?;
        let pattern = Substring(
            "cn".into(),
            LdapSubstringFilter {
                final_: Some("a".into()),
                ..Default::default()
            },
        );
        let mut query = request();
        query.filter = Or(vec![pattern.clone(); MAX_LEADING_WILDCARDS]);
        let mut indexes = SubstringIndexes::default();
        assert_eq!(
            guard.result_limit(LIVE, &query, indexes, 1),
            Err(InvalidRequest)
        );
        indexes.cn = true;
        assert_eq!(guard.result_limit(LIVE, &query, indexes, 1), Ok(1));
        query.filter = And(vec![query.filter, pattern]);
        assert_eq!(
            guard.result_limit(LIVE, &query, indexes, 1),
            Err(InvalidRequest)
        );
        Ok(())
    }

    #[test]
    fn server_caller_ldap_and_base_limits_intersect() -> Result<(), AclError> {
        let guard = guard()?;
        let cap = |query: &LdapSearchRequest, limit| {
            guard.result_limit(LIVE, query, SubstringIndexes::default(), limit)
        };
        let mut query = request();
        assert_eq!(cap(&query, usize::MAX), Ok(MAX_PAGE_SIZE));
        assert_eq!(cap(&query, 0), Ok(0));
        query.sizelimit = i32::MAX;
        assert_eq!(cap(&query, usize::MAX), Ok(MAX_PAGE_SIZE));
        query.sizelimit = 3;
        assert_eq!(cap(&query, 2), Ok(2));
        assert_eq!(cap(&query, 4), Ok(3));
        query.scope = LdapSearchScope::Base;
        query.base = "cn=Ada,ou=People,dc=example,dc=test".into();
        assert_eq!(cap(&query, 4), Ok(1));
        for size in [-1, i32::MIN] {
            query.sizelimit = size;
            assert_eq!(cap(&query, 0), Err(InvalidRequest));
        }
        Ok(())
    }

    fn result() -> LdapSearchResultEntry {
        LdapSearchResultEntry {
            dn: "cn=Ada,ou=People,dc=example,dc=test".into(),
            attributes: vec![],
        }
    }

    #[test]
    fn only_matches_spend_the_shared_budget_and_no_extra_batch_is_read() -> Result<(), AclError> {
        let guard = guard()?;
        let calls = std::cell::Cell::new(0);
        let batches = [
            Ok(batch(PIN)),
            Ok(batch(PIN)),
            Ok(batch(PIN)),
            Err(InvalidEntry),
        ];
        let rows = guard.collect_batches(batches, 3, |_, remaining| {
            let index = calls.get();
            calls.set(index + 1);
            assert_eq!(remaining, [3, 3, 1][index]);
            Ok(vec![result(); [0, 2, 1][index]])
        })?;
        assert_eq!(rows.len(), 3);
        assert_eq!(calls.get(), 3);
        let source = [Err(InvalidEntry)];
        assert!(guard
            .collect_batches(source, 0, |_, _| unreachable!())?
            .is_empty());
        Ok(())
    }

    #[test]
    fn hard_cap_spans_batches_even_with_no_client_limit() -> Result<(), AclError> {
        let guard = guard()?;
        let cap = guard.result_limit(LIVE, &request(), SubstringIndexes::default(), usize::MAX)?;
        let batches = (0..=MAX_PAGE_SIZE).map(|_| Ok(batch(PIN)));
        let rows = guard.collect_batches(batches, cap, |_, _| Ok(vec![result()]))?;
        assert_eq!(rows.len(), MAX_PAGE_SIZE);
        Ok(())
    }

    #[test]
    fn source_errors_and_overproduction_return_no_partial_result() -> Result<(), AclError> {
        let guard = guard()?;
        let batches = [Ok(batch(PIN)), Err(InvalidEntry)];
        assert_eq!(
            guard.collect_batches(batches, 2, |_, _| Ok(vec![result()])),
            Err(InvalidEntry)
        );
        assert_eq!(
            guard.collect_batches([Ok(batch(PIN))], 1, |_, _| Ok(vec![result(); 2])),
            Err(InvalidEntry)
        );
        Ok(())
    }
}
