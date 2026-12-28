//! EX13-18 Stage B (#1566). One GAL search over batches from a single directory snapshot.
//! Pin the full assignment at enqueue. Resolve the live bind, policy and usable substring
//! indexes independently at dispatch and hold that snapshot until the search completes.
//! Batches are internal reads, never client-controlled pages or continuation tokens.
#![forbid(unsafe_code)]

use crate::abp_filter::AddressBookPolicy;
use crate::address_list_eval::MAX_PAGE_SIZE;
use crate::attr_redaction_acl::AclError;
use crate::bind_throttle_guard::{Attempt, BindMethod, BindThrottleGuard, Scope};
use crate::filter_ast_depth_guard::{FilterAstDepthGuard, SubstringIndexes};
use crate::ldap_abp_gal_guard::{Binding, Entry, LdapAbpGalGuard, Live};
use crate::search_base_scope_guard::{SearchBaseScopeGuard, SearchTarget};
use crate::search_timeout_guard::SearchPrincipal;
use ldap3_proto::proto::{LdapSearchRequest, LdapSearchResultEntry, LdapSearchScope};
use setjoin_authz::principals::UserPrincipal;
use std::fmt;

/// One reservation for the whole Bind exchange, including all SASL steps.
#[must_use]
pub struct PendingBind {
    attempt: Attempt,
    tenant_id: i64,
    bind_id: u64,
}

impl fmt::Debug for PendingBind {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("PendingBind([redacted])")
    }
}

/// Retain only for this authenticated Bind. Searches never spend another Bind slot.
pub struct BindThrottleSnapshot {
    tenant_id: i64,
    bind_id: u64,
    owner_id: i64,
    auth_generation: u64,
}

impl fmt::Debug for BindThrottleSnapshot {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("BindThrottleSnapshot([redacted])")
    }
}

impl PendingBind {
    /// Settle on the same shared guard. Pass None on authentication failure.
    pub fn finish(
        self,
        throttle: &mut BindThrottleGuard,
        user: Option<&UserPrincipal>,
        now: i64,
    ) -> Result<BindThrottleSnapshot, AclError> {
        let Some(user) = user.filter(|user| {
            user.domain_id() == Some(self.tenant_id)
                && !user.is_guest()
                && user.impersonator().is_none()
                && user.agent_grant_id().is_none()
        }) else {
            throttle
                .record_failure(self.attempt, now)
                .map_err(|_| AclError::InvalidScope)?;
            return Err(AclError::InvalidScope);
        };
        throttle
            .record_success(self.attempt, now)
            .map_err(|_| AclError::InvalidScope)?;
        Ok(BindThrottleSnapshot {
            tenant_id: self.tenant_id,
            bind_id: self.bind_id,
            owner_id: user.user().get(),
            auth_generation: user.generation().0,
        })
    }
}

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
    /// Reserve before verification, using a fresh server-issued Bind ID.
    /// Release the shared throttle lock while verifying credentials.
    pub fn begin_bind(
        throttle: &mut BindThrottleGuard,
        scope: Scope,
        bind_id: u64,
        method: BindMethod,
        tls_active: bool,
        now: i64,
    ) -> Result<PendingBind, AclError> {
        if bind_id == 0 {
            return Err(AclError::InvalidScope);
        }
        let attempt = throttle
            .begin(scope, method, tls_active, now)
            .map_err(|_| AclError::InvalidScope)?;
        Ok(PendingBind {
            attempt,
            tenant_id: scope.tenant_id,
            bind_id,
        })
    }

    /// Use the server's resolved assignment. A shared GAL never implies a shared ABP.
    pub fn new(
        queued: Binding,
        policy: AddressBookPolicy,
        snapshot: Option<&BindThrottleSnapshot>,
    ) -> Result<Self, AclError> {
        LdapAbpGalGuard::new(queued)?;
        let snapshot = snapshot.ok_or(AclError::InvalidScope)?;
        if snapshot.tenant_id != queued.tenant_id
            || snapshot.bind_id != queued.bind_id
            || snapshot.owner_id != queued.owner_id
            || snapshot.auth_generation != queued.auth_generation
        {
            return Err(AclError::InvalidScope);
        }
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
        // The projection also validates the filter, so check the full assignment first.
        if !self.matches_policy(live.policy) {
            return Err(AclError::InvalidScope);
        }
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
    use crate::abp_filter::{Membership, Recipient};
    use crate::address_list_eval::RecipientType;
    use crate::attr_filter_depth_guard::MAX_LEADING_WILDCARDS;
    use crate::attr_redaction_acl::ReadGrants;
    use crate::bind_throttle_guard::Policy;
    use crate::filter_ast_depth_guard::MAX_SUBSTRING_WILDCARDS;
    use crate::gal_filter::{MAX_DEPTH, MAX_WILDCARDS};
    use crate::ldap_abp_gal_guard::ScopedRecipient;
    use crate::ldap_modify_dn_move_guard::State;
    use ldap3_proto::proto::{
        LdapDerefAliases, LdapFilter, LdapPartialAttribute, LdapSubstringFilter,
    };
    use setjoin_conformance::fixture;
    use setjoin_conformance::harness::{request_tx, BoxError, Db};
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
    const SNAPSHOT: BindThrottleSnapshot = BindThrottleSnapshot {
        tenant_id: PIN.tenant_id,
        bind_id: PIN.bind_id,
        owner_id: PIN.owner_id,
        auth_generation: PIN.auth_generation,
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
        LdapAbpGalFilterGuard::new(PIN, POLICY, Some(&SNAPSHOT))
    }

    fn batch(binding: Binding) -> GalBatch<'static> {
        GalBatch {
            binding,
            entries: &[],
        }
    }

    fn throttle() -> BindThrottleGuard {
        BindThrottleGuard::new(Policy {
            capacity: 6,
            max_per_tenant: 4,
            max_per_peer: 3,
            max_per_principal: 2,
            window_seconds: 10,
            require_tls_for_simple: true,
        })
        .unwrap()
    }

    fn scope(tenant_id: i64) -> Scope {
        Scope {
            tenant_id,
            peer: [192, 0, 2, 1].into(),
            principal_hash: [1; 32],
        }
    }

    #[test]
    fn bind_rejects_missing_id_plaintext_simple_and_invalid_clock() {
        let mut throttle = throttle();
        let key = scope(PIN.tenant_id);
        for (id, tls, now) in [(0, true, 0), (1, false, 0), (2, true, -1)] {
            let bind = LdapAbpGalFilterGuard::begin_bind(
                &mut throttle,
                key,
                id,
                BindMethod::Simple,
                tls,
                now,
            );
            assert_eq!(bind.unwrap_err(), InvalidScope);
        }
    }

    #[test]
    fn bind_limit_counts_pending_and_failed_until_exact_expiry() {
        let mut throttle = throttle();
        let begin = |throttle: &mut BindThrottleGuard, id, method, now| {
            LdapAbpGalFilterGuard::begin_bind(throttle, scope(PIN.tenant_id), id, method, true, now)
        };
        let first = begin(&mut throttle, 1, BindMethod::Simple, 0).unwrap();
        assert_eq!(format!("{first:?}"), "PendingBind([redacted])");
        let _pending = begin(&mut throttle, 2, BindMethod::Sasl, 1).unwrap();
        assert_eq!(
            begin(&mut throttle, 3, BindMethod::Simple, 2).unwrap_err(),
            InvalidScope
        );
        assert_eq!(
            first.finish(&mut throttle, None, 3).unwrap_err(),
            InvalidScope
        );
        // Failure expires at 13, pending at 11. Neither refusal slides the window.
        assert_eq!(
            begin(&mut throttle, 4, BindMethod::Sasl, 10).unwrap_err(),
            InvalidScope
        );
        let _next = begin(&mut throttle, 5, BindMethod::Simple, 11).unwrap();
        assert_eq!(
            begin(&mut throttle, 6, BindMethod::Sasl, 12).unwrap_err(),
            InvalidScope
        );
        let _last = begin(&mut throttle, 7, BindMethod::Sasl, 13).unwrap();
    }

    #[test]
    fn missing_or_mismatched_bind_snapshot_denies_enqueue() {
        assert_eq!(
            LdapAbpGalFilterGuard::new(PIN, POLICY, None).unwrap_err(),
            InvalidScope
        );
        for snapshot in [
            BindThrottleSnapshot {
                tenant_id: 8,
                ..SNAPSHOT
            },
            BindThrottleSnapshot {
                bind_id: 43,
                ..SNAPSHOT
            },
            BindThrottleSnapshot {
                owner_id: 24,
                ..SNAPSHOT
            },
            BindThrottleSnapshot {
                auth_generation: 3,
                ..SNAPSHOT
            },
        ] {
            assert_eq!(
                LdapAbpGalFilterGuard::new(PIN, POLICY, Some(&snapshot)).unwrap_err(),
                InvalidScope
            );
        }
    }

    // Use the listener's authorization path to obtain a sealed principal.
    async fn authenticated_viewer() -> Result<Option<UserPrincipal>, BoxError> {
        let Some(db) = Db::for_case("ldap_abp_gal_filter_guard") else {
            return Ok(None);
        };
        let factory = request_tx(db.app_dsn(), 1)?;
        let owner = db.connect().await?;
        let account = fixture::account(&owner, "gal-reader").await?;
        let viewer: Result<_, BoxError> = async {
            let auth = setjoin_authz::authorize_basic_member_on_pool(
                factory.app_pool(),
                account.user,
                "gal-reader@example.test".into(),
            )
            .await
            .map_err(|_| "fixture member refused")?;
            factory
                .mint_user_from_authorized(&auth, "192.0.2.1")
                .await
                .map_err(BoxError::from)
        }
        .await;
        fixture::remove(&owner, &account).await?;
        viewer.map(Some)
    }

    fn bind_snapshot(viewer: &UserPrincipal, pin: Binding) -> BindThrottleSnapshot {
        let mut throttle = throttle();
        let begin = |throttle: &mut BindThrottleGuard, id, now| {
            LdapAbpGalFilterGuard::begin_bind(
                throttle,
                scope(pin.tenant_id),
                id,
                BindMethod::Simple,
                true,
                now,
            )
            .unwrap()
        };
        let stale = begin(&mut throttle, 1, 0);
        assert_eq!(
            stale.finish(&mut throttle, Some(viewer), 10).unwrap_err(),
            InvalidScope
        );
        let pending = begin(&mut throttle, pin.bind_id, 10);
        let snapshot = pending.finish(&mut throttle, Some(viewer), 11).unwrap();
        assert_eq!(format!("{snapshot:?}"), "BindThrottleSnapshot([redacted])");
        // Success released its reservation, leaving both slots available.
        let _first = begin(&mut throttle, 2, 11);
        let _second = begin(&mut throttle, 3, 11);
        snapshot
    }

    #[tokio::test]
    async fn authenticated_search_checks_assignment_before_filter_and_projects_matches() {
        let Some(viewer) = authenticated_viewer().await.unwrap() else {
            return;
        };
        let pin = Binding {
            tenant_id: viewer.domain_id().unwrap(),
            owner_id: viewer.user().get(),
            auth_generation: viewer.generation().0,
            ..PIN
        };
        let policy = AddressBookPolicy {
            tenant_id: pin.tenant_id,
            ..POLICY
        };
        let live = Live {
            binding: pin,
            policy,
            ..LIVE
        };
        let snapshot = bind_snapshot(&viewer, pin);
        let enqueue = || LdapAbpGalFilterGuard::new(pin, policy, Some(&snapshot)).unwrap();
        let indexes = SubstringIndexes::default();
        let invalid = LdapSearchRequest {
            filter: Present("tenantId".into()),
            ..request()
        };
        for (policy, error) in [
            (policy, InvalidRequest),
            (
                AddressBookPolicy {
                    room_list_id: 22,
                    ..policy
                },
                InvalidScope,
            ),
            (
                AddressBookPolicy {
                    offline_address_book_id: 23,
                    ..policy
                },
                InvalidScope,
            ),
        ] {
            let current = Live { policy, ..live };
            let source = std::iter::once(Err(InvalidEntry)).inspect(|_| unreachable!());
            assert_eq!(
                enqueue().search(Some(&viewer), Some(current), &invalid, indexes, source, 1),
                Err(error)
            );
        }

        let attributes = [LdapPartialAttribute {
            atype: "cn".into(),
            vals: vec![b"Ada".to_vec()],
        }];
        let entries = [Entry {
            subject: ScopedRecipient {
                binding: pin,
                recipient: Recipient {
                    tenant_id: pin.tenant_id,
                    id: 1,
                    abp_id: Some(pin.abp_id),
                    dn: "cn=Ada,ou=People,dc=example,dc=test",
                    hidden: false,
                    kind: RecipientType::UserMailbox,
                    membership: Membership {
                        gal: Some(pin.gal_id),
                        ..Default::default()
                    },
                },
            },
            attributes: &attributes,
            grants: ReadGrants {
                cn: true,
                ..Default::default()
            },
            member_of: &[],
        }];
        let batches = [
            Ok(batch(pin)),
            Ok(GalBatch {
                binding: pin,
                entries: &entries,
            }),
        ];
        let rows = enqueue()
            .search(Some(&viewer), Some(live), &request(), indexes, batches, 1)
            .unwrap();
        assert_eq!(rows.len(), 1);
        assert_eq!(rows[0].dn, entries[0].subject.recipient.dn);
        assert_eq!(rows[0].attributes, attributes);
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
                LdapAbpGalFilterGuard::new(pin, policy, Some(&SNAPSHOT)),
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
