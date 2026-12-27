//! In-memory AD SID admission for one tenant and source generation. Seed from
//! independently verified bindings, including durable fences. Never learn a
//! new SID or migration from the row being checked. Reconcile legitimate SID
//! changes separately under the source lease.
//!
//! Check each observation, including after a rejected row. The owner must
//! persist new fences even on failure and recheck authority and the binding
//! atomically with any write. No directory names or SID bytes go into errors.
#![forbid(unsafe_code)]

use crate::ad_diff_planner::{ObjectGuid, MAX_ROWS};
pub use crate::ad_uac_sync_guard::{Binding, SourceScope};
use setjoin_authz::principals::{AdminPrincipal, UserPrincipal};
use setjoin_contracts::ids::{ActorId, Generation};
use std::collections::{BTreeSet, HashMap, HashSet};

pub const MAX_HISTORY: usize = 16;

/// The SID itself cannot prove forest membership. Resolve the origin from
/// trusted directory metadata for each value, including historical values.
/// Unknown provenance must fail closed (nil GUID).
#[derive(Clone, Copy)]
pub struct Sid<'a> {
    pub forest_guid: ObjectGuid,
    pub bytes: &'a [u8],
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Fence {
    Tampered,
    Quarantined,
    Revoked,
}

/// Supply the complete attributes. Only the trusted binding owner may
/// supply a pre-existing fence or independent terminal evidence.
#[derive(Clone, Copy)]
pub struct Account<'a> {
    pub binding: Binding,
    pub object_sid: Sid<'a>,
    pub sid_history: &'a [Sid<'a>],
    pub fence: Option<Fence>,
}

#[derive(Clone, Copy)]
pub struct Policy {
    /// Inclusive, 0..=MAX_HISTORY. Zero disallows even approved history.
    pub max_history: usize,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Denial {
    Forbidden,
    InvalidBinding,
    InvalidSid,
    DuplicateBinding,
    LimitExceeded,
    AllocationFailed,
    Fenced(Fence),
    InvalidClock,
    InvalidPolicy,
    HistoryDisallowed,
}

struct Writer<'a> {
    user: (ActorId, Generation),
    admin: (ActorId, Generation),
    domain: Option<i64>,
    guest: bool,
    impersonated: bool,
    agent: bool,
    admin_scope: Option<i64>,
    unconfined: bool,
    roles: usize,
    enforced_classes: Option<&'a BTreeSet<String>>,
}

impl Writer<'_> {
    fn require_direct_user(
        &self,
        tenant: i64,
        permitted: impl FnOnce(&[&str]) -> bool,
        global_any: impl FnOnce(&[&str]) -> bool,
    ) -> Result<(), Denial> {
        if tenant <= 0
            || self.domain != Some(tenant)
            || self.guest
            || self.impersonated
            || self.agent
            || self.user.1 == Generation(0)
            || self.user != self.admin
            || self.admin_scope.is_some_and(|id| id != tenant)
            || !self.unconfined
            || self.roles == 0
            || self
                .enforced_classes
                .is_some_and(|classes| classes.len() != 1 || !classes.contains("security"))
            || !permitted(&crate::IDENTITY_WRITE)
        {
            return Err(Denial::Forbidden);
        }
        // The permission union can combine an OU-only write with another
        // role's unconfined read. Only a single tenant role is unambiguous.
        if (self.roles > 1 || self.admin_scope.is_none()) && !global_any(&crate::IDENTITY_WRITE) {
            return Err(Denial::Forbidden);
        }
        Ok(())
    }
}

struct Domain {
    forest_guid: ObjectGuid,
    parts: [u8; 12],
}

impl Domain {
    fn parse(sid: Sid<'_>) -> Option<Self> {
        // Revision, count, big-endian NT authority, then little-endian
        // subauthorities. The domain and account counts differ by one.
        let [1, 4, 0, 0, 0, 0, 0, 5, 21, 0, 0, 0, tail @ ..] = sid.bytes else {
            return None;
        };
        let parts: [u8; 12] = tail.try_into().ok()?;
        if sid.forest_guid == [0; 16] || parts.as_chunks::<4>().0.contains(&[0; 4]) {
            return None;
        }
        Some(Self {
            forest_guid: sid.forest_guid,
            parts,
        })
    }

    fn rid(&self, sid: Sid<'_>) -> Option<u32> {
        let [1, 5, 0, 0, 0, 0, 0, 5, 21, 0, 0, 0, parts @ .., a, b, c, d] = sid.bytes else {
            return None;
        };
        if sid.forest_guid != self.forest_guid || parts != self.parts {
            return None;
        }
        // Exclude the entire well-known range (including built-in aliases)
        // and values outside the expanded 31-bit AD RID pool.
        let rid = u32::from_le_bytes([*a, *b, *c, *d]);
        (1000..=0x7fff_ffff).contains(&rid).then_some(rid)
    }

    fn pins(&self, account: &Account<'_>) -> Option<Pins> {
        if account.sid_history.len() > MAX_HISTORY {
            return None;
        }
        let primary = self.rid(account.object_sid)?;
        // History is unordered. Zero padding cannot match a valid RID.
        let mut history = [0; MAX_HISTORY];
        for (dest, sid) in history.iter_mut().zip(account.sid_history) {
            *dest = self.rid(*sid)?;
        }
        history.sort_unstable();
        Some(Pins { primary, history })
    }
}

#[derive(Eq, PartialEq)]
struct Pins {
    primary: u32,
    history: [u32; MAX_HISTORY],
}

struct Slot {
    user_id: ActorId,
    pins: Pins,
    fence: Option<Fence>,
}

/// Fixed inventory. Observations cannot allocate slots or evict a fence.
pub struct ObjectSidSpoofGuard {
    scope: SourceScope,
    domain: Domain,
    slots: HashMap<ObjectGuid, Slot>,
}

impl ObjectSidSpoofGuard {
    /// Pin a trusted binary domain SID and each account's approved SID set.
    /// A SID can occur only once across all current and historical owners.
    pub fn new(
        scope: SourceScope,
        domain_sid: Sid<'_>,
        inventory: &[Account<'_>],
    ) -> Result<Self, Denial> {
        if scope.tenant_id <= 0 || scope.source_id <= 0 || scope.generation == Generation(0) {
            return Err(Denial::InvalidBinding);
        }
        if inventory.len() > MAX_ROWS {
            return Err(Denial::LimitExceeded);
        }
        let domain = Domain::parse(domain_sid).ok_or(Denial::InvalidSid)?;
        let mut slots = HashMap::new();
        let mut users = HashSet::new();
        let mut rids = HashSet::new();
        slots
            .try_reserve(inventory.len())
            .map_err(|_| Denial::AllocationFailed)?;
        users
            .try_reserve(inventory.len())
            .map_err(|_| Denial::AllocationFailed)?;
        for account in inventory {
            let binding = account.binding;
            if binding.scope != scope || binding.object_guid == [0; 16] {
                return Err(Denial::InvalidBinding);
            }
            let pins = domain.pins(account).ok_or(Denial::InvalidSid)?;
            let count = account
                .sid_history
                .len()
                .checked_add(1)
                .ok_or(Denial::LimitExceeded)?;
            rids.try_reserve(count)
                .map_err(|_| Denial::AllocationFailed)?;
            if !users.insert(binding.user_id)
                || !rids.insert(pins.primary)
                || pins
                    .history
                    .iter()
                    .any(|&rid| rid != 0 && !rids.insert(rid))
            {
                return Err(Denial::DuplicateBinding);
            }
            let slot = Slot {
                user_id: binding.user_id,
                pins,
                fence: account.fence,
            };
            if slots.insert(binding.object_guid, slot).is_some() {
                return Err(Denial::DuplicateBinding);
            }
        }
        Ok(Self {
            scope,
            domain,
            slots,
        })
    }

    /// Record authoritative fence or SID-tamper evidence without principals
    /// or a clock. Binding is verified before reading or writing `slot.fence`.
    pub fn observe(&mut self, account: Account<'_>) -> Result<(), Denial> {
        let binding = account.binding;
        if binding.scope != self.scope || binding.object_guid == [0; 16] {
            return Err(Denial::InvalidBinding);
        }
        let slot = self
            .slots
            .get_mut(&binding.object_guid)
            .filter(|slot| slot.user_id == binding.user_id)
            .ok_or(Denial::InvalidBinding)?;
        if let Some(fence) = slot.fence {
            return Err(Denial::Fenced(fence));
        }
        // No clock, policy or allocation may suppress matching evidence.
        if let Some(fence) = account.fence.or_else(|| {
            (self.domain.pins(&account).as_ref() != Some(&slot.pins)).then_some(Fence::Tampered)
        }) {
            slot.fence = Some(fence);
            return Err(Denial::Fenced(fence));
        }
        Ok(())
    }

    /// Use fresh sealed principals for the same session. A fenced result
    /// always reports the first terminal reason for this exact binding.
    pub fn check(
        &mut self,
        user: &UserPrincipal,
        admin: &AdminPrincipal,
        account: Account<'_>,
        policy: Policy,
        now_secs: i64,
    ) -> Result<(), Denial> {
        self.observe(account)?;
        Writer {
            user: (user.user(), user.generation()),
            admin: (admin.actor(), admin.generation()),
            domain: user.domain_id(),
            guest: user.is_guest(),
            impersonated: user.impersonator().is_some(),
            agent: user.agent_grant_id().is_some(),
            admin_scope: admin.enforced_domain_scope(),
            unconfined: admin.is_unconfined(),
            roles: admin.role_group_ids().len(),
            enforced_classes: admin.sod_enforced().then(|| admin.active_sod_classes()),
        }
        .require_direct_user(
            self.scope.tenant_id,
            |keys| admin.require_any_permission(keys).is_ok(),
            |keys| admin.global_any(keys),
        )?;
        self.admit(account, policy, now_secs)
    }

    fn admit(&mut self, account: Account<'_>, policy: Policy, now_secs: i64) -> Result<(), Denial> {
        self.observe(account)?;
        if now_secs < 0 {
            return Err(Denial::InvalidClock);
        }
        if policy.max_history > MAX_HISTORY {
            return Err(Denial::InvalidPolicy);
        }
        if account.sid_history.len() > policy.max_history {
            return Err(Denial::HistoryDisallowed);
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const SCOPE: SourceScope = SourceScope {
        tenant_id: 7,
        source_id: 9,
        generation: Generation(3),
    };
    const DOMAIN: [u8; 24] = [
        1, 4, 0, 0, 0, 0, 0, 5, 21, 0, 0, 0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12,
    ];
    const ALLOW: Policy = Policy {
        max_history: MAX_HISTORY,
    };
    const INVALID: Policy = Policy {
        max_history: usize::MAX,
    };
    const TAMPER: Denial = Denial::Fenced(Fence::Tampered);

    fn binary(rid: u32) -> [u8; 28] {
        let mut bytes = [0; 28];
        bytes[..24].copy_from_slice(&DOMAIN);
        bytes[1] = 5;
        bytes[24..].copy_from_slice(&rid.to_le_bytes());
        bytes
    }

    fn sid(bytes: &[u8]) -> Sid<'_> {
        Sid {
            forest_guid: [8; 16],
            bytes,
        }
    }

    fn actor(n: u8) -> ActorId {
        ActorId::new(i64::from(n)).unwrap()
    }

    fn account(n: u8, bytes: &[u8]) -> Account<'_> {
        Account {
            binding: Binding {
                scope: SCOPE,
                object_guid: [n; 16],
                user_id: actor(n),
            },
            object_sid: sid(bytes),
            sid_history: &[],
            fence: None,
        }
    }

    fn seed(rows: &[Account<'_>]) -> Result<ObjectSidSpoofGuard, Denial> {
        ObjectSidSpoofGuard::new(SCOPE, sid(&DOMAIN), rows)
    }

    fn writer() -> Writer<'static> {
        Writer {
            user: (actor(4), Generation(5)),
            admin: (actor(4), Generation(5)),
            domain: Some(7),
            guest: false,
            impersonated: false,
            agent: false,
            admin_scope: Some(7),
            unconfined: true,
            roles: 1,
            enforced_classes: None,
        }
    }

    fn exact(keys: &[&str]) -> bool {
        keys == ["identity.write"]
    }

    #[test]
    fn only_direct_same_tenant_session_can_reach_permission_checks() {
        let base = writer();
        for invalid in [
            Writer {
                guest: true,
                ..writer()
            },
            Writer {
                agent: true,
                ..writer()
            },
            Writer {
                impersonated: true,
                ..writer()
            },
            Writer {
                domain: None,
                ..writer()
            },
            Writer {
                domain: Some(8),
                ..writer()
            },
            Writer {
                admin_scope: Some(8),
                ..writer()
            },
            Writer {
                unconfined: false,
                ..writer()
            },
            Writer {
                roles: 0,
                ..writer()
            },
            Writer {
                admin: (actor(5), base.user.1),
                ..writer()
            },
            Writer {
                admin: (base.user.0, Generation(6)),
                ..writer()
            },
            Writer {
                user: (actor(4), Generation(0)),
                admin: (actor(4), Generation(0)),
                ..writer()
            },
        ] {
            assert_eq!(
                invalid.require_direct_user(7, |_| unreachable!(), |_| unreachable!()),
                Err(Denial::Forbidden)
            );
        }
        assert_eq!(base.require_direct_user(7, exact, |_| false), Ok(()));
        assert_eq!(
            base.require_direct_user(7, |_| false, exact),
            Err(Denial::Forbidden)
        );
    }

    #[test]
    fn permission_cannot_borrow_global_reach_or_another_sod_class() {
        for (roles, admin_scope) in [(1, None), (2, Some(7)), (2, None)] {
            let w = Writer {
                roles,
                admin_scope,
                ..writer()
            };
            assert_eq!(
                w.require_direct_user(7, exact, |_| false),
                Err(Denial::Forbidden)
            );
            assert_eq!(w.require_direct_user(7, exact, exact), Ok(()));
        }
        for classes in [
            BTreeSet::new(),
            BTreeSet::from(["audit".into()]),
            BTreeSet::from(["system".into()]),
            BTreeSet::from(["Security".into()]),
            BTreeSet::from(["security".into(), "audit".into()]),
        ] {
            let w = Writer {
                enforced_classes: Some(&classes),
                ..writer()
            };
            assert_eq!(
                w.require_direct_user(7, exact, exact),
                Err(Denial::Forbidden)
            );
        }
        let classes = BTreeSet::from(["security".into()]);
        let w = Writer {
            enforced_classes: Some(&classes),
            ..writer()
        };
        assert_eq!(w.require_direct_user(7, exact, exact), Ok(()));
    }

    #[test]
    fn exact_wire_sizes_revision_authority_counts_and_domain_parts() {
        let domain = Domain::parse(sid(&DOMAIN)).unwrap();
        let bytes = binary(1000);
        assert_eq!(domain.rid(sid(&bytes)), Some(1000));
        for n in 0..bytes.len() {
            assert!(domain.rid(sid(&bytes[..n])).is_none());
        }
        for n in 0..DOMAIN.len() {
            assert!(Domain::parse(sid(&DOMAIN[..n])).is_none());
        }
        assert!(domain
            .rid(sid(&[bytes.as_slice(), &[0]].concat()))
            .is_none());
        assert!(Domain::parse(sid(&[DOMAIN.as_slice(), &[0]].concat())).is_none());
        for i in 0..24 {
            let mut changed = bytes;
            changed[i] ^= 1;
            assert!(domain.rid(sid(&changed)).is_none());
            if i < 12 {
                let mut invalid = DOMAIN;
                invalid[i] ^= 1;
                assert!(Domain::parse(sid(&invalid)).is_none());
            }
        }
        for i in [12, 16, 20] {
            let mut invalid = DOMAIN;
            invalid[i..i + 4].fill(0);
            assert!(Domain::parse(sid(&invalid)).is_none());
        }
        assert!(Domain::parse(Sid {
            forest_guid: [0; 16],
            ..sid(&DOMAIN)
        })
        .is_none());
    }

    #[test]
    fn privileged_rids_and_builtin_aliases_blocked_in_both_attributes() {
        let bytes = binary(1000);
        let clean = account(1, &bytes);
        for rid in [
            0,
            1,
            500,
            501,
            502,
            512,
            516,
            518,
            519,
            544,
            548,
            549,
            550,
            551,
            999,
            0x8000_0000,
            u32::MAX,
        ] {
            let bad = binary(rid);
            let history = [sid(&bad)];
            for row in [
                account(1, &bad),
                Account {
                    sid_history: &history,
                    ..clean
                },
            ] {
                assert!(matches!(seed(&[row]), Err(Denial::InvalidSid)));
                let mut guard = seed(&[clean]).unwrap();
                assert_eq!(guard.admit(row, INVALID, -1), Err(TAMPER));
                assert_eq!(guard.admit(clean, ALLOW, 0), Err(TAMPER));
            }
        }
        // S-1-5-32-544 has a different subauthority layout.
        let builtin = [1, 2, 0, 0, 0, 0, 0, 5, 32, 0, 0, 0, 32, 2, 0, 0];
        assert!(matches!(
            seed(&[account(1, &builtin)]),
            Err(Denial::InvalidSid)
        ));
    }

    #[test]
    fn forest_and_domain_checked_even_for_preapproved_history_rid() {
        let bytes = binary(1010);
        let approved = binary(1011);
        let history = [sid(&approved)];
        let clean = Account {
            sid_history: &history,
            ..account(1, &bytes)
        };
        let mut foreign = approved;
        foreign[23] ^= 1;
        for bad in [
            sid(&foreign),
            Sid {
                forest_guid: [3; 16],
                ..sid(&approved)
            },
            Sid {
                forest_guid: [0; 16],
                ..sid(&approved)
            },
            sid(&approved[..27]),
        ] {
            let changed = [bad];
            let row = Account {
                sid_history: &changed,
                ..clean
            };
            assert!(matches!(seed(&[row]), Err(Denial::InvalidSid)));
            let mut guard = seed(&[clean]).unwrap();
            assert_eq!(guard.admit(row, INVALID, -1), Err(TAMPER));
            assert_eq!(guard.admit(clean, ALLOW, 1), Err(TAMPER));
        }
        let other_forest = Sid {
            forest_guid: [3; 16],
            ..clean.object_sid
        };
        let row = Account {
            object_sid: other_forest,
            ..clean
        };
        assert_eq!(seed(&[clean]).unwrap().admit(row, ALLOW, 0), Err(TAMPER));
    }

    #[test]
    fn unordered_history_is_pinned_and_limits_do_not_mutate_it() {
        let bytes = binary(1001);
        let a = binary(1101);
        let b = binary(1102);
        let c = binary(1103);
        let history = [sid(&a), sid(&b)];
        let clean = Account {
            sid_history: &history,
            ..account(1, &bytes)
        };
        let mut guard = seed(&[clean]).unwrap();
        assert_eq!(guard.admit(clean, INVALID, -1), Err(Denial::InvalidClock));
        assert_eq!(guard.admit(clean, INVALID, 0), Err(Denial::InvalidPolicy));
        assert_eq!(
            guard.admit(clean, Policy { max_history: 1 }, 0),
            Err(Denial::HistoryDisallowed)
        );
        let reversed = [sid(&b), sid(&a)];
        assert_eq!(
            guard.admit(
                Account {
                    sid_history: &reversed,
                    ..clean
                },
                Policy { max_history: 2 },
                0
            ),
            Ok(())
        );
        for changed in [
            [sid(&a), sid(&c)],
            [sid(&a), sid(&a)],
            [sid(&bytes), sid(&b)],
        ] {
            let row = Account {
                sid_history: &changed,
                ..clean
            };
            assert_eq!(seed(&[clean]).unwrap().admit(row, ALLOW, 0), Err(TAMPER));
        }
        assert_eq!(guard.admit(account(1, &bytes), ALLOW, 0), Err(TAMPER));
    }

    #[test]
    fn binding_precedes_existing_and_new_fences_and_other_accounts_stay_clean() {
        let one = binary(1001);
        let two = binary(1002);
        let clean = account(1, &one);
        let other = account(2, &two);
        let mut guard = seed(&[clean, other]).unwrap();
        let original = clean.binding;
        let invalid = [
            Binding {
                scope: SourceScope {
                    tenant_id: 8,
                    ..SCOPE
                },
                ..original
            },
            Binding {
                scope: SourceScope {
                    source_id: 8,
                    ..SCOPE
                },
                ..original
            },
            Binding {
                scope: SourceScope {
                    generation: Generation(0),
                    ..SCOPE
                },
                ..original
            },
            Binding {
                scope: SourceScope {
                    generation: Generation(4),
                    ..SCOPE
                },
                ..original
            },
            Binding {
                user_id: actor(2),
                ..original
            },
            Binding {
                object_guid: [0; 16],
                ..original
            },
            Binding {
                object_guid: [3; 16],
                ..original
            },
        ];
        for expected in [Ok(()), Err(TAMPER)] {
            for binding in invalid {
                let bad = Account {
                    binding,
                    fence: Some(Fence::Quarantined),
                    ..clean
                };
                assert_eq!(guard.admit(bad, INVALID, -1), Err(Denial::InvalidBinding));
            }
            assert_eq!(guard.admit(clean, ALLOW, 0), expected);
            assert_eq!(guard.admit(account(1, &two), INVALID, -1), Err(TAMPER));
            assert_eq!(guard.admit(other, ALLOW, 0), Ok(()));
        }
    }

    #[test]
    fn first_terminal_reason_survives_bad_time_policy_and_later_evidence() {
        let bytes = binary(1000);
        let clean = account(1, &bytes);
        for fence in [Fence::Quarantined, Fence::Revoked, Fence::Tampered] {
            let closed = Account {
                fence: Some(fence),
                ..clean
            };
            let expected = Err(Denial::Fenced(fence));
            for mut guard in [seed(&[closed]).unwrap(), seed(&[clean]).unwrap()] {
                assert_eq!(guard.admit(closed, INVALID, -1), expected);
                for later in [Fence::Tampered, Fence::Revoked, Fence::Quarantined] {
                    let row = Account {
                        fence: Some(later),
                        ..account(1, &[])
                    };
                    assert_eq!(guard.admit(row, INVALID, -1), expected);
                }
                assert_eq!(guard.admit(clean, ALLOW, 1), expected);
            }
        }
    }

    #[test]
    fn inventory_rejects_ambiguous_owners_and_overlapping_history() {
        let one = binary(1000);
        let two = binary(1001);
        let first = account(1, &one);
        let second = account(2, &two);
        let shared = [sid(&one)];
        for duplicate in [
            account(2, &one),
            Account {
                binding: Binding {
                    user_id: actor(1),
                    ..second.binding
                },
                ..second
            },
            Account {
                binding: Binding {
                    object_guid: [1; 16],
                    ..second.binding
                },
                ..second
            },
            Account {
                sid_history: &shared,
                ..second
            },
        ] {
            assert!(matches!(
                seed(&[first, duplicate]),
                Err(Denial::DuplicateBinding)
            ));
        }
        let twice = [sid(&one), sid(&one)];
        assert!(matches!(
            seed(&[Account {
                sid_history: &twice,
                ..second
            }]),
            Err(Denial::DuplicateBinding)
        ));
    }

    #[test]
    fn no_truncation_or_unbounded_tracking() {
        let bytes = binary(1000);
        let clean = account(1, &bytes);
        for scope in [
            SourceScope {
                tenant_id: 0,
                ..SCOPE
            },
            SourceScope {
                source_id: -1,
                ..SCOPE
            },
            SourceScope {
                generation: Generation(0),
                ..SCOPE
            },
        ] {
            assert!(matches!(
                ObjectSidSpoofGuard::new(scope, sid(&DOMAIN), &[]),
                Err(Denial::InvalidBinding)
            ));
        }
        assert!(matches!(
            seed(&vec![clean; MAX_ROWS + 1]),
            Err(Denial::LimitExceeded)
        ));
        let raw: Vec<_> = (2000..).take(MAX_HISTORY + 1).map(binary).collect();
        let history: Vec<_> = raw.iter().map(|value| sid(value)).collect();
        let full = Account {
            sid_history: &history[..MAX_HISTORY],
            ..clean
        };
        let oversized = Account {
            sid_history: &history,
            ..clean
        };
        assert!(matches!(seed(&[oversized]), Err(Denial::InvalidSid)));
        let mut guard = seed(&[full]).unwrap();
        assert_eq!(guard.admit(full, ALLOW, 1), Ok(()));
        assert_eq!(guard.admit(oversized, INVALID, -1), Err(TAMPER));
        assert_eq!(guard.admit(full, ALLOW, 1), Err(TAMPER));
    }

    #[test]
    fn foreign_primary_or_injected_history_fences_even_when_history_is_disabled() {
        let bytes = binary(1001);
        let clean = account(1, &bytes);
        let mut foreign = bytes;
        foreign[12] ^= 1;
        let extra = binary(1100);
        let injected = [sid(&extra)];
        let deny_history = Policy { max_history: 0 };
        for bad in [
            account(1, &foreign),
            account(1, &[]),
            Account {
                sid_history: &injected,
                ..clean
            },
        ] {
            let mut guard = seed(&[clean]).unwrap();
            assert_eq!(guard.admit(clean, deny_history, 0), Ok(()));
            assert_eq!(guard.admit(bad, deny_history, 1), Err(TAMPER));
            assert_eq!(guard.admit(clean, ALLOW, 2), Err(TAMPER));
        }
    }
}
