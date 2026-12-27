//! Administrative preflight for one mailbox's storage thresholds. Serialize
//! this guard with quota writes and keep it across retries. Rotate generation
//! on loss of state or release of a pin. The reducer owns durable replay,
//! reach and policy checks at commit. Never expose internal denials to clients.
#![forbid(unsafe_code)]

pub use crate::mailbox_inbox_rule_quota_guard::State;
use crate::mailbox_quota::Thresholds;
pub use crate::mailbox_quota_warn_guard::MAX_QUOTA_BYTES;
pub use crate::recoverable_items::Hold;
use setjoin_authz::principals::{AdminPrincipal, UserPrincipal};
use setjoin_contracts::ids::{ActorId, Generation, MailboxId};
use sha2::{digest::CtOutput, Sha256};
use std::collections::BTreeSet;

const MAX_TIME: i64 = 253_402_300_799; // Last UTC Unix second of year 9999.
const BPS: u16 = 10_000;
pub const MAX_REPLAYS: usize = 1024;

// System column of admin-identity's private PERM_CLASSES, including shared
// reads. The parity test checks the entire projection.
const SYSTEM_PERMISSIONS: &[&str] = &[
    "users.read",
    "users.create",
    "users.delete",
    "domains.read",
    "domains.write",
    "queue.read",
    "queue.write",
    "backup.read",
    "backup.write",
    "system.config",
    "system.upgrade",
    "mail.pipeline",
    "mail.offline_policy",
    "reports.read",
    "exchange.assessment.read",
    "exchange.assessment.run",
    "exchange.assessment.delete",
];

#[derive(Clone, Copy, Eq, PartialEq)]
pub struct Binding {
    pub tenant_id: i64,
    pub mailbox_id: MailboxId,
    pub generation: Generation,
}

/// Inclusive range for the finite send/receive limit. Use a minimum of one
/// byte when the tenant has no higher minimum. The warning ratio is measured
/// against that limit, in basis points.
#[derive(Clone, Copy, Eq, PartialEq)]
pub struct Policy {
    pub tenant_id: i64,
    pub min_quota_bytes: u64,
    pub ceiling_bytes: u64,
    pub min_warning_ratio_bps: u16,
    pub disable_unlimited: bool,
}

/// Only the explicit Unlimited variant can waive the finite thresholds.
#[derive(Clone, Copy)]
pub enum Quota {
    Limited {
        issue_warning_bytes: u64,
        prohibit_send_bytes: u64,
        prohibit_send_receive_bytes: u64,
    },
    Unlimited,
}

/// Trusted server evidence. Forward known protections even on partial reads.
#[derive(Clone, Copy)]
pub struct Snapshot {
    pub binding: Binding,
    pub state: Option<State>,
    pub hold: Option<Hold>,
    pub immutable: Option<bool>,
    pub locked: Option<bool>,
    pub policy: Option<Policy>,
}

/// Bind a stable server-issued operation digest and exclusive expiry to the
/// exact change and binding across retries.
#[derive(Clone, Copy)]
pub struct Request {
    pub binding: Binding,
    pub quota: Quota,
    pub operation_sha256: [u8; 32],
    pub expires_at: i64,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Denial {
    Forbidden,
    LegalHold,
    Immutable,
    Locked,
    Compromised,
    Revoked,
    Disabled,
    Quarantined,
    Unavailable,
    InvalidTime,
    InvalidPolicy,
    InvalidThresholds,
    WarningRatio,
    UnlimitedDisabled,
    InvalidDigest,
    Replay,
    Capacity,
}

impl Policy {
    fn validate(self, tenant: i64) -> Result<(), Denial> {
        if self.tenant_id != tenant
            || self.min_quota_bytes == 0
            || self.min_quota_bytes > self.ceiling_bytes
            || self.ceiling_bytes > MAX_QUOTA_BYTES
            || !(1..=BPS).contains(&self.min_warning_ratio_bps)
        {
            return Err(Denial::InvalidPolicy);
        }
        Ok(())
    }

    fn intersect(self, held: Option<Self>, tenant: i64) -> Result<Self, Denial> {
        // Validate before clamping so a held limit cannot mask a malformed one.
        self.validate(tenant)?;
        let Some(previous) = held else {
            return Ok(self);
        };
        let next = Self {
            tenant_id: tenant,
            min_quota_bytes: previous.min_quota_bytes.max(self.min_quota_bytes),
            ceiling_bytes: previous.ceiling_bytes.min(self.ceiling_bytes),
            min_warning_ratio_bps: previous
                .min_warning_ratio_bps
                .max(self.min_warning_ratio_bps),
            disable_unlimited: previous.disable_unlimited || self.disable_unlimited,
        };
        next.validate(tenant)?;
        Ok(next)
    }

    fn check_quota(self, quota: Quota) -> Result<(), Denial> {
        let (warning, send, receive) = match quota {
            Quota::Unlimited if self.disable_unlimited => return Err(Denial::UnlimitedDisabled),
            Quota::Unlimited => return Ok(()),
            Quota::Limited {
                issue_warning_bytes,
                prohibit_send_bytes,
                prohibit_send_receive_bytes,
            } => (
                issue_warning_bytes,
                prohibit_send_bytes,
                prohibit_send_receive_bytes,
            ),
        };
        if warning == 0 || !(self.min_quota_bytes..=self.ceiling_bytes).contains(&receive) {
            return Err(Denial::InvalidThresholds);
        }
        Thresholds::new(warning, send, receive).map_err(|_| Denial::InvalidThresholds)?;

        // Cross-multiply without rounding, including at the bigint boundary.
        let scaled = |bytes: u64, bps: u16| {
            u128::from(bytes)
                .checked_mul(u128::from(bps))
                .ok_or(Denial::InvalidThresholds)
        };
        if scaled(warning, BPS)? < scaled(receive, self.min_warning_ratio_bps)? {
            return Err(Denial::WarningRatio);
        }
        Ok(())
    }
}

#[derive(Clone, Copy)]
struct Access<'a> {
    user: (ActorId, Generation),
    admin: (ActorId, Generation),
    domain: Option<i64>,
    direct: bool,
    admin_scope: Option<i64>,
    roles: usize,
    unconfined: bool,
    global: bool,
    classes: Option<&'a BTreeSet<String>>,
    permissions: &'a BTreeSet<String>,
}

impl Access<'_> {
    fn require_direct_user(self, binding: Binding) -> Result<(), Denial> {
        let tenant = binding.tenant_id;
        let [write] = crate::USERS_CREATE;
        // A second assignment could contribute OU reach to a confined grant.
        if !self.direct
            || self.user != self.admin
            || self.user.1 == Generation(0)
            || self.domain != Some(tenant)
            || self.admin_scope != Some(tenant)
            || self.roles != 1
            || !self.unconfined
            || self.global
            || self
                .classes
                .is_none_or(|c| c.len() != 1 || !c.contains("system"))
            || self.permissions.len() > SYSTEM_PERMISSIONS.len()
            || !self.permissions.contains(write)
            || self.permissions.contains("users.impersonate")
            || self
                .permissions
                .iter()
                .any(|p| !SYSTEM_PERMISSIONS.contains(&p.as_str()))
        {
            return Err(Denial::Forbidden);
        }
        Ok(())
    }
}

fn authorize(user: &UserPrincipal, admin: &AdminPrincipal, binding: Binding) -> Result<(), Denial> {
    Access {
        user: (user.user(), user.generation()),
        admin: (admin.actor(), admin.generation()),
        domain: user.domain_id(),
        direct: !user.is_guest()
            && user.impersonator().is_none()
            && user.agent_grant_id().is_none(),
        admin_scope: admin.enforced_domain_scope(),
        roles: admin.role_group_ids().len(),
        unconfined: admin.is_unconfined(),
        global: !admin.global_permissions().is_empty(),
        classes: admin.sod_enforced().then(|| admin.active_sod_classes()),
        permissions: admin.permissions(),
    }
    .require_direct_user(binding)
}

pub struct MailboxQuotaWarningPinGuard {
    binding: Binding,
    terminal: Option<Denial>,
    held_floor: Option<Policy>,
    last_now: i64,
    used: Vec<(CtOutput<Sha256>, i64)>,
}

impl MailboxQuotaWarningPinGuard {
    pub fn new(binding: Binding) -> Result<Self, Denial> {
        if binding.tenant_id <= 0 || binding.generation == Generation(0) {
            return Err(Denial::Forbidden);
        }
        Ok(Self {
            binding,
            terminal: None,
            held_floor: None,
            last_now: 0,
            used: Vec::new(),
        })
    }

    /// Clockless fence observation. Only stronger evidence can change a latch.
    /// Success here grants no authority and says nothing about quarantine.
    pub fn observe(&mut self, live: &Snapshot) -> Result<(), Denial> {
        if live.binding != self.binding {
            return Err(Denial::Forbidden);
        }
        let held = matches!(live.hold, Some(Hold::Litigation | Hold::Discovery));
        for (present, reason) in [
            (held, Denial::LegalHold),
            (live.immutable == Some(true), Denial::Immutable),
            (live.locked == Some(true), Denial::Locked),
            (live.state == Some(State::Compromised), Denial::Compromised),
            (live.state == Some(State::Revoked), Denial::Revoked),
            (live.state == Some(State::Disabled), Denial::Disabled),
        ] {
            if present || self.terminal == Some(reason) {
                self.terminal = Some(reason);
                return Err(reason);
            }
        }
        Ok(())
    }

    /// Supply fresh sealed principals and trusted UTC Unix seconds. A successful
    /// check consumes the operation key for this binding until its expiry.
    pub fn evaluate(
        &mut self,
        user: &UserPrincipal,
        admin: &AdminPrincipal,
        live: &Snapshot,
        request: Request,
        now: i64,
    ) -> Result<(), Denial> {
        self.check(live, request, now, |binding| {
            authorize(user, admin, binding)
        })
    }

    fn check(
        &mut self,
        live: &Snapshot,
        request: Request,
        now: i64,
        authorize: impl FnOnce(Binding) -> Result<(), Denial>,
    ) -> Result<(), Denial> {
        if request.binding != self.binding {
            return Err(Denial::Forbidden);
        }
        self.observe(live)?;
        authorize(self.binding)?;
        if live.state == Some(State::Quarantined) {
            return Err(Denial::Quarantined);
        }
        if live.state != Some(State::Active)
            || live.hold != Some(Hold::None)
            || live.immutable != Some(false)
            || live.locked != Some(false)
        {
            return Err(Denial::Unavailable);
        }
        if !(self.last_now..=MAX_TIME).contains(&now)
            || request.expires_at <= now
            || request.expires_at > MAX_TIME
        {
            return Err(Denial::InvalidTime);
        }
        let floor = live
            .policy
            .ok_or(Denial::InvalidPolicy)?
            .intersect(self.held_floor, self.binding.tenant_id)?;

        // Valid policy evidence survives a denied proposal. Advance the clock
        // together with eviction so a stale read cannot resurrect an expired key.
        self.held_floor = Some(floor);
        self.last_now = now;
        self.used.retain(|(_, expiry)| *expiry > now);

        let digest = CtOutput::<Sha256>::new(request.operation_sha256.into());
        if digest == CtOutput::new([0; 32].into()) {
            return Err(Denial::InvalidDigest);
        }
        let mut replay = false;
        for (key, _) in &self.used {
            replay |= *key == digest;
        }
        if replay {
            return Err(Denial::Replay);
        }
        floor.check_quota(request.quota)?;
        if self.used.len() >= MAX_REPLAYS {
            return Err(Denial::Capacity);
        }
        self.used.try_reserve(1).map_err(|_| Denial::Capacity)?;
        self.used.push((digest, request.expires_at));
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use Denial::*;

    fn binding() -> Binding {
        Binding {
            tenant_id: 7,
            mailbox_id: MailboxId::new(11).unwrap(),
            generation: Generation(3),
        }
    }

    fn guard() -> MailboxQuotaWarningPinGuard {
        MailboxQuotaWarningPinGuard::new(binding()).unwrap()
    }

    fn policy() -> Policy {
        Policy {
            tenant_id: 7,
            min_quota_bytes: 1,
            ceiling_bytes: 100,
            min_warning_ratio_bps: 5000,
            disable_unlimited: false,
        }
    }

    fn live() -> Snapshot {
        Snapshot {
            binding: binding(),
            state: Some(State::Active),
            hold: Some(Hold::None),
            immutable: Some(false),
            locked: Some(false),
            policy: Some(policy()),
        }
    }

    fn limited(warning: u64, send: u64, receive: u64) -> Quota {
        Quota::Limited {
            issue_warning_bytes: warning,
            prohibit_send_bytes: send,
            prohibit_send_receive_bytes: receive,
        }
    }

    fn request(key: u8) -> Request {
        Request {
            binding: binding(),
            quota: limited(50, 90, 100),
            operation_sha256: [key; 32],
            expires_at: 50,
        }
    }

    fn allow(_: Binding) -> Result<(), Denial> {
        Ok(())
    }

    #[test]
    fn inclusive_order_and_exact_warning_fraction() {
        let p = policy();
        for quota in [
            limited(0, 0, 0),
            limited(0, 1, 1),
            limited(51, 50, 100),
            limited(50, 101, 100),
            limited(100, 100, 101),
            limited(1, 1, u64::MAX),
        ] {
            assert_eq!(p.check_quota(quota), Err(InvalidThresholds));
        }
        for quota in [
            limited(1, 1, 1),
            limited(50, 50, 100),
            limited(50, 100, 100),
        ] {
            assert_eq!(p.check_quota(quota), Ok(()));
        }
        assert_eq!(p.check_quota(limited(49, 50, 99)), Err(WarningRatio));
        assert_eq!(p.check_quota(limited(50, 50, 99)), Ok(()));
        let max = MAX_QUOTA_BYTES;
        let full = Policy {
            ceiling_bytes: max,
            min_warning_ratio_bps: BPS,
            ..p
        };
        assert_eq!(full.check_quota(limited(max, max, max)), Ok(()));
        assert_eq!(
            full.check_quota(limited(max - 1, max, max)),
            Err(WarningRatio)
        );
    }

    #[test]
    fn stale_policy_cannot_relax_any_pin_even_after_denied_change() {
        let mut g = guard();
        let tight = Policy {
            tenant_id: 7,
            min_quota_bytes: 40,
            ceiling_bytes: 80,
            min_warning_ratio_bps: 7500,
            disable_unlimited: true,
        };
        let next = Snapshot {
            policy: Some(tight),
            ..live()
        };
        let unlimited = Request {
            quota: Quota::Unlimited,
            ..request(1)
        };
        assert_eq!(g.check(&live(), unlimited, 0, allow), Ok(()));
        assert_eq!(g.check(&next, request(2), 1, allow), Err(InvalidThresholds));
        for (quota, reason) in [
            (Quota::Unlimited, UnlimitedDisabled),
            (limited(39, 39, 39), InvalidThresholds),
            (limited(80, 80, 81), InvalidThresholds),
            (limited(59, 75, 80), WarningRatio),
        ] {
            let stale = Request {
                quota,
                ..request(2)
            };
            assert_eq!(g.check(&live(), stale, 2, allow), Err(reason));
        }
        let valid = Request {
            quota: limited(60, 75, 80),
            ..request(2)
        };
        assert_eq!(g.check(&live(), valid, 2, allow), Ok(()));
        assert!(g.held_floor == Some(tight));
    }

    #[test]
    fn disjoint_and_invalid_policies_leave_floor_clock_and_replays_untouched() {
        let mut g = guard();
        let initial = Policy {
            min_quota_bytes: 30,
            ..policy()
        };
        let start = Snapshot {
            policy: Some(initial),
            ..live()
        };
        assert_eq!(g.check(&start, request(1), 1, allow), Ok(()));
        let below = Policy {
            ceiling_bytes: 29,
            disable_unlimited: true,
            ..policy()
        };
        let above = Policy {
            min_quota_bytes: 101,
            ceiling_bytes: 200,
            ..policy()
        };
        assert_eq!(below.validate(7), Ok(()));
        assert_eq!(above.validate(7), Ok(()));
        let later = Request {
            expires_at: 100,
            ..request(2)
        };
        for policy in [
            None,
            Some(below),
            Some(above),
            Some(Policy {
                tenant_id: 8,
                ..initial
            }),
            Some(Policy {
                min_quota_bytes: 0,
                ..initial
            }),
            Some(Policy {
                ceiling_bytes: 0,
                ..initial
            }),
            Some(Policy {
                ceiling_bytes: u64::MAX,
                ..initial
            }),
            Some(Policy {
                min_warning_ratio_bps: 0,
                ..initial
            }),
            Some(Policy {
                min_warning_ratio_bps: 10001,
                ..initial
            }),
        ] {
            let bad = Snapshot { policy, ..live() };
            assert_eq!(g.check(&bad, later, 60, allow), Err(InvalidPolicy));
            assert!(g.held_floor == Some(initial));
            assert_eq!(g.last_now, 1);
            assert_eq!(g.used.len(), 1);
        }
        assert_eq!(g.check(&start, request(1), 1, allow), Err(Replay));
        let touching = Snapshot {
            policy: Some(Policy {
                ceiling_bytes: 30,
                ..policy()
            }),
            ..live()
        };
        let small = Request {
            quota: limited(15, 25, 30),
            ..later
        };
        assert_eq!(g.check(&touching, small, 2, allow), Ok(()));
    }

    #[test]
    fn invalid_time_cannot_pin_limits_or_expire_a_key() {
        let mut g = guard();
        assert_eq!(g.check(&live(), request(1), 3, allow), Ok(()));
        let tight = Snapshot {
            policy: Some(Policy {
                disable_unlimited: true,
                ..policy()
            }),
            ..live()
        };
        for (now, expires_at) in [
            (-1, 50),
            (2, 50),
            (50, 50),
            (60, 50),
            (3, i64::MAX),
            (i64::MAX, i64::MAX),
        ] {
            let change = Request {
                expires_at,
                ..request(2)
            };
            assert_eq!(g.check(&tight, change, now, allow), Err(InvalidTime));
        }
        assert_eq!(g.check(&live(), request(1), 3, allow), Err(Replay));
        let unlimited = Request {
            quota: Quota::Unlimited,
            ..request(2)
        };
        assert_eq!(g.check(&live(), unlimited, 3, allow), Ok(()));
    }

    #[test]
    fn operation_keys_are_nonzero_independent_and_reclaimed_at_exclusive_expiry() {
        use sha2::Digest;

        let mut g = guard();
        assert_eq!(g.check(&live(), request(0), 0, allow), Err(InvalidDigest));
        let brief = Request {
            expires_at: 1,
            ..request(1)
        };
        assert_eq!(g.check(&live(), brief, 0, allow), Ok(()));
        assert_eq!(g.check(&live(), request(2), 0, allow), Ok(()));
        assert_eq!(g.check(&live(), request(1), 0, allow), Err(Replay));
        assert_eq!(g.check(&live(), request(1), 1, allow), Ok(()));
        assert_eq!(g.check(&live(), request(2), 1, allow), Err(Replay));
        assert_eq!(g.used.len(), 2);
        // Populate the rest directly to avoid a quadratic fill in debug builds.
        for i in 2..MAX_REPLAYS {
            let digest = CtOutput::<Sha256>::new(Sha256::digest(i.to_be_bytes()));
            g.used.push((digest, if i == 2 { 2 } else { 50 }));
        }
        assert_eq!(g.check(&live(), request(4), 1, allow), Err(Capacity));
        assert_eq!(g.check(&live(), request(4), 2, allow), Ok(()));
        assert_eq!(g.used.len(), MAX_REPLAYS);
    }

    #[test]
    fn foreign_requests_and_snapshots_neither_set_nor_disclose_latches() {
        let b = binding();
        for bad in [
            Binding { tenant_id: 0, ..b },
            Binding {
                generation: Generation(0),
                ..b
            },
        ] {
            assert_eq!(MailboxQuotaWarningPinGuard::new(bad).err(), Some(Forbidden));
        }
        let held = Snapshot {
            hold: Some(Hold::Discovery),
            ..live()
        };
        for foreign in [
            Binding { tenant_id: 8, ..b },
            Binding {
                mailbox_id: MailboxId::new(12).unwrap(),
                ..b
            },
            Binding {
                generation: Generation(4),
                ..b
            },
        ] {
            let mut g = guard();
            let other = Request {
                binding: foreign,
                ..request(1)
            };
            let elsewhere = Snapshot {
                binding: foreign,
                ..held
            };
            assert_eq!(g.check(&held, other, 0, allow), Err(Forbidden));
            assert_eq!(g.check(&elsewhere, request(1), 0, allow), Err(Forbidden));
            assert_eq!(g.observe(&live()), Ok(()));
            assert_eq!(g.observe(&held), Err(LegalHold));
            assert_eq!(g.check(&live(), other, 0, allow), Err(Forbidden));
            assert_eq!(g.observe(&elsewhere), Err(Forbidden));
            assert_eq!(g.check(&elsewhere, request(1), 0, allow), Err(Forbidden));
        }
    }

    #[test]
    fn clockless_evidence_only_strengthens_even_before_authorization() {
        let mut g = guard();
        let partial = Snapshot {
            policy: None,
            hold: None,
            ..live()
        };
        for (evidence, expected) in [
            (
                Snapshot {
                    state: Some(State::Disabled),
                    ..partial
                },
                Disabled,
            ),
            (
                Snapshot {
                    state: Some(State::Revoked),
                    ..partial
                },
                Revoked,
            ),
            (
                Snapshot {
                    state: Some(State::Compromised),
                    ..partial
                },
                Compromised,
            ),
            (
                Snapshot {
                    locked: Some(true),
                    ..partial
                },
                Locked,
            ),
            (
                Snapshot {
                    immutable: Some(true),
                    ..partial
                },
                Immutable,
            ),
            (
                Snapshot {
                    hold: Some(Hold::Litigation),
                    state: Some(State::Revoked),
                    ..partial
                },
                LegalHold,
            ),
        ] {
            assert_eq!(
                g.check(&evidence, request(0), -1, |_| unreachable!()),
                Err(expected)
            );
            assert_eq!(g.observe(&live()), Err(expected));
            assert_eq!(
                g.observe(&Snapshot {
                    state: Some(State::Disabled),
                    ..partial
                }),
                Err(expected)
            );
        }
        assert_eq!(
            guard().observe(&Snapshot {
                state: Some(State::Revoked),
                immutable: Some(true),
                locked: Some(true),
                hold: Some(Hold::Discovery),
                ..partial
            }),
            Err(LegalHold)
        );
    }

    #[test]
    fn authorization_precedes_quarantine_incomplete_evidence_policy_clock_and_quota() {
        let mut g = guard();
        let quarantined = Snapshot {
            state: Some(State::Quarantined),
            ..live()
        };
        for snapshot in [
            quarantined,
            Snapshot {
                policy: None,
                ..live()
            },
            live(),
        ] {
            assert_eq!(
                g.check(&snapshot, request(0), -1, |_| Err(Forbidden)),
                Err(Forbidden)
            );
        }
        let other = Request {
            binding: Binding {
                tenant_id: 8,
                ..binding()
            },
            ..request(1)
        };
        assert_eq!(g.check(&quarantined, other, 0, allow), Err(Forbidden));
        assert_eq!(
            g.check(&quarantined, request(1), 1, allow),
            Err(Quarantined)
        );
        for snapshot in [
            Snapshot {
                state: None,
                ..live()
            },
            Snapshot {
                hold: None,
                ..live()
            },
            Snapshot {
                immutable: None,
                ..live()
            },
            Snapshot {
                locked: None,
                ..live()
            },
        ] {
            assert_eq!(g.check(&snapshot, request(1), 1, allow), Err(Unavailable));
        }
        assert!(g.held_floor.is_none());
        assert_eq!(g.check(&live(), request(1), 0, allow), Ok(()));
    }

    #[test]
    fn only_a_direct_single_role_tenant_writer_with_exact_system_grants_qualifies() {
        let b = binding();
        let actor = (ActorId::new(17).unwrap(), b.generation);
        let set = |items: &[&str]| items.iter().map(|s| s.to_string()).collect::<BTreeSet<_>>();
        let classes = set(&["system"]);
        let grants = set(&["users.create"]);
        let valid = Access {
            user: actor,
            admin: actor,
            domain: Some(b.tenant_id),
            direct: true,
            admin_scope: Some(b.tenant_id),
            roles: 1,
            unconfined: true,
            global: false,
            classes: Some(&classes),
            permissions: &grants,
        };
        assert_eq!(valid.require_direct_user(b), Ok(()));
        let other_gen = (actor.0, Generation(b.generation.0.saturating_add(1)));
        assert_eq!(
            Access {
                user: other_gen,
                admin: other_gen,
                ..valid
            }
            .require_direct_user(b),
            Ok(())
        );
        assert_eq!(
            Access {
                permissions: &set(SYSTEM_PERMISSIONS),
                ..valid
            }
            .require_direct_user(b),
            Ok(())
        );
        for bad in [
            Access {
                direct: false,
                ..valid
            },
            Access {
                admin: (ActorId::new(18).unwrap(), b.generation),
                ..valid
            },
            Access {
                admin: (actor.0, Generation(4)),
                ..valid
            },
            Access {
                user: (actor.0, Generation(0)),
                admin: (actor.0, Generation(0)),
                ..valid
            },
            Access {
                domain: None,
                ..valid
            },
            Access {
                domain: Some(8),
                ..valid
            },
            Access {
                admin_scope: None,
                ..valid
            },
            Access {
                admin_scope: Some(8),
                ..valid
            },
            Access { roles: 0, ..valid },
            Access { roles: 2, ..valid },
            Access {
                global: true,
                ..valid
            },
            Access {
                unconfined: false,
                ..valid
            },
            Access {
                classes: None,
                ..valid
            },
            Access {
                classes: Some(&set(&["security"])),
                ..valid
            },
            Access {
                classes: Some(&set(&["system", "audit"])),
                ..valid
            },
            Access {
                permissions: &set(&["users.read"]),
                ..valid
            },
        ] {
            assert_eq!(bad.require_direct_user(b), Err(Forbidden));
        }
        for extra in [
            "users.impersonate",
            "users.create.extra",
            "security.write",
            "*",
            "users.create\u{c}",
            "users.create\u{a0}",
            "users.create\u{115f}",
            "users.create\u{1160}",
            "users.create\u{3164}",
            "users.create\u{ffa0}",
            "users.create\u{fe0f}",
            "users.create\u{e0100}",
        ] {
            let permissions = set(&["users.create", extra]);
            assert_eq!(
                Access {
                    permissions: &permissions,
                    ..valid
                }
                .require_direct_user(b),
                Err(Forbidden)
            );
        }
    }

    #[test]
    fn system_permissions_match_the_issuer() {
        let source = include_str!("../../admin-identity/src/roles.rs");
        let (_, rows) = source.split_once("const PERM_CLASSES:").unwrap();
        let (rows, _) = rows.split_once("];").unwrap();
        let canonical: BTreeSet<_> = rows
            .lines()
            .filter_map(|line| line.split_once(", &["))
            .filter(|(_, classes)| classes.split('"').any(|class| class == "system"))
            .map(|(key, _)| key.split('"').nth(1).unwrap())
            .collect();
        assert_eq!(canonical, SYSTEM_PERMISSIONS.iter().copied().collect());
        assert_eq!(canonical.len(), SYSTEM_PERMISSIONS.len());
    }
}
