//! Keep one guard per server-issued binding across retries. Never reuse an ID.
//! Admit before fetching, then recheck fresh evidence and the complete encoded
//! result under the same job lock before release. Persist terminal decisions
//! (including denials) and the delivery audit before releasing any bytes.
//! Map internal denials to a uniform refusal. No audit text enters this guard.
#![forbid(unsafe_code)]

use setjoin_authz::principals::{AdminPrincipal, UserPrincipal};
use setjoin_contracts::ids::{ActorId, Generation};
use std::collections::{BTreeSet, HashSet};

// Match the compliance audit search window, console CSV and audit manifest caps.
pub const MAX_WINDOW_US: i64 = 90 * 86_400 * 1_000_000;
pub const MAX_ROWS: usize = 10_000;
pub const MAX_BYTES: usize = 16 * 1024 * 1024;
const MAX_UNIX_US: i64 = 253_402_300_799_999_999;
const EXPORT: &str = "audit.export";

// Audit column of the private roles::PERM_CLASSES, including shared reads.
// Only EXPORT authorizes this operation.
const AUDIT_PERMISSIONS: &[&str] = &[
    "users.read",
    "compliance.read",
    "audit.read",
    EXPORT,
    "mam.read",
    "exchange.assessment.read",
    "exchange.assessment.attest",
    "exchange.assessment.audit",
];

#[derive(Clone, Copy, PartialEq, Eq)]
pub struct Binding {
    pub tenant_id: i64,
    pub export_id: i64,
    pub actor_id: ActorId,
    pub generation: Generation,
}

/// Immutable job limits and half-open UTC Unix microsecond interval.
#[derive(Clone, Copy)]
pub struct Request {
    pub binding: Binding,
    pub start_us: i64,
    pub end_us: i64,
    pub max_rows: usize,
    pub max_bytes: usize,
}

#[derive(Clone, Copy)]
pub struct Policy {
    pub max_window_us: i64,
    pub max_rows: usize,
    pub max_bytes: usize,
}

#[derive(Clone, Copy, PartialEq, Eq)]
pub enum State {
    Active,
    Quarantined,
    Revoked,
}

/// Independently resolved live facts for this binding. Report holds even
/// when the actor or the policy is unavailable.
#[derive(Clone, Copy)]
pub struct Live {
    pub binding: Binding,
    pub legal_hold: bool,
    pub immutable: bool,
    pub state: State,
    pub policy: Policy,
}

/// Trusted encoder metadata only. Count delimiters and escapes in the row.
#[derive(Clone, Copy)]
pub struct Row {
    pub tenant_id: i64,
    pub row_id: i64,
    pub occurred_at_us: i64,
    pub encoded_bytes: usize,
}

pub struct Batch<'a> {
    pub binding: Binding,
    pub rows: &'a [Row],
    /// Everything outside the rows, including the header.
    pub framing_bytes: usize,
}

#[must_use]
#[derive(Debug, PartialEq, Eq)]
pub struct FetchLimits {
    /// Includes one lookahead row so a truncated export fails as a whole.
    pub fetch_rows: usize,
    pub max_bytes: usize,
}

#[must_use]
#[derive(Debug, PartialEq, Eq)]
pub struct Summary {
    pub rows: usize,
    pub bytes: usize,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Denial {
    Forbidden,
    InvalidPolicy,
    InvalidTime,
    InvalidWindow,
    RowLimit,
    ByteLimit,
    InvalidRow,
    Capacity,
    LegalHold,
    Immutable,
    Revoked,
    Quarantined,
    AlreadyDelivered,
}

// Only the sealed principals can supply these facts at the public boundary.
struct Session<'a> {
    user: (ActorId, Generation),
    admin: (ActorId, Generation),
    domain: Option<i64>,
    guest: bool,
    impersonated: bool,
    agent: bool,
    admin_scope: Option<i64>,
    unconfined: bool,
    roles: usize,
    classes: Option<&'a BTreeSet<String>>,
    permissions: &'a BTreeSet<String>,
}

impl Session<'_> {
    fn require_direct_user(&self, binding: Binding) -> Result<(), Denial> {
        let tenant = binding.tenant_id;
        if self.domain != Some(tenant)
            || self.user != (binding.actor_id, binding.generation)
            || self.admin != self.user
            || self.guest
            || self.impersonated
            || self.agent
            || self.admin_scope.is_some_and(|id| id != tenant)
            || !self.unconfined
            || self.roles == 0
        {
            return Err(Denial::Forbidden);
        }
        Ok(())
    }

    fn authorize(
        &self,
        binding: Binding,
        global_any: impl FnOnce(&[&str]) -> bool,
    ) -> Result<(), Denial> {
        self.require_direct_user(binding)?;
        let expected = "audit";
        if self.classes.is_none()
            || self.classes.is_some_and(|c| c.len() != 1 || !c.contains(expected))
            || self.permissions.len() > AUDIT_PERMISSIONS.len()
            || !self.permissions.contains(EXPORT)
            || !self.permissions.iter().all(|p| AUDIT_PERMISSIONS.contains(&p.as_str()))
            // The union can pair an OU-only export with another global role.
            // audit.export is global-only even for a single role.
            || !global_any(&[EXPORT])
        {
            return Err(Denial::Forbidden);
        }
        Ok(())
    }
}

fn authorize(user: &UserPrincipal, admin: &AdminPrincipal, binding: Binding) -> Result<(), Denial> {
    Session {
        user: (user.user(), user.generation()),
        admin: (admin.actor(), admin.generation()),
        domain: user.domain_id(),
        guest: user.is_guest(),
        impersonated: user.impersonator().is_some(),
        agent: user.agent_grant_id().is_some(),
        admin_scope: admin.enforced_domain_scope(),
        unconfined: admin.is_unconfined(),
        roles: admin.role_group_ids().len(),
        classes: admin.sod_enforced().then(|| admin.active_sod_classes()),
        permissions: admin.permissions(),
    }
    .authorize(binding, |keys| {
        !admin.refused_for_scope(keys) && admin.global_any(keys)
    })
}

impl Request {
    fn validate(self, policy: Policy, now: i64) -> Result<(), Denial> {
        if !(1..=MAX_WINDOW_US).contains(&policy.max_window_us)
            || !(1..=MAX_ROWS).contains(&policy.max_rows)
            || !(1..=MAX_BYTES).contains(&policy.max_bytes)
        {
            return Err(Denial::InvalidPolicy);
        }
        if self.start_us < 0
            || self.end_us > now
            || self
                .end_us
                .checked_sub(self.start_us)
                .is_none_or(|width| !(1..=policy.max_window_us).contains(&width))
        {
            return Err(Denial::InvalidWindow);
        }
        if !(1..=policy.max_rows).contains(&self.max_rows) {
            return Err(Denial::RowLimit);
        }
        if !(1..=policy.max_bytes).contains(&self.max_bytes) {
            return Err(Denial::ByteLimit);
        }
        Ok(())
    }

    fn inspect(self, batch: Batch<'_>) -> Result<Summary, Denial> {
        let rows = batch.rows.len();
        if rows > self.max_rows {
            return Err(Denial::RowLimit);
        }
        let mut bytes = batch.framing_bytes;
        if bytes > self.max_bytes {
            return Err(Denial::ByteLimit);
        }
        let mut seen = HashSet::new();
        seen.try_reserve(rows).map_err(|_| Denial::Capacity)?;
        for row in batch.rows {
            if row.tenant_id != self.binding.tenant_id
                || !(self.start_us..self.end_us).contains(&row.occurred_at_us)
            {
                return Err(Denial::Forbidden);
            }
            if row.row_id <= 0 || row.encoded_bytes == 0 || !seen.insert(row.row_id) {
                return Err(Denial::InvalidRow);
            }
            bytes = bytes
                .checked_add(row.encoded_bytes)
                .filter(|n| *n <= self.max_bytes)
                .ok_or(Denial::ByteLimit)?;
        }
        Ok(Summary { rows, bytes })
    }
}

/// Fixed state per job. No cross-tenant or shared replay table.
pub struct AuditExportScopeGuard {
    request: Request,
    terminal: Option<Denial>,
    last_now: Option<i64>,
}

impl AuditExportScopeGuard {
    /// Construction only binds the job. Even an invalid window can receive a hold.
    pub fn new(request: Request) -> Result<Self, Denial> {
        let binding = request.binding;
        if binding.tenant_id <= 0 || binding.export_id <= 0 || binding.generation == Generation(0) {
            return Err(Denial::Forbidden);
        }
        Ok(Self {
            request,
            terminal: None,
            last_now: None,
        })
    }

    /// Clockless observation never grants access. A cleared snapshot cannot
    /// undo a terminal decision. Stronger preservation evidence takes priority.
    pub fn observe(&mut self, live: Live) -> Result<(), Denial> {
        if live.binding != self.request.binding {
            return Err(Denial::Forbidden);
        }
        if live.legal_hold {
            self.terminal = Some(Denial::LegalHold);
        } else if live.immutable && self.terminal != Some(Denial::LegalHold) {
            self.terminal = Some(Denial::Immutable);
        } else if live.state == State::Revoked && self.terminal.is_none() {
            self.terminal = Some(Denial::Revoked);
        }
        if let Some(reason) = self.terminal {
            return Err(reason);
        }
        if live.state == State::Quarantined {
            return Err(Denial::Quarantined);
        }
        Ok(())
    }

    fn check(
        &mut self,
        live: Live,
        now: i64,
        authenticate: impl FnOnce(Binding) -> Result<(), Denial>,
    ) -> Result<(), Denial> {
        self.observe(live)?;
        if !(0..=MAX_UNIX_US).contains(&now) || self.last_now.is_some_and(|last| now < last) {
            return Err(Denial::InvalidTime);
        }
        self.request.validate(live.policy, now)?;
        authenticate(self.request.binding)
    }

    /// Apply both limits at the source. Stop and refuse on overflow, incomplete
    /// reads or encoding failure. A fetch limit never authorizes release.
    pub fn admit(
        &mut self,
        user: &UserPrincipal,
        admin: &AdminPrincipal,
        live: Live,
        now_us: i64,
    ) -> Result<FetchLimits, Denial> {
        self.admit_for(live, now_us, |binding| authorize(user, admin, binding))
    }

    fn admit_for(
        &mut self,
        live: Live,
        now: i64,
        authenticate: impl FnOnce(Binding) -> Result<(), Denial>,
    ) -> Result<FetchLimits, Denial> {
        self.check(live, now, authenticate)?;
        let fetch_rows = self
            .request
            .max_rows
            .checked_add(1)
            .ok_or(Denial::RowLimit)?;
        self.last_now = Some(now);
        Ok(FetchLimits {
            fetch_rows,
            max_bytes: self.request.max_bytes,
        })
    }

    /// Check the entire result, including any lookahead, and consume this job
    /// once. A failed or uncertain delivery must never reopen it.
    pub fn finish(
        &mut self,
        user: &UserPrincipal,
        admin: &AdminPrincipal,
        live: Live,
        batch: Batch<'_>,
        now_us: i64,
    ) -> Result<Summary, Denial> {
        self.finish_for(live, batch, now_us, |binding| {
            authorize(user, admin, binding)
        })
    }

    fn finish_for(
        &mut self,
        live: Live,
        batch: Batch<'_>,
        now: i64,
        authenticate: impl FnOnce(Binding) -> Result<(), Denial>,
    ) -> Result<Summary, Denial> {
        if batch.binding != self.request.binding {
            // A foreign result must neither disclose a terminal decision nor
            // suppress independent evidence about this job.
            let _ = self.observe(live);
            return Err(Denial::Forbidden);
        }
        self.check(live, now, authenticate)?;
        if self.last_now.is_none() {
            return Err(Denial::Forbidden);
        }
        let summary = self.request.inspect(batch)?;
        self.last_now = Some(now);
        self.terminal = Some(Denial::AlreadyDelivered);
        Ok(summary)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const POLICY: Policy = Policy {
        max_window_us: 10,
        max_rows: 2,
        max_bytes: 9,
    };
    const FIRST: Row = Row {
        tenant_id: 7,
        row_id: 11,
        occurred_at_us: 10,
        encoded_bytes: 4,
    };
    const LAST: Row = Row {
        row_id: 12,
        occurred_at_us: 19,
        ..FIRST
    };

    fn binding() -> Binding {
        Binding {
            tenant_id: 7,
            export_id: 9,
            actor_id: ActorId::new(3).unwrap(),
            generation: Generation(2),
        }
    }

    fn request() -> Request {
        Request {
            binding: binding(),
            start_us: 10,
            end_us: 20,
            max_rows: 2,
            max_bytes: 9,
        }
    }

    fn guard() -> AuditExportScopeGuard {
        AuditExportScopeGuard::new(request()).unwrap()
    }

    fn live() -> Live {
        Live {
            binding: binding(),
            legal_hold: false,
            immutable: false,
            state: State::Active,
            policy: POLICY,
        }
    }

    fn batch(rows: &[Row]) -> Batch<'_> {
        Batch {
            binding: binding(),
            rows,
            framing_bytes: 1,
        }
    }

    fn allow(b: Binding) -> Result<(), Denial> {
        assert!(b == binding());
        Ok(())
    }

    fn unreachable_auth(_: Binding) -> Result<(), Denial> {
        panic!("unexpected authorization lookup")
    }

    fn set(keys: &[&str]) -> BTreeSet<String> {
        keys.iter().map(|s| (*s).to_owned()).collect()
    }

    fn session<'a>(
        classes: &'a BTreeSet<String>,
        permissions: &'a BTreeSet<String>,
    ) -> Session<'a> {
        let b = binding();
        Session {
            user: (b.actor_id, b.generation),
            admin: (b.actor_id, b.generation),
            domain: Some(b.tenant_id),
            guest: false,
            impersonated: false,
            agent: false,
            admin_scope: None,
            unconfined: true,
            roles: 1,
            classes: Some(classes),
            permissions,
        }
    }

    #[test]
    fn audit_allowlist_matches_the_canonical_permission_classes() {
        // The constant is private to roles. Check both additions and removals
        // without compiling a second copy of the permission catalog.
        let (_, source) = include_str!("roles.rs")
            .split_once("const PERM_CLASSES:")
            .unwrap();
        let (table, _) = source.split_once("];").unwrap();
        let audit: BTreeSet<_> = table
            .lines()
            .filter_map(|line| line.split_once(", &["))
            .filter(|(_, classes)| classes.contains("\"audit\""))
            .map(|(key, _)| key.split('"').nth(1).unwrap())
            .collect();
        assert_eq!(audit, AUDIT_PERMISSIONS.iter().copied().collect());
        assert!(audit.iter().all(|key| crate::roles::is_known(key)));
    }

    #[test]
    fn direct_user_and_audit_class_are_mandatory_before_global_lookup() {
        let classes = set(&["audit"]);
        let permissions = set(&[EXPORT]);
        let s = session(&classes, &permissions);
        let other = (ActorId::new(4).unwrap(), s.user.1);
        let stale = (s.user.0, Generation(1));
        for invalid in [
            Session {
                user: other,
                admin: other,
                ..s
            },
            Session { admin: other, ..s },
            Session { admin: stale, ..s },
            Session {
                user: stale,
                admin: stale,
                ..s
            },
            Session { domain: None, ..s },
            Session {
                domain: Some(8),
                ..s
            },
            Session { guest: true, ..s },
            Session {
                impersonated: true,
                ..s
            },
            Session { agent: true, ..s },
            Session {
                admin_scope: Some(8),
                ..s
            },
            Session {
                unconfined: false,
                ..s
            },
            Session { roles: 0, ..s },
            Session { classes: None, ..s },
        ] {
            assert_eq!(
                invalid.authorize(binding(), |_| panic!()),
                Err(Denial::Forbidden)
            );
        }
        for invalid in [
            set(&[]),
            set(&["Audit"]),
            set(&["security"]),
            set(&["system"]),
            set(&["audit", "security"]),
        ] {
            assert_eq!(
                session(&invalid, &permissions).authorize(binding(), |_| panic!()),
                Err(Denial::Forbidden)
            );
        }
    }

    #[test]
    fn exact_global_export_cannot_be_borrowed_from_an_ou_or_another_permission() {
        let classes = set(&["audit"]);
        let permissions = set(AUDIT_PERMISSIONS);
        let mut s = session(&classes, &permissions);
        for roles in [1, 2] {
            s.roles = roles;
            assert_eq!(
                s.authorize(binding(), |keys| keys == ["audit.export"]),
                Ok(())
            );
            assert_eq!(
                s.authorize(binding(), |keys| keys == ["audit.read"]),
                Err(Denial::Forbidden)
            );
        }
        for invalid in [
            set(&["audit.read"]),
            set(&["audit.export.extra"]),
            set(&[EXPORT, "users.impersonate"]),
            set(&[EXPORT, "audit.*"]),
            set(&[EXPORT, "audit.export\u{fe0f}"]),
            set(&[EXPORT, "users.create"]),
            set(&[EXPORT, "security.write"]),
        ] {
            assert_eq!(
                session(&classes, &invalid).authorize(binding(), |_| panic!()),
                Err(Denial::Forbidden)
            );
        }
    }

    #[test]
    fn binding_is_checked_before_recording_or_disclosing_a_fence() {
        let b = binding();
        for invalid in [
            Binding { tenant_id: 0, ..b },
            Binding { export_id: -1, ..b },
            Binding {
                generation: Generation(0),
                ..b
            },
        ] {
            assert!(matches!(
                AuditExportScopeGuard::new(Request {
                    binding: invalid,
                    ..request()
                }),
                Err(Denial::Forbidden)
            ));
        }
        let held = Live {
            legal_hold: true,
            ..live()
        };
        for foreign in [
            Binding { tenant_id: 8, ..b },
            Binding { export_id: 10, ..b },
            Binding {
                actor_id: ActorId::new(4).unwrap(),
                ..b
            },
            Binding {
                generation: Generation(3),
                ..b
            },
            Binding {
                generation: Generation(0),
                ..b
            },
        ] {
            let mut g = guard();
            let other = Live {
                binding: foreign,
                ..held
            };
            assert_eq!(g.observe(other), Err(Denial::Forbidden));
            assert_eq!(g.observe(live()), Ok(()));
            let wrong_batch = || Batch {
                binding: foreign,
                ..batch(&[FIRST])
            };
            assert_eq!(
                g.finish_for(held, wrong_batch(), -1, unreachable_auth),
                Err(Denial::Forbidden)
            );
            assert_eq!(
                g.finish_for(live(), wrong_batch(), 20, unreachable_auth),
                Err(Denial::Forbidden)
            );
            assert_eq!(g.observe(live()), Err(Denial::LegalHold));
            assert_eq!(
                g.admit_for(other, -1, unreachable_auth),
                Err(Denial::Forbidden)
            );
            assert_eq!(g.observe(live()), Err(Denial::LegalHold));
        }
    }

    #[test]
    fn terminal_evidence_survives_failed_admission_and_stale_snapshots() {
        let revoked = Live {
            state: State::Revoked,
            policy: Policy {
                max_rows: 0,
                ..POLICY
            },
            ..live()
        };
        for (snapshot, reason) in [
            (revoked, Denial::Revoked),
            (
                Live {
                    immutable: true,
                    ..revoked
                },
                Denial::Immutable,
            ),
            (
                Live {
                    legal_hold: true,
                    immutable: true,
                    ..revoked
                },
                Denial::LegalHold,
            ),
            (
                Live {
                    legal_hold: true,
                    ..live()
                },
                Denial::LegalHold,
            ),
            (
                Live {
                    immutable: true,
                    ..live()
                },
                Denial::Immutable,
            ),
        ] {
            let mut g = guard();
            assert_eq!(g.admit_for(snapshot, -1, unreachable_auth), Err(reason));
            assert_eq!(g.observe(live()), Err(reason));
            let quarantined = Live {
                state: State::Quarantined,
                ..live()
            };
            assert_eq!(
                g.admit_for(quarantined, i64::MAX, unreachable_auth),
                Err(reason)
            );
            assert_eq!(
                g.finish_for(live(), batch(&[]), 20, unreachable_auth),
                Err(reason)
            );
        }
    }

    #[test]
    fn quarantine_can_clear_but_hold_during_fetch_retires_the_job() {
        let mut g = guard();
        let quarantined = Live {
            state: State::Quarantined,
            ..live()
        };
        assert_eq!(
            g.admit_for(quarantined, 21, unreachable_auth),
            Err(Denial::Quarantined)
        );
        let _ = g.admit_for(live(), 20, allow).unwrap();
        let held = Live {
            immutable: true,
            ..quarantined
        };
        assert_eq!(
            g.finish_for(held, batch(&[FIRST]), -1, unreachable_auth),
            Err(Denial::Immutable)
        );
        assert_eq!(
            g.observe(Live {
                state: State::Revoked,
                ..live()
            }),
            Err(Denial::Immutable)
        );
        assert_eq!(
            g.observe(Live {
                legal_hold: true,
                ..live()
            }),
            Err(Denial::LegalHold)
        );
        assert_eq!(g.observe(held), Err(Denial::LegalHold));
    }

    #[test]
    fn invalid_policy_or_clock_never_advances_last_now() {
        let mut g = guard();
        let _ = g.admit_for(live(), 20, allow).unwrap();
        for policy in [
            Policy {
                max_window_us: 0,
                ..POLICY
            },
            Policy {
                max_window_us: MAX_WINDOW_US + 1,
                ..POLICY
            },
            Policy {
                max_rows: 0,
                ..POLICY
            },
            Policy {
                max_rows: MAX_ROWS + 1,
                ..POLICY
            },
            Policy {
                max_bytes: 0,
                ..POLICY
            },
            Policy {
                max_bytes: MAX_BYTES + 1,
                ..POLICY
            },
        ] {
            let invalid = Live { policy, ..live() };
            assert_eq!(
                g.admit_for(invalid, MAX_UNIX_US, unreachable_auth),
                Err(Denial::InvalidPolicy)
            );
            assert_eq!(
                g.finish_for(invalid, batch(&[]), 30, unreachable_auth),
                Err(Denial::InvalidPolicy)
            );
        }
        for now in [-1, 19, MAX_UNIX_US + 1, i64::MAX] {
            assert_eq!(
                g.admit_for(live(), now, unreachable_auth),
                Err(Denial::InvalidTime)
            );
        }
        assert_eq!(
            g.admit_for(live(), 30, |_| Err(Denial::Forbidden)),
            Err(Denial::Forbidden)
        );
        assert_eq!(g.last_now, Some(20));
        let _ = g.admit_for(live(), 21, allow).unwrap();
        assert_eq!(
            g.finish_for(live(), batch(&[]), 20, unreachable_auth),
            Err(Denial::InvalidTime)
        );
    }

    #[test]
    fn window_and_request_limits_are_inclusive_at_the_ceiling_only() {
        let policy = Policy {
            max_window_us: MAX_WINDOW_US,
            max_rows: MAX_ROWS,
            max_bytes: MAX_BYTES,
        };
        let widest = Request {
            start_us: 0,
            end_us: MAX_WINDOW_US,
            max_rows: MAX_ROWS,
            max_bytes: MAX_BYTES,
            ..request()
        };
        assert_eq!(widest.validate(policy, MAX_WINDOW_US), Ok(()));
        for (start_us, end_us) in [
            (-1, 1),
            (10, 10),
            (10, 9),
            (9, 20),
            (11, 21),
            (i64::MIN, i64::MAX),
            (1, i64::MIN),
        ] {
            let r = Request {
                start_us,
                end_us,
                ..request()
            };
            assert_eq!(r.validate(POLICY, 20), Err(Denial::InvalidWindow));
        }
        for max_rows in [0, 3, usize::MAX] {
            let r = Request {
                max_rows,
                ..request()
            };
            assert_eq!(r.validate(POLICY, 20), Err(Denial::RowLimit));
        }
        for max_bytes in [0, 10, usize::MAX] {
            let r = Request {
                max_bytes,
                ..request()
            };
            assert_eq!(r.validate(POLICY, 20), Err(Denial::ByteLimit));
        }
    }

    #[test]
    fn inspect_the_entire_export_and_charge_framing_without_truncation() {
        let r = request();
        assert_eq!(
            r.inspect(batch(&[FIRST, LAST, LAST])),
            Err(Denial::RowLimit)
        );
        assert_eq!(r.inspect(batch(&[FIRST, FIRST])), Err(Denial::InvalidRow));
        for bad in [
            Row {
                tenant_id: 8,
                ..LAST
            },
            Row {
                occurred_at_us: 9,
                ..LAST
            },
            Row {
                occurred_at_us: 20,
                ..LAST
            },
        ] {
            assert_eq!(r.inspect(batch(&[FIRST, bad])), Err(Denial::Forbidden));
        }
        for bad in [
            Row { row_id: 0, ..LAST },
            Row {
                encoded_bytes: 0,
                ..LAST
            },
        ] {
            assert_eq!(r.inspect(batch(&[FIRST, bad])), Err(Denial::InvalidRow));
        }
        for encoded_bytes in [5, usize::MAX] {
            let bad = Row {
                encoded_bytes,
                ..LAST
            };
            assert_eq!(r.inspect(batch(&[FIRST, bad])), Err(Denial::ByteLimit));
        }
        assert_eq!(
            r.inspect(Batch {
                framing_bytes: 10,
                ..batch(&[])
            }),
            Err(Denial::ByteLimit)
        );
    }

    #[test]
    fn reauthorize_and_consume_once_returning_only_totals() {
        let mut g = guard();
        let rows = [FIRST, LAST];
        assert_eq!(
            g.finish_for(live(), batch(&rows), 20, allow),
            Err(Denial::Forbidden)
        );
        assert_eq!(
            g.admit_for(live(), 20, allow),
            Ok(FetchLimits {
                fetch_rows: 3,
                max_bytes: 9
            })
        );
        let reduced = Live {
            policy: Policy {
                max_bytes: 8,
                ..POLICY
            },
            ..live()
        };
        assert_eq!(
            g.finish_for(reduced, batch(&rows), 30, unreachable_auth),
            Err(Denial::ByteLimit)
        );
        assert_eq!(
            g.finish_for(live(), batch(&rows), 30, |_| Err(Denial::Forbidden)),
            Err(Denial::Forbidden)
        );
        assert_eq!(
            g.finish_for(live(), batch(&rows), 21, allow),
            Ok(Summary { rows: 2, bytes: 9 })
        );
        assert_eq!(
            g.finish_for(live(), batch(&rows), 21, unreachable_auth),
            Err(Denial::AlreadyDelivered)
        );
        assert_eq!(
            g.admit_for(live(), 22, unreachable_auth),
            Err(Denial::AlreadyDelivered)
        );
    }
}
