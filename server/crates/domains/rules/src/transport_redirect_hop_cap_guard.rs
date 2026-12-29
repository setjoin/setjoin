//! Preflight one transport rule's complete expanded redirect and BCC batch.
//! Serialize live observations and attempts through one guard per ruleset
//! generation. Restore durable fences before reuse. The caller owns directory
//! resolution, destination authorization, atomic enqueue and trace propagation.
//! Headers can veto a hop but cannot establish history or authorize delivery.
#![forbid(unsafe_code)]

use crate::authority::PIPELINE;
pub use crate::auto_reply_loop_guard::State;
pub use crate::forward_target_guard::Target;
use crate::header_stamp_guard::{MAX_HEADERS, MAX_HEADER_BYTES, MAX_LINE_BYTES};
pub use crate::rule_action_throttle::{MAX_DELIVERIES_PER_TRIGGER as MAX_TARGETS, MAX_HOPS};
use crate::sender_domain_guard::{DomainRule, Policy as DomainPolicy, MAX_DOMAINS};
use setjoin_authz::principals::{AdminPrincipal, UserPrincipal};
use setjoin_contracts::ids::{ActorId, Generation};
use std::collections::{BTreeSet, HashSet};

const MAX_UNIX_SECONDS: i64 = 253_402_300_799;

// The system column of admin-identity's private PERM_CLASSES, including
// shared reads. A parity test below checks the complete set.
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
    pub ruleset_id: i64,
    pub generation: Generation,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Limits {
    /// Inclusive of the proposed hop, for both redirects and blind copies.
    pub max_hops: usize,
    /// Zero forbids all external blind copies.
    pub max_external_bcc: usize,
}

impl Limits {
    pub const MAX: Self = Self {
        max_hops: MAX_HOPS,
        max_external_bcc: MAX_TARGETS,
    };

    fn validate(self, ceiling: Self) -> Result<(), Denial> {
        if !(1..=ceiling.max_hops).contains(&self.max_hops)
            || self.max_external_bcc > ceiling.max_external_bcc
        {
            return Err(Denial::InvalidPolicy);
        }
        Ok(())
    }
}

#[derive(Clone, Copy)]
pub struct Policy<'a> {
    pub binding: Binding,
    pub limits: Limits,
    /// Complete, verified tenant inventory. Subdomains require separate entries.
    pub internal_domains: &'a [&'a str],
}

/// Supply known fences even when the rest of the live read fails.
#[derive(Clone, Copy)]
pub struct Snapshot<'a> {
    pub binding: Binding,
    pub state: Option<State>,
    pub legal_hold: bool,
    pub immutable: bool,
    pub locked: bool,
    pub policy: Option<Policy<'a>>,
}

/// One completed hop from trusted branch history.
#[derive(Clone, Copy)]
pub struct Hop<'a> {
    pub rule_id: i64,
    pub source: &'a str,
}

#[derive(Clone, Copy)]
pub struct Batch<'a> {
    pub binding: Binding,
    pub rule_id: i64,
    pub source: &'a str,
    /// All actions for this rule together, using resolved primary mailboxes.
    pub targets: &'a [Target<'a>],
    pub hop_count: usize,
    /// Only an original delivery has Some(&[]). Missing evidence is None.
    pub previous: Option<&'a [Hop<'a>]>,
    /// Complete unfolded fields before edits, including duplicates.
    pub headers: Option<&'a [(&'a str, &'a str)]>,
}

/// Append the current rule and source to every branch and carry this depth.
#[must_use]
#[derive(Debug, Eq, PartialEq)]
pub struct Plan {
    pub next_hop_count: usize,
    pub external_bcc: usize,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Denial {
    InvalidBinding,
    LegalHold,
    Immutable,
    Locked,
    Revoked,
    Wiped,
    Cloned,
    Replay,
    Disabled,
    NotEnabled,
    InvalidClock,
    Forbidden,
    InvalidPolicy,
    InvalidTrace,
    HopLimit,
    InvalidHeaders,
    LoopMarker,
    InvalidAddress,
    InvalidSource,
    Cycle,
    TargetLimit,
    ExternalBccLimit,
    Capacity,
}

// A private projection of the sealed principals from the same live admission.
#[derive(Clone, Copy)]
struct Access<'a> {
    user: (ActorId, Generation),
    admin: (ActorId, Generation),
    domain: Option<i64>,
    direct: bool,
    admin_scope: Option<i64>,
    unconfined: bool,
    roles: usize,
    classes: Option<&'a BTreeSet<String>>,
    permissions: &'a BTreeSet<String>,
}

impl Access<'_> {
    fn require_direct_user(
        self,
        tenant: i64,
        global_any: impl FnOnce(&[&str]) -> bool,
    ) -> Result<(), Denial> {
        let [permission] = PIPELINE;
        let expected = "system";
        if !self.direct
            || self.user.1 == Generation(0)
            || self.user != self.admin
            || self.domain != Some(tenant)
            || self.admin_scope.is_some_and(|id| id != tenant)
            || !self.unconfined
            || self.roles == 0
            || self.classes.is_none()
            || self.classes.is_some_and(|c| c.len() != 1 || !c.contains(expected))
            || self.permissions.len() > SYSTEM_PERMISSIONS.len()
            || !self.permissions.contains(permission)
            || self.permissions.iter().any(|p| !SYSTEM_PERMISSIONS.contains(&p.as_str()))
            // A second unrestricted assignment cannot widen an OU-only grant.
            || ((self.roles > 1 || self.admin_scope.is_none()) && !global_any(&PIPELINE))
        {
            return Err(Denial::Forbidden);
        }
        Ok(())
    }
}

pub struct Guard {
    binding: Binding,
    ceiling: Limits,
    held_floor: Limits,
    terminal: Option<Denial>,
    last_now: Option<i64>,
}

impl Guard {
    pub fn new(binding: Binding, ceiling: Limits) -> Result<Self, Denial> {
        if binding.tenant_id <= 0 || binding.ruleset_id <= 0 || binding.generation == Generation(0)
        {
            return Err(Denial::InvalidBinding);
        }
        ceiling.validate(Limits::MAX)?;
        Ok(Self {
            binding,
            ceiling,
            held_floor: ceiling,
            terminal: None,
            last_now: None,
        })
    }

    /// Clockless. A stronger fence can supersede an existing denial. Only
    /// a fresh generation can clear it. Quarantine is transient.
    pub fn observe(&mut self, live: &Snapshot<'_>) -> Result<(), Denial> {
        if live.binding != self.binding {
            return Err(Denial::InvalidBinding);
        }
        for (present, reason) in [
            (live.legal_hold, Denial::LegalHold),
            (live.immutable, Denial::Immutable),
            (live.locked, Denial::Locked),
            (live.state == Some(State::Revoked), Denial::Revoked),
            (live.state == Some(State::Wiped), Denial::Wiped),
            (live.state == Some(State::Cloned), Denial::Cloned),
            (live.state == Some(State::Replay), Denial::Replay),
            (live.state == Some(State::Disabled), Denial::Disabled),
        ] {
            if present || self.terminal == Some(reason) {
                self.terminal = Some(reason);
                return Err(reason);
            }
        }
        Ok(())
    }

    /// Check before any enqueue, including retries. A denial stops the whole batch.
    pub fn check(
        &mut self,
        user: &UserPrincipal,
        admin: &AdminPrincipal,
        live: &Snapshot<'_>,
        batch: Batch<'_>,
        now: i64,
    ) -> Result<Plan, Denial> {
        self.preflight(live, batch, now, |tenant| {
            Access {
                user: (user.user(), user.generation()),
                admin: (admin.actor(), admin.generation()),
                domain: user.domain_id(),
                direct: !user.is_guest()
                    && user.impersonator().is_none()
                    && user.agent_grant_id().is_none(),
                admin_scope: admin.enforced_domain_scope(),
                unconfined: admin.is_unconfined(),
                roles: admin.role_group_ids().len(),
                classes: admin.sod_enforced().then(|| admin.active_sod_classes()),
                permissions: admin.permissions(),
            }
            .require_direct_user(tenant, |wanted| admin.global_any(wanted))
        })
    }

    fn preflight(
        &mut self,
        live: &Snapshot<'_>,
        batch: Batch<'_>,
        now: i64,
        authorize: impl FnOnce(i64) -> Result<(), Denial>,
    ) -> Result<Plan, Denial> {
        // A misrouted batch cannot suppress matching evidence or learn a latch.
        let observation = self.observe(live);
        if batch.binding != self.binding || batch.rule_id <= 0 {
            return Err(Denial::InvalidBinding);
        }
        observation?;
        if !(0..=MAX_UNIX_SECONDS).contains(&now) || self.last_now.is_some_and(|last| now < last) {
            return Err(Denial::InvalidClock);
        }
        if live.state != Some(State::Enabled) {
            return Err(Denial::NotEnabled);
        }
        let next_hop_count = batch.hop_count.checked_add(1).ok_or(Denial::HopLimit)?;
        authorize(self.binding.tenant_id)?;
        let policy = live.policy.ok_or(Denial::InvalidPolicy)?;
        if policy.binding != self.binding {
            return Err(Denial::InvalidPolicy);
        }
        policy.limits.validate(self.ceiling)?;
        let internal = policy.internal_domains;
        if !(1..=MAX_DOMAINS).contains(&internal.len()) {
            return Err(Denial::InvalidPolicy);
        }
        for (i, &name) in internal.iter().enumerate() {
            if !valid_domain(self.binding.tenant_id, name)
                || internal
                    .iter()
                    .take(i)
                    .any(|d| d.eq_ignore_ascii_case(name))
            {
                return Err(Denial::InvalidPolicy);
            }
        }

        // A validated tightening survives even a rejected message.
        let held = &mut self.held_floor;
        held.max_hops = held.max_hops.min(policy.limits.max_hops);
        held.max_external_bcc = held.max_external_bcc.min(policy.limits.max_external_bcc);
        self.last_now = Some(now);
        batch.plan(next_hop_count, *held, internal)
    }
}

// The shared DNS validator excludes numeric hosts (including short, octal
// and hexadecimal IPv4) and uses the url::Host::parse special-host grammar.
fn valid_domain(tenant: i64, domain: &str) -> bool {
    DomainPolicy::new(tenant, &[DomainRule::Exact(domain)], &[], &[]).is_ok()
}

// Match the bare ASCII dot-atom subset used by forward_target_guard. Preserve
// dots and plus tags. No trimming, display names or header decoding.
fn visit<'a>(tenant: i64, address: &'a str, seen: &mut HashSet<String>) -> Result<&'a str, Denial> {
    if address.len() > 254 {
        return Err(Denial::InvalidAddress);
    }
    let (local, domain) = address.split_once('@').ok_or(Denial::InvalidAddress)?;
    if local.len() > 64
        || !local.split('.').all(|atom| {
            !atom.is_empty()
                && atom
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || b"!#$%&'*+-/=?^_~".contains(&b))
        })
        || !valid_domain(tenant, domain)
    {
        return Err(Denial::InvalidAddress);
    }
    let mut key = String::new();
    key.try_reserve_exact(address.len())
        .map_err(|_| Denial::Capacity)?;
    key.push_str(address);
    key.make_ascii_lowercase();
    if !seen.insert(key) {
        return Err(Denial::Cycle);
    }
    Ok(domain)
}

impl Batch<'_> {
    fn plan(
        self,
        next_hop_count: usize,
        limits: Limits,
        internal: &[&str],
    ) -> Result<Plan, Denial> {
        use Denial::*;
        if next_hop_count > limits.max_hops {
            return Err(HopLimit);
        }
        let prior = self
            .previous
            .filter(|p| p.len() == self.hop_count)
            .ok_or(InvalidTrace)?;
        if !(1..=MAX_TARGETS).contains(&self.targets.len()) {
            return Err(TargetLimit);
        }
        check_headers(self.headers.ok_or(InvalidHeaders)?)?;

        let capacity = next_hop_count
            .checked_add(self.targets.len())
            .ok_or(Capacity)?;
        let mut seen = HashSet::new();
        seen.try_reserve(capacity).map_err(|_| Capacity)?;
        let tenant = self.binding.tenant_id;
        for (i, hop) in prior.iter().enumerate() {
            if hop.rule_id <= 0 {
                return Err(InvalidTrace);
            }
            if hop.rule_id == self.rule_id || prior.iter().take(i).any(|p| p.rule_id == hop.rule_id)
            {
                return Err(Cycle);
            }
            visit(tenant, hop.source, &mut seen)?;
        }
        let is_internal = |domain: &str| internal.iter().any(|d| d.eq_ignore_ascii_case(domain));
        if !is_internal(visit(tenant, self.source, &mut seen)?) {
            return Err(InvalidSource);
        }
        let mut external_bcc = 0usize;
        for &target in self.targets {
            let (Target::Redirect(address) | Target::Bcc(address)) = target;
            let domain = visit(tenant, address, &mut seen)?;
            if matches!(target, Target::Bcc(_)) && !is_internal(domain) {
                external_bcc = external_bcc
                    .checked_add(1)
                    .filter(|&n| n <= limits.max_external_bcc)
                    .ok_or(ExternalBccLimit)?;
            }
        }
        Ok(Plan {
            next_hop_count,
            external_bcc,
        })
    }
}

// Fixed vetoes. Rules cannot rename, replace or opt out of these checks.
const LOOP_MARKERS: &[&str] = &[
    "X-Loop",
    crate::transport_redirect_loop_hdr_guard::HEADER,
    "X-Setjoin-Loop",
    "X-Setjoin-Rule-Loop",
    "X-Setjoin-Forward-Loop",
    "X-Setjoin-Forwarding-Loop",
    "X-Setjoin-Mailflow-Loop",
    "X-Setjoin-Transport-Loop",
    "X-Setjoin-Transport-Rule-Loop",
    "X-MS-Exchange-Transport-Rules-Loop",
    "X-MS-Exchange-Inbox-Rules-Loop",
    "X-MS-Exchange-ForwardingLoop",
];

fn check_headers(headers: &[(&str, &str)]) -> Result<(), Denial> {
    use Denial::*;
    if headers.len() > MAX_HEADERS {
        return Err(InvalidHeaders);
    }
    let mut remaining = MAX_HEADER_BYTES;
    let mut seen_auto = false;
    for &(name, value) in headers {
        // Include ": " in the line limit and the final CRLF in the block.
        let line = name
            .len()
            .checked_add(2)
            .and_then(|n| n.checked_add(value.len()))
            .filter(|&n| n <= MAX_LINE_BYTES)
            .ok_or(InvalidHeaders)?;
        remaining = remaining
            .checked_sub(line)
            .and_then(|n| n.checked_sub(2))
            .ok_or(InvalidHeaders)?;
        if name.is_empty()
            || !name.bytes().all(|b| b.is_ascii_graphic() && b != b':')
            || value.chars().any(forbidden)
        {
            return Err(InvalidHeaders);
        }
        if LOOP_MARKERS
            .iter()
            .any(|marker| name.eq_ignore_ascii_case(marker))
        {
            return Err(LoopMarker);
        }
        if name.eq_ignore_ascii_case("Auto-Submitted") {
            if seen_auto || !manual_submission(value) {
                return Err(LoopMarker);
            }
            seen_auto = true;
        }
    }
    Ok(())
}

// RFC 3834 permits parameters. Accept only unambiguous simple parameters
// after "no", as in auto_reply_suppression_guard.
fn manual_submission(value: &str) -> bool {
    fn trim(s: &str) -> &str {
        s.trim_matches([' ', '\t'])
    }
    let token = |s: &str| {
        !s.is_empty()
            && s.bytes()
                .all(|b| b.is_ascii_graphic() && !b"()<>@,;:\\\"/[]?=".contains(&b))
    };
    let mut parts = value.split(';').map(trim);
    parts
        .next()
        .is_some_and(|word| word.eq_ignore_ascii_case("no"))
        && parts.all(|part| {
            part.split_once('=').is_some_and(|(name, value)| {
                let value = trim(value);
                token(trim(name))
                    && (token(value)
                        || value
                            .strip_prefix('"')
                            .and_then(|s| s.strip_suffix('"'))
                            .is_some_and(|s| !s.contains(['"', '\\'])))
            })
        })
}

fn forbidden(c: char) -> bool {
    (c != ' ' && c != '\t' && (c.is_control() || c.is_whitespace()))
        || matches!(c,
            '\u{00ad}' | '\u{034f}' | '\u{0600}'..='\u{0605}' | '\u{061c}'
            | '\u{06dd}' | '\u{070f}' | '\u{0890}'..='\u{0891}' | '\u{08e2}'
            | '\u{115f}'..='\u{1160}' | '\u{17b4}'..='\u{17b5}' | '\u{180b}'..='\u{180f}'
            | '\u{200b}'..='\u{200f}' | '\u{2028}'..='\u{202e}' | '\u{2060}'..='\u{206f}'
            | '\u{2800}' | '\u{3164}' | '\u{fe00}'..='\u{fe0f}' | '\u{feff}' | '\u{ffa0}'
            | '\u{fff0}'..='\u{fffb}' | '\u{110bd}' | '\u{110cd}'
            | '\u{13430}'..='\u{1343f}' | '\u{1bca0}'..='\u{1bca3}'
            | '\u{1d173}'..='\u{1d17a}' | '\u{e0000}'..='\u{e0fff}')
}

#[cfg(test)]
mod tests {
    use super::Denial::*;
    use super::Target::{Bcc, Redirect};
    use super::*;

    const BINDING: Binding = Binding {
        tenant_id: 7,
        ruleset_id: 31,
        generation: Generation(3),
    };
    const LIMITS: Limits = Limits {
        max_hops: 3,
        max_external_bcc: 2,
    };
    const POLICY: Policy<'static> = Policy {
        binding: BINDING,
        limits: LIMITS,
        internal_domains: &["Home.test", "branch.test"],
    };
    const LIVE: Snapshot<'static> = Snapshot {
        binding: BINDING,
        state: Some(State::Enabled),
        legal_hold: false,
        immutable: false,
        locked: false,
        policy: Some(POLICY),
    };
    const BATCH: Batch<'static> = Batch {
        binding: BINDING,
        rule_id: 41,
        source: "Owner@HOME.test",
        targets: &[Redirect("Other@home.test"), Bcc("Archive@outside.test")],
        hop_count: 0,
        previous: Some(&[]),
        headers: Some(&[("Subject", "one\ttwo")]),
    };
    const FIRST: Hop<'static> = Hop {
        rule_id: 17,
        source: "First@branch.test",
    };
    const SECOND: Hop<'static> = Hop {
        rule_id: 18,
        source: "Second@home.test",
    };
    const LAST: Batch<'static> = Batch {
        hop_count: 2,
        previous: Some(&[FIRST, SECOND]),
        ..BATCH
    };

    fn check(batch: Batch<'_>) -> Result<Plan, Denial> {
        Guard::new(BINDING, LIMITS)?.preflight(&LIVE, batch, 0, |_| Ok(()))
    }

    #[test]
    fn permissions_match_the_system_column_of_perm_classes() -> Result<(), Denial> {
        let (_, source) = include_str!("../../admin-identity/src/roles.rs")
            .split_once("const PERM_CLASSES:")
            .ok_or(Forbidden)?;
        let (table, _) = source.split_once("];").ok_or(Forbidden)?;
        let canonical: BTreeSet<_> = table
            .lines()
            .filter_map(|row| row.split_once(", &["))
            .filter(|(_, classes)| classes.contains("\"system\""))
            .filter_map(|(name, _)| name.split('"').nth(1))
            .collect();
        assert_eq!(canonical, SYSTEM_PERMISSIONS.iter().copied().collect());
        Ok(())
    }

    #[test]
    fn same_direct_actor_enforced_system_class_and_unconfined_pipeline_only() -> Result<(), Denial>
    {
        let actor = ActorId::new(1).map_err(|_| Forbidden)?;
        let identity = (actor, Generation(9));
        let set = |names: &[&str]| names.iter().map(|s| s.to_string()).collect::<BTreeSet<_>>();
        let system = set(&["system"]);
        let access = Access {
            user: identity,
            admin: identity,
            domain: Some(7),
            direct: true,
            admin_scope: Some(7),
            unconfined: true,
            roles: 1,
            classes: Some(&system),
            permissions: &set(&["mail.pipeline", "users.read"]),
        };
        access.require_direct_user(7, |_| false)?;
        for invalid in [
            Access {
                direct: false,
                ..access
            },
            Access {
                admin: (ActorId::new(2).map_err(|_| Forbidden)?, identity.1),
                ..access
            },
            Access {
                admin: (actor, Generation(2)),
                ..access
            },
            Access {
                user: (actor, Generation(0)),
                admin: (actor, Generation(0)),
                ..access
            },
            Access {
                domain: None,
                ..access
            },
            Access {
                domain: Some(8),
                ..access
            },
            Access {
                admin_scope: Some(8),
                ..access
            },
            Access {
                unconfined: false,
                ..access
            },
            Access { roles: 0, ..access },
            Access {
                classes: None,
                ..access
            },
            Access {
                classes: Some(&set(&[])),
                ..access
            },
            Access {
                classes: Some(&set(&["security"])),
                ..access
            },
            Access {
                classes: Some(&set(&["system", "audit"])),
                ..access
            },
            Access {
                permissions: &set(&["mail.pipeline.extra"]),
                ..access
            },
            Access {
                permissions: &set(&["mail.pipeline", "users.impersonate"]),
                ..access
            },
            Access {
                permissions: &set(&["mail.pipeline", "mail.security"]),
                ..access
            },
        ] {
            assert_eq!(invalid.require_direct_user(7, |_| true), Err(Forbidden));
        }
        for scoped in [
            Access { roles: 2, ..access },
            Access {
                admin_scope: None,
                ..access
            },
        ] {
            assert_eq!(scoped.require_direct_user(7, |_| false), Err(Forbidden));
            scoped.require_direct_user(7, |wanted| wanted == ["mail.pipeline"])?;
        }
        Ok(())
    }

    #[test]
    fn foreign_evidence_cannot_set_or_discover_fences() -> Result<(), Denial> {
        for invalid in [
            Binding {
                tenant_id: 0,
                ..BINDING
            },
            Binding {
                ruleset_id: -1,
                ..BINDING
            },
            Binding {
                generation: Generation(0),
                ..BINDING
            },
        ] {
            assert!(matches!(Guard::new(invalid, LIMITS), Err(InvalidBinding)));
        }
        for binding in [
            Binding {
                tenant_id: 8,
                ..BINDING
            },
            Binding {
                ruleset_id: 32,
                ..BINDING
            },
            Binding {
                generation: Generation(4),
                ..BINDING
            },
        ] {
            let mut guard = Guard::new(BINDING, LIMITS)?;
            let foreign = Snapshot {
                binding,
                state: Some(State::Revoked),
                ..LIVE
            };
            assert_eq!(guard.observe(&foreign), Err(InvalidBinding));
            guard.observe(&LIVE)?;
            let disabled = Snapshot {
                state: Some(State::Disabled),
                ..LIVE
            };
            let batch = Batch { binding, ..BATCH };
            assert_eq!(
                guard.preflight(&disabled, batch, -1, |_| Err(Forbidden)),
                Err(InvalidBinding)
            );
            assert_eq!(guard.observe(&foreign), Err(InvalidBinding));
            assert_eq!(guard.observe(&LIVE), Err(Disabled));
            assert_eq!(
                guard.preflight(&LIVE, batch, 0, |_| Ok(())),
                Err(InvalidBinding)
            );
        }
        Ok(())
    }

    #[test]
    fn clockless_fences_precede_credentials_clock_policy_and_transient_state() -> Result<(), Denial>
    {
        let quarantine = Snapshot {
            state: Some(State::Quarantined),
            ..LIVE
        };
        for (state, reason) in [
            (State::Disabled, Disabled),
            (State::Revoked, Revoked),
            (State::Wiped, Wiped),
            (State::Cloned, Cloned),
            (State::Replay, Replay),
        ] {
            let mut guard = Guard::new(BINDING, LIMITS)?;
            let live = Snapshot {
                state: Some(state),
                policy: None,
                ..LIVE
            };
            assert_eq!(
                guard.preflight(&live, BATCH, -1, |_| unreachable!()),
                Err(reason)
            );
            assert_eq!(
                guard.preflight(&quarantine, BATCH, i64::MAX, |_| unreachable!()),
                Err(reason)
            );
            assert_eq!(guard.observe(&LIVE), Err(reason));
            assert_eq!(guard.last_now, None);
        }
        let mut guard = Guard::new(BINDING, LIMITS)?;
        for live in [
            quarantine,
            Snapshot {
                state: None,
                ..LIVE
            },
        ] {
            assert_eq!(
                guard.preflight(&live, BATCH, 1, |_| Ok(())),
                Err(NotEnabled)
            );
        }
        assert!(guard.preflight(&LIVE, BATCH, 0, |_| Ok(())).is_ok());
        let revoked = Snapshot {
            state: Some(State::Revoked),
            ..LIVE
        };
        let locked = Snapshot {
            locked: true,
            ..revoked
        };
        let immutable = Snapshot {
            immutable: true,
            ..locked
        };
        let held = Snapshot {
            legal_hold: true,
            ..immutable
        };
        for (live, reason) in [
            (revoked, Revoked),
            (locked, Locked),
            (immutable, Immutable),
            (held, LegalHold),
        ] {
            assert_eq!(guard.observe(&live), Err(reason));
            assert_eq!(guard.observe(&revoked), Err(reason));
        }
        Ok(())
    }

    #[test]
    fn malformed_or_over_ceiling_policy_never_changes_limits_or_time() -> Result<(), Denial> {
        for limits in [
            Limits {
                max_hops: 0,
                ..LIMITS
            },
            Limits {
                max_hops: MAX_HOPS + 1,
                ..LIMITS
            },
            Limits {
                max_external_bcc: MAX_TARGETS + 1,
                ..LIMITS
            },
        ] {
            assert!(matches!(Guard::new(BINDING, limits), Err(InvalidPolicy)));
        }
        let mut guard = Guard::new(BINDING, LIMITS)?;
        let strict = Policy {
            limits: Limits {
                max_hops: 1,
                max_external_bcc: 0,
            },
            ..POLICY
        };
        for policy in [
            None,
            Some(Policy {
                binding: Binding {
                    generation: Generation(4),
                    ..BINDING
                },
                ..strict
            }),
            Some(Policy {
                limits: Limits {
                    max_hops: 0,
                    ..strict.limits
                },
                ..POLICY
            }),
            Some(Policy {
                limits: Limits {
                    max_hops: 4,
                    ..strict.limits
                },
                ..POLICY
            }),
            Some(Policy {
                limits: Limits {
                    max_external_bcc: 3,
                    ..strict.limits
                },
                ..POLICY
            }),
            Some(Policy {
                internal_domains: &[],
                ..strict
            }),
            Some(Policy {
                internal_domains: &["Home.test", "home.TEST"],
                ..strict
            }),
            Some(Policy {
                internal_domains: &["home.test", "127.1"],
                ..strict
            }),
            Some(Policy {
                internal_domains: &["home.test"; MAX_DOMAINS + 1],
                ..strict
            }),
        ] {
            let live = Snapshot { policy, ..LIVE };
            assert_eq!(
                guard.preflight(&live, BATCH, 99, |_| Ok(())),
                Err(InvalidPolicy)
            );
        }
        let tight = Snapshot {
            policy: Some(strict),
            ..LIVE
        };
        let overflow = Batch {
            hop_count: usize::MAX,
            ..BATCH
        };
        assert_eq!(
            guard.preflight(&tight, overflow, 99, |_| unreachable!()),
            Err(HopLimit)
        );
        for now in [-1, i64::MAX] {
            assert_eq!(
                guard.preflight(&tight, BATCH, now, |_| unreachable!()),
                Err(InvalidClock)
            );
        }
        assert_eq!(
            guard.preflight(&tight, BATCH, 99, |_| Err(Forbidden)),
            Err(Forbidden)
        );
        assert_eq!(guard.last_now, None);
        assert_eq!(guard.held_floor, LIMITS);
        assert!(guard.preflight(&LIVE, LAST, 0, |_| Ok(())).is_ok());
        assert_eq!(
            guard.preflight(&tight, BATCH, 5, |_| Ok(())),
            Err(ExternalBccLimit)
        );
        assert_eq!(
            guard.preflight(&LIVE, LAST, 4, |_| Ok(())),
            Err(InvalidClock)
        );
        assert_eq!(guard.preflight(&LIVE, LAST, 5, |_| Ok(())), Err(HopLimit));
        assert_eq!(
            guard.preflight(&LIVE, BATCH, 6, |_| Ok(())),
            Err(ExternalBccLimit)
        );
        assert_eq!(guard.held_floor, strict.limits);
        let local = Batch {
            targets: &[Bcc("copy@branch.test")],
            ..BATCH
        };
        assert!(guard.preflight(&LIVE, local, 6, |_| Ok(())).is_ok());
        Ok(())
    }

    #[test]
    fn diagnostics_only_report_counts_or_fixed_reasons() -> Result<(), Denial> {
        let plan = check(BATCH)?;
        assert_eq!(
            format!("{plan:?}"),
            "Plan { next_hop_count: 1, external_bcc: 1 }"
        );
        let marked = Batch {
            headers: Some(&[("X-Loop", BATCH.source)]),
            ..BATCH
        };
        assert_eq!(format!("{:?}", check(marked)), "Err(LoopMarker)");
        Ok(())
    }

    #[test]
    fn count_and_trusted_history_must_agree_even_for_bcc_only() {
        assert_eq!(
            check(LAST),
            Ok(Plan {
                next_hop_count: 3,
                external_bcc: 1
            })
        );
        for hop_count in [3, usize::MAX] {
            assert_eq!(
                check(Batch {
                    targets: &[Bcc("b@home.test")],
                    hop_count,
                    ..LAST
                }),
                Err(HopLimit)
            );
        }
        for batch in [
            Batch {
                previous: None,
                ..BATCH
            },
            Batch {
                previous: Some(&[FIRST]),
                ..LAST
            },
            Batch {
                hop_count: 0,
                ..LAST
            },
            Batch {
                previous: Some(&[
                    FIRST,
                    Hop {
                        rule_id: 0,
                        ..SECOND
                    },
                ]),
                ..LAST
            },
        ] {
            assert_eq!(check(batch), Err(InvalidTrace));
        }
        assert_eq!(
            check(Batch {
                rule_id: 0,
                ..BATCH
            }),
            Err(InvalidBinding)
        );
        assert_eq!(
            check(Batch {
                source: "a@outside.test",
                ..BATCH
            }),
            Err(InvalidSource)
        );
    }

    #[test]
    fn canonical_cycles_within_history_and_across_action_types() {
        for targets in [
            &[Redirect("OWNER@home.TEST")][..],
            &[Bcc("owner@Home.test")],
            &[Redirect("fIRST@BRANCH.TEST")],
            &[Bcc("SECOND@home.test")],
            &[Redirect("A+x@home.test"), Bcc("a+X@HOME.TEST")],
            &[Bcc("X@partner.test"), Bcc("x@PARTNER.test")],
        ] {
            assert_eq!(check(Batch { targets, ..LAST }), Err(Cycle));
        }
        for batch in [
            Batch {
                source: "second@HOME.TEST",
                ..LAST
            },
            Batch {
                rule_id: FIRST.rule_id,
                ..LAST
            },
            Batch {
                previous: Some(&[
                    FIRST,
                    Hop {
                        source: "FIRST@BRANCH.test",
                        ..SECOND
                    },
                ]),
                ..LAST
            },
            Batch {
                previous: Some(&[
                    FIRST,
                    Hop {
                        rule_id: FIRST.rule_id,
                        ..SECOND
                    },
                ]),
                ..LAST
            },
        ] {
            assert_eq!(check(batch), Err(Cycle));
        }
    }

    #[test]
    fn count_external_blind_copies_across_the_complete_rule() -> Result<(), Denial> {
        let targets = [
            Bcc("one@Home.Test"),
            Bcc("a@outside.test"),
            Redirect("remote@outside.test"),
            Bcc("two@BRANCH.test"),
            Bcc("b@sub.home.test"),
        ];
        let mut guard = Guard::new(BINDING, LIMITS)?;
        for rule_id in [41, 42] {
            let batch = Batch {
                rule_id,
                targets: &targets,
                ..BATCH
            };
            assert_eq!(
                guard.preflight(&LIVE, batch, 2, |_| Ok(())),
                Ok(Plan {
                    next_hop_count: 1,
                    external_bcc: 2
                })
            );
        }
        let denied = [
            Bcc("a@outside.test"),
            Redirect("b@home.test"),
            Bcc("c@outside.test"),
            Bcc("d@other.test"),
        ];
        assert_eq!(
            check(Batch {
                targets: &denied,
                ..BATCH
            }),
            Err(ExternalBccLimit)
        );
        assert_eq!(
            check(Batch {
                targets: &[],
                ..BATCH
            }),
            Err(TargetLimit)
        );
        let oversized = [Bcc("b@home.test"); MAX_TARGETS + 1];
        assert_eq!(
            check(Batch {
                targets: &oversized,
                ..BATCH
            }),
            Err(TargetLimit)
        );
        let names: Vec<_> = (0..MAX_TARGETS)
            .map(|i| format!("c{i}@outside.test"))
            .collect();
        let targets: Vec<_> = names.iter().map(|s| Bcc(s)).collect();
        let policy = Policy {
            limits: Limits::MAX,
            ..POLICY
        };
        let live = Snapshot {
            policy: Some(policy),
            ..LIVE
        };
        let batch = Batch {
            targets: &targets,
            ..BATCH
        };
        assert_eq!(
            Guard::new(BINDING, Limits::MAX)?
                .preflight(&live, batch, 0, |_| Ok(()))?
                .external_bcc,
            MAX_TARGETS
        );
        Ok(())
    }

    #[test]
    fn loop_markers_and_ambiguous_manual_claims_veto_every_action() {
        assert_eq!(
            check(Batch {
                headers: None,
                ..BATCH
            }),
            Err(InvalidHeaders)
        );
        for field in [
            ("x-LOOP", ""),
            ("X-Loop", "opaque"),
            ("x-Setjoin-Loop-Hop", "opaque"),
            ("X-Setjoin-Transport-Rule-Loop", "1"),
            ("aUto-Submitted", "auto-generated"),
            ("Auto-Submitted", "auto-replied; x=y"),
            ("Auto-Submitted", ""),
            ("Auto-Submitted", "no, auto-replied"),
            ("Auto-Submitted", "no; auto-replied"),
            ("Auto-Submitted", "nope"),
        ] {
            for targets in [&[Bcc("b@home.test")][..], &[Redirect("r@home.test")]] {
                assert_eq!(
                    check(Batch {
                        headers: Some(&[("Subject", "ok"), field]),
                        targets,
                        ..BATCH
                    }),
                    Err(LoopMarker)
                );
            }
        }
        let duplicate = [("Auto-Submitted", "no"), ("AUTO-SUBMITTED", "no")];
        assert_eq!(
            check(Batch {
                headers: Some(&duplicate),
                ..BATCH
            }),
            Err(LoopMarker)
        );
        let manual = [
            ("Auto-Submitted", "\tNO \t; x=\"a b\""),
            ("X-Loopback", "ok"),
        ];
        assert!(check(Batch {
            headers: Some(&manual),
            ..BATCH
        })
        .is_ok());
    }

    #[test]
    fn bounded_unfolded_headers_and_strict_envelope_addresses() {
        for field in [
            ("", "x"),
            ("X-Loop ", "x"),
            ("Bad:Name", ""),
            ("Bad\tName", ""),
            ("X", "a\r\nb"),
        ] {
            assert_eq!(check_headers(&[field]), Err(InvalidHeaders));
        }
        assert_eq!(
            check_headers(&[("X", ""); MAX_HEADERS + 1]),
            Err(InvalidHeaders)
        );
        let line = "v".repeat(MAX_LINE_BYTES - 3);
        assert_eq!(check_headers(&[("X", &line)]), Ok(()));
        assert_eq!(check_headers(&[("XX", &line)]), Err(InvalidHeaders));
        assert_eq!(
            check_headers(&[("X", line.as_str()); MAX_HEADERS]),
            Err(InvalidHeaders)
        );
        for address in [
            "user",
            "@home.test",
            "a..b@home.test",
            "x@home.test.",
            "a@home.test ",
            "a\t@home.test",
            "a@home.test,b@home.test",
            "a@127.1",
            "a@0177.0.0.1",
            "a@0x7f.1",
            "a@1.2.3.4",
            "a@host.0x",
            "a@xn--.test",
            "a@-host.test",
            &format!("{}@home.test", "a".repeat(65)),
        ] {
            assert_eq!(
                check(Batch {
                    targets: &[Bcc(address)],
                    ..BATCH
                }),
                Err(InvalidAddress)
            );
        }
    }

    #[test]
    fn invisible_characters_cannot_hide_in_unrelated_fields_or_mailboxes() {
        for c in [
            '\0',
            '\u{c}',
            '\u{7f}',
            '\u{85}',
            '\u{9f}',
            '\u{a0}',
            '\u{ad}',
            '\u{34f}',
            '\u{61c}',
            '\u{115f}',
            '\u{1160}',
            '\u{200b}',
            '\u{200d}',
            '\u{2028}',
            '\u{202e}',
            '\u{2066}',
            '\u{3000}',
            '\u{3164}',
            '\u{fe00}',
            '\u{fe0f}',
            '\u{feff}',
            '\u{ffa0}',
            '\u{e0100}',
            '\u{e01ef}',
        ] {
            let field = format!("a{c}b");
            assert_eq!(check_headers(&[("Subject", &field)]), Err(InvalidHeaders));
            let address = format!("{field}@home.test");
            assert_eq!(
                check(Batch {
                    source: &address,
                    ..BATCH
                }),
                Err(InvalidAddress)
            );
            assert_eq!(
                check(Batch {
                    targets: &[Redirect(&address)],
                    ..BATCH
                }),
                Err(InvalidAddress)
            );
        }
    }
}
