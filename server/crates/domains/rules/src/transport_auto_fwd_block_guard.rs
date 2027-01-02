//! Offline admission for one transport rule's complete automatic forwarding batch.
//! Serialize attempts and lifecycle events per generation. Resolve primary
//! envelope mailboxes and supply trusted history and original headers before
//! edits. Only a new generation can widen the approved tenant policy.
//!
//! The caller owns durable fences and replay protection across restarts.
//! Stage the count-only audit and enqueue the unchanged batch atomically.
//! A denial aborts the entire operation. No message data belongs in logs.
#![forbid(unsafe_code)]

use crate::authority::PIPELINE;
use crate::header_stamp_guard::{MAX_HEADERS, MAX_HEADER_BYTES, MAX_LINE_BYTES};
pub use crate::rule_action_throttle::{
    MAX_DELIVERIES_PER_HOUR as MAX_REPLAYS, MAX_DELIVERIES_PER_TRIGGER as MAX_FORWARDS, MAX_HOPS,
    WINDOW_SECONDS,
};
pub use crate::sender_domain_guard::MAX_DOMAINS;
use crate::sender_domain_guard::{DomainRule, Policy as DomainPolicy};
pub use crate::transport_redirect_hop_cap_guard::Hop;
use setjoin_authz::principals::{AdminPrincipal, UserPrincipal};
use setjoin_contracts::ids::{ActorId, Generation};
use sha2::{digest::CtOutput, Sha256};
use std::collections::{BTreeSet, HashSet, VecDeque};

const MAX_UNIX_SECONDS: i64 = 253_402_300_799;

#[derive(Clone, Copy, Eq, PartialEq)]
pub struct Binding {
    pub tenant_id: i64,
    pub rule_id: i64,
    pub generation: Generation,
}

/// Exact DNS pins. Both caps apply to the complete expanded batch, including
/// internal destinations. Use allow_external=false to suspend all external
/// forwards without replacing the approved pins.
#[derive(Clone, Copy)]
pub struct Policy<'a> {
    pub binding: Binding,
    pub internal_domains: &'a [&'a str],
    pub pinned_external_domains: &'a [&'a str],
    pub allow_external: bool,
    pub max_forwards: usize,
    pub max_domains: usize,
}

/// Report matching terminal evidence even if policy or message data is missing.
#[derive(Clone, Copy)]
pub struct Snapshot<'a> {
    pub binding: Binding,
    pub legal_hold: bool,
    pub immutable: bool,
    pub locked: bool,
    pub compromised: bool,
    pub disabled: bool,
    pub revoked: bool,
    pub quarantined: bool,
    pub policy: Option<Policy<'a>>,
    /// Server-issued digest identifying the delivery, stable across retries,
    /// actors and changes to the proposed targets.
    pub delivery_digest: Option<[u8; 32]>,
}

#[derive(Clone, Copy)]
pub struct Request<'a> {
    pub binding: Binding,
    pub source: &'a str,
    pub targets: &'a [&'a str],
    /// Complete branch history. Only an original delivery has Some(&[]).
    pub previous: Option<&'a [Hop<'a>]>,
    /// Complete unfolded fields including duplicates. None means unavailable.
    pub headers: Option<&'a [(&'a str, &'a str)]>,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Audit {
    pub forwards: usize,
    pub domains: usize,
    pub external: usize,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Denial {
    InvalidBinding,
    LegalHold,
    Immutable,
    Locked,
    Compromised,
    Disabled,
    Revoked,
    Forbidden,
    Quarantined,
    InvalidClock,
    InvalidPolicy,
    InvalidDigest,
    Replay,
    ForwardLimit,
    DomainLimit,
    InvalidHeaders,
    LoopMarker,
    InvalidAddress,
    InvalidTrace,
    Loop,
    Duplicate,
    DomainDenied,
    Capacity,
    AuditFailed,
}

// The system column of admin-identity's private PERM_CLASSES. The parity
// test checks shared permissions as well as system-only permissions.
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

#[derive(Clone, Copy)]
struct Access<'a> {
    user: (ActorId, Generation),
    admin: (ActorId, Generation),
    domain: Option<i64>,
    direct: bool,
    admin_scope: Option<i64>,
    roles: usize,
    unconfined: bool,
    global_pipeline: bool,
    classes: Option<&'a BTreeSet<String>>,
    permissions: &'a BTreeSet<String>,
}

impl Access<'_> {
    fn require_direct_user(self, tenant: i64) -> Result<(), Denial> {
        let [permission] = PIPELINE;
        if !self.direct
            || self.user.1 == Generation(0)
            || self.user != self.admin
            || self.domain != Some(tenant)
            || self.admin_scope != Some(tenant)
            || self.global_pipeline
            // Multiple grants cannot prove the pipeline grant itself is
            // unrestricted by OU or scope set without a global grant.
            || self.roles != 1
            || !self.unconfined
            || self.classes.is_none_or(|c| c.len() != 1 || !c.contains("system"))
            || self.permissions.len() > SYSTEM_PERMISSIONS.len()
            || !self.permissions.contains(permission)
            || self.permissions.contains("users.impersonate")
            || self.permissions.iter().any(|p| !SYSTEM_PERMISSIONS.contains(&p.as_str()))
        {
            return Err(Denial::Forbidden);
        }
        Ok(())
    }
}

fn listed(name: &str, pins: &[&str]) -> bool {
    pins.iter().any(|pin| name.eq_ignore_ascii_case(pin))
}

fn valid_domain(tenant: i64, name: &str) -> bool {
    // DNS only. The shared validator excludes literals and every numeric
    // ending before applying the url::Host::parse grammar through authz.
    DomainPolicy::new(tenant, &[DomainRule::Exact(name)], &[], &[]).is_ok()
}

struct Restrictions<'a> {
    internal: Vec<&'a str>,
    external: Vec<&'a str>,
    allow_external: bool,
    max_forwards: usize,
    max_domains: usize,
}

impl Restrictions<'_> {
    fn tighten(&mut self, live: Policy<'_>, ceiling: Policy<'_>) -> Result<(), Denial> {
        if live.binding != ceiling.binding
            || !(1..=ceiling.max_forwards).contains(&live.max_forwards)
            || !(1..=ceiling.max_domains).contains(&live.max_domains)
            || (live.allow_external && !ceiling.allow_external)
        {
            return Err(Denial::InvalidPolicy);
        }
        // Check both intersections before committing either. Exact membership
        // in the validated ceiling also prevents moving pins between classes.
        for (names, approved, held) in [
            (
                live.internal_domains,
                ceiling.internal_domains,
                &self.internal,
            ),
            (
                live.pinned_external_domains,
                ceiling.pinned_external_domains,
                &self.external,
            ),
        ] {
            if names.len() > approved.len() {
                return Err(Denial::InvalidPolicy);
            }
            for (i, &name) in names.iter().enumerate() {
                if name.len() > 253
                    || !listed(name, approved)
                    || names
                        .iter()
                        .take(i)
                        .any(|prior| name.eq_ignore_ascii_case(prior))
                {
                    return Err(Denial::InvalidPolicy);
                }
            }
            if !approved.is_empty() && !held.iter().any(|name| listed(name, names)) {
                return Err(Denial::InvalidPolicy);
            }
        }

        self.allow_external &= live.allow_external;
        self.max_forwards = self.max_forwards.min(live.max_forwards);
        self.max_domains = self.max_domains.min(live.max_domains);
        self.internal
            .retain(|name| listed(name, live.internal_domains));
        self.external
            .retain(|name| listed(name, live.pinned_external_domains));
        Ok(())
    }
}

pub struct Guard<'a> {
    ceiling: Policy<'a>,
    held_floor: Restrictions<'a>,
    terminal: Option<Denial>,
    last_now: i64,
    // Fixed window and monotone clock keep expiries in insertion order.
    deliveries: VecDeque<(CtOutput<Sha256>, i64)>,
}

impl<'a> Guard<'a> {
    pub fn new(ceiling: Policy<'a>) -> Result<Self, Denial> {
        let binding = ceiling.binding;
        if binding.tenant_id <= 0 || binding.rule_id <= 0 || binding.generation == Generation(0) {
            return Err(Denial::InvalidBinding);
        }
        if !(1..=MAX_FORWARDS).contains(&ceiling.max_forwards)
            || !(1..=MAX_DOMAINS).contains(&ceiling.max_domains)
            || ceiling.internal_domains.is_empty()
            || (ceiling.allow_external && ceiling.pinned_external_domains.is_empty())
        {
            return Err(Denial::InvalidPolicy);
        }
        let pins = |names: &[&'a str], excluded: &[&str]| -> Result<Vec<&'a str>, Denial> {
            if names.len() > MAX_DOMAINS {
                return Err(Denial::InvalidPolicy);
            }
            let mut result = Vec::new();
            result
                .try_reserve(names.len())
                .map_err(|_| Denial::Capacity)?;
            for &name in names {
                if !valid_domain(binding.tenant_id, name)
                    || listed(name, &result)
                    || listed(name, excluded)
                {
                    return Err(Denial::InvalidPolicy);
                }
                result.push(name);
            }
            Ok(result)
        };
        let internal = pins(ceiling.internal_domains, &[])?;
        let external = pins(ceiling.pinned_external_domains, &internal)?;
        Ok(Self {
            ceiling,
            held_floor: Restrictions {
                internal,
                external,
                max_forwards: ceiling.max_forwards,
                max_domains: ceiling.max_domains,
                allow_external: ceiling.allow_external,
            },
            terminal: None,
            last_now: 0,
            deliveries: VecDeque::new(),
        })
    }

    /// Clockless. Only a stronger matching fence can replace a latched denial.
    /// Quarantine is transient and visible only after authorization.
    pub fn observe(&mut self, live: &Snapshot<'_>) -> Result<(), Denial> {
        if live.binding != self.ceiling.binding {
            return Err(Denial::InvalidBinding);
        }
        for (present, reason) in [
            (live.legal_hold, Denial::LegalHold),
            (live.immutable, Denial::Immutable),
            (live.locked, Denial::Locked),
            (live.compromised, Denial::Compromised),
            (live.disabled, Denial::Disabled),
            (live.revoked, Denial::Revoked),
        ] {
            if present || self.terminal == Some(reason) {
                self.terminal = Some(reason);
                return Err(reason);
            }
        }
        Ok(())
    }

    /// Reserve once per delivery in the rolling window. Supply Unix seconds
    /// and principals from one live admission. Return true from stage_audit
    /// only when the counts have been staged in the enqueue transaction.
    pub fn reserve(
        &mut self,
        user: &UserPrincipal,
        admin: &AdminPrincipal,
        live: &Snapshot<'_>,
        request: Request<'_>,
        now: i64,
        stage_audit: impl FnOnce(Audit) -> bool,
    ) -> Result<(), Denial> {
        self.reserve_with(
            live,
            request,
            now,
            |tenant| {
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
                    global_pipeline: admin.global_any(&PIPELINE),
                    classes: admin.sod_enforced().then(|| admin.active_sod_classes()),
                    permissions: admin.permissions(),
                }
                .require_direct_user(tenant)
            },
            stage_audit,
        )
    }

    fn reserve_with(
        &mut self,
        live: &Snapshot<'_>,
        request: Request<'_>,
        now: i64,
        authorize: impl FnOnce(i64) -> Result<(), Denial>,
        stage_audit: impl FnOnce(Audit) -> bool,
    ) -> Result<(), Denial> {
        if request.binding != self.ceiling.binding {
            return Err(Denial::InvalidBinding);
        }
        self.observe(live)?;
        authorize(self.ceiling.binding.tenant_id)?;
        if live.quarantined {
            return Err(Denial::Quarantined);
        }
        if !(0..=MAX_UNIX_SECONDS).contains(&now) || now < self.last_now {
            return Err(Denial::InvalidClock);
        }
        let expiry = now
            .checked_add(WINDOW_SECONDS)
            .ok_or(Denial::InvalidClock)?;
        let policy = live.policy.ok_or(Denial::InvalidPolicy)?;
        // Only validated policy and time can change the floor or expire keys.
        // A tightening survives a denied message or a failed audit.
        self.held_floor.tighten(policy, self.ceiling)?;
        self.last_now = now;
        while self.deliveries.front().is_some_and(|(_, end)| *end <= now) {
            self.deliveries.pop_front();
        }
        let key =
            CtOutput::<Sha256>::new(live.delivery_digest.ok_or(Denial::InvalidDigest)?.into());
        if key == CtOutput::new([0; 32].into()) {
            return Err(Denial::InvalidDigest);
        }
        if self.deliveries.iter().any(|(prior, _)| prior == &key) {
            return Err(Denial::Replay);
        }
        let audit = request.validate(&self.held_floor)?;
        if self.deliveries.len() >= MAX_REPLAYS {
            return Err(Denial::Capacity);
        }
        self.deliveries
            .try_reserve(1)
            .map_err(|_| Denial::Capacity)?;
        if !stage_audit(audit) {
            return Err(Denial::AuditFailed);
        }
        self.deliveries.push_back((key, expiry));
        Ok(())
    }
}

// Bare ASCII dot-atoms only. Reject invisible characters before case folding.
// Addresses are resolved primaries, so dots and plus tags remain significant.
fn mailbox(tenant: i64, address: &str) -> Result<(&str, String), Denial> {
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
    Ok((domain, key))
}

impl Request<'_> {
    fn validate(self, held: &Restrictions<'_>) -> Result<Audit, Denial> {
        use Denial::*;
        if !(1..=held.max_forwards).contains(&self.targets.len()) {
            return Err(ForwardLimit);
        }
        check_headers(self.headers.ok_or(InvalidHeaders)?)?;
        let previous = self
            .previous
            .filter(|hops| hops.len() < MAX_HOPS)
            .ok_or(InvalidTrace)?;
        let tenant = self.binding.tenant_id;
        let (domain, source) = mailbox(tenant, self.source)?;
        if !listed(domain, &held.internal) {
            return Err(DomainDenied);
        }
        let mut history = HashSet::new();
        history
            .try_reserve(previous.len().checked_add(1).ok_or(Capacity)?)
            .map_err(|_| Capacity)?;
        history.insert(source);
        for (index, hop) in previous.iter().enumerate() {
            if hop.rule_id <= 0 {
                return Err(InvalidTrace);
            }
            if hop.rule_id == self.binding.rule_id
                || previous
                    .iter()
                    .take(index)
                    .any(|prior| prior.rule_id == hop.rule_id)
                || !history.insert(mailbox(tenant, hop.source)?.1)
            {
                return Err(Loop);
            }
        }
        let mut seen = HashSet::new();
        seen.try_reserve(self.targets.len()).map_err(|_| Capacity)?;
        let mut domains = Vec::new();
        domains
            .try_reserve(held.max_domains)
            .map_err(|_| Capacity)?;
        let mut external = 0usize;
        for &address in self.targets {
            let (domain, key) = mailbox(tenant, address)?;
            if history.contains(&key) {
                return Err(Loop);
            }
            if !seen.insert(key) {
                return Err(Duplicate);
            }
            if !listed(domain, &held.internal) {
                if !held.allow_external || !listed(domain, &held.external) {
                    return Err(DomainDenied);
                }
                external = external.checked_add(1).ok_or(ForwardLimit)?;
            }
            if !listed(domain, &domains) {
                if domains.len() >= held.max_domains {
                    return Err(DomainLimit);
                }
                domains.push(domain);
            }
        }
        Ok(Audit {
            forwards: seen.len(),
            domains: domains.len(),
            external,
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
    use super::*;
    use Denial::*;

    const BINDING: Binding = Binding {
        tenant_id: 7,
        rule_id: 31,
        generation: Generation(2),
    };
    const POLICY: Policy<'static> = Policy {
        binding: BINDING,
        internal_domains: &["Home.test", "branch.test"],
        pinned_external_domains: &["partner.test", "archive.test"],
        max_forwards: 3,
        max_domains: 2,
        allow_external: true,
    };
    const LIVE: Snapshot<'static> = Snapshot {
        binding: BINDING,
        legal_hold: false,
        immutable: false,
        locked: false,
        compromised: false,
        disabled: false,
        revoked: false,
        quarantined: false,
        policy: Some(POLICY),
        delivery_digest: Some([1; 32]),
    };
    const REQUEST: Request<'static> = Request {
        binding: BINDING,
        source: "owner@home.test",
        previous: Some(&[]),
        targets: &["ops+case@Home.TEST", "case@PARTNER.test"],
        headers: Some(&[("Auto-Submitted", "no")]),
    };

    fn reserve(
        g: &mut Guard<'_>,
        live: Snapshot<'_>,
        request: Request<'_>,
        now: i64,
    ) -> Result<(), Denial> {
        g.reserve_with(
            &live,
            request,
            now,
            |tenant| {
                assert_eq!(tenant, BINDING.tenant_id);
                Ok(())
            },
            |_| true,
        )
    }

    #[test]
    fn foreign_bindings_neither_observe_nor_disclose_fences() -> Result<(), Denial> {
        for binding in [
            Binding {
                tenant_id: -1,
                ..BINDING
            },
            Binding {
                rule_id: 0,
                ..BINDING
            },
            Binding {
                generation: Generation(0),
                ..BINDING
            },
        ] {
            assert!(matches!(
                Guard::new(Policy { binding, ..POLICY }),
                Err(InvalidBinding)
            ));
        }
        let stopped = Snapshot {
            legal_hold: true,
            policy: None,
            ..LIVE
        };
        for binding in [
            Binding {
                tenant_id: 8,
                ..BINDING
            },
            Binding {
                rule_id: 32,
                ..BINDING
            },
            Binding {
                generation: Generation(3),
                ..BINDING
            },
        ] {
            let mut g = Guard::new(POLICY)?;
            let foreign = Request { binding, ..REQUEST };
            assert_eq!(
                g.observe(&Snapshot { binding, ..stopped }),
                Err(InvalidBinding)
            );
            assert_eq!(reserve(&mut g, stopped, foreign, -1), Err(InvalidBinding));
            g.observe(&LIVE)?;
            assert_eq!(
                reserve(
                    &mut g,
                    Snapshot {
                        quarantined: true,
                        ..LIVE
                    },
                    foreign,
                    0
                ),
                Err(InvalidBinding)
            );
            assert_eq!(g.observe(&stopped), Err(LegalHold));
            assert_eq!(reserve(&mut g, LIVE, foreign, 0), Err(InvalidBinding));
            assert_eq!(
                reserve(&mut g, Snapshot { binding, ..LIVE }, REQUEST, 0),
                Err(InvalidBinding)
            );
        }
        Ok(())
    }

    #[test]
    fn clockless_terminal_evidence_only_strengthens_before_auth() -> Result<(), Denial> {
        let mut g = Guard::new(POLICY)?;
        let mut live = Snapshot {
            policy: None,
            revoked: true,
            ..LIVE
        };
        let mut disabled_first = Guard::new(POLICY)?;
        assert_eq!(
            disabled_first.observe(&Snapshot {
                disabled: true,
                ..LIVE
            }),
            Err(Disabled)
        );
        assert_eq!(disabled_first.observe(&live), Err(Disabled));
        for reason in [Revoked, Disabled, Compromised, Locked, Immutable, LegalHold] {
            match reason {
                Disabled => live.disabled = true,
                Compromised => live.compromised = true,
                Locked => live.locked = true,
                Immutable => live.immutable = true,
                LegalHold => live.legal_hold = true,
                _ => (),
            }
            assert_eq!(
                g.reserve_with(&live, REQUEST, i64::MAX, |_| panic!(), |_| panic!()),
                Err(reason)
            );
            assert_eq!(g.observe(&LIVE), Err(reason));
            assert_eq!(Guard::new(POLICY)?.observe(&live), Err(reason));
        }
        Ok(())
    }

    #[test]
    fn authorization_precedes_transient_state_and_untrusted_inputs() -> Result<(), Denial> {
        let mut g = Guard::new(POLICY)?;
        let quarantined = Snapshot {
            quarantined: true,
            ..LIVE
        };
        for live in [
            quarantined,
            Snapshot {
                policy: None,
                ..LIVE
            },
            LIVE,
        ] {
            let request = Request {
                targets: &[],
                previous: None,
                ..REQUEST
            };
            for now in [0, i64::MAX] {
                assert_eq!(
                    g.reserve_with(&live, request, now, |_| Err(Forbidden), |_| panic!()),
                    Err(Forbidden)
                );
            }
        }
        g.observe(&quarantined)?;
        assert_eq!(reserve(&mut g, quarantined, REQUEST, 2), Err(Quarantined));
        reserve(&mut g, LIVE, REQUEST, 0)?;
        assert_eq!(
            g.reserve_with(&LIVE, REQUEST, 0, |_| Err(Forbidden), |_| panic!()),
            Err(Forbidden)
        );
        Ok(())
    }

    #[test]
    fn exact_system_permission_set_and_direct_tenant_grant() -> Result<(), Denial> {
        let (_, source) = include_str!("../../admin-identity/src/roles.rs")
            .split_once("const PERM_CLASSES:")
            .ok_or(Forbidden)?;
        let (table, _) = source.split_once("];").ok_or(Forbidden)?;
        let canonical: BTreeSet<_> = table
            .lines()
            .filter_map(|line| line.split_once(", &["))
            .filter(|(_, classes)| classes.contains("\"system\""))
            .filter_map(|(name, _)| name.split('"').nth(1))
            .collect();
        assert_eq!(canonical, SYSTEM_PERMISSIONS.iter().copied().collect());
        let set = |names: &[&str]| names.iter().map(|s| s.to_string()).collect::<BTreeSet<_>>();
        let actor = ActorId::new(1).map_err(|_| Forbidden)?;
        let identity = (actor, Generation(9));
        let access = Access {
            user: identity,
            admin: identity,
            domain: Some(7),
            direct: true,
            admin_scope: Some(7),
            roles: 1,
            unconfined: true,
            global_pipeline: false,
            classes: Some(&set(&["system"])),
            permissions: &set(&PIPELINE),
        };
        access.require_direct_user(7)?;
        Access {
            permissions: &set(SYSTEM_PERMISSIONS),
            ..access
        }
        .require_direct_user(7)?;
        for invalid in [
            Access {
                direct: false,
                ..access
            },
            Access {
                user: (actor, Generation(0)),
                admin: (actor, Generation(0)),
                ..access
            },
            Access {
                admin: (actor, Generation(3)),
                ..access
            },
            Access {
                admin: (ActorId::new(2).map_err(|_| Forbidden)?, identity.1),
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
                admin_scope: None,
                ..access
            },
            Access {
                global_pipeline: true,
                ..access
            },
            Access { roles: 0, ..access },
            Access { roles: 2, ..access },
            Access {
                unconfined: false,
                ..access
            },
            Access {
                classes: None,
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
                permissions: &set(&["users.read"]),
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
            assert_eq!(invalid.require_direct_user(7), Err(Forbidden));
        }
        Ok(())
    }

    #[test]
    fn replay_is_per_delivery_and_expires_at_the_boundary() -> Result<(), Denial> {
        let mut g = Guard::new(POLICY)?;
        let other = Snapshot {
            delivery_digest: Some([2; 32]),
            ..LIVE
        };
        reserve(&mut g, LIVE, REQUEST, 0)?;
        reserve(&mut g, other, REQUEST, 1)?;
        assert_eq!(
            reserve(&mut g, LIVE, REQUEST, WINDOW_SECONDS - 1),
            Err(Replay)
        );
        reserve(&mut g, LIVE, REQUEST, WINDOW_SECONDS)?;
        assert_eq!(reserve(&mut g, other, REQUEST, WINDOW_SECONDS), Err(Replay));
        reserve(&mut g, other, REQUEST, WINDOW_SECONDS + 1)?;
        assert_eq!(g.deliveries.len(), 2);
        Ok(())
    }

    #[test]
    fn full_cache_reclaims_only_expired_keys_before_admission() -> Result<(), Denial> {
        use sha2::Digest as _;
        let mut g = Guard::new(POLICY)?;
        // Seed distinct entries directly to avoid a quadratic setup.
        for i in 1..=MAX_REPLAYS {
            let key = CtOutput::new(Sha256::digest(i.to_be_bytes()));
            let expiry = if i == 1 {
                WINDOW_SECONDS - 1
            } else {
                WINDOW_SECONDS
            };
            g.deliveries.push_back((key, expiry));
        }
        assert_eq!(
            g.reserve_with(&LIVE, REQUEST, 0, |_| Ok(()), |_| panic!()),
            Err(Capacity)
        );
        reserve(&mut g, LIVE, REQUEST, WINDOW_SECONDS - 1)?;
        assert_eq!(g.deliveries.len(), MAX_REPLAYS);
        assert_eq!(reserve(&mut g, LIVE, REQUEST, WINDOW_SECONDS), Err(Replay));
        assert_eq!(g.deliveries.len(), 1);
        Ok(())
    }

    #[test]
    fn stale_looser_policy_cannot_restore_limits_or_domains_even_after_denial() -> Result<(), Denial>
    {
        let mut g = Guard::new(POLICY)?;
        let tight = Snapshot {
            policy: Some(Policy {
                max_forwards: 2,
                max_domains: 1,
                internal_domains: &["HOME.test"],
                pinned_external_domains: &["PARTNER.test"],
                ..POLICY
            }),
            ..LIVE
        };
        assert_eq!(reserve(&mut g, tight, REQUEST, 1), Err(DomainLimit));
        for (targets, reason) in [
            (
                &["a@home.test", "b@home.test", "c@home.test"][..],
                ForwardLimit,
            ),
            (REQUEST.targets, DomainLimit),
            (&["a@branch.test"], DomainDenied),
            (&["b@archive.test"], DomainDenied),
        ] {
            assert_eq!(
                reserve(&mut g, LIVE, Request { targets, ..REQUEST }, 2),
                Err(reason)
            );
        }
        let partner = Request {
            targets: &["a@partner.test", "b@Partner.TEST"],
            ..REQUEST
        };
        reserve(&mut g, LIVE, partner, 2)?;
        let other = Snapshot {
            delivery_digest: Some([2; 32]),
            ..LIVE
        };
        let blocked = Snapshot {
            policy: Some(Policy {
                allow_external: false,
                ..POLICY
            }),
            ..other
        };
        assert_eq!(reserve(&mut g, blocked, partner, 3), Err(DomainDenied));
        assert_eq!(reserve(&mut g, other, partner, 4), Err(DomainDenied));
        reserve(
            &mut g,
            other,
            Request {
                targets: &["a@home.test"],
                ..REQUEST
            },
            4,
        )
    }

    #[test]
    fn disjoint_pins_leave_both_lists_caps_clock_and_replay_untouched() -> Result<(), Denial> {
        let mut g = Guard::new(POLICY)?;
        let narrow = Policy {
            internal_domains: &["home.test"],
            pinned_external_domains: &["partner.test"],
            ..POLICY
        };
        reserve(
            &mut g,
            Snapshot {
                policy: Some(narrow),
                ..LIVE
            },
            REQUEST,
            5,
        )?;
        let lower = Policy {
            allow_external: false,
            max_forwards: 1,
            max_domains: 1,
            ..narrow
        };
        for policy in [
            Policy {
                internal_domains: &["branch.test"],
                ..lower
            },
            Policy {
                pinned_external_domains: &["archive.test"],
                ..lower
            },
            Policy {
                pinned_external_domains: &[],
                ..lower
            },
        ] {
            let live = Snapshot {
                policy: Some(policy),
                ..LIVE
            };
            assert_eq!(
                reserve(&mut g, live, REQUEST, 2 * WINDOW_SECONDS),
                Err(InvalidPolicy)
            );
            assert_eq!(g.last_now, 5);
            assert_eq!(g.deliveries.len(), 1);
            assert_eq!(g.held_floor.internal, ["Home.test"]);
            assert_eq!(g.held_floor.external, ["partner.test"]);
        }
        assert_eq!(reserve(&mut g, LIVE, REQUEST, 6), Err(Replay));
        reserve(
            &mut g,
            Snapshot {
                delivery_digest: Some([2; 32]),
                ..LIVE
            },
            REQUEST,
            6,
        )
    }

    #[test]
    fn bad_time_or_policy_cannot_commit_a_tightening() -> Result<(), Denial> {
        let mut g = Guard::new(POLICY)?;
        let lower = Policy {
            allow_external: false,
            max_forwards: 1,
            max_domains: 1,
            ..POLICY
        };
        for now in [-1, i64::MAX] {
            let live = Snapshot {
                policy: Some(lower),
                ..LIVE
            };
            assert_eq!(reserve(&mut g, live, REQUEST, now), Err(InvalidClock));
        }
        for policy in [
            None,
            Some(Policy {
                binding: Binding {
                    rule_id: 9,
                    ..BINDING
                },
                ..lower
            }),
            Some(Policy {
                max_forwards: 0,
                ..lower
            }),
            Some(Policy {
                max_forwards: 4,
                ..lower
            }),
            Some(Policy {
                max_domains: 0,
                ..lower
            }),
            Some(Policy {
                max_domains: usize::MAX,
                ..lower
            }),
            Some(Policy {
                internal_domains: &["partner.test"],
                ..lower
            }),
            Some(Policy {
                internal_domains: &["home.test", "HOME.test"],
                ..lower
            }),
            Some(Policy {
                pinned_external_domains: &["partner.test", "unknown.test"],
                ..lower
            }),
        ] {
            assert_eq!(
                reserve(&mut g, Snapshot { policy, ..LIVE }, REQUEST, 500),
                Err(InvalidPolicy)
            );
        }
        reserve(&mut g, LIVE, REQUEST, 1)?;
        assert_eq!(reserve(&mut g, LIVE, REQUEST, 0), Err(InvalidClock));
        Ok(())
    }

    #[test]
    fn only_exact_pins_and_verified_internal_domains_are_eligible() -> Result<(), Denial> {
        let mut g = Guard::new(POLICY)?;
        for address in [
            "a@sub.partner.test",
            "a@notpartner.test",
            "a@partner.test.other",
            "a@sub.home.test",
        ] {
            let request = Request {
                targets: &["b@home.test", address],
                ..REQUEST
            };
            assert_eq!(
                g.reserve_with(&LIVE, request, 0, |_| Ok(()), |_| panic!()),
                Err(DomainDenied)
            );
        }
        for pin in [
            "*.partner.test",
            "partner.test.",
            "home.test",
            "127.1",
            "0x7f.0x1",
            "[::1]",
            "example.123",
            "a@b.test",
        ] {
            assert!(matches!(
                Guard::new(Policy {
                    pinned_external_domains: &[pin],
                    ..POLICY
                }),
                Err(InvalidPolicy)
            ));
        }
        for policy in [
            Policy {
                internal_domains: &[],
                ..POLICY
            },
            Policy {
                pinned_external_domains: &[],
                ..POLICY
            },
            Policy {
                pinned_external_domains: &["a.test", "A.TEST"],
                ..POLICY
            },
            Policy {
                max_forwards: MAX_FORWARDS + 1,
                ..POLICY
            },
            Policy {
                max_domains: MAX_DOMAINS + 1,
                ..POLICY
            },
        ] {
            assert!(matches!(Guard::new(policy), Err(InvalidPolicy)));
        }
        let local = Policy {
            allow_external: false,
            pinned_external_domains: &[],
            ..POLICY
        };
        let mut g = Guard::new(local)?;
        let live = Snapshot {
            policy: Some(local),
            ..LIVE
        };
        assert_eq!(reserve(&mut g, LIVE, REQUEST, 0), Err(InvalidPolicy));
        assert_eq!(reserve(&mut g, live, REQUEST, 0), Err(DomainDenied));
        reserve(
            &mut g,
            live,
            Request {
                targets: &["a@home.test"],
                ..REQUEST
            },
            0,
        )
    }

    #[test]
    fn require_complete_original_headers_and_unambiguous_manual_submission() -> Result<(), Denial> {
        let mut g = Guard::new(POLICY)?;
        for headers in [
            None,
            Some(&[("Bad Name", "no")][..]),
            Some(&[("X-Field", "ok\r\nAuto-Submitted: no")]),
            Some(&[("X", "ok"); MAX_HEADERS + 1]),
            Some(&[("X", &"a".repeat(MAX_LINE_BYTES))]),
            Some(&[("X", "a".repeat(900).as_str()); MAX_HEADERS]),
        ] {
            assert_eq!(
                reserve(&mut g, LIVE, Request { headers, ..REQUEST }, 0),
                Err(InvalidHeaders)
            );
        }
        for fields in [
            &[("auto-SUBMITTED", "auto-replied")][..],
            &[("Auto-Submitted", "auto-generated; reason=rule")],
            &[("Auto-Submitted", "")],
            &[("Auto-Submitted", "no; auto-generated")],
            &[("Auto-Submitted", "no"), ("AUTO-SUBMITTED", "no")],
            &[("x-ms-exchange-forwardingloop", "")],
            &[("x-Setjoin-Loop-Hop", "opaque")],
            &[("X-Setjoin-Transport-Rule-Loop", "1")],
        ] {
            let request = Request {
                headers: Some(fields),
                ..REQUEST
            };
            assert_eq!(reserve(&mut g, LIVE, request, 0), Err(LoopMarker));
        }
        check_headers(&[])?;
        let headers = Some(&[("Auto-Submitted", "\tNO ; reason=manual")][..]);
        reserve(&mut g, LIVE, Request { headers, ..REQUEST }, 0)
    }

    #[test]
    fn invisibles_never_survive_header_or_mailbox_validation() {
        for ch in [
            '\u{c}',
            '\u{a0}',
            '\u{034f}',
            '\u{115f}',
            '\u{1160}',
            '\u{3164}',
            '\u{ffa0}',
            '\u{fe00}',
            '\u{fe0f}',
            '\u{e0100}',
            '\u{e01ef}',
            '\u{200b}',
            '\u{2028}',
            '\u{3000}',
        ] {
            assert_eq!(
                check_headers(&[("Subject", &format!("a{ch}b"))]),
                Err(InvalidHeaders)
            );
            assert_eq!(
                mailbox(7, &format!("a{ch}b@home.test")),
                Err(InvalidAddress)
            );
            assert!(!valid_domain(7, &format!("a{ch}b.test")));
        }
        for bad in [
            "a..b@home.test",
            "a@@home.test",
            "<a@home.test>",
            "a@127.1",
            "a@home.test ",
        ] {
            assert_eq!(mailbox(7, bad), Err(InvalidAddress));
        }
    }

    #[test]
    fn reject_cycles_duplicates_missing_trace_and_empty_batches() -> Result<(), Denial> {
        let mut g = Guard::new(POLICY)?;
        let prior = Hop {
            rule_id: 9,
            source: "case@partner.test",
        };
        for (request, why) in [
            (
                Request {
                    previous: None,
                    ..REQUEST
                },
                InvalidTrace,
            ),
            (
                Request {
                    previous: Some(&[prior]),
                    ..REQUEST
                },
                Loop,
            ),
            (
                Request {
                    previous: Some(&[Hop {
                        rule_id: BINDING.rule_id,
                        source: "a@home.test",
                    }]),
                    ..REQUEST
                },
                Loop,
            ),
            (
                Request {
                    targets: &["Owner@HOME.test"],
                    ..REQUEST
                },
                Loop,
            ),
            (
                Request {
                    targets: &["a@home.test", "A@Home.TEST"],
                    ..REQUEST
                },
                Duplicate,
            ),
            (
                Request {
                    targets: &[],
                    ..REQUEST
                },
                ForwardLimit,
            ),
            (
                Request {
                    source: "owner@partner.test",
                    ..REQUEST
                },
                DomainDenied,
            ),
        ] {
            assert_eq!(reserve(&mut g, LIVE, request, 0), Err(why));
        }
        Ok(())
    }

    #[test]
    fn audit_contains_only_counts_and_must_succeed_before_reservation() -> Result<(), Denial> {
        let mut g = Guard::new(POLICY)?;
        for delivery_digest in [None, Some([0; 32])] {
            let live = Snapshot {
                delivery_digest,
                ..LIVE
            };
            assert_eq!(
                g.reserve_with(&live, REQUEST, 0, |_| Ok(()), |_| panic!()),
                Err(InvalidDigest)
            );
        }
        let request = Request {
            targets: &["one@home.test", "two@partner.test", "three@PARTNER.test"],
            ..REQUEST
        };
        let expected = Audit {
            forwards: 3,
            domains: 2,
            external: 2,
        };
        assert_eq!(
            g.reserve_with(
                &LIVE,
                request,
                0,
                |_| Ok(()),
                |audit| {
                    assert_eq!(audit, expected);
                    false
                }
            ),
            Err(AuditFailed)
        );
        let mut staged = None;
        g.reserve_with(
            &LIVE,
            request,
            0,
            |_| Ok(()),
            |audit| {
                staged = Some(audit);
                true
            },
        )?;
        assert_eq!(staged, Some(expected));
        assert_eq!(
            format!("{expected:?}"),
            "Audit { forwards: 3, domains: 2, external: 2 }"
        );
        assert_eq!(format!("{DomainDenied:?}"), "DomainDenied");
        assert_eq!(
            g.reserve_with(&LIVE, REQUEST, 0, |_| Ok(()), |_| panic!()),
            Err(Replay)
        );
        Ok(())
    }
}
