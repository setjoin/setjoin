//! Administrative preflight for one tenant, hashed policy owner and generation.
//! Serialize requests and trusted observations through one guard. The caller
//! owns DNS discovery, durable floors, stops, clock and approval consumption.
//! Commit only the checked record under the same lock and restore enforcement
//! by the exclusive override deadline. Never log TXT data or approval digests.
#![forbid(unsafe_code)]

use crate::dkim_key_length_floor_guard::Scope;
pub use crate::dmarc_align_policy_guard::Disposition;
pub use crate::dmarc_aspf_adkim_mode_guard::{MAX_RECORD_BYTES, MAX_TAGS};
use setjoin_authz::principals::{AdminPrincipal, UserPrincipal};
use setjoin_contracts::ids::{ActorId, Generation};
use sha2::{digest::CtOutput, Digest, Sha256};
use std::collections::BTreeSet;

pub const MAX_OVERRIDE_SECS: i64 = 3600;
pub const MAX_REPLAYS: usize = 256;
type Pin = CtOutput<Sha256>;

#[derive(Clone, Copy)]
pub struct Binding {
    pub tenant_id: i64,
    /// SHA-256 of the independently enrolled canonical DNS owner.
    pub domain_hash: [u8; 32],
    pub generation: Generation,
}

impl PartialEq for Binding {
    fn eq(&self, other: &Self) -> bool {
        self.tenant_id == other.tenant_id
            && self.generation == other.generation
            && Pin::new(self.domain_hash.into()) == Pin::new(other.domain_hash.into())
    }
}

impl Eq for Binding {}

impl Binding {
    fn validate(self) -> Result<(), Denial> {
        if self.tenant_id <= 0
            || self.generation == Generation(0)
            || Pin::new(self.domain_hash.into()) == Pin::new([0; 32].into())
        {
            return Err(Denial::InvalidBinding);
        }
        Ok(())
    }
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
    InvalidPolicy,
    InvalidClock,
    ClockRegression,
    InvalidRecord,
    DuplicateTag,
    Downgrade,
    InvalidOverride,
    Replay,
    Capacity,
}

/// The effective subdomain disposition is explicit even when sp was omitted.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Policy {
    pub p: Disposition,
    pub sp: Disposition,
    pub pct: u8,
}

fn strength(value: Disposition) -> u8 {
    match value {
        Disposition::None => 0,
        Disposition::Quarantine => 1,
        Disposition::Reject => 2,
    }
}

impl Policy {
    fn validate(self) -> Result<(), Denial> {
        if self.pct > 100 {
            return Err(Denial::InvalidPolicy);
        }
        Ok(())
    }

    fn tighten(self, other: Self) -> Self {
        Self {
            p: std::cmp::max_by_key(self.p, other.p, |d| strength(*d)),
            sp: std::cmp::max_by_key(self.sp, other.sp, |d| strength(*d)),
            pct: self.pct.max(other.pct),
        }
    }
}

fn disposition(value: &str) -> Result<Disposition, Denial> {
    if value.eq_ignore_ascii_case("none") {
        Ok(Disposition::None)
    } else if value.eq_ignore_ascii_case("quarantine") {
        Ok(Disposition::Quarantine)
    } else if value.eq_ignore_ascii_case("reject") {
        Ok(Disposition::Reject)
    } else {
        Err(Denial::InvalidRecord)
    }
}

// One complete TXT RR. Bound and check all bytes before trimming, including
// ignored extensions and reporting addresses. Never retain those fields.
fn parse(record: &str) -> Result<Policy, Denial> {
    if record.len() > MAX_RECORD_BYTES || !record.bytes().all(|b| (b' '..=b'~').contains(&b)) {
        return Err(Denial::InvalidRecord);
    }
    let record = record.trim_matches(' ');
    let record = record.strip_suffix(';').unwrap_or(record);
    let mut names = [""; MAX_TAGS];
    let mut p = None;
    let mut sp = None;
    let mut pct = 100;
    for (index, field) in record.split(';').enumerate() {
        let (key, value) = field.split_once('=').ok_or(Denial::InvalidRecord)?;
        let key = key.trim_matches(' ');
        let value = value.trim_matches(' ');
        if !key.starts_with(|c: char| c.is_ascii_alphabetic())
            || !key.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'_')
            || value.is_empty()
        {
            return Err(Denial::InvalidRecord);
        }
        if names.iter().any(|name| name.eq_ignore_ascii_case(key)) {
            return Err(Denial::DuplicateTag);
        }
        *names.get_mut(index).ok_or(Denial::InvalidRecord)? = key;
        if index == 0 {
            if !key.eq_ignore_ascii_case("v") || value != "DMARC1" {
                return Err(Denial::InvalidRecord);
            }
        } else if index == 1 {
            if !key.eq_ignore_ascii_case("p") {
                return Err(Denial::InvalidRecord);
            }
            p = Some(disposition(value)?);
        } else if key.eq_ignore_ascii_case("sp") {
            sp = Some(disposition(value)?);
        } else if key.eq_ignore_ascii_case("pct") {
            if value.len() > 3 || !value.bytes().all(|b| b.is_ascii_digit()) {
                return Err(Denial::InvalidRecord);
            }
            pct = value.parse().map_err(|_| Denial::InvalidRecord)?;
        }
    }
    let p = p.ok_or(Denial::InvalidRecord)?;
    let policy = Policy {
        p,
        sp: sp.unwrap_or(p),
        pct,
    };
    policy.validate().map_err(|_| Denial::InvalidRecord)?;
    Ok(policy)
}

#[derive(Clone, Copy, Default)]
pub struct State {
    pub legal_hold: bool,
    pub immutable: bool,
    pub locked: bool,
    pub compromised: bool,
    pub disabled: bool,
    pub revoked: bool,
    pub quarantined: bool,
}

#[derive(Clone, Copy)]
pub struct Window {
    pub starts_at: i64,
    pub expires_at: i64,
}

#[derive(Clone, Copy)]
pub struct Request<'a> {
    pub binding: Binding,
    pub record: &'a str,
    pub override_window: Option<Window>,
}

/// A verified, unrevoked affirmative vote from the approval store. Resolve
/// both principals afresh. A digest supplied by the requester is never a vote.
#[derive(Clone, Copy)]
pub struct Approval<'a> {
    pub user: &'a UserPrincipal,
    pub admin: &'a AdminPrincipal,
    pub digest: [u8; 32],
}

#[derive(Clone, Copy)]
pub struct Live<'a> {
    pub binding: Binding,
    pub state: State,
    /// Independent tenant minimum. Missing policy cannot authorize a change.
    pub policy: Option<Policy>,
    pub approvals: Option<[Approval<'a>; 2]>,
}

#[must_use]
#[derive(Debug, Eq, PartialEq)]
pub struct Admission {
    pub policy: Policy,
    pub override_until: Option<i64>,
}

impl Request<'_> {
    /// Approval-store commitment. All fields preceding the final TXT bytes
    /// have fixed widths. A stronger floor invalidates outstanding approvals.
    pub fn override_digest(
        self,
        requester: ActorId,
        session: Generation,
        floor: Policy,
    ) -> Result<[u8; 32], Denial> {
        self.binding.validate()?;
        floor.validate()?;
        let window = self.override_window.ok_or(Denial::InvalidOverride)?;
        if session == Generation(0)
            || self.record.len() > MAX_RECORD_BYTES
            || window.starts_at < 0
            || window
                .expires_at
                .checked_sub(window.starts_at)
                .is_none_or(|ttl| !(1..=MAX_OVERRIDE_SECS).contains(&ttl))
            || jiff::Timestamp::from_second(window.expires_at).is_err()
        {
            return Err(Denial::InvalidOverride);
        }
        let digest = Sha256::new()
            .chain_update(b"setjoin/dmarc-enforcement-override/v1")
            .chain_update(self.binding.tenant_id.to_be_bytes())
            .chain_update(self.binding.domain_hash)
            .chain_update(self.binding.generation.0.to_be_bytes())
            .chain_update(requester.get().to_be_bytes())
            .chain_update(session.0.to_be_bytes())
            .chain_update([strength(floor.p), strength(floor.sp), floor.pct])
            .chain_update(window.starts_at.to_be_bytes())
            .chain_update(window.expires_at.to_be_bytes())
            .chain_update(self.record.as_bytes())
            .finalize();
        if Pin::new(digest) == Pin::new([0; 32].into()) {
            return Err(Denial::InvalidOverride);
        }
        Ok(digest.into())
    }
}

// Exact security column of admin-identity's private roles::PERM_CLASSES.
const SECURITY_PERMISSIONS: &[&str] = &[
    "users.read",
    "users.suspend",
    "users.password_reset",
    "roles.manage",
    "security.write",
    "mail.security",
    "identity.write",
    "mam.write",
    "compliance.write",
    "compliance.read",
    "scope_sets.manage",
    "approvals.view",
    "approvals.manage",
    "sharing.read",
    "sharing.manage",
    "access.policy_read",
    "access.policy_write",
    "exchange.assessment.read",
    "exchange.assessment.decide",
    "exchange.assessment.publish",
];

struct Grants<'a> {
    admin_scope: Option<i64>,
    roles: usize,
    unconfined: bool,
    classes: Option<&'a BTreeSet<String>>,
    permissions: &'a BTreeSet<String>,
}

impl Grants<'_> {
    fn check(self, tenant: i64, permission: &str, global: bool) -> Result<(), Denial> {
        if self.admin_scope.is_some_and(|id| id != tenant)
            || self.roles == 0
            || !self.unconfined
            || self.classes.is_none_or(|c| c.len() != 1 || !c.contains("security"))
            || self.permissions.len() > SECURITY_PERMISSIONS.len()
            || !self.permissions.contains(permission)
            || self.permissions.iter().any(|p| !SECURITY_PERMISSIONS.contains(&p.as_str()))
            // An unrelated assignment cannot lift an OU restriction.
            || ((self.roles > 1 || self.admin_scope.is_none()) && !global)
        {
            return Err(Denial::Forbidden);
        }
        Ok(())
    }
}

fn authorize(
    tenant: i64,
    user: &UserPrincipal,
    admin: &AdminPrincipal,
    permission: &str,
) -> Result<ActorId, Denial> {
    // Includes sealed user.domain_id() == Some(tenant), a nonzero generation
    // and exclusion of guests, impersonators and agent grants.
    Scope::require_direct_user(user, tenant).map_err(|_| Denial::Forbidden)?;
    if user.user() != admin.actor() || user.generation() != admin.generation() {
        return Err(Denial::Forbidden);
    }
    Grants {
        admin_scope: admin.enforced_domain_scope(),
        roles: admin.role_group_ids().len(),
        unconfined: admin.is_unconfined(),
        classes: admin.sod_enforced().then(|| admin.active_sod_classes()),
        permissions: admin.permissions(),
    }
    .check(tenant, permission, admin.global_any(&[permission]))?;
    Ok(user.user())
}

struct Authority {
    requester: ActorId,
    session: Generation,
    votes: Option<[(ActorId, [u8; 32]); 2]>,
}

struct Spent {
    digest: Pin,
    expires_at: i64,
}

pub struct Guard {
    binding: Binding,
    terminal: Option<Denial>,
    held_floor: Policy,
    last_now: i64,
    spent: Vec<Spent>,
}

impl Guard {
    pub fn new(binding: Binding, floor: Policy) -> Result<Self, Denial> {
        binding.validate()?;
        floor.validate()?;
        Ok(Self {
            binding,
            terminal: None,
            held_floor: floor,
            last_now: 0,
            spent: Vec::new(),
        })
    }

    /// Feed trusted stops without a clock, principal or usable policy. Only
    /// stronger stops can replace a latch. Quarantine is checked per request.
    pub fn observe(&mut self, binding: Binding, state: State) -> Result<(), Denial> {
        if binding != self.binding {
            return Err(Denial::InvalidBinding);
        }
        for (present, reason) in [
            (state.legal_hold, Denial::LegalHold),
            (state.immutable, Denial::Immutable),
            (state.locked, Denial::Locked),
            (state.compromised, Denial::Compromised),
            (state.disabled, Denial::Disabled),
            (state.revoked, Denial::Revoked),
        ] {
            if present || self.terminal == Some(reason) {
                self.terminal = Some(reason);
                return Err(reason);
            }
        }
        Ok(())
    }

    /// Use fresh sealed principals, authoritative live evidence and trusted
    /// Unix seconds. Any error forbids publication, including on retry.
    pub fn admit(
        &mut self,
        user: &UserPrincipal,
        admin: &AdminPrincipal,
        live: Live<'_>,
        request: Request<'_>,
        now: i64,
    ) -> Result<Admission, Denial> {
        self.admit_with(live, request, now, |tenant| {
            let requester = authorize(tenant, user, admin, "mail.security")?;
            let vote = |approval: Approval<'_>| {
                authorize(tenant, approval.user, approval.admin, "approvals.manage")
                    .map(|actor| (actor, approval.digest))
            };
            let votes = match live.approvals {
                Some([a, b]) => Some([vote(a)?, vote(b)?]),
                None => None,
            };
            Ok(Authority {
                requester,
                session: user.generation(),
                votes,
            })
        })
    }

    fn admit_with(
        &mut self,
        live: Live<'_>,
        request: Request<'_>,
        now: i64,
        authorize: impl FnOnce(i64) -> Result<Authority, Denial>,
    ) -> Result<Admission, Denial> {
        if request.binding != self.binding {
            return Err(Denial::InvalidBinding);
        }
        self.observe(live.binding, live.state)?;
        let authority = authorize(self.binding.tenant_id)?;
        if live.state.quarantined {
            return Err(Denial::Quarantined);
        }
        let minimum = live.policy.ok_or(Denial::InvalidPolicy)?;
        minimum.validate()?;
        if now < 0 || jiff::Timestamp::from_second(now).is_err() {
            return Err(Denial::InvalidClock);
        }
        if now < self.last_now {
            return Err(Denial::ClockRegression);
        }

        // Remember a valid tenant restriction even if this proposal fails.
        // Only successful proposals may contribute additional restrictions.
        self.held_floor = self.held_floor.tighten(minimum);
        self.last_now = now;
        self.spent.retain(|entry| entry.expires_at > now);

        let policy = parse(request.record)?;
        let next = self.held_floor.tighten(policy);
        let override_until = if next != policy {
            Some(self.consume_override(request, authority, now)?)
        } else {
            if request.override_window.is_some() || authority.votes.is_some() {
                return Err(Denial::InvalidOverride);
            }
            None
        };
        self.held_floor = next;
        Ok(Admission {
            policy,
            override_until,
        })
    }

    fn consume_override(
        &mut self,
        request: Request<'_>,
        authority: Authority,
        now: i64,
    ) -> Result<i64, Denial> {
        let window = request.override_window.ok_or(Denial::Downgrade)?;
        let [(a, first), (b, second)] = authority.votes.ok_or(Denial::InvalidOverride)?;
        if a == b
            || a == authority.requester
            || b == authority.requester
            || !(window.starts_at..window.expires_at).contains(&now)
        {
            return Err(Denial::InvalidOverride);
        }
        let expected =
            request.override_digest(authority.requester, authority.session, self.held_floor)?;
        let digest = Pin::new(expected.into());
        if digest != Pin::new(first.into()) || digest != Pin::new(second.into()) {
            return Err(Denial::InvalidOverride);
        }
        if self.spent.iter().any(|entry| entry.digest == digest) {
            return Err(Denial::Replay);
        }
        if self.spent.len() >= MAX_REPLAYS {
            return Err(Denial::Capacity);
        }
        self.spent.try_reserve(1).map_err(|_| Denial::Capacity)?;
        self.spent.push(Spent {
            digest,
            expires_at: window.expires_at,
        });
        Ok(window.expires_at)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use Denial::*;
    use Disposition::{Quarantine, Reject};

    const BINDING: Binding = Binding {
        tenant_id: 1,
        domain_hash: [7; 32],
        generation: Generation(2),
    };
    const BASE: Policy = Policy {
        p: Quarantine,
        sp: Quarantine,
        pct: 50,
    };
    const STRICT: Policy = Policy {
        p: Reject,
        sp: Reject,
        pct: 100,
    };
    const STRONG: &str = "v=DMARC1;p=reject";
    const WEAK: &str = "v=DMARC1;p=none;pct=0";

    fn guard() -> Guard {
        Guard::new(BINDING, BASE).unwrap()
    }

    fn live() -> Live<'static> {
        Live {
            binding: BINDING,
            state: State::default(),
            policy: Some(BASE),
            approvals: None,
        }
    }

    fn request(record: &str) -> Request<'_> {
        Request {
            binding: BINDING,
            record,
            override_window: None,
        }
    }

    fn actor(id: i64) -> ActorId {
        ActorId::new(id).unwrap()
    }

    fn writer() -> Authority {
        Authority {
            requester: actor(1),
            session: Generation(9),
            votes: None,
        }
    }

    fn run(g: &mut Guard, snapshot: Live<'_>, record: &str, now: i64) -> Result<Admission, Denial> {
        g.admit_with(snapshot, request(record), now, |_| Ok(writer()))
    }

    #[test]
    fn effective_defaults_and_bounds() {
        assert_eq!(parse(STRONG), Ok(STRICT));
        assert_eq!(
            parse(WEAK),
            Ok(Policy {
                p: Disposition::None,
                sp: Disposition::None,
                pct: 0
            })
        );
        assert_eq!(
            parse(" V = DMARC1 ; P=Reject; Sp = QUARANTINE; pct=007; "),
            Ok(Policy {
                p: Reject,
                sp: Quarantine,
                pct: 7
            })
        );
        for pct in 0..=100 {
            assert_eq!(parse(&format!("{STRONG};pct={pct}")).unwrap().pct, pct);
        }
        for value in [
            "", "-0", "-0.0", "0.0", "+1", "1e2", "1 0", "101", "256", "0001", "NaN",
        ] {
            assert_eq!(parse(&format!("{STRONG};pct={value}")), Err(InvalidRecord));
        }
        for value in [
            "",
            "p=reject",
            "v=dmarc1;p=reject",
            "v=DMARC1",
            "v=DMARC1;sp=none;p=reject",
            "v=DMARC1;p=x",
            "v=DMARC1;p=reject;sp=",
            "v=DMARC1;p=reject;;",
            "v=DMARC1;p=reject;sp=bad",
        ] {
            assert_eq!(parse(value), Err(InvalidRecord));
        }
        for extra in [
            "P=none",
            "p=reject",
            "sp=none;SP=reject",
            "pct=1;PcT = 99",
            "pct=50;pct=50",
            "v=DMARC1",
            "rua=a;RUA=b",
        ] {
            assert_eq!(parse(&format!("{STRONG};{extra}")), Err(DuplicateTag));
        }
        let mut tags = String::from(STRONG);
        for n in 2..MAX_TAGS {
            tags.push_str(&format!(";x{n}=a"));
        }
        assert_eq!(parse(&tags), Ok(STRICT));
        assert_eq!(parse(&format!("{tags};pct=0")), Err(InvalidRecord));
        let padded = format!("{STRONG:width$}", width = MAX_RECORD_BYTES);
        assert_eq!(parse(&padded), Ok(STRICT));
        assert_eq!(parse(&format!("{padded} ")), Err(InvalidRecord));
    }

    #[test]
    fn entire_record_is_printable_ascii_and_results_are_redacted() {
        let txt = format!("{STRONG};rua=mailto:private@example.test;ruf=mailto:other@example.test");
        assert_eq!(parse(&txt), Ok(STRICT));
        for ch in ('\0'..='\u{1f}')
            .chain('\u{7f}'..='\u{9f}')
            .chain('\u{fe00}'..='\u{fe0f}')
            .chain('\u{e0100}'..='\u{e01ef}')
            .chain([
                '\u{a0}', '\u{34f}', '\u{115f}', '\u{1160}', '\u{3164}', '\u{ffa0}', '\u{200b}',
                '\u{202e}', '\u{2066}', '\u{3000}', '\u{feff}',
            ])
        {
            assert_eq!(parse(&format!("{txt}{ch}")), Err(InvalidRecord));
        }
        let mut g = guard();
        let allowed = run(&mut g, live(), &txt, 0);
        let denied = run(&mut g, live(), &format!("{txt};p=none"), 0);
        assert_eq!(format!("{denied:?}"), "Err(DuplicateTag)");
        let result = format!("{allowed:?}");
        for hidden in [
            "example.test",
            "private",
            "other",
            "mailto",
            "rua",
            "ruf",
            "DMARC1",
        ] {
            assert!(!result.contains(hidden));
        }
    }

    #[test]
    fn foreign_requests_never_observe_or_set_stops() {
        for binding in [
            Binding {
                tenant_id: 0,
                ..BINDING
            },
            Binding {
                domain_hash: [0; 32],
                ..BINDING
            },
            Binding {
                generation: Generation(0),
                ..BINDING
            },
        ] {
            assert_eq!(Guard::new(binding, BASE).err(), Some(InvalidBinding));
            let r = Request {
                binding,
                ..exception(WEAK, 0, 1)
            };
            assert_eq!(
                r.override_digest(actor(1), Generation(1), BASE),
                Err(InvalidBinding)
            );
        }
        for binding in [
            Binding {
                tenant_id: 2,
                ..BINDING
            },
            Binding {
                domain_hash: [8; 32],
                ..BINDING
            },
            Binding {
                generation: Generation(3),
                ..BINDING
            },
        ] {
            let mut g = guard();
            let mut snapshot = live();
            snapshot.state.quarantined = true;
            let foreign = Request {
                binding,
                ..request(STRONG)
            };
            let unreachable = |_| panic!("unexpected authorization");
            assert_eq!(
                g.admit_with(snapshot, foreign, 0, unreachable),
                Err(InvalidBinding)
            );
            snapshot.state.revoked = true;
            assert_eq!(
                g.admit_with(snapshot, foreign, 0, unreachable),
                Err(InvalidBinding)
            );
            assert_eq!(g.observe(binding, snapshot.state), Err(InvalidBinding));
            assert_eq!(g.terminal, None);
            assert_eq!(g.observe(BINDING, snapshot.state), Err(Revoked));
            assert_eq!(
                g.admit_with(live(), foreign, 0, unreachable),
                Err(InvalidBinding)
            );
            snapshot.binding = binding;
            assert_eq!(
                g.admit_with(snapshot, request(STRONG), 0, unreachable),
                Err(InvalidBinding)
            );
        }
    }

    #[test]
    fn terminal_priority_is_clockless_and_order_independent() {
        let states = [
            (
                State {
                    revoked: true,
                    ..State::default()
                },
                Revoked,
            ),
            (
                State {
                    disabled: true,
                    ..State::default()
                },
                Disabled,
            ),
            (
                State {
                    compromised: true,
                    ..State::default()
                },
                Compromised,
            ),
            (
                State {
                    locked: true,
                    ..State::default()
                },
                Locked,
            ),
            (
                State {
                    immutable: true,
                    ..State::default()
                },
                Immutable,
            ),
            (
                State {
                    legal_hold: true,
                    ..State::default()
                },
                LegalHold,
            ),
        ];
        let mut g = guard();
        for (state, reason) in states {
            let snapshot = Live {
                state,
                policy: None,
                ..live()
            };
            assert_eq!(
                g.admit_with(snapshot, request(""), -1, |_| panic!()),
                Err(reason)
            );
            assert_eq!(g.observe(BINDING, State::default()), Err(reason));
            assert_eq!(
                g.observe(
                    BINDING,
                    State {
                        revoked: true,
                        ..state
                    }
                ),
                Err(reason)
            );
        }
        for (state, _) in states {
            assert_eq!(g.observe(BINDING, state), Err(LegalHold));
        }
        let mut g = guard();
        let both = State {
            disabled: true,
            revoked: true,
            ..State::default()
        };
        assert_eq!(g.observe(BINDING, both), Err(Disabled));
        assert_eq!(
            g.observe(
                BINDING,
                State {
                    revoked: true,
                    ..State::default()
                }
            ),
            Err(Disabled)
        );
    }

    #[test]
    fn authorize_before_transient_state_policy_time_and_record() {
        let mut g = guard();
        let mut snapshot = live();
        snapshot.policy = None;
        for quarantined in [true, false] {
            snapshot.state.quarantined = quarantined;
            assert_eq!(
                g.admit_with(snapshot, request(""), i64::MAX, |_| Err(Forbidden)),
                Err(Forbidden)
            );
            assert_eq!(
                run(&mut g, snapshot, "", i64::MAX),
                Err(if quarantined {
                    Quarantined
                } else {
                    InvalidPolicy
                })
            );
        }
        snapshot.policy = Some(STRICT);
        assert_eq!(
            g.admit_with(snapshot, request(STRONG), 5, |_| Err(Forbidden)),
            Err(Forbidden)
        );
        assert_eq!((g.held_floor, g.last_now), (BASE, 0));
        assert!(run(&mut g, live(), STRONG, 0).is_ok());
    }

    #[test]
    fn invalid_live_inputs_cannot_poison_either_floor() {
        let mut g = guard();
        let invalid = Policy { pct: 101, ..STRICT };
        assert_eq!(Guard::new(BINDING, invalid).err(), Some(InvalidPolicy));
        let mut snapshot = live();
        snapshot.policy = Some(invalid);
        assert_eq!(run(&mut g, snapshot, STRONG, 900), Err(InvalidPolicy));
        snapshot.policy = Some(STRICT);
        for now in [i64::MIN, -1, i64::MAX] {
            assert_eq!(run(&mut g, snapshot, STRONG, now), Err(InvalidClock));
        }
        assert_eq!(run(&mut g, live(), WEAK, 1), Err(Downgrade));
        assert_eq!(run(&mut g, snapshot, STRONG, 0), Err(ClockRegression));
        assert_eq!((g.held_floor, g.last_now), (BASE, 1));
        assert_eq!(run(&mut g, snapshot, WEAK, 2), Err(Downgrade));
        assert_eq!(
            run(&mut g, live(), "v=DMARC1;p=quarantine", 2),
            Err(Downgrade)
        );
        assert_eq!((g.held_floor, g.last_now), (STRICT, 2));
    }

    #[test]
    fn independent_minima_never_trade_off_or_regress() {
        let mut g = guard();
        let step = "v=DMARC1;p=quarantine;sp=reject;pct=75";
        assert!(run(&mut g, live(), step, 1).is_ok());
        for lower in [
            "v=DMARC1;p=none;sp=reject;pct=100",
            "v=DMARC1;p=quarantine",
            "v=DMARC1;p=reject;sp=quarantine",
            "v=DMARC1;p=reject;pct=74",
        ] {
            assert_eq!(run(&mut g, live(), lower, 2), Err(Downgrade));
        }
        assert!(run(&mut g, live(), step, 3).is_ok());
        assert!(run(&mut g, live(), STRONG, 3).is_ok());
        assert_eq!(run(&mut g, live(), step, 3), Err(Downgrade));
    }

    fn exception(record: &str, start: i64, end: i64) -> Request<'_> {
        Request {
            override_window: Some(Window {
                starts_at: start,
                expires_at: end,
            }),
            ..request(record)
        }
    }

    fn quorum(r: Request<'_>) -> Authority {
        let w = writer();
        let digest = r.override_digest(w.requester, w.session, BASE).unwrap();
        Authority {
            votes: Some([(actor(2), digest), (actor(3), digest)]),
            ..w
        }
    }

    #[test]
    fn quorum_is_independent_and_commits_to_the_exact_change() {
        let mut g = guard();
        let r = exception(WEAK, 10, 20);
        assert_eq!(
            r.override_digest(actor(1), Generation(0), BASE),
            Err(InvalidOverride)
        );
        assert_eq!(
            r.override_digest(actor(1), Generation(9), Policy { pct: 101, ..BASE }),
            Err(InvalidPolicy)
        );
        let [(a, digest), (b, _)] = quorum(r).votes.unwrap();
        for votes in [
            None,
            Some([(a, digest), (a, digest)]),
            Some([(actor(1), digest), (b, digest)]),
            Some([(a, digest), (actor(1), digest)]),
            Some([(a, [0; 32]), (b, digest)]),
            Some([(a, digest), (b, [0; 32])]),
            Some([(a, digest), (b, [1; 32])]),
        ] {
            assert_eq!(
                g.admit_with(live(), r, 10, |_| Ok(Authority { votes, ..writer() })),
                Err(InvalidOverride)
            );
        }
        for changed in [
            exception("v=DMARC1;p=none;pct=0;rua=mailto:x@example.test", 10, 20),
            exception(WEAK, 9, 20),
            exception(WEAK, 10, 21),
            Request {
                binding: Binding {
                    generation: Generation(4),
                    ..BINDING
                },
                ..r
            },
            Request {
                binding: Binding {
                    domain_hash: [3; 32],
                    ..BINDING
                },
                ..r
            },
            Request {
                binding: Binding {
                    tenant_id: 4,
                    ..BINDING
                },
                ..r
            },
        ] {
            assert_eq!(
                g.admit_with(live(), r, 10, |_| Ok(quorum(changed))),
                Err(InvalidOverride)
            );
        }
        for changed in [
            Authority {
                requester: actor(4),
                ..quorum(r)
            },
            Authority {
                session: Generation(10),
                ..quorum(r)
            },
        ] {
            assert_eq!(
                g.admit_with(live(), r, 10, |_| Ok(changed)),
                Err(InvalidOverride)
            );
        }
        let tighter = Live {
            policy: Some(STRICT),
            ..live()
        };
        assert_eq!(
            g.admit_with(tighter, r, 10, |_| Ok(quorum(r))),
            Err(InvalidOverride)
        );
        assert!(g.spent.is_empty());
    }

    #[test]
    fn windows_are_bounded_exclusive_and_do_not_reset_the_floor() {
        let mut g = guard();
        for (start, end) in [
            (-1, 1),
            (1, 1),
            (2, 1),
            (0, MAX_OVERRIDE_SECS + 1),
            (0, i64::MAX),
            (i64::MAX, i64::MIN),
        ] {
            let invalid = exception(WEAK, start, end);
            assert_eq!(
                invalid.override_digest(actor(1), Generation(9), BASE),
                Err(InvalidOverride)
            );
        }
        let r = exception(WEAK, 10, 20);
        assert_eq!(
            g.admit_with(live(), r, 9, |_| Ok(quorum(r))),
            Err(InvalidOverride)
        );
        let result = g.admit_with(live(), r, 10, |_| Ok(quorum(r))).unwrap();
        assert_eq!(result.override_until, Some(20));
        assert_eq!(g.held_floor, BASE);
        assert_eq!(run(&mut g, live(), WEAK, 11), Err(Downgrade));
        assert_eq!(g.admit_with(live(), r, 19, |_| Ok(quorum(r))), Err(Replay));
        assert_eq!(
            g.admit_with(live(), r, 20, |_| Ok(quorum(r))),
            Err(InvalidOverride)
        );
        assert!(g.spent.is_empty());
        assert_eq!(
            g.admit_with(live(), r, 19, |_| Ok(quorum(r))),
            Err(ClockRegression)
        );
        let mixed = exception("v=DMARC1;p=reject;pct=0", 20, 20 + MAX_OVERRIDE_SECS);
        assert!(g
            .admit_with(live(), mixed, 20, |_| Ok(quorum(mixed)))
            .is_ok());
        assert_eq!(g.held_floor, Policy { pct: 50, ..STRICT });
    }

    #[test]
    fn replay_is_per_digest_and_only_expired_slots_are_reclaimed() {
        let mut g = guard();
        let run = |g: &mut Guard, end, now| {
            let r = exception(WEAK, 0, end);
            g.admit_with(live(), r, now, |_| Ok(quorum(r)))
        };
        let limit = i64::try_from(MAX_REPLAYS).unwrap();
        for end in 1..=limit {
            assert!(run(&mut g, end, 0).is_ok());
        }
        assert_eq!(run(&mut g, limit + 1, 0), Err(Capacity));
        assert_eq!(run(&mut g, 1, 0), Err(Replay));
        assert!(run(&mut g, limit + 1, 1).is_ok());
        assert_eq!(run(&mut g, 2, 1), Err(Replay));
        assert_eq!(g.spent.len(), MAX_REPLAYS);
        assert!(run(&mut g, limit + 2, limit + 1).is_ok());
        assert_eq!(g.spent.len(), 1);
    }

    #[test]
    fn security_class_matches_catalog_and_rejects_mixed_or_widened_grants() {
        let (_, source) = include_str!("../../admin-identity/src/roles.rs")
            .split_once("const PERM_CLASSES:")
            .unwrap();
        let (table, _) = source.split_once("];").unwrap();
        let security: BTreeSet<_> = table
            .lines()
            .filter_map(|line| line.split_once(", &["))
            .filter(|(_, classes)| classes.contains("\"security\""))
            .map(|(key, _)| key.split('"').nth(1).unwrap().to_owned())
            .collect();
        assert_eq!(
            security,
            SECURITY_PERMISSIONS.iter().map(|s| s.to_string()).collect()
        );
        let classes = BTreeSet::from(["security".to_owned()]);
        let mixed = BTreeSet::from(["security".to_owned(), "audit".to_owned()]);
        let mail = BTreeSet::from(["mail.security".to_owned()]);
        let check = |scope, roles, unconfined, classes, permissions: &BTreeSet<String>, global| {
            Grants {
                admin_scope: scope,
                roles,
                unconfined,
                classes,
                permissions,
            }
            .check(1, "mail.security", global)
        };
        let good = Some(&classes);
        assert_eq!(check(Some(1), 1, true, good, &mail, false), Ok(()));
        assert_eq!(check(None, 2, true, good, &security, true), Ok(()));
        assert_eq!(check(Some(2), 1, true, good, &mail, true), Err(Forbidden));
        assert_eq!(check(None, 1, true, good, &mail, false), Err(Forbidden));
        assert_eq!(check(Some(1), 2, true, good, &mail, false), Err(Forbidden));
        assert_eq!(check(Some(1), 0, true, good, &mail, true), Err(Forbidden));
        assert_eq!(check(Some(1), 1, false, good, &mail, true), Err(Forbidden));
        assert_eq!(check(Some(1), 1, true, None, &mail, true), Err(Forbidden));
        assert_eq!(
            check(Some(1), 1, true, Some(&mixed), &mail, true),
            Err(Forbidden)
        );
        for other in [
            "users.impersonate",
            "audit.read",
            "mail.security.extra",
            "domains.write",
        ] {
            let mut invalid = mail.clone();
            invalid.insert(other.into());
            assert_eq!(
                check(Some(1), 1, true, good, &invalid, true),
                Err(Forbidden)
            );
        }
    }
}
