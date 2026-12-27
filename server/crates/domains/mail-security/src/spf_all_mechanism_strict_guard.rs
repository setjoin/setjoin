//! SPF publication preflight for one tenant/domain generation (RFC 7208
//! §§4.6.1 and 5.1). The local profile requires one final all, even when
//! redirect is present. Uses the literal-only SPF parser, without DNS or
//! sender evaluation. Success only describes the submitted record.
//!
//! Serialize fresh authority snapshots and checks on one guard. Preserve
//! terminal evidence, policy, clock and unexpired replay keys across retries.
#![forbid(unsafe_code)]

use crate::dkim_key_length_floor_guard::Scope;
pub use crate::spf_ptr_deprecated_ban_guard::{Binding, State, Verdict, MAX_RECORD_BYTES};
use crate::spf_ptr_lookup_ban_guard as syntax;
use setjoin_authz::principals::{AdminPrincipal, UserPrincipal};
use setjoin_contracts::ids::Generation;
use sha2::{digest::CtOutput, Digest, Sha256};
use std::{collections::BTreeSet, net::IpAddr};

/// Charge modifiers as well as mechanisms, including all.
pub const MAX_TERMS: usize = syntax::MAX_MECHANISMS;
const MAX_REPLAYS: usize = 1024;
type Key = CtOutput<Sha256>;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Denial {
    InvalidBinding,
    LegalHold,
    Immutable,
    Locked,
    Compromised,
    Revoked,
    Disabled,
    Forbidden,
    Quarantined,
    InvalidPolicy,
    InvalidClock,
    ClockRegression,
    Expired,
    InvalidDigest,
    Replay,
    Capacity,
    RecordTooLong,
    InvalidRecord,
    TooManyTerms,
    DuplicateTerm,
    MissingAll,
    DuplicateAll,
    TermAfterAll,
    WeakAll,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Policy {
    pub max_record_bytes: usize,
    pub max_terms: usize,
    /// Overrides both weak qualifier grants, including implicit Pass.
    pub require_strict_all: bool,
    pub allow_fail: bool,
    pub allow_soft_fail: bool,
    pub allow_neutral: bool,
    pub allow_pass: bool,
}

impl Default for Policy {
    fn default() -> Self {
        Self {
            max_record_bytes: MAX_RECORD_BYTES,
            max_terms: MAX_TERMS,
            require_strict_all: true,
            allow_fail: true,
            allow_soft_fail: true,
            allow_neutral: false,
            allow_pass: false,
        }
    }
}

impl Policy {
    fn allows(self, all: Verdict) -> bool {
        match all {
            Verdict::Fail => self.allow_fail,
            Verdict::SoftFail => self.allow_soft_fail,
            Verdict::Neutral => !self.require_strict_all && self.allow_neutral,
            Verdict::Pass => !self.require_strict_all && self.allow_pass,
        }
    }

    fn validate(self) -> Result<Self, Denial> {
        if !(1..=MAX_RECORD_BYTES).contains(&self.max_record_bytes)
            || !(1..=MAX_TERMS).contains(&self.max_terms)
            || ![
                Verdict::Fail,
                Verdict::SoftFail,
                Verdict::Neutral,
                Verdict::Pass,
            ]
            .into_iter()
            .any(|v| self.allows(v))
        {
            return Err(Denial::InvalidPolicy);
        }
        Ok(self)
    }

    fn intersect(self, live: Self) -> Result<Self, Denial> {
        live.validate()?;
        Self {
            max_record_bytes: self.max_record_bytes.min(live.max_record_bytes),
            max_terms: self.max_terms.min(live.max_terms),
            require_strict_all: self.require_strict_all || live.require_strict_all,
            allow_fail: self.allow_fail && live.allow_fail,
            allow_soft_fail: self.allow_soft_fail && live.allow_soft_fail,
            allow_neutral: self.allow_neutral && live.allow_neutral,
            allow_pass: self.allow_pass && live.allow_pass,
        }
        .validate()
    }
}

#[derive(Clone, Copy)]
pub struct Live {
    pub binding: Binding,
    pub state: State,
    pub policy: Policy,
}

/// Trusted producer selects exactly one TXT RR for the binding, supplies
/// SHA-256 over the original concatenated bytes and fixes the exclusive
/// Unix expiry for that record. A consumed digest cannot extend its expiry.
#[derive(Clone, Copy)]
pub struct Request<'a> {
    pub binding: Binding,
    pub txt: &'a [u8],
    pub record_sha256: [u8; 32],
    pub expires_at: i64,
}

#[must_use]
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Summary {
    pub terms: usize,
    pub all: Verdict,
}

// Security column (including shared grants) of admin-identity's private
// roles::PERM_CLASSES. The catalog parity test guards against drift.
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

fn require_security(
    tenant: i64,
    admin_scope: Option<i64>,
    roles: usize,
    unconfined: bool,
    classes: Option<&BTreeSet<String>>,
    permissions: &BTreeSet<String>,
    global_any: bool,
) -> Result<(), Denial> {
    // OU reach and domain scope are aggregated across assignments.
    if admin_scope != Some(tenant)
        || roles != 1
        || !unconfined
        || global_any
        || classes.is_none_or(|c| c.len() != 1 || !c.contains("security"))
        || permissions.len() > SECURITY_PERMISSIONS.len()
        || !permissions.contains("mail.security")
        || permissions.contains("users.impersonate")
        || permissions
            .iter()
            .any(|p| !SECURITY_PERMISSIONS.contains(&p.as_str()))
    {
        return Err(Denial::Forbidden);
    }
    Ok(())
}

fn authorize(tenant: i64, user: &UserPrincipal, admin: &AdminPrincipal) -> Result<(), Denial> {
    // Checks sealed tenant membership and a nonzero direct session. Its
    // generation belongs to the actor, independently of domain rotation.
    Scope::require_direct_user(user, tenant).map_err(|_| Denial::Forbidden)?;
    if user.user() != admin.actor() || user.generation() != admin.generation() {
        return Err(Denial::Forbidden);
    }
    require_security(
        tenant,
        admin.enforced_domain_scope(),
        admin.role_group_ids().len(),
        admin.is_unconfined(),
        admin.sod_enforced().then(|| admin.active_sod_classes()),
        admin.permissions(),
        admin.global_any(&crate::MAIL_SECURITY),
    )
}

pub struct SpfAllMechanismStrictGuard {
    binding: Binding,
    terminal: State,
    held_floor: Policy,
    last_now: i64,
    replays: Vec<(Key, i64)>,
}

impl SpfAllMechanismStrictGuard {
    pub fn new(binding: Binding, policy: Policy) -> Result<Self, Denial> {
        if binding.tenant_id <= 0 || binding.domain_id <= 0 || binding.generation == Generation(0) {
            return Err(Denial::InvalidBinding);
        }
        Ok(Self {
            binding,
            terminal: State::Active,
            held_floor: policy.validate()?,
            last_now: 0,
            replays: Vec::new(),
        })
    }

    /// Deliver trusted terminal evidence even without a record or a clock.
    /// State is ordered by severity. Quarantine applies only to a live check.
    pub fn observe(&mut self, binding: Binding, state: State) -> Result<(), Denial> {
        if binding != self.binding {
            return Err(Denial::InvalidBinding);
        }
        let strongest = self.terminal.max(state);
        let denial = match strongest {
            State::Active | State::Quarantined => return Ok(()),
            State::Disabled => Denial::Disabled,
            State::Revoked => Denial::Revoked,
            State::Compromised => Denial::Compromised,
            State::Locked => Denial::Locked,
            State::Immutable => Denial::Immutable,
            State::LegalHold => Denial::LegalHold,
        };
        self.terminal = strongest;
        Err(denial)
    }

    /// Requires current sealed principals and trusted UTC Unix seconds.
    pub fn check(
        &mut self,
        live: Live,
        user: &UserPrincipal,
        admin: &AdminPrincipal,
        request: Request<'_>,
        now: i64,
    ) -> Result<Summary, Denial> {
        self.check_with(live, request, now, |tenant| authorize(tenant, user, admin))
    }

    fn check_with(
        &mut self,
        live: Live,
        request: Request<'_>,
        now: i64,
        authorize: impl FnOnce(i64) -> Result<(), Denial>,
    ) -> Result<Summary, Denial> {
        if request.binding != self.binding {
            return Err(Denial::InvalidBinding);
        }
        self.observe(live.binding, live.state)?;
        authorize(self.binding.tenant_id)?;
        if live.state == State::Quarantined {
            return Err(Denial::Quarantined);
        }
        let floor = self.held_floor.intersect(live.policy)?;
        if now < 0 || jiff::Timestamp::from_second(now).is_err() {
            return Err(Denial::InvalidClock);
        }
        if now < self.last_now {
            return Err(Denial::ClockRegression);
        }

        // Commit valid authority evidence even when the record will fail.
        self.held_floor = floor;
        self.last_now = now;
        self.replays.retain(|(_, expiry)| *expiry > now);
        if request.txt.len() > floor.max_record_bytes {
            return Err(Denial::RecordTooLong);
        }
        let key = Key::new(request.record_sha256.into());
        if key == Key::new(Default::default()) || key != Key::new(Sha256::digest(request.txt)) {
            return Err(Denial::InvalidDigest);
        }
        if request.expires_at <= now || jiff::Timestamp::from_second(request.expires_at).is_err() {
            return Err(Denial::Expired);
        }
        if self.replays.iter().any(|(prior, _)| prior == &key) {
            return Err(Denial::Replay);
        }
        if self.replays.len() >= MAX_REPLAYS {
            return Err(Denial::Capacity);
        }
        self.replays.try_reserve(1).map_err(|_| Denial::Capacity)?;
        self.replays.push((key, request.expires_at));
        inspect(self.binding, request.txt, floor, now)
    }
}

// Reuse the full literal parser for version, printable ASCII, qualifier,
// CIDR and url::Host::parse checks. Its ordered floor alone cannot express
// a disjoint qualifier set or prohibit modifiers after all.
fn inspect(binding: Binding, txt: &[u8], floor: Policy, now: i64) -> Result<Summary, Denial> {
    let terms = check_terms(txt, floor.max_terms)?;
    let policy = syntax::Policy {
        all_floor: syntax::AllFloor::Any,
        max_record_bytes: floor.max_record_bytes,
        max_mechanisms: floor.max_terms,
    };
    let mut parser =
        syntax::SpfPtrLookupBanGuard::new(binding, policy).map_err(|_| Denial::InvalidPolicy)?;
    let parsed = parser
        .check(
            syntax::Live {
                binding,
                state: syntax::State::Active,
                policy,
            },
            syntax::TxtAnswer {
                binding,
                records: &[txt],
            },
            now,
        )
        .map_err(|reason| match reason {
            syntax::Denial::Capacity => Denial::Capacity,
            _ => Denial::InvalidRecord,
        })?;
    let all = parsed.all.ok_or(Denial::MissingAll)?;
    if !floor.allows(all) {
        return Err(Denial::WeakAll);
    }
    Ok(Summary { terms, all })
}

// Work only on the byte-capped record. Borrow terms until the syntax check,
// treating explicit and implicit Pass as identical for duplicate detection.
fn check_terms(txt: &[u8], limit: usize) -> Result<usize, Denial> {
    let text = std::str::from_utf8(txt).map_err(|_| Denial::InvalidRecord)?;
    let mut seen = [""; MAX_TERMS];
    let mut count = 0usize;
    let mut found_all = false;
    for token in text.split(' ').skip(1).filter(|s| !s.is_empty()) {
        if count >= limit {
            return Err(Denial::TooManyTerms);
        }
        let body = token.strip_prefix(['+', '-', '~', '?']).unwrap_or(token);
        let is_all = body.eq_ignore_ascii_case("all");
        if found_all {
            return Err(if is_all {
                Denial::DuplicateAll
            } else {
                Denial::TermAfterAll
            });
        }
        found_all = is_all;
        let term = token.strip_prefix('+').unwrap_or(token);
        if seen
            .iter()
            .take(count)
            .any(|prior| prior.eq_ignore_ascii_case(term))
        {
            return Err(Denial::DuplicateTerm);
        }
        *seen.get_mut(count).ok_or(Denial::TooManyTerms)? = term;
        count = count.checked_add(1).ok_or(Denial::TooManyTerms)?;

        // Reject IPv4-mapped operands before the shared parser accepts
        // them as IPv6 and applies IPv6 prefix rules.
        if let Some((name, value)) = body.split_once(':') {
            if name.eq_ignore_ascii_case("ip6") {
                let raw = value.split_once('/').map_or(value, |(ip, _)| ip);
                let ip = raw.parse::<IpAddr>().map_err(|_| Denial::InvalidRecord)?;
                if !ip.to_canonical().is_ipv6() {
                    return Err(Denial::InvalidRecord);
                }
            }
        }
    }
    Ok(count)
}

#[cfg(test)]
mod tests {
    use super::*;
    use Denial::*;
    use SpfAllMechanismStrictGuard as Guard;

    const BINDING: Binding = Binding {
        tenant_id: 7,
        domain_id: 11,
        generation: Generation(42),
    };
    const GOOD: &[u8] = b"v=spf1 -all";

    fn live(policy: Policy) -> Live {
        Live {
            binding: BINDING,
            state: State::Active,
            policy,
        }
    }

    fn request(txt: &[u8]) -> Request<'_> {
        Request {
            binding: BINDING,
            txt,
            record_sha256: Sha256::digest(txt).into(),
            expires_at: 100,
        }
    }

    fn allow(tenant: i64) -> Result<(), Denial> {
        assert_eq!(tenant, BINDING.tenant_id);
        Ok(())
    }

    fn check(txt: &[u8], policy: Policy) -> Result<Summary, Denial> {
        Guard::new(BINDING, policy)?.check_with(live(policy), request(txt), 0, allow)
    }

    #[test]
    fn one_final_all_and_only_redacted_results() -> Result<(), Denial> {
        let policy = Policy::default();
        let txt = b"V=SpF1  ip4:192.0.2.0/24 IP6:2001:db8::/32 +Mx:mx.example. \
                    include:_spf.example exp=private.example x-note=all ~ALL   ";
        let summary = check(txt, policy)?;
        assert_eq!(
            summary,
            Summary {
                terms: 7,
                all: Verdict::SoftFail
            }
        );
        assert_eq!(check(GOOD, policy)?.all, Verdict::Fail);
        for (text, reason) in [
            ("v=spf1", MissingAll),
            ("v=spf1 include:all.example x=-all", MissingAll),
            ("v=spf1 redirect=private.example", MissingAll),
            ("v=spf1 +all -ALL", DuplicateAll),
            ("v=spf1 -all -all", DuplicateAll),
            ("v=spf1 ~all All", DuplicateAll),
            ("v=spf1 -all mx", TermAfterAll),
            ("v=spf1 -all x=ignored", TermAfterAll),
            ("v=spf1 ~ALL exp=private.example", TermAfterAll),
            ("v=spf1 -all redirect=private.example", TermAfterAll),
            ("v=spf1 mx +MX -all", DuplicateTerm),
            (
                "v=spf1 include:x.example a INCLUDE:X.example -all",
                DuplicateTerm,
            ),
            ("v=spf10 -all", InvalidRecord),
            (" v=spf1 -all", InvalidRecord),
            ("v=spf1 v=spf1 -all", InvalidRecord),
            ("v=spf1 --all", InvalidRecord),
            ("v=spf1 -all/0", InvalidRecord),
            ("v=spf1 -all:private.example", InvalidRecord),
            ("v=spf1 ip4:-0.0 -all", InvalidRecord),
            ("v=spf1 ip6:::ffff:192.0.2.1 -all", InvalidRecord),
            ("v=spf1 mx:127.1 -all", InvalidRecord),
            ("v=spf1 a:bad..example -all", InvalidRecord),
        ] {
            let failure = check(text.as_bytes(), policy);
            assert_eq!(failure, Err(reason));
            let diagnostics = format!("{summary:?} {failure:?}");
            for private in ["private", "example", "_spf", "192.0.2", "2001:db8", "spf1"] {
                assert!(!diagnostics.contains(private));
            }
        }
        Ok(())
    }

    #[test]
    fn caps_include_modifiers_and_original_spaces() -> Result<(), Denial> {
        let policy = Policy::default();
        let mut txt = String::from("v=spf1");
        for n in 1..MAX_TERMS {
            txt.push_str(&format!(" x{n}=value"));
        }
        assert_eq!(
            check(format!("{txt} mx -all").as_bytes(), policy),
            Err(TooManyTerms)
        );
        txt.push_str(" -all");
        let mut bytes = txt.into_bytes();
        bytes.resize(MAX_RECORD_BYTES, b' ');
        assert_eq!(check(&bytes, policy)?.terms, MAX_TERMS);
        bytes.push(b' ');
        assert_eq!(check(&bytes, policy), Err(RecordTooLong));
        Ok(())
    }

    #[test]
    fn controls_and_invisibles_are_rejected_even_in_extensions() {
        for c in (0u8..=31)
            .chain(127..=159)
            .map(char::from)
            .chain([
                '\u{a0}', '\u{34f}', '\u{115f}', '\u{1160}', '\u{200b}', '\u{202e}', '\u{2066}',
                '\u{3000}', '\u{3164}', '\u{ffa0}',
            ])
            .chain('\u{fe00}'..='\u{fe0f}')
            .chain('\u{e0100}'..='\u{e01ef}')
        {
            let text = format!("v=spf1 x=a{c}b -all");
            assert_eq!(
                check(text.as_bytes(), Policy::default()),
                Err(InvalidRecord)
            );
        }
        assert_eq!(
            check(b"v=spf1 \xff -all", Policy::default()),
            Err(InvalidRecord)
        );
    }

    fn loose() -> Policy {
        Policy {
            require_strict_all: false,
            allow_neutral: true,
            allow_pass: true,
            ..Policy::default()
        }
    }

    #[test]
    fn strict_overrides_every_weak_grant_including_implicit_pass() -> Result<(), Denial> {
        let strict = Policy {
            require_strict_all: true,
            ..loose()
        };
        for (text, verdict) in [
            ("v=spf1 +All", Verdict::Pass),
            ("v=spf1 ALL", Verdict::Pass),
            ("v=spf1 ?aLl", Verdict::Neutral),
        ] {
            assert_eq!(check(text.as_bytes(), Policy::default()), Err(WeakAll));
            assert_eq!(check(text.as_bytes(), strict), Err(WeakAll));
            assert_eq!(check(text.as_bytes(), loose())?.all, verdict);
        }
        Ok(())
    }

    #[test]
    fn stale_snapshots_cannot_undo_any_tightening_even_after_denial() -> Result<(), Denial> {
        let mut guard = Guard::new(BINDING, loose())?;
        let strict = Policy {
            max_record_bytes: 14,
            max_terms: 2,
            require_strict_all: true,
            allow_soft_fail: false,
            ..loose()
        };
        assert_eq!(
            guard.check_with(live(strict), request(b"v=spf1 ~all"), 5, allow),
            Err(WeakAll)
        );
        for (text, reason) in [
            ("v=spf1 ?all", WeakAll),
            ("v=spf1 +all", WeakAll),
            ("v=spf1 a ~all", WeakAll),
            ("v=spf1 a b -all", RecordTooLong),
            ("v=spf1 a mx -all", RecordTooLong),
        ] {
            assert_eq!(
                guard.check_with(live(loose()), request(text.as_bytes()), 5, allow),
                Err(reason)
            );
        }
        assert_eq!(guard.held_floor, strict);
        let tighter = Policy {
            max_terms: 1,
            allow_pass: false,
            allow_neutral: false,
            ..strict
        };
        assert_eq!(
            guard.check_with(live(tighter), request(b"v=spf1 a -all"), 5, allow),
            Err(TooManyTerms)
        );
        assert_eq!(
            guard.check_with(live(loose()), request(b"v=spf1 mx -all"), 5, allow),
            Err(TooManyTerms)
        );
        assert_eq!(guard.held_floor, tighter);
        assert_eq!(
            guard
                .check_with(live(loose()), request(GOOD), 5, allow)?
                .all,
            Verdict::Fail
        );
        Ok(())
    }

    #[test]
    fn disjoint_or_invalid_updates_and_bad_clocks_are_atomic() -> Result<(), Denial> {
        let mut guard = Guard::new(BINDING, loose())?;
        let hard = Policy {
            allow_soft_fail: false,
            require_strict_all: true,
            ..loose()
        };
        let soft = Policy {
            allow_fail: false,
            max_terms: 1,
            ..Policy::default()
        };
        let weak = Policy {
            allow_fail: false,
            allow_soft_fail: false,
            ..loose()
        };
        soft.validate()?;
        weak.validate()?;
        assert!(guard
            .check_with(live(hard), request(GOOD), 7, allow)
            .is_ok());
        for policy in [
            soft,
            weak,
            Policy {
                require_strict_all: true,
                ..weak
            },
            Policy {
                max_terms: 0,
                ..hard
            },
            Policy {
                max_terms: MAX_TERMS + 1,
                ..hard
            },
            Policy {
                max_record_bytes: 0,
                ..hard
            },
            Policy {
                max_record_bytes: usize::MAX,
                ..hard
            },
        ] {
            assert_eq!(
                guard.check_with(live(policy), request(GOOD), 101, allow),
                Err(InvalidPolicy)
            );
        }
        let tight = live(Policy {
            max_terms: 1,
            ..hard
        });
        for (now, reason) in [
            (-1, InvalidClock),
            (i64::MAX, InvalidClock),
            (6, ClockRegression),
        ] {
            assert_eq!(
                guard.check_with(tight, request(GOOD), now, allow),
                Err(reason)
            );
        }
        assert_eq!(
            (guard.held_floor, guard.last_now, guard.replays.len()),
            (hard, 7, 1)
        );
        assert_eq!(
            guard.check_with(live(loose()), request(GOOD), 7, allow),
            Err(Replay)
        );
        assert!(guard
            .check_with(live(loose()), request(b"v=spf1 mx -all"), 7, allow)
            .is_ok());
        Ok(())
    }

    #[test]
    fn both_bindings_precede_every_latch() -> Result<(), Denial> {
        let policy = Policy::default();
        for invalid in [
            Binding {
                tenant_id: 0,
                ..BINDING
            },
            Binding {
                domain_id: -1,
                ..BINDING
            },
            Binding {
                generation: Generation(0),
                ..BINDING
            },
        ] {
            assert!(matches!(Guard::new(invalid, policy), Err(InvalidBinding)));
        }
        for foreign in [
            Binding {
                tenant_id: 8,
                ..BINDING
            },
            Binding {
                domain_id: 12,
                ..BINDING
            },
            Binding {
                generation: Generation(43),
                ..BINDING
            },
        ] {
            let mut guard = Guard::new(BINDING, policy)?;
            let other = Request {
                binding: foreign,
                ..request(GOOD)
            };
            for state in [State::Quarantined, State::LegalHold] {
                let stop = Live {
                    state,
                    ..live(policy)
                };
                assert_eq!(guard.check_with(stop, other, 0, allow), Err(InvalidBinding));
                let misrouted = Live {
                    binding: foreign,
                    ..stop
                };
                assert_eq!(
                    guard.check_with(misrouted, request(GOOD), 0, allow),
                    Err(InvalidBinding)
                );
            }
            guard.observe(BINDING, State::Active)?;
            assert_eq!(guard.observe(BINDING, State::Compromised), Err(Compromised));
            assert_eq!(
                guard.observe(foreign, State::LegalHold),
                Err(InvalidBinding)
            );
            assert_eq!(
                guard.check_with(live(policy), other, 0, allow),
                Err(InvalidBinding)
            );
            assert_eq!(guard.observe(BINDING, State::Revoked), Err(Compromised));
        }
        Ok(())
    }

    #[test]
    fn clockless_stops_escalate_before_authorization() -> Result<(), Denial> {
        let mut guard = Guard::new(BINDING, loose())?;
        for (state, reason) in [
            (State::Disabled, Disabled),
            (State::Revoked, Revoked),
            (State::Compromised, Compromised),
            (State::Locked, Locked),
            (State::Immutable, Immutable),
            (State::LegalHold, LegalHold),
        ] {
            let stop = Live {
                state,
                ..live(Policy {
                    max_terms: 0,
                    ..loose()
                })
            };
            assert_eq!(
                guard.check_with(stop, request(GOOD), -1, |_| Err(Forbidden)),
                Err(reason)
            );
            assert_eq!(guard.observe(BINDING, State::Active), Err(reason));
            assert_eq!(guard.observe(BINDING, State::Disabled), Err(reason));
        }
        Ok(())
    }

    #[test]
    fn unauthorized_checks_cannot_probe_quarantine_or_modify_floors() -> Result<(), Denial> {
        let mut guard = Guard::new(BINDING, loose())?;
        let quarantine = Live {
            state: State::Quarantined,
            ..live(Policy::default())
        };
        let invalid = live(Policy {
            max_terms: 0,
            ..loose()
        });
        let too_long = [b' '; MAX_RECORD_BYTES + 1];
        for snapshot in [quarantine, invalid, live(Policy::default())] {
            for now in [-1, 50] {
                assert_eq!(
                    guard.check_with(snapshot, request(&too_long), now, |_| Err(Forbidden)),
                    Err(Forbidden)
                );
            }
        }
        assert_eq!(
            guard.check_with(quarantine, request(GOOD), 1, allow),
            Err(Quarantined)
        );
        assert_eq!(
            (guard.held_floor, guard.last_now, guard.replays.len()),
            (loose(), 0, 0)
        );
        assert!(guard
            .check_with(live(loose()), request(GOOD), 0, allow)
            .is_ok());
        Ok(())
    }

    #[test]
    fn replay_binds_exact_bytes_and_reclaims_only_expired_records() -> Result<(), Denial> {
        let snapshot = live(Policy::default());
        let mut guard = Guard::new(BINDING, snapshot.policy)?;
        let first = Request {
            expires_at: 2,
            ..request(GOOD)
        };
        for invalid in [
            Request {
                record_sha256: [0; 32],
                ..first
            },
            Request {
                txt: b"v=spf1 -all ",
                ..first
            },
        ] {
            assert_eq!(
                guard.check_with(snapshot, invalid, 0, allow),
                Err(InvalidDigest)
            );
        }
        for expires_at in [0, i64::MAX] {
            let expired = Request {
                expires_at,
                ..first
            };
            assert_eq!(guard.check_with(snapshot, expired, 0, allow), Err(Expired));
        }
        assert!(guard.check_with(snapshot, first, 0, allow).is_ok());
        assert_eq!(
            guard.check_with(snapshot, request(GOOD), 1, allow),
            Err(Replay)
        );
        let bad = request(b"v=spf1 +all");
        assert_eq!(guard.check_with(snapshot, bad, 1, allow), Err(WeakAll));
        assert!(guard.check_with(snapshot, request(GOOD), 2, allow).is_ok());
        assert_eq!(guard.check_with(snapshot, bad, 2, allow), Err(Replay));
        assert_eq!(guard.replays.len(), 2);
        Ok(())
    }

    #[test]
    fn capacity_never_evicts_live_records() -> Result<(), Denial> {
        let snapshot = live(Policy::default());
        let mut guard = Guard::new(BINDING, snapshot.policy)?;
        for n in 0..MAX_REPLAYS {
            let txt = format!("v=spf1 x={n} -all");
            assert!(guard
                .check_with(snapshot, request(txt.as_bytes()), 0, allow)
                .is_ok());
        }
        assert_eq!(
            guard.check_with(snapshot, request(GOOD), 99, allow),
            Err(Capacity)
        );
        let fresh = Request {
            expires_at: 101,
            ..request(GOOD)
        };
        assert!(guard.check_with(snapshot, fresh, 100, allow).is_ok());
        assert_eq!(guard.replays.len(), 1);
        Ok(())
    }

    #[test]
    fn one_tenant_security_role_without_scope_splicing() {
        let security = BTreeSet::from(["security".to_owned()]);
        let mixed = BTreeSet::from(["security".to_owned(), "audit".to_owned()]);
        let perms = BTreeSet::from(["mail.security".to_owned()]);
        let classes = Some(&security);
        let check = |scope, roles, unconfined, sod, permissions: &BTreeSet<String>, global| {
            require_security(7, scope, roles, unconfined, sod, permissions, global)
        };
        assert_eq!(check(Some(7), 1, true, classes, &perms, false), Ok(()));
        for (scope, roles, unconfined, sod, global) in [
            (None, 1, true, classes, false),
            (Some(8), 1, true, classes, false),
            (Some(7), 0, true, classes, false),
            (Some(7), 2, true, classes, false),
            (Some(7), 1, false, classes, false),
            (Some(7), 1, true, None, false),
            (Some(7), 1, true, Some(&mixed), false),
            (Some(7), 1, true, classes, true),
        ] {
            assert_eq!(
                check(scope, roles, unconfined, sod, &perms, global),
                Err(Forbidden)
            );
        }
        assert_eq!(
            check(Some(7), 1, true, classes, &BTreeSet::new(), false),
            Err(Forbidden)
        );
        for extra in [
            "users.impersonate",
            "domains.read",
            "audit.read",
            "mail.security.extra",
        ] {
            let mut invalid = perms.clone();
            invalid.insert(extra.into());
            assert_eq!(
                check(Some(7), 1, true, classes, &invalid, false),
                Err(Forbidden)
            );
        }
        let all = SECURITY_PERMISSIONS.iter().map(|&p| p.to_owned()).collect();
        assert_eq!(check(Some(7), 1, true, classes, &all, false), Ok(()));
    }

    #[test]
    fn security_subset_matches_permission_catalog() -> Result<(), &'static str> {
        let (_, source) = include_str!("../../admin-identity/src/roles.rs")
            .split_once("const PERM_CLASSES:")
            .ok_or("missing permission catalog")?;
        let (table, _) = source.split_once("];").ok_or("missing catalog end")?;
        let security: BTreeSet<_> = table
            .lines()
            .filter_map(|line| line.split_once(", &["))
            .filter(|(_, classes)| classes.contains("\"security\""))
            .filter_map(|(key, _)| key.split('"').nth(1))
            .collect();
        assert_eq!(security, SECURITY_PERMISSIONS.iter().copied().collect());
        Ok(())
    }
}
