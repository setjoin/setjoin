//! Admission for a rule-selected journal copy. Serialize with publication and
//! keep one guard per journal generation across actors. A denial leaves the
//! delivery pending. Never use it to acknowledge, discard or bypass archival.
//! Restore durable fences, policy and replay history before resuming on restart.
#![forbid(unsafe_code)]

pub use crate::compliance_journal_ndr_pin_guard::State;
pub use crate::compliance_journal_wrap_pin_guard::Binding;
use crate::hold_scope_resolver::expiry_after_days;
pub use crate::journal_rule::Scope;
pub use crate::journal_wrap_policy::Mailbox;
use setjoin_authz::principals::{AdminPrincipal, UserPrincipal};
use setjoin_contracts::ids::{ActorId, Generation};
use sha2::{digest::CtOutput, Digest as _, Sha256};
use std::collections::BTreeSet;

const MAX_BYTES: usize = crate::journal_wrap_size_guard::Policy::MAX.max_wrapped_bytes;
const MAX_DAYS: i64 = crate::journal_recipient_cap_guard::Policy::MAX.retention_days;
const MAX_UNIX_SECONDS: i64 = 253_402_300_799;
const MAX_COPIES: usize = 4096;
const WRITE: &str = "compliance.write";

// Exact security column of admin-identity's private roles::PERM_CLASSES.
// The catalog test includes permissions shared with other classes.
const PERM_CLASSES: &[&str] = &[
    "users.read",
    "users.suspend",
    "users.password_reset",
    "roles.manage",
    "security.write",
    "mail.security",
    "identity.write",
    "mam.write",
    WRITE,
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

/// Global allows both directions. Changing the approved sink requires rebinding.
#[derive(Clone, Copy, Eq, PartialEq)]
pub struct Policy {
    pub allowed_scopes: Scope,
    pub ndr_sink_id: i64,
    pub max_envelope_bytes: usize,
    pub min_retention_days: i64,
    pub require_encryption: bool,
}

impl Policy {
    fn validate(self) -> Result<Self, Denial> {
        if self.ndr_sink_id <= 0
            || !(1..=MAX_BYTES).contains(&self.max_envelope_bytes)
            || !(1..=MAX_DAYS).contains(&self.min_retention_days)
        {
            return Err(Denial::InvalidPolicy);
        }
        Ok(self)
    }

    fn intersect(self, live: Self) -> Result<Self, Denial> {
        let live = live.validate()?;
        if live.ndr_sink_id != self.ndr_sink_id {
            return Err(Denial::InvalidPolicy);
        }
        let allowed_scopes = match (self.allowed_scopes, live.allowed_scopes) {
            (Scope::Global, scope) | (scope, Scope::Global) => scope,
            (held, incoming) if held == incoming => held,
            _ => return Err(Denial::InvalidPolicy),
        };
        Ok(Self {
            allowed_scopes,
            ndr_sink_id: self.ndr_sink_id,
            max_envelope_bytes: self.max_envelope_bytes.min(live.max_envelope_bytes),
            min_retention_days: self.min_retention_days.max(live.min_retention_days),
            require_encryption: self.require_encryption || live.require_encryption,
        })
    }
}

/// Authoritative evidence for this exact copy. Resolve aliases and coverage
/// across all rules. Keep the original envelope pin and exclusive queue expiry
/// fixed across retries. Obtain copy protections from storage independently.
#[derive(Clone, Copy)]
pub struct Evidence<'a> {
    pub scope: Scope,
    pub source: Mailbox<'a>,
    pub ndr_sink: Mailbox<'a>,
    pub sink_dedicated: bool,
    pub sink_journaled: bool,
    pub envelope_sha256: [u8; 32],
    pub expires_at: i64,
    pub immutable_copy: bool,
    pub encrypted: bool,
    pub retain_until: i64,
}

/// Supply known journal fences even on partial reads. The journal's immutable
/// configuration fence is distinct from the required immutability of the copy.
/// For concurrent states report compromised, revoked, disabled, quarantined
/// or active in that order.
#[derive(Clone, Copy)]
pub struct Snapshot<'a> {
    pub binding: Binding,
    pub legal_hold: Option<bool>,
    pub immutable: Option<bool>,
    pub locked: Option<bool>,
    pub state: Option<State>,
    pub policy: Option<Policy>,
    pub evidence: Option<Evidence<'a>>,
}

#[derive(Clone, Copy, Eq, PartialEq)]
pub enum Action {
    Archive,
    SilentDrop,
    DisableArchival,
}

#[derive(Clone, Copy)]
pub struct Request<'a> {
    pub binding: Binding,
    pub action: Action,
    /// Exact bytes of the archived envelope before storage encryption.
    pub envelope: &'a [u8],
    pub ndr_sink: Mailbox<'a>,
}

/// Only fixed reasons are suitable for internal diagnostics.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Denial {
    BindingMismatch,
    LegalHold,
    Immutable,
    Locked,
    Compromised,
    Revoked,
    Disabled,
    Forbidden,
    Quarantined,
    IncompleteEvidence,
    InvalidPolicy,
    InvalidClock,
    SilentDrop,
    ArchivalRequired,
    ScopeDenied,
    InvalidSink,
    ImmutableCopyRequired,
    EncryptionRequired,
    RetentionFloor,
    EnvelopeSize,
    PinMismatch,
    Replay,
    Capacity,
}

struct Writer<'a> {
    user: (ActorId, Generation),
    admin: (ActorId, Generation),
    domain: Option<i64>,
    direct: bool,
    admin_scope: Option<i64>,
    roles: usize,
    unconfined: bool,
    classes: Option<&'a BTreeSet<String>>,
    permissions: &'a BTreeSet<String>,
}

impl Writer<'_> {
    fn require_direct_user(
        &self,
        binding: Binding,
        global_any: impl FnOnce(&[&str]) -> bool,
    ) -> Result<(), Denial> {
        let tenant = binding.tenant_id;
        // With multiple roles an unconfined assignment could mask an OU
        // restriction on the role that actually grants compliance.write.
        if !self.direct
            || self.domain != Some(tenant)
            || self.user != self.admin
            || self.user.1 == Generation(0)
            || self.admin_scope != Some(tenant)
            || self.roles != 1
            || !self.unconfined
            || self
                .classes
                .is_none_or(|c| c.len() != 1 || !c.contains("security"))
            || self.permissions.len() > PERM_CLASSES.len()
            || !self.permissions.contains(WRITE)
            || self.permissions.contains("users.impersonate")
            || self
                .permissions
                .iter()
                .any(|p| !PERM_CLASSES.contains(&p.as_str()))
            || global_any(PERM_CLASSES)
        {
            return Err(Denial::Forbidden);
        }
        Ok(())
    }
}

fn authorize(binding: Binding, user: &UserPrincipal, admin: &AdminPrincipal) -> Result<(), Denial> {
    Writer {
        user: (user.user(), user.generation()),
        admin: (admin.actor(), admin.generation()),
        domain: user.domain_id(),
        direct: !user.is_guest()
            && user.impersonator().is_none()
            && user.agent_grant_id().is_none(),
        admin_scope: admin.enforced_domain_scope(),
        roles: admin.role_group_ids().len(),
        unconfined: admin.is_unconfined(),
        classes: admin.sod_enforced().then(|| admin.active_sod_classes()),
        permissions: admin.permissions(),
    }
    .require_direct_user(binding, |keys| admin.global_any(keys))
}

struct SeenCopy {
    pin: CtOutput<Sha256>,
    expires_at: i64,
}

pub struct ComplianceJournalDropBanGuard {
    binding: Binding,
    terminal: Option<Denial>,
    held_floor: Policy,
    last_now: i64,
    seen: Vec<SeenCopy>,
}

impl ComplianceJournalDropBanGuard {
    pub fn new(binding: Binding, approved: Policy) -> Result<Self, Denial> {
        if binding.tenant_id <= 0 || binding.journal_id <= 0 || binding.generation == Generation(0)
        {
            return Err(Denial::BindingMismatch);
        }
        Ok(Self {
            binding,
            terminal: None,
            held_floor: approved.validate()?,
            last_now: 0,
            seen: Vec::new(),
        })
    }

    /// Clockless. Only stronger evidence can replace a terminal denial.
    /// A successful observation alone never authorizes publication.
    pub fn observe(&mut self, live: Snapshot<'_>) -> Result<(), Denial> {
        if live.binding != self.binding {
            return Err(Denial::BindingMismatch);
        }
        for (present, reason) in [
            (live.legal_hold == Some(true), Denial::LegalHold),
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

    /// Recheck fresh sealed principals and trusted UTC Unix seconds each time.
    pub fn check(
        &mut self,
        user: &UserPrincipal,
        admin: &AdminPrincipal,
        live: Snapshot<'_>,
        request: Request<'_>,
        now: i64,
    ) -> Result<(), Denial> {
        self.check_with(live, request, now, |binding| {
            authorize(binding, user, admin)
        })
    }

    fn check_with(
        &mut self,
        live: Snapshot<'_>,
        request: Request<'_>,
        now: i64,
        authorize: impl FnOnce(Binding) -> Result<(), Denial>,
    ) -> Result<(), Denial> {
        if request.binding != self.binding || live.binding != self.binding {
            return Err(Denial::BindingMismatch);
        }
        self.observe(live)?;
        authorize(self.binding)?;
        if live.state == Some(State::Quarantined) {
            return Err(Denial::Quarantined);
        }
        if live.state != Some(State::Active)
            || live.legal_hold.is_none()
            || live.immutable.is_none()
            || live.locked.is_none()
        {
            return Err(Denial::IncompleteEvidence);
        }
        let policy = self
            .held_floor
            .intersect(live.policy.ok_or(Denial::InvalidPolicy)?)?;
        if now < 0 || now < self.last_now {
            return Err(Denial::InvalidClock);
        }
        let minimum =
            expiry_after_days(now, policy.min_retention_days).map_err(|_| Denial::InvalidClock)?;

        // A valid tightening survives even a rejected copy.
        self.held_floor = policy;
        self.last_now = now;
        self.seen.retain(|entry| entry.expires_at > now);
        match request.action {
            Action::SilentDrop => return Err(Denial::SilentDrop),
            Action::DisableArchival => return Err(Denial::ArchivalRequired),
            Action::Archive => {}
        }
        let evidence = live.evidence.ok_or(Denial::IncompleteEvidence)?;
        if policy.allowed_scopes != Scope::Global && policy.allowed_scopes != evidence.scope {
            return Err(Denial::ScopeDenied);
        }
        if !evidence.immutable_copy {
            return Err(Denial::ImmutableCopyRequired);
        }
        if policy.require_encryption && !evidence.encrypted {
            return Err(Denial::EncryptionRequired);
        }
        if !(minimum..=MAX_UNIX_SECONDS).contains(&evidence.retain_until) {
            return Err(Denial::RetentionFloor);
        }
        if evidence.expires_at <= now || evidence.expires_at > evidence.retain_until {
            return Err(Denial::IncompleteEvidence);
        }
        check_sink(
            self.binding.tenant_id,
            policy.ndr_sink_id,
            evidence,
            request.ndr_sink,
        )?;
        if !(1..=policy.max_envelope_bytes).contains(&request.envelope.len()) {
            return Err(Denial::EnvelopeSize);
        }
        let pin = CtOutput::<Sha256>::new(evidence.envelope_sha256.into());
        if pin == CtOutput::new([0; 32].into())
            || pin != CtOutput::new(Sha256::digest(request.envelope))
        {
            return Err(Denial::PinMismatch);
        }

        self.admit_once(pin, evidence.expires_at)
    }

    fn admit_once(&mut self, pin: CtOutput<Sha256>, expires_at: i64) -> Result<(), Denial> {
        // Compare the full bounded set without exposing the matching slot.
        let mut replay = false;
        for entry in &self.seen {
            replay |= entry.pin == pin;
        }
        if replay {
            return Err(Denial::Replay);
        }
        if self.seen.len() >= MAX_COPIES {
            return Err(Denial::Capacity);
        }
        self.seen.try_reserve(1).map_err(|_| Denial::Capacity)?;
        self.seen.push(SeenCopy { pin, expires_at });
        Ok(())
    }
}

fn check_sink(
    tenant: i64,
    approved_id: i64,
    evidence: Evidence<'_>,
    target: Mailbox<'_>,
) -> Result<(), Denial> {
    let source = evidence.source;
    let sink = evidence.ndr_sink;
    if !evidence.sink_dedicated
        || evidence.sink_journaled
        || source.tenant_id != tenant
        || sink.tenant_id != tenant
        || target.tenant_id != tenant
        || source.mailbox_id <= 0
        || source.mailbox_id == approved_id
        || sink.mailbox_id != approved_id
        || target.mailbox_id != approved_id
        || target.address.len() > 254
    {
        return Err(Denial::InvalidSink);
    }
    check_address(source.address)?;
    check_address(sink.address)?;
    if !target.address.eq_ignore_ascii_case(sink.address)
        || source.address.eq_ignore_ascii_case(sink.address)
    {
        return Err(Denial::InvalidSink);
    }
    Ok(())
}

// Same bare ASCII dot-atoms and DNS-only domains as journal_wrap_policy.
// Exclude numeric IPv4 spellings before authz runs the URL special-host parser.
fn check_address(address: &str) -> Result<(), Denial> {
    if address.len() > 254 || !address.is_ascii() {
        return Err(Denial::InvalidSink);
    }
    let (local, domain) = address.split_once('@').ok_or(Denial::InvalidSink)?;
    let (_, last) = domain.rsplit_once('.').ok_or(Denial::InvalidSink)?;
    if local.len() > 64
        || !local.split('.').all(|atom| {
            !atom.is_empty()
                && atom
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || b"!#$%&'*+-/=?^_`{|}~".contains(&b))
        })
        || !domain.split('.').all(|label| {
            (1..=63).contains(&label.len())
                && !label.starts_with('-')
                && !label.ends_with('-')
                && label
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || b == b'-')
        })
        || last.bytes().all(|b| b.is_ascii_digit())
        || last
            .strip_prefix("0x")
            .or_else(|| last.strip_prefix("0X"))
            .is_some_and(|s| s.bytes().all(|b| b.is_ascii_hexdigit()))
    {
        return Err(Denial::InvalidSink);
    }
    let mut url = String::new();
    url.try_reserve(254 + "https://".len())
        .map_err(|_| Denial::Capacity)?;
    url.push_str("https://");
    url.push_str(domain);
    if !setjoin_authz::ssrf::valid_url(&url) {
        return Err(Denial::InvalidSink);
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use ComplianceJournalDropBanGuard as Guard;
    use Denial::*;

    const BINDING: Binding = Binding {
        tenant_id: 7,
        journal_id: 11,
        generation: Generation(5),
    };
    const SOURCE: Mailbox<'static> = Mailbox {
        tenant_id: 7,
        mailbox_id: 31,
        address: "source@example.test",
    };
    const SINK: Mailbox<'static> = Mailbox {
        tenant_id: 7,
        mailbox_id: 32,
        address: "ndr@example.test",
    };
    const POLICY: Policy = Policy {
        allowed_scopes: Scope::Global,
        ndr_sink_id: SINK.mailbox_id,
        max_envelope_bytes: 1024,
        min_retention_days: 30,
        require_encryption: false,
    };
    const STRICT: Policy = Policy {
        allowed_scopes: Scope::Internal,
        max_envelope_bytes: 8,
        min_retention_days: 60,
        require_encryption: true,
        ..POLICY
    };
    const REQUEST: Request<'static> = Request {
        binding: BINDING,
        action: Action::Archive,
        envelope: b"envelope",
        ndr_sink: SINK,
    };

    fn evidence() -> Evidence<'static> {
        Evidence {
            scope: Scope::Internal,
            source: SOURCE,
            ndr_sink: SINK,
            sink_dedicated: true,
            sink_journaled: false,
            envelope_sha256: Sha256::digest(REQUEST.envelope).into(),
            expires_at: 100,
            immutable_copy: true,
            encrypted: true,
            retain_until: 90 * 86_400,
        }
    }

    fn live() -> Snapshot<'static> {
        Snapshot {
            binding: BINDING,
            legal_hold: Some(false),
            immutable: Some(false),
            locked: Some(false),
            state: Some(State::Active),
            policy: Some(POLICY),
            evidence: Some(evidence()),
        }
    }

    fn guard() -> Guard {
        Guard::new(BINDING, POLICY).unwrap()
    }

    fn check(
        g: &mut Guard,
        live: Snapshot<'_>,
        request: Request<'_>,
        now: i64,
    ) -> Result<(), Denial> {
        g.check_with(live, request, now, |_| Ok(()))
    }

    #[test]
    fn foreign_bindings_neither_read_nor_write_fences() {
        let held = Snapshot {
            legal_hold: Some(true),
            ..live()
        };
        for binding in [
            Binding {
                generation: Generation(0),
                ..BINDING
            },
            Binding {
                tenant_id: 0,
                ..BINDING
            },
            Binding {
                journal_id: -1,
                ..BINDING
            },
        ] {
            assert!(matches!(Guard::new(binding, POLICY), Err(BindingMismatch)));
        }
        for binding in [
            Binding {
                tenant_id: 8,
                ..BINDING
            },
            Binding {
                journal_id: 12,
                ..BINDING
            },
            Binding {
                generation: Generation(6),
                ..BINDING
            },
        ] {
            let mut g = guard();
            let foreign = Request { binding, ..REQUEST };
            let other = Snapshot { binding, ..held };
            let quarantine = Snapshot {
                state: Some(State::Quarantined),
                ..live()
            };
            assert_eq!(g.observe(other), Err(BindingMismatch));
            assert_eq!(check(&mut g, held, foreign, 1), Err(BindingMismatch));
            assert_eq!(check(&mut g, other, REQUEST, 1), Err(BindingMismatch));
            assert_eq!(check(&mut g, quarantine, foreign, 1), Err(BindingMismatch));
            assert_eq!(check(&mut g, live(), REQUEST, 0), Ok(()));
            assert_eq!(g.observe(held), Err(LegalHold));
            assert_eq!(g.observe(other), Err(BindingMismatch));
            assert_eq!(check(&mut g, live(), foreign, 1), Err(BindingMismatch));
        }
    }

    #[test]
    fn clockless_terminal_evidence_only_escalates_even_with_partial_reads() {
        let mut g = guard();
        let revoked = Snapshot {
            state: Some(State::Revoked),
            legal_hold: None,
            immutable: None,
            locked: None,
            policy: None,
            evidence: None,
            ..live()
        };
        for (snapshot, reason) in [
            (
                Snapshot {
                    state: Some(State::Disabled),
                    ..revoked
                },
                Disabled,
            ),
            (revoked, Revoked),
            (
                Snapshot {
                    state: Some(State::Compromised),
                    ..revoked
                },
                Compromised,
            ),
            (
                Snapshot {
                    locked: Some(true),
                    ..revoked
                },
                Locked,
            ),
            (
                Snapshot {
                    immutable: Some(true),
                    locked: Some(true),
                    ..revoked
                },
                Immutable,
            ),
            (
                Snapshot {
                    legal_hold: Some(true),
                    immutable: Some(true),
                    ..revoked
                },
                LegalHold,
            ),
        ] {
            assert_eq!(
                g.check_with(snapshot, REQUEST, i64::MAX, |_| panic!()),
                Err(reason)
            );
            assert_eq!(g.observe(live()), Err(reason));
            assert_eq!(check(&mut g, live(), REQUEST, 1), Err(reason));
        }
        assert_eq!(g.observe(revoked), Err(LegalHold));
        for action in [Action::SilentDrop, Action::DisableArchival] {
            assert_eq!(
                check(&mut g, live(), Request { action, ..REQUEST }, 1),
                Err(LegalHold)
            );
        }
    }

    #[test]
    fn authorization_precedes_quarantine_policy_time_and_evidence() {
        let mut g = guard();
        let quarantine = Snapshot {
            state: Some(State::Quarantined),
            ..live()
        };
        for snapshot in [
            quarantine,
            Snapshot {
                policy: None,
                ..live()
            },
            Snapshot {
                evidence: None,
                ..live()
            },
            Snapshot {
                policy: Some(STRICT),
                ..live()
            },
        ] {
            for now in [-1, 50, i64::MAX] {
                assert_eq!(
                    g.check_with(snapshot, REQUEST, now, |_| Err(Forbidden)),
                    Err(Forbidden)
                );
            }
        }
        assert_eq!(g.observe(quarantine), Ok(()));
        assert_eq!(check(&mut g, quarantine, REQUEST, -1), Err(Quarantined));
        for snapshot in [
            Snapshot {
                legal_hold: None,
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
            Snapshot {
                state: None,
                ..live()
            },
            Snapshot {
                evidence: None,
                ..live()
            },
        ] {
            assert_eq!(check(&mut g, snapshot, REQUEST, 0), Err(IncompleteEvidence));
        }
        assert!(g.held_floor == POLICY);
        assert_eq!(check(&mut g, live(), REQUEST, 0), Ok(()));
    }

    #[test]
    fn failed_copy_latches_all_tightenings_against_stale_looser_policy() {
        let mut g = guard();
        let strict = Snapshot {
            policy: Some(STRICT),
            ..live()
        };
        let large = Request {
            envelope: b"oversized",
            ..REQUEST
        };
        assert_eq!(check(&mut g, strict, large, 1), Err(EnvelopeSize));
        assert_eq!(check(&mut g, live(), large, 1), Err(EnvelopeSize));
        for (facts, reason) in [
            (
                Evidence {
                    scope: Scope::External,
                    ..evidence()
                },
                ScopeDenied,
            ),
            (
                Evidence {
                    scope: Scope::Global,
                    ..evidence()
                },
                ScopeDenied,
            ),
            (
                Evidence {
                    encrypted: false,
                    ..evidence()
                },
                EncryptionRequired,
            ),
            (
                Evidence {
                    retain_until: 60 * 86_400,
                    ..evidence()
                },
                RetentionFloor,
            ),
        ] {
            let snapshot = Snapshot {
                evidence: Some(facts),
                ..live()
            };
            assert_eq!(check(&mut g, snapshot, REQUEST, 1), Err(reason));
        }
        assert!(g.held_floor == STRICT);
        assert_eq!(check(&mut g, live(), REQUEST, 1), Ok(()));
    }

    #[test]
    fn disjoint_intersection_preserves_floor_clock_and_expirable_replay_entry() {
        let mut g = guard();
        let internal = Policy {
            allowed_scopes: Scope::Internal,
            ..POLICY
        };
        let external = Policy {
            allowed_scopes: Scope::External,
            ..STRICT
        };
        assert!(Guard::new(BINDING, external).is_ok());
        assert_eq!(
            check(
                &mut g,
                Snapshot {
                    policy: Some(internal),
                    ..live()
                },
                REQUEST,
                1
            ),
            Ok(())
        );
        let conflict = Snapshot {
            policy: Some(external),
            ..live()
        };
        assert_eq!(check(&mut g, conflict, REQUEST, 100), Err(InvalidPolicy));
        assert!(g.held_floor == internal);
        assert_eq!((g.last_now, g.seen.len()), (1, 1));
        assert_eq!(check(&mut g, live(), REQUEST, 2), Err(Replay));
    }

    #[test]
    fn approved_policy_pins_sink_and_bounds_even_a_global_live_rule() {
        for bad in [
            Policy {
                min_retention_days: -1,
                ..POLICY
            },
            Policy {
                max_envelope_bytes: 0,
                ..POLICY
            },
            Policy {
                ndr_sink_id: 0,
                ..POLICY
            },
        ] {
            assert!(matches!(Guard::new(BINDING, bad), Err(InvalidPolicy)));
        }
        let approved = Policy {
            allowed_scopes: Scope::External,
            ..STRICT
        };
        let mut g = Guard::new(BINDING, approved).unwrap();
        assert_eq!(check(&mut g, live(), REQUEST, 0), Err(ScopeDenied));
        let external = Snapshot {
            evidence: Some(Evidence {
                scope: Scope::External,
                ..evidence()
            }),
            ..live()
        };
        let rebound = Snapshot {
            policy: Some(Policy {
                ndr_sink_id: 33,
                ..POLICY
            }),
            ..external
        };
        assert_eq!(check(&mut g, rebound, REQUEST, 20), Err(InvalidPolicy));
        assert_eq!(check(&mut g, external, REQUEST, 0), Ok(()));
    }

    #[test]
    fn bad_policy_or_time_never_advances_the_clock_or_floor() {
        let mut g = guard();
        for policy in [
            None,
            Some(Policy {
                max_envelope_bytes: 0,
                ..STRICT
            }),
            Some(Policy {
                max_envelope_bytes: usize::MAX,
                ..STRICT
            }),
            Some(Policy {
                min_retention_days: 0,
                ..STRICT
            }),
            Some(Policy {
                min_retention_days: i64::MAX,
                ..STRICT
            }),
            Some(Policy {
                ndr_sink_id: 0,
                ..STRICT
            }),
            Some(Policy {
                ndr_sink_id: 99,
                ..STRICT
            }),
        ] {
            assert_eq!(
                check(&mut g, Snapshot { policy, ..live() }, REQUEST, 50),
                Err(InvalidPolicy)
            );
        }
        let strict = Snapshot {
            policy: Some(STRICT),
            ..live()
        };
        for now in [-1, MAX_UNIX_SECONDS - 1, i64::MAX] {
            assert_eq!(check(&mut g, strict, REQUEST, now), Err(InvalidClock));
        }
        assert!(g.held_floor == POLICY);
        assert_eq!(check(&mut g, live(), REQUEST, 0), Ok(()));
    }

    #[test]
    fn only_the_exact_immutable_copy_can_be_admitted() {
        let mut g = guard();
        for (action, reason) in [
            (Action::SilentDrop, SilentDrop),
            (Action::DisableArchival, ArchivalRequired),
        ] {
            assert_eq!(
                check(&mut g, live(), Request { action, ..REQUEST }, 1),
                Err(reason)
            );
        }
        for (facts, reason) in [
            (
                Evidence {
                    immutable_copy: false,
                    ..evidence()
                },
                ImmutableCopyRequired,
            ),
            (
                Evidence {
                    envelope_sha256: [0; 32],
                    ..evidence()
                },
                PinMismatch,
            ),
            (
                Evidence {
                    expires_at: 1,
                    ..evidence()
                },
                IncompleteEvidence,
            ),
            (
                Evidence {
                    expires_at: i64::MAX,
                    ..evidence()
                },
                IncompleteEvidence,
            ),
            (
                Evidence {
                    retain_until: i64::MAX,
                    ..evidence()
                },
                RetentionFloor,
            ),
        ] {
            let snapshot = Snapshot {
                evidence: Some(facts),
                ..live()
            };
            assert_eq!(check(&mut g, snapshot, REQUEST, 1), Err(reason));
        }
        let tampered = Request {
            envelope: b"envelopE",
            ..REQUEST
        };
        assert_eq!(check(&mut g, live(), tampered, 1), Err(PinMismatch));
        let empty = Request {
            envelope: b"",
            ..REQUEST
        };
        assert_eq!(check(&mut g, live(), empty, 1), Err(EnvelopeSize));
        assert_eq!(check(&mut g, live(), REQUEST, 1), Ok(()));
    }

    #[test]
    fn sink_must_be_dedicated_excluded_and_distinct_by_id_and_address() {
        let mut g = guard();
        let same_id = Mailbox {
            mailbox_id: SINK.mailbox_id,
            ..SOURCE
        };
        let same_address = Mailbox {
            address: "NDR@EXAMPLE.TEST",
            ..SOURCE
        };
        let foreign = Mailbox {
            tenant_id: 8,
            ..SINK
        };
        for facts in [
            Evidence {
                source: same_id,
                ..evidence()
            },
            Evidence {
                source: same_address,
                ..evidence()
            },
            Evidence {
                source: Mailbox {
                    tenant_id: 8,
                    ..SOURCE
                },
                ..evidence()
            },
            Evidence {
                source: Mailbox {
                    mailbox_id: 0,
                    ..SOURCE
                },
                ..evidence()
            },
            Evidence {
                ndr_sink: foreign,
                ..evidence()
            },
            Evidence {
                sink_dedicated: false,
                ..evidence()
            },
            Evidence {
                sink_journaled: true,
                ..evidence()
            },
        ] {
            let snapshot = Snapshot {
                evidence: Some(facts),
                ..live()
            };
            assert_eq!(check(&mut g, snapshot, REQUEST, 0), Err(InvalidSink));
        }
        for ndr_sink in [
            SOURCE,
            foreign,
            same_id,
            same_address,
            Mailbox {
                address: "other@example.test",
                ..SINK
            },
        ] {
            assert_eq!(
                check(
                    &mut g,
                    live(),
                    Request {
                        ndr_sink,
                        ..REQUEST
                    },
                    0
                ),
                Err(InvalidSink)
            );
        }
        let ndr_sink = Mailbox {
            address: "NDR@EXAMPLE.TEST",
            ..SINK
        };
        assert_eq!(
            check(
                &mut g,
                live(),
                Request {
                    ndr_sink,
                    ..REQUEST
                },
                0
            ),
            Ok(())
        );
    }

    #[test]
    fn reject_ambiguous_mailboxes_without_echoing_input() {
        let reject = |address: &str| {
            assert_eq!(format!("{:?}", check_address(address)), "Err(InvalidSink)");
        };
        for c in [
            '\u{c}', ' ', '\u{a0}', '\u{34f}', '\u{115f}', '\u{1160}', '\u{2007}', '\u{3000}',
            '\u{3164}', '\u{ffa0}',
        ]
        .into_iter()
        .chain('\u{fe00}'..='\u{fe0f}')
        .chain('\u{e0100}'..='\u{e01ef}')
        {
            reject(&format!("a{c}b@example.test"));
            reject(&format!("ab@ex{c}ample.test"));
        }
        for address in [
            "a..b@example.test",
            "a@-bad.test",
            "a@host",
            "a@xn--a.test",
            "a@127.1",
            "a@1.0xA",
            "a@[::1]",
            "a@example.test:25",
        ] {
            reject(address);
        }
        reject(&"a".repeat(255));
        reject(&format!("{}@example.test", "a".repeat(65)));
        reject(&format!("a@{}.test", "a".repeat(64)));
    }

    #[test]
    fn replay_is_per_envelope_and_only_expired_slots_are_reclaimed() {
        let mut g = guard();
        assert_eq!(check(&mut g, live(), REQUEST, 0), Ok(()));
        assert_eq!(check(&mut g, live(), REQUEST, 1), Err(Replay));
        let second = Request {
            envelope: b"second",
            ..REQUEST
        };
        let facts = Evidence {
            envelope_sha256: Sha256::digest(second.envelope).into(),
            ..evidence()
        };
        let other = Snapshot {
            evidence: Some(facts),
            ..live()
        };
        for id in 1..MAX_COPIES {
            g.seen.push(SeenCopy {
                pin: CtOutput::new(Sha256::digest(id.to_be_bytes())),
                expires_at: 10,
            });
        }
        assert_eq!(check(&mut g, other, second, 9), Err(Capacity));
        assert_eq!(check(&mut g, other, second, 10), Ok(()));
        assert_eq!(g.seen.len(), 2);
        assert_eq!(check(&mut g, live(), REQUEST, 10), Err(Replay));
        assert_eq!(check(&mut g, other, second, 10), Err(Replay));
        assert_eq!(check(&mut g, live(), REQUEST, 100), Err(IncompleteEvidence));
        assert!(g.seen.is_empty());
        assert_eq!(check(&mut g, other, second, 99), Err(InvalidClock));
    }

    #[test]
    fn exact_security_permissions_track_admin_identity() {
        let (_, source) = include_str!("../../admin-identity/src/roles.rs")
            .split_once("const PERM_CLASSES:")
            .unwrap();
        let (table, _) = source.split_once("];").unwrap();
        let security: BTreeSet<_> = table
            .lines()
            .filter_map(|line| line.split_once(", &["))
            .filter(|(_, classes)| classes.contains("\"security\""))
            .map(|(key, _)| key.split('"').nth(1).unwrap())
            .collect();
        assert_eq!(security.len(), PERM_CLASSES.len());
        assert_eq!(security, PERM_CLASSES.iter().copied().collect());
    }

    #[test]
    fn direct_same_session_scoped_security_writer_only() {
        // The admin session is independent of this journal's generation.
        let session = (ActorId::new(13).unwrap(), Generation(91));
        let writer = Writer {
            user: session,
            admin: session,
            domain: Some(7),
            direct: true,
            admin_scope: Some(7),
            roles: 1,
            unconfined: true,
            classes: Some(&BTreeSet::from(["security".into()])),
            permissions: &BTreeSet::from([WRITE.into()]),
        };
        assert_eq!(writer.require_direct_user(BINDING, |_| false), Ok(()));
        let all = PERM_CLASSES.iter().map(|s| s.to_string()).collect();
        assert_eq!(
            Writer {
                permissions: &all,
                ..writer
            }
            .require_direct_user(BINDING, |_| false),
            Ok(())
        );
        assert_eq!(
            writer.require_direct_user(BINDING, |keys| keys.contains(&WRITE)),
            Err(Forbidden)
        );
        for rejected in [
            Writer {
                direct: false,
                ..writer
            },
            Writer {
                domain: None,
                ..writer
            },
            Writer {
                domain: Some(9),
                ..writer
            },
            Writer {
                admin_scope: Some(9),
                ..writer
            },
            Writer {
                admin_scope: None,
                ..writer
            },
            Writer {
                admin: (ActorId::new(14).unwrap(), session.1),
                ..writer
            },
            Writer {
                admin: (session.0, Generation(92)),
                ..writer
            },
            Writer {
                user: (session.0, Generation(0)),
                admin: (session.0, Generation(0)),
                ..writer
            },
            Writer {
                unconfined: false,
                ..writer
            },
            Writer { roles: 0, ..writer },
            Writer { roles: 2, ..writer },
            Writer {
                classes: None,
                ..writer
            },
            Writer {
                classes: Some(&BTreeSet::new()),
                ..writer
            },
            Writer {
                classes: Some(&BTreeSet::from(["security.extra".into()])),
                ..writer
            },
            Writer {
                classes: Some(&BTreeSet::from(["security".into(), "audit".into()])),
                ..writer
            },
            Writer {
                permissions: &BTreeSet::from(["compliance.read".into()]),
                ..writer
            },
        ] {
            assert_eq!(
                rejected.require_direct_user(BINDING, |_| false),
                Err(Forbidden)
            );
        }
        for extra in [
            "users.impersonate",
            "*",
            "audit.read",
            "compliance.write.extra",
            "system.config",
        ] {
            let permissions = BTreeSet::from([WRITE.into(), extra.into()]);
            assert_eq!(
                Writer {
                    permissions: &permissions,
                    ..writer
                }
                .require_direct_user(BINDING, |_| false),
                Err(Forbidden)
            );
        }
    }
}
