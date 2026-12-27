//! RCPT routing for one tenant listener generation. Serialize checks and
//! lifecycle observations across sockets. Restore the strongest approved
//! policy, terminal fences and any outstanding replay protection on restart.
//!
//! Listener administration never authenticates an SMTP client. Supply fresh
//! AUTH evidence from this socket for each submission. Neither the greeting,
//! reverse path, TLS alone nor a trusted network grants external relay.
//! Local routes still require tenant-scoped resolution of the exact mailbox.
//! Keep requests, policy and internal denials out of replies and logs.
#![forbid(unsafe_code)]

pub use crate::auth_plain_tls_gate_guard::Transport;
use crate::envelope_sender_size_guard::MAX_MAILBOX_BYTES;
pub use crate::rcpt_domain_relay_guard::{AcceptedDomain, MAX_DOMAINS};
pub use crate::rcpt_limit_window_guard::MAX_RECIPIENTS;
pub use crate::smtp_auth_mech_floor_guard::{Binding, Evidence, MAX_WINDOW_SECS};
use setjoin_authz::principals::{AdminPrincipal, MailboxPrincipal, UserPrincipal};
use setjoin_contracts::ids::{ActorId, Generation};
use sha2::{digest::CtOutput, Digest, Sha256};
use std::collections::{BTreeSet, VecDeque};

const MAX_REPLAYS: usize = 4096;
const MAX_UNIX_SECONDS: i64 = 253_402_300_799;
const WRITE: &str = "mail.security";

// Security column of admin-identity's PERM_CLASSES, including shared reads.
const SECURITY_PERMISSIONS: &[&str] = &[
    "users.read",
    "users.suspend",
    "users.password_reset",
    "roles.manage",
    "security.write",
    WRITE,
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

#[derive(Clone, Copy)]
pub struct Policy<'a> {
    pub accepted_domains: &'a [AcceptedDomain<'a>],
    pub allow_external_submission: bool,
    /// Set on submission-only listeners, including for local destinations.
    pub require_auth: bool,
    /// Submission always requires TLS, regardless of this inbound floor.
    pub require_tls: bool,
    pub max_recipients: usize,
    pub replay_window_secs: i64,
}

#[derive(Clone, Copy)]
pub struct Live<'a> {
    pub binding: Binding,
    pub evidence: Evidence,
    pub policy: Policy<'a>,
}

#[derive(Clone, Copy)]
pub struct Request<'a> {
    pub binding: Binding,
    /// Bare RCPT mailbox before rewriting or normalization.
    pub recipient: &'a str,
    /// Number already accepted in this envelope, including duplicates.
    pub accepted: usize,
    pub transport: Transport,
    /// None for inbound mail. Clear on AUTH loss or reauthentication.
    pub submission: Option<Submission>,
    /// Server-issued unique RCPT attempt, stable on retry. Never an address hash.
    pub attempt_digest: [u8; 32],
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Denial {
    InvalidBinding,
    LegalHold,
    Immutable,
    Locked,
    Compromised,
    Revoked,
    Disabled,
    Aborted,
    Forbidden,
    Quarantined,
    InvalidPolicy,
    InvalidClock,
    InvalidRecipient,
    RelayDenied,
    TlsRequired,
    TooManyRecipients,
    InvalidDigest,
    Replay,
    Capacity,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Route {
    Local,
    Outbound,
}

type Session = (ActorId, Generation);

#[derive(Clone, Copy)]
struct User {
    session: Session,
    domain: Option<i64>,
    direct: bool,
}

impl User {
    fn from_principal(user: &UserPrincipal) -> Self {
        Self {
            session: (user.user(), user.generation()),
            domain: user.domain_id(),
            direct: !user.is_guest()
                && user.impersonator().is_none()
                && user.agent_grant_id().is_none(),
        }
    }

    // The session generation belongs to the principal pair, not the listener.
    fn require_direct_user(self, tenant: i64, other: Session) -> bool {
        self.direct
            && self.domain == Some(tenant)
            && self.session.1 != Generation(0)
            && self.session == other
    }
}

/// Evidence from the current AUTH session and the mailbox used at MAIL FROM.
/// Obtain fresh principals on every check. Do not cache across commands.
#[derive(Clone, Copy)]
pub struct Submission {
    binding: Binding,
    user: User,
    mailbox: Session,
    permitted: bool,
}

impl Submission {
    /// Use the listener binding under which the socket authenticated.
    pub fn from_principals(
        binding: Binding,
        user: &UserPrincipal,
        mailbox: &MailboxPrincipal,
    ) -> Self {
        Self {
            binding,
            user: User::from_principal(user),
            mailbox: (mailbox.actor(), mailbox.generation()),
            permitted: mailbox.impersonator().is_none()
                && mailbox.agent_grant_id().is_none()
                && mailbox.require_submit().is_ok(),
        }
    }
}

#[derive(Clone, Copy)]
struct Access<'a> {
    user: User,
    admin: Session,
    admin_scope: Option<i64>,
    roles: usize,
    unconfined: bool,
    global: bool,
    classes: Option<&'a BTreeSet<String>>,
    permissions: &'a BTreeSet<String>,
}

impl<'a> Access<'a> {
    fn from_principals(user: &UserPrincipal, admin: &'a AdminPrincipal) -> Self {
        Self {
            user: User::from_principal(user),
            admin: (admin.actor(), admin.generation()),
            admin_scope: admin.enforced_domain_scope(),
            roles: admin.role_group_ids().len(),
            unconfined: admin.is_unconfined(),
            global: admin.global_any(SECURITY_PERMISSIONS),
            classes: admin.sod_enforced().then(|| admin.active_sod_classes()),
            permissions: admin.permissions(),
        }
    }

    fn authorize(self, tenant: i64) -> Result<(), Denial> {
        if !self.user.require_direct_user(tenant, self.admin)
            || self.admin_scope != Some(tenant)
            || self.roles != 1
            || !self.unconfined
            || self.global
            || self
                .classes
                .is_none_or(|c| c.len() != 1 || !c.contains("security"))
            || self.permissions.len() > SECURITY_PERMISSIONS.len()
            || !self.permissions.contains(WRITE)
            || self.permissions.contains("users.impersonate")
            || self
                .permissions
                .iter()
                .any(|p| !SECURITY_PERMISSIONS.contains(&p.as_str()))
        {
            return Err(Denial::Forbidden);
        }
        Ok(())
    }
}

type Key = CtOutput<Sha256>;

fn nonzero(bytes: [u8; 32]) -> Result<Key, Denial> {
    let key = Key::new(bytes.into());
    if key == Key::new([0; 32].into()) {
        return Err(Denial::InvalidDigest);
    }
    Ok(key)
}

fn domain_key(name: &str, invalid: Denial) -> Result<Key, Denial> {
    // Strict DNS labels before IDNA processing. Reject all literals, URL
    // delimiters, escapes, wildcards, trailing dots and invisible characters.
    if name.len() > 253
        || !name.contains('.')
        || !name.split('.').all(|label| {
            (1..=63).contains(&label.len())
                && !label.starts_with('-')
                && !label.ends_with('-')
                && label
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || b == b'-')
        })
    {
        return Err(invalid);
    }
    // reqwest re-exports Url. HTTPS uses url::Host::parse semantics, and
    // domain() excludes even nonstandard IPv4 spellings. No DNS or I/O.
    const PREFIX: &str = "https://";
    let mut input = String::new();
    input
        .try_reserve_exact(PREFIX.len() + 253)
        .map_err(|_| Denial::Capacity)?;
    input.push_str(PREFIX);
    input.push_str(name);
    let parsed = reqwest::Url::parse(&input).map_err(|_| invalid)?;
    let canonical = parsed
        .domain()
        .filter(|s| s.eq_ignore_ascii_case(name))
        .ok_or(invalid)?;
    nonzero(Sha256::digest(canonical.as_bytes()).into())
}

fn recipient_key(address: &str) -> Result<Key, Denial> {
    if address.len() > MAX_MAILBOX_BYTES {
        return Err(Denial::InvalidRecipient);
    }
    let (local, domain) = address.split_once('@').ok_or(Denial::InvalidRecipient)?;
    // Bare ASCII dot-atoms, excluding percent routes and UUCP bang paths.
    if local.len() > 64
        || !local.split('.').all(|atom| {
            !atom.is_empty()
                && atom
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || b"#$&'*+-/=?^_`{|}~".contains(&b))
        })
    {
        return Err(Denial::InvalidRecipient);
    }
    domain_key(domain, Denial::InvalidRecipient)
}

struct Pin {
    key: Key,
    active: bool,
}

struct Floor {
    domains: Vec<Pin>,
    allow_external_submission: bool,
    require_auth: bool,
    require_tls: bool,
    max_recipients: usize,
    replay_window_secs: i64,
}

impl Floor {
    fn parse(tenant: i64, policy: Policy<'_>) -> Result<Self, Denial> {
        if !(1..=MAX_DOMAINS).contains(&policy.accepted_domains.len())
            || !(1..=MAX_RECIPIENTS).contains(&policy.max_recipients)
            || !(1..=MAX_WINDOW_SECS).contains(&policy.replay_window_secs)
        {
            return Err(Denial::InvalidPolicy);
        }
        let mut domains: Vec<Pin> = Vec::new();
        domains
            .try_reserve_exact(policy.accepted_domains.len())
            .map_err(|_| Denial::Capacity)?;
        for entry in policy.accepted_domains {
            if entry.tenant_id != tenant || !entry.verified {
                return Err(Denial::InvalidPolicy);
            }
            let key = domain_key(entry.name, Denial::InvalidPolicy)?;
            if domains.iter().any(|pin| pin.key == key) {
                return Err(Denial::InvalidPolicy);
            }
            domains.push(Pin { key, active: true });
        }
        Ok(Self {
            domains,
            allow_external_submission: policy.allow_external_submission,
            require_auth: policy.require_auth,
            require_tls: policy.require_tls,
            max_recipients: policy.max_recipients,
            replay_window_secs: policy.replay_window_secs,
        })
    }

    fn find(&self, key: &Key) -> Option<&Pin> {
        self.domains.iter().find(|p| &p.key == key)
    }

    // Intersect in a temporary snapshot. A domain present on only one side
    // must never silently change from a local destination to external relay.
    fn tighten(&self, mut next: Self) -> Result<Self, Denial> {
        for pin in &mut next.domains {
            pin.active = self.find(&pin.key).is_some_and(|p| p.active);
        }
        if !next.domains.iter().any(|p| p.active) {
            return Err(Denial::InvalidPolicy);
        }
        for old in &self.domains {
            if next.find(&old.key).is_none() {
                // Bound historical names even across repeated policy changes.
                if next.domains.len() >= 2 * MAX_DOMAINS {
                    return Err(Denial::Capacity);
                }
                next.domains.try_reserve(1).map_err(|_| Denial::Capacity)?;
                next.domains.push(Pin {
                    key: old.key.clone(),
                    active: false,
                });
            }
        }
        next.allow_external_submission &= self.allow_external_submission;
        next.require_auth |= self.require_auth;
        next.require_tls |= self.require_tls;
        next.max_recipients = next.max_recipients.min(self.max_recipients);
        next.replay_window_secs = next.replay_window_secs.max(self.replay_window_secs);
        Ok(next)
    }

    fn route(&self, tenant: i64, request: Request<'_>) -> Result<Route, Denial> {
        let submitted = match request.submission {
            Some(s) if s.permitted && s.user.require_direct_user(tenant, s.mailbox) => true,
            None if !self.require_auth => false,
            _ => return Err(Denial::RelayDenied),
        };
        if (submitted || self.require_tls)
            && !matches!(request.transport, Transport::Verified(0x0303 | 0x0304))
        {
            return Err(Denial::TlsRequired);
        }
        if request.accepted >= self.max_recipients {
            return Err(Denial::TooManyRecipients);
        }
        match self.find(&recipient_key(request.recipient)?) {
            Some(pin) if pin.active => Ok(Route::Local),
            None if submitted && self.allow_external_submission => Ok(Route::Outbound),
            _ => Err(Denial::RelayDenied),
        }
    }
}

pub struct SmtpRcptDomainRelayGuard {
    binding: Binding,
    terminal: Option<Denial>,
    held_floor: Floor,
    last_now: i64,
    replays: VecDeque<(Key, i64)>,
}

impl SmtpRcptDomainRelayGuard {
    /// Start from the complete approved policy for this generation.
    pub fn new(binding: Binding, initial: Policy<'_>) -> Result<Self, Denial> {
        if binding.tenant_id <= 0 || binding.listener_id == 0 || binding.generation == Generation(0)
        {
            return Err(Denial::InvalidBinding);
        }
        Ok(Self {
            binding,
            terminal: None,
            held_floor: Floor::parse(binding.tenant_id, initial)?,
            last_now: 0,
            replays: VecDeque::new(),
        })
    }

    /// Clockless listener evidence. Only stronger terminal states supersede
    /// a fence. A socket disconnect alone is not a listener abort.
    pub fn observe(&mut self, binding: Binding, evidence: Evidence) -> Result<(), Denial> {
        if binding != self.binding {
            return Err(Denial::InvalidBinding);
        }
        for (present, reason) in [
            (evidence.legal_hold, Denial::LegalHold),
            (evidence.immutable, Denial::Immutable),
            (evidence.locked, Denial::Locked),
            (evidence.compromised, Denial::Compromised),
            (evidence.revoked, Denial::Revoked),
            (evidence.disabled, Denial::Disabled),
            (evidence.aborted, Denial::Aborted),
        ] {
            if present || self.terminal == Some(reason) {
                self.terminal = Some(reason);
                return Err(reason);
            }
        }
        Ok(())
    }

    /// Supply the listener policy administrator's sealed principals from
    /// one current session. Sample nondecreasing Unix seconds under the lock.
    pub fn admit(
        &mut self,
        user: &UserPrincipal,
        admin: &AdminPrincipal,
        live: Live<'_>,
        request: Request<'_>,
        now: i64,
    ) -> Result<Route, Denial> {
        self.evaluate(live, request, now, || Access::from_principals(user, admin))
    }

    fn evaluate<'a>(
        &mut self,
        live: Live<'_>,
        request: Request<'_>,
        now: i64,
        access: impl FnOnce() -> Access<'a>,
    ) -> Result<Route, Denial> {
        if request.binding != self.binding
            || request
                .submission
                .is_some_and(|s| s.binding != self.binding)
        {
            return Err(Denial::InvalidBinding);
        }
        self.observe(live.binding, live.evidence)?;
        let tenant = self.binding.tenant_id;
        access().authorize(tenant)?;
        if live.evidence.quarantined {
            return Err(Denial::Quarantined);
        }

        let next = self
            .held_floor
            .tighten(Floor::parse(tenant, live.policy)?)?;
        if !(0..=MAX_UNIX_SECONDS).contains(&now) || now < self.last_now {
            return Err(Denial::InvalidClock);
        }
        let cutoff = now
            .checked_sub(next.replay_window_secs)
            .ok_or(Denial::InvalidClock)?;
        // Apply valid tightening even on a rejected recipient. Keep charge
        // times so longer windows protect all outstanding attempt keys.
        self.held_floor = next;
        self.last_now = now;
        while self.replays.front().is_some_and(|(_, at)| *at <= cutoff) {
            self.replays.pop_front();
        }
        let route = self.held_floor.route(tenant, request)?;
        let key = nonzero(request.attempt_digest)?;
        if self.replays.iter().any(|(seen, _)| *seen == key) {
            return Err(Denial::Replay);
        }
        if self.replays.len() >= MAX_REPLAYS {
            return Err(Denial::Capacity);
        }
        self.replays.try_reserve(1).map_err(|_| Denial::Capacity)?;
        self.replays.push_back((key, now));
        Ok(route)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use proptest::{prelude::*, test_runner::RngSeed};
    use std::sync::LazyLock;
    use Denial::*;

    const BINDING: Binding = Binding {
        tenant_id: 7,
        listener_id: 9,
        generation: Generation(3),
    };
    const LOCAL: AcceptedDomain<'static> = AcceptedDomain {
        tenant_id: 7,
        name: "Local.TEST",
        verified: true,
    };
    const SECOND: AcceptedDomain<'static> = AcceptedDomain {
        name: "other.test",
        ..LOCAL
    };
    const POLICY: Policy<'static> = Policy {
        accepted_domains: &[LOCAL, SECOND],
        allow_external_submission: true,
        require_auth: false,
        require_tls: false,
        max_recipients: 4,
        replay_window_secs: 10,
    };
    const REQUEST: Request<'static> = Request {
        binding: BINDING,
        recipient: "a.b+tag@LOCAL.test",
        accepted: 0,
        transport: Transport::Cleartext,
        submission: None,
        attempt_digest: [1; 32],
    };

    fn user(id: i64) -> User {
        User {
            session: (ActorId::new(id).unwrap(), Generation(8)),
            domain: Some(7),
            direct: true,
        }
    }

    fn set(items: &[&str]) -> BTreeSet<String> {
        items.iter().map(|s| s.to_string()).collect()
    }

    fn access() -> Access<'static> {
        static SECURITY: LazyLock<BTreeSet<String>> = LazyLock::new(|| set(&["security"]));
        static GRANTS: LazyLock<BTreeSet<String>> = LazyLock::new(|| set(&[WRITE]));
        Access {
            user: user(11),
            admin: user(11).session,
            admin_scope: Some(7),
            roles: 1,
            unconfined: true,
            global: false,
            classes: Some(&SECURITY),
            permissions: &GRANTS,
        }
    }

    fn live() -> Live<'static> {
        Live {
            binding: BINDING,
            policy: POLICY,
            evidence: Evidence::default(),
        }
    }

    fn submitted() -> Request<'static> {
        Request {
            recipient: "a@external.test",
            transport: Transport::Verified(0x0304),
            submission: Some(Submission {
                binding: BINDING,
                user: user(12),
                mailbox: user(12).session,
                permitted: true,
            }),
            ..REQUEST
        }
    }

    fn guard() -> SmtpRcptDomainRelayGuard {
        SmtpRcptDomainRelayGuard::new(BINDING, POLICY).unwrap()
    }

    #[test]
    fn foreign_bindings_neither_set_nor_reveal_fences() {
        for binding in [
            Binding {
                tenant_id: 0,
                ..BINDING
            },
            Binding {
                listener_id: 0,
                ..BINDING
            },
            Binding {
                generation: Generation(0),
                ..BINDING
            },
        ] {
            assert!(matches!(
                SmtpRcptDomainRelayGuard::new(binding, POLICY),
                Err(InvalidBinding)
            ));
        }
        for binding in [
            Binding {
                tenant_id: 8,
                ..BINDING
            },
            Binding {
                listener_id: 10,
                ..BINDING
            },
            Binding {
                generation: Generation(4),
                ..BINDING
            },
        ] {
            let mut g = guard();
            let mut l = live();
            l.evidence.quarantined = true;
            let foreign = Request { binding, ..REQUEST };
            let mut wrong_auth = submitted();
            wrong_auth.submission.as_mut().unwrap().binding = binding;
            assert_eq!(g.evaluate(l, wrong_auth, 0, access), Err(InvalidBinding));
            assert_eq!(g.evaluate(l, foreign, 0, access), Err(InvalidBinding));
            l.evidence.revoked = true;
            assert_eq!(g.evaluate(l, foreign, 0, access), Err(InvalidBinding));
            assert_eq!(
                g.evaluate(Live { binding, ..l }, REQUEST, 0, access),
                Err(InvalidBinding)
            );
            assert_eq!(g.evaluate(live(), REQUEST, 0, access), Ok(Route::Local));
            assert_eq!(g.evaluate(l, REQUEST, -1, || unreachable!()), Err(Revoked));
            assert_eq!(g.evaluate(live(), foreign, 0, access), Err(InvalidBinding));
            assert_eq!(
                g.evaluate(live(), wrong_auth, 0, access),
                Err(InvalidBinding)
            );
            assert_eq!(g.observe(binding, Evidence::default()), Err(InvalidBinding));
            assert_eq!(g.evaluate(live(), REQUEST, 0, access), Err(Revoked));
        }
    }

    #[test]
    fn clockless_priority_only_strengthens() {
        let mut g = guard();
        let empty = Evidence::default();
        for (evidence, reason) in [
            (
                Evidence {
                    aborted: true,
                    ..empty
                },
                Aborted,
            ),
            (
                Evidence {
                    disabled: true,
                    ..empty
                },
                Disabled,
            ),
            (
                Evidence {
                    revoked: true,
                    aborted: true,
                    ..empty
                },
                Revoked,
            ),
            (
                Evidence {
                    compromised: true,
                    ..empty
                },
                Compromised,
            ),
            (
                Evidence {
                    locked: true,
                    ..empty
                },
                Locked,
            ),
            (
                Evidence {
                    immutable: true,
                    ..empty
                },
                Immutable,
            ),
            (
                Evidence {
                    legal_hold: true,
                    ..empty
                },
                LegalHold,
            ),
        ] {
            assert_eq!(g.observe(BINDING, evidence), Err(reason));
            assert_eq!(g.observe(BINDING, empty), Err(reason));
        }
    }

    #[test]
    fn authorization_precedes_quarantine_and_all_untrusted_checks() {
        let mut g = guard();
        let mut bad = live();
        bad.policy.accepted_domains = &[];
        let request = Request {
            recipient: "",
            accepted: usize::MAX,
            ..REQUEST
        };
        for quarantined in [false, true] {
            bad.evidence.quarantined = quarantined;
            assert_eq!(
                g.evaluate(bad, request, -1, || Access {
                    roles: 2,
                    ..access()
                }),
                Err(Forbidden)
            );
        }
        assert_eq!(g.evaluate(bad, request, -1, access), Err(Quarantined));
        assert_eq!(g.evaluate(live(), REQUEST, 0, access), Ok(Route::Local));
    }

    #[test]
    fn one_tenant_security_assignment_and_independent_session_generation() {
        let a = access();
        assert_ne!(a.user.session.1, BINDING.generation);
        assert_eq!(a.authorize(7), Ok(()));
        let zero = (a.admin.0, Generation(0));
        for denied in [
            Access {
                user: User {
                    direct: false,
                    ..a.user
                },
                ..a
            },
            Access {
                user: User {
                    domain: None,
                    ..a.user
                },
                ..a
            },
            Access {
                user: User {
                    domain: Some(8),
                    ..a.user
                },
                ..a
            },
            Access {
                user: User {
                    session: zero,
                    ..a.user
                },
                admin: zero,
                ..a
            },
            Access {
                admin: (a.admin.0, Generation(3)),
                ..a
            },
            Access {
                admin: user(12).session,
                ..a
            },
            Access {
                admin_scope: None,
                ..a
            },
            Access {
                admin_scope: Some(8),
                ..a
            },
            Access { roles: 0, ..a },
            Access { roles: 2, ..a },
            Access {
                unconfined: false,
                ..a
            },
            Access { global: true, ..a },
            Access { classes: None, ..a },
            Access {
                classes: Some(&set(&["system"])),
                ..a
            },
            Access {
                classes: Some(&set(&["security", "audit"])),
                ..a
            },
            Access {
                permissions: &set(&["users.read"]),
                ..a
            },
            Access {
                permissions: &set(&[WRITE, "users.impersonate"]),
                ..a
            },
            Access {
                permissions: &set(&[WRITE, "mail.pipeline"]),
                ..a
            },
        ] {
            assert_eq!(denied.authorize(7), Err(Forbidden));
        }
    }

    #[test]
    fn security_permissions_match_catalog_including_shared_reads() {
        let (_, source) = include_str!("../../../domains/admin-identity/src/roles.rs")
            .split_once("const PERM_CLASSES:")
            .unwrap();
        let (table, _) = source.split_once("];").unwrap();
        let expected: BTreeSet<_> = table
            .lines()
            .filter_map(|line| line.split_once(", &["))
            .filter(|(_, classes)| classes.contains("\"security\""))
            .map(|(key, _)| key.split('"').nth(1).unwrap().to_owned())
            .collect();
        assert_eq!(expected, set(SECURITY_PERMISSIONS));
        assert_eq!(
            Access {
                permissions: &expected,
                ..access()
            }
            .authorize(7),
            Ok(())
        );
    }

    #[test]
    fn inbound_never_relays_even_under_tls() {
        let mut g = guard();
        for transport in [Transport::Cleartext, Transport::Verified(0x0304)] {
            for recipient in [
                "a@external.test",
                "a@sub.local.test",
                "a@local.test.evil",
                "a@notlocal.test",
            ] {
                let request = Request {
                    recipient,
                    transport,
                    ..REQUEST
                };
                assert_eq!(g.evaluate(live(), request, 0, access), Err(RelayDenied));
            }
        }
        assert_eq!(g.evaluate(live(), REQUEST, 0, access), Ok(Route::Local));
    }

    #[test]
    fn only_current_direct_submission_over_verified_tls_can_relay() {
        let mut g = guard();
        let request = submitted();
        let s = request.submission.unwrap();
        for transport in [
            Transport::Cleartext,
            Transport::Unverified,
            Transport::Verified(0x0302),
            Transport::Verified(0xffff),
        ] {
            assert_eq!(
                g.evaluate(
                    live(),
                    Request {
                        transport,
                        ..request
                    },
                    0,
                    access
                ),
                Err(TlsRequired)
            );
        }
        let zero = (s.mailbox.0, Generation(0));
        for denied in [
            Submission {
                permitted: false,
                ..s
            },
            Submission {
                user: User {
                    direct: false,
                    ..s.user
                },
                ..s
            },
            Submission {
                user: User {
                    domain: Some(8),
                    ..s.user
                },
                ..s
            },
            Submission {
                user: User {
                    session: zero,
                    ..s.user
                },
                mailbox: zero,
                ..s
            },
            Submission {
                mailbox: user(11).session,
                ..s
            },
            Submission {
                mailbox: (s.mailbox.0, Generation(9)),
                ..s
            },
        ] {
            let bad = Request {
                submission: Some(denied),
                ..request
            };
            assert_eq!(g.evaluate(live(), bad, 0, access), Err(RelayDenied));
        }
        assert_eq!(g.evaluate(live(), request, 0, access), Ok(Route::Outbound));
        let local = Request {
            recipient: REQUEST.recipient,
            transport: Transport::Verified(0x0303),
            attempt_digest: [2; 32],
            ..request
        };
        assert_eq!(g.evaluate(live(), local, 0, access), Ok(Route::Local));
    }

    #[test]
    fn stale_snapshots_cannot_reverse_any_tightening_even_after_denial() {
        let mut g = guard();
        assert_eq!(g.evaluate(live(), REQUEST, 0, access), Ok(Route::Local));
        let mut tight = live();
        tight.policy = Policy {
            accepted_domains: &[AcceptedDomain {
                name: "local.test",
                ..LOCAL
            }],
            allow_external_submission: false,
            require_auth: false,
            require_tls: true,
            max_recipients: 1,
            replay_window_secs: 20,
        };
        assert_eq!(g.evaluate(tight, REQUEST, 1, access), Err(TlsRequired));
        assert_eq!(g.evaluate(live(), REQUEST, 2, access), Err(TlsRequired));
        let tls = Request {
            transport: Transport::Verified(0x0303),
            ..REQUEST
        };
        let removed = Request {
            recipient: "a@other.test",
            ..tls
        };
        assert_eq!(g.evaluate(live(), removed, 2, access), Err(RelayDenied));
        tight.policy.require_auth = true;
        assert_eq!(g.evaluate(tight, tls, 2, access), Err(RelayDenied));
        assert_eq!(g.evaluate(live(), tls, 2, access), Err(RelayDenied));
        assert_eq!(g.evaluate(live(), submitted(), 2, access), Err(RelayDenied));
        let local = Request {
            recipient: REQUEST.recipient,
            ..submitted()
        };
        for accepted in [1, usize::MAX] {
            assert_eq!(
                g.evaluate(live(), Request { accepted, ..local }, 2, access),
                Err(TooManyRecipients)
            );
        }
        assert_eq!(g.evaluate(live(), local, 10, access), Err(Replay));
        assert_eq!(g.evaluate(live(), local, 20, access), Ok(Route::Local));
    }

    #[test]
    fn changed_local_names_cannot_fall_through_to_outbound() {
        let mut g = guard();
        let mut changed = live();
        changed.policy.accepted_domains = &[
            LOCAL,
            AcceptedDomain {
                name: "added.test",
                ..LOCAL
            },
        ];
        for recipient in ["a@other.test", "a@added.test"] {
            let request = Request {
                recipient,
                ..submitted()
            };
            assert_eq!(g.evaluate(changed, request, 2, access), Err(RelayDenied));
            assert_eq!(g.evaluate(live(), request, 2, access), Err(RelayDenied));
        }
        assert_eq!(
            g.evaluate(live(), submitted(), 2, access),
            Ok(Route::Outbound)
        );
    }

    #[test]
    fn disjoint_against_held_intersection_is_atomic() {
        let mut g = guard();
        let mut l = live();
        l.policy.accepted_domains = &[SECOND];
        assert_eq!(g.evaluate(l, REQUEST, 1, access), Err(RelayDenied));
        assert_eq!(
            g.evaluate(live(), submitted(), 2, access),
            Ok(Route::Outbound)
        );
        l.policy.accepted_domains = &[LOCAL];
        l.policy.require_auth = true;
        l.policy.allow_external_submission = false;
        l.policy.max_recipients = 1;
        assert_eq!(g.evaluate(l, REQUEST, 100, access), Err(InvalidPolicy));
        assert_eq!(g.evaluate(live(), submitted(), 3, access), Err(Replay));
        let valid = Request {
            recipient: "a@other.test",
            accepted: 2,
            attempt_digest: [2; 32],
            ..REQUEST
        };
        assert_eq!(g.evaluate(live(), valid, 3, access), Ok(Route::Local));
    }

    #[test]
    fn invalid_policies_and_bad_clocks_never_commit() {
        let mut g = guard();
        assert_eq!(g.evaluate(live(), REQUEST, 1, access), Ok(Route::Local));
        for accepted_domains in [
            &[][..],
            &[
                LOCAL,
                AcceptedDomain {
                    name: "LOCAL.test",
                    ..LOCAL
                },
            ],
            &[
                LOCAL,
                AcceptedDomain {
                    tenant_id: 8,
                    ..SECOND
                },
            ],
            &[
                LOCAL,
                AcceptedDomain {
                    verified: false,
                    ..SECOND
                },
            ],
            &[
                LOCAL,
                AcceptedDomain {
                    name: "*.test",
                    ..SECOND
                },
            ],
            &[LOCAL; MAX_DOMAINS + 1],
        ] {
            let policy = Policy {
                accepted_domains,
                require_auth: true,
                ..POLICY
            };
            assert_eq!(
                g.evaluate(Live { policy, ..live() }, REQUEST, 50, access),
                Err(InvalidPolicy)
            );
        }
        for policy in [
            Policy {
                max_recipients: 0,
                ..POLICY
            },
            Policy {
                max_recipients: MAX_RECIPIENTS + 1,
                ..POLICY
            },
            Policy {
                replay_window_secs: 0,
                ..POLICY
            },
            Policy {
                replay_window_secs: i64::MAX,
                ..POLICY
            },
        ] {
            assert_eq!(
                g.evaluate(Live { policy, ..live() }, REQUEST, 50, access),
                Err(InvalidPolicy)
            );
        }
        let mut tight = live();
        tight.policy.require_auth = true;
        tight.policy.accepted_domains = &[SECOND];
        for now in [-1, 0, i64::MAX] {
            assert_eq!(g.evaluate(tight, REQUEST, now, access), Err(InvalidClock));
        }
        assert_eq!(g.evaluate(live(), REQUEST, 1, access), Err(Replay));
        assert_eq!(g.evaluate(live(), REQUEST, 11, access), Ok(Route::Local));
    }

    #[test]
    fn replays_are_per_attempt_and_reclaimed_at_the_boundary() {
        let mut g = guard();
        let zero = Request {
            attempt_digest: [0; 32],
            ..REQUEST
        };
        let other = Request {
            attempt_digest: [2; 32],
            ..REQUEST
        };
        assert_eq!(g.evaluate(live(), zero, 0, access), Err(InvalidDigest));
        assert_eq!(g.evaluate(live(), REQUEST, 0, access), Ok(Route::Local));
        assert_eq!(g.evaluate(live(), submitted(), 1, access), Err(Replay));
        assert_eq!(g.evaluate(live(), other, 3, access), Ok(Route::Local));
        assert_eq!(g.evaluate(live(), REQUEST, 10, access), Ok(Route::Local));
        assert_eq!(g.evaluate(live(), other, 10, access), Err(Replay));
        assert_eq!(g.evaluate(live(), other, 13, access), Ok(Route::Local));
        assert_eq!(g.replays.len(), 2);
    }

    #[test]
    fn capacity_never_evicts_an_unexpired_key() {
        let mut g = guard();
        for n in 1..=MAX_REPLAYS {
            let digest = Sha256::digest(n.to_be_bytes()).into();
            g.replays.push_back((nonzero(digest).unwrap(), 1));
        }
        assert_eq!(g.evaluate(live(), REQUEST, 10, access), Err(Capacity));
        assert_eq!(g.evaluate(live(), REQUEST, 11, access), Ok(Route::Local));
        assert_eq!(g.replays.len(), 1);
    }

    #[test]
    fn reject_routes_literals_and_invalid_labels_even_for_submission() {
        let mut g = guard();
        for recipient in [
            "",
            "<>",
            "<a@local.test>",
            "@h:a@b",
            "@h,@g:a@local.test",
            "a%b@c",
            "a%remote.test@local.test",
            "a!b@c",
            "a!b@local.test",
            "a@b@local.test",
            "a..b@local.test",
            "a@local.test.",
            "a@local.test:25",
            "a@local.test/x",
            "a@%6cocal.test",
            "a@local..test",
            "a@-local.test",
            "a@xn--.test",
            "a@192.0.2.1",
            "a@0x7f.1",
            "a@[192.0.2.1]",
            "a@[IPv6:::ffff:192.0.2.1]",
            &format!("{}@local.test", "x".repeat(65)),
            &format!("a@{}.test", "b".repeat(64)),
            &format!("a@{}test", "abc.".repeat(63)),
        ] {
            for base in [REQUEST, submitted()] {
                let request = Request { recipient, ..base };
                assert_eq!(
                    g.evaluate(live(), request, 0, access),
                    Err(InvalidRecipient)
                );
            }
        }
    }

    #[test]
    fn no_controls_whitespace_or_invisibles_in_either_mailbox_part_or_policy() {
        for c in ('\0'..=' ').chain('\u{7f}'..='\u{9f}').chain([
            '\u{a0}',
            '\u{034f}',
            '\u{115f}',
            '\u{1160}',
            '\u{3164}',
            '\u{ffa0}',
            '\u{200b}',
            '\u{202e}',
            '\u{2066}',
            '\u{fe00}',
            '\u{fe0f}',
            '\u{e0100}',
            '\u{e01ef}',
        ]) {
            let name = format!("loc{c}al.test");
            for address in [format!("a{c}@local.test"), format!("a@{name}")] {
                assert!(matches!(recipient_key(&address), Err(InvalidRecipient)));
            }
            let policy = Policy {
                accepted_domains: &[AcceptedDomain {
                    name: &name,
                    ..LOCAL
                }],
                ..POLICY
            };
            assert!(matches!(Floor::parse(7, policy), Err(InvalidPolicy)));
        }
    }

    proptest! {
        #![proptest_config(ProptestConfig {
            cases: 256,
            max_shrink_iters: 1024,
            failure_persistence: None,
            rng_seed: RngSeed::Fixed(0x5321_0098),
            ..ProptestConfig::default()
        })]

        #[test]
        fn anonymous_success_requires_an_exact_pin(
            domain in prop_oneof![".{0,260}", ".?local\\.test.?", "[Oo]ther\\.[Tt]est"],
        ) {
            let address = format!("a@{domain}");
            let request = Request { recipient: &address, ..REQUEST };
            let result = guard().evaluate(live(), request, 0, access);
            let pinned = POLICY.accepted_domains.iter().any(|d| domain.eq_ignore_ascii_case(d.name));
            prop_assert_eq!(result.is_ok(), pinned);
            prop_assert_ne!(result, Ok(Route::Outbound));
        }
    }
}
