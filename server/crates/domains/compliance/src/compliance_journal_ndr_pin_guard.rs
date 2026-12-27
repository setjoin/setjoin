//! Admit a failed journal report once, only to its approved alternate. Keep
//! one guard per rule generation across actors. Serialize admission with queue
//! publication. The guard is in memory only. The queue must independently
//! preserve fences, retention and replay protection across restarts.
//! A denial stops all fallback.
//!
//! Supply authoritative directory, queue and transport evidence. The transport
//! must verify the actual TLS peer and encrypt the complete NDR for the sink.
//! The guard retains no addresses, message content or principal identifiers.
#![forbid(unsafe_code)]

pub use crate::compliance_journal_encrypt_guard::{Action, Certificate};
use crate::hold_scope_resolver::expiry_after_days;
pub use crate::journal_wrap_policy::{Mailbox, Policy as Route};
use setjoin_authz::principals::{AdminPrincipal, UserPrincipal};
use setjoin_contracts::ids::{ActorId, Generation};
use sha2::{digest::CtOutput, Digest as _, Sha256};
use std::collections::BTreeSet;

const MAX_DAYS: i64 = crate::journal_recipient_cap_guard::Policy::MAX.retention_days;
const MAX_UNIX_SECONDS: i64 = 253_402_300_799;
const MAX_REPORTS: usize = 4096;
const WRITE: &str = "compliance.write";

// Exact security column of admin-identity's private roles::PERM_CLASSES,
// including shared grants. Keep the catalog parity test below in sync.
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

#[derive(Clone, Copy, Eq, PartialEq)]
pub struct Binding {
    pub tenant_id: i64,
    pub rule_id: i64,
    pub generation: Generation,
}

/// Resolved primary and alternate mailboxes after alias expansion. The sink
/// pin is SHA-256 of the entire lowercase ASCII alternate SMTP address.
/// Changing either mailbox or either public key requires a new generation.
#[derive(Clone, Copy)]
pub struct Policy<'a> {
    pub binding: Binding,
    pub route: Route<'a>,
    pub sink_sha256: [u8; 32],
    pub tls_peer_spki_sha256: [u8; 32],
    pub smime_recipient_spki_sha256: [u8; 32],
    pub retention_days: i64,
}

#[derive(Clone, Copy, Eq, PartialEq)]
pub enum State {
    Active,
    Quarantined,
    Compromised,
    Revoked,
    Disabled,
}

/// Supply known fences even when other evidence is missing. If several
/// states apply, compromised takes precedence over revoked, then disabled,
/// then quarantine. The independent hold and lock flags outrank all states.
#[derive(Clone, Copy)]
pub struct Snapshot<'a> {
    pub binding: Binding,
    pub legal_hold: Option<bool>,
    pub immutable: Option<bool>,
    pub locked: Option<bool>,
    pub state: Option<State>,
    pub policy: Option<Policy<'a>>,
}

/// The queue fixes the digest and exclusive expiry of the original failed
/// report across retries. Never derive them from a newly wrapped copy. The
/// redirect marker comes from transport metadata, independent of headers.
#[derive(Clone, Copy)]
pub struct Request<'a> {
    pub binding: Binding,
    pub target: Mailbox<'a>,
    pub already_redirected: bool,
    pub protection: Action,
    pub retention_days: i64,
    pub report_sha256: [u8; 32],
    pub expires_at: i64,
}

#[must_use]
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Admission {
    pub retain_until: i64,
}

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
    InvalidClock,
    InvalidPolicy,
    InvalidMailbox,
    JournalLoop,
    PinMismatch,
    EncryptionRequired,
    InvalidCertificate,
    RetentionFloor,
    InvalidReport,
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
        // Only one tenant assignment can prove the write itself is free of
        // OU restrictions without relying on a global grant.
        if !self.direct
            || self.domain != Some(tenant)
            || self.user != self.admin
            || self.user.1 == Generation(0)
            || self.user.1 != binding.generation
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

type Pin = CtOutput<Sha256>;

fn nonzero(bytes: [u8; 32]) -> Result<Pin, Denial> {
    let pin = Pin::new(bytes.into());
    if pin == Pin::new([0; 32].into()) {
        return Err(Denial::PinMismatch);
    }
    Ok(pin)
}

#[derive(Eq, PartialEq)]
struct MailboxPin {
    id: i64,
    address: Pin,
}

impl MailboxPin {
    fn resolve(tenant: i64, mailbox: Mailbox<'_>) -> Result<Self, Denial> {
        let address = mailbox.address;
        // Bare ASCII dot-atoms only. Never trim or normalize invisible input.
        if mailbox.tenant_id != tenant
            || mailbox.mailbox_id <= 0
            || address.len() > 254
            || !address.is_ascii()
        {
            return Err(Denial::InvalidMailbox);
        }
        let (local, domain) = address.split_once('@').ok_or(Denial::InvalidMailbox)?;
        let (_, last) = domain.rsplit_once('.').ok_or(Denial::InvalidMailbox)?;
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
                .is_some_and(|hex| hex.bytes().all(|b| b.is_ascii_hexdigit()))
        {
            return Err(Denial::InvalidMailbox);
        }

        // As in journal_recipient_cap_guard, exclude all IP forms before
        // authz invokes the URL special-host parser for DNS and IDNA checks.
        let mut key = String::new();
        key.try_reserve(254 + "https://".len())
            .map_err(|_| Denial::Capacity)?;
        key.push_str("https://");
        key.push_str(domain);
        if !setjoin_authz::ssrf::valid_url(&key) {
            return Err(Denial::InvalidMailbox);
        }
        key.clear();
        key.push_str(address);
        key.make_ascii_lowercase();
        Ok(Self {
            id: mailbox.mailbox_id,
            address: nonzero(Sha256::digest(key.as_bytes()).into())?,
        })
    }

    fn overlaps(&self, other: &Self) -> bool {
        self.id == other.id || self.address == other.address
    }
}

#[derive(Eq, PartialEq)]
struct Pins {
    primary: MailboxPin,
    alternate: MailboxPin,
    peer: Pin,
    recipient: Pin,
}

impl Policy<'_> {
    fn pins(self) -> Result<Pins, Denial> {
        if !(1..=MAX_DAYS).contains(&self.retention_days) {
            return Err(Denial::InvalidPolicy);
        }
        match self.route.alternate_journaled {
            Some(false) => {}
            Some(true) => return Err(Denial::JournalLoop),
            None => return Err(Denial::IncompleteEvidence),
        }
        let tenant = self.binding.tenant_id;
        let primary = MailboxPin::resolve(tenant, self.route.journal)?;
        let alternate = MailboxPin::resolve(tenant, self.route.alternate_ndr)?;
        if primary.overlaps(&alternate) {
            return Err(Denial::JournalLoop);
        }
        if alternate.address != nonzero(self.sink_sha256)? {
            return Err(Denial::PinMismatch);
        }
        Ok(Pins {
            primary,
            alternate,
            peer: nonzero(self.tls_peer_spki_sha256)?,
            recipient: nonzero(self.smime_recipient_spki_sha256)?,
        })
    }
}

fn check_certificate(cert: Certificate, expected: &Pin, now: i64) -> Result<(), Denial> {
    if !cert.verified
        || cert.not_before < 0
        || cert.not_after > MAX_UNIX_SECONDS
        || !(cert.not_before..cert.not_after).contains(&now)
    {
        return Err(Denial::InvalidCertificate);
    }
    if &nonzero(cert.spki_sha256)? != expected {
        return Err(Denial::PinMismatch);
    }
    Ok(())
}

struct SeenReport {
    report: Pin,
    expires_at: i64,
}

pub struct ComplianceJournalNdrPinGuard {
    binding: Binding,
    pins: Pins,
    terminal: Option<Denial>,
    held_floor: i64,
    last_now: i64,
    seen: Vec<SeenReport>,
}

impl ComplianceJournalNdrPinGuard {
    /// Initialize from independently approved policy, never the proposed NDR.
    pub fn new(approved: Policy<'_>) -> Result<Self, Denial> {
        let binding = approved.binding;
        if binding.tenant_id <= 0 || binding.rule_id <= 0 || binding.generation == Generation(0) {
            return Err(Denial::BindingMismatch);
        }
        Ok(Self {
            binding,
            pins: approved.pins()?,
            terminal: None,
            held_floor: approved.retention_days,
            last_now: 0,
            seen: Vec::new(),
        })
    }

    /// Clockless and monotone. Success here grants no authority to deliver.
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

    /// Recheck fresh sealed principals for each attempted publication.
    pub fn check(
        &mut self,
        user: &UserPrincipal,
        admin: &AdminPrincipal,
        live: Snapshot<'_>,
        request: Request<'_>,
        now: i64,
    ) -> Result<Admission, Denial> {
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
    ) -> Result<Admission, Denial> {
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
        let policy = live.policy.ok_or(Denial::InvalidPolicy)?;
        if policy.binding != self.binding || policy.pins()? != self.pins {
            return Err(Denial::InvalidPolicy);
        }
        if now < 0 || now < self.last_now {
            return Err(Denial::InvalidClock);
        }
        let floor = self.held_floor.max(policy.retention_days);
        expiry_after_days(now, floor).map_err(|_| Denial::InvalidClock)?;

        // A valid tightening survives a failed delivery. Never learn pins,
        // retention or time from an incomplete or substituted policy.
        self.held_floor = floor;
        self.last_now = now;
        if request.already_redirected {
            return Err(Denial::JournalLoop);
        }
        let target = MailboxPin::resolve(self.binding.tenant_id, request.target)?;
        if self.pins.primary.overlaps(&target) {
            return Err(Denial::JournalLoop);
        }
        if target != self.pins.alternate {
            return Err(Denial::PinMismatch);
        }
        let Action::Both { recipient, peer } = request.protection else {
            return Err(Denial::EncryptionRequired);
        };
        check_certificate(peer, &self.pins.peer, now)?;
        check_certificate(recipient, &self.pins.recipient, now)?;
        if !(floor..=MAX_DAYS).contains(&request.retention_days) {
            return Err(Denial::RetentionFloor);
        }
        let retain_until =
            expiry_after_days(now, request.retention_days).map_err(|_| Denial::InvalidClock)?;
        self.admit_once(request.report_sha256, request.expires_at, now, retain_until)?;
        Ok(Admission { retain_until })
    }

    fn admit_once(
        &mut self,
        digest: [u8; 32],
        expires_at: i64,
        now: i64,
        retain_until: i64,
    ) -> Result<(), Denial> {
        if expires_at <= now || expires_at > retain_until {
            return Err(Denial::InvalidReport);
        }
        let report = nonzero(digest).map_err(|_| Denial::InvalidReport)?;
        self.seen.retain(|entry| entry.expires_at > now);
        // Compare the whole bounded set without stopping at the matching slot.
        let mut replay = false;
        for entry in &self.seen {
            replay |= entry.report == report;
        }
        if replay {
            return Err(Denial::Replay);
        }
        if self.seen.len() >= MAX_REPORTS {
            return Err(Denial::Capacity);
        }
        self.seen.try_reserve(1).map_err(|_| Denial::Capacity)?;
        self.seen.push(SeenReport { report, expires_at });
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use ComplianceJournalNdrPinGuard as Guard;
    use Denial::*;

    const BINDING: Binding = Binding {
        tenant_id: 7,
        rule_id: 11,
        generation: Generation(5),
    };
    const PRIMARY: Mailbox<'static> = Mailbox {
        tenant_id: 7,
        mailbox_id: 31,
        address: "journal@example.test",
    };
    const ALTERNATE: Mailbox<'static> = Mailbox {
        tenant_id: 7,
        mailbox_id: 32,
        address: "Archive.Ndr+one@Example.test",
    };
    const PEER: Certificate = Certificate {
        verified: true,
        spki_sha256: [17; 32],
        not_before: 0,
        not_after: 100,
    };
    const RECIPIENT: Certificate = Certificate {
        spki_sha256: [29; 32],
        ..PEER
    };
    const REQUEST: Request<'static> = Request {
        binding: BINDING,
        target: Mailbox {
            address: "archive.ndr+one@example.test",
            ..ALTERNATE
        },
        already_redirected: false,
        protection: Action::Both {
            peer: PEER,
            recipient: RECIPIENT,
        },
        retention_days: 30,
        report_sha256: [45; 32],
        expires_at: 80,
    };

    fn policy() -> Policy<'static> {
        Policy {
            binding: BINDING,
            route: Route {
                journal: PRIMARY,
                alternate_ndr: ALTERNATE,
                alternate_journaled: Some(false),
            },
            sink_sha256: Sha256::digest(b"archive.ndr+one@example.test").into(),
            tls_peer_spki_sha256: PEER.spki_sha256,
            smime_recipient_spki_sha256: RECIPIENT.spki_sha256,
            retention_days: 30,
        }
    }

    fn live() -> Snapshot<'static> {
        Snapshot {
            binding: BINDING,
            legal_hold: Some(false),
            immutable: Some(false),
            locked: Some(false),
            state: Some(State::Active),
            policy: Some(policy()),
        }
    }

    fn check(
        guard: &mut Guard,
        snapshot: Snapshot<'_>,
        request: Request<'_>,
        now: i64,
    ) -> Result<Admission, Denial> {
        guard.check_with(snapshot, request, now, |_| Ok(()))
    }

    #[test]
    fn binding_is_checked_before_observation_or_disclosure() {
        for binding in [
            Binding {
                tenant_id: 0,
                ..BINDING
            },
            Binding {
                rule_id: -1,
                ..BINDING
            },
            Binding {
                generation: Generation(0),
                ..BINDING
            },
        ] {
            assert!(matches!(
                Guard::new(Policy {
                    binding,
                    ..policy()
                }),
                Err(BindingMismatch)
            ));
        }
        let held = Snapshot {
            legal_hold: Some(true),
            ..live()
        };
        let quarantine = Snapshot {
            state: Some(State::Quarantined),
            ..live()
        };
        for binding in [
            Binding {
                tenant_id: 8,
                ..BINDING
            },
            Binding {
                rule_id: 12,
                ..BINDING
            },
            Binding {
                generation: Generation(6),
                ..BINDING
            },
        ] {
            let mut g = Guard::new(policy()).unwrap();
            let foreign = Snapshot { binding, ..held };
            let wrong = Request { binding, ..REQUEST };
            assert_eq!(g.observe(foreign), Err(BindingMismatch));
            assert_eq!(
                g.check_with(foreign, REQUEST, 0, |_| panic!()),
                Err(BindingMismatch)
            );
            for snapshot in [held, quarantine] {
                assert_eq!(
                    g.check_with(snapshot, wrong, -1, |_| panic!()),
                    Err(BindingMismatch)
                );
            }
            assert_eq!(g.observe(live()), Ok(()));
            assert_eq!(g.observe(held), Err(LegalHold));
            assert_eq!(g.observe(foreign), Err(BindingMismatch));
            assert_eq!(
                g.check_with(live(), wrong, 0, |_| panic!()),
                Err(BindingMismatch)
            );
        }
    }

    #[test]
    fn clockless_fences_escalate_and_survive_stale_reads() {
        let missing = Snapshot {
            policy: None,
            locked: None,
            legal_hold: None,
            immutable: None,
            state: None,
            ..live()
        };
        let revoked = Snapshot {
            state: Some(State::Revoked),
            ..missing
        };
        let mut g = Guard::new(policy()).unwrap();
        for (snapshot, reason) in [
            (
                Snapshot {
                    state: Some(State::Disabled),
                    ..missing
                },
                Disabled,
            ),
            (revoked, Revoked),
            (
                Snapshot {
                    state: Some(State::Compromised),
                    ..missing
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
    }

    #[test]
    fn authorization_masks_quarantine_policy_clock_and_delivery_errors() {
        let mut g = Guard::new(policy()).unwrap();
        let quarantine = Snapshot {
            state: Some(State::Quarantined),
            ..live()
        };
        let partial = [
            Snapshot {
                immutable: None,
                ..live()
            },
            Snapshot {
                legal_hold: None,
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
        ];
        for snapshot in partial.into_iter().chain([
            quarantine,
            Snapshot {
                policy: None,
                ..live()
            },
            live(),
        ]) {
            let bad = Request {
                target: PRIMARY,
                ..REQUEST
            };
            for now in [-1, 25, i64::MAX] {
                assert_eq!(
                    g.check_with(snapshot, bad, now, |_| Err(Forbidden)),
                    Err(Forbidden)
                );
            }
        }
        for snapshot in partial {
            assert_eq!(
                check(&mut g, snapshot, REQUEST, 10),
                Err(IncompleteEvidence)
            );
        }
        assert_eq!(g.observe(quarantine), Ok(()));
        assert_eq!(check(&mut g, quarantine, REQUEST, 10), Err(Quarantined));
        assert_eq!(
            check(&mut g, live(), REQUEST, 0),
            Ok(Admission {
                retain_until: 30 * 86_400
            })
        );
    }

    #[test]
    fn loops_are_refused_by_id_address_directory_coverage_and_transport_marker() {
        for alternate in [
            Mailbox {
                mailbox_id: PRIMARY.mailbox_id,
                ..ALTERNATE
            },
            Mailbox {
                address: "JOURNAL@Example.test",
                ..ALTERNATE
            },
        ] {
            let mut p = policy();
            p.route.alternate_ndr = alternate;
            assert!(matches!(Guard::new(p), Err(JournalLoop)));
            let mut g = Guard::new(policy()).unwrap();
            let request = Request {
                target: alternate,
                ..REQUEST
            };
            assert_eq!(check(&mut g, live(), request, 0), Err(JournalLoop));
            assert_eq!(
                check(
                    &mut g,
                    Snapshot {
                        policy: Some(p),
                        ..live()
                    },
                    REQUEST,
                    0
                ),
                Err(JournalLoop)
            );
        }
        for (coverage, reason) in [(Some(true), JournalLoop), (None, IncompleteEvidence)] {
            let mut p = policy();
            p.route.alternate_journaled = coverage;
            assert!(matches!(Guard::new(p), Err(e) if e == reason));
        }
        let mut g = Guard::new(policy()).unwrap();
        let redirected = Request {
            already_redirected: true,
            ..REQUEST
        };
        assert_eq!(check(&mut g, live(), redirected, 1), Err(JournalLoop));
        for target in [
            Mailbox {
                mailbox_id: 49,
                ..ALTERNATE
            },
            Mailbox {
                address: "other@example.test",
                ..ALTERNATE
            },
        ] {
            assert_eq!(
                check(&mut g, live(), Request { target, ..REQUEST }, 1),
                Err(PinMismatch)
            );
        }
        assert!(check(&mut g, live(), REQUEST, 1).is_ok());
    }

    #[test]
    fn invalid_mailboxes_fail_without_normalization_or_echo() {
        let reject = |address: &str| {
            let mailbox = Mailbox {
                address,
                ..ALTERNATE
            };
            let error = MailboxPin::resolve(7, mailbox).err().unwrap();
            assert_eq!(format!("{error:?}"), "InvalidMailbox");
        };
        for c in ('\0'..='\u{1f}')
            .chain('\u{7f}'..='\u{9f}')
            .chain([
                ' ', '\u{a0}', '\u{34f}', '\u{61c}', '\u{115f}', '\u{1160}', '\u{200b}',
                '\u{202e}', '\u{2066}', '\u{3000}', '\u{3164}', '\u{ffa0}', '\u{feff}',
            ])
            .chain('\u{fe00}'..='\u{fe0f}')
            .chain('\u{e0100}'..='\u{e01ef}')
        {
            reject(&format!("a{c}b@example.test"));
            reject(&format!("ab@ex{c}ample.test"));
        }
        for address in [
            ".a@example.test",
            "a..b@example.test",
            "a.@example.test",
            "a@@example.test",
            "a@-example.test",
            "a@xn--a.test",
            "a@local",
            "a@host.test.",
            "a@127.1",
            "a@0177.0.0.1",
            "a@1.0xA",
            "a@[::1]",
            "a@example.test:25",
        ] {
            reject(address);
        }
        reject(&format!("{}@example.test", "a".repeat(65)));
        reject(&format!("a@{}.test", "a".repeat(64)));
        reject(&"x".repeat(255));
        for mailbox in [
            Mailbox {
                tenant_id: 8,
                ..ALTERNATE
            },
            Mailbox {
                mailbox_id: 0,
                ..ALTERNATE
            },
        ] {
            assert!(matches!(
                MailboxPin::resolve(7, mailbox),
                Err(InvalidMailbox)
            ));
        }
    }

    #[test]
    fn provisioning_requires_an_independently_pinned_sink_and_both_keys() {
        for approved in [
            Policy {
                sink_sha256: [0; 32],
                ..policy()
            },
            Policy {
                sink_sha256: Sha256::digest(PRIMARY.address.as_bytes()).into(),
                ..policy()
            },
            Policy {
                tls_peer_spki_sha256: [0; 32],
                ..policy()
            },
            Policy {
                smime_recipient_spki_sha256: [0; 32],
                ..policy()
            },
        ] {
            assert!(matches!(Guard::new(approved), Err(PinMismatch)));
        }
    }

    #[test]
    fn invalid_or_swapped_policy_cannot_poison_floor_or_clock() {
        let mut g = Guard::new(policy()).unwrap();
        let high = Policy {
            retention_days: 90,
            ..policy()
        };
        let mut changed = high;
        changed.route.journal.mailbox_id = 41;
        let mut rebound = high;
        rebound.route.alternate_ndr.address = "other@example.test";
        rebound.sink_sha256 = Sha256::digest(b"other@example.test").into();
        for policy in [
            None,
            Some(changed),
            Some(rebound),
            Some(Policy {
                binding: Binding {
                    rule_id: 21,
                    ..BINDING
                },
                ..high
            }),
            Some(Policy {
                retention_days: 0,
                ..high
            }),
            Some(Policy {
                retention_days: MAX_DAYS + 1,
                ..high
            }),
            Some(Policy {
                sink_sha256: [0; 32],
                ..high
            }),
            Some(Policy {
                sink_sha256: [1; 32],
                ..high
            }),
            Some(Policy {
                tls_peer_spki_sha256: [0; 32],
                ..high
            }),
            Some(Policy {
                tls_peer_spki_sha256: [2; 32],
                ..high
            }),
            Some(Policy {
                smime_recipient_spki_sha256: [0; 32],
                ..high
            }),
            Some(Policy {
                smime_recipient_spki_sha256: [3; 32],
                ..high
            }),
        ] {
            assert!(check(&mut g, Snapshot { policy, ..live() }, REQUEST, 20).is_err());
            assert_eq!((g.held_floor, g.last_now), (30, 0));
        }
        let strict = Snapshot {
            policy: Some(high),
            ..live()
        };
        for now in [-1, MAX_UNIX_SECONDS - 86_400, i64::MAX] {
            assert_eq!(check(&mut g, strict, REQUEST, now), Err(InvalidClock));
        }
        assert_eq!((g.held_floor, g.last_now), (30, 0));
        assert!(check(&mut g, live(), REQUEST, 0).is_ok());
    }

    #[test]
    fn floor_survives_failed_delivery_and_stale_reads_but_not_raised_by_request() {
        let mut g = Guard::new(policy()).unwrap();
        let strict = Snapshot {
            policy: Some(Policy {
                retention_days: 60,
                ..policy()
            }),
            ..live()
        };
        assert_eq!(check(&mut g, strict, REQUEST, 4), Err(RetentionFloor));
        assert_eq!(check(&mut g, live(), REQUEST, 5), Err(RetentionFloor));
        let longer = Request {
            retention_days: 90,
            ..REQUEST
        };
        assert_eq!(
            check(&mut g, live(), longer, 6),
            Ok(Admission {
                retain_until: 6 + 90 * 86_400
            })
        );
        assert_eq!((g.held_floor, g.last_now), (60, 6));
        let next = Request {
            report_sha256: [31; 32],
            retention_days: 60,
            ..REQUEST
        };
        assert_eq!(check(&mut g, live(), next, 5), Err(InvalidClock));
        assert!(check(&mut g, live(), next, 6).is_ok());
    }

    #[test]
    fn both_current_verified_certificates_must_match_their_own_pins() {
        let mut g = Guard::new(policy()).unwrap();
        for protection in [
            Action::DisableEncryption,
            Action::Plaintext,
            Action::MandatoryTls(PEER),
            Action::Smime(RECIPIENT),
        ] {
            assert_eq!(
                check(
                    &mut g,
                    live(),
                    Request {
                        protection,
                        ..REQUEST
                    },
                    1
                ),
                Err(EncryptionRequired)
            );
        }
        for (bad, reason) in [
            (
                Certificate {
                    verified: false,
                    ..PEER
                },
                InvalidCertificate,
            ),
            (
                Certificate {
                    not_before: -1,
                    ..PEER
                },
                InvalidCertificate,
            ),
            (
                Certificate {
                    not_before: 2,
                    ..PEER
                },
                InvalidCertificate,
            ),
            (
                Certificate {
                    not_after: 1,
                    ..PEER
                },
                InvalidCertificate,
            ),
            (
                Certificate {
                    not_after: i64::MAX,
                    ..PEER
                },
                InvalidCertificate,
            ),
            (
                Certificate {
                    spki_sha256: [0; 32],
                    ..PEER
                },
                PinMismatch,
            ),
            (
                Certificate {
                    spki_sha256: [7; 32],
                    ..PEER
                },
                PinMismatch,
            ),
        ] {
            for protection in [
                Action::Both {
                    peer: bad,
                    recipient: RECIPIENT,
                },
                Action::Both {
                    peer: PEER,
                    recipient: bad,
                },
            ] {
                assert_eq!(
                    check(
                        &mut g,
                        live(),
                        Request {
                            protection,
                            ..REQUEST
                        },
                        1
                    ),
                    Err(reason)
                );
            }
        }
        let swapped = Action::Both {
            peer: RECIPIENT,
            recipient: PEER,
        };
        assert_eq!(
            check(
                &mut g,
                live(),
                Request {
                    protection: swapped,
                    ..REQUEST
                },
                1
            ),
            Err(PinMismatch)
        );
        assert!(check(&mut g, live(), REQUEST, 1).is_ok());
    }

    #[test]
    fn replay_latches_are_local_and_expired_slots_are_reclaimed_without_rollback() {
        let mut g = Guard::new(policy()).unwrap();
        for bad in [
            Request {
                report_sha256: [0; 32],
                ..REQUEST
            },
            Request {
                expires_at: 1,
                ..REQUEST
            },
            Request {
                expires_at: i64::MAX,
                ..REQUEST
            },
        ] {
            assert_eq!(check(&mut g, live(), bad, 1), Err(InvalidReport));
        }
        assert!(check(&mut g, live(), REQUEST, 1).is_ok());
        assert_eq!(check(&mut g, live(), REQUEST, 1), Err(Replay));
        let binding = Binding {
            rule_id: 2,
            ..BINDING
        };
        let p = Policy {
            binding,
            ..policy()
        };
        let mut other = Guard::new(p).unwrap();
        let snapshot = Snapshot {
            binding,
            policy: Some(p),
            ..live()
        };
        assert!(check(&mut other, snapshot, Request { binding, ..REQUEST }, 1).is_ok());

        for id in 1..MAX_REPORTS {
            g.seen.push(SeenReport {
                report: Pin::new(Sha256::digest(id.to_be_bytes())),
                expires_at: 10,
            });
        }
        let next = Request {
            report_sha256: [50; 32],
            ..REQUEST
        };
        assert_eq!(check(&mut g, live(), next, 9), Err(Capacity));
        assert_eq!(check(&mut g, live(), REQUEST, 9), Err(Replay));
        assert!(check(&mut g, live(), next, 10).is_ok());
        assert_eq!(g.seen.len(), 2);
        assert_eq!(check(&mut g, live(), REQUEST, 10), Err(Replay));
        assert_eq!(check(&mut g, live(), REQUEST, 80), Err(InvalidReport));
        assert_eq!(check(&mut g, live(), next, 9), Err(InvalidClock));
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
        let session = (ActorId::new(13).unwrap(), BINDING.generation);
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
                admin: (session.0, Generation(0)),
                ..writer
            },
            Writer {
                user: (session.0, Generation(6)),
                admin: (session.0, Generation(6)),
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
