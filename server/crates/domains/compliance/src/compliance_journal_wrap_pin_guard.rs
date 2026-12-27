//! Verify the exact journal report under the publication lock. Use one guard
//! per journal generation across writers. Supply queue evidence independently
//! of the proposed bytes. A denial must stop publication. Restore durable
//! fences, policy and replay history before resuming after a restart.
//!
//! The outer marker is never proof of origin. The P1 sender must agree with
//! transport and a single explicit P2 Sender. Neither From nor Return-Path
//! substitutes for Sender in this strict profile.
#![forbid(unsafe_code)]

use crate::journal_wrap_envelope::{parse_journal_envelope, MAX_HEADER_BYTES};
use setjoin_authz::principals::{AdminPrincipal, UserPrincipal};
use setjoin_contracts::ids::{ActorId, Generation, OperationId};
use sha2::{digest::CtOutput, Digest as _, Sha256};
use std::collections::{BTreeSet, HashMap};

const MAX_WRAP_BYTES: usize = crate::journal_wrap_size_guard::Policy::MAX.max_wrapped_bytes;
const MAX_UNIX_SECONDS: i64 = 253_402_300_799;
const MAX_OPERATIONS: usize = 4096;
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

#[derive(Clone, Copy, Eq, PartialEq)]
pub struct Binding {
    pub tenant_id: i64,
    pub journal_id: i64,
    pub generation: Generation,
}

/// Permitted representations of one mailbox in the P2 Sender field.
#[derive(Clone, Copy, Eq, PartialEq)]
pub enum SenderForms {
    Bare,
    AngleBracketed,
    Either,
}

#[derive(Clone, Copy, Eq, PartialEq)]
pub struct Policy {
    pub max_wrap_bytes: usize,
    /// Also require a trusted SHA-256 pin for the entire serialized report.
    /// The outer manifest's pin for the embedded original is always mandatory.
    pub require_digest_pin: bool,
    pub sender_forms: SenderForms,
}

impl Policy {
    pub const MAX: Self = Self {
        max_wrap_bytes: MAX_WRAP_BYTES,
        require_digest_pin: false,
        sender_forms: SenderForms::Either,
    };

    fn intersect(self, live: Self) -> Result<Self, Denial> {
        if !(1..=MAX_WRAP_BYTES).contains(&live.max_wrap_bytes) {
            return Err(Denial::InvalidPolicy);
        }
        let sender_forms = match (self.sender_forms, live.sender_forms) {
            (SenderForms::Either, form) | (form, SenderForms::Either) => form,
            (held, new) if held == new => held,
            _ => return Err(Denial::InvalidPolicy),
        };
        Ok(Self {
            max_wrap_bytes: self.max_wrap_bytes.min(live.max_wrap_bytes),
            require_digest_pin: self.require_digest_pin || live.require_digest_pin,
            sender_forms,
        })
    }
}

/// Queue-owned evidence for one delivery. Keep the operation and exclusive
/// UTC expiry fixed across retries and changes of actor.
#[derive(Clone, Copy)]
pub struct Evidence<'a> {
    pub operation: OperationId,
    pub expires_at: i64,
    pub transport_sender: &'a str,
    /// SHA-256 of the complete, unmodified P2 from the outer manifest.
    pub original_sha256: [u8; 32],
    pub wrap_sha256: Option<[u8; 32]>,
}

/// Supply terminal evidence even when the policy or manifest is unavailable.
#[derive(Clone, Copy)]
pub struct Snapshot<'a> {
    pub binding: Binding,
    pub legal_hold: bool,
    pub immutable: bool,
    pub locked: bool,
    pub compromised: bool,
    pub revoked: bool,
    pub disabled: bool,
    pub quarantined: bool,
    pub policy: Option<Policy>,
    pub evidence: Option<Evidence<'a>>,
}

#[derive(Clone, Copy)]
pub struct Request<'a> {
    pub binding: Binding,
    pub report: &'a [u8],
}

/// Only fixed reasons may be logged.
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
    InvalidPolicy,
    InvalidClock,
    InvalidEvidence,
    WrapSize,
    InvalidReport,
    InvalidSender,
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

pub struct ComplianceJournalWrapPinGuard {
    binding: Binding,
    terminal: Option<Denial>,
    held_floor: Policy,
    last_now: i64,
    seen: HashMap<[u8; 16], i64>,
}

impl ComplianceJournalWrapPinGuard {
    pub fn new(binding: Binding, approved: Policy) -> Result<Self, Denial> {
        if binding.tenant_id <= 0 || binding.journal_id <= 0 || binding.generation == Generation(0)
        {
            return Err(Denial::BindingMismatch);
        }
        Ok(Self {
            binding,
            terminal: None,
            held_floor: Policy::MAX.intersect(approved)?,
            last_now: 0,
            seen: HashMap::new(),
        })
    }

    /// Clockless. Only stronger evidence can replace a terminal denial.
    pub fn observe(&mut self, live: Snapshot<'_>) -> Result<(), Denial> {
        if live.binding != self.binding {
            return Err(Denial::BindingMismatch);
        }
        for (present, reason) in [
            (live.legal_hold, Denial::LegalHold),
            (live.immutable, Denial::Immutable),
            (live.locked, Denial::Locked),
            (live.compromised, Denial::Compromised),
            (live.revoked, Denial::Revoked),
            (live.disabled, Denial::Disabled),
        ] {
            if present || self.terminal == Some(reason) {
                self.terminal = Some(reason);
                return Err(reason);
            }
        }
        Ok(())
    }

    /// Use fresh sealed principals and trusted UTC Unix seconds. Publish only
    /// the exact bytes checked here, once, on success.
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
        if live.quarantined {
            return Err(Denial::Quarantined);
        }
        let policy = self
            .held_floor
            .intersect(live.policy.ok_or(Denial::InvalidPolicy)?)?;
        if !(0..MAX_UNIX_SECONDS).contains(&now) || now < self.last_now {
            return Err(Denial::InvalidClock);
        }
        // Preserve a valid tightening even if the proposed report fails.
        self.held_floor = policy;
        self.last_now = now;
        let evidence = live.evidence.ok_or(Denial::InvalidEvidence)?;
        let key = evidence.operation.0;
        if key == [0; 16] || evidence.expires_at <= now || evidence.expires_at > MAX_UNIX_SECONDS {
            return Err(Denial::InvalidEvidence);
        }
        self.seen.retain(|_, expiry| *expiry > now);
        if self.seen.contains_key(&key) {
            return Err(Denial::Replay);
        }
        verify_report(request.report, evidence, policy)?;
        if self.seen.len() >= MAX_OPERATIONS {
            return Err(Denial::Capacity);
        }
        self.seen.try_reserve(1).map_err(|_| Denial::Capacity)?;
        self.seen.insert(key, evidence.expires_at);
        Ok(())
    }
}

fn verify_pin(expected: [u8; 32], bytes: &[u8]) -> Result<(), Denial> {
    let pin = CtOutput::<Sha256>::new(expected.into());
    if pin == CtOutput::new([0; 32].into()) || pin != CtOutput::new(Sha256::digest(bytes)) {
        return Err(Denial::PinMismatch);
    }
    Ok(())
}

fn verify_report(report: &[u8], evidence: Evidence<'_>, policy: Policy) -> Result<(), Denial> {
    if !(1..=policy.max_wrap_bytes).contains(&report.len()) {
        return Err(Denial::WrapSize);
    }
    match evidence.wrap_sha256 {
        Some(pin) => verify_pin(pin, report)?,
        None if policy.require_digest_pin => return Err(Denial::PinMismatch),
        None => {}
    }
    // Canonical framing requires exactly one empty X-MS-Journal-Report,
    // no extra outer fields, one P1 Sender and no marker in the P2 headers.
    let (p1, original) = parse_journal_envelope(report).map_err(|_| Denial::InvalidReport)?;
    verify_pin(evidence.original_sha256, original)?;
    if p1.expanded.iter().any(|item| item.list.contains(forbidden)) {
        return Err(Denial::InvalidReport);
    }
    // Match the same complete ASCII mailbox as journal_wrap_policy.
    if !p1.sender.eq_ignore_ascii_case(evidence.transport_sender) {
        return Err(Denial::InvalidSender);
    }
    check_sender_domain(p1.sender)?;
    check_inner_sender(original, p1.sender, policy.sender_forms)
}

// The canonical parser already bounds the mailbox and validates ASCII DNS
// labels. Restrict it to dot-atoms and exclude numeric IP forms before authz
// invokes the URL special-host parser for IDNA validation.
fn check_sender_domain(sender: &str) -> Result<(), Denial> {
    let (local, domain) = sender.split_once('@').ok_or(Denial::InvalidSender)?;
    let (_, last) = domain.rsplit_once('.').ok_or(Denial::InvalidSender)?;
    if local.starts_with('"')
        || last.bytes().all(|b| b.is_ascii_digit())
        || last
            .strip_prefix("0x")
            .or_else(|| last.strip_prefix("0X"))
            .is_some_and(|s| s.bytes().all(|b| b.is_ascii_hexdigit()))
    {
        return Err(Denial::InvalidSender);
    }
    let mut url = String::new();
    url.try_reserve(254 + "https://".len())
        .map_err(|_| Denial::Capacity)?;
    url.push_str("https://");
    url.push_str(domain);
    if !setjoin_authz::ssrf::valid_url(&url) {
        return Err(Denial::InvalidSender);
    }
    Ok(())
}

fn forbidden(c: char) -> bool {
    (c != ' ' && c != '\t' && (c.is_whitespace() || c.is_control()))
        || matches!(c,
            '\u{034f}' | '\u{061c}' | '\u{115f}' | '\u{1160}' | '\u{200b}'..='\u{200f}'
            | '\u{202a}'..='\u{202e}' | '\u{2060}'..='\u{206f}' | '\u{3164}'
            | '\u{fe00}'..='\u{fe0f}' | '\u{feff}' | '\u{ffa0}' | '\u{e0100}'..='\u{e01ef}')
}

fn check_inner_sender(original: &[u8], p1: &str, allowed: SenderForms) -> Result<(), Denial> {
    let head = original.get(..MAX_HEADER_BYTES).unwrap_or(original);
    let mut found = false;
    let mut in_sender = false;
    for line in head.split_inclusive(|&b| b == b'\n') {
        let line = line.strip_suffix(b"\r\n").ok_or(Denial::InvalidReport)?;
        if line.is_empty() {
            return if found {
                Ok(())
            } else {
                Err(Denial::InvalidSender)
            };
        }
        let line = std::str::from_utf8(line).map_err(|_| Denial::InvalidReport)?;
        if line.contains(forbidden) {
            return Err(Denial::InvalidReport);
        }
        if line.starts_with([' ', '\t']) {
            // Never accept a split Sender or a second field disguised as folding.
            if in_sender
                || line.split_once(':').is_some_and(|(name, _)| {
                    let name = name.trim_matches([' ', '\t']);
                    name.eq_ignore_ascii_case("Sender")
                        || name.eq_ignore_ascii_case("X-MS-Journal-Report")
                })
            {
                return Err(Denial::InvalidReport);
            }
            continue;
        }
        let (name, value) = line.split_once(':').ok_or(Denial::InvalidReport)?;
        in_sender = name.eq_ignore_ascii_case("Sender");
        if !in_sender {
            continue;
        }
        let value = value.trim_matches([' ', '\t']);
        let (mailbox, form) = match value.strip_prefix('<').and_then(|v| v.strip_suffix('>')) {
            Some(address) => (address, SenderForms::AngleBracketed),
            None => (value, SenderForms::Bare),
        };
        if found
            || (allowed != SenderForms::Either && allowed != form)
            || !mailbox.eq_ignore_ascii_case(p1)
        {
            return Err(Denial::InvalidSender);
        }
        found = true;
    }
    Err(Denial::InvalidReport)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::journal_wrap_envelope::{build_journal_envelope, JournalEnvelope, Recipient};
    use ComplianceJournalWrapPinGuard as Guard;
    use Denial::*;

    const BINDING: Binding = Binding {
        tenant_id: 7,
        journal_id: 11,
        generation: Generation(5),
    };
    const SENDER: &str = "sender@example.test";
    const ORIGINAL: &[u8] = b"sEnDeR: sender@example.test\r\nSubject: private\r\n\r\n\
        Sender: unrelated@example.test\r\nX-MS-Journal-Report:\r\n\xff\0";

    fn report(sender: &str, original: &[u8]) -> Vec<u8> {
        let p1 = JournalEnvelope {
            sender,
            message_id: "delivery@example.test",
            recipients: vec![Recipient::Bcc("blind@example.test")],
            expanded: Vec::new(),
            on_behalf_of: None,
            timestamp_unix: 0,
        };
        build_journal_envelope(&p1, original, false).unwrap()
    }

    fn live() -> Snapshot<'static> {
        Snapshot {
            binding: BINDING,
            legal_hold: false,
            immutable: false,
            locked: false,
            compromised: false,
            revoked: false,
            disabled: false,
            quarantined: false,
            policy: Some(Policy::MAX),
            evidence: Some(Evidence {
                operation: OperationId([1; 16]),
                expires_at: 100,
                transport_sender: SENDER,
                original_sha256: Sha256::digest(ORIGINAL).into(),
                wrap_sha256: None,
            }),
        }
    }

    fn guard() -> Guard {
        Guard::new(BINDING, Policy::MAX).unwrap()
    }

    fn request(report: &[u8]) -> Request<'_> {
        Request {
            binding: BINDING,
            report,
        }
    }

    fn check(g: &mut Guard, live: Snapshot<'_>, report: &[u8], now: i64) -> Result<(), Denial> {
        g.check_with(live, request(report), now, |binding| {
            assert!(binding == BINDING);
            Ok(())
        })
    }

    #[test]
    fn foreign_bindings_neither_latch_nor_reveal_evidence() {
        let hold = Snapshot {
            legal_hold: true,
            ..live()
        };
        for bad in [
            Binding {
                tenant_id: 0,
                ..BINDING
            },
            Binding {
                journal_id: -1,
                ..BINDING
            },
            Binding {
                generation: Generation(0),
                ..BINDING
            },
        ] {
            assert!(matches!(Guard::new(bad, Policy::MAX), Err(BindingMismatch)));
        }
        for binding in [
            Binding {
                tenant_id: 9,
                ..BINDING
            },
            Binding {
                journal_id: 9,
                ..BINDING
            },
            Binding {
                generation: Generation(9),
                ..BINDING
            },
        ] {
            let mut g = guard();
            let foreign = Request {
                binding,
                report: &[],
            };
            let other = Snapshot { binding, ..hold };
            for _ in 0..2 {
                assert_eq!(g.observe(other), Err(BindingMismatch));
                for (snapshot, req) in [
                    (hold, foreign),
                    (
                        Snapshot {
                            quarantined: true,
                            ..live()
                        },
                        foreign,
                    ),
                    (other, request(&[])),
                ] {
                    assert_eq!(
                        g.check_with(snapshot, req, -1, |_| unreachable!()),
                        Err(BindingMismatch)
                    );
                }
                assert_ne!(g.terminal, Some(LegalHold));
                assert_eq!(
                    g.observe(Snapshot {
                        revoked: true,
                        ..live()
                    }),
                    Err(Revoked)
                );
            }
        }
    }

    #[test]
    fn terminal_evidence_is_clockless_and_only_strengthens() {
        let mut g = guard();
        let missing = Snapshot {
            policy: None,
            evidence: None,
            quarantined: true,
            ..live()
        };
        for (snapshot, reason) in [
            (
                Snapshot {
                    disabled: true,
                    ..missing
                },
                Disabled,
            ),
            (
                Snapshot {
                    revoked: true,
                    ..missing
                },
                Revoked,
            ),
            (
                Snapshot {
                    compromised: true,
                    ..missing
                },
                Compromised,
            ),
            (
                Snapshot {
                    locked: true,
                    ..missing
                },
                Locked,
            ),
            (
                Snapshot {
                    immutable: true,
                    ..missing
                },
                Immutable,
            ),
            (
                Snapshot {
                    legal_hold: true,
                    revoked: true,
                    ..missing
                },
                LegalHold,
            ),
        ] {
            assert_eq!(
                g.check_with(snapshot, request(&[]), -1, |_| unreachable!()),
                Err(reason)
            );
            assert_eq!(g.observe(live()), Err(reason));
            assert_eq!(
                g.observe(Snapshot {
                    disabled: true,
                    ..missing
                }),
                Err(reason)
            );
        }
    }

    #[test]
    fn authorize_before_quarantine_policy_clock_or_report() {
        let mut g = guard();
        let quarantine = Snapshot {
            quarantined: true,
            policy: None,
            ..live()
        };
        for (snapshot, now) in [
            (quarantine, -1),
            (
                Snapshot {
                    policy: None,
                    ..live()
                },
                0,
            ),
            (live(), i64::MAX),
            (
                Snapshot {
                    evidence: None,
                    ..live()
                },
                1,
            ),
            (live(), 2),
        ] {
            assert_eq!(
                g.check_with(snapshot, request(&[]), now, |_| Err(Forbidden)),
                Err(Forbidden)
            );
        }
        assert_eq!(check(&mut g, quarantine, &[], -1), Err(Quarantined));
        assert_eq!(check(&mut g, live(), &report(SENDER, ORIGINAL), 0), Ok(()));
    }

    #[test]
    fn security_permissions_match_the_canonical_catalog() {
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
    fn direct_tenant_writer_requires_one_unconfined_role_and_exact_sod() {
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
        for denied in [
            Writer {
                direct: false,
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
                domain: None,
                ..writer
            },
            Writer {
                domain: Some(8),
                ..writer
            },
            Writer {
                admin_scope: None,
                ..writer
            },
            Writer {
                admin_scope: Some(8),
                ..writer
            },
            Writer { roles: 0, ..writer },
            Writer { roles: 2, ..writer },
            Writer {
                unconfined: false,
                ..writer
            },
            Writer {
                classes: None,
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
                denied.require_direct_user(BINDING, |_| false),
                Err(Forbidden)
            );
        }
        for extra in [
            "users.impersonate",
            "audit.read",
            "compliance.write.extra",
            "*",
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

    #[test]
    fn pins_cover_exact_binary_original_and_full_wrapper() {
        let bytes = report(SENDER, ORIGINAL);
        let mut g = guard();
        let mut snapshot = live();
        let mut evidence = snapshot.evidence.unwrap();
        let original = evidence.original_sha256;
        let wrapper: [u8; 32] = Sha256::digest(&bytes).into();
        let mut wrong_original = original;
        wrong_original[31] ^= 1;
        let mut wrong_wrapper = wrapper;
        wrong_wrapper[0] ^= 1;
        for (inner, outer) in [
            ([0; 32], Some(wrapper)),
            (wrong_original, Some(wrapper)),
            (wrapper, None),
            (original, Some([0; 32])),
            (original, Some(wrong_wrapper)),
            (original, Some(original)),
        ] {
            evidence.original_sha256 = inner;
            evidence.wrap_sha256 = outer;
            snapshot.evidence = Some(evidence);
            assert_eq!(check(&mut g, snapshot, &bytes, 0), Err(PinMismatch));
        }
        let changed = report(SENDER, &ORIGINAL[..ORIGINAL.len() - 1]);
        assert_eq!(check(&mut g, live(), &changed, 0), Err(PinMismatch));
        snapshot.evidence = Some(Evidence {
            original_sha256: original,
            wrap_sha256: Some(wrapper),
            ..evidence
        });
        assert_eq!(check(&mut g, snapshot, &bytes, 0), Ok(()));
    }

    #[test]
    fn outer_marker_must_be_a_single_empty_field() {
        let original = b"Sender: sender@example.test\r\n\r\n";
        let bytes = report(SENDER, original);
        let mut snapshot = live();
        snapshot.evidence.as_mut().unwrap().original_sha256 = Sha256::digest(original).into();
        assert_eq!(check(&mut guard(), snapshot, &bytes, 0), Ok(()));
        let text = std::str::from_utf8(&bytes).unwrap();
        for replacement in [
            "",
            "X-MS-Journal-Report: yes\r\n",
            "X-MS-Journal-Report:\r\nX-MS-Journal-Report:\r\n",
            "x-ms-journal-report:\r\nX-MS-Journal-Report:\r\n",
            "X-MS-Journal-Report:\r\n\tX-MS-Journal-Report:\r\n",
            "Sender: other@example.test\r\nX-MS-Journal-Report:\r\n",
        ] {
            let bad = text.replace("X-MS-Journal-Report:\r\n", replacement);
            assert_eq!(
                check(&mut guard(), snapshot, bad.as_bytes(), 0),
                Err(InvalidReport)
            );
        }
    }

    #[test]
    fn sender_is_unique_explicit_and_bound_to_transport_and_p1() {
        for (header, reason) in [
            ("From: sender@example.test", InvalidSender),
            ("Sender: other@example.test", InvalidSender),
            (
                "Sender: sender@example.test, other@example.test",
                InvalidSender,
            ),
            (
                "Sender: sender@example.test\r\nSENDER: sender@example.test",
                InvalidSender,
            ),
            (
                "Sender: sender@example.test\r\n sender@example.test",
                InvalidReport,
            ),
            (
                "Subject: info\r\n Sender: other@example.test\r\nSender: sender@example.test",
                InvalidReport,
            ),
            (
                "Subject: info\r\n X-MS-Journal-Report:\r\nSender: sender@example.test",
                InvalidReport,
            ),
            (
                "Subject: info\r\n\tSeNdEr \t: other@example.test\r\nSender: sender@example.test",
                InvalidReport,
            ),
        ] {
            let original = format!("{header}\r\n\r\nSender: sender@example.test\r\n");
            let bytes = report(SENDER, original.as_bytes());
            let mut snapshot = live();
            snapshot.evidence.as_mut().unwrap().original_sha256 =
                Sha256::digest(original.as_bytes()).into();
            assert_eq!(check(&mut guard(), snapshot, &bytes, 0), Err(reason));
        }
        let mut snapshot = live();
        snapshot.evidence.as_mut().unwrap().transport_sender = "other@example.test";
        assert_eq!(
            check(&mut guard(), snapshot, &report(SENDER, ORIGINAL), 0),
            Err(InvalidSender)
        );
        assert_eq!(
            check(
                &mut guard(),
                snapshot,
                &report("other@example.test", ORIGINAL),
                0
            ),
            Err(InvalidSender)
        );
    }

    #[test]
    fn angle_brackets_and_unrelated_folding_preserve_an_exact_mailbox() {
        let original = b"Subject: a\r\n folded line\r\nSender:\t<sender@EXAMPLE.test>\r\n\r\n";
        let bytes = report(SENDER, original);
        let mut snapshot = live_with_pin(&bytes);
        snapshot.evidence.as_mut().unwrap().original_sha256 = Sha256::digest(original).into();
        snapshot.policy = Some(Policy {
            sender_forms: SenderForms::AngleBracketed,
            max_wrap_bytes: bytes.len(),
            require_digest_pin: true,
        });
        assert_eq!(check(&mut guard(), snapshot, &bytes, 0), Ok(()));
    }

    #[test]
    fn reject_invisible_header_text_and_ip_like_senders() {
        for c in [
            '\u{000c}',
            '\u{00a0}',
            '\u{034f}',
            '\u{115f}',
            '\u{1160}',
            '\u{2003}',
            '\u{2028}',
            '\u{3164}',
            '\u{ffa0}',
            '\u{fe00}',
            '\u{fe0f}',
            '\u{e0100}',
            '\u{e01ef}',
        ] {
            let text = format!("Sender: {SENDER}\r\nSubject: a{c}b\r\n\r\n");
            assert_eq!(
                check_inner_sender(text.as_bytes(), SENDER, SenderForms::Either),
                Err(InvalidReport)
            );
        }
        for address in [
            "a@single",
            "a@example.123",
            "a@example.0Xff",
            "a@xn--a.test",
            "\"a\"@example.test",
        ] {
            assert_eq!(check_sender_domain(address), Err(InvalidSender));
        }
    }

    #[test]
    fn stale_looser_policy_cannot_undo_any_tightening_after_denial() {
        let bytes = report(SENDER, ORIGINAL);
        let mut g = guard();
        let strict = Policy {
            max_wrap_bytes: bytes.len(),
            require_digest_pin: true,
            sender_forms: SenderForms::Bare,
        };
        let tightened = Snapshot {
            policy: Some(strict),
            ..live()
        };
        assert_eq!(check(&mut g, tightened, &[], 1), Err(WrapSize));
        assert_eq!(
            check(&mut g, live(), &vec![0; bytes.len() + 1], 1),
            Err(WrapSize)
        );
        assert_eq!(check(&mut g, live(), &bytes, 1), Err(PinMismatch));
        let mut stale = live();
        let evidence = stale.evidence.as_mut().unwrap();
        let angled = b"Sender: <sender@example.test>\r\n\r\n";
        let other = report(SENDER, angled);
        evidence.original_sha256 = Sha256::digest(angled).into();
        evidence.wrap_sha256 = Some(Sha256::digest(&other).into());
        assert_eq!(
            check(&mut g, live_with_pin(&bytes), &bytes, 0),
            Err(InvalidClock)
        );
        assert_eq!(check(&mut g, stale, &other, 1), Err(InvalidSender));
        assert!(g.held_floor == strict);
        assert_eq!(check(&mut g, live_with_pin(&bytes), &bytes, 1), Ok(()));
    }

    fn live_with_pin(report: &[u8]) -> Snapshot<'static> {
        let mut snapshot = live();
        snapshot.evidence.as_mut().unwrap().wrap_sha256 = Some(Sha256::digest(report).into());
        snapshot
    }

    #[test]
    fn disjoint_intersection_is_atomic_even_when_entries_would_expire() {
        let mut g = guard();
        let bytes = report(SENDER, ORIGINAL);
        let bare = Policy {
            sender_forms: SenderForms::Bare,
            ..Policy::MAX
        };
        let live_bare = Snapshot {
            policy: Some(bare),
            ..live()
        };
        assert_eq!(check(&mut g, live_bare, &bytes, 1), Ok(()));
        let disjoint = Policy {
            max_wrap_bytes: 1,
            require_digest_pin: true,
            sender_forms: SenderForms::AngleBracketed,
        };
        assert!(Guard::new(BINDING, disjoint).is_ok());
        let other = Snapshot {
            policy: Some(disjoint),
            ..live()
        };
        assert_eq!(check(&mut g, other, &bytes, 100), Err(InvalidPolicy));
        assert!(g.held_floor == bare);
        assert_eq!(g.last_now, 1);
        assert_eq!(check(&mut g, live(), &bytes, 2), Err(Replay));
    }

    #[test]
    fn invalid_policy_or_time_never_poison_history() {
        let mut g = guard();
        for max_wrap_bytes in [0, MAX_WRAP_BYTES + 1, usize::MAX] {
            let policy = Policy {
                max_wrap_bytes,
                require_digest_pin: true,
                ..Policy::MAX
            };
            assert!(matches!(Guard::new(BINDING, policy), Err(InvalidPolicy)));
            let snapshot = Snapshot {
                policy: Some(policy),
                ..live()
            };
            assert_eq!(check(&mut g, snapshot, &[], 90), Err(InvalidPolicy));
        }
        for now in [-1, MAX_UNIX_SECONDS, i64::MAX] {
            let strict = Policy {
                max_wrap_bytes: 1,
                require_digest_pin: true,
                ..Policy::MAX
            };
            let snapshot = Snapshot {
                policy: Some(strict),
                ..live()
            };
            assert_eq!(check(&mut g, snapshot, &[], now), Err(InvalidClock));
        }
        assert!(g.held_floor == Policy::MAX);
        assert_eq!(check(&mut g, live(), &report(SENDER, ORIGINAL), 0), Ok(()));
    }

    #[test]
    fn replay_is_per_operation_bounded_and_reclaims_only_expired_entries() {
        let mut g = guard();
        let bytes = report(SENDER, ORIGINAL);
        let first = live();
        let mut second = first;
        second.evidence.as_mut().unwrap().operation = OperationId([2; 16]);
        second.evidence.as_mut().unwrap().expires_at = 200;
        let mut invalid = first;
        invalid.evidence.as_mut().unwrap().operation = OperationId([0; 16]);
        assert_eq!(check(&mut g, invalid, &bytes, 0), Err(InvalidEvidence));
        assert_eq!(check(&mut g, first, &bytes, 0), Ok(()));
        assert_eq!(check(&mut g, second, &bytes, 0), Ok(()));
        assert_eq!(check(&mut g, first, &bytes, 1), Err(Replay));
        for id in 2..MAX_OPERATIONS {
            g.seen.insert((id as u128).to_be_bytes(), 100);
        }
        let mut third = second;
        third.evidence.as_mut().unwrap().operation = OperationId([3; 16]);
        assert_eq!(check(&mut g, third, &bytes, 99), Err(Capacity));
        assert_eq!(check(&mut g, first, &bytes, 100), Err(InvalidEvidence));
        assert_eq!(check(&mut g, third, &bytes, 100), Ok(()));
        assert_eq!(g.seen.len(), 2);
        assert_eq!(check(&mut g, second, &bytes, 100), Err(Replay));
        assert_eq!(check(&mut g, first, &bytes, 99), Err(InvalidClock));
    }
}
