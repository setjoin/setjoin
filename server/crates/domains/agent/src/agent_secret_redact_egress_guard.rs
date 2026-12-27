//! Server-side preflight for one supervised run. Serialize observations and
//! sends under one lock and retire the run on state loss or pin rotation.
//! Supply the complete, decoded UTF-8 message before transport encoding.
//! Never split it into independently approved chunks. Only dispatch those
//! exact bytes once, after the normal tool, destination and approval checks.
//!
//! This does no I/O. Keep principals, policies, attempts, payloads, pins and
//! denial details inside the supervisor. Expose only a uniform refusal.
#![forbid(unsafe_code)]

pub use crate::agent_egress_header_strip_guard::{
    Binding, Evidence, Stop, ATTEMPT_SECONDS, MAX_ATTEMPTS,
};
use crate::framing::MAX_ITEM_CONTENT_BYTES;
use setjoin_authz::principals::{AdminPrincipal, UserPrincipal};
use setjoin_contracts::ids::{ActorId, Generation};
use sha2::{digest::CtOutput, Digest as _, Sha256};
use std::collections::BTreeSet;
use std::num::NonZeroUsize;

pub const MAX_PAYLOAD_BYTES: usize = MAX_ITEM_CONTENT_BYTES;
pub const MAX_PINS: usize = 16;
const MAX_HASH_BYTES: usize = 32 * 1024 * 1024;
const POLICY_WRITE: &str = "access.policy_write";

#[derive(Clone, Copy)]
pub enum Channel {
    Tool,
    Webhook,
}

#[derive(Clone, Copy, Eq, PartialEq)]
pub struct Policy {
    pub max_payload_bytes: usize,
    pub allow_tool: bool,
    pub allow_webhook: bool,
    /// Also check for signatures and pins split by ASCII whitespace.
    pub strict_spacing: bool,
    /// Refuse escape sequences that could conceal a second encoding.
    pub strict_encoding: bool,
}

impl Policy {
    fn validate(self, ceiling: Self) -> Result<(), Denial> {
        if !(1..=MAX_PAYLOAD_BYTES).contains(&self.max_payload_bytes)
            || self.max_payload_bytes > ceiling.max_payload_bytes
            || !(self.allow_tool || self.allow_webhook)
            || (self.allow_tool && !ceiling.allow_tool)
            || (self.allow_webhook && !ceiling.allow_webhook)
            || (!self.strict_spacing && ceiling.strict_spacing)
            || (!self.strict_encoding && ceiling.strict_encoding)
        {
            return Err(Denial::InvalidPolicy);
        }
        Ok(())
    }

    fn intersect(self, live: Self) -> Result<Self, Denial> {
        let next = Self {
            max_payload_bytes: self.max_payload_bytes.min(live.max_payload_bytes),
            allow_tool: self.allow_tool && live.allow_tool,
            allow_webhook: self.allow_webhook && live.allow_webhook,
            strict_spacing: self.strict_spacing || live.strict_spacing,
            strict_encoding: self.strict_encoding || live.strict_encoding,
        };
        next.validate(self)?;
        Ok(next)
    }
}

#[derive(Clone, Copy)]
pub struct Live {
    pub binding: Binding,
    pub evidence: Evidence,
    /// Includes current agent grant and operation authorization.
    pub eligible: bool,
    pub policy: Policy,
}

pub struct Request<'a> {
    pub binding: Binding,
    pub channel: Channel,
    /// Fresh server nonce digest and immutable issuance time in Unix seconds.
    pub attempt_sha256: [u8; 32],
    pub issued_at: i64,
    pub payload: &'a [u8],
}

/// SHA-256 over the exact secret bytes. The trusted length permits matching
/// embedded secrets without relying on delimiters or retaining plaintext.
pub struct SecretPin {
    pub byte_len: usize,
    pub sha256: [u8; 32],
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Denial {
    WrongBinding,
    Terminal(Stop),
    Forbidden,
    Quarantined,
    InvalidPolicy,
    InvalidTime,
    InvalidDigest,
    Replay,
    Capacity,
    PayloadLimit,
    Blocked,
}

// Exact security column of admin-identity's private PERM_CLASSES. Shared
// permissions are included. The test below checks cross-family parity.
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
    POLICY_WRITE,
    "exchange.assessment.read",
    "exchange.assessment.decide",
    "exchange.assessment.publish",
];

#[derive(Clone, Copy)]
struct Caller<'a> {
    user: (ActorId, Generation),
    domain: Option<i64>,
    direct: bool,
    admin: (ActorId, Generation),
    admin_scope: Option<i64>,
    roles: usize,
    unconfined: bool,
    global: bool,
    classes: Option<&'a BTreeSet<String>>,
    permissions: &'a BTreeSet<String>,
}

impl Caller<'_> {
    fn require_direct_user(self, binding: Binding) -> Result<(), Denial> {
        if !self.direct
            || self.domain != Some(binding.tenant_id)
            || self.user != (binding.user_id, binding.generation)
        {
            return Err(Denial::Forbidden);
        }
        Ok(())
    }

    fn authorize(self, live: Live) -> Result<(), Denial> {
        self.require_direct_user(live.binding)?;
        if !live.eligible
            || self.admin != self.user
            || self.admin_scope != Some(live.binding.tenant_id)
            || self.roles != 1
            || !self.unconfined
            || self.global
            || self
                .classes
                .is_none_or(|c| c.len() != 1 || !c.contains("security"))
            || self.permissions.len() > SECURITY_PERMISSIONS.len()
            || !self.permissions.contains(POLICY_WRITE)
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

type Fingerprint = CtOutput<Sha256>;

fn nonzero(bytes: [u8; 32]) -> Result<Fingerprint, Denial> {
    let digest = Fingerprint::new(bytes.into());
    if digest == Fingerprint::new([0; 32].into()) {
        return Err(Denial::InvalidDigest);
    }
    Ok(digest)
}

struct Spent {
    key: Fingerprint,
    expires_at: i64,
}

pub struct AgentSecretRedactEgressGuard {
    binding: Binding,
    ceiling: Policy,
    held_floor: Policy,
    terminal: Option<Stop>,
    last_now: i64,
    pins: Vec<(NonZeroUsize, Fingerprint)>,
    spent: Vec<Spent>,
}

impl AgentSecretRedactEgressGuard {
    /// Register once from a complete server inventory. An explicitly empty
    /// inventory keeps every built-in detector enabled.
    pub fn new(binding: Binding, policy: Policy, inventory: &[SecretPin]) -> Result<Self, Denial> {
        if binding.tenant_id <= 0 || binding.run_id == 0 || binding.generation == Generation(0) {
            return Err(Denial::WrongBinding);
        }
        policy.validate(policy)?;
        if inventory.len() > MAX_PINS {
            return Err(Denial::InvalidPolicy);
        }
        let mut pins = Vec::new();
        pins.try_reserve(inventory.len())
            .map_err(|_| Denial::Capacity)?;
        for pin in inventory {
            let len = NonZeroUsize::new(pin.byte_len)
                .filter(|n| n.get() <= MAX_PAYLOAD_BYTES)
                .ok_or(Denial::InvalidPolicy)?;
            let digest = nonzero(pin.sha256)?;
            if pins.iter().any(|(_, prior)| prior == &digest) {
                return Err(Denial::InvalidPolicy);
            }
            pins.push((len, digest));
        }
        // Hash each window just once for all pins of the same byte length.
        pins.sort_unstable_by_key(|(len, _)| *len);
        Ok(Self {
            binding,
            ceiling: policy,
            held_floor: policy,
            terminal: None,
            last_now: 0,
            pins,
            spent: Vec::new(),
        })
    }

    /// Trusted clockless events may strengthen a stop even during an outage.
    pub fn observe(&mut self, live: Live) -> Result<(), Denial> {
        if live.binding != self.binding {
            return Err(Denial::WrongBinding);
        }
        let e = live.evidence;
        let stop = [
            (e.legal_hold, Stop::LegalHold),
            (e.immutable, Stop::Immutable),
            (e.locked, Stop::Locked),
            (e.compromised, Stop::Compromised),
            (e.revoked, Stop::Revoked),
            (e.disabled, Stop::Disabled),
        ]
        .into_iter()
        .find_map(|(present, reason)| present.then_some(reason));
        self.terminal = self.terminal.max(stop);
        match self.terminal {
            Some(reason) => Err(Denial::Terminal(reason)),
            None => Ok(()),
        }
    }

    /// Reacquire sealed authority for each attempt, including retries.
    pub fn authorize(
        &mut self,
        user: &UserPrincipal,
        admin: &AdminPrincipal,
        live: Live,
        request: Request<'_>,
        now: i64,
    ) -> Result<(), Denial> {
        self.check(live, request, now, || Caller {
            user: (user.user(), user.generation()),
            domain: user.domain_id(),
            direct: !user.is_guest()
                && user.impersonator().is_none()
                && user.agent_grant_id().is_none(),
            admin: (admin.actor(), admin.generation()),
            admin_scope: admin.enforced_domain_scope(),
            roles: admin.role_group_ids().len(),
            unconfined: admin.is_unconfined(),
            global: !admin.global_permissions().is_empty(),
            classes: admin.sod_enforced().then(|| admin.active_sod_classes()),
            permissions: admin.permissions(),
        })
    }

    fn check<'a>(
        &mut self,
        live: Live,
        request: Request<'_>,
        now: i64,
        caller: impl FnOnce() -> Caller<'a>,
    ) -> Result<(), Denial> {
        if request.binding != self.binding {
            return Err(Denial::WrongBinding);
        }
        self.observe(live)?;
        caller().authorize(live)?;
        if live.evidence.quarantined {
            return Err(Denial::Quarantined);
        }
        live.policy.validate(self.ceiling)?;
        let next = self.held_floor.intersect(live.policy)?;
        if !(0..=253_402_300_799).contains(&now) || now < self.last_now {
            return Err(Denial::InvalidTime);
        }

        // A valid tightening survives a refused send. Invalid snapshots and
        // clocks must never change policy, advance time or evict replay keys.
        self.held_floor = next;
        self.last_now = now;
        self.spent.retain(|s| now < s.expires_at);
        let allowed = match request.channel {
            Channel::Tool => next.allow_tool,
            Channel::Webhook => next.allow_webhook,
        };
        if !allowed {
            return Err(Denial::Forbidden);
        }
        let key = nonzero(request.attempt_sha256)?;
        if self.spent.iter().any(|s| s.key == key) {
            return Err(Denial::Replay);
        }
        let expires_at = request
            .issued_at
            .checked_add(ATTEMPT_SECONDS)
            .ok_or(Denial::InvalidTime)?;
        if request.issued_at < 0 || request.issued_at > now || expires_at <= now {
            return Err(Denial::InvalidTime);
        }
        if self.spent.len() >= MAX_ATTEMPTS {
            return Err(Denial::Capacity);
        }
        self.scan(request.payload)?;
        self.spent.try_reserve(1).map_err(|_| Denial::Capacity)?;
        self.spent.push(Spent { key, expires_at });
        Ok(())
    }

    fn scan(&self, payload: &[u8]) -> Result<(), Denial> {
        if payload.len() > self.held_floor.max_payload_bytes {
            return Err(Denial::PayloadLimit);
        }
        let text = std::str::from_utf8(payload).map_err(|_| Denial::Blocked)?;
        if text.trim().is_empty()
            || text.chars().any(forbidden)
            || text
                .split(|c: char| !matches!(c, '-' | '.' | '0'..='9'))
                .any(|s| s == "-0.0")
        {
            return Err(Denial::Blocked);
        }
        self.detect(payload)?;
        if self.held_floor.strict_spacing && payload.iter().any(u8::is_ascii_whitespace) {
            let mut compact = Vec::new();
            compact
                .try_reserve(payload.len())
                .map_err(|_| Denial::Capacity)?;
            for &byte in payload {
                if !byte.is_ascii_whitespace() {
                    compact.push(byte);
                }
            }
            self.detect(&compact)?;
        }
        Ok(())
    }

    fn detect(&self, bytes: &[u8]) -> Result<(), Denial> {
        if (self.held_floor.strict_encoding && encoded(bytes)) || signature(bytes) || jwt(bytes) {
            return Err(Denial::Blocked);
        }

        // Bound total hashing work even for many large pins. Check every
        // offset, including overlapping windows and the final possible start.
        let mut remaining = MAX_HASH_BYTES;
        let mut matched = false;
        for group in self.pins.chunk_by(|a, b| a.0 == b.0) {
            let (len, _) = group.first().ok_or(Denial::InvalidPolicy)?;
            let windows = bytes.windows(len.get());
            let cost = windows
                .len()
                .checked_mul(len.get().max(64))
                .ok_or(Denial::Capacity)?;
            remaining = remaining.checked_sub(cost).ok_or(Denial::Capacity)?;
            for candidate in windows {
                let digest = Fingerprint::new(Sha256::digest(candidate));
                for (_, pin) in group {
                    matched |= digest == *pin;
                }
            }
        }
        if matched {
            return Err(Denial::Blocked);
        }
        Ok(())
    }
}

fn forbidden(c: char) -> bool {
    (c.is_control() && !matches!(c, '\n' | '\r' | '\t'))
        || (c.is_whitespace() && !c.is_ascii())
        || matches!(c,
            '\u{ad}' | '\u{34f}' | '\u{600}'..='\u{605}' | '\u{61c}' | '\u{6dd}'
            | '\u{70f}' | '\u{890}'..='\u{891}' | '\u{8e2}'
            | '\u{115f}' | '\u{1160}' | '\u{17b4}'..='\u{17b5}'
            | '\u{180b}'..='\u{180f}' | '\u{200b}'..='\u{200f}'
            | '\u{2028}'..='\u{202e}' | '\u{2060}'..='\u{206f}'
            | '\u{2800}' | '\u{3164}' | '\u{fe00}'..='\u{fe0f}' | '\u{feff}' | '\u{ffa0}'
            | '\u{fff0}'..='\u{fffb}' | '\u{110bd}' | '\u{110cd}'
            | '\u{13430}'..='\u{1343f}' | '\u{1bca0}'..='\u{1bca3}'
            | '\u{1d173}'..='\u{1d17a}' | '\u{e0000}'..='\u{e0fff}'
        )
}

fn encoded(bytes: &[u8]) -> bool {
    bytes.contains(&b'\\')
        || bytes.windows(2).any(|w| w == b"&#")
        || bytes
            .windows(3)
            .any(|w| matches!(w, [b'%', x, y] if x.is_ascii_hexdigit() && y.is_ascii_hexdigit()))
}

// Match even inside a larger value. Preserve case on ambiguous provider
// prefixes so ordinary words such as "Asia" do not trigger a denial.
fn signature(bytes: &[u8]) -> bool {
    // No closing marker required. Covers encrypted, algorithm-specific and
    // OpenSSH labels without treating a certificate alone as a private key.
    if bytes
        .windows(10)
        .any(|w| w.eq_ignore_ascii_case(b"-----begin"))
        && bytes.windows(7).any(|w| w.eq_ignore_ascii_case(b"private"))
    {
        return true;
    }
    if bytes
        .windows(4)
        .any(|w| matches!(w, b"AKIA" | b"ASIA" | b"AIza"))
        || bytes.windows(3).any(|w| w == b"SG.")
    {
        return true;
    }
    const MARKERS: &[&[u8]] = &[
        b"bearer",
        b"sja_",
        b"sk-",
        b"sk_live_",
        b"sk_test_",
        b"rk_live_",
        b"rk_test_",
        b"ghp_",
        b"gho_",
        b"ghu_",
        b"ghs_",
        b"ghr_",
        b"github_pat_",
        b"glpat-",
        b"xoxb-",
        b"xoxp-",
        b"xoxa-",
        b"xoxr-",
        b"xoxs-",
        b"npm_",
        b"pypi-",
        b"hf_",
    ];
    MARKERS.iter().any(|marker| {
        bytes
            .windows(marker.len())
            .any(|w| w.eq_ignore_ascii_case(marker))
    })
}

// Deliberately conservative. Three nonempty base64url segments also cover
// some dotted names and version strings. Never decode or trust the claims.
fn jwt(bytes: &[u8]) -> bool {
    let mut segment = false;
    let mut dots = 0u8;
    for &byte in bytes {
        if byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'_') {
            if dots == 2 {
                return true;
            }
            segment = true;
        } else if byte == b'.' && segment {
            dots = dots.saturating_add(1);
            segment = false;
        } else {
            segment = false;
            dots = 0;
        }
    }
    false
}

#[cfg(test)]
mod tests {
    use super::*;
    use Denial::*;
    type Guard = AgentSecretRedactEgressGuard;

    const POLICY: Policy = Policy {
        max_payload_bytes: MAX_PAYLOAD_BYTES,
        allow_tool: true,
        allow_webhook: true,
        strict_spacing: false,
        strict_encoding: false,
    };

    fn binding() -> Binding {
        Binding {
            tenant_id: 7,
            run_id: 23,
            user_id: ActorId::new(8).unwrap(),
            generation: Generation(3),
        }
    }

    fn live() -> Live {
        Live {
            binding: binding(),
            evidence: Evidence::default(),
            eligible: true,
            policy: POLICY,
        }
    }

    fn request(payload: &[u8]) -> Request<'_> {
        Request {
            binding: binding(),
            channel: Channel::Tool,
            attempt_sha256: [1; 32],
            issued_at: 0,
            payload,
        }
    }

    fn guard() -> Guard {
        Guard::new(binding(), POLICY, &[]).unwrap()
    }

    fn caller<'a>(permissions: &'a BTreeSet<String>, classes: &'a BTreeSet<String>) -> Caller<'a> {
        let b = binding();
        Caller {
            user: (b.user_id, b.generation),
            domain: Some(b.tenant_id),
            direct: true,
            admin: (b.user_id, b.generation),
            admin_scope: Some(b.tenant_id),
            roles: 1,
            unconfined: true,
            global: false,
            classes: Some(classes),
            permissions,
        }
    }

    fn check(g: &mut Guard, l: Live, r: Request<'_>, now: i64) -> Result<(), Denial> {
        let permissions = BTreeSet::from([POLICY_WRITE.into()]);
        let classes = BTreeSet::from(["security".into()]);
        g.check(l, r, now, || caller(&permissions, &classes))
    }

    #[test]
    fn permission_projection_matches_the_entire_security_column() {
        let (_, source) = include_str!("../../admin-identity/src/roles.rs")
            .split_once("const PERM_CLASSES:")
            .unwrap();
        let (rows, _) = source.split_once("];").unwrap();
        let expected: BTreeSet<_> = rows
            .lines()
            .filter_map(|row| row.split_once(", &["))
            .filter(|(_, classes)| classes.contains("\"security\""))
            .map(|(key, _)| key.split('"').nth(1).unwrap())
            .collect();
        assert_eq!(expected.len(), SECURITY_PERMISSIONS.len());
        let permissions = expected.into_iter().map(str::to_owned).collect();
        let classes = BTreeSet::from(["security".into()]);
        assert_eq!(caller(&permissions, &classes).authorize(live()), Ok(()));
    }

    #[test]
    fn foreign_bindings_neither_install_nor_disclose_stops() {
        let b = binding();
        for bad in [
            Binding { tenant_id: 0, ..b },
            Binding { run_id: 0, ..b },
            Binding {
                generation: Generation(0),
                ..b
            },
        ] {
            assert_eq!(Guard::new(bad, POLICY, &[]).err(), Some(WrongBinding));
        }
        let mut stopped = live();
        stopped.evidence.revoked = true;
        stopped.evidence.quarantined = true;
        for foreign in [
            Binding { tenant_id: 1, ..b },
            Binding { run_id: 1, ..b },
            Binding {
                user_id: ActorId::new(1).unwrap(),
                ..b
            },
            Binding {
                generation: Generation(1),
                ..b
            },
        ] {
            let mut g = guard();
            let other = Live {
                binding: foreign,
                ..stopped
            };
            let wrong = || Request {
                binding: foreign,
                ..request(b"")
            };
            assert_eq!(
                g.check(stopped, wrong(), -1, || unreachable!()),
                Err(WrongBinding)
            );
            assert_eq!(g.observe(other), Err(WrongBinding));
            assert_eq!(g.observe(live()), Ok(()));
            assert_eq!(
                g.check(stopped, request(b""), -1, || unreachable!()),
                Err(Terminal(Stop::Revoked))
            );
            assert_eq!(
                g.check(live(), wrong(), 0, || unreachable!()),
                Err(WrongBinding)
            );
            assert_eq!(
                g.check(other, request(b""), 0, || unreachable!()),
                Err(WrongBinding)
            );
        }
    }

    #[test]
    fn clockless_stops_only_upgrade() {
        let mut g = guard();
        let mut l = live();
        l.eligible = false;
        l.policy.max_payload_bytes = 0;
        l.evidence.disabled = true;
        assert_eq!(g.observe(l), Err(Terminal(Stop::Disabled)));
        l.evidence.revoked = true;
        assert_eq!(g.observe(l), Err(Terminal(Stop::Revoked)));
        l.evidence.compromised = true;
        assert_eq!(g.observe(l), Err(Terminal(Stop::Compromised)));
        assert_eq!(g.observe(live()), Err(Terminal(Stop::Compromised)));
        l.evidence.locked = true;
        assert_eq!(g.observe(l), Err(Terminal(Stop::Locked)));
        l.evidence.immutable = true;
        assert_eq!(g.observe(l), Err(Terminal(Stop::Immutable)));
        l.evidence.legal_hold = true;
        assert_eq!(g.observe(l), Err(Terminal(Stop::LegalHold)));
        assert_eq!(g.observe(live()), Err(Terminal(Stop::LegalHold)));
    }

    #[test]
    fn authorization_precedes_quarantine_policy_clock_and_content() {
        let mut g = guard();
        let mut l = live();
        l.policy.max_payload_bytes = 0;
        let permissions = BTreeSet::from([POLICY_WRITE.into()]);
        let classes = BTreeSet::from(["security".into()]);
        let extra = BTreeSet::from(["security".into(), "audit".into()]);
        let wrong_class = BTreeSet::from(["audit".into()]);
        let read_only = BTreeSet::from(["access.policy_read".into()]);
        let good = caller(&permissions, &classes);
        for quarantined in [true, false] {
            l.evidence.quarantined = quarantined;
            for bad in [
                Caller {
                    direct: false,
                    ..good
                },
                Caller {
                    user: (good.user.0, Generation(2)),
                    ..good
                },
                Caller {
                    admin: (ActorId::new(1).unwrap(), good.user.1),
                    ..good
                },
                Caller {
                    domain: None,
                    ..good
                },
                Caller {
                    domain: Some(2),
                    ..good
                },
                Caller {
                    admin_scope: None,
                    ..good
                },
                Caller {
                    admin_scope: Some(2),
                    ..good
                },
                Caller { roles: 0, ..good },
                Caller { roles: 2, ..good },
                Caller {
                    unconfined: false,
                    ..good
                },
                Caller {
                    global: true,
                    ..good
                },
                Caller {
                    classes: None,
                    ..good
                },
                Caller {
                    classes: Some(&extra),
                    ..good
                },
                Caller {
                    classes: Some(&wrong_class),
                    ..good
                },
                Caller {
                    permissions: &read_only,
                    ..good
                },
            ] {
                assert_eq!(g.check(l, request(b""), -1, || bad), Err(Forbidden));
            }
            for invalid in [
                "users.impersonate",
                "access.policy_write.extra",
                "audit.read",
                "*",
            ] {
                let perms = BTreeSet::from([POLICY_WRITE.into(), invalid.into()]);
                assert_eq!(
                    g.check(l, request(b""), -1, || caller(&perms, &classes)),
                    Err(Forbidden)
                );
            }
            assert_eq!(
                check(
                    &mut g,
                    Live {
                        eligible: false,
                        ..l
                    },
                    request(b""),
                    -1
                ),
                Err(Forbidden)
            );
            let denial = if quarantined {
                Quarantined
            } else {
                InvalidPolicy
            };
            assert_eq!(check(&mut g, l, request(b""), -1), Err(denial));
        }
        assert_eq!(check(&mut g, live(), request(b"ok"), 0), Ok(()));
    }

    #[test]
    fn issuance_ceiling_rejects_expansion_and_relaxed_scanning() {
        let ceiling = Policy {
            max_payload_bytes: 8,
            allow_tool: false,
            strict_encoding: true,
            strict_spacing: true,
            ..POLICY
        };
        let mut g = Guard::new(binding(), ceiling, &[]).unwrap();
        let hook = || Request {
            channel: Channel::Webhook,
            ..request(b"ok")
        };
        for policy in [
            Policy {
                max_payload_bytes: 9,
                ..ceiling
            },
            Policy {
                allow_tool: true,
                ..ceiling
            },
            Policy {
                allow_webhook: false,
                ..ceiling
            },
            Policy {
                strict_encoding: false,
                ..ceiling
            },
            Policy {
                strict_spacing: false,
                ..ceiling
            },
        ] {
            assert_eq!(
                check(&mut g, Live { policy, ..live() }, hook(), 1),
                Err(InvalidPolicy)
            );
        }
        assert_eq!(
            check(
                &mut g,
                Live {
                    policy: ceiling,
                    ..live()
                },
                hook(),
                0
            ),
            Ok(())
        );
    }

    #[test]
    fn stale_snapshots_cannot_relax_even_a_refused_attempt() {
        let mut g = guard();
        let mut tight = live();
        tight.policy.max_payload_bytes = 10;
        tight.policy.allow_webhook = false;
        tight.policy.strict_spacing = true;
        tight.policy.strict_encoding = true;
        let oversized = request(b"01234567890");
        assert_eq!(check(&mut g, tight, oversized, 4), Err(PayloadLimit));
        assert_eq!(
            check(&mut g, live(), request(b"01234567890"), 5),
            Err(PayloadLimit)
        );
        let hook = Request {
            channel: Channel::Webhook,
            ..request(b"ok")
        };
        assert_eq!(check(&mut g, live(), hook, 5), Err(Forbidden));
        for payload in ["s k -", "%73", "\\u0073", "&#115;"] {
            assert_eq!(
                check(&mut g, live(), request(payload.as_bytes()), 5),
                Err(Blocked)
            );
        }
        assert_eq!(check(&mut g, live(), request(b"0123456789"), 5), Ok(()));
        assert!(g.held_floor == tight.policy);
    }

    #[test]
    fn disjoint_policy_invalid_limits_and_bad_clocks_preserve_all_state() {
        let mut g = guard();
        let mut first = live();
        first.policy.allow_webhook = false;
        assert_eq!(check(&mut g, first, request(b"ok"), 2), Ok(()));
        let mut bad = live();
        bad.policy.allow_tool = false;
        bad.policy.max_payload_bytes = 1;
        bad.policy.strict_spacing = true;
        assert_eq!(
            check(&mut g, bad, request(b"x"), ATTEMPT_SECONDS),
            Err(InvalidPolicy)
        );
        bad.policy.allow_tool = true;
        for now in [-1, 1, i64::MAX] {
            assert_eq!(check(&mut g, bad, request(b"x"), now), Err(InvalidTime));
        }
        for cap in [0, MAX_PAYLOAD_BYTES + 1, usize::MAX] {
            bad.policy.max_payload_bytes = cap;
            assert_eq!(
                check(&mut g, bad, request(b"x"), ATTEMPT_SECONDS),
                Err(InvalidPolicy)
            );
        }
        assert!(g.held_floor == first.policy);
        assert_eq!(g.last_now, 2);
        assert_eq!(g.spent.len(), 1);
        assert_eq!(check(&mut g, first, request(b"ok"), 2), Err(Replay));
        let next = Request {
            attempt_sha256: [2; 32],
            ..request(b"ok")
        };
        assert_eq!(check(&mut g, first, next, 2), Ok(()));
    }

    #[test]
    fn replay_keys_are_independent_and_expire_individually() {
        let mut g = guard();
        let attempt = |id: usize, issued_at| {
            let mut key = [0; 32];
            key[..8].copy_from_slice(&u64::try_from(id).unwrap().to_be_bytes());
            Request {
                attempt_sha256: key,
                issued_at,
                ..request(b"ok")
            }
        };
        assert_eq!(check(&mut g, live(), attempt(0, 0), 0), Err(InvalidDigest));
        for invalid in [-1, 2, i64::MAX] {
            assert_eq!(
                check(&mut g, live(), attempt(1, invalid), 1),
                Err(InvalidTime)
            );
        }
        for id in 1..=MAX_ATTEMPTS {
            assert_eq!(
                check(&mut g, live(), attempt(id, i64::from(id != 1)), 1),
                Ok(())
            );
        }
        let fresh = MAX_ATTEMPTS + 1;
        assert_eq!(check(&mut g, live(), attempt(fresh, 1), 1), Err(Capacity));
        assert_eq!(
            check(&mut g, live(), attempt(1, 0), ATTEMPT_SECONDS),
            Err(InvalidTime)
        );
        assert_eq!(
            check(&mut g, live(), attempt(2, 1), ATTEMPT_SECONDS),
            Err(Replay)
        );
        assert_eq!(
            check(&mut g, live(), attempt(fresh, 1), ATTEMPT_SECONDS),
            Ok(())
        );
        assert_eq!(g.spent.len(), MAX_ATTEMPTS);
    }

    #[test]
    fn built_in_detectors_return_only_a_uniform_refusal() {
        let mut g = guard();
        for marker in [
            "-----BEGIN PRIVATE KEY-----",
            "-----BEGIN RSA PRIVATE KEY-----",
            "-----BEGIN EC PRIVATE KEY-----",
            "-----BEGIN OPENSSH PRIVATE KEY-----",
            "-----BEGIN ENCRYPTED PRIVATE KEY-----",
            "authorization: bEaReR\t",
            "one.t_wo.th-ree",
            "sk-",
            "sk_live_",
            "ghp_",
            "github_pat_",
            "glpat-",
            "AKIA",
            "ASIA",
            "AIza",
            "xoxb-",
            "sja_",
            "hf_",
            "npm_",
        ] {
            let payload = format!("field=[{marker}sample]");
            assert_eq!(
                check(&mut g, live(), request(payload.as_bytes()), 0),
                Err(Blocked)
            );
        }
        assert!(g.spent.is_empty());
        assert_eq!(g.scan(b"Asia: -----BEGIN CERTIFICATE-----"), Ok(()));
        assert_eq!(
            check(&mut g, live(), request("Résumé\n完成".as_bytes()), 0),
            Ok(())
        );
    }

    fn pin(sample: &[u8]) -> SecretPin {
        SecretPin {
            byte_len: sample.len(),
            sha256: Sha256::digest(sample).into(),
        }
    }

    #[test]
    fn exact_pin_matches_at_any_offset_without_token_boundaries() {
        let g = Guard::new(
            binding(),
            POLICY,
            &[pin(b"other"), pin(b"unused"), pin(b"aba !")],
        )
        .unwrap();
        assert_eq!(g.scan(b"other"), Err(Blocked));
        assert_eq!(g.scan(b"unused"), Err(Blocked));
        for input in ["aba !", "aba !suffix", "ababa !", "xxaba !xx"] {
            assert_eq!(g.scan(input.as_bytes()), Err(Blocked));
        }
        assert_eq!(g.scan(b"aba"), Ok(()));
        assert_eq!(g.scan(b"abA !"), Ok(()));
        let strict = Policy {
            strict_spacing: true,
            ..POLICY
        };
        let g = Guard::new(binding(), strict, &[pin(b"abc")]).unwrap();
        assert_eq!(g.scan(b"a b\tc"), Err(Blocked));
    }

    #[test]
    fn invalid_pin_inventory_and_excessive_hash_work_fail_closed() {
        for byte_len in [0, MAX_PAYLOAD_BYTES + 1, usize::MAX] {
            let invalid = SecretPin {
                byte_len,
                sha256: [1; 32],
            };
            assert_eq!(
                Guard::new(binding(), POLICY, &[invalid]).err(),
                Some(InvalidPolicy)
            );
        }
        let invalid = SecretPin {
            byte_len: 1,
            sha256: [0; 32],
        };
        assert_eq!(
            Guard::new(binding(), POLICY, &[invalid]).err(),
            Some(InvalidDigest)
        );
        let duplicate = [pin(b"x"), pin(b"x")];
        assert_eq!(
            Guard::new(binding(), POLICY, &duplicate).err(),
            Some(InvalidPolicy)
        );
        let many: Vec<_> = (0..=MAX_PINS).map(|_| pin(b"x")).collect();
        assert_eq!(
            Guard::new(binding(), POLICY, &many).err(),
            Some(InvalidPolicy)
        );
        let g = Guard::new(binding(), POLICY, &[pin(&[b'a'; 2048])]).unwrap();
        assert_eq!(g.scan(&vec![b'a'; MAX_PAYLOAD_BYTES]), Err(Capacity));
    }

    #[test]
    fn byte_limits_and_invisible_text_fail_closed() {
        let g = guard();
        assert_eq!(g.scan(&vec![b'a'; MAX_PAYLOAD_BYTES]), Ok(()));
        assert_eq!(
            g.scan(&vec![b'a'; MAX_PAYLOAD_BYTES + 1]),
            Err(PayloadLimit)
        );
        assert_eq!(g.scan(&[0xff]), Err(Blocked));
        for input in ["", "\r\n ", "-0.0", r#"{"n":-0.0}"#] {
            assert_eq!(g.scan(input.as_bytes()), Err(Blocked));
        }
        for c in [
            '\0',
            '\u{c}',
            '\u{a0}',
            '\u{34f}',
            '\u{2003}',
            '\u{200b}',
            '\u{202e}',
            '\u{115f}',
            '\u{1160}',
            '\u{3164}',
            '\u{ffa0}',
            '\u{fe00}',
            '\u{fe0f}',
            '\u{e0100}',
            '\u{e01ef}',
        ] {
            assert_eq!(g.scan(format!("a{c}b").as_bytes()), Err(Blocked));
        }
    }
}
