//! Offline admission for one transport rule's SMTP MAIL FROM rewrites.
//! Serialize checks and observations through one guard per binding and retain
//! its clock, restrictions, stops and replay history across delivery retries.
//! A denial stops the rewrite. Never rewrite a null reverse path or use a
//! header as evidence of the original envelope.
//!
//! The trusted transport signs only the output of the SMTP SRS codec, using
//! a dedicated per-tenant admission key. Its full HMAC covers the delivery,
//! rule and exact envelope pair, independently of the short bounce address
//! tag verified by SMTP. Key replacement requires a new generation.
#![forbid(unsafe_code)]

use crate::authority::PIPELINE;
use crate::sender_domain_guard::{DomainRule, Policy as DomainPolicy, MAX_DOMAINS};
use setjoin_authz::principals::{AdminPrincipal, UserPrincipal};
use setjoin_contracts::ids::{ActorId, Generation, MessageId};
use sha2::{digest::CtOutput, Digest, Sha256};
use std::collections::{BTreeSet, HashMap};
use std::net::IpAddr;

const MAX_UNIX_SECONDS: i64 = 253_402_300_799;
pub const MAX_TTL_SECONDS: i64 = 21 * 86_400;
pub const MAX_REPLAYS: usize = 4096;

#[derive(Clone, Copy, Eq, PartialEq)]
pub struct Binding {
    pub tenant_id: i64,
    pub rule_id: i64,
    pub generation: Generation,
}

/// Complete server-verified tenant and SRS return domains for this rule.
/// Each subdomain needs its own exact entry. Never take this list from the rule author.
#[derive(Clone, Copy)]
pub struct Policy<'a> {
    pub binding: Binding,
    pub verified_domains: &'a [&'a str],
    pub max_ttl_seconds: i64,
}

#[derive(Clone, Copy, Eq, PartialEq)]
pub enum State {
    Enabled,
    Quarantined,
    Revoked,
    Disabled,
    Compromised,
}

/// Report known fences even if the rest of the authority read failed.
#[derive(Clone, Copy)]
pub struct Snapshot<'a> {
    pub binding: Binding,
    pub state: Option<State>,
    pub legal_hold: bool,
    pub immutable: bool,
    pub locked: bool,
    pub policy: Option<Policy<'a>>,
}

/// Supply the actual delivery identity and bare SMTP paths. The admission
/// HMAC-SHA-256 input is "setjoin-srs-admission-v1\0", then tenant, rule,
/// generation, message, issued_at and ttl_seconds (each 8 bytes, big endian),
/// then original_sender, a NUL separator and rewritten_sender, byte for byte.
#[derive(Clone, Copy)]
pub struct Request<'a> {
    pub binding: Binding,
    pub message_id: MessageId,
    pub original_sender: &'a str,
    pub rewritten_sender: &'a str,
    /// Unix seconds of initial issue, preserved on a second hop.
    pub issued_at: i64,
    pub ttl_seconds: i64,
    pub srs_hmac: [u8; 32],
}

/// Only closed, content-free reasons leave the guard.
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
    NotEnabled,
    InvalidPolicy,
    InvalidClock,
    InvalidSender,
    DomainDenied,
    InvalidSrs,
    InvalidTag,
    InvalidTtl,
    Expired,
    Replay,
    Capacity,
}

// Exact system column of admin-identity's private PERM_CLASSES, including
// shared reads. A catalog parity test below checks both directions.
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
    unconfined: bool,
    roles: usize,
    global_pipeline: bool,
    classes: Option<&'a BTreeSet<String>>,
    permissions: &'a BTreeSet<String>,
}

impl Access<'_> {
    fn require_direct_user(self, tenant: i64) -> Result<(), Denial> {
        let [permission] = PIPELINE;
        if self.user.1 == Generation(0)
            || self.user != self.admin
            || self.domain != Some(tenant)
            || !self.direct
            // A union can splice an OU-only grant onto an unrestricted role.
            || self.admin_scope != Some(tenant)
            || self.roles != 1
            || !self.unconfined
            || self.global_pipeline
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

fn valid_domain(tenant: i64, name: &str) -> bool {
    if name.len() > 253 {
        return false;
    }
    // Exclude dotted IPv4 and mapped forms first. The shared DNS grammar
    // rejects IPv6 punctuation and WHATWG numeric aliases before authz
    // applies the url::Host::parse special-host grammar.
    if name
        .parse::<IpAddr>()
        .is_ok_and(|ip| ip.to_canonical().is_ipv4())
    {
        return false;
    }
    DomainPolicy::new(tenant, &[DomainRule::Exact(name)], &[], &[]).is_ok()
}

impl Policy<'_> {
    fn validate(self, binding: Binding, ttl_limit: i64) -> Result<(), Denial> {
        if self.binding != binding
            || !(1..=ttl_limit).contains(&self.max_ttl_seconds)
            || !(1..=MAX_DOMAINS).contains(&self.verified_domains.len())
        {
            return Err(Denial::InvalidPolicy);
        }
        for (i, &domain) in self.verified_domains.iter().enumerate() {
            if !valid_domain(binding.tenant_id, domain)
                || self
                    .verified_domains
                    .iter()
                    .take(i)
                    .any(|d| d.eq_ignore_ascii_case(domain))
            {
                return Err(Denial::InvalidPolicy);
            }
        }
        Ok(())
    }

    fn contains(self, domain: &str) -> bool {
        self.verified_domains
            .iter()
            .any(|d| d.eq_ignore_ascii_case(domain))
    }
}

struct Floor<'a> {
    domains: Vec<&'a str>,
    max_ttl_seconds: i64,
}

pub struct Guard<'a> {
    binding: Binding,
    key: &'a [u8; 32],
    ceiling: Policy<'a>,
    held_floor: Floor<'a>,
    terminal: Option<Denial>,
    last_now: Option<i64>,
    used: HashMap<MessageId, i64>,
}

impl<'a> Guard<'a> {
    pub fn new(binding: Binding, ceiling: Policy<'a>, key: &'a [u8; 32]) -> Result<Self, Denial> {
        if binding.tenant_id <= 0 || binding.rule_id <= 0 || binding.generation == Generation(0) {
            return Err(Denial::InvalidBinding);
        }
        ceiling.validate(binding, MAX_TTL_SECONDS)?;
        if digest(*key) == digest([0; 32]) {
            return Err(Denial::InvalidPolicy);
        }
        let mut domains = Vec::new();
        domains
            .try_reserve_exact(ceiling.verified_domains.len())
            .map_err(|_| Denial::Capacity)?;
        domains.extend_from_slice(ceiling.verified_domains);
        Ok(Self {
            binding,
            key,
            ceiling,
            held_floor: Floor {
                domains,
                max_ttl_seconds: ceiling.max_ttl_seconds,
            },
            terminal: None,
            last_now: None,
            used: HashMap::new(),
        })
    }

    /// Clockless lifecycle feed. Only stronger evidence supersedes a stop.
    /// Quarantine is reversible and is disclosed only after authorization.
    pub fn observe(&mut self, live: &Snapshot<'_>) -> Result<(), Denial> {
        if live.binding != self.binding {
            return Err(Denial::InvalidBinding);
        }
        for (present, reason) in [
            (live.legal_hold, Denial::LegalHold),
            (live.immutable, Denial::Immutable),
            (live.locked, Denial::Locked),
            (live.state == Some(State::Compromised), Denial::Compromised),
            (live.state == Some(State::Disabled), Denial::Disabled),
            (live.state == Some(State::Revoked), Denial::Revoked),
        ] {
            if present || self.terminal == Some(reason) {
                self.terminal = Some(reason);
                return Err(reason);
            }
        }
        Ok(())
    }

    /// Use fresh sealed principals from the same admission and trusted Unix seconds.
    /// Success consumes one rewrite for this message through the proof's expiry.
    pub fn check(
        &mut self,
        user: &UserPrincipal,
        admin: &AdminPrincipal,
        live: &Snapshot<'_>,
        request: Request<'_>,
        now: i64,
    ) -> Result<(), Denial> {
        self.check_with(live, request, now, |tenant| {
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
                global_pipeline: admin.global_any(&PIPELINE),
                classes: admin.sod_enforced().then(|| admin.active_sod_classes()),
                permissions: admin.permissions(),
            }
            .require_direct_user(tenant)
        })
    }

    fn check_with(
        &mut self,
        live: &Snapshot<'_>,
        request: Request<'_>,
        now: i64,
        authorize: impl FnOnce(i64) -> Result<(), Denial>,
    ) -> Result<(), Denial> {
        if request.binding != self.binding {
            return Err(Denial::InvalidBinding);
        }
        self.observe(live)?;
        authorize(self.binding.tenant_id)?;
        match live.state {
            Some(State::Enabled) => {}
            Some(State::Quarantined) => return Err(Denial::Quarantined),
            _ => return Err(Denial::NotEnabled),
        }
        if !(0..=MAX_UNIX_SECONDS).contains(&now) || self.last_now.is_some_and(|last| now < last) {
            return Err(Denial::InvalidClock);
        }
        let policy = live.policy.ok_or(Denial::InvalidPolicy)?;
        policy.validate(self.binding, self.ceiling.max_ttl_seconds)?;
        let floor = &mut self.held_floor;
        if policy
            .verified_domains
            .iter()
            .any(|d| !self.ceiling.contains(d))
            || !floor.domains.iter().any(|d| policy.contains(d))
        {
            return Err(Denial::InvalidPolicy);
        }

        // Commit only a nonempty intersection. Valid restrictions survive a
        // refused message, and expiration is safe only under the committed clock.
        floor.domains.retain(|d| policy.contains(d));
        floor.max_ttl_seconds = floor.max_ttl_seconds.min(policy.max_ttl_seconds);
        self.last_now = Some(now);
        self.used.retain(|_, end| *end > now);

        let end = request.verify(floor, self.key, now)?;
        if self.used.contains_key(&request.message_id) {
            return Err(Denial::Replay);
        }
        if self.used.len() >= MAX_REPLAYS {
            return Err(Denial::Capacity);
        }
        self.used.try_reserve(1).map_err(|_| Denial::Capacity)?;
        self.used.insert(request.message_id, end);
        Ok(())
    }
}

fn digest(bytes: [u8; 32]) -> CtOutput<Sha256> {
    CtOutput::new(bytes.into())
}

impl Request<'_> {
    fn verify(self, floor: &Floor<'_>, key: &[u8; 32], now: i64) -> Result<i64, Denial> {
        if !(0..=now).contains(&self.issued_at)
            || !(1..=floor.max_ttl_seconds).contains(&self.ttl_seconds)
        {
            return Err(Denial::InvalidTtl);
        }
        let end = self
            .issued_at
            .checked_add(self.ttl_seconds)
            .filter(|&t| t <= MAX_UNIX_SECONDS)
            .ok_or(Denial::InvalidTtl)?;
        if now >= end {
            return Err(Denial::Expired);
        }
        let tenant = self.binding.tenant_id;
        let (local, source) = mailbox(tenant, self.original_sender)?;
        let (rewrite, target) = mailbox(tenant, self.rewritten_sender)?;
        if source.eq_ignore_ascii_case(target)
            || !floor.domains.iter().any(|d| d.eq_ignore_ascii_case(target))
        {
            return Err(Denial::DomainDenied);
        }
        let supplied = digest(self.srs_hmac);
        if (supplied == digest([0; 32])) | (supplied != self.mac(key)) {
            return Err(Denial::InvalidTag);
        }
        check_path(tenant, local, source, rewrite, target, self.issued_at)?;
        Ok(end)
    }

    // RFC 2104, fixed 32-byte key and SHA-256's 64-byte block. The two
    // variable fields are bounded ASCII paths and cannot contain NUL.
    fn mac(self, key: &[u8; 32]) -> CtOutput<Sha256> {
        let pad = |byte| {
            let mut block = [byte; 64];
            for (slot, k) in block.iter_mut().zip(key) {
                *slot ^= k;
            }
            block
        };
        let inner = Sha256::new()
            .chain_update(pad(0x36))
            .chain_update(b"setjoin-srs-admission-v1\0")
            .chain_update(self.binding.tenant_id.to_be_bytes())
            .chain_update(self.binding.rule_id.to_be_bytes())
            .chain_update(self.binding.generation.0.to_be_bytes())
            .chain_update(self.message_id.get().to_be_bytes())
            .chain_update(self.issued_at.to_be_bytes())
            .chain_update(self.ttl_seconds.to_be_bytes())
            .chain_update(self.original_sender.as_bytes())
            .chain_update([0])
            .chain_update(self.rewritten_sender.as_bytes())
            .finalize();
        CtOutput::new(
            Sha256::new()
                .chain_update(pad(0x5c))
                .chain_update(inner)
                .finalize(),
        )
    }
}

// ASCII dot-atoms only. No trimming, normalization, header syntax or null paths.
fn mailbox(tenant: i64, path: &str) -> Result<(&str, &str), Denial> {
    if path.len() > 254 {
        return Err(Denial::InvalidSender);
    }
    let (local, domain) = path.split_once('@').ok_or(Denial::InvalidSender)?;
    if !valid_local(local) || !valid_domain(tenant, domain) {
        return Err(Denial::InvalidSender);
    }
    Ok((local, domain))
}

fn valid_local(local: &str) -> bool {
    local.len() <= 64
        && local.split('.').all(|atom| {
            !atom.is_empty()
                && atom
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || b"!#$%&'*+-/=?^_`{|}~".contains(&b))
        })
}

fn reserved(local: &str) -> bool {
    local
        .get(..3)
        .is_some_and(|s| s.eq_ignore_ascii_case("SRS"))
        && local.as_bytes().get(3).is_some_and(u8::is_ascii_digit)
        && matches!(local.as_bytes().get(4), None | Some(b'=' | b'+' | b'-'))
}

fn field(value: &str) -> Result<(&str, &str), Denial> {
    value.split_once('=').ok_or(Denial::InvalidSrs)
}

fn valid_tag(tag: &str) -> bool {
    // All 'A' is the Base64 representation of a zero digest.
    tag.bytes().any(|b| b != b'A')
        && tag
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'+' | b'/'))
}

// Check the SMTP codec's "=" profile. A second hop must preserve the first
// forwarder's entire tail. Never treat an arbitrary tenant mailbox as SRS.
fn check_path(
    tenant: i64,
    local: &str,
    source: &str,
    rewrite: &str,
    target: &str,
    issued_at: i64,
) -> Result<(), Denial> {
    let (version, rest) = field(rewrite)?;
    let (tag, body) = field(rest)?;
    if tag.len() != 16 || !valid_tag(tag) {
        return Err(Denial::InvalidSrs);
    }
    let original = match version {
        "SRS0" => body,
        "SRS1" => {
            let (previous, tail) = body.split_once("==").ok_or(Denial::InvalidSrs)?;
            let (prior_tag, original) = field(tail)?;
            if previous != source
                || local.strip_prefix("SRS0=") != Some(tail)
                || prior_tag.len() < 4
                || !valid_tag(prior_tag)
            {
                return Err(Denial::InvalidSrs);
            }
            original
        }
        _ => return Err(Denial::InvalidSrs),
    };
    let (stamp, origin) = field(original)?;
    let (domain, user) = field(origin)?;
    if reserved(user)
        || domain.eq_ignore_ascii_case(target)
        || (version == "SRS0" && (domain != source || user != local))
        || (version == "SRS1"
            && (domain.eq_ignore_ascii_case(source)
                || !valid_domain(tenant, domain)
                || !valid_local(user)))
    {
        return Err(Denial::InvalidSrs);
    }
    // TT represents the low ten bits of the authenticated UTC issue day.
    let day = usize::try_from(issued_at / 86_400).map_err(|_| Denial::InvalidSrs)?;
    let alphabet = b"ABCDEFGHIJKLMNOPQRSTUVWXYZ234567";
    if stamp.len() != 2
        || stamp.as_bytes().first() != alphabet.get((day >> 5) & 31)
        || stamp.as_bytes().last() != alphabet.get(day & 31)
    {
        return Err(Denial::InvalidSrs);
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use Denial::*;

    const BINDING: Binding = Binding {
        tenant_id: 7,
        rule_id: 41,
        generation: Generation(3),
    };
    const KEY: [u8; 32] = [0x42; 32];
    const POLICY: Policy<'static> = Policy {
        binding: BINDING,
        verified_domains: &["fwd.test", "alt.test"],
        max_ttl_seconds: 120,
    };
    const LIVE: Snapshot<'static> = Snapshot {
        binding: BINDING,
        policy: Some(POLICY),
        state: Some(State::Enabled),
        legal_hold: false,
        immutable: false,
        locked: false,
    };

    fn guard() -> Guard<'static> {
        Guard::new(BINDING, POLICY, &KEY).unwrap()
    }

    fn request() -> Request<'static> {
        Request {
            binding: BINDING,
            message_id: MessageId::new(11).unwrap(),
            original_sender: "a+1@src.test",
            rewritten_sender: "SRS0=Abcd0123456789+/=AA=src.test=a+1@fwd.test",
            issued_at: 10,
            ttl_seconds: 60,
            // Independent HMAC-SHA-256 fixture for the documented transcript.
            srs_hmac: [
                0x0f, 0xe4, 0x39, 0xac, 0xf0, 0x64, 0x0d, 0x08, 0x0c, 0x31, 0xba, 0x41, 0x3f, 0x48,
                0xe1, 0x96, 0x33, 0xa5, 0x5f, 0x6d, 0x48, 0x36, 0x62, 0x3f, 0x1c, 0xff, 0xd7, 0x20,
                0x9b, 0x05, 0x6f, 0xa1,
            ],
        }
    }

    fn signed(mut req: Request<'_>) -> Request<'_> {
        req.srs_hmac = req.mac(&KEY).into_bytes().into();
        req
    }

    fn allow(tenant: i64) -> Result<(), Denial> {
        assert_eq!(tenant, BINDING.tenant_id);
        Ok(())
    }

    #[test]
    fn exact_system_catalog() {
        let (_, source) = include_str!("../../admin-identity/src/roles.rs")
            .split_once("const PERM_CLASSES:")
            .unwrap();
        let (table, _) = source.split_once("];").unwrap();
        let system: BTreeSet<_> = table
            .lines()
            .filter_map(|line| line.split_once(", &["))
            .filter(|(_, classes)| classes.contains("\"system\""))
            .map(|(name, _)| name.split('"').nth(1).unwrap())
            .collect();
        assert_eq!(system, SYSTEM_PERMISSIONS.iter().copied().collect());
    }

    #[test]
    fn direct_single_tenant_role_and_enforced_system_only() {
        let user = (ActorId::new(1).unwrap(), Generation(2));
        let system = BTreeSet::from(["system".to_owned()]);
        let grants = BTreeSet::from(["mail.pipeline".to_owned()]);
        let access = Access {
            user,
            admin: user,
            domain: Some(7),
            direct: true,
            admin_scope: Some(7),
            unconfined: true,
            roles: 1,
            global_pipeline: false,
            classes: Some(&system),
            permissions: &grants,
        };
        assert_eq!(access.require_direct_user(7), Ok(()));
        let all = SYSTEM_PERMISSIONS.iter().map(|p| p.to_string()).collect();
        assert_eq!(
            Access {
                permissions: &all,
                ..access
            }
            .require_direct_user(7),
            Ok(())
        );
        let zero = (user.0, Generation(0));
        let mixed = BTreeSet::from(["system".into(), "audit".into()]);
        let wrong = BTreeSet::from(["security".into()]);
        for bad in [
            Access {
                user: zero,
                admin: zero,
                ..access
            },
            Access {
                admin: (user.0, Generation(3)),
                ..access
            },
            Access {
                admin: (ActorId::new(2).unwrap(), user.1),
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
                direct: false,
                ..access
            },
            Access {
                admin_scope: None,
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
            Access { roles: 2, ..access },
            Access {
                global_pipeline: true,
                ..access
            },
            Access {
                classes: None,
                ..access
            },
            Access {
                classes: Some(&mixed),
                ..access
            },
            Access {
                classes: Some(&wrong),
                ..access
            },
            Access {
                permissions: &BTreeSet::new(),
                ..access
            },
        ] {
            assert_eq!(bad.require_direct_user(7), Err(Forbidden));
        }
        for extra in [
            "users.impersonate",
            "mail.security",
            "mail.pipeline.more",
            "unknown",
        ] {
            let permissions = BTreeSet::from(["mail.pipeline".into(), extra.into()]);
            assert_eq!(
                Access {
                    permissions: &permissions,
                    ..access
                }
                .require_direct_user(7),
                Err(Forbidden)
            );
        }
    }

    #[test]
    fn binding_precedes_all_reads_and_writes_of_latches() {
        let mut g = guard();
        let stop = Snapshot {
            legal_hold: true,
            ..LIVE
        };
        for binding in [
            Binding {
                tenant_id: 8,
                ..BINDING
            },
            Binding {
                rule_id: 42,
                ..BINDING
            },
            Binding {
                generation: Generation(4),
                ..BINDING
            },
        ] {
            let foreign = Request {
                binding,
                ..request()
            };
            assert_eq!(
                g.check_with(&stop, foreign, 10, |_| unreachable!()),
                Err(InvalidBinding)
            );
            assert_eq!(
                g.observe(&Snapshot { binding, ..stop }),
                Err(InvalidBinding)
            );
            assert_eq!(g.observe(&LIVE), Ok(()));
            let quarantine = Snapshot {
                state: Some(State::Quarantined),
                ..LIVE
            };
            assert_eq!(
                g.check_with(&quarantine, foreign, 10, allow),
                Err(InvalidBinding)
            );
            assert_eq!(g.observe(&stop), Err(LegalHold));
            assert_eq!(g.check_with(&LIVE, foreign, 10, allow), Err(InvalidBinding));
            assert_eq!(
                g.check_with(&Snapshot { binding, ..LIVE }, request(), 10, allow),
                Err(InvalidBinding)
            );
            g = guard();
        }
    }

    #[test]
    fn terminal_evidence_preempts_grants_and_only_escalates() {
        let mut g = guard();
        for (snapshot, reason) in [
            (
                Snapshot {
                    state: Some(State::Revoked),
                    ..LIVE
                },
                Revoked,
            ),
            (
                Snapshot {
                    state: Some(State::Disabled),
                    ..LIVE
                },
                Disabled,
            ),
            (
                Snapshot {
                    state: Some(State::Compromised),
                    ..LIVE
                },
                Compromised,
            ),
            (
                Snapshot {
                    locked: true,
                    ..LIVE
                },
                Locked,
            ),
            (
                Snapshot {
                    immutable: true,
                    locked: true,
                    ..LIVE
                },
                Immutable,
            ),
            (
                Snapshot {
                    legal_hold: true,
                    immutable: true,
                    ..LIVE
                },
                LegalHold,
            ),
        ] {
            let live = Snapshot {
                policy: None,
                ..snapshot
            };
            assert_eq!(
                g.check_with(&live, request(), -1, |_| unreachable!()),
                Err(reason)
            );
            assert_eq!(
                g.observe(&Snapshot {
                    state: Some(State::Revoked),
                    ..LIVE
                }),
                Err(reason)
            );
            assert_eq!(g.observe(&LIVE), Err(reason));
        }
        assert_eq!(g.last_now, None);
    }

    #[test]
    fn forbidden_precedes_quarantine_clock_policy_and_request() {
        let mut g = guard();
        let quarantined = Snapshot {
            state: Some(State::Quarantined),
            ..LIVE
        };
        for live in [
            quarantined,
            Snapshot {
                state: None,
                ..LIVE
            },
            Snapshot {
                policy: None,
                ..LIVE
            },
            LIVE,
        ] {
            let bad = Request {
                original_sender: "",
                ..request()
            };
            assert_eq!(
                g.check_with(&live, bad, i64::MAX, |_| Err(Forbidden)),
                Err(Forbidden)
            );
        }
        assert_eq!(
            g.check_with(&quarantined, request(), 10, allow),
            Err(Quarantined)
        );
        assert_eq!(
            g.check_with(
                &Snapshot {
                    state: None,
                    ..LIVE
                },
                request(),
                10,
                allow
            ),
            Err(NotEnabled)
        );
        assert_eq!(g.last_now, None);
        assert_eq!(g.check_with(&LIVE, request(), 10, allow), Ok(()));
    }

    #[test]
    fn invalid_configuration_is_rejected_before_use() {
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
            assert_eq!(
                Guard::new(binding, POLICY, &KEY).err(),
                Some(InvalidBinding)
            );
        }
        assert_eq!(
            Guard::new(BINDING, POLICY, &[0; 32]).err(),
            Some(InvalidPolicy)
        );
        for verified_domains in [
            &[][..],
            &["fwd.test", "FWD.TEST"],
            &["*.test"],
            &["127.1"],
            &["0x7f.1"],
            &["-0.0"],
            &["::ffff:127.0.0.1"],
            &["a.0xff"],
            &["xn--.test"],
            &["fwd.test."],
            &["fwd.test"; MAX_DOMAINS + 1],
        ] {
            let policy = Policy {
                verified_domains,
                ..POLICY
            };
            assert_eq!(Guard::new(BINDING, policy, &KEY).err(), Some(InvalidPolicy));
        }
        for max_ttl_seconds in [0, -1, MAX_TTL_SECONDS + 1, i64::MAX] {
            let policy = Policy {
                max_ttl_seconds,
                ..POLICY
            };
            assert_eq!(Guard::new(BINDING, policy, &KEY).err(), Some(InvalidPolicy));
        }
    }

    #[test]
    fn disjoint_tightening_never_wedges_the_floor_or_reclaims_a_live_key() {
        let mut g = guard();
        let tight = Policy {
            verified_domains: &["FWD.TEST"],
            max_ttl_seconds: 60,
            ..POLICY
        };
        let live = Snapshot {
            policy: Some(tight),
            ..LIVE
        };
        assert_eq!(g.check_with(&live, request(), 10, allow), Ok(()));
        // Valid against the original ceiling, disjoint from the current floor.
        let disjoint = Policy {
            verified_domains: &["alt.test"],
            max_ttl_seconds: 1,
            ..POLICY
        };
        for policy in [
            Some(disjoint),
            None,
            Some(Policy {
                max_ttl_seconds: 0,
                ..tight
            }),
            Some(Policy {
                max_ttl_seconds: 121,
                ..tight
            }),
            Some(Policy {
                binding: Binding {
                    rule_id: 42,
                    ..BINDING
                },
                ..tight
            }),
            Some(Policy {
                verified_domains: &["fwd.test", "other.test"],
                ..tight
            }),
            Some(Policy {
                verified_domains: &["fwd.test", "bad."],
                ..tight
            }),
        ] {
            assert_eq!(
                g.check_with(&Snapshot { policy, ..LIVE }, request(), 99, allow),
                Err(InvalidPolicy)
            );
            assert_eq!(g.last_now, Some(10));
            assert_eq!(g.held_floor.max_ttl_seconds, 60);
            assert_eq!(g.held_floor.domains.len(), 1);
            assert_eq!(g.used.len(), 1);
        }
        assert_eq!(g.check_with(&LIVE, request(), 11, allow), Err(Replay));
        let next = Request {
            message_id: MessageId::new(12).unwrap(),
            ..request()
        };
        let alt = Request {
            rewritten_sender: "SRS0=Abcd0123456789+/=AA=src.test=a+1@alt.test",
            ..next
        };
        assert_eq!(
            g.check_with(&LIVE, signed(alt), 11, allow),
            Err(DomainDenied)
        );
        assert_eq!(
            g.check_with(
                &LIVE,
                signed(Request {
                    ttl_seconds: 61,
                    ..next
                }),
                11,
                allow
            ),
            Err(InvalidTtl)
        );
        assert_eq!(g.check_with(&LIVE, signed(next), 11, allow), Ok(()));
    }

    #[test]
    fn a_refused_rewrite_keeps_valid_restrictions_without_consuming_the_message() {
        let mut g = guard();
        let policy = Policy {
            verified_domains: &["alt.test"],
            max_ttl_seconds: 60,
            ..POLICY
        };
        let live = Snapshot {
            policy: Some(policy),
            ..LIVE
        };
        let req = signed(Request {
            issued_at: 0,
            ..request()
        });
        assert_eq!(g.check_with(&live, req, 0, allow), Err(DomainDenied));
        assert_eq!(g.last_now, Some(0));
        assert_eq!(g.check_with(&LIVE, req, 0, allow), Err(DomainDenied));
        let alt = signed(Request {
            rewritten_sender: "SRS0=Abcd0123456789+/=AA=src.test=a+1@alt.test",
            ..req
        });
        assert_eq!(g.check_with(&LIVE, alt, 0, allow), Ok(()));
    }

    #[test]
    fn clock_bounds_rollback_and_exclusive_expiry() {
        let mut g = guard();
        let policy = Policy {
            verified_domains: &["alt.test"],
            max_ttl_seconds: 1,
            ..POLICY
        };
        for now in [-1, i64::MAX] {
            assert_eq!(
                g.check_with(
                    &Snapshot {
                        policy: Some(policy),
                        ..LIVE
                    },
                    request(),
                    now,
                    allow
                ),
                Err(InvalidClock)
            );
            assert_eq!(g.last_now, None);
            assert_eq!(g.held_floor.domains.len(), 2);
            assert_eq!(g.held_floor.max_ttl_seconds, 120);
        }
        for (issued_at, ttl_seconds) in [
            (-1, 60),
            (11, 60),
            (i64::MAX, 1),
            (0, 0),
            (0, -1),
            (0, i64::MAX),
        ] {
            let req = signed(Request {
                issued_at,
                ttl_seconds,
                ..request()
            });
            assert_eq!(g.check_with(&LIVE, req, 10, allow), Err(InvalidTtl));
        }
        assert_eq!(g.check_with(&LIVE, request(), 69, allow), Ok(()));
        assert_eq!(g.check_with(&LIVE, request(), 70, allow), Err(Expired));
        assert!(g.used.is_empty());
        assert_eq!(g.check_with(&LIVE, request(), 69, allow), Err(InvalidClock));
        let late = signed(Request {
            issued_at: MAX_UNIX_SECONDS,
            ..request()
        });
        assert_eq!(
            g.check_with(&LIVE, late, MAX_UNIX_SECONDS, allow),
            Err(InvalidTtl)
        );
    }

    #[test]
    fn full_mac_binds_every_field_and_failure_does_not_consume() {
        let mut g = guard();
        let mut changed = request();
        changed.srs_hmac[31] ^= 1;
        for req in [
            changed,
            Request {
                srs_hmac: [0; 32],
                ..request()
            },
            Request {
                message_id: MessageId::new(12).unwrap(),
                ..request()
            },
            Request {
                issued_at: 9,
                ..request()
            },
            Request {
                ttl_seconds: 59,
                ..request()
            },
            Request {
                original_sender: "A+1@src.test",
                ..request()
            },
            Request {
                rewritten_sender: "SRS0=Abcd0123456789+/=AA=src.test=a+1@alt.test",
                ..request()
            },
        ] {
            assert_eq!(g.check_with(&LIVE, req, 10, allow), Err(InvalidTag));
        }
        for binding in [
            Binding {
                tenant_id: 8,
                ..BINDING
            },
            Binding {
                rule_id: 42,
                ..BINDING
            },
            Binding {
                generation: Generation(4),
                ..BINDING
            },
        ] {
            let other = signed(Request {
                binding,
                ..request()
            });
            let req = Request {
                srs_hmac: other.srs_hmac,
                ..request()
            };
            assert_eq!(g.check_with(&LIVE, req, 10, allow), Err(InvalidTag));
        }
        assert!(g.used.is_empty());
        assert_eq!(g.check_with(&LIVE, request(), 10, allow), Ok(()));
    }

    #[test]
    fn per_message_replay_capacity_and_expired_slot_reuse() {
        let mut g = guard();
        assert_eq!(g.check_with(&LIVE, request(), 10, allow), Ok(()));
        let second = signed(Request {
            message_id: MessageId::new(12).unwrap(),
            ttl_seconds: 90,
            ..request()
        });
        assert_eq!(g.check_with(&LIVE, second, 10, allow), Ok(()));
        assert_eq!(g.check_with(&LIVE, request(), 10, allow), Err(Replay));
        for id in 13..=i64::try_from(MAX_REPLAYS).unwrap() + 10 {
            g.used.insert(MessageId::new(id).unwrap(), 100);
        }
        let other = signed(Request {
            message_id: MessageId::new(1).unwrap(),
            ttl_seconds: 90,
            ..request()
        });
        assert_eq!(g.check_with(&LIVE, other, 69, allow), Err(Capacity));
        assert_eq!(g.check_with(&LIVE, other, 70, allow), Ok(()));
        assert_eq!(g.used.len(), MAX_REPLAYS);
        assert_eq!(g.check_with(&LIVE, second, 70, allow), Err(Replay));
    }

    #[test]
    fn signed_spoofs_wrong_origins_and_ambiguous_paths_fail_closed() {
        for rewritten_sender in [
            "a@fwd.test",
            "SRS0=x@fwd.test",
            "SRS0=AAAAAAAAAAAAAAAA=AA=src.test=a+1@fwd.test",
            "SRS0=Abcd0123456789+/=AA=src.test=other@fwd.test",
            "SRS0=Abcd0123456789+/=AA=other.test=a+1@fwd.test",
            "SRS0=Abcd0123456789+/=AB=src.test=a+1@fwd.test",
            "SRS1=Abcd0123456789+/=src.test==abcd=AA=src.test=a+1@fwd.test",
        ] {
            let req = signed(Request {
                rewritten_sender,
                ..request()
            });
            assert_eq!(guard().check_with(&LIVE, req, 10, allow), Err(InvalidSrs));
        }
        for target in ["src.test", "sub.fwd.test", "fwd.test.evil", "evilfwd.test"] {
            let path = format!("SRS0=Abcd0123456789+/=AA=src.test=a+1@{target}");
            let req = signed(Request {
                rewritten_sender: &path,
                ..request()
            });
            assert_eq!(guard().check_with(&LIVE, req, 10, allow), Err(DomainDenied));
        }
        for path in [
            "",
            "<>",
            "a@b@test",
            "a@src.test ",
            "<a@src.test>",
            ".a@src.test",
            "a..b@src.test",
            "a@[::1]",
            "a@127.1",
            &"a".repeat(255),
        ] {
            assert_eq!(mailbox(7, path).err(), Some(InvalidSender));
        }
    }

    #[test]
    fn second_hop_preserves_first_hop_and_no_third_hop() {
        let req = signed(Request {
            original_sender: "SRS0=abcd=AA=x.test=a@prev.test",
            rewritten_sender: "SRS1=Second0123456789=prev.test==abcd=AA=x.test=a@FWD.TEST",
            ..request()
        });
        assert_eq!(guard().check_with(&LIVE, req, 10, allow), Ok(()));
        for original_sender in [
            "SRS0=abcd=AA=x.test=b@prev.test",
            "SRS0=abcd=AA=x.test=a@other.test",
            "SRS1=abcd=AA=x.test=a@prev.test",
        ] {
            assert_eq!(
                guard().check_with(
                    &LIVE,
                    signed(Request {
                        original_sender,
                        ..req
                    }),
                    10,
                    allow
                ),
                Err(InvalidSrs)
            );
        }
    }

    #[test]
    fn controls_bidi_whitespace_and_invisibles_never_normalize_into_a_pin() {
        for c in ('\0'..='\u{1f}')
            .chain('\u{7f}'..='\u{9f}')
            .chain([
                ' ', '\u{a0}', '\u{034f}', '\u{061c}', '\u{115f}', '\u{1160}', '\u{200b}',
                '\u{202e}', '\u{202f}', '\u{2066}', '\u{3164}', '\u{ffa0}', '\u{feff}',
            ])
            .chain('\u{fe00}'..='\u{fe0f}')
            .chain('\u{e0100}'..='\u{e01ef}')
        {
            let domain = format!("fw{c}d.test");
            assert!(!valid_domain(7, &domain));
            for path in [format!("a{c}@src.test"), format!("a@{domain}")] {
                assert_eq!(mailbox(7, &path).err(), Some(InvalidSender));
            }
        }
    }
}
