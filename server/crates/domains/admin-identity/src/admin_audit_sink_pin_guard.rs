//! Serialize one guard per approved sink generation across all operators. Restore
//! durable pins, floors, fences and replay state before use. Persist observations
//! even on denial and commit advances or disablement with their audit atomically.
//! A replacement needs a new generation and the last trusted chain checkpoint.
//!
//! Only Request is client input. Verify the audit hash chain upstream and supply
//! its authenticated head, never a client assertion. Connect only to the checked
//! peer with TLS for the pinned authority, without proxies, redirects or another
//! lookup. Map all internal denials to a uniform refusal. Times are Unix seconds.
#![forbid(unsafe_code)]

use crate::{just_in_time_approval_guard::Role, roles};
use setjoin_authz::{
    principals::{AdminPrincipal, UserPrincipal},
    ssrf,
};
use setjoin_contracts::ids::{ActorId, Generation};
use sha2::{digest::CtOutput, Digest as _, Sha256};
use std::{
    collections::{BTreeSet, VecDeque},
    net::{IpAddr, Ipv4Addr, Ipv6Addr},
};

const EXPORT: &str = "audit.export";
const MAX_UNIX_SECONDS: i64 = 253_402_300_799;
const MAX_ENDPOINT_BYTES: usize = 2048;
const RECENT_HEADS: usize = 256;

#[derive(Clone, Copy, PartialEq, Eq)]
pub struct Binding {
    pub tenant_id: i64,
    pub sink_id: i64,
    pub generation: Generation,
}

#[derive(Clone, Copy)]
pub struct Policy {
    pub tenant_id: i64,
    /// Once required, capture stays mandatory for this generation.
    pub capture_required: bool,
    /// Can only be granted at installation. Withdrawal is permanent.
    pub allow_internal: bool,
}

#[derive(Clone, Copy, PartialEq, Eq)]
pub enum State {
    Active,
    Quarantined,
    Disabled,
    Revoked,
}

#[derive(Clone, Copy)]
pub struct Evidence {
    pub binding: Binding,
    pub legal_hold: bool,
    pub immutable: bool,
    pub locked: bool,
    pub compromised: bool,
    pub state: State,
}

pub struct Head {
    pub sequence: i64,
    pub digest: CtOutput<Sha256>,
}

/// A snapshot checks the existing pin. Only a verified direct successor may
/// replace it. No raw audit events or credentials enter this boundary.
pub enum Chain {
    Current(Head),
    Successor {
        parent: CtOutput<Sha256>,
        head: Head,
    },
}

pub struct Live {
    pub evidence: Evidence,
    pub policy: Option<Policy>,
    /// Address selected by the trusted transport for this exact connection.
    pub peer: IpAddr,
    pub chain: Chain,
}

#[derive(Clone, Copy)]
pub enum Action {
    Check,
    Advance,
    Disable,
}

#[derive(Clone, Copy)]
pub struct Request<'a> {
    pub binding: Binding,
    pub endpoint: &'a str,
    pub action: Action,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Denial {
    Forbidden,
    LegalHold,
    Immutable,
    Locked,
    Compromised,
    Revoked,
    Disabled,
    Quarantined,
    InvalidPolicy,
    InvalidTime,
    CaptureRequired,
    InvalidEndpoint,
    InvalidChain,
    Capacity,
}

struct Session<'a> {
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

impl Session<'_> {
    fn require_direct_user(&self, tenant: i64) -> Result<(), Denial> {
        if !self.direct
            || self.domain != Some(tenant)
            || self.user.1 == Generation(0)
            || self.admin != self.user
            || self.admin_scope.is_some_and(|id| id != tenant)
            || !self.unconfined
            || !(1..=256).contains(&self.roles)
        {
            return Err(Denial::Forbidden);
        }
        Ok(())
    }

    fn authorize(
        &self,
        tenant: i64,
        global_any: impl FnOnce(&[&str]) -> bool,
    ) -> Result<(), Denial> {
        self.require_direct_user(tenant)?;
        // Role::new checks the parity-tested mirror of roles::PERM_CLASSES,
        // including reads shared with other classes. Export is global-only.
        if self
            .classes
            .is_none_or(|c| c.len() != 1 || !c.contains("audit"))
            || self.permissions.len() > roles::ALL_PERMISSIONS.len()
            || !self.permissions.contains(EXPORT)
            || self.permissions.contains("users.impersonate")
            || self
                .permissions
                .iter()
                .any(|p| Role::new("audit", &[p.as_str()]).is_err())
            || self.admin_scope.is_some()
            || !global_any(&[EXPORT])
        {
            return Err(Denial::Forbidden);
        }
        Ok(())
    }
}

pub struct AdminAuditSinkPinGuard {
    binding: Binding,
    terminal: Option<Denial>,
    held_floor: Policy,
    last_now: i64,
    endpoint: CtOutput<Sha256>,
    head: Head,
    recent: VecDeque<CtOutput<Sha256>>,
}

impl AdminAuditSinkPinGuard {
    /// Initialize from approved configuration and a non-genesis checkpoint.
    pub fn new(
        binding: Binding,
        policy: Policy,
        endpoint: &str,
        head: Head,
    ) -> Result<Self, Denial> {
        if binding.tenant_id <= 0 || binding.sink_id <= 0 || binding.generation == Generation(0) {
            return Err(Denial::Forbidden);
        }
        if policy.tenant_id != binding.tenant_id {
            return Err(Denial::InvalidPolicy);
        }
        if head.sequence <= 0 || head.digest == CtOutput::new([0; 32].into()) {
            return Err(Denial::InvalidChain);
        }
        validate_endpoint(endpoint, policy.allow_internal)?;
        let endpoint = CtOutput::<Sha256>::new(Sha256::digest(endpoint));
        if endpoint == CtOutput::new([0; 32].into()) {
            return Err(Denial::InvalidEndpoint);
        }
        Ok(Self {
            binding,
            terminal: None,
            held_floor: policy,
            last_now: 0,
            endpoint,
            head,
            recent: VecDeque::new(),
        })
    }

    /// Clockless terminal evidence only. A clear observation cannot remove a
    /// fence. Quarantine is evaluated on each authorized operation.
    pub fn observe(&mut self, evidence: Evidence) -> Result<(), Denial> {
        if evidence.binding != self.binding {
            return Err(Denial::Forbidden);
        }
        for (present, reason) in [
            (evidence.legal_hold, Denial::LegalHold),
            (evidence.immutable, Denial::Immutable),
            (evidence.locked, Denial::Locked),
            (evidence.compromised, Denial::Compromised),
            (evidence.state == State::Revoked, Denial::Revoked),
            (evidence.state == State::Disabled, Denial::Disabled),
        ] {
            if present || self.terminal == Some(reason) {
                self.terminal = Some(reason);
                return Err(reason);
            }
        }
        Ok(())
    }

    pub fn apply(
        &mut self,
        user: &UserPrincipal,
        admin: &AdminPrincipal,
        live: Live,
        request: Request<'_>,
        now: i64,
    ) -> Result<(), Denial> {
        self.attempt(live, request, now, |tenant| {
            Session {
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
            .authorize(tenant, |keys| admin.global_any(keys))
        })
    }

    fn attempt(
        &mut self,
        live: Live,
        request: Request<'_>,
        now: i64,
        authorize: impl FnOnce(i64) -> Result<(), Denial>,
    ) -> Result<(), Denial> {
        if request.binding != self.binding {
            return Err(Denial::Forbidden);
        }
        self.observe(live.evidence)?;
        authorize(self.binding.tenant_id)?;
        if live.evidence.state == State::Quarantined {
            return Err(Denial::Quarantined);
        }
        let policy = live.policy.ok_or(Denial::InvalidPolicy)?;
        if policy.tenant_id != self.binding.tenant_id
            || (policy.allow_internal && !self.held_floor.allow_internal)
        {
            return Err(Denial::InvalidPolicy);
        }
        if !(self.last_now..=MAX_UNIX_SECONDS).contains(&now) {
            return Err(Denial::InvalidTime);
        }
        // Valid independent tightenings survive even a refused proposal.
        self.last_now = now;
        self.held_floor.capture_required |= policy.capture_required;
        self.held_floor.allow_internal &= policy.allow_internal;
        if matches!(request.action, Action::Disable) && self.held_floor.capture_required {
            return Err(Denial::CaptureRequired);
        }
        let peer = live.peer.to_canonical();
        if request.endpoint.len() > MAX_ENDPOINT_BYTES
            || CtOutput::new(Sha256::digest(request.endpoint)) != self.endpoint
            || validate_endpoint(request.endpoint, self.held_floor.allow_internal)?
                .is_some_and(|ip| ip != peer)
            || !allowed_address(peer, self.held_floor.allow_internal)
        {
            return Err(Denial::InvalidEndpoint);
        }
        match (request.action, live.chain) {
            (Action::Advance, Chain::Successor { parent, head }) => self.advance(parent, head),
            (Action::Check | Action::Disable, Chain::Current(head)) => {
                if head.sequence != self.head.sequence || head.digest != self.head.digest {
                    return Err(Denial::InvalidChain);
                }
                if matches!(request.action, Action::Disable) {
                    self.terminal = Some(Denial::Disabled);
                }
                Ok(())
            }
            _ => Err(Denial::InvalidChain),
        }
    }

    fn advance(&mut self, parent: CtOutput<Sha256>, next: Head) -> Result<(), Denial> {
        if self.head.sequence.checked_add(1) != Some(next.sequence)
            || parent != self.head.digest
            || next.digest == CtOutput::new([0; 32].into())
            || next.digest == self.head.digest
            || self
                .recent
                .iter()
                .fold(false, |seen, pin| seen | (*pin == next.digest))
        {
            return Err(Denial::InvalidChain);
        }
        // Only the supplementary digest reuse window expires (by sequence).
        // The per-binding sequence watermark and parent pin never expire.
        if self.recent.len() == RECENT_HEADS {
            self.recent.pop_front();
        } else {
            self.recent.try_reserve(1).map_err(|_| Denial::Capacity)?;
        }
        let previous = std::mem::replace(&mut self.head, next);
        self.recent.push_back(previous.digest);
        Ok(())
    }
}

// Call on canonical addresses for both literal hosts and actual DNS peers.
fn allowed_address(ip: IpAddr, internal: bool) -> bool {
    if ip.is_unspecified() || ip.is_multicast() || matches!(ip, IpAddr::V4(v4) if v4.is_broadcast())
    {
        return false;
    }
    if internal {
        return true;
    }
    if ssrf::blocked(ip) {
        return false;
    }
    match ip {
        // Azure platform services also use an address outside link-local space.
        IpAddr::V4(v4) => v4.octets() != [168, 63, 129, 16],
        IpAddr::V6(v6) => {
            let [first, second, third, ..] = v6.segments();
            (0x2000..=0x3fff).contains(&first)
                && !matches!(
                    (first, second, third),
                    (0x2001, 0..=0x1ff, _)
                        | (0x2002, _, _)
                        | (0x2620, 0x4f, 0x8000)
                        | (0x3fff, 0..=0xfff, _)
                )
        }
    }
}

fn dns_name(host: &str, internal: bool) -> bool {
    let Some((_, suffix)) = host.rsplit_once('.') else {
        return false;
    };
    // Exclude integer, octal, hex and abbreviated IPv4 even on internal sinks.
    host.len() <= 253
        && suffix.len() >= 2
        && suffix.bytes().all(|b| b.is_ascii_lowercase())
        && (internal
            || !matches!(
                suffix,
                "internal" | "local" | "localdomain" | "lan" | "home" | "corp" | "arpa" | "onion"
            ))
        && host.split('.').all(|label| {
            (1..=63).contains(&label.len())
                && !label.starts_with('-')
                && !label.ends_with('-')
                && (internal
                    || !matches!(
                        label,
                        "localhost" | "localhost6" | "metadata" | "instance-data"
                    ))
                && label
                    .bytes()
                    .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-')
        })
}

/// Check the raw bytes before any parser can repair userinfo, path traversal,
/// percent escapes, whitespace or ambiguous host spellings.
fn validate_endpoint(raw: &str, internal: bool) -> Result<Option<IpAddr>, Denial> {
    let invalid = Denial::InvalidEndpoint;
    if raw.len() > MAX_ENDPOINT_BYTES || !raw.bytes().all(|b| b.is_ascii_graphic()) {
        return Err(invalid);
    }
    let rest = raw.strip_prefix("https://").ok_or(invalid)?;
    let (authority, path) = rest.split_once('/').unwrap_or((rest, ""));
    if path.starts_with('/')
        || path.contains("//")
        || path.split('/').any(|segment| matches!(segment, "." | ".."))
        || !path
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'/' | b'.' | b'_' | b'-' | b'~'))
    {
        return Err(invalid);
    }
    let (literal, port) = if let Some(bracketed) = authority.strip_prefix('[') {
        let (host, tail) = bracketed.split_once(']').ok_or(invalid)?;
        let ip = host.parse::<Ipv6Addr>().map_err(|_| invalid)?;
        let port = if tail.is_empty() {
            None
        } else {
            Some(tail.strip_prefix(':').ok_or(invalid)?)
        };
        (Some(IpAddr::V6(ip).to_canonical()), port)
    } else {
        let (host, port) = authority
            .split_once(':')
            .map_or((authority, None), |(h, p)| (h, Some(p)));
        let literal = match host.parse::<Ipv4Addr>() {
            Ok(ip) => Some(IpAddr::V4(ip)),
            Err(_) if dns_name(host, internal) => None,
            Err(_) => return Err(invalid),
        };
        (literal, port)
    };
    if port.is_some_and(|p| {
        p.starts_with('0') || !p.bytes().all(|b| b.is_ascii_digit()) || p.parse::<u16>().is_err()
    }) || literal.is_some_and(|ip| !allowed_address(ip, internal))
    {
        return Err(invalid);
    }
    // authz uses the HTTPS special-host parser (url::Host::parse semantics)
    // and rejects blocked IPs. Only a strict literal parsed above can qualify
    // for the pinned internal exception. Never waive a DNS parse failure.
    if !ssrf::valid_url(raw) && !(internal && literal.is_some_and(ssrf::blocked)) {
        return Err(invalid);
    }
    Ok(literal)
}

#[cfg(test)]
mod tests {
    use super::*;
    use Denial::*;

    const ENDPOINT: &str = "https://audit.example.org:8443/log/v1";
    const BINDING: Binding = Binding {
        tenant_id: 7,
        sink_id: 8,
        generation: Generation(3),
    };
    const POLICY: Policy = Policy {
        tenant_id: 7,
        capture_required: false,
        allow_internal: false,
    };
    const EVIDENCE: Evidence = Evidence {
        binding: BINDING,
        legal_hold: false,
        immutable: false,
        locked: false,
        compromised: false,
        state: State::Active,
    };

    fn digest(sequence: i64) -> CtOutput<Sha256> {
        CtOutput::new(Sha256::digest(sequence.to_be_bytes()))
    }

    fn head(sequence: i64) -> Head {
        Head {
            sequence,
            digest: digest(sequence),
        }
    }

    fn guard() -> AdminAuditSinkPinGuard {
        AdminAuditSinkPinGuard::new(BINDING, POLICY, ENDPOINT, head(1)).unwrap()
    }

    fn request(action: Action) -> Request<'static> {
        Request {
            binding: BINDING,
            endpoint: ENDPOINT,
            action,
        }
    }

    fn live() -> Live {
        Live {
            evidence: EVIDENCE,
            policy: Some(POLICY),
            peer: IpAddr::V4(Ipv4Addr::new(8, 8, 8, 8)),
            chain: Chain::Current(head(1)),
        }
    }

    fn successor(sequence: i64) -> Live {
        Live {
            chain: Chain::Successor {
                parent: digest(sequence - 1),
                head: head(sequence),
            },
            ..live()
        }
    }

    fn allow(tenant: i64) -> Result<(), Denial> {
        assert_eq!(tenant, BINDING.tenant_id);
        Ok(())
    }

    fn unexpected(_: i64) -> Result<(), Denial> {
        panic!("authorization should not run")
    }

    #[test]
    fn rejects_unbound_configuration_and_zero_pins() {
        for binding in [
            Binding {
                tenant_id: -1,
                ..BINDING
            },
            Binding {
                sink_id: 0,
                ..BINDING
            },
            Binding {
                generation: Generation(0),
                ..BINDING
            },
        ] {
            assert_eq!(
                AdminAuditSinkPinGuard::new(binding, POLICY, ENDPOINT, head(1)).err(),
                Some(Forbidden)
            );
        }
        for checkpoint in [
            head(0),
            head(-1),
            Head {
                sequence: 1,
                digest: CtOutput::new([0; 32].into()),
            },
        ] {
            assert_eq!(
                AdminAuditSinkPinGuard::new(BINDING, POLICY, ENDPOINT, checkpoint).err(),
                Some(InvalidChain)
            );
        }
        let foreign = Policy {
            tenant_id: 8,
            ..POLICY
        };
        assert_eq!(
            AdminAuditSinkPinGuard::new(BINDING, foreign, ENDPOINT, head(1)).err(),
            Some(InvalidPolicy)
        );
    }

    #[test]
    fn foreign_request_or_evidence_cannot_set_or_read_any_fence() {
        let mut guard = guard();
        let foreign = [
            Binding {
                tenant_id: 8,
                ..BINDING
            },
            Binding {
                sink_id: 9,
                ..BINDING
            },
            Binding {
                generation: Generation(4),
                ..BINDING
            },
            Binding {
                generation: Generation(0),
                ..BINDING
            },
        ];
        for binding in foreign {
            let mut snapshot = live();
            snapshot.evidence.legal_hold = true;
            let wrong = Request {
                binding,
                ..request(Action::Check)
            };
            assert_eq!(
                guard.attempt(snapshot, wrong, -1, unexpected),
                Err(Forbidden)
            );
            assert_eq!(
                guard.observe(Evidence {
                    binding,
                    legal_hold: true,
                    ..EVIDENCE
                }),
                Err(Forbidden)
            );
        }
        assert_eq!(guard.observe(EVIDENCE), Ok(()));
        for state in [State::Quarantined, State::Revoked, State::Active] {
            if state == State::Revoked {
                assert_eq!(guard.observe(Evidence { state, ..EVIDENCE }), Err(Revoked));
            }
            for binding in foreign {
                let mut snapshot = live();
                snapshot.evidence.state = state;
                let wrong = Request {
                    binding,
                    ..request(Action::Disable)
                };
                assert_eq!(
                    guard.attempt(snapshot, wrong, 0, unexpected),
                    Err(Forbidden)
                );
                let mut snapshot = live();
                snapshot.evidence.binding = binding;
                assert_eq!(
                    guard.attempt(snapshot, request(Action::Check), 0, unexpected),
                    Err(Forbidden)
                );
            }
        }
    }

    #[test]
    fn clockless_fences_only_upgrade_and_beat_authorization() {
        let mut guard = guard();
        for (evidence, reason) in [
            (
                Evidence {
                    state: State::Disabled,
                    ..EVIDENCE
                },
                Disabled,
            ),
            (
                Evidence {
                    state: State::Revoked,
                    ..EVIDENCE
                },
                Revoked,
            ),
            (
                Evidence {
                    compromised: true,
                    state: State::Revoked,
                    ..EVIDENCE
                },
                Compromised,
            ),
            (
                Evidence {
                    locked: true,
                    compromised: true,
                    ..EVIDENCE
                },
                Locked,
            ),
            (
                Evidence {
                    immutable: true,
                    locked: true,
                    ..EVIDENCE
                },
                Immutable,
            ),
            (
                Evidence {
                    legal_hold: true,
                    immutable: true,
                    ..EVIDENCE
                },
                LegalHold,
            ),
        ] {
            let snapshot = Live {
                evidence,
                policy: None,
                ..live()
            };
            assert_eq!(
                guard.attempt(snapshot, request(Action::Check), i64::MAX, unexpected),
                Err(reason)
            );
            assert_eq!(guard.observe(EVIDENCE), Err(reason));
            assert_eq!(
                guard.observe(Evidence {
                    state: State::Disabled,
                    ..EVIDENCE
                }),
                Err(reason)
            );
        }
    }

    #[test]
    fn authorization_precedes_transient_state_policy_clock_size_and_chain() {
        let mut guard = guard();
        let mut quarantine = live();
        quarantine.evidence.state = State::Quarantined;
        for (snapshot, now) in [
            (quarantine, 0),
            (
                Live {
                    policy: None,
                    ..live()
                },
                0,
            ),
            (live(), i64::MAX),
            (successor(10), 10),
            (required(), 10),
        ] {
            assert_eq!(
                guard.attempt(snapshot, request(Action::Disable), now, |_| Err(Forbidden)),
                Err(Forbidden)
            );
        }
        let oversized = "x".repeat(MAX_ENDPOINT_BYTES + 1);
        let wrong = Request {
            endpoint: &oversized,
            ..request(Action::Check)
        };
        assert_eq!(
            guard.attempt(live(), wrong, 10, |_| Err(Forbidden)),
            Err(Forbidden)
        );
        let mut quarantine = required();
        quarantine.evidence.state = State::Quarantined;
        assert_eq!(
            guard.attempt(quarantine, request(Action::Check), 10, allow),
            Err(Quarantined)
        );
        assert_eq!(
            guard.attempt(live(), request(Action::Disable), 0, allow),
            Ok(())
        );
        assert_eq!(guard.observe(EVIDENCE), Err(Disabled));
    }

    fn keys(values: &[&str]) -> BTreeSet<String> {
        values.iter().map(|key| (*key).to_owned()).collect()
    }

    #[test]
    fn requires_direct_matching_principals_and_global_audit_export() {
        let classes = keys(&["audit"]);
        let permissions = keys(&[EXPORT, "audit.read", "users.read", "compliance.read"]);
        let actor = (ActorId::new(11).unwrap(), Generation(5));
        let valid = Session {
            user: actor,
            admin: actor,
            domain: Some(7),
            direct: true,
            admin_scope: None,
            unconfined: true,
            roles: 1,
            classes: Some(&classes),
            permissions: &permissions,
        };
        assert_eq!(
            valid.authorize(7, |wanted| wanted == ["audit.export"]),
            Ok(())
        );
        assert_eq!(valid.authorize(7, |_| false), Err(Forbidden));
        let zero = (actor.0, Generation(0));
        for invalid in [
            Session {
                direct: false,
                ..valid
            },
            Session {
                domain: None,
                ..valid
            },
            Session {
                domain: Some(8),
                ..valid
            },
            Session {
                admin: (ActorId::new(12).unwrap(), actor.1),
                ..valid
            },
            Session {
                admin: (actor.0, Generation(4)),
                ..valid
            },
            Session {
                user: zero,
                admin: zero,
                ..valid
            },
            Session { roles: 0, ..valid },
            Session {
                roles: 257,
                ..valid
            },
            Session {
                unconfined: false,
                ..valid
            },
            Session {
                admin_scope: Some(8),
                ..valid
            },
            Session {
                admin_scope: Some(7),
                ..valid
            },
            Session {
                classes: None,
                ..valid
            },
        ] {
            assert_eq!(
                invalid.authorize(7, |_| panic!("unexpected lookup")),
                Err(Forbidden)
            );
        }
        for classes in [
            keys(&[]),
            keys(&["security"]),
            keys(&["audit", "security"]),
            keys(&["audit "]),
        ] {
            let invalid = Session {
                classes: Some(&classes),
                ..valid
            };
            assert_eq!(invalid.authorize(7, |_| true), Err(Forbidden));
        }
        for grants in [
            keys(&["audit.read"]),
            keys(&[EXPORT, "users.impersonate"]),
            keys(&[EXPORT, "identity.write"]),
            keys(&[EXPORT, "audit.*"]),
            keys(&[EXPORT, "audit.export\u{fe0f}"]),
        ] {
            let invalid = Session {
                permissions: &grants,
                ..valid
            };
            assert_eq!(invalid.authorize(7, |_| true), Err(Forbidden));
        }
    }

    fn required() -> Live {
        Live {
            policy: Some(Policy {
                capture_required: true,
                ..POLICY
            }),
            ..live()
        }
    }

    #[test]
    fn valid_tightening_survives_refusal_and_later_policy_relaxation() {
        let mut guard = guard();
        let disable = request(Action::Disable);
        assert_eq!(
            guard.attempt(required(), disable, 2, allow),
            Err(CaptureRequired)
        );
        assert_eq!(
            guard.attempt(live(), disable, 2, allow),
            Err(CaptureRequired)
        );
        assert_eq!(
            guard.attempt(live(), request(Action::Check), 1, allow),
            Err(InvalidTime)
        );
        assert_eq!(
            guard.attempt(live(), request(Action::Check), 2, allow),
            Ok(())
        );
    }

    #[test]
    fn invalid_policy_or_time_cannot_advance_either_watermark() {
        let mut guard = guard();
        let check = request(Action::Check);
        assert_eq!(guard.attempt(live(), check, 1, allow), Ok(()));
        for now in [i64::MIN, -1, 0, MAX_UNIX_SECONDS + 1, i64::MAX] {
            assert_eq!(
                guard.attempt(required(), check, now, allow),
                Err(InvalidTime)
            );
        }
        for policy in [
            None,
            Some(Policy {
                tenant_id: 8,
                capture_required: true,
                ..POLICY
            }),
            Some(Policy {
                allow_internal: true,
                capture_required: true,
                ..POLICY
            }),
        ] {
            assert_eq!(
                guard.attempt(Live { policy, ..live() }, check, MAX_UNIX_SECONDS, allow),
                Err(InvalidPolicy)
            );
        }
        assert_eq!(
            guard.attempt(live(), request(Action::Disable), 1, allow),
            Ok(())
        );
    }

    #[test]
    fn endpoint_rejects_repairs_legacy_hosts_and_invisible_characters() {
        for endpoint in [
            "http://audit.example.org/",
            "https://@audit.example.org/",
            "https://audit.example.org?query",
            "https://audit.example.org/#fragment",
            "https://audit.example.org:0/",
            "https://audit.example.org:65536/",
            "https://audit.example.org:0443/",
            "https://audit.example.org./",
            "https://audit..example.org/",
            "https://audit.example.org/%2e",
            "https://audit.example.org/a/../log",
            "https://audit.example.org//",
            "https://audit.example.org\\foo",
            "https://xn--a.example.org/",
            "https://127.1/",
            "https://2130706433/",
            "https://0x7f000001/",
            "https://0177.0.0.1/",
            "https://[::1]extra/",
            "https://[::1]:/",
            "https://[::]/",
        ] {
            assert_eq!(validate_endpoint(endpoint, true), Err(InvalidEndpoint));
        }
        for ch in [
            '\u{c}',
            '\u{a0}',
            '\u{2003}',
            '\u{034f}',
            '\u{115f}',
            '\u{1160}',
            '\u{3164}',
            '\u{ffa0}',
            '\u{fe00}',
            '\u{fe0f}',
            '\u{e0100}',
            '\u{e01ef}',
        ] {
            assert_eq!(
                validate_endpoint(&format!("{ENDPOINT}{ch}"), false),
                Err(InvalidEndpoint)
            );
        }
        let full = format!(
            "{ENDPOINT}{}",
            "a".repeat(MAX_ENDPOINT_BYTES - ENDPOINT.len())
        );
        assert!(validate_endpoint(&full, false).is_ok());
        assert_eq!(
            validate_endpoint(&format!("{full}a"), false),
            Err(InvalidEndpoint)
        );
    }

    #[test]
    fn internal_literal_and_peer_exceptions_require_a_pinned_flag() {
        for (endpoint, peer) in [
            ("https://127.0.0.1/log", "127.0.0.1"),
            ("https://[::1]/log", "::1"),
            ("https://[::ffff:7f00:1]/log", "127.0.0.1"),
            ("https://[::ffff:a9fe:a9fe]/log", "169.254.169.254"),
            ("https://[fd00::1]/log", "fd00::1"),
            ("https://168.63.129.16/log", "168.63.129.16"),
            ("https://metadata.google.internal/log", "169.254.169.254"),
            ("https://internal.example.org/log", "::ffff:192.168.0.1"),
        ] {
            let peer = peer.parse().unwrap();
            if endpoint != "https://internal.example.org/log" {
                assert_eq!(validate_endpoint(endpoint, false), Err(InvalidEndpoint));
            }
            let mut external = guard();
            assert_eq!(
                external.attempt(Live { peer, ..live() }, request(Action::Check), 0, allow),
                Err(InvalidEndpoint)
            );
            let policy = Policy {
                allow_internal: true,
                ..POLICY
            };
            let mut internal =
                AdminAuditSinkPinGuard::new(BINDING, policy, endpoint, head(1)).unwrap();
            let check = Request {
                endpoint,
                ..request(Action::Check)
            };
            let snapshot = || Live {
                peer,
                policy: Some(policy),
                ..live()
            };
            assert_eq!(internal.attempt(snapshot(), check, 0, allow), Ok(()));
            assert_eq!(
                internal.attempt(Live { peer, ..live() }, check, 1, allow),
                Err(InvalidEndpoint)
            );
            assert_eq!(
                internal.attempt(snapshot(), check, 2, allow),
                Err(InvalidPolicy)
            );
        }
    }

    #[test]
    fn exact_url_and_literal_peer_are_pinned_before_chain_advance() {
        let endpoint = "https://8.8.8.8/log";
        let mut guard = AdminAuditSinkPinGuard::new(BINDING, POLICY, endpoint, head(1)).unwrap();
        for other in ["https://8.8.8.8/log/", "https://8.8.8.8:443/log", ENDPOINT] {
            let req = Request {
                endpoint: other,
                ..request(Action::Advance)
            };
            assert_eq!(
                guard.attempt(successor(2), req, 1, allow),
                Err(InvalidEndpoint)
            );
        }
        let req = Request {
            endpoint,
            ..request(Action::Advance)
        };
        let mut wrong_peer = successor(2);
        wrong_peer.peer = "8.8.4.4".parse().unwrap();
        assert_eq!(
            guard.attempt(wrong_peer, req, 1, allow),
            Err(InvalidEndpoint)
        );
        assert_eq!(guard.attempt(successor(2), req, 1, allow), Ok(()));
    }

    #[test]
    fn no_forks_gaps_replays_zero_digests_or_partial_advances() {
        let mut guard = guard();
        let advance = request(Action::Advance);
        let check = request(Action::Check);
        assert_eq!(guard.attempt(successor(2), advance, 0, allow), Ok(()));
        assert_eq!(guard.attempt(live(), check, 0, allow), Err(InvalidChain));
        let fork = Head {
            sequence: 2,
            digest: digest(1),
        };
        assert_eq!(
            guard.attempt(
                Live {
                    chain: Chain::Current(fork),
                    ..live()
                },
                check,
                0,
                allow
            ),
            Err(InvalidChain)
        );
        for invalid in [
            live(),
            successor(1),
            successor(2),
            successor(4),
            Live {
                chain: Chain::Successor {
                    parent: digest(1),
                    head: head(3),
                },
                ..live()
            },
            Live {
                chain: Chain::Successor {
                    parent: CtOutput::new([0; 32].into()),
                    head: head(3),
                },
                ..live()
            },
        ] {
            assert_eq!(guard.attempt(invalid, advance, 0, allow), Err(InvalidChain));
        }
        for digest in [digest(1), digest(2), CtOutput::new([0; 32].into())] {
            let chain = Chain::Successor {
                parent: head(2).digest,
                head: Head {
                    sequence: 3,
                    digest,
                },
            };
            assert_eq!(
                guard.attempt(Live { chain, ..live() }, advance, 0, allow),
                Err(InvalidChain)
            );
        }
        assert_eq!(
            guard.attempt(successor(3), request(Action::Disable), 0, allow),
            Err(InvalidChain)
        );
        assert_eq!(guard.attempt(successor(3), advance, 0, allow), Ok(()));
        assert_eq!(
            guard.attempt(
                Live {
                    chain: Chain::Current(head(3)),
                    ..live()
                },
                check,
                0,
                allow
            ),
            Ok(())
        );
    }

    #[test]
    fn replay_window_is_bounded_and_sequence_never_wraps_or_expires() {
        let mut one = guard();
        let advance = request(Action::Advance);
        for sequence in 2..=260 {
            assert_eq!(one.attempt(successor(sequence), advance, 0, allow), Ok(()));
        }
        assert_eq!(one.recent.len(), RECENT_HEADS);
        assert!(one.recent.front() == Some(&digest(4)));
        assert_eq!(
            one.attempt(successor(2), advance, MAX_UNIX_SECONDS, allow),
            Err(InvalidChain)
        );

        let binding = Binding {
            sink_id: 9,
            ..BINDING
        };
        let mut other = AdminAuditSinkPinGuard::new(binding, POLICY, ENDPOINT, head(1)).unwrap();
        let mut next = successor(2);
        next.evidence.binding = binding;
        assert_eq!(
            other.attempt(next, Request { binding, ..advance }, 0, allow),
            Ok(())
        );

        let mut end =
            AdminAuditSinkPinGuard::new(BINDING, POLICY, ENDPOINT, head(i64::MAX)).unwrap();
        let chain = Chain::Successor {
            parent: digest(i64::MAX),
            head: head(i64::MIN),
        };
        assert_eq!(
            end.attempt(Live { chain, ..live() }, advance, 0, allow),
            Err(InvalidChain)
        );
    }
}
