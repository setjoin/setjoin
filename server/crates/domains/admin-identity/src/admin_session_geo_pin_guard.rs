//! Keep one guard per authenticated admin session generation across refreshes.
//! Serialize checks and trusted lifecycle events. Persist changes even on denial,
//! or require a fresh sign-in on state loss. Only a successful check admits use.
//! The host owns target authorization, durable revocation on compromise and
//! audit. Never log inputs or expose individual denial reasons to clients.
#![forbid(unsafe_code)]

pub use crate::admin_session_idle_pin_guard::{Activity, MAX_ABSOLUTE_SECS, MAX_IDLE_SECS};
use crate::{just_in_time_approval_guard::Role, roles::ALL_PERMISSIONS};
use setjoin_authz::principals::{AdminPrincipal, UserPrincipal};
use setjoin_contracts::ids::{ActorId, Generation};
use sha2::{digest::CtOutput, Digest, Sha256};
use std::{collections::BTreeSet, net::IpAddr};

const MAX_UNIX_SECONDS: i64 = 253_402_300_799;
pub const MAX_EVENT_AGE_SECS: i64 = 60;
pub const MAX_EVENTS: usize = 4096;
const SECURITY: &str = "security";

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Denial {
    InvalidBinding,
    WrongBinding,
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
    InvalidEvidence,
    Expired,
    CountryBlocked,
    StepUpRequired,
    Replay,
    Capacity,
}

#[derive(Clone, Eq, PartialEq)]
pub struct Binding {
    tenant_id: i64,
    session_id: CtOutput<Sha256>,
    generation: Generation,
}

impl Binding {
    /// The session authority supplies the fingerprint of the stable session ID.
    pub fn new(
        tenant_id: i64,
        session_id: CtOutput<Sha256>,
        generation: Generation,
    ) -> Result<Self, Denial> {
        if tenant_id <= 0
            || generation == Generation(0)
            || session_id == CtOutput::new([0; 32].into())
        {
            return Err(Denial::InvalidBinding);
        }
        Ok(Self {
            tenant_id,
            session_id,
            generation,
        })
    }
}

// Assigned ISO 3166-1 alpha-2 codes, sorted for exact lookup.
const COUNTRIES: [&str; 249] = [
    "AD", "AE", "AF", "AG", "AI", "AL", "AM", "AO", "AQ", "AR", "AS", "AT", "AU", "AW", "AX", "AZ",
    "BA", "BB", "BD", "BE", "BF", "BG", "BH", "BI", "BJ", "BL", "BM", "BN", "BO", "BQ", "BR", "BS",
    "BT", "BV", "BW", "BY", "BZ", "CA", "CC", "CD", "CF", "CG", "CH", "CI", "CK", "CL", "CM", "CN",
    "CO", "CR", "CU", "CV", "CW", "CX", "CY", "CZ", "DE", "DJ", "DK", "DM", "DO", "DZ", "EC", "EE",
    "EG", "EH", "ER", "ES", "ET", "FI", "FJ", "FK", "FM", "FO", "FR", "GA", "GB", "GD", "GE", "GF",
    "GG", "GH", "GI", "GL", "GM", "GN", "GP", "GQ", "GR", "GS", "GT", "GU", "GW", "GY", "HK", "HM",
    "HN", "HR", "HT", "HU", "ID", "IE", "IL", "IM", "IN", "IO", "IQ", "IR", "IS", "IT", "JE", "JM",
    "JO", "JP", "KE", "KG", "KH", "KI", "KM", "KN", "KP", "KR", "KW", "KY", "KZ", "LA", "LB", "LC",
    "LI", "LK", "LR", "LS", "LT", "LU", "LV", "LY", "MA", "MC", "MD", "ME", "MF", "MG", "MH", "MK",
    "ML", "MM", "MN", "MO", "MP", "MQ", "MR", "MS", "MT", "MU", "MV", "MW", "MX", "MY", "MZ", "NA",
    "NC", "NE", "NF", "NG", "NI", "NL", "NO", "NP", "NR", "NU", "NZ", "OM", "PA", "PE", "PF", "PG",
    "PH", "PK", "PL", "PM", "PN", "PR", "PS", "PT", "PW", "PY", "QA", "RE", "RO", "RS", "RU", "RW",
    "SA", "SB", "SC", "SD", "SE", "SG", "SH", "SI", "SJ", "SK", "SL", "SM", "SN", "SO", "SR", "SS",
    "ST", "SV", "SX", "SY", "SZ", "TC", "TD", "TF", "TG", "TH", "TJ", "TK", "TL", "TM", "TN", "TO",
    "TR", "TT", "TV", "TW", "TZ", "UA", "UG", "UM", "US", "UY", "UZ", "VA", "VC", "VE", "VG", "VI",
    "VN", "VU", "WF", "WS", "YE", "YT", "ZA", "ZM", "ZW",
];

fn country_index(code: &str) -> Option<usize> {
    if code.len() != 2 || !code.bytes().all(|b| b.is_ascii_uppercase()) {
        return None;
    }
    COUNTRIES.binary_search(&code).ok()
}

/// Facts from the same verified connection and device proof. Resolve the ASN
/// and country against the canonical transport peer, never a forwarding header.
#[derive(Clone, Copy)]
pub struct Peer<'a> {
    pub ip: IpAddr,
    pub asn: u32,
    pub country: &'a str,
    pub device_key: &'a CtOutput<Sha256>,
}

#[derive(Eq, PartialEq)]
struct Fingerprint {
    ip: CtOutput<Sha256>,
    asn: u32,
    country: usize,
    device_key: CtOutput<Sha256>,
}

impl Peer<'_> {
    fn fingerprint(self) -> Result<Fingerprint, Denial> {
        let ip = self.ip.to_canonical();
        if ip.is_unspecified()
            || ip.is_multicast()
            || matches!(ip, IpAddr::V4(v4) if v4.is_broadcast())
            || matches!(self.asn, 0 | u32::MAX)
            || self.device_key == &CtOutput::new([0; 32].into())
        {
            return Err(Denial::InvalidEvidence);
        }
        let ip = CtOutput::<Sha256>::new(match ip {
            IpAddr::V4(v4) => Sha256::digest(v4.octets()),
            IpAddr::V6(v6) => Sha256::digest(v6.octets()),
        });
        if ip == CtOutput::new([0; 32].into()) {
            return Err(Denial::InvalidEvidence);
        }
        Ok(Fingerprint {
            ip,
            asn: self.asn,
            country: country_index(self.country).ok_or(Denial::InvalidEvidence)?,
            device_key: self.device_key.clone(),
        })
    }
}

/// A hard pin makes drift terminal. Other changes require fresh authentication
/// and never replace the original sign-in fingerprint.
#[derive(Clone, Copy, Eq, PartialEq)]
pub struct Pins {
    pub ip: bool,
    pub asn: bool,
    pub country: bool,
    pub device_key: bool,
}

#[derive(Clone, Copy)]
pub struct Policy<'a> {
    pub max_idle_secs: i64,
    pub max_abs_secs: i64,
    pub hard_pin: Pins,
    /// None permits all assigned countries. An explicit list must be nonempty.
    pub allowed_countries: Option<&'a [&'a str]>,
}

#[derive(Eq, PartialEq)]
struct Floor {
    max_idle_secs: i64,
    max_abs_secs: i64,
    hard_pin: Pins,
    allowed: [bool; COUNTRIES.len()],
}

impl Floor {
    fn compile(policy: Policy<'_>, held: Option<&Self>) -> Result<Self, Denial> {
        if !(1..=MAX_IDLE_SECS).contains(&policy.max_idle_secs)
            || !(policy.max_idle_secs..=MAX_ABSOLUTE_SECS).contains(&policy.max_abs_secs)
        {
            return Err(Denial::InvalidPolicy);
        }
        let mut allowed = [policy.allowed_countries.is_none(); COUNTRIES.len()];
        if let Some(codes) = policy.allowed_countries {
            if codes.len() > COUNTRIES.len() {
                return Err(Denial::InvalidPolicy);
            }
            for code in codes {
                let entry = country_index(code)
                    .and_then(|index| allowed.get_mut(index))
                    .ok_or(Denial::InvalidPolicy)?;
                if *entry {
                    return Err(Denial::InvalidPolicy);
                }
                *entry = true;
            }
        }
        let mut next = Self {
            max_idle_secs: policy.max_idle_secs,
            max_abs_secs: policy.max_abs_secs,
            hard_pin: policy.hard_pin,
            allowed,
        };
        if let Some(old) = held {
            next.max_idle_secs = next.max_idle_secs.min(old.max_idle_secs);
            next.max_abs_secs = next.max_abs_secs.min(old.max_abs_secs);
            next.hard_pin.ip |= old.hard_pin.ip;
            next.hard_pin.asn |= old.hard_pin.asn;
            next.hard_pin.country |= old.hard_pin.country;
            next.hard_pin.device_key |= old.hard_pin.device_key;
            for (entry, previous) in next.allowed.iter_mut().zip(old.allowed) {
                *entry &= previous;
            }
        }
        if !next.allowed.contains(&true) {
            return Err(Denial::InvalidPolicy);
        }
        Ok(next)
    }

    fn require_country(&self, peer: &Fingerprint) -> Result<(), Denial> {
        if self.allowed.get(peer.country) != Some(&true) {
            return Err(Denial::CountryBlocked);
        }
        Ok(())
    }
}

#[derive(Clone, Copy, Eq, PartialEq)]
pub enum State {
    Active,
    Quarantined,
    Disabled,
    Revoked,
}

#[derive(Clone, Copy)]
pub struct Evidence<'a> {
    pub binding: &'a Binding,
    pub state: State,
    pub compromised: bool,
    pub locked: bool,
    pub immutable: bool,
    pub legal_hold: bool,
}

#[derive(Clone, Copy)]
pub struct Live<'a> {
    pub evidence: Evidence<'a>,
    pub policy: Policy<'a>,
    /// Complete server-selected requirements for the current route.
    pub required_permissions: &'a [&'a str],
}

/// A fresh server observation. Bind the event ID, original Unix timestamp,
/// peer and activity together. Refreshes and polling are passive.
#[derive(Clone, Copy)]
pub struct Request<'a> {
    pub binding: &'a Binding,
    pub peer: Peer<'a>,
    pub event_id: i64,
    pub observed_at: i64,
    pub activity: Activity,
}

// Only the sealed principals supply these facts in production.
struct Authority<'a> {
    user: (ActorId, Generation),
    admin: (ActorId, Generation),
    domain: Option<i64>,
    direct: bool,
    admin_scope: Option<i64>,
    roles: usize,
    unconfined: bool,
    global: bool,
    classes: Option<&'a BTreeSet<String>>,
    permissions: &'a BTreeSet<String>,
}

impl Authority<'_> {
    fn require_direct_user(
        &self,
        tenant: i64,
        owner: ActorId,
        generation: Generation,
    ) -> Result<(), Denial> {
        // Bind the caller pair to the owner and session generation.
        if !self.direct
            || self.domain != Some(tenant)
            || self.user != (owner, generation)
            || self.user.1 == Generation(0)
            || self.user != self.admin
        {
            return Err(Denial::Forbidden);
        }
        Ok(())
    }

    fn authorize(
        &self,
        tenant: i64,
        owner: ActorId,
        generation: Generation,
        required: &[&str],
    ) -> Result<(), Denial> {
        self.require_direct_user(tenant, owner, generation)?;
        // Role::new checks the parity-tested PERM_CLASSES table, including
        // shared reads. One tenant role must supply the entire grant.
        if self.admin_scope != Some(tenant)
            || self.roles != 1
            || !self.unconfined
            || self.global
            || self
                .classes
                .is_none_or(|c| c.len() != 1 || !c.contains(SECURITY))
            || self.permissions.len() > ALL_PERMISSIONS.len()
            || required.len() > self.permissions.len()
            || Role::new(SECURITY, required).is_err()
            || self
                .permissions
                .iter()
                .any(|p| p == "users.impersonate" || Role::new(SECURITY, &[p.as_str()]).is_err())
            || required.iter().any(|&p| !self.permissions.contains(p))
        {
            return Err(Denial::Forbidden);
        }
        Ok(())
    }
}

struct Seen {
    event_id: i64,
    observed_at: i64,
}

pub struct AdminSessionGeoPinGuard {
    binding: Binding,
    owner: ActorId,
    original: Fingerprint,
    held_floor: Floor,
    issued_at: i64,
    last_activity: i64,
    last_now: i64,
    terminal: Option<Denial>,
    seen: Vec<Seen>,
}

impl AdminSessionGeoPinGuard {
    /// Initialize once from the session authority's verified sign-in record.
    pub fn new(
        binding: Binding,
        owner: ActorId,
        peer: Peer<'_>,
        policy: Policy<'_>,
        issued_at: i64,
    ) -> Result<Self, Denial> {
        let held_floor = Floor::compile(policy, None)?;
        if issued_at < 0
            || issued_at
                .checked_add(held_floor.max_abs_secs)
                .is_none_or(|t| t > MAX_UNIX_SECONDS)
        {
            return Err(Denial::InvalidTime);
        }
        let original = peer.fingerprint()?;
        held_floor.require_country(&original)?;
        Ok(Self {
            binding,
            owner,
            original,
            held_floor,
            issued_at,
            last_activity: issued_at,
            last_now: issued_at,
            terminal: None,
            seen: Vec::new(),
        })
    }

    /// Clockless trusted events can only escalate a terminal refusal.
    /// Quarantine is transient and checked only after authorization.
    pub fn observe(&mut self, evidence: Evidence<'_>) -> Result<(), Denial> {
        if evidence.binding != &self.binding {
            return Err(Denial::WrongBinding);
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
        self.terminal.map_or(Ok(()), Err)
    }

    /// Call before every dispatch with fresh principals and trusted Unix seconds.
    pub fn check(
        &mut self,
        user: &UserPrincipal,
        admin: &AdminPrincipal,
        live: Live<'_>,
        request: Request<'_>,
        now: i64,
    ) -> Result<(), Denial> {
        self.evaluate(live, request, now, |tenant, owner, generation, required| {
            Authority {
                user: (user.user(), user.generation()),
                admin: (admin.actor(), admin.generation()),
                domain: user.domain_id(),
                direct: !user.is_guest()
                    && user.impersonator().is_none()
                    && user.agent_grant_id().is_none(),
                admin_scope: admin.enforced_domain_scope(),
                roles: admin.role_group_ids().len(),
                unconfined: admin.is_unconfined(),
                global: !admin.global_permissions().is_empty(),
                classes: admin.sod_enforced().then(|| admin.active_sod_classes()),
                permissions: admin.permissions(),
            }
            .authorize(tenant, owner, generation, required)?;
            if admin.refused_for_scope(required) {
                return Err(Denial::Forbidden);
            }
            Ok(())
        })
    }

    fn evaluate(
        &mut self,
        live: Live<'_>,
        request: Request<'_>,
        now: i64,
        authorize: impl FnOnce(i64, ActorId, Generation, &[&str]) -> Result<(), Denial>,
    ) -> Result<(), Denial> {
        if request.binding != &self.binding {
            return Err(Denial::WrongBinding);
        }
        self.observe(live.evidence)?;
        authorize(
            self.binding.tenant_id,
            self.owner,
            self.binding.generation,
            live.required_permissions,
        )?;

        let floor = Floor::compile(live.policy, Some(&self.held_floor))?;
        if !(self.last_now..=MAX_UNIX_SECONDS).contains(&now) {
            return Err(Denial::InvalidTime);
        }
        let cutoff = now
            .checked_sub(MAX_EVENT_AGE_SECS)
            .ok_or(Denial::InvalidTime)?;
        let idle = now
            .checked_sub(self.last_activity)
            .ok_or(Denial::InvalidTime)?;
        let age = now.checked_sub(self.issued_at).ok_or(Denial::InvalidTime)?;

        // Commit valid tightening on refusals too. Bad policy and time cannot
        // move the clock, relax the floor or evict a replay entry.
        self.held_floor = floor;
        self.last_now = now;
        self.seen.retain(|event| event.observed_at > cutoff);
        if idle >= self.held_floor.max_idle_secs || age >= self.held_floor.max_abs_secs {
            self.terminal = Some(Denial::Expired);
            return Err(Denial::Expired);
        }
        if live.evidence.state == State::Quarantined {
            return Err(Denial::Quarantined);
        }
        if request.event_id <= 0
            || !(self.issued_at..=now).contains(&request.observed_at)
            || request.observed_at <= cutoff
        {
            return Err(Denial::InvalidEvidence);
        }
        self.check_peer(request.peer.fingerprint()?)?;
        if self
            .seen
            .iter()
            .any(|event| event.event_id == request.event_id)
        {
            return Err(Denial::Replay);
        }
        if self.seen.len() >= MAX_EVENTS {
            return Err(Denial::Capacity);
        }
        self.seen.try_reserve(1).map_err(|_| Denial::Capacity)?;
        self.seen.push(Seen {
            event_id: request.event_id,
            observed_at: request.observed_at,
        });
        if matches!(request.activity, Activity::Interactive) {
            self.last_activity = self.last_activity.max(request.observed_at);
        }
        Ok(())
    }

    fn check_peer(&mut self, peer: Fingerprint) -> Result<(), Denial> {
        let pin = self.held_floor.hard_pin;
        if (pin.device_key && self.original.device_key != peer.device_key)
            || (pin.ip && self.original.ip != peer.ip)
            || (pin.country && self.original.country != peer.country)
            || (pin.asn && self.original.asn != peer.asn)
        {
            self.terminal = Some(Denial::Compromised);
            return Err(Denial::Compromised);
        }
        self.held_floor.require_country(&peer)?;
        if self.original != peer {
            return Err(Denial::StepUpRequired);
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::Ipv4Addr;
    use AdminSessionGeoPinGuard as Guard;
    use Denial::*;

    const IP: Ipv4Addr = Ipv4Addr::new(192, 0, 2, 1);
    const SOFT: Pins = Pins {
        ip: false,
        country: false,
        asn: false,
        device_key: false,
    };
    const POLICY: Policy<'_> = Policy {
        max_idle_secs: 120,
        max_abs_secs: 300,
        hard_pin: SOFT,
        allowed_countries: None,
    };

    fn digest(byte: u8) -> CtOutput<Sha256> {
        CtOutput::new([byte; 32].into())
    }

    fn owner() -> ActorId {
        ActorId::new(42).unwrap()
    }

    fn binding() -> Binding {
        Binding::new(7, digest(1), Generation(3)).unwrap()
    }

    fn peer(device_key: &CtOutput<Sha256>) -> Peer<'_> {
        Peer {
            ip: IP.into(),
            country: "US",
            asn: 64496,
            device_key,
        }
    }

    fn guard() -> Guard {
        Guard::new(binding(), owner(), peer(&digest(2)), POLICY, 100).unwrap()
    }

    fn live(binding: &Binding) -> Live<'_> {
        Live {
            evidence: Evidence {
                binding,
                state: State::Active,
                compromised: false,
                locked: false,
                immutable: false,
                legal_hold: false,
            },
            policy: POLICY,
            required_permissions: &["users.read"],
        }
    }

    fn request<'a>(binding: &'a Binding, key: &'a CtOutput<Sha256>, now: i64) -> Request<'a> {
        Request {
            binding,
            peer: peer(key),
            event_id: now,
            observed_at: now,
            activity: Activity::Interactive,
        }
    }

    fn set(keys: &[&str]) -> BTreeSet<String> {
        keys.iter().map(|k| (*k).into()).collect()
    }

    fn authority<'a>(
        classes: &'a BTreeSet<String>,
        permissions: &'a BTreeSet<String>,
    ) -> Authority<'a> {
        let caller = (owner(), binding().generation);
        Authority {
            user: caller,
            admin: caller,
            domain: Some(7),
            direct: true,
            admin_scope: Some(7),
            roles: 1,
            unconfined: true,
            global: false,
            classes: Some(classes),
            permissions,
        }
    }

    fn check(g: &mut Guard, l: Live<'_>, r: Request<'_>, now: i64) -> Result<(), Denial> {
        g.evaluate(l, r, now, |tenant, owner, generation, required| {
            authority(&set(&["security"]), &set(&["users.read", "security.write"]))
                .authorize(tenant, owner, generation, required)
        })
    }

    #[test]
    fn rejects_invalid_sign_in_facts_and_clock_horizons() {
        for (tenant, id, generation) in [(0, 1, 3), (-1, 1, 3), (7, 0, 3), (7, 1, 0)] {
            assert_eq!(
                Binding::new(tenant, digest(id), Generation(generation)).err(),
                Some(InvalidBinding)
            );
        }
        let new = |policy, time| Guard::new(binding(), owner(), peer(&digest(2)), policy, time);
        for time in [-1, i64::MAX, MAX_UNIX_SECONDS - 299] {
            assert_eq!(new(POLICY, time).err(), Some(InvalidTime));
        }
        assert!(new(POLICY, 0).is_ok());
        assert!(new(POLICY, MAX_UNIX_SECONDS - 300).is_ok());
        for (max_idle_secs, max_abs_secs) in [
            (0, 300),
            (10, 0),
            (11, 10),
            (MAX_IDLE_SECS + 1, MAX_ABSOLUTE_SECS),
            (1, MAX_ABSOLUTE_SECS + 1),
            (1, i64::MAX),
        ] {
            assert_eq!(
                new(
                    Policy {
                        max_idle_secs,
                        max_abs_secs,
                        ..POLICY
                    },
                    100
                )
                .err(),
                Some(InvalidPolicy)
            );
        }
        assert_eq!(
            new(
                Policy {
                    allowed_countries: Some(&["GB"]),
                    ..POLICY
                },
                100
            )
            .err(),
            Some(CountryBlocked)
        );
    }

    #[test]
    fn only_assigned_exact_alpha_two_country_codes_are_valid() {
        let key = digest(2);
        assert!(COUNTRIES.is_sorted());
        for (index, code) in COUNTRIES.iter().enumerate() {
            assert_eq!(country_index(code), Some(index));
        }
        for code in [
            "",
            "A",
            "USA",
            "us",
            "Us",
            "U1",
            "ZZ",
            "UK",
            "AA",
            "AN",
            "XK",
            " US",
            "US ",
            "U\u{c}",
            "U\u{a0}",
            "U\u{034f}",
            "U\u{115f}",
            "U\u{1160}",
            "U\u{3164}",
            "U\u{ffa0}",
            "US\u{fe00}",
            "US\u{fe0f}",
            "US\u{e0100}",
            "US\u{e01ef}",
        ] {
            assert_eq!(country_index(code), None);
            let invalid = Peer {
                country: code,
                ..peer(&key)
            };
            assert_eq!(
                Guard::new(binding(), owner(), invalid, POLICY, 100).err(),
                Some(InvalidEvidence)
            );
        }
    }

    #[test]
    fn malformed_peer_evidence_never_renews_or_rebinds() {
        let (b, key, zero) = (binding(), digest(2), digest(0));
        let mut g = guard();
        let r = request(&b, &key, 110);
        for bad in [
            Peer {
                device_key: &zero,
                ..r.peer
            },
            Peer {
                country: "ZZ",
                ..r.peer
            },
            Peer { asn: 0, ..r.peer },
            Peer {
                asn: u32::MAX,
                ..r.peer
            },
        ] {
            assert_eq!(
                check(&mut g, live(&b), Request { peer: bad, ..r }, 110),
                Err(InvalidEvidence)
            );
        }
        for ip in [
            "::",
            "::ffff:0.0.0.0",
            "ff02::1",
            "::ffff:224.0.0.1",
            "::ffff:255.255.255.255",
        ] {
            let bad = Peer {
                ip: ip.parse().unwrap(),
                ..r.peer
            };
            assert_eq!(bad.fingerprint().err(), Some(InvalidEvidence));
        }
        assert_eq!(g.last_activity, 100);
        assert_eq!(check(&mut g, live(&b), r, 110), Ok(()));
    }

    #[test]
    fn foreign_request_or_evidence_cannot_set_or_discover_any_latch() {
        let (b, key) = (binding(), digest(2));
        let r = request(&b, &key, 101);
        for other in [
            Binding::new(8, digest(1), Generation(3)).unwrap(),
            Binding::new(7, digest(4), Generation(3)).unwrap(),
            Binding::new(7, digest(1), Generation(4)).unwrap(),
        ] {
            let mut g = guard();
            let foreign = Request {
                binding: &other,
                ..r
            };
            let mut l = live(&b);
            l.evidence.state = State::Quarantined;
            assert_eq!(check(&mut g, l, foreign, 101), Err(WrongBinding));
            l.evidence.compromised = true;
            let mut wrong_live = live(&other);
            wrong_live.evidence.compromised = true;
            assert_eq!(
                g.evaluate(l, foreign, -1, |_, _, _, _| unreachable!()),
                Err(WrongBinding)
            );
            assert_eq!(
                g.evaluate(wrong_live, r, -1, |_, _, _, _| unreachable!()),
                Err(WrongBinding)
            );
            assert_eq!(g.observe(wrong_live.evidence), Err(WrongBinding));
            assert_eq!(check(&mut g, live(&b), r, 101), Ok(()));
            assert_eq!(g.observe(l.evidence), Err(Compromised));
            assert_eq!(check(&mut g, live(&b), foreign, 101), Err(WrongBinding));
            assert_eq!(g.observe(live(&other).evidence), Err(WrongBinding));
        }
    }

    #[test]
    fn terminal_priority_only_escalates_even_without_a_clock_or_authority() {
        let (b, key) = (binding(), digest(2));
        let mut g = guard();
        let mut l = live(&b);
        l.policy.max_idle_secs = 0;
        let r = request(&b, &key, 100);
        let disabled = Evidence {
            state: State::Disabled,
            ..l.evidence
        };
        let revoked = Evidence {
            state: State::Revoked,
            ..disabled
        };
        let compromised = Evidence {
            compromised: true,
            ..revoked
        };
        let locked = Evidence {
            locked: true,
            ..compromised
        };
        let immutable = Evidence {
            immutable: true,
            ..locked
        };
        let hold = Evidence {
            legal_hold: true,
            ..immutable
        };
        for (evidence, reason) in [
            (disabled, Disabled),
            (revoked, Revoked),
            (compromised, Compromised),
            (locked, Locked),
            (immutable, Immutable),
            (hold, LegalHold),
        ] {
            l.evidence = evidence;
            assert_eq!(
                g.evaluate(l, r, i64::MAX, |_, _, _, _| unreachable!()),
                Err(reason)
            );
            assert_eq!(g.observe(disabled), Err(reason));
            assert_eq!(g.observe(live(&b).evidence), Err(reason));
        }
        assert_eq!(g.last_now, 100);
    }

    #[test]
    fn authorization_precedes_quarantine_policy_time_and_drift() {
        let (b, key) = (binding(), digest(3));
        let mut g = guard();
        let mut l = live(&b);
        let r = request(&b, &key, 101);
        l.policy.hard_pin.device_key = true;
        for state in [State::Quarantined, State::Active] {
            l.evidence.state = state;
            for (idle, now) in [(0, 101), (2, -1), (2, 101)] {
                l.policy.max_idle_secs = idle;
                assert_eq!(
                    g.evaluate(l, r, now, |_, _, _, _| Err(Forbidden)),
                    Err(Forbidden)
                );
            }
        }
        assert_eq!(g.last_now, 100);
        assert!(g.held_floor == Floor::compile(POLICY, None).unwrap());
        l.evidence.state = State::Quarantined;
        assert_eq!(g.observe(l.evidence), Ok(()));
        assert_eq!(check(&mut g, l, r, 101), Err(Quarantined));
        assert_eq!(g.last_activity, 100);
        assert!(g.seen.is_empty());
        assert_eq!(
            check(&mut g, live(&b), request(&b, &digest(2), 101), 101),
            Ok(())
        );
    }

    #[test]
    fn caller_pair_is_sealed_to_owner_tenant_and_session_generation() {
        let classes = set(&["security"]);
        let perms = set(&["users.read", "security.write"]);
        let a = authority(&classes, &perms);
        let required = ["users.read"];
        let gen = binding().generation;
        assert_eq!(a.user.1, gen);
        assert_eq!(a.authorize(7, owner(), gen, &required), Ok(()));
        let zero = (owner(), Generation(0));
        let stale = (owner(), Generation(2));
        let newer = (owner(), Generation(9));
        let other = (ActorId::new(43).unwrap(), gen);
        for bad in [
            Authority { direct: false, ..a },
            Authority { domain: None, ..a },
            Authority {
                domain: Some(8),
                ..a
            },
            Authority {
                user: zero,
                admin: zero,
                ..a
            },
            Authority {
                user: stale,
                admin: stale,
                ..a
            },
            Authority {
                user: newer,
                admin: newer,
                ..a
            },
            Authority {
                admin: (owner(), Generation(8)),
                ..a
            },
            Authority { admin: other, ..a },
            Authority {
                user: other,
                admin: other,
                ..a
            },
            Authority {
                admin_scope: None,
                ..a
            },
            Authority {
                admin_scope: Some(8),
                ..a
            },
            Authority { roles: 0, ..a },
            Authority { roles: 2, ..a },
            Authority { global: true, ..a },
            Authority {
                unconfined: false,
                ..a
            },
            Authority { classes: None, ..a },
        ] {
            assert_eq!(bad.authorize(7, owner(), gen, &required), Err(Forbidden));
        }
    }

    #[test]
    fn requires_exact_security_class_and_complete_permission_subset() {
        let classes = set(&["security"]);
        let perms = set(&["users.read", "security.write"]);
        let a = authority(&classes, &perms);
        let gen = binding().generation;
        for bad in [set(&[]), set(&["audit"]), set(&["security", "system"])] {
            assert_eq!(
                authority(&bad, &perms).authorize(7, owner(), gen, &["users.read"]),
                Err(Forbidden)
            );
        }
        for extra in [
            "users.impersonate",
            "audit.read",
            "users.create",
            "security.write.extra",
            "users.read\u{c}",
        ] {
            let grants = set(&["users.read", extra]);
            assert_eq!(
                authority(&classes, &grants).authorize(7, owner(), gen, &["users.read"]),
                Err(Forbidden)
            );
        }
        for required in [
            &[][..],
            &["roles.manage"],
            &["users.read", "users.read"],
            &["users.read", "security.write", "roles.manage"],
        ] {
            assert_eq!(a.authorize(7, owner(), gen, required), Err(Forbidden));
        }
        assert_eq!(
            a.authorize(7, owner(), gen, &["security.write", "users.read"]),
            Ok(())
        );
    }

    #[test]
    fn mapped_v4_and_native_v6_are_canonical_at_enrollment_and_use() {
        let (b, key) = (binding(), digest(2));
        let r = request(&b, &key, 101);
        let policy = Policy {
            hard_pin: Pins { ip: true, ..SOFT },
            ..POLICY
        };
        let v4 = IpAddr::V4(IP);
        let mapped = IpAddr::V6(IP.to_ipv6_mapped());
        let v6 = "2001:db8::1234".parse().unwrap();
        for (start, current) in [(v4, mapped), (mapped, v4), (v6, v6)] {
            let mut g = Guard::new(
                b.clone(),
                owner(),
                Peer {
                    ip: start,
                    ..r.peer
                },
                policy,
                100,
            )
            .unwrap();
            let next = Request {
                peer: Peer {
                    ip: current,
                    ..r.peer
                },
                ..r
            };
            assert_eq!(check(&mut g, live(&b), next, 101), Ok(()));
        }
    }

    #[test]
    fn every_pin_survives_soft_drift_and_a_stale_looser_policy() {
        let (b, key, changed) = (binding(), digest(2), digest(3));
        let r = request(&b, &key, 101);
        for (pin, peer) in [
            (
                Pins { ip: true, ..SOFT },
                Peer {
                    ip: "2001:db8::1".parse().unwrap(),
                    ..r.peer
                },
            ),
            (
                Pins { asn: true, ..SOFT },
                Peer {
                    asn: 64497,
                    ..r.peer
                },
            ),
            (
                Pins {
                    country: true,
                    ..SOFT
                },
                Peer {
                    country: "CA",
                    ..r.peer
                },
            ),
            (
                Pins {
                    device_key: true,
                    ..SOFT
                },
                Peer {
                    device_key: &changed,
                    ..r.peer
                },
            ),
        ] {
            let mut g = guard();
            let drift = Request { peer, ..r };
            let mut l = live(&b);
            assert_eq!(check(&mut g, l, drift, 101), Err(StepUpRequired));
            assert_eq!(g.last_activity, 100);
            l.policy.hard_pin = pin;
            l.policy.allowed_countries = Some(&["US"]);
            assert_eq!(check(&mut g, l, request(&b, &key, 102), 102), Ok(()));
            let next = Request {
                peer,
                ..request(&b, &key, 103)
            };
            assert_eq!(check(&mut g, live(&b), next, 103), Err(Compromised));
            assert_eq!(g.last_activity, 102);
            assert_eq!(check(&mut g, live(&b), r, 101), Err(Compromised));
            l.evidence.state = State::Revoked;
            assert_eq!(g.observe(l.evidence), Err(Compromised));
        }
    }

    #[test]
    fn a_new_hard_pin_applies_to_the_current_request_before_soft_drift_or_replay() {
        let (b, key, changed) = (binding(), digest(2), digest(3));
        let mut g = guard();
        let mut l = live(&b);
        let mut r = request(&b, &key, 101);
        assert_eq!(check(&mut g, l, r, 101), Ok(()));
        l.policy.hard_pin.device_key = true;
        r.peer.country = "CA";
        r.peer.device_key = &changed;
        assert_eq!(check(&mut g, l, r, 102), Err(Compromised));
        assert_eq!(g.observe(live(&b).evidence), Err(Compromised));
        assert_eq!(g.last_activity, 101);
    }

    #[test]
    fn disjoint_or_malformed_updates_and_bad_clocks_do_not_mutate_state() {
        let (b, key) = (binding(), digest(2));
        let mut g = guard();
        let mut l = live(&b);
        l.policy.allowed_countries = Some(&["US", "CA"]);
        let r = request(&b, &key, 101);
        assert_eq!(check(&mut g, l, r, 101), Ok(()));
        let held = Floor::compile(l.policy, None).unwrap();
        l.policy.max_idle_secs = 1;
        l.policy.hard_pin.device_key = true;
        let oversized = ["US"; COUNTRIES.len() + 1];
        for codes in [&["GB", "FR"][..], &[], &["US", "US"], &["us"], &oversized] {
            l.policy.allowed_countries = Some(codes);
            assert_eq!(check(&mut g, l, r, 200), Err(InvalidPolicy));
        }
        l.policy.allowed_countries = Some(&["US"]);
        for now in [-1, 100, MAX_UNIX_SECONDS + 1, i64::MAX] {
            assert_eq!(check(&mut g, l, r, now), Err(InvalidTime));
        }
        l.policy.max_abs_secs = 0;
        assert_eq!(check(&mut g, l, r, 200), Err(InvalidPolicy));
        assert!(g.held_floor == held);
        assert_eq!((g.last_activity, g.last_now, g.seen.len()), (101, 101, 1));
        assert_eq!(check(&mut g, live(&b), r, 101), Err(Replay));
        assert_eq!(check(&mut g, live(&b), request(&b, &key, 103), 103), Ok(()));
    }

    #[test]
    fn denied_checks_hold_country_intersections_and_tighter_deadlines() {
        let (b, key) = (binding(), digest(2));
        let mut l = live(&b);
        l.policy.max_idle_secs = 5;
        l.policy.max_abs_secs = 9;
        l.policy.allowed_countries = Some(&["US", "CA"]);
        let mut idle = guard();
        let mut absolute = guard();
        for g in [&mut idle, &mut absolute] {
            let mut r = request(&b, &key, 101);
            r.peer.country = "GB";
            assert_eq!(check(g, l, r, 101), Err(CountryBlocked));
            assert_eq!(check(g, live(&b), r, 102), Err(CountryBlocked));
            let mut overlap = live(&b);
            overlap.policy.allowed_countries = Some(&["US", "GB"]);
            r.peer.country = "CA";
            assert_eq!(check(g, overlap, r, 103), Err(CountryBlocked));
            r.peer.country = "GB";
            assert_eq!(check(g, live(&b), r, 104), Err(CountryBlocked));
            assert_eq!(g.last_activity, 100);
        }
        let mut passive = request(&b, &key, 104);
        passive.activity = Activity::Passive;
        assert_eq!(check(&mut idle, live(&b), passive, 104), Ok(()));
        assert_eq!(
            check(&mut idle, live(&b), request(&b, &key, 105), 105),
            Err(Expired)
        );
        assert_eq!(idle.observe(l.evidence), Err(Expired));
        for now in [104, 108] {
            assert_eq!(
                check(&mut absolute, live(&b), request(&b, &key, now), now),
                Ok(())
            );
        }
        assert_eq!(
            check(&mut absolute, live(&b), request(&b, &key, 109), 109),
            Err(Expired)
        );
        l.evidence.state = State::Revoked;
        assert_eq!(absolute.observe(l.evidence), Err(Revoked));
    }

    #[test]
    fn replay_is_per_session_and_event_and_cannot_refresh_idle() {
        let (b, key) = (binding(), digest(2));
        let other = Binding::new(7, digest(4), Generation(3)).unwrap();
        let mut g = guard();
        let mut second = Guard::new(other.clone(), owner(), peer(&key), POLICY, 100).unwrap();
        let r = request(&b, &key, 101);
        for bad in [
            Request { event_id: 0, ..r },
            Request {
                observed_at: 99,
                ..r
            },
            Request {
                observed_at: 102,
                ..r
            },
        ] {
            assert_eq!(check(&mut g, live(&b), bad, 101), Err(InvalidEvidence));
        }
        assert_eq!(check(&mut g, live(&b), r, 102), Ok(()));
        assert_eq!(
            check(&mut second, live(&other), request(&other, &key, 101), 102),
            Ok(())
        );
        assert_eq!(check(&mut g, live(&b), r, 103), Err(Replay));
        assert_eq!(g.last_activity, 101);
        let next = Request { event_id: 42, ..r };
        assert_eq!(check(&mut g, live(&b), next, 103), Ok(()));
        assert_eq!(g.seen.len(), 2);
        let expires = 101 + MAX_EVENT_AGE_SECS;
        assert_eq!(check(&mut g, live(&b), r, expires), Err(InvalidEvidence));
        assert!(g.seen.is_empty());
        assert_eq!(g.last_activity, 101);
    }

    #[test]
    fn capacity_never_discards_unexpired_evidence() {
        let (b, key) = (binding(), digest(2));
        let mut g = guard();
        g.seen = (1..=i64::try_from(MAX_EVENTS).unwrap())
            .map(|event_id| Seen {
                event_id,
                observed_at: 100,
            })
            .collect();
        let r = Request {
            event_id: i64::MAX,
            ..request(&b, &key, 101)
        };
        assert_eq!(check(&mut g, live(&b), r, 101), Err(Capacity));
        assert_eq!(g.last_activity, 100);
        assert_eq!(
            check(&mut g, live(&b), Request { event_id: 1, ..r }, 101),
            Err(Replay)
        );
        assert_eq!(check(&mut g, live(&b), r, 100 + MAX_EVENT_AGE_SECS), Ok(()));
        assert_eq!(g.seen.len(), 1);
    }
}
