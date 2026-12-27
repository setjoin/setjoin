//! SAML 2.0 SLO admission after pinned signature verification. Use the sibling
//! `saml_slo_logout_provider!` for SHA-256 CtOutput comparisons, canonical HTTPS
//! parsing and the sealed, direct session owner check. Never log projections.
//!
//! Serialize observations and consumption under the same lock per registration.
//! The host must atomically persist spent IDs and session termination, then
//! report termination via observe. Restore both and the clock floors before
//! admission after restart or rotation. A local guard cannot coordinate replicas.
#![forbid(unsafe_code)]

use super::saml_assertion_window_guard::{SamlProvider, MAX_IDS_PER_TENANT};
use super::saml_slo_logout_guard::{
    Hash, Kind, LiveSession, Message, SessionKey, SloProvider, MAX_LIFETIME_SECONDS,
};
pub use super::saml_xml_sig_wrap_guard::Binding;
use setjoin_contracts::ids::Generation;

const MAX_SESSIONS: usize = 128;
const MAX_UNIX_SECONDS: i64 = 253_402_300_799;
const ZERO: Hash = [0; 32];

/// Internal only. Return a uniform refusal to the peer.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Denial {
    InvalidBinding,
    InvalidPolicy,
    InvalidTime,
    InvalidMessage,
    Unauthorized,
    LoggedOut,
    Revoked,
    Replay,
    Capacity,
}

/// Committed request or response ID and original signed IssueInstant.
#[derive(Clone, Copy)]
pub struct ReplayEvidence {
    pub logout_id_digest: Hash,
    pub issued_at: i64,
}

/// Trusted session facts only. Both termination and revocation apply to
/// this exact session. Never copy state flags from the browser or XML.
#[derive(Clone, Copy)]
pub struct Observation<'a> {
    pub binding: Binding<'a>,
    pub session: LiveSession,
    pub revoked: bool,
    pub replay: Option<ReplayEvidence>,
}

/// Chosen by the host. For inbound requests pin the authenticated request
/// ID. For responses pin the outstanding local LogoutRequest ID from the
/// original session transaction. Missing pending state cannot change flow.
#[derive(Clone, Copy)]
pub enum ExpectedId {
    LogoutRequest(Hash),
    InResponseTo(Hash),
}

#[derive(Clone, Copy)]
pub struct Expected<'a> {
    pub live: Observation<'a>,
    pub request: ExpectedId,
    /// Exclusive age limit in seconds, from 1 through 300. No future skew.
    pub max_age_seconds: i64,
}

/// Bind the verifier's actual registration to the exact signed message.
/// Reject ambiguous XML, unsupported signatures, missing or multiple session
/// selectors and unsigned fields upstream. For responses recover the session
/// from the pinned pending request, never RelayState. Use the earliest exclusive
/// expiry across the signed constraints and local lifetime limit.
#[derive(Clone, Copy)]
pub struct Logout<'a> {
    pub binding: Binding<'a>,
    pub message: Message<'a>,
}

fn visible(value: &str) -> bool {
    (1..=2048).contains(&value.len()) && value.bytes().all(|b| b.is_ascii_graphic())
}

fn public_ip(ip: std::net::IpAddr) -> bool {
    match ip.to_canonical() {
        std::net::IpAddr::V4(v4) => {
            let [a, b, c, _] = v4.octets();
            !v4.is_unspecified()
                && !v4.is_loopback()
                && !v4.is_multicast()
                && !v4.is_broadcast()
                && !v4.is_private()
                && !v4.is_link_local()
                && a != 0
                && a < 240
                && !(a == 100 && (64..=127).contains(&b))
                && !((a, b, c) == (192, 0, 2)
                    || (a, b, c) == (198, 51, 100)
                    || (a, b, c) == (203, 0, 113))
        }
        std::net::IpAddr::V6(v6) => {
            let seg = v6.segments();
            !v6.is_unspecified()
                && !v6.is_loopback()
                && !v6.is_multicast()
                && !v6.is_unique_local()
                && !v6.is_unicast_link_local()
                && !(seg[0] == 0x2001 && seg[1] == 0x0db8)
        }
    }
}

fn valid_https_url(p: &impl SamlProvider, value: &str) -> bool {
    if !visible(value) || !p.valid_acs(value) {
        return false;
    }
    let Some(rest) = value.strip_prefix("https://") else {
        return false;
    };
    let authority = rest.split(['/', '?']).next().unwrap_or(rest);
    if authority.contains('@') {
        return false;
    }
    let host = if let Some(after_open) = authority.strip_prefix('[') {
        let Some((v6, _)) = after_open.split_once(']') else {
            return false;
        };
        v6
    } else {
        authority.split(':').next().unwrap_or(authority)
    };
    let lower = host.to_ascii_lowercase();
    if lower.is_empty() || lower == "localhost" || lower.ends_with(".localhost") {
        return false;
    }
    match host.parse::<std::net::IpAddr>() {
        Ok(ip) => public_ip(ip),
        Err(_) => true,
    }
}

fn valid_entity(p: &impl SamlProvider, value: &str) -> bool {
    visible(value)
        && match value.strip_prefix("urn:") {
            Some(id) => !id.is_empty(),
            None => valid_https_url(p, value),
        }
}

fn matches_key(p: &impl SamlProvider, a: SessionKey, b: SessionKey) -> bool {
    a.tenant_id == b.tenant_id
        && p.ct_eq(a.idp_hash, b.idp_hash)
            & p.ct_eq(a.name_id_hash, b.name_id_hash)
            & p.ct_eq(a.session_index_hash, b.session_index_hash)
}

// Retain IDs through the largest legal window, even if policy later widens.
fn deadline(issued_at: i64) -> Result<i64, Denial> {
    issued_at
        .checked_add(MAX_LIFETIME_SECONDS)
        .filter(|end| issued_at >= 0 && *end <= MAX_UNIX_SECONDS)
        .ok_or(Denial::InvalidTime)
}

struct Spent {
    request: Hash,
    message: Hash,
    until: i64,
}

impl Spent {
    fn contains(&self, p: &impl SamlProvider, id: Hash) -> bool {
        p.ct_eq(self.request, id) | p.ct_eq(self.message, id)
    }
}

struct Session {
    pin: LiveSession,
    revoked: bool,
    spent: Vec<Spent>,
    sealed_until: Option<i64>,
    last_now: i64,
}

impl Session {
    fn observe_replay(
        &mut self,
        p: &impl SamlProvider,
        evidence: ReplayEvidence,
        limit: usize,
    ) -> Denial {
        let id = evidence.logout_id_digest;
        if p.ct_eq(id, ZERO) {
            return Denial::InvalidMessage;
        }
        let Ok(until) = deadline(evidence.issued_at) else {
            return Denial::InvalidTime;
        };
        if until <= self.last_now {
            return Denial::Replay;
        }
        let mut found = false;
        for entry in &mut self.spent {
            if entry.contains(p, id) {
                entry.until = entry.until.max(until);
                found = true;
            }
        }
        if !found {
            if self.spent.len() >= limit {
                // Cover unrecorded authoritative spends without evicting a
                // live ID or closing any other session. Events may reorder.
                self.sealed_until = Some(self.sealed_until.map_or(until, |end| end.max(until)));
                return Denial::Capacity;
            }
            self.spent.push(Spent {
                request: id,
                message: id,
                until,
            });
        }
        Denial::Replay
    }

    fn consume(
        &mut self,
        p: &impl SamlProvider,
        expected: &Expected<'_>,
        message: &Message<'_>,
        now: i64,
        limit: usize,
    ) -> Result<(), Denial> {
        let id = message.message_id_hash;
        let request = match (expected.request, message.kind) {
            (ExpectedId::LogoutRequest(pin), Kind::LogoutRequest) if p.ct_eq(pin, id) => id,
            (
                ExpectedId::InResponseTo(pin),
                Kind::LogoutResponse {
                    in_response_to_hash,
                    success: true,
                },
            ) if p.ct_eq(pin, in_response_to_hash) & !p.ct_eq(pin, id) => pin,
            _ => return Err(Denial::InvalidMessage),
        };
        if p.ct_eq(request, ZERO) | p.ct_eq(id, ZERO) {
            return Err(Denial::InvalidMessage);
        }

        let valid_clock = (self.last_now..=MAX_UNIX_SECONDS).contains(&now);
        let active = |end| !valid_clock || now < end;
        let mut replay = self.sealed_until.is_some_and(active);
        for entry in &self.spent {
            replay |= active(entry.until) & (entry.contains(p, request) | entry.contains(p, id));
        }
        if replay {
            return Err(Denial::Replay);
        }
        if !(1..=MAX_LIFETIME_SECONDS).contains(&expected.max_age_seconds) {
            return Err(Denial::InvalidPolicy);
        }
        let until = deadline(message.issued_at)?;
        if !valid_clock
            || now
                .checked_sub(message.issued_at)
                .is_none_or(|age| !(0..expected.max_age_seconds).contains(&age))
            || now >= message.not_on_or_after
            || message.not_on_or_after > until
        {
            return Err(Denial::InvalidTime);
        }

        if self.spent.iter().filter(|entry| now < entry.until).count() >= limit {
            return Err(Denial::Capacity);
        }
        // Commit reclamation and the rollback floor together with the spend.
        self.spent.retain(|entry| now < entry.until);
        self.sealed_until = None;
        self.last_now = now;
        self.spent.push(Spent {
            request,
            message: id,
            until,
        });
        Ok(())
    }
}

pub struct SamlSloLogoutPinGuard<'a, P> {
    binding: Binding<'a>,
    destination: &'a str,
    sessions: Vec<Session>,
    capacity_per_session: usize,
    provider: P,
}

impl<'a, P: SloProvider> SamlSloLogoutPinGuard<'a, P> {
    /// Reserve disjoint quotas for server-selected sessions. Share the tenant
    /// budget across registrations and never allocate from an inbound selector.
    pub fn new(
        binding: Binding<'a>,
        destination: &'a str,
        sessions: &[LiveSession],
        capacity_per_session: usize,
        provider: P,
    ) -> Result<Self, Denial> {
        if binding.tenant_id <= 0
            || binding.generation == Generation(0)
            || !valid_entity(&provider, binding.sp_entity_id)
            || !valid_https_url(&provider, destination)
        {
            return Err(Denial::InvalidBinding);
        }
        if !(1..=MAX_SESSIONS).contains(&sessions.len())
            || capacity_per_session == 0
            || sessions
                .len()
                .checked_mul(capacity_per_session)
                .is_none_or(|total| total > MAX_IDS_PER_TENANT)
        {
            return Err(Denial::InvalidPolicy);
        }
        let mut buckets = Vec::<Session>::new();
        buckets
            .try_reserve_exact(sessions.len())
            .map_err(|_| Denial::Capacity)?;
        for &pin in sessions {
            let key = pin.key;
            if key.tenant_id != binding.tenant_id
                || pin.generation == Generation(0)
                || provider.ct_eq(key.idp_hash, ZERO)
                || provider.ct_eq(key.name_id_hash, ZERO)
                || provider.ct_eq(key.session_index_hash, ZERO)
                || buckets
                    .iter()
                    .any(|s| matches_key(&provider, s.pin.key, key))
            {
                return Err(Denial::InvalidBinding);
            }
            let mut spent = Vec::new();
            spent
                .try_reserve_exact(capacity_per_session)
                .map_err(|_| Denial::Capacity)?;
            buckets.push(Session {
                pin,
                revoked: false,
                spent,
                sealed_until: None,
                last_now: 0,
            });
        }
        Ok(Self {
            binding,
            destination,
            sessions: buckets,
            capacity_per_session,
            provider,
        })
    }

    /// Import committed facts without a user, message, clock or policy. A
    /// refusal may latch evidence. Success alone never authorizes logout.
    pub fn observe(&mut self, live: &Observation<'_>) -> Result<(), Denial> {
        self.apply_observation(live).map(|_| ())
    }

    fn apply_observation(&mut self, live: &Observation<'_>) -> Result<(&P, &mut Session), Denial> {
        let current = live.session;
        if live.binding != self.binding
            || current.key.tenant_id != self.binding.tenant_id
            || current.generation == Generation(0)
        {
            return Err(Denial::InvalidBinding);
        }
        let p = &self.provider;
        let session = self
            .sessions
            .iter_mut()
            .find(|s| {
                s.pin.owner == current.owner
                    && s.pin.generation == current.generation
                    && matches_key(p, s.pin.key, current.key)
            })
            .ok_or(Denial::InvalidBinding)?;
        session.pin.terminated |= current.terminated;
        session.revoked |= live.revoked;
        // Import all independent evidence before choosing a denial.
        let replay = live
            .replay
            .map(|evidence| session.observe_replay(p, evidence, self.capacity_per_session));
        if session.pin.terminated {
            return Err(Denial::LoggedOut);
        }
        if session.revoked {
            return Err(Denial::Revoked);
        }
        if let Some(denial) = replay {
            return Err(denial);
        }
        Ok((p, session))
    }

    /// Consume one signed exchange. Report committed logout separately,
    /// including when this worker did not perform the session mutation.
    pub fn consume(
        &mut self,
        user: &P::User,
        expected: &Expected<'_>,
        logout: &Logout<'_>,
        now: i64,
    ) -> Result<(), Denial> {
        let binding = self.binding;
        let destination = self.destination;
        let limit = self.capacity_per_session;
        let (p, session) = self.apply_observation(&expected.live)?;
        let message = &logout.message;
        let live = &expected.live.session;
        if logout.binding != binding
            || message.audience != binding.sp_entity_id
            || message.destination != destination
            || !matches_key(p, live.key, message.session)
        {
            return Err(Denial::InvalidBinding);
        }
        if message.signature.is_none() || !p.require_direct_user(user, live) {
            return Err(Denial::Unauthorized);
        }
        session.consume(p, expected, message, now, limit)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::saml_slo_logout_guard::VerifiedSignature;
    use setjoin_contracts::ids::ActorId;

    const BINDING: Binding<'static> = Binding {
        tenant_id: 1,
        sp_entity_id: "urn:example:sp",
        generation: Generation(7),
    };
    const DEST: &str = "https://sp.example/logout";
    const END: i64 = 100 + MAX_LIFETIME_SECONDS;
    type User = (Option<i64>, i64, Generation);
    const USER: User = (Some(1), 5, Generation(3));
    struct Checks;

    impl SamlProvider for Checks {
        fn sha256(&self, value: &str) -> Hash {
            let hex = setjoin_contracts::command::request_digest_v1(value);
            setjoin_contracts::ids::Digest::from_hex(&hex).unwrap().0
        }

        fn ct_eq(&self, left: Hash, right: Hash) -> bool {
            left == right
        }

        fn valid_acs(&self, url: &str) -> bool {
            crate::saml_assertion_window_provider!(@acs url)
        }
    }

    impl SloProvider for Checks {
        type User = User;

        fn require_direct_user(&self, user: &User, live: &LiveSession) -> bool {
            *user == (Some(live.key.tenant_id), live.owner.get(), live.generation)
        }
    }

    fn session(index: u8) -> LiveSession {
        LiveSession {
            key: SessionKey {
                tenant_id: 1,
                idp_hash: [1; 32],
                name_id_hash: [2; 32],
                session_index_hash: [index; 32],
            },
            owner: ActorId::new(5).unwrap(),
            generation: Generation(3),
            terminated: false,
        }
    }

    type Guard = SamlSloLogoutPinGuard<'static, Checks>;

    fn guard(limit: usize) -> Guard {
        Guard::new(BINDING, DEST, &[session(3), session(4)], limit, Checks).unwrap()
    }

    fn request(index: u8, id: u8, issued_at: i64) -> (Expected<'static>, Logout<'static>) {
        let live = Observation {
            binding: BINDING,
            session: session(index),
            revoked: false,
            replay: None,
        };
        let expected = Expected {
            live,
            request: ExpectedId::LogoutRequest([id; 32]),
            max_age_seconds: 30,
        };
        let message = Message {
            session: live.session.key,
            message_id_hash: [id; 32],
            kind: Kind::LogoutRequest,
            signature: Some(VerifiedSignature::RsaSha256),
            audience: BINDING.sp_entity_id,
            destination: DEST,
            issued_at,
            not_on_or_after: issued_at + MAX_LIFETIME_SECONDS,
        };
        (
            expected,
            Logout {
                binding: BINDING,
                message,
            },
        )
    }

    fn response(id: u8, request_id: u8) -> (Expected<'static>, Logout<'static>) {
        let (mut e, mut m) = request(3, id, 100);
        e.request = ExpectedId::InResponseTo([request_id; 32]);
        m.message.kind = Kind::LogoutResponse {
            in_response_to_hash: [request_id; 32],
            success: true,
        };
        (e, m)
    }

    fn observed(id: u8, issued_at: i64) -> Observation<'static> {
        let mut live = request(3, id, 100).0.live;
        live.replay = Some(ReplayEvidence {
            logout_id_digest: [id; 32],
            issued_at,
        });
        live
    }

    #[test]
    fn bounded_registration_and_session_pins() {
        let pin = session(3);
        for bad in [
            Binding {
                tenant_id: 0,
                ..BINDING
            },
            Binding {
                generation: Generation(0),
                ..BINDING
            },
            Binding {
                sp_entity_id: "",
                ..BINDING
            },
        ] {
            assert!(Guard::new(bad, DEST, &[pin], 1, Checks).is_err());
        }
        for uri in [
            "https://127.1/logout",
            "https://010.0.0.1/logout",
            "https://127.0.0.1/logout",
            "https://[::1]/logout",
            "https://localhost/logout",
            "https://169.254.169.254/latest/meta-data",
            "https://[fe80::1]/logout",
            "https://10.0.0.1/logout",
            "https://172.16.0.1/logout",
            "https://192.168.1.1/logout",
            "https://[fc00::1]/logout",
            "https://0.0.0.0/logout",
            "https://[::]/logout",
            "https://224.0.0.1/logout",
            "https://[::ffff:7f00:1]/logout",
            "https://[::ffff:a9fe:a9fe]/logout",
            "https://user@sp.example/logout",
            "https://sp.example/logout#fragment",
            &format!("https://sp.example/{}", "x".repeat(2048)),
        ] {
            assert!(SamlSloLogoutPinGuard::new(BINDING, uri, &[pin], 1, Checks).is_err());
        }
        for ch in [
            '\u{c}',
            '\u{85}',
            '\u{a0}',
            '\u{202e}',
            '\u{200b}',
            '\u{115f}',
            '\u{1160}',
            '\u{3164}',
            '\u{ffa0}',
            '\u{fe00}',
            '\u{fe0f}',
            '\u{e0100}',
            '\u{e01ef}',
        ] {
            let uri = format!("urn:example:{ch}sp");
            let bad = Binding {
                sp_entity_id: &uri,
                ..BINDING
            };
            assert!(SamlSloLogoutPinGuard::new(bad, DEST, &[pin], 1, Checks).is_err());
        }
        let key = pin.key;
        for bad in [
            SessionKey {
                tenant_id: 2,
                ..key
            },
            SessionKey {
                idp_hash: ZERO,
                ..key
            },
            SessionKey {
                name_id_hash: ZERO,
                ..key
            },
            SessionKey {
                session_index_hash: ZERO,
                ..key
            },
        ] {
            let session = LiveSession { key: bad, ..pin };
            assert!(Guard::new(BINDING, DEST, &[session], 1, Checks).is_err());
        }
        let zero = LiveSession {
            generation: Generation(0),
            ..pin
        };
        for pins in [&[][..], &[zero], &[pin, pin], &[pin; MAX_SESSIONS + 1]] {
            assert!(Guard::new(BINDING, DEST, pins, 1, Checks).is_err());
        }
        for limit in [0, MAX_IDS_PER_TENANT / 2 + 1, usize::MAX] {
            assert!(Guard::new(BINDING, DEST, &[pin, session(4)], limit, Checks).is_err());
        }
    }

    #[test]
    fn rejects_unsigned_foreign_or_indirect_logout_without_spending() {
        let (e, m) = request(3, 5, 100);
        let mut g = guard(1);
        for actor in [
            (None, 5, Generation(3)),
            (Some(2), 5, Generation(3)),
            (Some(1), 6, Generation(3)),
            (Some(1), 5, Generation(0)),
            (Some(1), 5, Generation(4)),
        ] {
            assert_eq!(g.consume(&actor, &e, &m, 100), Err(Denial::Unauthorized));
        }
        let mut unsigned = m;
        unsigned.message.signature = None;
        assert_eq!(
            g.consume(&USER, &e, &unsigned, 100),
            Err(Denial::Unauthorized)
        );
        let key = m.message.session;
        for other in [
            SessionKey {
                tenant_id: 2,
                ..key
            },
            SessionKey {
                idp_hash: [9; 32],
                ..key
            },
            SessionKey {
                name_id_hash: [9; 32],
                ..key
            },
            SessionKey {
                session_index_hash: ZERO,
                ..key
            },
            session(4).key,
        ] {
            let mut bad = m;
            bad.message.session = other;
            assert_eq!(g.consume(&USER, &e, &bad, 100), Err(Denial::InvalidBinding));
        }
        for binding in [
            Binding {
                tenant_id: 2,
                ..BINDING
            },
            Binding {
                generation: Generation(0),
                ..BINDING
            },
            Binding {
                generation: Generation(8),
                ..BINDING
            },
            Binding {
                sp_entity_id: "urn:example:SP",
                ..BINDING
            },
        ] {
            let bad = Logout { binding, ..m };
            assert_eq!(g.consume(&USER, &e, &bad, 100), Err(Denial::InvalidBinding));
        }
        let mut bad = m;
        bad.message.audience = "urn:example:SP";
        assert_eq!(g.consume(&USER, &e, &bad, 100), Err(Denial::InvalidBinding));
        bad = m;
        bad.message.destination = "https://sp.example/logout/";
        assert_eq!(g.consume(&USER, &e, &bad, 100), Err(Denial::InvalidBinding));
        assert_eq!(g.sessions[0].last_now, 0);
        assert_eq!(g.consume(&USER, &e, &m, 100), Ok(()));
    }

    #[test]
    fn exact_request_and_response_pins_burn_both_ids() {
        let mut g = guard(2);
        let (e, m) = response(6, 5);
        let mut failed = m;
        failed.message.kind = Kind::LogoutResponse {
            in_response_to_hash: [5; 32],
            success: false,
        };
        for (expected, logout) in [
            request(3, 0, 100),
            response(0, 5),
            response(6, 0),
            response(6, 6),
            (e, failed),
            (e, response(6, 7).1),
            (e, request(3, 5, 100).1),
            (request(3, 6, 100).0, m),
            (request(3, 6, 100).0, request(3, 7, 100).1),
        ] {
            assert_eq!(
                g.consume(&USER, &expected, &logout, 100),
                Err(Denial::InvalidMessage)
            );
        }
        assert_eq!(g.consume(&USER, &e, &m, 100), Ok(()));
        for id in [5, 6] {
            for (expected, logout) in [request(3, id, 100), response(id, 8), response(8, id)] {
                for now in [-1, 100, i64::MAX] {
                    assert_eq!(
                        g.consume(&USER, &expected, &logout, now),
                        Err(Denial::Replay)
                    );
                }
            }
        }
        let (other, msg) = request(4, 5, 100);
        assert_eq!(g.consume(&USER, &other, &msg, 100), Ok(()));
    }

    #[test]
    fn terminal_facts_survive_stale_snapshots_and_precede_all_admission_checks() {
        for (terminated, revoked, denial) in [
            (false, true, Denial::Revoked),
            (true, false, Denial::LoggedOut),
            (true, true, Denial::LoggedOut),
        ] {
            let mut g = guard(1);
            let (e, mut m) = request(3, 5, 100);
            let mut terminal = e;
            terminal.live.session.terminated = terminated;
            terminal.live.revoked = revoked;
            terminal.max_age_seconds = 0;
            let mut foreign = terminal.live;
            foreign.binding.generation = Generation(0);
            assert_eq!(g.observe(&foreign), Err(Denial::InvalidBinding));
            let mut other_owner = terminal.live;
            other_owner.session.owner = ActorId::new(6).unwrap();
            assert_eq!(g.observe(&other_owner), Err(Denial::InvalidBinding));
            assert_eq!(g.observe(&e.live), Ok(()));
            m.message.signature = None;
            let wrong = (None, 5, Generation(0));
            assert_eq!(g.consume(&wrong, &terminal, &m, -1), Err(denial));
            assert_eq!(g.observe(&e.live), Err(denial));
            assert_eq!(g.observe(&foreign), Err(Denial::InvalidBinding));
            assert_eq!(g.consume(&USER, &e, &m, i64::MAX), Err(denial));
            assert_eq!(g.sessions[0].last_now, 0);
            let (other, msg) = request(4, 5, 100);
            assert_eq!(g.consume(&USER, &other, &msg, 100), Ok(()));
        }
    }

    #[test]
    fn clockless_observation_imports_independent_facts_only_for_the_pinned_session() {
        let mut g = guard(1);
        let stale = request(3, 5, 100).0.live;
        let mut live = observed(5, 100);
        live.revoked = true;
        live.session.terminated = true;
        let mut foreign = live;
        foreign.binding.sp_entity_id = "urn:example:other";
        assert_eq!(g.observe(&foreign), Err(Denial::InvalidBinding));
        assert!(g.sessions[0].spent.is_empty());
        assert_eq!(g.observe(&stale), Ok(()));
        assert_eq!(g.observe(&live), Err(Denial::LoggedOut));
        assert_eq!(g.observe(&stale), Err(Denial::LoggedOut));
        assert!(g.sessions[0].revoked);
        assert_eq!(g.sessions[0].spent[0].until, END);
        assert_eq!(g.sessions[0].last_now, 0);
    }

    #[test]
    fn issue_instant_exclusive_age_and_expiry_and_no_clock_poisoning() {
        let mut g = guard(1);
        let (e, m) = request(3, 5, 100);
        for max_age_seconds in [-1, 0, MAX_LIFETIME_SECONDS + 1, i64::MAX] {
            let bad = Expected {
                max_age_seconds,
                ..e
            };
            assert_eq!(g.consume(&USER, &bad, &m, 120), Err(Denial::InvalidPolicy));
        }
        for (issued, expiry, now) in [
            (100, END, -1),
            (-1, 100, 0),
            (100, END, 99),
            (100, END, 130),
            (100, 101, 101),
            (100, 100, 100),
            (100, END + 1, 100),
            (i64::MIN, 1, 0),
            (i64::MAX, i64::MAX, i64::MAX),
            (i64::MAX - 1, i64::MAX, i64::MAX - 1),
        ] {
            let mut bad = m;
            bad.message.issued_at = issued;
            bad.message.not_on_or_after = expiry;
            assert_eq!(g.consume(&USER, &e, &bad, now), Err(Denial::InvalidTime));
        }
        assert_eq!(g.sessions[0].last_now, 0);
        assert_eq!(g.consume(&USER, &e, &m, 129), Ok(()));
        let (epoch, msg) = request(4, 5, 0);
        assert_eq!(g.consume(&USER, &epoch, &msg, 0), Ok(()));
    }

    #[test]
    fn spent_ids_survive_policy_changes_and_reclaim_only_at_deadline() {
        let mut g = guard(2);
        let (mut e, m) = request(3, 5, 100);
        assert_eq!(g.consume(&USER, &e, &m, 100), Ok(()));
        e.max_age_seconds = MAX_LIFETIME_SECONDS;
        let (later, next) = request(3, 6, 110);
        assert_eq!(g.consume(&USER, &later, &next, 110), Ok(()));
        assert_eq!(g.consume(&USER, &e, &m, END - 1), Err(Denial::Replay));
        let (fresh, msg) = request(3, 7, END - 1);
        assert_eq!(
            g.consume(&USER, &fresh, &msg, END - 1),
            Err(Denial::Capacity)
        );
        assert_eq!(g.sessions[0].sealed_until, None);
        assert_eq!(g.consume(&USER, &fresh, &msg, END), Ok(()));
        assert_eq!(g.consume(&USER, &later, &next, END), Err(Denial::Replay));
        assert_eq!(g.consume(&USER, &e, &m, 100), Err(Denial::InvalidTime));
        let (new, msg) = request(3, 5, END + 10);
        assert_eq!(g.consume(&USER, &new, &msg, END + 10), Ok(()));
    }

    #[test]
    fn clockless_overflow_seals_only_one_session_and_cannot_be_extended_by_retries() {
        let mut g = guard(1);
        assert_eq!(g.observe(&observed(0, 100)), Err(Denial::InvalidMessage));
        assert_eq!(g.observe(&observed(7, i64::MAX)), Err(Denial::InvalidTime));
        let (mut e, m) = request(3, 5, 100);
        e.live = observed(5, 100);
        assert_eq!(
            g.consume(&(None, 5, Generation(0)), &e, &m, -1),
            Err(Denial::Replay)
        );
        for issued in [110, 100] {
            assert_eq!(g.observe(&observed(5, issued)), Err(Denial::Replay));
        }
        assert_eq!(g.sessions[0].spent[0].until, END + 10);
        for issued in [120, 140, 130] {
            assert_eq!(g.observe(&observed(6, issued)), Err(Denial::Capacity));
        }
        let until = END + 40;
        let (fresh, msg) = request(3, 7, until);
        for now in [-1, until - 1, i64::MAX] {
            assert_eq!(g.consume(&USER, &fresh, &msg, now), Err(Denial::Replay));
        }
        let invalid = Expected {
            max_age_seconds: 0,
            ..fresh
        };
        assert_eq!(
            g.consume(&USER, &invalid, &msg, until),
            Err(Denial::InvalidPolicy)
        );
        assert_eq!(g.sessions[0].sealed_until, Some(until));
        assert_eq!(g.sessions[0].last_now, 0);
        let (other, other_msg) = request(4, 6, 100);
        assert_eq!(g.consume(&USER, &other, &other_msg, 100), Ok(()));
        assert_eq!(g.consume(&USER, &fresh, &msg, until), Ok(()));
        assert_eq!(g.sessions[0].sealed_until, None);
        assert_eq!(g.observe(&observed(8, 100)), Err(Denial::Replay));
        assert_eq!(g.sessions[0].sealed_until, None);
    }
}
