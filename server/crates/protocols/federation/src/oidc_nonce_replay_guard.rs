//! OIDC Core §3.1.3.7 for the authorization code flow. Serialize one guard
//! per tenant, sampling trusted Unix seconds under the lock. Issue a fresh
//! unpredictable nonce per request and keep the returned ticket with the
//! original browser transaction. Never reconstruct a ticket from an ID token.
//!
//! Use `oidc_backchannel_logout_provider!` for SHA-256, `CtOutput<Sha256>`
//! comparisons and sealed direct-user checks. Supply the exact payload after
//! pinned JWS verification and enforce any additional flow/assurance checks
//! upstream. Keep inputs, tickets and denial distinctions private. Replicas
//! and restarts require durable, atomic replay and registration state.
#![forbid(unsafe_code)]

use super::oidc_backchannel_logout_guard::{Hash, LiveSession, LogoutProvider};
pub use super::oidc_nonce_binding_guard::{
    Binding, IdToken, State, MAX_CLIENTS_PER_TENANT, MAX_LIFETIME_SECONDS, MAX_NONCES_PER_TENANT,
    MAX_SKEW_SECONDS,
};
use serde::Deserialize;
use setjoin_contracts::ids::{ActorId, Generation};
use setjoin_contracts::json::{parse_json, Object};

pub const NONCE_TTL_SECONDS: i64 = MAX_LIFETIME_SECONDS;
pub const MAX_NONCES_PER_USER_PER_CLIENT: usize = 64;
const MAX_NOW: i64 = 253_402_300_799;
const MAX_CLIENT_BYTES: usize = 256;
const MAX_ISSUER_BYTES: usize = "https://".len() + 253;
const MAX_NONCE_BYTES: usize = 512;
const MAX_PAYLOAD_BYTES: usize = 16 * 1024;
const ZERO: Hash = [0; 32];

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Denial {
    InvalidBinding,
    InvalidPolicy,
    InvalidTime,
    InvalidNonce,
    InvalidToken,
    Ineligible,
    Quarantined,
    Revoked,
    Compromised,
    Duplicate,
    Replay,
    Expired,
    AtCapacity,
    Unavailable,
}

#[derive(Clone, Copy)]
pub struct Policy {
    /// Zero requires exact clock boundaries. Increases require a new generation.
    pub max_skew_seconds: i64,
    /// Per registration, including spent slots until their replay deadline.
    pub max_outstanding: usize,
}

impl Policy {
    fn validate(self, skew_limit: i64, capacity: usize) -> Result<(), Denial> {
        if !(0..=skew_limit).contains(&self.max_skew_seconds)
            || !(1..=capacity).contains(&self.max_outstanding)
        {
            return Err(Denial::InvalidPolicy);
        }
        Ok(())
    }
}

/// Trusted registration snapshot, independent of the authorization response.
#[derive(Clone, Copy)]
pub struct LiveClient<'a> {
    pub binding: Binding<'a>,
    pub state: State,
    pub policy: Policy,
}

/// Server-side transaction evidence. The session pins the direct user, issuer,
/// signing key and subject independently of the client generation.
pub struct Ticket<'a> {
    session: LiveSession<'a>,
    client_generation: Generation,
    nonce_sha256: Hash,
    issued_at: i64,
}

struct Entry {
    nonce_sha256: Hash,
    owner: ActorId,
    user_generation: Generation,
    issued_at: i64,
    expires_at: i64,
    spent: bool,
}

struct Client<'a> {
    binding: Binding<'a>,
    terminal: Option<Denial>,
    held_floor: i64,
    last_now: i64,
    entries: Vec<Entry>,
}

pub struct OidcNonceReplayGuard<'a, P> {
    tenant_id: i64,
    capacity: usize,
    provider: P,
    clients: Vec<Client<'a>>,
}

fn visible(value: &str, limit: usize) -> bool {
    (1..=limit).contains(&value.len()) && value.bytes().all(|b| b.is_ascii_graphic())
}

fn valid_binding(binding: Binding<'_>, tenant_id: i64) -> bool {
    binding.tenant_id == tenant_id
        && binding.generation != Generation(0)
        && visible(binding.client_id, MAX_CLIENT_BYTES)
}

fn check_session(binding: Binding<'_>, session: &LiveSession<'_>) -> Result<(), Denial> {
    if session.tenant_id != binding.tenant_id
        || session.client_id.len() > MAX_CLIENT_BYTES
        || session.client_id != binding.client_id
    {
        return Err(Denial::InvalidBinding);
    }
    Ok(())
}

fn nonce_digest(provider: &impl LogoutProvider, nonce: &str) -> Result<Hash, Denial> {
    if !visible(nonce, MAX_NONCE_BYTES) {
        return Err(Denial::InvalidNonce);
    }
    let digest = provider.sha256(nonce);
    if provider.ct_eq(digest, ZERO) {
        return Err(Denial::InvalidNonce);
    }
    Ok(digest)
}

impl Client<'_> {
    // Only authoritative registration evidence can change this fence.
    fn observe(&mut self, state: State) -> Result<(), Denial> {
        match state {
            State::Compromised => self.terminal = Some(Denial::Compromised),
            State::Revoked if self.terminal.is_none() => self.terminal = Some(Denial::Revoked),
            _ => {}
        }
        self.terminal.map_or(Ok(()), Err)
    }

    fn find(&self, provider: &impl LogoutProvider, digest: Hash) -> Option<usize> {
        let mut found = None;
        // Never stop at the first matching digest.
        for (index, entry) in self.entries.iter().enumerate() {
            if provider.ct_eq(entry.nonce_sha256, digest) {
                found = Some(index);
            }
        }
        found
    }

    fn ticket_index(
        &self,
        provider: &impl LogoutProvider,
        ticket: &Ticket<'_>,
    ) -> Result<usize, Denial> {
        let index = self
            .find(provider, ticket.nonce_sha256)
            .ok_or(Denial::InvalidBinding)?;
        let entry = self.entries.get(index).ok_or(Denial::InvalidBinding)?;
        if entry.owner != ticket.session.owner
            || entry.user_generation != ticket.session.generation
            || entry.issued_at != ticket.issued_at
        {
            return Err(Denial::InvalidBinding);
        }
        Ok(index)
    }

    fn check_live<P: LogoutProvider>(
        &mut self,
        provider: &P,
        user: &P::User,
        session: &LiveSession<'_>,
        live: &LiveClient<'_>,
        capacity: usize,
        now: i64,
    ) -> Result<(), Denial> {
        if !provider.require_direct_user(user, session) {
            return Err(Denial::Ineligible);
        }
        let refreshed = self.refresh(live.policy, capacity, now);
        if matches!(live.state, State::Quarantined) {
            return Err(Denial::Quarantined);
        }
        refreshed
    }

    fn refresh(&mut self, policy: Policy, capacity: usize, now: i64) -> Result<(), Denial> {
        policy.validate(self.held_floor, capacity)?;
        if !(self.last_now..=MAX_NOW).contains(&now) {
            return Err(Denial::InvalidTime);
        }
        // A valid authority snapshot tightens admission even if the subsequent
        // proof fails. Never reclaim evidence without advancing the clock.
        self.held_floor = policy.max_skew_seconds;
        self.last_now = now;
        Ok(())
    }
}

impl<'a, P: LogoutProvider> OidcNonceReplayGuard<'a, P> {
    /// Pin one generation per client and reserve disjoint quotas up front.
    pub fn new(
        tenant_id: i64,
        registrations: &[Binding<'a>],
        ceiling: Policy,
        provider: P,
    ) -> Result<Self, Denial> {
        if tenant_id <= 0 {
            return Err(Denial::InvalidBinding);
        }
        ceiling.validate(MAX_SKEW_SECONDS, MAX_NONCES_PER_TENANT)?;
        if !(1..=MAX_CLIENTS_PER_TENANT).contains(&registrations.len())
            || registrations
                .len()
                .checked_mul(ceiling.max_outstanding)
                .is_none_or(|total| total > MAX_NONCES_PER_TENANT)
        {
            return Err(Denial::InvalidPolicy);
        }
        let mut clients = Vec::<Client>::new();
        clients
            .try_reserve_exact(registrations.len())
            .map_err(|_| Denial::Unavailable)?;
        for &binding in registrations {
            if !valid_binding(binding, tenant_id)
                || clients
                    .iter()
                    .any(|c| c.binding.client_id == binding.client_id)
            {
                return Err(Denial::InvalidBinding);
            }
            let mut entries = Vec::new();
            entries
                .try_reserve_exact(ceiling.max_outstanding)
                .map_err(|_| Denial::Unavailable)?;
            clients.push(Client {
                binding,
                terminal: None,
                held_floor: ceiling.max_skew_seconds,
                last_now: 0,
                entries,
            });
        }
        Ok(Self {
            tenant_id,
            capacity: ceiling.max_outstanding,
            provider,
            clients,
        })
    }

    fn observe_client(
        &mut self,
        binding: Binding<'_>,
        state: State,
    ) -> Result<(&mut Client<'a>, &P), Denial> {
        if !valid_binding(binding, self.tenant_id) {
            return Err(Denial::InvalidBinding);
        }
        let client = self
            .clients
            .iter_mut()
            .find(|c| c.binding == binding)
            .ok_or(Denial::InvalidBinding)?;
        client.observe(state)?;
        Ok((client, &self.provider))
    }

    /// Apply even during a clock, policy or user outage. Compromise supersedes
    /// revocation. Quarantine blocks current admission only.
    pub fn observe(&mut self, binding: Binding<'_>, state: State) -> Result<(), Denial> {
        self.observe_client(binding, state)?;
        if matches!(state, State::Quarantined) {
            return Err(Denial::Quarantined);
        }
        Ok(())
    }

    /// Import authoritative consumption. Without the token's exp, retain the
    /// burn through the latest possible expiry of a token accepted before TTL.
    /// Repeated observations never refresh the deadline.
    pub fn observe_spent(&mut self, ticket: &Ticket<'_>) -> Result<(), Denial> {
        let binding = Binding {
            tenant_id: ticket.session.tenant_id,
            client_id: ticket.session.client_id,
            generation: ticket.client_generation,
        };
        let (client, provider) = self.observe_client(binding, State::Active)?;
        let index = client.ticket_index(provider, ticket)?;
        let entry = client
            .entries
            .get_mut(index)
            .ok_or(Denial::InvalidBinding)?;
        if !entry.spent {
            // Future iat and expiry may each use one skew allowance.
            entry.expires_at = entry
                .expires_at
                .checked_add(MAX_LIFETIME_SECONDS)
                .and_then(|end| end.checked_add(MAX_SKEW_SECONDS))
                .and_then(|end| end.checked_add(MAX_SKEW_SECONDS))
                .ok_or(Denial::InvalidTime)?;
            entry.spent = true;
        }
        Err(Denial::Replay)
    }

    /// Register before sending the authorization request. Only the digest
    /// survives issuance. A duplicate never refreshes a deadline.
    pub fn issue<'s>(
        &mut self,
        user: &P::User,
        live: &LiveClient<'_>,
        session: LiveSession<'s>,
        nonce: &str,
        now: i64,
    ) -> Result<Ticket<'s>, Denial> {
        check_session(live.binding, &session)?;
        let capacity = self.capacity;
        let (client, provider) = self.observe_client(live.binding, live.state)?;
        if session.generation == Generation(0)
            || !visible(session.key.issuer, MAX_ISSUER_BYTES)
            || !provider.canonical_origin(session.key.issuer)
            || provider.ct_eq(session.key.thumbprint, ZERO)
            || session
                .sub_sha256
                .is_none_or(|sub| provider.ct_eq(sub, ZERO))
        {
            return Err(Denial::InvalidBinding);
        }
        if !provider.require_direct_user(user, &session) {
            return Err(Denial::Ineligible);
        }
        let digest = nonce_digest(provider, nonce)?;
        let existing = client
            .find(provider, digest)
            .and_then(|i| client.entries.get(i))
            .filter(|e| now < e.expires_at || !(client.last_now..=MAX_NOW).contains(&now));
        if existing.is_some_and(|e| e.spent) {
            return Err(Denial::Replay);
        }
        let duplicate = existing.is_some();
        let expires_at = now
            .checked_add(NONCE_TTL_SECONDS)
            .filter(|end| *end <= MAX_NOW)
            .ok_or(Denial::InvalidTime)?;
        client.check_live(provider, user, &session, live, capacity, now)?;
        client.entries.retain(|e| now < e.expires_at);
        if duplicate {
            return Err(Denial::Duplicate);
        }
        if client.entries.len() >= live.policy.max_outstanding
            || client
                .entries
                .iter()
                .filter(|e| e.owner == session.owner)
                .count()
                >= MAX_NONCES_PER_USER_PER_CLIENT
        {
            return Err(Denial::AtCapacity);
        }
        client.entries.push(Entry {
            nonce_sha256: digest,
            owner: session.owner,
            user_generation: session.generation,
            issued_at: now,
            expires_at,
            spent: false,
        });
        Ok(Ticket {
            session,
            client_generation: live.binding.generation,
            nonce_sha256: digest,
            issued_at: now,
        })
    }

    /// Verify the ID token against this request and burn exactly its slot
    /// before releasing a session. An invalid proof cannot burn another nonce.
    pub fn consume(
        &mut self,
        user: &P::User,
        live: &LiveClient<'_>,
        ticket: &Ticket<'_>,
        token: &IdToken<'_>,
        now: i64,
    ) -> Result<(), Denial> {
        check_session(live.binding, &ticket.session)?;
        if ticket.client_generation != live.binding.generation {
            return Err(Denial::InvalidBinding);
        }
        let capacity = self.capacity;
        let (client, provider) = self.observe_client(live.binding, live.state)?;
        let index = client.ticket_index(provider, ticket)?;
        let entry = client.entries.get(index).ok_or(Denial::InvalidBinding)?;
        if entry.spent {
            return Err(Denial::Replay);
        }
        let expires_at = entry.expires_at;
        client.check_live(provider, user, &ticket.session, live, capacity, now)?;
        if now >= expires_at {
            client.entries.retain(|e| now < e.expires_at);
            return Err(Denial::Expired);
        }
        let until = verify_token(provider, ticket, token, client.held_floor, now)?;
        let entry = client
            .entries
            .get_mut(index)
            .ok_or(Denial::InvalidBinding)?;
        // Even accidental reuse after request TTL must not revive this token.
        entry.expires_at = expires_at.max(until);
        entry.spent = true;
        Ok(())
    }
}

#[derive(Deserialize)]
#[serde(untagged)]
enum Audience {
    Single(String),
    Array([String; 1]),
}

#[derive(Deserialize)]
struct Claims {
    iss: String,
    aud: Audience,
    sub: String,
    nonce: String,
    iat: i64,
    exp: i64,
    #[serde(default, deserialize_with = "present")]
    azp: Option<String>,
    #[serde(default, deserialize_with = "present")]
    client_id: Option<String>,
    #[serde(default, deserialize_with = "present")]
    nbf: Option<i64>,
}

// Optional claims may be absent. Explicit null is not a valid claim value.
fn present<'de, T: Deserialize<'de>, D: serde::Deserializer<'de>>(
    d: D,
) -> Result<Option<T>, D::Error> {
    T::deserialize(d).map(Some)
}

fn verify_token(
    provider: &impl LogoutProvider,
    ticket: &Ticket<'_>,
    token: &IdToken<'_>,
    skew: i64,
    now: i64,
) -> Result<i64, Denial> {
    let session = &ticket.session;
    if token.payload.len() > MAX_PAYLOAD_BYTES
        || !matches!(token.algorithm, "RS256" | "PS256" | "ES256")
        || !provider.ct_eq(
            session.key.thumbprint,
            token.verified_thumbprint.ok_or(Denial::InvalidToken)?,
        )
    {
        return Err(Denial::InvalidToken);
    }
    let Object(claims): Object<Claims> =
        parse_json(token.payload).map_err(|_| Denial::InvalidToken)?;
    let (Audience::Single(aud) | Audience::Array([aud])) = claims.aud;
    if claims.iss != session.key.issuer
        || aud != session.client_id
        || claims.azp.is_some_and(|id| id != session.client_id)
        || claims.client_id.is_some_and(|id| id != session.client_id)
        || !visible(&claims.sub, 255)
    {
        return Err(Denial::InvalidToken);
    }
    let nonce = nonce_digest(provider, &claims.nonce)?;
    let subject = session.sub_sha256.ok_or(Denial::InvalidBinding)?;
    if !(provider.ct_eq(nonce, ticket.nonce_sha256)
        & provider.ct_eq(provider.sha256(&claims.sub), subject))
    {
        return Err(Denial::InvalidToken);
    }

    let latest = now.checked_add(skew).ok_or(Denial::InvalidTime)?;
    let until = claims.exp.checked_add(skew).ok_or(Denial::InvalidTime)?;
    let earliest = ticket
        .issued_at
        .checked_sub(skew)
        .ok_or(Denial::InvalidTime)?;
    let lifetime = claims
        .exp
        .checked_sub(claims.iat)
        .ok_or(Denial::InvalidTime)?;
    if claims.iat < 0
        || claims.iat < earliest
        || claims.iat > latest
        || !(1..=MAX_LIFETIME_SECONDS).contains(&lifetime)
        || claims
            .nbf
            .is_some_and(|nbf| nbf < 0 || nbf >= claims.exp || nbf > latest)
        || now >= until
    {
        return Err(Denial::InvalidTime);
    }
    Ok(until)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::oidc_backchannel_logout_guard::IssuerKey;
    use serde_json::{json, Value};
    use setjoin_contracts::{command::request_digest_v1, ids::Digest};
    use std::cell::Cell;

    const A: Binding<'static> = Binding {
        tenant_id: 1,
        client_id: "rp-a",
        generation: Generation(3),
    };
    const B: Binding<'static> = Binding {
        client_id: "rp-b",
        ..A
    };
    const LIVE: LiveClient<'static> = LiveClient {
        binding: A,
        state: State::Active,
        policy: Policy {
            max_skew_seconds: 10,
            max_outstanding: 2,
        },
    };
    const OTHER: LiveClient<'static> = LiveClient { binding: B, ..LIVE };
    const KEY: IssuerKey<'static> = IssuerKey {
        issuer: "https://op.example",
        thumbprint: [1; 32],
    };
    type User = (Option<i64>, i64, Generation);
    const USER: User = (Some(1), 7, Generation(2));
    const FOREIGN: User = (Some(2), 7, Generation(2));

    #[derive(Default)]
    struct Checks {
        authorizations: Cell<usize>,
        comparisons: Cell<usize>,
    }

    // The ASCII fixtures avoid command digest v1's legacy escape substitutions.
    fn hash(value: &str) -> Hash {
        Digest::from_hex(&request_digest_v1(value)).unwrap().0
    }

    impl LogoutProvider for Checks {
        type User = User;

        fn sha256(&self, value: &str) -> Hash {
            if value == "zero-digest" {
                ZERO
            } else {
                hash(value)
            }
        }

        fn ct_eq(&self, left: Hash, right: Hash) -> bool {
            self.comparisons.set(self.comparisons.get() + 1);
            left == right
        }

        fn canonical_origin(&self, issuer: &str) -> bool {
            crate::oidc_backchannel_logout_provider!(@origin issuer)
        }

        fn require_direct_user(&self, user: &User, session: &LiveSession<'_>) -> bool {
            self.authorizations.set(self.authorizations.get() + 1);
            *user
                == (
                    Some(session.tenant_id),
                    session.owner.get(),
                    session.generation,
                )
        }
    }

    type Guard = OidcNonceReplayGuard<'static, Checks>;

    fn guard() -> Guard {
        Guard::new(1, &[A, B], LIVE.policy, Checks::default()).unwrap()
    }

    fn session(binding: Binding<'static>) -> LiveSession<'static> {
        LiveSession {
            tenant_id: binding.tenant_id,
            client_id: binding.client_id,
            owner: ActorId::new(USER.1).unwrap(),
            generation: USER.2,
            key: KEY,
            sub_sha256: Some(hash("subject")),
            sid_sha256: None,
        }
    }

    fn issue(g: &mut Guard, nonce: &str, now: i64) -> Result<Ticket<'static>, Denial> {
        g.issue(&USER, &LIVE, session(A), nonce, now)
    }

    fn claims(nonce: &str) -> Value {
        json!({"iss":KEY.issuer, "aud":A.client_id, "sub":"subject",
            "nonce":nonce, "iat":100, "exp":200})
    }

    fn token(payload: &[u8]) -> IdToken<'_> {
        IdToken {
            payload,
            algorithm: "RS256",
            verified_thumbprint: Some(KEY.thumbprint),
        }
    }

    fn submit(g: &mut Guard, ticket: &Ticket<'_>, body: Value, now: i64) -> Result<(), Denial> {
        g.consume(
            &USER,
            &LIVE,
            ticket,
            &token(&serde_json::to_vec(&body).unwrap()),
            now,
        )
    }

    #[test]
    fn registration_and_reservation_limits_are_exact() {
        for binding in [
            Binding { tenant_id: 2, ..A },
            Binding {
                generation: Generation(0),
                ..A
            },
            Binding { client_id: "", ..A },
            Binding {
                client_id: "rp\u{3164}",
                ..A
            },
            Binding {
                client_id: &"x".repeat(257),
                ..A
            },
        ] {
            assert!(matches!(
                OidcNonceReplayGuard::new(1, &[binding], LIVE.policy, Checks::default()),
                Err(Denial::InvalidBinding)
            ));
        }
        let rotated = Binding {
            generation: Generation(4),
            ..A
        };
        assert!(matches!(
            Guard::new(1, &[A, rotated], LIVE.policy, Checks::default()),
            Err(Denial::InvalidBinding)
        ));
        assert!(matches!(
            Guard::new(0, &[A], LIVE.policy, Checks::default()),
            Err(Denial::InvalidBinding)
        ));
        for registrations in [&[][..], &[A; MAX_CLIENTS_PER_TENANT + 1][..]] {
            assert!(matches!(
                Guard::new(1, registrations, LIVE.policy, Checks::default()),
                Err(Denial::InvalidPolicy)
            ));
        }
        for (max_skew_seconds, max_outstanding) in [
            (-1, 1),
            (MAX_SKEW_SECONDS + 1, 1),
            (0, 0),
            (0, MAX_NONCES_PER_TENANT / 2 + 1),
            (0, usize::MAX),
        ] {
            let policy = Policy {
                max_skew_seconds,
                max_outstanding,
            };
            assert!(matches!(
                Guard::new(1, &[A, B], policy, Checks::default()),
                Err(Denial::InvalidPolicy)
            ));
        }
        let policy = Policy {
            max_skew_seconds: MAX_SKEW_SECONDS,
            max_outstanding: MAX_NONCES_PER_TENANT / 2,
        };
        assert!(Guard::new(1, &[A, B], policy, Checks::default()).is_ok());
    }

    #[test]
    fn binding_precedes_fences_and_compromise_supersedes_revocation_clocklessly() {
        let mut g = guard();
        let ticket = issue(&mut g, "first", 100).unwrap();
        let mut bad = LIVE;
        bad.state = State::Revoked;
        bad.policy.max_outstanding = 0;
        for binding in [
            Binding { tenant_id: 2, ..A },
            Binding {
                generation: Generation(0),
                ..A
            },
            Binding {
                generation: Generation(4),
                ..A
            },
            B,
        ] {
            let wrong = LiveClient { binding, ..bad };
            assert_eq!(
                g.consume(&FOREIGN, &wrong, &ticket, &token(b""), -1),
                Err(Denial::InvalidBinding)
            );
        }
        assert_eq!(g.observe(B, State::Active), Ok(()));
        assert_eq!(g.observe(A, State::Active), Ok(()));
        let calls = g.provider.authorizations.get();
        assert_eq!(
            g.consume(&FOREIGN, &bad, &ticket, &token(b""), -1),
            Err(Denial::Revoked)
        );
        assert_eq!(g.observe(A, State::Quarantined), Err(Denial::Revoked));
        bad.state = State::Compromised;
        assert_eq!(
            g.issue(&FOREIGN, &bad, session(A), "", i64::MAX).err(),
            Some(Denial::Compromised)
        );
        assert_eq!(g.observe(A, State::Revoked), Err(Denial::Compromised));
        assert_eq!(g.observe(A, State::Active), Err(Denial::Compromised));
        assert_eq!(
            g.observe(
                Binding {
                    generation: Generation(5),
                    ..A
                },
                State::Active
            ),
            Err(Denial::InvalidBinding)
        );
        assert_eq!(g.provider.authorizations.get(), calls);
        assert!(g.issue(&USER, &OTHER, session(B), "first", 0).is_ok());
    }

    #[test]
    fn replay_is_per_ticket_and_precedes_transient_state_clock_policy_and_actor() {
        let mut g = guard();
        let first = issue(&mut g, "first", 100).unwrap();
        let second = issue(&mut g, "second", 100).unwrap();
        let mut live = LIVE;
        live.state = State::Quarantined;
        assert_eq!(g.observe(A, live.state), Err(Denial::Quarantined));
        assert_eq!(
            g.consume(&USER, &live, &first, &token(b""), 100),
            Err(Denial::Quarantined)
        );
        assert_eq!(
            submit(&mut g, &first, claims("second"), 100),
            Err(Denial::InvalidToken)
        );
        assert_eq!(submit(&mut g, &first, claims("first"), 100), Ok(()));
        live.policy.max_skew_seconds = -1;
        let calls = g.provider.authorizations.get();
        for now in [-1, 100, i64::MAX] {
            assert_eq!(
                g.consume(&FOREIGN, &live, &first, &token(b""), now),
                Err(Denial::Replay)
            );
        }
        assert_eq!(g.provider.authorizations.get(), calls);
        assert_eq!(issue(&mut g, "first", 100).err(), Some(Denial::Replay));
        assert_eq!(submit(&mut g, &second, claims("second"), 101), Ok(()));
        assert_eq!(
            submit(&mut g, &second, claims("second"), 101),
            Err(Denial::Replay)
        );
    }

    #[test]
    fn clockless_spend_scans_every_slot_and_retries_never_extend_it() {
        let mut g = guard();
        let first = issue(&mut g, "first", 0).unwrap();
        let second = issue(&mut g, "second", 1).unwrap();
        for ticket in [&first, &second] {
            g.provider.comparisons.set(0);
            assert_eq!(g.observe_spent(ticket), Err(Denial::Replay));
            assert_eq!(g.provider.comparisons.get(), 2);
            assert_eq!(
                submit(&mut g, ticket, claims("first"), 100),
                Err(Denial::Replay)
            );
        }
        let deadline = NONCE_TTL_SECONDS + MAX_LIFETIME_SECONDS + 2 * MAX_SKEW_SECONDS;
        assert_eq!(g.observe_spent(&first), Err(Denial::Replay));
        assert_eq!(
            issue(&mut g, "first", deadline - 1).err(),
            Some(Denial::Replay)
        );
        let fresh = issue(&mut g, "first", deadline).unwrap();
        assert_eq!(g.observe_spent(&first), Err(Denial::InvalidBinding));
        let mut body = claims("first");
        body["iat"] = json!(deadline);
        body["exp"] = json!(deadline + 100);
        assert_eq!(submit(&mut g, &fresh, body, deadline), Ok(()));
    }

    #[test]
    fn late_token_stays_burned_until_expiry_plus_held_skew() {
        let mut g = guard();
        let first = issue(&mut g, "n", 0).unwrap();
        let mut body = claims("n");
        body["iat"] = json!(299);
        body["exp"] = json!(310);
        assert_eq!(submit(&mut g, &first, body.clone(), 299), Ok(()));
        assert_eq!(g.observe_spent(&first), Err(Denial::Replay));
        assert_eq!(issue(&mut g, "n", 300).err(), Some(Denial::Replay));
        assert_eq!(issue(&mut g, "n", 319).err(), Some(Denial::Replay));
        let fresh = issue(&mut g, "n", 320).unwrap();
        assert_eq!(submit(&mut g, &fresh, body, 320), Err(Denial::InvalidTime));
    }

    #[test]
    fn nonce_syntax_duplicates_and_zero_digests_fail_closed() {
        let mut g = guard();
        let ticket = issue(&mut g, "valid", 100).unwrap();
        for nonce in [
            "",
            "a b",
            "a\t",
            "a\u{c}",
            "a\u{85}",
            "a\u{a0}",
            "a\u{34f}",
            "a\u{115f}",
            "a\u{1160}",
            "a\u{3164}",
            "a\u{ffa0}",
            "a\u{fe0f}",
            "a\u{e0100}",
            "a\u{200b}",
            "a\u{202e}",
            "zero-digest",
            &"a".repeat(513),
        ] {
            assert_eq!(issue(&mut g, nonce, 100).err(), Some(Denial::InvalidNonce));
            assert_eq!(
                submit(&mut g, &ticket, claims(nonce), 100),
                Err(Denial::InvalidNonce)
            );
        }
        assert_eq!(issue(&mut g, "valid", 101).err(), Some(Denial::Duplicate));
        assert_eq!(
            submit(&mut g, &ticket, claims("Valid"), 101),
            Err(Denial::InvalidToken)
        );
        assert_eq!(submit(&mut g, &ticket, claims("valid"), 101), Ok(()));
        assert!(issue(&mut g, &"a".repeat(512), 101).is_ok());
    }

    #[test]
    fn direct_user_and_nonzero_session_pins_are_required_on_their_exact_binding() {
        let mut g = guard();
        let s = session(A);
        for bad in [
            session(B),
            LiveSession { tenant_id: 2, ..s },
            LiveSession {
                generation: Generation(0),
                ..s
            },
            LiveSession {
                sub_sha256: None,
                ..s
            },
            LiveSession {
                sub_sha256: Some(ZERO),
                ..s
            },
            LiveSession {
                key: IssuerKey {
                    thumbprint: ZERO,
                    ..KEY
                },
                ..s
            },
            LiveSession {
                key: IssuerKey {
                    issuer: "https://127.1",
                    ..KEY
                },
                ..s
            },
        ] {
            assert_eq!(
                g.issue(&USER, &LIVE, bad, "x", 100).err(),
                Some(Denial::InvalidBinding)
            );
        }
        let ticket = issue(&mut g, "x", 100).unwrap();
        for user in [
            FOREIGN,
            (None, 7, USER.2),
            (Some(1), 8, USER.2),
            (Some(1), 7, Generation(3)),
        ] {
            assert_eq!(
                g.issue(&user, &LIVE, s, "y", 110).err(),
                Some(Denial::Ineligible)
            );
            assert_eq!(
                g.consume(&user, &LIVE, &ticket, &token(b""), 110),
                Err(Denial::Ineligible)
            );
        }
        assert_eq!(submit(&mut g, &ticket, claims("x"), 100), Ok(()));
    }

    #[test]
    fn strict_signed_object_pins_issuer_audience_subject_and_unique_nonce() {
        let mut g = guard();
        let ticket = issue(&mut g, "n", 100).unwrap();
        let body = serde_json::to_vec(&claims("n")).unwrap();
        let mut duplicate = body.clone();
        duplicate.pop();
        duplicate.extend_from_slice(br#","no\u006ece":"n"}"#);
        for bad in [
            token(&duplicate),
            token(b"[]"),
            token(&vec![b' '; MAX_PAYLOAD_BYTES + 1]),
            IdToken {
                algorithm: "none",
                ..token(&body)
            },
            IdToken {
                verified_thumbprint: None,
                ..token(&body)
            },
            IdToken {
                verified_thumbprint: Some(ZERO),
                ..token(&body)
            },
            IdToken {
                verified_thumbprint: Some([2; 32]),
                ..token(&body)
            },
        ] {
            assert_eq!(
                g.consume(&USER, &LIVE, &ticket, &bad, 100),
                Err(Denial::InvalidToken)
            );
        }
        for (name, value) in [
            ("iss", json!("https://other.example")),
            ("sub", json!("another")),
            ("sub", json!("zero-digest")),
            ("aud", json!(B.client_id)),
            ("aud", json!([A.client_id, B.client_id])),
            ("azp", json!(B.client_id)),
            ("client_id", json!(B.client_id)),
            ("nonce", Value::Null),
            ("nonce", json!(["n"])),
            ("nbf", Value::Null),
        ] {
            let mut bad = claims("n");
            bad[name] = value;
            assert_eq!(submit(&mut g, &ticket, bad, 100), Err(Denial::InvalidToken));
        }
        let mut missing = claims("n");
        missing.as_object_mut().unwrap().remove("nonce");
        assert_eq!(
            submit(&mut g, &ticket, missing, 100),
            Err(Denial::InvalidToken)
        );
        let mut good = claims("n");
        good["aud"] = json!([A.client_id]);
        assert_eq!(submit(&mut g, &ticket, good, 100), Ok(()));
    }

    #[test]
    fn invalid_clock_or_policy_cannot_tighten_age_or_reclaim() {
        let mut g = guard();
        let ticket = issue(&mut g, "n", 100).unwrap();
        for (skew, limit, now, denial) in [
            (-1, 1, 500, Denial::InvalidPolicy),
            (11, 1, 500, Denial::InvalidPolicy),
            (0, 0, 500, Denial::InvalidPolicy),
            (0, 3, 500, Denial::InvalidPolicy),
            (0, usize::MAX, 500, Denial::InvalidPolicy),
            (0, 1, -1, Denial::InvalidTime),
            (0, 1, 99, Denial::InvalidTime),
            (0, 1, i64::MAX, Denial::InvalidTime),
        ] {
            let mut live = LIVE;
            live.policy = Policy {
                max_skew_seconds: skew,
                max_outstanding: limit,
            };
            assert_eq!(
                g.issue(&USER, &live, session(A), "next", now).err(),
                Some(denial)
            );
            assert_eq!(
                g.consume(&USER, &live, &ticket, &token(b""), now),
                Err(denial)
            );
            assert_eq!(g.clients[0].last_now, 100);
            assert_eq!(g.clients[0].held_floor, 10);
            assert_eq!(g.clients[0].entries.len(), 1);
        }
        assert_eq!(submit(&mut g, &ticket, claims("n"), 100), Ok(()));
    }

    #[test]
    fn quarantine_preserves_zero_skew_without_spending_nonce() {
        let mut g = guard();
        let ticket = issue(&mut g, "n", 100).unwrap();
        let mut strict = LIVE;
        strict.policy.max_skew_seconds = 0;
        let paused = LiveClient {
            state: State::Quarantined,
            ..strict
        };
        let bytes = serde_json::to_vec(&claims("n")).unwrap();
        assert_eq!(
            g.consume(&USER, &paused, &ticket, &token(&bytes), 100),
            Err(Denial::Quarantined)
        );
        assert_eq!(
            submit(&mut g, &ticket, claims("n"), 101),
            Err(Denial::InvalidPolicy)
        );
        assert_eq!(
            g.consume(&USER, &strict, &ticket, &token(&bytes), 101),
            Ok(())
        );
    }

    #[test]
    fn tightening_survives_failed_proof_and_cannot_be_relaxed_or_spread() {
        let mut g = guard();
        let ticket = issue(&mut g, "n", 100).unwrap();
        let mut tight = LIVE;
        tight.policy.max_skew_seconds = 0;
        let mut future = claims("n");
        future["iat"] = json!(101);
        let bytes = serde_json::to_vec(&future).unwrap();
        assert_eq!(
            g.consume(&USER, &tight, &ticket, &token(&bytes), 100),
            Err(Denial::InvalidTime)
        );
        assert_eq!(
            submit(&mut g, &ticket, future, 120),
            Err(Denial::InvalidPolicy)
        );
        assert_eq!(
            issue(&mut g, "next", 110).err(),
            Some(Denial::InvalidPolicy)
        );
        assert_eq!(
            g.consume(&USER, &tight, &ticket, &token(&bytes), 101),
            Ok(())
        );
        assert!(g.issue(&USER, &OTHER, session(B), "n", 0).is_ok());
    }

    #[test]
    fn checked_token_window_includes_skew_boundary_but_excludes_expiry() {
        for (iat, exp, nbf, now, allowed) in [
            (90, 101, 90, 100, true),
            (89, 101, 90, 100, false),
            (110, 120, 110, 100, true),
            (111, 120, 110, 100, false),
            (100, 120, 111, 100, false),
            (100, 120, 120, 110, false),
            (100, 120, 100, 129, true),
            (100, 120, 100, 130, false),
            (100, 100, 100, 100, false),
            (100, 401, 100, 100, false),
            (i64::MIN, i64::MAX, 100, 100, false),
        ] {
            let mut g = guard();
            let ticket = issue(&mut g, "n", 100).unwrap();
            let mut body = claims("n");
            body["iat"] = json!(iat);
            body["exp"] = json!(exp);
            body["nbf"] = json!(nbf);
            let result = submit(&mut g, &ticket, body, now);
            assert_eq!(
                result,
                if allowed {
                    Ok(())
                } else {
                    Err(Denial::InvalidTime)
                }
            );
        }
    }

    #[test]
    fn disjoint_capacity_recovers_at_each_original_deadline_and_blocks_rollback() {
        let mut g = guard();
        let first = issue(&mut g, "one", 100).unwrap();
        let second = issue(&mut g, "two", 110).unwrap();
        assert_eq!(submit(&mut g, &first, claims("one"), 110), Ok(()));
        let deadline = 100 + NONCE_TTL_SECONDS;
        assert_eq!(
            issue(&mut g, "three", deadline - 1).err(),
            Some(Denial::AtCapacity)
        );
        assert!(g.issue(&USER, &OTHER, session(B), "one", 100).is_ok());
        assert!(issue(&mut g, "three", deadline).is_ok());
        assert_eq!(
            issue(&mut g, "four", deadline).err(),
            Some(Denial::AtCapacity)
        );
        assert_eq!(issue(&mut g, "one", 100).err(), Some(Denial::InvalidTime));
        assert_eq!(
            submit(&mut g, &second, claims("two"), deadline + 10),
            Err(Denial::Expired)
        );
        assert!(issue(&mut g, "four", deadline + 10).is_ok());
    }

    #[test]
    fn owner_limit_and_live_cap_never_evict_other_users() {
        let mut live = LIVE;
        live.policy.max_outstanding = MAX_NONCES_PER_USER_PER_CLIENT + 1;
        let mut g = Guard::new(1, &[A], live.policy, Checks::default()).unwrap();
        for n in 0..MAX_NONCES_PER_USER_PER_CLIENT {
            g.issue(&USER, &live, session(A), &n.to_string(), 0)
                .unwrap();
        }
        assert_eq!(
            g.issue(&USER, &live, session(A), "more", 0).err(),
            Some(Denial::AtCapacity)
        );
        let second = (Some(1), 8, USER.2);
        let s = LiveSession {
            owner: ActorId::new(8).unwrap(),
            ..session(A)
        };
        assert_eq!(
            g.issue(&second, &LIVE, s, "more", 0).err(),
            Some(Denial::AtCapacity)
        );
        assert!(g.issue(&second, &live, s, "more", 0).is_ok());
    }

    #[test]
    fn unauthorized_caller_gets_ineligible_before_spent_nonce_or_live_oracles() {
        let mut g = guard();
        let ticket = issue(&mut g, "spent-nonce", 100).unwrap();
        assert_eq!(submit(&mut g, &ticket, claims("spent-nonce"), 110), Ok(()));
        let bad_user = (Some(1), 99, USER.2);
        assert_eq!(
            g.issue(&bad_user, &LIVE, session(A), "spent-nonce", 112)
                .err(),
            Some(Denial::Ineligible)
        );
        let quarantined = LiveClient {
            state: State::Quarantined,
            ..LIVE
        };
        assert_eq!(
            g.issue(&bad_user, &quarantined, session(A), "fresh", 0)
                .err(),
            Some(Denial::Ineligible)
        );
    }
}
