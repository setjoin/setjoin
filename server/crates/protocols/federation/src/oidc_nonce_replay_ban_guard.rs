//! OIDC Core 3.1.3.7 nonce admission for one tenant and IdP generation.
//! Serialize issue, observe and consume with trusted Unix seconds. Keep the
//! ticket in the original server-side browser transaction. Persist registration,
//! policy, time and replay state atomically across replicas and restarts.
//!
//! Use `oidc_logout_uri_pin_provider!` for sealed principals, SHA-256 and
//! `CtOutput<Sha256>` equality. Never log inputs or expose denial distinctions.
#![forbid(unsafe_code)]

use super::oidc_backchannel_logout_guard::Hash;
pub use super::oidc_logout_uri_pin_guard::{LogoutUriProvider as Provider, State};
use super::oidc_nonce_binding_guard::{
    MAX_CLIENTS_PER_TENANT, MAX_LIFETIME_SECONDS, MAX_NONCES_PER_TENANT,
};
use setjoin_contracts::ids::{ActorId, Generation};

pub const MIN_NONCE_BYTES: usize = 22;
pub const MAX_NONCE_BYTES: usize = 512;
pub const MAX_TTL_SECS: i64 = 300;
const MAX_UNIX_SECONDS: i64 = 253_402_300_799;
const ZERO: Hash = [0; 32];
const WRITE: &str = "identity.write";

// Exact security column of admin-identity's PERM_CLASSES, including shared reads.
const SECURITY_PERMISSIONS: &[&str] = &[
    "users.read",
    "users.suspend",
    "users.password_reset",
    "roles.manage",
    "security.write",
    "mail.security",
    WRITE,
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

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Denial {
    InvalidBinding,
    Unauthorized,
    Quarantined,
    Disabled,
    Revoked,
    Compromised,
    Locked,
    Immutable,
    LegalHold,
    InvalidPolicy,
    InvalidTime,
    InvalidNonce,
    InvalidToken,
    Expired,
    Replay,
    Capacity,
}

/// Local registration key. The IdP identifier is opaque, never a URL to fetch.
#[derive(Clone, Copy, Eq, PartialEq)]
pub struct Binding<'a> {
    pub tenant_id: i64,
    pub idp_id: &'a str,
    pub generation: Generation,
}

#[derive(Clone, Copy)]
pub struct Policy<'a> {
    pub allowed_clients: &'a [&'a str],
    pub min_nonce_bytes: usize,
    pub max_ttl_secs: i64,
    /// Includes spent nonces until their replay deadlines.
    pub max_entries: usize,
    /// If present, azp must always match the sole audience.
    pub require_azp: bool,
}

impl<'a> Policy<'a> {
    pub const fn new(allowed_clients: &'a [&'a str]) -> Self {
        Self {
            allowed_clients,
            min_nonce_bytes: MIN_NONCE_BYTES,
            max_ttl_secs: MAX_TTL_SECS,
            max_entries: MAX_NONCES_PER_TENANT,
            require_azp: false,
        }
    }
}

/// Authoritative snapshot independent of the incoming token.
#[derive(Clone, Copy)]
pub struct Live<'a> {
    pub binding: Binding<'a>,
    pub state: State,
    pub policy: Policy<'a>,
}

/// Fresh RP-generated authorization request. Use at least 128 random bits
/// encoded as unpadded base64url. Length alone cannot prove entropy.
#[derive(Clone, Copy)]
pub struct Request<'a> {
    pub binding: Binding<'a>,
    pub client_id: &'a str,
    pub nonce: &'a str,
}

/// Project exact claims only after pinned issuer, signature, subject and
/// single-audience verification. Reject duplicate or ambiguous claims, any
/// inconsistent client_id and invalid nbf upstream. Never pass a raw JWT.
#[derive(Clone, Copy)]
pub struct VerifiedIdToken<'a> {
    pub binding: Binding<'a>,
    pub audience: &'a str,
    pub azp: Option<&'a str>,
    pub nonce: &'a str,
    pub issued_at: i64,
    pub expires_at: i64,
}

/// Only issuance can create a ticket. Do not select a ticket by token claims.
pub struct Ticket<'a> {
    binding: Binding<'a>,
    owner: Owner,
    client: Hash,
    nonce: Hash,
    issued_at: i64,
}

type Owner = (ActorId, Generation);

struct Entry {
    nonce: Hash,
    client: Hash,
    owner: Owner,
    issued_at: i64,
    spent_until: Option<i64>,
}

struct Floor {
    clients: Vec<Hash>,
    min_nonce_bytes: usize,
    max_ttl_secs: i64,
    max_entries: usize,
    require_azp: bool,
}

fn identifier(value: &str) -> bool {
    (1..=256).contains(&value.len()) && value.bytes().all(|b| b.is_ascii_graphic())
}

fn client_digest(provider: &impl Provider, value: &str) -> Option<Hash> {
    if !identifier(value) {
        return None;
    }
    let hash = provider.sha256(value);
    (!provider.ct_eq(hash, ZERO)).then_some(hash)
}

fn contains(provider: &impl Provider, clients: &[Hash], digest: Hash) -> bool {
    let mut found = false;
    for &client in clients {
        found |= provider.ct_eq(client, digest);
    }
    found
}

impl Floor {
    fn from_policy(provider: &impl Provider, policy: Policy<'_>) -> Result<Self, Denial> {
        if !(1..=MAX_CLIENTS_PER_TENANT).contains(&policy.allowed_clients.len())
            || !(MIN_NONCE_BYTES..=MAX_NONCE_BYTES).contains(&policy.min_nonce_bytes)
            || !(1..=MAX_TTL_SECS).contains(&policy.max_ttl_secs)
            || !(1..=MAX_NONCES_PER_TENANT).contains(&policy.max_entries)
        {
            return Err(Denial::InvalidPolicy);
        }
        let mut clients = Vec::new();
        clients
            .try_reserve_exact(policy.allowed_clients.len())
            .map_err(|_| Denial::Capacity)?;
        for &id in policy.allowed_clients {
            let digest = client_digest(provider, id).ok_or(Denial::InvalidPolicy)?;
            if contains(provider, &clients, digest) {
                return Err(Denial::InvalidPolicy);
            }
            clients.push(digest);
        }
        Ok(Self {
            clients,
            min_nonce_bytes: policy.min_nonce_bytes,
            max_ttl_secs: policy.max_ttl_secs,
            max_entries: policy.max_entries,
            require_azp: policy.require_azp,
        })
    }

    fn intersect(&self, provider: &impl Provider, policy: Policy<'_>) -> Result<Self, Denial> {
        let mut next = Self::from_policy(provider, policy)?;
        next.clients
            .retain(|&id| contains(provider, &self.clients, id));
        if next.clients.is_empty() {
            return Err(Denial::InvalidPolicy);
        }
        next.min_nonce_bytes = self.min_nonce_bytes.max(next.min_nonce_bytes);
        next.max_ttl_secs = self.max_ttl_secs.min(next.max_ttl_secs);
        next.max_entries = self.max_entries.min(next.max_entries);
        next.require_azp |= self.require_azp;
        Ok(next)
    }
}

pub struct OidcNonceReplayBanGuard<'a, P> {
    binding: Binding<'a>,
    provider: P,
    terminal: State,
    held_floor: Floor,
    last_now: i64,
    entries: Vec<Entry>,
}

impl<'a, P: Provider> OidcNonceReplayBanGuard<'a, P> {
    pub fn new(binding: Binding<'a>, policy: Policy<'_>, provider: P) -> Result<Self, Denial> {
        if binding.tenant_id <= 0
            || binding.generation == Generation(0)
            || !identifier(binding.idp_id)
        {
            return Err(Denial::InvalidBinding);
        }
        Ok(Self {
            binding,
            held_floor: Floor::from_policy(&provider, policy)?,
            provider,
            terminal: State::Active,
            last_now: 0,
            entries: Vec::new(),
        })
    }

    /// Apply trusted lifecycle evidence even without a clock or user.
    /// Quarantine is transient. Compromise supersedes prior revocation.
    pub fn observe(&mut self, binding: Binding<'_>, state: State) -> Result<(), Denial> {
        if binding != self.binding {
            return Err(Denial::InvalidBinding);
        }
        if state >= State::Disabled {
            self.terminal = self.terminal.max(state);
        }
        Err(match self.terminal {
            State::Active | State::Quarantined => return Ok(()),
            State::Disabled => Denial::Disabled,
            State::Revoked => Denial::Revoked,
            State::Compromised => Denial::Compromised,
            State::Locked => Denial::Locked,
            State::Immutable => Denial::Immutable,
            State::LegalHold => Denial::LegalHold,
        })
    }

    fn authorize(&self, user: &P::User, admin: &P::Admin) -> Result<Owner, Denial> {
        let tenant = self.binding.tenant_id;
        // The sealed adapter checks user.domain_id() == Some(tenant) and
        // exposes classes only when admin.sod_enforced(). Session generation
        // belongs to the caller, independently of the IdP registration.
        if !self.provider.require_direct_user(user, tenant) {
            return Err(Denial::Unauthorized);
        }
        let auth = self.provider.authority(user, admin);
        if auth.user != auth.admin
            || auth.user.1 == Generation(0)
            || auth.admin_scope != Some(tenant)
            || auth.roles != 1
            || !auth.unconfined
            || auth.global_any
            || auth
                .classes
                .is_none_or(|c| c.len() != 1 || !c.contains("security"))
            || auth.permissions.len() > SECURITY_PERMISSIONS.len()
            || !auth.permissions.contains(WRITE)
            || auth.permissions.contains("users.impersonate")
            || auth
                .permissions
                .iter()
                .any(|p| !SECURITY_PERMISSIONS.contains(&p.as_str()))
        {
            return Err(Denial::Unauthorized);
        }
        Ok(auth.user)
    }

    fn check(
        &mut self,
        user: &P::User,
        admin: &P::Admin,
        live: &Live<'_>,
        binding: Binding<'_>,
        now: i64,
    ) -> Result<Owner, Denial> {
        if binding != self.binding {
            return Err(Denial::InvalidBinding);
        }
        self.observe(live.binding, live.state)?;
        let owner = self.authorize(user, admin)?;

        let floor = self.held_floor.intersect(&self.provider, live.policy)?;
        if !(self.last_now..=MAX_UNIX_SECONDS).contains(&now) {
            return Err(Denial::InvalidTime);
        }
        let cutoff = now
            .checked_sub(floor.max_ttl_secs)
            .ok_or(Denial::InvalidTime)?;
        // Commit valid tightening even on quarantine or a later proof failure.
        // A shorter TTL cannot reopen a burn while its ID token is still live.
        self.held_floor = floor;
        self.last_now = now;
        self.entries.retain(|entry| {
            entry.issued_at > cutoff || entry.spent_until.is_some_and(|end| now < end)
        });
        if live.state == State::Quarantined {
            return Err(Denial::Quarantined);
        }
        Ok(owner)
    }

    fn nonce_digest(&self, nonce: &str) -> Result<Hash, Denial> {
        if !(self.held_floor.min_nonce_bytes..=MAX_NONCE_BYTES).contains(&nonce.len())
            || !nonce
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_'))
        {
            return Err(Denial::InvalidNonce);
        }
        let digest = self.provider.sha256(nonce);
        if self.provider.ct_eq(digest, ZERO) {
            return Err(Denial::InvalidNonce);
        }
        Ok(digest)
    }

    fn client(&self, id: &str) -> Result<Hash, Denial> {
        client_digest(&self.provider, id)
            .filter(|&hash| contains(&self.provider, &self.held_floor.clients, hash))
            .ok_or(Denial::InvalidToken)
    }

    /// Register before releasing the authorization request. Nonces are unique
    /// across all clients of this IdP. A duplicate never extends its lifetime.
    pub fn issue(
        &mut self,
        user: &P::User,
        admin: &P::Admin,
        live: &Live<'_>,
        request: &Request<'_>,
        now: i64,
    ) -> Result<Ticket<'a>, Denial> {
        let owner = self.check(user, admin, live, request.binding, now)?;
        let client = self.client(request.client_id)?;
        let nonce = self.nonce_digest(request.nonce)?;
        let mut duplicate = false;
        for entry in &self.entries {
            duplicate |= self.provider.ct_eq(entry.nonce, nonce);
        }
        if duplicate {
            return Err(Denial::Replay);
        }
        if self.entries.len() >= self.held_floor.max_entries {
            return Err(Denial::Capacity);
        }
        self.entries.try_reserve(1).map_err(|_| Denial::Capacity)?;
        self.entries.push(Entry {
            nonce,
            client,
            owner,
            issued_at: now,
            spent_until: None,
        });
        Ok(Ticket {
            binding: self.binding,
            owner,
            client,
            nonce,
            issued_at: now,
        })
    }

    /// Burn only the exact issued nonce before releasing a session. The
    /// request binding is the verifier's registration, independent of the ticket.
    pub fn consume(
        &mut self,
        user: &P::User,
        admin: &P::Admin,
        live: &Live<'_>,
        ticket: &Ticket<'_>,
        request: &VerifiedIdToken<'_>,
        now: i64,
    ) -> Result<(), Denial> {
        if ticket.binding != self.binding {
            return Err(Denial::InvalidBinding);
        }
        let owner = self.check(user, admin, live, request.binding, now)?;
        let client = self.client(request.audience)?;
        if let Some(azp) = request.azp {
            let party = client_digest(&self.provider, azp).ok_or(Denial::InvalidToken)?;
            if !self.provider.ct_eq(client, party) {
                return Err(Denial::InvalidToken);
            }
        } else if self.held_floor.require_azp {
            return Err(Denial::InvalidToken);
        }
        let nonce = self.nonce_digest(request.nonce)?;
        if !self.provider.ct_eq(nonce, ticket.nonce) {
            return Err(Denial::InvalidNonce);
        }
        if owner != ticket.owner || !self.provider.ct_eq(client, ticket.client) {
            return Err(Denial::InvalidToken);
        }
        let age = now
            .checked_sub(ticket.issued_at)
            .ok_or(Denial::InvalidTime)?;
        if age >= self.held_floor.max_ttl_secs || now >= request.expires_at {
            return Err(Denial::Expired);
        }
        if !(ticket.issued_at..=now).contains(&request.issued_at)
            || request.expires_at > MAX_UNIX_SECONDS
            || request
                .expires_at
                .checked_sub(request.issued_at)
                .is_none_or(|ttl| !(1..=MAX_LIFETIME_SECONDS).contains(&ttl))
        {
            return Err(Denial::InvalidTime);
        }

        let mut matched = None;
        for entry in &mut self.entries {
            if self.provider.ct_eq(entry.nonce, nonce)
                & self.provider.ct_eq(entry.client, client)
                & (entry.owner == owner)
                & (entry.issued_at == ticket.issued_at)
            {
                matched = Some(entry);
            }
        }
        let entry = matched.ok_or(Denial::InvalidToken)?;
        if entry.spent_until.is_some() {
            return Err(Denial::Replay);
        }
        entry.spent_until = Some(request.expires_at);
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::oauth_dpop_proof_guard::DpopProvider;
    use crate::oauth_jar_request_guard::JarProvider;
    use crate::oidc_logout_uri_pin_guard::Authority;
    use setjoin_contracts::{command::request_digest_v1, ids::Digest};
    use std::collections::BTreeSet;

    const BINDING: Binding<'static> = Binding {
        tenant_id: 7,
        idp_id: "idp-a",
        generation: Generation(9),
    };
    const POLICY: Policy<'static> = Policy {
        max_ttl_secs: 60,
        max_entries: 2,
        ..Policy::new(&["alpha", "beta"])
    };
    const LIVE: Live<'static> = Live {
        binding: BINDING,
        state: State::Active,
        policy: POLICY,
    };
    const FIRST: Request<'static> = Request {
        binding: BINDING,
        client_id: "alpha",
        nonce: "0123456789abcdefghij-_",
    };
    const SECOND: Request<'static> = Request {
        client_id: "beta",
        nonce: "0123456789abcdefghij-A",
        ..FIRST
    };
    const ZERO_INPUT: &str = "zero-digest-test-input";
    const TOKEN: VerifiedIdToken<'static> = VerifiedIdToken {
        binding: BINDING,
        audience: FIRST.client_id,
        azp: None,
        nonce: FIRST.nonce,
        issued_at: 10,
        expires_at: 100,
    };

    struct Checks;

    impl DpopProvider for Checks {
        fn sha256(&self, value: &str) -> Hash {
            if value == ZERO_INPUT {
                return ZERO;
            }
            // The fixtures use ASCII hashed verbatim by the command helper.
            Digest::from_hex(&request_digest_v1(value)).unwrap().0
        }

        fn ct_eq(&self, left: Hash, right: Hash) -> bool {
            left == right
        }

        fn canonical_https(&self, _: &str) -> bool {
            unreachable!("opaque registration keys")
        }
    }

    impl JarProvider for Checks {
        type User = Option<i64>;

        fn require_direct_user(&self, user: &Self::User, tenant: i64) -> bool {
            *user == Some(tenant)
        }
    }

    struct Admin {
        user: Owner,
        admin: Owner,
        scope: Option<i64>,
        roles: usize,
        unconfined: bool,
        global: bool,
        classes: Option<BTreeSet<String>>,
        permissions: BTreeSet<String>,
    }

    fn admin() -> Admin {
        let owner = (ActorId::new(42).unwrap(), Generation(2));
        Admin {
            user: owner,
            admin: owner,
            scope: Some(7),
            roles: 1,
            unconfined: true,
            global: false,
            classes: Some(BTreeSet::from(["security".into()])),
            permissions: BTreeSet::from([WRITE.into()]),
        }
    }

    impl Provider for Checks {
        type Admin = Admin;

        fn authority<'a>(&self, _: &Self::User, a: &'a Admin) -> Authority<'a> {
            Authority {
                user: a.user,
                admin: a.admin,
                admin_scope: a.scope,
                roles: a.roles,
                unconfined: a.unconfined,
                global_any: a.global,
                classes: a.classes.as_ref(),
                permissions: &a.permissions,
            }
        }
    }

    type Guard = OidcNonceReplayBanGuard<'static, Checks>;

    fn guard() -> Guard {
        Guard::new(BINDING, POLICY, Checks).unwrap()
    }

    fn issue(g: &mut Guard, req: Request<'_>, now: i64) -> Result<Ticket<'static>, Denial> {
        g.issue(&Some(7), &admin(), &LIVE, &req, now)
    }

    fn consume(
        g: &mut Guard,
        ticket: &Ticket<'_>,
        token: VerifiedIdToken<'_>,
        now: i64,
    ) -> Result<(), Denial> {
        g.consume(&Some(7), &admin(), &LIVE, ticket, &token, now)
    }

    #[test]
    fn foreign_bindings_neither_observe_nor_disclose_latches() {
        for binding in [
            Binding {
                tenant_id: 8,
                ..BINDING
            },
            Binding {
                idp_id: "idp-b",
                ..BINDING
            },
            Binding {
                generation: Generation(0),
                ..BINDING
            },
            Binding {
                generation: Generation(10),
                ..BINDING
            },
        ] {
            let mut g = guard();
            let ticket = issue(&mut g, FIRST, 10).unwrap();
            let req = Request { binding, ..FIRST };
            let token = VerifiedIdToken { binding, ..TOKEN };
            for state in [State::Quarantined, State::LegalHold] {
                let live = Live { state, ..LIVE };
                assert_eq!(g.observe(binding, state), Err(Denial::InvalidBinding));
                assert_eq!(
                    g.issue(&None, &admin(), &live, &req, -1).err(),
                    Some(Denial::InvalidBinding)
                );
                assert_eq!(
                    g.consume(&None, &admin(), &live, &ticket, &token, -1),
                    Err(Denial::InvalidBinding)
                );
                let foreign = Live { binding, ..live };
                assert_eq!(
                    g.consume(&Some(7), &admin(), &foreign, &ticket, &TOKEN, 10),
                    Err(Denial::InvalidBinding)
                );
            }
            assert_eq!(consume(&mut g, &ticket, TOKEN, 10), Ok(()));
            assert_eq!(g.observe(BINDING, State::Revoked), Err(Denial::Revoked));
            assert_eq!(issue(&mut g, req, 10).err(), Some(Denial::InvalidBinding));
            assert_eq!(
                consume(&mut g, &ticket, token, 10),
                Err(Denial::InvalidBinding)
            );
            let other = Ticket { binding, ..ticket };
            assert_eq!(
                consume(&mut g, &other, TOKEN, 10),
                Err(Denial::InvalidBinding)
            );
        }
    }

    #[test]
    fn clockless_terminal_priority_precedes_authority() {
        let mut g = guard();
        let ticket = issue(&mut g, FIRST, 10).unwrap();
        for (state, denial) in [
            (State::Disabled, Denial::Disabled),
            (State::Revoked, Denial::Revoked),
            (State::Compromised, Denial::Compromised),
            (State::Locked, Denial::Locked),
            (State::Immutable, Denial::Immutable),
            (State::LegalHold, Denial::LegalHold),
        ] {
            let live = Live {
                state,
                policy: Policy::new(&[]),
                ..LIVE
            };
            assert_eq!(
                g.consume(&None, &admin(), &live, &ticket, &TOKEN, i64::MAX),
                Err(denial)
            );
            assert_eq!(g.observe(BINDING, State::Disabled), Err(denial));
            assert_eq!(issue(&mut g, SECOND, 10).err(), Some(denial));
            assert_eq!(g.last_now, 10);
        }
    }

    #[test]
    fn exact_security_column_and_independent_session_generation() {
        let (_, source) = include_str!("../../../domains/admin-identity/src/roles.rs")
            .split_once("const PERM_CLASSES:")
            .unwrap();
        let (table, _) = source.split_once("];").unwrap();
        let security: BTreeSet<_> = table
            .lines()
            .filter_map(|line| line.split_once(", &["))
            .filter(|(_, classes)| classes.contains("\"security\""))
            .map(|(key, _)| key.split('"').nth(1).unwrap())
            .collect();
        assert_eq!(security, SECURITY_PERMISSIONS.iter().copied().collect());
        let all = Admin {
            permissions: security.into_iter().map(String::from).collect(),
            ..admin()
        };
        assert_ne!(all.user.1, BINDING.generation);
        let mut g = guard();
        let ticket = g.issue(&Some(7), &all, &LIVE, &FIRST, 10).unwrap();
        for owner in [
            (all.user.0, Generation(3)),
            (ActorId::new(43).unwrap(), all.user.1),
        ] {
            let other = Admin {
                user: owner,
                admin: owner,
                ..admin()
            };
            assert_eq!(
                g.consume(&Some(7), &other, &LIVE, &ticket, &TOKEN, 10),
                Err(Denial::InvalidToken)
            );
        }
        assert_eq!(consume(&mut g, &ticket, TOKEN, 10), Ok(()));
    }

    #[test]
    fn authorization_precedes_quarantine_policy_time_size_and_replay() {
        let mut g = guard();
        let ticket = issue(&mut g, FIRST, 10).unwrap();
        assert_eq!(consume(&mut g, &ticket, TOKEN, 10), Ok(()));
        let zero = (admin().user.0, Generation(0));
        let quarantine = Live {
            state: State::Quarantined,
            ..LIVE
        };
        let invalid = Live {
            policy: Policy::new(&[]),
            ..LIVE
        };
        for bad in [
            Admin {
                user: zero,
                admin: zero,
                ..admin()
            },
            Admin {
                admin: (zero.0, Generation(3)),
                ..admin()
            },
            Admin {
                admin: (ActorId::new(43).unwrap(), Generation(2)),
                ..admin()
            },
            Admin {
                scope: None,
                ..admin()
            },
            Admin {
                scope: Some(8),
                ..admin()
            },
            Admin {
                roles: 0,
                ..admin()
            },
            Admin {
                roles: 2,
                ..admin()
            },
            Admin {
                unconfined: false,
                ..admin()
            },
            Admin {
                global: true,
                ..admin()
            },
            Admin {
                classes: None,
                ..admin()
            },
            Admin {
                classes: Some(BTreeSet::from(["audit".into()])),
                ..admin()
            },
            Admin {
                classes: Some(BTreeSet::from(["security".into(), "system".into()])),
                ..admin()
            },
            Admin {
                permissions: BTreeSet::from(["security.write".into()]),
                ..admin()
            },
            Admin {
                permissions: BTreeSet::from([WRITE.into(), "users.impersonate".into()]),
                ..admin()
            },
            Admin {
                permissions: BTreeSet::from([WRITE.into(), "users.create".into()]),
                ..admin()
            },
        ] {
            for live in [quarantine, invalid, LIVE] {
                let empty = Request { nonce: "", ..FIRST };
                assert_eq!(
                    g.issue(&Some(7), &bad, &live, &empty, -1).err(),
                    Some(Denial::Unauthorized)
                );
                assert_eq!(
                    g.consume(&Some(7), &bad, &live, &ticket, &TOKEN, 99),
                    Err(Denial::Unauthorized)
                );
            }
        }
        for user in [None, Some(8)] {
            assert_eq!(
                g.issue(&user, &admin(), &quarantine, &FIRST, 10).err(),
                Some(Denial::Unauthorized)
            );
            assert_eq!(
                g.consume(&user, &admin(), &LIVE, &ticket, &TOKEN, 10),
                Err(Denial::Unauthorized)
            );
        }
        assert_eq!(g.last_now, 10);
        assert_eq!(
            g.issue(&Some(7), &admin(), &quarantine, &FIRST, 10).err(),
            Some(Denial::Quarantined)
        );
        assert_eq!(consume(&mut g, &ticket, TOKEN, 10), Err(Denial::Replay));
    }

    #[test]
    fn exact_nonce_length_ascii_and_nonzero_digests() {
        assert_eq!(FIRST.nonce.len(), MIN_NONCE_BYTES);
        assert_eq!(ZERO_INPUT.len(), MIN_NONCE_BYTES);
        let mut g = guard();
        for nonce in [
            String::new(),
            "x".repeat(MIN_NONCE_BYTES - 1),
            "x".repeat(MAX_NONCE_BYTES + 1),
            ZERO_INPUT.to_owned(),
            format!("{}=", FIRST.nonce),
            format!("{}/", FIRST.nonce),
            format!("{}+", FIRST.nonce),
        ] {
            assert_eq!(
                issue(
                    &mut g,
                    Request {
                        nonce: &nonce,
                        ..FIRST
                    },
                    0
                )
                .err(),
                Some(Denial::InvalidNonce)
            );
        }
        for suffix in [
            " ",
            "\t",
            "\u{c}",
            "\u{85}",
            "\u{a0}",
            "\u{2003}",
            "\u{034f}",
            "\u{115f}",
            "\u{1160}",
            "\u{3164}",
            "\u{ffa0}",
            "\u{fe00}",
            "\u{fe0f}",
            "\u{e0100}",
            "\u{e01ef}",
        ] {
            let bad = format!("{}{suffix}", FIRST.nonce);
            assert_eq!(
                issue(
                    &mut g,
                    Request {
                        nonce: &bad,
                        ..FIRST
                    },
                    0
                )
                .err(),
                Some(Denial::InvalidNonce)
            );
            assert!(matches!(
                OidcNonceReplayBanGuard::new(
                    Binding {
                        idp_id: &bad,
                        ..BINDING
                    },
                    POLICY,
                    Checks
                ),
                Err(Denial::InvalidBinding)
            ));
            assert!(matches!(
                Guard::new(BINDING, Policy::new(&[&bad]), Checks),
                Err(Denial::InvalidPolicy)
            ));
        }
        let ticket = issue(&mut g, FIRST, 0).unwrap();
        let max = "x".repeat(MAX_NONCE_BYTES);
        issue(
            &mut g,
            Request {
                nonce: &max,
                ..FIRST
            },
            0,
        )
        .unwrap();
        for nonce in [ZERO_INPUT, "", "short", SECOND.nonce] {
            assert_eq!(
                consume(&mut g, &ticket, VerifiedIdToken { nonce, ..TOKEN }, 10),
                Err(Denial::InvalidNonce)
            );
        }
        assert_eq!(consume(&mut g, &ticket, TOKEN, 10), Ok(()));
    }

    #[test]
    fn wrong_client_or_transaction_cannot_spend_either_nonce() {
        let mut g = guard();
        let a = issue(&mut g, FIRST, 10).unwrap();
        let b = issue(&mut g, SECOND, 10).unwrap();
        let other = VerifiedIdToken {
            nonce: SECOND.nonce,
            audience: SECOND.client_id,
            ..TOKEN
        };
        assert_eq!(
            issue(
                &mut g,
                Request {
                    client_id: "beta",
                    ..FIRST
                },
                10
            )
            .err(),
            Some(Denial::Replay)
        );
        for token in [
            VerifiedIdToken {
                audience: "beta",
                ..TOKEN
            },
            VerifiedIdToken {
                audience: "ALPHA",
                ..TOKEN
            },
            VerifiedIdToken {
                audience: ZERO_INPUT,
                ..TOKEN
            },
            VerifiedIdToken {
                azp: Some("beta"),
                ..TOKEN
            },
            VerifiedIdToken {
                azp: Some(""),
                ..TOKEN
            },
        ] {
            assert_eq!(consume(&mut g, &a, token, 10), Err(Denial::InvalidToken));
        }
        assert_eq!(consume(&mut g, &a, other, 10), Err(Denial::InvalidNonce));
        assert_eq!(consume(&mut g, &b, TOKEN, 10), Err(Denial::InvalidNonce));
        assert_eq!(consume(&mut g, &a, TOKEN, 10), Ok(()));
        assert_eq!(consume(&mut g, &a, TOKEN, 10), Err(Denial::Replay));
        assert_eq!(consume(&mut g, &b, other, 10), Ok(()));
        assert_eq!(consume(&mut g, &b, other, 10), Err(Denial::Replay));
    }

    #[test]
    fn ticket_pins_client_even_if_a_second_cache_issued_the_same_nonce() {
        let mut g = guard();
        let ticket = issue(&mut g, FIRST, 10).unwrap();
        let other = Request {
            client_id: "beta",
            ..FIRST
        };
        let foreign = issue(&mut guard(), other, 10).unwrap();
        assert_eq!(
            consume(&mut g, &foreign, TOKEN, 10),
            Err(Denial::InvalidToken)
        );
        let token = VerifiedIdToken {
            azp: Some("alpha"),
            expires_at: 12,
            ..TOKEN
        };
        assert_eq!(consume(&mut g, &ticket, token, 11), Ok(()));
        assert_eq!(issue(&mut g, other, 12).err(), Some(Denial::Replay));
        issue(&mut g, other, 70).unwrap();
    }

    #[test]
    fn token_time_bounds_do_not_burn_a_valid_ticket() {
        let mut g = guard();
        let ticket = issue(&mut g, FIRST, 10).unwrap();
        for token in [
            VerifiedIdToken {
                issued_at: -1,
                ..TOKEN
            },
            VerifiedIdToken {
                issued_at: 9,
                ..TOKEN
            },
            VerifiedIdToken {
                issued_at: 12,
                ..TOKEN
            },
            VerifiedIdToken {
                expires_at: 311,
                ..TOKEN
            },
            VerifiedIdToken {
                expires_at: i64::MAX,
                ..TOKEN
            },
        ] {
            assert_eq!(
                consume(&mut g, &ticket, token, 11),
                Err(Denial::InvalidTime)
            );
        }
        assert_eq!(
            consume(
                &mut g,
                &ticket,
                VerifiedIdToken {
                    expires_at: 11,
                    ..TOKEN
                },
                11
            ),
            Err(Denial::Expired)
        );
        assert_eq!(consume(&mut g, &ticket, TOKEN, 11), Ok(()));
    }

    #[test]
    fn reclaim_only_at_deadline_without_refresh_or_clock_rollback() {
        let mut g = guard();
        let a = issue(&mut g, FIRST, 10).unwrap();
        let b = issue(&mut g, SECOND, 10).unwrap();
        let third = Request {
            nonce: "0123456789abcdefghij-B",
            ..FIRST
        };
        assert_eq!(consume(&mut g, &a, TOKEN, 11), Ok(()));
        assert_eq!(issue(&mut g, SECOND, 69).err(), Some(Denial::Replay));
        assert_eq!(issue(&mut g, third, 69).err(), Some(Denial::Capacity));
        let other = VerifiedIdToken {
            nonce: SECOND.nonce,
            audience: SECOND.client_id,
            ..TOKEN
        };
        assert_eq!(consume(&mut g, &b, other, 70), Err(Denial::Expired));
        let fresh = issue(&mut g, SECOND, 70).unwrap();
        assert_eq!(consume(&mut g, &b, other, 69), Err(Denial::InvalidTime));
        assert_eq!(consume(&mut g, &b, other, 70), Err(Denial::Expired));
        assert_eq!(consume(&mut g, &fresh, other, 70), Err(Denial::InvalidTime));
        assert_eq!(issue(&mut g, FIRST, 99).err(), Some(Denial::Replay));
        issue(&mut g, third, 100).unwrap();
        assert_eq!(issue(&mut g, FIRST, 99).err(), Some(Denial::InvalidTime));
    }

    #[test]
    fn stale_looser_snapshot_cannot_restore_any_floor() {
        let mut g = guard();
        let long = Request {
            nonce: "0123456789abcdefghijklmnopqrstuv",
            ..FIRST
        };
        let ticket = issue(&mut g, long, 10).unwrap();
        let tight = Live {
            state: State::Quarantined,
            policy: Policy {
                allowed_clients: &["alpha", "gamma"],
                max_ttl_secs: 5,
                max_entries: 1,
                min_nonce_bytes: 32,
                require_azp: true,
            },
            ..LIVE
        };
        assert_eq!(
            g.issue(&Some(7), &admin(), &tight, &FIRST, 11).err(),
            Some(Denial::Quarantined)
        );
        assert_eq!(issue(&mut g, FIRST, 11).err(), Some(Denial::InvalidNonce));
        for client_id in ["beta", "gamma"] {
            assert_eq!(
                issue(&mut g, Request { client_id, ..long }, 11).err(),
                Some(Denial::InvalidToken)
            );
        }
        let next = Request {
            nonce: "0123456789abcdefghijklmnopqrstuw",
            ..FIRST
        };
        assert_eq!(issue(&mut g, next, 11).err(), Some(Denial::Capacity));
        let token = VerifiedIdToken {
            nonce: long.nonce,
            ..TOKEN
        };
        assert_eq!(
            consume(&mut g, &ticket, token, 11),
            Err(Denial::InvalidToken)
        );
        let token = VerifiedIdToken {
            azp: Some("alpha"),
            ..token
        };
        assert_eq!(consume(&mut g, &ticket, token, 15), Err(Denial::Expired));
        issue(&mut g, next, 15).unwrap();
    }

    #[test]
    fn ttl_tightening_preserves_spent_proof_until_token_expiry() {
        let mut g = guard();
        let ticket = issue(&mut g, FIRST, 10).unwrap();
        consume(&mut g, &ticket, TOKEN, 10).unwrap();
        let live = Live {
            policy: Policy {
                max_ttl_secs: 1,
                max_entries: 1,
                ..POLICY
            },
            ..LIVE
        };
        assert_eq!(
            g.issue(&Some(7), &admin(), &live, &SECOND, 11).err(),
            Some(Denial::Capacity)
        );
        assert_eq!(issue(&mut g, FIRST, 99).err(), Some(Denial::Replay));
        issue(&mut g, SECOND, 100).unwrap();
    }

    #[test]
    fn disjoint_intersection_is_atomic_even_after_prior_narrowing() {
        let mut g = guard();
        let live = Live {
            policy: Policy::new(&["alpha"]),
            ..LIVE
        };
        let ticket = g.issue(&Some(7), &admin(), &live, &FIRST, 10).unwrap();
        let disjoint = Live {
            policy: Policy {
                allowed_clients: &["beta"],
                min_nonce_bytes: 64,
                max_entries: 1,
                max_ttl_secs: 1,
                require_azp: true,
            },
            ..LIVE
        };
        assert_eq!(
            g.consume(&Some(7), &admin(), &disjoint, &ticket, &TOKEN, 200),
            Err(Denial::InvalidPolicy)
        );
        assert_eq!(g.last_now, 10);
        assert_eq!(g.entries.len(), 1);
        assert_eq!(consume(&mut g, &ticket, TOKEN, 69), Ok(()));
        assert_eq!(issue(&mut g, SECOND, 69).err(), Some(Denial::InvalidToken));
        issue(
            &mut g,
            Request {
                client_id: "alpha",
                ..SECOND
            },
            69,
        )
        .unwrap();
    }

    #[test]
    fn invalid_snapshots_and_clocks_cannot_poison_state() {
        for binding in [
            Binding {
                tenant_id: 0,
                ..BINDING
            },
            Binding {
                idp_id: "",
                ..BINDING
            },
            Binding {
                generation: Generation(0),
                ..BINDING
            },
        ] {
            assert!(matches!(
                Guard::new(binding, POLICY, Checks),
                Err(Denial::InvalidBinding)
            ));
        }
        let mut g = guard();
        assert_eq!(issue(&mut g, FIRST, -1).err(), Some(Denial::InvalidTime));
        let ticket = issue(&mut g, FIRST, 0).unwrap();
        let tight = Policy {
            allowed_clients: &["beta"],
            max_entries: 1,
            ..POLICY
        };
        let oversized = ["alpha"; MAX_CLIENTS_PER_TENANT + 1];
        for policy in [
            Policy::new(&[]),
            Policy::new(&[ZERO_INPUT]),
            Policy::new(&["alpha", "alpha"]),
            Policy::new(&oversized),
            Policy {
                min_nonce_bytes: MIN_NONCE_BYTES - 1,
                ..tight
            },
            Policy {
                min_nonce_bytes: usize::MAX,
                ..tight
            },
            Policy {
                max_ttl_secs: 0,
                ..tight
            },
            Policy {
                max_ttl_secs: i64::MAX,
                ..tight
            },
            Policy {
                max_entries: 0,
                ..tight
            },
            Policy {
                max_entries: usize::MAX,
                ..tight
            },
        ] {
            let bad = Live { policy, ..LIVE };
            assert_eq!(
                g.issue(&Some(7), &admin(), &bad, &SECOND, 200).err(),
                Some(Denial::InvalidPolicy)
            );
        }
        let live = Live {
            policy: tight,
            ..LIVE
        };
        for now in [i64::MIN, -1, MAX_UNIX_SECONDS + 1, i64::MAX] {
            assert_eq!(
                g.issue(&Some(7), &admin(), &live, &SECOND, now).err(),
                Some(Denial::InvalidTime)
            );
        }
        assert_eq!(g.last_now, 0);
        assert_eq!(consume(&mut g, &ticket, TOKEN, 10), Ok(()));
        issue(&mut g, SECOND, 10).unwrap();
    }
}
