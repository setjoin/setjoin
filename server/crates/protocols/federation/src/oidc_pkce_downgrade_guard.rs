//! RFC 7636 S256 only. Serialize one guard per tenant and sample trusted Unix
//! seconds under its lock. Authorize the client, redirect and scopes upstream,
//! reject duplicate parameters and supply exact, once-decoded fields. Only
//! bind fresh server-generated codes. Never reconstruct a grant on redemption.
//!
//! Use `oidc_pkce_provider!` for SHA-256, constant-time `CtOutput<Sha256>`
//! equality and sealed direct users. Clients must generate a fresh verifier
//! with 256 bits of randomness. Syntax checks cannot prove generator entropy.
//! Persist consumption and terminal observations atomically across workers and
//! restarts. Never log inputs or expose internal denial distinctions to peers.
#![forbid(unsafe_code)]

pub use super::oidc_pkce_challenge_guard::{
    Binding as CodeBinding, PkceProvider, MAX_TENANT_CODES, MAX_TTL_SECS,
};
use base64::{engine::general_purpose::URL_SAFE_NO_PAD, Engine};
use setjoin_contracts::ids::{ActorId, Generation};

pub const MAX_CLIENTS_PER_TENANT: usize = 64;
const MAX_CLIENT_BYTES: usize = 256;
const MAX_CODE_BYTES: usize = 2048;
const MAX_UNIX_SECONDS: i64 = 253_402_300_799;

/// Registration generation is independent of the user generation in CodeBinding.
#[derive(Clone, Copy)]
pub struct Binding<'a> {
    pub tenant_id: i64,
    pub client_id: &'a str,
    pub generation: Generation,
}

#[derive(Clone, Copy)]
pub enum State {
    Active,
    Quarantined,
    Revoked,
    Compromised,
}

#[derive(Clone, Copy)]
pub struct Policy {
    /// A stricter live limit can expire a grant early. Never extend issuance.
    pub ttl_seconds: i64,
}

/// Authoritative registration facts, independent of request parameters.
#[derive(Clone, Copy)]
pub struct LiveClient<'a> {
    pub binding: Binding<'a>,
    pub state: State,
    pub policy: Policy,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Denial {
    InvalidBinding,
    InvalidPolicy,
    InvalidTime,
    InvalidProof,
    Ineligible,
    Revoked,
    Compromised,
    Expired,
    Replay,
    AtCapacity,
    Unavailable,
}

struct Grant<D> {
    code: D,
    owner: ActorId,
    user_generation: Generation,
    issued_at: i64,
    expires_at: i64,
    // Clearing the challenge irreversibly spends just this code.
    pending_challenge: Option<D>,
}

struct Client<D> {
    id: D,
    generation: Generation,
    terminal: Option<Denial>,
    last_now: i64,
    grants: Vec<Grant<D>>,
    // A full quota reopens at the earliest exclusive code deadline.
    sealed_until: Option<i64>,
}

pub struct OidcPkceDowngradeGuard<P: PkceProvider> {
    tenant_id: i64,
    capacity_per_client: usize,
    provider: P,
    clients: Vec<Client<P::Output>>,
}

fn visible(value: &str, limit: usize) -> bool {
    (1..=limit).contains(&value.len()) && value.bytes().all(|b| b.is_ascii_graphic())
}

fn client_digest<P: PkceProvider>(
    provider: &P,
    tenant_id: i64,
    binding: Binding<'_>,
) -> Result<P::Output, Denial> {
    if binding.tenant_id != tenant_id
        || binding.generation == Generation(0)
        || !visible(binding.client_id, MAX_CLIENT_BYTES)
    {
        return Err(Denial::InvalidBinding);
    }
    let digest = provider.sha256(binding.client_id);
    if digest == provider.output([0; 32]) {
        return Err(Denial::InvalidBinding);
    }
    Ok(digest)
}

fn challenge<P: PkceProvider>(
    provider: &P,
    method: Option<&str>,
    encoded: Option<&str>,
) -> Result<P::Output, Denial> {
    let encoded = encoded.ok_or(Denial::InvalidProof)?;
    let mut bytes = [0; 32];
    // The strict engine also rejects noncanonical trailing bits.
    if method != Some("S256")
        || encoded.len() != 43
        || URL_SAFE_NO_PAD.decode_slice(encoded, &mut bytes) != Ok(bytes.len())
    {
        return Err(Denial::InvalidProof);
    }
    let digest = provider.output(bytes);
    if digest == provider.output([0; 32]) {
        return Err(Denial::InvalidProof);
    }
    Ok(digest)
}

fn valid_verifier(value: &str) -> bool {
    (43..=128).contains(&value.len())
        && value
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'.' | b'_' | b'~'))
}

impl<D: Eq> Client<D> {
    fn observe(&mut self, state: State) -> Result<(), Denial> {
        if let Some(denial) = self.terminal {
            return Err(denial);
        }
        let denial = match state {
            State::Revoked => Denial::Revoked,
            State::Compromised => Denial::Compromised,
            State::Active | State::Quarantined => return Ok(()),
        };
        self.terminal = Some(denial);
        Err(denial)
    }

    fn find(&self, digest: &D, code: &CodeBinding<'_>) -> Result<Option<usize>, Denial> {
        let mut found = None;
        // Compare all occupied slots before inspecting the matching owner.
        for (index, grant) in self.grants.iter().enumerate() {
            if &grant.code == digest {
                found = Some((index, grant));
            }
        }
        let Some((index, grant)) = found else {
            return Ok(None);
        };
        if grant.owner != code.owner || grant.user_generation != code.generation {
            return Err(Denial::InvalidBinding);
        }
        Ok(Some(index))
    }
}

struct Selection<D> {
    client: usize,
    digest: D,
    grant: Option<usize>,
}

impl<P: PkceProvider> OidcPkceDowngradeGuard<P> {
    /// Pin one generation per client and reserve disjoint quotas up front.
    pub fn new(
        tenant_id: i64,
        registrations: &[Binding<'_>],
        capacity_per_client: usize,
        provider: P,
    ) -> Result<Self, Denial> {
        if tenant_id <= 0
            || !(1..=MAX_CLIENTS_PER_TENANT).contains(&registrations.len())
            || capacity_per_client == 0
            || registrations
                .len()
                .checked_mul(capacity_per_client)
                .is_none_or(|total| total > MAX_TENANT_CODES)
        {
            return Err(Denial::InvalidPolicy);
        }
        let mut clients = Vec::<Client<P::Output>>::new();
        clients
            .try_reserve_exact(registrations.len())
            .map_err(|_| Denial::Unavailable)?;
        for &binding in registrations {
            let id = client_digest(&provider, tenant_id, binding)?;
            if clients.iter().any(|client| client.id == id) {
                return Err(Denial::InvalidBinding);
            }
            let mut grants = Vec::new();
            grants
                .try_reserve_exact(capacity_per_client)
                .map_err(|_| Denial::Unavailable)?;
            clients.push(Client {
                id,
                generation: binding.generation,
                terminal: None,
                last_now: 0,
                grants,
                sealed_until: None,
            });
        }
        Ok(Self {
            tenant_id,
            capacity_per_client,
            provider,
            clients,
        })
    }

    fn observe_client(&mut self, binding: Binding<'_>, state: State) -> Result<usize, Denial> {
        let id = client_digest(&self.provider, self.tenant_id, binding)?;
        let (index, client) = self
            .clients
            .iter_mut()
            .enumerate()
            .find(|(_, c)| c.id == id && c.generation == binding.generation)
            .ok_or(Denial::InvalidBinding)?;
        client.observe(state)?;
        Ok(index)
    }

    /// Record registration evidence without a principal, policy or clock.
    pub fn observe(&mut self, binding: Binding<'_>, state: State) -> Result<(), Denial> {
        self.observe_client(binding, state)?;
        if matches!(state, State::Quarantined) {
            return Err(Denial::Ineligible);
        }
        Ok(())
    }

    fn select(
        &mut self,
        binding: Binding<'_>,
        state: State,
        code: &CodeBinding<'_>,
    ) -> Result<Selection<P::Output>, Denial> {
        if code.tenant_id != binding.tenant_id
            || code.client_id.len() > MAX_CLIENT_BYTES
            || code.client_id != binding.client_id
        {
            return Err(Denial::InvalidBinding);
        }
        // Matching registration evidence is independent of the user and proof.
        let client = self.observe_client(binding, state)?;
        if code.generation == Generation(0) || !visible(code.auth_code_id, MAX_CODE_BYTES) {
            return Err(Denial::InvalidBinding);
        }
        let digest = self.provider.sha256(code.auth_code_id);
        if digest == self.provider.output([0; 32]) {
            return Err(Denial::InvalidBinding);
        }
        let grant = self
            .clients
            .get(client)
            .ok_or(Denial::InvalidBinding)?
            .find(&digest, code)?;
        Ok(Selection {
            client,
            digest,
            grant,
        })
    }

    /// Import authoritative consumption for an issued code even during a
    /// clock outage. No observation can create a grant or extend its lifetime.
    pub fn observe_spent(
        &mut self,
        binding: Binding<'_>,
        code: &CodeBinding<'_>,
    ) -> Result<(), Denial> {
        let selected = self.select(binding, State::Active, code)?;
        let grant = self
            .clients
            .get_mut(selected.client)
            .and_then(|c| c.grants.get_mut(selected.grant?))
            .ok_or(Denial::InvalidBinding)?;
        grant.pending_challenge = None;
        Err(Denial::Replay)
    }

    fn check(
        &mut self,
        user: &P::User,
        live: &LiveClient<'_>,
        code: &CodeBinding<'_>,
        now: i64,
    ) -> Result<Selection<P::Output>, Denial> {
        let selected = self.select(live.binding, live.state, code)?;
        let client = self
            .clients
            .get(selected.client)
            .ok_or(Denial::InvalidBinding)?;
        let valid_clock = (client.last_now..=MAX_UNIX_SECONDS).contains(&now);
        if let Some(index) = selected.grant {
            let grant = client.grants.get(index).ok_or(Denial::InvalidBinding)?;
            if grant.pending_challenge.is_none() && (!valid_clock || now < grant.expires_at) {
                return Err(Denial::Replay);
            }
        }
        if matches!(live.state, State::Quarantined)
            || !self.provider.require_direct_user(user, code)
        {
            return Err(Denial::Ineligible);
        }
        if !(1..=MAX_TTL_SECS).contains(&live.policy.ttl_seconds) {
            return Err(Denial::InvalidPolicy);
        }
        if !valid_clock {
            return Err(Denial::InvalidTime);
        }
        Ok(selected)
    }

    /// Admit the authorization request before releasing the fresh code.
    pub fn bind(
        &mut self,
        user: &P::User,
        live: &LiveClient<'_>,
        code: &CodeBinding<'_>,
        code_challenge_method: Option<&str>,
        code_challenge: Option<&str>,
        now: i64,
    ) -> Result<(), Denial> {
        let selected = self.check(user, live, code, now)?;
        let expires_at = now
            .checked_add(live.policy.ttl_seconds)
            .filter(|end| *end <= MAX_UNIX_SECONDS)
            .ok_or(Denial::InvalidTime)?;
        let challenge = challenge(&self.provider, code_challenge_method, code_challenge)?;
        let client = self
            .clients
            .get_mut(selected.client)
            .ok_or(Denial::InvalidBinding)?;
        if let Some(index) = selected.grant {
            let grant = client.grants.get(index).ok_or(Denial::InvalidBinding)?;
            if now < grant.expires_at {
                return Err(Denial::InvalidBinding);
            }
        }
        if client.sealed_until.is_some_and(|until| now < until) {
            return Err(Denial::AtCapacity);
        }
        // Advance the rollback fence whenever we discard replay evidence.
        client.last_now = now;
        client.grants.retain(|grant| now < grant.expires_at);
        if client.grants.len() >= self.capacity_per_client {
            return Err(Denial::AtCapacity);
        }
        client.grants.push(Grant {
            code: selected.digest,
            owner: code.owner,
            user_generation: code.generation,
            issued_at: now,
            expires_at,
            pending_challenge: Some(challenge),
        });
        client.sealed_until = if client.grants.len() == self.capacity_per_client {
            client.grants.iter().map(|grant| grant.expires_at).min()
        } else {
            None
        };
        Ok(())
    }

    /// Spend before releasing tokens. Revoke derived tokens on replay.
    pub fn redeem(
        &mut self,
        user: &P::User,
        live: &LiveClient<'_>,
        code: &CodeBinding<'_>,
        code_verifier: Option<&str>,
        now: i64,
    ) -> Result<(), Denial> {
        let selected = self.check(user, live, code, now)?;
        let client = self
            .clients
            .get_mut(selected.client)
            .ok_or(Denial::InvalidBinding)?;
        let index = selected.grant.ok_or(Denial::InvalidBinding)?;
        let grant = client.grants.get_mut(index).ok_or(Denial::InvalidBinding)?;
        let age = now
            .checked_sub(grant.issued_at)
            .ok_or(Denial::InvalidTime)?;
        if now >= grant.expires_at || age >= live.policy.ttl_seconds {
            client.last_now = now;
            client
                .grants
                .retain(|g| now < g.expires_at && g.code != selected.digest);
            client.sealed_until = None;
            return Err(Denial::Expired);
        }
        let expected = grant.pending_challenge.as_ref().ok_or(Denial::Replay)?;
        let verifier = code_verifier
            .filter(|v| valid_verifier(v))
            .ok_or(Denial::InvalidProof)?;
        let digest = self.provider.sha256(verifier);
        if (digest == self.provider.output([0; 32])) | (&digest != expected) {
            return Err(Denial::InvalidProof);
        }
        grant.pending_challenge = None;
        client.last_now = now;
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use setjoin_contracts::{command::request_digest_v1, ids::Digest};

    // RFC 7636 Appendix B.
    const VERIFIER: &str = "dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk";
    const CHALLENGE: &str = "E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM";
    const CLIENT: Binding<'static> = Binding {
        tenant_id: 7,
        client_id: "client-a",
        generation: Generation(3),
    };
    const OTHER: Binding<'static> = Binding {
        client_id: "client-b",
        ..CLIENT
    };
    const LIVE: LiveClient<'static> = LiveClient {
        binding: CLIENT,
        state: State::Active,
        policy: Policy { ttl_seconds: 60 },
    };
    type User = (Option<i64>, i64, Generation, bool);
    const USER: User = (Some(7), 1, Generation(9), true);
    const INDIRECT: User = (Some(7), 1, Generation(9), false);
    struct Checks;
    type Guard = OidcPkceDowngradeGuard<Checks>;

    impl PkceProvider for Checks {
        type User = User;
        type Output = [u8; 32];

        fn require_direct_user(&self, user: &User, code: &CodeBinding<'_>) -> bool {
            *user
                == (
                    Some(code.tenant_id),
                    code.owner.get(),
                    code.generation,
                    true,
                )
        }

        fn sha256(&self, value: &str) -> Self::Output {
            if value == "zero" || value == "0".repeat(43) {
                return [0; 32];
            }
            // The fixtures contain no characters escaped by this helper.
            Digest::from_hex(&request_digest_v1(value)).unwrap().0
        }

        fn output(&self, digest: [u8; 32]) -> Self::Output {
            digest
        }
    }

    fn code(id: &str) -> CodeBinding<'_> {
        CodeBinding {
            tenant_id: CLIENT.tenant_id,
            client_id: CLIENT.client_id,
            owner: ActorId::new(1).unwrap(),
            generation: USER.2,
            auth_code_id: id,
        }
    }

    fn guard(capacity: usize) -> Guard {
        Guard::new(7, &[CLIENT, OTHER], capacity, Checks).unwrap()
    }

    fn bind(
        g: &mut Guard,
        live: LiveClient<'_>,
        code: CodeBinding<'_>,
        now: i64,
    ) -> Result<(), Denial> {
        g.bind(&USER, &live, &code, Some("S256"), Some(CHALLENGE), now)
    }

    #[test]
    fn rfc_vector_spends_only_the_presented_code_even_on_clock_failure() {
        let mut g = guard(2);
        let first = code("first");
        let second = code("second");
        bind(&mut g, LIVE, first, 0).unwrap();
        bind(&mut g, LIVE, second, 1).unwrap();
        assert_eq!(bind(&mut g, LIVE, first, 2), Err(Denial::InvalidBinding));
        assert_eq!(g.redeem(&USER, &LIVE, &first, Some(VERIFIER), 2), Ok(()));
        for now in [-1, 0, 2, 59, i64::MAX] {
            let invalid = LiveClient {
                policy: Policy { ttl_seconds: 0 },
                state: State::Quarantined,
                ..LIVE
            };
            assert_eq!(
                g.redeem(&INDIRECT, &invalid, &first, None, now),
                Err(Denial::Replay)
            );
            assert_eq!(bind(&mut g, LIVE, first, now), Err(Denial::Replay));
        }
        assert_eq!(g.redeem(&USER, &LIVE, &second, Some(VERIFIER), 2), Ok(()));
        assert_eq!(g.clients[0].last_now, 2);
    }

    #[test]
    fn verifier_cannot_be_substituted_between_live_codes() {
        let mut g = guard(2);
        let first = code("first");
        let second = code("second");
        let verifier = VERIFIER.replace('d', "D");
        let challenge = URL_SAFE_NO_PAD.encode(Checks.sha256(&verifier));
        bind(&mut g, LIVE, first, 0).unwrap();
        g.bind(&USER, &LIVE, &second, Some("S256"), Some(&challenge), 0)
            .unwrap();
        for (c, proof) in [(first, verifier.as_str()), (second, VERIFIER)] {
            assert_eq!(
                g.redeem(&USER, &LIVE, &c, Some(proof), 1),
                Err(Denial::InvalidProof)
            );
        }
        g.redeem(&USER, &LIVE, &first, Some(VERIFIER), 1).unwrap();
        g.redeem(&USER, &LIVE, &second, Some(&verifier), 1).unwrap();
    }

    #[test]
    fn rejects_downgrade_and_noncanonical_or_zero_challenge_before_issuance() {
        let mut g = guard(1);
        let c = code("first");
        for method in [
            None,
            Some(""),
            Some("plain"),
            Some("s256"),
            Some(" S256"),
            Some("S256\0"),
        ] {
            assert_eq!(
                g.bind(&USER, &LIVE, &c, method, Some(CHALLENGE), 10),
                Err(Denial::InvalidProof)
            );
        }
        for challenge in [
            None,
            Some(""),
            Some(&"A".repeat(43)),
            Some(&"Z".repeat(42)),
            Some(&format!("{CHALLENGE}=")),
            Some(&CHALLENGE.replace('-', "+")),
            Some(&CHALLENGE.replace('-', "/")),
            Some(&CHALLENGE.replace("cM", "cN")),
        ] {
            assert_eq!(
                g.bind(&USER, &LIVE, &c, Some("S256"), challenge, 10),
                Err(Denial::InvalidProof)
            );
        }
        assert!(g.clients[0].grants.is_empty());
        bind(&mut g, LIVE, c, 0).unwrap();
    }

    #[test]
    fn verifier_bounds_unreserved_alphabet_and_failed_proofs() {
        let mut g = guard(2);
        let c = code("first");
        bind(&mut g, LIVE, c, 1).unwrap();
        for verifier in [
            None,
            Some(""),
            Some(&"z".repeat(42)),
            Some(&"z".repeat(129)),
            Some(&"0".repeat(43)),
            Some(&VERIFIER.replace('d', "D")),
        ] {
            assert_eq!(
                g.redeem(&USER, &LIVE, &c, verifier, 59),
                Err(Denial::InvalidProof)
            );
        }
        for byte in 0..=127u8 {
            let value = format!("{}{}", "a".repeat(42), char::from(byte));
            let allowed = byte.is_ascii_alphanumeric() || b"._~-".contains(&byte);
            assert_eq!(valid_verifier(&value), allowed);
        }
        assert!(!valid_verifier(&"a".repeat(42)));
        assert!(!valid_verifier(&"a".repeat(129)));
        assert_eq!(g.redeem(&USER, &LIVE, &c, Some(VERIFIER), 1), Ok(()));
        let max = ".~_-".repeat(32);
        let challenge = URL_SAFE_NO_PAD.encode(Checks.sha256(&max));
        let other = code("second");
        g.bind(&USER, &LIVE, &other, Some("S256"), Some(&challenge), 1)
            .unwrap();
        assert_eq!(g.redeem(&USER, &LIVE, &other, Some(&max), 1), Ok(()));
    }

    #[test]
    fn identifiers_and_proofs_reject_controls_whitespace_and_invisibles() {
        let mut g = guard(1);
        for ch in [
            '\0',
            '\t',
            '\n',
            '\r',
            '\u{c}',
            ' ',
            '\u{7f}',
            '\u{85}',
            '\u{9f}',
            '\u{a0}',
            '\u{34f}',
            '\u{115f}',
            '\u{1160}',
            '\u{3164}',
            '\u{ffa0}',
            '\u{200d}',
            '\u{202e}',
            '\u{2066}',
            '\u{fe00}',
            '\u{fe0f}',
            '\u{e0100}',
            '\u{e01ef}',
        ] {
            let value = format!("{}{ch}", "a".repeat(42));
            assert!(!valid_verifier(&value));
            let binding = Binding {
                client_id: &value,
                ..CLIENT
            };
            assert!(matches!(
                Guard::new(7, &[binding], 1, Checks),
                Err(Denial::InvalidBinding)
            ));
            assert_eq!(
                bind(&mut g, LIVE, code(&value), 1),
                Err(Denial::InvalidBinding)
            );
        }
        for bad in ["", "zero", &"a".repeat(MAX_CODE_BYTES + 1)] {
            assert_eq!(
                bind(&mut g, LIVE, code(bad), 1),
                Err(Denial::InvalidBinding)
            );
        }
        assert!(g.clients[0].grants.is_empty());
    }

    #[test]
    fn constructor_rejects_ambiguous_bindings_and_overflow() {
        for capacity in [0, MAX_TENANT_CODES / 2 + 1, usize::MAX] {
            assert!(matches!(
                Guard::new(7, &[CLIENT, OTHER], capacity, Checks),
                Err(Denial::InvalidPolicy)
            ));
        }
        for tenant in [-1, 0] {
            assert!(matches!(
                Guard::new(tenant, &[CLIENT], 1, Checks),
                Err(Denial::InvalidPolicy)
            ));
        }
        for clients in [&[][..], &[CLIENT; MAX_CLIENTS_PER_TENANT + 1][..]] {
            assert!(matches!(
                Guard::new(7, clients, 1, Checks),
                Err(Denial::InvalidPolicy)
            ));
        }
        for bad in [
            CLIENT,
            Binding {
                generation: Generation(4),
                ..CLIENT
            },
            Binding {
                generation: Generation(0),
                ..OTHER
            },
            Binding {
                tenant_id: 8,
                ..OTHER
            },
            Binding {
                client_id: "",
                ..OTHER
            },
            Binding {
                client_id: "zero",
                ..OTHER
            },
            Binding {
                client_id: &"c".repeat(MAX_CLIENT_BYTES + 1),
                ..OTHER
            },
        ] {
            assert!(matches!(
                Guard::new(7, &[CLIENT, bad], 1, Checks),
                Err(Denial::InvalidBinding)
            ));
        }
    }

    #[test]
    fn terminal_registration_evidence_precedes_user_policy_clock_and_proof() {
        for (state, denial) in [
            (State::Revoked, Denial::Revoked),
            (State::Compromised, Denial::Compromised),
        ] {
            for via_bind in [true, false] {
                let mut g = guard(1);
                let c = code("first");
                let bad = LiveClient {
                    state,
                    policy: Policy { ttl_seconds: 0 },
                    ..LIVE
                };
                if via_bind {
                    assert_eq!(g.bind(&INDIRECT, &bad, &c, None, None, -1), Err(denial));
                } else {
                    bind(&mut g, LIVE, c, 1).unwrap();
                    assert_eq!(g.redeem(&INDIRECT, &bad, &c, None, i64::MAX), Err(denial));
                }
                assert_eq!(g.observe(CLIENT, State::Quarantined), Err(denial));
                assert_eq!(bind(&mut g, LIVE, c, 2), Err(denial));
                assert_eq!(g.redeem(&USER, &LIVE, &c, Some(VERIFIER), 2), Err(denial));
                assert_eq!(g.observe(OTHER, State::Active), Ok(()));
            }
        }
    }

    #[test]
    fn registration_match_precedes_latch_reads_and_writes() {
        let mut g = guard(1);
        for latched in [false, true] {
            if latched {
                assert_eq!(
                    g.observe(CLIENT, State::Compromised),
                    Err(Denial::Compromised)
                );
            }
            let revoked = LiveClient {
                state: State::Revoked,
                ..LIVE
            };
            for wrong in [
                CodeBinding {
                    tenant_id: 8,
                    ..code("first")
                },
                CodeBinding {
                    client_id: OTHER.client_id,
                    ..code("first")
                },
            ] {
                assert_eq!(
                    bind(&mut g, revoked, wrong, -1),
                    Err(Denial::InvalidBinding)
                );
            }
            for wrong in [
                Binding {
                    tenant_id: 8,
                    ..CLIENT
                },
                Binding {
                    generation: Generation(0),
                    ..CLIENT
                },
                Binding {
                    generation: Generation(4),
                    ..CLIENT
                },
                Binding {
                    client_id: "Client-a",
                    ..CLIENT
                },
            ] {
                assert_eq!(
                    g.observe(wrong, State::Revoked),
                    Err(Denial::InvalidBinding)
                );
            }
            let result = if latched {
                Err(Denial::Compromised)
            } else {
                Ok(())
            };
            assert_eq!(g.observe(CLIENT, State::Active), result);
        }
    }

    #[test]
    fn quarantine_and_ineligible_users_do_not_spend_or_poison_time() {
        let mut g = guard(1);
        let c = code("first");
        let paused = LiveClient {
            state: State::Quarantined,
            ..LIVE
        };
        assert_eq!(
            g.observe(CLIENT, State::Quarantined),
            Err(Denial::Ineligible)
        );
        assert_eq!(bind(&mut g, paused, c, 10), Err(Denial::Ineligible));
        bind(&mut g, LIVE, c, 1).unwrap();
        assert_eq!(
            g.redeem(&USER, &paused, &c, Some(VERIFIER), 2),
            Err(Denial::Ineligible)
        );
        for user in [
            INDIRECT,
            (None, 1, USER.2, true),
            (Some(8), 1, USER.2, true),
            (Some(7), 2, USER.2, true),
            (Some(7), 1, CLIENT.generation, true),
        ] {
            assert_eq!(
                g.redeem(&user, &LIVE, &c, Some(VERIFIER), 2),
                Err(Denial::Ineligible)
            );
        }
        assert_eq!(g.redeem(&USER, &LIVE, &c, Some(VERIFIER), 1), Ok(()));
    }

    #[test]
    fn clockless_consumption_checks_code_owner_and_user_generation_first() {
        let mut g = guard(1);
        let c = code("first");
        bind(&mut g, LIVE, c, 5).unwrap();
        for spent in [false, true] {
            for wrong in [
                code("First"),
                CodeBinding {
                    client_id: OTHER.client_id,
                    ..c
                },
                CodeBinding { tenant_id: 8, ..c },
                CodeBinding {
                    owner: ActorId::new(2).unwrap(),
                    ..c
                },
                CodeBinding {
                    generation: Generation(0),
                    ..c
                },
                CodeBinding {
                    generation: Generation(10),
                    ..c
                },
            ] {
                assert_eq!(g.observe_spent(CLIENT, &wrong), Err(Denial::InvalidBinding));
            }
            assert_eq!(g.clients[0].grants[0].pending_challenge.is_none(), spent);
            assert_eq!(g.observe_spent(CLIENT, &c), Err(Denial::Replay));
            assert_eq!(g.redeem(&USER, &LIVE, &c, None, -1), Err(Denial::Replay));
        }
        assert_eq!(bind(&mut g, LIVE, code("second"), 65), Ok(()));
    }

    #[test]
    fn invalid_policy_and_clock_cannot_displace_evidence_or_advance_time() {
        let mut g = guard(1);
        let c = code("first");
        bind(&mut g, LIVE, c, 10).unwrap();
        for ttl_seconds in [-1, 0, MAX_TTL_SECS + 1, i64::MAX] {
            let invalid = LiveClient {
                policy: Policy { ttl_seconds },
                ..LIVE
            };
            assert_eq!(
                bind(&mut g, invalid, code("next"), 100),
                Err(Denial::InvalidPolicy)
            );
            assert_eq!(
                g.redeem(&USER, &invalid, &c, Some(VERIFIER), 100),
                Err(Denial::InvalidPolicy)
            );
        }
        for now in [-1, 9, i64::MAX] {
            assert_eq!(
                bind(&mut g, LIVE, code("next"), now),
                Err(Denial::InvalidTime)
            );
            assert_eq!(
                g.redeem(&USER, &LIVE, &c, Some(VERIFIER), now),
                Err(Denial::InvalidTime)
            );
        }
        assert_eq!(
            bind(&mut g, LIVE, code("next"), MAX_UNIX_SECONDS),
            Err(Denial::InvalidTime)
        );
        assert_eq!(g.clients[0].last_now, 10);
        assert_eq!(g.clients[0].sealed_until, Some(70));
        assert_eq!(g.redeem(&USER, &LIVE, &c, Some(VERIFIER), 10), Ok(()));
    }

    #[test]
    fn exclusive_expiry_cannot_be_reversed_by_policy_or_time_rollback() {
        for ttl_seconds in [1, MAX_TTL_SECS] {
            let mut g = guard(1);
            let c = code("first");
            let changed = LiveClient {
                policy: Policy { ttl_seconds },
                ..LIVE
            };
            let end = 10 + ttl_seconds.min(LIVE.policy.ttl_seconds);
            bind(&mut g, LIVE, c, 10).unwrap();
            assert_eq!(
                g.redeem(&USER, &changed, &c, Some(VERIFIER), end),
                Err(Denial::Expired)
            );
            assert_eq!(
                g.redeem(&USER, &LIVE, &c, Some(VERIFIER), 10),
                Err(Denial::InvalidTime)
            );
            assert_eq!(
                g.redeem(&USER, &LIVE, &c, Some(VERIFIER), end),
                Err(Denial::InvalidBinding)
            );
            bind(&mut g, LIVE, code("next"), end).unwrap();
        }
    }

    #[test]
    fn quotas_reopen_at_earliest_expiry_and_preserve_other_spent_codes() {
        let mut g = guard(2);
        let other = LiveClient {
            binding: OTHER,
            ..LIVE
        };
        let foreign = CodeBinding {
            client_id: OTHER.client_id,
            ..code("foreign")
        };
        let short = LiveClient {
            policy: Policy { ttl_seconds: 5 },
            ..LIVE
        };
        let first = code("first");
        let second = code("second");
        bind(&mut g, LIVE, first, 10).unwrap();
        bind(&mut g, short, second, 11).unwrap();
        g.redeem(&USER, &LIVE, &first, Some(VERIFIER), 11).unwrap();
        g.redeem(&USER, &short, &second, Some(VERIFIER), 11)
            .unwrap();
        assert_eq!(
            bind(&mut g, LIVE, code("third"), 15),
            Err(Denial::AtCapacity)
        );
        assert_eq!(g.clients[0].sealed_until, Some(16));
        bind(&mut g, other, foreign, 0).unwrap();
        assert_eq!(g.redeem(&USER, &other, &foreign, Some(VERIFIER), 0), Ok(()));
        bind(&mut g, LIVE, code("third"), 16).unwrap();
        assert_eq!(g.clients[0].sealed_until, Some(70));
        assert_eq!(
            g.redeem(&USER, &LIVE, &first, Some(VERIFIER), 16),
            Err(Denial::Replay)
        );
        assert_eq!(bind(&mut g, LIVE, second, 15), Err(Denial::InvalidTime));
        bind(&mut g, LIVE, code("fourth"), 76).unwrap();
        assert_eq!(g.clients[0].grants.len(), 1);
        assert_eq!(g.clients[0].sealed_until, None);
    }
}
