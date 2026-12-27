//! Process-local OAuth authorization codes for one tenant. Bind only fresh,
//! unpredictable server codes after checking the registered redirect, client
//! and approved scope. Supply trusted tenant and Unix seconds on both calls.
//! State comes from the initiating session and its callback, respectively.
//!
//! Keep one owner for the lifetime of the grants. Spent codes count against
//! capacity so a full guard cannot evict replay evidence. Multiple processes
//! or restarts require shared atomic storage and durable token revocation.
#![forbid(unsafe_code)]

use base64::{engine::general_purpose::URL_SAFE_NO_PAD, Engine};
use sha2::{digest::CtOutput, Digest, Sha256};
use url::Host;

pub const MAX_TTL_SECS: i64 = 600;
pub const MAX_TENANT_CODES: usize = 1_024;
pub const MAX_CODE_BYTES: usize = 2_048;
pub const MAX_REDIRECT_BYTES: usize = 2_048;
pub const MAX_CLIENT_BYTES: usize = 256;
pub const MAX_SCOPE_BYTES: usize = 1_024;
pub const MAX_STATE_BYTES: usize = 512;

/// Exact parameter values after transport decoding. Never log these fields.
pub struct Binding<'a> {
    pub tenant_id: i64,
    pub client_id: &'a str,
    pub scope: &'a str,
    pub redirect_uri: &'a str,
    pub state: &'a str,
    pub code: &'a str,
}

impl Binding<'_> {
    fn valid_fields(&self) -> bool {
        visible(self.client_id, MAX_CLIENT_BYTES)
            && valid_scope(self.scope)
            && visible(self.state, MAX_STATE_BYTES)
            && visible(self.redirect_uri, MAX_REDIRECT_BYTES)
    }
}

/// Internal outcomes. Return a uniform invalid grant to the peer.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Denial {
    InvalidPolicy,
    InvalidTime,
    InvalidGrant,
    AtCapacity,
    Unavailable,
    /// Revoke any tokens derived from this code, even if the clock is invalid.
    Revoked,
}

type Hash = CtOutput<Sha256>;

fn digest(raw: &str) -> Hash {
    Hash::new(Sha256::digest(raw.as_bytes()))
}

fn visible(raw: &str, limit: usize) -> bool {
    (1..=limit).contains(&raw.len()) && raw.bytes().all(|b| b.is_ascii_graphic())
}

fn valid_scope(scope: &str) -> bool {
    // RFC 6749 section 3.3. No trimming, splitting on arbitrary whitespace
    // or sorting tokens before binding.
    scope.len() <= MAX_SCOPE_BYTES
        && scope.split(' ').all(|token| {
            !token.is_empty()
                && token
                    .bytes()
                    .all(|b| matches!(b, 0x21 | 0x23..=0x5b | 0x5d..=0x7e))
        })
}

fn valid_redirect(raw: &str) -> bool {
    if raw.contains(['#', '\\'])
        || raw.split('%').skip(1).any(|tail| {
            !tail
                .as_bytes()
                .first_chunk::<2>()
                .is_some_and(|hex| hex.iter().all(u8::is_ascii_hexdigit))
        })
    {
        return false;
    }
    let Ok(uri) = raw.parse::<http::Uri>() else {
        return false;
    };
    let Some(authority) = uri.authority() else {
        return false;
    };
    let host = authority.host();
    if authority.as_str().contains(['@', '%', '*'])
        || (authority.as_str() != host && !matches!(authority.port_u16(), Some(1..)))
    {
        return false;
    }
    let loopback = match Host::parse(host) {
        Ok(Host::Domain(name)) => name == "localhost",
        Ok(Host::Ipv4(ip)) => ip.is_loopback() && host.parse() == Ok(ip),
        Ok(Host::Ipv6(ip)) => ip.is_loopback(),
        Err(_) => return false,
    };
    matches!(uri.scheme_str(), Some("https")) || (uri.scheme_str() == Some("http") && loopback)
}

fn challenge(method: &str, encoded: &str) -> Result<Hash, Denial> {
    if method != "S256" || encoded.len() != 43 {
        return Err(Denial::InvalidGrant);
    }
    // The strict engine rejects padding, standard base64 and nonzero tail bits.
    let mut bytes = [0; 32];
    if URL_SAFE_NO_PAD.decode_slice(encoded, &mut bytes) != Ok(bytes.len()) {
        return Err(Denial::InvalidGrant);
    }
    Ok(Hash::new(bytes.into()))
}

fn valid_verifier(raw: &str) -> bool {
    (43..=128).contains(&raw.len())
        && raw
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'.' | b'_' | b'~'))
}

enum Status {
    Pending,
    Expired,
    Used,
    Revoked,
}

struct Grant {
    code: Hash,
    client: Hash,
    scope: Hash,
    redirect: Hash,
    state: Hash,
    challenge: Hash,
    issued_at: i64,
    expires_at: i64,
    status: Status,
}

pub struct OAuthPkceBindingGuard {
    tenant_id: i64,
    capacity: usize,
    grants: Vec<Grant>,
}

impl OAuthPkceBindingGuard {
    pub fn new(tenant_id: i64, capacity: usize) -> Result<Self, Denial> {
        if tenant_id <= 0 || !(1..=MAX_TENANT_CODES).contains(&capacity) {
            return Err(Denial::InvalidPolicy);
        }
        let mut grants = Vec::new();
        grants
            .try_reserve_exact(capacity)
            .map_err(|_| Denial::Unavailable)?;
        Ok(Self {
            tenant_id,
            capacity,
            grants,
        })
    }

    // A spent code in its owning tenant is sufficient replay evidence, even
    // on attempted reissuance. Only terminal records precede normal checks.
    fn check_replay(&mut self, binding: &Binding<'_>) -> Result<Hash, Denial> {
        if binding.tenant_id != self.tenant_id || !visible(binding.code, MAX_CODE_BYTES) {
            return Err(Denial::InvalidGrant);
        }
        let code = digest(binding.code);
        for grant in &mut self.grants {
            match grant.status {
                Status::Used | Status::Revoked if grant.code == code => {
                    grant.status = Status::Revoked;
                    return Err(Denial::Revoked);
                }
                Status::Expired if grant.code == code => return Err(Denial::InvalidGrant),
                _ => {}
            }
        }
        Ok(code)
    }

    pub fn bind(
        &mut self,
        binding: &Binding<'_>,
        code_challenge_method: &str,
        code_challenge: &str,
        now: i64,
        ttl_secs: i64,
    ) -> Result<(), Denial> {
        let code = self.check_replay(binding)?;
        if !(1..=MAX_TTL_SECS).contains(&ttl_secs) {
            return Err(Denial::InvalidPolicy);
        }
        if now < 0 {
            return Err(Denial::InvalidTime);
        }
        let expires_at = now.checked_add(ttl_secs).ok_or(Denial::InvalidTime)?;
        if !binding.valid_fields() || !valid_redirect(binding.redirect_uri) {
            return Err(Denial::InvalidGrant);
        }
        let challenge = challenge(code_challenge_method, code_challenge)?;
        if self.grants.iter().any(|grant| grant.code == code) {
            return Err(Denial::InvalidGrant);
        }
        if self.grants.len() >= self.capacity {
            return Err(Denial::AtCapacity);
        }
        // Hash each original field separately. Parsed URI components never
        // participate in equality, even for default ports or escape spelling.
        self.grants.push(Grant {
            code,
            client: digest(binding.client_id),
            scope: digest(binding.scope),
            redirect: digest(binding.redirect_uri),
            state: digest(binding.state),
            challenge,
            issued_at: now,
            expires_at,
            status: Status::Pending,
        });
        Ok(())
    }

    /// Consume before issuing tokens. Never retry a successful redemption.
    pub fn redeem(
        &mut self,
        binding: &Binding<'_>,
        code_verifier: &str,
        now: i64,
    ) -> Result<(), Denial> {
        let code = self.check_replay(binding)?;
        if now < 0 {
            return Err(Denial::InvalidTime);
        }
        if !binding.valid_fields() || !valid_verifier(code_verifier) {
            return Err(Denial::InvalidGrant);
        }
        let grant = self
            .grants
            .iter_mut()
            .find(|grant| matches!(grant.status, Status::Pending) && grant.code == code)
            .ok_or(Denial::InvalidGrant)?;
        if now < grant.issued_at {
            return Err(Denial::InvalidTime);
        }
        let matches = (grant.client == digest(binding.client_id))
            & (grant.scope == digest(binding.scope))
            & (grant.redirect == digest(binding.redirect_uri))
            & (grant.state == digest(binding.state))
            & (grant.challenge == digest(code_verifier));
        if !matches {
            return Err(Denial::InvalidGrant);
        }
        if now >= grant.expires_at {
            grant.status = Status::Expired;
            return Err(Denial::InvalidGrant);
        }
        grant.status = Status::Used;
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    // RFC 7636 Appendix B.
    const VERIFIER: &str = "dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk";
    const CHALLENGE: &str = "E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM";

    fn request() -> Binding<'static> {
        Binding {
            tenant_id: 7,
            client_id: "example-client",
            scope: "openid profile",
            redirect_uri: "https://client.example/cb?next=%2F",
            state: "callback-state==",
            code: "example-code",
        }
    }

    fn issued() -> OAuthPkceBindingGuard {
        let mut guard = OAuthPkceBindingGuard::new(7, 2).unwrap();
        guard.bind(&request(), "S256", CHALLENGE, 10, 60).unwrap();
        guard
    }

    #[test]
    fn only_canonical_s256_can_be_bound() {
        let mut guard = OAuthPkceBindingGuard::new(7, 1).unwrap();
        for method in ["", "plain", "s256", "S256 ", "S512"] {
            assert_eq!(
                guard.bind(&request(), method, CHALLENGE, 0, 1),
                Err(Denial::InvalidGrant)
            );
        }
        for bad in [
            String::new(),
            "a".repeat(42),
            format!("{CHALLENGE}="),
            CHALLENGE.replace('-', "+"),
            CHALLENGE.replace('-', "/"),
            // Same decoded bytes under a lax decoder.
            CHALLENGE.replace("cM", "cN"),
        ] {
            assert_eq!(
                guard.bind(&request(), "S256", &bad, 0, 1),
                Err(Denial::InvalidGrant)
            );
        }
        guard.bind(&request(), "S256", CHALLENGE, 0, 1).unwrap();
        assert_eq!(guard.redeem(&request(), VERIFIER, 0), Ok(()));
    }

    #[test]
    fn verifier_grammar_applies_even_if_the_digest_matches() {
        for (verifier, accepted) in [
            ("A".repeat(42), false),
            ("-._~".repeat(32), true),
            ("a".repeat(129), false),
            (format!("{}+", "A".repeat(42)), false),
            (format!("{}=", "a".repeat(42)), false),
            (format!("{}é", "A".repeat(41)), false),
            (format!("{}\n", "A".repeat(42)), false),
        ] {
            let mut guard = OAuthPkceBindingGuard::new(7, 1).unwrap();
            let encoded = URL_SAFE_NO_PAD.encode(Sha256::digest(verifier.as_bytes()));
            guard.bind(&request(), "S256", &encoded, 0, 1).unwrap();
            assert_eq!(guard.redeem(&request(), &verifier, 0).is_ok(), accepted);
        }
    }

    #[test]
    fn every_parameter_is_bound_without_normalization() {
        let mut guard = issued();
        for changed in [
            Binding {
                tenant_id: 8,
                ..request()
            },
            Binding {
                client_id: "Example-client",
                ..request()
            },
            Binding {
                scope: "profile openid",
                ..request()
            },
            Binding {
                scope: "openid",
                ..request()
            },
            Binding {
                state: "callback-state",
                ..request()
            },
            Binding {
                state: "",
                ..request()
            },
            Binding {
                code: "another-code",
                ..request()
            },
        ] {
            assert_eq!(
                guard.redeem(&changed, VERIFIER, 10),
                Err(Denial::InvalidGrant)
            );
        }
        for redirect_uri in [
            "https://CLIENT.example/cb?next=%2F",
            "https://client.example:443/cb?next=%2F",
            "https://client.example/cb/?next=%2F",
            "https://client.example/cb?next=%2f",
            "https://client.example/cb?next=/",
            "https://client.example/cb?next=%2F&x=1",
        ] {
            let changed = Binding {
                redirect_uri,
                ..request()
            };
            assert_eq!(
                guard.redeem(&changed, VERIFIER, 10),
                Err(Denial::InvalidGrant)
            );
        }
        assert_eq!(
            guard.redeem(&request(), &"A".repeat(43), 10),
            Err(Denial::InvalidGrant)
        );
        assert_eq!(guard.redeem(&request(), VERIFIER, 10), Ok(()));
    }

    #[test]
    fn replay_is_terminal_even_before_issue_or_after_expiry() {
        for now in [i64::MIN, -1, 0, 9, 10, 70, i64::MAX] {
            let mut guard = issued();
            guard.redeem(&request(), VERIFIER, 69).unwrap();
            assert_eq!(
                guard.redeem(&request(), VERIFIER, now),
                Err(Denial::Revoked)
            );
            assert!(matches!(
                guard.grants.first().unwrap().status,
                Status::Revoked
            ));
            assert_eq!(guard.redeem(&request(), "", -1), Err(Denial::Revoked));
            assert_eq!(guard.redeem(&request(), VERIFIER, 69), Err(Denial::Revoked));
        }
    }

    #[test]
    fn only_a_matching_tenant_and_spent_code_can_trigger_revocation() {
        let mut guard = issued();
        let other = Binding {
            code: "other",
            ..request()
        };
        guard.bind(&other, "S256", CHALLENGE, 10, 60).unwrap();
        guard.redeem(&request(), VERIFIER, 10).unwrap();
        let foreign = Binding {
            tenant_id: 8,
            ..request()
        };
        assert_eq!(
            guard.redeem(&foreign, VERIFIER, -1),
            Err(Denial::InvalidGrant)
        );
        assert!(guard.redeem(&other, "", 10).is_err());
        assert!(matches!(guard.grants.first().unwrap().status, Status::Used));
        let replay = Binding {
            state: "",
            scope: "",
            client_id: "changed",
            redirect_uri: "",
            ..request()
        };
        assert_eq!(guard.redeem(&replay, "", -1), Err(Denial::Revoked));
        assert!(matches!(
            guard.grants.first().unwrap().status,
            Status::Revoked
        ));
        assert_eq!(guard.redeem(&other, VERIFIER, 10), Ok(()));
    }

    #[test]
    fn time_bounds_are_checked_and_expiry_cannot_roll_back() {
        let mut guard = OAuthPkceBindingGuard::new(7, 1).unwrap();
        for ttl in [-1, 0, MAX_TTL_SECS + 1, i64::MAX] {
            assert_eq!(
                guard.bind(&request(), "S256", CHALLENGE, 0, ttl),
                Err(Denial::InvalidPolicy)
            );
        }
        for now in [-1, i64::MAX] {
            assert_eq!(
                guard.bind(&request(), "S256", CHALLENGE, now, 1),
                Err(Denial::InvalidTime)
            );
        }
        guard
            .bind(&request(), "S256", CHALLENGE, 1, MAX_TTL_SECS)
            .unwrap();
        for now in [-1, 0] {
            assert_eq!(
                guard.redeem(&request(), VERIFIER, now),
                Err(Denial::InvalidTime)
            );
        }
        assert_eq!(
            guard.redeem(&request(), VERIFIER, 601),
            Err(Denial::InvalidGrant)
        );
        assert_eq!(
            guard.redeem(&request(), VERIFIER, 600),
            Err(Denial::InvalidGrant)
        );
    }

    #[test]
    fn capacity_and_duplicate_issuance_cannot_reset_spent_codes() {
        for (tenant, capacity) in [(0, 1), (-1, 1), (7, 0), (7, MAX_TENANT_CODES + 1)] {
            assert!(OAuthPkceBindingGuard::new(tenant, capacity).is_err());
        }
        let mut guard = OAuthPkceBindingGuard::new(7, 1).unwrap();
        guard.bind(&request(), "S256", CHALLENGE, 1, 1).unwrap();
        guard.redeem(&request(), VERIFIER, 1).unwrap();
        assert_eq!(
            guard.bind(&request(), "plain", "", -1, 0),
            Err(Denial::Revoked)
        );
        assert_eq!(
            guard.bind(&request(), "S256", CHALLENGE, 3, 1),
            Err(Denial::Revoked)
        );
        let other = Binding {
            code: "other",
            ..request()
        };
        assert_eq!(
            guard.bind(&other, "S256", CHALLENGE, 3, 1),
            Err(Denial::AtCapacity)
        );
        assert_eq!(guard.redeem(&request(), VERIFIER, 3), Err(Denial::Revoked));
    }

    #[test]
    fn reject_malformed_or_oversized_inputs_before_insertion() {
        let mut guard = OAuthPkceBindingGuard::new(7, 1).unwrap();
        let oversized = "x".repeat(2049);
        for bad in [
            Binding {
                tenant_id: 8,
                ..request()
            },
            Binding {
                code: "",
                ..request()
            },
            Binding {
                code: &oversized,
                ..request()
            },
            Binding {
                client_id: &oversized,
                ..request()
            },
            Binding {
                scope: &oversized,
                ..request()
            },
            Binding {
                scope: "openid  profile",
                ..request()
            },
            Binding {
                scope: "openid\tprofile",
                ..request()
            },
            Binding {
                state: "",
                ..request()
            },
            Binding {
                state: &oversized,
                ..request()
            },
            Binding {
                redirect_uri: &oversized,
                ..request()
            },
        ] {
            assert_eq!(
                guard.bind(&bad, "S256", CHALLENGE, 1, 1),
                Err(Denial::InvalidGrant)
            );
        }
        for state in [
            "a\r",
            "a\u{85}",
            "a\u{202e}",
            "a\u{115f}",
            "a\u{1160}",
            "a\u{3164}",
            "a\u{ffa0}",
            "a\u{fe00}",
            "a\u{e0fff}",
        ] {
            let bad = Binding { state, ..request() };
            assert_eq!(
                guard.bind(&bad, "S256", CHALLENGE, 1, 1),
                Err(Denial::InvalidGrant)
            );
        }
        assert!(guard.grants.is_empty());
    }

    #[test]
    fn validate_absolute_redirects_and_pin_loopback_port() {
        let mut guard = OAuthPkceBindingGuard::new(7, 1).unwrap();
        for redirect_uri in [
            "/path",
            "http://client.example/cb",
            "https://client.example/cb#",
            "https://user@client.example/cb",
            "https://client.example:99999/cb",
            "https://client.example/%xx",
            "http://127.1/cb",
        ] {
            let bad = Binding {
                redirect_uri,
                ..request()
            };
            assert_eq!(
                guard.bind(&bad, "S256", CHALLENGE, 1, 1),
                Err(Denial::InvalidGrant)
            );
        }
        let local = Binding {
            redirect_uri: "http://[::1]:8123/cb",
            ..request()
        };
        guard.bind(&local, "S256", CHALLENGE, 1, 1).unwrap();
        let changed = Binding {
            redirect_uri: "http://[::1]:8124/cb",
            ..request()
        };
        assert_eq!(
            guard.redeem(&changed, VERIFIER, 1),
            Err(Denial::InvalidGrant)
        );
        assert_eq!(guard.redeem(&local, VERIFIER, 1), Ok(()));
    }
}
