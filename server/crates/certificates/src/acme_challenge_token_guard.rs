//! Process-local RFC 8555 §§8.1, 8.3 and 8.4 challenge verification.
//! Share one guard across handlers. Supply the authenticated tenant, authorized
//! identifier and trusted Unix seconds independently of the observed proof.
//! Registration trusts the issuer to generate fresh tokens with at least 128
//! bits of entropy. Syntax alone cannot establish randomness or uniqueness.
//!
//! No network access. Host validation cannot prevent DNS rebinding. An HTTP
//! verifier must also restrict resolved addresses at connect time and disable
//! redirects and proxies. A restart loses all pending and spent records.
#![forbid(unsafe_code)]

use base64::{engine::general_purpose::URL_SAFE_NO_PAD, Engine as _};
use sha2::{digest::CtOutput, Digest, Sha256};
use std::fmt;

pub const MAX_TOKEN_BYTES: usize = 256;
pub const MAX_TTL_SECONDS: i64 = 3600;
pub const MAX_PENDING_PER_TENANT: usize = 128;
// Count spent records separately from the pending limit. Never evict a live
// replay record to make room for another registration.
const MAX_RECORDS_PER_TENANT: usize = 2 * MAX_PENDING_PER_TENANT;
const MAX_RECORDS: usize = 4096;
const DIGEST_CHARS: usize = 43;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum ChallengeKind {
    Http01,
    Dns01,
}

#[derive(Clone, Copy)]
pub struct Challenge<'a> {
    pub tenant_id: i64,
    pub kind: ChallengeKind,
    /// Original DNS identifier, including any DNS-01 wildcard.
    pub domain: &'a str,
    pub token: &'a str,
}

impl fmt::Debug for Challenge<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("Challenge([redacted])")
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Denial {
    InvalidTime,
    InvalidPolicy,
    InvalidChallenge,
    AtCapacity,
}

impl fmt::Display for Denial {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("ACME challenge denied")
    }
}

impl std::error::Error for Denial {}

/// RFC 8555 tokens are opaque alphabet strings. At least 22 symbols are
/// necessary to carry 128 bits. Never trim, URL-decode or case-fold them.
pub fn valid_token(token: &str) -> bool {
    (22..=MAX_TOKEN_BYTES).contains(&token.len())
        && token
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_'))
}

/// Require ASCII DNS labels (including validated A-labels). Preserve the
/// wildcard in the binding even though DNS-01 queries its base domain.
pub fn canonical_domain(kind: ChallengeKind, domain: &str) -> Result<String, Denial> {
    if domain.len() > 253 || !domain.is_ascii() {
        return Err(Denial::InvalidChallenge);
    }
    let canonical = domain.to_ascii_lowercase();
    let host = match canonical.strip_prefix("*.") {
        Some(base) if kind == ChallengeKind::Dns01 => base,
        Some(_) => return Err(Denial::InvalidChallenge),
        None => &canonical,
    };
    let Some((_, last)) = host.rsplit_once('.') else {
        return Err(Denial::InvalidChallenge);
    };
    if !host.split('.').all(|label| {
        (1..=63).contains(&label.len())
            && !label.starts_with('-')
            && !label.ends_with('-')
            && label
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b == b'-')
    }) || matches!(last, "localhost" | "local" | "localdomain" | "internal")
        || host == "home.arpa"
        || host.ends_with(".home.arpa")
        || (kind == ChallengeKind::Dns01 && host.len() > 253 - "_acme-challenge.".len())
    {
        return Err(Denial::InvalidChallenge);
    }

    // authz parses HTTPS authorities through the same IDNA/host parser as
    // url::Host::parse. It also accepts public IPs, so exclude every numeric
    // ending (including octal, shortened and hexadecimal IPv4) first.
    if last.bytes().all(|b| b.is_ascii_digit())
        || last
            .strip_prefix("0x")
            .is_some_and(|hex| hex.bytes().all(|b| b.is_ascii_hexdigit()))
        || !setjoin_authz::ssrf::valid_url(&format!("https://{host}"))
    {
        return Err(Denial::InvalidChallenge);
    }
    Ok(canonical)
}

type Fingerprint = CtOutput<Sha256>;

fn encoded_digest(bytes: &[u8; 32]) -> Result<[u8; DIGEST_CHARS], Denial> {
    let mut encoded = [0; DIGEST_CHARS];
    match URL_SAFE_NO_PAD.encode_slice(bytes, &mut encoded) {
        Ok(DIGEST_CHARS) => Ok(encoded),
        _ => Err(Denial::InvalidChallenge),
    }
}

impl Challenge<'_> {
    fn validate(&self) -> Result<String, Denial> {
        if self.tenant_id <= 0 || !valid_token(self.token) {
            return Err(Denial::InvalidChallenge);
        }
        canonical_domain(self.kind, self.domain)
    }

    fn expected(&self, thumbprint: &[u8; 32]) -> Result<Fingerprint, Denial> {
        if Fingerprint::new((*thumbprint).into()) == Fingerprint::new([0; 32].into()) {
            return Err(Denial::InvalidChallenge);
        }
        let key_auth_hash = Sha256::new()
            .chain_update(self.token.as_bytes())
            .chain_update(b".")
            .chain_update(encoded_digest(thumbprint)?)
            .finalize();
        Ok(match self.kind {
            ChallengeKind::Http01 => Fingerprint::new(key_auth_hash),
            ChallengeKind::Dns01 => {
                let txt = encoded_digest(&key_auth_hash.into())?;
                Fingerprint::new(Sha256::digest(txt))
            }
        })
    }
}

struct Record {
    tenant_id: i64,
    kind: ChallengeKind,
    domain: String,
    token: Fingerprint,
    expected: Option<Fingerprint>,
    expires_at: i64,
}

#[derive(Default)]
pub struct ChallengeGuard {
    records: Vec<Record>,
    last_seen: i64,
}

impl fmt::Debug for ChallengeGuard {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("ChallengeGuard([redacted])")
    }
}

impl ChallengeGuard {
    fn check_time(&self, now: i64) -> Result<(), Denial> {
        if now < 0 || now < self.last_seen {
            return Err(Denial::InvalidTime);
        }
        Ok(())
    }

    fn expire(&mut self, now: i64) {
        self.last_seen = now;
        self.records.retain(|record| now < record.expires_at);
    }

    /// Register once using the raw RFC 7638 SHA-256 account JWK thumbprint.
    /// Returns the exclusive deadline. Until then the token cannot be rebound
    /// or renewed, even after completion. Never reissue an expired token.
    pub fn register(
        &mut self,
        challenge: Challenge<'_>,
        thumbprint: &[u8; 32],
        ttl_seconds: i64,
        now: i64,
    ) -> Result<i64, Denial> {
        self.check_time(now)?;
        if !(1..=MAX_TTL_SECONDS).contains(&ttl_seconds) {
            return Err(Denial::InvalidPolicy);
        }
        let expires_at = now.checked_add(ttl_seconds).ok_or(Denial::InvalidTime)?;
        let domain = challenge.validate()?;
        let expected = challenge.expected(thumbprint)?;
        let token = Fingerprint::new(Sha256::digest(challenge.token));

        self.expire(now);
        let mut duplicate = false;
        let mut tracked = 0usize;
        let mut pending = 0usize;
        for record in &self.records {
            if record.tenant_id == challenge.tenant_id {
                duplicate |= record.token == token;
                tracked = tracked.checked_add(1).ok_or(Denial::AtCapacity)?;
                if record.expected.is_some() {
                    pending = pending.checked_add(1).ok_or(Denial::AtCapacity)?;
                }
            }
        }
        if duplicate {
            return Err(Denial::InvalidChallenge);
        }
        if pending >= MAX_PENDING_PER_TENANT
            || tracked >= MAX_RECORDS_PER_TENANT
            || self.records.len() >= MAX_RECORDS
        {
            return Err(Denial::AtCapacity);
        }
        self.records
            .try_reserve(1)
            .map_err(|_| Denial::AtCapacity)?;
        self.records.push(Record {
            tenant_id: challenge.tenant_id,
            kind: challenge.kind,
            domain,
            token,
            expected: Some(expected),
            expires_at,
        });
        Ok(expires_at)
    }

    /// Consume the exact HTTP-01 key authorization or unquoted DNS-01 TXT
    /// value. Unknown, foreign, expired, spent and incorrect proofs all fail
    /// alike. Only a successful match consumes a live challenge.
    pub fn complete(
        &mut self,
        challenge: Challenge<'_>,
        proof: &str,
        now: i64,
    ) -> Result<(), Denial> {
        self.check_time(now)?;
        let domain = challenge.validate()?;
        if proof.len() > MAX_TOKEN_BYTES + 1 + DIGEST_CHARS {
            return Err(Denial::InvalidChallenge);
        }
        let token = Fingerprint::new(Sha256::digest(challenge.token));
        let supplied = Fingerprint::new(Sha256::digest(proof));
        self.expire(now);
        let mut consumed = false;
        for record in &mut self.records {
            if record.tenant_id != challenge.tenant_id
                || record.kind != challenge.kind
                || record.domain != domain
            {
                continue;
            }
            if let Some(expected) = &record.expected {
                // Compare both fixed-size digests for every pending record
                // in this scope, including after a successful match.
                if (record.token == token) & (*expected == supplied) {
                    record.expected = None;
                    consumed = true;
                }
            }
        }
        consumed.then_some(()).ok_or(Denial::InvalidChallenge)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use ChallengeKind::{Dns01, Http01};

    const HTTP: Challenge<'static> = Challenge {
        tenant_id: 7,
        kind: Http01,
        domain: "mail.example.org",
        token: "AAECAwQFBgcICQoLDA0ODw",
    };
    const DNS: Challenge<'static> = Challenge {
        kind: Dns01,
        domain: "*.example.org",
        ..HTTP
    };
    // Independent wire values for a synthetic thumbprint of bytes 0..=31.
    const KEY_AUTH: &str = "AAECAwQFBgcICQoLDA0ODw.AAECAwQFBgcICQoLDA0ODxAREhMUFRYXGBkaGxwdHh8";
    const TXT: &str = "7DTMFrWCMLVsdNeQdiqAWoklPnqYmHdbnZr34VUjUws";
    const REJECTED: Result<(), Denial> = Err(Denial::InvalidChallenge);

    fn thumbprint() -> [u8; 32] {
        std::array::from_fn(|i| i as u8)
    }

    #[test]
    fn only_bounded_base64url_alphabet_is_admitted() {
        assert!(!valid_token(""));
        assert!(!valid_token(&"a".repeat(21)));
        assert!(valid_token(HTTP.token));
        assert!(valid_token(&"_".repeat(MAX_TOKEN_BYTES)));
        assert!(!valid_token(&"a".repeat(MAX_TOKEN_BYTES + 1)));
        let alphabet = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";
        for byte in 0..=127u8 {
            let c = char::from(byte);
            assert_eq!(
                valid_token(&format!("{}{c}", HTTP.token)),
                alphabet.contains(c)
            );
        }
        assert!(!valid_token(&format!("{}\u{200b}", HTTP.token)));
    }

    #[test]
    fn dns_names_are_canonical_and_cannot_supply_an_authority_or_ip() {
        assert_eq!(
            canonical_domain(Http01, "XN--BCHER-KVA.Example").unwrap(),
            "xn--bcher-kva.example"
        );
        assert_eq!(
            canonical_domain(Dns01, "*.Example.ORG").unwrap(),
            DNS.domain
        );
        assert!(canonical_domain(Http01, DNS.domain).is_err());
        for host in [
            "",
            ".",
            "com",
            "*.com",
            "*.*.example.org",
            "a.*.example.org",
            "localhost",
            "a.LOCALHOST",
            "localhost.localdomain",
            "host.local",
            "svc.internal",
            "foo.home.arpa",
            "127.1",
            "127.0.0.1",
            "2130706433",
            "0177.0.0.1",
            "0x7f000001",
            "0X08.0x08.0x08.0x08",
            "010.010.010.010",
            "8.8.8.8",
            "[::1]",
            "::1",
            "xn--a.example",
            "xn--.example",
            "x..org",
            "-x.org",
            "x-.org",
            "x.org.",
            "https://x.org",
            "user@x.org",
            "x.org:80",
            "x.org/path",
            "x.org?query",
            "x.org#frag",
            "x%2eorg",
            "x_org.example",
            "x.org\n",
            "x.org\0",
            "x\u{ad}.org",
            "x\u{202e}.org",
            "x\u{e0001}.org",
            "x\u{feff}.org",
        ] {
            for kind in [Http01, Dns01] {
                assert!(canonical_domain(kind, host).is_err(), "{host:?}");
            }
            assert!(canonical_domain(Dns01, &format!("*.{host}")).is_err());
        }
        let label = "a".repeat(63);
        let name = format!("{label}.{label}.{label}.{}", "b".repeat(61));
        assert!(canonical_domain(Http01, &name).is_ok());
        assert!(canonical_domain(Http01, &format!("{name}x")).is_err());
        assert!(canonical_domain(Http01, &format!("a{label}.org")).is_err());
        assert!(canonical_domain(Dns01, &name).is_err());
    }

    #[test]
    fn http_proof_is_exact_scoped_and_single_use() {
        let mut guard = ChallengeGuard::default();
        assert_eq!(guard.register(HTTP, &thumbprint(), 60, 0), Ok(60));
        for foreign in [
            Challenge {
                tenant_id: 8,
                ..HTTP
            },
            Challenge {
                domain: "other.example.org",
                ..HTTP
            },
            Challenge {
                kind: Dns01,
                ..HTTP
            },
            Challenge {
                token: "aAECAwQFBgcICQoLDA0ODw",
                ..HTTP
            },
        ] {
            assert_eq!(guard.complete(foreign, KEY_AUTH, 1), REJECTED);
        }
        for wrong in [
            TXT.to_owned(),
            KEY_AUTH.replacen('A', "B", 1),
            KEY_AUTH.replace("Hh8", "Hh4"),
            format!("{KEY_AUTH}\n"),
            format!("{KEY_AUTH}="),
            "x".repeat(301),
        ] {
            assert_eq!(guard.complete(HTTP, &wrong, 1), REJECTED);
        }
        let upper = Challenge {
            domain: "MAIL.Example.org",
            ..HTTP
        };
        assert_eq!(guard.complete(upper, KEY_AUTH, 1), Ok(()));
        assert_eq!(guard.complete(HTTP, KEY_AUTH, 1), REJECTED);
        assert_eq!(
            guard.register(HTTP, &thumbprint(), 60, 2),
            Err(Denial::InvalidChallenge)
        );
    }

    #[test]
    fn dns_proof_requires_txt_digest_and_original_wildcard_scope() {
        let mut guard = ChallengeGuard::default();
        assert_eq!(guard.register(DNS, &thumbprint(), 10, 10), Ok(20));
        let apex = Challenge {
            domain: "example.org",
            ..DNS
        };
        assert_eq!(guard.complete(apex, TXT, 10), REJECTED);
        assert_eq!(guard.complete(DNS, KEY_AUTH, 10), REJECTED);
        assert_eq!(guard.complete(DNS, &format!("{TXT}="), 10), REJECTED);
        assert_eq!(guard.complete(DNS, TXT, 19), Ok(()));
        assert_eq!(guard.complete(DNS, TXT, 19), REJECTED);
    }

    #[test]
    fn invalid_inputs_neither_advance_time_nor_prune_records() {
        let mut guard = ChallengeGuard::default();
        assert_eq!(guard.register(HTTP, &thumbprint(), 1, 0), Ok(1));
        for ttl in [-1, 0, MAX_TTL_SECONDS + 1, i64::MAX] {
            assert_eq!(
                guard.register(HTTP, &thumbprint(), ttl, 1),
                Err(Denial::InvalidPolicy)
            );
        }
        for now in [-1, i64::MAX] {
            assert_eq!(
                guard.register(HTTP, &thumbprint(), 1, now),
                Err(Denial::InvalidTime)
            );
        }
        assert_eq!(guard.complete(HTTP, KEY_AUTH, -1), Err(Denial::InvalidTime));
        assert_eq!(
            guard.register(HTTP, &[0; 32], 1, 1),
            Err(Denial::InvalidChallenge)
        );
        for invalid in [
            Challenge {
                tenant_id: 0,
                ..HTTP
            },
            Challenge {
                tenant_id: -1,
                ..HTTP
            },
            Challenge {
                token: "bad",
                ..HTTP
            },
            Challenge {
                domain: "localhost",
                ..HTTP
            },
        ] {
            assert_eq!(
                guard.register(invalid, &thumbprint(), 1, 1),
                Err(Denial::InvalidChallenge)
            );
            assert_eq!(guard.complete(invalid, KEY_AUTH, 1), REJECTED);
        }
        assert_eq!(guard.complete(HTTP, KEY_AUTH, 0), Ok(()));
    }

    #[test]
    fn no_rebinding_extension_or_rollback_at_exclusive_expiry() {
        let mut guard = ChallengeGuard::default();
        assert_eq!(guard.register(HTTP, &thumbprint(), 10, 0), Ok(10));
        assert_eq!(
            guard.register(DNS, &[2; 32], 60, 9),
            Err(Denial::InvalidChallenge)
        );
        assert_eq!(guard.complete(HTTP, KEY_AUTH, 10), REJECTED);
        assert_eq!(guard.complete(HTTP, KEY_AUTH, 9), Err(Denial::InvalidTime));
        assert!(guard.records.is_empty());
        let start = i64::MAX - MAX_TTL_SECONDS;
        assert_eq!(
            guard.register(DNS, &thumbprint(), MAX_TTL_SECONDS, start),
            Ok(i64::MAX)
        );
        assert_eq!(guard.complete(DNS, TXT, i64::MAX - 1), Ok(()));
    }

    #[test]
    fn full_tenant_cannot_starve_another_or_evict_a_live_record() {
        let mut guard = ChallengeGuard::default();
        assert_eq!(guard.register(HTTP, &thumbprint(), 10, 0), Ok(10));
        for i in 1..MAX_PENDING_PER_TENANT {
            let token = format!("{}{i}", HTTP.token);
            assert_eq!(
                guard.register(
                    Challenge {
                        token: &token,
                        ..HTTP
                    },
                    &thumbprint(),
                    10,
                    0
                ),
                Ok(10)
            );
        }
        let extra = Challenge {
            token: "bAECAwQFBgcICQoLDA0ODw",
            ..HTTP
        };
        assert_eq!(
            guard.register(extra, &thumbprint(), 1, 0),
            Err(Denial::AtCapacity)
        );
        let other = Challenge {
            tenant_id: 8,
            ..HTTP
        };
        assert_eq!(guard.register(other, &thumbprint(), 1, 0), Ok(1));
        assert_eq!(guard.complete(other, KEY_AUTH, 0), Ok(()));
        assert_eq!(guard.complete(HTTP, KEY_AUTH, 0), Ok(()));
        assert_eq!(guard.register(extra, &thumbprint(), 10, 0), Ok(10));
        assert_eq!(guard.register(DNS, &thumbprint(), 1, 10), Ok(11));
        assert_eq!(guard.records.len(), 1);
    }

    #[test]
    fn spent_records_cannot_exhaust_another_tenants_quota() {
        let mut guard = ChallengeGuard::default();
        let key = thumbprint();
        let encoded = URL_SAFE_NO_PAD.encode(key);
        for i in 0..MAX_RECORDS_PER_TENANT {
            let token = format!("{}{i}", HTTP.token);
            let challenge = Challenge {
                token: &token,
                ..HTTP
            };
            guard.register(challenge, &key, 10, 0).unwrap();
            guard
                .complete(challenge, &format!("{token}.{encoded}"), 0)
                .unwrap();
        }
        assert_eq!(guard.register(HTTP, &key, 10, 0), Err(Denial::AtCapacity));
        let other = Challenge {
            tenant_id: 9,
            ..HTTP
        };
        assert_eq!(guard.register(other, &key, 10, 0), Ok(10));
        assert_eq!(guard.register(HTTP, &key, 10, 10), Ok(20));
    }

    #[test]
    fn global_limit_rejects_without_displacing_live_challenges() {
        let mut guard = ChallengeGuard::default();
        let key = thumbprint();
        for tenant_id in 1..=MAX_RECORDS as i64 {
            let challenge = Challenge { tenant_id, ..HTTP };
            guard.register(challenge, &key, 1, 0).unwrap();
        }
        let next = Challenge {
            tenant_id: i64::MAX,
            ..HTTP
        };
        assert_eq!(guard.register(next, &key, 1, 0), Err(Denial::AtCapacity));
        assert_eq!(guard.complete(HTTP, KEY_AUTH, 0), Ok(()));
        assert_eq!(guard.register(next, &key, 1, 0), Err(Denial::AtCapacity));
        assert_eq!(guard.register(next, &key, 1, 1), Ok(2));
    }

    #[test]
    fn diagnostics_omit_identifiers_tokens_and_proofs() {
        let mut guard = ChallengeGuard::default();
        guard.register(HTTP, &thumbprint(), 10, 0).unwrap();
        let error = guard.complete(HTTP, TXT, 0).unwrap_err();
        let diagnostics = format!("{HTTP:?} {guard:#?} {error} {error:?}");
        for secret in [
            HTTP.token,
            HTTP.domain,
            KEY_AUTH,
            TXT,
            &URL_SAFE_NO_PAD.encode(thumbprint()),
        ] {
            assert!(!diagnostics.contains(secret));
        }
    }
}
