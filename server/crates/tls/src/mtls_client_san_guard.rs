//! Additional authorization after mTLS verification. The host must verify the
//! chain and proof of possession, resolve the tenant independently of the peer,
//! and supply facts from that verified chain and authoritative revocation data.
//! Never use forwarded headers, the subject CN or an unverified chain element.
//!
//! Serialize all attempts (including resumed sessions) through one guard per
//! tenant. Latches are in memory. Restore revocations from durable authority
//! with [`Guard::revoke`] before admitting traffic after restart or replacement.
//!
//! The policy admits exact multi-label DNS names, simple ASCII mailboxes,
//! and SPIFFE or HTTPS identities with a DNS authority and unescaped path.
//! No wildcard, suffix, path-prefix or cross-type matching.
#![forbid(unsafe_code)]

pub const MAX_ALLOWLIST: usize = 128;
pub const MAX_LEAF_SANS: usize = 32;
pub const MAX_URI_BYTES: usize = 1024;
pub const MAX_REVOKED_PER_TENANT: usize = 1024;

/// Complete typed SAN inventory. Reject unsupported GeneralNames at extraction.
#[derive(Clone, Copy)]
pub enum San<'a> {
    Uri(&'a str),
    Dns(&'a str),
    Rfc822(&'a str),
}

/// Trusted configuration. Both fingerprints here and in peer evidence are
/// SHA-256 over the complete DER SubjectPublicKeyInfo.
pub struct Policy<'a> {
    pub tenant_id: i64,
    pub issuer_spki_sha256: [u8; 32],
    pub allowlist: &'a [San<'a>],
}

#[derive(Clone, Copy, Eq, PartialEq)]
pub enum Revocation {
    Good,
    Unknown,
    Revoked,
    Compromised,
}

/// Independently bind the verified issuing CA to the authenticated tenant.
/// Preserve terminal evidence even if the leaf fails other policy checks.
pub struct VerifiedLeaf<'a> {
    pub tenant_id: i64,
    pub issuer_spki_sha256: [u8; 32],
    pub leaf_spki_sha256: [u8; 32],
    pub revocation: Revocation,
    pub is_ca: bool,
    /// True only for explicit id-kp-clientAuth (1.3.6.1.5.5.7.3.2).
    /// Absent EKU, anyExtendedKeyUsage alone and serverAuth alone are false.
    pub client_auth_eku: bool,
    pub not_before: i64,
    pub not_after: i64,
    pub sans: &'a [San<'a>],
}

/// Fixed internal diagnostics. Return a generic refusal to the peer.
#[derive(Debug, Clone, Copy, Eq, PartialEq)]
pub enum Denial {
    InvalidPolicy,
    Unavailable,
    MissingCertificate,
    BindingMismatch,
    Revoked,
    InvalidClock,
    InvalidLeaf,
    SanDenied,
}

/// Trusted host primitives. Use `setjoin_tls::mtls_client_san_checks!(Checks)`
/// in a host with sha2 and url, then `Guard::new(policy, Checks)`.
pub trait SanChecks {
    /// Compare every byte in constant time.
    fn same_spki(&self, left: &[u8; 32], right: &[u8; 32]) -> bool;
    /// Only a valid domain that round-trips modulo ASCII case.
    fn exact_domain(&self, name: &str) -> bool;
}

/// Resolve RustCrypto and URL parsing in the host, keeping the transport
/// crate independent of the host's dependencies.
#[macro_export]
macro_rules! mtls_client_san_checks {
    ($vis:vis $name:ident) => {
        $vis struct $name;

        impl $crate::mtls_client_san_guard::SanChecks for $name {
            fn same_spki(&self, left: &[u8; 32], right: &[u8; 32]) -> bool {
                use ::sha2::{digest::CtOutput, Sha256};
                CtOutput::<Sha256>::new((*left).into()) == CtOutput::new((*right).into())
            }

            fn exact_domain(&self, name: &str) -> bool {
                matches!(::url::Host::parse(name), Ok(::url::Host::Domain(domain))
                    if domain.eq_ignore_ascii_case(name))
            }
        }
    };
}

fn valid_dns(name: &str, checks: &impl SanChecks) -> bool {
    name.len() <= 253
        && name.contains('.')
        && name.split('.').all(|label| {
            (1..=63).contains(&label.len())
                && !label.starts_with('-')
                && !label.ends_with('-')
                && label
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || b == b'-')
        })
        && checks.exact_domain(name)
}

fn valid_mailbox(address: &str, checks: &impl SanChecks) -> bool {
    let Some((local, domain)) = address.split_once('@') else {
        return false;
    };
    local.len() <= 64
        && local.split('.').all(|atom| {
            !atom.is_empty()
                && atom
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'+' | b'-'))
        })
        && valid_dns(domain, checks)
}

/// Restrict URI identities to SPIFFE and HTTPS with an exact DNS authority
/// and nonempty unescaped path segments. Keep path case significant.
fn uri_parts(uri: &str) -> Option<(&str, &str, &str)> {
    let (scheme, rest) = uri.split_once("://")?;
    let (domain, path) = rest.split_once('/')?;
    Some((scheme, domain, path))
}

impl San<'_> {
    // Each grammar admits only explicit printable ASCII. This excludes C0/C1,
    // bidi, fillers, variation selectors, whitespace and wildcard patterns.
    fn valid(self, checks: &impl SanChecks) -> bool {
        match self {
            Self::Dns(name) => valid_dns(name, checks),
            Self::Rfc822(address) => address.len() <= 254 && valid_mailbox(address, checks),
            Self::Uri(uri) => {
                uri.len() <= MAX_URI_BYTES
                    && uri_parts(uri).is_some_and(|(scheme, domain, path)| {
                        let https = scheme.eq_ignore_ascii_case("https");
                        (https || scheme.eq_ignore_ascii_case("spiffe"))
                            && valid_dns(domain, checks)
                            && path.split('/').all(|part| {
                                !matches!(part, "" | "." | "..")
                                    && part.bytes().all(|b| {
                                        b.is_ascii_alphanumeric()
                                            || matches!(b, b'-' | b'.' | b'_')
                                            || (https && b == b'~')
                                    })
                            })
                    })
            }
        }
    }

    // Equivalent to lowercasing the ASCII scheme, domain and mailbox (including
    // its local part), without allocating or retaining copies of peer names.
    fn matches(self, other: San<'_>) -> bool {
        match (self, other) {
            (Self::Dns(a), San::Dns(b)) | (Self::Rfc822(a), San::Rfc822(b)) => {
                a.eq_ignore_ascii_case(b)
            }
            (Self::Uri(a), San::Uri(b)) => match (uri_parts(a), uri_parts(b)) {
                (Some((sa, da, pa)), Some((sb, db, pb))) => {
                    sa.eq_ignore_ascii_case(sb) && da.eq_ignore_ascii_case(db) && pa == pb
                }
                _ => false,
            },
            _ => false,
        }
    }
}

fn valid_inventory(sans: &[San<'_>], limit: usize, checks: &impl SanChecks) -> bool {
    (1..=limit).contains(&sans.len())
        && sans.iter().enumerate().all(|(i, san)| {
            san.valid(checks) && !sans.iter().take(i).any(|prev| prev.matches(*san))
        })
}

/// One immutable tenant/issuer binding. No expiry or eviction of revoked keys.
pub struct Guard<'a, C> {
    policy: Policy<'a>,
    checks: C,
    revoked: Vec<[u8; 32]>,
    sealed: bool,
    last_now: i64,
}

impl<'a, C: SanChecks> Guard<'a, C> {
    pub fn new(policy: Policy<'a>, checks: C) -> Result<Self, Denial> {
        if policy.tenant_id <= 0
            || checks.same_spki(&policy.issuer_spki_sha256, &[0; 32])
            || !valid_inventory(policy.allowlist, MAX_ALLOWLIST, &checks)
        {
            return Err(Denial::InvalidPolicy);
        }
        // No allocation may fail between observing a revocation and latching it.
        let mut revoked = Vec::new();
        revoked
            .try_reserve_exact(MAX_REVOKED_PER_TENANT)
            .map_err(|_| Denial::Unavailable)?;
        Ok(Self {
            policy,
            checks,
            revoked,
            sealed: false,
            last_now: 0,
        })
    }

    fn check_binding(
        &self,
        tenant_id: i64,
        issuer_spki_sha256: &[u8; 32],
        leaf_spki_sha256: &[u8; 32],
    ) -> Result<(), Denial> {
        if tenant_id != self.policy.tenant_id
            || !self
                .checks
                .same_spki(issuer_spki_sha256, &self.policy.issuer_spki_sha256)
            || self.checks.same_spki(leaf_spki_sha256, &[0; 32])
        {
            return Err(Denial::BindingMismatch);
        }
        Ok(())
    }

    fn is_revoked(&self, key: &[u8; 32]) -> bool {
        let mut denied = self.sealed;
        for stored in &self.revoked {
            denied |= self.checks.same_spki(key, stored);
        }
        denied
    }

    /// Latch a trusted revocation or compromise notice without a handshake
    /// or clock. Repeated notices are idempotent. On overflow the entire
    /// tenant remains denied for the lifetime of this guard.
    pub fn revoke(
        &mut self,
        tenant_id: i64,
        issuer_spki_sha256: [u8; 32],
        leaf_spki_sha256: [u8; 32],
    ) -> Result<(), Denial> {
        self.check_binding(tenant_id, &issuer_spki_sha256, &leaf_spki_sha256)?;
        if self.sealed {
            return Err(Denial::Unavailable);
        }
        if !self.is_revoked(&leaf_spki_sha256) {
            if self.revoked.len() >= MAX_REVOKED_PER_TENANT {
                self.sealed = true;
                return Err(Denial::Unavailable);
            }
            self.revoked.push(leaf_spki_sha256);
        }
        Ok(())
    }

    /// Supply the independently resolved request tenant and UTC Unix seconds.
    /// Every presented SAN must be allowed. Validity is [not_before, not_after).
    pub fn authorize(
        &mut self,
        tenant_id: i64,
        leaf: Option<&VerifiedLeaf<'_>>,
        now: i64,
    ) -> Result<(), Denial> {
        if tenant_id != self.policy.tenant_id {
            return Err(Denial::BindingMismatch);
        }
        let leaf = leaf.ok_or(Denial::MissingCertificate)?;
        if matches!(
            leaf.revocation,
            Revocation::Revoked | Revocation::Compromised
        ) {
            self.revoke(
                leaf.tenant_id,
                leaf.issuer_spki_sha256,
                leaf.leaf_spki_sha256,
            )?;
            return Err(Denial::Revoked);
        }
        self.check_binding(
            leaf.tenant_id,
            &leaf.issuer_spki_sha256,
            &leaf.leaf_spki_sha256,
        )?;
        if self.is_revoked(&leaf.leaf_spki_sha256) {
            return Err(Denial::Revoked);
        }
        // No exclusive expiry can cover the last representable second.
        if now < 0 || now < self.last_now || now == i64::MAX {
            return Err(Denial::InvalidClock);
        }
        self.last_now = now;
        if leaf.revocation != Revocation::Good
            || leaf.is_ca
            || !leaf.client_auth_eku
            || self
                .checks
                .same_spki(&leaf.leaf_spki_sha256, &leaf.issuer_spki_sha256)
            || leaf.not_before < 0
            || leaf.not_before > now
            || leaf.not_after <= now
        {
            return Err(Denial::InvalidLeaf);
        }
        if !valid_inventory(leaf.sans, MAX_LEAF_SANS, &self.checks)
            || !leaf.sans.iter().all(|san| {
                self.policy
                    .allowlist
                    .iter()
                    .any(|allowed| allowed.matches(*san))
            })
        {
            return Err(Denial::SanDenied);
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    // Exercise policy logic without pulling the host's dependencies into TLS.
    struct TestChecks;

    impl SanChecks for TestChecks {
        fn same_spki(&self, left: &[u8; 32], right: &[u8; 32]) -> bool {
            left == right
        }

        fn exact_domain(&self, name: &str) -> bool {
            rustls::pki_types::DnsName::try_from(name).is_ok()
        }
    }

    const ALLOWED: &[San<'static>] = &[
        San::Uri("spiffe://tenant.example/Team/build"),
        San::Uri("https://id.example/client/42"),
        San::Dns("worker.example"),
        San::Rfc822("User.Name+work@example.test"),
    ];

    fn policy<'a>(allowlist: &'a [San<'a>]) -> Policy<'a> {
        Policy {
            tenant_id: 7,
            issuer_spki_sha256: [1; 32],
            allowlist,
        }
    }

    fn guard() -> Guard<'static, TestChecks> {
        Guard::new(policy(ALLOWED), TestChecks).unwrap()
    }

    fn leaf() -> VerifiedLeaf<'static> {
        VerifiedLeaf {
            tenant_id: 7,
            issuer_spki_sha256: [1; 32],
            leaf_spki_sha256: [2; 32],
            revocation: Revocation::Good,
            is_ca: false,
            client_auth_eku: true,
            not_before: 10,
            not_after: 20,
            sans: &[San::Dns("Worker.Example")],
        }
    }

    #[test]
    fn normalized_names_preserve_type_and_uri_path_case() {
        let mut guard = guard();
        let mut cert = leaf();
        cert.sans = &[
            San::Uri("SPIFFE://TENANT.example/Team/build"),
            San::Uri("HTTPS://id.EXAMPLE/client/42"),
            San::Dns("WORKER.EXAMPLE"),
            San::Rfc822("user.name+WORK@EXAMPLE.TEST"),
        ];
        assert_eq!(guard.authorize(7, Some(&cert), 10), Ok(()));
        for sans in [
            &[][..],
            &[San::Uri("spiffe://tenant.example/team/build")],
            &[San::Uri("https://tenant.example/Team/build")],
            &[San::Dns("sub.worker.example")],
            &[San::Rfc822("user.name@example.test")],
            &[San::Rfc822("worker.example")],
            &[San::Dns("worker.example"), San::Dns("bad.example")],
            &[San::Dns("worker.example"), San::Dns("*.example")],
            &[San::Dns("worker.example"), San::Dns("WORKER.example")],
        ] {
            cert.sans = sans;
            assert_eq!(guard.authorize(7, Some(&cert), 10), Err(Denial::SanDenied));
        }
    }

    #[test]
    fn missing_eku_server_auth_only_ca_and_unknown_status_fail_closed() {
        let mut guard = guard();
        assert_eq!(
            guard.authorize(7, None, 10),
            Err(Denial::MissingCertificate)
        );
        for cert in [
            VerifiedLeaf {
                client_auth_eku: false,
                ..leaf()
            },
            VerifiedLeaf {
                is_ca: true,
                ..leaf()
            },
            VerifiedLeaf {
                leaf_spki_sha256: [1; 32],
                ..leaf()
            },
            VerifiedLeaf {
                revocation: Revocation::Unknown,
                ..leaf()
            },
            VerifiedLeaf {
                not_before: -1,
                ..leaf()
            },
            VerifiedLeaf {
                not_after: 10,
                ..leaf()
            },
            VerifiedLeaf {
                not_before: 11,
                ..leaf()
            },
        ] {
            assert_eq!(
                guard.authorize(7, Some(&cert), 10),
                Err(Denial::InvalidLeaf)
            );
        }
        assert_eq!(guard.authorize(7, Some(&leaf()), 10), Ok(()));
    }

    #[test]
    fn certificate_expiry_and_clock_rollback() {
        let mut guard = guard();
        let cert = leaf();
        assert_eq!(
            guard.authorize(7, Some(&cert), -1),
            Err(Denial::InvalidClock)
        );
        assert_eq!(
            guard.authorize(7, Some(&cert), i64::MAX),
            Err(Denial::InvalidClock)
        );
        assert_eq!(guard.authorize(7, Some(&cert), 19), Ok(()));
        assert_eq!(
            guard.authorize(7, Some(&cert), 20),
            Err(Denial::InvalidLeaf)
        );
        assert_eq!(
            guard.authorize(7, Some(&cert), 19),
            Err(Denial::InvalidClock)
        );
    }

    #[test]
    fn wrong_tenant_or_issuer_cannot_authorize_or_poison_state() {
        let mut guard = guard();
        let mut different = [1; 32];
        different[31] ^= 1;
        for (tenant, mut cert) in [
            (8, leaf()),
            (
                7,
                VerifiedLeaf {
                    tenant_id: 8,
                    ..leaf()
                },
            ),
            (
                7,
                VerifiedLeaf {
                    issuer_spki_sha256: different,
                    ..leaf()
                },
            ),
            (
                7,
                VerifiedLeaf {
                    leaf_spki_sha256: [0; 32],
                    ..leaf()
                },
            ),
        ] {
            assert_eq!(
                guard.authorize(tenant, Some(&cert), 11),
                Err(Denial::BindingMismatch)
            );
            cert.revocation = Revocation::Revoked;
            assert_eq!(
                guard.authorize(tenant, Some(&cert), i64::MAX),
                Err(Denial::BindingMismatch)
            );
        }
        assert!(guard.revoked.is_empty());
        assert_eq!(guard.authorize(7, Some(&leaf()), 10), Ok(()));
    }

    #[test]
    fn terminal_evidence_precedes_time_eku_ca_and_names_and_survives_reissue() {
        for status in [Revocation::Revoked, Revocation::Compromised] {
            for now in [-1, 9, i64::MAX] {
                let mut guard = guard();
                assert_eq!(guard.authorize(7, Some(&leaf()), 10), Ok(()));
                let mut cert = VerifiedLeaf {
                    revocation: status,
                    client_auth_eku: false,
                    is_ca: true,
                    sans: &[],
                    ..leaf()
                };
                assert_eq!(guard.authorize(7, Some(&cert), now), Err(Denial::Revoked));
                cert.revocation = Revocation::Unknown;
                assert_eq!(guard.authorize(7, Some(&cert), -1), Err(Denial::Revoked));
                let renewed = VerifiedLeaf {
                    not_after: 100,
                    sans: &[San::Uri("https://id.example/client/42")],
                    ..leaf()
                };
                assert_eq!(guard.authorize(7, Some(&renewed), 11), Err(Denial::Revoked));
                let mut other = leaf();
                other.leaf_spki_sha256[31] ^= 1;
                assert_eq!(guard.authorize(7, Some(&other), 11), Ok(()));
            }
        }
    }

    #[test]
    fn restore_revocations_without_certificate_or_clock() {
        let mut guard = guard();
        assert_eq!(
            guard.revoke(8, [1; 32], [2; 32]),
            Err(Denial::BindingMismatch)
        );
        assert_eq!(
            guard.revoke(7, [3; 32], [2; 32]),
            Err(Denial::BindingMismatch)
        );
        assert!(guard.revoked.is_empty());
        assert_eq!(guard.revoke(7, [1; 32], [2; 32]), Ok(()));
        assert_eq!(guard.revoke(7, [1; 32], [2; 32]), Ok(()));
        assert_eq!(guard.revoked.len(), 1);
        assert_eq!(guard.authorize(7, Some(&leaf()), -1), Err(Denial::Revoked));
        assert_eq!(guard.authorize(7, Some(&leaf()), 10), Err(Denial::Revoked));
    }

    #[test]
    fn full_bucket_retains_keys_and_overflow_seals_only_that_tenant() {
        let mut first = guard();
        let mut cert = VerifiedLeaf {
            revocation: Revocation::Revoked,
            ..leaf()
        };
        for i in 0..MAX_REVOKED_PER_TENANT {
            cert.leaf_spki_sha256[..8].copy_from_slice(&(i as u64).to_be_bytes());
            assert_eq!(first.authorize(7, Some(&cert), -1), Err(Denial::Revoked));
        }
        assert_eq!(first.authorize(7, Some(&cert), -1), Err(Denial::Revoked));
        assert_eq!(first.authorize(7, Some(&leaf()), 10), Ok(()));
        cert.leaf_spki_sha256 = [3; 32];
        assert_eq!(
            first.authorize(7, Some(&cert), -1),
            Err(Denial::Unavailable)
        );
        assert_eq!(first.revoked.len(), MAX_REVOKED_PER_TENANT);
        assert_eq!(first.authorize(7, Some(&leaf()), 10), Err(Denial::Revoked));
        let mut second = Guard::new(
            Policy {
                tenant_id: 8,
                ..policy(ALLOWED)
            },
            TestChecks,
        )
        .unwrap();
        cert.tenant_id = 8;
        cert.revocation = Revocation::Good;
        assert_eq!(second.authorize(8, Some(&cert), 10), Ok(()));
    }

    fn reject_san(san: San<'_>) {
        let list = [san];
        assert!(matches!(
            Guard::new(policy(&list), TestChecks),
            Err(Denial::InvalidPolicy)
        ));
        let cert = VerifiedLeaf {
            sans: &list,
            ..leaf()
        };
        assert_eq!(
            guard().authorize(7, Some(&cert), 10),
            Err(Denial::SanDenied)
        );
    }

    #[test]
    fn tilde_is_valid_in_https_paths_but_not_spiffe_ids() {
        reject_san(San::Uri("spiffe://id.example/team/~worker"));
        reject_san(San::Uri("SPIFFE://id.example/team/~worker"));
        let sans = &[San::Uri("https://id.example/team/~worker")];
        let mut guard = Guard::new(policy(sans), TestChecks).unwrap();
        let cert = VerifiedLeaf { sans, ..leaf() };
        assert_eq!(guard.authorize(7, Some(&cert), 10), Ok(()));
    }

    #[test]
    fn reject_wildcards_ambiguous_authorities_paths_and_mailboxes() {
        for san in [
            San::Dns("*.example"),
            San::Dns("worker.example."),
            San::Dns("-bad.example"),
            San::Dns("bad..example"),
            San::Dns("bad_name.example"),
            San::Dns("192.0.2.1"),
            San::Dns("localhost"),
            San::Uri("spiffe://*.example/build"),
            San::Uri("spiffe://id.example/*"),
            San::Uri("https://user@id.example/a"),
            San::Uri("https://id.example:443/a"),
            San::Uri("https://id.example/a?x"),
            San::Uri("https://id.example/a#x"),
            San::Uri("https://id.example/%2f"),
            San::Uri("https://id.example/a/../b"),
            San::Uri("https://id.example/a//b"),
            San::Uri("https://id.example/a\\b"),
            San::Uri("http://id.example/a"),
            San::Rfc822("*.name@example.test"),
            San::Rfc822(".name@example.test"),
            San::Rfc822("user..name@example.test"),
            San::Rfc822("user@example.test@other.test"),
            San::Rfc822(" user@example.test"),
        ] {
            reject_san(san);
        }
        reject_san(San::Dns(&format!("{}.test", "a".repeat(64))));
        reject_san(San::Rfc822(&format!("{}@example.test", "a".repeat(65))));
        reject_san(San::Uri(&format!(
            "https://id.example/{}",
            "a".repeat(MAX_URI_BYTES)
        )));
    }

    #[test]
    fn controls_and_invisible_characters_never_normalize_away() {
        for ch in [
            '\0',
            '\t',
            '\r',
            '\n',
            '\u{7f}',
            '\u{85}',
            '\u{034f}',
            '\u{115f}',
            '\u{1160}',
            '\u{3164}',
            '\u{ffa0}',
            '\u{fe00}',
            '\u{fe0f}',
            '\u{e0100}',
            '\u{e0fff}',
            '\u{200b}',
            '\u{2028}',
            '\u{202e}',
            '\u{2066}',
            '\u{feff}',
        ] {
            reject_san(San::Dns(&format!("worker{ch}.example")));
            reject_san(San::Uri(&format!("https://id.example/client/{ch}42")));
            reject_san(San::Rfc822(&format!("user{ch}.name+work@example.test")));
        }
    }

    #[test]
    fn reject_invalid_policy_and_bound_both_inventories() {
        for bad in [
            Policy {
                tenant_id: 0,
                ..policy(ALLOWED)
            },
            Policy {
                issuer_spki_sha256: [0; 32],
                ..policy(ALLOWED)
            },
            policy(&[]),
            policy(&[San::Dns("a.example"), San::Dns("A.example")]),
        ] {
            assert!(matches!(
                Guard::new(bad, TestChecks),
                Err(Denial::InvalidPolicy)
            ));
        }
        let names: Vec<_> = (0..=MAX_ALLOWLIST)
            .map(|i| format!("a{i}.example"))
            .collect();
        let sans: Vec<_> = names.iter().map(|s| San::Dns(s)).collect();
        assert!(matches!(
            Guard::new(policy(&sans), TestChecks),
            Err(Denial::InvalidPolicy)
        ));
        let mut guard = Guard::new(policy(&sans[..MAX_ALLOWLIST]), TestChecks).unwrap();
        let mut cert = VerifiedLeaf {
            sans: &sans[..MAX_LEAF_SANS],
            ..leaf()
        };
        assert_eq!(guard.authorize(7, Some(&cert), 10), Ok(()));
        cert.sans = &sans[..=MAX_LEAF_SANS];
        assert_eq!(guard.authorize(7, Some(&cert), 10), Err(Denial::SanDenied));
    }

    #[test]
    fn diagnostics_contain_only_the_denial_code() {
        let cert = VerifiedLeaf {
            sans: &[San::Rfc822("private@example.test")],
            ..leaf()
        };
        let result = guard().authorize(7, Some(&cert), 10);
        assert_eq!(format!("{result:?}"), "Err(SanDenied)");
    }
}
