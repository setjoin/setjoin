//! LDAP Extended Protection for one authenticated Bind. Serialize observations
//! and checks on that connection, including before installing the principal.
//! Discard the session on refusal or state loss. Never retry without binding.
//! Credential, certificate path and SASL proof verification belong
//! to the host. Only a successful check admits the direct user.
//!
//! The TLS verifier supplies the negotiated version and the actual server
//! leaf. The SASL verifier supplies the authenticated channel-binding type
//! and raw data separately. Neither a DN nor a client-supplied certificate
//! establishes identity here.
#![forbid(unsafe_code)]

use setjoin_authz::principals::UserPrincipal;
use tokio_rustls::rustls::{pki_types::CertificateDer, server::ParsedCertificate, ProtocolVersion};
use ProtocolVersion::{TLSv1_2, TLSv1_3};

const MAX_LEAF_BYTES: usize = 64 * 1024;
pub const CHANNEL_BINDING_TYPE: &str = "tls-server-end-point";

#[derive(Clone, Copy, Eq, PartialEq)]
pub struct Binding {
    pub tenant_id: i64,
    pub user_id: i64,
    pub generation: u64,
}

#[derive(Clone, Copy, Eq, PartialEq)]
pub enum Mode {
    /// Permit absence only until a token has been verified on this bind.
    WhenSupported,
    Required,
}

#[derive(Clone, Copy)]
pub struct Policy {
    pub tenant_id: i64,
    pub mode: Mode,
    pub minimum_tls: ProtocolVersion,
}

impl Policy {
    fn validate(self, binding: Binding) -> Result<(), Denial> {
        if self.tenant_id != binding.tenant_id || !matches!(self.minimum_tls, TLSv1_2 | TLSv1_3) {
            return Err(Denial::InvalidPolicy);
        }
        Ok(())
    }

    fn allows(self, version: ProtocolVersion, bound: bool) -> bool {
        (version == TLSv1_3 || (version == TLSv1_2 && self.minimum_tls == TLSv1_2))
            && (bound || self.mode == Mode::WhenSupported)
    }
}

/// Internal reasons only. Return a uniform refusal without diagnostics.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Denial {
    InvalidBinding,
    WrongBinding,
    Ineligible,
    InvalidPolicy,
    InvalidClock,
    InvalidLeaf,
    Revoked,
    Downgraded,
}

/// From the verified certificate's signature algorithm, never the TLS suite.
/// Use NONE for ambiguous or unavailable evidence.
pub use tokio_rustls::rustls::crypto::hash::HashAlgorithm as SignatureHash;

#[doc(hidden)]
#[derive(Clone, Copy)]
pub enum Digest {
    Sha256([u8; 32]),
    Sha384([u8; 48]),
    Sha512([u8; 64]),
}

impl Digest {
    fn bytes(&self) -> &[u8] {
        match self {
            Self::Sha256(bytes) => bytes,
            Self::Sha384(bytes) => bytes,
            Self::Sha512(bytes) => bytes,
        }
    }
}

/// Use `setjoin_ldap::ldap_channel_binding_guard!(binding, policy, pin)`
/// in the host with sha2 0.10 and digest's mac feature (via hmac).
/// The pin is the independently provisioned SHA-256 of the leaf SPKI DER.
/// LDAP has no direct RustCrypto dependency.
#[macro_export]
macro_rules! ldap_channel_binding_guard {
    ($binding:expr, $policy:expr, $pin:expr $(,)?) => {{
        use ::sha2::{digest::CtOutput, Digest as _, Sha256, Sha384, Sha512};
        use $crate::ldap_channel_binding_guard::{Digest, Guard, SignatureHash};
        Guard::new(
            $binding,
            $policy,
            $pin,
            |der, hash| match hash {
                SignatureHash::SHA256 => Ok(Digest::Sha256(Sha256::digest(der).into())),
                SignatureHash::SHA384 => Ok(Digest::Sha384(Sha384::digest(der).into())),
                SignatureHash::SHA512 => Ok(Digest::Sha512(Sha512::digest(der).into())),
                _ => Err($crate::ldap_channel_binding_guard::Denial::InvalidLeaf),
            },
            |expected, offered| match expected {
                Digest::Sha256(bytes) => <[u8; 32]>::try_from(offered).is_ok_and(|value| {
                    CtOutput::<Sha256>::new((*bytes).into()) == CtOutput::new(value.into())
                }),
                Digest::Sha384(bytes) => <[u8; 48]>::try_from(offered).is_ok_and(|value| {
                    CtOutput::<Sha384>::new((*bytes).into()) == CtOutput::new(value.into())
                }),
                Digest::Sha512(bytes) => <[u8; 64]>::try_from(offered).is_ok_and(|value| {
                    CtOutput::<Sha512>::new((*bytes).into()) == CtOutput::new(value.into())
                }),
            },
        )
    }};
}

/// Derived once per verified handshake. No certificate or key bytes retained.
pub struct Leaf {
    spki: Digest,
    endpoint: Digest,
}

#[derive(Clone, Copy)]
pub enum Tls<'a> {
    Plaintext,
    StartTlsStripped,
    Unverified,
    Verified {
        version: ProtocolVersion,
        leaf: &'a Leaf,
    },
}

/// Preserve absence separately from a present but empty or malformed token.
#[derive(Clone, Copy)]
pub struct Token<'a> {
    pub kind: &'a str,
    pub data: &'a [u8],
}

#[derive(Clone, Copy)]
pub enum Status {
    Active,
    Revoked,
    Downgraded,
}

#[derive(Clone, Copy)]
pub struct Observation<'a> {
    pub binding: Binding,
    pub status: Status,
    pub tls: Tls<'a>,
    pub token: Option<Token<'a>>,
}

pub struct Guard {
    binding: Binding,
    pin: Digest,
    hash: fn(&[u8], SignatureHash) -> Result<Digest, Denial>,
    matches: fn(&Digest, &[u8]) -> bool,
    floor: Policy,
    endpoint: Option<Digest>,
    terminal: Option<Denial>,
    last_now: i64,
}

impl Guard {
    /// Host macro hook. Use [crate::ldap_channel_binding_guard!] for hashing
    /// and constant-time comparisons, including all zero checks.
    #[doc(hidden)]
    pub fn new(
        binding: Binding,
        policy: Policy,
        spki_sha256: [u8; 32],
        hash: fn(&[u8], SignatureHash) -> Result<Digest, Denial>,
        matches: fn(&Digest, &[u8]) -> bool,
    ) -> Result<Self, Denial> {
        if binding.tenant_id <= 0 || binding.user_id <= 0 || binding.generation == 0 {
            return Err(Denial::InvalidBinding);
        }
        policy.validate(binding)?;
        let pin = Digest::Sha256(spki_sha256);
        if matches(&pin, &[0; 32]) {
            return Err(Denial::InvalidBinding);
        }
        Ok(Self {
            binding,
            pin,
            hash,
            matches,
            floor: policy,
            endpoint: None,
            terminal: None,
            last_now: 0,
        })
    }

    /// Call only after verification. On failure report Tls::Unverified.
    /// RFC 5929 section 4 hashes the entire leaf DER, independently of SPKI.
    pub fn verified_leaf(&self, der: &[u8], signature: SignatureHash) -> Result<Leaf, Denial> {
        if !(1..=MAX_LEAF_BYTES).contains(&der.len()) {
            return Err(Denial::InvalidLeaf);
        }
        let hash = match signature {
            SignatureHash::MD5 | SignatureHash::SHA1 => SignatureHash::SHA256,
            SignatureHash::SHA256 | SignatureHash::SHA384 | SignatureHash::SHA512 => signature,
            _ => return Err(Denial::InvalidLeaf),
        };
        let cert = CertificateDer::from(der);
        let parsed = ParsedCertificate::try_from(&cert).map_err(|_| Denial::InvalidLeaf)?;
        let spki = parsed.subject_public_key_info();
        Ok(Leaf {
            spki: (self.hash)(spki.as_ref(), SignatureHash::SHA256)?,
            endpoint: (self.hash)(der, hash)?,
        })
    }

    /// Observe trusted lifecycle or channel evidence even if the principal,
    /// policy or time is unavailable. Success alone grants no access.
    pub fn observe(&mut self, live: Observation<'_>) -> Result<(), Denial> {
        if live.binding != self.binding {
            return Err(Denial::WrongBinding);
        }
        if let Some(reason) = self.terminal {
            return Err(reason);
        }
        match live.status {
            Status::Revoked => return self.close(Denial::Revoked),
            Status::Downgraded => return self.close(Denial::Downgraded),
            Status::Active => {}
        }
        let Tls::Verified { version, leaf } = live.tls else {
            return self.close(Denial::Downgraded);
        };
        if !self.floor.allows(version, live.token.is_some()) {
            return self.close(Denial::Downgraded);
        }
        let zero: &[u8] = match leaf.endpoint {
            Digest::Sha256(_) => &[0; 32],
            Digest::Sha384(_) => &[0; 48],
            Digest::Sha512(_) => &[0; 64],
        };
        let valid_leaf = (self.matches)(&self.pin, leaf.spki.bytes())
            & !(self.matches)(&leaf.endpoint, zero)
            & self
                .endpoint
                .as_ref()
                .is_none_or(|expected| (self.matches)(expected, leaf.endpoint.bytes()));
        let valid_token = live.token.is_none_or(|token| {
            token.kind == CHANNEL_BINDING_TYPE && (self.matches)(&leaf.endpoint, token.data)
        });
        if !valid_leaf || !valid_token {
            return self.close(Denial::Downgraded);
        }
        Ok(())
    }

    fn close(&mut self, reason: Denial) -> Result<(), Denial> {
        self.terminal = Some(reason);
        Err(reason)
    }

    /// Check the current sealed principal against the server binding. Supply
    /// trusted monotonic seconds and the tenant's latest policy on every use.
    pub fn check(
        &mut self,
        user: &UserPrincipal,
        live: Observation<'_>,
        policy: Policy,
        now: i64,
    ) -> Result<(), Denial> {
        self.admit(live, policy, now, || Actor::from_user(user))
    }

    fn admit(
        &mut self,
        live: Observation<'_>,
        policy: Policy,
        now: i64,
        actor: impl FnOnce() -> Actor,
    ) -> Result<(), Denial> {
        self.observe(live)?;
        policy.validate(self.binding)?;
        let Tls::Verified { version, leaf } = live.tls else {
            return self.close(Denial::Downgraded);
        };
        if !policy.allows(version, live.token.is_some()) {
            return self.close(Denial::Downgraded);
        }
        actor().require_direct_user(self.binding)?;
        if now < 0 || now < self.last_now || now == i64::MAX {
            return Err(Denial::InvalidClock);
        }
        // Neither a policy refresh nor a subsequent operation may silently
        // drop protection already negotiated for this bind.
        if live.token.is_some() {
            self.floor.mode = Mode::Required;
        }
        self.endpoint = Some(leaf.endpoint);
        self.floor.minimum_tls = version;
        self.last_now = now;
        Ok(())
    }
}

#[derive(Clone, Copy)]
struct Actor {
    domain: Option<i64>,
    user_id: i64,
    generation: u64,
    direct: bool,
}

impl Actor {
    fn from_user(user: &UserPrincipal) -> Self {
        Self {
            domain: user.domain_id(),
            user_id: user.user().get(),
            generation: user.generation().0,
            direct: !user.is_guest()
                && user.impersonator().is_none()
                && user.agent_grant_id().is_none(),
        }
    }

    fn require_direct_user(self, expected: Binding) -> Result<(), Denial> {
        if self.domain != Some(expected.tenant_id)
            || self.user_id != expected.user_id
            || self.generation != expected.generation
            || !self.direct
        {
            return Err(Denial::Ineligible);
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const BINDING: Binding = Binding {
        tenant_id: 7,
        user_id: 42,
        generation: 3,
    };
    const USER: Actor = Actor {
        domain: Some(7),
        user_id: 42,
        generation: 3,
        direct: true,
    };
    const REQUIRED: Policy = Policy {
        tenant_id: 7,
        mode: Mode::Required,
        minimum_tls: TLSv1_2,
    };
    const OPTIONAL: Policy = Policy {
        mode: Mode::WhenSupported,
        ..REQUIRED
    };
    const PIN: [u8; 32] = [1; 32];
    const CBT: [u8; 32] = [2; 32];
    const LEAF: Leaf = Leaf {
        spki: Digest::Sha256(PIN),
        endpoint: Digest::Sha256(CBT),
    };
    const TOKEN: Token<'static> = Token {
        kind: CHANNEL_BINDING_TYPE,
        data: &CBT,
    };
    const LIVE: Observation<'static> = Observation {
        binding: BINDING,
        status: Status::Active,
        tls: Tls::Verified {
            version: TLSv1_2,
            leaf: &LEAF,
        },
        token: Some(TOKEN),
    };
    const ABSENT: Observation<'static> = Observation {
        token: None,
        ..LIVE
    };
    const STRONG: Observation<'static> = Observation {
        tls: Tls::Verified {
            version: TLSv1_3,
            leaf: &LEAF,
        },
        ..LIVE
    };

    // Synthetic already-derived evidence for state-machine tests. Production
    // hash and equality functions are supplied by the host macro.
    fn build(binding: Binding, policy: Policy, pin: [u8; 32]) -> Result<Guard, Denial> {
        Guard::new(
            binding,
            policy,
            pin,
            |_, _| Err(Denial::InvalidLeaf),
            |a, b| a.bytes() == b,
        )
    }

    fn guard(policy: Policy) -> Guard {
        build(BINDING, policy, PIN).unwrap()
    }

    fn downgrade(live: Observation<'_>, policy: Policy) {
        let mut guard = guard(policy);
        assert_eq!(guard.observe(live), Err(Denial::Downgraded));
        assert_eq!(
            guard.admit(LIVE, REQUIRED, 0, || USER),
            Err(Denial::Downgraded)
        );
    }

    #[test]
    fn positive_binding_and_sealed_direct_user_are_mandatory() {
        for binding in [
            Binding {
                tenant_id: 0,
                ..BINDING
            },
            Binding {
                user_id: -1,
                ..BINDING
            },
            Binding {
                generation: 0,
                ..BINDING
            },
        ] {
            assert_eq!(
                build(binding, REQUIRED, PIN).err(),
                Some(Denial::InvalidBinding)
            );
        }
        let mut guard = guard(REQUIRED);
        for actor in [
            Actor {
                domain: None,
                ..USER
            },
            Actor {
                domain: Some(8),
                ..USER
            },
            Actor {
                user_id: 43,
                ..USER
            },
            Actor {
                generation: 0,
                ..USER
            },
            Actor {
                generation: 4,
                ..USER
            },
            Actor {
                direct: false,
                ..USER
            },
        ] {
            assert_eq!(
                guard.admit(STRONG, REQUIRED, 10, || actor),
                Err(Denial::Ineligible)
            );
        }
        assert_eq!(guard.admit(LIVE, REQUIRED, 0, || USER), Ok(()));
    }

    #[test]
    fn only_matching_evidence_may_set_or_read_a_fence() {
        let mut guard = guard(REQUIRED);
        for binding in [
            Binding {
                tenant_id: 8,
                ..BINDING
            },
            Binding {
                user_id: 43,
                ..BINDING
            },
            Binding {
                generation: 0,
                ..BINDING
            },
            Binding {
                generation: 4,
                ..BINDING
            },
        ] {
            let foreign = Observation {
                binding,
                status: Status::Revoked,
                ..ABSENT
            };
            assert_eq!(guard.observe(foreign), Err(Denial::WrongBinding));
            assert_eq!(guard.observe(LIVE), Ok(()));
            let mut closed = build(BINDING, REQUIRED, PIN).unwrap();
            assert_eq!(closed.observe(ABSENT), Err(Denial::Downgraded));
            assert_eq!(closed.observe(foreign), Err(Denial::WrongBinding));
            assert_eq!(closed.observe(LIVE), Err(Denial::Downgraded));
        }
    }

    #[test]
    fn lifecycle_evidence_survives_bad_policy_clock_and_missing_actor() {
        let bad = Policy {
            minimum_tls: ProtocolVersion::TLSv1_1,
            ..REQUIRED
        };
        for (status, denial) in [
            (Status::Revoked, Denial::Revoked),
            (Status::Downgraded, Denial::Downgraded),
            (Status::Active, Denial::Downgraded),
        ] {
            let mut guard = guard(REQUIRED);
            let live = Observation {
                status,
                tls: Tls::StartTlsStripped,
                ..ABSENT
            };
            assert_eq!(
                guard.admit(live, bad, -1, || panic!("actor queried")),
                Err(denial)
            );
            assert_eq!(
                guard.admit(LIVE, bad, i64::MAX, || panic!("actor queried")),
                Err(denial)
            );
            assert_eq!(guard.observe(LIVE), Err(denial));
            assert_eq!(guard.last_now, 0);
        }
    }

    #[test]
    fn weak_or_unverified_tls_never_passes_even_with_optional_binding() {
        for tls in [
            Tls::Plaintext,
            Tls::StartTlsStripped,
            Tls::Unverified,
            Tls::Verified {
                version: ProtocolVersion::TLSv1_1,
                leaf: &LEAF,
            },
            Tls::Verified {
                version: ProtocolVersion::Unknown(u16::MAX),
                leaf: &LEAF,
            },
        ] {
            downgrade(Observation { tls, ..LIVE }, OPTIONAL);
        }
        let strict = Policy {
            minimum_tls: TLSv1_3,
            ..REQUIRED
        };
        downgrade(LIVE, strict);
        assert_eq!(guard(strict).admit(STRONG, strict, 0, || USER), Ok(()));
        assert_eq!(
            guard(REQUIRED).admit(LIVE, strict, 0, || USER),
            Err(Denial::Downgraded)
        );
    }

    #[test]
    fn optional_only_allows_true_absence_and_never_after_a_bound_exchange() {
        downgrade(ABSENT, REQUIRED);
        let mut guard = guard(OPTIONAL);
        assert_eq!(guard.admit(ABSENT, OPTIONAL, 1, || USER), Ok(()));
        assert_eq!(guard.admit(LIVE, OPTIONAL, 1, || USER), Ok(()));
        assert_eq!(
            guard.admit(ABSENT, OPTIONAL, 2, || USER),
            Err(Denial::Downgraded)
        );
        let mut raised = build(BINDING, OPTIONAL, PIN).unwrap();
        assert_eq!(
            raised.admit(ABSENT, REQUIRED, 1, || USER),
            Err(Denial::Downgraded)
        );
        assert_eq!(raised.observe(LIVE), Err(Denial::Downgraded));
    }

    #[test]
    fn rejects_zero_truncation_extensions_spki_substitution_and_wrong_tokens() {
        assert_eq!(
            build(BINDING, REQUIRED, [0; 32]).err(),
            Some(Denial::InvalidBinding)
        );
        let mut different = CBT;
        different[31] ^= 1;
        for data in [
            &[][..],
            &[0; 32],
            &[2; 31],
            &[2; 33],
            &PIN,
            &different,
            &[2; 4096],
        ] {
            let token = Some(Token { data, ..TOKEN });
            for policy in [REQUIRED, OPTIONAL] {
                downgrade(Observation { token, ..LIVE }, policy);
            }
        }
        for spki in [[0; 32], [9; 32]] {
            let leaf = Leaf {
                spki: Digest::Sha256(spki),
                ..LEAF
            };
            let tls = Tls::Verified {
                version: TLSv1_2,
                leaf: &leaf,
            };
            downgrade(Observation { tls, ..LIVE }, REQUIRED);
        }
        for endpoint in [
            Digest::Sha256([0; 32]),
            Digest::Sha384([0; 48]),
            Digest::Sha512([0; 64]),
        ] {
            let leaf = Leaf { endpoint, ..LEAF };
            let tls = Tls::Verified {
                version: TLSv1_2,
                leaf: &leaf,
            };
            downgrade(Observation { tls, ..ABSENT }, OPTIONAL);
        }
    }

    #[test]
    fn exact_type_only_and_data_free_errors() {
        for kind in [
            "",
            "tls-unique",
            "TLS-SERVER-END-POINT",
            "tls-server-end-point ",
            "tls-server-end-point\0",
            "tls-server-end-point\r\n",
            "tls-server-end-point\u{c}",
            "tls-server-end-point\u{7f}",
            "tls-server-end-point\u{85}",
            "tls-server-end-point\u{a0}",
            "tls-server-end-point\u{202e}",
            "tls-server-end-point\u{115f}",
            "tls-server-end-point\u{1160}",
            "tls-server-end-point\u{3164}",
            "tls-server-end-point\u{ffa0}",
            "tls-server-end-point\u{fe0f}",
            "tls-server-end-point\u{e0100}",
            "tls-server-end-p\u{043e}int",
            "cn=private",
        ] {
            let token = Some(Token { kind, ..TOKEN });
            let result = guard(OPTIONAL).observe(Observation { token, ..LIVE });
            assert_eq!(format!("{result:?}"), "Err(Downgraded)");
        }
    }

    #[test]
    fn bad_policy_and_clock_never_advance_time_or_raise_floors() {
        let mut guard = guard(OPTIONAL);
        for invalid in [
            Policy {
                tenant_id: 8,
                ..REQUIRED
            },
            Policy {
                minimum_tls: ProtocolVersion::TLSv1_1,
                ..REQUIRED
            },
            Policy {
                minimum_tls: ProtocolVersion::Unknown(0),
                ..REQUIRED
            },
        ] {
            assert_eq!(
                build(BINDING, invalid, PIN).err(),
                Some(Denial::InvalidPolicy)
            );
            assert_eq!(
                guard.admit(STRONG, invalid, 999, || USER),
                Err(Denial::InvalidPolicy)
            );
        }
        for now in [i64::MIN, -1, i64::MAX] {
            assert_eq!(
                guard.admit(STRONG, REQUIRED, now, || USER),
                Err(Denial::InvalidClock)
            );
        }
        assert_eq!(guard.admit(ABSENT, OPTIONAL, 5, || USER), Ok(()));
        assert_eq!(
            guard.admit(STRONG, REQUIRED, 4, || USER),
            Err(Denial::InvalidClock)
        );
        assert_eq!(guard.admit(ABSENT, OPTIONAL, 5, || USER), Ok(()));
        assert_eq!(guard.admit(STRONG, REQUIRED, 6, || USER), Ok(()));
        assert_eq!(
            guard.admit(LIVE, OPTIONAL, 7, || USER),
            Err(Denial::Downgraded)
        );
    }

    #[test]
    fn matching_key_cannot_mask_a_changed_certificate_or_digest_width() {
        for endpoint in [
            Digest::Sha256([3; 32]),
            Digest::Sha384([2; 48]),
            Digest::Sha512([2; 64]),
        ] {
            let leaf = Leaf { endpoint, ..LEAF };
            let tls = Tls::Verified {
                version: TLSv1_2,
                leaf: &leaf,
            };
            let token = Some(Token {
                data: endpoint.bytes(),
                ..TOKEN
            });
            let live = Observation { tls, token, ..LIVE };
            let mut guard = guard(REQUIRED);
            assert_eq!(guard.admit(live, REQUIRED, 0, || USER), Ok(()));
            assert_eq!(
                guard.admit(LIVE, REQUIRED, 1, || USER),
                Err(Denial::Downgraded)
            );
        }
    }

    #[test]
    fn endpoint_uses_whole_der_and_rfc5929_hash_selection() {
        use rcgen::PublicKeyData;
        use tokio_rustls::rustls::crypto::aws_lc_rs::cipher_suite::TLS13_AES_128_GCM_SHA256;

        fn sha256(input: &[u8]) -> [u8; 32] {
            let provider = TLS13_AES_128_GCM_SHA256
                .tls13()
                .unwrap()
                .common
                .hash_provider;
            provider.hash(input).as_ref().try_into().unwrap()
        }

        let cert = rcgen::generate_simple_self_signed(vec!["test.invalid".into()]).unwrap();
        let der = cert.cert.der().as_ref();
        let pin = sha256(&cert.signing_key.subject_public_key_info());
        let mut guard = build(BINDING, REQUIRED, pin).unwrap();
        guard.hash = |input, hash| {
            assert_eq!(hash, SignatureHash::SHA256);
            Ok(Digest::Sha256(sha256(input)))
        };
        let data = sha256(der);
        for signature in [
            SignatureHash::SHA256,
            SignatureHash::MD5,
            SignatureHash::SHA1,
        ] {
            let leaf = guard.verified_leaf(der, signature).unwrap();
            let live = Observation {
                tls: Tls::Verified {
                    version: TLSv1_2,
                    leaf: &leaf,
                },
                token: Some(Token {
                    data: &data,
                    ..TOKEN
                }),
                ..LIVE
            };
            assert_eq!(guard.admit(live, REQUIRED, 1, || USER), Ok(()));
        }
        for unsupported in [
            SignatureHash::NONE,
            SignatureHash::SHA224,
            SignatureHash::Unknown(255),
        ] {
            assert_eq!(
                guard.verified_leaf(der, unsupported).err(),
                Some(Denial::InvalidLeaf)
            );
        }
    }

    #[test]
    fn malformed_leaf_der_is_refused_before_hashing() {
        let mut guard = guard(REQUIRED);
        guard.hash = |_, _| panic!("hashed invalid input");
        for der in [&[][..], &[0x30, 0], &[0; MAX_LEAF_BYTES + 1]] {
            assert_eq!(
                guard.verified_leaf(der, SignatureHash::SHA256).err(),
                Some(Denial::InvalidLeaf)
            );
        }
    }
}
