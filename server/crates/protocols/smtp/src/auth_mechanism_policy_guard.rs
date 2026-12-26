//! Password AUTH admission for one SMTP submission connection. Keep the same
//! guard across EHLO, RSET, STARTTLS and reauthentication. Supply the current
//! negotiated IANA version from a completed TLS handshake, or None if absent.
//! Admission only permits the SASL exchange. Submission still owns sequencing,
//! credential verification, rate limits and authorization.
#![forbid(unsafe_code)]

use base64::{engine::general_purpose::STANDARD, Engine};

pub const MAX_ATTEMPTS_PER_SESSION: u8 = 5;
// Largest whole Base64 quanta after "AUTH PLAIN " in framing's command limit.
const COMMAND_LIMIT: usize = 4096;
pub const MAX_INITIAL_RESPONSE_BYTES: usize = (COMMAND_LIMIT - b"AUTH PLAIN ".len()) / 4 * 4;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Policy {
    pub max_attempts_per_session: u8,
    /// Encoded wire bytes, excluding the separating space and CRLF.
    pub max_initial_response_bytes: usize,
}

impl Default for Policy {
    fn default() -> Self {
        Self {
            max_attempts_per_session: MAX_ATTEMPTS_PER_SESSION,
            max_initial_response_bytes: MAX_INITIAL_RESPONSE_BYTES,
        }
    }
}

/// Fixed diagnostics only. Never attach the AUTH arguments or decoder errors.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Rejection {
    InvalidPolicy,
    AttemptsExhausted,
    TlsRequired,
    UnsupportedMechanism,
    ResponseTooLong,
    InvalidResponse,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Mechanism {
    Login,
    Plain,
}

impl Mechanism {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Login => "LOGIN",
            Self::Plain => "PLAIN",
        }
    }

    /// Check each response to a 334 challenge for an admitted exchange.
    /// LOGIN has two separate fields. PLAIN uses the same checks inline.
    /// Continuations do not start another attempt.
    pub fn validate_response(self, encoded: &str) -> Result<(), Rejection> {
        if encoded.len() > COMMAND_LIMIT {
            return Err(Rejection::ResponseTooLong);
        }
        let mut buffer = [0_u8; COMMAND_LIMIT / 4 * 3];
        let len = STANDARD
            .decode_slice(encoded, &mut buffer)
            .map_err(|_| Rejection::InvalidResponse)?;
        let text = buffer
            .get(..len)
            .and_then(|bytes| std::str::from_utf8(bytes).ok())
            .ok_or(Rejection::InvalidResponse)?;

        let valid = match self {
            Self::Login => valid_field(text),
            Self::Plain => {
                // RFC 4616 permits an empty authzid only. Submission requires
                // any explicit authorization identity to match byte for byte.
                let mut fields = text.split('\0');
                let (Some(authzid), Some(authcid), Some(secret), None) =
                    (fields.next(), fields.next(), fields.next(), fields.next())
                else {
                    return Err(Rejection::InvalidResponse);
                };
                (authzid.is_empty() || authzid == authcid)
                    && valid_field(authcid)
                    && valid_field(secret)
            }
        };
        valid.then_some(()).ok_or(Rejection::InvalidResponse)
    }
}

fn valid_field(text: &str) -> bool {
    !text.is_empty()
        && !text.chars().any(|c| {
            c.is_control()
                || matches!(
                    c,
                    '\u{ad}' | '\u{34f}' | '\u{61c}' | '\u{180e}'
                        | '\u{200b}'..='\u{200f}'
                        | '\u{2028}'..='\u{202e}'
                        | '\u{2060}'..='\u{206f}'
                        | '\u{feff}' | '\u{e0000}'..='\u{e007f}'
                )
        })
}

pub struct AuthMechanismPolicyGuard {
    remaining: u8,
    max_initial_response_bytes: usize,
}

impl AuthMechanismPolicyGuard {
    pub fn new(policy: Policy) -> Result<Self, Rejection> {
        if !(1..=MAX_ATTEMPTS_PER_SESSION).contains(&policy.max_attempts_per_session)
            || !(1..=MAX_INITIAL_RESPONSE_BYTES).contains(&policy.max_initial_response_bytes)
        {
            return Err(Rejection::InvalidPolicy);
        }
        Ok(Self {
            remaining: policy.max_attempts_per_session,
            max_initial_response_bytes: policy.max_initial_response_bytes,
        })
    }

    /// Omit the entire AUTH extension when the returned list is empty.
    pub fn advertised(&self, negotiated_tls: Option<u16>) -> &'static [Mechanism] {
        // Only known TLS 1.2 and 1.3 versions. Unknown values fail closed.
        if self.remaining > 0 && matches!(negotiated_tls, Some(0x0303 | 0x0304)) {
            &[Mechanism::Login, Mechanism::Plain]
        } else {
            &[]
        }
    }

    /// Pass the untrimmed arguments after "AUTH " without CRLF. Charge every
    /// command, including rejected ones, so switching mechanisms or upgrading
    /// TLS cannot extend the session budget.
    pub fn admit(
        &mut self,
        negotiated_tls: Option<u16>,
        arguments: &str,
    ) -> Result<Mechanism, Rejection> {
        let offered = self.advertised(negotiated_tls);
        self.remaining = self
            .remaining
            .checked_sub(1)
            .ok_or(Rejection::AttemptsExhausted)?;
        if offered.is_empty() {
            return Err(Rejection::TlsRequired);
        }
        if arguments.len() > COMMAND_LIMIT - b"AUTH ".len() {
            return Err(Rejection::ResponseTooLong);
        }
        let (name, initial) = match arguments.split_once(' ') {
            Some((name, encoded)) => (name, Some(encoded)),
            None => (arguments, None),
        };
        let mechanism = offered
            .iter()
            .copied()
            .find(|m| name.eq_ignore_ascii_case(m.as_str()))
            .ok_or(Rejection::UnsupportedMechanism)?;
        if let Some(encoded) = initial {
            if encoded.len() > self.max_initial_response_bytes {
                return Err(Rejection::ResponseTooLong);
            }
            // The submission listener supports LOGIN only via challenges.
            if mechanism == Mechanism::Login {
                return Err(Rejection::InvalidResponse);
            }
            mechanism.validate_response(encoded)?;
        }
        Ok(mechanism)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const TLS12: Option<u16> = Some(0x0303);
    const TLS13: Option<u16> = Some(0x0304);

    fn session() -> AuthMechanismPolicyGuard {
        AuthMechanismPolicyGuard::new(Policy::default()).expect("valid default policy")
    }

    fn plain(bytes: &[u8]) -> String {
        format!("PLAIN {}", STANDARD.encode(bytes))
    }

    #[test]
    fn only_known_secure_versions_offer_or_admit_password_auth() {
        for tls in std::iter::once(None).chain((0..=u16::MAX).map(Some)) {
            let mut guard = session();
            if tls == TLS12 || tls == TLS13 {
                assert_eq!(guard.advertised(tls), &[Mechanism::Login, Mechanism::Plain]);
                assert_eq!(guard.admit(tls, "pLaIn"), Ok(Mechanism::Plain));
                assert_eq!(guard.admit(tls, "login"), Ok(Mechanism::Login));
            } else {
                assert!(guard.advertised(tls).is_empty());
                for name in ["PLAIN", "LOGIN"] {
                    assert_eq!(guard.admit(tls, name), Err(Rejection::TlsRequired));
                }
            }
        }
    }

    #[test]
    fn no_downgrade_aliases_or_unadvertised_mechanisms() {
        for name in [
            "ANONYMOUS",
            "ntLm",
            "digest-md5",
            "CRAM-MD5",
            "GSSAPI",
            "EXTERNAL",
            "XOAUTH2",
            "OAUTHBEARER",
            "PLAIN-PLUS",
            "LOGIN=NTLM",
            " PLAIN",
            "",
        ] {
            for tls in [TLS12, TLS13] {
                assert_eq!(
                    session().admit(tls, name),
                    Err(Rejection::UnsupportedMechanism)
                );
            }
        }
    }

    #[test]
    fn reject_invalid_limits_before_creating_a_session() {
        let default = Policy::default();
        for attempts in [0, MAX_ATTEMPTS_PER_SESSION + 1, u8::MAX] {
            let policy = Policy {
                max_attempts_per_session: attempts,
                ..default
            };
            assert_eq!(
                AuthMechanismPolicyGuard::new(policy).err(),
                Some(Rejection::InvalidPolicy)
            );
        }
        for bytes in [0, MAX_INITIAL_RESPONSE_BYTES + 1, usize::MAX] {
            let policy = Policy {
                max_initial_response_bytes: bytes,
                ..default
            };
            assert_eq!(
                AuthMechanismPolicyGuard::new(policy).err(),
                Some(Rejection::InvalidPolicy)
            );
        }
    }

    #[test]
    fn every_auth_spends_one_attempt_but_ehlo_never_does() -> Result<(), Rejection> {
        let mut guard = AuthMechanismPolicyGuard::new(Policy {
            max_attempts_per_session: 4,
            ..Policy::default()
        })?;
        assert_eq!(guard.admit(None, "LOGIN"), Err(Rejection::TlsRequired));
        for _ in 0..10 {
            assert!(!guard.advertised(TLS13).is_empty());
        }
        assert_eq!(
            guard.admit(TLS13, "NTLM"),
            Err(Rejection::UnsupportedMechanism)
        );
        assert_eq!(
            guard.admit(TLS13, "PLAIN ="),
            Err(Rejection::InvalidResponse)
        );
        assert_eq!(guard.admit(TLS13, "LOGIN"), Ok(Mechanism::Login));
        for _ in 0..=u8::MAX {
            assert!(guard.advertised(TLS13).is_empty());
            assert_eq!(
                guard.admit(TLS13, "PLAIN"),
                Err(Rejection::AttemptsExhausted)
            );
        }
        assert_eq!(session().admit(TLS13, "PLAIN"), Ok(Mechanism::Plain));
        Ok(())
    }

    #[test]
    fn initial_cap_counts_encoded_octets_before_decoding() -> Result<(), Rejection> {
        let mut guard = AuthMechanismPolicyGuard::new(Policy {
            max_initial_response_bytes: 8,
            ..Policy::default()
        })?;
        let exact = plain(b"\0a\0b");
        assert_eq!(guard.admit(TLS12, &exact), Ok(Mechanism::Plain));
        assert_eq!(
            guard.admit(TLS12, &format!("{exact}!")),
            Err(Rejection::ResponseTooLong)
        );
        assert_eq!(
            guard.admit(TLS12, &plain(b"\0a\0bbbb")),
            Err(Rejection::ResponseTooLong)
        );
        let data = format!("\0a\0{}", "b".repeat(3060));
        let largest = plain(data.as_bytes());
        assert_eq!(largest.len(), "PLAIN ".len() + MAX_INITIAL_RESPONSE_BYTES);
        assert_eq!(session().admit(TLS13, &largest), Ok(Mechanism::Plain));
        assert_eq!(
            session().admit(TLS13, &format!("{largest}A")),
            Err(Rejection::ResponseTooLong)
        );
        assert_eq!(
            session().admit(TLS13, &"A".repeat(COMMAND_LIMIT)),
            Err(Rejection::ResponseTooLong)
        );
        Ok(())
    }

    #[test]
    fn plain_requires_canonical_base64_and_nonanonymous_fields() {
        assert_eq!(
            session().admit(TLS12, &plain(b"a\0a\0b")),
            Ok(Mechanism::Plain)
        );
        for args in [
            "PLAIN ",
            "PLAIN  AGEAYg==",
            "PLAIN AGEAYg== extra",
            "PLAIN AGEAYg",
            "PLAIN AGEAYh==",
            "PLAIN *",
            "LOGIN YQ==",
        ] {
            assert_eq!(
                session().admit(TLS12, args),
                Err(Rejection::InvalidResponse)
            );
        }
        for data in [
            b"\0\0b".as_slice(),
            b"\0a\0",
            b"\0a",
            b"x\0a\0b",
            b"\0a\0b\0",
            b"\0a\0\xff",
        ] {
            assert_eq!(
                session().admit(TLS13, &plain(data)),
                Err(Rejection::InvalidResponse)
            );
        }
        assert_eq!(Mechanism::Login.validate_response("YQ=="), Ok(()));
        assert_eq!(
            Mechanism::Login.validate_response(""),
            Err(Rejection::InvalidResponse)
        );
    }

    #[test]
    fn reject_controls_and_invisible_text_on_wire_and_after_decoding() {
        for c in [
            '\0',
            '\t',
            '\r',
            '\n',
            '\u{7f}',
            '\u{85}',
            '\u{ad}',
            '\u{34f}',
            '\u{61c}',
            '\u{180e}',
            '\u{200b}',
            '\u{200f}',
            '\u{2028}',
            '\u{2029}',
            '\u{202e}',
            '\u{2066}',
            '\u{2069}',
            '\u{feff}',
            '\u{e0001}',
            '\u{e007f}',
        ] {
            for args in [
                format!("LO{c}GIN"),
                format!("PLAIN{c}"),
                format!("PLAIN AGEAYg=={c}"),
                plain(format!("\0a{c}\0b").as_bytes()),
                plain(format!("\0a\0b{c}").as_bytes()),
            ] {
                assert!(session().admit(TLS13, &args).is_err());
            }
            let encoded = STANDARD.encode(format!("a{c}"));
            assert_eq!(
                Mechanism::Login.validate_response(&encoded),
                Err(Rejection::InvalidResponse)
            );
        }
    }

    #[test]
    fn diagnostics_are_fixed_even_for_peer_supplied_identity_and_response() {
        let unknown = session().admit(TLS13, "untrusted-marker");
        let invalid = session().admit(TLS13, &plain(b"marker\0different\0payload"));
        assert_eq!(format!("{unknown:?}"), "Err(UnsupportedMechanism)");
        assert_eq!(format!("{invalid:?}"), "Err(InvalidResponse)");
    }
}
