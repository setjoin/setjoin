//! Bounded SASL frames. Only SOH field delimiters may contain control bytes.
use crate::{AuthHooks, BearerIdentity};
use base64::{engine::general_purpose::STANDARD, Engine};
use std::time::Duration;

pub(crate) const MAX_ENCODED: usize = 16 * 1024;
const MAX_TOKEN: usize = 8 * 1024;
const VERIFY_TIMEOUT: Duration = Duration::from_secs(300);

#[derive(Clone, Copy)]
pub(crate) enum Mechanism {
    Xoauth2,
    OAuthBearer,
}

pub(crate) struct Request<'a> {
    pub(crate) authzid: Option<String>,
    pub(crate) token: &'a str,
}

pub(crate) fn decode(encoded: &[u8]) -> Option<Vec<u8>> {
    if encoded.is_empty() || encoded.len() > MAX_ENCODED {
        return None;
    }
    STANDARD.decode(encoded).ok()
}

impl Mechanism {
    pub(crate) fn parse(name: &str) -> Option<Self> {
        if name.eq_ignore_ascii_case("XOAUTH2") {
            Some(Self::Xoauth2)
        } else if name.eq_ignore_ascii_case("OAUTHBEARER") {
            Some(Self::OAuthBearer)
        } else {
            None
        }
    }

    pub(crate) fn error_json(self) -> &'static str {
        match self {
            Self::Xoauth2 => r#"{"status":"401","schemes":"bearer"}"#,
            Self::OAuthBearer => r#"{"status":"invalid_token","schemes":"bearer"}"#,
        }
    }

    pub(crate) fn ack(self) -> &'static [u8] {
        match self {
            Self::Xoauth2 => b"\r\n",
            Self::OAuthBearer => b"AQ==\r\n", // RFC 7628 section 3.2.3
        }
    }

    pub(crate) fn request(self, decoded: &[u8]) -> Option<Request<'_>> {
        let payload = std::str::from_utf8(decoded)
            .ok()?
            .strip_suffix("\x01\x01")?;
        let (header, fields) = payload.split_once('\x01')?;
        let (authzid, auth) = match self {
            Self::Xoauth2 => {
                let user = header.strip_prefix("user=")?;
                if !valid_identity(user) {
                    return None;
                }
                (Some(user.to_owned()), fields.strip_prefix("auth=")?)
            }
            Self::OAuthBearer => (gs2(header)?, oauth_fields(fields)?),
        };
        let (scheme, token) = auth.split_once(' ')?;
        // RFC 6750 b64token allows trailing padding, never internal whitespace.
        let body = token.trim_end_matches('=');
        if !scheme.eq_ignore_ascii_case("Bearer")
            || token.len() > MAX_TOKEN
            || body.is_empty()
            || !body
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b"-._~+/".contains(&b))
        {
            return None;
        }
        Some(Request { authzid, token })
    }
}

fn valid_identity(value: &str) -> bool {
    !value.is_empty()
        && value.len() <= 512
        && !value.chars().any(|c| c.is_control() || c.is_whitespace())
}

/// RFC 7628 uses the GS2 "n" flag and an optional escaped saslname.
fn gs2(header: &str) -> Option<Option<String>> {
    let field = header.strip_prefix("n,")?.strip_suffix(',')?;
    if field.is_empty() {
        return Some(None);
    }
    let name = field.strip_prefix("a=")?;
    if !valid_identity(name) || name.contains(',') {
        return None;
    }
    let mut parts = name.split('=');
    let mut decoded = parts.next()?.to_owned();
    for part in parts {
        if let Some(rest) = part.strip_prefix("2C") {
            decoded.push(',');
            decoded.push_str(rest);
        } else if let Some(rest) = part.strip_prefix("3D") {
            decoded.push('=');
            decoded.push_str(rest);
        } else {
            return None;
        }
    }
    Some(Some(decoded))
}

fn oauth_fields(fields: &str) -> Option<&str> {
    let mut auth = None;
    let mut seen = std::collections::BTreeSet::new();
    for field in fields.split('\x01') {
        let (key, value) = field.split_once('=')?;
        if key.is_empty()
            || !key.bytes().all(|b| b.is_ascii_alphabetic())
            || !value.bytes().all(|b| b.is_ascii_graphic() || b == b' ')
            || !seen.insert(key)
        {
            return None;
        }
        match key {
            "auth" => auth = Some(value),
            "host" if value.is_empty() || value.contains(' ') => return None,
            "port" => {
                if !value.bytes().all(|b| b.is_ascii_digit()) {
                    return None;
                }
                value.parse::<std::num::NonZeroU16>().ok()?;
            }
            // RFC 7628 permits extension fields. They never supply authority.
            _ => {}
        }
    }
    auth
}

pub(crate) async fn verify(
    hooks: Option<&dyn AuthHooks>,
    requested: &str,
    token: &str,
) -> Option<BearerIdentity> {
    let identity = tokio::time::timeout(VERIFY_TIMEOUT, hooks?.verify_bearer(token))
        .await
        .ok()??;
    (identity.user_id > 0
        && valid_identity(&identity.email)
        && (requested.is_empty() || requested == identity.email))
        .then_some(identity)
}

#[cfg(test)]
mod tests {
    use super::{Mechanism::*, *};
    use futures_util::future::BoxFuture;

    #[test]
    fn parses_both_frames_and_unescapes_gs2_once() {
        let frame = b"user=client@example.test\x01auth=Bearer a.b-_~+/==\x01\x01";
        let request = Xoauth2.request(frame).unwrap();
        assert_eq!(request.authzid.as_deref(), Some("client@example.test"));
        assert_eq!(request.token, "a.b-_~+/==");
        assert!(OAuthBearer.request(frame).is_none());
        let frame =
            b"n,a=x=2Cy=3D2C,\x01host=mail.example.test\x01port=993\x01auth=Bearer abc\x01\x01";
        let request = OAuthBearer.request(frame).unwrap();
        assert_eq!(request.authzid.as_deref(), Some("x,y=2C"));
        assert!(Xoauth2.request(frame).is_none());
        assert!(OAuthBearer
            .request(b"n,,\x01extension=value\x01auth=bearer abc\x01\x01")
            .unwrap()
            .authzid
            .is_none());
    }

    #[test]
    fn invalid_frames_and_noncanonical_base64_are_rejected() {
        for encoded in ["", "AQ", "AB==", "AQ== ", "%%", "A\r\nA="] {
            assert!(decode(encoded.as_bytes()).is_none());
        }
        assert!(decode(&vec![b'A'; MAX_ENCODED]).is_some());
        assert!(decode(&vec![b'A'; MAX_ENCODED + 4]).is_none());
        for frame in [
            "n,,\x01auth=Bearer abc\x01",
            "n,,\x01auth=Bearer abc\x01\x01\x01",
            "n,,\x01auth=Bearer a\x01auth=Bearer b\x01\x01",
            "n,,\x01ext=bad\tvalue\x01auth=Bearer a\x01\x01",
            "n,,\x01bad key=value\x01auth=Bearer a\x01\x01",
            "n,,\x01port=0\x01auth=Bearer a\x01\x01",
            "n,,\x01host=x\0y\x01auth=Bearer a\x01\x01",
            "n,a=,\x01auth=Bearer a\x01\x01",
            "n,a=x=y,\x01auth=Bearer a\x01\x01",
            "n,a=x,y,\x01auth=Bearer a\x01\x01",
            "y,,\x01auth=Bearer a\x01\x01",
            "n,,\x01auth=Basic a\x01\x01",
            "user=\x01auth=Bearer a\x01\x01",
            "user=x\0y\x01auth=Bearer a\x01\x01",
            "user=x\x01auth=Bearer a\x01extra=x\x01\x01",
        ] {
            assert!(OAuthBearer.request(frame.as_bytes()).is_none());
            assert!(Xoauth2.request(frame.as_bytes()).is_none());
        }
        assert!(Xoauth2
            .request(b"user=\xff\x01auth=Bearer a\x01\x01")
            .is_none());
    }

    #[test]
    fn both_mechanisms_bound_and_validate_the_entire_token() {
        for (kind, header) in [(Xoauth2, "user=x"), (OAuthBearer, "n,,")] {
            let accepts = |token: &str| {
                let payload = format!("{header}\x01auth=Bearer {token}\x01\x01");
                kind.request(payload.as_bytes()).is_some()
            };
            assert!(accepts(&"a".repeat(MAX_TOKEN)));
            assert!(!accepts(&"a".repeat(MAX_TOKEN + 1)));
            for token in [
                "", " ", "a b", "a\0", "\n", "a\tb", "a\x7f", "a=b", "==", "é",
            ] {
                assert!(!accepts(token));
            }
        }
    }

    #[test]
    fn sasl_failure_challenges_have_distinct_status_and_completion_frames() {
        for (kind, status, ack) in [
            (Xoauth2, "401", "\r\n"),
            (OAuthBearer, "invalid_token", "AQ==\r\n"),
        ] {
            let json: serde_json::Value = serde_json::from_str(kind.error_json()).unwrap();
            assert_eq!(
                json,
                serde_json::json!({"status":status,"schemes":"bearer"})
            );
            assert_eq!(kind.ack(), ack.as_bytes());
        }
    }

    #[tokio::test]
    async fn only_verified_matching_identities_are_returned() {
        struct DefaultDeny;
        impl AuthHooks for DefaultDeny {}
        struct Verifier;
        impl AuthHooks for Verifier {
            fn verify_bearer<'a>(
                &'a self,
                token: &'a str,
            ) -> BoxFuture<'a, Option<BearerIdentity>> {
                Box::pin(async move {
                    let user_id = match token {
                        "valid" => 1,
                        "invalid-id" => 0,
                        _ => return None,
                    };
                    Some(BearerIdentity {
                        user_id,
                        email: "client@example.test".into(),
                    })
                })
            }
        }
        assert!(verify(None, "", "valid").await.is_none());
        assert!(verify(Some(&DefaultDeny), "", "valid").await.is_none());
        for token in ["expired", "invalid-id"] {
            assert!(verify(Some(&Verifier), "", token).await.is_none());
        }
        assert!(verify(Some(&Verifier), "other@example.test", "valid")
            .await
            .is_none());
        for requested in ["", "client@example.test"] {
            assert_eq!(
                verify(Some(&Verifier), requested, "valid")
                    .await
                    .unwrap()
                    .user_id,
                1
            );
        }
    }
}
