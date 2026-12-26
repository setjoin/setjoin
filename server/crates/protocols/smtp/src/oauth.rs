//! Submission SASL frames. Never derive account authority from an authzid.
use futures_util::future::BoxFuture;

/// The local account and canonical email bound to a verified access token.
pub struct OAuthIdentity {
    pub user_id: i64,
    pub email: String,
}

/// The host must validate the token, issuer, audience, lifetime, revocation,
/// SMTP send scope and active account binding. Return None on any uncertainty.
/// Never log the bearer token or include it in errors.
pub trait OAuthVerifier: Send + Sync {
    fn verify<'a>(&'a self, token: &'a str) -> BoxFuture<'a, Option<OAuthIdentity>>;
}

#[derive(Clone, Copy)]
pub(crate) enum BearerMechanism {
    XOAuth2,
    OAuthBearer,
}

pub(crate) struct Bearer<'a> {
    pub authzid: Option<String>,
    pub token: &'a str,
    pub mechanism: BearerMechanism,
}

impl<'a> Bearer<'a> {
    pub fn parse(mechanism: &str, data: &'a [u8]) -> Option<Self> {
        let frame = std::str::from_utf8(data).ok()?.strip_suffix("\x01\x01")?;
        let (header, fields) = frame.split_once('\x01')?;
        let mut auth = None;
        let (authzid, mechanism) = match mechanism {
            "XOAUTH2" => {
                auth = Some(fields.strip_prefix("auth=")?);
                let user = header.strip_prefix("user=")?;
                (Some(user.to_owned()), BearerMechanism::XOAuth2)
            }
            "OAUTHBEARER" => {
                let mut seen = std::collections::HashSet::new();
                for field in fields.split('\x01') {
                    let (key, value) = field.split_once('=')?;
                    if key.is_empty()
                        || !key.bytes().all(|b| b.is_ascii_alphabetic())
                        || !seen.insert(key)
                        || !value.bytes().all(|b| (b' '..=b'~').contains(&b))
                    {
                        return None;
                    }
                    match key {
                        "auth" => auth = Some(value),
                        "port" if !valid_port(value) => return None,
                        "host" if value.is_empty() || value.contains(' ') => return None,
                        _ => {}
                    }
                }
                let id = header.strip_prefix("n,")?.strip_suffix(',')?;
                let authzid = if id.is_empty() {
                    None
                } else {
                    let name = id.strip_prefix("a=")?;
                    if name.contains(',')
                        || name
                            .split('=')
                            .skip(1)
                            .any(|s| !s.starts_with("2C") && !s.starts_with("3D"))
                    {
                        return None;
                    }
                    Some(name.replace("=2C", ",").replace("=3D", "="))
                };
                (authzid, BearerMechanism::OAuthBearer)
            }
            _ => return None,
        };
        if authzid.as_deref().is_some_and(|id| !valid_identity(id)) {
            return None;
        }
        let (scheme, token) = auth?.split_once(' ')?;
        let core = token.trim_end_matches('=');
        if !scheme.eq_ignore_ascii_case("Bearer")
            || core.is_empty()
            || !core
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b"-._~+/".contains(&b))
        {
            return None;
        }
        Some(Self {
            authzid,
            token,
            mechanism,
        })
    }

    pub async fn verify(&self, verifier: Option<&dyn OAuthVerifier>) -> Option<OAuthIdentity> {
        let identity = verifier?.verify(self.token).await?;
        if identity.user_id <= 0
            || !valid_identity(&identity.email)
            || self
                .authzid
                .as_ref()
                .is_some_and(|id| !id.eq_ignore_ascii_case(&identity.email))
        {
            return None;
        }
        Some(identity)
    }
}

fn valid_port(value: &str) -> bool {
    !value.is_empty()
        && value.bytes().all(|b| b.is_ascii_digit())
        && value.parse::<u16>().is_ok_and(|port| port >= 1)
}

fn valid_identity(value: &str) -> bool {
    !value.is_empty()
        && value.len() <= 512
        && !value.chars().any(|c| c.is_control() || c.is_whitespace())
}

#[cfg(test)]
mod tests {
    use super::*;

    struct Verified;

    impl OAuthVerifier for Verified {
        fn verify<'a>(&'a self, token: &'a str) -> BoxFuture<'a, Option<OAuthIdentity>> {
            Box::pin(async move {
                (token == "sample").then(|| OAuthIdentity {
                    user_id: 42,
                    email: "u@example.test".into(),
                })
            })
        }
    }

    #[tokio::test]
    async fn both_mechanisms_require_verification_and_bind_the_authorization_identity() {
        for (mechanism, frame) in [
            ("XOAUTH2", "user=u@example.test\x01auth=Bearer sample\x01\x01"),
            ("OAUTHBEARER", "n,a=u@example.test,\x01host=mail.example.test\x01port=587\x01auth=Bearer sample\x01\x01"),
            ("OAUTHBEARER", "n,,\x01auth=Bearer sample\x01\x01"),
        ] {
            let bearer = Bearer::parse(mechanism, frame.as_bytes()).unwrap();
            assert!(bearer.verify(None).await.is_none());
            assert_eq!(bearer.verify(Some(&Verified)).await.unwrap().user_id, 42);
        }
        let mismatch = Bearer::parse(
            "XOAUTH2",
            b"user=v@example.test\x01auth=Bearer sample\x01\x01",
        )
        .unwrap();
        assert!(mismatch.verify(Some(&Verified)).await.is_none());
    }

    #[test]
    fn oauthbearer_port_is_a_nonzero_decimal_u16() {
        for port in ["1", "465", "587", "2525", "65535"] {
            let frame = format!("n,,\x01port={port}\x01auth=Bearer abc\x01\x01");
            assert!(Bearer::parse("OAUTHBEARER", frame.as_bytes()).is_some());
        }
        for port in ["", "0", "+587", "-1", "58a", " 587", "65536"] {
            let frame = format!("n,,\x01port={port}\x01auth=Bearer abc\x01\x01");
            assert!(Bearer::parse("OAUTHBEARER", frame.as_bytes()).is_none());
        }
    }

    #[test]
    fn oauthbearer_fields_require_printable_ascii() {
        for field in ["host=mail.example", "extra= !~"] {
            let frame = format!("n,,\x01{field}\x01auth=Bearer abc\x01\x01");
            assert!(Bearer::parse("OAUTHBEARER", frame.as_bytes()).is_some());
        }
        for field in [
            "host=",
            "host=a b",
            "host=\u{e9}",
            "x=\u{e9}",
            "x=\t",
            "x=\x7f",
        ] {
            let frame = format!("n,,\x01{field}\x01auth=Bearer abc\x01\x01");
            assert!(Bearer::parse("OAUTHBEARER", frame.as_bytes()).is_none());
        }
    }

    #[test]
    fn authorization_identities_are_bounded_in_bytes() {
        let id = "\u{e9}".repeat(256);
        for (mechanism, prefix, suffix) in [("XOAUTH2", "user=", ""), ("OAUTHBEARER", "n,a=", ",")]
        {
            for (name, valid) in [(&id, true), (&format!("{id}a"), false)] {
                let frame = format!("{prefix}{name}{suffix}\x01auth=Bearer abc\x01\x01");
                assert_eq!(Bearer::parse(mechanism, frame.as_bytes()).is_some(), valid);
            }
        }
    }

    #[test]
    fn malformed_sasl_frames_cannot_reach_the_verifier() {
        for data in [
            "n,,\x01auth=Bearer \x01\x01",
            "n,,\x01auth=Bearer abc\x01",
            "n,,\x01auth=Bearer a\x01auth=Bearer b\x01\x01",
            "n,,\x01auth=Basic abc\x01\x01",
            "n,a=bad=00,\x01auth=Bearer abc\x01\x01",
            "n,,\x01auth=Bearer a b\x01\x01",
            "p=tls-unique,,\x01auth=Bearer abc\x01\x01",
        ] {
            assert!(Bearer::parse("OAUTHBEARER", data.as_bytes()).is_none());
        }
        assert!(Bearer::parse("XOAUTH2", b"user=\x01auth=Bearer abc\x01\x01").is_none());
        assert!(Bearer::parse("XOAUTH2", b"user=u\x01auth=Bearer abc\0\x01\x01").is_none());
    }
}
