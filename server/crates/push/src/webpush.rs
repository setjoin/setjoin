use super::*;
use p256::elliptic_curve::sec1::ToSec1Point;
use ring::{
    aead, agreement, hmac,
    rand::{SecureRandom, SystemRandom},
    signature,
};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};

fn expand(key: &[u8], info: &[u8], size: usize) -> Vec<u8> {
    let mut input = info.to_vec();
    input.push(1);
    hmac::sign(&hmac::Key::new(hmac::HMAC_SHA256, key), &input).as_ref()[..size].to_vec()
}
fn extract(salt: &[u8], key: &[u8]) -> Vec<u8> {
    hmac::sign(&hmac::Key::new(hmac::HMAC_SHA256, salt), key)
        .as_ref()
        .to_vec()
}

fn subscription_key<const N: usize>(value: &serde_json::Value) -> Option<[u8; N]> {
    use base64::engine::general_purpose::{URL_SAFE, URL_SAFE_NO_PAD};
    let encoded = value.as_str()?;
    let decoder = if encoded.ends_with('=') {
        URL_SAFE
    } else {
        URL_SAFE_NO_PAD
    };
    let mut key = [0; N];
    (decoder.decode_slice(encoded, &mut key).ok()? == N).then_some(key)
}

pub(crate) fn vapid_subject(value: &str) -> Option<String> {
    if value.chars().any(|c| c.is_control() || c.is_whitespace()) {
        return None;
    }
    let address = match value.split_once(':') {
        Some((scheme, rest)) if scheme.eq_ignore_ascii_case("https") => {
            let authority = rest.strip_prefix("//")?.split(['/', '?', '#']).next()?;
            if authority.is_empty() || authority.contains('@') || rest.contains('\\') {
                return None;
            }
            url::Url::parse(value).ok()?.host_str()?;
            return Some(value.to_owned());
        }
        Some((scheme, rest)) if scheme.eq_ignore_ascii_case("mailto") => rest,
        Some(_) => return None,
        None => value,
    };
    let mailbox = address.split_once('?').map_or(address, |(to, _)| to);
    let (local, domain) = mailbox.split_once('@')?;
    if local.is_empty()
        || domain.is_empty()
        || domain.contains('@')
        || mailbox.contains([':', '/', '\\', '#'])
    {
        return None;
    }
    Some(format!("mailto:{address}"))
}

pub(crate) async fn send(
    private: &[u8],
    subject: &str,
    device: &str,
    payload: &[u8],
) -> Result<(), String> {
    let sub: serde_json::Value =
        serde_json::from_str(device).map_err(|e| format!("webpush subscription: {e}"))?;
    let endpoint = sub["endpoint"].as_str().unwrap_or_default();
    // RFC 8291 section 3.2 requires a 16-octet authentication secret.
    let auth = subscription_key::<16>(&sub["keys"]["auth"])
        .ok_or("webpush send: invalid authentication secret")?;
    let peer =
        subscription_key::<65>(&sub["keys"]["p256dh"]).ok_or("webpush send: invalid public key")?;
    let rng = SystemRandom::new();
    let sender = agreement::EphemeralPrivateKey::generate(&agreement::ECDH_P256, &rng)
        .map_err(|_| "webpush send: could not generate key")?;
    let sender_public = sender
        .compute_public_key()
        .map_err(|_| "webpush send: could not generate key")?;
    let secret = agreement::agree_ephemeral(
        sender,
        &agreement::UnparsedPublicKey::new(&agreement::ECDH_P256, peer.as_slice()),
        |key| key.to_vec(),
    )
    .map_err(|_| "webpush send: invalid public key")?;
    let mut info = b"WebPush: info\0".to_vec();
    info.extend(&peer);
    info.extend(sender_public.as_ref());
    let ikm = expand(&extract(&auth, &secret), &info, 32);
    let mut salt = [0; 16];
    rng.fill(&mut salt)
        .map_err(|_| "webpush send: random generation failed")?;
    let prk = extract(&salt, &ikm);
    let key = expand(&prk, b"Content-Encoding: aes128gcm\0", 16);
    let nonce = expand(&prk, b"Content-Encoding: nonce\0", 12);
    if payload.len() > 3993 {
        return Err("webpush send: payload too large".into());
    }
    let mut body = payload.to_vec();
    body.push(2);
    body.resize(3994, 0);
    let key = aead::LessSafeKey::new(
        aead::UnboundKey::new(&aead::AES_128_GCM, &key)
            .map_err(|_| "webpush send: invalid encryption key")?,
    );
    key.seal_in_place_append_tag(
        aead::Nonce::try_assume_unique_for_key(&nonce)
            .map_err(|_| "webpush send: invalid nonce")?,
        aead::Aad::empty(),
        &mut body,
    )
    .map_err(|_| "webpush send: encryption failed")?;
    let mut encrypted = salt.to_vec();
    encrypted.extend(4096_u32.to_be_bytes());
    encrypted.push(65);
    encrypted.extend(sender_public.as_ref());
    encrypted.extend(body);
    let parsed = url::Url::parse(endpoint).map_err(|e| format!("webpush send: {e}"))?;
    let host = parsed
        .host_str()
        .ok_or("webpush send: missing endpoint host")?;
    // URL parsing can repair a missing authority or silently rewrite a capability.
    let (raw_authority, raw_path) = endpoint
        .split_once(':')
        .and_then(|(_, rest)| rest.strip_prefix("//"))
        .and_then(|rest| rest.split(['?', '#']).next())
        .map(|target| target.split_once('/').unwrap_or((target, "")))
        .unwrap_or_default();
    if !matches!(parsed.scheme(), "http" | "https")
        || raw_authority.is_empty()
        || raw_authority.contains('@')
        || parsed.path().strip_prefix('/') != Some(raw_path)
        || parsed.query() != endpoint.split_once('?').map(|(_, query)| query)
        || endpoint.split('%').skip(1).any(|escape| {
            escape.len() < 2 || !escape.bytes().take(2).all(|b| b.is_ascii_hexdigit())
        })
        || endpoint
            .bytes()
            .any(|b| b.is_ascii_control() || matches!(b, b' ' | b'\\'))
        || parsed.fragment().is_some()
    {
        return Err("webpush send: invalid endpoint".into());
    }
    let authority = parsed[url::Position::BeforeHost..url::Position::AfterPort].to_owned();
    let audience = format!("{}://{authority}", parsed.scheme());
    let vapid = p256::SecretKey::from_slice(private)
        .map_err(|_| "webpush send: invalid VAPID private key")?;
    let public = vapid.public_key().to_sec1_point(false);
    let vapid = signature::EcdsaKeyPair::from_private_key_and_public_key(
        &signature::ECDSA_P256_SHA256_FIXED_SIGNING,
        private,
        public.as_bytes(),
        &rng,
    )
    .map_err(|_| "webpush send: invalid VAPID private key")?;
    use base64::engine::general_purpose::URL_SAFE_NO_PAD;
    let header = URL_SAFE_NO_PAD.encode(br#"{"typ":"JWT","alg":"ES256"}"#);
    let claims = URL_SAFE_NO_PAD
        .encode(serde_json::json!({"aud":audience,"exp":now()+43200,"sub":subject}).to_string());
    let unsigned = format!("{header}.{claims}");
    let sig = vapid
        .sign(&rng, unsigned.as_bytes())
        .map_err(|_| "webpush send: could not sign VAPID")?;
    // RFC 8292 uses the uncompressed signing point, distinct from the record's ECDH key.
    let authorization = format!(
        "vapid t={unsigned}.{}, k={}",
        URL_SAFE_NO_PAD.encode(sig.as_ref()),
        URL_SAFE_NO_PAD.encode(public.as_bytes())
    );
    let denied = || {
        format!(
            "webpush send: Post {:?}: URL is not allowed (must be http/https to a public host)",
            format!("{}://{authority}/[redacted]", parsed.scheme())
        )
    };
    #[cfg(not(feature = "test-loopback"))]
    let test_loopback = false;
    #[cfg(feature = "test-loopback")]
    let test_loopback = env("MAILCTL_TEST_WEBPUSH_LOOPBACK") == "1";
    if parsed.scheme() != "https" && !test_loopback {
        return Err(denied());
    }
    let port = parsed.port_or_known_default().ok_or_else(denied)?;
    let addresses = tokio::net::lookup_host((host.trim_matches(['[', ']']), port))
        .await
        .map_err(|_| denied())?
        .collect::<Vec<_>>();
    if !allowed_peer(parsed.scheme(), &addresses, test_loopback) {
        return Err(denied());
    }
    setjoin_tls::install_default_provider();
    let client = reqwest::Client::builder()
        .no_proxy()
        .redirect(reqwest::redirect::Policy::none())
        .timeout(std::time::Duration::from_secs(30))
        .resolve_to_addrs(host, &addresses)
        .build()
        .map_err(|e| format!("webpush send: {}", scrub(&e.to_string())))?;
    let response = client
        .post(parsed)
        .header("TTL", "60")
        .header("Content-Encoding", "aes128gcm")
        .header("Content-Type", "application/octet-stream")
        .header("Authorization", authorization)
        .body(encrypted)
        .send()
        .await
        .map_err(|e| format!("webpush send: {}", e.without_url()))?;
    let status = response.status().as_u16();
    if matches!(status, 404 | 410) {
        return Err(format!(
            "webpush gone {status}: push: device token no longer registered"
        ));
    }
    if !response.status().is_success() {
        return Err(format!("webpush: HTTP {status}"));
    }
    Ok(())
}
fn allowed_peer(scheme: &str, addresses: &[SocketAddr], test_loopback: bool) -> bool {
    !addresses.is_empty()
        && ((scheme == "https" && addresses.iter().all(|a| !blocked(a.ip())))
            || (test_loopback
                && matches!(scheme, "http" | "https")
                && addresses.iter().all(|a| a.ip().is_loopback())))
}
fn blocked(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(ip) => blocked_v4(ip),
        IpAddr::V6(ip) => {
            if let Some(v4) = ip.to_ipv4_mapped() {
                blocked_v4(v4)
            } else {
                blocked_v6(ip)
            }
        }
    }
}
fn blocked_v4(ip: Ipv4Addr) -> bool {
    if ip.is_private()
        || ip.is_loopback()
        || ip.is_link_local()
        || ip.is_multicast()
        || ip.is_unspecified()
    {
        return true;
    }
    let number = u32::from(ip);
    [
        ("0.0.0.0", 8),
        ("100.64.0.0", 10),
        ("192.0.0.0", 24),
        ("192.0.2.0", 24),
        ("198.51.100.0", 24),
        ("203.0.113.0", 24),
        ("192.31.196.0", 24),
        ("192.52.193.0", 24),
        ("192.88.99.0", 24),
        ("192.175.48.0", 24),
        ("198.18.0.0", 15),
        ("240.0.0.0", 4),
    ]
    .into_iter()
    .any(|(network, bits)| {
        let Ok(base) = network.parse::<Ipv4Addr>() else {
            return true;
        };
        number & (u32::MAX << (32 - bits)) == u32::from(base)
    })
}
fn blocked_v6(ip: Ipv6Addr) -> bool {
    // Only global unicast space. IPv4-mapped addresses were checked separately.
    let [first, second, third, ..] = ip.segments();
    if !(0x2000..=0x3fff).contains(&first) {
        return true;
    }
    matches!(
        (first, second, third),
        (0x2001, 0, _) // Teredo
            | (0x2001, 2, 0) // benchmarking
            | (0x2001, 0x10..=0x2f, _) // ORCHID
            | (0x2001, 0xdb8, _) // documentation
            | (0x2002, _, _) // 6to4
            | (0x3fff, 0..=0x0fff, _) // documentation (RFC 9637)
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn vapid_subject_preserves_contact_uris_and_prefixes_bare_mailboxes_once() {
        let email = "mailto:ops@example.org";
        let https = "https://example.org/contact?team=push";
        for (input, expected) in [
            ("ops@example.org", email),
            (email, email),
            ("MAILTO:ops@example.org", email),
            (https, https),
        ] {
            assert_eq!(vapid_subject(input).as_deref(), Some(expected));
        }
    }

    #[test]
    fn vapid_subject_rejects_ambiguous_or_unsupported_contacts() {
        for input in [
            "mailto:",
            "mailto:mailto:ops@example.org",
            "ops@",
            "ops@@example.org",
            "ops@example.org\n",
            "http://example.org/contact",
            "https:/example.org",
            "https://ops@example.org",
        ] {
            assert_eq!(vapid_subject(input), None);
        }
    }

    #[test]
    fn only_explicit_loopback_peers_can_use_cleartext() {
        let local = SocketAddr::from((Ipv4Addr::LOCALHOST, 80));
        let public = SocketAddr::from(([8, 8, 8, 8], 443));
        assert!(!allowed_peer("http", &[local], false));
        assert!(allowed_peer("http", &[local], true));
        for test_loopback in [false, true] {
            assert!(allowed_peer("https", &[public], test_loopback));
            assert!(!allowed_peer("http", &[public], test_loopback));
            assert!(!allowed_peer("https", &[public, local], test_loopback));
            assert!(!allowed_peer("https", &[], test_loopback));
        }
    }

    #[test]
    fn ipv6_destination_policy_checks_reserved_prefix_boundaries() {
        for address in [
            Ipv6Addr::LOCALHOST,
            Ipv4Addr::LOCALHOST.to_ipv6_mapped(),
            Ipv6Addr::new(0x100, 1, 0, 0, 0, 0, 0, 1),
            Ipv6Addr::new(0x2001, 2, 0, 0, 0, 0, 0, 1),
            Ipv6Addr::new(0x2001, 0xdb8, 0, 0, 0, 0, 0, 1),
            Ipv6Addr::new(0x3fff, 0, 0, 0, 0, 0, 0, 0),
            Ipv6Addr::new(
                0x3fff, 0xfff, 0xffff, 0xffff, 0xffff, 0xffff, 0xffff, 0xffff,
            ),
        ] {
            assert!(blocked(IpAddr::V6(address)));
        }
        assert!(!blocked_v6(Ipv6Addr::new(0x3fff, 0x1000, 0, 0, 0, 0, 0, 0)));
    }
}
