use super::*;

pub(crate) fn identity(path: &str, password: &str) -> Result<Vec<u8>, String> {
    let bytes =
        std::fs::read(path).map_err(|e| format!("apns2 cert: open {path}: {}", io_error(&e)))?;
    if let Some(oid) = mac_oid(&bytes) {
        if oid != "1.3.14.3.2.26" {
            return Err(format!(
                "apns2 cert: pkcs12: unknown digest algorithm: {oid}"
            ));
        }
    }
    let store = p12_keystore::KeyStore::from_pkcs12(
        &bytes,
        password,
        p12_keystore::Pkcs12ImportPolicy::Relaxed,
    )
    .map_err(|e| match e {
        p12_keystore::error::Error::MacError(_) | p12_keystore::error::Error::UnpadError => {
            "apns2 cert: pkcs12: decryption password incorrect".into()
        }
        _ => format!("apns2 cert: pkcs12: {e}"),
    })?;
    let (_, chain) = store
        .private_key_chain()
        .ok_or("apns2 cert: tls: failed to find any PEM data in certificate input")?;
    let mut identity = Vec::new();
    for cert in chain.certs() {
        identity.extend(pem_block("CERTIFICATE", cert.as_der()));
    }
    identity.extend(pem_block("PRIVATE KEY", chain.key().as_der()));
    Ok(identity)
}
fn pem_block(kind: &str, der: &[u8]) -> Vec<u8> {
    use base64::engine::general_purpose::STANDARD;
    let encoded = STANDARD.encode(der);
    let mut text = format!("-----BEGIN {kind}-----\n").into_bytes();
    for line in encoded.as_bytes().chunks(64) {
        text.extend_from_slice(line);
        text.push(b'\n');
    }
    text.extend_from_slice(format!("-----END {kind}-----\n").as_bytes());
    text
}
// This APNs interface accepts PKCS#12 bundles with an outer SHA-1 MAC.
fn mac_oid(data: &[u8]) -> Option<String> {
    let root = fields(data)?;
    let pfx = fields(root.first()?.1)?;
    let mac = fields(pfx.get(2)?.1)?;
    let digest = fields(mac.first()?.1)?;
    let algorithm = fields(digest.first()?.1)?;
    let oid = algorithm.first()?;
    if oid.0 != 6 || oid.1.is_empty() {
        return None;
    }
    let first = u32::from(oid.1[0]);
    let mut numbers = vec![first / 40, first % 40];
    let mut value = 0_u32;
    for byte in &oid.1[1..] {
        value = value.checked_mul(128)?.checked_add(u32::from(byte & 127))?;
        if byte & 128 == 0 {
            numbers.push(value);
            value = 0;
        }
    }
    Some(
        numbers
            .into_iter()
            .map(|n| n.to_string())
            .collect::<Vec<_>>()
            .join("."),
    )
}
fn fields(mut data: &[u8]) -> Option<Vec<(u8, &[u8])>> {
    let mut out = vec![];
    while !data.is_empty() {
        let tag = *data.first()?;
        let first = *data.get(1)?;
        let mut head = 2;
        let length = if first & 128 == 0 {
            usize::from(first)
        } else {
            let n = usize::from(first & 127);
            if n == 0 || n > 4 {
                return None;
            }
            head += n;
            let mut length = 0_usize;
            for byte in data.get(2..head)? {
                length = length.checked_mul(256)?.checked_add(usize::from(*byte))?;
            }
            length
        };
        let end = head.checked_add(length)?;
        out.push((tag, data.get(head..end)?));
        data = data.get(end..)?;
    }
    Some(out)
}

fn valid_device_segment(device: &str) -> bool {
    !matches!(device, "" | "." | "..")
        && device
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.' | b'~'))
}

fn alert_body(payload: &[u8]) -> Result<String, String> {
    use base64::engine::general_purpose::STANDARD;
    const LIMIT: usize = 4096;
    const TOO_LARGE: &str = "apns2 push: payload too large";
    if payload.len() > LIMIT {
        return Err(TOO_LARGE.into());
    }
    let body = serde_json::json!({"aps":{"content-available":1,"mutable-content":1,"alert":{"title":"SetJoin","body":"You have a new notification"}},"data":STANDARD.encode(payload)}).to_string();
    if body.len() > LIMIT {
        return Err(TOO_LARGE.into());
    }
    Ok(body)
}

pub(crate) async fn send(
    identity: &[u8],
    cached: &mut Option<reqwest::Client>,
    bundle: &str,
    production: bool,
    device: &str,
    payload: &[u8],
) -> Result<(), String> {
    if !valid_device_segment(device) {
        return Err("apns2 push: invalid device token".into());
    }
    let body = alert_body(payload)?;
    let host = if production {
        "api.push.apple.com"
    } else {
        "api.sandbox.push.apple.com"
    };
    if cached.is_none() {
        let certificate = reqwest::Identity::from_pem(identity)
            .map_err(|e| format!("apns2 push: {}", scrub(&e.to_string())))?;
        setjoin_tls::install_default_provider();
        let builder = reqwest::Client::builder()
            .identity(certificate)
            .http2_prior_knowledge()
            .no_proxy()
            .redirect(reqwest::redirect::Policy::none())
            .timeout(std::time::Duration::from_secs(60));
        #[cfg(feature = "test-loopback")]
        let builder = if let Some(addr) = std::env::var("MAILCTL_TEST_APNS_ADDR")
            .ok()
            .and_then(|v| v.parse::<std::net::SocketAddr>().ok())
            .filter(|a| a.ip().is_loopback())
        {
            builder.resolve(host, addr)
        } else {
            builder
        };
        *cached = Some(
            builder
                .build()
                .map_err(|e| format!("apns2 push: {}", scrub(&e.to_string())))?,
        );
    }
    let client = cached.as_ref().ok_or("apns2 push: missing client")?;
    let response = client
        .post(format!("https://{host}/3/device/{device}"))
        .header("apns-topic", bundle)
        .header("apns-push-type", "alert")
        .header("apns-priority", "10")
        .header("content-type", "application/json; charset=utf-8")
        .body(body)
        .send()
        .await
        .map_err(|e| format!("apns2 push: {}", scrub(&e.to_string())))?;
    apns_result(response).await
}

async fn apns_result(response: reqwest::Response) -> Result<(), String> {
    if response.status().as_u16() == 200 {
        let _ = provider_body(response).await;
        return Ok(());
    }
    let status = response.status().as_u16();
    let id = response
        .headers()
        .get("apns-id")
        .and_then(|v| v.to_str().ok())
        .unwrap_or_default()
        .to_owned();
    let bytes = provider_body(response).await.unwrap_or_default();
    let body: serde_json::Value = serde_json::from_slice(&bytes).unwrap_or_default();
    let reason = body["reason"].as_str().unwrap_or_default();
    Err(rejection(status, reason, &id))
}

fn rejection(status: u16, reason: &str, id: &str) -> String {
    // Provider fields must never supply the device retirement marker.
    let valid = |s: &str| s.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-');
    let reason = if valid(reason) { reason } else { "Unknown" };
    if status == 410 || (status == 400 && reason == "BadDeviceToken") {
        return format!("apns2 rejected {reason}: push: device token no longer registered");
    }
    if !valid(id) {
        return format!("apns2 rejected: HTTP {status}");
    }
    format!("apns2 rejected: {reason} {id}")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[cfg(feature = "test-loopback")]
    #[test]
    fn success_drains_data_but_stops_at_the_provider_limit() {
        use std::future::Future;
        use std::net::Ipv4Addr;
        use std::task::{Context, Waker};
        use std::time::Duration;
        use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};
        use tokio::net::TcpListener;

        let case = async {
            let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
            let url = format!("http://{}/", listener.local_addr().unwrap());
            setjoin_tls::install_default_provider();
            let client = reqwest::Client::builder().no_proxy().build().unwrap();
            let request = tokio::spawn(client.get(url).send());
            let (stream, _) = listener.accept().await.unwrap();
            let mut peer = BufReader::new(stream);
            let mut headers = String::new();
            while !headers.ends_with("\r\n\r\n") {
                assert_ne!(peer.read_line(&mut headers).await.unwrap(), 0);
            }
            peer.write_all(b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n")
                .await
                .unwrap();
            let mut result = Box::pin(apns_result(request.await.unwrap().unwrap()));
            let mut cx = Context::from_waker(Waker::noop());
            assert!(result.as_mut().poll(&mut cx).is_pending());

            // Withhold the terminating chunk. Only the byte limit should end the drain.
            let drain = tokio::spawn(result);
            let size = PROVIDER_BODY_LIMIT + 1;
            let chunk = format!("{size:x}\r\n{}\r\n", "x".repeat(size));
            peer.write_all(chunk.as_bytes()).await.unwrap();
            assert_eq!(drain.await.unwrap(), Ok(()));
        };
        tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap()
            .block_on(async {
                tokio::time::timeout(Duration::from_secs(10), case)
                    .await
                    .unwrap();
            });
    }

    #[test]
    fn alert_limit_includes_json_and_base64_padding() -> Result<(), String> {
        assert_eq!(alert_body(&[0; 2976])?.len(), 4094);
        assert_eq!(
            alert_body(&[0; 2977]),
            Err("apns2 push: payload too large".into())
        );
        Ok(())
    }

    #[test]
    fn retryable_status_cannot_retire_a_device() {
        for (status, reason) in [(400, "BadDeviceToken"), (410, "Unregistered")] {
            assert_eq!(
                rejection(status, reason, "id"),
                format!("apns2 rejected {reason}: push: device token no longer registered")
            );
            for retry in [429, 500, 503] {
                assert_eq!(
                    rejection(retry, reason, "id"),
                    format!("apns2 rejected: {reason} id")
                );
            }
        }
    }

    #[test]
    fn retryable_response_fields_cannot_supply_the_retirement_marker() {
        let marker = "push: device token no longer registered";
        for (reason, id) in [(marker, "id"), ("ServiceUnavailable", marker)] {
            assert!(!rejection(503, reason, id).contains(marker));
        }
    }

    #[test]
    fn device_must_be_a_single_unchanged_path_segment() {
        assert!(valid_device_segment("0123456789abcdef"));
        for device in [
            "", ".", "..", "a/b", "a\\b", "a?b", "a#b", "%2e", "a\nb", "a ",
        ] {
            assert!(!valid_device_segment(device));
        }
    }
}
