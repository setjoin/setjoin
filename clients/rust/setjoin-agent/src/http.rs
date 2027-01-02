use crate::error::CliError;
use rustls_platform_verifier::ConfigVerifierExt;
use std::io::Read;
use std::sync::Arc;
use std::time::Duration;

pub(crate) const MAX_RESPONSE_BYTES: u64 = 8 * 1024 * 1024;

#[derive(Clone)]
pub struct HttpClient {
    agent: ureq::Agent,
}

#[derive(Debug, Clone)]
pub struct HttpResponse {
    pub status: u16,
    pub content_type: String,
    pub body: Vec<u8>,
}

impl HttpClient {
    pub fn new() -> Result<Self, CliError> {
        let tls = rustls::ClientConfig::with_platform_verifier()
            .map_err(|e| CliError::Tls(format!("platform TLS verifier init failed: {e}")))?;
        let agent = ureq::AgentBuilder::new()
            .tls_config(Arc::new(tls))
            .timeout(Duration::from_secs(60))
            .redirects(0)
            .build();
        Ok(Self { agent })
    }

    pub fn request(
        &self,
        method: &str,
        url: &str,
        headers: &[(&str, &str)],
        body: Option<(&str, &[u8])>,
    ) -> Result<HttpResponse, CliError> {
        let mut req = self.agent.request(method, url);
        for (k, v) in headers {
            req = req.set(k, v);
        }
        let result = match body {
            Some((content_type, bytes)) => {
                req = req.set("Content-Type", content_type);
                req.send_bytes(bytes)
            }
            None => req.call(),
        };

        let resp = match result {
            Ok(r) => r,
            Err(ureq::Error::Status(_code, r)) => r,
            Err(ureq::Error::Transport(t)) => {
                let msg = t.to_string();
                let lower = msg.to_ascii_lowercase();
                if lower.contains("certificate")
                    || lower.contains("unknownissuer")
                    || lower.contains("tls")
                    || lower.contains("handshake")
                {
                    return Err(CliError::Tls(format!(
                        "server certificate not trusted — install organization CA into OS trust store: {msg}"
                    )));
                }
                return Err(CliError::Http(msg));
            }
        };

        let status = resp.status();
        let content_type = resp
            .header("content-type")
            .unwrap_or("")
            .to_ascii_lowercase();
        let mut body_bytes = Vec::new();
        resp.into_reader()
            .take(MAX_RESPONSE_BYTES + 1)
            .read_to_end(&mut body_bytes)?;
        if body_bytes.len() as u64 > MAX_RESPONSE_BYTES {
            return Err(CliError::ResponseTooLarge);
        }

        Ok(HttpResponse {
            status,
            content_type,
            body: body_bytes,
        })
    }
}
