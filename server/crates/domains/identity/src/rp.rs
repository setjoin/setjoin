//! OIDC relying party. External HTTP supplies no user/database authority.
mod link;
pub use link::LinkFlow;
mod listener;
pub use listener::Listener;
mod account;
pub mod oidc_revocation_guard;
use crate::sso_cache::Cache;
pub use account::{Assertion, Federated, Lookup, Resolution};
use base64::{
    engine::general_purpose::{STANDARD, URL_SAFE, URL_SAFE_NO_PAD},
    Engine,
};
use ring::rand::{SecureRandom, SystemRandom};
use serde::Deserialize;
use serde_json::{Map, Value};
use setjoin_pg::AuthDb;
use sha2::{Digest, Sha256, Sha384, Sha512};
use std::{collections::BTreeMap, future::Future, io, pin::Pin, sync::Arc, time::Duration};
use subtle::ConstantTimeEq;

pub type HttpFuture<'a> =
    Pin<Box<dyn Future<Output = Result<http::Response<Vec<u8>>, io::Error>> + Send + 'a>>;
/// The external discovery/JWKS/token boundary; never selects an account or a DB.
pub trait Http: Send + Sync {
    fn send(&self, request: http::Request<Vec<u8>>) -> HttpFuture<'_>;
}
struct PublicDns;
impl reqwest::dns::Resolve for PublicDns {
    fn resolve(&self, name: reqwest::dns::Name) -> reqwest::dns::Resolving {
        let name = name.as_str().to_owned();
        Box::pin(async move {
            let addresses: Vec<_> = tokio::net::lookup_host((name.as_str(), 0))
                .await?
                .filter(|a| !setjoin_authz::ssrf::blocked(a.ip()))
                .collect();
            if addresses.is_empty() {
                return Err(io::Error::new(
                    io::ErrorKind::PermissionDenied,
                    "invalid OIDC destination",
                )
                .into());
            }
            Ok(Box::new(addresses.into_iter()) as reqwest::dns::Addrs)
        })
    }
}
fn oidc_url(raw: &str) -> Option<url::Url> {
    let url = url::Url::parse(raw).ok()?;
    let host = url.host_str()?;
    let (scheme, rest) = raw.split_once("://")?;
    let authority = rest.split(['/', '?', '#']).next()?;
    if !scheme.eq_ignore_ascii_case(url.scheme())
        || authority.is_empty()
        || authority.contains(['@', '\\'])
        || url.fragment().is_some()
    {
        return None;
    }
    match url.scheme() {
        "https" => Some(url),
        "http" if matches!(host, "127.0.0.1" | "[::1]" | "localhost") => {
            // URL normalization maps other spellings (e.g. 127.1) to loopback.
            let original = authority.parse::<http::uri::Authority>().ok()?;
            original.host().eq_ignore_ascii_case(host).then_some(url)
        }
        _ => None,
    }
}

pub struct SafeHttp(reqwest::Client);
impl SafeHttp {
    fn destination(raw: &str) -> Option<url::Url> {
        let url = oidc_url(raw)?;
        // The HTTP loopback exception is only for browser navigation.
        if url.scheme() != "https" {
            return None;
        }
        let blocked = match url.host()? {
            url::Host::Ipv4(ip) => setjoin_authz::ssrf::blocked(ip.into()),
            url::Host::Ipv6(ip) => setjoin_authz::ssrf::blocked(ip.into()),
            url::Host::Domain(name) => name.trim_end_matches('.') == "localhost",
        };
        (!blocked).then_some(url)
    }

    pub fn new() -> Result<Self, String> {
        setjoin_tls::install_default_provider();
        reqwest::Client::builder()
            .no_proxy()
            .redirect(reqwest::redirect::Policy::none())
            .dns_resolver(Arc::new(PublicDns))
            .timeout(Duration::from_secs(10))
            .user_agent("Go-http-client/1.1")
            .build()
            .map(Self)
            .map_err(|e| e.to_string())
    }
}
impl Http for SafeHttp {
    fn send(&self, request: http::Request<Vec<u8>>) -> HttpFuture<'_> {
        Box::pin(async move {
            let url = Self::destination(&request.uri().to_string()).ok_or_else(|| {
                io::Error::new(io::ErrorKind::PermissionDenied, "invalid OIDC destination")
            })?;
            let (parts, data) = request.into_parts();
            let response = self
                .0
                .request(parts.method, url)
                .headers(parts.headers)
                .body(data)
                .send()
                .await
                .map_err(io::Error::other)?;
            let mut result = http::Response::builder().status(response.status());
            *result.headers_mut().unwrap() = response.headers().clone();
            let mut data = Vec::new();
            let mut response = response;
            while let Some(chunk) = response.chunk().await.map_err(io::Error::other)? {
                if data.len() + chunk.len() > MAX_IDP_BODY {
                    return Err(too_large());
                }
                data.extend_from_slice(&chunk);
            }
            result.body(data).map_err(io::Error::other)
        })
    }
}
/// An IdP document (discovery, JWKS, token response) never legitimately
/// approaches this size; security fix (#530, owner-approved 2026-11-06): frozen
/// Go read IdP bodies without a cap, bounded only by its 10 s timeout.
pub const MAX_IDP_BODY: usize = 1 << 20;
fn too_large() -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, "OIDC IdP response too large")
}
#[derive(Clone)]
struct Transport(Arc<dyn Http>);
impl Transport {
    fn capped(&self, request: http::Request<Vec<u8>>) -> HttpFuture<'_> {
        let sent = self.0.send(request);
        Box::pin(async move {
            let response = sent.await?;
            if response.body().len() > MAX_IDP_BODY {
                return Err(too_large());
            }
            Ok(response)
        })
    }
}
#[derive(Clone, Default, serde::Serialize)]
pub struct Mapping {
    pub idp_group: String,
    pub distribution_group_id: Option<i64>,
    pub admin_role: Option<String>,
    pub department_id: Option<i64>,
}
impl<'de> Deserialize<'de> for Mapping {
    fn deserialize<D: serde::Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
        use crate::saml::{ConfigType, GoConfig};
        use serde::de::DeserializeSeed;
        let fields = GoConfig(&[
            ("idp_group", ConfigType::Text),
            ("distribution_group_id", ConfigType::Integer),
            ("admin_role", ConfigType::Text),
            ("department_id", ConfigType::Integer),
        ])
        .deserialize(d)?;
        Ok(Self {
            idp_group: fields
                .get("idp_group")
                .and_then(Value::as_str)
                .unwrap_or_default()
                .to_owned(),
            distribution_group_id: fields.get("distribution_group_id").and_then(Value::as_i64),
            admin_role: fields
                .get("admin_role")
                .and_then(Value::as_str)
                .map(str::to_owned),
            department_id: fields.get("department_id").and_then(Value::as_i64),
        })
    }
}
#[derive(Default, Deserialize)]
#[serde(default)]
struct Config {
    name: String,
    provider_url: String,
    client_id: String,
    client_secret: String,
    redirect_url: String,
    enabled: bool,
    jit_enabled: bool,
    group_claim: String,
    group_mappings: Vec<Mapping>,
}
#[derive(Clone, Default, Deserialize)]
#[serde(default)]
struct Discovery {
    issuer: String,
    authorization_endpoint: String,
    token_endpoint: String,
    jwks_uri: String,
    id_token_signing_alg_values_supported: Option<Vec<String>>,
}
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Alg {
    Rs256,
    Rs384,
    Rs512,
    Ps256,
    Ps384,
    Ps512,
    Es256,
    Es384,
    Es512,
    EdDsa,
}
impl Alg {
    fn parse(name: &str) -> Option<Self> {
        match name {
            "RS256" => Some(Self::Rs256),
            "RS384" => Some(Self::Rs384),
            "RS512" => Some(Self::Rs512),
            "PS256" => Some(Self::Ps256),
            "PS384" => Some(Self::Ps384),
            "PS512" => Some(Self::Ps512),
            "ES256" => Some(Self::Es256),
            "ES384" => Some(Self::Es384),
            "ES512" => Some(Self::Es512),
            "EdDSA" => Some(Self::EdDsa),
            _ => None,
        }
    }
    fn as_str(self) -> &'static str {
        match self {
            Self::Rs256 => "RS256",
            Self::Rs384 => "RS384",
            Self::Rs512 => "RS512",
            Self::Ps256 => "PS256",
            Self::Ps384 => "PS384",
            Self::Ps512 => "PS512",
            Self::Es256 => "ES256",
            Self::Es384 => "ES384",
            Self::Es512 => "ES512",
            Self::EdDsa => "EdDSA",
        }
    }
}
/// ID-token algorithms the provider may sign with: the discovery list (RS256
/// when absent, OIDC Discovery 3), asymmetric only. A public-key verifier must
/// never be steered to HMAC or `none` (security fix #530).
pub fn id_token_algs(advertised: Option<&[String]>) -> Vec<Alg> {
    let default = ["RS256".to_owned()];
    advertised
        .unwrap_or(&default)
        .iter()
        .filter_map(|name| Alg::parse(name))
        .collect()
}
#[derive(Clone)]
enum JwkKey {
    Rsa { n: Vec<u8>, e: Vec<u8> },
    EcP256 { x: Vec<u8>, y: Vec<u8> },
    EcP384 { x: Vec<u8>, y: Vec<u8> },
    EcP521 { x: Vec<u8>, y: Vec<u8> },
    Ed25519 { x: Vec<u8> },
}
#[derive(Clone)]
struct Jwk {
    kid: Option<String>,
    alg: Option<String>,
    key: JwkKey,
}
impl Jwk {
    fn compatible(&self, alg: Alg) -> bool {
        if let Some(ref k_alg) = self.alg {
            if k_alg != alg.as_str() {
                return false;
            }
        }
        matches!(
            (alg, &self.key),
            (
                Alg::Rs256 | Alg::Rs384 | Alg::Rs512 | Alg::Ps256 | Alg::Ps384 | Alg::Ps512,
                JwkKey::Rsa { .. },
            ) | (Alg::Es256, JwkKey::EcP256 { .. })
                | (Alg::Es384, JwkKey::EcP384 { .. })
                | (Alg::Es512, JwkKey::EcP521 { .. })
                | (Alg::EdDsa, JwkKey::Ed25519 { .. })
        )
    }
    fn verify(&self, alg: Alg, input: &[u8], sig: &[u8]) -> Result<(), ()> {
        use ring::signature::{
            RsaPublicKeyComponents, UnparsedPublicKey, ECDSA_P256_SHA256_FIXED,
            ECDSA_P384_SHA384_FIXED, ED25519, RSA_PKCS1_2048_8192_SHA256,
            RSA_PKCS1_2048_8192_SHA384, RSA_PKCS1_2048_8192_SHA512, RSA_PSS_2048_8192_SHA256,
            RSA_PSS_2048_8192_SHA384, RSA_PSS_2048_8192_SHA512,
        };
        match (alg, &self.key) {
            (Alg::Rs256, JwkKey::Rsa { n, e }) => RsaPublicKeyComponents { n, e }
                .verify(&RSA_PKCS1_2048_8192_SHA256, input, sig)
                .map_err(|_| ()),
            (Alg::Rs384, JwkKey::Rsa { n, e }) => RsaPublicKeyComponents { n, e }
                .verify(&RSA_PKCS1_2048_8192_SHA384, input, sig)
                .map_err(|_| ()),
            (Alg::Rs512, JwkKey::Rsa { n, e }) => RsaPublicKeyComponents { n, e }
                .verify(&RSA_PKCS1_2048_8192_SHA512, input, sig)
                .map_err(|_| ()),
            (Alg::Ps256, JwkKey::Rsa { n, e }) => RsaPublicKeyComponents { n, e }
                .verify(&RSA_PSS_2048_8192_SHA256, input, sig)
                .map_err(|_| ()),
            (Alg::Ps384, JwkKey::Rsa { n, e }) => RsaPublicKeyComponents { n, e }
                .verify(&RSA_PSS_2048_8192_SHA384, input, sig)
                .map_err(|_| ()),
            (Alg::Ps512, JwkKey::Rsa { n, e }) => RsaPublicKeyComponents { n, e }
                .verify(&RSA_PSS_2048_8192_SHA512, input, sig)
                .map_err(|_| ()),
            (Alg::Es256, JwkKey::EcP256 { x, y }) => {
                if sig.len() != 64 {
                    return Err(());
                }
                let mut sec1 = Vec::with_capacity(65);
                sec1.push(0x04);
                sec1.extend_from_slice(x);
                sec1.extend_from_slice(y);
                UnparsedPublicKey::new(&ECDSA_P256_SHA256_FIXED, &sec1)
                    .verify(input, sig)
                    .map_err(|_| ())
            }
            (Alg::Es384, JwkKey::EcP384 { x, y }) => {
                if sig.len() != 96 {
                    return Err(());
                }
                let mut sec1 = Vec::with_capacity(97);
                sec1.push(0x04);
                sec1.extend_from_slice(x);
                sec1.extend_from_slice(y);
                UnparsedPublicKey::new(&ECDSA_P384_SHA384_FIXED, &sec1)
                    .verify(input, sig)
                    .map_err(|_| ())
            }
            (Alg::Es512, JwkKey::EcP521 { x, y }) => {
                use p521::ecdsa::{signature::Verifier, Signature, VerifyingKey};
                if sig.len() != 132 {
                    return Err(());
                }
                let mut sec1 = Vec::with_capacity(133);
                sec1.push(0x04);
                sec1.extend_from_slice(x);
                sec1.extend_from_slice(y);
                let vk = VerifyingKey::from_sec1_bytes(&sec1).map_err(|_| ())?;
                let sig = Signature::from_slice(sig).map_err(|_| ())?;
                vk.verify(input, &sig).map_err(|_| ())
            }
            (Alg::EdDsa, JwkKey::Ed25519 { x }) => {
                if sig.len() != 64 {
                    return Err(());
                }
                UnparsedPublicKey::new(&ED25519, x)
                    .verify(input, sig)
                    .map_err(|_| ())
            }
            _ => Err(()),
        }
    }
}
fn parse_jwks(bytes: &[u8]) -> Result<Vec<Jwk>, String> {
    let doc: Value = serde_json::from_slice(bytes).map_err(|_| "invalid JWKS JSON".to_owned())?;
    let keys = doc
        .get("keys")
        .and_then(Value::as_array)
        .ok_or_else(|| "JWKS missing keys array".to_owned())?;
    let mut out = Vec::new();
    for item in keys {
        let Some(obj) = item.as_object() else {
            continue;
        };
        if let Some(use_val) = obj.get("use").filter(|v| !v.is_null()) {
            if use_val.as_str() != Some("sig") {
                continue;
            }
        }
        if let Some(ops) = obj.get("key_ops").filter(|v| !v.is_null()) {
            let Some(arr) = ops.as_array() else {
                continue;
            };
            if !arr.iter().any(|v| v.as_str() == Some("verify")) {
                continue;
            }
        }
        let kid = match obj.get("kid").filter(|v| !v.is_null()) {
            None => None,
            Some(v) => match v.as_str() {
                Some(s) => Some(s.to_owned()),
                None => continue,
            },
        };
        let alg = match obj.get("alg").filter(|v| !v.is_null()) {
            None => None,
            Some(v) => match v.as_str() {
                Some(s) => Some(s.to_owned()),
                None => continue,
            },
        };
        let Some(kty) = obj.get("kty").and_then(Value::as_str) else {
            continue;
        };
        let key = match kty {
            "RSA" => {
                let Some(n) = obj
                    .get("n")
                    .and_then(Value::as_str)
                    .and_then(|s| URL_SAFE_NO_PAD.decode(s).ok())
                    .filter(|b| !b.is_empty())
                else {
                    continue;
                };
                let Some(e) = obj
                    .get("e")
                    .and_then(Value::as_str)
                    .and_then(|s| URL_SAFE_NO_PAD.decode(s).ok())
                    .filter(|b| !b.is_empty())
                else {
                    continue;
                };
                JwkKey::Rsa { n, e }
            }
            "EC" => {
                let Some(crv) = obj.get("crv").and_then(Value::as_str) else {
                    continue;
                };
                let expected_len = match crv {
                    "P-256" => 32,
                    "P-384" => 48,
                    "P-521" => 66,
                    _ => continue,
                };
                let Some(x) = obj
                    .get("x")
                    .and_then(Value::as_str)
                    .and_then(|s| URL_SAFE_NO_PAD.decode(s).ok())
                    .filter(|b| b.len() == expected_len)
                else {
                    continue;
                };
                let Some(y) = obj
                    .get("y")
                    .and_then(Value::as_str)
                    .and_then(|s| URL_SAFE_NO_PAD.decode(s).ok())
                    .filter(|b| b.len() == expected_len)
                else {
                    continue;
                };
                match crv {
                    "P-256" => JwkKey::EcP256 { x, y },
                    "P-384" => JwkKey::EcP384 { x, y },
                    "P-521" => JwkKey::EcP521 { x, y },
                    _ => unreachable!(),
                }
            }
            "OKP" => {
                if obj.get("crv").and_then(Value::as_str) != Some("Ed25519") {
                    continue;
                }
                let Some(x) = obj
                    .get("x")
                    .and_then(Value::as_str)
                    .and_then(|s| URL_SAFE_NO_PAD.decode(s).ok())
                    .filter(|b| b.len() == 32)
                else {
                    continue;
                };
                JwkKey::Ed25519 { x }
            }
            _ => continue,
        };
        out.push(Jwk { kid, alg, key });
    }
    Ok(out)
}
pub struct Provider {
    config: Config,
    discovery: Discovery,
    algs: Vec<Alg>,
    transport: Transport,
    keys: tokio::sync::Mutex<Vec<Jwk>>,
    auth_style: std::sync::atomic::AtomicU8,
}
impl Provider {
    pub fn key(&self) -> String {
        format!("oidc:{}", self.config.name)
    }
    pub fn jit(&self) -> bool {
        self.config.jit_enabled
    }
    pub fn redirect_uri(&self) -> &str {
        &self.config.redirect_url
    }
    /// PKCE S256 generation/challenge and authorization request shape.
    pub fn authorization(&self) -> Result<Authorization, String> {
        let mut state = [0u8; 16];
        let mut nonce = [0u8; 16];
        let mut verifier_bytes = [0u8; 32];
        let rng = SystemRandom::new();
        rng.fill(&mut state).map_err(|_| "state RNG failed")?;
        rng.fill(&mut nonce).map_err(|_| "nonce RNG failed")?;
        rng.fill(&mut verifier_bytes)
            .map_err(|_| "verifier RNG failed")?;
        let state = URL_SAFE.encode(state);
        let nonce = URL_SAFE.encode(nonce);
        let verifier = URL_SAFE_NO_PAD.encode(verifier_bytes);
        let challenge = URL_SAFE_NO_PAD.encode(Sha256::digest(verifier.as_bytes()));

        let mut url = oidc_url(&self.discovery.authorization_endpoint)
            .ok_or("invalid OIDC authorization endpoint")?;
        let mut pairs: Vec<(String, String)> = url
            .query_pairs()
            .map(|(k, v)| (k.into_owned(), v.into_owned()))
            .collect();
        let endpoint_len = pairs.len();
        pairs.push(("response_type".into(), "code".into()));
        pairs.push(("client_id".into(), self.config.client_id.clone()));
        pairs.push(("state".into(), state.clone()));
        pairs.push(("nonce".into(), nonce.clone()));
        pairs.push(("scope".into(), "openid email profile groups".into()));
        pairs.push(("code_challenge".into(), challenge));
        pairs.push(("code_challenge_method".into(), "S256".into()));
        if !self.config.redirect_url.is_empty() {
            pairs.push(("redirect_uri".into(), self.config.redirect_url.clone()));
        }
        let (endpoint, request) = pairs.split_at(endpoint_len);
        if endpoint
            .iter()
            .any(|(name, _)| request.iter().any(|(key, _)| key == name))
        {
            return Err("duplicate OIDC authorization parameter".into());
        }
        pairs.sort_by(|a, b| a.0.cmp(&b.0));
        let query = form_urlencoded::Serializer::new(String::new())
            .extend_pairs(pairs)
            .finish();
        url.set_query(Some(&query));
        Ok(Authorization {
            url: url.into(),
            state,
            nonce,
            verifier,
            provider: self.config.name.clone(),
        })
    }
}
pub struct Authorization {
    pub url: String,
    pub state: String,
    pub nonce: String,
    pub verifier: String,
    pub provider: String,
}
pub struct Registry {
    exec: AuthDb,
    master: Vec<u8>,
    transport: Transport,
    providers: Cache<Provider>,
}

fn valid_redirect_url(raw: &str) -> bool {
    raw.is_empty() || oidc_url(raw).is_some()
}

impl Registry {
    pub async fn load(exec: AuthDb, master: &[u8], http: Arc<dyn Http>) -> Arc<Self> {
        let registry = Arc::new(Self {
            exec,
            master: master.to_vec(),
            transport: Transport(http),
            providers: Cache::default(),
        });
        if let Err(error) = registry.reload().await {
            eprintln!("OIDC reload failed: {error}");
        }
        registry
    }
    pub fn provider(&self, name: &str) -> Option<Arc<Provider>> {
        self.providers.get(name)
    }
    pub fn provider_names(&self) -> Vec<String> {
        self.providers.keys()
    }
    pub fn single_provider(&self) -> Option<Arc<Provider>> {
        self.providers.single()
    }
    /// Reload the registry. A watched registry requires a complete, live snapshot.
    pub fn reload(&self) -> impl Future<Output = Result<(), String>> + '_ {
        self.providers.reload(self.load_providers())
    }

    async fn load_providers(
        &self,
    ) -> Result<(BTreeMap<String, Arc<Provider>>, Vec<String>), String> {
        let rows = self
            .exec
            .read_contract(&crate::sql::RP_L327, &[])
            .await
            .map_err(|error| error.message)?;
        let mut providers = BTreeMap::new();
        let mut errors = Vec::new();
        for row in rows {
            let Ok(key) = row.try_get::<_, String>(0) else {
                errors.push("<unknown provider>: invalid provider configuration row".into());
                continue;
            };
            let Ok(raw) = row.try_get::<_, String>(1) else {
                errors.push(format!("{key}: invalid provider configuration row"));
                continue;
            };
            let load = async {
                let mut config: Config = serde_json::from_str(&raw)
                    .map_err(|_| "invalid provider configuration".to_owned())?;
                if !config.enabled {
                    return Ok(None);
                }
                config.client_secret = open_secret(&config.client_secret, &self.master)?;
                let provider_key = format!("oidc:{}", config.name);
                if !(3..=255).contains(&provider_key.len())
                    || provider_key.trim() != provider_key
                    || provider_key.chars().any(|c| c < ' ' || c == '\u{7f}')
                    || config.group_mappings.len() > 100
                    || config.group_mappings.iter().any(|m| {
                        m.idp_group.trim().is_empty()
                            || m.idp_group.len() > 1024
                            || m.idp_group.chars().any(char::is_control)
                    })
                {
                    return Err("invalid provider name or group mappings".into());
                }
                let issuer =
                    url::Url::parse(&config.provider_url).map_err(|_| "invalid issuer URL")?;
                if issuer.scheme() != "https" || issuer.host_str().is_none() {
                    return Err("OIDC discovery requires https".into());
                }
                if !valid_redirect_url(&config.redirect_url) {
                    return Err("invalid OIDC redirect URL".into());
                }
                let request = http::Request::builder()
                    .uri(format!(
                        "{}/.well-known/openid-configuration",
                        config
                            .provider_url
                            .strip_suffix('/')
                            .unwrap_or(&config.provider_url)
                    ))
                    .body(Vec::new())
                    .map_err(|e| e.to_string())?;
                let response = self
                    .transport
                    .capped(request)
                    .await
                    .map_err(|e| e.to_string())?;
                if response.status() != 200 {
                    return Err("OIDC discovery failed".into());
                }
                let discovery: Discovery = serde_json::from_slice(response.body())
                    .map_err(|_| "invalid discovery document")?;
                if discovery.issuer != config.provider_url {
                    return Err("discovery issuer mismatch".into());
                }
                if oidc_url(&discovery.authorization_endpoint).is_none() {
                    return Err("invalid OIDC authorization endpoint".into());
                }

                if [&discovery.token_endpoint, &discovery.jwks_uri]
                    .iter()
                    .any(|u| {
                        !url::Url::parse(u)
                            .is_ok_and(|u| u.host_str().is_some() && u.scheme() == "https")
                    })
                {
                    return Err("OIDC discovery endpoints require https".into());
                }
                let algs =
                    id_token_algs(discovery.id_token_signing_alg_values_supported.as_deref());
                if algs.is_empty() {
                    return Err("OIDC provider advertises no asymmetric ID token algorithm".into());
                }
                Ok::<_, String>(Some(Provider {
                    config,
                    discovery,
                    algs,
                    transport: self.transport.clone(),
                    keys: tokio::sync::Mutex::new(Vec::new()),
                    auth_style: std::sync::atomic::AtomicU8::new(0),
                }))
            }
            .await;
            match load {
                Ok(Some(provider)) => {
                    providers.insert(provider.config.name.clone(), Arc::new(provider));
                }
                Ok(None) => {}
                Err(error) => errors.push(format!("{key}: {error}")),
            }
        }
        Ok((providers, errors))
    }
}
fn open_secret(raw: &str, master: &[u8]) -> Result<String, String> {
    if raw.is_empty() {
        return Ok(String::new());
    }
    let envelope = decode_secret(raw).ok_or("client secret is not sealed")?;
    String::from_utf8(
        setjoin_config_secret::open_column(&envelope, master)
            .map_err(|_| "client secret decryption failed")?,
    )
    .map_err(|_| "client secret is not UTF-8".into())
}

fn decode_secret(raw: &str) -> Option<Vec<u8>> {
    use base64::engine::{DecodePaddingMode, GeneralPurpose, GeneralPurposeConfig};
    let clean = raw.replace(['\r', '\n'], "");
    let unpadded = GeneralPurpose::new(
        &base64::alphabet::URL_SAFE,
        GeneralPurposeConfig::new()
            .with_decode_allow_trailing_bits(true)
            .with_decode_padding_mode(DecodePaddingMode::RequireNone),
    );
    let standard = GeneralPurpose::new(
        &base64::alphabet::STANDARD,
        GeneralPurposeConfig::new().with_decode_allow_trailing_bits(true),
    );
    unpadded
        .decode(&clean)
        .or_else(|_| standard.decode(&clean))
        .ok()
}

/// Strict same-origin return path allowlist for post-SSO browser redirects (#331).
pub fn safe_return_to(raw: &str) -> Option<String> {
    if raw.is_empty()
        || raw.len() > 512
        || !raw.starts_with('/')
        || raw.starts_with("//")
        || raw.contains('\\')
        || raw.bytes().any(|b| !(0x20..0x7f).contains(&b))
    {
        return None;
    }
    let base = url::Url::parse("https://setjoin.invalid").ok()?;
    let joined = base.join(raw).ok()?;
    if joined.origin() != base.origin() {
        return None;
    }
    if joined.path().starts_with("/auth/oidc/") && joined.path() != "/auth/oidc/op/complete" {
        return None;
    }
    Some(raw.to_owned())
}

/// RFC7636 grammar, before any provider lookup or network request (frozen Go).
pub fn valid_verifier(value: &str) -> bool {
    (43..=128).contains(&value.len())
        && value
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b"-._~".contains(&b))
}

/// Cryptographically verified provider claims; no user writes accept this type.
/// The callback still owes its flow nonce and email/group validation.
pub struct VerifiedClaims {
    raw: Value,
    email_verified: bool,
}
impl VerifiedClaims {
    pub fn nonce_matches(&self, cookie: Option<&str>) -> bool {
        // An empty cookie against a nonce-less token used to agree (security fix #530).
        let claim = self.raw["nonce"].as_str().unwrap_or("");
        cookie.is_some_and(|cookie| !cookie.is_empty() && cookie == claim)
    }
    pub fn email_verified(&self) -> bool {
        self.email_verified
    }
}

enum KeyError {
    NoMatchingKey,
    AmbiguousKeyId,
    InvalidSignature,
}

struct ParsedIdToken {
    alg: Alg,
    kid: Option<String>,
    signing_input: Vec<u8>,
    signature: Vec<u8>,
    claims: Value,
}

fn ensure_optional_string(obj: &Map<String, Value>, key: &str) -> Result<Option<String>, String> {
    match obj.get(key) {
        None | Some(Value::Null) => Ok(None),
        Some(Value::String(s)) => Ok(Some(s.clone())),
        Some(_) => Err("invalid ID token".into()),
    }
}

fn parse_and_precheck_id_token(
    wire: &str,
    config: &Config,
    algs: &[Alg],
) -> Result<ParsedIdToken, String> {
    let mut parts = wire.split('.');
    let Some(hdr_b64) = parts.next() else {
        return Err("invalid ID token".into());
    };
    let Some(pay_b64) = parts.next() else {
        return Err("invalid ID token".into());
    };
    let Some(sig_b64) = parts.next() else {
        return Err("invalid ID token".into());
    };
    if parts.next().is_some() {
        return Err("invalid ID token".into());
    }
    let hdr_bytes = URL_SAFE_NO_PAD
        .decode(hdr_b64)
        .map_err(|_| "invalid ID token")?;
    let pay_bytes = URL_SAFE_NO_PAD
        .decode(pay_b64)
        .map_err(|_| "invalid ID token")?;
    let sig_bytes = URL_SAFE_NO_PAD
        .decode(sig_b64)
        .map_err(|_| "invalid ID token")?;

    let header: Map<String, Value> =
        serde_json::from_slice(&hdr_bytes).map_err(|_| "invalid ID token")?;
    if header.contains_key("enc")
        || header.contains_key("jwk")
        || header.get("crit").is_some_and(|v| !v.is_null())
    {
        return Err("invalid ID token header".into());
    }
    ensure_optional_string(&header, "typ")?;
    let kid = ensure_optional_string(&header, "kid")?;
    let alg_name = header
        .get("alg")
        .and_then(Value::as_str)
        .ok_or("invalid ID token algorithm")?;
    let alg = Alg::parse(alg_name).ok_or("unsupported ID token algorithm")?;
    if !algs.contains(&alg) {
        return Err("unpinned ID token algorithm".into());
    }

    let raw: Value = serde_json::from_slice(&pay_bytes).map_err(|_| "invalid ID token")?;
    let obj = raw.as_object().ok_or("invalid ID token")?;
    if obj.get("iss").and_then(Value::as_str) != Some(config.provider_url.as_str()) {
        return Err("invalid ID token issuer".into());
    }
    if obj
        .get("sub")
        .and_then(Value::as_str)
        .is_none_or(str::is_empty)
    {
        return Err("missing ID token subject".into());
    }
    let (aud_matches, aud_multi) = match obj.get("aud") {
        Some(Value::String(s)) => (s == &config.client_id, false),
        Some(Value::Array(arr)) => {
            if !arr.iter().all(Value::is_string) {
                return Err("invalid ID token audience".into());
            }
            let has = arr
                .iter()
                .filter_map(Value::as_str)
                .any(|s| s == config.client_id);
            (has, arr.len() > 1)
        }
        _ => return Err("invalid ID token audience".into()),
    };
    if !aud_matches {
        return Err("invalid ID token audience".into());
    }
    let azp = ensure_optional_string(obj, "azp")?;
    if aud_multi && azp.as_deref().is_none_or(str::is_empty) {
        return Err("invalid authorized party".into());
    }
    if let Some(ref azp) = azp {
        if azp.is_empty() || azp != &config.client_id {
            return Err("invalid authorized party".into());
        }
    }
    ensure_optional_string(obj, "nonce")?;
    if obj
        .get("at_hash")
        .is_some_and(|v| v.as_str().is_none_or(str::is_empty))
    {
        return Err("invalid access token hash".into());
    }

    Ok(ParsedIdToken {
        alg,
        kid,
        signing_input: format!("{hdr_b64}.{pay_b64}").into_bytes(),
        signature: sig_bytes,
        claims: raw,
    })
}

fn verify_signature_with_keys(parsed: &ParsedIdToken, keys: &[Jwk]) -> Result<(), KeyError> {
    let matches: Vec<&Jwk> = keys
        .iter()
        .filter(|k| {
            parsed
                .kid
                .as_deref()
                .is_none_or(|kid| k.kid.as_deref() == Some(kid))
        })
        .filter(|k| k.compatible(parsed.alg))
        .collect();
    if matches.is_empty() {
        return Err(KeyError::NoMatchingKey);
    }
    if matches.len() > 1 {
        return Err(KeyError::AmbiguousKeyId);
    }
    matches[0]
        .verify(parsed.alg, &parsed.signing_input, &parsed.signature)
        .map_err(|_| KeyError::InvalidSignature)
}

fn finite_number(obj: &Map<String, Value>, key: &str) -> Result<Option<f64>, String> {
    match obj.get(key) {
        None | Some(Value::Null) => Ok(None),
        Some(v) => v
            .as_f64()
            .filter(|n| n.is_finite())
            .map(Some)
            .ok_or_else(|| format!("invalid {key} claim")),
    }
}

fn compute_at_hash(alg: Alg, access_token: &str) -> String {
    let bytes = access_token.as_bytes();
    match alg {
        Alg::Rs256 | Alg::Ps256 | Alg::Es256 => {
            let d = Sha256::digest(bytes);
            URL_SAFE_NO_PAD.encode(&d[..16])
        }
        Alg::Rs384 | Alg::Ps384 | Alg::Es384 => {
            let d = Sha384::digest(bytes);
            URL_SAFE_NO_PAD.encode(&d[..24])
        }
        Alg::Rs512 | Alg::Ps512 | Alg::Es512 | Alg::EdDsa => {
            let d = Sha512::digest(bytes);
            URL_SAFE_NO_PAD.encode(&d[..32])
        }
    }
}

fn verify_claims(parsed: &ParsedIdToken, access_token: &str, now_f64: f64) -> Result<bool, String> {
    let obj = parsed.claims.as_object().ok_or("invalid ID token")?;
    let exp = finite_number(obj, "exp")?.ok_or("missing exp claim")?;
    if exp <= now_f64 + 1.0 {
        return Err("ID token expired".into());
    }
    let iat = finite_number(obj, "iat")?.ok_or("missing iat claim")?;
    if iat > (now_f64 + 1.0).round() {
        return Err("ID token issued in the future".into());
    }
    if let Some(nbf) = finite_number(obj, "nbf")? {
        if nbf > now_f64 + 1.0 {
            return Err("ID token not yet valid".into());
        }
    }
    let email_verified = match obj.get("email_verified") {
        None | Some(Value::Null) => false,
        Some(Value::Bool(b)) => *b,
        Some(Value::String(s)) if s == "true" => true,
        Some(Value::String(s)) if s == "false" => false,
        Some(_) => return Err("invalid email_verified claim".into()),
    };
    if let Some(expected) = obj.get("at_hash").and_then(Value::as_str) {
        if access_token.is_empty() {
            return Err("missing access token for at_hash".into());
        }
        let actual = compute_at_hash(parsed.alg, access_token);
        if !bool::from(actual.as_bytes().ct_eq(expected.as_bytes())) {
            return Err("invalid access token hash".into());
        }
    }
    Ok(email_verified)
}

impl Provider {
    async fn token_request(
        &self,
        code: &str,
        verifier: &str,
        post: bool,
    ) -> Result<(String, String), String> {
        let mut form: Vec<(&str, &str)> = vec![
            ("grant_type", "authorization_code"),
            ("code", code),
            ("code_verifier", verifier),
        ];
        if !self.config.redirect_url.is_empty() {
            form.push(("redirect_uri", &self.config.redirect_url));
        }
        if post {
            form.push(("client_id", &self.config.client_id));
            if !self.config.client_secret.is_empty() {
                form.push(("client_secret", &self.config.client_secret));
            }
        }
        let body = form_urlencoded::Serializer::new(String::new())
            .extend_pairs(form)
            .finish()
            .into_bytes();
        let mut builder = http::Request::builder()
            .method(http::Method::POST)
            .uri(&self.discovery.token_endpoint)
            .header("content-type", "application/x-www-form-urlencoded")
            .header("accept", "application/json");
        if !post {
            let enc = |s: &str| form_urlencoded::byte_serialize(s.as_bytes()).collect::<String>();
            let creds = format!(
                "{}:{}",
                enc(&self.config.client_id),
                enc(&self.config.client_secret)
            );
            builder = builder.header("authorization", format!("Basic {}", STANDARD.encode(creds)));
        }
        let req = builder
            .body(body)
            .map_err(|_| "OIDC token exchange failed".to_owned())?;
        let response = self
            .transport
            .capped(req)
            .await
            .map_err(|_| "OIDC token exchange failed".to_owned())?;
        if response.status() != 200 {
            return Err("OIDC token exchange failed".into());
        }
        let doc: Value = serde_json::from_slice(response.body())
            .map_err(|_| "OIDC token exchange failed".to_owned())?;
        let obj = doc
            .as_object()
            .ok_or_else(|| "OIDC token exchange failed".to_owned())?;
        if obj.get("error").is_some_and(|e| !e.is_null()) {
            return Err("OIDC token exchange failed".into());
        }
        if !obj
            .get("token_type")
            .and_then(Value::as_str)
            .is_some_and(|t| t.eq_ignore_ascii_case("bearer"))
        {
            return Err("OIDC token exchange failed".into());
        }
        let access_token = obj
            .get("access_token")
            .and_then(Value::as_str)
            .ok_or_else(|| "OIDC token exchange failed".to_owned())?
            .to_owned();
        let id_token = obj
            .get("id_token")
            .and_then(Value::as_str)
            .filter(|s| !s.is_empty())
            .ok_or_else(|| "missing ID token".to_owned())?
            .to_owned();
        Ok((id_token, access_token))
    }

    pub async fn exchange(&self, code: &str, verifier: &str) -> Result<VerifiedClaims, String> {
        if !valid_verifier(verifier) {
            return Err("invalid verifier".into());
        }
        let style = self.auth_style.load(std::sync::atomic::Ordering::Relaxed);
        let ((wire, access_token), chosen) =
            match self.token_request(code, verifier, style == 2).await {
                Ok(res) => (res, if style == 2 { 2 } else { 1 }),
                Err(_) if style == 0 => (self.token_request(code, verifier, true).await?, 2),
                Err(error) => return Err(error),
            };
        // An empty bearer in a successful response is not an auth-style failure.
        if access_token.is_empty() {
            return Err("OIDC token exchange failed".into());
        }
        if style == 0 {
            self.auth_style
                .store(chosen, std::sync::atomic::Ordering::Relaxed);
        }
        let parsed = parse_and_precheck_id_token(&wire, &self.config, &self.algs)?;

        let mut keys = self.keys.lock().await;
        match verify_signature_with_keys(&parsed, &keys) {
            Ok(()) => {}
            Err(KeyError::NoMatchingKey | KeyError::AmbiguousKeyId) => {
                let req = http::Request::builder()
                    .uri(&self.discovery.jwks_uri)
                    .body(Vec::new())
                    .map_err(|_| "invalid JWKS URL".to_owned())?;
                let response = self
                    .transport
                    .capped(req)
                    .await
                    .map_err(|_| "OIDC JWKS fetch failed".to_owned())?;
                if response.status() != 200 {
                    return Err("OIDC JWKS fetch failed".into());
                }
                *keys = parse_jwks(response.body()).map_err(|_| "OIDC JWKS fetch failed")?;
                verify_signature_with_keys(&parsed, &keys)
                    .map_err(|_| "ID token verification failed".to_owned())?;
            }
            Err(KeyError::InvalidSignature) => {
                return Err("ID token verification failed".into());
            }
        }
        let now_f64 = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map_err(|_| "invalid ID token verification clock")?
            .as_secs_f64();
        let email_verified = verify_claims(&parsed, &access_token, now_f64)?;
        Ok(VerifiedClaims {
            raw: parsed.claims,
            email_verified,
        })
    }
}

#[cfg(test)]
mod wave5b_tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn mapping_decoder_requires_exact_claim_names() {
        let m: Mapping = serde_json::from_str(
            r#"{"IDP_GROUP":"Engineering","DiStRiBuTiOn_GrOuP_iD":42,"AdMiN_rOlE":"auditor","DePaRtMeNt_Id":7,"unknown_extra":{"nested":[1,2]}}"#,
        )
        .unwrap();
        assert!(m.idp_group.is_empty());
        assert_eq!(m.distribution_group_id, None);
        assert_eq!(m.admin_role, None);
        assert_eq!(m.department_id, None);
        let m: Mapping = serde_json::from_str(
            r#"{"idp_group":"Engineering","distribution_group_id":42,"admin_role":"auditor","department_id":7}"#,
        ).unwrap();
        assert_eq!(m.idp_group, "Engineering");
        assert_eq!(m.distribution_group_id, Some(42));
        assert_eq!(m.admin_role.as_deref(), Some("auditor"));
        assert_eq!(m.department_id, Some(7));

        let null_fields: Mapping =
            serde_json::from_str(r#"{"idp_group":"ops","admin_role":null,"department_id":null}"#)
                .unwrap();
        assert_eq!(null_fields.idp_group, "ops");
        assert_eq!(null_fields.admin_role, None);
        assert_eq!(null_fields.department_id, None);
    }

    #[test]
    fn safe_return_to_enforces_same_origin_allowlist() {
        assert_eq!(safe_return_to("/apps").as_deref(), Some("/apps"));
        assert_eq!(
            safe_return_to("/mail?tab=inbox").as_deref(),
            Some("/mail?tab=inbox")
        );
        assert_eq!(
            safe_return_to("/auth/oidc/op/complete?id=abc123").as_deref(),
            Some("/auth/oidc/op/complete?id=abc123")
        );
        for rejected in [
            "",
            "https://evil.example/apps",
            "//evil.example/apps",
            "/\\evil.example",
            "/apps\r\nSet-Cookie: x=1",
            "/apps/\u{00e9}",
            "/auth/oidc/login?provider=a",
            "/auth/oidc/callback?code=1",
            &format!("/{}", "a".repeat(600)),
        ] {
            assert_eq!(safe_return_to(rejected), None, "must reject {rejected:?}");
        }
    }

    fn base_config() -> Config {
        Config {
            name: "idp".into(),
            provider_url: "https://idp.example.test".into(),
            client_id: "client-1".into(),
            client_secret: "secret-1".into(),
            redirect_url: "https://sp.example.test/callback".into(),
            enabled: true,
            jit_enabled: false,
            group_claim: "groups".into(),
            group_mappings: vec![],
        }
    }

    fn base_discovery() -> Discovery {
        Discovery {
            issuer: "https://idp.example.test".into(),
            authorization_endpoint: "https://idp.example.test/authorize".into(),
            token_endpoint: "https://idp.example.test/token".into(),
            jwks_uri: "https://idp.example.test/keys".into(),
            id_token_signing_alg_values_supported: None,
        }
    }

    type StubHandler = dyn Fn(&http::Request<Vec<u8>>) -> http::Response<Vec<u8>> + Send + Sync;
    type RecordedCall = (String, String, Option<String>, String);

    struct StubHttp {
        handler: Box<StubHandler>,
        calls: std::sync::Mutex<Vec<RecordedCall>>,
    }
    impl StubHttp {
        fn new(
            f: impl Fn(&http::Request<Vec<u8>>) -> http::Response<Vec<u8>> + Send + Sync + 'static,
        ) -> Arc<Self> {
            Arc::new(Self {
                handler: Box::new(f),
                calls: std::sync::Mutex::new(Vec::new()),
            })
        }
        fn paths(&self) -> Vec<String> {
            self.calls
                .lock()
                .unwrap()
                .iter()
                .map(|c| c.1.clone())
                .collect()
        }
    }
    impl Http for StubHttp {
        fn send(&self, request: http::Request<Vec<u8>>) -> HttpFuture<'_> {
            let auth = request
                .headers()
                .get("authorization")
                .and_then(|v| v.to_str().ok())
                .map(str::to_owned);
            let body = String::from_utf8_lossy(request.body()).into_owned();
            self.calls.lock().unwrap().push((
                request.method().to_string(),
                request.uri().path().to_owned(),
                auth,
                body,
            ));
            let resp = (self.handler)(&request);
            Box::pin(async move { Ok(resp) })
        }
    }

    fn sign_rsa(
        pem: &[u8],
        alg_name: &str,
        kid: Option<&str>,
        claims: &Value,
        padding: &'static dyn ring::signature::RsaEncoding,
    ) -> (String, Value) {
        let pkey = openssl::pkey::PKey::private_key_from_pem(pem).unwrap();
        let rsa = pkey.rsa().unwrap();
        let pair =
            ring::signature::RsaKeyPair::from_der(&rsa.private_key_to_der().unwrap()).unwrap();
        let mut hdr = json!({"alg": alg_name, "typ": "JWT"});
        if let Some(k) = kid {
            hdr["kid"] = json!(k);
        }
        let input = format!(
            "{}.{}",
            URL_SAFE_NO_PAD.encode(hdr.to_string()),
            URL_SAFE_NO_PAD.encode(claims.to_string())
        );
        let mut sig = vec![0; pair.public().modulus_len()];
        pair.sign(padding, &SystemRandom::new(), input.as_bytes(), &mut sig)
            .unwrap();
        let jwk = json!({
            "kty": "RSA",
            "use": "sig",
            "kid": kid,
            "alg": alg_name,
            "n": URL_SAFE_NO_PAD.encode(rsa.n().to_vec()),
            "e": URL_SAFE_NO_PAD.encode(rsa.e().to_vec()),
        });
        (format!("{input}.{}", URL_SAFE_NO_PAD.encode(sig)), jwk)
    }

    fn now_sec() -> i64 {
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_secs() as i64
    }

    fn base_claims() -> Value {
        let now = now_sec();
        json!({
            "iss": "https://idp.example.test",
            "sub": "user-1",
            "aud": "client-1",
            "iat": now,
            "exp": now + 300,
            "nonce": "n1",
            "email_verified": true
        })
    }

    fn provider_with(http: Arc<dyn Http>, algs: Vec<Alg>, config: Config) -> Provider {
        Provider {
            config,
            discovery: base_discovery(),
            algs,
            transport: Transport(http),
            keys: tokio::sync::Mutex::new(Vec::new()),
            auth_style: std::sync::atomic::AtomicU8::new(0),
        }
    }

    #[test]
    fn configured_redirect_url_rejects_even_empty_fragments() {
        assert!(valid_redirect_url(""));
        assert!(valid_redirect_url("https://sp.example/cb?tag=%23"));
        assert!(!valid_redirect_url("https://sp.example/cb#"));
        assert!(!valid_redirect_url("https://sp.example/cb#section"));
    }

    #[test]
    fn browser_urls_require_https_except_for_exact_loopbacks() {
        let http = StubHttp::new(|_| http::Response::new(Vec::new()));
        let mut provider = provider_with(http, vec![Alg::Rs256], base_config());
        for (raw, allowed) in [
            ("https://idp.example.test/auth", true),
            ("http://127.0.0.1:8080/auth", true),
            ("http://[::1]:8080/auth", true),
            ("http://localhost/auth", true),
            ("http://idp.example.test/auth", false),
            ("http://localhost.example.test/auth", false),
            ("http://localhost@idp.example.test/auth", false),
            ("http://127.0.0.2/auth", false),
            ("http://127.1/auth", false),
            ("http://[::ffff:127.0.0.1]/auth", false),
            ("ftp://localhost/auth", false),
            ("https:idp.example.test/auth", false),
        ] {
            assert_eq!(valid_redirect_url(raw), allowed, "{raw}");
            provider.discovery.authorization_endpoint = raw.into();
            assert_eq!(provider.authorization().is_ok(), allowed, "{raw}");
        }
    }

    #[test]
    fn safe_http_requires_https_and_rejects_loopback() {
        assert!(SafeHttp::destination("https://idp.example.test/token").is_some());
        for raw in [
            "http://idp.example.test/token",
            "http://localhost:8080/.well-known/openid-configuration",
            "http://127.0.0.1:8080/jwks",
            "http://[::1]:8080/token",
            "https://localhost/token",
            "https://localhost./token",
            "https://127.0.0.1/token",
            "https://[::1]/token",
        ] {
            assert!(SafeHttp::destination(raw).is_none(), "{raw}");
        }
    }

    #[test]
    fn authorization_preserves_routing_parameters_and_rejects_conflicting_endpoints() {
        let http = StubHttp::new(|_| http::Response::new(Vec::new()));
        let mut provider = provider_with(http, vec![Alg::Rs256], base_config());
        let endpoint = "https://idp.example.test/authorize";
        provider.discovery.authorization_endpoint = format!("{endpoint}?tenant=a%2Fb");
        let auth = provider.authorization().unwrap();
        let url = url::Url::parse(&auth.url).unwrap();
        assert!(url.query_pairs().any(|(k, v)| k == "tenant" && v == "a/b"));

        for suffix in ["?client_id=client-1", "?tenant=a&st%61te=x", "#fragment"] {
            provider.discovery.authorization_endpoint = format!("{endpoint}{suffix}");
            assert!(provider.authorization().is_err(), "{suffix}");
        }
    }

    #[test]
    fn authorization_url_shape_and_pkce_parity() {
        let http = StubHttp::new(|_| {
            http::Response::builder()
                .status(500)
                .body(Vec::new())
                .unwrap()
        });
        let p = provider_with(http, vec![Alg::Rs256], base_config());
        let auth = p.authorization().unwrap();
        assert!(valid_verifier(&auth.verifier));
        assert_eq!(auth.verifier.len(), 43);
        assert_eq!(URL_SAFE.decode(&auth.state).unwrap().len(), 16);
        assert_eq!(URL_SAFE.decode(&auth.nonce).unwrap().len(), 16);
        let u = url::Url::parse(&auth.url).unwrap();
        let keys: Vec<_> = u.query_pairs().map(|(k, _)| k.into_owned()).collect();
        let mut sorted = keys.clone();
        sorted.sort();
        assert_eq!(keys, sorted);
        let map: BTreeMap<_, _> = u.query_pairs().into_owned().collect();
        assert_eq!(map["scope"], "openid email profile groups");
        assert_eq!(map["response_type"], "code");
        assert_eq!(map["code_challenge_method"], "S256");
        assert_eq!(map["redirect_uri"], "https://sp.example.test/callback");
        assert_eq!(
            map["code_challenge"],
            URL_SAFE_NO_PAD.encode(Sha256::digest(auth.verifier.as_bytes()))
        );

        let mut no_redir = base_config();
        no_redir.redirect_url.clear();
        let p2 = provider_with(
            StubHttp::new(|_| {
                http::Response::builder()
                    .status(500)
                    .body(Vec::new())
                    .unwrap()
            }),
            vec![Alg::Rs256],
            no_redir,
        );
        let auth2 = p2.authorization().unwrap();
        assert!(!auth2.url.contains("redirect_uri="));
    }

    #[tokio::test]
    async fn rejects_bad_jws_headers_claims_and_jwks_edge_cases() {
        let pem = include_bytes!("../../../../tests/conformance/identity-oidc/op-private.pem");
        let (valid_rs256, jwk_rs256) = sign_rsa(
            pem,
            "RS256",
            Some("k1"),
            &base_claims(),
            &ring::signature::RSA_PKCS1_SHA256,
        );
        let jwks = json!({
            "keys": [
                {"kty": "oct", "k": "AAAA", "kid": "sym"},
                {"kty": "RSA", "use": "enc", "kid": "enc1", "n": jwk_rs256["n"], "e": jwk_rs256["e"]},
                {"kty": "EC", "crv": "unknown", "x": "AA", "y": "AA"},
                jwk_rs256
            ]
        });

        let verifier = "a".repeat(43);

        // 1. Reject alg=none, HS256, unadvertised alg, 2-part/5-part, enc, crit, embedded jwk
        let bad_tokens = [
            format!(
                "{}.{}.",
                URL_SAFE_NO_PAD.encode(r#"{"alg":"none"}"#),
                URL_SAFE_NO_PAD.encode(base_claims().to_string())
            ),
            format!(
                "{}.{}.sig",
                URL_SAFE_NO_PAD.encode(r#"{"alg":"HS256"}"#),
                URL_SAFE_NO_PAD.encode(base_claims().to_string())
            ),
            format!(
                "{}.{}.sig",
                URL_SAFE_NO_PAD.encode(r#"{"alg":"ES256"}"#),
                URL_SAFE_NO_PAD.encode(base_claims().to_string())
            ),
            "a.b".to_owned(),
            "a.b.c.d.e".to_owned(),
            format!(
                "{}.{}.sig",
                URL_SAFE_NO_PAD.encode(r#"{"alg":"RS256","enc":"A256GCM"}"#),
                URL_SAFE_NO_PAD.encode(base_claims().to_string())
            ),
            format!(
                "{}.{}.sig",
                URL_SAFE_NO_PAD.encode(r#"{"alg":"RS256","crit":["exp"]}"#),
                URL_SAFE_NO_PAD.encode(base_claims().to_string())
            ),
            format!(
                "{}.{}.sig",
                URL_SAFE_NO_PAD.encode(r#"{"alg":"RS256","jwk":{"kty":"RSA"}}"#),
                URL_SAFE_NO_PAD.encode(base_claims().to_string())
            ),
        ];
        for tok in bad_tokens {
            let tok_c = tok.clone();
            let jwks_c = jwks.clone();
            let http = StubHttp::new(move |req| {
                let body = if req.uri().path() == "/token" {
                    json!({"access_token": "at", "token_type": "Bearer", "id_token": tok_c})
                } else {
                    jwks_c.clone()
                };
                http::Response::builder()
                    .status(200)
                    .body(body.to_string().into_bytes())
                    .unwrap()
            });
            let p = provider_with(http.clone(), vec![Alg::Rs256], base_config());
            assert!(
                p.exchange("c", &verifier).await.is_err(),
                "must reject {tok}"
            );
            assert_eq!(
                http.paths(),
                vec!["/token"],
                "precheck must reject before /keys"
            );
        }

        // 2. Valid RS256 succeeds despite unrelated oct/enc/unknown-curve keys in JWKS
        let tok_c = valid_rs256.clone();
        let jwks_c = jwks.clone();
        let http = StubHttp::new(move |req| {
            let body = if req.uri().path() == "/token" {
                json!({"access_token": "at", "token_type": "Bearer", "id_token": tok_c})
            } else {
                jwks_c.clone()
            };
            http::Response::builder()
                .status(200)
                .body(body.to_string().into_bytes())
                .unwrap()
        });
        let p = provider_with(http.clone(), vec![Alg::Rs256], base_config());
        let claims = p.exchange("c", &verifier).await.unwrap();
        assert!(claims.email_verified());
        assert_eq!(http.paths(), vec!["/token", "/keys"]);

        // 3. Known kid with bad sig does NOT refresh JWKS
        let (prefix, sig_b64) = valid_rs256.rsplit_once('.').unwrap();
        let mut sig_raw = URL_SAFE_NO_PAD.decode(sig_b64).unwrap();
        sig_raw[0] ^= 0xff;
        let bad_sig_tok = format!("{prefix}.{}", URL_SAFE_NO_PAD.encode(sig_raw));
        let jwks_c = jwks.clone();
        let tok_c = bad_sig_tok.clone();
        let http2 = StubHttp::new(move |req| {
            let body = if req.uri().path() == "/token" {
                json!({"access_token": "at", "token_type": "Bearer", "id_token": tok_c})
            } else {
                jwks_c.clone()
            };
            http::Response::builder()
                .status(200)
                .body(body.to_string().into_bytes())
                .unwrap()
        });
        let p2 = provider_with(http2.clone(), vec![Alg::Rs256], base_config());
        *p2.keys.lock().await = parse_jwks(jwks.to_string().as_bytes()).unwrap();
        assert!(p2.exchange("c", &verifier).await.is_err());
        assert_eq!(http2.paths(), vec!["/token"]);

        // 4. Unknown kid triggers 1 JWKS refresh and succeeds on rotated key
        let (rot_tok, rot_jwk) = sign_rsa(
            pem,
            "RS256",
            Some("k2"),
            &base_claims(),
            &ring::signature::RSA_PKCS1_SHA256,
        );
        let rot_jwks = json!({"keys": [rot_jwk]});
        let http3 = StubHttp::new(move |req| {
            let body = if req.uri().path() == "/token" {
                json!({"access_token": "at", "token_type": "Bearer", "id_token": rot_tok})
            } else {
                rot_jwks.clone()
            };
            http::Response::builder()
                .status(200)
                .body(body.to_string().into_bytes())
                .unwrap()
        });
        let p3 = provider_with(http3.clone(), vec![Alg::Rs256], base_config());
        *p3.keys.lock().await = parse_jwks(jwks.to_string().as_bytes()).unwrap();
        assert!(p3.exchange("c", &verifier).await.is_ok());
        assert_eq!(http3.paths(), vec!["/token", "/keys"]);
    }

    #[tokio::test]
    async fn verifies_ps256_es256_es384_es512_eddsa_and_rejects_bad_lengths_and_small_rsa() {
        use p521::ecdsa::signature::Signer as _;
        use ring::signature::{EcdsaKeyPair, Ed25519KeyPair, KeyPair};
        let verifier = "b".repeat(43);
        let pem = include_bytes!("../../../../tests/conformance/identity-oidc/op-private.pem");

        // PS256
        let (ps_tok, ps_jwk) = sign_rsa(
            pem,
            "PS256",
            Some("ps1"),
            &base_claims(),
            &ring::signature::RSA_PSS_SHA256,
        );
        let ps_jwks = json!({"keys": [ps_jwk]});
        let p = provider_with(
            StubHttp::new(move |req| {
                let body = if req.uri().path() == "/token" {
                    json!({"access_token": "at", "token_type": "Bearer", "id_token": ps_tok})
                } else {
                    ps_jwks.clone()
                };
                http::Response::builder()
                    .status(200)
                    .body(body.to_string().into_bytes())
                    .unwrap()
            }),
            vec![Alg::Ps256],
            base_config(),
        );
        assert!(p.exchange("c", &verifier).await.is_ok());

        // ES256 & ES384
        for (alg_name, alg, ring_alg, crv, coord_len) in [
            (
                "ES256",
                Alg::Es256,
                &ring::signature::ECDSA_P256_SHA256_FIXED_SIGNING,
                "P-256",
                32usize,
            ),
            (
                "ES384",
                Alg::Es384,
                &ring::signature::ECDSA_P384_SHA384_FIXED_SIGNING,
                "P-384",
                48usize,
            ),
        ] {
            let pkcs8 = EcdsaKeyPair::generate_pkcs8(ring_alg, &SystemRandom::new()).unwrap();
            let kp =
                EcdsaKeyPair::from_pkcs8(ring_alg, pkcs8.as_ref(), &SystemRandom::new()).unwrap();
            let pub_bytes = kp.public_key().as_ref();
            assert_eq!(pub_bytes.len(), 1 + coord_len * 2);
            let input = format!(
                "{}.{}",
                URL_SAFE_NO_PAD.encode(json!({"alg": alg_name, "kid": "ec1"}).to_string()),
                URL_SAFE_NO_PAD.encode(base_claims().to_string())
            );
            let sig = kp.sign(&SystemRandom::new(), input.as_bytes()).unwrap();
            let tok = format!("{input}.{}", URL_SAFE_NO_PAD.encode(sig.as_ref()));
            let jwks = json!({"keys": [{
                "kty": "EC", "crv": crv, "kid": "ec1", "use": "sig",
                "x": URL_SAFE_NO_PAD.encode(&pub_bytes[1..1 + coord_len]),
                "y": URL_SAFE_NO_PAD.encode(&pub_bytes[1 + coord_len..])
            }]});
            let p = provider_with(
                StubHttp::new(move |req| {
                    let body = if req.uri().path() == "/token" {
                        json!({"access_token": "at", "token_type": "Bearer", "id_token": tok})
                    } else {
                        jwks.clone()
                    };
                    http::Response::builder()
                        .status(200)
                        .body(body.to_string().into_bytes())
                        .unwrap()
                }),
                vec![alg],
                base_config(),
            );
            assert!(
                p.exchange("c", &verifier).await.is_ok(),
                "{alg_name} verify"
            );
        }

        // ES512
        let sk512 = p521::ecdsa::SigningKey::from_bytes(&{
            let mut b = [0u8; 66];
            b[65] = 7;
            b.into()
        })
        .unwrap();
        let pt512 = sk512.verifying_key().to_sec1_point(false);
        let pt512_bytes = pt512.as_bytes();
        let input512 = format!(
            "{}.{}",
            URL_SAFE_NO_PAD.encode(json!({"alg": "ES512", "kid": "ec512"}).to_string()),
            URL_SAFE_NO_PAD.encode(base_claims().to_string())
        );
        let sig512: p521::ecdsa::Signature = sk512.sign(input512.as_bytes());
        let tok512 = format!("{input512}.{}", URL_SAFE_NO_PAD.encode(sig512.to_bytes()));
        let jwks512 = json!({"keys": [{
            "kty": "EC", "crv": "P-521", "kid": "ec512",
            "x": URL_SAFE_NO_PAD.encode(&pt512_bytes[1..67]),
            "y": URL_SAFE_NO_PAD.encode(&pt512_bytes[67..133])
        }]});
        let p512 = provider_with(
            StubHttp::new(move |req| {
                let body = if req.uri().path() == "/token" {
                    json!({"access_token": "at", "token_type": "Bearer", "id_token": tok512})
                } else {
                    jwks512.clone()
                };
                http::Response::builder()
                    .status(200)
                    .body(body.to_string().into_bytes())
                    .unwrap()
            }),
            vec![Alg::Es512],
            base_config(),
        );
        assert!(p512.exchange("c", &verifier).await.is_ok());

        // EdDSA + at_hash + EdDSA SHA-512
        let ed_pkcs8 = Ed25519KeyPair::generate_pkcs8(&SystemRandom::new()).unwrap();
        let ed_kp = Ed25519KeyPair::from_pkcs8(ed_pkcs8.as_ref()).unwrap();
        let mut ed_claims = base_claims();
        let ed_at = "ed-access-token";
        ed_claims["at_hash"] = json!(compute_at_hash(Alg::EdDsa, ed_at));
        let ed_in = format!(
            "{}.{}",
            URL_SAFE_NO_PAD.encode(json!({"alg": "EdDSA", "kid": "ed1"}).to_string()),
            URL_SAFE_NO_PAD.encode(ed_claims.to_string())
        );
        let ed_sig = ed_kp.sign(ed_in.as_bytes());
        let ed_tok = format!("{ed_in}.{}", URL_SAFE_NO_PAD.encode(ed_sig.as_ref()));
        let ed_jwks = json!({"keys": [{
            "kty": "OKP", "crv": "Ed25519", "kid": "ed1",
            "x": URL_SAFE_NO_PAD.encode(ed_kp.public_key().as_ref())
        }]});
        let p_ed = provider_with(
            StubHttp::new(move |req| {
                let body = if req.uri().path() == "/token" {
                    json!({"access_token": ed_at, "token_type": "Bearer", "id_token": ed_tok})
                } else {
                    ed_jwks.clone()
                };
                http::Response::builder()
                    .status(200)
                    .body(body.to_string().into_bytes())
                    .unwrap()
            }),
            vec![Alg::EdDsa],
            base_config(),
        );
        assert!(p_ed.exchange("c", &verifier).await.is_ok());

        // Reject < 2048-bit RSA
        let small_rsa = openssl::rsa::Rsa::generate(1024).unwrap();
        let small_jwk = Jwk {
            kid: Some("small".into()),
            alg: Some("RS256".into()),
            key: JwkKey::Rsa {
                n: small_rsa.n().to_vec(),
                e: small_rsa.e().to_vec(),
            },
        };
        assert!(small_jwk.verify(Alg::Rs256, b"abc", &[0u8; 128]).is_err());

        // Reject stripped EC coordinate lengths
        let stripped_ec = parse_jwks(
            json!({"keys": [{"kty": "EC", "crv": "P-256", "kid": "bad", "x": URL_SAFE_NO_PAD.encode([1u8; 31]), "y": URL_SAFE_NO_PAD.encode([2u8; 32])}]})
                .to_string()
                .as_bytes(),
        )
        .unwrap();
        assert!(stripped_ec.is_empty());
    }

    #[tokio::test]
    async fn validates_claims_at_hash_email_verified_and_auth_style_fallback() {
        let pem = include_bytes!("../../../../tests/conformance/identity-oidc/op-private.pem");
        let verifier = "c".repeat(43);
        let now = now_sec();

        let make_claims_case = |claims: Value, at: &'static str| {
            let (tok, jwk) = sign_rsa(
                pem,
                "RS256",
                Some("k1"),
                &claims,
                &ring::signature::RSA_PKCS1_SHA256,
            );
            let jwks = json!({"keys": [jwk]});
            let http = StubHttp::new(move |req| {
                let body = if req.uri().path() == "/token" {
                    json!({"access_token": at, "token_type": "Bearer", "id_token": tok})
                } else {
                    jwks.clone()
                };
                http::Response::builder()
                    .status(200)
                    .body(body.to_string().into_bytes())
                    .unwrap()
            });
            (
                provider_with(http.clone(), vec![Alg::Rs256], base_config()),
                http,
            )
        };

        // Missing iat, future iat, future nbf, expired exp
        let mut c_no_iat = base_claims();
        c_no_iat.as_object_mut().unwrap().remove("iat");
        assert!(make_claims_case(c_no_iat, "at")
            .0
            .exchange("c", &verifier)
            .await
            .is_err());

        let mut c_fut_iat = base_claims();
        c_fut_iat["iat"] = json!(now + 30);
        assert!(make_claims_case(c_fut_iat, "at")
            .0
            .exchange("c", &verifier)
            .await
            .is_err());

        let mut c_fut_nbf = base_claims();
        c_fut_nbf["nbf"] = json!(now + 30);
        assert!(make_claims_case(c_fut_nbf, "at")
            .0
            .exchange("c", &verifier)
            .await
            .is_err());

        let mut c_exp = base_claims();
        c_exp["exp"] = json!(now - 10);
        assert!(make_claims_case(c_exp, "at")
            .0
            .exchange("c", &verifier)
            .await
            .is_err());

        // Bad issuer / empty sub / non-string aud element / missing azp / wrong azp
        for bad_claims in [
            {
                let mut c = base_claims();
                c["iss"] = json!("https://other");
                c
            },
            {
                let mut c = base_claims();
                c["sub"] = json!("");
                c
            },
            {
                let mut c = base_claims();
                c["aud"] = json!(["client-1", 123]);
                c
            },
            {
                let mut c = base_claims();
                c["aud"] = json!(["client-1", "other"]);
                c
            },
            {
                let mut c = base_claims();
                c["aud"] = json!(["client-1", "other"]);
                c["azp"] = json!("other");
                c
            },
        ] {
            let (p, h) = make_claims_case(bad_claims, "at");
            assert!(p.exchange("c", &verifier).await.is_err());
            assert_eq!(h.paths(), vec!["/token"]);
        }

        // email_verified string "true"/"false" and invalid "yes"
        let mut c_str_true = base_claims();
        c_str_true["email_verified"] = json!("true");
        assert!(make_claims_case(c_str_true, "at")
            .0
            .exchange("c", &verifier)
            .await
            .unwrap()
            .email_verified());

        let mut c_str_false = base_claims();
        c_str_false["email_verified"] = json!("false");
        assert!(!make_claims_case(c_str_false, "at")
            .0
            .exchange("c", &verifier)
            .await
            .unwrap()
            .email_verified());

        let mut c_str_yes = base_claims();
        c_str_yes["email_verified"] = json!("yes");
        assert!(make_claims_case(c_str_yes, "at")
            .0
            .exchange("c", &verifier)
            .await
            .is_err());

        // A missing optional hash is distinct from a malformed supplied hash.
        let (provider, http) = make_claims_case(base_claims(), "");
        assert!(provider.exchange("c", &verifier).await.is_err());
        assert_eq!(http.paths(), vec!["/token"]);
        for hash in [json!(""), json!(null), json!(false)] {
            let mut claims = base_claims();
            claims["at_hash"] = hash;
            let (provider, http) = make_claims_case(claims, "good-at");
            assert!(provider.exchange("c", &verifier).await.is_err());
            assert_eq!(http.paths(), vec!["/token"]);
        }
        // at_hash RS256 valid, mismatch, missing access_token
        let mut c_at = base_claims();
        c_at["at_hash"] = json!(compute_at_hash(Alg::Rs256, "good-at"));
        assert!(make_claims_case(c_at.clone(), "good-at")
            .0
            .exchange("c", &verifier)
            .await
            .is_ok());
        assert!(make_claims_case(c_at.clone(), "wrong-at")
            .0
            .exchange("c", &verifier)
            .await
            .is_err());
        assert!(make_claims_case(c_at, "")
            .0
            .exchange("c", &verifier)
            .await
            .is_err());

        // BasicAuth empty secret vs RequestBody fallback
        let (tok, jwk) = sign_rsa(
            pem,
            "RS256",
            Some("k1"),
            &base_claims(),
            &ring::signature::RSA_PKCS1_SHA256,
        );
        let jwks = json!({"keys": [jwk]});
        let http_fb = StubHttp::new(move |req| {
            if req.uri().path() == "/keys" {
                return http::Response::builder()
                    .status(200)
                    .body(jwks.to_string().into_bytes())
                    .unwrap();
            }
            if req.headers().contains_key("authorization") {
                return http::Response::builder()
                    .status(401)
                    .body(br#"{"error":"invalid_client"}"#.to_vec())
                    .unwrap();
            }
            http::Response::builder()
                .status(200)
                .body(
                    json!({"access_token": "at", "token_type": "Bearer", "id_token": tok})
                        .to_string()
                        .into_bytes(),
                )
                .unwrap()
        });
        let mut cfg_empty_sec = base_config();
        cfg_empty_sec.client_secret.clear();
        let p_fb = provider_with(http_fb.clone(), vec![Alg::Rs256], cfg_empty_sec);
        assert!(p_fb.exchange("c", &verifier).await.is_ok());
        let calls = http_fb.calls.lock().unwrap();
        assert_eq!(calls[0].2.as_deref(), Some("Basic Y2xpZW50LTE6"));
        assert!(calls[1].2.is_none());
        assert!(calls[1].3.contains("client_id=client-1"));
        assert!(!calls[1].3.contains("client_secret="));
    }
}
