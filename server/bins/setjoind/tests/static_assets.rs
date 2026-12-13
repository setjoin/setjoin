//! Static documents and public operations over a real HTTP listener and PostgreSQL.
use crate::common;
use crate::reply::Expected;
use common::BoxError;
use futures_util::FutureExt;
use http_body_util::BodyExt;
use hyper::{Request, Response};
use serde_json::{json, Value};
use setjoin_conformance::{check, fixture, harness::Db};
use setjoin_http_adapters::TrustedProxies;
use setjoind::{Config, Gateway, RouteTable};
use sha2::{Digest, Sha256};
use std::sync::{Arc, Mutex};

static SERIAL: tokio::sync::Mutex<()> = tokio::sync::Mutex::const_new(());

#[path = "static_assets/discovery_fixture.rs"]
mod discovery_fixture;
#[path = "static_assets/documents.rs"]
pub(crate) mod documents;
#[path = "static_assets/metrics.rs"]
mod metrics;
#[path = "static_assets/operations.rs"]
mod operations;

#[derive(Clone, Copy, PartialEq)]
enum Auth {
    None,
    Actor,
    Foreign,
    ActorPerm,
    ActorAdmin,
}

#[derive(Clone, Copy, PartialEq)]
enum Cfg {
    Default,
    Website,
    MetricsToken,
    MetricsOpen,
    Hybrid,
    ImapPlain,
}

#[derive(Clone, Copy, PartialEq)]
enum Provider {
    None,
    Ok,
    Fail,
    Empty,
    BadUrl,
    Sealed,
}

struct Case {
    name: &'static str,
    method: &'static str,
    uri: &'static str,
    headers: Vec<(&'static str, &'static str)>,
    body: &'static str,
    auth: Auth,
    cfg: Cfg,
    repeat: bool,
    provider: Provider,
    compliance: bool,
    chat: bool,
    toggles: Vec<(&'static str, bool)>,
    health: Option<&'static str>,
    telemetry: Option<&'static str>,
}

impl Case {
    fn get(uri: &'static str) -> Self {
        Self {
            name: "",
            method: "GET",
            uri,
            headers: vec![],
            body: "",
            auth: Auth::None,
            cfg: Cfg::Default,
            repeat: false,
            provider: Provider::None,
            compliance: false,
            chat: false,
            toggles: vec![],
            health: None,
            telemetry: None,
        }
    }
    fn head(uri: &'static str) -> Self {
        Self {
            method: "HEAD",
            ..Self::get(uri)
        }
    }
    fn post(uri: &'static str, body: &'static str) -> Self {
        Self {
            method: "POST",
            body,
            ..Self::get(uri)
        }
        .header("content-type", "application/json")
    }
    fn header(mut self, name: &'static str, value: &'static str) -> Self {
        self.headers.push((name, value));
        self
    }
    fn auth(self, auth: Auth) -> Self {
        Self { auth, ..self }
    }
    fn config(self, cfg: Cfg) -> Self {
        Self { cfg, ..self }
    }
    fn provider(self, provider: Provider) -> Self {
        Self { provider, ..self }
    }
    fn repeat(self) -> Self {
        Self {
            repeat: true,
            ..self
        }
    }
    fn toggle(mut self, name: &'static str, on: bool) -> Self {
        self.toggles.push((name, on));
        self
    }
    fn chat(self, compliance: bool) -> Self {
        Self {
            chat: true,
            compliance,
            ..self
        }
    }
    fn device(self, mode: &'static str) -> Self {
        Self {
            telemetry: Some(mode),
            ..self
        }
    }
    fn history(self, status: &'static str) -> Self {
        Self {
            health: Some(status),
            ..self
        }
    }
}

macro_rules! requests {
    ($($name:ident => $case:expr;)+) => {$(
        #[tokio::test]
        async fn $name() -> Result<(), BoxError>{
            run(Case{name:stringify!($name),..$case}).await
        }
    )+}
}

const COMPOSE: &str = r#"{"messages":[{"role":"user","content":"Say hi"},{"role":"system","content":"downgraded"}],"context":"compose\nreply","locale":"fr"}"#;
const TRANSLATE: &str = r#"{"targetLocale":"fr","userId":0}"#;

requests! {
    yaml_success => Case::get("/api/openapi.yaml");
    yaml_foreign => Case::get("/api/openapi.yaml").auth(Auth::Foreign);
    yaml_invalid => Case::get("/api/openapi.yaml?x=%zz&format=%3Cscript%3E&domain=");
    yaml_head => Case::head("/api/openapi.yaml");
    json_success => Case::get("/api/openapi.json");
    json_foreign => Case::get("/api/openapi.json").auth(Auth::Foreign);
    json_invalid => Case::get("/api/openapi.json?x=%zz&format=%3Cscript%3E&domain=");
    json_head => Case::head("/api/openapi.json");
    docs_success => Case::get("/api/docs");
    docs_foreign => Case::get("/api/docs").auth(Auth::Foreign);
    docs_invalid => Case::get("/api/docs?x=%zz&format=%3Cscript%3E&domain=");
    docs_head => Case::head("/api/docs");
    redoc_success => Case::get("/api/redoc.standalone.js");
    redoc_foreign => Case::get("/api/redoc.standalone.js").auth(Auth::Foreign);
    redoc_invalid => Case::get("/api/redoc.standalone.js?x=%zz&format=%3Cscript%3E&domain=");
    redoc_head => Case::head("/api/redoc.standalone.js");
    logo_success => Case::get("/api/logo.svg");
    logo_foreign => Case::get("/api/logo.svg").auth(Auth::Foreign);
    logo_invalid => Case::get("/api/logo.svg?x=%zz&format=%3Cscript%3E&domain=");
    logo_head => Case::head("/api/logo.svg");
    font400_success => Case::get("/api/fonts/ibm-plex-sans-400.woff2");
    font400_foreign => Case::get("/api/fonts/ibm-plex-sans-400.woff2").auth(Auth::Foreign);
    font400_invalid => Case::get("/api/fonts/ibm-plex-sans-400.woff2?x=%zz&format=%3Cscript%3E&domain=");
    font400_head => Case::head("/api/fonts/ibm-plex-sans-400.woff2");
    font500_success => Case::get("/api/fonts/ibm-plex-sans-500.woff2");
    font500_foreign => Case::get("/api/fonts/ibm-plex-sans-500.woff2").auth(Auth::Foreign);
    font500_invalid => Case::get("/api/fonts/ibm-plex-sans-500.woff2?x=%zz&format=%3Cscript%3E&domain=");
    font500_head => Case::head("/api/fonts/ibm-plex-sans-500.woff2");
    cert_hint_success => Case::get("/api/cert-hint");
    cert_hint_foreign => Case::get("/api/cert-hint").auth(Auth::Foreign);
    cert_hint_invalid => Case::get("/api/cert-hint?x=%zz&format=%3Cscript%3E&domain=");
    cert_hint_head => Case::head("/api/cert-hint");
    ready_success => Case::get("/ready");
    ready_foreign => Case::get("/ready").auth(Auth::Foreign);
    ready_invalid => Case::get("/ready?x=%zz&format=%3Cscript%3E&domain=");
    ready_head => Case::head("/ready");
    full_yaml_success => Case::get("/api/openapi.full.yaml").auth(Auth::ActorPerm);
    full_yaml_foreign => Case::get("/api/openapi.full.yaml").auth(Auth::Foreign);
    full_yaml_invalid => Case::get("/api/openapi.full.yaml");
    full_yaml_admin_without_role => Case::get("/api/openapi.full.yaml").auth(Auth::ActorAdmin);
    full_json_success => Case::get("/api/openapi.full.json").auth(Auth::ActorPerm);
    full_json_foreign => Case::get("/api/openapi.full.json").auth(Auth::Foreign);
    full_json_invalid => Case::get("/api/openapi.full.json");
    full_json_admin_without_role => Case::get("/api/openapi.full.json").auth(Auth::ActorAdmin);
    downloads_success => Case::get("/downloads");
    downloads_foreign => Case::get("/downloads").auth(Auth::Foreign);
    downloads_invalid => Case::get("/downloads?x=%zz");
    downloads_head => Case::head("/downloads");
    platform_success => Case::get("/downloads/linux-x86_64-deb");
    platform_foreign => Case::get("/downloads/macos-arm64").auth(Auth::Foreign);
    platform_invalid => Case::get("/downloads/not-a-platform");
    platform_head => Case::head("/downloads/windows-x86_64");
    asset_success => Case::get("/downloads/asset/SetJoin_latest_linux-x86_64.deb");
    asset_foreign => Case::get("/downloads/asset/SetJoin_latest_macos-arm64.dmg").auth(Auth::Foreign);
    asset_invalid => Case::get("/downloads/asset/..%2fx");
    asset_dot => Case::get("/downloads/asset/.");
    asset_unicode => Case::get("/downloads/asset/%C3%A9%20x%3Fy");
    asset_head => Case::head("/downloads/asset/SetJoin_latest_windows-arm64.msi");
    favicon_success => Case::get("/favicon.ico").config(Cfg::Website);
    favicon_foreign => Case::get("/favicon.ico").auth(Auth::Foreign).config(Cfg::Website);
    favicon_invalid => Case::get("/favicon.ico?x=%zz").config(Cfg::Website);
    favicon_unconfigured => Case::get("/favicon.ico");
    health_success => Case::get("/health");
    health_foreign => Case::get("/health").auth(Auth::Foreign);
    health_invalid => Case::get("/health?x=%zz");
    health_head => Case::head("/health");
    health_warn => Case::get("/health").history("warn");
    health_error => Case::get("/health").history("error");
    metrics_success => Case::get("/metrics").config(Cfg::MetricsToken).header("authorization","Bearer static1-metrics");
    metrics_foreign => Case::get("/metrics").auth(Auth::Foreign).config(Cfg::MetricsToken);
    metrics_invalid => Case::get("/metrics").config(Cfg::MetricsToken).header("authorization","Bearer wrong");
    metrics_unset => Case::get("/metrics");
    metrics_open => Case::get("/metrics").config(Cfg::MetricsOpen);
    setjoin_success => Case::get("/.well-known/setjoin");
    setjoin_foreign => Case::get("/.well-known/setjoin").auth(Auth::Foreign);
    setjoin_invalid => Case::get("/.well-known/setjoin?x=%zz");
    setjoin_configured => Case::get("/.well-known/setjoin").config(Cfg::Hybrid);
    setjoin_head => Case::head("/.well-known/setjoin");
    autoconfig_success => Case::get("/.well-known/autoconfig/mail/config-v1.1.xml").header("host","{domain}");
    autoconfig_foreign => Case::get("/.well-known/autoconfig/mail/config-v1.1.xml").header("host","unknown-static1.invalid");
    autoconfig_invalid => Case::get("/.well-known/autoconfig/mail/config-v1.1.xml?x=%zz").header("host","{DOMAIN}:99999");
    autoconfig_imap_plain => Case::get("/.well-known/autoconfig/mail/config-v1.1.xml").config(Cfg::ImapPlain).header("host","{domain}");
    autoconfig_head => Case::head("/.well-known/autoconfig/mail/config-v1.1.xml").header("host","{domain}");
    caldav_success => Case::get("/.well-known/caldav").toggle("feature.caldav",true);
    caldav_foreign => Case::get("/.well-known/caldav").auth(Auth::Foreign).toggle("feature.caldav",true);
    caldav_invalid => Case::get("/.well-known/caldav?x=%zz").toggle("feature.caldav",true);
    caldav_disabled => Case::get("/.well-known/caldav").toggle("feature.caldav",false);
    caldav_head => Case::head("/.well-known/caldav").toggle("feature.caldav",true);
    carddav_success => Case::get("/.well-known/carddav").toggle("feature.carddav",true);
    carddav_foreign => Case::get("/.well-known/carddav").auth(Auth::Foreign).toggle("feature.carddav",true);
    carddav_invalid => Case::get("/.well-known/carddav?x=%zz").toggle("feature.carddav",true);
    carddav_disabled => Case::get("/.well-known/carddav").toggle("feature.carddav",false);
    carddav_head => Case::head("/.well-known/carddav").toggle("feature.carddav",true);
    discover_success => Case::get("/api/discover?domain=nonexistent.invalid");
    discover_foreign => Case::get("/api/discover?domain=nonexistent.invalid").auth(Auth::Foreign);
    discover_invalid => Case::get("/api/discover");
    discover_empty => Case::get("/api/discover?domain=");
    telemetry_success => Case::post("/api/telemetry", r#"{"device_id":1,"app_version":"1.0"}"#);
    telemetry_foreign => Case::post("/api/telemetry", r#"{"device_id":{foreign_user}}"#).auth(Auth::Foreign);
    telemetry_invalid => Case::post("/api/telemetry", r#"{"#);
    telemetry_enabled_unproven => Case::post("/api/telemetry", r#"{"device_id":1}"#).toggle("feature.device_telemetry",true);
    telemetry_enabled_invalid => Case::post("/api/telemetry", r#"{"#).toggle("feature.device_telemetry",true);
    assist_messages_only => Case::post("/api/assist/complete", r#"{"messages":[{"role":"user","content":"Hello"}]}"#).auth(Auth::Actor).provider(Provider::Ok);
    assist_locale_only => Case::post("/api/assist/complete", r#"{"messages":[{"role":"user","content":"Hello"}],"locale":"fr"}"#).auth(Auth::Actor).provider(Provider::Ok);
    assist_context_only => Case::post("/api/assist/complete", r#"{"messages":[{"role":"assistant","content":"Hello"}],"context":"summarize"}"#).auth(Auth::Actor).provider(Provider::Ok);
    assist_success => Case::post("/api/assist/complete", COMPOSE).auth(Auth::Actor).provider(Provider::Ok);
    assist_foreign => Case::post("/api/assist/complete", COMPOSE).auth(Auth::Foreign).provider(Provider::Ok);
    assist_invalid => Case::post("/api/assist/complete", r#"{"messages":[]}"#).auth(Auth::Actor).provider(Provider::Ok);
    assist_bad_json => Case::post("/api/assist/complete", r#"{"messages":"#).auth(Auth::Actor).provider(Provider::Ok);
    assist_trailing => Case::post("/api/assist/complete", r#"{"messages":[{"role":"user","content":"x"}]} {}"#).auth(Auth::Actor).provider(Provider::Ok);
    assist_role => Case::post("/api/assist/complete", r#"{"messages":[{"role":"tool","content":"x"}]}"#).auth(Auth::Actor).provider(Provider::Ok);
    assist_case_fold => Case::post("/api/assist/complete", r#"{"MESSAGES":[{"ROLE":"user","Content":"folded"}],"Context":null}"#).auth(Auth::Actor).provider(Provider::Ok);
    assist_unconfigured => Case::post("/api/assist/complete", COMPOSE).auth(Auth::Actor);
    assist_bad_url => Case::post("/api/assist/complete", COMPOSE).auth(Auth::Actor).provider(Provider::BadUrl);
    assist_upstream_error => Case::post("/api/assist/complete", COMPOSE).auth(Auth::Actor).provider(Provider::Fail);
    assist_no_choices => Case::post("/api/assist/complete", COMPOSE).auth(Auth::Actor).provider(Provider::Empty);
    assist_sealed_key => Case::post("/api/assist/complete", COMPOSE).auth(Auth::Actor).provider(Provider::Sealed);
    assist_anonymous => Case::post("/api/assist/complete", COMPOSE).provider(Provider::Ok);
    stream_success => Case::post("/api/assist/stream", r#"{}"#).auth(Auth::Actor).provider(Provider::Ok);
    stream_foreign => Case::post("/api/assist/stream", r#"{}"#).auth(Auth::Foreign).provider(Provider::Ok);
    stream_invalid => Case::post("/api/assist/stream", r#"{"#);
    stream_locale => Case::post("/api/assist/stream", r#"{}"#).auth(Auth::Actor).header("accept-language","fr-CA,en;q=0.5");
    translate_success => Case::post("/api/chat/messages/{message}/translate", TRANSLATE).auth(Auth::Actor).provider(Provider::Ok).chat(true);
    translate_repeat => Case::post("/api/chat/messages/{message}/translate", TRANSLATE).auth(Auth::Actor).repeat().provider(Provider::Ok).chat(true);
    translate_foreign => Case::post("/api/chat/messages/{message}/translate", TRANSLATE).auth(Auth::Foreign).provider(Provider::Ok).chat(true);
    translate_invalid => Case::post("/api/chat/messages/{message}/translate", r#"{"#).auth(Auth::Actor).provider(Provider::Ok).chat(true);
    translate_no_locale => Case::post("/api/chat/messages/{message}/translate", r#"{}"#).auth(Auth::Actor).provider(Provider::Ok).chat(true);
    translate_unconfigured => Case::post("/api/chat/messages/{message}/translate", TRANSLATE).auth(Auth::Actor).chat(false);
    translate_provider_error => Case::post("/api/chat/messages/{message}/translate", TRANSLATE).auth(Auth::Actor).provider(Provider::Fail).chat(true);
    translate_no_audit => Case::post("/api/chat/messages/{message}/translate", TRANSLATE).auth(Auth::Actor).provider(Provider::Ok).chat(false);
    translate_unknown_message => Case::post("/api/chat/messages/999999999/translate", TRANSLATE).auth(Auth::Actor).provider(Provider::Ok).chat(true);
    translate_bad_id => Case::post("/api/chat/messages/abc/translate", TRANSLATE).auth(Auth::Actor).provider(Provider::Ok).chat(true);
    translate_chat_off => Case::post("/api/chat/messages/1/translate", TRANSLATE).auth(Auth::Actor).provider(Provider::Ok);
    translate_sealed_key => Case::post("/api/chat/messages/{message}/translate", TRANSLATE).auth(Auth::Actor).provider(Provider::Sealed).chat(false);
    telemetry_proof_success => Case::post("/api/telemetry", r#"{"device_id":{device},"app_version":"1.0","os_version":"test","crash_count":2,"uptime_hours":3,"feature_usage":{"search":4}}"#).device("valid").toggle("feature.device_telemetry",true);
    telemetry_proof_legacy_bad_mac => Case::post("/api/telemetry", r#"{"device_id":{device}}"#).device("legacy-bad-mac").toggle("feature.device_telemetry",true);
    telemetry_proof_foreign => Case::post("/api/telemetry", r#"{"device_id":{foreign_device}}"#).device("foreign").toggle("feature.device_telemetry",true);
    telemetry_proof_invalid => Case::post("/api/telemetry", r#"{"device_id":{device},"crash_count":"bad"}"#).device("valid").toggle("feature.device_telemetry",true);
    telemetry_proof_repeat => Case::post("/api/telemetry", r#"{"device_id":{device}}"#).repeat().device("valid").toggle("feature.device_telemetry",true);
    telemetry_off_success => Case::post("/api/telemetry", r#"{"device_id":1}"#).toggle("feature.device_telemetry",false);
    telemetry_off_foreign => Case::post("/api/telemetry", r#"{"device_id":{foreign_user}}"#).auth(Auth::Foreign).toggle("feature.device_telemetry",false);
    telemetry_off_invalid => Case::post("/api/telemetry", r#"{"#).toggle("feature.device_telemetry",false);
    telemetry_proof_legacy_valid => Case::post("/api/telemetry", r#"{"device_id":{device}}"#).device("legacy-valid").toggle("feature.device_telemetry",true);
    telemetry_proof_body_mismatch => Case::post("/api/telemetry", r#"{"device_id":{device}}"#).device("body-mismatch").toggle("feature.device_telemetry",true);
}

fn surface_config(cfg: Cfg) -> setjoin_http_adapters::surface::SurfaceConfig {
    use setjoin_static::{metrics::MetricsAuth, wellknown::SetJoinConfig};
    let (profile, field, hint) = if cfg == Cfg::Hybrid {
        ("hybrid", "", "")
    } else {
        ("standard", "", "")
    };
    setjoin_http_adapters::surface::SurfaceConfig {
        network_mode: "airgap".into(),
        website_dir: cfg == Cfg::Website,
        setjoin: SetJoinConfig {
            crypto_profile: profile.into(),
            login_field: field.into(),
            login_domain_hint: hint.into(),
        },
        imap_tls: cfg != Cfg::ImapPlain,
        metrics: match cfg {
            Cfg::MetricsToken => MetricsAuth::from_values("static1-metrics", ""),
            Cfg::MetricsOpen => MetricsAuth::from_values("", "1"),
            _ => MetricsAuth::from_values("", ""),
        },
        probes_configured: false,
    }
}

fn token(user: i64, perms: Option<&[&str]>, admin: bool) -> String {
    use base64::{engine::general_purpose::URL_SAFE_NO_PAD, Engine};
    use p256::ecdsa::{signature::Signer, SigningKey};
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_secs();
    let header =
        URL_SAFE_NO_PAD.encode(json!({"alg":"ES256","kid":"test-es256-1","typ":"JWT"}).to_string());
    let mut claims = json!({"uid":user,"email":"static1@test","admin":admin,"typ":"access","jti":"static1-test","fam":"static1-test","iss":"mailserver","aud":["mailserver-gateway"],"iat":now-10,"exp":now+600});
    if let Some(perms) = perms {
        claims["perms"] = json!(perms);
    }
    let claims = URL_SAFE_NO_PAD.encode(claims.to_string());
    let key = SigningKey::from_slice(&[0x11; 32]).unwrap();
    let signature: p256::ecdsa::Signature = key.sign(format!("{header}.{claims}").as_bytes());
    format!(
        "{header}.{claims}.{}",
        URL_SAFE_NO_PAD.encode(signature.to_bytes())
    )
}

/// Values assigned to the two independent fixture accounts.
struct Ids {
    actor_domain: String,
    message: Option<i64>,
    device: Option<i64>,
    foreign_device: Option<i64>,
}

/// Use the public test environment for the provider and device fixtures.
fn fixture_environment() {
    static ONCE: std::sync::Once = std::sync::Once::new();
    ONCE.call_once(|| {
        std::env::set_var("DB_ENCRYPTION_KEY", "22".repeat(32));
        std::env::set_var("JWT_SECRET", "blobs1-test-jwt-secret-for-recording");
    });
}

async fn run(case: Case) -> Result<(), BoxError> {
    let _serial = SERIAL.lock().await;
    fixture_environment();
    let db = Db::for_case(case.name).ok_or("missing disposable static test database")?;
    let owner = Arc::new(db.connect().await?);
    let actor = setjoin_conformance::fixture::account(&owner, "static1-actor").await?;
    let foreign = setjoin_conformance::fixture::account(&owner, "static1-foreign").await?;
    let domain_of = |id: i64| {
        let owner = owner.clone();
        async move {
            Ok::<String, BoxError>(
                owner
                    .query_one("SELECT name FROM domains WHERE id=$1", &[&id])
                    .await?
                    .get(0),
            )
        }
    };
    let mut ids = Ids {
        actor_domain: domain_of(actor.domain).await?,
        message: None,
        device: None,
        foreign_device: None,
    };
    let mut undo: Vec<(String, Vec<String>)> = Vec::new();
    let result = std::panic::AssertUnwindSafe(run_case(
        &case, &db, &owner, &actor, &foreign, &mut ids, &mut undo,
    ))
    .catch_unwind()
    .await;
    // Restore in reverse order, even when the case failed.
    for (sql, params) in undo.into_iter().rev() {
        let refs: Vec<&(dyn tokio_postgres::types::ToSql + Sync)> = params
            .iter()
            .map(|p| p as &(dyn tokio_postgres::types::ToSql + Sync))
            .collect();
        owner.execute(sql.as_str(), &refs).await?;
    }
    owner
        .batch_execute("BEGIN;SET LOCAL session_replication_role=replica;DELETE FROM admin_audit_log WHERE action='console.denied' AND before_state->>'actor'='static1@test';COMMIT")
        .await?;
    setjoin_conformance::fixture::remove(&owner, &actor).await?;
    setjoin_conformance::fixture::remove(&owner, &foreign).await?;
    match result {
        Ok(r) => r,
        Err(panic) => std::panic::resume_unwind(panic),
    }
}

async fn run_case(
    case: &Case,
    db: &Db,
    owner: &Arc<tokio_postgres::Client>,
    actor: &setjoin_conformance::fixture::Account,
    foreign: &setjoin_conformance::fixture::Account,
    ids: &mut Ids,
    undo: &mut Vec<(String, Vec<String>)>,
) -> Result<(), BoxError> {
    let mut toggles: Vec<(&str, bool)> = case.toggles.clone();
    if case.chat || case.name == "translate_chat_off" {
        toggles.push(("feature.chat", case.chat));
    }
    toggles.push(("feature.chat_compliance", case.compliance));
    for (key, on) in toggles {
        let previous: Option<bool> = owner
            .query_opt("SELECT enabled FROM feature_toggles WHERE key=$1", &[&key])
            .await?
            .map(|r| r.get(0));
        owner.execute("INSERT INTO feature_toggles(key,enabled) VALUES($1,$2) ON CONFLICT(key) DO UPDATE SET enabled=excluded.enabled", &[&key, &on]).await?;
        match previous {
            Some(p) => undo.push((
                "UPDATE feature_toggles SET enabled=($2::text)::boolean WHERE key=$1".into(),
                vec![key.into(), p.to_string()],
            )),
            None => undo.push((
                "DELETE FROM feature_toggles WHERE key=$1".into(),
                vec![key.into()],
            )),
        }
    }
    if let Some(status) = case.health {
        let name = format!("static1-{}", case.name);
        owner
            .execute(
                "INSERT INTO health_history(check_name,status,details) VALUES($1,$2,'static test')",
                &[&name, &status],
            )
            .await?;
        undo.push((
            "DELETE FROM health_history WHERE check_name=$1".into(),
            vec![name],
        ));
    }
    if case.telemetry.is_some() {
        let envelope = setjoin_config_secret::seal_column(
            b"static2-device-secret",
            b"blobs1-test-jwt-secret-for-recording",
            setjoin_config_secret::CryptoProfile::Standard,
        )?;
        let device: i64 = owner
            .query_one(
                "INSERT INTO devices(user_id,fingerprint,hmac_secret_enc,hmac_secret_key_id,enroll_state) VALUES($1,'static2-proof',$2,'v1','approved') RETURNING id",
                &[&actor.user, &envelope],
            )
            .await?
            .get(0);
        ids.device = Some(device);
        if case.telemetry == Some("foreign") {
            let envelope = setjoin_config_secret::seal_column(
                b"static2-foreign-secret",
                b"blobs1-test-jwt-secret-for-recording",
                setjoin_config_secret::CryptoProfile::Standard,
            )?;
            ids.foreign_device = Some(
                owner
                    .query_one(
                        "INSERT INTO devices(user_id,fingerprint,hmac_secret_enc,hmac_secret_key_id,enroll_state) VALUES($1,'static2-foreign-proof',$2,'v1','approved') RETURNING id",
                        &[&foreign.user, &envelope],
                    )
                    .await?
                    .get(0),
            );
        }
        if case
            .telemetry
            .is_some_and(|mode| mode.starts_with("legacy-"))
        {
            owner
                .execute("UPDATE devices SET hmac_secret='static2-device-secret',hmac_secret_enc=NULL,hmac_secret_key_id=NULL WHERE id=$1 AND user_id=$2", &[&device, &actor.user])
                .await?;
        }
    }
    // Provider: a fake OpenAI-compatible endpoint plus the `system_config` rows.
    let seen = Arc::new(Mutex::new(Vec::<Value>::new()));
    let mode = case.provider;
    let provider_owner = owner.clone();
    let actor_id = actor.user;
    let provider = if mode == Provider::None {
        None
    } else {
        let seen = seen.clone();
        Some(
            common::fake_upstream(move |request| {
                let seen = seen.clone();
                let observer = provider_owner.clone();
                async move {
                    let uri = request.uri().to_string();
                    let method = request.method().to_string();
                    let authorization = request.headers().get("authorization").and_then(|v| v.to_str().ok()).map(str::to_owned);
                    let content_type = request.headers().get("content-type").and_then(|v| v.to_str().ok()).map(str::to_owned);
                    let bytes = request.into_body().collect().await.unwrap().to_bytes();
                    let body: Value = setjoin_http_wire::input::parse_json(&bytes).expect("valid provider request");
                    let authorized = authorization.as_deref() == Some("Bearer static1-key");
                    let committed: i64 = observer.query_one("SELECT count(*) FROM chat_audit_log WHERE user_id=$1 AND action='translate.egress'", &[&actor_id]).await.unwrap().get(0);
                    seen.lock().unwrap().push(json!({"uri":uri,"method":method,"authorized":authorized,"contentType":content_type,"body":body,"audits_before_call":committed}));
                    let (status, reply) = match mode {
                        Provider::Fail => (500, r#"{"error":"boom"}"#),
                        Provider::Empty => (200, r#"{"choices":[]}"#),
                        _ => (200, r#"{"choices":[{"message":{"content":"Static1 <completion> & more"}}]}"#),
                    };
                    Response::builder().status(status).header("content-type", "application/json").body(common::full(reply)).unwrap()
                }
            })
            .await,
        )
    };
    if let Some(provider) = provider {
        let url = if mode == Provider::BadUrl {
            "ftp://static1.invalid/v1".to_owned()
        } else {
            format!("http://{provider}/v1")
        };
        let key = if mode == Provider::Sealed {
            {
                let deployment = "static2-deployment";
                let codec = setjoin_config_secret::ConfigSecretCodec::new(
                    setjoin_config_secret::keyring_from_env(deployment)?,
                )?;
                String::from_utf8(codec.encrypt("assist.api_key", br#""static1-key""#)?)?
            }
        } else {
            "\"static1-key\"".to_owned()
        };
        for (name, value) in [
            ("identity.deployment_id", "\"static2-deployment\"".into()),
            ("assist.provider_url", format!("\"{url}\"")),
            ("assist.model", "\"static1-model\"".to_owned()),
            ("assist.api_key", key),
        ] {
            let previous: Option<String> = owner
                .query_opt(
                    "SELECT value::text FROM system_config WHERE key=$1",
                    &[&name],
                )
                .await?
                .map(|r| r.get(0));
            owner.execute("INSERT INTO system_config(key,value) VALUES($1,$2::text::jsonb) ON CONFLICT(key) DO UPDATE SET value=excluded.value", &[&name, &value]).await?;
            match previous {
                Some(p) => undo.push((
                    "UPDATE system_config SET value=$2::text::jsonb WHERE key=$1".into(),
                    vec![name.into(), p],
                )),
                None => undo.push((
                    "DELETE FROM system_config WHERE key=$1".into(),
                    vec![name.into()],
                )),
            }
        }
    }
    // The actor owns a private channel with one message.
    let mut chat = None;
    if case.chat {
        let channel: i64 = owner
            .query_one(
                "INSERT INTO chat_channels(kind,name,visibility,created_by) VALUES('channel',$1,'private',$2) RETURNING id",
                &[&format!("static1-{}-{}", case.name, actor.user), &actor.user],
            )
            .await?
            .get(0);
        owner
            .execute(
                "INSERT INTO chat_channel_members(channel_id,user_id,role) VALUES($1,$2,'owner')",
                &[&channel, &actor.user],
            )
            .await?;
        let raw: String = owner.query_one("SELECT chat_message_send($1,$2,'Translate this message',NULL,'{}',NULL,'[]','text',NULL)::text", &[&actor.user, &channel]).await?.get(0);
        let message = serde_json::from_str::<Value>(&raw)?["messageId"]
            .as_i64()
            .ok_or("message ID")?;
        ids.message = Some(message);
        chat = Some((channel, message));
    }
    let trace = Observation {
        case,
        db,
        owner,
        actor,
        foreign,
        ids,
        seen: &seen,
        chat,
    };
    let result = trace.exercise().await;
    if let Some((channel, _)) = chat {
        owner.batch_execute(&format!("BEGIN;SET LOCAL session_replication_role=replica;DELETE FROM chat_audit_log WHERE channel_id={channel};COMMIT")).await?;
        owner
            .execute("DELETE FROM chat_messages WHERE channel_id=$1", &[&channel])
            .await?;
        owner
            .execute(
                "DELETE FROM chat_channels WHERE id=$1 AND created_by=$2",
                &[&channel, &actor.user],
            )
            .await?;
    }
    result
}

async fn chat_state(
    c: &tokio_postgres::Client,
    channel: i64,
    message: i64,
) -> Result<Value, BoxError> {
    let raw: String = c
        .query_one(
            "SELECT jsonb_build_object('body',body,'seq',seq,'changeSeq',(SELECT change_seq FROM chat_channels WHERE id=$2),'chainValid',(SELECT coalesce(bool_and(valid),true) FROM verify_chat_audit_chain($2)))::text FROM chat_messages WHERE id=$1 AND channel_id=$2",
            &[&message, &channel],
        )
        .await?
        .get(0);
    Ok(serde_json::from_str(&raw)?)
}

struct Observation<'a> {
    case: &'a Case,
    db: &'a Db,
    owner: &'a Arc<tokio_postgres::Client>,
    actor: &'a fixture::Account,
    foreign: &'a fixture::Account,
    ids: &'a Ids,
    seen: &'a Arc<Mutex<Vec<Value>>>,
    chat: Option<(i64, i64)>,
}

impl Observation<'_> {
    async fn exercise(&self) -> Result<(), BoxError> {
        let Self {
            case,
            db,
            actor,
            foreign,
            ids,
            ..
        } = *self;
        let uri = case.uri.replace(
            "{message}",
            &ids.message.map(|m| m.to_string()).unwrap_or_default(),
        );
        let fill = |s: &str| {
            s.replace("{domain}", &ids.actor_domain)
                .replace("{DOMAIN}", &ids.actor_domain.to_uppercase())
                .replace("{foreign_user}", &foreign.user.to_string())
                .replace("{device}", &ids.device.unwrap_or(0).to_string())
                .replace(
                    "{foreign_device}",
                    &ids.foreign_device.unwrap_or(0).to_string(),
                )
        };
        let body = fill(case.body);
        let (_dns, discovery) = discovery_fixture::for_path(case.uri).await?;
        let exec = common::patient_exec(db.app_dsn(), 3)?;
        let worker = common::patient_worker(db.worker_dsn(), 2)?;
        let factory = common::tx_factory(&exec, Some(&worker));
        let keys = Arc::new(common::recovery_keys());
        let surface = setjoin_http_adapters::surface::SurfaceRoute {
            tx_factory: factory.clone(),
            discovery,
            fallback: None,
            exec: exec.clone(),
            worker: Some(worker),
            keys: keys.clone(),
            issuer: "mailserver".into(),
            config: Arc::new(surface_config(case.cfg)),
            health: Arc::new(setjoin_static::health::HealthGate::new(false)),
        };
        let assist = setjoin_http_adapters::assist::AssistRoute {
            tx_factory: factory.clone(),
            exec: exec.clone(),
            keys: keys.clone(),
            issuer: "mailserver".into(),
        };
        let messages = setjoin_http_adapters::chat_b::ChatBRoute {
            tx_factory: factory,
            exec,
            keys,
            issuer: "mailserver".into(),
            store: None,
        };
        let table = RouteTable::default()
            .with(surface)
            .with(assist)
            .with(messages);
        let table = if case.uri.starts_with("/api/openapi.full.") {
            let gate = Arc::new(
                setjoin_authz::policy_gate::PolicyGate::new(
                    setjoin_pg::AppPool::from_dsn(db.app_dsn(), 2).map_err(|e| e.0)?,
                    Arc::new(common::recovery_keys()),
                    "mailserver",
                )
                .with_denylist(common::loaded_denylist(db).await?)
                .with_guest_allowlist(Arc::new(
                    setjoin_http_adapters::http_gate::GatewayGuestAllowlist,
                )),
            );
            table.with_policy_gate(
                setjoin_http_adapters::http_gate::PolicyGateHttpAdapter::new(gate),
            )
        } else {
            table
        };
        let gateway = Gateway::new(
            Config {
                trusted_proxies: TrustedProxies::parse("")?,
                upstream_header_timeout: setjoin_http_adapters::proxy::DEFAULT_HEADER_TIMEOUT,
                edge_limit: None,
            },
            table,
        )?;
        let forwards = Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let calls = forwards.clone();
        let probe = common::fake_upstream(move |_| {
            calls.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
            async {
                Response::builder()
                    .status(502)
                    .body(common::full("unexpected auth call"))
                    .unwrap()
            }
        })
        .await;
        let gateway = common::with_auth_probe(gateway, Some(probe));
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await?;
        let address = listener.local_addr()?;
        let (stop, stopped) = tokio::sync::oneshot::channel();
        let task = tokio::spawn(gateway.serve_until(listener, async {
            let _ = stopped.await;
        }));
        let mut builder = Request::builder().method(case.method).uri(&uri);
        let mut host = "mail.test".to_owned();
        for (name, value) in &case.headers {
            if *name == "host" {
                host = fill(value);
            } else {
                builder = builder.header(*name, fill(value));
            }
        }
        builder = builder
            .header("host", host)
            .header("x-request-id", format!("static1-{}", case.name))
            .header("origin", "http://mail.test");
        match case.auth {
            Auth::None => {}
            Auth::Actor => {
                builder = builder.header(
                    "authorization",
                    format!("Bearer {}", token(actor.user, None, false)),
                )
            }
            Auth::Foreign => {
                builder = builder.header(
                    "authorization",
                    format!("Bearer {}", token(foreign.user, None, false)),
                )
            }
            Auth::ActorPerm => {
                builder = builder.header(
                    "authorization",
                    format!(
                        "Bearer {}",
                        token(actor.user, Some(&["system.config"]), false)
                    ),
                )
            }
            Auth::ActorAdmin => {
                builder = builder.header(
                    "authorization",
                    format!("Bearer {}", token(actor.user, None, true)),
                )
            }
        }
        if let Some(device) = ids.device {
            use hmac::{Hmac, Mac};
            let timestamp = std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)?
                .as_secs()
                .to_string();
            let hash = format!(
                "{:x}",
                Sha256::digest(if case.telemetry == Some("body-mismatch") {
                    b"different".as_slice()
                } else {
                    body.as_bytes()
                })
            );
            let nonce = format!("static2-{}", case.name);
            let mut mac = Hmac::<Sha256>::new_from_slice(b"static2-device-secret")?;
            mac.update(format!("{device}:{timestamp}:POST:/telemetry:{hash}:{nonce}").as_bytes());
            let signature: String = if case.telemetry == Some("legacy-bad-mac") {
                "invalid".into()
            } else {
                mac.finalize()
                    .into_bytes()
                    .iter()
                    .map(|b| format!("{b:02x}"))
                    .collect()
            };
            builder = builder
                .header("x-device-timestamp", timestamp)
                .header("x-device-body-sha256", hash)
                .header("x-device-nonce", nonce)
                .header("x-device-hmac", signature);
        }
        let request = builder.body(common::full(body.clone()))?;
        let second_request = if case.repeat {
            let mut copy = Request::builder()
                .method(request.method().clone())
                .uri(request.uri().clone());
            for (name, value) in request.headers() {
                copy = copy.header(name, value);
            }
            Some(copy.body(common::full(body.clone()))?)
        } else {
            None
        };
        let outcome = async {
            let mut calls = std::iter::once(request).chain(second_request);
            for n in 1..=if case.repeat { 2 } else { 1 } {
                let before = operations::Before::read(self).await?;
                let sent = common::send(address, calls.next().ok_or("missing request")?).await;
                let status = sent.status().as_u16();
                let headers = sent.headers().clone();
                let response = common::body_bytes_unchecked(sent).await;
                let id = format!("static1-{}", case.name);
                if matches!(case.name, "metrics_open" | "metrics_success") {
                    metrics::verify(self.owner, &id, status, &headers, &response).await?;
                } else {
                    let expected = if case.method == "POST" {
                        operations::response(case, &uri, n)?
                    } else {
                        documents::response(case, &ids.actor_domain)?
                    };
                    expected.verify(&id, status, &headers, &response)?;
                }
                before.verify(self, n).await?;
                if forwards.load(std::sync::atomic::Ordering::SeqCst) != 0 {
                    return Err("unexpected remote auth call".into());
                }
            }
            Ok::<_, BoxError>(())
        }
        .await;
        let _ = stop.send(());
        task.await?;
        outcome
    }
}
/// Wrong names and malformed objects must fail before the provider is consulted.
#[tokio::test]
async fn assist_rejects_invalid_envelopes_before_provider_lookup() -> Result<(), BoxError> {
    let _serial = SERIAL.lock().await;
    let db = Db::for_case("assist-envelope").ok_or("missing test DB")?;
    let owner = db.connect().await?;
    let actor = setjoin_conformance::fixture::account(&owner, "assist-input").await?;
    let result = async {
        let configured: bool = owner.query_one("SELECT EXISTS(SELECT 1 FROM system_config WHERE key='assist.provider_url' AND value::text NOT IN ('null','\"\"'))", &[]).await?.get(0);
        if configured {
            return Err("unexpected provider on disposable database".into());
        }
        let exec = common::patient_exec(db.app_dsn(), 2)?;
        let route = setjoin_http_adapters::assist::AssistRoute {
            tx_factory: common::tx_factory(&exec, None),
            exec,
            issuer: "mailserver".into(),
            keys: Arc::new(common::recovery_keys()),
        };
        let gateway = Gateway::new(
            Config {
                trusted_proxies: TrustedProxies::parse("")?,
                upstream_header_timeout: setjoin_http_adapters::proxy::DEFAULT_HEADER_TIMEOUT,
                edge_limit: None,
            },
            RouteTable::default().with(route),
        )?;
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await?;
        let address = listener.local_addr()?;
        let (stop, shutdown) = tokio::sync::oneshot::channel();
        let task = tokio::spawn(gateway.serve_until(listener, async {
            let _ = shutdown.await;
        }));
        let mut problem = setjoin_conformance::check::problem(422, "/assist/complete", "Invalid JSON in request body.");
        problem["title"] = json!("Validation Failed");
        problem["type"] = json!("https://setjoin.com/errors/validation-failed");
        let invalid = crate::reply::Expected::json(422, problem).with("content-language", "en");
        let before = setjoin_conformance::fixture::snapshot(&owner, actor.mailbox).await?;
        let mut failures = vec![];
        for (label, raw) in [
            ("case", br#"{"MESSAGES":[{"role":"user","content":"hi"}]}"#.as_slice()),
            ("alias", br#"{"messages":[],"MESSAGES":[{"role":"user","content":"hi"}]}"#),
            ("duplicate", br#"{"messages":[],"messag\u0065s":[{"role":"user","content":"hi"}]}"#),
            ("unicode-alias", br#"{"me\u017fsages":[{"role":"user","content":"hi"}]}"#),
            ("nested-duplicate", br#"{"messages":[{"role":"user","rol\u0065":"assistant","content":"hi"}]}"#),
            ("root-array", br#"[[{"role":"user","content":"hi"}]]"#),
            ("nested-case", br#"{"messages":[{"ROLE":"user","content":"hi"}]}"#),
            ("extra-field", br#"{"messages":[{"role":"user","content":"hi","extra":true}]}"#),
            ("nested-array", br#"{"messages":[["user","hi"]]}"#),
            ("null-item", br#"{"messages":[null]}"#),
            ("extra-locale", br#"{"messages":[{"role":"user","content":"hi"}],"locale":"en","Locale":"fr"}"#),
            ("malformed-utf8", b"{\"messages\":[{\"role\":\"user\",\"content\":\"\xff\"}]}"),
            ("unpaired-surrogate", br#"{"messages":[{"role":"user","content":"\ud800"}]}"#),
        ] {
            let response = common::send(
                address,
                Request::post("/api/assist/complete")
                    .header("x-request-id", label)
                    .header("content-type", "application/json")
                    .header("authorization", format!("Bearer {}", common::recovery_token(actor.user)))
                    .body(common::full(raw))?,
            )
            .await;
            let status = response.status().as_u16();
            let headers = response.headers().clone();
            let bytes = common::body_bytes_unchecked(response).await;
            if let Err(error) = invalid.verify(label, status, &headers, &bytes) {
                failures.push(format!("{label}: {error}"));
            }
        }
        let _ = stop.send(());
        task.await?;
        if before != setjoin_conformance::fixture::snapshot(&owner, actor.mailbox).await? {
            return Err("invalid envelope changed the mailbox".into());
        }
        if !failures.is_empty() {
            return Err(failures.join(", ").into());
        }
        Ok::<_, BoxError>(())
    }
    .await;
    setjoin_conformance::fixture::remove(&owner, &actor).await?;
    result
}
