//! Configure the actual service provider, then host its auth or outer routes.
use super::*;
use base64::{
    engine::general_purpose::{STANDARD, URL_SAFE_NO_PAD},
    Engine,
};
pub const ENC: &str = "idfed3-test-encryption-key-at-least-32-bytes";
pub const ENTITY: &str = "idfed3";
pub fn fixture() -> Value {
    serde_json::from_str(include_str!(
        "../../../../tests/conformance/identity-login/keys.json"
    ))
    .unwrap()
}
pub fn config() -> Result<Config, Err> {
    let path = corpus();
    let fields = vec![
        ("SETJOIN_CONFIG", None),
        (
            "JWT_SECRET",
            Some(fixture()["secret"].as_str().unwrap().to_owned()),
        ),
        ("JWT_SIGNING_ALG", Some("ES256".into())),
        ("CRYPTO_ALGORITHM_PROFILE", Some("standard".into())),
        ("SAML_ENABLED", Some("true".into())),
        (
            "SAML_CERT_FILE",
            Some(path.join("sp-cert.pem").display().to_string()),
        ),
        (
            "SAML_KEY_FILE",
            Some(path.join("sp-key.pem").display().to_string()),
        ),
        ("DB_ENCRYPTION_KEY", Some(ENC.into())),
    ];
    let before: Vec<_> = fields
        .iter()
        .map(|(k, _)| (*k, std::env::var_os(k)))
        .collect();
    for (k, v) in &fields {
        match v {
            Some(v) => std::env::set_var(k, v),
            None => std::env::remove_var(k),
        }
    }
    let result = Config::from_env();
    for (k, v) in before {
        match v {
            Some(v) => std::env::set_var(k, v),
            None => std::env::remove_var(k),
        }
    }
    result.map_err(Into::into)
}
pub struct Env {
    pub c: tokio_postgres::Client,
    pub gw: Server,
    auth: Server,
    pub outer:bool,
    old: Vec<(&'static str, Option<bool>)>,
}
impl Env {
    pub async fn start(outer:bool)->Result<Self,Err>{
        Self::configured(outer,"Redirect",ENTITY).await
    }
    pub async fn configured(outer:bool,binding:&str,entity:&str)->Result<Self,Err>{
        let db = Db::for_case("IDFED3-saml").expect("assigned DB required");
        let c = db.connect().await?;
        c.query_one(
            "SELECT pg_advisory_lock(hashtextextended('gofree-idlogin1-oracle',0))",
            &[],
        )
        .await?;
        common::signing_key(&c).await;
        let mut old = Vec::new();
        for (key, value) in [
            ("feature.rate_limit", false),
            ("feature.identity_model_v2", false),
        ] {
            old.push((
                key,
                c.query_opt("SELECT enabled FROM feature_toggles WHERE key=$1", &[&key])
                    .await?
                    .map(|r| r.get(0)),
            ));
            c.execute("INSERT INTO feature_toggles(key,enabled) VALUES($1,$2) ON CONFLICT(key) DO UPDATE SET enabled=excluded.enabled",&[&key,&value]).await?;
        }
        setjoin_conformance::identity::seed_idp(&c, entity, binding, ENC).await?;
        let mut config = config()?;
        config.direct_dsn = db.direct.clone();
        let native = Arc::new(
            AuthServer::load(
                setjoin_pg::AppPool::from_dsn(db.app_dsn(), 4).unwrap(),
                config,
            )
            .await?,
        );
        let auth=auth_server(native).await;
        let gw=gateway(auth.addr,outer).await;
        Ok(Self{c,gw,auth,old,outer})
    }
    pub async fn close(self) -> Result<(), Err> {
        let metrics = request(self.gw.addr, "GET", "/_gateway/metrics", String::new(), &[])
                .await.map(|r| setjoin_conformance::active_metrics(&r.2));
        self.gw.close().await;
        self.auth.close().await;
        self.c
            .execute(
                "DELETE FROM saml_sp_registrations WHERE id IN (34101,34102)",
                &[],
            )
            .await?;
        // A SAML login creates the registration's identity source; leave no trace of it.
        self.c
            .execute(
                "WITH s AS (SELECT x.id FROM identity_sources x WHERE x.provider_key IN ('saml:34101','saml:34102') AND NOT EXISTS (SELECT 1 FROM user_identity_links l WHERE l.source_id=x.id)), a AS (DELETE FROM identity_auth_shadow_hours WHERE source_id IN (SELECT id FROM s)), b AS (DELETE FROM identity_auth_shadow_link_evidence WHERE source_id IN (SELECT id FROM s)), c AS (DELETE FROM identity_shadow_divergences WHERE source_id IN (SELECT id FROM s)) DELETE FROM identity_sources WHERE id IN (SELECT id FROM s)",
                &[],
            )
            .await?;
        for (key, old) in self.old {
            match old {
                Some(v) => {
                    self.c
                        .execute(
                            "UPDATE feature_toggles SET enabled=$2 WHERE key=$1",
                            &[&key, &v],
                        )
                        .await?;
                }
                None => {
                    self.c
                        .execute("DELETE FROM feature_toggles WHERE key=$1", &[&key])
                        .await?;
                }
            }
        }
        self.c
            .execute(
                "SELECT pg_notify('config_changed','{\"key\":\"saml_sp\"}')",
                &[],
            )
            .await?;
        if !metrics? {return Err("invalid gateway metrics".into());}
        Ok(())
    }
}

pub fn encoded_idp(entity: &str) -> String {
    percent_encoding::utf8_percent_encode(entity, percent_encoding::NON_ALPHANUMERIC).to_string()
}

pub fn sp_session(audience: &str) -> Result<String, Err> {
    let pem = include_str!("../../../../tests/conformance/identity-saml/sp-key.pem");
    let der = STANDARD.decode(
        pem.lines()
            .filter(|l| !l.starts_with("---"))
            .collect::<String>(),
    )?;
    let key = ring::signature::RsaKeyPair::from_pkcs8(&der).map_err(|_| "fixture SP key")?;
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)?
        .as_secs();
    let claims = json!({"iss":"https://auth.idfed3.test","aud":audience,"sub":"existing@idfed3.test","iat":now-60,"nbf":now-60,"exp":now+3600,"saml-session":true,"attr":{"memberOf":["users"]}});
    let input = format!(
        "{}.{}",
        URL_SAFE_NO_PAD.encode(br#"{"alg":"RS256","typ":"JWT"}"#),
        URL_SAFE_NO_PAD.encode(claims.to_string())
    );
    let mut signature = vec![0; key.public().modulus_len()];
    key.sign(
        &ring::signature::RSA_PKCS1_SHA256,
        &ring::rand::SystemRandom::new(),
        input.as_bytes(),
        &mut signature,
    )
    .map_err(|_| "fixture SP signature")?;
    Ok(format!("{input}.{}", URL_SAFE_NO_PAD.encode(signature)))
}

pub async fn access_age(
    c: &tokio_postgres::Client,
    user: i64,
    acr: &str,
    jti: &str,
    age: u64,
) -> Result<String, Err> {
    let email: String = c
        .query_one("SELECT email FROM users WHERE id=$1", &[&user])
        .await?
        .get(0);
    let exec = setjoin_pg::AppPool::from_dsn(&std::env::var("DB_APP_DSN")?, 4).unwrap();
    let keys = setjoin_authz::signing_keys::KeySet::load(
        &exec,
        fixture()["secret"].as_str().unwrap().as_bytes(),
        setjoin_config_secret::CryptoProfile::Standard,
    )
    .await?;
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)?
        .as_secs();
    keys.sign(&json!({"uid":user,"email":email,"typ":"access","iss":"mailserver","aud":["mailserver-gateway"],"iat":now-age,"nbf":now-age,"exp":now+3600,"jti":jti,"fam":"idfed3-family","acr":acr,"amr":["pwd","otp"]}).to_string()).map_err(Into::into)
}

pub async fn access(
    c: &tokio_postgres::Client,
    user: i64,
    acr: &str,
    jti: &str,
) -> Result<String, Err> {
    access_age(c, user, acr, jti, 60).await
}

pub const LOGIN:&str="/auth/saml/idfed3/login";

/// Observe the live configuration through HTTP while the listener catches up.
/// Validate every old and new response and reject any intermediate failure.
pub async fn wait(env:&Env,entity:&str,available:bool)->Result<(),Err>{
    let deadline=tokio::time::Instant::now()+std::time::Duration::from_secs(12);
    let path=format!("/auth/saml/{entity}/login");
    loop{
        let watch=observation::Watch::start(env,&[]).await?;
        let reply=request(env.gw.addr,"GET",&path,String::new(),&[]).await?;
        let present=reply.0==302;
        if present{
            tracking::login(reply,watch.started,entity,&path,false,false)?;
        }else{verify(&path,reply,not_found())?;}
        watch.unchanged(env).await?;
        if present==available{return Ok(())}
        if tokio::time::Instant::now()>=deadline{return Err("SAML provider registration failed to change".into())}
        // Failed reloads reconnect after five seconds. Pace HTTP reads within the normal login budget.
        tokio::time::sleep(std::time::Duration::from_secs(2)).await;
    }
}
