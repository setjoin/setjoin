//! Device proof, policy and check-in through the dedicated auth listener.
use crate::common;
use common::listener::{auth_server, gateway};
use hyper::Request;
use serde_json::{json, Value};
use setjoin_auth::{body, AuthServer, Config};
use setjoin_conformance::{check, fixture, harness::Db};
use std::sync::Arc;
use tokio_postgres::Client;

type Err = Box<dyn std::error::Error + Send + Sync>;
static SERIAL: tokio::sync::Mutex<()> = tokio::sync::Mutex::const_new(());
const SECRET_A: &str = "a341a341a341a341a341a341a341a341a341a341a341a341a341a341a341a341";
const SECRET_B: &str = "b341b341b341b341b341b341b341b341b341b341b341b341b341b341b341b341";
const WRONG_SECRET: &str = "0000000000000000000000000000000000000000000000000000000000000000";
const SEEDED_SEEN: &str = "2026-01-02T03:04:05Z";

async fn request(
    addr: std::net::SocketAddr,
    method: &str,
    uri: &str,
    payload: &str,
    headers: &[(String, String)],
) -> Result<(u16, Value, String), Err> {
    let client: hyper_util::client::legacy::Client<_, setjoin_auth::Body> =
        hyper_util::client::legacy::Client::builder(hyper_util::rt::TokioExecutor::new())
            .build_http();
    let mut req = Request::builder()
        .method(method)
        .uri(format!("http://{addr}{uri}"))
        .header("host", "auth.device341.test")
        .header("user-agent", "DEVICE341 oracle");
    if method == "POST" {
        req = req.header("content-type", "application/json");
    }
    for (k, v) in headers {
        req = req.header(k.as_str(), v.as_str());
    }
    let resp = client.request(req.body(body(payload.to_owned()))?).await?;
    common::http::receive(resp, method).await
}
fn now() -> i64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_secs() as i64
}
fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}
fn sha(bytes: &[u8]) -> String {
    use sha2::{Digest, Sha256};
    hex(&Sha256::digest(bytes))
}
struct Sign<'a> {
    id: i64,
    secret: &'a str,
    method: &'a str,
    uri: &'a str,
    payload: &'a str,
    nonce: &'a str,
    ts: String,
    hash: Option<String>,
}
impl Sign<'_> {
    fn headers(self) -> Vec<(String, String)> {
        let hash = self.hash.unwrap_or_else(|| sha(self.payload.as_bytes()));
        let key = ring::hmac::Key::new(ring::hmac::HMAC_SHA256, self.secret.as_bytes());
        let challenge = format!(
            "{}:{}:{}:{}:{hash}:{}",
            self.id, self.ts, self.method, self.uri, self.nonce
        );
        let mac = hex(ring::hmac::sign(&key, challenge.as_bytes()).as_ref());
        vec![
            ("x-device-timestamp".into(), self.ts),
            ("x-device-nonce".into(), self.nonce.into()),
            ("x-device-body-sha256".into(), hash),
            ("x-device-hmac".into(), mac),
        ]
    }
}
struct Step {
    method: &'static str,
    uri: String,
    payload: String,
    headers: Vec<(String, String)>,
}
fn burst(n: usize) -> String {
    (0..n)
        .map(|i| format!(r#"{{"type":"burst","data":"{i}"}}"#))
        .collect::<Vec<_>>()
        .join(",")
}
fn main_nonce(route: &str, kind: &str) -> String {
    match kind {
        "nonce-too-long" => "n".repeat(129),
        "nonce-max" => "n".repeat(128),
        "nonce-purge" => "gofree341-stale".to_owned(),
        _ => format!("gofree341-{route}-{kind}"),
    }
}
fn step(route: &str, kind: &str, s: &Seed, etag: Option<&str>, nonce: &str) -> Step {
    let (a, b) = (s.dev_a, s.dev_b);
    let (method, uri, payload) = if route == "policy" {
        let uri = match kind {
            "invalid-input" => "/device/policy".to_owned(),
            "malformed-id" => "/device/policy?device_id=abc".to_owned(),
            "prefix-id" => format!("/device/policy?device_id={a}x"),
            _ => format!("/device/policy?device_id={a}"),
        };
        (
            if kind == "head" { "HEAD" } else { "GET" },
            uri,
            String::new(),
        )
    } else {
        let payload = match kind {
            "prelude" => format!(r#"{{"device_id":{a}}}"#),
            "invalid-input" => r#"{"policy_version":0}"#.to_owned(),
            "malformed-id" => format!(r#"{{"device_id":"{a}"}}"#),
            "malformed-json" => "{bad".to_owned(),
            "invalid-events" => format!(r#"{{"device_id":{a},"events":"os_update"}}"#),
            "positional-event" => format!(
                r#"{{"device_id":{a},"events":[["os_update","2026-01-02T03:04:05Z","17.1"]]}}"#
            ),
            "null-event" => format!(r#"{{"device_id":{a},"events":[null,{{"type":"crash"}}]}}"#),
            "folded-keys" => format!(
                r#"{{"DEVICE_ID":{a},"Events":[{{"TYPE":"os_update","Data":"folded"}}],"Policy_Version":0}}"#
            ),
            "current-version" => format!(
                r#"{{"device_id":{a},"policy_version":{}}}"#,
                etag.unwrap_or("0")
            ),
            "duplicate-id" => format!(r#"{{"device_id":{b},"device_id":{a},"policy_version":0}}"#),
            "event-cap" => format!(r#"{{"device_id":{a},"events":[{}]}}"#, burst(100)),
            "event-flood" => format!(r#"{{"device_id":{a},"events":[{}]}}"#, burst(101)),
            "oversize" => format!(r#"{{"device_id":{a},"pad":"{}"}}"#, "x".repeat(70_000)),
            _ => format!(
                r#"{{"device_id":{a},"policy_version":0,"events":[{{"type":"os_update","timestamp":"2026-01-02T03:04:05Z","data":"17.1"}},{{"type":"jailbreak_detected","data":"<frida>&"}}]}}"#
            ),
        };
        ("POST", "/device/checkin".to_owned(), payload)
    };
    let secret = match kind {
        "cross-tenant" => SECRET_B,
        "bad-hmac" => WRONG_SECRET,
        _ => SECRET_A,
    };
    let ts = match kind {
        "expired" => (now() - 600).to_string(),
        "future-skew" => (now() + 600).to_string(),
        "skew-inside" => (now() - 240).to_string(),
        "success" => jiff::Timestamp::from_second(now())
            .unwrap()
            .to_zoned(jiff::tz::TimeZone::UTC)
            .strftime("%Y-%m-%dT%H:%M:%SZ")
            .to_string(),
        _ => now().to_string(),
    };
    let unsigned = matches!(
        kind,
        "missing-proof" | "invalid-input" | "malformed-id" | "malformed-json" | "oversize"
    );
    let mut headers = if unsigned {
        Vec::new()
    } else {
        Sign {
            id: a,
            secret,
            method,
            uri: &uri,
            payload: &payload,
            nonce,
            ts,
            hash: (kind == "body-digest").then(|| sha(b"gofree341-tampered-body")),
        }
        .headers()
    };
    match (kind, etag) {
        ("not-modified" | "wipe-etag", Some(tag)) => {
            headers.push(("if-none-match".into(), tag.into()))
        }
        ("stale-etag", _) => headers.push(("if-none-match".into(), "1".into())),
        _ => {}
    }
    Step {
        method,
        uri,
        payload,
        headers,
    }
}

struct Seed {
    a: fixture::Account,
    b: fixture::Account,
    dev_a: i64,
    dev_b: i64,
    dept: Option<i64>,
}
impl Seed {
    async fn create(c: &Client, master: &str, kind: &str) -> Result<Self, Err> {
        let residue: i64 = c
            .query_one(
                "SELECT count(*) FROM device_policy WHERE device_id IS NULL AND policy_key LIKE 'gofree341\\_%'",
                &[],
            )
            .await?
            .get(0);
        if residue != 0 {
            return Err(
                "gofree341 org-wide device_policy residue; baseline V001 org-wide rows are part of the corpus"
                    .into(),
            );
        }
        let a = fixture::account(c, "device341-actor").await?;
        let b = fixture::account(c, "device341-foreign").await?;
        let mut seed = Seed {
            a,
            b,
            dev_a: 0,
            dev_b: 0,
            dept: None,
        };
        if let Err(error) = seed.populate(c, master, kind).await {
            seed.cleanup(c).await?;
            return Err(error);
        }
        Ok(seed)
    }
    async fn populate(&mut self, c: &Client, master: &str, kind: &str) -> Result<(), Err> {
        let seal = |secret: &str| {
            setjoin_config_secret::seal_column(
                secret.as_bytes(),
                master.as_bytes(),
                setjoin_config_secret::CryptoProfile::Standard,
            )
        };
        let (plain_a, enc_a, key_a): (Option<&str>, Option<Vec<u8>>, Option<&str>) = match kind {
            "legacy-secret" => (Some(SECRET_A), None, None),
            "unknown-key" => (None, Some(seal(SECRET_A)?), Some("v2")),
            "corrupt-envelope" => (
                None,
                Some(b"gofree341-not-an-envelope".to_vec()),
                Some("v1"),
            ),
            "no-secret" => (None, None, None),
            _ => (None, Some(seal(SECRET_A)?), Some("v1")),
        };
        let enc_b = Some(seal(SECRET_B)?);
        let insert = "INSERT INTO devices(user_id,device_name,platform,os_version,app_version,fingerprint,hmac_secret,hmac_secret_enc,hmac_secret_key_id,last_seen) VALUES($1,$2,'ios','17.0','1.0.0',$3,$4,$5,$6,$7::text::timestamptz) RETURNING id";
        self.dev_a = c
            .query_one(
                insert,
                &[
                    &self.a.user,
                    &"Oracle device A",
                    &"gofree341-fingerprint-a-0123456789abcdef",
                    &plain_a,
                    &enc_a,
                    &key_a,
                    &SEEDED_SEEN,
                ],
            )
            .await?
            .get(0);
        self.dev_b = c
            .query_one(
                insert,
                &[
                    &self.b.user,
                    &"Oracle device B",
                    &"gofree341-fingerprint-b-0123456789abcdef",
                    &None::<&str>,
                    &enc_b,
                    &Some("v1"),
                    &SEEDED_SEEN,
                ],
            )
            .await?
            .get(0);
        c.execute(
            "INSERT INTO device_policy(device_id,policy_key,policy_value) VALUES($1,'gofree341_lock_timeout','300'),($1,'gofree341_note','<b>&ok</b>'),($2,'gofree341_lock_timeout','60'),($2,'gofree341_foreign','never-a')",
            &[&self.dev_a, &self.dev_b],
        )
        .await?;
        match kind {
            "revoked" => {
                c.execute(
                    "UPDATE devices SET enroll_state='revoked',revoked_at=now() WHERE id=$1",
                    &[&self.dev_a],
                )
                .await?;
            }
            "wipe" => {
                c.execute(
                    "UPDATE devices SET wipe_requested=true WHERE id=$1",
                    &[&self.dev_a],
                )
                .await?;
            }
            "nonce-purge" => {
                c.execute(
                    "INSERT INTO device_auth_nonces(device_id,nonce,expires_at,claimed_at) VALUES($1,'gofree341-stale',now()-interval '1 hour',now()-interval '2 hours')",
                    &[&self.dev_a],
                )
                .await?;
            }
            "group" => {
                let dept: i64 = c
                    .query_one("INSERT INTO departments(name,path,ldap_ou) VALUES('gofree341-dept','/gofree341-dept','ou=gofree341') RETURNING id", &[])
                    .await?
                    .get(0);
                self.dept = Some(dept);
                c.execute(
                    "UPDATE users SET department_id=$1 WHERE id=$2",
                    &[&dept, &self.a.user],
                )
                .await?;
                c.execute(
                    "INSERT INTO device_policy_groups(group_type,group_id,policy_key,policy_value) VALUES('department',$1,'gofree341_layer','group'),('department',$1,'gofree341_group_only','d')",
                    &[&dept],
                )
                .await?;
                c.execute(
                    "INSERT INTO device_policy(device_id,policy_key,policy_value) VALUES(NULL,'gofree341_layer','global'),(NULL,'gofree341_global_only','g'),($1,'gofree341_layer','device')",
                    &[&self.dev_a],
                )
                .await?;
            }
            _ => {}
        }
        Ok(())
    }
    async fn effects(&self, c: &Client) -> Result<Value, Err> {
        let users = [self.a.user, self.b.user];
        let ids = [self.dev_a, self.dev_b];
        let raw: String = c.query_one("SELECT jsonb_build_object(
          'devices',(SELECT jsonb_agg(d ORDER BY d.id) FROM devices d WHERE d.user_id=ANY($1)),
          'policies',(SELECT jsonb_agg(p ORDER BY p.id) FROM device_policy p WHERE p.device_id=ANY($2) OR p.device_id IS NULL),
          'events',(SELECT COALESCE(jsonb_agg(e ORDER BY e.id),'[]') FROM device_events e WHERE e.device_id=ANY($2)),
          'nonces',(SELECT COALESCE(jsonb_agg(n ORDER BY n.device_id,n.nonce),'[]') FROM device_auth_nonces n WHERE n.device_id=ANY($2)),
          'audit',(SELECT COALESCE(jsonb_agg(a ORDER BY a.id),'[]') FROM audit_log a WHERE a.user_id=ANY($1)),
          'intents',(SELECT COALESCE(jsonb_agg(i ORDER BY i.id),'[]') FROM notify_intents i),
          'receipts',(SELECT COALESCE(jsonb_agg(r.operation_id ORDER BY r.operation_id),'[]') FROM rust_operation_receipts r WHERE r.family='F21'))::text",
          &[&&users[..], &&ids[..]]).await?.get(0);
        Ok(serde_json::from_str(&raw)?)
    }
    async fn cleanup(&self, c: &Client) -> Result<(), Err> {
        let ids = format!("{},{}", self.dev_a, self.dev_b);
        c.batch_execute(&format!("BEGIN;SET LOCAL session_replication_role=replica;DELETE FROM device_auth_nonces WHERE device_id IN ({ids});DELETE FROM device_events WHERE device_id IN ({ids});DELETE FROM device_policy WHERE device_id IN ({ids}) OR (device_id IS NULL AND policy_key LIKE 'gofree341\\_%');DELETE FROM device_policy_groups WHERE policy_key LIKE 'gofree341\\_%';DELETE FROM devices WHERE id IN ({ids});COMMIT;")).await?;
        if let Some(dept) = self.dept {
            c.execute(
                "UPDATE users SET department_id=NULL WHERE id=$1",
                &[&self.a.user],
            )
            .await?;
            c.execute("DELETE FROM departments WHERE id=$1", &[&dept])
                .await?;
        }
        fixture::remove(c, &self.a).await?;
        fixture::remove(c, &self.b).await?;
        Ok(())
    }
}

async fn run(route: &'static str, kind: &'static str) -> Result<(), Err> {
    let _serial = SERIAL.lock().await;
    let Some(db) = Db::for_case("DEVICE341-http") else {
        return Ok(());
    };
    let app = db
        .app
        .clone()
        .ok_or("DB_APP_DSN is required for check-in heartbeat under RLS")?;
    let c = db.connect().await?;
    c.query_one(
        "SELECT pg_advisory_lock(hashtextextended('gofree-idlogin1-oracle',0))",
        &[],
    )
    .await?;
    let result = exercise(&db, &c, &app, route, kind).await;
    c.query_one(
        "SELECT pg_advisory_unlock(hashtextextended('gofree-idlogin1-oracle',0))",
        &[],
    )
    .await?;
    result
}
async fn exercise(
    db: &Db,
    c: &Client,
    app: &str,
    route: &'static str,
    kind: &'static str,
) -> Result<(), Err> {
    common::signing_key(c).await;
    let receipts = common::receipt_ids(c).await;
    let keys: Value = serde_json::from_str(include_str!(
        "../../../tests/conformance/identity-login/keys.json"
    ))?;
    let master = keys["secret"]
        .as_str()
        .ok_or("keys.json secret")?
        .to_owned();
    let seed = Seed::create(c, &master, kind).await?;
    let outcome = async {
        let exec = setjoin_pg::AppPool::from_dsn(app, 4).map_err(|e| e.0)?;
        let auth = auth_server(Arc::new(
            AuthServer::load(exec, Config::for_secret(master.clone())).await?,
        ))
        .await;
        let gw = gateway(auth.addr, false).await;
        let observed = observe(db, c, &seed, gw.addr, route, kind).await;
        gw.close().await;
        auth.close().await;
        observed
    }
    .await;
    let cleaned = seed.cleanup(c).await;
    common::assert_receipts_unchanged(c, &receipts).await;
    outcome.and(cleaned)
}

#[derive(Clone, Copy)]
enum ResultKind {
    Policy,
    NotModified,
    Refused,
    MissingId,
    TooManyEvents,
    InvalidBody,
    Head,
}
impl ResultKind {
    fn expected(kind: &str) -> Self {
        match kind {
            "prelude" | "success" | "repeat" | "prefix-id" | "skew-inside" | "stale-etag"
            | "wipe" | "wipe-etag" | "group" | "nonce-purge" | "nonce-max" | "current-version"
            | "event-cap" => Self::Policy,
            "not-modified" => Self::NotModified,
            "invalid-input" | "malformed-id" | "malformed-json" | "oversize" | "duplicate-id"
            | "folded-keys" => Self::MissingId,
            "invalid-events" | "null-event" | "positional-event" => Self::InvalidBody,
            "event-flood" => Self::TooManyEvents,
            "head" => Self::Head,
            "cross-tenant"
            | "missing-proof"
            | "bad-hmac"
            | "expired"
            | "future-skew"
            | "revoked"
            | "body-digest"
            | "cross-endpoint-nonce"
            | "nonce-too-long"
            | "unknown-key"
            | "corrupt-envelope"
            | "no-secret"
            | "legacy-secret" => Self::Refused,
            _ => panic!("no device contract for {kind}"),
        }
    }
}

fn fresh(value: &Value, start: i64) -> Result<jiff::Timestamp, Err> {
    let timestamp = value
        .as_str()
        .ok_or("missing timestamp")?
        .parse::<jiff::Timestamp>()?;
    if !(start..=now()).contains(&timestamp.as_second()) {
        return Err("timestamp outside request interval".into());
    }
    Ok(timestamp)
}

// FNV-1a 64 test vectors for the V001 global policy plus the exact keys
// installed above, with device > department > global priority.
fn policy(kind: &str) -> (Value, i64, bool) {
    let mut map = json!({"copy_paste":"allow","screen_capture":"allow","encryption":"required",
        "watermark":"false","notification_profile":"push","max_offline_days":"30",
        "gofree341_lock_timeout":"300","gofree341_note":"<b>&ok</b>"});
    match kind {
        "wipe" | "wipe-etag" => (map, 1144166866287859359, true),
        "group" => {
            map["gofree341_layer"] = json!("device");
            map["gofree341_group_only"] = json!("d");
            map["gofree341_global_only"] = json!("g");
            (map, 4363677796059842237, false)
        }
        _ => (map, 1144165766776231148, false),
    }
}

struct Call<'a> {
    seed: &'a Seed,
    step: &'a Step,
    kind: &'a str,
    nonce: &'a str,
    result: ResultKind,
}
impl Call<'_> {
    fn check_response(&self, response: (u16, Value, String), start: i64) -> Result<(), Err> {
        let (status, headers, raw) = response;
        let (want_status, error) = match self.result {
            ResultKind::Policy => (200, None),
            ResultKind::NotModified => (304, None),
            ResultKind::MissingId => (400, Some("device_id is required")),
            ResultKind::InvalidBody => (400, Some("invalid request body")),
            ResultKind::TooManyEvents => (400, Some("too many events")),
            ResultKind::Refused => (401, Some("device authentication failed")),
            ResultKind::Head => (405, Some("method not allowed")),
        };
        if status != want_status {
            return Err(format!("expected HTTP {want_status}, got {status}").into());
        }
        if want_status == 304 {
            check::same("304 headers", &json!({}), &headers)?;
            if !raw.is_empty() {
                return Err("304 carried a body".into());
            }
            return Ok(());
        }
        let mut wanted_headers =
            json!({"content-type":"application/json","cache-control":"no-store"});
        if want_status == 405 {
            wanted_headers["allow"] = json!("GET");
        }
        let wanted = if let Some(message) = error {
            json!({"error":message})
        } else {
            let (policies, version, wipe) = policy(self.kind);
            wanted_headers["etag"] = json!(version.to_string());
            wanted_headers["cache-control"] = json!("private, max-age=300");
            if self.step.method == "POST" {
                let mut reply =
                    json!({"policy_version":version,"policy":policies,"wipe_requested":wipe});
                if self.kind == "current-version" {
                    reply["policy"] = Value::Null;
                }
                if wipe {
                    reply["wipe_reason"] = json!("Administrator requested remote wipe");
                }
                reply
            } else {
                let body: Value = serde_json::from_str(&raw)?;
                fresh(&body["updated_at"], start)?;
                if !body["updated_at"].as_str().unwrap().ends_with('Z') {
                    return Err("non-UTC policy time".into());
                }
                json!({"device_id": self.seed.dev_a,"policies":policies,"policy_version":version,
                    "updated_at":body["updated_at"],"wipe_requested":wipe})
            }
        };
        if self.step.method == "HEAD" {
            wanted_headers["content-length"] = json!((wanted.to_string().len() + 1).to_string());
            if !raw.is_empty() {
                return Err("HEAD carried a body".into());
            }
        } else {
            check::same("device reply", &wanted, &serde_json::from_str(&raw)?)?;
        }
        check::same("device headers", &wanted_headers, &headers)?;
        Ok(())
    }
    fn check_effects(&self, mut wanted: Value, after: &Value, start: i64) -> Result<(), Err> {
        let device = self.seed.dev_a;
        // The proof spends the nonce before the handler sees an invalid event
        // or a HEAD request. An oversized list is rejected before any proof.
        if matches!(
            self.result,
            ResultKind::Policy
                | ResultKind::NotModified
                | ResultKind::InvalidBody
                | ResultKind::Head
        ) {
            let mut actual = after["nonces"].clone();
            let row = check::row_mut(&mut actual, "nonce", &json!(self.nonce))?;
            let claimed = fresh(&row["claimed_at"], start)?;
            let expires = row["expires_at"]
                .as_str()
                .ok_or("missing expiry")?
                .parse::<jiff::Timestamp>()?;
            if expires != claimed.checked_add(jiff::SignedDuration::from_secs(660))? {
                return Err("wrong nonce lifetime".into());
            }
            let nonces = wanted["nonces"].as_array_mut().ok_or("nonces")?;
            if self.kind == "nonce-purge" {
                if nonces.len() != 1 || nonces[0]["nonce"] != self.nonce {
                    return Err("missing expired claim".into());
                }
                nonces.clear();
            }
            nonces.push(json!({"device_id":device,"nonce":self.nonce,"claimed_at":row["claimed_at"],"expires_at":row["expires_at"]}));
            nonces.sort_by(|a, b| a["nonce"].as_str().cmp(&b["nonce"].as_str()));
        }
        if self.step.method == "POST"
            && matches!(self.result, ResultKind::Policy | ResultKind::NotModified)
        {
            let mut devices = after["devices"].clone();
            let seen = &check::row_mut(&mut devices, "id", &json!(device))?["last_seen"];
            fresh(seen, start)?;
            let actor = check::row_mut(&mut wanted["devices"], "id", &json!(device))?;
            if &actor["last_seen"] == seen {
                return Err("heartbeat did not advance".into());
            }
            actor["last_seen"] = seen.clone();
            let input: Value = serde_json::from_str(&self.step.payload)?;
            let events = wanted["events"].as_array_mut().ok_or("events")?;
            let mut previous = events.last().and_then(|e| e["id"].as_i64()).unwrap_or(0);
            for event in input["events"].as_array().into_iter().flatten() {
                let row = &after["events"][events.len()];
                let id = row["id"]
                    .as_i64()
                    .filter(|&i| i > previous)
                    .ok_or("event missing or out of order")?;
                previous = id;
                events.push(json!({"id":id,"device_id":device,"event_type":event["type"],"event_data":{"data":event["data"]},
                    "created_at":seen,"severity":"info","details":{},"occurred_at":seen}));
            }
        }
        check::same("device effects", &wanted, after)?;
        Ok(())
    }
    async fn send(&self, db: &Db, c: &Client, addr: std::net::SocketAddr) -> Result<(), Err> {
        let mut stream = db.listen("session_revoke").await?;
        let before = self.seed.effects(c).await?;
        let start = now();
        let p = self.step;
        let reply = request(addr, p.method, &p.uri, &p.payload, &p.headers).await?;
        self.check_response(reply, start)?;
        self.check_effects(before, &self.seed.effects(c).await?, start)?;
        if !stream.drain(c).await?.is_empty() {
            return Err("unexpected revocation".into());
        }
        Ok(())
    }
}

async fn observe(
    db: &Db,
    c: &Client,
    s: &Seed,
    addr: std::net::SocketAddr,
    route: &str,
    kind: &str,
) -> Result<(), Err> {
    let nonce = main_nonce(route, kind);
    let prelude = match kind {
        "not-modified" | "current-version" => Some(route),
        "wipe-etag" | "cross-endpoint-nonce" => Some("policy"),
        _ => None,
    };
    let mut tag = None;
    if let Some(first) = prelude {
        let initial = if kind == "cross-endpoint-nonce" {
            nonce.clone()
        } else {
            format!("{nonce}-prelude")
        };
        let p = step(first, "prelude", s, None, &initial);
        Call {
            seed: s,
            step: &p,
            kind: "prelude",
            nonce: &initial,
            result: ResultKind::Policy,
        }
        .send(db, c, addr)
        .await?;
        tag = Some(policy("prelude").1.to_string());
        if kind == "wipe-etag" {
            c.execute(
                "UPDATE devices SET wipe_requested=true WHERE id=$1 AND user_id=$2",
                &[&s.dev_a, &s.a.user],
            )
            .await?;
        }
    }
    let p = step(route, kind, s, tag.as_deref(), &nonce);
    let call = Call {
        seed: s,
        step: &p,
        kind,
        nonce: &nonce,
        result: ResultKind::expected(kind),
    };
    call.send(db, c, addr).await?;
    if kind == "repeat" {
        Call {
            result: ResultKind::Refused,
            ..call
        }
        .send(db, c, addr)
        .await?;
    }
    let (status, _, metrics) = request(addr, "GET", "/_gateway/metrics", "", &[]).await?;
    if status != 200 || !setjoin_conformance::active_metrics(&metrics) {
        return Err("invalid host metrics".into());
    }
    Ok(())
}

macro_rules! cases {
    ($route:literal => $($test:ident: $kind:literal),+ $(,)?) => {
        $(
            #[tokio::test]
            async fn $test() {
                run($route, $kind).await.unwrap();
            }
        )+
    };
}
cases!("policy" =>
    device_policy_success: "success",
    device_policy_cross_tenant: "cross-tenant",
    device_policy_invalid_input: "invalid-input",
    device_policy_malformed_id: "malformed-id",
    device_policy_prefix_id: "prefix-id",
    device_policy_bad_hmac: "bad-hmac",
    device_policy_missing_proof: "missing-proof",
    device_policy_expired: "expired",
    device_policy_repeat: "repeat",
    device_policy_revoked: "revoked",
    device_policy_body_digest: "body-digest",
    device_policy_not_modified: "not-modified",
    device_policy_stale_etag: "stale-etag",
    device_policy_wipe: "wipe",
    device_policy_wipe_etag: "wipe-etag",
    device_policy_group: "group",
    device_policy_head: "head",
);
cases!("checkin" =>
    device_checkin_success: "success",
    device_checkin_cross_tenant: "cross-tenant",
    device_checkin_invalid_input: "invalid-input",
    device_checkin_malformed_id: "malformed-id",
    device_checkin_malformed_json: "malformed-json",
    device_checkin_bad_hmac: "bad-hmac",
    device_checkin_missing_proof: "missing-proof",
    device_checkin_expired: "expired",
    device_checkin_future_skew: "future-skew",
    device_checkin_skew_inside: "skew-inside",
    device_checkin_repeat: "repeat",
    device_checkin_cross_endpoint_nonce: "cross-endpoint-nonce",
    device_checkin_nonce_max: "nonce-max",
    device_checkin_nonce_too_long: "nonce-too-long",
    device_checkin_nonce_purge: "nonce-purge",
    device_checkin_revoked: "revoked",
    device_checkin_body_digest: "body-digest",
    device_checkin_not_modified: "not-modified",
    device_checkin_current_version: "current-version",
    device_checkin_wipe: "wipe",
    device_checkin_group: "group",
    device_checkin_invalid_events: "invalid-events",
    device_checkin_positional_event: "positional-event",
    device_checkin_null_event: "null-event",
    device_checkin_folded_keys: "folded-keys",
    device_checkin_duplicate_id: "duplicate-id",
    device_checkin_event_cap: "event-cap",
    device_checkin_event_flood: "event-flood",
    device_checkin_oversize: "oversize",
    device_checkin_unknown_key: "unknown-key",
    device_checkin_corrupt_envelope: "corrupt-envelope",
    device_checkin_no_secret: "no-secret",
    device_checkin_legacy_secret: "legacy-secret",
);
