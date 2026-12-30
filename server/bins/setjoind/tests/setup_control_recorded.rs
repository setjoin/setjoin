//! Local setup and restore through real HTTP/1.1 on a private Unix socket.
mod common;

use base64::{engine::general_purpose::STANDARD_NO_PAD, Engine};
use common::BoxError;
use hyper::{body::Incoming, Request, Response};
use hyper_util::rt::TokioIo;
use ring::signature::{Ed25519KeyPair, KeyPair};
use serde_json::{json, Value};
use setjoin_backup::restore::{BlobManifest, Index};
use setjoin_conformance::{check, fixture, harness::Db};
use setjoin_http_adapters::setup_control::{bind, serve, share_admin_auth, Control};
use setjoin_pg::WorkerPool;
use sha2::{Digest, Sha256};
use std::{collections::BTreeMap, sync::Mutex};
use std::{
    os::unix::fs::PermissionsExt,
    path::{Path, PathBuf},
    sync::Arc,
};
use tokio::sync::oneshot;
use tokio_postgres::Client;

static SERIAL: tokio::sync::Mutex<()> = tokio::sync::Mutex::const_new(());
const TOKEN: &str = "fixture-control";
const PREFLIGHT: &str = "/setup/preflight";
const RESTORE: &str = "/setup/restore";

struct Socket {
    root: tempfile::TempDir,
    path: PathBuf,
    stop: oneshot::Sender<()>,
    task: tokio::task::JoinHandle<()>,
}

impl Socket {
    fn start(control: Control) -> Result<Self, BoxError> {
        let root = tempfile::Builder::new().prefix("setjoin-ctl-").tempdir()?;
        let path = root.path().join("control.sock");
        let (stop, stopped) = oneshot::channel();
        let task = tokio::spawn(serve(
            bind(&path)?,
            path.clone(),
            Arc::new(control),
            async move {
                let _ = stopped.await;
            },
        ));
        Ok(Self {
            root,
            path,
            stop,
            task,
        })
    }

    async fn close(self) -> Result<(), BoxError> {
        self.stop
            .send(())
            .map_err(|_| "control task exited early")?;
        self.task.await?;
        if self.path.try_exists()? {
            return Err("control socket survived shutdown".into());
        }
        self.root.close()?;
        Ok(())
    }

    async fn send(
        &self,
        method: &str,
        path: &str,
        token: Option<&str>,
        body: &[u8],
    ) -> Result<Response<Incoming>, BoxError> {
        self.request(method, path, token, None, None, body).await
    }

    async fn request(
        &self,
        method: &str,
        path: &str,
        token: Option<&str>,
        bearer: Option<&str>,
        reason: Option<&str>,
        body: &[u8],
    ) -> Result<Response<Incoming>, BoxError> {
        let stream = tokio::net::UnixStream::connect(&self.path).await?;
        let (mut sender, conn) =
            hyper::client::conn::http1::handshake(TokioIo::new(stream)).await?;
        tokio::spawn(async move {
            let _ = conn.await;
        });
        let mut request = Request::builder()
            .method(method)
            .uri(path)
            .header("host", "control")
            .header("connection", "close")
            .header("content-type", "application/json");
        if let Some(value) = token {
            request = request.header("x-setup-token", value);
        }
        if let Some(value) = bearer {
            request = request.header("authorization", format!("Bearer {value}"));
        }
        if let Some(value) = reason {
            request = request.header("x-audit-reason", value);
        }
        Ok(sender
            .send_request(request.body(common::full(body.to_vec()))?)
            .await?)
    }
}

enum Reply {
    Plain(u16, &'static [u8]),
    Problem(u16, &'static str),
    Json(u16, Value),
}

impl Reply {
    async fn check(self, response: Response<Incoming>) -> Result<(), BoxError> {
        let actual = response.status().as_u16();
        let headers = response.headers().clone();
        let body = common::body_bytes(response).await;
        let (status, media) = match &self {
            Self::Plain(code, _) => (*code, "text/plain; charset=utf-8"),
            Self::Problem(code, _) => (*code, "application/problem+json"),
            Self::Json(code, _) => (*code, "application/json"),
        };
        check::reply(actual, &headers, &body, status, Some(media))?;
        let date = headers
            .get("date")
            .ok_or("missing control response date")?
            .to_str()?;
        httpdate::parse_http_date(date)?;
        let plain = matches!(self, Self::Plain(..));
        let fields = [
            ("date", Some(date)),
            ("connection", Some("close")),
            ("allow", (status == 405).then_some("POST")),
            ("cache-control", (!plain).then_some("no-store")),
            ("x-content-type-options", plain.then_some("nosniff")),
        ];
        for (name, value) in fields {
            check::header(&headers, name, value)?;
        }
        if headers.len() != 2 + fields.iter().filter(|(_, v)| v.is_some()).count() {
            return Err("unexpected setup control headers".into());
        }
        let expected = match self {
            Self::Plain(_, bytes) => {
                if body.as_ref() != bytes {
                    return Err("control plain text differed".into());
                }
                return Ok(());
            }
            Self::Problem(_, detail) => {
                common::problem_bytes::check(status, &body)?;
                check::problem(status, "", detail)
            }
            Self::Json(_, value) => {
                if !body.ends_with(b"}\n") || body[..body.len() - 1].contains(&b'\n') {
                    return Err("setup response must be one JSON line".into());
                }
                value
            }
        };
        check::same(
            "setup control response",
            &expected,
            &setjoin_http_wire::input::parse_json(&body)?,
        )?;
        Ok(())
    }
}

fn request_body(endpoint: &str, kind: &str) -> Value {
    json!({
        "provider":"s3","endpoint":endpoint,"region":"us-east-1","bucket":"backup-bk",
        "access_key":"test-access","secret_key":"test-secret","type":kind
    })
}

type Files = BTreeMap<String, Vec<u8>>;
const A: &[u8] = b"plat7 blob a";
const B: &[u8] = b"plat7 blob b";
const DAMAGED: &[u8] = b"tampered!!!!";
const STAMP: &str = "20261102T000000Z";
const CONFIG: &str = "/backup-bk/config.json";
const MANIFEST: &str = "/backup-bk/backup-manifest.json";
const SAFE: &str = "feature.fixture_control";
const SETTINGS: [&str; 5] = [
    "ad_fixture_control",
    "auto_update.fixture_control",
    SAFE,
    "fixture_control_unknown",
    "fixture_control_wrapped",
];

fn sha(bytes: &[u8]) -> String {
    format!("{:x}", Sha256::digest(bytes))
}
fn backup(bytes: &[u8]) -> String {
    format!("/backup-bk/blobs/{}", sha(bytes))
}
fn primary(bytes: &[u8]) -> String {
    format!("/mailblobs/blobs/{}", sha(bytes))
}

fn fixture_signer() -> Ed25519KeyPair {
    Ed25519KeyPair::from_seed_unchecked(&[42; 32]).unwrap()
}

// The socket reads the operator pin from the environment. Hold SERIAL through teardown.
struct FixturePin(Option<std::ffi::OsString>);

impl FixturePin {
    fn install() -> Self {
        let previous = std::env::var_os("BACKUP_TRUSTED_PUBLIC_KEY");
        let pin = STANDARD_NO_PAD.encode(fixture_signer().public_key().as_ref());
        std::env::set_var("BACKUP_TRUSTED_PUBLIC_KEY", pin);
        Self(previous)
    }
}

impl Drop for FixturePin {
    fn drop(&mut self) {
        match &self.0 {
            Some(value) => std::env::set_var("BACKUP_TRUSTED_PUBLIC_KEY", value),
            None => std::env::remove_var("BACKUP_TRUSTED_PUBLIC_KEY"),
        }
    }
}

fn signed_manifest(mut index: Index, signer: &Ed25519KeyPair) -> Vec<u8> {
    let public = signer.public_key().as_ref();
    index.signing_key_id = sha(public);
    index.signing_public_key = STANDARD_NO_PAD.encode(public);
    index.signature.clear();
    index.signature = STANDARD_NO_PAD.encode(signer.sign(setjoin_backup::json(&index).as_bytes()));
    setjoin_backup::json(&index).into_bytes()
}

/// The signed index binds the exact bytes served as config.
/// V229 permits the feature value, quarantines the other four settings.
fn archive() -> Files {
    let config = json!({
        (SAFE):{"value":"true","encrypted":false},
        "ad_fixture_control":{"value":"\"fixture\"","encrypted":false},
        "auto_update.fixture_control":{"value":"false","encrypted":false},
        "fixture_control_unknown":{"value":"1","encrypted":false},
        "fixture_control_wrapped":{"value":"\"sample\"","encrypted":true}
    })
    .to_string()
    .into_bytes();
    let size = (A.len() + B.len()) as i64;
    let manifest = Index {
        schema_version: 1,
        timestamp: STAMP.into(),
        config_size_bytes: config.len() as i64,
        config_sha256: sha(&config),
        blob_manifest: BlobManifest {
            timestamp: STAMP.into(),
            kind: "full".into(),
            hashes: vec![sha(A), sha(B)],
            count: 2,
            total_size: size,
            ..Default::default()
        },
        blob_count: 2,
        blob_total_size_bytes: size,
        ..Default::default()
    };
    Files::from([
        (
            MANIFEST.into(),
            signed_manifest(manifest, &fixture_signer()),
        ),
        (CONFIG.into(), config),
        (backup(A), A.to_vec()),
        (backup(B), B.to_vec()),
    ])
}

#[derive(Default)]
struct Bucket {
    files: Files,
    calls: Vec<String>,
}

impl Bucket {
    fn serve(&mut self, req: &Request<Incoming>, bytes: &[u8]) -> Response<common::TestBody> {
        let path = req.uri().path();
        let method = req.method();
        let is_put = method == hyper::Method::PUT;
        let valid = if is_put {
            // Primary copies stream with an unsigned payload. Compare their
            // actual bytes in addition to the read-back request.
            path.starts_with("/mailblobs/")
                && req.headers().contains_key("authorization")
                && req
                    .headers()
                    .get("x-amz-content-sha256")
                    .is_some_and(|v| v == "UNSIGNED-PAYLOAD")
                && req
                    .headers()
                    .get("content-type")
                    .is_some_and(|v| v == "application/octet-stream")
        } else {
            matches!(*method, hyper::Method::HEAD | hyper::Method::GET)
                && bytes.is_empty()
                && common::s3::observe(req, bytes)
                    .is_ok_and(|v| v["scope"] == "test-access/<date>/us-east-1/s3/aws4_request")
        };
        if !valid || req.uri().query().is_some() {
            self.calls.push("invalid object request".to_owned());
            return Response::builder()
                .status(400)
                .body(common::full(""))
                .unwrap();
        }
        self.calls.push(format!("{method} {path}"));
        let (status, body) = if is_put {
            self.files.insert(path.to_owned(), bytes.to_vec());
            (200, Vec::new())
        } else if let Some(data) = self.files.get(path) {
            (200, data.clone())
        } else {
            (404, b"NoSuchKey".to_vec())
        };
        Response::builder()
            .status(status)
            .header("content-length", body.len())
            .header("etag", "\"fixture\"")
            .body(common::full(if method == hyper::Method::HEAD {
                vec![]
            } else {
                body
            }))
            .unwrap()
    }
}

async fn storage(bucket: Arc<Mutex<Bucket>>) -> String {
    use http_body_util::BodyExt;
    let addr = common::fake_upstream(move |mut req| {
        let bucket = bucket.clone();
        async move {
            let bytes = req.body_mut().collect().await.unwrap().to_bytes();
            bucket.lock().unwrap().serve(&req, &bytes)
        }
    })
    .await;
    format!("http://{addr}")
}

/// Per-job reporting distinguishes a failed configuration restore from
/// individual blob errors returned alongside a successful HTTP response.
struct Job {
    kind: &'static str,
    config: bool,
    blobs: usize,
    errors: Vec<String>,
    failure: Option<String>,
}
impl Job {
    fn new(kind: &'static str) -> Self {
        Self {
            kind,
            config: false,
            blobs: 0,
            errors: vec![],
            failure: None,
        }
    }
    fn report(&self, id: i64) -> Reply {
        let (status, label) = if self.failure.is_some() {
            (500, "failed")
        } else {
            (200, "completed")
        };
        Reply::Json(
            status,
            json!({
                "status":label,"restore_job_id":id,
                "restored_config_keys":usize::from(self.config),"restored_blobs":self.blobs,"errors":self.errors,
            }),
        )
    }
    fn log(&self) -> Vec<String> {
        if let Some(detail) = &self.failure {
            return vec![detail.clone()];
        }
        if let Some(detail) = self.errors.first() {
            return vec![format!(
                "{} restore error(s); first: {detail}",
                self.errors.len()
            )];
        }
        vec![]
    }
}

enum Outcome {
    Http(Reply),
    Restore(Job),
}

struct Case {
    name: &'static str,
    method: &'static str,
    path: &'static str,
    token: Option<&'static str>,
    body: Vec<u8>,
    initial: Files,
    writes: Files,
    calls: Vec<String>,
    outcome: Outcome,
}

impl Case {
    fn post(
        name: &'static str,
        path: &'static str,
        body: impl Into<Vec<u8>>,
        reply: Reply,
    ) -> Self {
        Self {
            name,
            method: "POST",
            path,
            token: Some(TOKEN),
            body: body.into(),
            initial: archive(),
            writes: Files::new(),
            calls: vec![],
            outcome: Outcome::Http(reply),
        }
    }
    fn restore(name: &'static str, endpoint: &str, job: Job) -> Self {
        Self {
            name,
            method: "POST",
            path: RESTORE,
            token: Some(TOKEN),
            body: request_body(endpoint, job.kind).to_string().into_bytes(),
            initial: archive(),
            writes: Files::new(),
            calls: vec![],
            outcome: Outcome::Restore(job),
        }
    }
    fn read(&mut self, path: &str) {
        self.calls.push(format!("GET {path}"));
    }
    fn head(&mut self, path: &str) {
        self.calls.push(format!("HEAD {path}"));
    }
    fn verify_backup(&mut self, bytes: &[u8]) {
        let source = backup(bytes);
        self.head(&source);
        self.read(&source);
    }
    fn copy(&mut self, bytes: &[u8], destination: String) {
        self.read(&backup(bytes));
        self.calls.push(format!("PUT {destination}"));
        self.read(&destination); // committed contents
        self.writes.insert(destination, bytes.to_vec());
    }
}

async fn state(owner: &Client) -> Result<Value, BoxError> {
    let row = owner
        .query_one(
            "SELECT jsonb_build_object(
            'jobs', ARRAY(SELECT to_jsonb(j) FROM restore_jobs j ORDER BY id),
            'config', ARRAY(SELECT to_jsonb(c) FROM system_config c WHERE key=ANY($1) ORDER BY key),
            'quarantine', ARRAY(SELECT to_jsonb(q) FROM restore_config_quarantine q
                                WHERE config_key=ANY($1) ORDER BY id),
            'blobs', ARRAY(SELECT to_jsonb(b) FROM blobs b WHERE sha256=ANY($2) ORDER BY sha256),
            'audit', (SELECT jsonb_build_array(count(*),max(id)) FROM admin_audit_log)
         )::text",
            &[&SETTINGS.as_slice(), &vec![sha(A), sha(B)]],
        )
        .await?;
    Ok(serde_json::from_str(row.get::<_, &str>(0))?)
}

async fn now(owner: &Client) -> Result<jiff::Timestamp, BoxError> {
    Ok(owner
        .query_one("SELECT to_jsonb(clock_timestamp()) #>> '{}'", &[])
        .await?
        .get::<_, &str>(0)
        .parse()?)
}

struct Window {
    start: jiff::Timestamp,
    end: jiff::Timestamp,
}
impl Window {
    fn timestamp(&self, raw: &Value) -> Result<jiff::Timestamp, BoxError> {
        let stamp = raw
            .as_str()
            .ok_or("missing restore timestamp")?
            .parse::<jiff::Timestamp>()?;
        if stamp < self.start || stamp > self.end {
            return Err("restore timestamp outside request".into());
        }
        Ok(stamp)
    }
}

/// Match the public job ID to the newly inserted row. Check both ends
/// of the job and the configuration transaction between them.
fn job_state(
    before: &mut Value,
    after: &Value,
    job: &Job,
    window: &Window,
) -> Result<i64, BoxError> {
    let jobs = before["jobs"]
        .as_array_mut()
        .ok_or("missing restore jobs")?;
    let row = &after["jobs"][jobs.len()];
    let last = jobs.last().and_then(|j| j["id"].as_i64()).unwrap_or(0);
    let id = row["id"]
        .as_i64()
        .filter(|v| *v > last)
        .ok_or("missing new restore job")?;
    let started = window.timestamp(&row["started_at"])?;
    let finished = window.timestamp(&row["completed_at"])?;
    if finished < started {
        return Err("job finished before it started".into());
    }
    let log = job.log();
    jobs.push(json!({
        "id":id,"status":if log.is_empty() {"completed"}else{"failed"},
        "restore_type":job.kind,"backup_timestamp":null,"error_log":log,
        "started_at":row["started_at"],"created_at":row["started_at"],"completed_at":row["completed_at"]
    }));
    if job.config {
        let stamp = &after["config"][0]["updated_at"];
        let updated = window.timestamp(stamp)?;
        if updated < started || updated > finished {
            return Err("configuration update outside job".into());
        }
        before["config"] = json!([{
            "key":SAFE,"value":true,"encrypted":false,"description":null,"updated_at":stamp,"updated_by":null
        }]);
        let mut previous = 0;
        for (i, (key, value, encrypted, disposition)) in [
            ("ad_fixture_control", json!("fixture"), false, "quarantine"),
            (
                "auto_update.fixture_control",
                json!(false),
                false,
                "operator_approve",
            ),
            ("fixture_control_unknown", json!(1), false, "quarantine"),
            ("fixture_control_wrapped", json!("sample"), true, "rotate"),
        ]
        .into_iter()
        .enumerate()
        {
            let id = after["quarantine"][i]["id"]
                .as_i64()
                .filter(|id| *id > previous)
                .ok_or("missing or out-of-order quarantined setting")?;
            previous = id;
            before["quarantine"]
                .as_array_mut()
                .ok_or("missing quarantine")?
                .push(json!({
                    "id":id,"config_key":key,"config_value":value,"encrypted":encrypted,
                    "source_verified":false,"disposition":disposition,"quarantined_at":stamp
                }));
        }
    }
    Ok(id)
}

struct Fixture {
    db: Db,
    owner: Client,
    bucket: Arc<Mutex<Bucket>>,
    endpoint: String,
}

impl Fixture {
    fn socket(&self, primary: bool) -> Result<Socket, BoxError> {
        let primary = if primary {
            Some(setjoin_http_adapters::setup_control::primary_from_env(
                &|name| match name {
                    "S3_ENDPOINT" => Some(self.endpoint.clone()),
                    "S3_BUCKET" => Some("mailblobs".into()),
                    "S3_ACCESS_KEY" => Some("test-access".into()),
                    "S3_SECRET_KEY" => Some("test-secret".into()),
                    _ => None,
                },
            )?)
        } else {
            None
        };
        Socket::start(Control {
            pool: WorkerPool::from_dsn(self.db.worker_dsn(), 4)?,
            primary,
            token: TOKEN.into(),
        })
    }

    async fn check(&self, socket: &Socket, case: Case) -> Result<(), BoxError> {
        let name = case.name;
        common::within(self.exercise(socket, case))
            .await
            .map_err(|e| format!("{name}: {e}"))?;
        println!("setup control {name} passed");
        Ok(())
    }

    async fn exercise(&self, socket: &Socket, case: Case) -> Result<(), BoxError> {
        let mut expected = state(&self.owner).await?;
        if expected["config"] != json!([]) || expected["quarantine"] != json!([]) {
            return Err("setup fixture settings already in use".into());
        }
        let mut config = self.db.listen("config_changed").await?;
        let mut work = self.db.listen("work").await?;
        let mut files = case.initial;
        *self.bucket.lock().unwrap() = Bucket {
            files: files.clone(),
            calls: vec![],
        };
        let start = now(&self.owner).await?;
        let response = socket
            .send(case.method, case.path, case.token, &case.body)
            .await?;
        let window = Window {
            start,
            end: now(&self.owner).await?,
        };
        let actual = state(&self.owner).await?;
        let mut inserted = None;
        let mut events = vec![];
        let reply = match case.outcome {
            Outcome::Http(reply) => reply,
            Outcome::Restore(job) => {
                let id = job_state(&mut expected, &actual, &job, &window)?;
                inserted = Some((id, job.kind));
                if job.config {
                    events.push(json!({"key":SAFE,"encrypted":false,"operation":"insert"}));
                }
                job.report(id)
            }
        };
        reply.check(response).await?;
        check::same("restore database effects", &expected, &actual)?;
        let changed = config
            .drain(&self.owner)
            .await?
            .into_iter()
            .map(|raw| setjoin_http_wire::input::parse_json::<Value>(raw.as_bytes()))
            .collect::<Result<Vec<_>, _>>()?;
        check::same("config notifications", &json!(events), &json!(changed))?;
        if !work.drain(&self.owner).await?.is_empty() {
            return Err("unexpected work notification".into());
        }
        files.extend(case.writes);
        {
            let bucket = self.bucket.lock().unwrap();
            if bucket.calls != case.calls {
                return Err(format!(
                    "expected object requests {:?}, got {:?}",
                    case.calls, bucket.calls
                )
                .into());
            }
            if bucket.files != files {
                return Err("wrong restored object keys or bytes".into());
            }
        }
        if let Some((id, kind)) = inserted {
            self.owner
                .execute(
                    "DELETE FROM restore_jobs WHERE id=$1 AND restore_type=$2",
                    &[&id, &kind],
                )
                .await?;
        }
        if !events.is_empty() {
            self.owner
                .execute("DELETE FROM system_config WHERE key=$1", &[&SAFE])
                .await?;
            self.owner
                .execute(
                    "DELETE FROM restore_config_quarantine WHERE config_key=ANY($1)",
                    &[&SETTINGS.as_slice()],
                )
                .await?;
        }
        Ok(())
    }
}

const INVALID_JSON: &str = "invalid JSON body";
const INVALID_CONFIG: &str = "Invalid restore configuration. Check the required fields.";
impl Fixture {
    async fn validation(&self, socket: &Socket) -> Result<(), BoxError> {
        let base = request_body(&self.endpoint, "full");
        let valid = base.to_string();
        let bad_token = || Reply::Problem(403, "invalid setup token");
        let mut absent = Case::post("control-no-token", PREFLIGHT, valid.clone(), bad_token());
        absent.token = None;
        self.check(socket, absent).await?;
        let mut wrong = Case::post("control-wrong-token", RESTORE, valid.clone(), bad_token());
        wrong.token = Some("invalid-fixture");
        self.check(socket, wrong).await?;
        let mut method = Case::post(
            "control-method-not-allowed",
            PREFLIGHT,
            valid.clone(),
            Reply::Plain(405, b"Method Not Allowed\n"),
        );
        method.method = "GET";
        self.check(socket, method).await?;
        self.check(
            socket,
            Case::post(
                "control-unknown-path",
                "/setup/status",
                valid.clone(),
                Reply::Plain(404, b"404 page not found\n"),
            ),
        )
        .await?;

        let mut wrong_type = base.clone();
        wrong_type["bucket"] = json!(7);
        let mut hashes = base.clone();
        hashes["hashes"] = json!([null]);
        let mut null = base.clone();
        null["region"] = Value::Null;
        let mut large = valid.as_bytes().to_vec();
        large.resize((1 << 20) + 1, b' ');
        for (name, body) in [
            ("control-invalid-json", b"{not json".to_vec()),
            (
                "control-trailing-json",
                format!("{valid} {{}}").into_bytes(),
            ),
            (
                "control-wrong-field-type",
                wrong_type.to_string().into_bytes(),
            ),
            (
                "control-case-sensitive-keys",
                valid.replace("\"bucket\"", "\"BUCKET\"").into_bytes(),
            ),
            (
                "control-duplicate-field",
                valid
                    .replacen('{', r#"{"buck\u0065t":"other","#, 1)
                    .into_bytes(),
            ),
            (
                "control-unknown-field",
                valid.replacen('{', r#"{"unknown":true,"#, 1).into_bytes(),
            ),
            ("control-null-field", null.to_string().into_bytes()),
            ("control-null-hash", hashes.to_string().into_bytes()),
            ("control-positional-array", b"[]".to_vec()),
            ("control-invalid-utf8", b"{\"bucket\":\"\xff\"}".to_vec()),
            ("control-oversize", large),
        ] {
            self.check(
                socket,
                Case::post(name, PREFLIGHT, body, Reply::Problem(400, INVALID_JSON)),
            )
            .await?;
        }
        self.check(
            socket,
            Case::post(
                "control-restore-duplicate-type",
                RESTORE,
                valid.replacen('{', r#"{"type":"config","#, 1),
                Reply::Problem(400, INVALID_JSON),
            ),
        )
        .await?;
        for (name, key) in [
            ("control-missing-secret", "secret_key"),
            ("control-missing-access", "access_key"),
            ("control-missing-bucket", "bucket"),
            ("control-missing-type", "type"),
        ] {
            let mut body = base.clone();
            body.as_object_mut().ok_or("restore fixture")?.remove(key);
            self.check(
                socket,
                Case::post(
                    name,
                    RESTORE,
                    body.to_string(),
                    Reply::Problem(400, INVALID_CONFIG),
                ),
            )
            .await?;
        }
        self.check(
            socket,
            Case::post(
                "control-bad-type",
                RESTORE,
                request_body(&self.endpoint, "everything").to_string(),
                Reply::Problem(400, INVALID_CONFIG),
            ),
        )
        .await?;
        self.check(
            socket,
            Case::post(
                "control-preflight-insecure-endpoint",
                PREFLIGHT,
                request_body("http://backup.invalid", "full").to_string(),
                Reply::Problem(400, "failed to connect to backup provider"),
            ),
        )
        .await?;
        Ok(())
    }

    async fn preflight(&self, socket: &Socket) -> Result<(), BoxError> {
        let domains: i64 = self
            .owner
            .query_one("SELECT count(*) FROM domains", &[])
            .await?
            .get(0);
        let base = request_body(&self.endpoint, "full");
        let mut optional = base.clone();
        let map = optional.as_object_mut().ok_or("restore fixture")?;
        map.remove("provider");
        map.remove("region");
        let mut at_cap = base.to_string().into_bytes();
        at_cap.resize(1 << 20, b' ');
        for (name, body) in [
            ("control-preflight-ok", base.to_string().into_bytes()),
            (
                "control-preflight-optional-defaults",
                optional.to_string().into_bytes(),
            ),
            ("control-preflight-at-limit", at_cap),
        ] {
            let reply = Reply::Json(
                200,
                json!({
                    "timestamp":STAMP,"blob_count":2,"blob_total_size_bytes":A.len()+B.len(),
                    "config_size_bytes":archive()[CONFIG].len(),"user_count":0,"domain_count":domains,"warnings":[]
                }),
            );
            let mut case = Case::post(name, PREFLIGHT, body, reply);
            case.read(MANIFEST);
            self.check(socket, case).await?;
        }
        let mut foreign = Case::post(
            "control-preflight-untrusted-signer",
            PREFLIGHT,
            base.to_string(),
            Reply::Problem(400, "backup manifest missing or unreadable"),
        );
        let index = serde_json::from_slice(&foreign.initial[MANIFEST])?;
        let other = Ed25519KeyPair::from_seed_unchecked(&[43; 32]).unwrap();
        foreign
            .initial
            .insert(MANIFEST.into(), signed_manifest(index, &other));
        foreign.read(MANIFEST);
        self.check(socket, foreign).await?;

        let mut missing = Case::post(
            "control-preflight-no-manifest",
            PREFLIGHT,
            base.to_string(),
            Reply::Problem(400, "backup manifest missing or unreadable"),
        );
        missing.initial.clear();
        missing.read(MANIFEST);
        self.check(socket, missing).await
    }

    async fn admission(&self, socket: &Socket) -> Result<(), BoxError> {
        let body = request_body(&self.endpoint, "full").to_string();
        let account = fixture::account(&self.owner, "control-populated").await?;
        let result = async {
            for (name, path) in [
                ("control-setup-completed-preflight", PREFLIGHT),
                ("control-setup-completed-restore", RESTORE),
            ] {
                self.check(
                    socket,
                    Case::post(
                        name,
                        path,
                        body.clone(),
                        Reply::Problem(409, "Setup already completed"),
                    ),
                )
                .await?;
            }
            Ok::<_, BoxError>(())
        }
        .await;
        common::remove_blob_account(&self.owner, &account).await?;
        result?;

        let row=self.owner.query_one(
            "INSERT INTO restore_jobs (status,restore_type,started_at) VALUES ('running','full',now()) RETURNING id",
            &[],
        ).await?;
        let running: i64 = row.get(0);
        let result = self
            .check(
                socket,
                Case::post(
                    "control-restore-in-progress",
                    RESTORE,
                    body.clone(),
                    Reply::Problem(409, "a restore is already in progress"),
                ),
            )
            .await;
        self.owner
            .execute(
                "DELETE FROM restore_jobs WHERE id=$1 AND status='running'",
                &[&running],
            )
            .await?;
        result?;

        let unavailable = self.socket(false)?;
        let mixed = body.replace("\"bucket\"", "\"BUCKET\"");
        self.check(
            &unavailable,
            Case::post(
                "control-validates-before-storage",
                PREFLIGHT,
                mixed,
                Reply::Problem(400, INVALID_JSON),
            ),
        )
        .await?;
        self.check(
            &unavailable,
            Case::post(
                "control-no-primary",
                RESTORE,
                body.clone(),
                Reply::Problem(503, "restore unavailable: primary storage not configured"),
            ),
        )
        .await?;
        unavailable.close().await?;

        let offline = Socket::start(Control {
            pool: WorkerPool::from_dsn("postgres://nobody@127.0.0.1:1/none", 2)?,
            primary: None,
            token: TOKEN.into(),
        })?;
        self.check(
            &offline,
            Case::post(
                "control-user-count-unavailable",
                PREFLIGHT,
                body,
                Reply::Problem(500, "internal error"),
            ),
        )
        .await?;
        offline.close().await
    }
}

impl Fixture {
    async fn restore(&self, socket: &Socket) -> Result<(), BoxError> {
        let endpoint = &self.endpoint;
        let mut config = Case::restore(
            "control-restore-config",
            endpoint,
            Job {
                config: true,
                ..Job::new("config")
            },
        );
        config.read(CONFIG);
        config.read(MANIFEST);
        self.check(socket, config).await?;

        let mut full = Case::restore(
            "control-restore-full",
            endpoint,
            Job {
                config: true,
                blobs: 2,
                ..Job::new("full")
            },
        );
        full.read(CONFIG);
        full.read(MANIFEST);
        full.read(MANIFEST);
        full.head(&primary(A));
        full.head(&primary(B));
        full.verify_backup(A);
        full.verify_backup(B);
        full.copy(A, primary(A));
        full.copy(B, primary(B));
        self.check(socket, full).await?;

        let mut present = Case::restore(
            "control-restore-blobs-skips-present",
            endpoint,
            Job {
                blobs: 1,
                ..Job::new("blobs")
            },
        );
        present.initial.insert(primary(A), A.to_vec());
        present.read(MANIFEST);
        present.head(&primary(A));
        present.read(&primary(A));
        present.head(&primary(B));
        present.verify_backup(B);
        present.copy(B, primary(B));
        self.check(socket, present).await?;

        // A matching object size cannot suppress a needed restore.
        let mut repair = Case::restore(
            "control-restore-replaces-damaged-primary",
            endpoint,
            Job {
                blobs: 1,
                ..Job::new("blobs")
            },
        );
        assert_eq!(DAMAGED.len(), A.len());
        repair.initial.insert(primary(A), DAMAGED.to_vec());
        repair.initial.insert(primary(B), B.to_vec());
        repair.read(MANIFEST);
        repair.head(&primary(A));
        repair.read(&primary(A));
        repair.head(&primary(B));
        repair.read(&primary(B));
        repair.verify_backup(A);
        repair.copy(A, primary(A));
        self.check(socket, repair).await?;

        let mut inconsistent = Case::restore(
            "control-restore-checks-blob-count",
            endpoint,
            Job {
                errors: vec!["backup manifest blob counts do not match the hash inventory".into()],
                ..Job::new("blobs")
            },
        );
        let mut manifest: Index = serde_json::from_slice(&inconsistent.initial[MANIFEST])?;
        manifest.blob_count = 1;
        inconsistent.initial.insert(
            MANIFEST.into(),
            signed_manifest(manifest, &fixture_signer()),
        );
        inconsistent.read(MANIFEST);
        self.check(socket, inconsistent).await?;

        let mut corrupt = Case::restore(
            "control-restore-blobs-corrupt-source",
            endpoint,
            Job {
                errors: vec![format!(
                    "blob {}: backup verification: sha-256 mismatch (got {})",
                    sha(B),
                    sha(DAMAGED)
                )],
                ..Job::new("blobs")
            },
        );
        corrupt.initial.insert(backup(B), DAMAGED.to_vec());
        corrupt.read(MANIFEST);
        corrupt.head(&primary(A));
        corrupt.head(&primary(B));
        corrupt.verify_backup(A);
        corrupt.verify_backup(B);
        self.check(socket, corrupt).await?;

        let mut hashes = request_body(endpoint, "blobs");
        hashes["hashes"] = json!([sha(A), "invalid-digest"]);
        let mut selected = Case::restore(
            "control-restore-explicit-hashes",
            endpoint,
            Job {
                errors: vec![
                    "blob \"invalid-digest\": not a canonical sha-256 hash \u{2014} rejected"
                        .into(),
                ],
                ..Job::new("blobs")
            },
        );
        selected.body = hashes.to_string().into_bytes();
        selected.verify_backup(A);
        self.check(socket, selected).await?;

        let hash = sha(A);
        self.owner
            .execute(
                "INSERT INTO blobs(sha256,minio_ref,size_bytes,content_type)
             VALUES($1,$2,$3,'application/octet-stream')",
                &[&hash, &format!("mailblobs/{hash}"), &(A.len() as i64)],
            )
            .await?;
        let mut bare = Case::restore(
            "control-restore-explicit-bare-key",
            endpoint,
            Job {
                blobs: 1,
                ..Job::new("blobs")
            },
        );
        hashes["hashes"] = json!([hash]);
        bare.body = hashes.to_string().into_bytes();
        bare.verify_backup(A);
        bare.copy(A, format!("/mailblobs/{hash}"));
        let result = self.check(socket, bare).await;
        self.owner
            .execute("DELETE FROM blobs WHERE sha256=$1", &[&hash])
            .await?;
        result?;

        let missing = "download backup-manifest.json: \
            s3://backup-bk/backup-manifest.json: HTTP 404: NoSuchKey";
        let mut empty = Case::restore(
            "control-restore-config-no-manifest",
            endpoint,
            Job {
                failure: Some(
                    "restore config: download config.json: \
                    s3://backup-bk/config.json: HTTP 404: NoSuchKey"
                        .into(),
                ),
                ..Job::new("config")
            },
        );
        empty.initial.clear();
        empty.read(CONFIG);
        self.check(socket, empty).await?;

        let mut missing_config_index = Case::restore(
            "control-config-requires-manifest",
            endpoint,
            Job {
                failure: Some(format!(
                    "restore config: config restore requires a verifiable backup manifest: \
                     {missing}"
                )),
                ..Job::new("full")
            },
        );
        missing_config_index.initial.remove(MANIFEST);
        missing_config_index.read(CONFIG);
        missing_config_index.read(MANIFEST);
        self.check(socket, missing_config_index).await?;

        for (name, bad_digest) in [
            ("control-config-digest-mismatch", true),
            ("control-config-size-mismatch", false),
        ] {
            let mut mismatch = Case::restore(
                name,
                endpoint,
                Job {
                    failure: Some(
                        "restore config: config.json does not match the signed backup manifest"
                            .into(),
                    ),
                    ..Job::new("full")
                },
            );
            let mut manifest: Index = serde_json::from_slice(&mismatch.initial[MANIFEST])?;
            if bad_digest {
                manifest.config_sha256 = sha(b"unrelated bytes");
            } else {
                manifest.config_size_bytes += 1;
            }
            mismatch.initial.insert(
                MANIFEST.into(),
                signed_manifest(manifest, &fixture_signer()),
            );
            mismatch.read(CONFIG);
            mismatch.read(MANIFEST);
            self.check(socket, mismatch).await?;
        }

        let mut missing_blobs_index = Case::restore(
            "control-blob-restore-requires-manifest",
            endpoint,
            Job {
                failure: Some(format!("download manifest: {missing}")),
                ..Job::new("blobs")
            },
        );
        missing_blobs_index.initial.remove(MANIFEST);
        missing_blobs_index.read(MANIFEST);
        self.check(socket, missing_blobs_index).await
    }
}

#[tokio::test]
async fn control_socket_validates_preflight_and_restore_effects() -> Result<(), BoxError> {
    let _serial = SERIAL.lock().await;
    let _pin = FixturePin::install();
    let Some(db) = Db::for_case("setup-control") else {
        return Ok(());
    };
    let owner = db.connect().await?;
    let bucket = Arc::new(Mutex::new(Bucket::default()));
    let endpoint = storage(bucket.clone()).await;
    let fixture = Fixture {
        db,
        owner,
        bucket,
        endpoint,
    };
    let socket = fixture.socket(true)?;
    let result = async {
        fixture.validation(&socket).await?;
        fixture.admission(&socket).await?;
        fixture.preflight(&socket).await?;
        fixture.restore(&socket).await
    }
    .await;
    socket.close().await?;
    result
}

#[tokio::test]
async fn socket_hardening() -> Result<(), BoxError> {
    let _serial = SERIAL.lock().await;
    let root = tempfile::Builder::new().prefix("setjoin-ctl-").tempdir()?;
    let dir = root.path().join("control");
    std::fs::create_dir(&dir)?;
    std::fs::set_permissions(&dir, std::fs::Permissions::from_mode(0o777))?;
    let socket = dir.join("control.sock");
    let listener = bind(&socket)?;
    assert_eq!(
        std::fs::metadata(&socket)?.permissions().mode() & 0o777,
        0o600
    );
    assert_eq!(std::fs::metadata(&dir)?.permissions().mode() & 0o777, 0o750);
    assert_eq!(
        bind(&socket).err().as_deref(),
        Some("setup control socket is already active")
    );
    drop(listener);
    // A stale socket file can be replaced after the first listener closes.
    drop(bind(&socket)?);
    let plain = dir.join("plain");
    std::fs::write(&plain, b"x")?;
    assert_eq!(
        bind(&plain).err().as_deref(),
        Some("setup control path exists and is not a socket")
    );
    assert_eq!(std::fs::read(&plain)?, b"x");
    assert_eq!(
        bind(Path::new("relative.sock")).err().as_deref(),
        Some("setup control socket must be an absolute path")
    );
    root.close()?;
    Ok(())
}

#[tokio::test]
async fn an_unconfigured_token_fails_closed() -> Result<(), BoxError> {
    let _serial = SERIAL.lock().await;
    let socket = Socket::start(Control {
        pool: WorkerPool::from_dsn("postgres://nobody@127.0.0.1:1/none", 2)?,
        primary: None,
        token: String::new(),
    })?;
    for path in [PREFLIGHT, RESTORE] {
        for token in [None, Some("anything")] {
            let response = socket.send("POST", path, token, b"{}").await?;
            Reply::Problem(503, "setup token not configured")
                .check(response)
                .await?;
        }
    }
    socket.close().await
}

const CONTEXT: &str = "/operator/backup/context";
const SETS: &str = "/operator/backup/recovery-sets";
const PROOFS: &str = "/operator/backup/restore-proofs";
const REASON: &str = "verify the recovery point";

impl Socket {
    async fn operator(
        &self,
        path: &str,
        token: &str,
        post: Option<&Value>,
        reason: Option<&str>,
        expected: u16,
    ) -> Result<Value, BoxError> {
        let method = if post.is_some() { "POST" } else { "GET" };
        let raw = post.map(Value::to_string).unwrap_or_default();
        let response = self
            .request(method, path, None, Some(token), reason, raw.as_bytes())
            .await?;
        if response.status() != expected {
            return Err(format!(
                "{method} {path}: expected {expected}, got {}",
                response.status()
            )
            .into());
        }
        check::header(
            response.headers(),
            "content-type",
            Some(if expected == 200 {
                "application/json"
            } else {
                "application/problem+json"
            }),
        )?;
        if expected == 401 {
            check::header(response.headers(), "www-authenticate", Some("Bearer"))?;
        }
        let body = common::body_bytes_unchecked(response).await;
        Ok(setjoin_http_wire::input::parse_json(&body)?)
    }

    async fn operator_method_not_allowed(
        &self,
        method: &str,
        path: &str,
        expected_allow: &str,
    ) -> Result<(), BoxError> {
        let response = self.request(method, path, None, None, None, b"").await?;
        let status = response.status().as_u16();
        let headers = response.headers().clone();
        let body = common::body_bytes(response).await;
        check::reply(
            status,
            &headers,
            &body,
            405,
            Some("application/problem+json"),
        )?;
        check::header(&headers, "allow", Some(expected_allow))?;
        common::problem_bytes::check(405, &body)?;
        check::same(
            "operator 405 problem",
            &check::problem(405, "", "method not allowed"),
            &setjoin_http_wire::input::parse_json(&body)?,
        )?;
        Ok(())
    }
}

#[tokio::test]
async fn operator_backup_uses_live_actor_and_private_socket() -> Result<(), BoxError> {
    let _serial = SERIAL.lock().await;
    let db =
        Db::for_case("operator-backup").ok_or("operator test requires disposable PostgreSQL")?;
    let owner = db.connect().await?;
    let account = fixture::account(&owner, "operator-backup").await?;
    let user = account.user;
    let role = format!("backup-operator-{user}");
    let worker =
        WorkerPool::from_dsn(db.worker_dsn(), 3)?.with_audit_keys("22".repeat(32), String::new());
    let app = setjoin_pg::AppPool::from_dsn(db.app_dsn(), 3)?
        .with_audit_keys("22".repeat(32), String::new());
    let factory =
        setjoin_authz::principals::TxFactory::without_listener(app, Some(worker.admin_pool()));
    let keys = Arc::new(common::recovery_keys());
    share_admin_auth(factory.clone(), keys.clone(), "mailserver".into())?;
    let socket = Socket::start(Control {
        pool: worker,
        primary: None,
        token: TOKEN.into(),
    })?;
    let token = common::recovery_token_with(user, json!({"admin":true,"perms":["system.upgrade"]}));
    let ids = owner
        .query_one(
            "SELECT gen_random_uuid()::text, gen_random_uuid()::text",
            &[],
        )
        .await?;
    let id = ids.get::<_, String>(0);
    let proof_id = ids.get::<_, String>(1);
    use futures_util::FutureExt;
    let result = std::panic::AssertUnwindSafe(async {
        let denied = socket.send("GET", CONTEXT, Some(TOKEN), b"").await?;
        assert_eq!(denied.status(), 401);
        check::header(denied.headers(), "www-authenticate", Some("Bearer"))?;
        let denied_body = common::body_bytes(denied).await;
        common::problem_bytes::check(401, &denied_body)?;
        check::same(
            "operator missing bearer",
            &check::problem(401, "", "bearer token required"),
            &setjoin_http_wire::input::parse_json(&denied_body)?,
        )?;
        let bad_auth = socket.operator(CONTEXT, "invalid", None, None, 401).await?;
        check::same(
            "operator invalid bearer",
            &check::problem(401, "", "invalid bearer token"),
            &bad_auth,
        )?;
        socket
            .operator_method_not_allowed("POST", CONTEXT, "GET")
            .await?;
        socket
            .operator_method_not_allowed("POST", &format!("{SETS}/{id}"), "GET")
            .await?;
        socket
            .operator_method_not_allowed("GET", SETS, "POST")
            .await?;
        socket
            .operator_method_not_allowed("GET", PROOFS, "POST")
            .await?;
        socket.operator(CONTEXT, &token, None, None, 403).await?;
        owner
            .execute(
                "INSERT INTO admin_role_groups(name,permissions,domain_scope)
             VALUES($1,ARRAY['system.upgrade'],$2)",
                &[&role, &account.domain],
            )
            .await?;
        owner
            .execute(
                "INSERT INTO admin_role_assignments(user_id,role_group_id,granted_by,eligible)
             SELECT $1,id,$1,false FROM admin_role_groups WHERE name=$2",
                &[&user, &role],
            )
            .await?;
        socket.operator(CONTEXT, &token, None, None, 403).await?;
        owner
            .execute(
                "UPDATE admin_role_groups SET domain_scope=NULL WHERE name=$1",
                &[&role],
            )
            .await?;
        let refused = setjoin_platform::setup_control::operator_backup(
            Request::get(CONTEXT)
                .header("authorization", format!("Bearer {token}"))
                .body(common::full(""))?,
            false,
            &factory,
            &keys,
            "mailserver",
        )
        .await;
        assert_eq!(refused.status(), 403);
        verify_evidence(&socket, &owner, &token, &id, &proof_id, user).await
    })
    .catch_unwind()
    .await;
    socket.close().await?;
    owner
        .execute(
            "DELETE FROM backup_restore_proofs WHERE proof_id=$1::text::uuid",
            &[&proof_id],
        )
        .await?;
    owner
        .execute(
            "DELETE FROM backup_recovery_sets WHERE recovery_set_id=$1::text::uuid",
            &[&id],
        )
        .await?;
    owner
        .execute(
            "DELETE FROM notify_intents
          WHERE channel IN ('backup_recovery_set_changed','backup_restore_proof_changed')
            AND position($1::text in payload)>0",
            &[&id],
        )
        .await?;
    owner
        .execute(
            "DELETE FROM admin_role_assignments WHERE user_id=$1",
            &[&user],
        )
        .await?;
    owner
        .execute("DELETE FROM admin_role_groups WHERE name=$1", &[&role])
        .await?;
    owner
        .batch_execute(&format!(
            "BEGIN; SET LOCAL session_replication_role=replica;
        DELETE FROM admin_audit_log WHERE user_id={user}; COMMIT;"
        ))
        .await?;
    common::remove_blob_account(&owner, &account).await?;
    result.unwrap_or_else(|panic| std::panic::resume_unwind(panic))
}

async fn verify_evidence(
    socket: &Socket,
    owner: &Client,
    token: &str,
    id: &str,
    proof_id: &str,
    user: i64,
) -> Result<(), BoxError> {
    let path = format!("{SETS}/{id}");
    let context = socket.operator(CONTEXT, token, None, None, 200).await?;
    assert_eq!(context["sourceReleaseId"], setjoin_schema::BUILD_VERSION);
    let version: i32 = owner
        .query_one("SELECT max(version)::int FROM schema_migrations", &[])
        .await?
        .get(0);
    assert_eq!(context["schemaVersion"], version);
    assert!(context["counts"]["users"]
        .as_i64()
        .is_some_and(|count| count > 0));
    assert!(context["representativeIds"].is_array());
    socket.operator(&path, token, None, None, 404).await?;
    for bad in [
        "00000000-0000-0000-0000-000000000000",
        "not-an-id",
        "AAAAAAAA-0000-4000-8000-000000000001",
    ] {
        socket
            .operator(&format!("{SETS}/{bad}"), token, None, None, 400)
            .await?;
    }
    let created = now(owner).await?;
    let set = json!({"recoverySetId":id,"timelineId":context["timelineId"],"sourceReleaseId":setjoin_schema::BUILD_VERSION,
            "schemaVersion":version,"manifestDigest":"a".repeat(64),
            "checks":{"database":true,"databaseRestoreList":true,"blobs":true,"configuration":true,"protectedKey":true,"featureToggles":true,"hmac":true},
            "createdAt":created.to_string(),"expiresAt":(created+jiff::SignedDuration::from_hours(2)).to_string(),"reason":REASON});
    for reason in [None, Some("different reason")] {
        socket
            .operator(SETS, token, Some(&set), reason, 400)
            .await?;
    }
    let mut forged = set.clone();
    forged["actor"] = json!(user);
    socket
        .operator(SETS, token, Some(&forged), Some(REASON), 400)
        .await?;
    socket.operator(&path, token, None, None, 404).await?;
    for replay in [false, true] {
        let ack = socket
            .operator(SETS, token, Some(&set), Some(REASON), 200)
            .await?;
        assert_eq!(ack["replayed"], replay);
        assert_eq!(ack["recoverySetId"], id);
    }
    let mut changed = set.clone();
    changed["manifestDigest"] = json!("b".repeat(64));
    socket
        .operator(SETS, token, Some(&changed), Some(REASON), 422)
        .await?;
    let read = socket.operator(&path, token, None, None, 200).await?;
    assert_eq!(read["manifestDigest"], set["manifestDigest"]);
    assert_eq!(read["fresh"], true);
    assert_eq!(read["installationId"], context["installationId"]);
    assert!(read["restoreProof"].is_null());
    let proof = json!({"proofId":proof_id,"recoverySetId":id,"targetId":"isolated-test",
            "checks":{"isolated":true,"schema":true,"login":true,"mail":true,"blob":true,"protectedConfig":true,"productionEndpointsAbsent":true},
            "provedAt":now(owner).await?.to_string(),"reason":REASON});
    let mut missing_protected = proof.clone();
    missing_protected["checks"] = json!({"isolated":true,"schema":true,"login":true,"mail":true,"blob":true,"productionEndpointsAbsent":true});
    let mut false_protected = proof.clone();
    false_protected["checks"]["protectedConfig"] = json!(false);
    for invalid in [&missing_protected, &false_protected] {
        socket
            .operator(PROOFS, token, Some(invalid), Some(REASON), 400)
            .await?;
    }
    let committed_proofs: i64 = owner
        .query_one(
            "SELECT count(*) FROM backup_restore_proofs WHERE proof_id=$1::text::uuid",
            &[&proof_id],
        )
        .await?
        .get(0);
    assert_eq!(committed_proofs, 0);
    socket
        .operator(PROOFS, token, Some(&proof), None, 400)
        .await?;
    let mut spoof = proof.clone();
    spoof["actorId"] = json!(user);
    socket
        .operator(PROOFS, token, Some(&spoof), Some(REASON), 400)
        .await?;
    for _ in 0..2 {
        let ack = socket
            .operator(PROOFS, token, Some(&proof), Some(REASON), 200)
            .await?;
        assert_eq!(ack["proofId"], proof_id);
    }
    let read = socket.operator(&path, token, None, None, 200).await?;
    assert_eq!(read["restoreProof"]["proofId"], proof_id);
    assert_eq!(read["restoreProof"]["staleWarning"], false);
    let actors = owner
        .query_one(
            "SELECT s.recorded_by_user_id,p.recorded_by_user_id
          FROM backup_recovery_sets s JOIN backup_restore_proofs p USING(recovery_set_id)
         WHERE s.recovery_set_id=$1::text::uuid",
            &[&id],
        )
        .await?;
    assert_eq!(
        (actors.get::<_, i64>(0), actors.get::<_, i64>(1)),
        (user, user)
    );
    let audits: i64 = owner
        .query_one(
            "SELECT count(*) FROM admin_audit_log WHERE user_id=$1
             AND action IN ('backup_recovery_set_verified','backup_restore_proof_recorded')",
            &[&user],
        )
        .await?
        .get(0);
    assert_eq!(audits, 2);
    let intents = owner
        .query(
            "SELECT channel FROM notify_intents
              WHERE channel IN ('backup_recovery_set_changed','backup_restore_proof_changed')
                AND position($1::text in payload)>0 ORDER BY channel",
            &[&id],
        )
        .await?;
    let channels: Vec<&str> = intents.iter().map(|r| r.get(0)).collect();
    assert_eq!(
        channels,
        [
            "backup_recovery_set_changed",
            "backup_restore_proof_changed"
        ]
    );
    owner
        .execute(
            "DELETE FROM admin_role_assignments WHERE user_id=$1",
            &[&user],
        )
        .await?;
    socket.operator(CONTEXT, token, None, None, 403).await?;
    Ok(())
}
