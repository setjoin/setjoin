//! Local setup and restore through real HTTP/1.1 on a private Unix socket.
mod common;

use common::BoxError;
use hyper::{body::Incoming, Request, Response};
use hyper_util::rt::TokioIo;
use serde_json::{json, Value};
use setjoin_conformance::{check, fixture, harness::Db};
use setjoin_http_adapters::setup_control::{bind, serve, Control};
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

/// A schema-zero backup. Its SHA-256 binds the exact bytes served as config.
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
    let size = A.len() + B.len();
    let manifest = json!({
        "schema_version":0,"timestamp":STAMP,
        "config_size_bytes":config.len(),"config_sha256":sha(&config),
        "blob_manifest":{"timestamp":STAMP,"type":"full","hashes":[sha(A),sha(B)],"count":2,"total_size":size},
        "blob_count":2,"blob_total_size_bytes":size,
    });
    Files::from([
        (MANIFEST.into(), manifest.to_string().into_bytes()),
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
    fn copy(&mut self, bytes: &[u8], destination: String) {
        let source = backup(bytes);
        self.head(&source);
        self.read(&source); // verification
        self.read(&source); // copy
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
        let mut manifest: Value = serde_json::from_slice(&inconsistent.initial[MANIFEST])?;
        manifest["blob_count"] = json!(1);
        inconsistent
            .initial
            .insert(MANIFEST.into(), serde_json::to_vec(&manifest)?);
        inconsistent.read(MANIFEST);
        self.check(socket, inconsistent).await?;

        let mut corrupt = Case::restore(
            "control-restore-blobs-corrupt-source",
            endpoint,
            Job {
                blobs: 1,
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
        corrupt.copy(A, primary(A));
        corrupt.head(&backup(B));
        corrupt.read(&backup(B));
        self.check(socket, corrupt).await?;

        let mut hashes = request_body(endpoint, "blobs");
        hashes["hashes"] = json!([sha(A), "invalid-digest"]);
        let mut selected = Case::restore(
            "control-restore-explicit-hashes",
            endpoint,
            Job {
                blobs: 1,
                errors: vec![
                    "blob \"invalid-digest\": not a canonical sha-256 hash \u{2014} rejected"
                        .into(),
                ],
                ..Job::new("blobs")
            },
        );
        selected.body = hashes.to_string().into_bytes();
        selected.copy(A, primary(A));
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
            let mut manifest: Value = serde_json::from_slice(&mismatch.initial[MANIFEST])?;
            if bad_digest {
                manifest["config_sha256"] = json!(sha(b"unrelated bytes"));
            } else {
                manifest["config_size_bytes"] = json!(mismatch.initial[CONFIG].len() + 1);
            }
            mismatch
                .initial
                .insert(MANIFEST.into(), serde_json::to_vec(&manifest)?);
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
