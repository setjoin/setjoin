use super::*;
use crate::package;
use jiff::Timestamp;

pub(super) fn socket(f: &flags::Flags) -> String {
    let path = field(f, "unix-socket", "SETJOIN_CONTROL_SOCKET");
    if path.is_empty() {
        "/run/setjoin/control.sock".into()
    } else {
        path
    }
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
pub(super) struct Context {
    pub installation_id: String,
    pub timeline_id: String,
    pub schema_version: i32,
    pub source_release_id: String,
    pub counts: Counts,
    pub representative_ids: Vec<String>,
}

pub(super) enum Operator<'a> {
    Socket(Api),
    Legacy(&'a Api, package::Active),
}
impl<'a> Operator<'a> {
    pub fn new(api: &'a Api, socket: &str) -> Result<Self, Failure> {
        Self::new_with(api, socket, package::legacy_source)
    }
    fn new_with(
        api: &'a Api,
        socket: &str,
        lookup: impl FnOnce() -> Result<Option<package::Active>, String>,
    ) -> Result<Self, Failure> {
        api.require_operator_token()?;
        if let Some(source) = lookup()? {
            Ok(Self::Legacy(api, source))
        } else {
            Ok(Self::Socket(api.operator(socket)?))
        }
    }
    pub fn legacy(&self) -> bool {
        matches!(self, Self::Legacy(..))
    }
    pub fn context(&self) -> Result<Context, Failure> {
        let v = match self {
            Self::Socket(api) => {
                api.with_headers("GET", "/operator/backup/context", None, true, &[], 64 << 10)?
            }
            Self::Legacy(api, active) => {
                let mut v = api.with_headers(
                    "GET",
                    "/admin/system/upgrades/recovery-context",
                    None,
                    true,
                    &[],
                    64 << 10,
                )?;
                let version =
                    api.with_headers("GET", "/admin/system/version", None, true, &[], 16 << 10)?;
                let source = version["version"]
                    .as_str()
                    .ok_or("missing legacy release")?;
                let id = source.strip_prefix('v').unwrap_or(source);
                if v["schemaVersion"] != active.schema || id != active.version {
                    return Err("legacy source mismatch".into());
                }
                v["sourceReleaseId"] = id.into();
                v
            }
        };
        let ctx: Context = serde_json::from_value(v).map_err(|_| "invalid recovery context")?;
        if !format::uuid(&ctx.installation_id)
            || !format::uuid(&ctx.timeline_id)
            || !stable(&ctx.source_release_id)
            || ctx.schema_version <= 0
            || (ctx.schema_version < 336) != self.legacy()
        {
            return Err("invalid recovery context".into());
        }
        Ok(ctx)
    }
    pub fn register(&self, e: &Envelope, reason: &str, verify: bool) -> Result<(), Failure> {
        let m = &e.manifest;
        let path = format!("/operator/backup/recovery-sets/{}", m.recovery_set_id);
        let (api, post) = match self {
            Self::Socket(api) => {
                if verify {
                    match api.with_headers("GET", &path, None, true, &[], 128 << 10) {
                        Ok(row) => {
                            return registered(&row, e).map_err(|s| Failure::from(s).exit(2))
                        }
                        Err(err) if err.status == 404 => (), // publication interrupted before registration
                        Err(err) => return Err(err),
                    }
                }
                (api, "/operator/backup/recovery-sets")
            }
            Self::Legacy(api, _) => (*api, "/admin/system/upgrades/recovery-sets"),
        };
        let body = json!({"recoverySetId":m.recovery_set_id,"timelineId":m.timeline_id,"sourceReleaseId":m.source_release_id,"schemaVersion":m.schema_version,"manifestDigest":e.manifest_sha256,"checks":checks(),"createdAt":m.created_at,"expiresAt":m.expires_at,"reason":reason});
        let ack = api.with_headers(
            "POST",
            post,
            Some(body),
            true,
            &[("X-Audit-Reason", reason.into())],
            64 << 10,
        )?;
        if ack["recoverySetId"] != m.recovery_set_id
            || ack["manifestDigest"] != e.manifest_sha256
            || ack["status"] != "verified"
            || !ack["replayed"].is_boolean()
            || !same_time(&ack["expiresAt"], &m.expires_at)
        {
            return Err("recovery registration acknowledgement mismatch".into());
        }
        if !self.legacy() {
            let row = api.with_headers("GET", &path, None, true, &[], 128 << 10)?;
            registered(&row, e).map_err(|s| Failure::from(s).exit(2))?;
        }
        Ok(())
    }
}
fn checks() -> Value {
    json!({"database":true,"databaseRestoreList":true,"blobs":true,"configuration":true,"protectedKey":true,"featureToggles":true,"hmac":true})
}
fn same_time(v: &Value, raw: &str) -> bool {
    let Some(stored) = v
        .as_str()
        .filter(|s| setjoin_contracts::rfc3339::parse_strict(s).is_some())
        .and_then(|s| s.parse::<Timestamp>().ok())
    else {
        return false;
    };
    // PostgreSQL rounds sub-microsecond v1 stamps on timestamptz input.
    format::instant(raw).is_ok_and(|t| {
        let us = t.as_microsecond();
        let nanos = t.subsec_nanosecond() % 1000;
        let round_up = nanos > 500 || (nanos == 500 && us % 2 != 0);
        stored.subsec_nanosecond() % 1000 == 0
            && stored.as_microsecond() == us + i64::from(round_up)
    })
}
pub(crate) fn registered(row: &Value, e: &Envelope) -> Result<(), String> {
    let m = &e.manifest;
    if row["status"] != "verified"
        || row["fresh"] != true
        || row["checks"] != checks()
        || row["recoverySetId"] != m.recovery_set_id
        || row["installationId"] != m.installation_id
        || row["timelineId"] != m.timeline_id
        || row["schemaVersion"] != m.schema_version
        || row["sourceReleaseId"] != m.source_release_id
        || row["manifestDigest"] != e.manifest_sha256
        || !same_time(&row["createdAt"], &m.created_at)
        || !same_time(&row["expiresAt"], &m.expires_at)
    {
        return Err("registered recovery evidence is missing, stale or inconsistent".into());
    }
    format::check_fresh(m, Timestamp::now())
}

#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
struct Proof {
    proof_id: String,
    recovery_set_id: String,
    target_id: String,
    checks: Value,
    proved_at: String,
    reason: String,
}
pub(crate) fn restore_proof(api: &Api, options: &Options, args: &[String]) -> Result<(), Failure> {
    let f = flags::parse(
        "backup record-restore-proof",
        args,
        &["file", "unix-socket"],
        &["json"],
        false,
    );
    if f.get("file").is_empty() || !f.positional.is_empty() {
        return Err("backup record-restore-proof requires --file FILE".into());
    }
    let proof: Proof = crate::offline::strict(&crate::offline::bounded(f.get("file"), 64 << 10)?)?;
    if !format::uuid(&proof.proof_id)
        || !format::uuid(&proof.recovery_set_id)
        || !stable(&proof.target_id)
        || !(8..=1024).contains(&proof.reason.trim().chars().count())
        || proof.reason.chars().any(char::is_control)
        || format::instant(&proof.proved_at)? > Timestamp::now()
        || [
            "isolated",
            "schema",
            "login",
            "mail",
            "blob",
            "protectedConfig",
            "productionEndpointsAbsent",
        ]
        .iter()
        .any(|k| proof.checks[*k] != true)
    {
        return Err("invalid isolated restore evidence".into());
    }
    let op = Operator::new(api, &socket(&f))?;
    let context = op.context()?;
    if context
        .installation_id
        .eq_ignore_ascii_case(&proof.target_id)
    {
        return Err("restore target must be isolated".into());
    }
    let (client, path) = match &op {
        Operator::Socket(client) => (client, "/operator/backup/restore-proofs"),
        Operator::Legacy(client, _) => (*client, "/admin/system/upgrades/restore-proofs"),
    };
    let ack = client.with_headers(
        "POST",
        path,
        Some(json!(proof)),
        true,
        &[("X-Audit-Reason", proof.reason.clone())],
        64 << 10,
    )?;
    if ack["proofId"] != proof.proof_id
        || ack["recoverySetId"] != proof.recovery_set_id
        || ack["targetId"] != proof.target_id
        || !same_time(&ack["provedAt"], &proof.proved_at)
    {
        return Err("restore proof acknowledgement mismatch".into());
    }
    Options {
        json: options.json || f.boolean("json"),
        quiet: options.quiet,
        yes: options.yes,
    }
    .output(&ack);
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn registration_compares_postgres_instants() {
        let stored = json!("2027-01-02T01:00:00.123456+01:00");
        for raw in [
            "2027-01-02T00:00:00.123456Z",
            "2027-01-02T00:00:00.123455999Z",
            "2027-01-02T00:00:00.123456500Z",
        ] {
            assert!(same_time(&stored, raw), "{raw}");
        }
        assert!(!same_time(&stored, "2027-01-02T00:00:00.123457Z"));
        assert!(!same_time(&stored, "2027-01-02T00:00:00.123456501Z"));
        assert!(!same_time(&Value::Null, "2027-01-02T00:00:00Z"));
    }

    #[test]
    fn legacy_operator_queries_admin_recovery_context_without_package_writes() {
        use std::io::{Read, Write};
        use std::net::TcpListener;
        use std::os::unix::fs::PermissionsExt;

        let base_dir =
            std::env::temp_dir().join(format!("sj-leg-op-{}", crate::part_b::new_uuid().unwrap()));
        let ro_state = base_dir.join("ro-state");
        std::fs::create_dir_all(&ro_state).unwrap();
        std::fs::set_permissions(&ro_state, std::fs::Permissions::from_mode(0o555)).unwrap();
        let (legacy_dir, cand_dir, trust, _, cli_sha) =
            package::test_signed_legacy_candidate(&base_dir.join("pkg"), "2027.12.4").unwrap();
        let receipt = base_dir.join(".package-pending");
        let access = package::LegacySourceAccess {
            active: Some(&legacy_dir),
            candidate: cand_dir.clone(),
            state_dir: &ro_state,
            receipt_path: &receipt,
            trust: Some(&trust),
            expected_version: "2027.12.4",
            current_exe_sha256: Some(&cli_sha),
            require_root: false,
        };

        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap();
        let server = std::thread::spawn(move || {
            let mut seen_paths = Vec::new();
            for _ in 0..2 {
                let (mut stream, _) = listener.accept().unwrap();
                let mut buf = [0u8; 4096];
                let n = stream.read(&mut buf).unwrap();
                let req = String::from_utf8_lossy(&buf[..n]);
                let first_line = req.lines().next().unwrap_or_default().to_owned();
                seen_paths.push(first_line.clone());
                let body =
                    if first_line.starts_with("GET /api/admin/system/upgrades/recovery-context ") {
                        json!({
                            "installationId": "11111111-1111-4111-8111-111111111111",
                            "timelineId": "22222222-2222-4222-8222-222222222222",
                            "schemaVersion": 335,
                            "sourceReleaseId": "2027.7.0",
                            "counts": {
                                "blobs": 0,
                                "blobBytes": 0,
                                "users": 1,
                                "mailboxes": 1
                            },
                            "representativeIds": ["user:1"]
                        })
                    } else if first_line.starts_with("GET /api/admin/system/version ") {
                        json!({"version": "v2027.7.0"})
                    } else {
                        panic!("unexpected HTTP request in legacy operator path: {first_line}");
                    };
                let payload = body.to_string();
                let resp = format!(
                    "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                    payload.len(),
                    payload
                );
                stream.write_all(resp.as_bytes()).unwrap();
            }
            seen_paths
        });

        let api =
            Api::at_server_with_token(&format!("http://{addr}"), "test-operator-token").unwrap();
        let missing_sock = base_dir.join("missing-control.sock");
        let op = Operator::new_with(&api, missing_sock.to_str().unwrap(), || {
            package::legacy_source_with_access(&access)
        })
        .unwrap();
        assert!(op.legacy());
        let ctx = op.context().unwrap();
        assert_eq!(ctx.schema_version, 335);
        assert_eq!(ctx.source_release_id, "2027.7.0");
        let paths = server.join().unwrap();
        assert_eq!(paths.len(), 2);
        assert!(paths[0].starts_with("GET /api/admin/system/upgrades/recovery-context "));
        assert!(paths[1].starts_with("GET /api/admin/system/version "));
        assert_eq!(std::fs::read_dir(&ro_state).unwrap().count(), 0);

        let _ = std::fs::set_permissions(&ro_state, std::fs::Permissions::from_mode(0o755));
        let _ = std::fs::remove_dir_all(&base_dir);
    }

    #[test]
    fn incomplete_recovery_registration_fails_before_store_selection() {
        let runtime = tokio::runtime::Builder::new_current_thread()
            .build()
            .unwrap();
        for (row, reason) in [
            (Value::Null, "no recovery point"),
            (
                json!({"recoverySetId": "incomplete"}),
                "invalid recovery set ID",
            ),
            (
                json!({"recoverySetId": "22222222-2222-4222-8222-222222222222"}),
                "missing recovery digest",
            ),
        ] {
            let result = runtime.block_on(crate::backup::recovery::verify_registered(
                &row,
                "11111111-1111-4111-8111-111111111111",
                "33333333-3333-4333-8333-333333333333",
                336,
                "2027.12.4",
                Timestamp::now(),
            ));
            assert_eq!(result.err().as_deref(), Some(reason));
        }
    }

    #[test]
    fn restore_proof_requires_blob_checks_and_a_meaningful_reason_before_transport() {
        use std::{fs, os::unix::fs::OpenOptionsExt, path::PathBuf};
        struct Input(PathBuf);
        impl Drop for Input {
            fn drop(&mut self) {
                let removed = fs::remove_file(&self.0);
                if !std::thread::panicking() {
                    removed.unwrap();
                    assert!(!self.0.try_exists().unwrap());
                }
            }
        }

        let path = std::env::temp_dir().join(format!(
            "mailctl-proof-{}",
            crate::part_b::new_uuid().unwrap()
        ));
        fs::OpenOptions::new()
            .create_new(true)
            .write(true)
            .mode(0o600)
            .open(&path)
            .unwrap();
        let input = Input(path);
        let args = ["--file".into(), input.0.to_str().unwrap().into()];
        let api = Api::at_server("http://127.0.0.1:0").unwrap();
        let mut proof = json!({
            "proofId":"11111111-1111-4111-8111-111111111111",
            "recoverySetId":"22222222-2222-4222-8222-222222222222",
            "targetId":"isolated-rehearsal", "provedAt":"2026-08-25T00:00:00Z",
            "checks":{"isolated":true,"schema":true,"login":true,"mail":true,
                "protectedConfig":true,"productionEndpointsAbsent":true},
            "reason":"isolated restore rehearsal"
        });
        let reject = |document: &Value| {
            fs::write(&input.0, document.to_string()).unwrap();
            let error = restore_proof(&api, &Options::default(), &args).unwrap_err();
            assert_eq!(error.code, 1);
            assert_eq!(error.message, "invalid isolated restore evidence");
        };
        reject(&proof);
        proof["checks"]["blob"] = json!(true);
        proof["reason"] = json!("short");
        reject(&proof);
    }
}
