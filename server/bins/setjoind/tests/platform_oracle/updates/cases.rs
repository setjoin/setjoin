//! Request bodies, permissions, pre-start fixtures and per-case cleanup.
use super::{airgap, common, json, Value};
/// One request and what it must observe.
pub(super) struct Case {
    pub(super) method: &'static str,
    pub(super) pattern: &'static str,
    /// Values for `{id}` style placeholders, in order.
    pub(super) fill: Vec<String>,
    pub(super) query: String,
    pub(super) perm: &'static str,
    pub(super) body: String,
    pub(super) content_type: &'static str,
    pub(super) headers: Vec<(&'static str, String)>,
    /// SQL executed (as the owner) before the request, after HTTP startup.
    pub(super) seed: Vec<String>,
    pub(super) boot_seed: Vec<String>,
    /// SQL executed afterwards on every path.
    pub(super) cleanup: Vec<String>,
    /// Extra access-token claims (`acr`, `amr`, `iat`).
    pub(super) claims: Value,
}

pub(super) fn specs(action: &str, label: &str, user: i64, other: i64) -> Option<Case> {
    let base = |method, pattern, perm| Case {
        method,
        pattern,
        fill: vec![],
        query: String::new(),
        perm,
        body: String::new(),
        content_type: "application/json",
        headers: vec![],
        seed: vec![],
        boot_seed: vec![],
        cleanup: vec![],
        claims: json!({}),
    };
    let mut c = match action {
        "retired-auto-update-get" => base("GET", "/admin/system/auto-update", "backup.read"),
        "retired-auto-update-put" => base("PUT", "/admin/system/auto-update", "system.config"),
        "retired-maintenance-get" => base("GET", "/admin/system/maintenance-window", "backup.read"),
        "retired-maintenance-put" => {
            base("PUT", "/admin/system/maintenance-window", "system.config")
        }
        "retired-upgrade-check" => base("POST", "/admin/system/upgrade/check", "system.upgrade"),
        "retired-upgrade-apply" => base("POST", "/admin/system/upgrade/apply", "system.upgrade"),
        "retired-upgrade-rollback" => {
            base("POST", "/admin/system/upgrade/rollback", "system.upgrade")
        }
        "updates-history" => base("GET", "/admin/system/upgrade/status", "backup.read"),
        "updates-summary" => base("GET", "/admin/updates/summary", "backup.read"),
        "updates-devices" => base("GET", "/admin/updates/devices", "backup.read"),
        "updates-push" => base("POST", "/admin/updates/push", "system.upgrade"),
        "upgrades-console" => base("GET", "/admin/system/upgrades", "system.upgrade"),
        "upgrades-recovery-context" => base(
            "GET",
            "/admin/system/upgrades/recovery-context",
            "system.upgrade",
        ),
        "upgrades-intent-read" => base(
            "GET",
            "/admin/system/upgrades/intents/{id}",
            "system.upgrade",
        ),
        "upgrades-diagnostics" => base(
            "GET",
            "/admin/system/upgrades/intents/{id}/diagnostics",
            "system.upgrade",
        ),
        "upgrades-challenge-complete" => base(
            "POST",
            "/admin/system/upgrades/challenges/complete",
            "system.upgrade",
        ),
        "upgrades-preview" => base("POST", "/admin/system/upgrades/preview", "system.upgrade"),
        "upgrades-challenge" => base(
            "POST",
            "/admin/system/upgrades/challenges",
            "system.upgrade",
        ),
        "upgrades-intent-request" => {
            base("POST", "/admin/system/upgrades/intents", "system.upgrade")
        }
        "upgrades-intent-cancel" => base(
            "POST",
            "/admin/system/upgrades/intents/{id}/cancel",
            "system.upgrade",
        ),
        "upgrades-recovery-set" => base(
            "POST",
            "/admin/system/upgrades/recovery-sets",
            "system.upgrade",
        ),
        "upgrades-restore-proof" => base(
            "POST",
            "/admin/system/upgrades/restore-proofs",
            "system.upgrade",
        ),
        "deploy-cancel" => base("POST", "/admin/deploy/cancel", "system.upgrade"),
        "deploy-start" => base("POST", "/admin/deploy/start", "system.upgrade"),
        "deploy-status" => base("GET", "/admin/deploy/status", "system.upgrade"),
        "airgap-upload" => base("POST", "/admin/updates/airgap/upload", "system.upgrade"),
        "airgap-file" => base("GET", "/updates/{slug}/{filename}", "system.upgrade"),
        "airgap-feed" => base("GET", "/updates/appcast", "system.upgrade"),
        _ => return None,
    };
    if action == "airgap-feed" && label == "invalid-query" {
        c.query = "?since=not-a-time&limit=invalid".into();
    }
    if action == "airgap-feed" && matches!(label, "invalid" | "head") {
        c.method = "HEAD";
    }
    if matches!(action, "deploy-cancel" | "deploy-start" | "deploy-status") {
        // #542: the cancel fence is durable; no case may inherit another's.
        // A run cancelled by an earlier case's teardown can persist its step and fence late.
        for statement in ["DELETE FROM deploy_remote_fence", "DELETE FROM deployment_steps WHERE step_name IN('ssh_check','install_packages','configure_replication','configure_pgpool','configure_seaweedfs','start_services','verify')"] {
            c.boot_seed.push(statement.into());
        }
        c.cleanup.push("DELETE FROM deploy_remote_fence".into());
    }
    if action == "deploy-cancel" {
        c.cleanup.push("DELETE FROM deployment_steps WHERE step_name IN('ssh_check','install_packages','configure_replication','configure_pgpool','configure_seaweedfs','start_services','verify')".into());
        if label == "invalid" {
            c.body = "ignored invalid JSON".into();
        }
    }
    if action == "deploy-start" {
        c.cleanup.push("DELETE FROM deployment_steps WHERE step_name IN('ssh_check','install_packages','configure_replication','configure_pgpool','configure_seaweedfs','start_services','verify')".into());
        c.body=json!({"nodes":(1..=3).map(|i|json!({"host":format!("{{{{ssh-node-{i}}}}}"),"role":if i==1{"primary"}else{"standby"},"ssh_user":"root","ssh_key":if label=="bad-key" {"gofree-plat2b-missing-key"}else{"{{ssh-inline-key}}"},"password":"gofree-plat2b-node-password"})).collect::<Vec<_>>()}).to_string();
        match label {
            "unknown" => c.body.insert_str(1, r#""version":1,"#),
            "array" => c.body = format!("[{}]", &c.body[9..c.body.len() - 1]),
            "trailing" => c.body.push_str(" {}"),
            "node-extra" => c.body = c.body.replacen("[{", r#"[{"comment":"standby","#, 1),
            "node-array" => c.body = r#"{"nodes":[["a"],{},{}]}"#.into(),
            "escaped-duplicate" => c.body.insert_str(1, r#""no\u0064es":[],"#),
            "bad-surrogate" => c.body = c.body.replacen("primary", r#"\uD800"#, 1),
            _ => {}
        }
        if label == "duplicate-nodes" {
            c.body = format!(
                "{},\"nodes\":[{{\"role\":\"standby\"}},null,{{}}]}}",
                c.body.trim_end_matches('}')
            );
        }
        if label == "invalid" {
            c.body = "{\"nodes\":[]}".into();
        }
    }
    if action == "deploy-status" {
        if label != "empty" {
            c.boot_seed.push("INSERT INTO deployment_steps(step_name,status,output,error) VALUES('gofree_plat2b_a','running','legacy private output','legacy secret'),('gofree_plat2b_b','done','legacy successful output','')".into());
            c.cleanup
                .push("DELETE FROM deployment_steps WHERE step_name LIKE 'gofree_plat2b_%'".into());
        }
        if label == "invalid" {
            c.query = "?limit=%zz&profile=garbage".into();
        }
    }
    if action == "airgap-upload" {
        c.content_type = "multipart/form-data; boundary=gofree-plat2b-boundary";
        c.body=format!("--gofree-plat2b-boundary\r\nContent-Disposition: form-data; name=\"slug\"\r\n\r\nlinux-amd64\r\n--gofree-plat2b-boundary\r\nContent-Disposition: form-data; name=\"metadata\"\r\n\r\n{}\r\n--gofree-plat2b-boundary\r\nContent-Disposition: form-data; name=\"file\"; filename=\"bundle-v2.bin\"\r\nContent-Type: application/octet-stream\r\n\r\n{}\r\n--gofree-plat2b-boundary--\r\n","{{offline-metadata}}",String::from_utf8_lossy(airgap::UPLOADED));
        match label {
            "invalid" => {
                c.body = "bad multipart".into();
            }
            "missing-slug" => {
                c.body = c.body.replace("linux-amd64\r\n", "\r\n");
            }
            "traversal" => {
                c.body = c.body.replace("linux-amd64\r\n", "../escape\r\n");
            }
            "bad-metadata" => {
                c.body = c.body.replace("{{offline-metadata}}", "{}");
            }
            "hash-mismatch" => {
                c.body = c.body.replace(
                    "Setjoin offline update replacement",
                    "Changed offline update replacement",
                );
            }
            _ => {}
        }
    }
    if action == "airgap-file" {
        c.fill = vec!["linux-amd64".into(), "bundle.bin".into()];
        match label {
            "invalid" => {
                c.fill[1] = "missing.bin".into();
            }
            "range" => {
                c.headers.push(("range", "bytes=8-14".into()));
            }
            "bad-range" => {
                c.headers.push(("range", "bytes=999-1000".into()));
            }
            "not-modified" => {
                c.headers
                    .push(("if-modified-since", "Thu, 01 Oct 2026 00:00:00 GMT".into()));
            }
            "head" => {
                c.method = "HEAD";
            }
            _ => {}
        }
    }
    updates(&mut c, action, label, user, other);
    upgrades(&mut c, action, label, user);
    if label == "invalid-encoding" {
        c.query = "?q=%FF".into();
    }
    if label == "ignored-query" {
        c.query = "?limit=-1&q=%00&x=%zz".into();
    }
    if label == "body" && c.method != "GET" {
        c.body = "{\"enabled\":true,\"path\":\"/tmp/x\"}".into();
    }
    if label == "accept-language" {
        c.headers.push(("accept-language", "fr-CA,fr;q=0.8".into()));
    }
    Some(c)
}

const HISTORY: &str = "INSERT INTO upgrade_history(id,from_version,to_version,mode,ddl_classification,status,started_at,completed_at,downtime_ms,error_message) OVERRIDING SYSTEM VALUE VALUES ";
const DEVICES: &str = "INSERT INTO devices(id,user_id,device_name,platform,os_version,app_version,fingerprint,last_seen) OVERRIDING SYSTEM VALUE VALUES ";

/// Seed rows and requests for the client-update and upgrade-history routes.
fn updates(c: &mut Case, action: &str, label: &str, user: i64, other: i64) {
    if !action.starts_with("updates-") {
        return;
    }
    let device = |id: i64, name: &str, platform: &str, version: &str, seen: &str| {
        format!("({id},{user},{name},{platform},'14.1',{version},'plat2-{id}',{seen})")
    };
    let quote = |t: &str| {
        if t == "NULL" {
            t.to_string()
        } else {
            format!("'{t}'")
        }
    };
    let dev = |id: i64, name: &str, platform: &str, version: &str, seen: &str| {
        device(
            id,
            &quote(name),
            &quote(platform),
            &quote(version),
            &quote(seen),
        )
    };
    c.cleanup.push(format!("DELETE FROM devices WHERE user_id IN({user},{other}) AND id>=9100 AND id<9200; DELETE FROM upgrade_history WHERE id>=9200 AND id<9300"));
    c.seed
        .push(format!("DELETE FROM devices WHERE user_id IN({user},{other}); DELETE FROM upgrade_history WHERE id>=9200 AND id<9300"));
    match action {
        "updates-history" => {
            let rows = match label {
                "empty" | "denied" => vec![],
                "null-downtime" => vec![
                    "(9201,'v1','v2','hot_reload','additive_only','success','2026-10-03T10:00:00Z','2026-10-03T10:00:09Z',NULL,'late')",
                    "(9202,'v0','v1','full_restart','has_breaking','failed','2026-10-02T10:00:00Z',NULL,7,'older')",
                ],
                _ => vec![
                    "(9201,'v1','v2','hot_reload','additive_only','success','2026-10-01T10:00:00Z','2026-10-01T10:00:05Z',120,NULL)",
                    "(9202,'v2','v3','full_restart','has_breaking','failed','2026-10-02T09:00:00.123456Z',NULL,0,'boom <x> & y')",
                    "(9203,'v3','v4','hot_reload','additive_only','rolled_back','2026-10-03T08:30:00.5Z','2026-10-03T10:00:00.5Z',5,'')",
                ],
            };
            if !rows.is_empty() {
                c.seed.push(format!("{HISTORY}{}", rows.join(",")));
            }
        }
        _ => {
            let rows: Vec<String> = match (action, label) {
                (_, "empty" | "denied") if action != "updates-push" => vec![],
                ("updates-summary", "null-platform") => vec![
                    dev(9101, "a", "ios", "v1.0", "2026-10-01T10:00:00Z"),
                    dev(9102, "b", "ios", "v1.0", "2026-10-01T10:00:00Z"),
                    dev(9103, "c", "ios", "v1.0", "2026-10-01T10:00:00Z"),
                    dev(9104, "d", "NULL", "v1.0", "2026-10-01T10:00:00Z"),
                    dev(9105, "e", "NULL", "v2.0", "2026-10-01T10:00:00Z"),
                    dev(9106, "f", "android", "v2.0", "2026-10-01T10:00:00Z"),
                ],
                ("updates-summary", _) => vec![
                    dev(9101, "a", "ios", "v1.0", "2026-10-01T10:00:00Z"),
                    dev(9102, "b", "ios", "v1.0", "2026-10-01T10:00:00Z"),
                    dev(9103, "c", "ios", "v1.0", "2026-10-01T10:00:00Z"),
                    dev(9104, "d", "android", "v2.0", "2026-10-01T10:00:00Z"),
                    dev(9105, "e", "android", "v2.0", "2026-10-01T10:00:00Z"),
                    dev(9106, "f", "macos", "NULL", "2026-10-01T10:00:00Z"),
                ],
                ("updates-devices", "null-seen") => vec![dev(9101, "a", "ios", "v1.0", "NULL")],
                ("updates-devices", "null-name") => vec![
                    dev(9101, "a", "ios", "v1.0", "2026-10-01T10:00:00Z"),
                    dev(9102, "NULL", "ios", "v1.0", "2026-10-03T10:00:00Z"),
                    dev(9103, "c", "ios", "v1.0", "2026-10-02T10:00:00Z"),
                ],
                ("updates-devices", "null-os") => vec![
                    format!(
                        "(9101,{user},'a','ios',NULL,'v1.0','plat2-9101','2026-10-03T10:00:00Z')"
                    ),
                    dev(9102, "b", "ios", "v1.0", "2026-10-02T10:00:00Z"),
                ],
                ("updates-devices", _) => vec![
                    dev(9101, "a", "ios", "v1.0", "2026-10-01T10:00:00Z"),
                    dev(9102, "b", "android", "v2.0", "2026-10-02T10:00:00Z"),
                    dev(9103, "c", "macos", "v1.0", "2026-10-03T10:00:00Z"),
                    dev(9104, "d", "ios", "v1.0", "NULL"),
                ],
                _ => vec![dev(9101, "a", "ios", "v1.0", "2026-10-01T10:00:00Z")],
            };
            if !rows.is_empty() {
                c.seed.push(format!("{DEVICES}{}", rows.join(",")));
            }
        }
    }
    if label == "scoped" && matches!(action, "updates-devices" | "updates-summary") {
        c.seed.push(format!("{DEVICES}(9199,{other},'visible','linux','1','v3.0','plat2-9199','2026-10-04T10:00:00Z')"));
    }
    if action == "updates-devices" {
        c.query = match label {
            "paging" => "?limit=2&offset=1".into(),
            "bad-paging" => "?limit=abc&offset=-5".into(),
            "big-limit" => "?limit=101&offset=0".into(),
            "huge-offset" => "?limit=5&offset=99999999999".into(),
            "ignored-query" => "?limit=-1&q=%00&x=%zz".into(),
            _ => String::new(),
        };
    }
    if action == "updates-push" {
        c.cleanup.push("DELETE FROM work_items WHERE kind='updates.push_notify'; DELETE FROM notify_intents WHERE channel='work' AND payload='updates.push_notify'".into());
        let same = |t: &str| t.to_string();
        c.body = match label {
            "duplicate-device-ids" => same(r#"{"device_ids":[9101],"device_ids":[9102]}"#),
            "escaped-duplicate" => same(r#"{"device_ids":[9101],"device\u005fids":[9102]}"#),
            "trailing" => same(r#"{"device_ids":[9101]} {}"#),
            "bad-surrogate" => same(r#"{"device_ids":[9101],"message":"\uD800"}"#),
            "bad-utf8" => same(r#"{"device_ids":[9101],"message":"~"}"#),
            "bad-json" => same("{\"device_ids\":"),
            "bad-type" => same("{\"device_ids\":[\"a\"]}"),
            "bad-float" => same("{\"device_ids\":[1.5]}"),
            "null-id" => same(r#"{"device_ids":[9101,null,9103]}"#),
            "ids-only" => same(r#"{"device_ids":[9101,9102,9103]}"#),
            "zero-id" => same(r#"{"device_ids":[9101,0]}"#),
            "negative-id" => same(r#"{"device_ids":[-1,9101]}"#),
            "id-overflow" => same(r#"{"device_ids":[9223372036854775808]}"#),
            "null-ids" => same(r#"{"device_ids":null}"#),
            "null-version" => same(r#"{"device_ids":[9101],"version":null}"#),
            "null-message" => same(r#"{"device_ids":[9101],"message":null}"#),
            "nul-version" => same(r#"{"device_ids":[9101],"version":"v9\u0000"}"#),
            "nul-message" => same(r#"{"device_ids":[9101],"message":"\u0000text"}"#),
            "ambiguous-key" => same(r#"{"device_ids":[9101],"DEVICE_IDS":[9102]}"#),
            "actor-key" => same(r#"{"device_ids":[9101],"actor_id":123}"#),
            "positional" => same(r#"[[9101],"v9","hello"]"#),
            "at-limit" | "too-large" => {
                let mut body = same(
                    r#"{"device_ids":[1,9223372036854775807],"version":" v9 ","message":"\u2603 \\u0000 "}"#,
                );
                let bytes = (16 << 20) + usize::from(label == "too-large");
                body.extend(std::iter::repeat_n(' ', bytes - body.len()));
                body
            }
            "empty-ids" => same("{\"device_ids\":[],\"version\":\"v9\"}"),
            "missing" => same("{}"),
            "null-body" => same("null"),
            "array-body" => same("[1]"),
            "folded-only" => same(r#"{"DEVICE_IDS":[9101]}"#),
            "folded" => same("{\"DEVICE_IDS\":[9101],\"Version\":null,\"MESSAGE\":null} trailing"),
            "unknown-key" => same("{\"device_ids\":[9101,9102,9103],\"x\":{\"y\":[1]}}"),
            "empty-body" => String::new(),
            "durable" => {
                same(r#"{"device_ids":[101,202],"version":"2.4.0","message":"Security update"}"#)
            }
            _ => same("{\"device_ids\":[9101,9102],\"version\":\"v9 <b>\",\"message\":\"hi\"}"),
        };
    }
}

pub(super) const SET_ID: &str = "aaaaaaaa-0000-4000-8000-000000000001";
pub(super) const PROOF_ID: &str = "bbbbbbbb-0000-4000-8000-000000000002";
pub(super) const KEY: &str = "cccccccc-0000-4000-8000-000000000003";
pub(super) const DIGEST: &str = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef";
pub(super) const REASON: &str = "planned maintenance window";
pub(super) const CHECKS: &str = "{\"database\":true,\"databaseRestoreList\":true,\"blobs\":true,\"configuration\":true,\"protectedKey\":true,\"featureToggles\":true,\"hmac\":true}";

fn swap(c: &mut Case, from: &str, to: &str) {
    c.body = c.body.replace(from, to);
}

/// An admin token (the governed grants are the only authority) with extra claims.
pub(super) fn token(user: i64, extra: &Value) -> String {
    use base64::{engine::general_purpose::URL_SAFE_NO_PAD, Engine};
    use p256::ecdsa::{signature::Signer, SigningKey};
    let source = common::recovery_token_with(user, extra.clone());
    let fields = source.split('.').collect::<Vec<_>>();
    let mut claims: Value =
        serde_json::from_slice(&URL_SAFE_NO_PAD.decode(fields[1]).unwrap()).unwrap();
    claims["admin"] = json!(true);
    claims["perms"] = json!(["forged.permission"]);
    let payload = URL_SAFE_NO_PAD.encode(claims.to_string());
    let key = SigningKey::from_slice(&[0x11; 32]).unwrap();
    let signature: p256::ecdsa::Signature = key.sign(format!("{}.{payload}", fields[0]).as_bytes());
    format!(
        "{}.{payload}.{}",
        fields[0],
        URL_SAFE_NO_PAD.encode(signature.to_bytes())
    )
}

/// Requests for the upgrade control plane. Bodies may carry `{{timeline}}` and
/// `{{now[+-]Nh|m}}` tokens, resolved when the request is sent.
fn upgrades(c: &mut Case, action: &str, label: &str, user: i64) {
    let Some(name) = action.strip_prefix("upgrades-") else {
        return;
    };
    c.cleanup.push(format!("DELETE FROM upgrade_restore_proofs WHERE proof_id='{PROOF_ID}'; DELETE FROM upgrade_recovery_sets WHERE recovery_set_id='{SET_ID}'; "));
    c.seed.push(format!("DELETE FROM upgrade_restore_proofs WHERE proof_id='{PROOF_ID}'; DELETE FROM upgrade_recovery_sets WHERE recovery_set_id='{SET_ID}'"));
    if matches!(
        name,
        "preview"
            | "challenge"
            | "intent-request"
            | "intent-cancel"
            | "recovery-set"
            | "restore-proof"
    ) {
        c.headers.push(("x-audit-reason", REASON.into()));
    }
    let id_path = |c: &mut Case, v: &str| c.fill = vec![v.into()];
    match name {
        "intent-read" | "diagnostics" => id_path(
            c,
            match label {
                "zero" => "0",
                "word" => "abc",
                "padded" => "01",
                "huge" => "99999999999999999999",
                _ => "1",
            },
        ),
        "intent-cancel" => id_path(
            c,
            match label {
                "zero" => "0",
                "word" => "abc",
                _ => "1",
            },
        ),
        _ => {}
    }
    let body = match name {
        "preview" => format!("{{\"releaseId\":\"rel-1\",\"reason\":\"{REASON}\"}}"),
        "challenge" => format!("{{\"releaseId\":\"rel-1\",\"reason\":\"{REASON}\",\"previewDigest\":\"{DIGEST}\",\"idempotencyKey\":\"{KEY}\"}}"),
        "intent-request" => format!("{{\"releaseId\":\"rel-1\",\"reason\":\"{REASON}\",\"previewDigest\":\"{DIGEST}\",\"elevationId\":\"{KEY}\",\"idempotencyKey\":\"{KEY}\"}}"),
        "challenge-complete" => "{\"challengeId\":\"ffffffff-0000-4000-8000-000000000006\"}".to_string(),
        "intent-cancel" => format!("{{\"expectedGeneration\":\"1\",\"reason\":\"{REASON}\"}}"),
        "recovery-set" => format!("{{\"recoverySetId\":\"{SET_ID}\",\"timelineId\":\"{{{{timeline}}}}\",\"sourceReleaseId\":\"rel-0\",\"schemaVersion\":7,\"manifestDigest\":\"{DIGEST}\",\"checks\":{CHECKS},\"createdAt\":\"{{{{now}}}}\",\"expiresAt\":\"{{{{now+2h}}}}\",\"reason\":\"{REASON}\"}}"),
        "restore-proof" => format!("{{\"proofId\":\"{PROOF_ID}\",\"recoverySetId\":\"{SET_ID}\",\"targetId\":\"target-1\",\"checks\":{{\"isolated\":true,\"schema\":true,\"login\":true,\"mail\":true,\"blob\":true,\"productionEndpointsAbsent\":true}},\"provedAt\":\"{{{{now}}}}\",\"reason\":\"{REASON}\"}}"),
        _ => String::new(),
    };
    c.body = body.clone();
    if name == "challenge-complete" {
        let now = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_secs();
        c.claims = match label {
            "weak" | "denied" => json!({}),
            "stale" => json!({"acr":"aal2","amr":["pwd","otp","mfa"],"iat":now - 3600}),
            "single-factor" => json!({"acr":"aal2","amr":["pwd","mfa"]}),
            "no-mfa" => json!({"acr":"aal2","amr":["pwd","otp"]}),
            "aal1" => json!({"acr":"aal1","amr":["pwd","otp","mfa"]}),
            "extensions" => {
                json!({"acr":"aal2","amr":["pwd","otp","mfa","hwk","x1","x2","x3","x4","x5","x6","x7","x8","x9","x10","x11","x12","x13"]})
            }
            "duplicates" => json!({"acr":"aal2","amr":["pwd","pwd","mfa"]}),
            _ => json!({"acr":"aal2","amr":["pwd","otp","mfa"]}),
        };
    }
    match (name, label) {
        ("challenge-complete", "bad-id") => c.body = "{\"challengeId\":\"nope\"}".into(),
        ("challenge-complete", "nil-id") => {
            c.body = "{\"challengeId\":\"00000000-0000-0000-0000-000000000000\"}".into()
        }
        ("challenge-complete", "no-id") => c.body = "{}".into(),
        ("preview", "ready") => {
            c.seed.push(format!("INSERT INTO upgrade_release_catalog(release_id,version,channel,platform,architecture,manifest_digest,manifest,metadata_version,catalog_generation,verified_by_key_ids,verified_at,metadata_expires_at) VALUES('rel-1','2.2.0','community','linux','amd64',decode('{DIGEST}','hex'),'{{}}'::jsonb,1,1,ARRAY['k1'],now()-interval '1 hour',now()+interval '1 day'); INSERT INTO upgrade_readiness(release_id,manifest_digest,readiness_generation,status,source_version,source_schema_version,target_schema_version,checks,blocker_count,expires_at,checked_by_user_id) VALUES('rel-1',decode('{DIGEST}','hex'),1,'ready','2.1.3',7,8,'{{}}'::jsonb,0,now()+interval '10 minutes',{user}); INSERT INTO upgrade_recovery_sets(recovery_set_id,installation_id,timeline_id,source_release_id,schema_version,manifest_digest,status,checks,created_at,expires_at,recorded_by_user_id) SELECT '{SET_ID}',installation_id,timeline_id,'rel-0',7,decode('{DIGEST}','hex'),'verified','{CHECKS}'::jsonb,now(),now()+interval '2 hours',{user} FROM upgrade_control_state"));
            c.cleanup.push("DELETE FROM upgrade_readiness WHERE release_id='rel-1'; DELETE FROM upgrade_release_catalog WHERE release_id='rel-1'".into());
        }
        (_, "bad-json") => c.body = "{\"reason\":".into(),
        (_, "unknown-field") => c.body = "{\"surprise\":1}".into(),
        (_, "two-values") => c.body = format!("{body} {{}}"),
        (_, "array-body") => c.body = "[1]".into(),
        (_, "null-body") => c.body = "null".into(),
        (_, "bad-type") => c.body = "{\"reason\":5}".into(),
        (_, "no-reason-header") => c.headers.retain(|(n, _)| *n != "x-audit-reason"),
        (_, "reason-mismatch") => c.headers = vec![("x-audit-reason", "a different reason".into())],
        (_, "reason-short") => {
            c.headers = vec![("x-audit-reason", "short".into())];
            c.body = c.body.replace(REASON, "short");
        }
        (_, "reason-required") => {
            c.cleanup.push("UPDATE audit_policy SET reason_required_areas=array_remove(reason_required_areas,'system') WHERE id=1".into());
            c.seed.push("UPDATE audit_policy SET reason_required_areas=array_append(reason_required_areas,'system') WHERE id=1".into());
            c.headers.clear();
        }
        ("preview" | "challenge" | "intent-request", "bad-schedule") => {
            c.body = c
                .body
                .replacen("\"reason\"", "\"scheduleAt\":\"tomorrow\",\"reason\"", 1)
        }
        ("preview" | "challenge" | "intent-request", "schedule") => {
            c.body = c.body.replacen(
                "\"reason\"",
                "\"scheduleAt\":\"2100-01-02T03:04:05.123456789+01:00\",\"reason\"",
                1,
            )
        }
        ("challenge" | "intent-request", "bad-digest") => swap(c, DIGEST, "XYZ"),
        ("intent-request", "bad-elevation") => {
            c.body = c.body.replacen(
                &format!("\"elevationId\":\"{KEY}\""),
                "\"elevationId\":\"nope\"",
                1,
            )
        }
        ("challenge" | "intent-request", "key-mismatch") => c.headers.push((
            "idempotency-key",
            "dddddddd-0000-4000-8000-000000000004".into(),
        )),
        ("challenge" | "intent-request", "key-nil") => {
            c.body = c.body.replace(KEY, "00000000-0000-0000-0000-000000000000");
            c.headers.push((
                "idempotency-key",
                "00000000-0000-0000-0000-000000000000".into(),
            ));
        }
        ("challenge" | "intent-request", _) if label != "denied" => {
            c.headers.push(("idempotency-key", KEY.into()))
        }
        ("intent-cancel", "bad-generation") => swap(c, "\"1\"", "\"01\""),
        ("recovery-set", "bad-digest") => swap(c, DIGEST, "xyz"),
        ("recovery-set", "bad-identity") => swap(c, SET_ID, "not-a-uuid"),
        ("recovery-set", "huge-schema") => {
            swap(c, "\"schemaVersion\":7", "\"schemaVersion\":99999999999")
        }
        ("recovery-set", "float-schema") => swap(c, "\"schemaVersion\":7", "\"schemaVersion\":7.5"),
        ("recovery-set", "bad-time") => swap(
            c,
            "\"createdAt\":\"{{now}}\"",
            "\"createdAt\":\"yesterday\"",
        ),
        ("recovery-set", "stale") => swap(
            c,
            "\"createdAt\":\"{{now}}\"",
            "\"createdAt\":\"{{now-48h}}\"",
        ),
        ("recovery-set", "short-checks") => swap(c, CHECKS, "{\"database\":true}"),
        ("recovery-set", "bad-checks") => swap(c, CHECKS, "{\"database\":\"yes\"}"),
        ("recovery-set", "no-checks") => swap(c, &format!("\"checks\":{CHECKS},"), ""),
        ("recovery-set", "wrong-timeline") => {
            swap(c, "{{timeline}}", "eeeeeeee-0000-4000-8000-000000000005")
        }
        ("recovery-set", "repeat") => {}
        ("restore-proof", "bad-identity") => swap(c, PROOF_ID, "nope"),
        ("restore-proof", "no-set") => {}
        ("restore-proof", "bad-time") => {
            swap(c, "\"provedAt\":\"{{now}}\"", "\"provedAt\":\"later\"")
        }
        _ => {}
    }
    if name == "restore-proof"
        && label != "no-set"
        && label != "denied"
        && !label.starts_with("bad")
        && !matches!(
            label,
            "unknown-field"
                | "two-values"
                | "array-body"
                | "null-body"
                | "no-reason-header"
                | "reason-mismatch"
                | "reason-short"
                | "reason-required"
                | "scoped"
        )
    {
        c.seed.push(format!("INSERT INTO upgrade_recovery_sets(recovery_set_id,installation_id,timeline_id,source_release_id,schema_version,manifest_digest,status,checks,created_at,expires_at,recorded_by_user_id) SELECT '{SET_ID}',installation_id,timeline_id,'rel-0',7,decode('{DIGEST}','hex'),'verified','{CHECKS}'::jsonb,now()-interval '10 minutes',now()+interval '2 hours',{user} FROM upgrade_control_state"));
    }
}
