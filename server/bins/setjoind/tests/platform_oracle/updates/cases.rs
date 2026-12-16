//! Request bodies, permissions, pre-start fixtures and per-case cleanup.
use super::{airgap, json};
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
            "multipart" => c.headers.push(("range", "bytes=8-14,0-6".into())),
            "oversized-ranges" => c.headers.push(("range", "bytes=0-20,5-26".into())),
            "malformed-range" => c.headers.push(("range", "bytes=missing".into())),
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
    match action {
        "updates-history" => {
            let clean = "DELETE FROM upgrade_history WHERE id>=9200 AND id<9300";
            c.seed.push(clean.into());
            c.cleanup.push(clean.into());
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
            c.cleanup.push(format!(
                "DELETE FROM devices WHERE user_id IN({user},{other}) AND id>=9100 AND id<9200"
            ));
            c.seed.push(format!(
                "DELETE FROM devices WHERE user_id IN({user},{other})"
            ));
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
