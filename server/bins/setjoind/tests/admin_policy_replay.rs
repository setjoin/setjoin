//! Unsaved policy replay through a real HTTP session and disposable PostgreSQL.
use crate::common::rule_audit;
use crate::host_fixture as common;
use serde_json::{json, Value};
use std::{
    process::Command,
    time::{Duration, Instant},
};

const TRANSPORT: &str = "/api/admin/rules/replay";
const DLP: &str = "/api/admin/dlp/replay";

struct Session {
    http: reqwest::Client,
    base: String,
    jwt: String,
}

impl Session {
    async fn post(&self, path: &str, body: &Value, expected: u16) -> Value {
        let reply = self
            .http
            .post(format!("{}{path}", self.base))
            .bearer_auth(&self.jwt)
            .header("content-type", "application/json")
            .header("sec-fetch-site", "same-origin")
            .body(body.to_string())
            .send()
            .await
            .expect("replay");
        let status = reply.status().as_u16();
        let content_type = reply
            .headers()
            .get("content-type")
            .unwrap()
            .to_str()
            .unwrap()
            .to_owned();
        let text = reply.text().await.unwrap();
        assert_eq!(status, expected, "{path}: {text}");
        if status >= 400 {
            assert!(
                content_type.starts_with("application/problem+json"),
                "{path}: {text}"
            );
        }
        assert!(
            !text.contains("private-"),
            "sensitive input in replay response"
        );
        serde_json::from_str(&text).unwrap()
    }
}

struct PolicyServer {
    session: Session,
    db: tokio_postgres::Client,
    actor: i64,
    role: i64,
    _server: common::OwnedChild,
    _tmp: tempfile::TempDir,
}

async fn start_policy_server(email: &str) -> PolicyServer {
    let dsn = common::test_db_dsn();
    let (db, connection) = tokio_postgres::connect(&dsn, tokio_postgres::NoTls)
        .await
        .unwrap();
    tokio::spawn(async move { connection.await.unwrap() });
    let password = "PolicyReplay769!";
    let actor = common::seed_test_user(&dsn, email, password).await;
    db.execute("UPDATE users SET is_admin=TRUE WHERE id=$1", &[&actor])
        .await
        .unwrap();
    let role: i64 = db
        .query_one(
            "INSERT INTO admin_role_groups (name,description,permissions)
         VALUES ($1,'test',ARRAY['mail.pipeline'])
         ON CONFLICT (name) DO UPDATE SET permissions=excluded.permissions RETURNING id",
            &[&email],
        )
        .await
        .unwrap()
        .get(0);
    db.execute(
        "INSERT INTO admin_role_assignments (user_id, role_group_id, granted_by)
         VALUES ($1,$2,$1) ON CONFLICT (user_id, role_group_id) DO UPDATE
            SET expires_at=NULL,domain_override=NULL,scope_type=NULL,scope_id=NULL",
        &[&actor, &role],
    )
    .await
    .unwrap();
    let tmp = tempfile::tempdir().unwrap();
    let (notify_path, notify) = common::bind_notify_socket(tmp.path());
    let addr = common::free_addr();
    let mut cmd = Command::new(common::setjoind_bin());
    cmd.env_clear()
        .arg("--subsystems=all")
        .env("SETJOIN_PG_DEADLINE_MS", "5000")
        .env("DB_DSN", common::app_db_dsn())
        .env("DB_WORKER_DSN", common::worker_db_dsn())
        .env("DB_DIRECT_DSN", common::worker_db_dsn())
        .env("CONFIG_PATH", common::temp_config_file(tmp.path()))
        .env("NOTIFY_SOCKET", notify_path)
        .env("GATEWAY_LISTEN", addr.to_string())
        .env("JWT_SECRET", common::TEST_JWT_SECRET)
        .env("JWT_SIGNING_ALG", "ES256")
        .env("DB_ENCRYPTION_KEY", common::TEST_DB_ENC_KEY)
        .env("INTERNAL_API_KEY", common::TEST_INTERNAL_KEY);
    let mut proc = common::OwnedChild::spawn(&mut cmd);
    common::wait_notify(&notify, &mut proc, "READY=1", Duration::from_secs(20));
    let http = reqwest::Client::builder()
        .timeout(Duration::from_secs(8))
        .build()
        .unwrap();
    let base = format!("http://{addr}");
    let login: Value = http
        .post(format!("{base}/auth/login"))
        .header("content-type", "application/json")
        .header("sec-fetch-site", "same-origin")
        .body(json!({"email":email,"password":password}).to_string())
        .send()
        .await
        .unwrap()
        .error_for_status()
        .unwrap()
        .json()
        .await
        .unwrap();
    let session = Session {
        http,
        base,
        jwt: login["access_token"].as_str().unwrap().to_owned(),
    };

    PolicyServer {
        session,
        db,
        actor,
        role,
        _server: proc,
        _tmp: tmp,
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn admin_policy_replay_is_audited_scoped_and_read_only() {
    let _guard = common::AGENT_E2E_LOCK.lock().await;
    let PolicyServer {
        session,
        db,
        actor,
        role,
        _server,
        _tmp,
    } = start_policy_server("replay769@org769.test").await;
    let mb: i64 = db
        .query_one("SELECT public.mk_account('replay-recipient')", &[])
        .await
        .unwrap()
        .get(0);
    let subject = format!("replay-{mb}");
    db.execute(
        "INSERT INTO public.messages(mailbox_id,folder_id,message_id,subject,from_addr,thread_id,
            raw_ref,body_text,is_flagged,received_at)
         VALUES ($1,get_tag_id('Inbox',$1),$2,$2,'sender@org769.test','reply','raw','private-body',true,now())",
        &[&mb,&subject],
    ).await.unwrap();

    let draft = json!({
        "conditions":{"operator":"AND","conditions":[
            {"field":"subject","op":"equals","value":subject},
            {"field":"body","op":"contains","value":"private-body"}
        ]},
        "actions":[{"type":"discard"}]
    });
    let transport_access = rule_audit::access(actor, "rules.admin_replay");
    let dlp_access = rule_audit::access(actor, "dlp.admin_replay");
    let transport_denied = rule_audit::denied(actor, "transport_policy", "replay");
    let dlp_denied = rule_audit::denied(actor, "dlp_policy", "replay");
    let mut checks = Vec::new();
    let initial = rule_audit::Window::open(&db).await.unwrap();
    let response = session.post(TRANSPORT, &draft, 200).await;
    checks.push(
        initial
            .check(&db, std::slice::from_ref(&transport_access))
            .await,
    );
    assert_eq!(response["matchCount"], 1);
    assert_eq!(response["hurtCount"], 1);
    assert_eq!(response["hurtBreakdown"]["marked"], 1);
    assert_eq!(response["sampleMatches"][0]["subject"], subject);
    assert_eq!(response["hurtMatches"][0]["fromAddr"], "sender@org769.test");

    // P4: numeric comparisons skip ordinary non-numeric subjects rather than aborting with 400.
    db.execute(
        "INSERT INTO public.messages(mailbox_id,folder_id,message_id,subject,from_addr,thread_id,
            raw_ref,body_text,is_flagged,received_at)
         VALUES ($1,get_tag_id('Inbox',$1),$2,'250','num@org769.test','num','raw','private-num',false,now())",
        &[&mb, &format!("num-{mb}")],
    ).await.unwrap();
    let numeric_draft = json!({
        "conditions":[{"field":"subject","op":"gt","value":"100"}],
        "actions":[{"type":"archive"}]
    });
    let numeric_resp = session.post(TRANSPORT, &numeric_draft, 200).await;
    assert_eq!(numeric_resp["matchCount"], 1);
    assert_eq!(numeric_resp["sampleMatches"][0]["subject"], "250");
    // P6: dual-selector move_to is rejected deterministically with 400.
    let dual_move = json!({
        "conditions":[{"field":"subject","op":"equals","value":subject}],
        "actions":[{"type":"move_to","params":{"folder":"Archive","role":"Inbox"}}]
    });
    session.post(TRANSPORT, &dual_move, 400).await;
    let audit: String = db
        .query_one(
            "SELECT to_jsonb(a)::text FROM public.admin_audit_log a
          WHERE user_id=$1 AND action='rules.admin_replay' ORDER BY id DESC LIMIT 1",
            &[&actor],
        )
        .await
        .unwrap()
        .get(0);
    assert!(!audit.contains("private-") && !audit.contains(&subject));
    let dlp = json!({
        "regexPatterns":[format!("{subject} private-body")], "keywords":[], "minConfidence":0.7,
        "blockedFileTypes":[], "maxAttachmentSize":0,"action":"block"
    });
    let switched = rule_audit::Window::open(&db).await.unwrap();
    session.post(DLP, &dlp, 403).await;
    db.execute(
        "UPDATE admin_role_groups SET permissions=ARRAY['mail.security'] WHERE id=$1",
        &[&role],
    )
    .await
    .unwrap();
    session.post(TRANSPORT, &draft, 403).await;
    let counts = session.post(DLP, &dlp, 200).await;
    checks.push(
        switched
            .check(
                &db,
                &[
                    dlp_denied.clone(),
                    transport_denied.clone(),
                    dlp_access.clone(),
                ],
            )
            .await,
    );
    assert_eq!(counts["matchCount"], 1);
    assert_eq!(counts["hurtCount"], 1);
    assert_eq!(
        counts["reasons"],
        json!([{"reasonKind":"regex","matchCount":1,"hurtCount":1}])
    );
    assert!(!counts.to_string().contains(&subject));
    assert!(!counts.to_string().contains("sender@org769.test"));
    let audit: String = db
        .query_one(
            "SELECT to_jsonb(a)::text FROM public.admin_audit_log a
          WHERE user_id=$1 AND action='dlp.admin_replay' ORDER BY id DESC LIMIT 1",
            &[&actor],
        )
        .await
        .unwrap()
        .get(0);
    assert!(!audit.contains("private-") && !audit.contains(&subject));
    let limited = rule_audit::Window::open(&db).await.unwrap();
    db.execute(
        "UPDATE admin_role_groups SET permissions=ARRAY['domains.read'] WHERE id=$1",
        &[&role],
    )
    .await
    .unwrap();
    session.post(TRANSPORT, &draft, 403).await;
    session.post(DLP, &dlp, 403).await;
    db.execute("UPDATE admin_role_groups SET permissions=ARRAY['mail.pipeline','mail.security'] WHERE id=$1",&[&role])
        .await.unwrap();
    db.execute(
        "UPDATE admin_role_assignments SET domain_override=(SELECT domain_id FROM mailboxes WHERE id=$3)
            WHERE user_id=$1 AND role_group_id=$2", &[&actor,&role,&mb]
    ).await.unwrap();
    session.post(TRANSPORT, &draft, 403).await;
    session.post(DLP, &dlp, 403).await;
    checks.push(
        limited
            .check(
                &db,
                &[
                    transport_denied.clone(),
                    dlp_denied.clone(),
                    transport_denied.clone(),
                    dlp_denied.clone(),
                ],
            )
            .await,
    );
    db.execute(
        "UPDATE admin_role_assignments SET domain_override=NULL WHERE user_id=$1 AND role_group_id=$2",
        &[&actor,&role]
    ).await.unwrap();
    for path in [TRANSPORT, DLP] {
        session.post(path, &json!({}), 400).await;
        session
            .post(path, &json!({"private-secret":"x".repeat(65536)}), 413)
            .await;
    }
    let mut malformed = draft.clone();
    malformed["conditions"] =
        json!([{"field":"body","op":"matches_regex","value":"[private-expression"}]);
    session.post(TRANSPORT, &malformed, 400).await;
    let mut malformed = dlp.clone();
    malformed["regexPatterns"] = json!([".*", "[private-expression"]);
    session.post(DLP, &malformed, 400).await;
    for (key, invalid) in [
        ("minConfidence", json!(1.1)),
        ("minConfidence", json!("private-confidence")),
        ("action", json!("private-action")),
        ("mailboxId", json!(mb)),
        ("maxAttachmentSize", json!(-1)),
        ("regexPatterns", json!(vec!["private-pattern"; 21])),
    ] {
        let mut bad = dlp.clone();
        bad[key] = invalid;
        session.post(DLP, &bad, 400).await;
    }
    let retired = session
        .http
        .post(format!("{}/api/admin/rules/1/test", session.base))
        .bearer_auth(&session.jwt)
        .header("sec-fetch-site", "same-origin")
        .send()
        .await
        .unwrap();
    assert_eq!(retired.status().as_u16(), 404);
    // The isolated fixture blocks protection reads. A failed audit must stop
    // before the blocked query, whereas a committed audit must survive timeout.
    db.batch_execute(&format!(
        "BEGIN;
         CREATE FUNCTION replay_769_fail_audit() RETURNS trigger LANGUAGE plpgsql AS $$
             BEGIN RAISE EXCEPTION 'private-audit'; END; $$;
         CREATE TRIGGER replay_769_audit BEFORE INSERT ON public.admin_audit_log
            FOR EACH ROW WHEN (NEW.user_id = {actor} AND NEW.action IN ('rules.admin_replay','dlp.admin_replay'))
            EXECUTE FUNCTION replay_769_fail_audit(); COMMIT;
         BEGIN; LOCK TABLE public.rule_applications IN ACCESS EXCLUSIVE MODE;"
    )).await.unwrap();
    let failed = rule_audit::Window::open(&db).await.unwrap();
    session.post(TRANSPORT, &draft, 500).await;
    session.post(DLP, &dlp, 500).await;
    checks.push(failed.check(&db, &[]).await);
    db.batch_execute(
        "ROLLBACK;
         BEGIN;
         DROP TRIGGER replay_769_audit ON public.admin_audit_log;
         DROP FUNCTION replay_769_fail_audit(); COMMIT;
         BEGIN; LOCK TABLE public.rule_applications IN ACCESS EXCLUSIVE MODE;",
    )
    .await
    .unwrap();
    let audit_count = "SELECT count(*) FROM public.admin_audit_log WHERE user_id=$1
        AND action IN ('rules.admin_replay','dlp.admin_replay')";
    let before: i64 = db.query_one(audit_count, &[&actor]).await.unwrap().get(0);
    let timeout = rule_audit::Window::open(&db).await.unwrap();
    for (path, body) in [(TRANSPORT, &draft), (DLP, &dlp)] {
        let started = Instant::now();
        let problem = session.post(path, body, 503).await;
        assert!(
            started.elapsed() < Duration::from_millis(3500),
            "5s pool timeout must be clamped"
        );
        assert!(problem.get("matchCount").is_none());
    }
    let after: i64 = db.query_one(audit_count, &[&actor]).await.unwrap().get(0);
    assert_eq!(after, before + 2);
    db.batch_execute("ROLLBACK").await.unwrap();
    let accesses = [transport_access, dlp_access];
    checks.push(timeout.check(&db, &accesses).await);
    let recovered = rule_audit::Window::open(&db).await.unwrap();
    session.post(TRANSPORT, &draft, 200).await;
    session.post(DLP, &dlp, 200).await;
    checks.push(recovered.check(&db, &accesses).await);
    db.execute(
        "DELETE FROM admin_role_assignments WHERE user_id=$1 AND role_group_id=$2",
        &[&actor, &role],
    )
    .await
    .unwrap();
    let revoked = rule_audit::Window::open(&db).await.unwrap();
    session.post(TRANSPORT, &draft, 403).await;
    session.post(DLP, &dlp, 403).await;
    checks.push(revoked.check(&db, &[transport_denied, dlp_denied]).await);
    let raw: bool = db
        .query_one(
            "SELECT EXISTS(SELECT 1 FROM public.admin_audit_log a
          WHERE (user_id=$1 OR (id>$3 AND action='console.denied')) AND
          (to_jsonb(a)::text LIKE '%private-%' OR strpos(to_jsonb(a)::text, $2)>0))",
            &[&actor, &subject, &initial.last],
        )
        .await
        .unwrap()
        .get(0);
    assert!(
        !raw,
        "no policy, filename, error detail or message text in audits"
    );
    db.execute(
        "DELETE FROM messages WHERE mailbox_id=$1 AND message_id IN ($2, $3)",
        &[&mb, &subject, &format!("num-{mb}")],
    )
    .await
    .map(|n| assert_eq!(n, 2, "replay must not discard"))
    .unwrap();
    // Exercise the original transport limits, recovery and cleanup even when
    // reviewing an older server with the legacy refusal shape.
    for check in checks {
        check.expect("unexpected policy access or denial metadata");
    }
}

const PATTERNS: &str = "/api/admin/dlp/patterns";

impl Session {
    async fn replace_patterns(&self, body: impl Into<reqwest::Body>, status: u16) {
        let reply = self
            .http
            .put(format!("{}{PATTERNS}", self.base))
            .bearer_auth(&self.jwt)
            .header("content-type", "application/json")
            .header("sec-fetch-site", "same-origin")
            .header("x-request-id", "dlp-replace")
            .body(body)
            .send()
            .await
            .expect("DLP replacement");
        assert_eq!(reply.status().as_u16(), status);
        assert_eq!(reply.headers()["x-request-id"], "dlp-replace");
        assert_eq!(reply.headers()["cache-control"], "no-store");
        if status == 200 {
            assert!(reply.bytes().await.unwrap().is_empty());
            return;
        }
        assert_eq!(reply.headers()["content-type"], "application/problem+json");
        let text = reply.text().await.unwrap();
        assert!(!text.contains("private-"));
        let problem: setjoin_edge_contract::ProblemDetails = serde_json::from_str(&text).unwrap();
        assert_eq!(problem.status, i32::from(status));
        assert_eq!(problem.r#type.as_deref(), Some("about:blank"));
        assert!(problem.detail.is_some_and(|s| !s.is_empty()));
        assert!(problem.title.is_some_and(|s| !s.is_empty()));
    }

    async fn patterns(&self) -> Value {
        let reply = self
            .http
            .get(format!("{}{PATTERNS}", self.base))
            .bearer_auth(&self.jwt)
            .send()
            .await
            .unwrap();
        assert_eq!(reply.status().as_u16(), 200);
        let text = reply.text().await.unwrap();
        assert!(!text.contains("\\u003c"));
        serde_json::from_str(&text).unwrap()
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn dlp_replacement_requires_authority_and_a_complete_unambiguous_list() {
    let _guard = common::AGENT_E2E_LOCK.lock().await;
    let PolicyServer {
        session,
        db,
        actor,
        role,
        _server,
        _tmp,
    } = start_policy_server("dlp760@org760.test").await;
    let valid =
        json!([{"name":"雪<&>", "regex":"  private-body  ", "severity":"high", "enabled":true}]);
    session.replace_patterns(valid.to_string(), 403).await;
    db.execute(
        "UPDATE admin_role_groups SET permissions=ARRAY['mail.security'] WHERE id=$1",
        &[&role],
    )
    .await
    .unwrap();
    session.replace_patterns(valid.to_string(), 200).await;
    session.replace_patterns("null", 400).await;
    let saved = session.patterns().await;
    assert_eq!(saved[0]["name"], "雪<&>");
    assert_eq!(saved[0]["regex"], "  private-body  ");
    assert_eq!(saved[0]["severity"], "high");
    assert_eq!(saved[0]["enabled"], true);
    assert!(saved[0]["id"].as_i64().unwrap() > 0);
    session.replace_patterns(saved.to_string(), 200).await;
    let saved = session.patterns().await;

    for bytes in [
        b"[null]".as_slice(),
        b"[{}]",
        b"[] []",
        b"[] trailing",
        br#"[[1,"x","regex","high",true]]"#,
        br#"[{"name":"x","regex":"x","severity":"high","enabled":null}]"#,
        br#"[{"name":"x","regex":"x","severity":"high","enabled":true,"enabled":false}]"#,
        br#"[{"name":"x","regex":"x","severity":"high","enabled":true,"owner":1}]"#,
        br#"[{"name":"x","regex":"x","severity":"other","enabled":true}]"#,
        br#"[{"name":"x","regex":"x","severity":"high","ENABLED":true}]"#,
        br#"[{"name":"x","regex":"x","\u017feverity":"high","enabled":true}]"#,
        br#"[{"name":"\ud800","regex":"x","severity":"high","enabled":true}]"#,
        b"[{\"name\":\"x\",\"regex\":\"\xf0\x9f\x92\",\"severity\":\"high\",\"enabled\":true}]",
    ] {
        session.replace_patterns(bytes.to_vec(), 400).await;
        assert_eq!(session.patterns().await, saved);
    }
    session
        .replace_patterns(format!("[]{}", " ".repeat(1 << 20)), 413)
        .await;
    assert_eq!(session.patterns().await, saved);
    db.execute(
        "UPDATE admin_role_assignments SET domain_override=(SELECT domain_id FROM mailboxes WHERE user_id=$1 LIMIT 1)
         WHERE user_id=$1 AND role_group_id=$2", &[&actor, &role],
    ).await.unwrap();
    session.replace_patterns("[]", 403).await;
    db.execute(
        "UPDATE admin_role_assignments SET domain_override=NULL WHERE user_id=$1 AND role_group_id=$2",
        &[&actor, &role],
    ).await.unwrap();
    assert_eq!(session.patterns().await, saved);

    db.batch_execute(
        "CREATE FUNCTION dlp_760_refusal() RETURNS trigger LANGUAGE plpgsql AS $$
            BEGIN RAISE EXCEPTION 'private-database-detail'; END; $$;
         CREATE TRIGGER dlp_760_refusal BEFORE INSERT ON public.dlp_policies
            FOR EACH ROW WHEN (NEW.name='private-refused') EXECUTE FUNCTION dlp_760_refusal();",
    )
    .await
    .unwrap();
    let replacement =
        json!([valid[0], {"name":"private-refused","regex":"x","severity":"low","enabled":false}]);
    session.replace_patterns(replacement.to_string(), 500).await;
    assert_eq!(session.patterns().await, saved);
    db.batch_execute(
        "DROP TRIGGER dlp_760_refusal ON public.dlp_policies;
         DROP FUNCTION dlp_760_refusal();",
    )
    .await
    .unwrap();
    // A large valid request still fits in one statement. Its four array
    // parameters are independent of the number of pattern rows.
    let patterns: Vec<_> = (0..13_108)
        .map(|i| json!({"name": format!("P{i}"), "regex":"x", "severity":"low", "enabled":true}))
        .collect();
    let payload = serde_json::to_vec(&patterns).expect("serialize DLP patterns");
    assert!(payload.len() < 1 << 20);
    session.replace_patterns(payload, 200).await;
    let observed = session.patterns().await;
    let readback = observed.as_array().expect("pattern list");
    assert_eq!(readback.len(), patterns.len());
    let mut ids = std::collections::HashSet::new();
    for (mut expected, actual) in patterns.into_iter().zip(readback) {
        let id = actual["id"].as_i64().expect("pattern ID");
        assert!(id > 0 && ids.insert(id));
        expected["id"] = json!(id);
        assert_eq!(&expected, actual);
    }

    session.replace_patterns("[]", 200).await;
    assert_eq!(session.patterns().await, json!([]));
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn admin_policy_replay_exact_counts_and_hurt_overlap_dedup() {
    let _guard = common::AGENT_E2E_LOCK.lock().await;
    let PolicyServer {
        session,
        db,
        actor,
        role,
        _server,
        _tmp,
    } = start_policy_server("replay802hurt@org802.test").await;
    db.execute(
        "UPDATE admin_role_groups SET permissions = ARRAY['mail.pipeline','mail.security'] WHERE id = $1",
        &[&role],
    )
    .await
    .unwrap();
    let mb: i64 = db
        .query_one("SELECT public.mk_account('replay-hurt-802')", &[])
        .await
        .unwrap()
        .get(0);
    let user_id: i64 = db
        .query_one("SELECT user_id FROM public.mailboxes WHERE id = $1", &[&mb])
        .await
        .unwrap()
        .get(0);
    let token = format!("hurt802-{mb}");
    let trusted_sender = format!("trusted-{mb}@org802.test");
    let overlap_sender = format!("overlap-{mb}@org802.test");
    let rescued_sender = format!("rescued-{mb}@org802.test");

    db.execute(
        "INSERT INTO public.user_sender_list(user_id, sender, list_type) VALUES ($1, $2, 'safe'), ($1, $3, 'safe') ON CONFLICT DO NOTHING",
        &[&user_id, &trusted_sender, &overlap_sender],
    )
    .await
    .unwrap();

    // 1. Ordinary (0 signals), 2. marked, 3. replied, 4. trusted, 5. rescued, 6. all 4 signals overlapped.
    for (suffix, from_addr, flagged, answered) in [
        ("ordinary", "ordinary@org802.test", false, false),
        ("marked", "marked@org802.test", true, false),
        ("replied", "replied@org802.test", false, true),
        ("trusted", trusted_sender.as_str(), false, false),
        ("rescued", rescued_sender.as_str(), false, false),
        ("overlap", overlap_sender.as_str(), true, true),
    ] {
        let msg_key = format!("<{token}-{suffix}@org802.test>");
        let subj = format!("{token} {suffix}");
        let row = db
            .query_one(
                "INSERT INTO public.messages(mailbox_id, folder_id, message_id, subject, from_addr, thread_id, raw_ref, body_text, is_flagged, is_answered, received_at)
                 VALUES ($1, get_tag_id('Inbox', $1), $2, $3, $4, $5, 'raw', $6, $7, $8, now())
                 RETURNING id, received_at",
                &[&mb, &msg_key, &subj, &from_addr, &format!("{token}-{suffix}"), &format!("private-{token}"), &flagged, &answered],
            )
            .await
            .unwrap();
        if matches!(suffix, "rescued" | "overlap") {
            let mid: i64 = row.get(0);
            db.execute(
                "INSERT INTO public.rule_applications(mailbox_id, message_id, received_at, rule_id, rescued_at, rescue_kind, sender_hash)
                 SELECT mailbox_id, id, received_at, 999998, now(), 'inbox', public.rule_sender_hash(mailbox_id, from_addr)
                   FROM public.messages WHERE mailbox_id = $1 AND id = $2",
                &[&mb, &mid],
            )
            .await
            .unwrap();
        }
    }

    let patterns_before = session.patterns().await;
    let snapshot = || async {
        db.query_one(
            "SELECT jsonb_build_array(
                (SELECT jsonb_agg(m ORDER BY m.id) FROM public.messages m WHERE m.mailbox_id=$1),
                (SELECT jsonb_agg(a ORDER BY a.id) FROM public.approval_requests a
                 WHERE a.requester_user_id IN ($2, $3))
            )::text",
            &[&mb, &user_id, &actor],
        )
        .await
        .unwrap()
        .get::<_, String>(0)
    };
    let fixture_before = snapshot().await;

    let transport = json!({
        "conditions": [{"field": "subject", "op": "contains", "value": token}],
        "actions": [{"type": "archive"}]
    });
    let tr_resp = session.post(TRANSPORT, &transport, 200).await;
    assert_eq!(tr_resp["matchCount"], 6);
    assert_eq!(tr_resp["hurtCount"], 5);
    assert_eq!(
        tr_resp["hurtBreakdown"],
        json!({"replied": 2, "marked": 2, "trusted": 2, "rescued": 2})
    );

    let dlp = json!({
        "regexPatterns": [format!("{token} ")],
        "keywords": [],
        "minConfidence": 0.7,
        "blockedFileTypes": [],
        "maxAttachmentSize": 0,
        "action": "block"
    });
    let dlp_resp = session.post(DLP, &dlp, 200).await;
    assert_eq!(dlp_resp["matchCount"], 6);
    assert_eq!(dlp_resp["hurtCount"], 5);
    assert_eq!(
        dlp_resp["hurtBreakdown"],
        json!({"replied": 2, "marked": 2, "trusted": 2, "rescued": 2})
    );
    assert_eq!(
        dlp_resp["reasons"],
        json!([{"reasonKind": "regex", "matchCount": 6, "hurtCount": 5}])
    );

    // Only the ordinary and marked subjects match. The other four are negative controls.
    let mut pair = dlp;
    pair["regexPatterns"] = json!([format!("^{token} (ordinary|marked) ")]);
    let pair_resp = session.post(DLP, &pair, 200).await;
    assert_eq!(pair_resp["matchCount"], 2);
    assert_eq!(pair_resp["hurtCount"], 1);
    assert_eq!(
        pair_resp["hurtBreakdown"],
        json!({"replied": 0, "marked": 1, "trusted": 0, "rescued": 0})
    );
    assert_eq!(
        pair_resp["reasons"],
        json!([{"reasonKind": "regex", "matchCount": 2, "hurtCount": 1}])
    );
    assert_eq!(session.patterns().await, patterns_before);
    assert!(
        snapshot().await == fixture_before,
        "replay changed messages or approvals"
    );

    db.execute(
        "DELETE FROM public.admin_role_assignments WHERE user_id = $1 AND role_group_id = $2",
        &[&actor, &role],
    )
    .await
    .unwrap();
    db.execute(
        "DELETE FROM public.rule_applications WHERE mailbox_id = $1",
        &[&mb],
    )
    .await
    .unwrap();
    db.execute(
        "DELETE FROM public.user_sender_list WHERE user_id = $1",
        &[&user_id],
    )
    .await
    .unwrap();
    db.execute("DELETE FROM public.messages WHERE mailbox_id = $1", &[&mb])
        .await
        .unwrap();
}
