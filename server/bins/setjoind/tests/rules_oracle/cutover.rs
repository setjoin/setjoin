use super::edge_expectations::audit;
use crate::common::{self, rule_audit, BoxError, TestBody};
use bytes::Bytes;
use futures_util::{stream, FutureExt as _};
use http_body_util::{BodyExt as _, StreamBody};
use hyper::{body::Frame, HeaderMap, Request, StatusCode};
use serde_json::{json, Value};
use setjoin_conformance::{fixture, harness::Db};
use setjoin_edge_contract::ProblemDetails;
use setjoin_http_adapters::TrustedProxies;
use setjoind::{Config, Gateway, RouteTable};
use std::{net::SocketAddr, panic::AssertUnwindSafe, sync::Arc};

struct Session {
    address: SocketAddr,
    token: String,
}

struct Answer {
    status: StatusCode,
    headers: HeaderMap,
    body: Value,
}

impl Answer {
    fn problem(&self, status: u16) -> Result<ProblemDetails, BoxError> {
        assert_eq!(self.status.as_u16(), status, "{}", self.body);
        assert_eq!(self.headers["content-type"], "application/problem+json");
        let problem: ProblemDetails = serde_json::from_value(self.body.clone())?;
        assert_eq!(problem.status, i32::from(status));
        assert!(problem
            .r#type
            .as_deref()
            .is_some_and(|kind| kind.starts_with("https://setjoin.com/errors/")));
        Ok(problem)
    }
}

impl Session {
    async fn send(&self, method: &str, path: &str, body: TestBody) -> Result<Answer, BoxError> {
        let request = Request::builder()
            .method(method)
            .uri(path)
            .header("host", "mail.test")
            .header("origin", "http://mail.test")
            .header("content-type", "application/json")
            .header("authorization", format!("Bearer {}", self.token))
            .body(body)?;
        let response = common::send(self.address, request).await;
        let status = response.status();
        let headers = response.headers().clone();
        let body = common::body_bytes(response).await;
        let body = if body.is_empty() {
            Value::Null
        } else {
            serde_json::from_slice(&body)?
        };
        Ok(Answer {
            status,
            headers,
            body,
        })
    }

    async fn json(&self, method: &str, path: &str, body: Value) -> Result<Answer, BoxError> {
        self.send(method, path, common::full(body.to_string()))
            .await
    }

    // #754.27 and the Rules HTTP contract. The extra byte is legal JSON
    // whitespace so the identical command succeeds at the 64 KiB boundary.
    async fn bounded_admin_write(
        &self,
        db: &tokio_postgres::Client,
        actor: i64,
        name: &str,
        method: &str,
        path: &str,
        document: &Value,
    ) -> Result<Answer, BoxError> {
        const LIMIT: usize = 64 << 10;
        let mut padded = serde_json::to_vec(document)?;
        assert!(padded.len() <= LIMIT);
        padded.resize(LIMIT, b' ');
        let fixed = common::full([padded.as_slice(), b" "].concat());
        let frames = [Bytes::copy_from_slice(&padded), Bytes::from_static(b" ")]
            .map(|chunk| Ok::<_, BoxError>(Frame::data(chunk)));
        let chunked = StreamBody::new(stream::iter(frames)).boxed();
        let before = admin_write_state(db, actor, name).await?;
        assert_eq!(before.0.is_some(), method == "PUT");
        for (framing, body) in [("fixed", fixed), ("chunked", chunked)] {
            let problem = self.send(method, path, body).await?.problem(413)?;
            assert_eq!(
                problem.r#type.as_deref(),
                Some("https://setjoin.com/errors/too-large")
            );
            assert_eq!(
                admin_write_state(db, actor, name).await?,
                before,
                "{method} {path} changed state on {framing} overflow"
            );
        }
        self.send(method, path, common::full(padded)).await
    }
}

// Names are unique to this fixture. A personal rule instantiated from the
// template can share its name and must stay outside the transport projection.
async fn admin_write_state(
    db: &tokio_postgres::Client,
    actor: i64,
    name: &str,
) -> Result<(Option<String>, i64), BoxError> {
    let row = db
        .query_one(
            "SELECT (SELECT to_jsonb(r)::text FROM public.rules r
                       WHERE r.mailbox_id IS NULL AND r.is_transport_rule AND r.name=$1
                     UNION ALL
                     SELECT to_jsonb(t)::text FROM public.rule_templates t
                       WHERE NOT t.is_system AND t.name=$1),
                    (SELECT count(*) FROM public.admin_audit_log
                       WHERE user_id=$2 AND target_type IN ('rule','rule_template'))",
            &[&name, &actor],
        )
        .await?;
    Ok((row.try_get(0)?, row.try_get(1)?))
}

async fn check_unsaved_previews(
    db: &tokio_postgres::Client,
    mailbox: i64,
    personal: &Session,
    admin: &Session,
    scoped: &Session,
) -> Result<(), BoxError> {
    use setjoin_edge_contract::{AdminDlpReplayResult, AdminTransportReplayResult, DlpReasonKind};

    let subject = format!("preview-{mailbox}");
    let marker = format!("private-body-{mailbox}");
    let id: i64 = db
        .query_one(
            "INSERT INTO public.messages
                 (mailbox_id, folder_id, message_id, subject, from_addr, thread_id,
                  raw_ref, body_text, is_flagged, received_at)
             VALUES ($1, get_tag_id('Inbox',$1), $2, $2, 'sender@preview.test', $2,
                     'raw', $3, true, now()) RETURNING id",
            &[&mailbox, &subject, &marker],
        )
        .await?
        .get(0);

    let preview = "/api/settings/rules/replay";
    let input = json!({
        "conditions": [{"field":"subject","op":"equals","value":subject}],
        "actions": [{"type":"archive"}]
    });
    let text = input.to_string();
    let padded = format!("{text}{}", " ".repeat((64 << 10) - text.len()));
    let answer = personal
        .send("POST", preview, common::full(padded.clone()))
        .await?;
    assert_eq!(answer.status, StatusCode::OK, "{}", answer.body);
    assert!(!answer.body.to_string().contains(&marker));
    let result: setjoin_edge_contract::RuleReplayResult = serde_json::from_value(answer.body)?;
    assert_eq!((result.match_count, result.hurt_count), (1, 1));
    assert_eq!(result.sample_matches[0].message_id, id);
    assert_eq!(
        result.hurt_matches[0].reasons,
        [setjoin_edge_contract::RuleProtectionReason::Marked]
    );
    let narrowed = json!({
        "conditions": [input["conditions"][0], result.suggested_exception.ok_or("missing exception")?],
        "actions": input["actions"]
    });
    for (session, draft) in [(personal, narrowed), (scoped, input.clone())] {
        let answer = session.json("POST", preview, draft).await?;
        assert_eq!(answer.status, StatusCode::OK);
        assert_eq!(answer.body["matchCount"], 0);
        assert_eq!(answer.body["hurtCount"], 0);
    }
    let frames =
        [padded, " ".into()].map(|chunk| Ok::<_, BoxError>(Frame::data(Bytes::from(chunk))));
    let chunked = StreamBody::new(stream::iter(frames)).boxed();
    personal
        .send("POST", preview, chunked)
        .await?
        .problem(413)?;
    for (length, status) in [(16 << 10, 200), ((16 << 10) + 1, 400)] {
        let raw = format!(
            r#"{{"conditions":[{}],"actions":[]}}"#,
            " ".repeat(length - 2)
        );
        let answer = personal.send("POST", preview, common::full(raw)).await?;
        assert_eq!(answer.status.as_u16(), status);
    }

    let rules = "/api/admin/rules/replay";
    let transport = json!({
        "conditions": [{"field":"subject","op":"equals","value":subject}],
        "actions": [{"type":"discard"}]
    });
    scoped
        .json("POST", rules, transport.clone())
        .await?
        .problem(403)?;
    admin.json("POST", rules, json!({})).await?.problem(400)?;
    let answer = admin.json("POST", rules, transport).await?;
    assert_eq!(answer.status, StatusCode::OK, "{}", answer.body);
    assert!(!answer.body.to_string().contains(&marker));
    let transport: AdminTransportReplayResult = serde_json::from_value(answer.body)?;
    assert_eq!((transport.match_count, transport.hurt_count), (1, 1));
    assert_eq!(transport.hurt_breakdown.marked, 1);
    assert_eq!(transport.sample_matches.len(), 1);
    assert_eq!(transport.sample_matches[0].message_id, id);
    assert_eq!(transport.sample_matches[0].subject, subject);

    let dlp = "/api/admin/dlp/replay";
    let policy = json!({
        "regexPatterns": [], "keywords": [marker], "minConfidence": 0.5,
        "blockedFileTypes": [], "maxAttachmentSize": 0, "action": "block"
    });
    scoped
        .json("POST", dlp, policy.clone())
        .await?
        .problem(403)?;
    admin.json("POST", dlp, json!({})).await?.problem(400)?;
    let answer = admin.json("POST", dlp, policy).await?;
    assert_eq!(answer.status, StatusCode::OK, "{}", answer.body);
    let counts: AdminDlpReplayResult = serde_json::from_value(answer.body)?;
    assert_eq!((counts.match_count, counts.hurt_count), (1, 1));
    assert_eq!(counts.hurt_breakdown.marked, 1);
    assert_eq!(counts.reasons.len(), 1);
    assert_eq!(counts.reasons[0].reason_kind, DlpReasonKind::Keywords);
    assert_eq!(counts.reasons[0].match_count, 1);
    assert_eq!(counts.reasons[0].hurt_count, 1);

    let unchanged = db
        .execute(
            "DELETE FROM public.messages WHERE mailbox_id=$1 AND id=$2 AND body_text=$3
                 AND is_flagged AND NOT is_deleted AND folder_id=get_tag_id('Inbox',$1)",
            &[&mailbox, &id, &marker],
        )
        .await?;
    assert_eq!(
        unchanged, 1,
        "previews must leave the matched message in place"
    );
    Ok(())
}

pub async fn run() -> Result<(), BoxError> {
    let _serial = super::SERIAL.lock().await;
    let Some(db) = Db::for_case("rules833-cutover") else {
        return Ok(());
    };
    let mut owner = db.connect().await?;
    let receipts = crate::common::operation_receipts(&owner).await?;
    let started = rule_audit::Window::open(&owner).await?;
    let account = fixture::account(&owner, "rules833-owner").await?;
    let scoped = fixture::account(&owner, "rules833-scoped").await?;
    let roles = [
        format!("rule-833-global-{}", account.user),
        format!("rule-833-scoped-{}", scoped.user),
    ];
    let template_name = format!("rules833-template-{}", account.user);
    let transport_name = format!("rules833-transport-{}", account.user);

    let exec = common::patient_exec(db.app.as_deref().ok_or("setjoin_app DSN required")?, 4)?
        .with_audit_keys("22".repeat(32), String::new());
    let worker = common::patient_worker(
        db.worker.as_deref().ok_or("setjoin_worker DSN required")?,
        4,
    )?
    .with_audit_keys("22".repeat(32), String::new());
    let route = setjoin_admin_adapters::rules::RulesRoute {
        tx_factory: common::tx_factory_with(&exec, &worker),
        exec,
        worker,
        keys: Arc::new(common::recovery_keys()),
        issuer: "mailserver".into(),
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
    let server = tokio::spawn(gateway.serve(listener));
    let personal = Session {
        address,
        token: common::recovery_token(account.user),
    };
    let admin = Session {
        address,
        token: super::admin_token(account.user),
    };
    let scoped_admin = Session {
        address,
        token: super::admin_token(scoped.user),
    };

    let outcome = AssertUnwindSafe(async {
        for (user, domain, role) in [(account.user, None, &roles[0]), (scoped.user, Some(scoped.domain), &roles[1])] {
            owner.execute(
                "WITH role AS (INSERT INTO admin_role_groups(name,permissions,domain_scope)
                   VALUES($1,ARRAY['mail.pipeline'],$2) RETURNING id)
                 INSERT INTO admin_role_assignments (user_id,role_group_id,granted_by,eligible)
                 SELECT $3,id,$3,false FROM role",
                &[role, &domain, &user],
            ).await?;
        }

        let initial = r#"{"name":"Initial","enabled":true,"priority":9,"runOn":"both","stopProcessing":true,
            "conditions":{"operator":"OR","conditions":[{"field":"has_attachments","op":"is_true"}]},
            "actions":[{"type":"mark_read"}]}"#;
        let cap = 64 << 10;
        let padded = format!("{initial}{}", " ".repeat(cap - initial.len()));
        let created = personal.send("POST", "/api/settings/rules", common::full(padded.clone())).await?;
        assert_eq!(created.status, StatusCode::CREATED, "{}", created.body);
        let id = created.body["id"].as_i64().ok_or("missing rule id")?;
        let path = format!("/api/settings/rules/{id}");
        let apply = format!("{path}/apply");
        let padded_apply = format!(r#"{{"window":"90d"}}{}"#, " ".repeat(5 << 10));
        let frames = [padded_apply.clone(), " ".repeat(cap)].map(|chunk| {
            Ok::<_, BoxError>(Frame::data(Bytes::from(chunk)))
        });
        let chunked = StreamBody::new(stream::iter(frames)).boxed();
        personal.send("POST", &apply, chunked).await?.problem(413)?;
        let applied = personal.send("POST", &apply, common::full(padded_apply)).await?;
        assert_eq!(applied.status, StatusCode::ACCEPTED, "{}", applied.body);
        let handle = applied.body["actionId"].as_str().ok_or("missing sweep handle")?;
        let status_path = "/api/settings/rules/apply";
        let status = personal.send("GET", &format!("{status_path}/{handle}"), common::full("")).await?;
        assert_eq!(status.status, StatusCode::OK);
        personal.send("GET", &format!("{status_path}/invalid"), common::full("")).await?.problem(404)?;
        personal.send("GET", &format!("{status_path}/00000000-0000-0000-0000-000000000000"),
            common::full("")).await?.problem(404)?;

        // Retained actions can fail SQL projection even when the database is reachable.
        let bad_status: String = owner.query_one(
            "INSERT INTO public.scheduled_actions(mailbox_id,action_kind,fire_at,status,payload)
             VALUES ($1,'rules_retro',now(),'done','{\"processed\":\"invalid\"}') RETURNING id::text",
            &[&account.mailbox],
        ).await?.get(0);
        personal.send("GET", &format!("{status_path}/{bad_status}"), common::full("")).await?.problem(503)?;

        let oversized = format!("{padded} ");
        personal.send("POST", "/api/settings/rules", common::full(oversized.clone())).await?.problem(413)?;
        let frames = [padded, " ".into()].map(|chunk| Ok::<_, BoxError>(Frame::data(Bytes::from(chunk))));
        let chunked = StreamBody::new(stream::iter(frames)).boxed();
        personal.send("POST", "/api/settings/rules", chunked).await?.problem(413)?;

        personal.send("PUT", &path, common::full(r#"{"enabled":false} {}"#)).await?.problem(400)?;
        personal.json("PUT", &path, json!({"conditions":null})).await?.problem(400)?;
        personal.json("PUT", &path, json!({"conditions":{"field":"subject","op":"matches_regex","value":"["}}))
            .await?.problem(400)?;

        let (rename, toggle) = tokio::try_join!(
            personal.json("PUT", &path, json!({"name":"Renamed"})),
            personal.json("PUT", &path, json!({"enabled":false,"priority":0})),
        )?;
        assert_eq!(rename.status, StatusCode::NO_CONTENT);
        assert_eq!(toggle.status, StatusCode::NO_CONTENT);
        let row = owner.query_one(
            "SELECT name,enabled,priority,run_on,stop_processing,conditions::text,actions::text FROM rules WHERE id=$1",
            &[&id],
        ).await?;
        assert_eq!(row.get::<_, String>(0), "Renamed");
        assert!(!row.get::<_, bool>(1));
        assert_eq!(row.get::<_, i32>(2), 0);
        assert_eq!(row.get::<_, String>(3), "both");
        assert!(row.get::<_, bool>(4));
        let initial: Value = serde_json::from_str(initial)?;
        for (index, key) in [(5, "conditions"), (6, "actions")] {
            assert_eq!(serde_json::from_str::<Value>(row.get(index))?, initial[key]);
        }
        let cleared = personal.json("PUT", &path, json!({"conditions":[],"actions":[]})).await?;
        assert_eq!(cleared.status, StatusCode::NO_CONTENT);
        personal.send("DELETE", &path, common::full(" ".repeat(cap + 1))).await?.problem(413)?;
        let deleted = personal.send("DELETE", &path, common::full("")).await?;
        assert_eq!(deleted.status, StatusCode::NO_CONTENT);

        let row = owner.query_one(
            "SELECT public.entity_state($1,'Rule'),
             ARRAY(SELECT action FROM public.mailbox_audit_log
                WHERE mailbox_id=$1 AND actor_user_id=$2 AND details->>'rule_id'=$3::bigint::text
                 AND message_id IS NULL ORDER BY action)",
            &[&account.mailbox, &account.user, &id],
        ).await?;
        assert_eq!(row.get::<_, i64>(0), 6, "the sweep advances Rule state once");
        assert_eq!(row.get::<_, Vec<String>>(1), ["rule.create", "rule.delete", "rule.retro_apply", "rule.update", "rule.update", "rule.update"]);

        let fwd = "/api/admin/rules?forwarding=1";
        let mixed = rule_audit::Window::open(&owner).await?;
        admin.json("POST", &format!("{fwd}&from_template=1"), json!({"address":"desk@internal"}))
            .await?.problem(400)?;
        mixed.check(&owner, &[]).await?;
        let create = rule_audit::Window::open(&owner).await?;
        let created = admin.json("POST", fwd, json!({"address":"desk@internal","keepOriginal":false})).await?;
        assert_eq!(created.status, StatusCode::CREATED, "{}", created.body);
        let forwarding = created.body["id"].as_i64().ok_or("missing forwarding id")?;
        let enabled = json!({
            "mailbox_id":account.mailbox, "is_transport_rule":false, "enabled":true, "priority":0
        });
        let disabled = json!({
            "mailbox_id":account.mailbox, "is_transport_rule":false, "enabled":false, "priority":0
        });
        let event = |action, before, after| {
            audit(account.user, action, "rule", forwarding, before, after)
        };
        create.check(&owner, &[event("rule_config_create", Value::Null, enabled.clone())]).await?;
        let list = admin.send("GET", fwd, common::full("")).await?;
        assert_eq!(list.headers["x-setjoin-manage-forwarding"], "true");
        let rule = list.body.as_array().ok_or("forwarding list")?.iter()
            .find(|row| row["id"] == forwarding).ok_or("forwarding rule present")?;
        assert_eq!(rule["forwardingKeepOriginal"], false);
        let edit = json!({"address":"next@internal","keepOriginal":true,"observedActions":rule["actions"]});
        let admin_path = format!("/api/admin/rules/{forwarding}");
        let patch = rule_audit::Window::open(&owner).await?;
        assert_eq!(admin.json("PATCH", &admin_path, edit.clone()).await?.status, StatusCode::NO_CONTENT);
        patch.check(&owner, &[event("rule_config_update", enabled.clone(), enabled.clone())]).await?;
        let stale = rule_audit::Window::open(&owner).await?;
        admin.json("PATCH", &admin_path, edit).await?.problem(409)?;
        stale.check(&owner, &[]).await?;
        let disable = rule_audit::Window::open(&owner).await?;
        assert_eq!(admin.json("PUT", &admin_path, json!({"enabled":false})).await?.status, StatusCode::NO_CONTENT);
        disable.check(&owner, &[event("rule_config_update", enabled, disabled)]).await?;
        let invalid = rule_audit::Window::open(&owner).await?;
        personal.json("PUT", &format!("/api/settings/rules/{forwarding}"), json!({"enabled":true})).await?.problem(400)?;
        invalid.check(&owner, &[]).await?;
        let audit_count: i64 = owner.query_one(
            "SELECT count(*) FROM public.admin_audit_log WHERE user_id=$1 AND target_type='rule' AND target_id=$2",
            &[&account.user, &forwarding],
        ).await?.get(0);
        assert_eq!(audit_count, 3, "create, edit and disable each audit once");

        // A scope-only conversion must validate the locked personal program.
        let protected = json!([{"operator":"NOT","conditions":[{"field":"protected","op":"is_true"}]}]);
        let local = personal.json("POST", "/api/settings/rules", json!({
            "name":transport_name, "enabled":false, "conditions":protected, "actions":[{"type":"archive"}]
        })).await?;
        assert_eq!(local.status, StatusCode::CREATED, "{}", local.body);
        let promotion = format!("/api/admin/rules/{}", local.body["id"]);
        let mut convert = json!({"mailboxId":null,"isTransportRule":true});
        admin.json("PUT", &promotion, convert.clone()).await?.problem(400)?;
        let unchanged = admin.send("GET", &promotion, common::full("")).await?;
        assert_eq!(unchanged.body["mailboxId"], account.mailbox);
        assert_eq!(unchanged.body["conditions"], protected);
        convert["conditions"] = json!([{"field":"subject","op":"contains","value":"orders"}]);
        assert_eq!(admin.json("PUT", &promotion, convert.clone()).await?.status, StatusCode::NO_CONTENT);
        let promoted = admin.send("GET", &promotion, common::full("")).await?;
        assert!(promoted.body.get("mailboxId").is_none());
        assert_eq!(promoted.body["conditions"], convert["conditions"]);
        assert_eq!(admin.send("DELETE", &promotion, common::full("")).await?.status, StatusCode::NO_CONTENT);

        let draft = json!({
            "name":transport_name,"isTransportRule":true,"enabled":true,"priority":7,"stopProcessing":true,
            "conditions":{"field":"size_bytes","op":"gt_bytes","value":123},"actions":[{"type":"flag"}]
        });
        let transport = admin.bounded_admin_write(
            &owner, account.user, &transport_name, "POST", "/api/admin/rules", &draft,
        ).await?;
        assert_eq!(transport.status, StatusCode::CREATED);
        let transport_path = format!("/api/admin/rules/{}", transport.body["id"]);
        admin.json("PUT", &transport_path, json!({"actions":null})).await?.problem(400)?;
        let edit = admin.json("PUT", &transport_path, json!({"runOn":"both"})).await?;
        assert_eq!(edit.status, StatusCode::NO_CONTENT);
        let edited = admin.send("GET", &transport_path, common::full("")).await?;
        assert_eq!(edited.status, StatusCode::OK);
        assert_eq!(edited.body["enabled"], true);
        assert_eq!(edited.body["priority"], 7);
        assert_eq!(edited.body["runOn"], "both");
        let toggle = admin.bounded_admin_write(
            &owner, account.user, &transport_name, "PUT", &transport_path,
            &json!({"enabled":false,"priority":0}),
        ).await?;
        assert_eq!(toggle.status, StatusCode::NO_CONTENT);
        let transport = admin.send("GET", &transport_path, common::full("")).await?;
        assert_eq!(transport.status, StatusCode::OK);
        assert!(transport.body.get("mailboxId").is_none());
        assert_eq!(transport.body["enabled"], false);
        assert_eq!(transport.body["priority"], 0);
        assert_eq!(transport.body["conditions"]["value"], 123);
        assert_eq!(transport.body["runOn"], "both");
        for key in ["name", "isTransportRule", "stopProcessing", "conditions", "actions"] {
            assert_eq!(transport.body[key], draft[key], "transport field {key}");
        }

        let template = json!({
            "name":template_name,"category":"general","sortOrder":5,"description":"Factures reçues",
            "conditions":{"operator":"AND","conditions":[{"field":"subject","op":"contains","value":"{{word}}"}]},
            "parameters":[{"key":"word","label":"Subject","type":"text","required":true}],
            "actions":[{"type":"mark_read"}]
        });
        let templates = "/api/admin/rule-templates";
        let create_window = rule_audit::Window::open(&owner).await?;
        scoped_admin.json("POST", templates, template.clone()).await?.problem(403)?;
        let create_denial = create_window.check(&owner, &[
            rule_audit::denied(scoped.user, "rule_template", "create"),
        ]).await;
        let created = admin.bounded_admin_write(
            &owner, account.user, &template_name, "POST", templates, &template,
        ).await?;
        assert_eq!(created.status, StatusCode::CREATED, "{}", created.body);
        let target = format!("{templates}/{}", created.body["id"]);
        let instantiated = admin.json("POST",
            &format!("/api/admin/rules?from_template={}", created.body["id"]),
            json!({"word":"invoice"})).await?;
        assert_eq!(instantiated.status, StatusCode::CREATED, "{}", instantiated.body);
        assert_eq!(instantiated.body["name"], template_name);
        let bound = admin.send("GET", &format!("/api/admin/rules/{}", instantiated.body["id"]), common::full("")).await?;
        assert_eq!(bound.body["mailboxId"], account.mailbox);
        assert_eq!(bound.body["conditions"]["conditions"][0]["value"], "invoice");
        owner.execute(
            "INSERT INTO public.rules(mailbox_id,name)
             SELECT $1,'Template cap fixture ' || n FROM generate_series(
                 1, 100 - (SELECT count(*) FROM public.rules WHERE mailbox_id=$1)
             ) n",
            &[&account.mailbox],
        ).await?;
        let capped = admin.json("POST",
            &format!("/api/admin/rules?from_template={}", created.body["id"]),
            json!({"word":"second invoice"})).await?.problem(400)?;
        assert_eq!(capped.detail.as_deref(), Some("rule limit reached for this mailbox"));
        let template_id = created.body["id"].as_i64().ok_or("missing template id")?;
        let visibility = format!("{target}/visibility");
        assert_eq!(admin.json("POST", &visibility, json!({"hidden":true})).await?.status, StatusCode::NO_CONTENT);
        let visible = |body: &Value| body.as_array().is_some_and(|rows| rows.iter().any(|row| row["id"] == template_id));
        let list = personal.send("GET", "/api/settings/rule-templates", common::full("")).await?;
        assert_eq!(list.status, StatusCode::OK);
        assert!(!visible(&list.body));
        owner.execute(
            "INSERT INTO public.rule_template_visibility(template_id,user_id,hidden) VALUES($1,$2,false)",
            &[&template_id, &account.user],
        ).await?;
        let list = personal.send("GET", "/api/settings/rule-templates", common::full("")).await?;
        assert_eq!(list.status, StatusCode::OK);
        assert!(visible(&list.body), "per-user visibility takes precedence over the global override");
        let visibility_window = rule_audit::Window::open(&owner).await?;
        scoped_admin.json("POST", &format!("{target}/visibility"), json!({"hidden":true})).await?.problem(403)?;
        let visibility_denial = visibility_window.check(&owner, &[
            rule_audit::denied(scoped.user, "rule_template", "visibility_set"),
        ]).await;
        let toggle = admin.bounded_admin_write(
            &owner, account.user, &template_name, "PUT", &target,
            &json!({"enabled":false,"sortOrder":0}),
        ).await?;
        assert_eq!(toggle.status, StatusCode::NO_CONTENT);
        let item = admin.send("GET", &target, common::full("")).await?;
        assert_eq!(item.status, StatusCode::OK);
        assert_eq!(item.body["name"], template_name);
        assert_eq!(item.body["enabled"], false);
        assert_eq!(item.body["sortOrder"], 0);
        for key in ["description", "category", "conditions", "parameters", "actions"] {
            assert_eq!(item.body[key], template[key], "template field {key}");
        }
        // Omission above preserves the text. Explicit null clears storage but
        // reads as an empty string. A later string must replace the null.
        let mut expected = item.body;
        for description in [None, Some("Revised description")] {
            let edit = admin.json("PUT", &target, json!({"description":description})).await?;
            assert_eq!(edit.status, StatusCode::NO_CONTENT);
            let stored: Option<String> = owner.query_one(
                "SELECT description FROM public.rule_templates WHERE id=$1 AND name=$2 AND NOT is_system",
                &[&template_id, &template_name],
            ).await?.try_get(0)?;
            assert_eq!(stored.as_deref(), description);
            expected["description"] = json!(description.unwrap_or_default());
            let updated = admin.send("GET", &target, common::full("")).await?;
            assert_eq!(updated.status, StatusCode::OK);
            assert_eq!(updated.body, expected);
        }
        assert_eq!(admin.send("DELETE", &target, common::full("")).await?.status, StatusCode::NO_CONTENT);
        owner.execute(
            "UPDATE public.admin_role_groups SET permissions=ARRAY['mail.pipeline','mail.security']
             WHERE name IN ($1,$2)", &[&roles[0], &roles[1]],
        ).await?;
        let previews = rule_audit::Window::open(&owner).await?;
        check_unsaved_previews(&owner, account.mailbox, &personal, &admin, &scoped_admin).await?;
        let preview_events = previews.check(&owner, &[
            rule_audit::denied(scoped.user, "transport_policy", "replay"),
            rule_audit::access(account.user, "rules.admin_replay"),
            rule_audit::denied(scoped.user, "dlp_policy", "replay"),
            rule_audit::access(account.user, "dlp.admin_replay"),
        ]).await;
        create_denial?;
        visibility_denial?;
        preview_events?;
        Ok::<(), BoxError>(())
    }).catch_unwind().await;

    server.abort();
    let _ = server.await;
    owner
        .execute(
            "DELETE FROM public.rules WHERE mailbox_id=$1 OR (is_transport_rule AND name=$2)",
            &[&account.mailbox, &transport_name],
        )
        .await?;
    owner
        .execute(
            "DELETE FROM public.rule_templates WHERE name=$1",
            &[&template_name],
        )
        .await?;
    owner
        .execute(
            "DELETE FROM public.work_items w USING public.rules_retro_sweeps s
             WHERE s.mailbox_id=$1 AND w.kind='rules.retro_chunk' AND w.payload->>'sweep_id'=s.id::text",
            &[&account.mailbox],
        )
        .await?;
    owner
        .execute(
            "DELETE FROM public.notify_intents WHERE channel='sync' AND payload=$1",
            &[&format!("mailbox:{}:0:Rule", account.mailbox)],
        )
        .await?;
    owner
        .execute(
            "DELETE FROM public.admin_role_assignments WHERE user_id IN ($1,$2)",
            &[&account.user, &scoped.user],
        )
        .await?;
    owner
        .execute(
            "DELETE FROM public.admin_role_groups WHERE name IN ($1,$2)",
            &[&roles[0], &roles[1]],
        )
        .await?;
    rule_audit::remove(
        &mut owner,
        started.last,
        &[account.user, scoped.user],
        "x@test",
    )
    .await?;
    assert_eq!(crate::common::operation_receipts(&owner).await?, receipts);
    for account in [&account, &scoped] {
        fixture::remove(&owner, account).await?;
    }
    match outcome {
        Ok(result) => result,
        Err(panic) => std::panic::resume_unwind(panic),
    }
}
