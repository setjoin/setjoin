//! Public Assist, translation and device-report operations. Assertions cover
//! each request, including the first and repeated attempts independently.
use super::{check, fixture, json, BoxError, Case, Expected, Observation, Value};
use setjoin_conformance::harness::Listener;
use tokio_postgres::Client;

const PROVIDER_FAILURE: &str = "The AI assist provider returned an error. Please try again.";

pub(super) fn response(case: &Case, uri: &str, n: usize) -> Result<Expected, BoxError> {
    let instance = uri.strip_prefix("/api").ok_or("missing API mount")?;
    let language = if case.name == "stream_locale" {
        "fr-CA"
    } else {
        "en"
    };
    let problem = |status, detail: &str| check::problem(status, instance, detail);
    let typed = |status, kind: &str, detail: &str| {
        let mut doc = problem(status, detail);
        doc["type"] = json!(format!("https://setjoin.com/errors/{kind}"));
        if status == 422 {
            doc["title"] = json!("Validation Failed");
        }
        Expected::json(status, doc).with("content-language", language)
    };
    let chat = |status, detail: &str| {
        Expected::json(status, problem(status, detail)).with("content-language", "en")
    };
    let rejection = |status, slug: &str, detail: &str, code: &str| {
        let mut doc = problem(status, detail);
        doc["type"] = json!(format!("https://setjoin.com/problems/chat/{slug}"));
        doc["code"] = json!(code);
        Expected::json(status, doc).with("content-language", "en")
    };
    let validation = |detail: &str| typed(422, "validation-failed", detail);
    let expected = match case.name {
        "assist_messages_only" | "assist_locale_only" | "assist_context_only" |
        "assist_success" | "assist_foreign" | "assist_sealed_key" => Expected::json(200, json!({"content":"Static1 <completion> & more"})),
        "assist_invalid" => validation("messages must not be empty and each message must have non-empty content."),
        "assist_bad_json" | "assist_trailing" | "assist_case_fold" => validation("Invalid JSON in request body."),
        "assist_role" => validation("Message role must be one of: system, user, assistant."),
        "assist_unconfigured" => typed(503, "service-unavailable", "AI assist is not configured. An administrator must set assist.provider_url and assist.model."),
        "assist_bad_url" => typed(503, "service-unavailable", "AI assist is temporarily unavailable."),
        "assist_upstream_error" | "assist_no_choices" => typed(502, "internal-error", PROVIDER_FAILURE),
        "assist_anonymous" | "stream_invalid" => Expected::problem(401, "Unauthorized").with("www-authenticate", r#"Negotiate, Bearer realm="mailserver""#),
        "stream_success" | "stream_foreign" | "stream_locale" => typed(501, "not-implemented", "Streaming is not yet available. Use POST /assist/complete instead."),
        "translate_success" | "translate_repeat" | "translate_sealed_key" | "translate_no_audit" => Expected::json(200, json!({"translated":"Static1 <completion> & more"})),
        "translate_invalid" => chat(400, "invalid JSON"),
        "translate_bad_id" => chat(400, "invalid id"),
        "translate_no_locale" => validation("targetLocale is required."),
        "translate_unconfigured" => typed(503, "service-unavailable", "AI assist is not configured."),
        "translate_provider_error" => chat(502, PROVIDER_FAILURE),
        // Under chat_messages_scope a foreign message is invisible to chat_thread_list.
        "translate_foreign" | "translate_unknown_message" => rejection(422, "invalid-arguments", "unprocessable", "BZ165"),
        "translate_chat_off" => Expected::problem(404, "not found"),
        "telemetry_proof_repeat" if n == 1 => Expected::empty(204),
        "telemetry_success" | "telemetry_foreign" | "telemetry_invalid" | "telemetry_off_success" | "telemetry_off_foreign" | "telemetry_off_invalid" | "telemetry_proof_success" => Expected::empty(204),
        "telemetry_proof_invalid" | "telemetry_enabled_invalid" => Expected::problem(400, "invalid JSON"),
        "telemetry_enabled_unproven" | "telemetry_proof_foreign" | "telemetry_proof_body_mismatch" | "telemetry_proof_repeat" | "telemetry_proof_legacy_valid" | "telemetry_proof_legacy_bad_mac" => Expected::problem(401, "device authentication failed"),
        _ => return Err(format!("missing POST expectation for {}", case.name).into()),
    };
    Ok(expected)
}

pub(super) struct Before {
    actor: fixture::Snapshot,
    foreign: fixture::Snapshot,
    audit_floor: i64,
    time: String,
    chat_state: Option<Value>,
    chat_audits: Vec<Value>,
    changes: Vec<Listener>,
    devices: Value,
    telemetry: Value,
}

async fn chat_rows(owner: &Client, channel: i64) -> Result<Vec<Value>, BoxError> {
    owner
        .query(
            "SELECT jsonb_build_object('id',id,'channel',channel_id,'user',user_id,'ip',ip,
       'action',action,'target_type',target_type,'target',target_id,'before',before_state,
       'after',after_state-'_checksum'-'_prev_checksum','notes',notes)::text
       FROM chat_audit_log WHERE channel_id=$1 ORDER BY id",
            &[&channel],
        )
        .await?
        .iter()
        .map(|row| Ok(serde_json::from_str(row.get(0))?))
        .collect()
}

async fn devices(trace: &Observation<'_>) -> Result<Value, BoxError> {
    let ids = [trace.actor.user, trace.foreign.user];
    let rows = trace
        .owner
        .query(
            "SELECT to_jsonb(d)::text FROM devices d WHERE user_id=ANY($1) ORDER BY id",
            &[&&ids[..]],
        )
        .await?;
    Ok(Value::Array(
        rows.iter()
            .map(|r| serde_json::from_str(r.get(0)))
            .collect::<Result<Vec<_>, _>>()?,
    ))
}

async fn telemetry_rows(trace: &Observation<'_>) -> Result<Value, BoxError> {
    let users = [trace.actor.user, trace.foreign.user];
    let row = trace
        .owner
        .query_one(
            "SELECT jsonb_build_object(
        'reports',(SELECT jsonb_agg(t ORDER BY t.id) FROM device_telemetry t JOIN devices d ON d.id=t.device_id WHERE d.user_id=ANY($1)),
        'nonces',(SELECT jsonb_agg(n ORDER BY n.device_id,n.nonce) FROM device_auth_nonces n JOIN devices d ON d.id=n.device_id WHERE d.user_id=ANY($1))
        )::text",
            &[&&users[..]],
        )
        .await?;
    Ok(serde_json::from_str(row.get(0))?)
}

async fn verify_credential(
    owner: &Client,
    device: i64,
    user: i64,
    secret: &[u8],
    legacy: bool,
) -> Result<(), BoxError> {
    let credential = owner.query_one("SELECT hmac_secret IS NOT NULL,hmac_secret_enc,hmac_secret_key_id FROM devices WHERE id=$1 AND user_id=$2", &[&device, &user]).await?;
    let envelope: Option<Vec<u8>> = credential.get(1);
    let opens = envelope.as_ref().is_some_and(|v| {
        setjoin_config_secret::open_column(v, b"blobs1-test-jwt-secret-for-recording")
            .is_ok_and(|v| v == secret)
    });
    if credential.get::<_, bool>(0) != legacy
        || envelope.is_some() == legacy
        || credential.get::<_, Option<String>>(2).as_deref() != (!legacy).then_some("v1")
        || opens == legacy
    {
        return Err("device credential state changed".into());
    }
    Ok(())
}

impl Before {
    pub(super) async fn read(trace: &Observation<'_>) -> Result<Self, BoxError> {
        let Observation {
            owner,
            actor,
            foreign,
            chat,
            db,
            ..
        } = *trace;
        let (chat_state, chat_audits) = if let Some((channel, message)) = chat {
            (
                Some(super::chat_state(owner, channel, message).await?),
                chat_rows(owner, channel).await?,
            )
        } else {
            (None, vec![])
        };
        let mut changes = vec![db.listen("admin:alert").await?];
        if chat.is_some() {
            for account in [actor, foreign] {
                changes.push(db.listen(&format!("chat:{}", account.user)).await?);
            }
        }
        let stamp = owner
            .query_one(
                "SELECT coalesce(max(id),0),clock_timestamp()::text FROM admin_audit_log",
                &[],
            )
            .await?;
        Ok(Self {
            actor: fixture::snapshot(owner, actor.mailbox).await?,
            foreign: fixture::snapshot(owner, foreign.mailbox).await?,
            audit_floor: stamp.get(0),
            time: stamp.get(1),
            chat_state,
            chat_audits,
            changes,
            devices: devices(trace).await?,
            telemetry: telemetry_rows(trace).await?,
        })
    }
    pub(super) async fn verify(
        mut self,
        trace: &Observation<'_>,
        n: usize,
    ) -> Result<(), BoxError> {
        let Observation {
            case,
            owner,
            actor,
            foreign,
            chat,
            seen,
            ..
        } = *trace;
        if fixture::snapshot(owner, actor.mailbox).await? != self.actor
            || fixture::snapshot(owner, foreign.mailbox).await? != self.foreign
        {
            return Err("unexpected change in either mailbox".into());
        }
        if self.devices != devices(trace).await? {
            return Err("unexpected device change".into());
        }
        if n > 1 && self.telemetry != telemetry_rows(trace).await? {
            return Err("repeat altered existing telemetry or nonce".into());
        }
        if let Some(device) = trace.ids.device {
            verify_credential(
                owner,
                device,
                actor.user,
                b"static2-device-secret",
                case.telemetry
                    .is_some_and(|mode| mode.starts_with("legacy-")),
            )
            .await?;
        }
        if let Some(device) = trace.ids.foreign_device {
            verify_credential(
                owner,
                device,
                foreign.user,
                b"static2-foreign-secret",
                false,
            )
            .await?;
        }
        for mut listener in self.changes {
            if !listener.drain(owner).await?.is_empty() {
                return Err("unexpected notification".into());
            }
        }
        let users = [actor.user, foreign.user];
        let audits = owner
            .query(
                "SELECT jsonb_build_object('actor',user_id,'action',action,'ip',ip,'target_type',target_type,'target_id',target_id,'before',before_state,'after',after_state,'notes',notes)::text,
             occurred_at BETWEEN $3::text::timestamptz AND clock_timestamp()
             FROM admin_audit_log WHERE id>$1 AND (user_id=ANY($2) OR user_id IS NULL) ORDER BY id",
                &[&self.audit_floor, &&users[..], &self.time],
            )
            .await?;
        let denied = matches!(
            case.name,
            "full_yaml_admin_without_role"
                | "full_yaml_foreign"
                | "full_json_foreign"
                | "full_json_admin_without_role"
        );
        if audits.len() != usize::from(denied) {
            return Err("incorrect number of console audit entries".into());
        }
        if let Some(row) = audits.first() {
            let want = json!({"actor":null,"action":"console.denied","ip":null,"target_type":"console","target_id":null,
              "before":{"actor":"static1@test","target":case.uri,"missingPermission":"system.config"},"after":null,"notes":case.uri});
            check::same("console audit", &want, &serde_json::from_str(row.get(0))?)?;
            if !row.get::<_, bool>(1) {
                return Err("console audit outside call window".into());
            }
        }
        let logged = matches!(
            case.name,
            "translate_success" | "translate_repeat" | "translate_provider_error"
        );
        if let Some((channel, message)) = chat {
            let state = super::chat_state(owner, channel, message).await?;
            check::same(
                "translated message",
                self.chat_state.as_ref().ok_or("no message")?,
                &state,
            )?;
            if state["chainValid"] != true {
                return Err("invalid chat audit chain".into());
            }
            if logged {
                let id = self
                    .chat_audits
                    .last()
                    .map_or(1, |a| a["id"].as_i64().unwrap() + 1);
                self.chat_audits.push(json!({"id":id,"channel":channel,"user":actor.user,"ip":null,"action":"translate.egress",
                   "target_type":"message","target":message,"before":null,"after":{"provider":"static1-model","targetLocale":"fr"},"notes":null}));
            }
            check::same(
                "translation audit",
                &Value::Array(self.chat_audits),
                &Value::Array(chat_rows(owner, channel).await?),
            )?;
        }
        let messages = match case.name {
            "assist_messages_only" | "assist_locale_only" => {
                Some(json!([{"role":"user","content":"Hello"}]))
            }
            "assist_context_only" => Some(json!([
                {"role":"system","content":"Context: summarize"},
                {"role":"assistant","content":"Hello"}
            ])),
            "assist_success"
            | "assist_foreign"
            | "assist_sealed_key"
            | "assist_no_choices"
            | "assist_upstream_error" => Some(json!([
                {"role":"system","content":"Context: compose reply. Respond in locale: fr"},
                {"role":"user","content":"Say hi"},{"role":"user","content":"downgraded"}
            ])),
            "translate_success"
            | "translate_repeat"
            | "translate_no_audit"
            | "translate_sealed_key"
            | "translate_provider_error" => Some(json!([
                {"role":"system","content":"Context: Translate the following chat message. Respond with ONLY the translated text, no commentary.. Respond in locale: fr"},
                {"role":"user","content":"Translate this message"}
            ])),
            _ => None,
        };
        let mut expected = vec![];
        if let Some(messages) = messages {
            for i in 1..=n {
                expected.push(json!({"method":"POST","uri":"/v1/chat/completions","contentType":"application/json","authorized":true,
                    "body":{"model":"static1-model","messages":messages},"audits_before_call":if logged{i}else{0}}));
            }
        }
        check::same(
            "provider calls",
            &Value::Array(expected),
            &Value::Array(seen.lock().unwrap().clone()),
        )?;
        verify_reports(trace, &self.time, n).await
    }
}

async fn verify_reports(trace: &Observation<'_>, start: &str, n: usize) -> Result<(), BoxError> {
    let Observation {
        owner,
        case,
        actor,
        foreign,
        ids,
        ..
    } = *trace;
    let users = [actor.user, foreign.user];
    let reports = owner
        .query(
            "SELECT (to_jsonb(t)-'id'-'reported_at')::text, t.id,
           t.reported_at BETWEEN $2::text::timestamptz AND clock_timestamp()
           FROM device_telemetry t JOIN devices d ON d.id=t.device_id
           WHERE d.user_id=ANY($1) ORDER BY t.id",
            &[&&users[..], &start],
        )
        .await?;
    let nonces = owner
        .query(
            "SELECT n.device_id,n.nonce,n.expires_at=n.claimed_at+interval '660 seconds',
           n.claimed_at BETWEEN $2::text::timestamptz AND clock_timestamp()
           FROM device_auth_nonces n JOIN devices d ON d.id=n.device_id
           WHERE d.user_id=ANY($1) ORDER BY n.device_id,n.nonce",
            &[&&users[..], &start],
        )
        .await?;
    let success = matches!(
        case.name,
        "telemetry_proof_success" | "telemetry_proof_repeat"
    );
    let count = usize::from(success);
    if reports.len() != count || nonces.len() != count {
        return Err("unexpected report or claimed nonce count".into());
    }
    if success {
        let device = ids.device.ok_or("missing verified device")?;
        let expected = if case.name == "telemetry_proof_success" {
            json!({"device_id":device,"app_version":"1.0","os_version":"test","crash_count":2,"uptime_hours":3,"feature_usage":{"search":4}})
        } else {
            json!({"device_id":device,"app_version":"","os_version":"","crash_count":0,"uptime_hours":0,"feature_usage":{}})
        };
        check::same(
            "report",
            &expected,
            &serde_json::from_str(reports[0].get(0))?,
        )?;
        if reports[0].get::<_, i64>(1) <= 0
            || reports[0].get::<_, bool>(2) != (n == 1)
            || nonces[0].get::<_, i64>(0) != device
            || nonces[0].get::<_, String>(1) != format!("static2-{}", case.name)
            || !nonces[0].get::<_, bool>(2)
            || nonces[0].get::<_, bool>(3) != (n == 1)
        {
            return Err("report identity, time or nonce claim mismatch".into());
        }
    }
    Ok(())
}
