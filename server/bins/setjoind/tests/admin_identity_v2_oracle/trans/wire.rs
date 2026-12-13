//! Compare each public transition response to raw committed rows.
//! The expected mutations are checked separately against a pre-request snapshot.
use super::{Ctx, Prep, REASON};
use crate::common::{admin_cases as admin, BoxError};
use serde_json::{json, Value};
use setjoin_conformance::check;
use sha2::{Digest, Sha256};
use tokio_postgres::Client;

pub(super) struct Rows {
    pub(super) t: Value,
    pub(super) steps: Vec<Value>,
    pub(super) effects: Vec<Value>,
}
fn text_id(v: &Value) -> Value {
    if v.is_null() {
        Value::Null
    } else {
        json!(v.to_string())
    }
}
fn hex(v: &Value) -> Value {
    v.as_str()
        .and_then(|s| s.strip_prefix("\\x"))
        .map_or(Value::Null, |s| json!(s))
}
fn tag(value: &str) -> String {
    format!("\"{value}\"")
}
fn hash(data: &[u8]) -> String {
    format!("{:x}", Sha256::digest(data))
}

impl Rows {
    pub(super) async fn load(db: &Client, target: i64, prep: &Prep) -> Result<Self, BoxError> {
        let row=db.query_one("SELECT to_jsonb(t)::text,
 (SELECT jsonb_agg(to_jsonb(s) ORDER BY s.ordinal)::text FROM identity_transition_steps s WHERE s.transition_id=t.id),
 (SELECT coalesce(jsonb_agg(to_jsonb(e) ORDER BY e.effect_kind),'[]')::text FROM identity_transition_effects e WHERE e.transition_id=t.id),
 digest(t.preview_snapshot::text,'sha256')=t.preview_digest AND (t.rollback_preview_digest IS NULL OR digest(t.rollback_preview_snapshot::text,'sha256')=t.rollback_preview_digest)
 FROM identity_transitions t WHERE t.user_id=$1",&[&target]).await?;
        if !row.get::<_, bool>(3) {
            return Err("preview digest lost its binding".into());
        }
        let parse = |n: usize| serde_json::from_str::<Value>(&row.get::<_, String>(n));
        let t = parse(0)?;
        if !prep.tid.is_empty() && t["id"] != prep.tid {
            return Err("unexpected transition id".into());
        }
        Ok(Self {
            t,
            steps: serde_json::from_str(&row.get::<_, String>(1))?,
            effects: serde_json::from_str(&row.get::<_, String>(2))?,
        })
    }

    fn detail(&self, execution_replay: bool) -> Value {
        let t = &self.t;
        let steps:Vec<_>=self.steps.iter().map(|s|json!({"ordinal":s["ordinal"],"stage":s["stage"],"state":s["state"],"attemptCount":s["attempt_count"],"startedAt":s["started_at"],"finishedAt":s["finished_at"],"retryAt":s["retry_at"],"errorCode":s["error_code"]})).collect();
        let effects:Vec<_>=self.effects.iter().map(|e|json!({"effectId":e["effect_id"],"kind":e["effect_kind"],"state":e["state"],"attemptCount":e["attempt_count"],"nextAttemptAt":e["next_attempt_at"],"lastErrorCode":e["last_error_code"],"completedAt":e["completed_at"]})).collect();
        let rollback = json!({"boundary":t["rollback_boundary"],"previewDigest":hex(&t["rollback_preview_digest"]),"previewExpiresAt":t["rollback_preview_expires_at"],"approvalRequestId":text_id(&t["rollback_approval_request_id"]),"requestedAt":t["rollback_requested_at"],"approvedBy":text_id(&t["rollback_approved_by_user_id"]),"approvedAt":t["rollback_approved_at"]});
        let mut summary = json!({"transitionId":t["id"],"correlationId":t["correlation_id"],"personId":text_id(&t["user_id"]),"type":t["kind"],"sourceId":text_id(&t["source_id"]),"sourceLinkId":text_id(&t["link_id"]),"targetSourceId":text_id(&t["target_source_id"]),"targetLinkId":text_id(&t["target_link_id"]),"state":t["state"],"transitionGeneration":text_id(&t["transition_generation"]),"previewVersion":text_id(&t["preview_version"]),"previewDigest":hex(&t["preview_digest"]),"previewExpiresAt":t["preview_expires_at"],"protected":t["protected"],"requestedBy":text_id(&t["actor_user_id"]),"requestedAt":t["requested_at"],"approvalRequestId":text_id(&t["approval_request_id"]),"approvedBy":text_id(&t["approved_by_user_id"]),"approvedAt":t["approved_at"],"authorizedAt":t["authorized_at"],"rollback":rollback,"failureCode":t["failure_code"],"createdAt":t["created_at"],"committedAt":t["committed_at"],"completedAt":t["completed_at"],"steps":steps,"effects":effects});
        if execution_replay {
            summary["replayed"] = json!(true)
        }
        summary
    }

    fn preview(&self, again: bool) -> Value {
        let t = &self.t;
        let changes: Vec<_> = ["display_name", "email", "enabled"]
            .iter()
            .map(|field| json!({"field":field,"generation":"1","localOverride":"none"}))
            .collect();
        let preview = json!({"type":"directory_to_local","version":1,"personId":text_id(&t["user_id"]),"sessions":{"webSessions":0,"oauthFamilies":0,"livekitTargets":0},"expiresAt":t["preview_expires_at"],"oldLinkId":text_id(&t["link_id"]),"protected":false,"generations":{"link":"1","source":"1","mapping":"1","lifecycle":"2"},"oldSourceId":text_id(&t["source_id"]),"recoveryReady":true,"sourceGrantIds":[],"attributeChanges":changes,"ownershipIdsPreserved":true});
        json!({"state":"previewed","preview":preview,"replayed":again,"protected":false,"transitionId":t["id"],"previewDigest":hex(&t["preview_digest"]),"recoveryReady":true,"linkGeneration":"1","previewVersion":"1","previewExpiresAt":t["preview_expires_at"],"sourceGeneration":"1","lifecycleGeneration":"2","transitionGeneration":"2"})
    }

    async fn report(
        &self,
        db: &Client,
        win: &admin::Window<'_>,
        reply: &admin::Reply,
    ) -> Result<(), BoxError> {
        let tid = self.t["id"].as_str().ok_or("transition id")?;
        let events=db.query("SELECT to_jsonb(e)::text FROM identity_link_events e WHERE transition_id=$1::text::uuid ORDER BY occurred_at,id",&[&tid]).await?.iter().map(|r|{
 let e:Value=serde_json::from_str(&r.get::<_,String>(0))?;
 Ok::<_,BoxError>(json!({"action":e["action"],"reason":e["reason"],"metadata":e["metadata"],"occurredAt":e["occurred_at"],"correlationId":e["correlation_id"]}))
 }).collect::<Result<Vec<_>,_>>()?;
        let mut transition = self.t.clone();
        transition
            .as_object_mut()
            .ok_or("report row")?
            .remove("preview_digest");
        for field in ["approval_request_id", "rollback_approval_request_id"] {
            transition[field] = text_id(&self.t[field]);
        }
        let mut stable = json!({"transition":transition,"effects":self.effects,"events":events,"schemaVersion":1});
        let bytes: String = db
            .query_one("SELECT $1::text::jsonb::text", &[&stable.to_string()])
            .await?
            .get(0);
        let etag = tag(&hash(bytes.as_bytes()));
        stable["generatedAt"] = win.timestamp(&reply.json()?["generatedAt"]).await?;
        let disposition = format!("attachment; filename=\"identity-transition-{tid}.json\"");
        reply.with_headers(
            200,
            &stable,
            &[("etag", &etag), ("content-disposition", &disposition)],
        )
    }

    pub(super) async fn verify(
        &self,
        c: &Ctx<'_>,
        prep: &Prep,
        again: bool,
        win: &admin::Window<'_>,
        reply: &admin::Reply,
    ) -> Result<(), BoxError> {
        let t = &self.t;
        let id = t["id"].as_str().ok_or("transition id")?;
        let digest = hex(&t["preview_digest"]);
        let version = tag(digest.as_str().ok_or("preview digest")?);
        let (body, status, etag) = match c.action {
            "t-preview" => {
                let body = self.preview(again);
                check::same("saved preview", &body["preview"], &t["preview_snapshot"])?;
                (body, 200, version)
            }
            "t-issue" | "t-complete" => {
                let challenge:Value=serde_json::from_str(&c.owner.query_one("SELECT to_jsonb(h)::text FROM identity_transition_challenges h WHERE transition_id=$1::text::uuid AND actor_user_id=$2",&[&id,&c.admin]).await?.get::<_,String>(0))?;
                let challenge_id = challenge["id"].as_str().ok_or("missing challenge ID")?;
                let body = if c.action == "t-issue" {
                    let display = challenge_id
                        .get(..8)
                        .ok_or("invalid challenge ID")?
                        .to_uppercase();
                    json!({"completed":false,"expiresAt":challenge["expires_at"],"challengeId":challenge_id,"displayCode":display,"invalidated":false,"transitionId":id,"handoffMethod":"browser","previewDigest":prep.digest,"transitionGeneration":"2"})
                } else {
                    if prep.challenge != challenge_id {
                        return Err("challenge id mismatch".into());
                    }
                    let elevated:Value=serde_json::from_str(&c.owner.query_one("SELECT to_jsonb(e)::text FROM identity_transition_elevations e WHERE transition_id=$1::text::uuid AND actor_user_id=$2",&[&id,&c.admin]).await?.get::<_,String>(0))?;
                    if challenge["elevation_id"] != elevated["id"] {
                        return Err("missing elevation binding".into());
                    }
                    json!({"consumed":false,"replayed":again,"expiresAt":elevated["expires_at"],"challengeId":challenge_id,"elevationId":elevated["id"],"invalidated":false,"transitionId":id,"transitionGeneration":"2"})
                };
                (body, 200, version)
            }
            "t-report" => return self.report(c.owner, win, reply).await,
            a => {
                let status = if matches!(a, "t-execute" | "t-request" | "t-rollback" | "t-retry") {
                    202
                } else {
                    200
                };
                (
                    self.detail(a == "t-execute" && again),
                    status,
                    tag(&t["transition_generation"].to_string()),
                )
            }
        };
        reply.with_headers(status, &body, &[("etag", &etag)])
    }
}

pub(super) async fn page(
    c: &Ctx<'_>,
    users: &[i64],
    label: &str,
    reply: &admin::Reply,
    began: i64,
) -> Result<(), BoxError> {
    use base64::{engine::general_purpose::URL_SAFE_NO_PAD, Engine};
    let rows=c.owner.query("SELECT to_jsonb(t)::text FROM identity_transitions t WHERE t.user_id=ANY($1) ORDER BY created_at DESC,id DESC",&[&users]).await?;
    let mut items = Vec::new();
    let stamp = |v: &Value| -> Result<String, BoxError> {
        Ok(v.as_str()
            .ok_or("missing timestamp")?
            .replace("+00:00", "Z"))
    };
    for row in rows {
        let t: Value = serde_json::from_str(&row.get::<_, String>(0))?;
        items.push(json!({"createdAt":stamp(&t["created_at"])?,"failureCode":null,"id":t["id"],"kind":"directory_to_local","pendingEffects":0,"protected":false,"reason":REASON,"sourceKey":"legacy:scim","state":"previewed","updatedAt":stamp(&t["updated_at"])?,"userId":text_id(&t["user_id"])}));
    }
    if items.len() != 2 {
        return Err("expected both fixture transitions".into());
    }
    let mut value = match label {
        "scoped" => json!({"items":[]}),
        "page2" => json!({"items":[items[1]]}),
        "limit" => json!({"items":[items[0]]}),
        _ => json!({"items":items}),
    };
    if label == "limit" {
        let wire = reply.json()?;
        let cursor = wire["nextCursor"].as_str().ok_or("missing cursor")?;
        let decoded: Value =
            setjoin_http_wire::input::parse_json(&URL_SAFE_NO_PAD.decode(cursor)?)?;
        let expires = decoded["expires"]
            .as_i64()
            .ok_or("missing cursor expiration")?;
        if expires < began + 900 || expires > super::super::read::now() + 900 {
            return Err("invalid transition cursor expiry".into());
        }
        let binding = hash(format!("v1\ntransitions\n{}\n0\n-createdAt\n\n\n", c.admin).as_bytes());
        check::same(
            "transition cursor",
            &json!({"binding":binding,"v":1,"expires":expires,"resource":"transitions","time":items[0]["createdAt"],"id":items[0]["id"]}),
            &decoded,
        )?;
        value["nextCursor"] = json!(cursor);
    }
    reply.with_headers(200, &value, &[("etag", &tag(&hash(&reply.bytes)))])
}
