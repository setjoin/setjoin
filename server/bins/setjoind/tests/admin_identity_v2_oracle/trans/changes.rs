//! Transition mutations projected by the request, independent of the response model.
use super::{admin, check, key, wire, Ctx, Prep, REASON};
use crate::common::BoxError;
use serde_json::{json, Value};

fn add(array: &mut Value, element: Value) -> Result<(), BoxError> {
    array
        .as_array_mut()
        .ok_or("missing fixture table")?
        .push(element);
    Ok(())
}

fn step(
    state: &mut Value,
    user: i64,
    ordinal: u8,
    stage: &str,
    pending: bool,
) -> Result<(), BoxError> {
    add(
        &mut state["steps"],
        json!({"user_id":user,"ordinal":ordinal,"stage":stage,"state":if pending{"pending"}else{"completed"},"attempts":u8::from(!pending),"error":null}),
    )
}

pub(super) async fn apply(
    c: &Ctx<'_>,
    prep: &Prep,
    rows: &wire::Rows,
    state: &mut Value,
    win: &admin::Window<'_>,
    notify: &mut Vec<Value>,
    token: &str,
) -> Result<(), BoxError> {
    let actor = c.admin;
    let user = prep.target;
    let t = &rows.t;
    if t["user_id"] != user || t["kind"] != "directory_to_local" {
        return Err("wrong transition target or kind".into());
    }
    let digest = |field: &str| -> Result<String, BoxError> {
        Ok(t[field]
            .as_str()
            .and_then(|x| x.strip_prefix("\\x"))
            .ok_or("missing preview hash")?
            .to_owned())
    };
    let id = t["id"].as_str().ok_or("missing transition id")?;
    let mut audits = Vec::new();
    let mut event = None;
    let mut transition = state["transitions"][0].clone();
    let mut consume = false;
    match c.action {
        "t-preview" => {
            win.timestamp(&t["created_at"]).await?;
            let expires = &t["preview_expires_at"];
            let valid:bool=c.owner.query_one("SELECT $1::text::timestamptz-interval '15 min' BETWEEN $2::text::timestamptz AND clock_timestamp()",&[&expires.as_str().ok_or("missing expiration")?,&win.started]).await?.get(0);
            if !valid {
                return Err("transition validity window".into());
            }
            add(
                &mut state["transitions"],
                json!({"actor_user_id":actor,"approver_elevation":false,"authorized_generation":null,"boundary":"not_committed","committed":false,"completed":false,"decided_by":null,"execution_elevation":false,"failure":null,"generation":2,"has_approval":false,"has_rollback_approval":false,"kind":"directory_to_local","preview_digest":digest("preview_digest")?,"protected":false,"reason":REASON,"requester_elevation":false,"rollback_digest":null,"rollback_execution_elevation":false,"rollback_reason":null,"rollback_requester_elevation":false,"state":"previewed","user_id":user}),
            )?;
            event = Some((
                "transition_previewed",
                json!({"expiresAt":expires,"previewVersion":1,"protected":false}),
            ));
            step(state, user, 1, "preview", false)?;
        }
        "t-issue" => {
            add(
                &mut state["challenges"],
                json!({"actor_user_id":actor,"completed":false,"digest":prep.digest,"generation":2,"has_elevation":false,"idempotency_key":key(1),"invalidated":false}),
            )?;
        }
        "t-complete" => {
            state["challenges"][0]["completed"] = json!(true);
            state["challenges"][0]["has_elevation"] = json!(true);
            let (session, factor) = super::bindings(c.owner, token, actor, prep).await?;
            add(
                &mut state["elevations"],
                json!({"acr":"aal2","actor_user_id":actor,"amr":["mfa","otp","pwd"],"consumed":false,"factor_digest":factor,"generation":2,"idempotency_key":key(1),"invalidated":false,"session_digest":session}),
            )?;
        }
        "t-request" => {
            consume = true;
            transition["generation"] = json!(3);
            transition["requester_elevation"] = json!(true);
            step(state, user, 2, "request", false)?;
            if c.label == "protected" {
                let approval = t["approval_request_id"]
                    .as_i64()
                    .ok_or("missing approval request")?;
                transition["state"] = json!("awaiting_approval");
                transition["has_approval"] = json!(true);
                event = Some((
                    "transition_approval_requested",
                    json!({"approvalRequestId":approval,"transitionGeneration":3}),
                ));
                add(
                    &mut state["approvals"],
                    json!({"approver_ref":c.other,"comment":null,"decided_by":null,"requester_user_id":actor,"status":"pending"}),
                )?;
                let mut audit =
                    admin::audit(actor, "approval_created", "approval_request", approval);
                audit["after_state"] = json!({"consumer_type":"identity.transition","subject":"Protected identity transition"});
                audits.push(audit);
                notify.push(json!({"channel":"approval_created","payload":{"consumer_type":"identity.transition","request_id":approval}}));
            } else {
                transition["authorized_generation"] = json!(3);
                transition["state"] = json!("authorized");
                event = Some((
                    "transition_requested",
                    json!({"approvalRequired":false,"transitionGeneration":3}),
                ));
            }
        }
        "t-approve" | "t-deny" => {
            consume = true;
            transition["generation"] = json!(4);
            transition["approver_elevation"] = json!(true);
            let approval = t["approval_request_id"]
                .as_i64()
                .ok_or("missing decision request")?;
            let status = if c.action == "t-approve" {
                transition["authorized_generation"] = json!(4);
                transition["decided_by"] = json!(actor);
                transition["state"] = json!("authorized");
                step(state, user, 3, "approval", false)?;
                event = Some(("transition_approved", json!({"approvalRequestId":approval})));
                "approved"
            } else {
                transition["completed"] = json!(true);
                transition["state"] = json!("cancelled");
                event = Some((
                    "transition_denied",
                    json!({"approvalRequestId":approval,"operation":"execute"}),
                ));
                "denied"
            };
            let approval_row = &mut state["approvals"][0];
            approval_row["comment"] = json!(REASON);
            approval_row["decided_by"] = json!(actor);
            approval_row["status"] = json!(status);
            let mut audit = admin::audit(
                actor,
                &format!("approval_{status}"),
                "approval_request",
                approval,
            );
            audit["notes"] = json!(REASON);
            audits.push(audit);
            notify.push(json!({"channel":"approval_decided","payload":{"request_id":approval,"status":status}}));
        }
        "t-cancel" => {
            transition["generation"] = json!(3);
            transition["completed"] = json!(true);
            transition["state"] = json!("cancelled");
            event = Some(("transition_cancelled", json!({"fromState":"previewed"})));
        }
        "t-execute" | "t-rollback" => {
            consume = true;
            let rollback = c.action == "t-rollback";
            let (prefix, ordinal) = if rollback {
                transition["generation"] = json!(9);
                transition["rollback_execution_elevation"] = json!(true);
                transition["state"] = json!("rolling_back");
                step(state, user, 11, "rollback_authority", false)?;
                event = Some((
                    "transition_rollback_started",
                    json!({"personPreserved":true}),
                ));
                ("rollback_", 12)
            } else {
                transition["generation"] = json!(6);
                transition["execution_elevation"] = json!(true);
                transition["state"] = json!("effects_pending");
                transition["boundary"] = json!("reversible");
                transition["committed"] = json!(true);
                step(state, user, 4, "authority_commit", false)?;
                event = Some((
                    "transition_committed",
                    json!({"kind":"directory_to_local","lifecycleGeneration":2,"linkGeneration":1,"personPreserved":true,"sourceGeneration":1,"targetLinkId":null,"targetSourceId":null}),
                ));
                ("", 5)
            };
            for (offset, name) in ["auth_sessions", "livekit_sessions", "subscriber_notice"]
                .into_iter()
                .enumerate()
            {
                let stage = format!("{prefix}{name}");
                step(
                    state,
                    user,
                    ordinal + u8::try_from(offset)?,
                    &stage,
                    offset != 0,
                )?;
                add(
                    &mut state["effects"],
                    json!({"attempts":u8::from(offset==0),"error":null,"kind":stage,"state":if offset==0{"completed"}else{"pending"},"user_id":user,"worker":false}),
                )?;
            }
            state["effects"]
                .as_array_mut()
                .ok_or("missing effects")?
                .sort_by_key(|e| e["kind"].to_string());
            let revocation=c.owner.query_one("SELECT to_jsonb(r)::text,expires_at-interval '31 days' BETWEEN $2::text::timestamptz AND clock_timestamp() FROM session_revocations r WHERE user_id=$1 AND created_by=$3 AND not_before>=$2::text::timestamptz",&[&user,&win.started,&actor]).await?;
            if !revocation.get::<_, bool>(1) {
                return Err("revocation lifetime".into());
            }
            let r: Value = serde_json::from_str(&revocation.get::<_, String>(0))?;
            let payload = json!({"user_id":user,"scope":"all","family_id":null,"jti":null,"expires_at":r["expires_at"],"not_before":win.timestamp(&r["not_before"]).await?});
            let mut audit = admin::audit(actor, "revoke_user_sessions", "user", user);
            audit["after_state"] = payload.clone();
            audits.push(audit);
            notify.push(json!({"channel":"session_revoke","payload":payload}));
        }
        "t-rollback-preview" => {
            transition["generation"] = json!(8);
            transition["failure"] = Value::Null;
            transition["state"] = json!("rollback_previewed");
            transition["rollback_reason"] = json!(REASON);
            transition["rollback_digest"] = json!(digest("rollback_preview_digest")?);
            step(state, user, 8, "rollback_preview", false)?;
            event = Some((
                "transition_rollback_previewed",
                json!({"expiresAt":t["rollback_preview_expires_at"]}),
            ));
        }
        "t-retry" => {
            transition["generation"] = json!(8);
            transition["failure"] = Value::Null;
            transition["state"] = json!("effects_pending");
            for (table, key) in [("effects", "kind"), ("steps", "stage")] {
                let effect = check::row_mut(&mut state[table], key, &json!("livekit_sessions"))?;
                effect["error"] = Value::Null;
                effect["state"] = json!("pending");
            }
            event = Some((
                "transition_effect_retried",
                json!({"attemptCount":1,"effectId":prep.effect,"effectKind":"livekit_sessions"}),
            ));
        }
        _ => return Err("unhandled transition mutation".into()),
    }
    if !transition.is_null() {
        state["transitions"][0] = transition;
    }
    if let Some((action, metadata)) = event {
        add(
            &mut state["events"],
            json!({"action":action,"metadata":metadata,"user_id":user,"actor_user_id":actor,"reason":REASON}),
        )?;
    }
    if consume {
        let elevation=c.owner.query_one("SELECT idempotency_key::text FROM identity_transition_elevations WHERE id=$1::text::uuid AND transition_id=$2::text::uuid AND actor_user_id=$3",&[&prep.elevation,&id,&actor]).await?.get::<_,String>(0);
        check::row_mut(
            &mut state["elevations"],
            "idempotency_key",
            &json!(elevation),
        )?["consumed"] = json!(true);
    }
    win.verify(&audits, &[])
}
