//! Lifecycle reads, reducer failures, idempotency and durable effects.
use super::{
    expected::{items, remove_mailbox, rows, Call, Changes},
    plan::{KEY, REASON},
    REQUEST_ID,
};
use crate::calendar_mail_checks::{increment, jsonb, row, Reply, Window};
use crate::common::BoxError;
use serde_json::{json, Value};
use setjoin_conformance::check::{self, row_mut};
use sha2::{Digest, Sha256};
use tokio_postgres::Client;

fn bad_request(action: &str, label: &str) -> Option<&'static str> {
    Some(match (action, label) {
        ("execute" | "cancel", "invalid" | "nil-uuid") => "invalid purge request id",
        (_, "invalid" | "bad-id") => "invalid mailbox lifecycle identifier",
        (_, "bad-json" | "null-body" | "array-body" | "unknown-field" | "folded" | "oversize") => {
            "invalid mailbox lifecycle request"
        }
        (_, "trailing") => "mailbox lifecycle request must contain one JSON object",
        (_, "reason-mismatch" | "reason-short") => {
            "body reason must exactly match X-Audit-Reason and contain 8-1024 safe characters"
        }
        (_, "key-mismatch" | "key-missing") => {
            "body idempotencyKey must exactly match Idempotency-Key"
        }
        (_, "key-bad" | "key-nil") => "invalid Idempotency-Key",
        ("transition", "gen-bad" | "gen-zero") => "invalid expectedGeneration",
        ("transition", "action-bad") => "invalid mailbox lifecycle action",
        ("transition", "evidence-bad" | "reconnect-bad-target") => "invalid reconnect evidence",
        ("transition", "delivery-bad") => "invalid delivery mode",
        ("transition", "redirect-set") => "redirect delivery is not available",
        ("purge", "approver-zero" | "short-digest") => "invalid purge schedule request",
        ("approval", "bad-decision" | "comment-long") => "invalid purge approval decision",
        _ => return None,
    })
}

fn refusal(call: &Call<'_>) -> Option<(u16, &'static str, &'static str)> {
    Some(match (call.action, call.label) {
        (_, "disabled") => (404, "BZ300", "notFound"),
        ("preview" | "transition", "missing" | "foreign") | ("purge", "foreign") => {
            (404, "BZ302", "notFound")
        }
        ("transition", "idem-conflict") => (409, "BZ303", "stateMismatch"),
        // Scheduling checks the generation before looking up a previous operation.
        ("purge", "repeat") if call.attempt != 0 => (409, "BZ304", "stateMismatch"),
        ("transition", "stale") | ("purge", "stale-gen") => (409, "BZ304", "stateMismatch"),
        ("transition", "not-bound") | ("purge", "not-retained") => (409, "BZ305", "conflict"),
        ("transition", "reconnect-primary") => (409, "BZ306", "conflict"),
        ("transition", "reconnect-link" | "reconnect-none") => (403, "BZ307", "forbidden"),
        ("purge", "same-approver") => (403, "BZ308", "forbidden"),
        ("purge", "stale-digest") => (409, "BZ309", "stateMismatch"),
        ("approval" | "cancel", "missing") | ("cancel", "foreign") => (404, "BZ310", "notFound"),
        ("approval", "foreign") => (
            403,
            "BZ107",
            "actor is not authorized to decide this request",
        ),
        ("approval", "repeat") if call.attempt != 0 => {
            (409, "BZ108", "approval request not found or not pending")
        }
        ("execute", "missing" | "foreign" | "not-approved" | "self-approved" | "not-eligible") => {
            (403, "BZ311", "forbidden")
        }
        ("cancel", "uncancellable") => (409, "BZ313", "conflict"),
        _ => return None,
    })
}

fn lifecycle_state(l: &Value) -> Value {
    json!({"mailboxId":l["mailbox_id"].to_string(),"binding":l["binding_state"],"access":l["access_state"],
        "delivery":l["delivery_state"],"boundUserId":l["bound_user_id"].as_i64().map(|n|n.to_string()),
        "generation":l["generation"].to_string(),"policyGeneration":l["policy_generation"].to_string(),
        "retainedAt":l["retained_at"],"retentionUntil":l["retention_until"],"redirectAddress":l["redirect_address"],
        "reason":l["reason"],"updatedAt":l["updated_at"]})
}

fn digest(s: &str) -> String {
    format!("{:x}", Sha256::digest(s.as_bytes()))
}
async fn digest_row(c: &Client, v: &Value) -> Result<String, BoxError> {
    Ok(digest(&jsonb(c, v).await?))
}

fn addresses(s: &Value, id: i64) -> Result<Vec<Value>, BoxError> {
    Ok(items(&s["claims"])?
        .iter()
        .filter(|r| r["mailbox_id"] == id)
        .map(|r| r["normalized_address"].clone())
        .collect())
}

impl Call<'_> {
    pub(super) async fn lifecycle(
        &self,
        c: &Client,
        reply: &Reply,
        s: &mut Value,
        after: &Value,
        window: &Window,
        changes: &mut Changes,
    ) -> Result<(), BoxError> {
        if let Some(detail) = bad_request(self.action, self.label) {
            return reply.json(REQUEST_ID, 400, &check::problem(400, "", detail), &[]);
        }
        if let Some((status, code, detail)) = refusal(self) {
            let mut problem = check::problem(status, &self.p.path, detail);
            problem["type"] = json!(format!(
                "https://setjoin.com/problems/reducer/{}",
                code.to_ascii_lowercase()
            ));
            problem["code"] = json!(code);
            problem["retryable"] = json!(false);
            problem["remediation"]=json!(match status {
                409=>"Refresh current state, resolve the conflict, and retry.",
                403=>"Complete the required authorization, approval, or recovery step before retrying.",
                404=>"Refresh the target identifier and retry only if the resource still exists.",
                _=>return Err("unexpected lifecycle refusal".into()),
            });
            return reply.json(REQUEST_ID, status, &problem, &[("content-language", "en")]);
        }
        changes.receipt = match self.action {
            "transition" => Some("mailbox.lifecycle.transition"),
            "purge" => Some("mailbox.purge.schedule"),
            "approval" => Some("mailbox.purge.approval"),
            "execute" => Some("mailbox.purge.execute"),
            "cancel" => Some("mailbox.purge.cancel"),
            _ => None,
        };
        let body = if self.attempt != 0 {
            // A repeated command reads its result without another audited commit.
            changes.receipt = None;
            let mut prior = row(&s["operations"], "operation_id", &json!(KEY))?["result"].clone();
            prior["replayed"] = json!(true);
            prior
        } else {
            match self.action {
                "retained" | "preview" | "parity" => self.inventory(c, s).await?,
                "transition" | "execute" | "cancel" | "purge" => {
                    self.mutate(c, s, after, window, changes).await?
                }
                "approval" => self.approve(s, after, window, changes)?,
                _ => return Err("unrecognized lifecycle action".into()),
            }
        };
        let raw = jsonb(c, &body).await?;
        reply.json_stream(REQUEST_ID, 200, &raw, false, raw.len() > 2048)?;
        if reply.body.as_ref() != raw.as_bytes() {
            return Err("jsonb lifecycle bytes differ".into());
        }
        Ok(())
    }

    async fn inventory(&self, c: &Client, s: &Value) -> Result<Value, BoxError> {
        if self.action == "parity" {
            return Ok(
                json!({"schemaVersion":1,"featureEnabled":true,"eligible":true,"mailboxes":5,"lifecycleRows":5,"addressClaims":6,"problems":{},"samples":[]}),
            );
        }
        let id = self.fx.s;
        let l = row(&s["lifecycle"], "mailbox_id", &json!(id))?;
        let m = row(&s["mailboxes"], "id", &json!(id))?;
        if self.action == "retained" {
            if matches!(self.label, "foreign" | "global") {
                return Ok(json!([]));
            }
            return Ok(
                json!([{"mailboxId":id.to_string(),"email":m["email"],"displayName":m["display_name"],
                "generation":l["generation"].to_string(),"access":"detached","delivery":"accepting","retainedAt":l["retained_at"],
                "retentionUntil":l["retention_until"],"addresses":addresses(s,id)?,"pendingEffects":5,"purge":null}]),
            );
        }
        let mut preview = json!({"state":lifecycle_state(l),"addresses":addresses(s,id)?,
            "messageCount":if id==self.fx.s{1}else{0},"blobCount":0,"blockers":[]});
        preview["previewDigest"] = json!(digest_row(c, &preview).await?);
        Ok(preview)
    }
}

struct Event {
    action: &'static str,
    name: &'static str,
    kinds: &'static [&'static str],
    before: Value,
    after: Value,
    result: Value,
    payload: Value,
}

/// Each operation has a single receipt, an outbox event, and the specified
/// pending jobs. All defaults and the operation clock are part of the check.
struct Write<'a> {
    c: &'a Client,
    window: &'a Window,
    now: Value,
    id: i64,
    actor: i64,
    before: Value,
    observed: &'a Value,
}

impl Write<'_> {
    fn bump(&self, s: &mut Value) -> Result<Value, BoxError> {
        let mut l = self.before.clone();
        increment(&mut l["generation"])?;
        l["last_operation_id"] = json!(KEY);
        l["updated_by"] = json!(self.actor);
        l["updated_at"] = self.window.stamp(
            &row(&self.observed["lifecycle"], "mailbox_id", &json!(self.id))?["updated_at"],
        )?;
        *row_mut(&mut s["lifecycle"], "mailbox_id", &json!(self.id))? = l.clone();
        Ok(l)
    }

    async fn record(&self, s: &mut Value, event: Event, body: &str) -> Result<Value, BoxError> {
        // The fixture writes the documented field order. The persisted digest
        // ignores trailing whitespace and includes all supplied optional fields.
        let request_digest = digest(body.trim_end());
        let before = digest_row(self.c, &event.before).await?;
        let after = digest_row(self.c, &event.after).await?;
        rows(&mut s["operations"])?.push(json!({
            "operation_id":KEY,"mailbox_id":self.id,"action":event.action,"actor_user_id":self.actor,
            "expected_generation":self.before["generation"],"request_digest":request_digest,
            "before_digest":before,"after_digest":after,"state":"completed","error_code":null,
            "result":event.result,"created_at":self.now,
        }));
        for kind in event.kinds {
            rows(&mut s["effects"])?.push(json!({
                "operation_id":KEY,"mailbox_id":self.id,"effect_kind":kind,"state":"pending","attempts":0,
                "claimed_by":null,"lease_until":null,"last_error":null,"created_at":self.now,"completed_at":null,
            }));
        }
        rows(&mut s["outbox"])?.push(json!({
            "operation_id":KEY,"event_kind":event.name,"dedupe_key":format!("mailbox-lifecycle:{KEY}"),
            "payload_version":1,"payload":event.payload,"state":"pending","attempts":0,"claimed_by":null,
            "lease_until":null,"last_error":null,"created_at":self.now,"completed_at":null,
        }));
        Ok(event.result)
    }

    fn revoke(&self, s: &mut Value, changes: &mut Changes, reason: &str) -> Result<(), BoxError> {
        let records = items(&self.observed["revocations"])?;
        let current = records.last().ok_or("missing revocation journal")?;
        let id = current["id"]
            .as_i64()
            .filter(|n| *n > 0)
            .ok_or("invalid revocation id")?;
        rows(&mut s["revocations"])?.push(json!({
            "id":id,"occurred_at":self.now,"scope_kind":"mailbox","scope_id":self.id,"user_id":null,"subtree_anchor_id":null,"reason":reason
        }));
        changes.revoked.push(json!(id));
        Ok(())
    }

    fn binding(&self, s: &mut Value, l: &Value, detaching: bool) -> Result<(), BoxError> {
        for claim in rows(&mut s["claims"])?
            .iter_mut()
            .filter(|c| c["mailbox_id"] == self.id)
        {
            increment(&mut claim["generation"])?;
            claim["claim_state"] = json!(if detaching { "retained" } else { "active" });
        }
        let h = row(&self.observed["history"], "operation_id", &json!(KEY))?;
        let hid = h["id"]
            .as_i64()
            .filter(|n| *n > 0)
            .ok_or("invalid history id")?;
        // The shared fixture issues its session ten seconds before this request.
        let auth = Window(
            self.window.0 - std::time::Duration::from_secs(11),
            self.window.1 - std::time::Duration::from_secs(10),
        )
        .stamp(&h["actor_auth_time"])?;
        rows(&mut s["history"])?.push(json!({
            "id":hid,"mailbox_id":self.id,"from_user_id":self.before["bound_user_id"],"to_user_id":l["bound_user_id"],
            "operation_id":KEY,"evidence_kind":if detaching{"initial"}else{"local_user"},
            "identity_link_id":null,"link_generation":null,"source_key_digest":null,"actor_user_id":self.actor,
            "actor_auth_time":auth,"reason":REASON,"occurred_at":self.now,
        }));
        Ok(())
    }
}

fn append_audit(
    changes: &mut Changes,
    actor: i64,
    action: &str,
    target: (&str, i64),
    before: Value,
    after: Value,
    notes: Option<&str>,
) {
    changes.audits.push(
        json!({"user_id":actor,"action":action,"target_type":target.0,"target_id":target.1,
        "before_state":before,"after_state":after,"ip":null,"notes":notes}),
    );
}

fn shifted(stamp: &Value, days: u64) -> Result<Value, BoxError> {
    let ts: jiff::Timestamp = stamp.as_str().ok_or("missing instant")?.parse()?;
    let later = ts + std::time::Duration::from_secs(days * 86400);
    Ok(json!(
        later.to_string().trim_end_matches('Z').to_owned() + "+00:00"
    ))
}

impl Call<'_> {
    async fn mutate(
        &self,
        c: &Client,
        s: &mut Value,
        after: &Value,
        window: &Window,
        changes: &mut Changes,
    ) -> Result<Value, BoxError> {
        let id = if self.label == "reconnect" {
            self.fx.rm
        } else {
            self.fx.s
        };
        let operation = row(&after["operations"], "operation_id", &json!(KEY))?;
        let w = Write {
            c,
            window,
            id,
            actor: self.fx.a.user,
            observed: after,
            now: window.stamp(&operation["created_at"])?,
            before: row(&s["lifecycle"], "mailbox_id", &json!(id))?.clone(),
        };
        let event = match self.action {
            "transition" => self.transition(&w, s, changes)?,
            "purge" => self.schedule(&w, s, changes).await?,
            "cancel" => self.cancel(&w, s, changes)?,
            "execute" => self.execute(&w, s, changes).await?,
            _ => return Err("unrecognized mutation".into()),
        };
        w.record(s, event, &self.p.body).await
    }

    fn transition(
        &self,
        w: &Write<'_>,
        s: &mut Value,
        changes: &mut Changes,
    ) -> Result<Event, BoxError> {
        let (action, name, kinds): (_, _, &'static [&'static str]) = match self.label {
            "success" | "repeat" | "delivery-ok" | "key-urn" | "trailing-ws" => (
                "suspend",
                "mailbox.suspended",
                &[
                    "revoke_sessions",
                    "evict_media",
                    "notify_clients",
                    "lifecycle_webhook",
                ],
            ),
            "resume" => (
                "resume",
                "mailbox.resumed",
                &["notify_clients", "lifecycle_webhook"],
            ),
            "detach" | "detach-rejecting" => (
                "detach_retain",
                "mailbox.detached",
                &[
                    "revoke_sessions",
                    "evict_media",
                    "revoke_delegates",
                    "notify_clients",
                    "lifecycle_webhook",
                ],
            ),
            "reconnect" => (
                "reconnect",
                "mailbox.reconnected",
                &["notify_clients", "lifecycle_webhook"],
            ),
            _ => return Err("unknown lifecycle transition".into()),
        };
        let mut l = w.bump(s)?;
        l["reason"] = json!(REASON);
        let m = row_mut(&mut s["mailboxes"], "id", &json!(w.id))?;
        m["updated_at"] = l["updated_at"].clone();
        m["enabled"] = json!(matches!(action, "resume" | "reconnect"));
        match action {
            "suspend" => l["access_state"] = json!("suspended"),
            "resume" => l["access_state"] = json!("active"),
            "detach_retain" => {
                m["user_id"] = Value::Null;
                m["user_email"] = Value::Null;
                m["is_primary"] = json!(false);
                l["access_state"] = json!("detached");
                l["binding_state"] = json!("retained");
                l["bound_user_id"] = Value::Null;
                if self.label == "detach-rejecting" {
                    l["delivery_state"] = json!("rejecting");
                }
                l["retained_at"] = l["updated_at"].clone();
                l["retention_until"] = shifted(&l["retained_at"], 30)?;
                w.binding(s, &l, true)?;
            }
            "reconnect" => {
                m["user_id"] = json!(self.fx.u2);
                m["user_email"] = json!(format!("mbox1-u2@{}", self.fx.a_domain));
                m["is_primary"] = json!(true);
                l["access_state"] = json!("active");
                l["binding_state"] = json!("bound");
                l["bound_user_id"] = json!(self.fx.u2);
                l["retained_at"] = Value::Null;
                l["retention_until"] = Value::Null;
                w.binding(s, &l, false)?;
            }
            _ => unreachable!(),
        }
        *row_mut(&mut s["lifecycle"], "mailbox_id", &json!(w.id))? = l.clone();
        let mut result = lifecycle_state(&l);
        result["operationId"] = json!(KEY);
        result["replayed"] = json!(false);
        let payload = json!({"mailboxId":w.id.to_string(),"generation":l["generation"].to_string(),"event":name});
        let audit_action = name.replace('.', "_");
        if self.fault != Some("no-audit") {
            append_audit(
                changes,
                w.actor,
                &audit_action,
                ("mailbox", w.id),
                w.before.clone(),
                l.clone(),
                Some(REASON),
            );
        }
        if self.fault != Some("no-notify") {
            changes
                .lifecycle
                .push(json!({"mailbox_id":w.id,"generation":l["generation"]}));
        }
        if matches!(action, "suspend" | "detach_retain") {
            w.revoke(s, changes, &audit_action)?;
        }
        Ok(Event {
            action,
            name,
            kinds,
            before: w.before.clone(),
            after: l,
            result,
            payload,
        })
    }

    async fn schedule(
        &self,
        w: &Write<'_>,
        s: &mut Value,
        changes: &mut Changes,
    ) -> Result<Event, BoxError> {
        let mut preview = json!({"addresses":addresses(s,w.id)?,"state":lifecycle_state(&w.before),"messageCount":1,"blobCount":0,"blockers":[]});
        let digest = digest_row(w.c, &preview).await?;
        if digest != self.fx.preview {
            return Err("seeded purge preview does not match retained mailbox".into());
        }
        let l = w.bump(s)?;
        let purge = row(&w.observed["purges"], "operation_id", &json!(KEY))?;
        let id = uuid(&purge["id"])?;
        let execute_id = uuid(&purge["execute_operation_id"])?;
        if id == execute_id || [id, execute_id].contains(&KEY) {
            return Err("duplicate purge ids".into());
        }
        let approval = purge["approval_request_id"]
            .as_i64()
            .filter(|n| *n > 0)
            .ok_or("invalid approval id")?;
        let subject = format!("Purge retained mailbox {}", w.id);
        let payload = json!({"mailboxId":w.id.to_string(),"generation":w.before["generation"].to_string(),"previewDigest":digest});
        rows(&mut s["approvals"])?.push(json!({
            "id":approval,"consumer_type":"mailbox.purge","requester_user_id":w.actor,"subject":subject,"payload":payload,
            "status":"pending","policy_id":null,"approver_kind":"user","approver_ref":self.fx.appr,"decided_by_user_id":null,
            "decided_at":null,"decision_comment":null,"created_at":w.now,"expires_at":shifted(&w.now,2)?,"domain_id":self.fx.a.domain,
        }));
        rows(&mut s["purges"])?.push(json!({
            "id":id,"mailbox_id":w.id,"operation_id":KEY,"lifecycle_generation":w.before["generation"],"preview_digest":digest,
            "requested_by":w.actor,"requested_at":w.now,"eligible_at":l["retention_until"],"state":"pending","approved_by":null,
            "approved_at":null,"approval_request_id":approval,"attempts":0,"claimed_by":null,"lease_until":null,
            "execute_operation_id":execute_id,"reason":REASON,"blocker_snapshot":preview["blockers"].take(),
        }));
        append_audit(
            changes,
            w.actor,
            "approval_created",
            ("approval_request", approval),
            Value::Null,
            json!({"consumer_type":"mailbox.purge","subject":subject}),
            None,
        );
        changes
            .created
            .push(json!({"request_id":approval,"consumer_type":"mailbox.purge"}));
        let result = json!({"purgeRequestId":id,"approvalRequestId":approval,"mailboxId":w.id.to_string(),
            "generation":l["generation"].to_string(),"eligibleAt":l["retention_until"],"replayed":false});
        Ok(Event {
            action: "purge_schedule",
            name: "mailbox.purge_scheduled",
            kinds: &["lifecycle_webhook"],
            before: w.before.clone(),
            after: l,
            result,
            payload: json!({"mailboxId":w.id.to_string(),"purgeRequestId":id}),
        })
    }

    fn approve(
        &self,
        s: &mut Value,
        after: &Value,
        window: &Window,
        changes: &mut Changes,
    ) -> Result<Value, BoxError> {
        let actor = self.fx.a.user;
        let id = json!(self.fx.approval);
        let (decision, comment, state) = if self.label == "deny" {
            ("denied", "not now", "cancelled")
        } else {
            ("approved", "looks fine", "approved")
        };
        let approval = row_mut(&mut s["approvals"], "id", &id)?;
        approval["status"] = json!(decision);
        approval["decided_by_user_id"] = json!(actor);
        approval["decided_at"] =
            window.stamp(&row(&after["approvals"], "id", &id)?["decided_at"])?;
        approval["decision_comment"] = json!(comment);
        let purge = row_mut(&mut s["purges"], "approval_request_id", &id)?;
        purge["state"] = json!(state);
        if decision == "approved" {
            purge["approved_by"] = json!(actor);
            purge["approved_at"] =
                window.stamp(&row(&after["purges"], "approval_request_id", &id)?["approved_at"])?;
        }
        append_audit(
            changes,
            actor,
            &format!("approval_{decision}"),
            ("approval_request", self.fx.approval),
            Value::Null,
            Value::Null,
            Some(comment),
        );
        changes
            .decided
            .push(json!({"request_id":id,"status":decision}));
        Ok(json!({"purgeRequestId":self.fx.purge,"state":state}))
    }

    fn cancel(
        &self,
        w: &Write<'_>,
        s: &mut Value,
        changes: &mut Changes,
    ) -> Result<Event, BoxError> {
        let mut l = w.bump(s)?;
        l["reason"] = json!(REASON);
        *row_mut(&mut s["lifecycle"], "mailbox_id", &json!(w.id))? = l.clone();
        let purge = row_mut(&mut s["purges"], "id", &json!(self.fx.purge))?;
        let before = json!({"purge":purge,"lifecycle":w.before});
        purge["state"] = json!("cancelled");
        let approval = row_mut(&mut s["approvals"], "id", &json!(self.fx.approval))?;
        approval["status"] = json!("cancelled");
        approval["decided_at"] = l["updated_at"].clone();
        let mut result = json!({"purgeRequestId":self.fx.purge,"mailboxId":w.id.to_string(),
            "state":"cancelled","generation":l["generation"].to_string()});
        let payload = result.clone();
        result["replayed"] = json!(false);
        append_audit(
            changes,
            w.actor,
            "mailbox_purge_cancelled",
            ("mailbox", w.id),
            Value::Null,
            result.clone(),
            Some(REASON),
        );
        changes
            .lifecycle
            .push(json!({"mailbox_id":w.id,"generation":l["generation"]}));
        Ok(Event {
            action: "purge_cancel",
            name: "mailbox.purge_cancelled",
            kinds: &["lifecycle_webhook"],
            before,
            after: json!({"purgeState":"cancelled","lifecycle":l}),
            result,
            payload,
        })
    }

    async fn execute(
        &self,
        w: &Write<'_>,
        s: &mut Value,
        changes: &mut Changes,
    ) -> Result<Event, BoxError> {
        let hashes = addresses(s, w.id)?
            .into_iter()
            .map(|v| v.as_str().map(digest).ok_or("invalid claim"))
            .collect::<Result<Vec<_>, _>>()?;
        let evidence = json!({"mailboxId":w.id.to_string(),"addresses":hashes,"messageCount":1,"blobCount":0,"requestId":self.fx.purge});
        let proof = digest_row(w.c, &evidence).await?;
        remove_mailbox(s, w.id)?;
        let purge = row_mut(&mut s["purges"], "id", &json!(self.fx.purge))?;
        purge["state"] = json!("completed");
        increment(&mut purge["attempts"])?;
        let reason = purge["reason"]
            .as_str()
            .ok_or("missing purge reason")?
            .to_owned();
        rows(&mut s["tombstones"])?.push(json!({
            "mailbox_id":w.id,"purge_request_id":self.fx.purge,"address_digests":hashes,
            "message_count":1,"blob_count":0,"evidence_digest":proof,"reason":reason,"purged_by":w.actor,"purged_at":w.now,
        }));
        let mut result = json!({"purgeRequestId":self.fx.purge,"mailboxId":w.id.to_string(),
            "state":"completed","messageCount":1,"blobCount":0,"evidenceDigest":proof});
        let payload = result.clone();
        result["replayed"] = json!(false);
        append_audit(
            changes,
            w.actor,
            "mailbox_purged",
            ("mailbox", w.id),
            Value::Null,
            result.clone(),
            Some(&reason),
        );
        Ok(Event {
            action: "purge_execute",
            name: "mailbox.purged",
            kinds: &["lifecycle_webhook"],
            before: w.before.clone(),
            after: evidence,
            result,
            payload,
        })
    }
}

fn uuid(v: &Value) -> Result<&str, BoxError> {
    let text = v.as_str().ok_or("missing generated UUID")?;
    if setjoin_contracts::ids::parse_nonzero_uuid(text).as_deref() != Some(text) {
        return Err("invalid generated UUID".into());
    }
    Ok(text)
}
