//! Check the submission tuple independently of journal, queue and folder effects.
use super::*;
#[path = "delivery.rs"]
mod delivery;

const SEND_AT: &str = "2099-01-02T03:04:05+00:00";

impl Step<'_> {
    pub(super) fn submission<'a>(
        &self,
        e: &mut Effects,
        method: &'a str,
        unknown: Option<&(CommitCut, String)>,
    ) -> Result<Answer<'a>> {
        let case = self.spec.case;
        let f = &self.fx.a;
        let m = f.mailbox.to_string();
        let id = f.inbox_only.to_string();
        let state = self.email_state(e)?.to_string();
        let answer = match case {
            "submission-get-cross-tenant"
            | "submission-query-cross-tenant"
            | "submission-cancel-cross-tenant"
            | "submission-set-cross-tenant" => wrong_account(),
            "submission-get-case-folded" | "submission-get-missing-account" => {
                problem("accountNotFound", 400, "accountId is required")
            }
            "submission-set-invalid-account" => {
                problem("accountNotFound", 400, "invalid accountId")
            }
            "submission-get-invalid-type" => invalid("ids must be an array of strings"),
            "submission-get-invalid-element" => invalid("ids[0] must be a string"),
            "submission-query-invalid-limit" => invalid("limit must be an integer"),
            "submission-set-invalid-argument-type" => invalid("accountId must be a string"),
            "submission-set-invalid-create" => invalid("create must be a JSON object"),
            "submission-cancel-invalid" => invalid("invalid emailId"),
            "submission-cancel-invalid-type" => invalid("emailId must be a string"),
            "submission-cancel-missing-id" => invalid("emailId is required"),
            "submission-cancel-foreign-message" => problem("notFound", 500, "notFound"),
            "submission-get-db-error"
            | "submission-query-position-overflow"
            | "submission-set-database-fault" => failed(),
            "submission-get" | "submission-get-malformed" | "submission-get-missing-id" => {
                let (list, missing) = match case {
                    "submission-get-malformed" => (json!([]), json!(["abc", "-1"])),
                    "submission-get-missing-id" => (json!([]), json!(["999999999"])),
                    _ => (
                        json!([{"id":id,"emailId":id,"undoStatus":"pending","sendAt":SEND_AT,"undoSendBefore":null}]),
                        json!([]),
                    ),
                };
                (
                    method,
                    json!({"accountId":m,"state":state,"list":list,"notFound":missing}),
                )
            }
            "submission-query" | "submission-query-clamped" | "submission-query-total-page" => {
                let (total, ids) = match case {
                    "submission-query" => (0, json!([])),
                    "submission-query-clamped" => (1, json!([id])),
                    _ => (2, json!([id])),
                };
                (
                    method,
                    json!({"accountId":m,"queryState":state,"canCalculateChanges":false,"position":0,"total":total,"ids":ids}),
                )
            }
            "submission-cancel" | "submission-cancel-repeat" => {
                if self.turn == 0 {
                    self.cancel(e)?;
                }
                (
                    method,
                    if self.turn == 0 {
                        json!({"cancelled":true,"messageId":id,"restore":"draft"})
                    } else {
                        json!({"cancelled":false,"messageId":id})
                    },
                )
            }
            _ if method == "EmailSubmission/set" => {
                if let Some((cut, operation)) = unknown {
                    if *cut == CommitCut::AfterCommit {
                        let scheduled = if case == "submission-identity-mixed" {
                            f.two_labels
                        } else {
                            f.inbox_only
                        };
                        self.schedule(e, scheduled)?;
                    }
                    return Ok(problem(
                        "serverFail",
                        500,
                        &format!("commit outcome unknown; look up operation {operation}"),
                    ));
                }
                (method, self.create_submission(e)?)
            }
            _ => return Err(format!("missing submission case {case}").into()),
        };
        Ok(answer)
    }

    fn create_submission(&self, e: &mut Effects) -> Result<Value> {
        let f = &self.fx.a;
        let old = self.email_state(e)?;
        let mut result = json!({"accountId":f.mailbox.to_string(),"oldState":old.to_string(),"newState":old.to_string(),
            "created":{},"notCreated":{}});
        let bad = json!({"type":"invalidProperties"});
        match self.spec.case {
            "submission-set-null-create" => (),
            "submission-set-invalid" => {
                result["notCreated"]["s"] =
                    json!({"type":"invalidArguments","description":"emailId is required"})
            }
            "submission-set-foreign-message" => {
                result["notCreated"]["s"] =
                    json!({"type":"notFound","description":"emailId not found"})
            }
            // RFC 8621 §7.5 rejects the individual invalid identity. The
            // dedicated SQL failure case above still checks method failure.
            "submission-set-db-error" | "submission-set-db-nul" => result["notCreated"]["s"] = bad,
            "submission-identity-mixed" => {
                result["created"]["plain"] = self.schedule(e, f.two_labels)?;
                result["notCreated"]["nul"] = bad;
                result["notCreated"]["mismatch"] = json!({
                    "type":"invalidProperties","description":"Invalid submission identity"
                });
            }
            "submission-attachment-invalid-id" => {
                result["notCreated"]["attached"] = json!({"type":"invalidArguments","description":"invalid input syntax for type bigint: \"abc\""})
            }
            "submission-smime-unicode" => result["notCreated"]["encrypted"] = bad,
            "submission-smime-deferred" | "submission-smime-canonical" => {
                result["created"]["plain"] = self.schedule(e, f.inbox_only)?;
                result["notCreated"]["encrypted"] = if self.spec.case == "submission-smime-deferred"
                {
                    bad
                } else {
                    json!({"type":"smime_encrypt_no_sender_cert",
                    "description":"Encryption was requested but you have no usable encryption certificate (needed so you can read your own sent copy)."})
                };
            }
            "submission-attachment-deferred" | "submission-attachment-canonical" => {
                result["created"]["plain"] = self.schedule(e, f.two_labels)?;
                result["notCreated"]["attached"] =
                    if self.spec.case == "submission-attachment-deferred" {
                        bad
                    } else {
                        json!({"type":"serverFail","description":"failed to assemble attachments"})
                    };
            }
            "submission-set" | "submission-set-repeat" => {
                result["created"]["s"] = self.schedule(e, f.inbox_only)?
            }
            "submission-set-external"
            | "submission-set-local"
            | "submission-set-patch"
            | "submission-set-undo-window" => {
                let sent = self.send(e)?;
                result["created"]["s"] = json!({"id":sent.to_string(),"emailId":f.inbox_only.to_string(),"heldForApproval":false});
            }
            case => return Err(format!("missing create case {case}").into()),
        }
        result["newState"] = json!(one(&e.wanted, "mailboxes", &json!({"id":f.mailbox}))?
            ["jmap_email_state"]
            .to_string());
        Ok(result)
    }

    fn schedule(&self, e: &mut Effects, id: i64) -> Result<Value> {
        let f = &self.fx.a;
        let m = f.mailbox;
        let scheduled =
            generated_id(&e.original("tags", json!({"mailbox_id":m,"name":"Scheduled"}))?)?;
        let key = json!({"mailbox_id":m,"id":id});
        let msg = e.original("messages", key.clone())?;
        let previous = rows(&e.before, "scheduled_actions")?;
        let row = rows(&e.after, "scheduled_actions")?
            .iter()
            .find(|r| {
                r["mailbox_id"] == m
                    && r["payload"]["message_id"] == id
                    && !previous.iter().any(|p| p["id"] == r["id"])
            })
            .ok_or("missing fresh scheduled action")?;
        let action = effects::uuid(&row["id"])?.to_owned();
        let stamp = e.stamp(&row["created_at"])?;
        let (source, policy, wire) = self
            .fx
            .schedule_evidence
            .get(&id)
            .ok_or("missing schedule fixture")?;
        let actor = e.original("users", json!({"id":f.user}))?;
        let identity = json!({"mode":"owner","actor_user_id":f.user,"submission_mailbox_id":m,
            "personal_mailbox_id":m,"permission":null,"grant_instance":null,
            "wire_from":msg["from_addr"],"wire_from_name":actor["display_name"],"sender_addr":null,
            "authorized_from":msg["from_addr"],"envelope_from":msg["from_addr"]});
        e.insert("scheduled_actions",json!({"id":action}),json!({"mailbox_id":m,"dedup_key":action,
            "action_kind":"send","fire_at":SEND_AT,"status":"pending","attempts":0,
            "created_at":stamp,"updated_at":stamp,"payload":{"message_id":id,"received_at":msg["received_at"],
            "undo":false,"version":17,"authority":identity,"actor_user_id":f.user,"submission_mailbox_id":m,
            "jmap_identity_id":format!("i{}",f.user),
            "is_encrypted":false,"policy":policy,"source_fingerprint":source,"wire_fingerprint":wire,
            "submit_only":false,"approved":false,"staged_charge":0,
            "to_addrs":msg["to_addrs"],"cc_addrs":[],"bcc_addrs":[],
            "effective":{"to_addrs":msg["to_addrs"],"cc_addrs":[],"bcc_addrs":[],"forward":[]},
            "verdict":{"violated":false,"policy_id":null,"action":null}}}))?;
        Membership::new(m, id, scheduled).add(e, &stamp, true, "schedule")?;
        e.patch("messages", key, json!({"submission_handed_off":false}))?;
        self.email_change(e, id, "updated", scheduled)?;
        Ok(
            json!({"id":id.to_string(),"emailId":id.to_string(),"undoStatus":"pending","sendAt":SEND_AT}),
        )
    }

    fn cancel(&self, e: &mut Effects) -> Result<()> {
        let a = &self.fx.a;
        let (m, id) = (a.mailbox, a.inbox_only);
        let scheduled =
            generated_id(&e.original("tags", json!({"mailbox_id":m,"name":"Scheduled"}))?)?;
        let drafts = generated_id(&e.original("tags", json!({"mailbox_id":m,"name":"Drafts"}))?)?;
        let action = e.delete(
            "scheduled_actions",
            json!({"mailbox_id":m,"action_kind":"send","status":"pending","fire_at":SEND_AT}),
        )?;
        if action["payload"]["message_id"] != id {
            return Err("wrong cancellation fixture".into());
        }
        let stamp = e.stamp(
            &e.committed("message_tags", json!({"message_id":id,"tag_id":drafts}))?["added_at"],
        )?;
        for tag in [scheduled, a.inbox] {
            Membership::new(m, id, tag).retire(e, &stamp, self.email_state(e)? + 2)?;
        }
        Membership::new(m, id, drafts).add(e, &stamp, true, "user")?;
        self.email_change(e, id, "updated", drafts)?;
        Ok(())
    }
}
