//! Shared mailbox operations. Verify the committed result and v1 command
//! fingerprint before exercising an idempotent second submission.
use super::*;
use effects::uuid;
use sha2::{Digest as _, Sha256};

#[path = "drafts.rs"]
mod drafts;
#[path = "work.rs"]
mod work;

impl<'a> Call<'a> {
    pub(super) fn collaboration(&self, e: &mut Effects) -> Result<Answer<'a>> {
        if self.case.kind == "state-mismatch" {
            if self.method == "MailWork/changes" {
                return self.fail(
                    "cannotCalculateChanges",
                    400,
                    "client must resync (sinceState too old)",
                );
            }
            return self.fail("stateMismatch", 400, "stateMismatch");
        }
        if self.case.kind == "not-found" && !self.method.ends_with("/get") {
            return self.fail("notFound", 500, "recipient not found");
        }
        if self.step == Step::Repeat {
            let record = e.original(
                "mail_work_operations",
                json!({"mailbox_id":self.fx.seeds[0],
                "actor_user_id":self.fx.a.user,"operation_id":self.args["operationId"]}),
            )?;
            let mut result = record["result"].clone();
            result["replayed"] = json!(true);
            if matches!(self.method, "MailDraft/save" | "MailDraft/replace") {
                result["current"] = self.draft(e)?;
            }
            return self.ok(result);
        }
        if self.case.family == "mail-draft" {
            return self.drafts(e);
        }
        self.work(e)
    }

    fn operation(
        &self,
        e: &mut Effects,
        kind: &str,
        stamp: &Value,
        result: Value,
    ) -> Result<Answer<'a>> {
        let key = json!({"mailbox_id":self.fx.seeds[0],"actor_user_id":self.fx.a.user,"operation_id":self.args["operationId"]});
        // These compact requests use the unescaped v1 field order. Include
        // the original nested draft field order when checking replacements.
        let digest = sha(self.raw_args);
        e.insert("mail_work_operations",key,json!({"operation_kind":kind,"created_at":stamp,"request_digest":digest,"result":result}))?;
        self.ok(result)
    }
}

impl Effects {
    fn work_state(
        &mut self,
        m: i64,
        kind: &str,
        id: &str,
        op: &str,
        stamp: &Value,
    ) -> Result<String> {
        let state = self.bump("mailboxes", json!({"id":m}), "jmap_mailwork_state", 1)?;
        self.insert(
            "mail_work_changes",
            json!({"mailbox_id":m,"state_seq":state}),
            json!({"object_kind":kind,"object_id":id,"op":op,"occurred_at":stamp}),
        )?;
        self.notify(
            format!("tag:{m}"),
            json!({"type":"MailWorkEvent","accountId":m.to_string(),
            "state":state.to_string(),"objectKind":kind,"objectId":id,"op":op}),
        );
        Ok(state.to_string())
    }
}

fn sha(input: &str) -> String {
    format!("{:x}", Sha256::digest(input.as_bytes()))
}
fn instant(value: &Value) -> Result<jiff::Timestamp> {
    Ok(value.as_str().ok_or("expected timestamp")?.parse()?)
}
