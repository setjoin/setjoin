//! Undo and recall are REST endpoints with different status and body contracts.
use super::*;

impl Step<'_> {
    pub(super) fn submission_action(&self, reply: &Reply<'_>, e: &mut Effects) -> Result<()> {
        match self.spec.case {
            "submission-undo-invalid" | "submission-recall-invalid" => {
                reply.problem(400, "invalid message id")
            }
            "submission-undo-cross-tenant" | "submission-recall-cross-tenant" => {
                reply.problem(404, "message not found")
            }
            "submission-undo-repeat" if self.turn == 1 => {
                reply.problem(410, "undo window has expired")
            }
            "submission-undo-expired" => reply.problem(410, "undo window has expired"),
            "submission-undo" | "submission-undo-repeat" | "submission-undo-shared-id" => {
                self.undo(e)?;
                reply.json(200,&json!({"undone":true,"messageId":self.fx.a.inbox_only.to_string(),"queueItemsCleared":2}))
            }
            "submission-recall-sender-denied" => {
                reply.problem(403, "only the sender can recall this message")
            }
            "submission-recall-expired" => reply.problem(410, "recall window has expired"),
            // These originals belong to Inbox. The matching sender or
            // alias passes the sender check, then Sent lookup fails.
            "submission-recall" | "submission-recall-repeat" | "submission-recall-alias" => {
                reply.json(404, &json!({"recalled":false,"status":"notFound"}))
            }
            "submission-recall-sent" if self.turn == 1 => {
                reply.json(409, &json!({"recalled":false,"status":"alreadyRecalled"}))
            }
            "submission-recall-sent" => {
                self.recall(e)?;
                reply.json(200, &json!({"recalled":true,"status":"success"}))
            }
            case => Err(format!("missing submission action {case}").into()),
        }
    }

    fn undo(&self, e: &mut Effects) -> Result<()> {
        let a = &self.fx.a;
        let (m, id) = (a.mailbox, a.inbox_only);
        let sent = generated_id(&e.original("tags", json!({"mailbox_id":m,"name":"Sent"}))?)?;
        let drafts = generated_id(&e.original("tags", json!({"mailbox_id":m,"name":"Drafts"}))?)?;
        let msg = json!({"mailbox_id":m,"id":id});
        let message = e.original("messages", msg.clone())?;
        let queue = json!({"mailbox_id":m,"message_id":message["message_id"],"attempt_count":0});
        e.delete("outbound_queue", queue.clone())?;
        e.delete("outbound_queue_hot", queue)?;
        e.delete(
            "scheduled_actions",
            json!({"mailbox_id":m,"action_kind":"send","status":"pending",
            "payload":{"undo":true,"received_at":message["received_at"],"message_id":id}}),
        )?;
        let stamp = e.stamp(
            &e.committed("message_tags", json!({"message_id":id,"tag_id":drafts}))?["added_at"],
        )?;
        Membership::new(m, id, sent).retire(e, &stamp, self.email_state(e)? + 2)?;
        Membership::new(m, id, drafts).add(e, &stamp, true, "user")?;
        e.patch("messages", msg, json!({"submission_handed_off":false}))?;
        self.email_change(e, id, "updated", drafts)?;
        Ok(())
    }

    fn recall(&self, e: &mut Effects) -> Result<()> {
        let a = &self.fx.a;
        let foreign = self.fx.f.as_ref().ok_or("missing local recipient")?;
        let (m, id) = (foreign.mailbox, foreign.inbox_only);
        let original = e.original(
            "messages",
            json!({"mailbox_id":a.mailbox,"id":a.inbox_only}),
        )?;
        let trash = generated_id(&e.original("tags", json!({"mailbox_id":m,"name":"Trash"}))?)?;
        let inbox = foreign.inbox;
        let account = json!({"id":m});
        let old = e.original("mailboxes", account.clone())?["jmap_email_state"]
            .as_i64()
            .ok_or("missing recipient state")?;
        let copy = e.original("messages", json!({"mailbox_id":m,"id":id}))?;
        let key = json!({"message_id":original["message_id"],"recalled_by":a.user});
        let stamp = e.stamp(&e.committed("message_recalls", key.clone())?["recalled_at"])?;
        e.insert(
            "message_recalls",
            key,
            json!({"recalled_at":stamp,"copy_count":1,"cannot_count":0}),
        )?;

        Membership::new(m, id, inbox).retire(e, &stamp, old + 2)?;
        Membership::new(m, id, trash).add(e, &stamp, true, "recall")?;
        let stub = generated_id(&e.allocated(
            "messages",
            json!({"mailbox_id":m,"message_id":"recall-<inbox-only@oracle.test>"}),
        )?)?;
        e.insert("messages",json!({"mailbox_id":m,"id":stub}),json!({
            "message_id":"recall-<inbox-only@oracle.test>","subject":"Message recalled: oracle",
            "from_addr":"x@test","from_tsv":original["from_tsv"],"to_addrs":[],"cc_addrs":[],"bcc_addrs":[],
            "body_text":"The sender recalled the message \"oracle\" sent on 2026-01-02 03:04.",
            "body_html":"<p>The sender recalled the message <strong>oracle</strong> sent on 2026-01-02 03:04.</p>",
            "body_tsv":"'-01':10 '-02':11 '03':12 '04':13 '2026':9 'message':5 'on':8 'oracle':6 'recalled':3 'sender':2 'sent':7 'the':1,4",
            "subject_tsv":"'message':1 'oracle':3 'recalled':2","thread_id":copy["thread_id"],"raw_ref":"recall-stub",
            "size_bytes":0,"has_attachments":false,"is_read":true,"is_flagged":false,"is_answered":false,"is_draft":false,
            "is_deleted":false,"categories":[],"imap_modseq":old+2,"held":false,"sent_at":stamp,"received_at":stamp,
            "priority":0,"read_receipt_requested":false,"delivery_receipt_requested":false,"is_external":false,
            "is_name_spoof":false,"is_first_time":true,"folder_id":inbox
        }))?;
        Membership::new(m, stub, inbox).add(e, &stamp, true, "recall")?;
        let state = e.bump("mailboxes", account, "jmap_email_state", 1)?;
        journal(e, m, id, "updated", trash, state)?;
        journal(e, m, stub, "created", inbox, state)?;
        e.notify(format!("tag:{m}"),json!({"event":"recalled","message_id":id,"stub_id":stub,"origin_message_id":original["message_id"],"state":state}));
        Ok(())
    }
}
