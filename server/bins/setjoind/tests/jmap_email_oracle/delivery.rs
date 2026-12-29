//! Mailbox submission creates a Sent copy and either a local delivery or a
//! queue item. The original is deleted unless onSuccessUpdateEmail patches it.
use super::*;

const FROM: &str = "jmap3-sender@oracle.test";
const REMOTE: &str = "recipient@external.test";
const LOCAL: &str = "recipient@jmap3-recipient.test";
const MESSAGE: &str = "<inbox-only@oracle.test>";
const COPY_BYTES: i64 = 10;

struct Delivery<'a> {
    recipient: &'static str,
    stamp: Value,
    when: Value,
    display: &'a str,
}

impl Step<'_> {
    pub(super) fn send(&self, e: &mut Effects) -> Result<i64> {
        let a = &self.fx.a;
        let m = a.mailbox;
        let recipient = if self.spec.seed == Seed::SubmissionLocal {
            LOCAL
        } else {
            REMOTE
        };
        let folder = generated_id(&e.original("tags", json!({"mailbox_id":m,"name":"Sent"}))?)?;
        let sent = e.allocated(
            "messages",
            json!({"mailbox_id":m,"folder_id":folder,"message_id":MESSAGE}),
        )?;
        let stamp = e.stamp(&sent["received_at"])?;
        let when = if self.spec.case == "submission-set-undo-window" {
            let instant = |t: &Value| -> Result<jiff::Timestamp> {
                Ok(t.as_str().ok_or("missing timestamp")?.parse()?)
            };
            if instant(&sent["sent_at"])?
                != instant(&stamp)?.checked_add(std::time::Duration::from_secs(30))?
            {
                return Err("expected a 30 second undo window".into());
            }
            sent["sent_at"].clone()
        } else {
            stamp.clone()
        };
        let actor = e.original("users", json!({"id":a.user}))?;
        let display = actor["display_name"]
            .as_str()
            .ok_or("missing sender label")?;
        let delivery = Delivery {
            recipient,
            stamp,
            when,
            display,
        };
        let id = delivery.copy(e, m, folder, true)?;
        if id != generated_id(&sent)? {
            return Err("expected Sent copy".into());
        }
        if recipient == LOCAL {
            let foreign = self.fx.f.as_ref().ok_or("missing local recipient")?;
            let copy = delivery.copy(e, foreign.mailbox, foreign.inbox, false)?;
            delivery.local(e, foreign.mailbox, copy)?;
        } else {
            delivery.enqueue(e, m, id)?;
        }
        e.bump("mailboxes", json!({"id":m}), "sending_sent_today", 1)?;
        delivery.publish(e, a.user, m, id)?;
        if self.spec.case == "submission-set-patch" {
            e.patch(
                "messages",
                json!({"mailbox_id":m,"id":a.inbox_only}),
                json!({"is_read":true}),
            )?;
            let folder = json!({"mailbox_id":m,"id":a.inbox});
            e.bump("tags", folder.clone(), "unread_count", -1)?;
            e.bump("tags", folder, "jmap_state", 1)?;
            self.email_change(e, a.inbox_only, "updated", a.inbox)?;
        } else {
            let state = self.email_state(e)? + 1;
            Membership::new(m, a.inbox_only, a.inbox).retire(e, &delivery.stamp, state + 1)?;
            e.delete("messages", json!({"mailbox_id":m,"id":a.inbox_only}))?;
            journal(e, m, a.inbox_only, "destroyed", a.inbox, state)?;
        }
        Ok(id)
    }
}

impl Delivery<'_> {
    fn copy(&self, e: &mut Effects, m: i64, folder: i64, sent: bool) -> Result<i64> {
        let stamp = &self.stamp;
        let deferred = self.when != self.stamp;
        let account = json!({"id":m});
        let tag = json!({"mailbox_id":m,"id":folder});
        let uid = e.bump("tags", tag, "imap_uid_next", 1)? - 1;
        let state = e.original("mailboxes", account.clone())?["jmap_email_state"]
            .as_i64()
            .ok_or("missing state")?
            + 1;
        let key = json!({"mailbox_id":m,"folder_id":folder,"message_id":MESSAGE});
        let id = generated_id(&e.allocated("messages", key)?)?;
        let mut fields = json!({
            "folder_id":folder,"message_id":MESSAGE,"subject":"oracle","from_addr":FROM,"from_name":self.display,
            "from_tsv":"'email':4 'jmap3-sender@oracle.test':1 'recorded':3 'recorded-email':2",
            "body_tsv":"'body':2 'submission':1","body_text":"submission body","subject_tsv":"'oracle':1",
            "to_addrs":[{"email":self.recipient}],"cc_addrs":[],"bcc_addrs":[],"thread_id":"inbox-only@oracle.test",
            "raw_ref":"raw-inbox-only","size_bytes":COPY_BYTES,"has_attachments":false,"is_read":sent,"is_flagged":false,
            "is_answered":false,"is_draft":false,"is_deleted":false,"categories":[],"imap_uid":uid,"imap_modseq":state+1,
            "held":false,"sent_at":self.when,"received_at":stamp,"priority":0,"read_receipt_requested":false,
            "delivery_receipt_requested":false,"is_external":false,"is_name_spoof":false,"is_first_time":true,
        });
        if sent {
            fields["submission_handed_off"] = json!(!deferred);
            if deferred {
                fields["scheduled_at"] = self.when.clone();
            }
        } else {
            fields["spf_result"] = json!("pass");
            fields["spam_score"] = json!(0);
        }
        // Each retained copy, including Sent, consumes its own mailbox quota
        // (sql/tests/smtp_sender_copy.pg). The seed inserts the source uncharged.
        e.bump("mailboxes", account.clone(), "used_bytes", COPY_BYTES)?;
        e.insert("messages", json!({"mailbox_id":m,"id":id}), fields)?;
        Membership::new(m, id, folder).add(
            e,
            stamp,
            true,
            if sent { "send" } else { "deliver" },
        )?;
        e.bump("mailboxes", account.clone(), "jmap_email_state", 1)?;
        e.bump("mailboxes", account, "jmap_tag_state", 1)?;
        journal(e, m, id, "created", folder, state)?;
        e.notify(
            format!("tag:{m}"),
            json!({"event":"state_change","state":state,"tag_id":folder}),
        );
        Ok(id)
    }

    fn enqueue(&self, e: &mut Effects, m: i64, id: i64) -> Result<()> {
        let (table, status) = if self.when == self.stamp {
            ("outbound_queue_hot", "pending")
        } else {
            ("outbound_queue", "deferred")
        };
        let item = e.allocated(table, json!({"mailbox_id":m,"message_pk":id}))?;
        e.insert(table,json!({"id":generated_id(&item)?}),json!({"mailbox_id":m,"message_pk":id,
            "message_id":MESSAGE,"from_addr":FROM,"rcpt_addrs":[self.recipient],"raw_ref":"raw-inbox-only",
            "status":status,"dkim_signed":false,"attempt_count":0,"next_attempt_at":self.when,
            "queued_at":self.stamp,"forward_unwrap_links":false,"requires_binarymime":false}))?;
        Ok(())
    }

    fn local(&self, e: &mut Effects, m: i64, id: i64) -> Result<()> {
        let trace = e.allocated(
            "message_trace",
            json!({"message_id":MESSAGE,"event":"received","rcpt_addr":LOCAL}),
        )?;
        e.insert(
            "message_trace",
            json!({"id":generated_id(&trace)?}),
            json!({"message_id":MESSAGE,
            "event":"received","from_addr":FROM,"rcpt_addr":LOCAL,"occurred_at":self.stamp,
            "details":{"mailbox_id":m,"spam_score":0}}),
        )?;
        let push = e.allocated("push_intents", json!({"mailbox_id":m,"message_id":id}))?;
        e.insert(
            "push_intents",
            json!({"id":generated_id(&push)?}),
            json!({"mailbox_id":m,
            "message_id":id,"received_at":self.stamp,"status":"pending","attempts":0,
            "created_at":self.stamp,"next_attempt_at":self.stamp}),
        )?;
        Ok(())
    }

    fn publish(&self, e: &mut Effects, user: i64, m: i64, id: i64) -> Result<()> {
        let event = format!("mail-sent-{id}-1");
        let publication = e.allocated(
            "webhook_publications",
            json!({"subject_mailbox_id":m,"event_id":event}),
        )?;
        let now = e.stamp(&publication["created_at"])?;
        e.insert("webhook_publications",json!({"id":generated_id(&publication)?}),json!({
            "event_id":event,"event_type":"mail.sent","source":"mailserver/gateway","audience":"mailbox",
            "subject_user_id":user,"subject_mailbox_id":m,"payload":{"from":FROM,"to":self.recipient},
            "state":"pending","attempt_count":0,"created_at":now,"next_attempt_at":now}))?;
        Ok(())
    }
}
