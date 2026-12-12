//! Model the tag counters, folder pointer, IMAP membership and UID history
//! that must change together. Sizes and read flags come from the fixture.
use super::*;

pub struct Membership {
    mailbox: i64,
    message: i64,
    tag: i64,
}

impl Membership {
    pub fn new(mailbox: i64, message: i64, tag: i64) -> Self {
        Self {
            mailbox,
            message,
            tag,
        }
    }
    fn folder(&self) -> Value {
        json!({"mailbox_id":self.mailbox,"id":self.tag})
    }
    fn message(&self) -> Value {
        json!({"mailbox_id":self.mailbox,"id":self.message})
    }
    fn member(&self) -> Value {
        json!({"message_id":self.message,"tag_id":self.tag})
    }
    fn count(&self, e: &mut Effects, delta: i64) -> Result<()> {
        let msg = one(&e.wanted, "messages", &self.message())?;
        let unread = i64::from(!msg["is_read"].as_bool().ok_or("missing is_read")?);
        let bytes = msg["size_bytes"].as_i64().ok_or("missing message size")?;
        for (name, n) in [
            ("total_count", delta),
            ("unread_count", unread * delta),
            ("size_bytes", bytes * delta),
            ("jmap_state", 1),
        ] {
            e.bump("tags", self.folder(), name, n)?;
        }
        Ok(())
    }
    pub fn retire(&self, e: &mut Effects, stamp: &Value, retired_modseq: i64) -> Result<()> {
        self.remove(e, stamp, retired_modseq, true)
    }
    pub(super) fn remove(
        &self,
        e: &mut Effects,
        stamp: &Value,
        retired_modseq: i64,
        primary: bool,
    ) -> Result<()> {
        let previous = e.delete("message_tags", self.member())?;
        if previous["is_primary"] != primary {
            return Err("unexpected initial membership".into());
        }
        let mut key = self.member();
        key["imap_uid"] = previous["imap_uid"].clone();
        e.patch(
            "imap_membership_uid_ledger",
            key,
            json!({"active":false,"retired_at":stamp,"retired_modseq":retired_modseq}),
        )?;
        self.count(e, -1)
    }
    pub fn add(&self, e: &mut Effects, stamp: &Value, primary: bool, by: &str) -> Result<()> {
        let state = one(&e.wanted, "mailboxes", &json!({"id":self.mailbox}))?["jmap_email_state"]
            .as_i64()
            .ok_or("missing email state")?;
        let received = one(&e.wanted, "messages", &self.message())?["received_at"].clone();
        let uid = e.bump("tags", self.folder(), "imap_uid_next", 1)? - 1;
        e.patch("tags", self.folder(), json!({"updated_at":stamp}))?;
        let mut member = self.member();
        member["imap_uid"] = json!(uid);
        // IMAP UIDs are reserved before conflict detection. Re-scheduling
        // keeps the previous membership but still consumes a new UID.
        e.insert(
            "imap_membership_uid_ledger",
            member.clone(),
            json!({"received_at":received,"active":true,"allocated_at":stamp}),
        )?;
        if !rows(&e.wanted, "message_tags")?
            .iter()
            .any(|r| effects::matches(r, &self.member()))
        {
            self.count(e, 1)?;
            e.insert(
                "message_tags",
                member,
                json!({"received_at":received,"is_primary":primary,
                "added_by":by,"added_at":stamp,"imap_modseq":state+2}),
            )?;
        }
        if primary {
            e.patch("messages", self.message(), json!({"folder_id":self.tag}))?;
        }
        Ok(())
    }
}
