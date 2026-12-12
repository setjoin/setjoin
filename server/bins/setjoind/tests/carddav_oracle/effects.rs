use super::{checks::Call, BoxError, Driver, BOOK};
use crate::calendar_mail_checks::{increment, row, scoped};
use crate::dav_checks::Delta;
use serde_json::{json, Value};
use setjoin_conformance::check::row_mut;

impl Driver<'_> {
    pub(super) async fn snapshot(&self) -> Result<Value, BoxError> {
        let boxes = [self.a.mailbox, self.b.mailbox];
        let mut state = json!({});
        for (key,sql) in [
            ("mailboxes","SELECT to_jsonb(m)::text FROM mailboxes m WHERE id=ANY($1) ORDER BY id"),
            ("books","SELECT to_jsonb(b)::text FROM addressbooks b WHERE mailbox_id=ANY($1) ORDER BY id"),
            ("contacts","SELECT (to_jsonb(c)||jsonb_build_object('valid_etag',c.etag=md5(c.vcard_uid||c.updated_at::text)))::text FROM contacts c JOIN addressbooks b ON c.addressbook_id=b.id WHERE b.mailbox_id=ANY($1) ORDER BY c.id"),
            ("states","SELECT to_jsonb(s)::text FROM jmap_entity_state s WHERE mailbox_id=ANY($1) ORDER BY mailbox_id,datatype"),
            ("journal","SELECT to_jsonb(j)::text FROM jmap_changes_journal j WHERE mailbox_id=ANY($1) ORDER BY mailbox_id,datatype,state_seq,entity_id"),
            ("visibility","SELECT to_jsonb(j)::text FROM gal_visibility_journal j WHERE mailbox_id=ANY($1) ORDER BY mailbox_id,user_id"),
        ]{
            state[key]=Value::Array(scoped(self.owner,sql,&boxes).await?);
        }
        state["avatar_blob"] = self.owner.query_opt(
            "SELECT jsonb_build_object('blob',to_jsonb(b),'charge',to_jsonb(c),'usage',to_jsonb(u))::text
             FROM blobs b
             LEFT JOIN blob_user_charges c ON c.blob_sha256=b.sha256 AND c.user_id=ANY($2)
             LEFT JOIN blob_user_usage u ON u.user_id=c.user_id
             WHERE b.minio_ref='gofree-cal5-photo' AND b.sha256=$1",
            &[&"c5".repeat(32), &vec![self.a.user,self.b.user]],
        ).await?.map(|r| serde_json::from_str(&r.get::<_,String>(0))).transpose()?.unwrap_or(Value::Null);
        Ok(state)
    }
}

fn items(list: &mut Value) -> Result<&mut Vec<Value>, BoxError> {
    list.as_array_mut()
        .ok_or_else(|| "expected database row array".into())
}
impl Call<'_> {
    pub(super) fn seen(&self, state: &mut Value, user: i64) -> Result<(), BoxError> {
        let mailbox = self.a.mailbox;
        let matches = |r: &Value| r["mailbox_id"] == mailbox && r["user_id"] == user;
        let visibility = items(&mut state["visibility"])?;
        if !visibility.iter().any(matches) {
            let entry = self.after["visibility"]
                .as_array()
                .ok_or("missing directory visibility")?
                .iter()
                .find(|r| matches(r))
                .ok_or("missing member visibility")?;
            visibility.push(json!({"mailbox_id":mailbox,"user_id":user,"first_seen_at":self.window.stamp(&entry["first_seen_at"])?}));
            visibility.sort_by_key(|r| (r["mailbox_id"].as_i64(), r["user_id"].as_i64()));
        }
        Ok(())
    }

    // User-scoped DAV writes have no mailbox GUC, so journal_op skips the
    // mailbox journal. Its rows and entity_state still participate in the
    // full comparison. The address book counter and wakes must advance.
    fn changed(
        &self,
        state: &mut Value,
        delta: &mut Delta,
        contact: i64,
        kind: &str,
    ) -> Result<(), BoxError> {
        let book = row_mut(&mut state["books"], "id", &json!(BOOK))?;
        increment(&mut book["jmap_state"])?;
        if self.fault == Some("double-bump") {
            increment(&mut book["jmap_state"])?;
        }
        if self.fault != Some("no-notify") {
            delta
                .events
                .push(json!({"event":kind,"contact_id":contact}));
        }
        delta
            .bells
            .push(format!("mailbox:{}:0:Contact", self.a.mailbox));
        Ok(())
    }

    pub(super) fn write(
        &self,
        state: &mut Value,
        delta: &mut Delta,
    ) -> Result<(u16, Option<String>), BoxError> {
        let delete = self.route == "delete";
        let updating =
            self.route == "put-update" || self.label == "repeat" || self.label == "if-match-good";
        let create = !delete && !updating;
        let command = if delete {
            "carddav-delete"
        } else if create {
            "carddav-put-create"
        } else {
            "carddav-put-update"
        };
        delta.commands.push(command);
        let client = self.label.starts_with("client-");
        let uid = match self.label {
            "client-v3" => "cal5-client-v3",
            "client-v4" => "cal5-client-v4",
            _ => "cal5-write",
        };
        let contacts = items(&mut state["contacts"])?;
        let prior = if create {
            None
        } else {
            let pos = contacts
                .iter()
                .position(|r| r["addressbook_id"] == BOOK && r["vcard_uid"] == uid)
                .ok_or("missing owned contact")?;
            Some(contacts.remove(pos))
        };
        if delete {
            let id = prior.ok_or("missing delete row")?["id"]
                .as_i64()
                .ok_or("missing contact key")?;
            self.changed(state, delta, id, "contact_destroyed")?;
            return Ok((204, None));
        }
        let saved = row(&self.after["contacts"], "addressbook_id", &json!(BOOK))?;
        let stamp = self.window.stamp(&saved["updated_at"])?;
        let tag = saved["etag"]
            .as_str()
            .filter(|s| {
                s.len() == 32
                    && s.bytes()
                        .all(|b| b.is_ascii_hexdigit() && !b.is_ascii_uppercase())
            })
            .ok_or("invalid contact ETag")?;
        let floor = if client { 0 } else { 9_942_780 };
        let (id, created, anniversary) = if let Some(prior) = prior {
            if prior["etag"] == tag {
                return Err("unchanged update ETag".into());
            }
            (
                prior["id"].as_i64().ok_or("missing existing contact key")?,
                prior["created_at"].clone(),
                prior["anniversary"].clone(),
            )
        } else {
            (
                saved["id"]
                    .as_i64()
                    .filter(|i| *i > floor)
                    .ok_or("invalid generated contact key")?,
                stamp.clone(),
                Value::Null,
            )
        };
        let mut contact = json!({
            "id":id,"addressbook_id":BOOK,"vcard_uid":uid,"display_name":"CAL5 write",
            "first_name":"Alice","last_name":"Writer","company":"Setjoin","job_title":"Engineer","department":"Platform",
            "emails":[{"type":"work","address":"alice@example.test"}],
            "phones":[{"type":"work","number":"+15550100"}],
            "addresses":[{"type":"home","street":"One Street","city":"Paris","region":"","code":"75001","country":"France"}],
            "urls":[{"type":"work","url":"https://example.test"}],
            "instant_msgs":[],"notes":"first\nsecond","birthday":"2000-02-29","anniversary":anniversary,
            "avatar_sha256":null,"categories":["Friends","Work"],"etag":tag,"valid_etag":true,"jmap_state":0,
            "created_at":created,"updated_at":stamp
        });
        if client {
            contact["display_name"] = json!(if create {
                "Real client round trip"
            } else {
                "Real client updated"
            });
            contact["last_name"] = json!("Client");
            for field in ["company", "job_title", "department", "notes"] {
                contact[field] = json!("");
            }
            for field in ["phones", "addresses", "urls", "categories"] {
                contact[field] = json!([]);
            }
            contact["birthday"] = Value::Null;
        }
        if self.label == "photo" {
            contact["avatar_sha256"] = json!("c5".repeat(32));
        }
        contacts.push(contact);
        contacts.sort_by_key(|r| r["id"].as_i64());
        self.changed(
            state,
            delta,
            id,
            if create {
                "contact_created"
            } else {
                "contact_updated"
            },
        )?;
        Ok((if create { 201 } else { 204 }, Some(format!("\"{tag}\""))))
    }
}
