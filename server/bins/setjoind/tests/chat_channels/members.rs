//! Membership, channel lifecycle and the independent user/room authority logs.
use super::*;
use chat_contract::{append, audit, fresh_id};
use sha2::{Digest, Sha256};

impl Call<'_> {
    fn membership(
        &mut self,
        channel: i64,
        user: i64,
        role: &str,
        action: &str,
    ) -> Result<(), BoxError> {
        let members = &mut self.before["chat_channel_members"];
        let rows = members.as_array_mut().ok_or("expected members")?;
        if action == "member.remove" {
            let size = rows.len();
            rows.retain(|row| !(row["channel_id"] == channel && row["user_id"] == user));
            if rows.len() + 1 != size {
                return Err("missing member before removal".into());
            }
        } else {
            let joined = &self.after["chat_channel_members"][rows.len()]["joined_at"];
            rows.push(json!({
                "channel_id":channel,"user_id":user,"role":role,
                "joined_at":self.window.generated(joined)?,"last_read_seq":0,
                "notif_level":"all","can_post":null,"history_floor_seq":null
            }));
        }
        let audit_rows = self.before["chat_audit_log"]
            .as_array_mut()
            .ok_or("expected audit rows")?;
        let next = audit_rows
            .iter()
            .filter(|v| v["channel_id"] == channel)
            .count()
            + 1;
        let stored = &self.after["chat_audit_log"][audit_rows.len()];
        let hash = stored["after_state"]["_checksum"]
            .as_str()
            .ok_or("missing member audit digest")?;
        if hash.len() != 64 || !hash.bytes().all(|b| b.is_ascii_hexdigit()) {
            return Err("invalid member audit digest".into());
        }
        audit_rows.push(json!({
            "channel_id":channel,"id":next,"occurred_at":self.window.generated(&stored["occurred_at"])?,
            "user_id":self.actor,"ip":null,"action":action,"target_type":"member","target_id":user,
            "before_state":null,"after_state":{"userId":user,"role":role,"_checksum":hash},"notes":null
        }));
        Ok(())
    }

    fn create(&mut self) -> Result<(), BoxError> {
        let f = self.fixture;
        let dm = f.route != "create";
        if dm && self.case == "repeat" {
            let existing = &self.before["chat_channels"][1]["id"];
            if !existing.is_i64() {
                return Err("missing first DM".into());
            }
            self.reply
                .json(REQUEST_ID, 200, &json!({"channelId":existing}), &[])?;
            return Ok(());
        }
        let index = self.before["chat_channels"]
            .as_array()
            .ok_or("expected channels")?
            .len();
        let stored = &self.after["chat_channels"][index];
        let channel = fresh_id(&self.before["chat_channels"], "id", &stored["id"])?;
        self.reply.json(
            REQUEST_ID,
            if dm { 200 } else { 201 },
            &json!({"channelId":channel}),
            &[],
        )?;
        // Both the seed and the new row receive the same defaults, except
        // for the supplied name, topic, visibility, kind, actor and DM keys.
        let mut new = self.before["chat_channels"][0].clone();
        new["id"] = json!(channel);
        new["created_at"] = self.window.generated(&stored["created_at"])?;
        new["created_by"] = json!(self.actor);
        let mut people = [f.user, f.other];
        people.sort();
        if dm {
            new["visibility"] = json!("public");
            new["kind"] = json!("dm");
            new["name"] = Value::Null;
        }
        match f.route {
            "create" => {
                new["name"] = json!("chat2-created");
                new["topic"] = json!("fixture topic");
                self.membership(channel, self.actor, "owner", "member.add")?;
                self.channel_audit(
                    "chat_channel_create",
                    channel,
                    Value::Null,
                    json!({
                    "name":"chat2-created","topic":"fixture topic","visibility":"private"}),
                );
            }
            "dm" => {
                new["member_key"] = json!(format!("{}:{}", people[0], people[1]));
                for member in people {
                    self.membership(channel, member, "member", "member.add")?;
                }
                self.channel_audit(
                    "chat_dm_open",
                    channel,
                    Value::Null,
                    json!({"kind":"dm","member_count":2}),
                );
            }
            "federated_dm" => {
                // #295 opens the room under the app role. Both endpoints
                // derive the DM key from sorted, lowercase addresses.
                let local = self.before["mailboxes"]
                    .as_array()
                    .ok_or("mailboxes")?
                    .iter()
                    .find(|m| m["user_id"] == self.actor)
                    .and_then(|m| m["email"].as_str())
                    .ok_or("actor email")?;
                let remote = format!("remote@{PEER}");
                let mut addresses = [local.to_lowercase(), remote.clone()];
                addresses.sort();
                new["federated_peer_domain"] = json!(PEER);
                new["federated_remote_id"] = json!(remote);
                new["federated_local_key"] = json!(format!(
                    "{:x}",
                    Sha256::digest(addresses.join(":").as_bytes())
                ));
                append(
                    &mut self.before["chat_channel_members"],
                    json!({
                        "channel_id":channel,"user_id":self.actor,"role":"owner",
                        "joined_at":new["created_at"],"last_read_seq":0,"notif_level":"all",
                        "can_post":null,"history_floor_seq":null
                    }),
                )?;
            }
            _ => return Err("unhandled channel creation".into()),
        }
        append(&mut self.before["chat_channels"], new)
    }

    fn channel_audit(&mut self, action: &str, channel: i64, old: Value, new: Value) {
        let mut row = audit(Some(self.actor), action, "chat_channel", Some(channel));
        row["before_state"] = old;
        row["after_state"] = new;
        self.effects.audits.push(row);
    }

    pub(super) fn members(&mut self) -> Result<(), BoxError> {
        let f = self.fixture;
        let channel = f.channel;
        let command = match (f.route, self.case) {
            ("create", "success" | "repeat" | "foreign") => "chat_channel_create",
            ("dm", "success" | "repeat" | "foreign") => "chat_dm_open",
            ("federated_dm", "success" | "repeat" | "foreign") => "federation_dm_ensure",
            ("typing", "success" | "repeat" | "federation_native") => "chat_typing_signal",
            ("mark_read", "success" | "repeat") => "chat_mark_read",
            ("notif", "success" | "repeat") => "chat_member_set_notif",
            ("update", "success" | "repeat") => "chat_channel_update",
            ("remove_member", "success" | "repeat") => "chat_member_remove",
            ("add_member", "success" | "repeat") => "chat_member_add",
            ("join", "success" | "repeat" | "public_join") => "chat_channel_join",
            _ => {
                return Err(
                    format!("unhandled membership operation {} {}", f.route, self.case).into(),
                )
            }
        };
        self.effects.commands.push(command);
        if matches!(f.route, "create" | "dm" | "federated_dm") {
            return self.create();
        }
        self.reply.api(REQUEST_ID, 204, None, &[])?;
        let bell = format!("channel:{channel}:0");
        match f.route {
            "typing" => self
                .effects
                .typing
                .push(json!({"channelId":channel,"event":"typing","seq":null,"messageId":null})),
            "mark_read" => {
                // seq=35 is clamped to the empty channel's high-water mark.
                self.effects
                    .owner_events
                    .push(json!({"event":"read","channelId":channel,"userId":self.actor,"seq":0}));
            }
            "notif" => {
                let member = check::row_mut(
                    &mut self.before["chat_channel_members"],
                    "user_id",
                    &json!(self.actor),
                )?;
                member["notif_level"] = json!("mentions");
            }
            "update" => {
                let current = &mut self.before["chat_channels"][0];
                let updated = json!({"name":"chat2-renamed","topic":"updated topic","is_archived":false,
                    "post_permission":"admins","broadcast_permission":"all"});
                let mut old = json!({});
                for (key, value) in updated.as_object().unwrap() {
                    old[key] = current[key].clone();
                    current[key] = value.clone();
                }
                self.channel_audit(command, channel, old, updated);
                self.effects.sync.push(bell);
            }
            "join" if self.case != "public_join" => {}
            "join" | "add_member" | "remove_member" if self.case == "repeat" => {}
            "join" | "add_member" => {
                let action = if f.route == "join" {
                    "member.join"
                } else {
                    "member.add"
                };
                self.membership(channel, f.other, "member", action)?;
                self.channel_audit(
                    command,
                    channel,
                    Value::Null,
                    json!({"userId":f.other,"role":"member"}),
                );
                self.effects.sync.push(bell);
            }
            "remove_member" => {
                self.membership(channel, f.other, "member", "member.remove")?;
                self.channel_audit(
                    command,
                    channel,
                    json!({"userId":f.other,"role":"member"}),
                    Value::Null,
                );
                let row = &self.after["scope_revocations"][0];
                let id = fresh_id(&self.before["scope_revocations"], "id", &row["id"])?;
                append(
                    &mut self.before["scope_revocations"],
                    json!({
                        "id":id,"occurred_at":self.window.generated(&row["occurred_at"])?,
                        "user_id":f.other,"scope_kind":"channel","scope_id":channel,
                        "subtree_anchor_id":null,"reason":"member_removed"
                    }),
                )?;
                self.effects.revoked.push(id.to_string());
                self.effects.sync.push(bell);
            }
            _ => return Err("unhandled membership receipt".into()),
        }
        Ok(())
    }
}
