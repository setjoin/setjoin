//! Read the two principals' entire affected rows. Reads and refusals must
//! preserve every column, including journal entries and audit-chain links.
use super::*;

impl Fixture<'_> {
    pub(super) async fn snapshot(&self) -> Result<Value, BoxError> {
        let mut state = serde_json::Map::new();
        state.insert(
            "settings".into(),
            chat_contract::ComplianceSettings::snapshot(self.owner).await?,
        );
        let users = &[self.user, self.other][..];
        let channel = "channel_id IN (SELECT id FROM chat_channels WHERE created_by=ANY($1))";
        let drive = "space_id IN (
            SELECT id FROM drive_spaces WHERE chat_channel_id IN (
                SELECT id FROM chat_channels WHERE created_by=ANY($1)
            )
        )";
        let mentions = "message_id IN (
            SELECT id FROM chat_messages WHERE channel_id IN (
                SELECT id FROM chat_channels WHERE created_by=ANY($1)
            )
        )";
        let space = "chat_channel_id IN (SELECT id FROM chat_channels WHERE created_by=ANY($1))";
        let poll = "poll_id IN (SELECT id FROM chat_polls WHERE created_by=ANY($1))";
        let room =
            "room_id IN (SELECT federated_room_id FROM chat_channels WHERE created_by=ANY($1))";
        let scheduled = "action_kind='chat_send' AND payload->>'userId'=ANY($1::bigint[]::text[])";
        for (table, predicate, order) in [
            ("chat_channels", "created_by=ANY($1)", "id"),
            ("chat_channel_members", channel, "channel_id,user_id"),
            ("chat_messages", channel, "id"),
            ("chat_audit_log", channel, "channel_id,id"),
            ("chat_send_counters", "user_id=ANY($1)", "user_id"),
            ("chat_push_intents", "sender_user_id=ANY($1)", "id"),
            ("chat_polls", "created_by=ANY($1)", "id"),
            ("scheduled_actions", scheduled, "created_at,id"),
            ("drive_spaces", space, "id"),
            ("drive_changes", drive, "space_id,seq"),
            ("drive_audit_log", drive, "space_id,id"),
            ("drive_acl_generations", drive, "space_id"),
            ("drive_space_members", drive, "space_id,user_id"),
            ("chat_mentions", mentions, "message_id,mentioned_user_id"),
            ("chat_message_attachments", channel, "id"),
            ("chat_poll_options", poll, "poll_id,ordinal"),
            ("chat_poll_votes", poll, "poll_id,option_id,user_id"),
            ("federation_rooms", channel, "room_id"),
            ("federation_room_members", room, "room_id,member_domain"),
            ("chat_changes", channel, "channel_id,change_seq"),
            ("mailboxes", "user_id=ANY($1)", "id"),
            ("scope_revocations", "user_id=ANY($1)", "id"),
        ] {
            let query = format!(
                "SELECT to_jsonb(t)::text FROM {table} t WHERE {predicate} ORDER BY {order}"
            );
            state.insert(
                table.into(),
                chat_contract::rows(self.owner, &query, &[&users]).await?,
            );
        }
        for (table, order) in [
            ("federation_peers", "peer_domain"),
            ("federation_outbox", "peer_seq"),
        ] {
            let query = format!(
                "SELECT to_jsonb(t)::text FROM {table} t WHERE peer_domain=$1 ORDER BY {order}"
            );
            state.insert(
                table.into(),
                chat_contract::rows(self.owner, &query, &[&PEER]).await?,
            );
        }
        if let Some(hash) = self.hash {
            state.insert(
                "previews".into(),
                chat_contract::rows(
                    self.owner,
                    "SELECT to_jsonb(p)::text FROM chat_link_previews p WHERE url_hash=$1",
                    &[&hash],
                )
                .await?,
            );
        }
        Ok(state.into())
    }
}

/// The notification contract is per committed call. A repeated operation
/// can legitimately suppress an audit and a wakeup while leaving a receipt.
#[derive(Default)]
pub(super) struct Effects {
    pub(super) commands: Vec<&'static str>,
    pub(super) audits: Vec<Value>,
    pub(super) sync: Vec<String>,
    pub(super) work: Vec<String>,
    pub(super) revoked: Vec<String>,
    pub(super) outbox: Vec<Value>,
    pub(super) drive: Vec<Value>,
    pub(super) typing: Vec<Value>,
    pub(super) owner_events: Vec<Value>,
}

impl Effects {
    pub(super) async fn verify(
        self,
        fixture: &Fixture<'_>,
        mut window: Window,
        before: &mut Value,
        after: &Value,
    ) -> Result<(), BoxError> {
        let owner = fixture.owner;
        check::same("channel state", before, after)?;
        window.audit(owner, &self.audits).await?;
        for row in after["chat_channels"]
            .as_array()
            .ok_or("expected channels")?
        {
            let channel = row["id"].as_i64().ok_or("missing channel id")?;
            chat_contract::verify_chain(owner, channel, true).await?;
        }
        for (channel, wanted) in [
            ("sync", self.sync),
            ("work", self.work),
            ("scope_revoked", self.revoked),
        ] {
            let got = window.drain(owner, channel).await?;
            if got != wanted {
                return Err(format!(
                    "unexpected {channel} events, expected {} got {}",
                    wanted.len(),
                    got.len()
                )
                .into());
            }
        }
        for space in after["drive_spaces"]
            .as_array()
            .ok_or("expected Drive spaces")?
        {
            let id = space["id"].as_i64().ok_or("missing space id")?;
            let valid:bool=owner.query_one(
                "SELECT count(*)=1 AND bool_and(valid IS TRUE) FROM verify_drive_audit_chain($1)",
                &[&id]).await?.get(0);
            if !valid {
                return Err("invalid Drive audit chain".into());
            }
        }
        let outbox = format!("federation_outbox:{PEER}");
        let account = format!("chat:{}", fixture.user);
        for (channel, wanted) in [
            ("chat_ephemeral", self.typing),
            ("drive", self.drive),
            (outbox.as_str(), self.outbox),
            (account.as_str(), self.owner_events),
        ] {
            let got = window
                .drain(owner, channel)
                .await?
                .into_iter()
                .map(|s| serde_json::from_str::<Value>(&s))
                .collect::<Result<Vec<_>, _>>()?;
            check::same(channel, &json!(wanted), &json!(got))?;
        }
        window.quiet(owner).await
    }
}
