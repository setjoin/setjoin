//! Room membership also mutates the outbox and the per-peer sequence.
//! Correlate the generated room and stanza IDs across HTTP, audit and SQL.
use super::*;
use chat_contract::{append, audit, fresh_id};

fn uuid_suffix(value: &Value, prefix: &str) -> Result<String, BoxError> {
    let id = value.as_str().ok_or("missing stanza identifier")?;
    let uuid = id.strip_prefix(prefix).ok_or("incorrect stanza prefix")?;
    if setjoin_contracts::ids::parse_nonzero_uuid(uuid).as_deref() != Some(uuid) {
        return Err("invalid stanza UUID".into());
    }
    Ok(id.to_owned())
}

impl Call<'_> {
    pub(super) fn federation(&mut self) -> Result<(), BoxError> {
        let channel = self.fixture.channel;
        let (command, action, room, data) = match (self.fixture.route, self.case) {
            ("federation_bind", "success") => {
                let stored = &self.after["federation_rooms"][0];
                let room = stored["room_id"].as_str().ok_or("no room created")?;
                let uuid = room
                    .strip_suffix("@chat2.test")
                    .ok_or("incorrect room domain")?;
                if setjoin_contracts::ids::parse_nonzero_uuid(uuid).as_deref() != Some(uuid) {
                    return Err("invalid room UUID".into());
                }
                self.reply
                    .json(REQUEST_ID, 200, &json!({"roomId":room}), &[])?;
                self.before["chat_channels"][0]["federated_room_id"] = json!(room);
                append(
                    &mut self.before["federation_rooms"],
                    json!({
                        "room_id":room,"channel_id":channel,"hub_domain":"chat2.test",
                        "created_at":self.window.generated(&stored["created_at"])?
                    }),
                )?;
                (
                    "federation_room_create",
                    "federation.room_create",
                    room,
                    json!({"roomId":room,"channelId":channel}),
                )
            }
            ("federation_invite", "success" | "repeat") | ("federation_remove", "success") => {
                self.reply.api(REQUEST_ID, 204, None, &[])?;
                let invite = self.fixture.route == "federation_invite";
                let op = if invite { "invite" } else { "remove" };
                let index = self.before["federation_outbox"]
                    .as_array()
                    .ok_or("outbox")?
                    .len();
                let seq = index + 1;
                let stored = &self.after["federation_outbox"][index];
                let at = self.window.generated(&stored["created_at"])?;
                let stanza = uuid_suffix(&stored["stanza_id"], &format!("{ROOM}:{op}:"))?;
                if self.before["federation_outbox"]
                    .as_array()
                    .unwrap()
                    .iter()
                    .any(|r| r["stanza_id"] == stanza)
                {
                    return Err("repeated stanza id".into());
                }
                let payload = if invite {
                    if self.case == "success" {
                        append(
                            &mut self.before["federation_room_members"],
                            json!({
                                "room_id":ROOM,"member_domain":PEER,"invited_at":at,"parked_at":null,"parked_reason":null,
                                "left_at":null,"left_reason":null,"coverage_epochs":[]
                            }),
                        )?;
                    }
                    json!({"op":op,"roomId":ROOM,"hubDomain":"chat2.test","title":"chat2-fixture",
                        "contactAddr":format!("remote@{PEER}"),"roster":[{"domain":PEER,"state":"active"}]})
                } else {
                    let member = &mut self.before["federation_room_members"][0];
                    member["left_at"] = at.clone();
                    member["left_reason"] = json!("removed");
                    member["coverage_epochs"] = json!([{"parkedAt":at,"reason":"removed"}]);
                    json!({"op":op,"roomId":ROOM})
                };
                let peers = &mut self.before["federation_peers"];
                if index == 0 {
                    append(
                        peers,
                        json!({"peer_domain":PEER,"created_at":at,"updated_at":at,"last_seq":1,"last_acked_seq":0}),
                    )?;
                } else {
                    peers[0]["last_seq"] = json!(seq);
                    peers[0]["updated_at"] = at.clone();
                }
                append(
                    &mut self.before["federation_outbox"],
                    json!({
                        "peer_domain":PEER,"peer_seq":seq,"stanza_id":stanza,"content_type":"application/x-setjoin-room",
                        "payload":payload,"created_at":at,"acked_at":null
                    }),
                )?;
                self.effects
                    .outbox
                    .push(json!({"peerDomain":PEER,"peerSeq":seq}));
                let (command, action) = if invite {
                    ("federation_room_invite", "federation.room_invite")
                } else {
                    ("federation_room_remove", "federation.room_remove")
                };
                (
                    command,
                    action,
                    ROOM,
                    json!({"roomId":ROOM,"memberDomain":PEER}),
                )
            }
            _ => return Err("unhandled room operation".into()),
        };
        let mut row = audit(Some(self.actor), action, "federation_room", None);
        row["after_state"] = data;
        row["notes"] = json!(room);
        self.effects.audits.push(row);
        self.effects.commands.push(command);
        self.effects.sync.push(format!("channel:{channel}:0"));
        Ok(())
    }

    pub(super) fn space(&mut self) -> Result<(), BoxError> {
        self.effects.commands.push("chat_space_ensure");
        let stored = &self.after["drive_spaces"][0];
        if self.case == "repeat" {
            let first = self.before["drive_spaces"][0]["id"]
                .as_i64()
                .ok_or("missing first space")?;
            return self
                .reply
                .json(REQUEST_ID, 200, &json!({"spaceId":first}), &[]);
        }
        if self.case != "success" {
            return Err("unhandled space creation".into());
        }
        let id = fresh_id(&self.before["drive_spaces"], "id", &stored["id"])?;
        self.reply
            .json(REQUEST_ID, 200, &json!({"spaceId":id}), &[])?;
        let at = self.window.generated(&stored["created_at"])?;
        let channel = self.fixture.channel;
        append(
            &mut self.before["drive_spaces"],
            json!({
                "id":id,"chat_channel_id":channel,"owner_user_id":self.actor,"name":"chat2-fixture",
                "is_personal":false,"classification":"regular","retention_days":null,"worm_mode":null,
                "export_policy":{"upload_max_bytes":104857600},"quota_bytes":null,"used_bytes":0,
                "vault_quota_mb":null,"change_seq":1,"created_at":at,"meeting_id":null,
                "acl_mode":"legacy","acl_protocol_version":1,"acl_irreversible_at":null
            }),
        )?;
        append(
            &mut self.before["drive_changes"],
            json!({"space_id":id,"seq":1,"node_id":0,"op":"space","at":at}),
        )?;
        append(
            &mut self.before["drive_acl_generations"],
            json!({"space_id":id,"epoch":0,"retained_after_cursor":0,"updated_at":at}),
        )?;
        let hash = &self.after["drive_audit_log"][0]["after_state"]["_checksum"];
        if hash.as_str().is_none_or(str::is_empty) {
            return Err("missing Drive audit hash".into());
        }
        append(
            &mut self.before["drive_audit_log"],
            json!({
                "space_id":id,"id":1,"occurred_at":at,"user_id":self.actor,"ip":null,"action":"space.create",
                "target_type":"space","target_id":id,"before_state":null,"notes":null,
                "after_state":{"name":"chat2-fixture","classification":"regular","chatChannelId":channel,"_checksum":hash}
            }),
        )?;
        self.effects.drive.push(json!({"spaceId":id,"seq":1}));
        self.effects.sync.push(format!("space:{id}:1"));
        Ok(())
    }
}
