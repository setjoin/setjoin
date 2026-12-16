//! Responses without a committed change. Each successful write is checked
//! with the database changes that supply its generated IDs.
use super::*;

impl Fixture<'_> {
    fn problem(&self, case: &str) -> Option<Value> {
        let path = self
            .path
            .trim_start_matches("/api")
            .split('?')
            .next()
            .unwrap();
        let invalid = |detail| Some(check::problem(400, path, detail));
        let chat = |status, slug, code, detail| {
            Some(chat_contract::chat_problem(
                status, path, slug, code, detail,
            ))
        };
        let forbidden = |code| chat(403, "forbidden", code, "forbidden");
        let unprocessable = |code| chat(422, "invalid-arguments", code, "unprocessable");
        let typed = |status, kind: &str, detail| {
            let mut v = check::problem(status, path, detail);
            v["type"] = json!(format!("https://setjoin.com/{kind}"));
            Some(v)
        };
        match (self.route, case) {
            (_, "chat_disabled" | "drive_disabled" | "disabled" | "no_domain") => {
                Some(check::problem(404, "", "not found"))
            }
            ("send", "body_cap") => typed(
                413,
                "errors/too-large",
                "request body exceeds the allowed size",
            ),
            (
                "send",
                "bad_json" | "extra_identity" | "folded" | "ambiguous" | "duplicate"
                | "duplicate_payload" | "null_mention" | "raw_attachment" | "raw_payload",
            ) => typed(400, "errors/invalid-json", "invalid JSON body"),
            ("preview", "empty_email") => {
                typed(400, "problems/chat/invalid-arguments", "email is required")
            }
            ("preview", "preview_unknown" | "trailing")
            | ("update", "ambiguous_patch")
            | ("create", "unknown")
            | ("poll", "null_option")
            | ("schedule", "invalid_fire")
            | ("create" | "dm" | "federated_dm", "invalid")
            | (_, "bad_json" | "extra_identity") => invalid("invalid JSON"),
            (
                "mark_read" | "notif" | "update" | "add_member" | "federation_invite"
                | "federation_remove",
                "invalid",
            ) => invalid("invalid id"),
            ("browse" | "conversations", "invalid") => None,
            (_, "invalid") => invalid("invalid channel id"),
            ("remove_member", "invalid_user") => invalid("invalid user id"),
            ("send", "invalid_attachments") => invalid("invalid attachments"),
            ("send", "invalid_msg_type" | "url_invalid_type") => invalid("invalid msgType"),
            ("federated_dm", "empty_remote") => invalid("remoteAddr is required"),
            ("messages", "bad_before") => invalid("invalid beforeSeq"),
            ("messages", "bad_limit") => invalid("invalid limit"),
            ("messages", "bad_around") => invalid("invalid aroundSeq"),
            ("changes", "negative_since" | "duplicate_since") => invalid("invalid since"),
            ("changes", "zero_limit") => invalid("invalid limit"),
            ("since", "bad_seq") => invalid("invalid seq"),
            ("join", "foreign") => chat(404, "not-found", "BZ170", "notFound"),
            ("preview" | "add_member" | "remove_member" | "update", "foreign") => {
                forbidden("BZ161")
            }
            ("federation_invite" | "federation_remove", "foreign")
            | ("federation_remove", "repeat") => forbidden("BZ211"),
            (
                "mention_search" | "pins" | "readers" | "messages" | "since" | "changes" | "typing"
                | "mark_read" | "notif" | "space" | "poll" | "schedule" | "federation_bind"
                | "federation_roster",
                "foreign",
            )
            | ("roster", "foreign" | "foreign_language")
            | ("send", "foreign" | "foreign_url") => forbidden("BZ163"),
            ("create", "invalid_name") | ("dm", "empty_dm") => unprocessable("BZ162"),
            ("send", "empty_body") => unprocessable("BZ168"),
            ("send", "attachment_shape") => {
                chat(400, "invalid-arguments", "BZ172", "invalidArguments")
            }
            ("schedule", "missing_fire") => unprocessable("BZ179"),
            ("poll", "bad_options") => unprocessable("BZ177"),
            ("federation_bind", "repeat") => unprocessable("BZ209"),
            ("conversations", "query_fault") | ("poll", "invalid_closes") => {
                Some(check::problem(500, path, "request failed"))
            }
            ("send", "commit-before" | "commit-after") => {
                Some(check::problem(503, path, "chat command outcome unknown"))
            }
            _ => None,
        }
    }

    pub(super) fn read_or_refused(
        &self,
        case: &str,
        reply: &Reply,
        before: &Value,
    ) -> Result<bool, BoxError> {
        if let Some(error) = self.problem(case) {
            let status = error["status"].as_u64().ok_or("problem status")? as u16;
            let mut extra = Vec::new();
            if error["instance"] != "" {
                let language = if case == "foreign_language" {
                    "zh-CN"
                } else {
                    "en"
                };
                extra.push(("content-language", language));
            }
            reply.json(REQUEST_ID, status, &error, &extra)?;
            return Ok(true);
        }
        let channel = self.channel;
        let user = self.user;
        let mut extra = Vec::new();
        let value = match (self.route, case) {
            ("browse" | "conversations", "invalid") => {
                reply.api(REQUEST_ID, 404, Some("text/plain; charset=utf-8"), &[])?;
                if reply.bytes != b"404 page not found\n" {
                    return Err("wrong unmatched route response".into());
                }
                return Ok(true);
            }
            ("browse", "public") => {
                json!([{"channelId":channel,"name":"chat2-fixture","topic":null,"memberCount":1,"joined":true}])
            }
            ("browse", "success" | "foreign") | ("pins" | "messages", "success") => json!([]),
            ("conversations", "foreign") => json!({"attachmentsEnabled":true,"conversations":[]}),
            ("conversations", "success" | "committed") => {
                let count = usize::from(case == "committed");
                let preview = (count == 1).then(|| {
                    json!({
                        "authorId":user, "snippet":"https://example.test/path", "msgType":"text",
                        "createdAt":before["chat_messages"][0]["created_at"]
                    })
                });
                json!({"attachmentsEnabled":true,"conversations":[{
                    "channelId":channel,"kind":"channel","name":"chat2-fixture","topic":null,"changeSeq":count,
                    "lastReadSeq":0,"classification":"regular","retentionDays":null,"notifLevel":"all",
                    "postPermission":"all","broadcastPermission":"admins","federatedPeerDomain":null,
                    "federatedRemoteId":null,"federatedRoomId":null,"isFederatedRoomHub":false,
                    "federatedRoomRemoved":false,"spaceId":null,"meetingId":null,"hasExternalMembers":false,
                    "unreadCount":count,"hasMention":false,"lastMessagePreview":preview,"memberIds":[user]
                }]})
            }
            ("roster" | "mention_search", "success") => {
                let mut member = json!({"userId":user,"displayName":"chat2-actor","avatarSha256":null,"external":false,"removed":false});
                if self.route == "roster" {
                    member["role"] = json!("owner");
                }
                json!([member])
            }
            ("readers", "success") => json!([{"userId":user,"lastReadSeq":0}]),
            ("changes", "success") => json!({"channelId":channel,"oldState":"0","newState":"0",
                "hasMoreChanges":false,"changes":[],"tombstoneFloorExceeded":false}),
            ("since", "success") => {
                extra.push(("x-setjoin-chat-cursor", "0"));
                json!([])
            }
            ("preview", "success") => json!({"kind":"inviteRequired"}),
            ("federation_roster", "success") => json!({
                "roomId":ROOM,"hubDomain":"chat2.test","isHub":true,"removedAt":null,
                "members":[{"domain":PEER,"state":"active","invitedAt":before["federation_room_members"][0]["invited_at"],
                    "parkedReason":null,"depthWarn":false}]
            }),
            _ => return Ok(false),
        };
        reply.json(REQUEST_ID, 200, &value, &extra)?;
        Ok(true)
    }
}
