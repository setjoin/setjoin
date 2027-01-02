//! Sending, scheduling, poll creation and detached URL enrichment.
use super::*;
use chat_contract::{append, fresh_id};
use std::time::{Duration, Instant};

impl Fixture<'_> {
    pub(super) async fn before_observation(
        &self,
        case: &str,
        before: &Value,
    ) -> Result<(), BoxError> {
        match case {
            "url_cached" | "url_repeat" | "other_url" => {
                let count = before["chat_messages"]
                    .as_array()
                    .ok_or("message list")?
                    .len() as i64;
                let found=tokio::time::timeout(Duration::from_secs(10),async {
                    loop {
                        let applied:bool=self.owner.query_one(
                            "SELECT EXISTS(SELECT 1
                             FROM chat_messages WHERE channel_id=$1
                             AND seq=$2 AND payload->'preview'->>'appliedBy'='chat_message_unfurl_apply')",
                            &[&self.channel,&(count+1)]).await?.get(0);
                        if applied {return Ok::<_,BoxError>(());}
                        tokio::time::sleep(Duration::from_millis(50)).await;
                    }
                }).await;
                found.map_err(|_| "cached preview missing")??;
            }
            "url_claim" | "url_raw_query" => {
                let hash = self.hash.ok_or("missing preview fixture key")?;
                let found=tokio::time::timeout(Duration::from_secs(18),async{
                    loop {
                        let failed:bool=self.owner.query_one(
                            "SELECT EXISTS(SELECT 1 FROM chat_link_previews WHERE url_hash=$1 AND status='error')",
                            &[&hash]).await?.get(0);
                        if failed{return Ok::<_,BoxError>(());}
                        tokio::time::sleep(Duration::from_millis(50)).await;
                    }
                }).await;
                found.map_err(|_| "missing failed fetch")??;
            }
            _ => {}
        }
        Ok(())
    }

    async fn budget_call(
        &self,
        case: &str,
        body: &str,
        actor: i64,
        subscriptions: Subscriptions,
    ) -> Result<Subscriptions, BoxError> {
        let next = self
            .call_observed(case, body, actor, Some(subscriptions))
            .await?
            .ok_or("missing notification subscriptions after send")?;
        next.check(&self.channels())?;
        Ok(next)
    }

    pub(super) async fn budget(&self, body: &str) -> Result<(), BoxError> {
        // Start near the minute boundary so both the SQL counter and the
        // detached worker can be checked inside one admission window.
        loop {
            let remaining: f64 = self
                .owner
                .query_one(
                    "SELECT (60-EXTRACT(SECOND FROM clock_timestamp()))::float8",
                    &[],
                )
                .await?
                .get(0);
            if remaining > 58.0 {
                break;
            }
            tokio::time::sleep(Duration::from_secs_f64(remaining + 0.3)).await;
        }
        // Keep real LISTEN sessions for this burst. Each request still opens
        // a fresh observation window and drains every channel separately.
        let channels = self.channels();
        let mut subscriptions = Subscriptions::open(self.db, &channels).await?;
        subscriptions.check(&channels)?;
        let start = Instant::now();
        for _ in 0..30 {
            subscriptions = self
                .budget_call(
                    "primer",
                    r#"{"body":"budget primer"}"#,
                    self.user,
                    subscriptions,
                )
                .await?;
        }
        subscriptions = self
            .budget_call("url_budget", body, self.user, subscriptions)
            .await?;
        if start.elapsed() >= Duration::from_secs(60) {
            return Err("URL admission window expired".into());
        }
        let count: i32 = self
            .owner
            .query_one(
                "SELECT sent_count FROM chat_send_counters WHERE user_id=$1",
                &[&self.user],
            )
            .await?
            .get(0);
        if count != 31 {
            return Err("budget calls crossed SQL send windows".into());
        }
        self.budget_call("other_url", body, self.other, subscriptions)
            .await
            .map(drop)
    }
}

impl Call<'_> {
    pub(super) fn schedule(&mut self) -> Result<(), BoxError> {
        if !matches!(self.case, "success" | "repeat") {
            return Err("unhandled scheduled message".into());
        }
        let actions = &mut self.before["scheduled_actions"];
        let previous = actions.as_array().ok_or("scheduled actions")?;
        let row = &self.after["scheduled_actions"][previous.len()];
        let uuid = row["id"].as_str().ok_or("missing action ID")?;
        if setjoin_contracts::ids::parse_nonzero_uuid(uuid).as_deref() != Some(uuid)
            || previous.iter().any(|r| r["id"] == uuid)
        {
            return Err("invalid or reused scheduled action ID".into());
        }
        self.reply
            .json(REQUEST_ID, 201, &json!({"actionId":uuid}), &[])?;
        let created = self.window.generated(&row["created_at"])?;
        append(
            actions,
            json!({
                "id":uuid,"action_kind":"chat_send","fire_at":"2099-01-01T00:00:00+00:00",
                "payload":{"userId":self.actor,"channelId":self.fixture.channel,"body":"scheduled fixture",
                    "parentId":null,"mentions":[],"broadcast":null},
                "status":"pending","attempts":0,"locked_until":null,"locked_by":null,"last_error":null,
                "dedup_key":uuid,"mailbox_id":null,"created_at":created,"updated_at":created,
                "send_handed_off_at":null
            }),
        )?;
        Ok(())
    }

    fn add_poll(&mut self, message: i64, at: &Value) -> Result<i64, BoxError> {
        let polls = &mut self.before["chat_polls"];
        let index = polls.as_array().ok_or("polls")?.len();
        let poll = fresh_id(polls, "id", &self.after["chat_polls"][index]["id"])?;
        append(
            polls,
            json!({
                "id":poll,"channel_id":self.fixture.channel,"message_id":message,"question":"fixture poll","multi":false,
                "closes_at":null,"created_by":self.actor,"created_at":at
            }),
        )?;
        let options = &mut self.before["chat_poll_options"];
        for (ordinal, label) in [(1, "yes"), (2, "no")] {
            let i = options.as_array().ok_or("options")?.len();
            let id = fresh_id(options, "id", &self.after["chat_poll_options"][i]["id"])?;
            append(
                options,
                json!({"id":id,"poll_id":poll,"ordinal":ordinal,"label":label}),
            )?;
        }
        Ok(poll)
    }

    fn count_send(&mut self, at: &Value) -> Result<(), BoxError> {
        let t: jiff::Timestamp = at.as_str().ok_or("send time")?.parse()?;
        let minute = jiff::Timestamp::from_second(t.as_second() / 60 * 60)?
            .to_string()
            .replace('Z', "+00:00");
        let rows = self.before["chat_send_counters"]
            .as_array_mut()
            .ok_or("send counters")?;
        if let Some(row) = rows.iter_mut().find(|v| v["user_id"] == self.actor) {
            let count = if row["window_start"] == minute {
                row["sent_count"].as_u64().ok_or("send count")? + 1
            } else {
                1
            };
            row["sent_count"] = json!(count);
            row["window_start"] = json!(minute);
        } else {
            rows.push(json!({"user_id":self.actor,"window_start":minute,"sent_count":1}));
        }
        Ok(())
    }

    pub(super) async fn send(&mut self) -> Result<(), BoxError> {
        let f = self.fixture;
        let channel = f.channel;
        let index = self.before["chat_messages"]
            .as_array()
            .ok_or("expected messages")?
            .len();
        let seq = index + 1;
        let row = &self.after["chat_messages"][index];
        let message = fresh_id(&self.before["chat_messages"], "id", &row["id"])?;
        let push = fresh_id(
            &self.before["chat_push_intents"],
            "id",
            &self.after["chat_push_intents"][index]["id"],
        )?;
        let at = self
            .window
            .generated(&self.after["chat_changes"][index]["created_at"])?;
        let mut response = json!({"messageId":message,"seq":seq});
        let mut payload = Value::Null;
        let mut kind = "text";
        let body = match (f.route, self.case) {
            ("poll", "success" | "repeat") => {
                let poll = self.add_poll(message, &at)?;
                response["pollId"] = json!(poll);
                payload = json!({"pollId":poll});
                kind = "poll";
                "fixture poll"
            }
            ("send", "success" | "repeat") => "fixture hello",
            ("send", "primer") => "budget primer",
            ("send", "url_claim") => "https://chat4-unfurl.invalid/article",
            ("send", "url_raw_query") => "https://chat4-unfurl.invalid/article?q=%zz",
            ("send", "url_malformed") => "https://chat4-unfurl.invalid/%zz",
            (
                "send",
                "url_native" | "url_cached" | "url_budget" | "other_url" | "url_repeat"
                | "commit-after",
            ) => "https://example.test/path",
            ("send", "raw_object") => {
                // Verify decimal precision independently of Value's floating point representation.
                let number: String = f
                    .owner
                    .query_one(
                        "SELECT payload#>>'{nested,0,wide}'
                         FROM chat_messages WHERE channel_id=$1
                         AND author_id=$2 AND id=$3",
                        &[&channel, &self.actor, &message],
                    )
                    .await?
                    .get(0);
                if number != "1234567890123456789012345678901234567890" {
                    return Err("raw payload number changed".into());
                }
                payload = serde_json::from_str(
                    r#"{"nested":[{"quote":"},\"","html":"<>&","wide":1234567890123456789012345678901234567890}]}"#,
                )?;
                kind = "question";
                "<b>&"
            }
            _ => return Err("unhandled committed message".into()),
        };
        if self.case != "commit-after" {
            self.reply.json(REQUEST_ID, 201, &response, &[])?;
        }
        self.effects.sync.push(format!("channel:{channel}:{seq}"));
        match self.case {
            "url_cached" | "url_repeat" | "other_url" => {
                payload = json!({"preview":{"url":body,"title":"Cached URL title","description":"Cached URL description",
                    "imageSha256":null,"appliedBy":"chat_message_unfurl_apply"}});
                self.effects.sync.push(format!("channel:{channel}:0"));
            }
            "url_claim" | "url_raw_query" => {
                let fetched = self
                    .window
                    .generated(&self.after["previews"][0]["fetched_at"])?;
                append(
                    &mut self.before["previews"],
                    json!({
                        "url_hash":f.hash,"url":body,"title":null,"description":null,"image_blob_sha256":null,
                        "status":"error","fetched_at":fetched
                    }),
                )?;
            }
            _ => {}
        }
        self.count_send(&at)?;
        self.before["chat_channels"][0]["change_seq"] = json!(seq);
        append(
            &mut self.before["chat_changes"],
            json!({
                "channel_id":channel,"change_seq":seq,"message_id":message,"op":"created","created_at":at
            }),
        )?;
        let search: String = f
            .owner
            .query_one("SELECT to_tsvector('simple',$1)::text", &[&body])
            .await?
            .get(0);
        let created = self.window.generated(&row["created_at"])?;
        append(
            &mut self.before["chat_messages"],
            json!({
                "id":message,"channel_id":channel,"seq":seq,"author_id":self.actor,"parent_message_id":null,
                "msg_type":kind,"body":body,"broadcast":null,"payload":payload,"search_tsv":search,
                "created_at":created,"edited_at":null,"deleted_at":null,"federated_sender_addr":null,
                "delivered_at":null,"federated_stanza_id":null,"spam_quarantined":false,"spam_reason":null,
                "federated_origin_domain":null
            }),
        )?;
        append(
            &mut self.before["chat_push_intents"],
            json!({
                "id":push,"channel_id":channel,"message_id":message,"sender_user_id":self.actor,
                "status":"pending","attempts":0,"next_attempt_at":at,"last_error":null,"created_at":at
            }),
        )?;
        Ok(())
    }
}
