//! Push delivery and guest digests (#408).
//!
//! Each three-second tick runs these stages before pruning old intents.
//! 1. mail push: claim one `push_intents` row (lease via `next_attempt_at`),
//!    `push_should_notify` gate, payload, device resolution, provider dispatch,
//!    then done / retry-with-backoff / failed;
//! 2. chat push: the same claim shape over `chat_push_intents`, fanned out to
//!    every notify-eligible channel member, always terminal-done after fan-out;
//! 3. guest digest: one per-guest transaction that renders pending
//!    `guest_notification_intents` into a system mail (object store plus
//!    `outbound_queue`) and stamps them, atomically.
//!
//! Both queues and `push_devices` are cross-tenant: worker credential only.
//! Device tokens are decrypted in SQL (`push_decrypt_token`) under the session
//! `app.encryption_key`, so the worker database must carry the audit keys.
//! Provider transports and capability-URL scrubbing live in `setjoin-push`.
use crate::{blob_store::ObjectStore, guest_mail, supervisor::legacy::drain_pending};
use setjoin_pg::{Param, Row, Type, WorkerPool, WorkerTx};
use std::{future::Future, sync::Arc, time::Duration};
use tokio_util::sync::CancellationToken;

pub const NAME: &str = "push-intent-drain";
pub const INTERVAL: Duration = Duration::from_secs(3);
const MAX_ATTEMPTS: i32 = 5;
const LEASE_SECS: f64 = 120.0;
const DIGEST_SEND_TIMEOUT: Duration = Duration::from_secs(30);
const CHAT_REAP_SECS: f64 = 7.0 * 24.0 * 3600.0;
const UNREGISTERED: &str = "push: device token no longer registered";
const PUSH_INTENTS: &str = "push_intents";
const CHAT_INTENTS: &str = "chat_push_intents";
const REVOKE_DEVICES: &str = "UPDATE push_devices SET revoked_at = now()
    WHERE id = ANY($1::bigint[]) AND user_id = $2 AND revoked_at IS NULL";
const DONE: &str = "status='done', next_attempt_at=now(), last_error=NULL";
const FAILED: &str = "status='failed', last_error=$4, next_attempt_at=now()";
const RETRY: &str =
    "status='pending', next_attempt_at=now()+make_interval(secs => $4), last_error=$5";

struct IntentClaim {
    table: &'static str,
    id: i64,
    attempts: i32,
    scope: i64,
}

impl IntentClaim {
    fn update(&self, changes: &'static str) -> (String, Vec<Param<'_>>) {
        let table = self.table;
        let scope = if table == PUSH_INTENTS {
            "mailbox_id"
        } else {
            "channel_id"
        };
        let sql = format!(
            "UPDATE {table} SET {changes} \
             WHERE id=$1 AND attempts=$2 AND {scope}=$3 AND status='pending'"
        );
        let params: Vec<Param<'_>> = vec![
            (&self.id, Type::INT8),
            (&self.attempts, Type::INT4),
            (&self.scope, Type::INT8),
        ];
        (sql, params)
    }
}

fn check_settlement(changed: u64) -> Result<(), String> {
    if changed != 1 {
        return Err("push intent claim lost".to_owned());
    }
    Ok(())
}

/// Guest digests need an object store and a sender address at startup.
pub struct GuestDigest {
    pub store: Arc<dyn ObjectStore>,
    pub from_addr: String,
    pub from_name: String,
    pub webmail_url: String,
}

pub struct PushIntentDrain {
    pool: WorkerPool,
    providers: tokio::sync::Mutex<setjoin_push::Set>,
    digest: Option<GuestDigest>,
}

struct ChatRecipient {
    user: i64,
    channel: i64,
    message: i64,
}

struct Device {
    id: i64,
    provider: String,
    token: String,
}

#[derive(Default)]
struct Outcome {
    any_success: bool,
    retryable: bool,
    last_err: String,
    prune: Vec<i64>,
}

fn warn(message: &str) {
    eprintln!("{message}");
}

impl PushIntentDrain {
    pub fn new(
        pool: WorkerPool,
        providers: setjoin_push::Set,
        digest: Option<GuestDigest>,
    ) -> Self {
        Self {
            pool,
            providers: tokio::sync::Mutex::new(providers),
            digest,
        }
    }

    async fn query_ro(&self, sql: &str, params: &[Param<'_>]) -> Result<Vec<Row>, String> {
        let mut tx = self
            .pool
            .begin_repeatable_read_only()
            .await
            .map_err(|e| e.message)?;
        let rows = match tx.query(sql, params).await {
            Ok(rows) => rows,
            Err(e) => {
                let _ = tx.rollback().await;
                return Err(e.message);
            }
        };
        tx.commit().await.map_err(|e| e.message)?;
        Ok(rows)
    }

    async fn query_rw(&self, sql: &str, params: &[Param<'_>]) -> Result<Vec<Row>, String> {
        let mut tx = self.pool.begin_read_write().await.map_err(|e| e.message)?;
        let rows = match tx.query(sql, params).await {
            Ok(rows) => rows,
            Err(e) => {
                let _ = tx.rollback().await;
                return Err(e.message);
            }
        };
        tx.commit().await.map_err(|e| e.message)?;
        Ok(rows)
    }

    async fn exec_rw(&self, sql: &str, params: &[Param<'_>]) -> Result<u64, String> {
        let mut tx = self.pool.begin_read_write().await.map_err(|e| e.message)?;
        let count = match tx.execute(sql, params).await {
            Ok(n) => n,
            Err(e) => {
                let _ = tx.rollback().await;
                return Err(e.message);
            }
        };
        tx.commit().await.map_err(|e| e.message)?;
        Ok(count)
    }

    pub async fn run_until(&self, stop: impl Future<Output = ()> + Send) {
        let mut ticks = tokio::time::interval_at(tokio::time::Instant::now() + INTERVAL, INTERVAL);
        ticks.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
        tokio::pin!(stop);
        loop {
            tokio::select! {biased; _ = &mut stop => return, _ = ticks.tick() => {}}
            tokio::select! {biased; _ = &mut stop => return, _ = self.tick() => {}}
        }
    }

    /// One tick.
    pub async fn tick(&self) {
        self.tick_until(&CancellationToken::new()).await;
    }

    pub(crate) async fn tick_until(&self, shutdown: &CancellationToken) {
        let mut failed = false;
        if drain_pending(shutdown, || self.process_one())
            .await
            .is_err()
        {
            warn("pushjobs: process failed");
            failed = true;
        }
        // Chat drains after mail within one tick.
        if drain_pending(shutdown, || self.process_one_chat())
            .await
            .is_err()
        {
            warn("pushjobs(chat): process failed");
            failed = true;
        }
        if !shutdown.is_cancelled()
            && !failed
            && self
                .exec_rw(
                    "DELETE FROM chat_push_intents WHERE status IN ('done','failed') AND created_at < now() - make_interval(secs => $1)",
                    &[(&CHAT_REAP_SECS, Type::FLOAT8)],
                )
                .await
                .is_err()
        {
            warn("pushjobs(chat): reap failed");
        }
        if drain_pending(shutdown, || self.drain_guest_digests(shutdown))
            .await
            .is_err()
        {
            warn("pushjobs(guest-digest): drain failed");
            return;
        }
        if !shutdown.is_cancelled() && self.digest.is_some() {
            if self
                .exec_rw(
                    "DELETE FROM guest_notification_intents WHERE sent_at IS NOT NULL AND created_at < now()-interval '7 days'",
                    &[],
                )
                .await
                .is_err()
            {
                warn("pushjobs(guest-digest): reap sent failed");
                return;
            }
            if self
                .exec_rw(
                    "UPDATE guest_notification_intents SET sent_at=now() WHERE sent_at IS NULL AND created_at < now()-interval '7 days'",
                    &[],
                )
                .await
                .is_err()
            {
                warn("pushjobs(guest-digest): reap stale failed");
            }
        }
    }

    // ---- shared claim / outcome statements -------------------------------

    async fn claim(
        &self,
        table: &'static str,
        returning: &'static str,
    ) -> Result<Option<Row>, String> {
        let sql = format!(
            "
		UPDATE {table}
		   SET attempts = attempts + 1,
		       next_attempt_at = now() + make_interval(secs => $1)
		 WHERE id = (
		   SELECT id FROM {table}
		    WHERE status = 'pending' AND next_attempt_at <= now()
		    ORDER BY next_attempt_at
		    FOR UPDATE SKIP LOCKED
		    LIMIT 1
		 )
		 RETURNING {returning}"
        );
        Ok(self
            .query_rw(&sql, &[(&LEASE_SECS, Type::FLOAT8)])
            .await?
            .into_iter()
            .next())
    }

    async fn mark_done(&self, claim: &IntentClaim) -> Result<(), String> {
        let (sql, params) = claim.update(DONE);
        self.exec_rw(&sql, &params).await.and_then(check_settlement)
    }

    /// Capped exponential backoff `min(1 min * 2^attempts, 1 h)`; failed once
    /// attempts are exhausted. `attempts` was already incremented by the claim.
    async fn retry_or_fail(&self, claim: &IntentClaim, message: &str) -> Result<(), String> {
        let failed = claim.attempts >= MAX_ATTEMPTS;
        let (sql, mut params) = claim.update(if failed { FAILED } else { RETRY });
        let backoff = (60u64 << claim.attempts.clamp(1, 6)).min(3600) as f64;
        if !failed {
            params.push((&backoff, Type::FLOAT8));
        }
        params.push((&message, Type::TEXT));
        self.exec_rw(&sql, &params).await.and_then(check_settlement)
    }

    /// Unrevoked devices of one user, token
    /// decrypted in SQL; unreadable rows are skipped (counted, never logged
    /// with contents), empty tokens are dropped.
    async fn resolve_devices(&self, user: i64) -> Result<Vec<Device>, String> {
        let rows = self
            .query_ro(
                "
		SELECT id, push_provider, push_decrypt_token(push_token_enc)
		  FROM push_devices
		 WHERE user_id = $1 AND revoked_at IS NULL",
                &[(&user, Type::INT8)],
            )
            .await
            .map_err(|e| format!("resolve push devices: {e}"))?;
        let mut out = Vec::new();
        let mut undecryptable = 0;
        for row in rows {
            let (Ok(id), Ok(provider), Ok(token)) = (
                row.try_get::<_, i64>(0),
                row.try_get::<_, String>(1),
                row.try_get::<_, Option<String>>(2),
            ) else {
                undecryptable += 1;
                continue;
            };
            match token {
                None => undecryptable += 1,
                Some(token) if token.is_empty() => {}
                Some(token) => out.push(Device {
                    id,
                    provider,
                    token,
                }),
            }
        }
        if undecryptable > 0 {
            eprintln!("push: push_devices rows could not be decrypted; tokens skipped (user_id={user}, skipped_rows={undecryptable})");
        }
        Ok(out)
    }

    /// The worker takes the recipient from the current channel roster. Use one
    /// snapshot for the workload, account entitlement and notification rules.
    async fn chat_allowed(&self, recipient: &ChatRecipient) -> bool {
        let rows = self
            .query_ro(
                "SELECT COALESCE((SELECT enabled FROM public.feature_toggles WHERE key='feature.chat'), false)
                    AND public.check_user_app_entitlement($1, 'chat')
                    AND public.chat_push_should_notify($1, $2, $3)",
                &[
                    (&recipient.user, Type::INT8),
                    (&recipient.channel, Type::INT8),
                    (&recipient.message, Type::INT8),
                ],
            )
            .await;
        match rows {
            Ok(rows) => rows
                .first()
                .and_then(|row| row.try_get::<_, bool>(0).ok())
                .unwrap_or(false),
            Err(_) => {
                warn("pushjobs(chat): gate failed");
                false
            }
        }
    }

    /// Dispatch to every device; a device whose provider is not configured is
    /// skipped without an error.
    async fn eval_sends(
        &self,
        devices: &[Device],
        payload: &[u8],
        chat: Option<&ChatRecipient>,
    ) -> Outcome {
        let mut outcome = Outcome::default();
        let mut providers = self.providers.lock().await;
        for device in devices {
            // Another send or a slow provider can outlive a permission change.
            // Recheck after waiting, without holding a transaction over I/O.
            if let Some(recipient) = chat {
                if !self.chat_allowed(recipient).await {
                    break;
                }
            }
            match providers
                .send(&device.provider, &device.token, payload)
                .await
            {
                None => {}
                Some(Ok(())) => outcome.any_success = true,
                Some(Err(error)) if error.ends_with(UNREGISTERED) => outcome.prune.push(device.id),
                Some(Err(error)) => {
                    outcome.retryable = true;
                    outcome.last_err = error;
                }
            }
        }
        outcome
    }

    // ---- mail leg --------------------------------------------------------

    async fn process_one(&self) -> Result<bool, String> {
        let Some(row) = self
            .claim(
                PUSH_INTENTS,
                "id, mailbox_id, message_id, received_at::text, attempts",
            )
            .await?
        else {
            return Ok(false);
        };
        let id: i64 = row.get(0);
        let mailbox: i64 = row.get(1);
        let message: i64 = row.get(2);
        let received: String = row.get(3);
        let claim = IntentClaim {
            table: PUSH_INTENTS,
            id,
            attempts: row.get(4),
            scope: mailbox,
        };

        // Policy gate: a FALSE verdict is terminal-done, never a retry.
        let verdict = self
            .query_ro(
                "SELECT push_should_notify($1,$2,$3::timestamptz)",
                &[
                    (&mailbox, Type::INT8),
                    (&message, Type::INT8),
                    (&received, Type::TEXT),
                ],
            )
            .await;
        let notify = match verdict {
            Ok(rows) => rows.first().map(|r| r.get::<_, bool>(0)).unwrap_or(false),
            Err(error) => {
                self.retry_or_fail(&claim, &format!("gate: {error}"))
                    .await?;
                return Ok(true);
            }
        };
        if !notify {
            self.mark_done(&claim).await?;
            return Ok(true);
        }

        let (payload, user) = match self.build_payload(mailbox, message, &received).await {
            Ok(Some(built)) => built,
            Ok(None) => {
                // Message/mailbox vanished: nothing to send.
                self.mark_done(&claim).await?;
                return Ok(true);
            }
            Err(error) => {
                self.retry_or_fail(&claim, &format!("payload: {error}"))
                    .await?;
                return Ok(true);
            }
        };
        let devices = match self.resolve_devices(user).await {
            Ok(devices) => devices,
            Err(error) => {
                self.retry_or_fail(&claim, &format!("devices: {error}"))
                    .await?;
                return Ok(true);
            }
        };
        if devices.is_empty() {
            self.mark_done(&claim).await?;
            return Ok(true);
        }

        let outcome = self.eval_sends(&devices, payload.as_bytes(), None).await;
        for device in &outcome.prune {
            match self
                .exec_rw(
                    REVOKE_DEVICES,
                    &[
                        (&std::slice::from_ref(device), Type::INT8_ARRAY),
                        (&user, Type::INT8),
                    ],
                )
                .await
            {
                Ok(0) => {}
                Ok(_) => eprintln!("pushjobs: pruned unregistered device (device_id={device})"),
                Err(_) => warn("pushjobs: prune failed"),
            }
        }
        if outcome.retryable {
            warn("pushjobs: send failed");
        }
        // One delivery (or an all-pruned/all-unmatched outcome) is terminal;
        // only all-failed-with-retryable-errors retries.
        if outcome.any_success || !outcome.retryable {
            self.mark_done(&claim).await?;
        } else {
            self.retry_or_fail(&claim, &outcome.last_err).await?;
        }
        Ok(true)
    }

    /// The rich mail-push JSON and the recipient user; `None` when the message
    /// or mailbox no longer exists.
    async fn build_payload(
        &self,
        mailbox: i64,
        message: i64,
        received: &str,
    ) -> Result<Option<(String, i64)>, String> {
        let rows = self
            .query_ro(
                "
		SELECT COALESCE(m.from_addr,''), COALESCE(m.from_name,''), COALESCE(m.subject,''),
		       COALESCE(m.message_id,''), mb.email, mb.user_id
		  FROM messages m
		  JOIN mailboxes mb ON mb.id = m.mailbox_id
		 WHERE m.id = $1 AND m.received_at = $2::timestamptz AND m.mailbox_id = $3",
                &[
                    (&message, Type::INT8),
                    (&received, Type::TEXT),
                    (&mailbox, Type::INT8),
                ],
            )
            .await?;
        let Some(row) = rows.first() else {
            return Ok(None);
        };
        let (from_addr, from_name, subject, rfc_id, email) = (
            row.get::<_, String>(0),
            row.get::<_, String>(1),
            row.get::<_, String>(2),
            row.get::<_, String>(3),
            row.get::<_, String>(4),
        );
        let Some(user) = row.get::<_, Option<i64>>(5) else {
            return Ok(None);
        };
        let payload = serde_json::json!({
            "actions":["archive","reply"],
            "mailbox":email,
            "messageId":rfc_id,
            "sender":{"email":from_addr,"name":from_name},
            "subject":subject,
            "type":"mail",
        });
        Ok(Some((payload.to_string(), user)))
    }

    // ---- chat leg --------------------------------------------------------

    async fn process_one_chat(&self) -> Result<bool, String> {
        let Some(row) = self
            .claim(
                CHAT_INTENTS,
                "id, channel_id, message_id, sender_user_id, attempts",
            )
            .await?
        else {
            return Ok(false);
        };
        let id: i64 = row.get(0);
        let channel: i64 = row.get(1);
        let message: i64 = row.get(2);
        let sender: i64 = row.get(3);
        let claim = IntentClaim {
            table: CHAT_INTENTS,
            id,
            attempts: row.get(4),
            scope: channel,
        };

        let loaded = match self.load_chat_message(message, channel).await {
            Ok(loaded) => loaded,
            Err(error) => {
                self.retry_or_fail(&claim, &format!("load: {error}"))
                    .await?;
                return Ok(true);
            }
        };
        let Some(mut meta) = loaded else {
            self.mark_done(&claim).await?;
            return Ok(true);
        };

        let newer = self
            .query_ro(
                "
		SELECT EXISTS (SELECT 1 FROM chat_push_intents WHERE channel_id=$1 AND status='pending' AND id>$2)",
                &[(&channel, Type::INT8), (&id, Type::INT8)],
            )
            .await;
        let newer_pending = match newer {
            Ok(rows) => rows.first().map(|r| r.get::<_, bool>(0)).unwrap_or(false),
            Err(error) => {
                self.retry_or_fail(&claim, &format!("coalesce: {error}"))
                    .await?;
                return Ok(true);
            }
        };
        // An older intent is dropped when a newer one is pending for the
        // channel, unless the message was a broadcast or personally mentioned.
        if newer_pending && !meta.broadcast && meta.mentioned.is_empty() {
            self.mark_done(&claim).await?;
            return Ok(true);
        }

        let roster = match self.load_chat_roster(channel).await {
            Ok(roster) => roster,
            Err(error) => {
                self.retry_or_fail(&claim, &format!("roster: {error}"))
                    .await?;
                return Ok(true);
            }
        };
        if let Some(author) = roster.iter().find(|(user, _)| *user == sender) {
            meta.sender_name = author.1.clone();
        }

        // Fan-out starts here: from now on the intent is always terminal-done.
        for (user, _) in &roster {
            let recipient = ChatRecipient {
                user: *user,
                channel,
                message,
            };
            if *user == sender || !self.chat_allowed(&recipient).await {
                continue;
            }
            let devices = match self.resolve_devices(*user).await {
                Ok(devices) => devices,
                Err(_) => {
                    warn("pushjobs(chat): resolve devices failed");
                    continue;
                }
            };
            if devices.is_empty() {
                continue;
            }
            let mention = meta.broadcast || meta.mentioned.contains(user);
            let name = chat_channel_name(&meta, &roster, *user);
            let payload = chat_payload(&meta, &name, mention);
            let outcome = self
                .eval_sends(&devices, payload.as_bytes(), Some(&recipient))
                .await;
            if !outcome.prune.is_empty() {
                // One batched revoke per fanout.
                if self
                    .exec_rw(
                        REVOKE_DEVICES,
                        &[(&outcome.prune, Type::INT8_ARRAY), (user, Type::INT8)],
                    )
                    .await
                    .is_err()
                {
                    warn("pushjobs(chat): prune failed");
                }
            }
            if outcome.retryable {
                warn("pushjobs(chat): send failed");
            }
        }
        self.mark_done(&claim).await?;
        Ok(true)
    }

    async fn load_chat_message(
        &self,
        message: i64,
        channel: i64,
    ) -> Result<Option<ChatMeta>, String> {
        let rows = self
            .query_ro(
                "
		SELECT m.seq, (m.broadcast IS NOT NULL), c.kind, c.name
		  FROM chat_messages m
		  JOIN chat_channels c ON c.id = m.channel_id
		 WHERE m.id = $1 AND m.channel_id = $2",
                &[(&message, Type::INT8), (&channel, Type::INT8)],
            )
            .await?;
        let Some(row) = rows.first() else {
            return Ok(None);
        };
        let mut meta = ChatMeta {
            channel,
            message,
            seq: row.get(0),
            broadcast: row.get(1),
            kind: row.get(2),
            channel_name: row.get::<_, Option<String>>(3).unwrap_or_default(),
            sender_name: String::new(),
            mentioned: Vec::new(),
        };
        for row in self
            .query_ro(
                "SELECT mentioned_user_id FROM chat_mentions WHERE message_id = $1",
                &[(&message, Type::INT8)],
            )
            .await?
        {
            meta.mentioned.push(row.get(0));
        }
        Ok(Some(meta))
    }

    async fn load_chat_roster(&self, channel: i64) -> Result<Vec<(i64, String)>, String> {
        Ok(self
            .query_ro(
                "
		SELECT ccm.user_id, COALESCE(u.display_name, '')
		  FROM chat_channel_members ccm
		  JOIN users u ON u.id = ccm.user_id
		 WHERE ccm.channel_id = $1
		 ORDER BY ccm.user_id",
                &[(&channel, Type::INT8)],
            )
            .await?
            .into_iter()
            .map(|row| (row.get(0), row.get(1)))
            .collect())
    }

    // ---- guest digest leg ------------------------------------------------

    /// Drain pending guest digest intents for one specific `user_id` (used by
    /// the durable `WorkQueue` `guest.digest_notify` consumer, #549).
    pub async fn drain_guest_for(&self, guest: i64) -> Result<bool, String> {
        let Some(digest) = &self.digest else {
            return Ok(false);
        };
        let window = self.digest_window().await?;
        self.process_guest_digest(digest, guest, window).await
    }

    /// At most one guest batch; `true` means a batch was sent or terminalized
    /// and another pass may help (active/throttled/locked guests are no
    /// progress, so they cannot spin the drain loop).
    async fn drain_guest_digests(&self, shutdown: &CancellationToken) -> Result<bool, String> {
        let Some(digest) = &self.digest else {
            return Ok(false);
        };
        let window = self.digest_window().await?;
        let guests = self
            .query_ro(
                "SELECT DISTINCT user_id FROM guest_notification_intents\n\t\t  WHERE sent_at IS NULL ORDER BY user_id",
                &[],
            )
            .await
            .map_err(|e| format!("guest-digest: list pending guests: {e}"))?;
        for guest in guests {
            if shutdown.is_cancelled() {
                return Ok(false);
            }
            let guest: i64 = guest.get(0);
            if self.process_guest_digest(digest, guest, window).await? {
                return Ok(true);
            }
        }
        Ok(false)
    }

    async fn digest_window(&self) -> Result<i32, String> {
        let rows = self
            .query_ro(
                "SELECT value #>> '{}' FROM system_config WHERE key='guest.digest_window_minutes'",
                &[],
            )
            .await
            .map_err(|e| format!("guest-digest: read digest window: {e}"))?;
        let Some(row) = rows.first() else {
            return Ok(15);
        };
        let raw: Option<String> = row.get(0);
        // The configured window must be a positive integer.
        match raw.unwrap_or_default().trim().parse::<i32>() {
            Ok(minutes) if minutes > 0 => Ok(minutes),
            _ => Err("guest-digest: invalid digest window".into()),
        }
    }

    /// A transaction-scoped advisory lock covers status lookup through render,
    /// queue and stamp. The transaction deliberately spans the object-store
    /// write so the `outbound_queue` insert and the stamp commit together; the
    /// 30 s timeout bounds that network-I/O tradeoff.
    async fn process_guest_digest(
        &self,
        digest: &GuestDigest,
        guest: i64,
        window: i32,
    ) -> Result<bool, String> {
        let mut tx = self
            .pool
            .begin_read_write_bounded_with(
                DIGEST_SEND_TIMEOUT,
                Some(DIGEST_SEND_TIMEOUT),
                Some(Duration::from_secs(3)),
            )
            .await
            .map_err(|e| format!("guest-digest: begin guest transaction: {}", e.message))?;
        match self.guest_digest_body(&mut tx, digest, guest, window).await {
            Ok(Some(progress)) => {
                commit(tx).await?;
                Ok(progress)
            }
            Ok(None) => {
                let _ = tx.rollback().await;
                Ok(false)
            }
            Err(error) => {
                let _ = tx.rollback().await;
                Err(error)
            }
        }
    }

    /// `Some(progress)` means ready to commit; `None` means roll back with no progress.
    async fn guest_digest_body(
        &self,
        tx: &mut WorkerTx,
        digest: &GuestDigest,
        guest: i64,
        window: i32,
    ) -> Result<Option<bool>, String> {
        let locked: bool = tx
            .query(
                "SELECT pg_try_advisory_xact_lock(hashtextextended('setjoin.pushjobs.guest_digest:' || ($1::bigint)::text, 0))",
                &[(&guest, Type::INT8)],
            )
            .await
            .map_err(|e| format!("guest-digest: acquire guest lock: {}", e.message))?
            .first()
            .map(|r| r.get(0))
            .unwrap_or(false);
        if !locked {
            return Ok(None);
        }

        let status = tx
            .query(
                "
		SELECT ga.status, ga.invited_email, u.enabled
		  FROM guest_accounts ga JOIN users u ON u.id=ga.user_id
		 WHERE ga.user_id=$1",
                &[(&guest, Type::INT8)],
            )
            .await
            .map_err(|e| format!("guest-digest: read guest status: {}", e.message))?;
        let (invited_email, usable) = match status.first() {
            None => (String::new(), false),
            Some(row) => (
                row.get::<_, String>(1),
                row.get::<_, String>(0) == "active" && row.get::<_, bool>(2),
            ),
        };
        if !usable {
            let progress = self.tombstone(tx, guest).await?;
            return Ok(Some(progress));
        }

        let active: bool = tx
            .query(
                "
		SELECT EXISTS (SELECT 1 FROM sessions
		 WHERE user_id=$1 AND last_seen_at > now()-interval '1 hour')",
                &[(&guest, Type::INT8)],
            )
            .await
            .map_err(|e| format!("guest-digest: check active session: {}", e.message))?
            .first()
            .map(|r| r.get(0))
            .unwrap_or(false);
        if active {
            return Ok(None);
        }
        let throttled: bool = tx
            .query(
                "
		SELECT EXISTS (SELECT 1 FROM guest_notification_intents
		 WHERE user_id=$1 AND sent_at > now()-make_interval(mins => $2))",
                &[(&guest, Type::INT8), (&window, Type::INT4)],
            )
            .await
            .map_err(|e| format!("guest-digest: check throttle: {}", e.message))?
            .first()
            .map(|r| r.get(0))
            .unwrap_or(false);
        if throttled {
            return Ok(None);
        }

        let batch = tx
            .query(
                "
		SELECT id,kind,ref FROM guest_notification_intents
		 WHERE user_id=$1 AND sent_at IS NULL
		 ORDER BY created_at,id LIMIT 50",
                &[(&guest, Type::INT8)],
            )
            .await
            .map_err(|e| format!("guest-digest: load batch: {}", e.message))?;
        if batch.is_empty() {
            return Ok(None);
        }
        let ids: Vec<i64> = batch.iter().map(|r| r.get(0)).collect();

        let org: String = tx
            .query(
                "
		SELECT COALESCE(NULLIF((SELECT value #>> '{}' FROM system_config WHERE key='org.name'),''),
		                'your organization')",
                &[],
            )
            .await
            .map_err(|e| format!("guest-digest: read organization name: {}", e.message))?
            .first()
            .map(|r| r.get(0))
            .unwrap_or_default();
        let mut lines = Vec::new();
        for row in &batch {
            let kind: String = row.get(1);
            let reference: String = row.get(2);
            let line = self.render_line(tx, guest, &kind, &reference).await?;
            if !line.is_empty() {
                lines.push(line);
            }
        }
        if lines.is_empty() {
            let progress = self.stamp(tx, guest, &ids).await?;
            return Ok(Some(progress));
        }

        let subject = if lines.len() > 1 {
            format!("{} new items in {org}", lines.len())
        } else {
            format!("New activity in {org}")
        };
        let body = format!(
            "{}\n\nThis message was sent because you have a guest account in {org}.\nLog in to view full content: {}\n",
            lines.join("\n"),
            digest.webmail_url
        );
        let send = async {
            // The sender error may contain message content; only this
            // sanitized result is reported and the batch stays pending.
            send_system_mail(
                tx,
                digest.store.as_ref(),
                "digest/",
                &digest.from_addr,
                &digest.from_name,
                &invited_email,
                &subject,
                &body,
            )
            .await
            .map_err(|_| "guest-digest: send failed".to_string())?;
            let progress = self.stamp(tx, guest, &ids).await?;
            Ok::<_, String>(Some(progress))
        };
        tokio::time::timeout(DIGEST_SEND_TIMEOUT, send)
            .await
            .map_err(|_| "guest-digest: send failed".to_string())?
    }

    async fn tombstone(&self, tx: &mut WorkerTx, guest: i64) -> Result<bool, String> {
        tx.execute(
            "
		WITH batch AS (
		  SELECT id FROM guest_notification_intents
		   WHERE user_id=$1 AND sent_at IS NULL ORDER BY created_at,id LIMIT 50
		)
		UPDATE guest_notification_intents SET sent_at=now()
		 WHERE user_id=$1 AND sent_at IS NULL AND id IN (SELECT id FROM batch)",
            &[(&guest, Type::INT8)],
        )
        .await
        .map(|n| n > 0)
        .map_err(|e| format!("guest-digest: tombstone batch: {}", e.message))
    }

    async fn stamp(&self, tx: &mut WorkerTx, guest: i64, ids: &[i64]) -> Result<bool, String> {
        let ids = ids.to_vec();
        let changed = tx
            .execute(
                "
		UPDATE guest_notification_intents SET sent_at=now()
		 WHERE user_id=$1 AND sent_at IS NULL AND id=ANY($2)",
                &[(&guest, Type::INT8), (&ids, Type::INT8_ARRAY)],
            )
            .await
            .map_err(|e| format!("guest-digest: stamp batch: {}", e.message))?;
        if changed != ids.len() as u64 {
            return Err(format!(
                "guest-digest: stamp batch changed {changed} of {} rows",
                ids.len()
            ));
        }
        Ok(!ids.is_empty())
    }

    /// No line for malformed, deleted or foreign refs; a database error fails
    /// the batch closed.
    async fn render_line(
        &self,
        tx: &mut WorkerTx,
        guest: i64,
        kind: &str,
        reference: &str,
    ) -> Result<String, String> {
        match kind {
            "mention" | "dm" => {
                let Some((channel, message)) = parse_chat_ref(reference) else {
                    return Ok(String::new());
                };
                let (sql, label) = if kind == "mention" {
                    (
                        "
			SELECT COALESCE(c.name,'conversation'),u.display_name,left(m.body,100)
			  FROM chat_messages m
			  JOIN chat_channels c ON c.id=m.channel_id
			  JOIN users u ON u.id=m.author_id
			  JOIN chat_mentions cm ON cm.message_id=m.id AND cm.mentioned_user_id=$3
			  JOIN chat_channel_members member ON member.channel_id=m.channel_id AND member.user_id=$3
			 WHERE m.id=$2 AND m.channel_id=$1 AND m.deleted_at IS NULL",
                        "mention",
                    )
                } else {
                    (
                        "
			SELECT u.display_name,left(m.body,100)
			  FROM chat_messages m
			  JOIN chat_channels c ON c.id=m.channel_id AND c.kind='dm'
			  JOIN users u ON u.id=m.author_id
			  JOIN chat_channel_members member ON member.channel_id=m.channel_id AND member.user_id=$3
			 WHERE m.id=$2 AND m.channel_id=$1 AND m.deleted_at IS NULL",
                        "dm",
                    )
                };
                let rows = tx
                    .query(
                        sql,
                        &[
                            (&channel, Type::INT8),
                            (&message, Type::INT8),
                            (&guest, Type::INT8),
                        ],
                    )
                    .await
                    .map_err(|e| format!("guest-digest: render {label}: {}", e.message))?;
                let Some(row) = rows.first() else {
                    return Ok(String::new());
                };
                if kind == "mention" {
                    Ok(format!(
                        "You were mentioned in #{} by {}: {}",
                        row.get::<_, String>(0),
                        row.get::<_, String>(1),
                        serde_json::Value::String(row.get(2))
                    ))
                } else {
                    Ok(format!(
                        "New message from {}: {}",
                        row.get::<_, String>(0),
                        serde_json::Value::String(row.get(1))
                    ))
                }
            }
            "meeting_invite" => {
                let Some(meeting) = positive_id(reference) else {
                    return Ok(String::new());
                };
                let rows = tx
                    .query(
                        "
			SELECT m.title,COALESCE(to_char(m.scheduled_start AT TIME ZONE 'UTC','YYYY-MM-DD HH24:MI UTC'),'time not set')
			  FROM meetings m
			  JOIN chat_channel_members member ON member.channel_id=m.chat_channel_id AND member.user_id=$2
			 WHERE m.id=$1",
                        &[(&meeting, Type::INT8), (&guest, Type::INT8)],
                    )
                    .await
                    .map_err(|e| format!("guest-digest: render meeting: {}", e.message))?;
                let Some(row) = rows.first() else {
                    return Ok(String::new());
                };
                Ok(format!(
                    "New meeting: {} ({})",
                    row.get::<_, String>(0),
                    row.get::<_, String>(1)
                ))
            }
            _ => Ok(String::new()),
        }
    }
}

async fn commit(tx: WorkerTx) -> Result<(), String> {
    tx.commit()
        .await
        .map_err(|e| format!("guest-digest: commit guest transaction: {}", e.message))
}

// ---- chat helpers ----------------------------------------------------------

struct ChatMeta {
    channel: i64,
    message: i64,
    seq: i64,
    broadcast: bool,
    kind: String,
    channel_name: String,
    sender_name: String,
    mentioned: Vec<i64>,
}

/// The payload's channelName for one recipient: a channel's own name, empty
/// for a DM (the client renders "Direct message"), the other members' names
/// for a group DM.
fn chat_channel_name(meta: &ChatMeta, roster: &[(i64, String)], recipient: i64) -> String {
    match meta.kind.as_str() {
        "channel" => meta.channel_name.clone(),
        "dm" => String::new(),
        _ => roster
            .iter()
            .filter(|(user, name)| *user != recipient && !name.is_empty())
            .map(|(_, name)| name.as_str())
            .collect::<Vec<_>>()
            .join(", "),
    }
}

/// Only routing metadata is sent to the device. Exclude message text and
/// use a separate deduplication tag for each channel.
fn chat_payload(meta: &ChatMeta, channel_name: &str, mention: bool) -> String {
    serde_json::json!({
        "channelId":meta.channel,
        "channelName":channel_name,
        "dedupeTag":format!("chat-{}",meta.channel),
        "mention":mention,
        "messageId":meta.message,
        "sender":meta.sender_name,
        "seq":meta.seq,
        "type":"chat",
    })
    .to_string()
}

/// Guest references use positive, decimal identifiers.
fn positive_id(value: &str) -> Option<i64> {
    let digits = value.strip_prefix('+').unwrap_or(value);
    if digits.is_empty() || !digits.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    value.parse::<i64>().ok().filter(|n| *n > 0)
}

fn parse_chat_ref(reference: &str) -> Option<(i64, i64)> {
    let (channel, message) = reference.split_once(':')?;
    Some((positive_id(channel)?, positive_id(message)?))
}

fn single_address(value: &str) -> bool {
    if value.contains(['\r', '\n']) {
        return false;
    }
    match mailparse::addrparse(value) {
        Ok(list) if list.len() == 1 => matches!(&list[0], mailparse::MailAddr::Single(info)
            if info.addr == value && info.display_name.is_none()),
        _ => false,
    }
}

fn message_nanos() -> Option<u64> {
    static LAST: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .ok()?
        .as_nanos() as u64;
    let mut previous = LAST.load(std::sync::atomic::Ordering::Relaxed);
    loop {
        let next = now.max(previous.checked_add(1)?);
        match LAST.compare_exchange_weak(
            previous,
            next,
            std::sync::atomic::Ordering::Relaxed,
            std::sync::atomic::Ordering::Relaxed,
        ) {
            Ok(_) => return Some(next),
            Err(actual) => previous = actual,
        }
    }
}

/// Render the single-part quoted-printable RFC 5322 message. Invalid input is
/// an error.
fn build_system_mime(
    from_addr: &str,
    from_name: &str,
    to_addr: &str,
    subject: &str,
    body: &str,
    prefix: &str,
) -> Result<(String, String), String> {
    let normalize = |s: &str| {
        s.replace("\r\n", "\n")
            .replace('\r', "\n")
            .replace('\n', " ")
    };
    if !single_address(from_addr) || !single_address(to_addr) {
        return Err("invalid address".into());
    }
    if !matches!(prefix, "invite/" | "digest/") {
        return Err("invalid message-id prefix".into());
    }
    let from_name = normalize(from_name);
    let subject = normalize(subject);
    let from = if from_name.is_empty() {
        format!("<{from_addr}>")
    } else if from_name.is_ascii() {
        format!(
            "\"{}\" <{from_addr}>",
            from_name.replace('\\', "\\\\").replace('"', "\\\"")
        )
    } else {
        format!("{} <{from_addr}>", guest_mail::qencode(&from_name))
    };
    let domain = from_addr
        .split_once('@')
        .map(|(_, d)| d)
        .unwrap_or_default();
    let nanos = message_nanos().ok_or("clock")?;
    let message_id = format!("<{prefix}{nanos}@{domain}>");
    let crlf = body
        .replace("\r\n", "\n")
        .replace('\r', "\n")
        .replace('\n', "\r\n");
    let raw = format!(
        "From: {from}\r\nTo: <{to_addr}>\r\nSubject: {}\r\nMessage-ID: {message_id}\r\nDate: {}\r\nMIME-Version: 1.0\r\nContent-Type: text/plain; charset=utf-8\r\nContent-Transfer-Encoding: quoted-printable\r\n\r\n{}",
        guest_mail::qencode(&subject),
        jiff::Timestamp::now()
            .to_zoned(jiff::tz::TimeZone::UTC)
            .strftime("%a, %d %b %Y %H:%M:%S +0000"),
        guest_mail::quoted_printable(&(crlf + "\r\n")),
    );
    Ok((raw, message_id))
}

/// Store the message object, then queue it for asynchronous SMTP delivery in
/// the caller's transaction (so the queue row and the caller's stamp commit
/// together).
#[allow(clippy::too_many_arguments)]
async fn send_system_mail(
    tx: &mut WorkerTx,
    store: &dyn ObjectStore,
    prefix: &str,
    from_addr: &str,
    from_name: &str,
    to_addr: &str,
    subject: &str,
    body: &str,
) -> Result<(), String> {
    use sha2::{Digest, Sha256};
    let (mime, message_id) =
        build_system_mime(from_addr, from_name, to_addr, subject, body, prefix)?;
    let key = format!("{prefix}{:x}.eml", Sha256::digest(mime.as_bytes()));
    if !guest_mail::put_retrying(store, &key, mime.as_bytes(), "message/rfc822").await {
        return Err("store blob".into());
    }
    let recipients = vec![to_addr.to_owned()];
    tx.execute(
        "INSERT INTO outbound_queue (message_id, from_addr, rcpt_addrs, raw_ref, status)\n\t\t VALUES ($1, $2, $3, $4, 'pending')",
        &[
            (&message_id, Type::TEXT),
            (&from_addr, Type::TEXT),
            (&recipients, Type::TEXT_ARRAY),
            (&key, Type::TEXT),
        ],
    )
    .await
    .map(|_| ())
    .map_err(|_| "enqueue".to_string())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn push_settlement_requires_current_attempt_and_device_owner() {
        let Some(dsn) = std::env::var("DB_WORKER_DSN")
            .ok()
            .filter(|s| !s.trim().is_empty())
        else {
            assert!(
                std::env::var("REQUIRE_DB").as_deref() != Ok("1"),
                "push settlement test requires DB_WORKER_DSN"
            );
            eprintln!("SETJOIN-PG-DB-SKIP (reason=no-dsn) test=push_settlement");
            return;
        };
        let pool = WorkerPool::from_dsn(&dsn, 1).unwrap();
        let mut tx = pool.begin_read_write().await.unwrap();
        for sql in [
            "SET LOCAL search_path = pg_temp",
            "CREATE TEMP TABLE push_devices ON COMMIT DROP AS
             SELECT id::bigint, user_id::bigint, NULL::timestamptz AS revoked_at
             FROM (VALUES (1,10), (2,20)) v(id,user_id)",
            "CREATE TEMP TABLE push_intents ON COMMIT DROP AS
             SELECT 1::bigint AS id, 5 AS attempts, 7::bigint AS mailbox_id,
                    'pending'::text AS status, now() AS next_attempt_at, NULL::text AS last_error",
            "CREATE TEMP TABLE chat_push_intents ON COMMIT DROP AS
             SELECT id, attempts, mailbox_id AS channel_id, status, next_attempt_at, last_error
             FROM pg_temp.push_intents",
        ] {
            tx.execute(sql, &[]).await.unwrap();
        }
        for (user, ids, expected) in [
            (10_i64, vec![2_i64], 0),
            (10, vec![1, 2], 1),
            (10, vec![1], 0),
            (20, vec![2], 1),
        ] {
            let changed = tx
                .execute(
                    REVOKE_DEVICES,
                    &[(&ids, Type::INT8_ARRAY), (&user, Type::INT8)],
                )
                .await
                .unwrap();
            assert_eq!(changed, expected);
        }
        for table in [PUSH_INTENTS, CHAT_INTENTS] {
            for (changes, attempt, scope, expected) in [
                (DONE, 5, 8_i64, 0),
                (DONE, 4, 7, 0),
                (FAILED, 4, 7, 0),
                (RETRY, 4, 7, 0),
                (DONE, 5, 7, 1),
                (RETRY, 5, 7, 0),
                (FAILED, 5, 7, 0),
            ] {
                let claim = IntentClaim {
                    table,
                    id: 1,
                    attempts: attempt,
                    scope,
                };
                let (sql, mut params) = claim.update(changes);
                if changes == RETRY {
                    params.push((&60.0_f64, Type::FLOAT8));
                }
                if changes != DONE {
                    params.push((&"failed", Type::TEXT));
                }
                let changed = tx.execute(&sql, &params).await.unwrap();
                assert_eq!(changed, expected, "{table} {changes} attempt {attempt}");
                assert_eq!(check_settlement(changed).is_ok(), expected == 1);
            }
        }
        tx.rollback().await.unwrap();
    }

    #[tokio::test]
    async fn push_drain_fails_closed_on_unreachable_pool() {
        let fast = WorkerPool::from_dsn_with(
            "postgres://u:p@127.0.0.1:1/db",
            1,
            setjoin_pg::Timeouts {
                pool_wait: Duration::from_millis(20),
                create: Duration::from_millis(20),
                statement: Duration::from_millis(20),
            },
        )
        .unwrap();
        let (providers, _) = setjoin_push::build();
        let d = PushIntentDrain::new(fast, providers, None);
        assert!(d.query_ro("SELECT 1", &[]).await.is_err());
        assert!(d.query_rw("SELECT 1", &[]).await.is_err());
        assert!(d.exec_rw("SELECT 1", &[]).await.is_err());
        d.tick().await;
    }
}
