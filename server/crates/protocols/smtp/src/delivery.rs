//! Reducer-backed inbound storage after configured mail authentication and ARC.
//! #526 ports the enabled security pipeline. The baseline corpus retains its
//! frozen-Go all-disabled configuration alongside the enabled recordings.
use futures_util::{future::BoxFuture, stream::FuturesUnordered, StreamExt};
use serde_json::{json, Value};
use setjoin_mime as mime;
use setjoin_pg::{
    workers::{WorkerConnection, WorkerDatabase},
    Type,
};
use sha2::{Digest, Sha256};
use std::sync::Arc;

/// Resolve a recipient email to `(mailbox_id, user_id)` using the same 3-step
/// precedence as `deliver()`: alias -> direct mailbox -> domain catch-all
/// (#271 item 6, #325 item 3).
pub(crate) async fn resolve_recipient_mailbox(
    conn: &WorkerConnection,
    to: &str,
) -> Option<(i64, Option<i64>)> {
    for sql in [
        "SELECT m.id, m.user_id FROM mailboxes m JOIN aliases a ON a.mailbox_id=m.id \
         WHERE lower(a.email)=lower($1) \
         AND mailbox_lifecycle_delivery_mode(m.id)<>'rejecting' LIMIT 1",
        "SELECT m.id, m.user_id FROM mailboxes m \
         WHERE lower(m.email)=lower($1) \
         AND mailbox_lifecycle_delivery_mode(m.id)<>'rejecting' LIMIT 1",
        "SELECT m.id, m.user_id FROM mailboxes m JOIN domains d ON d.catch_all_mailbox_id=m.id \
         WHERE lower(d.name)=lower(split_part($1,'@',2)) \
         AND mailbox_lifecycle_delivery_mode(m.id)<>'rejecting' LIMIT 1",
    ] {
        if let Ok(rows) = conn.query(sql, &[(&to, Type::TEXT)]).await {
            if let Some(row) = rows.first() {
                if let Ok(mb_id) = row.try_get::<_, i64>(0) {
                    let user_id = row.try_get::<_, Option<i64>>(1).ok().flatten();
                    return Some((mb_id, user_id));
                }
            }
        }
    }
    None
}

#[derive(Clone, Default)]
pub struct DeliveryFeatures {
    pub rules: bool,
    pub vacation: bool,
    pub journaling: bool,
    pub retention: bool,
    pub full_text_search: bool,
    pub audit: bool,
    pub external_first_time: bool,
}
/// Shared gateway Dispatcher adapter. Only reducer-derived subjects may reach it.
pub trait DeliveryEvents: Send + Sync {
    fn received<'a>(
        &'a self,
        user: i64,
        mailbox: i64,
        from: &'a str,
        to: &'a str,
    ) -> BoxFuture<'a, ()>;
}
pub trait RawBlobs: Send + Sync {
    fn put<'a>(&'a self, key: &'a str, data: &'a [u8]) -> BoxFuture<'a, Result<(), String>>;
    /// Post-commit existence probe used by the lock-safe orphan publish protocol (#551).
    fn exists<'a>(&'a self, _key: &'a str) -> BoxFuture<'a, Result<bool, String>> {
        Box::pin(async { Ok(true) })
    }
}
#[derive(Clone)]
pub(crate) struct Delivery {
    pub auth: Option<crate::mail_auth::MailAuth>,
    pub flags: Option<Arc<dyn crate::submission::Flags>>,
    pub spam_batch: Option<Arc<tokio::sync::Mutex<setjoin_spam::Batch>>>,
    pub inbound: Arc<crate::inbound::Pipeline>,
    pub recipients: Vec<String>,
    pub spf: &'static str,
    pub db: Option<WorkerDatabase>,
    pub features: DeliveryFeatures,
    pub events: Option<Arc<dyn DeliveryEvents>>,
    pub blobs: Option<Arc<dyn RawBlobs>>,
}
struct Prepared {
    to: String,
    from: String,
    sender: String,
    mailbox_id: i64,
    dkim: crate::mail_auth::DkimVerification,
    raw_ref: String,
    data: Vec<u8>,
    body_message: Vec<u8>,
    params: String,
    moderation: bool,
    condemned: Vec<u8>,
}

enum PrepareOutcome {
    Ready(Box<Prepared>),
    PhishDrop,
}

impl Delivery {
    /// Atomic multi-recipient delivery (#270 item 4):
    /// 1. Run all pre-commit authentication, security, scoring, AV/sandbox,
    ///    link-protection, and blob upload work (up to 8 in parallel).
    /// 2. If ANY recipient fails, return the failure before opening any DB
    ///    delivery transaction.
    /// 3. Commit ALL recipients inside ONE PostgreSQL transaction (sorted by
    ///    resolved mailbox_id for canonical lock order); any failure rolls back
    ///    every recipient so no committed delivery survives a non-250 reply.
    /// 4. Run post-commit blob re-PUT fence, webhook events, and iMIP.
    pub async fn deliver_all(
        &self,
        from: &[u8],
        helo: &str,
        ip: &str,
        data: &[u8],
    ) -> Result<(), Failure> {
        let mut rcpts = self.recipients.iter();
        let mut tasks = FuturesUnordered::new();
        for recipient in rcpts.by_ref().take(8) {
            tasks.push(self.prepare(from, recipient, helo, ip, data));
        }
        let mut first_err: Option<Failure> = None;
        let mut phish_dropped = false;
        let mut prepared = Vec::with_capacity(self.recipients.len());
        while let Some(outcome) = tasks.next().await {
            let outcome = match outcome {
                Ok(PrepareOutcome::PhishDrop) => {
                    phish_dropped = true;
                    // #544 (owner-approved security fix 2026-11-05): an
                    // anti-phish rejection is a refusal, never a 250 that
                    // silently drops the mail (the mutant restores Go's).
                    if crate::mutants::on("smtp-phish-silent-drop") {
                        Ok(None)
                    } else {
                        Err(Failure::AntiPhishRejected)
                    }
                }
                Ok(PrepareOutcome::Ready(p)) => Ok(Some(*p)),
                Err(error) => Err(error),
            };
            match outcome {
                Ok(Some(p)) => prepared.push(p),
                Ok(None) => {}
                Err(err) => {
                    if first_err.is_none()
                        || matches!(err, Failure::DmarcRejected)
                        || (matches!(err, Failure::GroupRejected)
                            && !matches!(first_err, Some(Failure::DmarcRejected)))
                    {
                        first_err = Some(err);
                    }
                }
            }
            if let Some(recipient) = rcpts.next() {
                tasks.push(self.prepare(from, recipient, helo, ip, data));
            }
        }
        if let Some(err) = first_err {
            return Err(if phish_dropped && matches!(err, Failure::DmarcRejected) {
                Failure::DmarcAntiPhishRejected
            } else {
                err
            });
        }
        if prepared.is_empty() {
            return Ok(());
        }
        // Canonical lock ordering across mailboxes to prevent deadlocks.
        prepared.sort_by_key(|p| (p.mailbox_id, p.to.clone()));
        let db = self
            .db
            .as_ref()
            .ok_or("SMTP worker database is not configured")?;
        let conn = db.connect_session().await.map_err(|e| e.to_string())?;
        conn.batch("BEGIN").await?;
        let mut raw_refs: Vec<&str> = prepared.iter().map(|p| p.raw_ref.as_str()).collect();
        raw_refs.sort_unstable();
        raw_refs.dedup();
        for raw_ref in raw_refs {
            if let Err(err) = conn
                .query(
                    "SELECT pg_catalog.pg_advisory_xact_lock_shared(public.blob_gc_lock_key($1))",
                    &[(&raw_ref, Type::TEXT)],
                )
                .await
            {
                let _ = conn.batch("ROLLBACK").await;
                return Err(err.into());
            }
        }
        let features = &self.features;
        for (name, enabled) in [
            ("app.skip_rules", features.rules),
            ("app.skip_vacation", features.vacation),
            ("app.skip_journaling", features.journaling),
            ("app.skip_retention", features.retention),
            ("app.skip_fts", features.full_text_search),
            ("app.skip_audit", features.audit),
            (
                "app.skip_external_sender_first_time",
                features.external_first_time,
            ),
        ] {
            if !enabled || name == "app.skip_fts" {
                let value = if enabled { "false" } else { "true" };
                if let Err(err) = conn
                    .query(
                        "SELECT set_config($1,$2,true)",
                        &[(&name, Type::TEXT), (&value, Type::TEXT)],
                    )
                    .await
                {
                    let _ = conn.batch("ROLLBACK").await;
                    return Err(err.into());
                }
            }
        }
        struct Committed {
            prepared: Prepared,
            delivered_id: Option<i64>,
            subject_user_id: Option<i64>,
            subject_mailbox_id: Option<i64>,
            enrolled: bool,
        }
        let mut committed = Vec::with_capacity(prepared.len());
        for p in prepared {
            let rows = if !p.condemned.is_empty() || p.moderation {
                conn.query_detailed(
                    "SELECT message_id,subject_user_id,subject_mailbox_id,publication_enrolled,outcome \
                     FROM rust_smtp_inbound_security($1::jsonb,$2,$3,$4,convert_from($5::bytea,'UTF8'))",
                    &[
                        (&p.params, Type::TEXT),
                        (&p.from, Type::TEXT),
                        (&p.to, Type::TEXT),
                        (&p.moderation, Type::BOOL),
                        (&p.condemned, Type::BYTEA),
                    ],
                )
                .await
                .map_err(Failure::Database)
            } else {
                conn.query_detailed(
                    "SELECT message_id,subject_user_id,subject_mailbox_id,publication_enrolled,'delivered'::text \
                     FROM smtp_inbound_deliver($1::jsonb,$2,$3)",
                    &[(&p.params, Type::TEXT), (&p.from, Type::TEXT), (&p.to, Type::TEXT)],
                )
                .await
                .map_err(Failure::Database)
            };
            let rows = match rows {
                Ok(rows) => rows,
                Err(err) => {
                    let _ = conn.batch("ROLLBACK").await;
                    return Err(err);
                }
            };
            let Some(row) = rows.first() else {
                let _ = conn.batch("ROLLBACK").await;
                return Err(Failure::Other);
            };
            let outcome = row
                .try_get::<_, String>(4)
                .unwrap_or_else(|_| "deferred".to_owned());
            match outcome.as_str() {
                "rejected" => {
                    let _ = conn.batch("ROLLBACK").await;
                    return Err(Failure::GroupRejected);
                }
                "deferred" => {
                    let _ = conn.batch("ROLLBACK").await;
                    return Err(Failure::Other);
                }
                _ => {}
            }
            committed.push(Committed {
                prepared: p,
                delivered_id: row.try_get::<_, Option<i64>>(0).unwrap_or(None),
                subject_user_id: row.try_get::<_, Option<i64>>(1).unwrap_or(None),
                subject_mailbox_id: row.try_get::<_, Option<i64>>(2).unwrap_or(None),
                enrolled: row.try_get::<_, bool>(3).unwrap_or(false),
            });
        }
        // Never acknowledge a lost commit. Connection drop rolls back pre-commit errors.
        conn.batch("COMMIT").await?;
        for item in committed {
            let p = item.prepared;
            // Post-commit fence (#551): if an orphan cleaner raced between initial PUT and
            // acquiring the commit advisory lock, re-PUT from memory now that the live row is committed.
            if let Some(blobs) = &self.blobs {
                let needs_reput = match blobs.exists(&p.raw_ref).await {
                    Ok(true) => false,
                    Ok(false) | Err(_) => true,
                };
                if needs_reput {
                    // #303 item 2: the DB transaction already committed; log a re-PUT error
                    // instead of returning 451 and triggering duplicate retry delivery.
                    if let Err(err) = blobs.put(&p.raw_ref, &p.data).await {
                        eprintln!(
                            "setjoin-smtp: post-commit blob re-PUT failed for {} (tx already committed): {err}",
                            p.raw_ref
                        );
                    }
                }
            }
            if item.delivered_id.is_some() && !item.enrolled {
                if let (Some(events), Some(user), Some(mailbox)) =
                    (&self.events, item.subject_user_id, item.subject_mailbox_id)
                {
                    events.received(user, mailbox, &p.from, &p.to).await;
                }
            }
            if item.delivered_id.is_some() {
                crate::inbound::imip::process(
                    &self.inbound,
                    &conn,
                    &p.body_message,
                    crate::inbound::imip::Transport {
                        envelope: &p.from,
                        from: &p.sender,
                        spf: self.spf == "pass",
                        dkim: &p.dkim,
                        recipients: &self.recipients,
                        to: &p.to,
                    },
                )
                .await;
            }
        }
        Ok(())
    }

    async fn prepare(
        &self,
        from: &[u8],
        to: &str,
        helo: &str,
        ip: &str,
        data: &[u8],
    ) -> Result<PrepareOutcome, Failure> {
        let db = self
            .db
            .as_ref()
            .ok_or("SMTP worker database is not configured")?;
        let dkim = if let Some(auth) = &self.auth {
            auth.delivery_dkim(data).await
        } else {
            Default::default()
        };
        let (sender_name, sender) = mime::parse_from(&mime::extract_header(data, "From"));
        let sender = mime::go_lossy(&sender);
        let sender_name = mime::go_lossy(&sender_name);
        let dmarc = if let Some(auth) = &self.auth {
            auth.delivery_dmarc(
                db,
                &sender,
                &mime::go_lossy(&mime::extract_header(data, "Message-Id")),
                self.spf,
                &mime::go_lossy(from),
                &dkim,
            )
            .await
        } else {
            Default::default()
        };
        if dmarc.reject {
            return Err(Failure::DmarcRejected);
        }
        let sealed = if let Some(auth) = &self.auth {
            auth.delivery_arc(
                db,
                data,
                &sender,
                &mime::go_lossy(from),
                self.spf,
                dmarc.result,
                helo,
                ip,
                to,
            )
            .await
        } else {
            None
        };
        let data = sealed.as_deref().unwrap_or(data);
        let now = jiff::Timestamp::now().to_zoned(jiff::tz::TimeZone::UTC);
        let trace = format!(
            "Received: from {helo} ({ip} [{ip}]) by mailserver\r\n\tvia SMTP; {}\r\n",
            now.strftime("%a, %d %b %Y %H:%M:%S %z")
        );
        let mut message = trace.into_bytes();
        if !from.is_empty() && from != b"<>" {
            message.extend_from_slice(b"Return-Path: <");
            message.extend_from_slice(from);
            message.extend_from_slice(b">\r\n");
        }
        message.extend_from_slice(data);
        let trace_end = message.len() - data.len();
        let h = |name| mime::go_lossy(&mime::extract_header(&message, name));
        let mut message_id = h("Message-Id");
        if message_id.is_empty() {
            use ring::rand::SecureRandom;
            let mut id = [0u8; 16];
            ring::rand::SystemRandom::new()
                .fill(&mut id)
                .map_err(|_| "randomness unavailable")?;
            message_id = format!("<{}@mailserver>", hex(&id))
        }
        let conn = db.connect_session().await.map_err(|e| e.to_string())?;
        let enabled = |key: &str| self.flags.as_ref().is_some_and(|f| f.enabled(key));
        let resolved_rcpt = resolve_recipient_mailbox(&conn, to).await;
        let resolved_mailbox_id = resolved_rcpt.map_or(0, |(mb, _)| mb);
        let resolved_user_id = resolved_rcpt.and_then(|(_, u)| u);
        let smime = if enabled("feature.smime_verify") && !crate::mutants::on("inbound-no-smime") {
            self.inbound.smime(&conn, to, &sender, &message, true).await
        } else {
            None
        };
        let mutate_body = smime.as_ref().is_none_or(|s| s.status != "valid")
            || crate::mutants::on("inbound-smime-mutate-valid");
        let (phish, evidence) = self
            .inbound
            .phish(
                &conn,
                self.flags.as_deref(),
                resolved_mailbox_id,
                &sender_name,
                &sender,
            )
            .await;
        if phish == crate::inbound::Verdict::Reject {
            return Ok(PrepareOutcome::PhishDrop);
        }
        let warned = (mutate_body
            && phish == crate::inbound::Verdict::Warn
            && !crate::mutants::on("inbound-no-phish-warning"))
        .then(|| crate::inbound::inject(data, &evidence));
        let data = warned.as_deref().unwrap_or(data);
        // Go preserves envelope bytes until PostgreSQL rejects invalid UTF-8.
        // JSON-encoded MIME fields instead use Go's replacement-rune behavior.
        let from = std::str::from_utf8(from).map_err(|_| "invalid SMTP envelope encoding")?;
        let list_id = h("List-Id");
        let mut external = false;
        let mut spoof = false;
        if enabled("feature.external_sender_warn")
            && !crate::mutants::on("inbound-no-sender-warning")
        {
            external = if let Some((_, domain)) =
                sender.rsplit_once('@').filter(|(_, d)| !d.is_empty())
            {
                conn.query("SELECT NOT EXISTS(SELECT 1 FROM domains WHERE is_local=TRUE AND lower(name)=lower($1))", &[(&domain, Type::TEXT)]).await
                    .ok().and_then(|r| r.first().map(|r| r.get::<_, bool>(0))).unwrap_or(false)
            } else {
                true
            };
            if external && !sender_name.is_empty() && enabled("feature.external_sender_name_spoof")
            {
                spoof = conn
                    .query(
                        "SELECT EXISTS(SELECT 1 FROM users WHERE lower(display_name)=lower($1))",
                        &[(&sender_name, Type::TEXT)],
                    )
                    .await
                    .ok()
                    .and_then(|r| r.first().map(|r| r.get::<_, bool>(0)))
                    .unwrap_or(false);
            }
        }
        let (mut spam_score, mut spam_symbols) = (0.0f64, Vec::<String>::new());
        let mut rbl = Vec::new();
        if enabled("feature.rbl") && !crate::mutants::on("inbound-no-rbl") {
            if let (Some(auth), Ok(ip)) = (&self.auth, ip.parse::<std::net::IpAddr>()) {
                let reverse = match ip.to_canonical() {
                    std::net::IpAddr::V4(ip) => ip
                        .octets()
                        .iter()
                        .rev()
                        .map(u8::to_string)
                        .collect::<Vec<_>>()
                        .join("."),
                    std::net::IpAddr::V6(ip) => ip
                        .octets()
                        .iter()
                        .rev()
                        .flat_map(|b| [format!("{:x}", b & 15), format!("{:x}", b >> 4)])
                        .collect::<Vec<_>>()
                        .join("."),
                };
                for provider in [
                    "zen.spamhaus.org",
                    "bl.spamcop.net",
                    "b.barracudacentral.org",
                ] {
                    if auth
                        .dns
                        .lookup(
                            crate::mail_auth::DnsType::Ip,
                            &format!("{reverse}.{provider}"),
                        )
                        .await
                        .is_ok()
                    {
                        rbl.push(provider);
                    }
                }
            }
        }
        if enabled("feature.spam_scoring") && !crate::mutants::on("inbound-no-spam-score") {
            spam_score += rbl.len() as f64 * 2.0;
            spam_symbols.extend(rbl.into_iter().map(|p| format!("RBL_{p}")));
            if mime::extract_header(data, "Message-Id").is_empty() {
                spam_score += 1.0;
                spam_symbols.push("MISSING_MID".into());
            }
            if mime::extract_header(data, "Date").is_empty() {
                spam_score += 0.5;
                spam_symbols.push("MISSING_DATE".into());
            }
            if mime::extract_body_text(data).is_empty() && !mime::extract_body_html(data).is_empty()
            {
                spam_score += 1.0;
                spam_symbols.push("HTML_ONLY".into());
            }
            let raw_subject = mime::go_lossy(&mime::extract_header(data, "Subject"));
            let subject = mime::go_lossy(&mime::to_lower(raw_subject.as_bytes()));
            if [
                "viagra",
                "cialis",
                "lottery",
                "winner",
                "million",
                "urgent",
                "click here",
                "act now",
            ]
            .iter()
            .any(|k| subject.contains(k))
            {
                spam_score += 1.5;
                spam_symbols.push("SUSPICIOUS_SUBJECT".into());
            }
            // #325: evaluate ALL_CAPS on the original (non-lowercased) subject.
            let caps = raw_subject
                .chars()
                .filter(|c| c.is_ascii_uppercase())
                .count();
            if !raw_subject.is_empty() && (caps as f64) / (raw_subject.len() as f64) > 0.7 {
                spam_score += 1.0;
                spam_symbols.push("ALL_CAPS".into());
            }
        }
        if enabled("feature.spam_ml_detectors") && !crate::mutants::on("inbound-no-ml-detectors") {
            let (score, symbols) = crate::inbound::scoring::detectors(
                data,
                from,
                &sender,
                &self.recipients,
                self.spf == "pass",
                dkim.result == "pass",
            );
            spam_score += score;
            spam_symbols.extend(symbols);
        }
        let mut condemned = if enabled("feature.clamav") && !crate::mutants::on("inbound-no-av") {
            if let Some(clamd) = &self.inbound.clamav {
                clamd
                    .scan(data)
                    .await
                    .unwrap_or_else(|_| b"ClamAV:unavailable".to_vec())
            } else {
                Vec::new()
            }
        } else {
            Vec::new()
        };
        if condemned.is_empty()
            && crate::inbound::risky(data)
            && !crate::mutants::on("inbound-no-sandbox")
        {
            if let (Some(cape), Some((_, domain))) = (&self.inbound.sandbox, to.rsplit_once('@')) {
                let rows = conn
                    .query(
                        "SELECT sandbox_enabled,sandbox_action FROM domains WHERE name=$1",
                        &[(&domain, Type::TEXT)],
                    )
                    .await;
                if let Ok(rows) = rows {
                    if let Some(row) = rows.first().filter(|row| row.get::<_, bool>(0)) {
                        if let Some((malicious, name)) = cape.analyze(data).await {
                            if malicious && row.get::<_, String>(1) == "reject" {
                                // #325: sandbox reject returns 550 permanent reject, not 451.
                                return Err(Failure::SandboxRejected);
                            }
                            condemned = format!(
                                "Sandbox:{}{name}",
                                if malicious { "" } else { "Suspicious:" }
                            )
                            .into_bytes();
                        }
                    }
                }
            }
        }
        let mut linked = None;
        if (mutate_body || crate::mutants::on("inbound-link-ignore-signature"))
            && enabled("feature.link_protect_rewrite")
            && !crate::mutants::on("inbound-no-link")
        {
            if let Some(links) = self
                .inbound
                .config
                .links
                .as_ref()
                .filter(|k| !k.key.is_empty())
            {
                match links.rewrite(
                    data,
                    &self.inbound.config.internal_domains,
                    &message_id,
                    resolved_mailbox_id,
                ) {
                    Ok((bytes, count)) if count > 0 => linked = Some(bytes),
                    Err(_)
                        if condemned.is_empty()
                            && !crate::mutants::on("inbound-no-mime-condemnation") =>
                    {
                        condemned = b"MIME:unparseable".to_vec()
                    }
                    _ => {}
                }
            }
        }
        // Go refreshes body extraction after a successful rewrite, while its
        // parsed envelope/header snapshot remains the pristine original.
        let rewritten_message = linked.as_ref().map(|bytes| {
            let mut rebuilt = message[..trace_end].to_vec();
            rebuilt.extend_from_slice(bytes);
            rebuilt
        });
        let body_message = rewritten_message.as_deref().unwrap_or(&message).to_vec();
        let data = linked.as_deref().unwrap_or(data).to_vec();
        let raw_ref = format!("inbound/{}", hex(&Sha256::digest(&data)));
        let mut params = json!({
         "p_raw_ref":raw_ref,"p_message_id":message_id,"p_from_addr":sender,"p_from_name":sender_name,"p_rcpt_addr":to,
         "p_to_addrs":serde_json::from_str::<Value>(&mime::parse_address_list(&mime::extract_header(&message,"To"))).unwrap_or_else(|_|json!([])),
         "p_cc_addrs":serde_json::from_str::<Value>(&mime::parse_address_list(&mime::extract_header(&message,"Cc"))).unwrap_or_else(|_|json!([])),
         "p_bcc_addrs":serde_json::from_str::<Value>(&mime::parse_address_list(&mime::extract_header(&message,"Bcc"))).unwrap_or_else(|_|json!([])),
         "p_subject":h("Subject"),"p_in_reply_to":h("In-Reply-To"),"p_references_hdr":h("References"),
         "p_body_text":mime::go_lossy(&mime::extract_body_text(&body_message)),"p_body_html":mime::go_lossy(&mime::extract_body_html(&body_message)),
         "p_size_bytes":data.len(),"p_has_attachments":message.windows(31).any(|w|w==b"Content-Disposition: attachment"),"p_sent_at":now.timestamp().to_string(),
         "p_spf_result":self.spf,"p_dkim_result":dkim.result,"p_dmarc_result":dmarc.result,"p_spam_score":spam_score,"p_spam_headers":if spam_symbols.is_empty(){Value::Null}else{json!(spam_symbols)},
         "p_vote_response":h("X-Mailserver-Vote-Response"),"p_crypto_type":crypto_type(&h("Content-Type")),
         "p_is_external":external,"p_sender_display_name":sender_name,"p_is_name_spoof":spoof,"p_depth":0,
         "p_list_id":if list_id.is_empty(){Value::Null}else{json!(list_id)},
         "p_smime_status":null,"p_smime_signer_email":null,"p_smime_signer_cn":null,"p_smime_issuer_cn":null
        });
        if let Some(smime) = &smime {
            params["p_smime_status"] = json!(smime.status);
            for (key, value) in [
                ("p_smime_signer_email", &smime.email),
                ("p_smime_signer_cn", &smime.cn),
                ("p_smime_issuer_cn", &smime.issuer),
            ] {
                if !value.is_empty() {
                    params[key] = json!(value);
                }
            }
        }
        // #271 item 6, #325 item 3: apply per-user sender lists and FTRL across
        // alias, direct mailbox, and catch-all recipients.
        if let Some(user) = resolved_user_id {
            let mut listed = false;
            for (kind, symbol) in [("blocked", "USER_BLOCKED"), ("safe", "USER_SAFE")] {
                let entries = conn
                    .query(
                        "SELECT EXISTS(SELECT 1 FROM user_sender_list WHERE user_id=$1 AND sender=$2 AND list_type=$3)",
                        &[(&user, Type::INT8), (&sender, Type::TEXT), (&kind, Type::TEXT)],
                    )
                    .await;
                if entries.ok().is_some_and(|rows| {
                    rows.first()
                        .is_some_and(|r| r.try_get::<_, bool>(0).unwrap_or(false))
                }) {
                    listed = true;
                    let score = params["p_spam_score"].as_f64().unwrap_or(0.0);
                    params["p_spam_score"] = json!(if kind == "blocked" {
                        score.max(10.0)
                    } else {
                        score.min(1.0)
                    });
                    append_symbol(&mut params, symbol);
                    break;
                }
            }
            if !listed && enabled("feature.ml_spam") && !crate::mutants::on("inbound-no-ftrl") {
                if let Some(batch) = &self.spam_batch {
                    if let Ok(score) = batch
                        .lock()
                        .await
                        .score(user, &data, enabled("feature.spam_model_batch_load"))
                        .await
                    {
                        if score > 0.7 {
                            params["p_spam_score"] =
                                json!(params["p_spam_score"].as_f64().unwrap_or(0.0).max(7.0));
                            append_symbol(&mut params, "FTRL_SPAM");
                        }
                    }
                }
            }
        }
        if dmarc.quarantine {
            let score = params["p_spam_score"].as_f64().unwrap_or(0.0).max(10.0);
            params["p_spam_score"] = json!(score);
            params["p_dmarc_result"] = json!("fail");
        }
        if let Some(blobs) = &self.blobs {
            blobs.put(&raw_ref, &data).await?
        }
        // Go's encoding/json emits integral float64 scores without `.0`.
        // The verbatim moderation replay payload exposes that representation.
        let score = params["p_spam_score"].as_f64().unwrap_or(0.0);
        if score.fract() == 0.0 && score.abs() < (1u64 << 53) as f64 {
            params["p_spam_score"] = json!(score as i64);
        }
        let moderation =
            enabled("approval.group_moderation") && !crate::mutants::on("inbound-no-moderation");
        let condemned = if crate::mutants::on("inbound-no-condemnation") {
            Vec::new()
        } else {
            condemned
        };
        Ok(PrepareOutcome::Ready(Box::new(Prepared {
            to: to.to_owned(),
            from: from.to_owned(),
            sender,
            mailbox_id: resolved_mailbox_id,
            dkim,
            raw_ref,
            data,
            body_message,
            params: params.to_string(),
            moderation,
            condemned,
        })))
    }
}
fn append_symbol(params: &mut Value, symbol: &str) {
    let mut symbols = params["p_spam_headers"]
        .as_array()
        .cloned()
        .unwrap_or_default();
    symbols.push(json!(symbol));
    params["p_spam_headers"] = json!(symbols);
}
fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}
fn crypto_type(ct: &str) -> &'static str {
    let ct = ct.to_lowercase();
    if ct.contains("application/pkcs7-mime") || ct.contains("application/x-pkcs7-mime") {
        if ct.contains("smime-type=signed-data") {
            return "smime-signed";
        }
        return "smime-encrypted";
    }
    for (needle, kind) in [
        ("application/pkcs7-signature", "smime-signed"),
        ("application/x-pkcs7-signature", "smime-signed"),
        ("application/pgp-encrypted", "pgp-encrypted"),
        ("application/pgp-signature", "pgp-signed"),
    ] {
        if ct.contains(needle) {
            return kind;
        }
    }
    "none"
}
pub(crate) enum Failure {
    GroupRejected,
    DmarcAntiPhishRejected,
    AntiPhishRejected,
    DmarcRejected,
    SandboxRejected,
    Database(setjoin_pg::StatementFailure),
    Other,
}
impl From<String> for Failure {
    fn from(_: String) -> Self {
        Self::Other
    }
}
impl From<&str> for Failure {
    fn from(_: &str) -> Self {
        Self::Other
    }
}
pub(crate) fn failure(error: &Failure) -> &'static str {
    match error {
        Failure::GroupRejected => {
            "550 5.7.1 Message rejected: sender not permitted to post to this group\r\n"
        }
        Failure::DmarcAntiPhishRejected | Failure::AntiPhishRejected => {
            "550 Message rejected per anti-phishing policy\r\n"
        }
        Failure::DmarcRejected => "550 Message rejected per DMARC policy\r\n",
        Failure::SandboxRejected => "550 5.7.1 Message rejected by malware sandbox policy\r\n",
        Failure::Database(error) => crate::reducer_reply::project(error),
        Failure::Other => crate::reducer_reply::TEMPORARY,
    }
}
