#![forbid(unsafe_code)]

pub mod archive_bomb_guard;
pub mod attachment_hash_fence_guard;
pub mod attachment_ole_macro_guard;
mod denylist;
pub mod dlp_action_order_guard;
pub mod email_archive_bomb_ratio_guard;
pub mod email_homoglyph_display_name_guard;
pub mod email_homograph_punycode_guard;
pub mod email_html_form_action_ban_guard;
pub mod email_html_meta_refresh_ban_guard;
pub mod email_html_meta_refresh_guard;
pub mod email_ics_invite_spoof_guard;
pub mod email_lnk_shortcut_ban_guard;
pub mod email_lnk_shortcut_block_guard;
pub mod email_pdf_launch_action_ban_guard;
pub mod email_qr_code_phish_cap_guard;
pub mod email_qr_redirect_chain_guard;
pub mod email_svg_script_smuggle_guard;
pub mod email_svg_script_uri_ban_guard;
pub mod html_smuggling_guard;
pub mod ingest_scan_budget;
pub mod macro_doc_policy_guard;
pub mod macro_ole_stream_guard;
pub mod pdf_js_action_guard;
pub mod phish_lookalike_domain_guard;
pub mod qr_phish_redirect_guard;
pub mod quarantine_release_sod_guard;
pub mod registry;
pub mod rtf_object_embed_guard;
pub mod svg_script_attach_guard;
pub mod tracker;
pub mod url_detonation_quota_guard;
pub use denylist::AuthDenylist;
mod watchers;
pub use watchers::Watchers;
mod gate;
pub mod html_meta_refresh_guard;
pub mod html_svg_smuggle_block_guard;
pub mod ole_cfb_fat_loop_guard;
pub mod pdf_js_action_block_guard;
mod suppressed;
pub mod zip_slip_archive_path_guard;
pub use gate::{
    bounded_name, cap_agent, fingerprint, ip_rule_blocked, mask_ip, refusal_budget,
    stored_fingerprint, MAX_STORED_AGENT, MAX_STORED_NAME, REFUSAL_INSERT,
};
pub use gate::{
    CaptchaStep, Config, ConnectionMeta, Decision, Gate, ThreatAction, ThreatGate, WorkerPools,
    RECORD_POOL_SIZE, WORKER_POOL_SIZE,
};
pub use suppressed::note_suppressed_refusal;
// Shared authentication runtime tasks and protocol threat admission (#420).
use setjoin_pg::{Type, WorkerPool};
pub type Error = Box<dyn std::error::Error + Send + Sync>;

const MAX_FEED_BYTES: usize = 8 << 20;

fn append_feed_chunk(bytes: &mut Vec<u8>, chunk: &[u8]) -> Result<(), Error> {
    if chunk.len() > MAX_FEED_BYTES.saturating_sub(bytes.len()) {
        return Err("decoded threat feed too large".into());
    }
    bytes.try_reserve(chunk.len())?;
    bytes.extend_from_slice(chunk);
    Ok(())
}

pub struct RuntimeTasks {
    pool: WorkerPool,
}
impl RuntimeTasks {
    pub fn new(worker_dsn: &str) -> Result<Self, Error> {
        Ok(Self {
            pool: WorkerPool::from_dsn(worker_dsn, 4).map_err(|e| e.0)?,
        })
    }
    /// Validate the complete download before replacing the live snapshot.
    pub async fn feed_tick(&self, endpoint: &str) -> Result<(), Error> {
        setjoin_tls::install_default_provider();
        let mut response = reqwest::Client::builder()
            .user_agent("Setjoin-Threat-Feed/1.0")
            .timeout(std::time::Duration::from_secs(30))
            .build()?
            .get(endpoint)
            .header("accept-encoding", "gzip")
            .send()
            .await?;
        if response.status() != reqwest::StatusCode::OK {
            return Err(format!("incomplete threat feed: {}", response.status()).into());
        }
        let mut bytes = Vec::new();
        while let Some(chunk) = response.chunk().await? {
            append_feed_chunk(&mut bytes, &chunk)?;
        }
        let text = std::str::from_utf8(&bytes)?;
        let mut cidrs = Vec::new();
        for line in text.lines() {
            if line.len() >= 65536 {
                return Err("feed scanner token too long".into());
            }
            let line = line.trim();
            if line.is_empty() || line.starts_with(';') {
                continue;
            }
            let cidr = line
                .split_once(';')
                .map_or_else(|| line.split_once(' ').map_or(line, |v| v.0), |v| v.0)
                .trim();
            if !cidr.is_empty() && cidr.contains('/') {
                if is_valid_cidr(cidr) {
                    cidrs.push(cidr.to_owned());
                } else {
                    eprintln!("threat feed: skipping invalid CIDR {cidr:?}");
                }
            }
        }
        if cidrs.is_empty() {
            return Ok(());
        }
        let mut tx = self
            .pool
            .begin_read_write()
            .await
            .map_err(|e| std::io::Error::other(e.message))?;
        if let Err(err) = tx
            .query(
                "SELECT rust_threat_feed_replace($1)",
                &[(&cidrs, Type::TEXT_ARRAY)],
            )
            .await
        {
            let _ = tx.rollback().await;
            return Err(std::io::Error::other(err.message).into());
        }
        tx.commit()
            .await
            .map_err(|e| std::io::Error::other(e.message))?;
        Ok(())
    }
    /// Independent transactions; a broken first connection must
    /// not prevent later pool calls from trying a fresh transaction.
    pub async fn cleanup_tick(&self) -> Result<(), Error> {
        let exec_one =
            |sql: &'static str, param: Option<(&'static (dyn setjoin_pg::ToSql + Sync), Type)>| async move {
                let mut tx = self
                    .pool
                    .begin_read_write()
                    .await
                    .map_err(|e| std::io::Error::other(e.message))?;
                let res = match param {
                    Some(p) => tx.execute(sql, &[p]).await,
                    None => tx.execute(sql, &[]).await,
                };
                if let Err(err) = res {
                    let _ = tx.rollback().await;
                    return Err(Error::from(std::io::Error::other(err.message)));
                }
                tx.commit()
                    .await
                    .map_err(|e| Error::from(std::io::Error::other(e.message)))
            };
        let rotated = exec_one(
            "DELETE FROM oauth_tokens WHERE rotated_at IS NOT NULL AND rotated_at < now() - make_interval(secs => $1)",
            Some((&60_i64, Type::INT8)),
        )
        .await;
        let oidc = exec_one(
            "DELETE FROM oidc_tokens WHERE expires_at < now() - interval '5 minutes' AND (refresh_expires_at IS NULL OR refresh_expires_at < now()) AND (revoked_at IS NULL OR revoked_at < now() - interval '5 minutes')",
            None,
        )
        .await;
        let webauthn_replays = exec_one(
            "SELECT rust_identity_webauthn_replays_prune($1)",
            Some((&3600_i32, Type::INT4)),
        )
        .await;
        rotated?;
        oidc?;
        webauthn_replays?;
        Ok(())
    }
}

impl RuntimeTasks {
    pub async fn run(&self) {
        self.run_until(std::future::pending()).await
    }

    /// Cooperative graceful-shutdown entrypoint supervised by `setjoind` /
    /// `WorkerSupervisor` (#549).
    pub async fn run_until(&self, stop: impl std::future::Future<Output = ()>) {
        let stop = std::pin::pin!(stop);
        let (stop_tx, stop_rx) = tokio::sync::watch::channel(false);
        let mut feed_rx = stop_rx.clone();
        let mut gc_rx = stop_rx;
        let feed = async {
            let mut ticks = tokio::time::interval(std::time::Duration::from_secs(1800));
            ticks.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
            loop {
                tokio::select! {
                    biased;
                    _ = feed_rx.changed() => return,
                    _ = ticks.tick() => {}
                }
                tokio::select! {
                    biased;
                    _ = feed_rx.changed() => return,
                    res = self.feed_tick("https://www.spamhaus.org/drop/drop.txt") => {
                        if let Err(error) = res {
                            eprintln!("auth threat feed refresh: {error}");
                        }
                    }
                }
            }
        };
        let gc = async {
            let period = std::time::Duration::from_secs(60);
            let mut ticks = tokio::time::interval_at(tokio::time::Instant::now() + period, period);
            ticks.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
            loop {
                tokio::select! {
                    biased;
                    _ = gc_rx.changed() => return,
                    _ = ticks.tick() => {}
                }
                tokio::select! {
                    biased;
                    _ = gc_rx.changed() => return,
                    res = self.cleanup_tick() => {
                        if let Err(error) = res {
                            eprintln!("auth token cleanup: {error}");
                        }
                    }
                }
            }
        };
        let stopper = async {
            stop.await;
            let _ = stop_tx.send(true);
        };
        // Independent futures: a slow feed must not delay retention.
        tokio::join!(stopper, feed, gc);
    }
}
/// Owned process tasks are aborted on every shutdown/error path.
pub struct RuntimeHandle(pub tokio::task::JoinHandle<()>);
impl Drop for RuntimeHandle {
    fn drop(&mut self) {
        self.0.abort()
    }
}

fn is_valid_cidr(cidr: &str) -> bool {
    let Some((ip_str, prefix_str)) = cidr.split_once('/') else {
        return false;
    };
    let Ok(ip) = ip_str.parse::<std::net::IpAddr>() else {
        return false;
    };
    if prefix_str.is_empty() || !prefix_str.bytes().all(|b| b.is_ascii_digit()) {
        return false;
    }
    let Ok(prefix) = prefix_str.parse::<u8>() else {
        return false;
    };
    match ip {
        std::net::IpAddr::V4(_) => prefix <= 32,
        std::net::IpAddr::V6(_) => prefix <= 128,
    }
}

#[cfg(test)]
mod cidr_tests {
    use super::{append_feed_chunk, is_valid_cidr, MAX_FEED_BYTES};

    #[test]
    fn decoded_feed_limit_is_cumulative_and_rejects_whole_chunks() {
        let mut bytes = Vec::with_capacity(MAX_FEED_BYTES);
        bytes.resize(MAX_FEED_BYTES - 1, b'\n');
        assert!(append_feed_chunk(&mut bytes, b";\n").is_err());
        assert_eq!(bytes.len(), MAX_FEED_BYTES - 1);
        assert!(append_feed_chunk(&mut bytes, b"\n").is_ok());
        assert_eq!(bytes.len(), MAX_FEED_BYTES);
        assert!(append_feed_chunk(&mut bytes, b"\n").is_err());
        assert_eq!(bytes.len(), MAX_FEED_BYTES);
    }

    #[test]
    fn validates_ipv4_and_ipv6_cidrs_and_rejects_malformed() {
        assert!(is_valid_cidr("198.51.100.0/24"));
        assert!(is_valid_cidr("192.0.2.1/32"));
        assert!(is_valid_cidr("0.0.0.0/0"));
        assert!(is_valid_cidr("2001:db8::/32"));
        assert!(is_valid_cidr("::1/128"));
        assert!(!is_valid_cidr("198.51.100.0/33"));
        assert!(!is_valid_cidr("2001:db8::/129"));
        assert!(!is_valid_cidr("999.999.999.999/24"));
        assert!(!is_valid_cidr("not-an-ip/24"));
        assert!(!is_valid_cidr("198.51.100.0/+24"));
        assert!(!is_valid_cidr("198.51.100.0/-1"));
        assert!(!is_valid_cidr("198.51.100.0/"));
        assert!(!is_valid_cidr("198.51.100.0"));
    }
}
