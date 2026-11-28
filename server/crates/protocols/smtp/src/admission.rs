//! Frozen Go's per-IP database budget. These are system counters keyed only
//! from the socket peer, on the explicit worker credential.
use crate::Server;
use setjoin_pg::Type;
pub async fn allow(server: &Server, ip: &str) -> bool {
    let Some(db) = &server.db else { return true };
    let Ok(conn) = db.connect().await else {
        return true;
    };
    let key = format!("smtp:conn:{ip}");
    let allowed=conn.query("SELECT count < $1 FROM rate_limit_counters WHERE key=$2 AND window_start>now()-INTERVAL '1 minute' UNION ALL SELECT TRUE LIMIT 1",&[(&20i32,Type::INT4),(&key,Type::TEXT)]).await
  .ok().and_then(|rows|rows.first().map(|r|r.get::<_,bool>(0))).unwrap_or(true);
    if !allowed {
        return false;
    }
    // #271 item 5: reset count to 1 when the 1-minute window has expired.
    let _=conn.execute("INSERT INTO rate_limit_counters(key,count,window_start) VALUES ($1,1,now()) ON CONFLICT(key) DO UPDATE SET count=CASE WHEN rate_limit_counters.window_start<now()-INTERVAL '1 minute' THEN 1 ELSE rate_limit_counters.count+1 END,window_start=CASE WHEN rate_limit_counters.window_start<now()-INTERVAL '1 minute' THEN now() ELSE rate_limit_counters.window_start END",&[(&key,Type::TEXT)]).await;
    true
}

pub fn session_id(ip: &str) -> String {
    use sha2::{Digest, Sha256};
    static NEXT: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);
    let n = NEXT.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
    let hash = Sha256::digest(format!("{ip}:{:?}:{n}", std::time::SystemTime::now()));
    hash[..8].iter().map(|b| format!("{b:02x}")).collect()
}
pub async fn open(server: &Server, id: &str, ip: &str, tls_enabled: bool) {
    if let Some(db) = &server.db {
        if let Ok(db) = db.connect().await {
            let _=db.execute("INSERT INTO smtp_sessions(id,remote_ip,state,tls_enabled,bytes_received) VALUES ($1,$2::inet,'greeting',$3,0)",&[(&id,Type::TEXT),(&ip,Type::TEXT),(&tls_enabled,Type::BOOL)]).await;
        }
    }
}
/// #271 item 8: update live monitoring state and bytes_received for this owned session.
#[allow(clippy::too_many_arguments)]
pub async fn update(
    server: &Server,
    id: &str,
    state: &str,
    ehlo: Option<&str>,
    mail_from: Option<&str>,
    rcpt_to: &[String],
    tls_enabled: bool,
    spf_result: Option<&str>,
    bytes_received: i64,
) {
    if let Some(db) = &server.db {
        if let Ok(db) = db.connect().await {
            let _ = db
                .execute(
                    "UPDATE smtp_sessions SET state=$2,ehlo_hostname=$3,mail_from=$4,rcpt_to=$5,tls_enabled=$6,spf_result=$7,bytes_received=$8 WHERE id=$1",
                    &[
                        (&id, Type::TEXT),
                        (&state, Type::TEXT),
                        (&ehlo, Type::TEXT),
                        (&mail_from, Type::TEXT),
                        (&rcpt_to, Type::TEXT_ARRAY),
                        (&tls_enabled, Type::BOOL),
                        (&spf_result, Type::TEXT),
                        (&bytes_received, Type::INT8),
                    ],
                )
                .await;
        }
    }
}
pub async fn close(server: &Server, id: &str) {
    if let Some(db) = &server.db {
        if let Ok(db) = db.connect().await {
            let _ = db
                .execute(
                    "DELETE FROM smtp_sessions WHERE id=$1",
                    &[(&id, Type::TEXT)],
                )
                .await;
        }
    }
}
