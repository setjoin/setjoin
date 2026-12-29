//! Per-IP database budget. These are system counters keyed only
//! from the socket peer, on the explicit worker credential.
use crate::Server;
use setjoin_pg::Type;
pub async fn allow(server: &Server, ip: &str) -> bool {
    let Some(db) = &server.db else { return true };
    let key = format!("smtp:conn:{ip}");
    // Competing listeners must claim the last slot under the same row lock.
    match crate::worker_query(
        db,
        "INSERT INTO rate_limit_counters AS budget(key,count,window_start) VALUES ($1,1,now()) \
         ON CONFLICT(key) DO UPDATE SET \
           count=CASE WHEN budget.window_start <= now()-INTERVAL '1 minute' \
                      THEN 1 ELSE budget.count+1 END, \
           window_start=CASE WHEN budget.window_start <= now()-INTERVAL '1 minute' \
                             THEN now() ELSE budget.window_start END \
         WHERE budget.count < 20 OR budget.window_start <= now()-INTERVAL '1 minute' \
         RETURNING 1",
        &[(&key, Type::TEXT)],
    )
    .await
    {
        Ok(rows) => rows.len() == 1,
        Err(_) => true,
    }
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
        let _ = crate::worker_query(
            db,
            "INSERT INTO smtp_sessions(id,remote_ip,state,tls_enabled,bytes_received) VALUES ($1,$2::inet,'greeting',$3,0)",
            &[(&id, Type::TEXT), (&ip, Type::TEXT), (&tls_enabled, Type::BOOL)],
        )
        .await;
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
        let _ = crate::worker_query(
            db,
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
pub async fn close(server: &Server, id: &str) {
    if let Some(db) = &server.db {
        let _ = crate::worker_query(
            db,
            "DELETE FROM smtp_sessions WHERE id=$1",
            &[(&id, Type::TEXT)],
        )
        .await;
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn concurrent_admissions_share_the_last_peer_slot() {
        let Some(db) = setjoin_conformance::harness::Db::for_case("smtp-peer-budget") else {
            return;
        };
        let owner = db.connect().await.unwrap();
        // A one-connection pool queues the second caller before the first
        // can issue a separate increment following a read.
        let pool = setjoin_pg::WorkerPool::from_dsn(db.worker_dsn(), 1).unwrap();
        let server = Server::new().with_database(pool);
        let peer = session_id("peer-budget");
        let key = format!("smtp:conn:{peer}");
        owner
            .execute(
                "INSERT INTO rate_limit_counters(key,count,window_start) VALUES ($1,19,now())",
                &[&key],
            )
            .await
            .unwrap();
        let (first, second) = tokio::join!(allow(&server, &peer), allow(&server, &peer));
        let row = owner
            .query_one(
                "DELETE FROM rate_limit_counters WHERE key=$1 RETURNING count",
                &[&key],
            )
            .await
            .unwrap();
        assert_ne!(first, second);
        assert_eq!(row.get::<_, i32>(0), 20);
    }
}
