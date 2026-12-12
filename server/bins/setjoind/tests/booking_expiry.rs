//! Advance only pending bookings whose verification window has elapsed.
mod common;
use common::BoxError;
use setjoin_conformance::{fixture, harness::Db};
use setjoin_worker_adapters::booking_worker::BookingExpiry;

static SERIAL: tokio::sync::Mutex<()> = tokio::sync::Mutex::const_new(());

const SEED: &[(&str, &str, &str)] = &[
    // (marker, status, verification window)
    ("due", "pending", "now() - interval '1 hour'"),
    ("due-edge", "pending", "now() - interval '1 second'"),
    ("open", "pending", "now() + interval '1 hour'"),
    ("confirmed-past", "confirmed", "now() - interval '1 hour'"),
    ("cancelled-past", "cancelled", "now() - interval '1 hour'"),
    ("already-expired", "expired", "now() - interval '1 hour'"),
];

#[tokio::test]
async fn booking_expiry_seed_plus_one_tick() -> Result<(), BoxError> {
    let _serial = SERIAL.lock().await;
    let Some(db) = Db::for_case("booking-expiry") else {
        return Ok(());
    };
    let owner = db.connect().await?;
    let account = fixture::account(&owner, "gofree-sweep").await?;
    owner
        .batch_execute("DELETE FROM booking_pages WHERE slug='gofree-sweep-page'")
        .await?;
    let page: i64 = owner
        .query_one(
            &format!("INSERT INTO booking_pages(mailbox_id,slug,title) VALUES({},'gofree-sweep-page','Sweep') RETURNING id", account.mailbox),
            &[],
        )
        .await?
        .get(0);
    for (n, (marker, status, window)) in SEED.iter().enumerate() {
        owner
            .batch_execute(&format!(
                "INSERT INTO booking_requests(page_id,mailbox_id,booker_email,booker_name,slot_start,slot_end,status,verify_token_hash,verify_expires_at) \
                 VALUES({page},{},'gofree-sweep-{marker}@sweep.test','x',now()+interval '{} days',now()+interval '{} days 1 hour','{status}','gofree-sweep-{marker}',{window})",
                account.mailbox,
                30 + n,
                30 + n
            ))
            .await?;
    }
    let status = |processed: bool| {
        SEED.iter()
            .map(|(marker, initial, _)| {
                let email = format!("gofree-sweep-{marker}@sweep.test");
                let state = if processed && matches!(*marker, "due" | "due-edge") {
                    "expired"
                } else {
                    initial
                };
                (email, state.to_string())
            })
            .collect::<std::collections::BTreeMap<_, _>>()
    };
    let worker = BookingExpiry::new(setjoin_pg::WorkerPool::from_dsn(db.worker_dsn(), 2)?);
    for tick in 0..=2 {
        if tick != 0 {
            worker.tick().await?;
        }
        let rows = owner
            .query(
                "SELECT booker_email,status,mailbox_id FROM booking_requests WHERE page_id=$1",
                &[&page],
            )
            .await?;
        assert_eq!(rows.len(), SEED.len());
        let actual = rows
            .iter()
            .map(|row| {
                assert_eq!(row.get::<_, i64>(2), account.mailbox);
                (row.get::<_, String>(0), row.get::<_, String>(1))
            })
            .collect::<std::collections::BTreeMap<_, _>>();
        assert_eq!(actual, status(tick != 0), "after {tick} ticks");
    }
    owner
        .execute("DELETE FROM booking_requests WHERE page_id=$1", &[&page])
        .await?;
    owner
        .execute("DELETE FROM booking_pages WHERE id=$1", &[&page])
        .await?;
    common::remove_blob_account(&owner, &account).await?;
    Ok(())
}
