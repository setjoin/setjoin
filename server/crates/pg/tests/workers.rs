//! Integration tests for the worker runtime, against the disposable test DB.
use setjoin_pg::workers::DirectListener;

fn worker_dsn() -> String {
    std::env::var("TEST_DB_DSN")
        .or_else(|_| std::env::var("DB_DSN"))
        .expect("worker tests require the disposable test database")
}

#[tokio::test]
async fn direct_listener_receives_committed_notifications() {
    let direct = std::env::var("DB_DIRECT_DSN").unwrap_or_else(|_| worker_dsn());
    let mut listener = DirectListener::connect(&direct, "gofree_t9_worker_test")
        .await
        .unwrap();
    let (sender, connection) = tokio_postgres::connect(&worker_dsn(), tokio_postgres::NoTls)
        .await
        .unwrap();
    let connection = tokio::spawn(connection);
    sender
        .query_one(
            "SELECT pg_notify($1, $2)",
            &[&"gofree_t9_worker_test", &"revocation"],
        )
        .await
        .unwrap();
    let notification = tokio::time::timeout(std::time::Duration::from_secs(3), listener.recv())
        .await
        .expect("notification timed out")
        .expect("listener disconnected");
    assert_eq!(notification.channel(), "gofree_t9_worker_test");
    assert_eq!(notification.payload(), "revocation");
    listener.close().await.unwrap();
    drop(sender);
    connection.await.unwrap().unwrap();
}
