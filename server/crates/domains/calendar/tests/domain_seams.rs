use hyper::Method;
use setjoin_calendar::booking_mail::{
    sha256_hex, token, valid_address, verification, BookingMailObjectStore, BookingMailQueue,
    BoxFuture,
};
use setjoin_calendar::contacts::ContactRow;
use setjoin_calendar::http::caldav::ical;
use setjoin_calendar::http::calendar::{action as calendar_action, normalize_webcal};
use setjoin_calendar::http::contacts::matches as contacts_matches;
use setjoin_calendar::http::contacts_csv::{detect_mapping, text as csv_text, Reader as CsvReader};
use setjoin_calendar::http::contacts_vcard::{parse as parse_vcard, render as render_vcard};
use setjoin_calendar::worker::booking_expiry::{BookingExpiryRunner, BookingExpiryStore};
use setjoin_calendar::worker::subscription_sync::{SubscriptionSyncRunner, SubscriptionSyncStore};
use std::sync::{Arc, Mutex};

struct MockBookingObjectStore(Mutex<Vec<(String, usize, String)>>);
impl BookingMailObjectStore for MockBookingObjectStore {
    fn put<'a>(
        &'a self,
        key: &'a str,
        body: &'a [u8],
        content_type: &'a str,
    ) -> BoxFuture<'a, Result<(), String>> {
        self.0
            .lock()
            .unwrap()
            .push((key.into(), body.len(), content_type.into()));
        Box::pin(async { Ok(()) })
    }
}

struct MockBookingQueue(Mutex<Vec<(String, String, Vec<String>, String)>>);
impl BookingMailQueue for MockBookingQueue {
    fn enqueue_outbound<'a>(
        &'a self,
        message: &'a str,
        from: &'a str,
        to: &'a [String],
        key: &'a str,
    ) -> BoxFuture<'a, Result<(), String>> {
        self.0
            .lock()
            .unwrap()
            .push((message.into(), from.into(), to.to_vec(), key.into()));
        Box::pin(async { Ok(()) })
    }
}

#[tokio::test]
async fn booking_mail_verification_enqueues_outbound_message_over_queue_port() {
    assert!(valid_address("guest@example.com"));
    assert!(!valid_address("bad address"));
    let (tok, hash) = token().expect("token");
    assert_eq!(sha256_hex(&tok), hash);

    let store = MockBookingObjectStore(Mutex::new(Vec::new()));
    let queue = MockBookingQueue(Mutex::new(Vec::new()));
    verification(
        Some(&store),
        &queue,
        "https://mail.example",
        "host@example.com",
        "guest@example.com",
        "Office Hours",
        &tok,
    )
    .await;
    let stored = store.0.lock().unwrap();
    assert_eq!(stored.len(), 1);
    assert!(stored[0].0.starts_with("booking/verify/"));
    assert_eq!(stored[0].2, "message/rfc822");

    let sent = queue.0.lock().unwrap();
    assert_eq!(sent.len(), 1);
    assert_eq!(sent[0].1, "host@example.com");
    assert_eq!(sent[0].2, vec!["guest@example.com".to_string()]);
}

struct MockExpiryStore(Mutex<usize>);
impl BookingExpiryStore for MockExpiryStore {
    fn expire_due(
        &self,
    ) -> setjoin_calendar::worker::booking_expiry::BoxFuture<'_, Result<(), String>> {
        *self.0.lock().unwrap() += 1;
        Box::pin(async { Ok(()) })
    }
}

#[tokio::test]
async fn booking_expiry_runner_invokes_store_sweep() {
    let store = Arc::new(MockExpiryStore(Mutex::new(0)));
    let runner = BookingExpiryRunner::new(store.clone());
    runner.sweep().await;
    assert_eq!(*store.0.lock().unwrap(), 1);
}

struct MockSyncStore(Mutex<usize>);
impl SubscriptionSyncStore for MockSyncStore {
    fn claim_due(
        &self,
        _limit: i32,
    ) -> setjoin_calendar::worker::subscription_sync::BoxFuture<
        '_,
        Result<Vec<setjoin_calendar::worker::subscription_sync::DueSubscription>, String>,
    > {
        *self.0.lock().unwrap() += 1;
        Box::pin(async { Ok(Vec::new()) })
    }
    fn apply_refresh<'a>(
        &'a self,
        _sub_id: i64,
        _calendar_id: i64,
        _url: &'a str,
        _etag: &'a str,
        _events_json: &'a str,
        _op: &'a [u8],
        _digest: &'a [u8],
    ) -> setjoin_calendar::worker::subscription_sync::BoxFuture<'a, Result<(), String>> {
        Box::pin(async { Ok(()) })
    }
    fn record_status<'a>(
        &'a self,
        _sub_id: i64,
        _status: &'a str,
        _err: &'a str,
    ) -> setjoin_calendar::worker::subscription_sync::BoxFuture<'a, Result<(), String>> {
        Box::pin(async { Ok(()) })
    }
}

#[tokio::test]
async fn subscription_sync_runner_claims_due_over_store_seam() {
    let store = Arc::new(MockSyncStore(Mutex::new(0)));
    let runner = SubscriptionSyncRunner::unguarded_for_tests(store.clone());
    runner.sync_due().await;
    assert_eq!(*store.0.lock().unwrap(), 1);
}

#[test]
fn http_calendar_contacts_vcard_csv_and_ical_seams_work() {
    assert!(calendar_action(&Method::GET, "/api/calendar/subscriptions").is_some());
    assert_eq!(
        normalize_webcal("webcal://example.com/cal.ics"),
        "https://example.com/cal.ics"
    );
    assert!(contacts_matches("/api/contacts/import/csv"));
    assert!(!contacts_matches("/api/other"));

    let records = CsvReader::new(b"Email,First Name\r\nada@example.com,Ada\r\n")
        .read_all()
        .expect("csv rows");
    assert_eq!(records.len(), 2);
    let headers: Vec<String> = records[0].iter().map(|f| csv_text(f)).collect();
    let mapping = detect_mapping(&headers);
    assert_eq!(mapping.email, 0);
    assert_eq!(mapping.first_name, 1);

    let card = parse_vcard("BEGIN:VCARD\r\nVERSION:3.0\r\nUID:u-1\r\nFN:Ada Lovelace\r\nEMAIL:ada@example.com\r\nEND:VCARD\r\n").expect("vcard");
    assert_eq!(card.uid, "u-1");
    let rendered = render_vcard(&ContactRow {
        uid: "u-1".into(),
        display_name: "Ada Lovelace".into(),
        first_name: Some("Ada".into()),
        last_name: Some("Lovelace".into()),
        company: None,
        job_title: None,
        department: None,
        emails: r#"[{"address":"ada@example.com"}]"#.into(),
        phones: "[]".into(),
        addresses: "[]".into(),
        urls: "[]".into(),
        instant_msgs: "[]".into(),
        notes: None,
        birthday: None,
        anniversary: None,
        avatar_sha256: None,
        categories: "[]".into(),
        updated_at: "20260101T000000Z".into(),
    })
    .expect("rendered");
    assert!(rendered.contains("FN:Ada Lovelace"));

    let fb = ical::vfreebusy(&[]);
    assert!(fb.contains("BEGIN:VFREEBUSY"));
}
