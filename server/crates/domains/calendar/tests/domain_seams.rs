use hyper::Method;
use setjoin_calendar::booking_mail::{
    sha256_hex, token, valid_address, verification, BookingMailObjectStore, BookingMailQueue,
    BoxFuture,
};
use setjoin_calendar::contacts::ContactRow;
use setjoin_calendar::http::caldav::ical;
use setjoin_calendar::http::calendar::{action as calendar_action, normalize_webcal};
use setjoin_calendar::http::contacts::matches as contacts_matches;
use setjoin_calendar::http::contacts_csv::{detect_mapping, record_text, Reader as CsvReader};
use setjoin_calendar::http::contacts_vcard::{parse as parse_vcard, render as render_vcard};
use setjoin_calendar::worker::subscription_sync::{
    DueSubscription, SubscriptionSyncRunner, SubscriptionSyncStore,
};
use std::sync::Arc;
use std::sync::Mutex;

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

struct BookingDelivery {
    message_id: String,
    sender: String,
    recipients: Vec<String>,
    key: String,
}

struct MockBookingQueue(Mutex<Vec<BookingDelivery>>);
impl BookingMailQueue for MockBookingQueue {
    fn enqueue_outbound<'a>(
        &'a self,
        message: &'a str,
        from: &'a str,
        to: &'a [String],
        key: &'a str,
    ) -> BoxFuture<'a, Result<(), String>> {
        self.0.lock().unwrap().push(BookingDelivery {
            message_id: message.into(),
            sender: from.into(),
            recipients: to.to_vec(),
            key: key.into(),
        });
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
    assert!(sent[0].message_id.starts_with("<booking-"));
    assert_eq!(sent[0].sender, "host@example.com");
    assert_eq!(sent[0].recipients, ["guest@example.com"]);
    assert_eq!(sent[0].key, stored[0].0);
}

use setjoin_calendar::imip::{Imip, RequestMailQueue};

struct FailedUpload;
impl BookingMailObjectStore for FailedUpload {
    fn put<'a>(&'a self, _: &'a str, _: &'a [u8], _: &'a str) -> BoxFuture<'a, Result<(), String>> {
        Box::pin(async { Err("HTTP 403".into()) })
    }
}

#[derive(Default)]
struct RequestQueue {
    attempts: Mutex<Vec<Vec<String>>>,
    failure: Option<&'static str>,
}

impl RequestMailQueue for RequestQueue {
    fn sender_allowed<'a>(&'a self, from: &'a str) -> BoxFuture<'a, Result<bool, &'static str>> {
        Box::pin(async move { Ok(from == "owner@example.com") })
    }

    fn enqueue<'a>(
        &'a self,
        _: &'a str,
        _: &'a str,
        recipients: &'a [String],
        _: &'a str,
    ) -> BoxFuture<'a, Result<(), &'static str>> {
        self.attempts.lock().unwrap().push(recipients.to_vec());
        Box::pin(async move { self.failure.map_or(Ok(()), Err) })
    }
}

fn invite() -> Imip {
    let payload = r#"{"uid":"event-1","title":"会議","organizerEmail":"owner@example.com","start":"2026-12-13T15:30:00+08:00","end":"2026-12-13T16:30:00+08:00","attendees":[{"email":"guest@example.com"},{"email":"josé@example.com"}]}"#;
    Imip::invite(payload).expect("two recipients")
}

#[tokio::test]
async fn imip_never_enqueues_a_failed_upload() {
    let queue = RequestQueue::default();
    let mail = invite();
    let result = mail.deliver(&FailedUpload, &queue, || {}).await;
    assert_eq!(result, Err("store failed"));
    assert!(queue.attempts.lock().unwrap().is_empty());
}

#[tokio::test]
async fn imip_requires_sender_authority_before_storage() {
    let store = MockBookingObjectStore(Mutex::default());
    let queue = RequestQueue::default();
    let mut mail = invite();
    mail.mime = mail.mime.replace("owner@example.com", "other@example.com");
    mail.from = "other@example.com".into();
    assert_eq!(
        mail.deliver(&store, &queue, || {}).await,
        Err("sender not allowed")
    );
    assert!(store.0.lock().unwrap().is_empty());
    assert!(queue.attempts.lock().unwrap().is_empty());
}

#[derive(Default)]
struct TransientUpload(Mutex<Option<String>>);

impl BookingMailObjectStore for TransientUpload {
    fn put<'a>(
        &'a self,
        key: &'a str,
        bytes: &'a [u8],
        _: &'a str,
    ) -> BoxFuture<'a, Result<(), String>> {
        let mut stored = self.0.lock().unwrap();
        let mime = std::str::from_utf8(bytes).unwrap();
        assert!(mime.contains("\r\nTo:  <guest@example.com>\r\n"));
        assert!(!mime.contains("josé@example.com"));
        assert!(mime.contains("Subject: Invitation: 会議\r\n"));
        assert!(mime.contains("DTSTART:20261213T073000Z\r\n"));
        if let Some(first) = stored.as_ref() {
            assert_eq!(first, key);
            Box::pin(async { Ok(()) })
        } else {
            *stored = Some(key.to_owned());
            Box::pin(async { Err("HTTP 503".into()) })
        }
    }
}

#[tokio::test]
async fn imip_retries_storage_and_enqueues_only_the_valid_recipients_once() {
    let store = TransientUpload::default();
    let queue = RequestQueue::default();
    let mut rejected = 0;
    invite()
        .deliver(&store, &queue, || rejected += 1)
        .await
        .unwrap();
    assert_eq!(rejected, 1);
    assert_eq!(*queue.attempts.lock().unwrap(), [vec!["guest@example.com"]]);
}

#[tokio::test]
async fn invalid_or_oversized_imip_never_reaches_storage_or_the_queue() {
    let store = MockBookingObjectStore(Mutex::default());
    let queue = RequestQueue::default();
    let mut extra = invite();
    extra.mime = extra
        .mime
        .replacen("\r\n\r\n", "\r\nBcc: hidden@example.com\r\n\r\n", 1);
    assert_eq!(
        extra.deliver(&store, &queue, || {}).await,
        Err("header block")
    );
    let mut large = invite();
    large.mime = "x".repeat(setjoin_calendar::imip::MAX_MIME_BYTES + 1);
    assert_eq!(large.deliver(&store, &queue, || {}).await, Err("size"));
    let mut empty = invite();
    empty.recipients = vec!["not an address".into()];
    assert_eq!(
        empty.deliver(&store, &queue, || {}).await,
        Err("no valid recipients")
    );
    assert!(store.0.lock().unwrap().is_empty());
    assert!(queue.attempts.lock().unwrap().is_empty());
}

#[tokio::test]
async fn imip_does_not_retry_an_uncertain_enqueue() {
    let store = MockBookingObjectStore(Mutex::default());
    let queue = RequestQueue {
        failure: Some("unknown outcome"),
        ..Default::default()
    };
    assert_eq!(
        invite().deliver(&store, &queue, || {}).await,
        Err("unknown outcome")
    );
    assert_eq!(store.0.lock().unwrap().len(), 1);
    assert_eq!(*queue.attempts.lock().unwrap(), [vec!["guest@example.com"]]);
}

#[tokio::test]
async fn booking_invite_requires_a_deliverable_envelope_before_storage() {
    use setjoin_calendar::booking_mail::send_invite;

    let store = MockBookingObjectStore(Mutex::default());
    let queue = MockBookingQueue(Mutex::default());
    let payload = |organizer: &str, guest: &str| {
        serde_json::json!({
            "uid":"slot", "start":"2026-12-02T10:00:00Z", "end":"2026-12-02T11:00:00Z",
            "organizerEmail":organizer, "attendees":[{"email":guest}]
        })
        .to_string()
    };
    let host = "host@example.test";
    let guest = "guest@example.test";
    for (from, to) in [
        (host, host),
        (host, ""),
        (host, "two@@example.test"),
        ("", guest),
    ] {
        send_invite(Some(&store), &queue, &payload(from, to)).await;
        assert!(store.0.lock().unwrap().is_empty());
        assert!(queue.0.lock().unwrap().is_empty());
    }
    send_invite(Some(&store), &queue, &payload(host, guest)).await;
    assert_eq!(store.0.lock().unwrap().len(), 1);
    let sent = queue.0.lock().unwrap();
    assert_eq!(sent.len(), 1);
    assert_eq!(sent[0].recipients, [guest]);
}

#[tokio::test]
async fn booking_verification_never_queues_unstored_bytes() {
    let queue = MockBookingQueue(Mutex::default());
    for store in [None, Some(&FailedUpload as &dyn BookingMailObjectStore)] {
        verification(
            store,
            &queue,
            "https://mail.example",
            "host@example.com",
            "guest@example.com",
            "Office Hours",
            "booking-token",
        )
        .await;
    }
    assert!(queue.0.lock().unwrap().is_empty());
}

#[tokio::test]
async fn booking_expiry_reports_failed_worker_transactions() {
    use setjoin_calendar::worker::booking_expiry::{BookingExpiryRunner, BookingExpiryStore};
    struct Stale;
    impl BookingExpiryStore for Stale {
        fn expire_due(&self) -> BoxFuture<'_, Result<(), String>> {
            Box::pin(async { Err("lost lease".into()) })
        }
    }
    let expiry = BookingExpiryRunner::new(std::sync::Arc::new(Stale));
    assert_eq!(expiry.tick().await, Err("lost lease".into()));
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
    fn claim_now<'a>(
        &'a self,
        _sub_id: i64,
        _calendar_id: i64,
        _url: &'a str,
    ) -> setjoin_calendar::worker::subscription_sync::BoxFuture<
        'a,
        Result<Option<DueSubscription>, String>,
    > {
        Box::pin(async { Ok(None) })
    }
    fn apply_refresh<'a>(
        &'a self,
        _sub: &'a DueSubscription,
        _events_json: &'a str,
        _etag: &'a [u8],
        _last_modified: &'a [u8],
    ) -> setjoin_calendar::worker::subscription_sync::BoxFuture<'a, Result<(), String>> {
        Box::pin(async { Ok(()) })
    }
    fn record_status<'a>(
        &'a self,
        _sub: &'a DueSubscription,
        _status: &'a str,
        _err: &'a str,
    ) -> setjoin_calendar::worker::subscription_sync::BoxFuture<'a, Result<(), String>> {
        Box::pin(async { Ok(()) })
    }
}

#[tokio::test]
async fn subscription_sync_runner_claims_due_over_store_seam() {
    let store = Arc::new(MockSyncStore(Mutex::new(0)));
    let runner = SubscriptionSyncRunner::new(store.clone()).unwrap();
    runner.tick().await;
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
    let headers = record_text(&records[0]).expect("UTF-8 column names");
    assert!(record_text(&vec![b"Name".to_vec(), vec![0xc0, 0x80]]).is_err());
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

#[test]
fn dav_mounts_match_only_their_decoded_subtrees() {
    use setjoin_calendar::http::{caldav, carddav};
    for (name, matches) in [
        ("caldav", caldav::matches as fn(&str) -> bool),
        ("carddav", carddav::matches),
    ] {
        assert!(matches(&format!("/{name}/")));
        assert!(matches(&format!("/{name}%2Fusers/anna")));
        assert!(!matches(&format!("/{name}")));
        assert!(!matches(&format!("/{name}-elsewhere/")));
        assert!(!matches(&format!("/{name}%2Delsewhere/")));
    }
}

#[test]
fn calendar_mail_preserves_the_two_legacy_text_encodings() {
    let payload = r#"{"uid":"event-7","title":"会議\r\nOne,Two;Three","organizerEmail":"owner@example.com","start":"2026-12-13T15:30:00+08:00","end":"2026-12-13T16:30:00+08:00","attendees":[{"email":"guest@example.com","name":"Ada, QA"}]}"#;
    let booking = setjoin_calendar::booking_mail::invite(payload)
        .expect("valid times")
        .expect("booking invite");
    let imip = Imip::invite(payload).expect("iMIP invite");
    for message in [&booking.mime, &imip.mime] {
        assert!(message.contains("Subject: Invitation: 会議One,Two;Three\r\n"));
        assert!(message.contains("ATTENDEE;CN=\"Ada, QA\":mailto:guest@example.com\r\n"));
        assert!(message.contains("DTSTART:20261213T073000Z\r\n"));
    }
    assert!(booking.mime.contains(r"SUMMARY:会議\r\nOne\,Two\;Three"));
    assert!(imip.mime.contains(r"SUMMARY:会議\nOne\,Two\;Three"));
}
