//! Complete EWS requests, in-memory subscription delivery and free/busy responses.

use setjoin_http_wire::ews_availability::{
    self as availability, AvailabilityError, BusyStatus, CalendarEvent, FreeBusyView, TimeWindow,
    MAX_ATTENDEES, MAX_EVENTS_PER_ATTENDEE, MAX_WINDOW_DAYS,
};
use setjoin_http_wire::ews_dispatch::{self, Operation};
use setjoin_http_wire::ews_soap::{validate_response, SoapError};
use setjoin_http_wire::ews_streaming_notify::{
    self as streaming, Change, ChangeKind, Error as StreamError, FrameKind, Item, StatusEvent,
    StreamingSubscription, HEARTBEAT_SECS,
};
use setjoin_http_wire::ews_subscription::{Event, Mode, Subscription, MAX_EVENTS_PER_POLL};

const MAILBOX: i64 = 42;
const ID: &str = "calendar-1";
const START: &str = "2026-01-01T00:00:00Z";
const END: &str = "2026-01-01T00:05:01Z";

fn soap(operation: &str) -> String {
    format!(
        "<s:Envelope xmlns:s='http://schemas.xmlsoap.org/soap/envelope/' \
         xmlns:m='http://schemas.microsoft.com/exchange/services/2006/messages' \
         xmlns:t='http://schemas.microsoft.com/exchange/services/2006/types'>\
         <s:Body>{operation}</s:Body></s:Envelope>"
    )
}

fn stream_request(minutes: &str) -> String {
    soap(&format!(
        "<m:GetStreamingEvents><m:SubscriptionIds>\
         <t:SubscriptionId>{ID}</t:SubscriptionId></m:SubscriptionIds>\
         <m:ConnectionTimeout>{minutes}</m:ConnectionTimeout></m:GetStreamingEvents>"
    ))
}

fn change(watermark: u64) -> Event<Change<'static>> {
    Event {
        watermark,
        payload: Change {
            kind: ChangeKind::Modified,
            item: Item {
                id: "meeting&1",
                parent_folder_id: "calendar",
            },
            timestamp: START,
        },
    }
}

#[test]
fn streaming_and_pull_deliver_the_same_ordered_pages_across_reconnect() {
    let xml = stream_request("30");
    let operation = ews_dispatch::classify(xml.as_bytes()).unwrap();
    assert_eq!(operation, Operation::GetStreamingEvents);
    let request = streaming::decode_request(xml.as_bytes()).unwrap();
    let mut stream =
        StreamingSubscription::new(MAILBOX, ID, 7, 0, 3600, MAX_EVENTS_PER_POLL + 1).unwrap();
    let mut pull = Subscription::new(Mode::Pull { timeout_minutes: 1 }, 7, 0, 3600).unwrap();
    // Gaps represent changes outside the authorized folder.
    let mut pending = Vec::new();
    for i in 0..=MAX_EVENTS_PER_POLL {
        let watermark = 9 + 2 * i as u64;
        stream.enqueue(MAILBOX, 1, change(watermark)).unwrap();
        pending.push(change(watermark));
    }

    let mut remaining = pending.as_slice();
    for expected_count in [MAX_EVENTS_PER_POLL, 1] {
        let previous = pull.watermark();
        let connection = stream.open(MAILBOX, request, previous, 2).unwrap();
        let page = pull.poll(2, previous, remaining).unwrap();
        let frame = stream
            .poll(MAILBOX, &connection, previous, 2)
            .unwrap()
            .unwrap();
        validate_response(frame.xml.as_bytes(), operation).unwrap();
        assert_eq!(frame.kind, FrameKind::Events);
        assert_eq!(frame.previous_watermark, page.previous_watermark);
        assert_eq!(frame.watermark, page.watermark);
        assert_eq!(frame.more_events, page.more_events);
        assert_eq!(page.events.len(), expected_count);
        assert_eq!(page.more_events, remaining.len() > expected_count);
        assert!(frame.xml.contains(&format!(
            "<t:SubscriptionId>{ID}</t:SubscriptionId><t:PreviousWatermark>{previous}</t:PreviousWatermark>\
             <t:MoreEvents>{}</t:MoreEvents>", page.more_events
        )));
        let mut delivered = frame.xml.split("<t:ModifiedEvent>").skip(1);
        for event in page.events {
            let expected = format!("<t:Watermark>{}</t:Watermark>", event.watermark);
            assert!(delivered.next().unwrap().starts_with(&expected));
        }
        assert_eq!(delivered.next(), None);
        remaining = &remaining[expected_count..];
        // Dropping this connection must preserve any undelivered page.
    }
    assert!(remaining.is_empty());
    assert_eq!(
        stream.open(MAILBOX, request, 7, 3).unwrap_err(),
        StreamError::InvalidWatermark
    );
}

#[test]
fn heartbeat_and_timeout_preserve_the_cursor_and_queued_calendar_change() {
    let xml = stream_request("1");
    let request = streaming::decode_request(xml.as_bytes()).unwrap();
    let mut stream = StreamingSubscription::new(MAILBOX, ID, 7, 0, 90, 1).unwrap();
    let first = stream.open(MAILBOX, request, 7, 0).unwrap();
    assert_eq!(first.deadline_secs(), 60);
    assert_eq!(
        stream.poll(MAILBOX, &first, 7, HEARTBEAT_SECS - 1),
        Ok(None)
    );
    let beat = stream
        .poll(MAILBOX, &first, 7, HEARTBEAT_SECS)
        .unwrap()
        .unwrap();
    assert_eq!(beat.kind, FrameKind::Status(StatusEvent::Heartbeat));
    assert_eq!((beat.previous_watermark, beat.watermark), (7, 7));
    validate_response(beat.xml.as_bytes(), Operation::GetStreamingEvents).unwrap();
    assert!(beat
        .xml
        .contains("<t:StatusEvent><t:Watermark>7</t:Watermark></t:StatusEvent>"));

    stream.enqueue(MAILBOX, 59, change(10)).unwrap();
    let closed = stream.poll(MAILBOX, &first, 7, 60).unwrap().unwrap();
    assert_eq!(closed.kind, FrameKind::Closed);
    assert_eq!(closed.watermark, 7);
    validate_response(closed.xml.as_bytes(), Operation::GetStreamingEvents).unwrap();
    assert!(closed
        .xml
        .contains("<m:ConnectionStatus>Closed</m:ConnectionStatus>"));
    assert!(!closed.xml.contains("<m:Notifications>"));
    let next = stream.open(MAILBOX, request, closed.watermark, 60).unwrap();
    assert_eq!(next.deadline_secs(), 90);
    assert_eq!(
        stream.poll(MAILBOX, &first, 7, 60),
        Err(StreamError::StaleConnection)
    );
    assert_eq!(
        stream.poll(MAILBOX + 1, &next, 7, 90),
        Err(StreamError::MailboxScope)
    );
    let frame = stream.poll(MAILBOX, &next, 7, 61).unwrap().unwrap();
    assert_eq!(frame.watermark, 10);
    assert!(frame.xml.contains(r#"<t:ItemId Id="meeting&amp;1"/>"#));
    assert_eq!(
        stream.poll(MAILBOX, &next, 10, 90),
        Err(StreamError::Expired)
    );
    assert_eq!(
        stream.open(MAILBOX, request, 10, 61).unwrap_err(),
        StreamError::Expired
    );
}

#[test]
fn only_valid_changes_trigger_overflow_and_revocation_stops_resumed_delivery() {
    let xml = stream_request("2");
    let request = streaming::decode_request(xml.as_bytes()).unwrap();
    let mut stream = StreamingSubscription::new(MAILBOX, ID, 0, 0, 300, 1).unwrap();
    let live = stream.open(MAILBOX, request, 0, 0).unwrap();
    stream.enqueue(MAILBOX, 1, change(2)).unwrap();
    let mut invalid = change(3);
    invalid.payload.timestamp = "2026-02-29T00:00:00Z";
    assert_eq!(
        stream.enqueue(MAILBOX, 1, invalid),
        Err(StreamError::InvalidChange)
    );
    assert_eq!(
        stream.enqueue(MAILBOX, 1, change(2)),
        Err(StreamError::InvalidWatermark)
    );
    let first = stream.poll(MAILBOX, &live, 0, 1).unwrap().unwrap();
    assert_eq!(first.kind, FrameKind::Events);
    assert_eq!(first.watermark, 2);
    for watermark in [3, 5, 8] {
        stream.enqueue(MAILBOX, 2, change(watermark)).unwrap();
    }
    let missed = stream.poll(MAILBOX, &live, 2, 2).unwrap().unwrap();
    validate_response(missed.xml.as_bytes(), Operation::GetStreamingEvents).unwrap();
    assert_eq!(missed.kind, FrameKind::Status(StatusEvent::Missed));
    assert_eq!((missed.previous_watermark, missed.watermark), (2, 8));
    assert!(missed
        .xml
        .contains("<m:ResponseCode>ErrorMissedNotificationEvents</m:ResponseCode>"));
    assert!(missed
        .xml
        .contains("<t:StatusEvent><t:Watermark>8</t:Watermark></t:StatusEvent>"));
    assert!(!missed.xml.contains("ItemId"));
    assert_eq!(
        stream.open(MAILBOX, request, 2, 3).unwrap_err(),
        StreamError::InvalidWatermark
    );
    let resumed = stream.open(MAILBOX, request, missed.watermark, 3).unwrap();
    stream.enqueue(MAILBOX, 4, change(9)).unwrap();
    stream.revoke(MAILBOX).unwrap();
    assert_eq!(
        stream.poll(MAILBOX, &resumed, 8, 4),
        Err(StreamError::Revoked)
    );
    assert_eq!(
        stream.open(MAILBOX, request, 8, 5).unwrap_err(),
        StreamError::Revoked
    );
}

fn availability_request(count: usize, end: &str, interval: u16) -> String {
    let attendees: String = (0..count)
        .map(|i| format!(
            "<t:MailboxData><t:Email><t:Address>user{i}@example.org</t:Address></t:Email></t:MailboxData>"
        ))
        .collect();
    // At the maximum eastward offset this local start is midnight UTC.
    soap(&format!(
        "<m:GetUserAvailabilityRequest><t:TimeZone><t:Bias>-840</t:Bias></t:TimeZone>\
         <m:MailboxDataArray>{attendees}</m:MailboxDataArray>\
         <t:FreeBusyViewOptions><t:TimeWindow>\
         <t:StartTime>2026-01-01T14:00:00</t:StartTime><t:EndTime>{end}</t:EndTime>\
         </t:TimeWindow><t:MergedFreeBusyIntervalInMinutes>{interval}</t:MergedFreeBusyIntervalInMinutes>\
         <t:RequestedView>DetailedMerged</t:RequestedView></t:FreeBusyViewOptions>\
         </m:GetUserAvailabilityRequest>"
    ))
}

#[test]
fn calendar_notification_then_availability_refresh_preserves_order_and_partial_slot() {
    let xml = stream_request("1");
    let request = streaming::decode_request(xml.as_bytes()).unwrap();
    let mut stream = StreamingSubscription::new(MAILBOX, ID, 0, 0, 120, 1).unwrap();
    let connection = stream.open(MAILBOX, request, 0, 0).unwrap();
    stream.enqueue(MAILBOX, 1, change(1)).unwrap();
    let frame = stream.poll(MAILBOX, &connection, 0, 1).unwrap().unwrap();
    assert!(frame.xml.contains(r#"<t:ParentFolderId Id="calendar"/>"#));
    assert!(!frame.xml.contains("Subject"));

    // The host supplies separately authorized views after the change.
    let body = availability_request(2, END, 5);
    let op = ews_dispatch::classify(body.as_bytes()).unwrap();
    assert_eq!(op, Operation::GetUserAvailability);
    let req = availability::decode_request(body.as_bytes()).unwrap();
    assert_eq!(req.offset_minutes, 840);
    assert_eq!(req.attendees[0].address, "user0@example.org");
    assert_eq!(req.attendees[1].address, "user1@example.org");
    let mut views = [
        FreeBusyView {
            events: vec![CalendarEvent {
                window: TimeWindow {
                    start: START.into(),
                    end: "2026-01-01T00:05:00Z".into(),
                },
                status: BusyStatus::Busy,
                subject: Some("Planning & <review>".into()),
                location: None,
            }],
            merged: vec![BusyStatus::Busy, BusyStatus::Free],
            working_hours: None,
        },
        FreeBusyView {
            merged: vec![BusyStatus::NoData],
            ..FreeBusyView::default()
        },
    ];
    assert_eq!(
        availability::encode_response(&req, &views[..1]),
        Err(AvailabilityError::AttendeeCount)
    );
    assert_eq!(
        availability::encode_response(&req, &views),
        Err(AvailabilityError::InvalidView)
    );
    views[1].merged.push(BusyStatus::NoData);
    let response = availability::encode_response(&req, &views).unwrap();
    validate_response(response.as_bytes(), op).unwrap();
    let (first, second) = response.split_once("</m:FreeBusyResponse>").unwrap();
    assert!(first.contains("<t:MergedFreeBusy>20</t:MergedFreeBusy>"));
    assert!(first.contains("<t:Subject>Planning &amp; &lt;review&gt;</t:Subject>"));
    assert!(second.contains("<t:MergedFreeBusy>44</t:MergedFreeBusy>"));
    assert!(!second.contains("CalendarEvent"));
}

#[test]
fn availability_limits_apply_to_both_individual_requests_and_combined_output() {
    let end = "2026-02-12T00:00:00Z";
    let daily = availability_request(MAX_ATTENDEES, end, 1440);
    let req = availability::decode_request(daily.as_bytes()).unwrap();
    assert_eq!(req.attendees.len(), MAX_ATTENDEES);
    let view = FreeBusyView {
        merged: vec![BusyStatus::Free; MAX_WINDOW_DAYS as usize],
        ..FreeBusyView::default()
    };
    let response = availability::encode_response(&req, &vec![view; MAX_ATTENDEES]).unwrap();
    validate_response(response.as_bytes(), Operation::GetUserAvailability).unwrap();
    assert_eq!(
        response.matches("<m:FreeBusyResponse>").count(),
        MAX_ATTENDEES
    );

    // Each five-minute view fits alone, but the full response exceeds the SOAP limit.
    let dense = availability_request(MAX_ATTENDEES, end, 5);
    let req = availability::decode_request(dense.as_bytes()).unwrap();
    let view = FreeBusyView {
        merged: vec![BusyStatus::Free; MAX_WINDOW_DAYS as usize * 24 * 12],
        ..FreeBusyView::default()
    };
    assert_eq!(
        availability::encode_response(&req, &vec![view; MAX_ATTENDEES]),
        Err(AvailabilityError::TooLarge)
    );
}

#[test]
fn calendar_events_must_overlap_the_window_and_fit_the_per_attendee_limit() {
    let xml = availability_request(1, END, 5);
    let req = availability::decode_request(xml.as_bytes()).unwrap();
    let event = CalendarEvent {
        window: TimeWindow {
            start: END.into(),
            end: "2026-01-01T00:06:00Z".into(),
        },
        status: BusyStatus::Tentative,
        subject: None,
        location: None,
    };
    let mut view = FreeBusyView {
        events: vec![event],
        merged: vec![BusyStatus::Free, BusyStatus::Tentative],
        working_hours: None,
    };
    let encode =
        |view: &FreeBusyView| availability::encode_response(&req, std::slice::from_ref(view));
    assert_eq!(encode(&view), Err(AvailabilityError::InvalidWindow));
    view.events[0].window.start = "2026-01-01T00:05:00Z".into();
    view.events
        .resize(MAX_EVENTS_PER_ATTENDEE, view.events[0].clone());
    let response = encode(&view).unwrap();
    assert_eq!(
        response.matches("<t:CalendarEvent>").count(),
        MAX_EVENTS_PER_ATTENDEE
    );
    view.events.push(view.events[0].clone());
    assert_eq!(encode(&view), Err(AvailabilityError::TooLarge));
}

#[test]
fn availability_rejects_out_of_range_fields_before_encoding() {
    use AvailabilityError::*;
    let valid = availability_request(1, END, 5);
    for (xml, error) in [
        (availability_request(0, END, 5), AttendeeCount),
        (
            availability_request(MAX_ATTENDEES + 1, END, 5),
            AttendeeCount,
        ),
        (availability_request(1, START, 5), InvalidWindow),
        (
            availability_request(1, "2026-02-12T00:00:00.000000001Z", 5),
            InvalidWindow,
        ),
        (availability_request(1, END, 4), InvalidInterval),
        (availability_request(1, END, 1441), InvalidInterval),
        (valid.replace("-840", "-841"), InvalidOffset),
        (valid.replace("user0@", "user..0@"), InvalidAttendee),
        (valid.replace("DetailedMerged", "Unknown"), InvalidView),
        (valid.replace("t:Address", "m:Address"), InvalidRequest),
    ] {
        assert_eq!(
            availability::decode_request(xml.as_bytes()),
            Err(error),
            "{xml}"
        );
    }
}

#[test]
fn streaming_rejects_ambiguous_ids_timeouts_and_oversized_envelopes() {
    let valid = stream_request("1");
    for xml in [
        valid.replace(ID, "calendar&#45;1"),
        valid.replace(ID, &"a".repeat(streaming::MAX_ID_BYTES + 1)),
        valid.replace(ID, "first</t:SubscriptionId><t:SubscriptionId>second"),
        valid.replace("t:SubscriptionId", "m:SubscriptionId"),
        valid.replace(
            "</m:GetStreamingEvents>",
            "<m:ConnectionTimeout>2</m:ConnectionTimeout></m:GetStreamingEvents>",
        ),
    ] {
        assert_eq!(
            ews_dispatch::classify(xml.as_bytes()),
            Ok(Operation::GetStreamingEvents)
        );
        assert_eq!(
            streaming::decode_request(xml.as_bytes()),
            Err(StreamError::InvalidRequest)
        );
    }
    for minutes in ["0", "31", "+1", "1.5"] {
        assert_eq!(
            streaming::decode_request(stream_request(minutes).as_bytes()),
            Err(StreamError::InvalidConnectionTimeout)
        );
    }
    let mut padded = valid.into_bytes();
    padded.resize(streaming::MAX_REQUEST_BYTES, b' ');
    assert_eq!(
        streaming::decode_request(&padded).unwrap().subscription_id,
        ID
    );
    padded.push(b' ');
    assert_eq!(
        streaming::decode_request(&padded),
        Err(StreamError::Soap(SoapError::TooLarge))
    );
}

#[test]
fn codecs_reject_crossed_operations_and_share_soap_framing_errors() {
    let stream = stream_request("1");
    let busy = availability_request(1, END, 5);
    assert_eq!(
        streaming::decode_request(busy.as_bytes()),
        Err(StreamError::InvalidRequest)
    );
    assert_eq!(
        availability::decode_request(stream.as_bytes()),
        Err(AvailabilityError::InvalidRequest)
    );
    for xml in [stream, busy] {
        let other = xml.replace(
            "<s:Body>",
            "<s:Header><t:MailboxId>other</t:MailboxId></s:Header><s:Body>",
        );
        assert_eq!(
            ews_dispatch::classify(other.as_bytes()),
            Err(ews_dispatch::Error::MailboxScope)
        );
        for (bad, error) in [
            (
                xml.replace("</s:Body>", "<m:GetItem/></s:Body>"),
                SoapError::InvalidEnvelope,
            ),
            (
                xml.replace("<s:Body>", "<!--extra--><s:Body>"),
                SoapError::ForbiddenMarkup,
            ),
            (format!("{xml}{xml}"), SoapError::InvalidXml),
        ] {
            assert_eq!(
                streaming::decode_request(bad.as_bytes()),
                Err(StreamError::Soap(error))
            );
            assert_eq!(
                availability::decode_request(bad.as_bytes()),
                Err(AvailabilityError::Soap(error))
            );
        }
    }
}
