//! iMIP after committed mail delivery. Assert the owner, event, attendees,
//! per-user budget, independent change counters and pushed event identities.
use super::{
    mail::{group, run, Policy, ACCEPT},
    *,
};

const ALICE: i64 = 9348021;
const BOB: i64 = 9348022;
const MEETING: &str = "smtp6-meeting";
const SLOT: &str = "2030-01-03T10:00:00+00:00";
const ADDRESS: &str = "alice@smtp1.test";
const ORGANIZER: &str = "organizer@external.test";
const RATE: &str = "itip:recipient:9348011";

#[derive(Debug, Clone, Copy)]
pub(super) enum Change {
    None,
    Charge,
    Block,
    Request,
    Reset,
    SignedBytes,
    NewMeeting,
    Cancel(&'static [i64]),
    Reply(&'static str, &'static str),
    Exclude,
    Override,
}
use Change::{Block, Cancel, Charge, Exclude, NewMeeting, Override, Request, Reset, SignedBytes};

fn journal(rows: &mut Value, mailbox: i64, datatype: &str, op: &str) {
    let rows = rows.as_array_mut().unwrap();
    let previous = rows
        .iter()
        .filter(|row| row["mailbox_id"] == mailbox && row["datatype"] == datatype)
        .map(|row| row["state_seq"].as_i64().unwrap())
        .max()
        .unwrap_or_default();
    rows.push(json!({"mailbox_id":mailbox,"datatype":datatype,"op":op,"state_seq":previous+1}));
}
fn notice(
    notices: &mut Vec<Value>,
    mailbox: i64,
    uid: &str,
    occurrence: Option<&str>,
    event: &str,
) -> usize {
    let index = notices.len();
    notices.push(json!({"channel":format!("calendar:{mailbox}"),"payload":{
        "event":event,"event_id":{"uid":uid,"mailbox":mailbox,"recurrence":occurrence}
    }}));
    index
}
fn master(calendar: &mut Value, mailbox: i64) -> &mut Value {
    calendar["states"]
        .as_array_mut()
        .unwrap()
        .iter_mut()
        .find(|row| {
            row["mailbox_id"] == mailbox
                && row["uid"] == MEETING
                && row["recurrence_override"].is_null()
        })
        .expect("seeded meeting")
}
fn charge(change: Change, calendar: &mut Value) {
    let rates = calendar["rates"].as_array_mut().unwrap();
    match change {
        Reset | Block => {
            let [existing] = rates.as_mut_slice() else {
                panic!("one pre-existing counter")
            };
            assert_eq!(*existing, json!({"key":RATE,"count":20,"blocked":false}));
            *existing = if matches!(change, Reset) {
                json!({"key":RATE,"count":1,"blocked":false})
            } else {
                json!({"key":RATE,"count":21,"blocked":true})
            };
        }
        _ => {
            if let Some(existing) = rates.iter_mut().find(|r| r["key"] == RATE) {
                existing["count"] = json!(existing["count"].as_i64().unwrap() + 1);
            } else {
                rates.push(json!({"key":RATE,"count":1,"blocked":false}));
            }
        }
    }
}

pub(super) fn apply(
    change: Change,
    calendar: &mut Value,
    journal_rows: &mut Value,
    notices: &mut Vec<Value>,
) {
    if matches!(
        change,
        Charge | Block | Request | Reset | SignedBytes | NewMeeting | Override
    ) {
        charge(change, calendar);
    }
    let (event, uid, occurrence) = match change {
        Change::None | Charge | Block => return,
        Cancel(mailboxes) => {
            for &mailbox in mailboxes {
                let event = master(calendar, mailbox);
                assert_eq!(event["status"], "confirmed");
                event["status"] = json!("cancelled");
                event["event_state"] = json!(event["event_state"].as_i64().unwrap() + 1);
                journal(journal_rows, mailbox, "CalendarEvent", "updated");
                notice(notices, mailbox, MEETING, None, "itip_cancel");
            }
            return;
        }
        Change::Reply(name, status) => {
            let event = master(calendar, ALICE);
            event["event_state"] = json!(event["event_state"].as_i64().unwrap() + 1);
            let attendee = &mut calendar["attendees"][0];
            assert_eq!(attendee["email"], ADDRESS);
            assert_eq!(attendee["mailbox_id"], ALICE);
            attendee["name"] = json!(name);
            attendee["status"] = json!(status);
            journal(journal_rows, ALICE, "CalendarEvent", "updated");
            let index = notice(notices, ALICE, MEETING, None, "itip_reply");
            notices[index]["payload"]["attendee"] = json!(ADDRESS);
            notices[index]["payload"]["status"] = json!(status);
            return;
        }
        Request | Reset | SignedBytes | NewMeeting => {
            let (uid, title, organizer, name) = match change {
                SignedBytes => ("smtp6-calendar-bytes", "Café", ORGANIZER, ""),
                NewMeeting => ("smtp6-new-uid", "Updated meeting", ORGANIZER, "New name"),
                _ => (
                    "smtp6-request",
                    "Team sync",
                    "visitor@external.test",
                    "Alice",
                ),
            };
            let states = calendar["states"].as_array_mut().unwrap();
            if states
                .iter()
                .any(|e| e["mailbox_id"] == ALICE && e["uid"] == uid)
            {
                return;
            }
            let mut row = states
                .iter()
                .find(|e| e["mailbox_id"] == ALICE)
                .unwrap()
                .clone();
            let next = states
                .iter()
                .filter(|e| e["mailbox_id"] == ALICE)
                .filter_map(|e| e["event_state"].as_i64())
                .max()
                .unwrap_or(0)
                + 1;
            let (start, end, status) = if matches!(change, NewMeeting) {
                (
                    "2030-01-03T12:00:00+00:00",
                    "2030-01-03T13:00:00+00:00",
                    "accepted",
                )
            } else {
                (
                    "2030-01-02T10:00:00+00:00",
                    "2030-01-02T11:00:00+00:00",
                    "needs-action",
                )
            };
            row.as_object_mut().unwrap().extend(json!({
                "uid":uid,"title":title,"all_day":false,"timezone":"UTC","rrule":null,"organizer_email":organizer,"event_state":next,
                "status":"tentative","start_at":start,"end_at":end,"is_meeting":true,
                "sequence":0,"recurrence_override":null,"exdate":null,"description":null,"location":null
            }).as_object().unwrap().clone());
            if matches!(change, Request | Reset) {
                row["description"] = json!("Agenda\nSecond line");
                row["location"] = json!("Room 1");
            }
            states.retain(|e| e["mailbox_id"] != ALICE || !e["uid"].is_null());
            states.push(row);
            calendar["attendees"].as_array_mut().unwrap().push(json!({
                "uid":uid,"mailbox_id":ALICE,"recurrence_override":null,"email":ADDRESS,
                "name":name,"role":"required","status":status,"rsvp":true
            }));
            journal(journal_rows, ALICE, "CalendarEvent", "created");
            ("event_created", uid, None)
        }
        Override | Exclude => {
            let master = master(calendar, ALICE);
            master["exdate"] = json!([SLOT]);
            journal(journal_rows, ALICE, "CalendarEvent", "updated");
            if matches!(change, Override) {
                let mut detached = master.clone();
                detached.as_object_mut().unwrap().extend(json!({
                    "title":"Updated meeting","description":"","location":"","rrule":null,"status":"tentative",
                    "start_at":"2030-01-03T12:00:00+00:00","end_at":"2030-01-03T13:00:00+00:00",
                    "recurrence_override":SLOT,"event_state":1,"exdate":null,"timezone":"UTC",
                }).as_object().unwrap().clone());
                calendar["states"].as_array_mut().unwrap().push(detached);
                let mut attendee = calendar["attendees"][0].clone();
                attendee["recurrence_override"] = json!(SLOT);
                calendar["attendees"].as_array_mut().unwrap().push(attendee);
                journal(journal_rows, ALICE, "CalendarEvent", "created");
                ("event_updated", MEETING, Some(SLOT))
            } else {
                ("event_destroyed", MEETING, None)
            }
        }
    };
    for row in calendar["states"]
        .as_array_mut()
        .unwrap()
        .iter_mut()
        .filter(|e| e["mailbox_id"] == ALICE)
    {
        row["jmap_state"] = json!(row["jmap_state"].as_i64().unwrap() + 1);
    }
    journal(journal_rows, ALICE, "Calendar", "updated");
    let index = notice(notices, ALICE, uid, occurrence, event);
    notices[index]["payload"]["calendar_id"] = json!({"mailbox":ALICE,"name":"Alice calendar"});
}

const REQUESTS: &str = include_str!("../../../oracle/security-imip-requests-requests.json");
const fn change(calendar: Change, base: Policy) -> Policy {
    Policy { calendar, ..base }
}
const INVITE: Policy = change(Request, ACCEPT);
const CANCEL: Change = Cancel(&[ALICE, BOB]);
const LOCAL: Change = Cancel(&[ALICE]);

#[tokio::test]
async fn request_charges_only_the_resolved_owner_before_dedup_and_calendar_selection() {
    group(
        REQUESTS,
        &[
            ("request-first", INVITE),
            ("request-dedup", INVITE),
            ("request-body-attendee-different-envelope", ACCEPT),
            ("request-no-local-attendee", ACCEPT),
            ("request-disabled-user", ACCEPT),
            // The seeded invalid owner fails the mailbox-primary trigger
            // during delivery, before any post-commit iMIP work.
            (
                "request-no-primary",
                Policy {
                    status: scanners::TEMP,
                    ..ACCEPT
                },
            ),
            ("request-no-calendar", change(Charge, ACCEPT)),
            ("request-rate-blocked", change(Reset, ACCEPT)),
        ],
        true,
    )
    .await;
}

fn script(name: &str) -> Value {
    let scripts: Vec<Value> = serde_json::from_str(REQUESTS).unwrap();
    scripts.into_iter().find(|c| c["name"] == name).unwrap()
}
#[tokio::test]
async fn current_window_limit_blocks_imip_without_blocking_mail() {
    let mut case = script("request-rate-blocked");
    // The original seed uses a non-aligned timestamp, which resets the
    // hourly bucket. Exercise a genuinely full active window as well.
    let setup = case["setup_sql"]
        .as_str()
        .unwrap()
        .replace(",20,now()", ",20,date_trunc('hour',now())");
    case["setup_sql"] = json!(setup);
    run(&case, change(Block, ACCEPT), true).await;
}

#[tokio::test]
async fn spf_covers_the_full_role_address_and_recurrence_belongs_to_the_recipient() {
    const SPF: Policy = Policy {
        spf: "pass",
        ..ACCEPT
    };
    group(
        include_str!("../../../oracle/security-imip-roles-requests.json"),
        &[
            ("cancel-spf-both-domains", change(CANCEL, SPF)),
            ("cancel-unsigned-denied", ACCEPT),
            ("cancel-envelope-role-mismatch", SPF),
            ("cancel-body-organizer-mismatch", SPF),
            ("cancel-uid-organizer-isolation", change(LOCAL, SPF)),
            ("cancel-occurrence-spf", change(Exclude, SPF)),
            ("cancel-occurrence-direct-no-alias", change(Exclude, SPF)),
            ("cancel-duplicate-method-denied", SPF),
            ("counter-noop", SPF),
            (
                "reply-accepted",
                change(Change::Reply("New name", "accepted"), SPF),
            ),
            (
                "reply-tentative",
                change(Change::Reply("New name", "tentative"), SPF),
            ),
            (
                "reply-declined",
                change(Change::Reply("New name", "declined"), SPF),
            ),
            ("reply-bogus", SPF),
            ("reply-unsigned-denied", ACCEPT),
            ("reply-wrong-role-denied", SPF),
            ("request-occurrence", change(Override, SPF)),
            ("request-existing-master-dedup", change(Charge, SPF)),
            (
                "request-unknown-occurrence-creates",
                change(NewMeeting, SPF),
            ),
        ],
        true,
    )
    .await;
}

#[tokio::test]
async fn occurrence_request_requires_the_role_even_for_a_high_sequence() {
    let scripts: Vec<Value> = serde_json::from_str(include_str!(
        "../../../oracle/security-imip-roles-requests.json"
    ))
    .unwrap();
    let mut case = scripts
        .into_iter()
        .find(|c| c["name"] == "request-occurrence")
        .unwrap();
    case["steps"][3]["send"] = json!(case["steps"][3]["send"]
        .as_str()
        .unwrap()
        .replace("SUMMARY:", "SEQUENCE:2147483646\r\nSUMMARY:"));
    case["mail_auth"] = json!({});
    case["dns"] = json!({});
    // The message is still delivered. There is no calendar mutation or rate charge.
    run(&case, ACCEPT, true).await;
}

#[tokio::test]
async fn smime_mutations_require_valid_content_and_trust_for_each_domain() {
    const SIGNED: Policy = smime::UNVERIFIED;
    const REPLY: Policy = change(Change::Reply("Alice", "accepted"), SIGNED);
    group(
        include_str!("../../../oracle/security-imip-smime-requests.json"),
        &[
            ("smime-cancel-global", change(CANCEL, SIGNED)),
            ("smime-cancel-recipient-domain", change(LOCAL, SIGNED)),
            ("smime-cancel-foreign-domain", SIGNED),
            ("smime-cancel-unknown-anchor", SIGNED),
            ("smime-cancel-revoked-badge", smime::UNTRUSTED),
            ("smime-cancel-wrong-from", SIGNED),
            ("smime-cancel-second-san", change(CANCEL, SIGNED)),
            ("smime-cancel-tampered", SIGNED),
            ("smime-cancel-occurrence-domain", change(Exclude, SIGNED)),
            ("smime-request-untrusted-no-fallback", SIGNED),
            ("smime-request-valid", change(Charge, SIGNED)),
            ("smime-reply-domain", REPLY),
            ("smime-reply-global", REPLY),
            ("smime-cancel-trailing-unsigned-request", SIGNED),
        ],
        true,
    )
    .await;
}

#[tokio::test]
async fn full_body_dkim_also_requires_alignment_and_exact_role() {
    const DKIM: Policy = Policy {
        dkim: "pass",
        ..ACCEPT
    };
    group(
        include_str!("../../../oracle/security-imip-dkim-requests.json"),
        &[
            ("dkim-cancel-full", change(CANCEL, DKIM)),
            ("dkim-cancel-misaligned", DKIM),
            ("dkim-cancel-full-address-mismatch", DKIM),
            (
                "dkim-reply-full",
                change(Change::Reply("New name", "accepted"), DKIM),
            ),
            ("dkim-cancel-occurrence-full", change(Exclude, DKIM)),
        ],
        true,
    )
    .await;
}

#[tokio::test]
async fn verify_signed_octets_before_decoding_the_calendar_charset() {
    group(
        include_str!("../../../oracle/security-imip-bytes-requests.json"),
        &[(
            "imip-signed-8bit-pristine",
            change(SignedBytes, smime::SIGNED),
        )],
        true,
    )
    .await;
}

#[tokio::test]
async fn unicode_headers_do_not_shift_calendar_boundaries() {
    for prefix in ["K", "İ", "İİ", "KİK"] {
        let mut case = script("request-first");
        let message = case["steps"][3]["send"].as_str().unwrap();
        let (headers, calendar) = message.split_once("Content-Type: text/calendar").unwrap();
        let top = format!("{headers}X-Label: {prefix}\r\nContent-Type: text/calendar{calendar}");
        let body = calendar.strip_suffix(".\r\n").unwrap();
        let nested=format!("{headers}X-Label: {prefix}\r\nContent-Type: multipart/mixed; boundary=XY\r\n\r\n--XY\r\nContent-Type: text/calendar{body}\r\n--XY--\r\n.\r\n");
        for raw in [top, nested] {
            case["steps"][3]["send"] = json!(raw);
            run(&case, INVITE, true).await;
        }
    }
}
