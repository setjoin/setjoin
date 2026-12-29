use proptest::prelude::*;
use proptest::test_runner::RngSeed;

use crate::ews_recurrence_canon::{from_ews, from_ical};
use crate::recurrence_guard::{validate_recurrence, SeriesScope};
use crate::{
    events_to_json, load_location, parse_component, parse_itip, parse_objects, split_and_parse,
    split_components, validate_rrule,
};

fn cfg() -> ProptestConfig {
    ProptestConfig {
        cases: 256,
        max_shrink_iters: 1024,
        failure_persistence: None,
        rng_seed: RngSeed::Fixed(0x5E71_0713_0000_0004),
        ..ProptestConfig::default()
    }
}

proptest! {
    #![proptest_config(cfg())]

    #[test]
    fn calendar_parsers_never_panic_on_arbitrary_inputs(
        text in "\\PC{0,512}",
        raw in proptest::collection::vec(any::<u8>(), 0..512),
        tz in "\\PC{0,64}",
    ) {
        let _ = split_components(&text);
        let _ = parse_component(&text);
        let _ = parse_objects(&text);
        let _ = split_and_parse(&raw);
        let _ = parse_itip(&text);
        let _ = validate_rrule(&text);
        let _ = load_location(&tz);
        let scope = SeriesScope {
            tenant_id: 1,
            owner_mailbox_id: 2,
            calendar_id: 3,
            generation: 4,
            uid: "series",
        };
        let _ = validate_recurrence(Some(scope), scope, &raw);
        let _ = from_ical(&raw, 32);
        let series = format!(
            "BEGIN:VEVENT\nUID:series\nDTSTART:20260302T090000Z\nRRULE:{text}\nEND:VEVENT\n"
        );
        let _ = validate_recurrence(Some(scope), scope, series.as_bytes());
        let _ = from_ical(series.as_bytes(), 32);
    }

    #[test]
    fn finite_series_round_trip_with_the_first_slot_excluded(
        freq in prop_oneof![Just("DAILY"), Just("WEEKLY"), Just("MONTHLY"), Just("YEARLY")],
        count in 2usize..=32,
        interval in 1u8..=2,
    ) {
        let input = format!(
            "BEGIN:VEVENT\nUID:series\nDTSTART:20260302T090000Z\n\
             RRULE:FREQ={freq};COUNT={count};INTERVAL={interval}\n\
             EXDATE:20260302T090000Z\nEND:VEVENT\n"
        );
        let series = from_ical(input.as_bytes(), count).expect("valid finite series");
        prop_assert_eq!(series.occurrences.len(), count - 1);
        prop_assert_eq!(from_ews(&series.ews, count), Ok(series.clone()));
        prop_assert_eq!(from_ical(series.ical.as_bytes(), count), Ok(series));
    }

    #[test]
    fn validate_rrule_accepts_supported_freqs_and_rejects_subday_and_duplicates(
        freq in prop_oneof![Just("DAILY"), Just("WEEKLY"), Just("MONTHLY"), Just("YEARLY")],
        lower_freq in any::<bool>(),
        with_prefix in any::<bool>(),
        interval in 1u16..=365,
        count in 1u16..=999,
        bad_part in prop_oneof![
            Just("BYHOUR=1"), Just("BYMINUTE=30"), Just("BYSECOND=0"), Just("BYEASTER=0")
        ],
    ) {
        let f = if lower_freq { freq.to_ascii_lowercase() } else { freq.to_owned() };
        let prefix = if with_prefix { "RRULE:" } else { "" };
        let valid = format!("{prefix}FREQ={f};INTERVAL={interval};COUNT={count}");
        prop_assert!(validate_rrule(&valid).is_ok());

        let with_subday = format!("{valid};{bad_part}");
        prop_assert!(validate_rrule(&with_subday).is_err());

        let dup_freq = format!("{valid};FREQ=DAILY");
        prop_assert!(validate_rrule(&dup_freq).is_err());
    }

    #[test]
    fn validate_rrule_rejects_unsupported_frequencies(
        bad_freq in prop_oneof![Just("SECONDLY"), Just("MINUTELY"), Just("HOURLY"), Just("CUSTOM")],
    ) {
        let rule = format!("FREQ={bad_freq};COUNT=2");
        prop_assert!(validate_rrule(&rule).is_err());
    }

    #[test]
    fn vevent_parses_uid_summary_and_serializes_valid_json(
        uid in "[a-zA-Z0-9._-]{1,32}",
        summary in "[a-zA-Z0-9][a-zA-Z0-9 ]{0,31}",
        seq in 0i32..=100,
    ) {
        let ics = format!(
            "BEGIN:VCALENDAR\r\nVERSION:2.0\r\nBEGIN:VEVENT\r\nUID:{uid}\r\n\
             SUMMARY:{summary}\r\nDTSTART:20260501T120000Z\r\nSEQUENCE:{seq}\r\n\
             END:VEVENT\r\nEND:VCALENDAR\r\n"
        );
        let ev = parse_component(&ics).expect("valid VEVENT parses");
        prop_assert_eq!(ev.uid.as_str(), uid.as_str());
        prop_assert_eq!(ev.title.as_str(), summary.as_str());
        prop_assert_eq!(ev.sequence, seq);
        let json_str = events_to_json(&[ev]);
        let parsed: serde_json::Value = serde_json::from_str(&json_str).expect("valid JSON output");
        prop_assert!(parsed.is_array());
        prop_assert_eq!(parsed.as_array().map(Vec::len), Some(1));
        prop_assert_eq!(parsed[0]["title"].as_str(), Some(summary.as_str()));
    }

    #[test]
    fn itip_accepts_supported_methods_and_rejects_duplicates(
        method in prop_oneof![Just("REQUEST"), Just("REPLY"), Just("CANCEL"), Just("COUNTER")],
        uid in "[a-zA-Z0-9_-]{1,24}",
    ) {
        let ics = format!(
            "BEGIN:VCALENDAR\r\nMETHOD:{method}\r\nBEGIN:VEVENT\r\nUID:{uid}\r\n\
             DTSTART:20260501T120000Z\r\nEND:VEVENT\r\nEND:VCALENDAR\r\n"
        );
        let (parsed_method, ev) = parse_itip(&ics).expect("valid iTIP parses");
        prop_assert_eq!(parsed_method, method);
        prop_assert_eq!(ev.uid, uid);

        let dup = format!("METHOD:{method}\r\n{ics}");
        prop_assert_eq!(parse_itip(&dup).err(), Some("duplicate METHOD"));
    }
}
mod fuzz_regressions {
    use super::*;

    #[test]
    fn empty_and_subday_rrule_fail_closed() {
        assert!(parse_component("").is_err());
        assert!(validate_rrule("RRULE:FREQ=DAILY;BYHOUR=1").is_err());
    }
}

#[test]
fn invalid_feed_encoding_rejects_the_entire_update() {
    let event = "BEGIN:VEVENT\r\nUID:ok\r\nSUMMARY:tea & <cake>\r\n\
                 DTSTART:20260501T120000Z\r\nEND:VEVENT\r\n";
    let (events, errors) = split_and_parse(event.as_bytes());
    assert_eq!(errors, 0);
    assert_eq!(events.len(), 1);
    let payload = events_to_json(&events);
    assert!(payload.contains("tea & <cake>"));
    assert_eq!(
        serde_json::from_str::<serde_json::Value>(&payload).ok(),
        Some(serde_json::json!([{
            "uid":"ok", "title":"tea & <cake>", "start":"2026-05-01T12:00:00Z",
            "status":"confirmed", "isAllDay":false, "timeZone":"UTC",
            "description":"", "location":"", "recurrenceRule":""
        }]))
    );

    let mut malformed = event.as_bytes().to_vec();
    malformed.extend_from_slice(
        b"BEGIN:VEVENT\r\nUID:bad\r\nSUMMARY:\xe2\x82\r\n\
          DTSTART:20260501T120000Z\r\nEND:VEVENT\r\n",
    );
    let (events, errors) = split_and_parse(&malformed);
    assert!(events.is_empty());
    assert_eq!(errors, 1);
}
