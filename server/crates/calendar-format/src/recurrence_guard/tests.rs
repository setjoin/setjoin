use super::*;
use jiff::{civil::date, ToSpan};

const SCOPE: SeriesScope<'static> = SeriesScope {
    tenant_id: 17,
    owner_mailbox_id: 23,
    calendar_id: 91,
    generation: 12,
    uid: "Review@example.org",
};
const START: &str = "DTSTART:20260302T090000Z";
const DAILY: &str = "FREQ=DAILY;COUNT=3";

fn event(body: &str) -> String {
    format!("BEGIN:VEVENT\nUID:{}\n{body}\nEND:VEVENT\n", SCOPE.uid)
}

fn master(rule: &str) -> String {
    event(&format!("{START}\nRRULE:{rule}"))
}

fn moved(id: &str) -> String {
    event(&format!("RECURRENCE-ID:{id}\nDTSTART:20260319T120000Z"))
}

fn check(input: &str) -> Result<Summary, Denial> {
    validate_recurrence(Some(SCOPE), SCOPE, input.as_bytes())
}

#[test]
fn access_precedes_decode_and_every_binding_dimension_is_mandatory() {
    let valid = master(DAILY);
    assert_eq!(validate_recurrence(None, SCOPE, &[0xff]), Err(AccessDenied));
    for n in [-1, 0, 42] {
        for key in [
            SeriesScope {
                tenant_id: n,
                ..SCOPE
            },
            SeriesScope {
                owner_mailbox_id: n,
                ..SCOPE
            },
            SeriesScope {
                calendar_id: n,
                ..SCOPE
            },
            SeriesScope {
                generation: n,
                ..SCOPE
            },
        ] {
            assert_eq!(
                validate_recurrence(Some(SCOPE), key, valid.as_bytes()),
                Err(AccessDenied)
            );
            if n <= 0 {
                assert_eq!(
                    validate_recurrence(Some(key), key, valid.as_bytes()),
                    Err(AccessDenied)
                );
            }
        }
    }
    assert_eq!(format!("{SCOPE:?}"), "SeriesScope([redacted])");
    let other = SeriesScope {
        uid: "review@example.org",
        ..SCOPE
    };
    assert_eq!(
        validate_recurrence(Some(other), SCOPE, valid.as_bytes()),
        Err(AccessDenied)
    );
    assert_eq!(
        check(&valid.replace(SCOPE.uid, other.uid)),
        Err(AccessDenied)
    );
    let detached = moved("20260303T090000Z").replace(SCOPE.uid, other.uid);
    assert_eq!(check(&(valid + &detached)), Err(AccessDenied));
}

#[test]
fn uid_is_exact_and_byte_bounded() {
    let full = "é".repeat(MAX_UID_BYTES / 2);
    for uid in ["", " ", "a ", "a\nb", "a\0b", "a\\nb", &format!("{full}x")] {
        let scope = SeriesScope { uid, ..SCOPE };
        let input = master(DAILY).replace(SCOPE.uid, uid);
        assert_eq!(
            validate_recurrence(Some(scope), scope, input.as_bytes()),
            Err(AccessDenied)
        );
    }
    let scope = SeriesScope {
        uid: &full,
        ..SCOPE
    };
    let input = master(DAILY).replace(SCOPE.uid, &full);
    assert!(validate_recurrence(Some(scope), scope, input.as_bytes()).is_ok());
}

#[test]
fn moved_excluded_slot_is_identified_before_exclusion_across_dst() {
    let master = event(
        "DTSTART;TZID=\"America/New_York\":20260307T090000\n\
         RRULE:freq=DAILY;CO\n\tUNT=3\n\
         EXDATE;TZID=America/New_York:20260308T090000\n\
         EXDATE:20260309T130000Z",
    );
    let detached = moved("20260308T130000Z");
    let input = format!("BEGIN:VCALENDAR\nVERSION:2.0\n{detached}{master}END:VCALENDAR\n");
    assert_eq!(
        check(&input.replace('\n', "\r\n")),
        Ok(Summary {
            original_starts: 3,
            exdates: 2,
            overrides: 1
        })
    );
    assert_eq!(
        check(&input.replace("20260308T130000Z", "20260308T140000Z")),
        Err(OrphanInstance)
    );
    let local =
        event("RECURRENCE-ID;TZID=America/New_York:20260308T090000\nDTSTART:20260310T090000Z");
    assert_eq!(
        check(&(master + &local + &detached)),
        Err(DuplicateInstance)
    );
}

#[test]
fn rejects_orphans_and_duplicate_identities_in_either_order() {
    let master = master("FREQ=WEEKLY;BYDAY=MO,WE;COUNT=3");
    let detached = moved("20260304T090000Z");
    assert_eq!(check(&detached), Err(OrphanInstance));
    assert_eq!(check(&format!("{master}{master}")), Err(InvalidCalendar));
    assert_eq!(
        check(&format!("{master}{detached}{detached}")),
        Err(DuplicateInstance)
    );
    for id in [
        "20260225T090000Z",
        "20260303T090000Z",
        "20260309T090001Z",
        "20260311T090000Z",
    ] {
        assert_eq!(
            check(&format!("{}{master}", moved(id))),
            Err(OrphanInstance)
        );
        let input = master.replace(START, &format!("{START}\nEXDATE:{id}"));
        assert_eq!(check(&input), Err(OrphanInstance));
    }
    for extra in [
        "RRULE:FREQ=DAILY;COUNT=1",
        "EXDATE:20260304T090000Z",
        "RECURRENCE-ID:20260304T090000Z",
    ] {
        let input = detached.replace("END:VEVENT", &format!("{extra}\nEND:VEVENT"));
        assert!(check(&format!("{master}{input}")).is_err());
    }
    let repeated = event(&format!(
        "{START}\nRRULE:{DAILY}\nEXDATE:20260302T090000Z,20260302T090000Z"
    ));
    assert_eq!(check(&repeated), Err(DuplicateInstance));
}

#[test]
fn leap_days_are_real_dates_and_distinct_from_timed_midnight() {
    let input = event(
        "DTSTART;VALUE=DATE:20240229\nRRULE:FREQ=YEARLY;COUNT=3\n\
         EXDATE;VALUE=DATE:20280229,20320229",
    );
    assert_eq!(
        check(&input),
        Ok(Summary {
            original_starts: 3,
            exdates: 2,
            overrides: 0
        })
    );
    assert_eq!(
        check(&input.replace("20280229", "20250229")),
        Err(InvalidTime)
    );
    assert_eq!(
        check(&input.replace("COUNT=3", "UNTIL=20320228")),
        Err(OrphanInstance)
    );
    assert!(check(&input.replace("COUNT=3", "UNTIL=20320229")).is_ok());
    assert!(check(&input.replace("COUNT=3", "UNTIL=20320229T000000Z")).is_err());
    let timed = moved("20280229T000000Z");
    assert_eq!(check(&(input + &timed)), Err(OrphanInstance));
}

#[test]
fn rejects_invalid_calendar_dates_and_leap_seconds_in_each_position() {
    for bad in [
        "19000229T090000Z",
        "20260229T090000Z",
        "20260431T090000Z",
        "00000101T090000Z",
        "20260001T090000Z",
        "20260302T240000Z",
        "20260302T096000Z",
        "20161231T235960Z",
        "20260302T090000.1Z",
        "20260302T090000+0000",
        "20260302T090000",
        "20260302",
        "20260302T090000Z,20260303T090000Z",
        "20260302T090000ZZ",
    ] {
        assert_eq!(
            check(&event(&format!("DTSTART:{bad}\nRRULE:{DAILY}"))),
            Err(InvalidTime)
        );
        assert_eq!(
            check(&master(&format!("FREQ=DAILY;UNTIL={bad}"))),
            Err(InvalidTime)
        );
        assert_eq!(check(&(master(DAILY) + &moved(bad))), Err(InvalidTime));
        for key in ["DTEND", "EXDATE", "DTSTAMP", "CREATED", "LAST-MODIFIED"] {
            if key == "EXDATE" && bad.contains(',') {
                continue;
            }
            assert_eq!(
                check(&event(&format!("{START}\nRRULE:{DAILY}\n{key}:{bad}"))),
                Err(InvalidTime)
            );
        }
    }
}

#[test]
fn gaps_and_folds_fail_for_explicit_and_generated_times() {
    for (before, bad) in [
        ("20260307T023000", "20260308T023000"),
        ("20261031T013000", "20261101T013000"),
    ] {
        let start = format!("DTSTART;TZID=America/New_York:{before}");
        let series = event(&format!("{start}\nRRULE:{DAILY}"));
        assert_eq!(check(&series), Err(InvalidTime));
        assert!(check(&series.replace("COUNT=3", "COUNT=1")).is_ok());
        for key in ["DTSTART", "EXDATE", "RECURRENCE-ID", "DTEND"] {
            let line = format!("{key};TZID=America/New_York:{bad}");
            let input = if key == "DTSTART" {
                line
            } else {
                format!("{START}\n{line}")
            };
            assert_eq!(
                check(&event(&format!("{input}\nRRULE:{DAILY}"))),
                Err(InvalidTime)
            );
        }
    }
}

#[test]
fn no_zone_fallback_or_ambiguous_parameters() {
    for spec in [
        "TZID=Etc/Unknown",
        "TZID=Missing/Nowhere",
        "TZID=../UTC",
        "TZID=/UTC",
        "TZID=",
        "TZID=america/new_york",
        "TZID=+01:00",
        "TZID=UTC;TZID=UTC",
        "TZID=\"UTC",
        "TZID=UTC;VALUE=DATE",
        "VALUE=DATE;VALUE=DATE-TIME",
        "TZID=UTC;X-HINT=0",
    ] {
        assert!(check(&event(&format!(
            "DTSTART;{spec}:20260302T090000\nRRULE:{DAILY}"
        )))
        .is_err());
    }
    for line in [
        "DTSTART;TZID=UTC:20260302T090000Z",
        "DTSTART;VALUE=DATE;TZID=UTC:20260302",
        "DTSTART;VALUE=DATE-TIME:20260302",
        "DTSTART;TZID=UTC:20260302T090000\nEXDATE;TZID=Europe/London:20260302T090000",
        "DTSTART:20260302T090000Z\nRECURRENCE-ID;RANGE=THISANDFUTURE:20260302T090000Z",
    ] {
        assert!(check(&event(&format!("{line}\nRRULE:{DAILY}"))).is_err());
    }
}

#[test]
fn rejects_ambiguous_unbounded_and_unsupported_rules() {
    for rule in [
        "",
        "COUNT=2",
        "FREQ=DAILY",
        "FREQ=DAILY;COUNT=2;UNTIL=20260303T090000Z",
        "FREQ=DAILY;COUNT=0",
        "FREQ=DAILY;COUNT=+2",
        "FREQ=DAILY;COUNT=18446744073709551616",
        "FREQ=DAILY;COUNT=2;count=1",
        "FREQ=DAILY;freq=DAILY;COUNT=2",
        "FREQ=DAILY;UNTIL=20260302T085959Z",
        "FREQ=DAILY;UNTIL=é",
        "FREQ=DAILY;COUNT=2;",
        "FREQ=DAILY;;COUNT=2",
        "FREQ=SECONDLY;COUNT=1",
        "FREQ=MINUTELY;COUNT=1",
        "FREQ=HOURLY;COUNT=1",
        "FREQ=WEEKLY;BYMONTHDAY=2;COUNT=1",
        "FREQ=WEEKLY;BYDAY=1MO;COUNT=1",
        "FREQ=DAILY;BYDAY=TU;COUNT=1",
        "FREQ=DAILY;COUNT=2;BYSETPOS=1",
    ] {
        assert!(check(&master(rule)).is_err(), "{rule:?}");
    }
    for extra in [
        "INTERVAL=0",
        "INTERVAL=-1",
        "INTERVAL=3661",
        "BYSECOND=60",
        "BYHOUR=4",
        "BYMINUTE=3",
        "BYMONTH=0",
        "BYMONTH=13",
        "BYMONTH=03,3",
        "BYMONTHDAY=0",
        "BYMONTHDAY=-32",
        "BYDAY=MO,",
        "BYDAY=XX",
        "BYDAY=MO,MO",
        "BYDAY=MO;BYSETPOS=367",
        "WKST=X",
        "BYYEARDAY=1",
        "BYWEEKNO=2",
        "X=1",
        "by\n hour=1",
        " COUnt=1",
    ] {
        assert!(
            check(&master(&format!("{DAILY};{extra}"))).is_err(),
            "{extra:?}"
        );
    }
}

#[test]
fn period_filters_and_inclusive_end_are_applied_before_membership() {
    for (rule, last) in [
        (
            "FREQ=WEEKLY;INTERVAL=2;BYDAY=MO,WE;WKST=SU;COUNT=3",
            "20260316",
        ),
        ("FREQ=MONTHLY;BYDAY=1MO;COUNT=2", "20260406"),
        (
            "FREQ=MONTHLY;BYDAY=MO,TU,WE,TH,FR;BYSETPOS=1;COUNT=2",
            "20260401",
        ),
        ("FREQ=YEARLY;BYMONTH=3;BYMONTHDAY=-30;COUNT=2", "20270302"),
        ("FREQ=DAILY;UNTIL=20260304T090000Z", "20260304"),
    ] {
        let input = master(rule) + &moved(&format!("{last}T090000Z"));
        assert!(check(&input).is_ok(), "{rule}");
    }
    let input = master("FREQ=DAILY;UNTIL=20260304T085959Z") + &moved("20260304T090000Z");
    assert_eq!(check(&input), Err(OrphanInstance));
}

#[test]
fn count_and_scan_budgets_are_independent() {
    let full = master(&format!("FREQ=DAILY;COUNT={MAX_OCCURRENCES}"));
    assert_eq!(check(&full).map(|s| s.original_starts), Ok(MAX_OCCURRENCES));
    for rule in [
        "FREQ=DAILY;COUNT=4097",
        "FREQ=DAILY;COUNT=2147483647",
        "FREQ=DAILY;UNTIL=99990101T000000Z",
        "FREQ=YEARLY;INTERVAL=101;COUNT=2",
        "FREQ=DAILY;INTERVAL=3660;COUNT=11",
    ] {
        assert_eq!(check(&master(rule)), Err(LimitExceeded));
    }
    assert!(check(&master("FREQ=DAILY;INTERVAL=3660;COUNT=10")).is_ok());
    assert_eq!(check(&master(&"X".repeat(4097))), Err(LimitExceeded));
    let near_end = full.replace("20260302", "99991231");
    assert_eq!(check(&near_end), Err(InvalidTime));
}

#[test]
fn list_width_and_work_limits_apply_even_with_few_results() {
    let positions = (1..=64)
        .map(|n| n.to_string())
        .collect::<Vec<_>>()
        .join(",");
    let filter = format!("FREQ=YEARLY;BYMONTH=3;BYDAY=MO;BYSETPOS={positions}");
    assert!(check(&master(&format!("{filter};COUNT=2"))).is_ok());
    assert_eq!(
        check(&master(&format!("{filter},65;COUNT=2"))),
        Err(LimitExceeded)
    );
    // At most five March Mondays per year. Even 22 full periods exceed
    // the comparison budget with 64 positions, well before the day limit.
    assert_eq!(
        check(&master(&format!("{filter};COUNT=110"))),
        Err(LimitExceeded)
    );
    assert!(check(&master("FREQ=YEARLY;BYMONTH=3;BYDAY=MO;COUNT=110")).is_ok());
}

#[test]
fn until_distance_and_physical_line_count_have_hard_edges() {
    let day = date(2026, 3, 2);
    for distance in [3660, 3661] {
        let end = day.checked_add(distance.days()).unwrap();
        let input = master(&format!(
            "FREQ=DAILY;UNTIL={}T090000Z",
            end.strftime("%Y%m%d")
        ));
        let result = check(&input).map(|s| s.original_starts);
        assert_eq!(
            result,
            if distance == 3660 {
                Ok(3661)
            } else {
                Err(LimitExceeded)
            }
        );
    }
    let base = master(DAILY);
    let padding = "ATTENDEE:mailto:a@example.org\n".repeat(MAX_LINES - base.lines().count());
    let full = base.replace("END:VEVENT", &format!("{padding}END:VEVENT"));
    assert!(check(&full).is_ok());
    assert_eq!(check(&(full + "END:VEVENT\n")), Err(LimitExceeded));
}

#[test]
fn exception_limits_are_inclusive() {
    let mut exdates = Vec::new();
    let mut overrides = String::new();
    for (index, day) in date(2026, 3, 2)
        .series(1.day())
        .take(MAX_EXDATES + 1)
        .enumerate()
    {
        let id = format!("{}T090000Z", day.strftime("%Y%m%d"));
        if index <= MAX_OVERRIDES {
            overrides.push_str(&moved(&id));
        }
        exdates.push(id);
        let input = event(&format!(
            "{START}\nRRULE:FREQ=DAILY;COUNT=300\nEXDATE:{}",
            exdates.join(",")
        ));
        if index == MAX_OVERRIDES - 1 {
            assert!(check(&format!("{input}{overrides}")).is_ok());
        } else if index == MAX_OVERRIDES {
            assert_eq!(check(&format!("{input}{overrides}")), Err(LimitExceeded));
        }
        if index == MAX_EXDATES - 1 {
            assert!(check(&input).is_ok());
        } else if index == MAX_EXDATES {
            assert_eq!(check(&input), Err(LimitExceeded));
        }
    }
}

#[test]
fn payload_and_unfolded_line_limits_are_inclusive() {
    let mut input = master(DAILY);
    let prefix = "DESCRIPTION:";
    while input.len() < MAX_PAYLOAD_BYTES {
        let width = (MAX_PAYLOAD_BYTES - input.len() - 1).min(MAX_LINE_BYTES);
        let line = format!("{prefix}{}\nEND:VEVENT", "x".repeat(width - prefix.len()));
        input = input.replace("END:VEVENT", &line);
    }
    assert_eq!(input.len(), MAX_PAYLOAD_BYTES);
    assert!(check(&input).is_ok());
    assert_eq!(check(&(input + "\n")), Err(LimitExceeded));
    let line = "x".repeat(MAX_LINE_BYTES - prefix.len());
    let folded = event(&format!("{START}\nRRULE:{DAILY}\n{prefix}{line}\n x"));
    assert_eq!(check(&folded), Err(LimitExceeded));
    assert_eq!(
        validate_recurrence(Some(SCOPE), SCOPE, &[0xff]),
        Err(InvalidCalendar)
    );
}

#[test]
fn malformed_components_never_degrade_into_partial_series() {
    let valid = master(DAILY);
    for input in [
        String::new(),
        event(START),
        format!(" {valid}"),
        format!("BEGIN:VCALENDAR\n{valid}"),
        format!("{valid}BEGIN:VEVENT\n"),
        format!("{valid}END:VCALENDAR\n"),
        valid.replace("END:VEVENT", "END:VTODO"),
        valid.replace("UID:", "X-UID:"),
        valid.replace(START, &format!("{START}\n{START}")),
        valid.replace(START, &format!("{START}\nUID:{}", SCOPE.uid)),
        valid.replace(START, &format!("{START}\nRRULE:{DAILY}")),
        valid.replace(START, &format!("{START}\nRDATE:20260304T090000Z")),
        valid.replace(START, &format!("{START}\nEXDATE:20260304T090000Z,")),
        valid.replace(START, &format!("{START}\nDTEND:20260302T090000Z")),
        valid.replace(START, &format!("{START}\rSUMMARY:text")),
        valid.replace("DAILY", "DA\0ILY"),
        valid.replace("DAILY", "DA\n  ILY"),
    ] {
        assert!(check(&input).is_err(), "{input:?}");
    }
}
