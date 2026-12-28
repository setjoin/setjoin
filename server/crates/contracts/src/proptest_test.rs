use proptest::prelude::*;
use proptest::test_runner::RngSeed;

use crate::authority::{AuthorityKey, ResourceScope};
use crate::command::{CommandEnvelope, ContractBinding, OperationRecord, OperationResult};
use crate::csv::{escape_formula, record, Reader, Record};
use crate::erp_contracts::{CompanyTxScope, JurisdictionPackCode, SuiteApp, SuiteRef};
use crate::error::ContractError;
use crate::go_quote::quote;
use crate::ids::{parse_uuid, ActorId, Digest, Generation, MailboxId, OperationId};
use crate::rfc3339::{is_strict, parse_strict, StrictParts};

fn cfg() -> ProptestConfig {
    ProptestConfig {
        cases: 256,
        max_shrink_iters: 1024,
        failure_persistence: None,
        rng_seed: RngSeed::Fixed(0x5E71_0713_0000_0001),
        ..ProptestConfig::default()
    }
}

fn format_rfc3339(parts: &StrictParts, frac_digits: usize, use_z: bool) -> String {
    let frac = if frac_digits == 0 {
        String::new()
    } else {
        let full = format!("{:09}", parts.nanosecond);
        format!(".{}", &full[..frac_digits])
    };
    let tz = if use_z {
        "Z".to_owned()
    } else {
        let sign = if parts.offset_secs < 0 { '-' } else { '+' };
        let abs = parts.offset_secs.abs();
        format!("{sign}{:02}:{:02}", abs / 3600, (abs % 3600) / 60)
    };
    format!(
        "{:04}-{:02}-{:02}T{:02}:{:02}:{:02}{frac}{tz}",
        parts.year, parts.month, parts.day, parts.hour, parts.minute, parts.second
    )
}

fn days_in_month(year: i16, month: i8) -> i8 {
    let leap = (year % 4 == 0 && year % 100 != 0) || year % 400 == 0;
    match month {
        1 | 3 | 5 | 7 | 8 | 10 | 12 => 31,
        4 | 6 | 9 | 11 => 30,
        2 if leap => 29,
        _ => 28,
    }
}

proptest! {
    #![proptest_config(cfg())]

    #[test]
    fn erp_keys_never_normalize_or_truncate(
        raw in prop_oneof!["[a-zA-Z0-9_-]{1,132}", "\\PC{0,132}"],
    ) {
        if let Ok(app) = raw.parse::<SuiteApp>() {
            prop_assert_eq!(app.as_str(), raw.as_str());
        }
        if let Ok(code) = raw.parse::<JurisdictionPackCode>() {
            prop_assert_eq!(code.as_str(), raw.as_str());
        }
        let scope = CompanyTxScope::new(1, 2, 3).unwrap();
        let link = SuiteRef::new(scope, "record", SuiteApp::NoteSet, &raw);
        let valid = (1..=128).contains(&raw.len())
            && raw.chars().all(|c| c.is_ascii_alphanumeric() || c == '-' || c == '_');
        prop_assert_eq!(link.is_ok(), valid);
        if let Ok(link) = link {
            prop_assert_eq!(link.item_id(), raw.as_str());
            prop_assert_eq!(link.validate(&[link]), Ok(()));
        }
    }

    #[test]
    fn rfc3339_arbitrary_strings_never_panic_and_match_is_strict(raw in "\\PC{0,64}") {
        let parsed = parse_strict(&raw);
        prop_assert_eq!(parsed.is_some(), is_strict(&raw));
        if let Some(p) = parsed {
            prop_assert!((0..=9999).contains(&p.year));
            prop_assert!((1..=12).contains(&p.month));
            prop_assert!((1..=days_in_month(p.year, p.month)).contains(&p.day));
            prop_assert!((0..=23).contains(&p.hour));
            prop_assert!((0..=59).contains(&p.minute));
            prop_assert!((0..=59).contains(&p.second));
            prop_assert!((0..=999_999_999).contains(&p.nanosecond));
            prop_assert!((-86_340..=86_340).contains(&p.offset_secs));
        }
    }

    #[test]
    fn rfc3339_valid_parts_round_trip(
        year in 1970i16..=2099,
        month in 1i8..=12,
        day_raw in 1i8..=31,
        hour in 0i8..=23,
        minute in 0i8..=59,
        second in 0i8..=59,
        frac_digits in 0usize..=9,
        subsec in 0i32..=999_999_999,
        use_z in any::<bool>(),
        off_neg in any::<bool>(),
        off_h in 0i32..=23,
        off_m in 0i32..=59,
    ) {
        let day = day_raw.min(days_in_month(year, month));
        let scale = 10i32.pow((9 - frac_digits) as u32);
        let nanosecond = if frac_digits == 0 { 0 } else { (subsec / scale) * scale };
        let mag = off_h * 3600 + off_m * 60;
        let offset_secs = if use_z { 0 } else if off_neg { -mag } else { mag };
        let expected = StrictParts {
            year,
            month,
            day,
            hour,
            minute,
            second,
            nanosecond,
            offset_secs,
        };
        let wire = format_rfc3339(&expected, frac_digits, use_z);
        prop_assert_eq!(parse_strict(&wire), Some(expected));

        // Non-strict Temporal/RFC3339 extensions must always be rejected.
        let lower_t = wire.replacen('T', "t", 1);
        prop_assert_eq!(parse_strict(&lower_t), None);
        let space_sep = wire.replacen('T', " ", 1);
        prop_assert_eq!(parse_strict(&space_sep), None);
        let with_zone = format!("{wire}[UTC]");
        prop_assert_eq!(parse_strict(&with_zone), None);
    }

    #[test]
    fn rfc3339_rejects_excess_fractional_digits_and_leap_seconds(
        extra in "[0-9]{1,4}"
    ) {
        let too_many_frac = format!("2026-05-01T12:34:56.123456789{extra}Z");
        prop_assert_eq!(parse_strict(&too_many_frac), None);
        prop_assert_eq!(parse_strict("2026-05-01T12:34:60Z"), None);
    }

    #[test]
    fn parse_uuid_and_digest_hex_round_trip(bytes in any::<[u8; 16]>(), digest_bytes in any::<[u8; 32]>()) {
        let hex32: String = bytes.iter().map(|b| format!("{b:02x}")).collect();
        let canonical = parse_uuid(&hex32).expect("32 hex chars parse as UUID");
        prop_assert_eq!(canonical.len(), 36);
        let lower = canonical.to_ascii_lowercase();
        prop_assert_eq!(canonical.as_str(), lower.as_str());
        prop_assert_eq!(parse_uuid(&canonical), Some(canonical.clone()));
        prop_assert_eq!(parse_uuid(&format!("urn:uuid:{}", canonical.to_ascii_uppercase())), Some(canonical.clone()));
        prop_assert_eq!(parse_uuid(&format!("{{{canonical}}}")), Some(canonical.clone()));
        for wrapper in [format!("x{canonical}y"), format!("{{{canonical}x"), format!("[{canonical}]"), format!(" {canonical} ")] {
            prop_assert_eq!(parse_uuid(&wrapper), None);
        }

        let d_hex: String = digest_bytes.iter().map(|b| format!("{b:02x}")).collect();
        let parsed = Digest::from_hex(&d_hex).expect("64 hex chars parse as Digest");
        prop_assert_eq!(parsed, Digest(digest_bytes));
    }

    #[test]
    fn parse_uuid_arbitrary_input_never_panics_and_outputs_canonical(raw in "\\PC{0,64}") {
        if let Some(out) = parse_uuid(&raw) {
            prop_assert_eq!(out.len(), 36);
            prop_assert_eq!(parse_uuid(&out), Some(out));
        }
    }

    #[test]
    fn command_envelope_enforces_fail_closed_validation(
        actor in 1i64..=10_000,
        mailbox in 1i64..=10_000,
        gen in 1u64..=1000,
        op in any::<[u8; 16]>(),
        def in any::<[u8; 32]>(),
        fix in any::<[u8; 32]>(),
        payload in any::<[u8; 32]>(),
    ) {
        let actor_id = ActorId::new(actor).expect("positive actor");
        let mailbox_id = MailboxId::new(mailbox).expect("positive mailbox");
        let generation = Generation(gen);
        let authority = AuthorityKey {
            actor: actor_id,
            scope: ResourceScope::Mailbox(mailbox_id),
            generation,
        };
        let binding = ContractBinding {
            major: 1,
            definition: Digest(def),
            fixtures: Digest(fix),
        };
        let env = CommandEnvelope {
            operation: OperationId(op),
            authority,
            binding,
            payload_digest: Digest(payload),
            command: (),
        };
        if op == [0; 16] {
            prop_assert_eq!(env.validate(authority, binding), Err(ContractError::InvalidEnvelope));
        } else {
            prop_assert_eq!(env.validate(authority, binding), Ok(()));
            let wrong_major = ContractBinding { major: 2, ..binding };
            prop_assert_eq!(env.validate(authority, wrong_major), Err(ContractError::UnsupportedVersion));

            let rec = OperationRecord {
                operation: OperationId(op),
                authority,
                payload_digest: Digest(payload),
                result: OperationResult::Accepted(42u8),
            };
            prop_assert_eq!(rec.lookup(&env, authority, binding), Ok(&OperationResult::Accepted(42u8)));
        }
    }

    #[test]
    fn csv_and_go_quote_never_panic_on_arbitrary_input(
        bytes in proptest::collection::vec(any::<u8>(), 0..128),
        cells in proptest::collection::vec("\\PC{0,32}", 0..8),
    ) {
        let q = quote(&bytes);
        prop_assert!(q.starts_with('"') && q.ends_with('"'));
        let escaped: Vec<String> = cells.iter().map(|c| escape_formula(c)).collect();
        let rec = record(&escaped);
        prop_assert!(rec.ends_with('\n'));
        let mut reader = Reader::new(rec.as_bytes());
        if rec != "\n" {
            prop_assert_eq!(reader.read(), Record::Fields(escaped));
        }
        prop_assert_eq!(reader.read(), Record::Eof);

        let mut reader = Reader::new(&bytes);
        // Even a malformed record consumes at least one byte.
        let mut remaining = bytes.len();
        while reader.read() != Record::Eof {
            prop_assert!(remaining > 0);
            remaining -= 1;
        }
    }
}
mod fuzz_regressions {
    use super::*;

    #[test]
    fn uuid_rejects_unmatched_wrappers_even_around_nil() {
        let nil = "00000000-0000-0000-0000-000000000000";
        assert_eq!(parse_uuid("x00000000-0000-0000-0000-000000000000y"), None);
        assert_eq!(parse_uuid(&format!("{{{nil}x")), None);
        assert_eq!(parse_uuid(&format!("x{nil}}}")), None);
        assert_eq!(parse_uuid(&format!("{{{nil}}}")).as_deref(), Some(nil));
        assert_eq!(crate::ids::parse_nonzero_uuid(nil), None);
        assert_eq!(parse_uuid(&format!("é{nil}")), None);
    }

    #[test]
    fn leap_second_and_non_utc_z_suffix_variants() {
        assert_eq!(parse_strict("2026-12-04T23:59:60Z"), None);
        assert!(parse_strict("2026-12-04T05:00:00Z").is_some());
    }
}
