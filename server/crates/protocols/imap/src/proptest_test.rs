use proptest::prelude::*;
use proptest::test_runner::RngSeed;

use crate::folders::equal_fold;
use crate::messages::{
    format_uid_ranges, parse_seq_set, parse_strict_ascending_set_no_star,
    parse_uid_set_strict_no_star, uid_in_ranges,
};
use crate::session::{canonical_mailbox, parse_select_args, split_args, split_command_line};

fn cfg() -> ProptestConfig {
    ProptestConfig {
        cases: 256,
        max_shrink_iters: 1024,
        failure_persistence: None,
        rng_seed: RngSeed::Fixed(0x5E71_0713_0000_0005),
        ..ProptestConfig::default()
    }
}

proptest! {
    #![proptest_config(cfg())]

    #[test]
    fn imap_parsers_never_panic_on_arbitrary_strings(
        raw in "\\PC{0,256}",
        probe_uid in 1i64..=1000,
    ) {
        let ranges = parse_seq_set(&raw);
        let _ = uid_in_ranges(probe_uid, &ranges, 100);
        let _ = parse_uid_set_strict_no_star(&raw);
        let _ = parse_strict_ascending_set_no_star(&raw);
        let _ = split_args(&raw);
        let _ = split_command_line(&raw);
        let _ = parse_select_args(&raw);
        for kind in [crate::oauth::Mechanism::Xoauth2, crate::oauth::Mechanism::OAuthBearer] {
            let _ = kind.request(raw.as_bytes());
            let _ = kind.request(format!("n,,\x01auth=Bearer {raw}\x01\x01").as_bytes());
        }
        let _ = canonical_mailbox(&raw);
        let _ = equal_fold(&raw, "INBOX");
    }

    #[test]
    fn strict_ascending_uid_set_round_trips_and_computes_exact_cardinality(
        gaps in proptest::collection::vec((1u32..=50, 0u32..=25), 1..12)
    ) {
        let mut cur = 0u32;
        let mut ranges = Vec::with_capacity(gaps.len());
        let mut expected_total = 0u64;
        for (gap, len) in gaps {
            cur = cur.saturating_add(gap);
            let hi = cur.saturating_add(len);
            ranges.push((i64::from(cur), i64::from(hi)));
            expected_total += u64::from(len) + 1;
            cur = hi;
        }
        let wire = format_uid_ranges(&ranges);
        let (parsed, total) = parse_strict_ascending_set_no_star(&wire)
            .expect("canonical ascending UID ranges re-parse");
        let parsed_pairs: Vec<(i64, i64)> = parsed.iter().map(|r| (r.lo, r.hi)).collect();
        prop_assert_eq!(parsed_pairs, ranges);
        prop_assert_eq!(total, expected_total);

        // Star or zero must always fail strict non-star parsers.
        let with_star = format!("{wire},*");
        prop_assert_eq!(parse_strict_ascending_set_no_star(&with_star), None);
        prop_assert_eq!(parse_uid_set_strict_no_star(&with_star), None);
        prop_assert_eq!(parse_strict_ascending_set_no_star("0"), None);
    }

    #[test]
    fn canonical_mailbox_and_command_line_preserve_contracts(
        tag in "[a-zA-Z0-9]{1,8}",
        cmd in "[a-zA-Z]{2,12}",
        args in "[a-zA-Z0-9 \"*()]{0,64}",
        inbox_case in "[iI][nN][bB][oO][xX]",
    ) {
        prop_assert_eq!(canonical_mailbox(&inbox_case), "Inbox");
        let line = format!("{tag} {cmd} {args}");
        let (ptag, pcmd, pargs) = split_command_line(&line).expect("valid command line splits");
        prop_assert_eq!(ptag, tag.as_str());
        prop_assert_eq!(pcmd, cmd.as_str());
        prop_assert_eq!(pargs, args.trim_start());
    }
}
