//! SQLSTATE faults injected at the public delivery transaction. Group by
//! the externally documented reason (docs/reducer-error-codes.md). No SQL
//! exception message or hint may appear in the service's public diagnostic.
use super::*;
const RETRY: Reply = Code(451, "4.3.0 Temporary failure, please try again later");
const MAILBOX_FULL: Reply = Code(552, "5.2.2 Mailbox full");
const SENDING_LIMIT: Reply = Code(552, "5.2.2 Sending quota exceeded");
const POLICY: Reply = Code(550, "5.7.1 Message rejected by policy");
const MISSING: Reply = Code(550, "5.1.1 Recipient address rejected: no such user");

#[tokio::test]
async fn mapped_and_unmapped_delivery_failures() {
    // Hints disambiguate codes used by unrelated reducers. An unknown
    // reason must never turn a transient failure into a permanent bounce.
    let mut members = vec![
        ("BZ001-no-hint".to_owned(), RETRY),
        ("BZ001-other-type".to_owned(), RETRY),
        ("BZ081-bad-outcome".to_owned(), RETRY),
        ("BZ099-last-global".to_owned(), RETRY),
        ("BZ006-account-not-found".to_owned(), RETRY),
        ("BZ041-invalid-arguments".to_owned(), RETRY),
        ("23505-infra".to_owned(), RETRY),
        ("ZZ999-unknown".to_owned(), RETRY),
    ];
    for (kind, codes) in [
        (MAILBOX_FULL, &[1, 9, 148][..]),
        (SENDING_LIMIT, &[4, 196]),
        (
            MISSING,
            &[
                7, 19, 20, 21, 30, 33, 38, 42, 49, 51, 53, 60, 74, 81, 84, 86, 91, 99, 101, 103,
                112, 113, 114, 118, 121, 125, 130, 132, 134, 139, 169, 170, 185, 268, 270, 272,
                300, 302, 310, 317, 321,
            ],
        ),
        (
            POLICY,
            &[
                2, 3, 5, 15, 45, 52, 61, 65, 66, 69, 71, 107, 116, 140, 161, 163, 164, 166, 167,
                171, 173, 175, 176, 186, 187, 194, 199, 203, 204, 211, 213, 215, 216, 217, 218,
                219, 220, 223, 236, 239, 244, 250, 253, 258, 273, 277, 284, 307, 308, 311, 314,
                323,
            ],
        ),
        (RETRY, &[8]),
    ] {
        members.extend(
            codes
                .iter()
                .map(|code| (format!("BZ{code:03}-normal"), kind)),
        );
    }
    let names = members.iter().map(|(n, _)| n.as_str()).collect::<Vec<_>>();
    let scripts = cases(include_str!("../../../oracle/errors-requests.json"), &names);
    for (case, (name, status)) in scripts.iter().zip(members) {
        eprintln!("SMTP reducer {name}");
        let sqlstate = name.split_once('-').unwrap().0;
        assert!(case["setup_sql"]
            .as_str()
            .unwrap()
            .contains(&format!("ERRCODE='{sqlstate}'")));
        conversation(
            case,
            one(&[HELLO, Capabilities, OK, OK, READ, status, BYE, End]),
        )
        .await;
    }
}

#[tokio::test]
async fn failure_for_first_mailbox_rolls_back_the_entire_envelope() {
    // Retain both delay orders. Alice has the first mailbox in canonical
    // lock order regardless of the latency for Alice or Bob.
    let plans = [
        (
            "first-completed-BZ001-precedes-XX000-slow-bob@smtp1-other.test",
            MAILBOX_FULL,
        ),
        (
            "first-completed-XX000-precedes-BZ001-slow-bob@smtp1-other.test",
            RETRY,
        ),
        (
            "first-completed-BZ001-precedes-XX000-slow-alice@smtp1.test",
            RETRY,
        ),
        (
            "first-completed-XX000-precedes-BZ001-slow-alice@smtp1.test",
            MAILBOX_FULL,
        ),
    ];
    let cases = cases(
        include_str!("../../../oracle/fanout-requests.json"),
        &plans.map(|(name, _)| name),
    );
    for (case, (name, status)) in cases.iter().zip(plans) {
        eprintln!("SMTP two-recipient rollback {name}");
        conversation(
            case,
            one(&[HELLO, Capabilities, OK, OK, OK, READ, status, BYE, End]),
        )
        .await;
    }
}

#[tokio::test]
async fn invalid_delivery_result_rolls_back_the_message_and_receipt() {
    let cases: Vec<Value> =
        serde_json::from_str(include_str!("../../../oracle/errors-requests.json")).unwrap();
    let mut case = cases[0].clone();
    for result in [
        "SELECT v_id,NULL::bigint,NULL::bigint,NULL::boolean",
        "SELECT v_id,1::bigint,NULL::bigint,false",
        "SELECT v_id,NULL::bigint,1::bigint,true",
        "SELECT v_id,NULL::bigint,NULL::bigint,false FROM generate_series(1,2)",
        "SELECT v_id,NULL::bigint,NULL::bigint,false WHERE false",
    ] {
        case["setup_sql"] = json!(format!(
            "CREATE OR REPLACE FUNCTION public.smtp_inbound_deliver(
            p_params jsonb, p_envelope_from text, p_envelope_to text)
            RETURNS TABLE (message_id bigint, subject_user_id bigint, subject_mailbox_id bigint,
                           publication_enrolled boolean)
            LANGUAGE plpgsql AS $$ DECLARE v_id bigint; BEGIN
            v_id := deliver_json(p_params);
            RETURN QUERY {result}; END $$;"
        ));
        conversation(
            &case,
            one(&[HELLO, Capabilities, OK, OK, READ, RETRY, BYE, End]),
        )
        .await;
    }
}

#[tokio::test]
async fn suppressed_receipt_rolls_back_the_message() {
    let cases: Vec<Value> =
        serde_json::from_str(include_str!("../../../oracle/errors-requests.json")).unwrap();
    let mut case = cases[0].clone();
    case["setup_sql"] = json!(crate::SUPPRESS_RECEIPT);
    case["teardown_sql"] = json!(crate::RESTORE_RECEIPT);
    conversation(
        &case,
        one(&[HELLO, Capabilities, OK, OK, READ, RETRY, BYE, End]),
    )
    .await;
}
