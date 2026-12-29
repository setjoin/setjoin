//! SQLSTATE faults injected at the public delivery transaction. Group by
//! the externally documented reason (docs/reducer-error-codes.md). No SQL
//! exception message or hint may appear in the service's public diagnostic.
use super::*;
const RETRY: Reply = Code(451, "4.3.0 Temporary failure, please try again later");
const MAILBOX_FULL: Reply = Code(552, "5.2.2 Mailbox full");
const SENDING_LIMIT: Reply = Code(552, "5.2.2 Sending quota exceeded");
const POLICY: Reply = Code(550, "5.7.1 Message rejected by policy");
const MISSING: Reply = Code(550, "5.1.1 Recipient address rejected: no such user");

const ERRORS: &str = include_str!("../../../oracle/errors-requests.json");

// The listener reads all seven columns from sql/reducers/smtp_inbound_deliver.sql.
// The four-column compatibility wrapper is never called by these conversations.
fn reducer_sql(body: &str) -> String {
    format!(
        "CREATE OR REPLACE FUNCTION public.smtp_inbound_deliver_v2(
            p_params jsonb, p_envelope_from text, p_envelope_to text)
         RETURNS TABLE(message_id bigint, subject_user_id bigint, subject_mailbox_id bigint,
                       publication_enrolled boolean, outcome text, received_at timestamptz,
                       delivery_evidence jsonb)
         LANGUAGE plpgsql VOLATILE SECURITY INVOKER SET search_path = pg_catalog, public
         AS $smtp1$ BEGIN {body} END $smtp1$;"
    )
}

fn fault_cases(input: &str, names: &[&str]) -> Vec<Value> {
    let mut scripts = cases(input, names);
    for case in &mut scripts {
        assert_eq!(case["restore_reducer"], true);
        case["setup_sql"] = json!(reducer_sql(case["fault_sql"].as_str().unwrap()));
    }
    scripts
}

fn direct_case(name: &str) -> Value {
    let scripts: Vec<Value> = serde_json::from_str(ERRORS).unwrap();
    json!({"name": name, "steps": scripts[0]["steps"], "restore_reducer": true})
}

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
    let scripts = fault_cases(ERRORS, &names);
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
    let cases = fault_cases(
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

// Start from one real delivery with Alice's seeded ownership. A broken fixture
// must return 552, distinct from the expected malformed-result deferral.
const DELIVER: &str = "
    delivery_evidence := public.deliver_json_internal_v2(p_params, p_envelope_to);
    outcome := delivery_evidence->>'outcome';
    message_id := (delivery_evidence#>>'{leaves,0,message_id}')::bigint;
    received_at := (delivery_evidence#>>'{leaves,0,received_at}')::timestamptz;
    SELECT w.publication_enrolled, w.subject_user_id, w.subject_mailbox_id
      INTO STRICT publication_enrolled, subject_user_id, subject_mailbox_id
      FROM public.webhook_mail_committed_publish(
          message_id, 'mail.received', 'smtp_inbound', p_envelope_from, p_envelope_to, 1) w;
    IF outcome IS DISTINCT FROM 'delivered' OR publication_enrolled IS NOT TRUE
       OR subject_user_id IS DISTINCT FROM 9348011 OR subject_mailbox_id IS DISTINCT FROM 9348021
       OR NOT EXISTS (
          SELECT 1 FROM public.messages m
          JOIN public.webhook_publications w ON w.subject_mailbox_id=m.mailbox_id
           AND w.subject_user_id=9348011 AND w.event_id='mail-received-'||m.id
           AND w.event_type='mail.received' AND w.payload->>'to'=p_envelope_to
          WHERE m.mailbox_id=9348021 AND m.id=smtp_inbound_deliver_v2.message_id
            AND m.received_at=smtp_inbound_deliver_v2.received_at
            AND m.raw_ref=p_params->>'p_raw_ref'
       ) THEN RAISE EXCEPTION 'expected a real delivery and publication'; END IF;";

async fn expect_invalid_result(body: &str) {
    let mut case = direct_case("invalid delivery result");
    case["setup_sql"] = json!(reducer_sql(&format!(
        "{body} EXCEPTION WHEN OTHERS THEN
             RAISE EXCEPTION 'invalid fixture' USING ERRCODE='BZ009';"
    )));
    conversation(
        &case,
        one(&[HELLO, Capabilities, OK, OK, READ, RETRY, BYE, End]),
    )
    .await;
}

#[tokio::test]
async fn invalid_delivery_result_rolls_back_the_message_and_receipt() {
    for fault in [
        "publication_enrolled := NULL; RETURN NEXT;",
        "subject_mailbox_id := NULL; RETURN NEXT;",
        "subject_user_id := NULL; RETURN NEXT;",
        "RETURN NEXT; RETURN NEXT;",
        "RETURN;",
        "outcome := NULL; RETURN NEXT;",
        "received_at := NULL; RETURN NEXT;",
        "delivery_evidence := '[]'::jsonb; RETURN NEXT;",
        "delivery_evidence := jsonb_set(delivery_evidence, '{leaves}', '[]'); RETURN NEXT;",
    ] {
        eprintln!("SMTP invalid delivery result {fault}");
        expect_invalid_result(&format!("{DELIVER} {fault}")).await;
    }
}

#[tokio::test]
async fn delivered_claim_without_a_copy_or_publication_defers() {
    // A positive identity and matching leaf cannot stand in for a committed copy.
    expect_invalid_result(
        "message_id := 9348099;
         subject_user_id := 9348011;
         subject_mailbox_id := 9348021;
         publication_enrolled := true;
         outcome := 'delivered';
         received_at := transaction_timestamp();
         delivery_evidence := jsonb_build_object(
             'outcome', outcome, 'envelope_to', p_envelope_to,
             'leaves', jsonb_build_array(jsonb_build_object(
                 'outcome', outcome, 'envelope_to', p_envelope_to,
                 'subject_user_id', subject_user_id, 'subject_mailbox_id', subject_mailbox_id,
                 'message_id', message_id, 'received_at', received_at)));
         RETURN NEXT;",
    )
    .await;
}

#[tokio::test]
async fn assertion_failure_restores_the_live_reducer() {
    use futures_util::FutureExt;
    let marker = "deliberate SMTP script length mismatch";
    let mut case = direct_case(marker);
    case["setup_sql"] = json!(reducer_sql("RAISE EXCEPTION 'must be restored';"));
    let error = std::panic::AssertUnwindSafe(conversation(&case, vec![]))
        .catch_unwind()
        .await
        .expect_err("the empty reply script must fail");
    assert!(error
        .downcast_ref::<String>()
        .is_some_and(|message| message.contains(marker)));

    // The unmodified listener must commit the same single DATA and its receipt.
    mail::run(&direct_case("after restore"), mail::ACCEPT, false).await;
}

#[tokio::test]
async fn suppressed_receipt_rolls_back_the_message() {
    let mut case = direct_case("suppressed receipt");
    case["setup_sql"] = json!(crate::SUPPRESS_RECEIPT);
    case["teardown_sql"] = json!(crate::RESTORE_RECEIPT);
    conversation(
        &case,
        one(&[HELLO, Capabilities, OK, OK, READ, RETRY, BYE, End]),
    )
    .await;
}
