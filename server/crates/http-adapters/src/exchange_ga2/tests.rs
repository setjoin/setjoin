use super::*;
use serde_json::{json, Value};
use ExchangeClient::{AndroidOutlook, IosMailProbe, IosOutlook, Outlook2024Ltsc};
use Journey::*;

const SHA: &str = "0123456789abcdef0123456789abcdef01234567";
const AD: Journey = AdDisableCrossProtocolRevocation;
const PROTOCOLS: [&str; 6] = ["Autodiscover", "Ews", "Eas", "MapiHttp", "Nspi", "Oab"];

fn run() -> Run {
    Run {
        tenant_id: 7,
        run_id: "run-42".into(),
        commit_sha: SHA.into(),
    }
}

fn scope() -> Value {
    json!({"tenant_id": 7, "run_id": "run-42", "commit_sha": SHA})
}

struct Sample {
    client: ExchangeClient,
    journey: Journey,
    doc: Value,
}

impl Sample {
    fn steps(&mut self) -> &mut Value {
        &mut self.doc["observation"][format!("{:?}", self.journey)]
    }

    fn fail(&mut self, step: &str) {
        self.steps()[step] = json!(false);
        self.doc["gap"] = json!({"failing_test_id": "isolated_case", "tracking_issue": 1530});
    }
}

fn sample(client: ExchangeClient, journey: Journey) -> Sample {
    let steps = match journey {
        AutodiscoverSignIn => json!({"discovered": true, "signed_in": true}),
        AttachmentsAndSearch => json!({
            "attachment_sent": true, "attachment_retrieved": true, "search_found_message": true
        }),
        SharedMailboxSendAndRevoke => json!({
            "sent": true, "access_revoked": true, "subsequent_send": "Denied"
        }),
        CalendarScheduleAndCancel => json!({
            "scheduled": true, "cancelled": true, "attendees_updated": true
        }),
        OfflineRestartAndSync => json!({
            "worked_offline": true, "cache_survived_restart": true, "synced_after_reconnect": true
        }),
        AdDisableCrossProtocolRevocation => {
            let rows = PROTOCOLS.map(|protocol| {
                json!({
                    "run": scope(), "protocol": protocol, "before_disable": "Allowed",
                    "after_disable": "Denied", "stale_session_leak": false
                })
            });
            json!({"ad_disabled": true, "client_observed": true, "protocols": rows})
        }
        MigrationCutoverZeroLossZeroDup => Value::Null,
    };
    let doc = json!({
        "run": scope(), "client": format!("{client:?}"), "no_binary_decompilation": true,
        "open_spec": "[MS-OXDSCLI]", "observation": {(format!("{journey:?}")): steps}
    });
    Sample {
        client,
        journey,
        doc,
    }
}

fn matrix() -> Vec<Sample> {
    [Outlook2024Ltsc, AndroidOutlook, IosOutlook, IosMailProbe]
        .into_iter()
        .flat_map(|client| {
            [
                AutodiscoverSignIn,
                AttachmentsAndSearch,
                SharedMailboxSendAndRevoke,
                CalendarScheduleAndCancel,
                OfflineRestartAndSync,
                AD,
            ]
            .map(|journey| sample(client, journey))
        })
        .collect()
}

// Re-pin deliberately altered documents to exercise validation beyond hashing.
fn grade(samples: &[Sample]) -> Result<Scorecard, Rejection> {
    let artifacts: Vec<_> = samples
        .iter()
        .map(|s| {
            let bytes = s.doc.to_string().into_bytes();
            let digest = format!("{:x}", Sha256::digest(&bytes));
            (bytes, digest)
        })
        .collect();
    let evidence: Vec<_> = samples
        .iter()
        .zip(&artifacts)
        .map(|(s, (bytes, digest))| Evidence {
            client: s.client,
            journey: s.journey,
            bytes,
            sha256: digest,
        })
        .collect();
    verify(&run(), &evidence)
}

#[test]
fn complete_matrix_passes_in_any_input_order_without_cutover() {
    let mut samples = matrix();
    samples.reverse();
    let card = grade(&samples).unwrap();
    assert_eq!(card.run(), &run());
    assert_eq!(card.gate(), Gate::Ready);
    assert_eq!(card.cells().len(), 24);
    assert!(card.cells().iter().all(|c| c.outcome == Outcome::Pass));
    assert_eq!(
        card.cells().iter().filter(|c| c.client.required()).count(),
        18
    );
    assert_eq!(
        grade(&[sample(AndroidOutlook, MigrationCutoverZeroLossZeroDup)]),
        Err(Rejection::WrongCell)
    );
}

#[test]
fn probe_failures_are_explicit_even_when_outlook_is_not_ready() {
    let mut samples = matrix();
    for s in samples.iter_mut().filter(|s| s.client == IosMailProbe) {
        s.doc["client"] = json!("IosMail");
        match s.journey {
            OfflineRestartAndSync => s.fail("cache_survived_restart"),
            AD => s.fail("client_observed"),
            _ => {}
        }
    }
    let card = grade(&samples).unwrap();
    assert_eq!(card.gate(), Gate::Ready);
    for journey in [OfflineRestartAndSync, AD] {
        assert!(card.cells().contains(&Cell {
            client: IosMailProbe,
            journey,
            outcome: Outcome::Fail(Gap {
                failing_test_id: "isolated_case".into(),
                tracking_issue: 1530
            }),
        }));
    }
    samples.retain(|s| !(s.client == IosOutlook && s.journey == AttachmentsAndSearch));
    let card = grade(&samples).unwrap();
    assert_eq!(card.gate(), Gate::NotReady);
    assert!(card.cells().contains(&Cell {
        client: IosOutlook,
        journey: AttachmentsAndSearch,
        outcome: Outcome::Missing,
    }));
    assert_eq!(
        card.cells()
            .iter()
            .filter(|c| matches!(c.outcome, Outcome::Fail(_)))
            .count(),
        2
    );
    assert_eq!(grade(&[]).unwrap().gate(), Gate::NotReady);
}

#[test]
fn a_missing_probe_record_is_distinct_from_a_recorded_failure() {
    let mut samples = matrix();
    samples.retain(|s| !(s.client == IosMailProbe && s.journey == AutodiscoverSignIn));
    let incomplete = grade(&samples).unwrap();
    assert_eq!(incomplete.gate(), Gate::NotReady);
    assert!(incomplete.cells().contains(&Cell {
        client: IosMailProbe,
        journey: AutodiscoverSignIn,
        outcome: Outcome::Missing,
    }));
    let mut probe = sample(IosMailProbe, AutodiscoverSignIn);
    probe.fail("signed_in");
    samples.push(probe);
    assert_eq!(grade(&samples).unwrap().gate(), Gate::Ready);
}

#[test]
fn every_outlook_journey_requires_observable_success() {
    for (journey, field) in [
        (AutodiscoverSignIn, "signed_in"),
        (AttachmentsAndSearch, "search_found_message"),
        (SharedMailboxSendAndRevoke, "access_revoked"),
        (CalendarScheduleAndCancel, "attendees_updated"),
        (OfflineRestartAndSync, "synced_after_reconnect"),
        (AD, "client_observed"),
    ] {
        for client in [Outlook2024Ltsc, AndroidOutlook, IosOutlook] {
            let mut samples = matrix();
            let target = samples
                .iter_mut()
                .find(|s| s.client == client && s.journey == journey)
                .unwrap();
            target.fail(field);
            assert_eq!(grade(&samples).unwrap().gate(), Gate::NotReady);
        }
    }
}

// ARCH-048 §5 journey 4 requires cancellation even if attendees saw the invitation.
#[test]
fn calendar_cancellation_failure_is_independent_of_attendee_updates() {
    let baseline = grade(&matrix()).unwrap();
    assert_eq!(baseline.gate(), Gate::Ready);
    assert_eq!(baseline.cells().len(), 24);
    assert!(baseline.cells().iter().all(|c| c.outcome == Outcome::Pass));

    for (client, gate) in [
        (Outlook2024Ltsc, Gate::NotReady),
        (AndroidOutlook, Gate::NotReady),
        (IosOutlook, Gate::NotReady),
        (IosMailProbe, Gate::Ready),
    ] {
        let mut samples = matrix();
        let index = samples
            .iter()
            .position(|s| s.client == client && s.journey == CalendarScheduleAndCancel)
            .unwrap();
        samples[index].steps()["cancelled"] = json!(false);
        assert_eq!(grade(&samples), Err(Rejection::InvalidGap), "{client:?}");

        samples[index].doc["gap"] = json!({
            "failing_test_id": "calendar_cancel",
            "tracking_issue": 1530,
        });
        let card = grade(&samples).unwrap();
        assert_eq!(card.gate(), gate, "{client:?}");
        assert_eq!(card.run(), baseline.run());
        assert_eq!(card.cells().len(), baseline.cells().len());
        assert!(card.cells().contains(&Cell {
            client,
            journey: CalendarScheduleAndCancel,
            outcome: Outcome::Fail(Gap {
                failing_test_id: "calendar_cancel".into(),
                tracking_issue: 1530,
            }),
        }));
        for cell in baseline.cells() {
            if cell.client != client || cell.journey != CalendarScheduleAndCancel {
                assert!(card.cells().contains(cell), "{client:?} changed {cell:?}");
            }
        }

        samples[index].steps()["cancelled"] = json!(true);
        assert_eq!(grade(&samples), Err(Rejection::InvalidGap), "{client:?}");
        samples[index].doc.as_object_mut().unwrap().remove("gap");
        assert_eq!(grade(&samples).unwrap(), baseline, "{client:?}");
    }
}

#[test]
fn a_single_allowed_response_or_stale_session_is_fatal_even_on_a_failed_probe() {
    for (index, protocol) in ExchangeProtocol::ALL.into_iter().enumerate() {
        for client in [Outlook2024Ltsc, IosMailProbe] {
            let mut s = sample(client, AD);
            if client == IosMailProbe {
                s.fail("client_observed");
            }
            s.steps()["protocols"][index]["after_disable"] = json!("Allowed");
            assert_eq!(
                grade(std::slice::from_ref(&s)),
                Err(Rejection::Allowed(protocol))
            );
            s.steps()["protocols"][index]["after_disable"] = json!("Denied");
            s.steps()["protocols"][index]["stale_session_leak"] = json!(true);
            assert_eq!(grade(&[s]), Err(Rejection::StaleSession(protocol)));
        }
    }
    let mut shared = sample(IosOutlook, SharedMailboxSendAndRevoke);
    shared.steps()["subsequent_send"] = json!("Allowed");
    assert_eq!(grade(&[shared]), Err(Rejection::SharedSendAllowed));
}

#[test]
fn requires_actual_disable_and_six_distinct_previously_working_protocols() {
    let mut s = sample(AndroidOutlook, AD);
    s.steps()["ad_disabled"] = json!(false);
    assert_eq!(grade(&[s]), Err(Rejection::MissingDisable));
    let mut s = sample(IosMailProbe, AD);
    s.steps()["protocols"][4]["before_disable"] = json!("Denied");
    assert_eq!(
        grade(&[s]),
        Err(Rejection::NoBaseline(ExchangeProtocol::Nspi))
    );
    let mut s = sample(IosOutlook, AD);
    s.steps()["protocols"][4]["protocol"] = json!("MapiHttp");
    assert_eq!(
        grade(&[s]),
        Err(Rejection::DuplicateProtocol(ExchangeProtocol::MapiHttp))
    );
    for count in [5, 7] {
        let mut s = sample(IosMailProbe, AD);
        let rows = s.steps()["protocols"].as_array_mut().unwrap();
        rows.resize(count, rows[0].clone());
        assert_eq!(grade(&[s]), Err(Rejection::InvalidDocument));
    }
}

#[test]
fn missing_or_unknown_observations_cannot_be_replaced_with_a_pass_label() {
    let mut s = sample(AndroidOutlook, AttachmentsAndSearch);
    s.steps().as_object_mut().unwrap().remove("attachment_sent");
    assert_eq!(grade(&[s]), Err(Rejection::InvalidDocument));
    let mut s = sample(IosOutlook, OfflineRestartAndSync);
    s.doc["outcome"] = json!("pass");
    assert_eq!(grade(&[s]), Err(Rejection::InvalidDocument));
    for field in ["stale_session_leak", "before_disable", "after_disable"] {
        let mut s = sample(IosMailProbe, AD);
        s.steps()["protocols"][0]
            .as_object_mut()
            .unwrap()
            .remove(field);
        assert_eq!(grade(&[s]), Err(Rejection::InvalidDocument));
    }
}

#[test]
fn pins_scope_on_the_cell_and_each_protocol_independently() {
    for (key, replacement) in [
        ("tenant_id", json!(8)),
        ("run_id", json!("run-43")),
        ("commit_sha", json!("b".repeat(40))),
    ] {
        let mut s = sample(Outlook2024Ltsc, AD);
        s.doc["run"][key] = replacement.clone();
        assert_eq!(grade(&[s]), Err(Rejection::RunMismatch));
        let mut s = sample(IosMailProbe, AD);
        s.steps()["protocols"][5]["run"][key] = replacement;
        assert_eq!(grade(&[s]), Err(Rejection::RunMismatch));
    }
}

#[test]
fn digest_is_checked_before_decoding_and_cells_cannot_be_relabelled() {
    let s = sample(AndroidOutlook, AutodiscoverSignIn);
    let bytes = s.doc.to_string().into_bytes();
    let sha = format!("{:x}", Sha256::digest(&bytes));
    let mut entry = Evidence {
        client: IosOutlook,
        journey: s.journey,
        sha256: &sha,
        bytes: &bytes,
    };
    assert_eq!(
        verify(&run(), std::slice::from_ref(&entry)),
        Err(Rejection::WrongCell)
    );
    entry.client = AndroidOutlook;
    entry.journey = OfflineRestartAndSync;
    assert_eq!(
        verify(&run(), std::slice::from_ref(&entry)),
        Err(Rejection::WrongCell)
    );
    entry.journey = s.journey;
    entry.bytes = b"{}";
    assert_eq!(verify(&run(), &[entry]), Err(Rejection::DigestMismatch));
}

#[test]
fn clean_room_requires_both_declaration_and_real_citation() {
    for field in ["no_binary_decompilation", "open_spec"] {
        let mut s = sample(IosMailProbe, AutodiscoverSignIn);
        s.doc.as_object_mut().unwrap().remove(field);
        assert_eq!(grade(&[s]), Err(Rejection::InvalidDocument));
    }
    for (field, value) in [
        ("no_binary_decompilation", json!(false)),
        ("open_spec", json!("")),
        ("open_spec", json!("[MS-UNKNOWN]")),
    ] {
        let mut s = sample(Outlook2024Ltsc, AutodiscoverSignIn);
        s.doc[field] = value;
        assert_eq!(grade(&[s]), Err(Rejection::CleanRoom));
    }
}

#[test]
fn gaps_require_an_isolated_test_and_a_positive_issue_on_failures_only() {
    let mut s = sample(IosMailProbe, AttachmentsAndSearch);
    s.steps()["attachment_retrieved"] = json!(false);
    assert_eq!(grade(&[s]), Err(Rejection::InvalidGap));
    for (field, value) in [
        ("tracking_issue", json!(0)),
        ("failing_test_id", json!(" ")),
        ("failing_test_id", json!("x".repeat(MAX_ID_BYTES + 1))),
    ] {
        let mut s = sample(AndroidOutlook, AutodiscoverSignIn);
        s.fail("discovered");
        s.doc["gap"][field] = value;
        assert_eq!(grade(&[s]), Err(Rejection::InvalidGap));
    }
    let mut s = sample(AndroidOutlook, AutodiscoverSignIn);
    s.fail("discovered");
    s.steps()["discovered"] = json!(true);
    assert_eq!(grade(&[s]), Err(Rejection::InvalidGap));
}

#[test]
fn limits_cells_and_bytes_and_rejects_duplicate_keys_and_cells() {
    let mut samples = matrix();
    samples.push(sample(IosMailProbe, AD));
    assert_eq!(grade(&samples), Err(Rejection::TooManyCells));
    assert_eq!(
        grade(&[sample(IosMailProbe, AD), sample(IosMailProbe, AD)]),
        Err(Rejection::DuplicateCell)
    );
    let s = sample(IosOutlook, AutodiscoverSignIn);
    let text = s.doc.to_string();
    let duplicate = text.replacen('{', r#"{"open_spec":"[MS-OXDSCLI]","#, 1);
    for (bytes, error) in [
        (vec![], Rejection::InvalidSize),
        (vec![b' '; MAX_EVIDENCE_BYTES + 1], Rejection::InvalidSize),
        (duplicate.into_bytes(), Rejection::InvalidDocument),
        (
            text.replace("true", "1e999").into_bytes(),
            Rejection::InvalidDocument,
        ),
    ] {
        let digest = format!("{:x}", Sha256::digest(&bytes));
        let entry = Evidence {
            client: s.client,
            journey: s.journey,
            bytes: &bytes,
            sha256: &digest,
        };
        assert_eq!(verify(&run(), &[entry]), Err(error));
    }
}

#[test]
fn invalid_pins_never_produce_a_scorecard() {
    for expected in [
        Run {
            tenant_id: 0,
            ..run()
        },
        Run {
            run_id: "x".repeat(MAX_ID_BYTES + 1),
            ..run()
        },
        Run {
            run_id: String::new(),
            ..run()
        },
        Run {
            commit_sha: "0".repeat(40),
            ..run()
        },
        Run {
            commit_sha: "a".repeat(39),
            ..run()
        },
        Run {
            commit_sha: "G".repeat(40),
            ..run()
        },
    ] {
        assert_eq!(verify(&expected, &[]), Err(Rejection::InvalidRun));
    }
}
