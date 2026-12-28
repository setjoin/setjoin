use super::*;
use serde_json::json;
use std::fmt::Write;

const STAMP: &str = "2024-02-29T00:00:00Z";
const NOW: &str = "2024-03-07T00:00:00Z";
const TENANT: &str = "1ff0bbda2a6a9409c8aa1e3847fa3df84d6ff632c62f52c932aa8dd1c47007ba";
const CANDIDATE: &str = "dda18a0e21ae47c53b4309434cbc02ae8bf764fa";
const RECEIPT: &str = "9deb65b8788f41ff94a217842017db2f843954fc0eb46110835903908e5a265f";

fn hex(bytes: &[u8]) -> String {
    let mut result = String::new();
    for byte in sha256(bytes).unwrap().0 {
        write!(&mut result, "{byte:02x}").unwrap();
    }
    result
}

fn pins(input: &str, tier: Tier) -> Pins<'_> {
    Pins {
        input_sha256: input,
        candidate_sha: CANDIDATE,
        tenant_sha256: TENANT,
        tier,
        customer_receipt_sha256: (tier == Tier::CustomerAcceptance).then_some(RECEIPT),
    }
}

fn seal(record: &mut Value) {
    record["payload"].sort_all_objects();
    record["artifact_sha256"] = json!(hex(&serde_json::to_vec(&record["payload"]).unwrap()));
}

// All tiers here are simulated inputs to an offline validator. None of these
// records came from a client or can be used for release qualification.
fn fixture(tier: Tier) -> Value {
    let (name, topology, execution, server) = match tier {
        Tier::SyntheticLab => ("synthetic_lab", "Ex2019Lab", "synthetic", "Exchange2019"),
        Tier::ExchangeSeCu1 => ("exchange_se_cu1", "ExSeCu1", "live_client", "ExchangeSeCu1"),
        Tier::CustomerAcceptance => (
            "customer_acceptance",
            "CustomerAcceptance",
            "live_client",
            "Exchange2019",
        ),
    };
    let mut run = json!({
        "tier": name, "topology": topology, "execution": execution,
        "windows_server": "WindowsServer2019", "exchange_server": server,
        "tenant_sha256": TENANT, "candidate_sha": CANDIDATE,
    });
    for field in ["operator", "run_id", "server_build", "fixture_id"] {
        run[field] = json!(hex(field.as_bytes()));
    }
    if tier == Tier::CustomerAcceptance {
        run["customer_receipt_sha256"] = json!(RECEIPT);
    }
    let mut builds = json!({});
    let mut records = Vec::new();
    for client in [
        "Outlook2024Ltsc",
        "AndroidOutlook",
        "IosOutlook",
        "IosMailProbe",
    ] {
        builds[client] = json!(hex(client.as_bytes()));
        let probes: Vec<_> = ["Autodiscover", "Ews", "Eas", "MapiHttp", "Nspi", "Oab"]
            .into_iter().map(|protocol| json!({
                "protocol": protocol, "probe_ref": hex(format!("{client}{protocol}").as_bytes()),
                "before_allowed": true, "status": 403, "stale_session_leak": false,
            })).collect();
        let one = hex(b"one");
        let two = hex(b"two");
        let observations = [
            (
                "AutodiscoverSignIn",
                json!({"discovered":true, "signed_in":true}),
            ),
            (
                "AttachmentsAndSearch",
                json!({
                    "attachment_sent":true, "attachment_retrieved":true, "search_found_message":true
                }),
            ),
            (
                "SharedMailboxSendAndRevoke",
                json!({
                    "sent":true, "access_revoked":true, "subsequent_send_denied":true
                }),
            ),
            (
                "CalendarScheduleAndCancel",
                json!({
                    "scheduled":true, "cancelled":true, "attendees_updated":true
                }),
            ),
            (
                "OfflineRestartAndSync",
                json!({
                    "worked_offline":true, "cache_survived_restart":true, "synced_after_reconnect":true
                }),
            ),
            (
                "AdDisableCrossProtocolRevocation",
                json!({
                    "ad_disabled":true, "client_observed":true, "protocol_probes":probes
                }),
            ),
            (
                "MigrationCutoverZeroLossZeroDup",
                json!({
                    "migration_run_id":run["run_id"], "new_mail_recovered":true,
                    "source_item_ids":[one,two], "destination_item_ids":[two,one],
                    "recovery_receipt":{
                        "migration_run_id":run["run_id"], "receipt_id":hex(b"receipt"),
                        "write_fencing_verified":true
                    }
                }),
            ),
        ];
        for (journey, observation) in observations {
            let mut record = json!({"payload":{
                "run":run, "client":client, "client_build":builds[client], "journey":journey,
                "executed_at_utc":STAMP, "no_binary_decompilation":true,
                "open_spec":"[MS-OXWSCORE]", "outcome":"pass", "observation":observation
            }});
            seal(&mut record);
            records.push(record);
        }
    }
    json!({"schema":"setjoin.exchange.4client.capture/v1", "run":run,
           "client_builds":builds, "records":records})
}

fn check_bytes(raw: &[u8], format: Format, tier: Tier) -> Result<Report, Error> {
    verify(raw, format, pins(&hex(raw), tier), NOW)
}

fn check(doc: &Value) -> Result<Report, Error> {
    check_bytes(doc.to_string().as_bytes(), Format::Json, Tier::SyntheticLab)
}

fn change(index: usize, pointer: &str, value: Value) -> Result<Report, Error> {
    let mut doc = fixture(Tier::SyntheticLab);
    let record = &mut doc["records"][index];
    *record["payload"].pointer_mut(pointer).unwrap() = value;
    seal(record);
    check(&doc)
}

#[test]
fn synthetic_assertions_never_count_as_live_passes() {
    let mut doc = fixture(Tier::SyntheticLab);
    // Independent SHA-256 of compact sorted ASCII JSON for the first cell.
    assert_eq!(
        doc["records"][0]["artifact_sha256"],
        "4d144f05b519d0c7b240e314a48a66dc581f247d3d388b91e7fa324745b9969c"
    );
    let report = check(&doc).unwrap();
    assert_eq!(report.required.len(), 21);
    assert_eq!(report.ios_mail.len(), 7);
    assert!(report
        .required
        .values()
        .chain(report.ios_mail.values())
        .all(|o| *o == Outcome::Synthetic { success: true }));
    doc["records"].as_array_mut().unwrap().reverse();
    assert_eq!(check(&doc), Ok(report));
    assert_eq!(
        check_bytes(
            doc.to_string().as_bytes(),
            Format::Json,
            Tier::ExchangeSeCu1
        ),
        Err(Error::Provenance)
    );
}

#[test]
fn live_tiers_require_matching_pins_and_keep_probe_failures_separate() {
    for tier in [Tier::ExchangeSeCu1, Tier::CustomerAcceptance] {
        let mut doc = fixture(tier);
        let probe = &mut doc["records"][21];
        probe["payload"]["observation"]["signed_in"] = json!(false);
        probe["payload"]["outcome"] = json!("fail");
        seal(probe);
        let raw = serde_json::to_vec(&doc).unwrap();
        let digest = hex(&raw);
        let trusted = pins(&digest, tier);
        let report = verify(&raw, Format::Json, trusted, NOW).unwrap();
        assert_eq!(report.tier, tier);
        assert_eq!(report.required.len(), 21);
        assert!(report.required.values().all(|o| *o == Outcome::Pass));
        assert_eq!(report.ios_mail.len(), 7);
        assert_eq!(report.ios_mail["AutodiscoverSignIn"], Outcome::Fail);
        for wrong in [
            Pins {
                tenant_sha256: RECEIPT,
                ..trusted
            },
            Pins {
                candidate_sha: "0",
                ..trusted
            },
            Pins {
                customer_receipt_sha256: Some(TENANT),
                ..trusted
            },
        ] {
            assert_eq!(
                verify(&raw, Format::Json, wrong, NOW),
                Err(Error::Provenance)
            );
        }
        if tier == Tier::CustomerAcceptance {
            assert_eq!(
                verify(
                    &raw,
                    Format::Json,
                    Pins {
                        customer_receipt_sha256: None,
                        ..trusted
                    },
                    NOW
                ),
                Err(Error::Provenance)
            );
        }
    }
}

#[test]
fn all_28_cells_are_mandatory_and_only_outlook_failures_block() {
    let base = fixture(Tier::SyntheticLab);
    let steps = [
        "signed_in",
        "search_found_message",
        "access_revoked",
        "attendees_updated",
        "cache_survived_restart",
        "client_observed",
        "new_mail_recovered",
    ];
    for (i, client) in CLIENTS.iter().copied().enumerate() {
        for (j, journey) in JOURNEYS.iter().copied().enumerate() {
            let index = 7 * i + j;
            let mut missing = base.clone();
            missing["records"].as_array_mut().unwrap().remove(index);
            assert_eq!(check(&missing), Err(Error::Matrix));
            let mut doc = base.clone();
            let record = &mut doc["records"][index];
            record["payload"]["observation"][steps[j]] = json!(false);
            record["payload"]["outcome"] = json!("fail");
            seal(record);
            if client == PROBE {
                assert_eq!(
                    check(&doc).unwrap().ios_mail[journey],
                    Outcome::Synthetic { success: false }
                );
            } else {
                assert_eq!(check(&doc), Err(Error::RequiredFailure { client, journey }));
            }
        }
    }
}

#[test]
fn duplicates_unknown_cells_and_unrun_results_are_rejected() {
    let mut doc = fixture(Tier::SyntheticLab);
    doc["records"][27] = doc["records"][0].clone();
    assert_eq!(check(&doc), Err(Error::Matrix));
    doc["records"][27]["payload"]["executed_at_utc"] = json!(NOW);
    seal(&mut doc["records"][27]);
    assert_eq!(check(&doc), Err(Error::Matrix));
    assert_eq!(change(0, "/client", json!("unknown")), Err(Error::Matrix));
    assert_eq!(
        change(0, "/journey", json!("PublicFolders")),
        Err(Error::Matrix)
    );
    for status in ["", "unverified", "skipped", "not_run", "fail", "Pass"] {
        assert_eq!(
            change(27, "/outcome", json!(status)),
            Err(Error::OutcomeMismatch)
        );
    }
    assert_eq!(
        change(0, "/observation/signed_in", json!(false)),
        Err(Error::OutcomeMismatch)
    );
    assert_eq!(
        change(0, "/observation/signed_in", json!(1)),
        Err(Error::Schema)
    );
    assert_eq!(change(0, "/observation", json!({})), Err(Error::Schema));
}

#[test]
fn sse_dispatch_and_hash_cover_exact_framing() {
    let doc = fixture(Tier::SyntheticLab);
    let expected = check(&doc).unwrap();
    let pretty = serde_json::to_string_pretty(&doc).unwrap();
    for newline in ["\n", "\r\n", "\r"] {
        let mut event = String::from("\u{feff}: heartbeat\nevent: capture\n");
        for line in pretty.lines() {
            writeln!(event, "data: {line}").unwrap();
        }
        event.push('\n');
        let wire = event.replace('\n', newline);
        let raw = wire.as_bytes();
        assert_eq!(
            check_bytes(raw, Format::Sse, Tier::SyntheticLab).unwrap(),
            expected
        );
        assert_eq!(
            verify(
                raw,
                Format::Sse,
                pins(&hex(pretty.as_bytes()), Tier::SyntheticLab),
                NOW
            ),
            Err(Error::DigestMismatch)
        );
    }
    let bare = format!("data:{doc}\n\n");
    assert_eq!(
        check_bytes(bare.as_bytes(), Format::Sse, Tier::SyntheticLab),
        Ok(expected)
    );
    for invalid in [
        "data: {}\n",
        "data: {}",
        "data:\n\n",
        ": heartbeat\n\n",
        "event: capture\n\ndata: {}\n\n",
        "event: error\ndata: {}\n\n",
        "event: capture\nevent: capture\ndata: {}\n\n",
        "id: 1\ndata: {}\n\n",
        "data: {}\n\ndata: {}\n\n",
        "data: {}\n\nretry: 1\n",
    ] {
        assert_eq!(sse_data(invalid), Err(Error::Framing));
    }
}

#[test]
fn utc_seconds_are_strict_and_both_window_endpoints_are_inclusive() {
    assert!(change(27, "/executed_at_utc", json!(NOW)).is_ok());
    for invalid in [
        "",
        "0000-01-01T00:00:00Z",
        "2023-02-29T00:00:00Z",
        "2024-02-29T00:00:00+00:00",
        "2024-02-29T00:00:00.0Z",
        "2024-02-29T00:00:00z",
        "2024-02-29T00:00:00",
        "2024-02-29T00:00:60Z",
        "999999999999999999999999",
    ] {
        assert_eq!(utc_seconds(invalid), Err(Error::Timestamp));
    }
    for invalid in ["2024-02-28T23:59:59Z", "2024-03-07T00:00:01Z"] {
        assert_eq!(
            change(27, "/executed_at_utc", json!(invalid)),
            Err(Error::Timestamp)
        );
    }
    let raw = serde_json::to_vec(&fixture(Tier::SyntheticLab)).unwrap();
    assert_eq!(
        verify(
            &raw,
            Format::Json,
            pins(&hex(&raw), Tier::SyntheticLab),
            "invalid"
        ),
        Err(Error::Timestamp)
    );
}

#[test]
fn invalid_digest_or_unbound_provenance_never_counts() {
    for bad in [
        String::new(),
        "0".repeat(64),
        "f".repeat(63),
        "f".repeat(65),
        "G".repeat(64),
        TENANT.to_uppercase(),
    ] {
        assert_eq!(fingerprint(&bad), Err(Error::Fingerprint));
    }
    let mut doc = fixture(Tier::SyntheticLab);
    doc["records"][27]["payload"]["executed_at_utc"] = json!(NOW);
    assert_eq!(check(&doc), Err(Error::DigestMismatch));
    doc["records"][27]["artifact_sha256"] = json!("");
    assert_eq!(check(&doc), Err(Error::Fingerprint));
    for (key, value) in [
        ("/run/run_id", json!(TENANT)),
        ("/client_build", json!(TENANT)),
        ("/open_spec", json!("unknown")),
        ("/no_binary_decompilation", json!(false)),
    ] {
        assert_eq!(change(0, key, value), Err(Error::Provenance));
    }
    for (key, value) in [
        ("execution", "live_client"),
        ("topology", "ExSeCu1"),
        ("windows_server", "unknown"),
        ("exchange_server", "ExchangeSeCu1"),
    ] {
        let mut doc = fixture(Tier::SyntheticLab);
        doc["run"][key] = json!(value);
        assert_eq!(check(&doc), Err(Error::Provenance));
    }
}

#[test]
fn ambiguous_invalid_or_oversized_documents_fail_closed() {
    for raw in [
        br#"{"x":{"a":true,"\u0061":false}}"#.as_slice(),
        br#"{"\u0024serde_json::private::RawValue":"{}"}"#,
        b"{} {}",
        b"{",
        b"\xff",
        b"1e9999999",
    ] {
        assert_eq!(
            check_bytes(raw, Format::Json, Tier::SyntheticLab),
            Err(Error::Json)
        );
    }
    let mut doc = fixture(Tier::SyntheticLab);
    doc["records"][0]["extra"] = json!(true);
    assert_eq!(check(&doc), Err(Error::Schema));
    let trusted = pins(TENANT, Tier::SyntheticLab);
    assert_eq!(verify(&[], Format::Sse, trusted, NOW), Err(Error::Size));
    assert_eq!(
        verify(&vec![0; MAX_BYTES + 1], Format::Json, trusted, NOW),
        Err(Error::Size)
    );
}

#[test]
fn revocation_requires_six_independent_denials_even_for_probe() {
    assert_eq!(
        change(23, "/observation/subsequent_send_denied", json!(false)),
        Err(Error::Observation)
    );
    let probe = "/observation/protocol_probes";
    assert_eq!(change(26, probe, json!([])), Err(Error::Observation));
    assert_eq!(
        change(26, "/observation/ad_disabled", json!(false)),
        Err(Error::Observation)
    );
    for (field, value) in [
        ("protocol", json!("Ews")),
        ("probe_ref", json!(hex(b"IosMailProbeEws"))),
        ("before_allowed", json!(false)),
        ("stale_session_leak", json!(true)),
        ("status", json!(200)),
        ("status", json!(401.0)),
        ("status", json!(u64::MAX)),
    ] {
        assert_eq!(
            change(26, &format!("{probe}/0/{field}"), value),
            Err(Error::Observation)
        );
    }
    assert!(change(5, &format!("{probe}/0/status"), json!(401)).is_ok());
}

#[test]
fn revocation_probe_references_are_unique_across_the_capture() {
    let mut doc = fixture(Tier::SyntheticLab);
    let outlook = &doc["records"][5]["payload"]["observation"];
    let ews_ref = outlook["protocol_probes"][1]["probe_ref"].clone();
    // Reuse LTSC's EWS reference within LTSC, on Android EWS, and on other
    // protocols in iOS Outlook and iOS Mail.
    for (index, target) in [(5, 0), (12, 1), (19, 0), (26, 5)] {
        let path = format!("/observation/protocol_probes/{target}/probe_ref");
        assert_eq!(
            change(index, &path, ews_ref.clone()),
            Err(Error::Observation),
            "record {index} probe {target}"
        );
    }
    assert_eq!(
        change(26, "/observation/protocol_probes/0/probe_ref", json!([])),
        Err(Error::Schema)
    );

    let ios = &mut doc["records"][26];
    ios["payload"]["observation"]["client_observed"] = json!(false);
    ios["payload"]["outcome"] = json!("fail");
    seal(ios);
    assert_eq!(
        check(&doc).unwrap().ios_mail[DISABLE],
        Outcome::Synthetic { success: false }
    );
    let ios = &mut doc["records"][26];
    ios["payload"]["observation"]["protocol_probes"][5]["probe_ref"] = ews_ref;
    seal(ios);
    assert_eq!(check(&doc), Err(Error::Observation));

    // The unobserved iOS Mail client can supply the reference first.
    doc["records"].as_array_mut().unwrap().reverse();
    let event = format!("data: {doc}\n\n");
    assert_eq!(
        check_bytes(event.as_bytes(), Format::Sse, Tier::SyntheticLab),
        Err(Error::Observation)
    );
}

#[test]
fn cutover_requires_exact_inventory_recovery_and_same_run_fence() {
    let one = hex(b"one");
    let two = hex(b"two");
    for dest in [
        json!([]),
        json!([one]),
        json!([one, one]),
        json!([one, two, two]),
    ] {
        assert_eq!(
            change(6, "/observation/destination_item_ids", dest),
            Err(Error::OutcomeMismatch)
        );
    }
    for (field, value) in [
        ("source_item_ids", json!([])),
        ("source_item_ids", json!([one, one, two])),
        ("destination_item_ids", json!([one, TENANT])),
        ("migration_run_id", json!(TENANT)),
        ("recovery_receipt/migration_run_id", json!(TENANT)),
        ("recovery_receipt/write_fencing_verified", json!(false)),
    ] {
        assert_eq!(
            change(6, &format!("/observation/{field}"), value),
            Err(Error::Observation)
        );
    }
}
