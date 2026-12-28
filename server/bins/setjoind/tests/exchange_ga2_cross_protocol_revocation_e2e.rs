//! #1530 automated Stage A preflight with synthetic observations only.
//! No live directory, client interoperability or release approval is established here.

use hyper::StatusCode;
use serde_json::{json, Value};
use setjoin_contracts::ids::ActorId;
use setjoin_http_adapters::{
    exchange_ga2::{
        verify, Cell, Evidence, Gap, Gate, Outcome, Rejection, Run, Scorecard, MAX_EVIDENCE_BYTES,
    },
    exchange_ga_scorecard::{ExchangeClient as Client, ExchangeProtocol as Protocol, Journey},
    exchange_protocol_router::ExchangeProtocolRouter,
};
use setjoin_identity::exchange_auth_profile::{
    AuthMechanism, AuthProfile, ClientEvidence, ExchangeProtocol as AuthProtocol, LivePrincipal,
    Request, Transport, VerifiedSession,
};
use setjoind::parse_exchange_protocols;
use sha2::{Digest, Sha256};

const AD: Journey = Journey::AdDisableCrossProtocolRevocation;
const AD_KEY: &str = "AdDisableCrossProtocolRevocation";
const ROUTES: [(Protocol, AuthProtocol, &str); 6] = [
    (
        Protocol::Autodiscover,
        AuthProtocol::Autodiscover,
        "/Autodiscover/Autodiscover.xml",
    ),
    (Protocol::Ews, AuthProtocol::Ews, "/EWS/Exchange.asmx"),
    (
        Protocol::Eas,
        AuthProtocol::Eas,
        "/Microsoft-Server-ActiveSync",
    ),
    (Protocol::MapiHttp, AuthProtocol::MapiHttp, "/mapi/emsmdb/"),
    (Protocol::Nspi, AuthProtocol::Nspi, "/mapi/nspi/"),
    (Protocol::Oab, AuthProtocol::Oab, "/OAB/oab.xml"),
];

fn run() -> Run {
    Run {
        tenant_id: 17,
        run_id: "ga2-revocation".into(),
        commit_sha: "a".repeat(40),
    }
}

fn scope() -> Value {
    let run = run();
    json!({"tenant_id": run.tenant_id, "run_id": run.run_id, "commit_sha": run.commit_sha})
}

#[test]
fn preflight_checks_route_selection_and_denial_of_unexpired_sessions() {
    let flags = parse_exchange_protocols(Some("autodiscover,ews,eas,mapi_http,oab")).unwrap();
    let router = ExchangeProtocolRouter::new(flags);
    let session = VerifiedSession {
        tenant_id: run().tenant_id,
        user_id: ActorId::new(23).unwrap(),
        session_id: "pre-disable",
        mechanism: AuthMechanism::OAuth2Bearer,
        token_issued_at: 100,
        expires_at: 200,
    };
    for (surface, protocol, path) in ROUTES {
        assert!(router.matches(path), "{surface:?}");
        assert!(
            !ExchangeProtocolRouter::default().matches(path),
            "{surface:?}"
        );
        let profile = AuthProfile {
            tenant_enabled: true,
            protocol_enabled: true,
            oauth2_bearer: Some(ClientEvidence::default()),
            ..AuthProfile::disabled(session.tenant_id, protocol)
        };
        let request = Request {
            protocol,
            mechanism: session.mechanism,
            transport: Transport::VerifiedTls12OrLater,
        };
        let live = LivePrincipal {
            tenant_id: session.tenant_id,
            user_id: session.user_id,
            session_id: session.session_id,
            protocol,
            account_enabled: true,
            protocol_enabled: true,
            conditional_access_blocked: false,
            session_revoked_at: None,
            password_changed_at: None,
            revocation_watermark: session.token_issued_at - 1,
        };
        let check = |principal: Option<&LivePrincipal<'_>>, now| {
            profile.authorize(request, Some(&session), principal, now)
        };
        let denied = Err(StatusCode::UNAUTHORIZED);
        assert_eq!(check(Some(&live), 110), Ok(()), "{surface:?}");
        let disabled = LivePrincipal {
            account_enabled: false,
            ..live
        };
        assert_eq!(check(Some(&disabled), 111), denied, "{surface:?}");
        assert_eq!(check(None, 112), denied, "{surface:?}");

        // An enabled account still denies sessions issued at or before the cutoff.
        for revocation_watermark in [session.token_issued_at, 111] {
            let stale = LivePrincipal {
                revocation_watermark,
                ..live
            };
            assert_eq!(check(Some(&stale), 113), denied, "{surface:?}");
        }
        let revoked = LivePrincipal {
            session_revoked_at: Some(111),
            ..live
        };
        assert_eq!(check(Some(&revoked), 114), denied, "{surface:?}");
    }
}

struct Artifact {
    client: Client,
    journey: Journey,
    bytes: Vec<u8>,
    digest: String,
}

impl Artifact {
    fn pin(client: Client, journey: Journey, doc: &Value) -> Self {
        let bytes = serde_json::to_vec(doc).unwrap();
        let digest = format!("{:x}", Sha256::digest(&bytes));
        Self {
            client,
            journey,
            bytes,
            digest,
        }
    }

    fn evidence(&self) -> Evidence<'_> {
        Evidence {
            client: self.client,
            journey: self.journey,
            bytes: &self.bytes,
            sha256: &self.digest,
        }
    }
}

fn document(client: Client, journey: Journey, steps: Value) -> Value {
    json!({
        "run": scope(), "client": format!("{client:?}"),
        "no_binary_decompilation": true, "open_spec": "[MS-OXCMAPIHTTP]",
        "observation": {(format!("{journey:?}")): steps}
    })
}

fn revocation(client: Client) -> Value {
    let rows = ROUTES.map(|(protocol, _, _)| {
        json!({
            "protocol": format!("{protocol:?}"), "run": scope(),
            "before_disable": "Allowed", "after_disable": "Denied", "stale_session_leak": false
        })
    });
    document(
        client,
        AD,
        json!({"ad_disabled": true, "client_observed": true, "protocols": rows}),
    )
}

fn rows(doc: &mut Value) -> &mut Vec<Value> {
    doc["observation"][AD_KEY]["protocols"]
        .as_array_mut()
        .unwrap()
}

fn nspi(doc: &mut Value) -> &mut Value {
    rows(doc)
        .iter_mut()
        .find(|row| row["protocol"] == "Nspi")
        .unwrap()
}

fn record_gap(doc: &mut Value) {
    doc["observation"][AD_KEY]["client_observed"] = json!(false);
    doc["gap"] = json!({"failing_test_id": "client_disable", "tracking_issue": 1530});
}

// Re-pin intentional mutations so a bad digest cannot mask a semantic failure.
fn grade(client: Client, doc: &Value) -> Result<Scorecard, Rejection> {
    verify(&run(), &[Artifact::pin(client, AD, doc).evidence()])
}

#[test]
fn every_protocol_needs_a_baseline_and_both_fresh_and_retained_access_must_end() {
    for client in Client::ALL {
        let mut control = revocation(client);
        if client == Client::IosMailProbe {
            record_gap(&mut control);
        }
        // Check by protocol identity even when the evidence arrives out of order.
        rows(&mut control).reverse();
        assert_eq!(grade(client, &control).unwrap().gate(), Gate::NotReady);
        for (index, (protocol, _, _)) in ROUTES.into_iter().rev().enumerate() {
            for (field, value, reason) in [
                (
                    "before_disable",
                    json!("Denied"),
                    Rejection::NoBaseline(protocol),
                ),
                (
                    "after_disable",
                    json!("Allowed"),
                    Rejection::Allowed(protocol),
                ),
                (
                    "stale_session_leak",
                    json!(true),
                    Rejection::StaleSession(protocol),
                ),
            ] {
                let mut doc = control.clone();
                rows(&mut doc)[index][field] = value;
                assert_eq!(
                    grade(client, &doc),
                    Err(reason),
                    "{client:?} {protocol:?} {field}"
                );
            }
        }
    }
}

#[test]
fn a_gap_cannot_excuse_missing_disable_or_incomplete_protocol_evidence() {
    let client = Client::IosMailProbe;
    let mut control = revocation(client);
    record_gap(&mut control);
    let mut doc = control.clone();
    doc["observation"][AD_KEY]["ad_disabled"] = json!(false);
    assert_eq!(grade(client, &doc), Err(Rejection::MissingDisable));

    // NSPI shares a route switch with MAPI/HTTP but needs its own denial.
    let mut doc = control.clone();
    nspi(&mut doc)["protocol"] = json!("MapiHttp");
    assert_eq!(
        grade(client, &doc),
        Err(Rejection::DuplicateProtocol(Protocol::MapiHttp))
    );
    for count in [5, 7] {
        let mut doc = control.clone();
        let extra = nspi(&mut doc).clone();
        rows(&mut doc).resize(count, extra);
        assert_eq!(grade(client, &doc), Err(Rejection::InvalidDocument));
    }
    for field in ["before_disable", "after_disable", "stale_session_leak"] {
        let mut doc = control.clone();
        nspi(&mut doc)
            .as_object_mut()
            .unwrap()
            .remove(field)
            .unwrap();
        assert_eq!(grade(client, &doc), Err(Rejection::InvalidDocument));
    }
}

#[test]
fn both_the_artifact_and_each_protocol_must_belong_to_the_pinned_run() {
    let client = Client::AndroidOutlook;
    for (key, other) in [
        ("tenant_id", json!(18)),
        ("run_id", json!("another-run")),
        ("commit_sha", json!("b".repeat(40))),
    ] {
        let mut doc = revocation(client);
        doc["run"][key] = other.clone();
        assert_eq!(grade(client, &doc), Err(Rejection::RunMismatch), "{key}");
        let mut doc = revocation(client);
        rows(&mut doc).last_mut().unwrap()["run"][key] = other;
        assert_eq!(grade(client, &doc), Err(Rejection::RunMismatch), "{key}");
    }
}

#[test]
fn valid_denials_cannot_substitute_for_clean_room_provenance() {
    let client = Client::IosMailProbe;
    for (key, value) in [
        ("no_binary_decompilation", json!(false)),
        ("open_spec", json!("[MS-UNKNOWN]")),
    ] {
        let mut doc = revocation(client);
        doc[key] = value;
        assert_eq!(grade(client, &doc), Err(Rejection::CleanRoom), "{key}");
    }
}

#[test]
fn exact_bytes_and_manifest_identity_are_required_even_for_valid_denials() {
    let client = Client::IosOutlook;
    let mut artifact = Artifact::pin(client, AD, &revocation(client));
    assert_eq!(
        verify(&run(), &[artifact.evidence(), artifact.evidence()]),
        Err(Rejection::DuplicateCell)
    );
    let mut entry = artifact.evidence();
    entry.client = Client::IosMailProbe;
    assert_eq!(verify(&run(), &[entry]), Err(Rejection::WrongCell));
    artifact.bytes.resize(MAX_EVIDENCE_BYTES, b' ');
    assert_eq!(
        verify(&run(), &[artifact.evidence()]),
        Err(Rejection::DigestMismatch)
    );
    artifact.digest = format!("{:x}", Sha256::digest(&artifact.bytes));
    let card = verify(&run(), &[artifact.evidence()]).unwrap();
    assert!(card.cells().contains(&Cell {
        client,
        journey: AD,
        outcome: Outcome::Pass
    }));
    assert_eq!(card.gate(), Gate::NotReady);
    artifact.bytes.push(b' ');
    artifact.digest = format!("{:x}", Sha256::digest(&artifact.bytes));
    assert_eq!(
        verify(&run(), &[artifact.evidence()]),
        Err(Rejection::InvalidSize)
    );
}

// Hold the other 23 cells constant so no unrelated omission can block the gate.
fn other_cells(target: Client) -> Vec<Artifact> {
    let mut artifacts = Vec::new();
    for client in Client::ALL {
        for (journey, steps) in [
            (
                Journey::AutodiscoverSignIn,
                json!({"discovered": true, "signed_in": true}),
            ),
            (
                Journey::AttachmentsAndSearch,
                json!({
                    "attachment_sent": true, "attachment_retrieved": true, "search_found_message": true
                }),
            ),
            (
                Journey::SharedMailboxSendAndRevoke,
                json!({
                    "sent": true, "access_revoked": true, "subsequent_send": "Denied"
                }),
            ),
            (
                Journey::CalendarScheduleAndCancel,
                json!({
                    "scheduled": true, "cancelled": true, "attendees_updated": true
                }),
            ),
            (
                Journey::OfflineRestartAndSync,
                json!({
                    "worked_offline": true, "cache_survived_restart": true, "synced_after_reconnect": true
                }),
            ),
        ] {
            artifacts.push(Artifact::pin(
                client,
                journey,
                &document(client, journey, steps),
            ));
        }
        if client != target {
            artifacts.push(Artifact::pin(client, AD, &revocation(client)));
        }
    }
    artifacts
}

#[test]
fn only_a_documented_probe_failure_can_leave_the_stage_a_gate_ready() {
    for client in Client::ALL {
        let others = other_cells(client);
        let mut entries: Vec<_> = others.iter().map(Artifact::evidence).collect();
        let incomplete = verify(&run(), &entries).unwrap();
        assert_eq!(incomplete.gate(), Gate::NotReady);
        assert!(incomplete.cells().contains(&Cell {
            client,
            journey: AD,
            outcome: Outcome::Missing
        }));

        let mut doc = revocation(client);
        let pass = Artifact::pin(client, AD, &doc);
        entries.push(pass.evidence());
        let complete = verify(&run(), &entries).unwrap();
        assert_eq!(complete.cells().len(), 24);
        assert!(complete
            .cells()
            .iter()
            .all(|cell| cell.outcome == Outcome::Pass));
        assert_eq!(complete.gate(), Gate::Ready);

        record_gap(&mut doc);
        let failed = Artifact::pin(client, AD, &doc);
        *entries.last_mut().unwrap() = failed.evidence();
        let card = verify(&run(), &entries).unwrap();
        assert!(card.cells().contains(&Cell {
            client,
            journey: AD,
            outcome: Outcome::Fail(Gap {
                failing_test_id: "client_disable".into(),
                tracking_issue: 1530,
            }),
        }));
        let expected = if client == Client::IosMailProbe {
            Gate::Ready
        } else {
            Gate::NotReady
        };
        assert_eq!(card.gate(), expected, "{client:?}");

        doc.as_object_mut().unwrap().remove("gap").unwrap();
        assert_eq!(grade(client, &doc), Err(Rejection::InvalidGap));
        record_gap(&mut doc);
        nspi(&mut doc)["stale_session_leak"] = json!(true);
        let leak = Artifact::pin(client, AD, &doc);
        *entries.last_mut().unwrap() = leak.evidence();
        assert_eq!(
            verify(&run(), &entries),
            Err(Rejection::StaleSession(Protocol::Nspi))
        );
    }
}
