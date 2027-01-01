//! G14 (#1193) synthetic SP-B preflight. RTC seats are an admission bound.
//! No measurement, comparison or review fixture establishes supported capacity.

use serde::Serialize;
use serde_json::{json, Value};
use setjoin_meet::{
    record_quorum_gate::{Participant, RecordQuorumGate},
    rtc_session_policy::{Admission, Identity, Lobby, Refusal, Role, RtcSessionPolicy},
    screen_share_guard::{Publication, Safeguards, ScreenShareGuard, Video},
    screen_share_office_policy::{DocumentState, Intent, Sensitivity, ShareMode, ShareRequest},
};
use std::process::{Command, Stdio};

const SEATS: i64 = 256;

#[derive(Clone, Serialize)]
struct Evidence {
    plan: Value,
    candidate: Value,
    reference: Value,
    review: Value,
}

impl Evidence {
    fn record_matched_review(&mut self) {
        self.review = json!({
            "registrationId": self.plan["conditions"]["registrationId"],
            "reviewerId": self.plan["reviewerId"],
            "candidateCopyId": self.candidate["copyId"], "referenceCopyId": self.reference["copyId"],
            "reviewedPlan": self.plan, "reviewedCandidate": self.candidate,
            "reviewedReference": self.reference, "conclusion": "matched"
        });
    }
}

fn fixture(scenario: &str, load: i64) -> Evidence {
    let conditions = json!({
        "registrationId": "synthetic-g14", "scenario": scenario, "load": load,
        "windowMs": 60_000, "sampleId": "sample", "sampleSha256": "a".repeat(64),
        "stepsId": "steps", "terminalId": "device", "cameraId": "camera",
        "networkId": "shaped", "role": "member", "language": "en", "region": "test"
    });
    let thresholds = json!({
        "participants": SEATS, "bandwidthKbps": 512, "jitterMs": 30, "latencyMs": 150,
        "droppedFrames": 4, "disconnects": 1, "reconnectMs": 2_000
    });
    let plan = json!({
        "stage": "SP-B", "registeredAtMs": 100, "authorizationId": "synthetic-scope",
        "reviewerId": "fixture-reviewer", "conditions": conditions, "thresholds": thresholds,
        "candidate": {
            "client": "setjoin", "build": "candidate", "audioCodec": "opus",
            "videoCodec": "vp9", "isolatedLabId": "fixture-c", "configId": "config-c"
        },
        "reference": {
            "client": "teams", "build": "reference", "audioCodec": "silk", "videoCodec": "h264",
            "isolatedLabId": "fixture-r", "configId": "config-r", "licenseId": "synthetic"
        }
    });
    let measurement = |endpoint: &str| {
        json!({
            "conditions": conditions, "registeredThresholds": thresholds,
            "endpoint": plan[endpoint], "copyId": endpoint, "startedAtMs": 101,
            "operation": "completed", "outcome": "normal", "bandwidthKbps": 512, "jitterMs": 30,
            "session": {
                "participants": load, "latencyMs": 150, "droppedFrames": 4,
                "disconnects": 1, "reconnectMs": 2_000
            }
        })
    };
    let mut evidence = Evidence {
        candidate: measurement("candidate"),
        reference: measurement("reference"),
        plan,
        review: Value::Null,
    };
    evidence.record_matched_review();
    evidence
}

// Run the actual Stage 0 evaluator with the CI image's Node 26. JSON cannot
// carry non-finite numbers, so restore those two probes at the JS boundary.
fn assess(cases: &[Evidence]) -> Vec<Value> {
    let script = r#"
        import { readFileSync } from 'node:fs';
        import { assessMediaQualityCapacity } from '../../../../webmail/src/lib/acceptance/mediaQualityCapacity.ts';
        const cases = JSON.parse(readFileSync(0, 'utf8'), (_, v) =>
            v === 'NaN' ? NaN : v === 'Infinity' ? Infinity : v);
        const results = cases.map(({plan, candidate, reference, review}) =>
            assessMediaQualityCapacity(plan, candidate, reference, review));
        process.stdout.write(JSON.stringify(results));
    "#;
    let mut child = Command::new("node")
        .current_dir(env!("CARGO_MANIFEST_DIR"))
        .args(["--input-type=module", "--eval", script])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .spawn()
        .expect("Node 26 is required for the G14 evaluator");
    serde_json::to_writer(child.stdin.take().unwrap(), cases).unwrap();
    let output = child.wait_with_output().unwrap();
    assert!(
        output.status.success(),
        "G14 evaluator exited with {}",
        output.status
    );
    let results: Vec<Value> = serde_json::from_slice(&output.stdout).unwrap();
    assert_eq!(results.len(), cases.len());
    for result in &results {
        assert_eq!(result["status"], "unverified");
        assert_eq!(result.get("supportedParticipants"), Some(&Value::Null));
    }
    results
}

#[test]
fn exact_limits_are_inclusive_and_each_breach_has_the_right_direction() {
    let exact = fixture("weak-network", SEATS);
    let probes = [
        ("bandwidthKbps", 511),
        ("jitterMs", 31),
        ("latencyMs", 151),
        ("droppedFrames", 5),
        ("disconnects", 2),
        ("reconnectMs", 2_001),
    ];
    let mut cases = vec![exact.clone()];
    for (metric, value) in probes {
        let mut run = exact.clone();
        if matches!(metric, "bandwidthKbps" | "jitterMs") {
            run.candidate[metric] = json!(value);
        } else {
            run.candidate["session"][metric] = json!(value);
        }
        cases.push(run.clone());
        run.candidate["outcome"] = json!("degraded");
        run.record_matched_review();
        cases.push(run);
    }
    let results = assess(&cases);
    let exact = &results[0];
    assert_eq!(exact["comparison"], "consistent");
    assert_eq!(exact["candidate"]["boundary"], "within-limits");
    assert_eq!(exact["candidate"]["breaches"], json!([]));
    assert_eq!(exact["readings"].as_array().unwrap().len(), 7);
    let (pairs, remainder) = results[1..].as_chunks::<2>();
    assert!(remainder.is_empty());
    assert_eq!(pairs.len(), probes.len());
    for ((metric, _), pair) in probes.into_iter().zip(pairs) {
        for result in pair {
            assert_eq!(result["candidate"]["breaches"], json!([metric]));
            assert_eq!(result["reference"]["boundary"], "within-limits");
            assert_eq!(result["comparison"], "blocked");
        }
        assert_eq!(pair[0]["candidate"]["boundary"], "failed");
        assert_eq!(pair[1]["candidate"]["boundary"], "contained");
    }
}

#[test]
fn invalid_limits_fail_even_when_both_copies_record_the_same_values() {
    let mut cases = Vec::new();
    for (metric, value) in [
        ("participants", json!(0)),
        ("participants", json!(1.5)),
        ("bandwidthKbps", json!(0)),
        ("bandwidthKbps", json!("NaN")),
        ("jitterMs", json!(-1)),
        ("latencyMs", json!("Infinity")),
        ("droppedFrames", json!(0.5)),
        ("disconnects", json!(-1)),
        ("reconnectMs", Value::Null),
    ] {
        let mut run = fixture("weak-network", SEATS);
        run.plan["thresholds"][metric] = value.clone();
        run.candidate["registeredThresholds"][metric] = value.clone();
        run.reference["registeredThresholds"][metric] = value;
        cases.push(run);
    }
    let mut relaxed = fixture("weak-network", SEATS);
    relaxed.plan["thresholds"]["jitterMs"] = json!(31);
    cases.push(relaxed);
    for (case, result) in cases.iter().zip(assess(&cases)) {
        assert_eq!(
            result["comparison"], "pending",
            "{}",
            case.plan["thresholds"]
        );
        assert_eq!(result.get("candidate"), Some(&Value::Null));
        assert_eq!(result.get("reference"), Some(&Value::Null));
        assert_eq!(result["readings"], json!([]));
    }
}

#[test]
fn contradictory_or_unbound_telemetry_cannot_enter_a_comparison() {
    let probes = [
        ("/startedAtMs", json!(100)),
        ("/conditions/windowMs", json!(59_999)),
        ("/conditions/load", json!(SEATS + 1)),
        ("/endpoint/videoCodec", json!("vp8")),
        ("/registeredThresholds/latencyMs", json!(151)),
        ("/bandwidthKbps", json!(-1)),
        ("/jitterMs", json!("NaN")),
        ("/session/participants", json!(0)),
        ("/session/participants", json!(SEATS + 1)),
        ("/session/latencyMs", json!("Infinity")),
        ("/session/droppedFrames", json!(0.5)),
        ("/session/disconnects", json!(9_007_199_254_740_992_u64)),
        ("/session/disconnects", json!(0)),
        ("/session/reconnectMs", json!(0)),
        ("/session/reconnectMs", json!(60_001)),
        ("/session", Value::Null),
        ("/outcome", json!("rejected")),
    ];
    let cases = probes.each_ref().map(|(path, value)| {
        let mut run = fixture("weak-network", SEATS);
        *run.candidate.pointer_mut(path).unwrap() = value.clone();
        run
    });
    for ((path, value), result) in probes.into_iter().zip(assess(&cases)) {
        assert_eq!(
            result.get("candidate"),
            Some(&Value::Null),
            "{path} = {value}"
        );
        assert_eq!(result["reference"]["boundary"], "within-limits");
        assert_eq!(result["comparison"], "pending");
        assert_eq!(result["readings"], json!([]));
    }
}

#[test]
fn a_valid_local_reading_cannot_replace_a_distinct_copy_or_bound_review() {
    let mut local = fixture("weak-network", SEATS);
    local.candidate["bandwidthKbps"] = json!(513);
    local.candidate["session"]["disconnects"] = json!(0);
    local.candidate["session"]["reconnectMs"] = json!(0);
    local.record_matched_review();
    let mut missing = local.clone();
    missing.reference = Value::Null;
    let mut reused = local.clone();
    reused.reference["copyId"] = json!("candidate");
    let mut stale = local.clone();
    stale.review["candidateCopyId"] = json!("previous");
    let results = assess(&[missing, reused, stale, local]);
    for result in &results {
        assert_eq!(result["candidate"]["boundary"], "within-limits");
    }
    for result in &results[..2] {
        assert_eq!(result["readings"], json!([]));
        assert_eq!(result["comparison"], "pending");
    }
    assert_eq!(results[2]["comparison"], "pending");
    assert_eq!(results[3]["comparison"], "blocked");
    assert!(results[3]["readings"].as_array().unwrap().contains(&json!({
        "metric": "bandwidthKbps", "limit": 512, "candidate": 513, "reference": 512, "delta": 1
    })));
}

#[test]
fn review_requires_independent_snapshots_of_the_current_pair() {
    let original = fixture("weak-network", SEATS);
    let mut cases = Vec::new();
    for key in ["reviewedPlan", "reviewedCandidate", "reviewedReference"] {
        let mut incomplete = original.clone();
        incomplete.review.as_object_mut().unwrap().remove(key);
        cases.push(incomplete);
    }
    let mut skype = original;
    skype.plan["reference"]["client"] = json!("skype-for-business");
    skype.reference["endpoint"] = skype.plan["reference"].clone();
    cases.push(skype.clone());
    skype.record_matched_review();
    cases.push(skype);
    let results = assess(&cases);
    for result in &results[..4] {
        assert_eq!(result["comparison"], "pending");
        assert_eq!(result["readings"].as_array().unwrap().len(), 7);
    }
    assert_eq!(results[4]["comparison"], "consistent");
}

#[test]
fn missing_recovery_or_failed_device_operation_blocks_even_identical_copies() {
    let mut lost = fixture("weak-network", SEATS);
    for copy in [&mut lost.candidate, &mut lost.reference] {
        copy["outcome"] = json!("degraded");
        copy["session"]["reconnectMs"] = Value::Null;
    }
    let mut cases = vec![lost];
    for scenario in ["device-hotplug", "audio-video-switch"] {
        let mut run = fixture(scenario, SEATS);
        run.candidate["operation"] = json!("failed");
        run.reference["operation"] = json!("failed");
        cases.push(run);
    }
    let results = assess(&cases);
    assert_eq!(results[0]["candidate"]["breaches"], json!(["reconnectMs"]));
    for result in results {
        assert_eq!(result["candidate"]["boundary"], "failed");
        assert_eq!(result["reference"]["boundary"], "failed");
        assert_eq!(result["comparison"], "blocked");
    }
}

#[test]
fn rtc_refusal_preserves_attempted_load_and_only_bounded_degradation_is_contained() {
    let mut policy = RtcSessionPolicy::default();
    let member = |id| Admission {
        room: 14,
        identity: Identity::User(id),
        role: Role::Member,
        granted: true,
        ended: false,
        banned: false,
        locked: false,
        existing_participant: false,
        guest_access: false,
        guest_allowed: false,
        lobby: Lobby::Direct,
        recording_active: false,
    };
    let mut active = Vec::new();
    for id in 1..=SEATS {
        let session = policy.admit(member(id), 1).unwrap();
        policy.activate(session).unwrap();
        active.push(session);
    }
    let load = SEATS + 1;
    assert_eq!(policy.admit(member(load), 2), Err(Refusal::Capacity));

    let mut refused = fixture("load-limit", load);
    for copy in [&mut refused.candidate, &mut refused.reference] {
        copy["outcome"] = json!("rejected");
        copy["session"] = Value::Null;
    }
    refused.record_matched_review();
    let mut excess = fixture("load-limit", load);
    excess.candidate["outcome"] = json!("degraded");
    excess.reference = refused.reference.clone();
    let mut bounded = excess.clone();
    bounded.candidate["session"]["participants"] = json!(active.len());
    let mut normal = bounded.clone();
    normal.candidate["outcome"] = json!("normal");
    let results = assess(&[refused, bounded, normal, excess]);
    for result in &results {
        assert_eq!(result["candidate"]["load"], load);
        assert_eq!(result["candidate"]["breaches"], json!(["participants"]));
    }
    assert_eq!(results[0]["candidate"]["boundary"], "contained");
    assert_eq!(results[0]["comparison"], "consistent");
    assert!(results[0]["readings"].as_array().unwrap().contains(&json!({
        "metric": "participants", "limit": SEATS, "candidate": null, "reference": null, "delta": null
    })));
    assert_eq!(results[1]["candidate"]["boundary"], "contained");
    assert_eq!(results[2]["candidate"]["boundary"], "failed");
    assert_eq!(results[3]["candidate"]["boundary"], "failed");

    assert_eq!(policy.leave(active[0]), Ok(None));
    let replacement = policy.admit(member(load), 3).unwrap();
    policy.activate(replacement).unwrap();
    assert_eq!(policy.leave(active[0]), Err(Refusal::Inactive));
    assert_eq!(policy.admit(member(load + 1), 4), Err(Refusal::Capacity));
}

#[test]
fn measured_video_must_fit_the_current_negotiated_limits_after_degradation() {
    let recording = RecordQuorumGate::new(1, 14, 0).unwrap();
    let facts = Safeguards {
        recording: &recording,
        recording_consent: None,
        watermark_consent: None,
        watermarked: false,
    };
    let mut guard = ScreenShareGuard::new(1, 14).unwrap();
    let member = guard
        .admit(Participant {
            room: 14,
            identity: Identity::User(1),
            role: Role::Member,
        })
        .unwrap();
    let request = ShareRequest {
        expected_epoch: 0,
        intent: Intent::StartOrUpdate,
        document: DocumentState::Inactive,
        sensitivity: Sensitivity::Normal,
        requested_bps: 512_000,
    };
    let video = Video {
        width: 640,
        height: 360,
        fps: 10,
    };
    let initial = guard.share(&member, request, Some(video), facts).unwrap();
    assert_eq!(initial.limits.max_video, Some(video));
    let queued = Publication {
        epoch: guard.epoch(),
        mode: ShareMode::ScreenVideo,
        sensitivity: Sensitivity::Normal,
        video: Some(video),
        bitrate_bps: 512_000,
    };
    assert!(guard.permits(&member, queued, facts));
    let reduced = ShareRequest {
        expected_epoch: queued.epoch,
        requested_bps: 256_000,
        ..request
    };
    let update = guard.share(&member, reduced, Some(video), facts).unwrap();
    assert_eq!(update.transition.evict.unwrap().epoch, queued.epoch);
    let current = Publication {
        epoch: guard.epoch(),
        bitrate_bps: 256_000,
        ..queued
    };
    for invalid in [
        Publication {
            epoch: queued.epoch,
            ..current
        },
        Publication {
            bitrate_bps: 0,
            ..current
        },
        Publication {
            bitrate_bps: 256_001,
            ..current
        },
        Publication {
            video: None,
            ..current
        },
        Publication {
            video: Some(Video { fps: 11, ..video }),
            ..current
        },
    ] {
        assert!(!guard.permits(&member, invalid, facts), "{invalid:?}");
    }
    assert!(guard.permits(&member, current, facts));
}
