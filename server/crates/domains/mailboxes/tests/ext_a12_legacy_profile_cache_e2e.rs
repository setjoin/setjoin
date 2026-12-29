//! A12 (#1058). Synthetic Outlook observations and ticket reviews only.
//! Local consistency cannot authorize a pilot or retirement of the source system.

use serde_json::{json, Value};
use setjoin_http_wire::outlook_ltsc_interop::{
    verify_continuity, Auth, AuthEvidence, CacheContinuity, Error, ProfileContinuity, Reopen,
    Scope, EXCHANGE_SE_CU, OUTLOOK_BUILD,
};
use setjoin_mailboxes::exchange_claim::{Assessment, Claim, Decision, Evidence, Mapping};
use std::process::{Command, Stdio};
use std::time::UNIX_EPOCH;

// Exercise the same read-only evaluator as Webmail. Keep fixture data off the command line.
fn assess(cases: &[Value]) -> Vec<Value> {
    let script = r#"
        import { readFileSync } from 'node:fs';
        import { assessLegacyProfileCacheScope } from '../../../../webmail/src/lib/acceptance/legacyProfileCacheScope.ts';
        const cases = JSON.parse(readFileSync(0, 'utf8'));
        process.stdout.write(JSON.stringify(cases.map(tickets => assessLegacyProfileCacheScope(tickets))));
    "#;
    let mut child = Command::new("node")
        .current_dir(env!("CARGO_MANIFEST_DIR"))
        .args(["--input-type=module", "--eval", script])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .spawn()
        .expect("Node 26 is required for the A12 evaluator");
    serde_json::to_writer(child.stdin.take().expect("piped stdin"), cases).unwrap();
    let output = child.wait_with_output().unwrap();
    assert!(
        output.status.success(),
        "A12 evaluator exited with {}",
        output.status
    );
    let reports: Vec<Value> = serde_json::from_slice(&output.stdout).unwrap();
    assert_eq!(reports.len(), cases.len());
    for report in &reports {
        assert_eq!(report["scope"], "synthetic-only");
        assert_eq!(report["enabled"], false);
        assert_eq!(report["retainSourceSystem"], true);
        assert_eq!(report["comparison"], "pending");
        assert_eq!(
            report["pending"],
            json!([
                "server",
                "ui",
                "windows-device",
                "mac-device",
                "second-device",
                "peripherals",
                "licensing",
                "isolated-comparison"
            ])
        );
    }
    reports
}

fn ticket(platform: &str) -> Value {
    let trial = |id: &str| {
        json!({
            "receipt": format!("review-{platform}-{id}"),
            "connection": "classic-direct",
            "referenceCopy": format!("reference-{platform}-{id}"),
            "candidateCopy": format!("candidate-{platform}-{id}"),
            "sameSample": true, "sameOperations": true,
            "referenceValue": "opened", "observedValue": "opened",
            "difference": "none", "review": "accepted"
        })
    };
    let legacy = |id: &str, download: &str| {
        let mut row = trial(id);
        row["unsyncedItems"] = json!(2);
        row["reconciledItems"] = json!(2);
        row["reconciliationRef"] = json!(format!("ledger-{platform}-{id}"));
        row["redownload"] = json!(download);
        row
    };
    let mut reuse = legacy("reuse", "partial");
    reuse["reusedCache"] = json!(true);
    let mut full = legacy("full", "full");
    full["reusedCache"] = json!(false);
    json!({
        "platform": platform, "existingTicketRef": format!("synthetic-{platform}"),
        "isolatedSynthetic": true, "environmentRef": format!("env-{platform}"),
        "authorizationRef": "synthetic-scope", "reviewerRef": "fixture-reviewer",
        "referenceBuild": "reference-1", "candidateBuild": "candidate-2",
        "role": "delegate", "language": "en", "region": "GB", "configurationRef": "config-1",
        "sampleId": "mail-12", "sampleSha256": "ab".repeat(32),
        "trials": {
            "freshDirect": trial("fresh"),
            "zeroReconfiguration": legacy("preserved", "none"),
            "adminAdjustment": legacy("adjusted", "partial"),
            "rebuild": legacy("rebuilt", "full"),
            "cacheReuse": reuse, "fullRedownload": full
        }
    })
}

#[test]
fn consistent_trials_on_both_platforms_still_leave_support_unqualified() {
    let cases = [json!({"windows": ticket("windows"), "mac": ticket("mac")})];
    let reports = assess(&cases);
    let report = &reports[0];
    for platform in ["windows", "mac"] {
        for (scenario, path, download) in [
            ("freshDirect", "/freshDirect", Value::Null),
            (
                "zeroReconfiguration",
                "/profile/zeroReconfiguration",
                json!("none"),
            ),
            (
                "adminAdjustment",
                "/profile/adminAdjustment",
                json!("partial"),
            ),
            ("rebuild", "/profile/rebuild", json!("full")),
            ("cacheReuse", "/cache/cacheReuse", json!("partial")),
            ("fullRedownload", "/cache/fullRedownload", json!("full")),
        ] {
            let receipt = &cases[0][platform]["trials"][scenario]["receipt"];
            assert_eq!(
                report[platform].pointer(path).unwrap(),
                &json!({"status": "consistent", "findings": [], "receipt": receipt, "redownload": download}),
                "{platform} {scenario}"
            );
        }
    }

    let assessment = Assessment {
        mapping: Mapping::Native,
        decision: Decision::Accepted,
        waiver_expires_at: None,
    };
    assert_eq!(
        assessment.resolve(Mapping::Native, Claim::Supported, Evidence::T0, UNIX_EPOCH),
        Ok(Claim::Experimental)
    );
}

#[test]
fn missing_shared_or_out_of_scope_tickets_withhold_receipts_and_downloads() {
    let windows = ticket("windows");
    let mut shared = ticket("mac");
    shared["existingTicketRef"] = windows["existingTicketRef"].clone();
    let mut invalid = ticket("mac");
    invalid["isolatedSynthetic"] = json!(false);
    let reports = assess(&[
        json!({"windows": windows}),
        json!({"windows": windows, "mac": shared}),
        json!({"mac": windows}),
        json!({"windows": windows, "mac": invalid}),
    ]);
    for (index, platform, findings) in [
        (0, "mac", json!(["missing-ticket", "missing-trial"])),
        (1, "windows", json!(["shared-ticket"])),
        (1, "mac", json!(["shared-ticket"])),
        (2, "mac", json!(["wrong-platform"])),
        (3, "mac", json!(["incomplete-environment"])),
    ] {
        let result = &reports[index][platform];
        for row in [
            &result["freshDirect"],
            &result["profile"]["rebuild"],
            &result["cache"]["fullRedownload"],
        ] {
            assert_eq!(
                row,
                &json!({
                    "status": "pending", "findings": findings, "receipt": null, "redownload": null
                })
            );
        }
    }
    for index in [0, 3] {
        assert_eq!(
            reports[index]["windows"]["cache"]["cacheReuse"]["status"],
            "consistent"
        );
    }
}

#[test]
fn a_fresh_connection_and_a_rebuild_cannot_fill_missing_legacy_trials() {
    let mut windows = ticket("windows");
    windows["trials"]
        .as_object_mut()
        .unwrap()
        .retain(|name, _| name == "freshDirect" || name == "rebuild");
    let reports = assess(&[json!({"windows": windows})]);
    let result = &reports[0]["windows"];
    assert_eq!(result["freshDirect"]["status"], "consistent");
    assert_eq!(result["profile"]["rebuild"]["status"], "consistent");
    for row in [
        &result["profile"]["zeroReconfiguration"],
        &result["profile"]["adminAdjustment"],
        &result["cache"]["cacheReuse"],
        &result["cache"]["fullRedownload"],
    ] {
        assert_eq!(row["status"], "pending");
        assert_eq!(row["findings"], json!(["missing-trial"]));
    }
}

#[test]
fn substitute_connections_and_recycled_copies_cannot_establish_reuse() {
    let cases = ["imap", "ews-only", "proxy", "simulated"].map(|connection| {
        let mut windows = ticket("windows");
        let trials = &mut windows["trials"];
        trials["freshDirect"]["connection"] = json!(connection);
        trials["cacheReuse"]["connection"] = json!(connection);
        trials["cacheReuse"]["candidateCopy"] = trials["rebuild"]["referenceCopy"].clone();
        trials["adminAdjustment"]["sameOperations"] = json!(false);
        trials["fullRedownload"]["sameSample"] = json!(false);
        json!({"windows": windows})
    });
    for report in assess(&cases) {
        let result = &report["windows"];
        assert_eq!(
            result["freshDirect"]["findings"],
            json!(["direct-unproven"])
        );
        assert_eq!(
            result["profile"]["rebuild"]["findings"],
            json!(["shared-copy"])
        );
        assert_eq!(result["cache"]["cacheReuse"]["status"], "pending");
        assert_eq!(
            result["cache"]["cacheReuse"]["findings"],
            json!(["direct-unproven", "shared-copy"])
        );
        for row in [
            &result["profile"]["adminAdjustment"],
            &result["cache"]["fullRedownload"],
        ] {
            assert_eq!(row["findings"], json!(["incomplete-comparison"]));
        }
        assert_eq!(
            result["profile"]["zeroReconfiguration"]["status"],
            "consistent"
        );
    }
}

#[test]
fn missing_cache_evidence_and_review_decisions_stay_local_to_each_trial() {
    let mut mac = ticket("mac");
    let trials = &mut mac["trials"];
    trials["cacheReuse"]
        .as_object_mut()
        .unwrap()
        .remove("reusedCache");
    trials["fullRedownload"]
        .as_object_mut()
        .unwrap()
        .remove("redownload");
    trials["zeroReconfiguration"]["observedValue"] = json!("prompted");
    trials["adminAdjustment"]["observedValue"] = json!("prompted");
    trials["adminAdjustment"]["difference"] = json!("intentional");
    trials["rebuild"]["review"] = json!("rejected");
    trials["freshDirect"]["review"] = json!("pending");
    let mut reviewed = mac.clone();
    reviewed["trials"]["adminAdjustment"]["approvedDecisionRef"] = json!("decision-12");
    let reports = assess(&[json!({"mac": mac}), json!({"mac": reviewed})]);
    let adjustment = &reports[0]["mac"]["profile"]["adminAdjustment"];
    assert_eq!(adjustment["status"], "pending");
    assert_eq!(adjustment["findings"], json!(["missing-decision"]));
    assert_eq!(
        reports[1]["mac"]["profile"]["adminAdjustment"]["status"],
        "consistent"
    );
    for report in reports {
        for (path, status, finding) in [
            ("/freshDirect", "pending", "review-pending"),
            (
                "/profile/zeroReconfiguration",
                "failed",
                "unexplained-difference",
            ),
            ("/profile/rebuild", "failed", "rejected"),
            ("/cache/cacheReuse", "pending", "missing-cache-result"),
            ("/cache/fullRedownload", "pending", "missing-download-scope"),
        ] {
            let row = report["mac"].pointer(path).unwrap();
            assert_eq!(row["status"], status, "{path}");
            assert_eq!(row["findings"], json!([finding]), "{path}");
        }
    }
}

#[test]
fn reopened_windows_profile_reports_only_observed_download_scopes() {
    let mut windows = ticket("windows");
    let trials = &mut windows["trials"];
    trials["zeroReconfiguration"]["redownload"] = json!("");
    trials["cacheReuse"]["redownload"] = json!("unknown");
    let mut completed = windows.clone();
    completed["trials"]["zeroReconfiguration"]["redownload"] = json!("full");
    completed["trials"]["cacheReuse"]["redownload"] = json!("partial");
    let cases = [json!({"windows": windows}), json!({"windows": completed})];
    let reports = assess(&cases);

    for (path, receipt, download) in [
        (
            "/profile/zeroReconfiguration",
            "review-windows-preserved",
            "full",
        ),
        ("/cache/cacheReuse", "review-windows-reuse", "partial"),
    ] {
        assert_eq!(
            reports[0]["windows"].pointer(path).unwrap(),
            &json!({
                "status": "pending", "findings": ["missing-download-scope"],
                "receipt": receipt, "redownload": null
            })
        );
        assert_eq!(
            reports[1]["windows"].pointer(path).unwrap(),
            &json!({
                "status": "consistent", "findings": [],
                "receipt": receipt, "redownload": download
            })
        );
    }
    for report in reports {
        let other = &report["windows"]["cache"]["fullRedownload"];
        assert_eq!(other["status"], "consistent");
        assert_eq!(other["redownload"], "full");
    }
}

#[test]
fn even_a_full_download_requires_exact_reconciliation_of_unsynced_items() {
    let probes = [
        (2, 1, "ledger", "pending"),
        (2, 3, "ledger", "pending"),
        (2, 2, "", "pending"),
        (-1, -1, "ledger", "pending"),
        (0, 0, "", "consistent"),
        (2, 2, "ledger", "consistent"),
    ];
    let cases = probes.map(|(unsynced, reconciled, ledger, _)| {
        let mut mac = ticket("mac");
        let row = &mut mac["trials"]["fullRedownload"];
        row["unsyncedItems"] = json!(unsynced);
        row["reconciledItems"] = json!(reconciled);
        row["reconciliationRef"] = json!(ledger);
        json!({"mac": mac})
    });
    for (probe, report) in probes.into_iter().zip(assess(&cases)) {
        let row = &report["mac"]["cache"]["fullRedownload"];
        assert_eq!(row["status"], probe.3, "{probe:?}");
        assert_eq!(row["redownload"], "full");
        let expected = if probe.3 == "pending" {
            json!(["unreconciled-items"])
        } else {
            json!([])
        };
        assert_eq!(row["findings"], expected, "{probe:?}");
        assert_eq!(report["mac"]["cache"]["cacheReuse"]["status"], "consistent");
    }
}

#[test]
fn a_completed_delta_followed_by_a_full_transfer_keeps_only_the_profile() -> Result<(), Error> {
    let store = Scope {
        outlook_build: OUTLOOK_BUILD,
        exchange_cu: EXCHANGE_SE_CU,
        auth: Some(AuthEvidence {
            autodiscover: Auth::Basic,
            emsmdb: Auth::Ntlm,
            nspi: Auth::Ntlm,
        }),
        account: [1; 16],
        store: [2; 16],
    };
    let reopen = Reopen {
        same_profile: Some(true),
        same_ost: true,
        delta_sync_completed: true,
        ..Reopen::default()
    };
    for (full_redownload, expected, matched, contradicted) in [
        (
            false,
            CacheContinuity::Incremental,
            "cacheReuse",
            "fullRedownload",
        ),
        (
            true,
            CacheContinuity::FullRedownload,
            "fullRedownload",
            "cacheReuse",
        ),
    ] {
        let observation = verify_continuity(
            store,
            store,
            Reopen {
                full_redownload,
                ..reopen
            },
        )?;
        assert_eq!(observation.profile_continuity, ProfileContinuity::Preserved);
        assert_eq!(observation.cache_continuity, expected);
        // Vary only one field at a time. Either contradiction must fail on its own.
        let mut reuse_only = ticket("windows");
        let mut download_only = ticket("windows");
        for scenario in ["cacheReuse", "fullRedownload"] {
            reuse_only["trials"][scenario]["reusedCache"] =
                json!(observation.cache_continuity == CacheContinuity::Incremental);
            download_only["trials"][scenario]["redownload"] =
                json!(if full_redownload { "full" } else { "partial" });
        }
        let cases = [
            json!({"windows": reuse_only}),
            json!({"windows": download_only}),
        ];
        for report in assess(&cases) {
            let cache = &report["windows"]["cache"];
            assert_eq!(cache[matched]["status"], "consistent");
            assert_eq!(cache[contradicted]["status"], "failed");
            assert_eq!(
                cache[contradicted]["findings"],
                json!(["download-mismatch"])
            );
            assert_eq!(
                report["windows"]["profile"]["zeroReconfiguration"]["status"],
                "consistent"
            );
        }
    }
    Ok(())
}
