//! In-memory host exercising the public admission, display and ledger boundaries.
//! Drive commands carry synthetic inputs. The host supplies independent grants and reviews.

use setjoin_agent::agent_bounds_guard::{
    AgentBoundsGuard, Binding, Command, Denial, Destination, GrantState, Live, Policy, Revocation,
    MAX_COMMANDS, MAX_HOSTS, MAX_PAYLOAD_BYTES, REVIEW_SECONDS,
};
use setjoin_agent::client_recap_ocr_fence::{
    Citation, Recap, RecapAccess, RecapScope, ReviewClaim, ReviewDecision, ReviewerKind, Source,
    SourceGrant, VoucherDenial, VoucherExtraction, VoucherPolicy, MAX_RECAP_SOURCES,
};
use sha2::{Digest, Sha256};

const RUN: Binding = Binding {
    tenant_id: 11,
    owner_id: 22,
    agent_id: 33,
    run_id: 44,
    generation: 5,
};
const LIVE: Live = Live {
    binding: RUN,
    state: GrantState::Active,
    now: 1_000,
};
const HOST: &str = "drafts.example";
const POSTING: &str = r#"{"amount_minor":1250}"#;

fn policy() -> Policy<'static> {
    Policy {
        binding: RUN,
        tools: &["drive_read_text", "drive_write_draft"],
        hosts: &[HOST],
        max_commands: 2,
        max_egress_bytes: POSTING.len(),
        expires_at: 3_000,
    }
}

fn read() -> Command<'static> {
    Command {
        binding: RUN,
        tool: "drive_read_text",
        destination: Destination::Local,
        payload: b"recap",
    }
}

fn write(payload: &[u8]) -> Command<'_> {
    Command {
        binding: RUN,
        tool: "drive_write_draft",
        destination: Destination::External { host: HOST },
        payload,
    }
}

fn never_execute(_: &Command<'_>, _: &Revocation) {
    panic!("denied command reached the host")
}

#[test]
fn policy_caps_and_local_only_defaults_are_enforced_before_review() {
    assert_eq!(MAX_HOSTS, 32);
    assert_eq!(MAX_COMMANDS, 10_000);
    assert_eq!(MAX_PAYLOAD_BYTES, 256 * 1024);
    let names: Vec<_> = (0..=MAX_HOSTS).map(|i| format!("h{i}.example")).collect();
    let hosts: Vec<_> = names.iter().map(String::as_str).collect();
    let ceiling = || Policy {
        hosts: &hosts[..MAX_HOSTS],
        max_commands: MAX_COMMANDS,
        max_egress_bytes: MAX_PAYLOAD_BYTES * MAX_COMMANDS as usize,
        ..policy()
    };
    assert!(AgentBoundsGuard::start(ceiling()).is_ok());
    for invalid in [
        Policy {
            hosts: &hosts,
            ..ceiling()
        },
        Policy {
            max_commands: MAX_COMMANDS + 1,
            ..ceiling()
        },
        Policy {
            max_commands: 0,
            hosts: &[],
            max_egress_bytes: 0,
            ..policy()
        },
        Policy {
            max_egress_bytes: ceiling().max_egress_bytes + 1,
            ..ceiling()
        },
        Policy {
            tools: &[],
            ..policy()
        },
        Policy {
            hosts: &[],
            ..policy()
        },
        Policy {
            max_egress_bytes: 0,
            ..policy()
        },
    ] {
        assert_eq!(
            AgentBoundsGuard::start(invalid).unwrap_err(),
            Denial::InvalidPolicy
        );
    }

    let (mut guard, _) = AgentBoundsGuard::start(Policy {
        hosts: &[],
        max_egress_bytes: 0,
        ..policy()
    })
    .unwrap();
    assert_eq!(
        guard
            .prepare(
                LIVE,
                Command {
                    payload: &[],
                    ..read()
                }
            )
            .unwrap_err(),
        Denial::InvalidPayload
    );
    assert_eq!(
        guard.prepare(LIVE, write(POSTING.as_bytes())).unwrap_err(),
        Denial::HostDenied
    );
    let unlisted = Command {
        tool: "drive_search",
        ..read()
    };
    assert_eq!(
        guard.prepare(LIVE, unlisted).unwrap_err(),
        Denial::ToolDenied
    );
    let pending = guard.prepare(LIVE, read()).unwrap();
    assert_eq!(guard.dispatch(LIVE, pending, |_, _| ()), Ok(()));
}

#[test]
fn approved_handoffs_recheck_live_tenant_deadline_and_grant_state() {
    let foreign = Binding {
        tenant_id: 99,
        ..RUN
    };
    for (live, reason) in [
        (
            Live {
                binding: foreign,
                ..LIVE
            },
            Denial::WrongBinding,
        ),
        (
            Live {
                now: LIVE.now + REVIEW_SECONDS,
                ..LIVE
            },
            Denial::Expired,
        ),
        (
            Live {
                state: GrantState::Revoked,
                ..LIVE
            },
            Denial::Stopped,
        ),
        (
            Live {
                state: GrantState::Disabled,
                ..LIVE
            },
            Denial::Stopped,
        ),
    ] {
        let (mut guard, owner) = AgentBoundsGuard::start(policy()).unwrap();
        let pending = guard.prepare(LIVE, write(POSTING.as_bytes())).unwrap();
        let approved = owner.approve(RUN, pending).unwrap();
        assert_eq!(guard.dispatch(live, approved, never_execute), Err(reason));
        if reason == Denial::Stopped {
            assert_eq!(guard.prepare(LIVE, read()).unwrap_err(), Denial::Stopped);
        }
    }
}

const VIEWER: RecapScope = RecapScope {
    tenant_id: RUN.tenant_id,
    meeting_id: 66,
    viewer_id: RUN.owner_id,
    generation: 7,
};
const ACCESS: RecapAccess = RecapAccess {
    scope: VIEWER,
    attended: true,
    revoked: false,
    recap_allowed: true,
    valid_from_utc_secs: LIVE.now,
    expires_at_utc_secs: LIVE.now + 60,
};
const CITATION: Citation = Citation {
    tenant_id: VIEWER.tenant_id,
    meeting_id: VIEWER.meeting_id,
    source: Source::Transcript(8),
    revision: 9,
};
const GRANT: SourceGrant = SourceGrant {
    scope: VIEWER,
    source: CITATION.source,
    revision: CITATION.revision,
    readable: true,
};
const RECAP: Recap<'static> = Recap::new(VIEWER, "Summary", &[CITATION]);

#[test]
fn complete_recap_manifest_is_bounded_even_with_all_grants() {
    assert_eq!(MAX_RECAP_SOURCES, 256);
    let mut citations = Vec::new();
    let mut grants = Vec::new();
    for id in 1..=MAX_RECAP_SOURCES + 1 {
        let source = Source::Transcript(id as i64);
        citations.push(Citation { source, ..CITATION });
        grants.push(SourceGrant { source, ..GRANT });
    }
    let show = |len: usize| {
        Recap::new(VIEWER, "Summary", &citations[..len]).visible_to(
            VIEWER,
            &[ACCESS],
            &grants[..len],
            LIVE.now,
        )
    };
    assert_eq!(show(MAX_RECAP_SOURCES), Some("Summary"));
    assert_eq!(show(MAX_RECAP_SOURCES + 1), None);

    // One foreign citation suppresses the entire rendering, even at the allowed size.
    citations[MAX_RECAP_SOURCES - 1].tenant_id = 99;
    let recap = Recap::new(VIEWER, "Summary", &citations[..MAX_RECAP_SOURCES]);
    assert_eq!(
        recap.visible_to(VIEWER, &[ACCESS], &grants[..MAX_RECAP_SOURCES], LIVE.now),
        None
    );
}

#[test]
fn admitted_reads_still_require_current_attendance_and_matching_source_authority() {
    let (mut guard, _) = AgentBoundsGuard::start(Policy {
        max_commands: MAX_COMMANDS,
        ..policy()
    })
    .unwrap();
    let mut show = |access: &[RecapAccess], grants: &[SourceGrant], now| {
        let live = Live { now, ..LIVE };
        let pending = guard.prepare(live, read()).unwrap();
        guard
            .dispatch(live, pending, |_, _| {
                RECAP.visible_to(VIEWER, access, grants, now)
            })
            .unwrap()
    };
    let foreign = RecapScope {
        tenant_id: 99,
        ..VIEWER
    };
    assert_eq!(show(&[ACCESS], &[GRANT], LIVE.now), Some("Summary"));
    assert_eq!(show(&[], &[GRANT], LIVE.now), None);
    assert_eq!(show(&[ACCESS, ACCESS], &[GRANT], LIVE.now), None);
    assert_eq!(show(&[ACCESS], &[], LIVE.now), None);
    for denied in [
        RecapAccess {
            scope: foreign,
            ..ACCESS
        },
        RecapAccess {
            attended: false,
            ..ACCESS
        },
        RecapAccess {
            recap_allowed: false,
            ..ACCESS
        },
        RecapAccess {
            revoked: true,
            ..ACCESS
        },
    ] {
        assert_eq!(show(&[denied], &[GRANT], LIVE.now), None);
    }
    for denied in [
        SourceGrant {
            scope: foreign,
            ..GRANT
        },
        SourceGrant {
            scope: RecapScope {
                generation: VIEWER.generation + 1,
                ..VIEWER
            },
            ..GRANT
        },
        SourceGrant {
            source: Source::Recording(8),
            ..GRANT
        },
        SourceGrant {
            revision: GRANT.revision + 1,
            ..GRANT
        },
        SourceGrant {
            readable: false,
            ..GRANT
        },
    ] {
        assert_eq!(show(&[ACCESS], &[denied], LIVE.now), None);
    }
    assert_eq!(show(&[ACCESS], &[GRANT], ACCESS.expires_at_utc_secs), None);
}

#[test]
fn revocation_discards_even_a_fully_authorized_recap_and_stops_queued_work() {
    let (mut guard, owner) = AgentBoundsGuard::start(policy()).unwrap();
    let listener = guard.revocation();
    let pending = guard.prepare(LIVE, read()).unwrap();
    let queued = guard.prepare(LIVE, write(POSTING.as_bytes())).unwrap();
    let approved = owner.approve(RUN, queued).unwrap();
    let result = guard.dispatch(LIVE, pending, |_, stop| {
        let text = RECAP.visible_to(VIEWER, &[ACCESS], &[GRANT], LIVE.now);
        assert_eq!(text, Some("Summary"));
        listener.revoke(RUN).unwrap();
        assert_eq!(stop.check(), Err(Denial::Stopped));
        text
    });
    assert_eq!(result, Err(Denial::Stopped));
    assert_eq!(
        guard.dispatch(LIVE, approved, never_execute),
        Err(Denial::Stopped)
    );
    assert_eq!(guard.observe(LIVE), Err(Denial::Stopped));
}

const LEDGER: VoucherPolicy = VoucherPolicy {
    tenant_id: RUN.tenant_id,
    company_id: 77,
    min_confidence_bps: 9_500,
};

fn extraction(payload: &str) -> VoucherExtraction {
    VoucherExtraction {
        tenant_id: LEDGER.tenant_id,
        company_id: LEDGER.company_id,
        node_id: 88,
        version_id: 3,
        payload_sha256: Sha256::digest(payload.as_bytes()).into(),
        confidence_bps: LEDGER.min_confidence_bps,
        extracted_at_utc_secs: LIVE.now - 10,
    }
}

fn claim(reviewed: VoucherExtraction) -> ReviewClaim {
    ReviewClaim {
        reviewer_id: 55,
        reviewer_kind: ReviewerKind::DirectHuman,
        tenant_id: LEDGER.tenant_id,
        company_id: LEDGER.company_id,
        decision: ReviewDecision::Approved,
        reviewed,
        reviewed_at_utc_secs: LIVE.now,
        expires_at_utc_secs: LIVE.now + 60,
    }
}

fn never_post(_: &VoucherExtraction, _: &str, _: i64) {
    panic!("ineligible voucher reached the ledger")
}

#[test]
fn owner_review_cannot_replace_human_review_and_failed_handoff_still_costs_budget() {
    let (mut guard, owner) = AgentBoundsGuard::start(policy()).unwrap();
    let preview = || write(POSTING.as_bytes());
    let pending = guard.prepare(LIVE, preview()).unwrap();
    assert_eq!(
        guard.dispatch(LIVE, pending, never_execute),
        Err(Denial::ApprovalRequired)
    );
    let first = owner
        .approve(RUN, guard.prepare(LIVE, preview()).unwrap())
        .unwrap();
    let queued = owner
        .approve(RUN, guard.prepare(LIVE, preview()).unwrap())
        .unwrap();
    let result = guard.dispatch(LIVE, first, |cmd, _| {
        let payload = std::str::from_utf8(cmd.payload).unwrap();
        LEDGER.submit_to_ledger(&extraction(POSTING), payload, None, LIVE.now, never_post)
    });
    assert_eq!(result, Ok(Err(VoucherDenial::HumanReviewRequired)));
    assert_eq!(
        guard.dispatch(LIVE, queued, never_execute),
        Err(Denial::BudgetExceeded)
    );

    // Egress is exhausted, but one local read remains.
    let last = guard.prepare(LIVE, read()).unwrap();
    let extra = guard.prepare(LIVE, read()).unwrap();
    assert_eq!(guard.dispatch(LIVE, last, |_, _| ()), Ok(()));
    assert_eq!(
        guard.dispatch(LIVE, extra, never_execute),
        Err(Denial::BudgetExceeded)
    );
}

#[test]
fn agent_and_ledger_enforce_the_same_utf8_byte_limit_and_preserve_reviewer_identity() {
    let (mut guard, owner) = AgentBoundsGuard::start(Policy {
        max_egress_bytes: MAX_PAYLOAD_BYTES,
        ..policy()
    })
    .unwrap();
    let prefix = r#"{"amount_minor":1250,"memo":"é"#;
    let padding = "x".repeat(MAX_PAYLOAD_BYTES - prefix.len() - 2);
    let payload = format!(r#"{prefix}{padding}"}}"#);
    let oversized = format!(r#"{prefix}{padding}x"}}"#);
    assert_eq!(payload.len(), MAX_PAYLOAD_BYTES);
    assert_eq!(oversized.len(), MAX_PAYLOAD_BYTES + 1);
    let too_large = extraction(&oversized);
    let approval = LEDGER.approval_from_claim(claim(too_large)).unwrap();
    assert_eq!(
        guard
            .prepare(LIVE, write(oversized.as_bytes()))
            .unwrap_err(),
        Denial::InvalidPayload
    );
    assert_eq!(
        LEDGER.submit_to_ledger(&too_large, &oversized, Some(approval), LIVE.now, never_post),
        Err(VoucherDenial::InvalidExtraction)
    );

    let draft = extraction(&payload);
    let approval = LEDGER.approval_from_claim(claim(draft)).unwrap();
    let pending = guard.prepare(LIVE, write(payload.as_bytes())).unwrap();
    let approved = owner.approve(RUN, pending).unwrap();
    let result = guard.dispatch(LIVE, approved, |cmd, _| {
        let body = std::str::from_utf8(cmd.payload).unwrap();
        LEDGER.submit_to_ledger(
            &draft,
            body,
            Some(approval),
            LIVE.now,
            |posted, bytes, reviewer| {
                assert!(*posted == draft);
                assert_eq!(bytes, payload.as_str());
                reviewer
            },
        )
    });
    assert_eq!(result, Ok(Ok(55)));
}

#[test]
fn fresh_command_review_cannot_extend_or_retarget_a_voucher_approval() {
    let draft = extraction(POSTING);
    let changed = r#"{"amount_minor":1251}"#;
    for (now, body, reason) in [
        (
            claim(draft).expires_at_utc_secs,
            POSTING,
            VoucherDenial::HumanReviewRequired,
        ),
        (LIVE.now, changed, VoucherDenial::InvalidExtraction),
    ] {
        let approval = LEDGER.approval_from_claim(claim(draft)).unwrap();
        let (mut guard, owner) = AgentBoundsGuard::start(policy()).unwrap();
        let live = Live { now, ..LIVE };
        let pending = guard.prepare(live, write(body.as_bytes())).unwrap();
        let approved = owner.approve(RUN, pending).unwrap();
        let result = guard.dispatch(live, approved, |cmd, _| {
            let payload = std::str::from_utf8(cmd.payload).unwrap();
            LEDGER.submit_to_ledger(&draft, payload, Some(approval), now, never_post)
        });
        assert_eq!(result, Ok(Err(reason)));
    }
}

#[test]
fn voucher_authority_cannot_cross_tenants_companies_or_versions() {
    let draft = extraction(POSTING);
    let reject = |invalid| {
        assert_eq!(
            LEDGER.approval_from_claim(invalid).err(),
            Some(VoucherDenial::HumanReviewRequired)
        );
    };
    reject(ReviewClaim {
        tenant_id: 99,
        ..claim(draft)
    });
    reject(ReviewClaim {
        company_id: 99,
        ..claim(draft)
    });
    for decision in [
        ReviewDecision::Revoked,
        ReviewDecision::Pending,
        ReviewDecision::Rejected,
    ] {
        reject(ReviewClaim {
            decision,
            ..claim(draft)
        });
    }
    for reviewer_kind in [
        ReviewerKind::Agent,
        ReviewerKind::Guest,
        ReviewerKind::Impersonated,
    ] {
        reject(ReviewClaim {
            reviewer_kind,
            ..claim(draft)
        });
    }
    for (candidate, reason) in [
        (
            VoucherExtraction {
                tenant_id: 99,
                ..draft
            },
            VoucherDenial::InvalidExtraction,
        ),
        (
            VoucherExtraction {
                company_id: 99,
                ..draft
            },
            VoucherDenial::InvalidExtraction,
        ),
        (
            VoucherExtraction {
                version_id: 4,
                ..draft
            },
            VoucherDenial::HumanReviewRequired,
        ),
        (
            VoucherExtraction {
                confidence_bps: 9_499,
                ..draft
            },
            VoucherDenial::LowConfidence,
        ),
    ] {
        let approval = LEDGER.approval_from_claim(claim(draft)).unwrap();
        assert_eq!(
            LEDGER.submit_to_ledger(&candidate, POSTING, Some(approval), LIVE.now, never_post),
            Err(reason)
        );
    }
}
