//! Recheck a delegate's approved action against live grants and audit history.
//! The host supplies the clock, identities and independently reviewed receipt.

use setjoin_approvals::{
    compact_json,
    governance::{
        authorize, Approval, Column, Denial, Effect, Evidence, Grant, Permission, Processing,
        Request, Scope, Validity,
    },
};
use setjoin_contracts::ids::{ActorId, Digest, Generation, InvalidId, OperationId, ReferenceId};
use sha2::{Digest as _, Sha256};

const DECIDED: i64 = 1_767_268_800; // 2026-01-01 12:00 UTC, after the historical share.
const WINDOW: Validity = Validity {
    valid_from: DECIDED - 20,
    expires_at: DECIDED + 80,
    revoked: false,
};

// Pin the reviewed bytes independently of the live JSON compactor.
const REVIEWED: &str = concat!(
    r#"[{"id":71,"consumerType":"drive.share","requesterUserId":12,"#,
    r#""subject":"Plan  \"A\"","status":"applied","approverKind":"user","approverRef":13,"#,
    r#""decidedByUserId":13,"decidedAt":"2026-01-01 10:15:00+00","#,
    r#""decisionComment":"Reviewed  folder\\drafts\nOK","#,
    r#""createdAt":"2026-01-01 10:00:00+00","expiresAt":"2026-01-01 11:00:00+00"}]"#,
);

fn digest(payload: &str) -> Digest {
    Digest(Sha256::digest(payload.as_bytes()).into())
}

struct Review {
    request: Request<'static>,
    grants: [Grant<'static>; 2],
    history: [Evidence<'static>; 1],
    reviewer: ActorId,
}

impl Review {
    fn new() -> Result<Self, InvalidId> {
        let request = Request {
            scope: Scope {
                tenant_id: 7,
                owner: ActorId::new(11)?,
                generation: Generation(3),
            },
            requester: ActorId::new(12)?,
            operation: OperationId([4; 16]),
            payload_digest: digest(r#"{"action":"share","folder":42,"revision":5}"#),
            effect: Effect::Act,
            processing: Processing::OnDevice,
        };
        let grants = [Permission::Read, Permission::Act].map(|permission| Grant {
            request,
            permission,
            validity: WINDOW,
        });
        let history = [Evidence {
            scope: request.scope,
            app: "approvals",
            platform: "web",
            version: "1.0",
            workflow: "drive.share",
            column: Column::History,
            receipt: ReferenceId::new(71)?,
            digest: digest(REVIEWED),
            validity: WINDOW,
        }];
        Ok(Self {
            request,
            grants,
            history,
            reviewer: ActorId::new(13)?,
        })
    }

    fn approval(&self) -> Approval<'_> {
        Approval {
            request: self.request,
            reviewed: &self.history,
            human_approver: Some(self.reviewer),
            audit_reason: "Reviewed share history and destination",
            validity: Validity {
                valid_from: DECIDED,
                expires_at: DECIDED + 60,
                revoked: false,
            },
        }
    }

    fn check_at(&self, now: i64) -> Result<(), Denial> {
        authorize(
            &self.request,
            &self.grants,
            Some(&self.approval()),
            &self.history,
            now,
        )
    }
}

#[test]
fn approval_starts_at_decision_and_expires_before_grants_and_history() -> Result<(), InvalidId> {
    let review = Review::new()?;
    for (offset, expected) in [
        (-1, Err(Denial::NotYetValid)),
        (0, Ok(())),
        (59, Ok(())),
        (60, Err(Denial::Expired)),
        (61, Err(Denial::Expired)),
    ] {
        assert_eq!(review.check_at(DECIDED + offset), expected, "at {offset}s");
    }
    Ok(())
}

#[test]
fn earlier_grant_or_history_expiry_stops_an_active_approval() -> Result<(), InvalidId> {
    let cutoff = DECIDED + 30;
    let mut read = Review::new()?;
    let mut act = Review::new()?;
    let mut receipt = Review::new()?;
    read.grants[0].validity.expires_at = cutoff;
    act.grants[1].validity.expires_at = cutoff;
    receipt.history[0].validity.expires_at = cutoff;
    for (source, review) in [("read", read), ("act", act), ("history", receipt)] {
        assert_eq!(review.check_at(cutoff - 1), Ok(()), "{source}");
        for now in [cutoff, cutoff + 1] {
            assert_eq!(review.check_at(now), Err(Denial::Expired), "{source}");
        }
    }
    Ok(())
}

#[test]
fn revoking_a_delegate_blocks_writeback_until_fresh_review() -> Result<(), InvalidId> {
    let review = Review::new()?;
    let approval = review.approval();
    let check = |current: &Review, grants: &[Grant<'_>]| {
        authorize(
            &current.request,
            grants,
            Some(&approval),
            &current.history,
            DECIDED + 1,
        )
    };
    assert_eq!(check(&review, &review.grants), Ok(()));
    let [read, act] = review.grants;
    for (mut revoked, remaining) in [(read, act), (act, read)] {
        revoked.validity.revoked = true;
        assert_eq!(check(&review, &[revoked, remaining]), Err(Denial::Revoked));
        assert_eq!(
            check(&review, &[remaining]),
            Err(Denial::MissingGrant(revoked.permission))
        );
    }

    let mut renewed = Review::new()?;
    renewed.request.scope.generation = Generation(4);
    for grant in &mut renewed.grants {
        grant.request = renewed.request;
    }
    renewed.history[0].scope = renewed.request.scope;
    assert_eq!(
        check(&renewed, &renewed.grants),
        Err(Denial::RequestMismatch)
    );
    assert_eq!(renewed.check_at(DECIDED + 1), Ok(()));
    Ok(())
}

#[test]
fn withdrawn_review_blocks_an_otherwise_authorized_delegate() -> Result<(), InvalidId> {
    let review = Review::new()?;
    let check = |decision: &Approval<'_>| {
        authorize(
            &review.request,
            &review.grants,
            Some(decision),
            &review.history,
            DECIDED + 59,
        )
    };
    let mut decision = review.approval();
    assert_eq!(check(&decision), Ok(()));
    let ineligible = Approval {
        human_approver: None,
        ..decision
    };
    assert_eq!(check(&ineligible), Err(Denial::HumanApprovalRequired));
    decision.validity.revoked = true;
    assert_eq!(check(&decision), Err(Denial::Revoked));
    Ok(())
}

#[test]
fn audit_compaction_preserves_reviewed_bytes_and_detects_comment_edits() -> Result<(), InvalidId> {
    let review = Review::new()?;
    let approval = review.approval();
    let formatted = r#"[
        {
            "id": 71, "consumerType": "drive.share", "requesterUserId": 12,
            "subject": "Plan  \"A\"", "status": "applied",
            "approverKind": "user", "approverRef": 13, "decidedByUserId": 13,
            "decidedAt": "2026-01-01 10:15:00+00",
            "decisionComment": "Reviewed  folder\\drafts\nOK",
            "createdAt": "2026-01-01 10:00:00+00", "expiresAt": "2026-01-01 11:00:00+00"
        }
    ]"#;
    let check = |payload: &str| {
        let mut live = review.history;
        live[0].digest = digest(payload);
        authorize(
            &review.request,
            &review.grants,
            Some(&approval),
            &live,
            DECIDED + 1,
        )
    };
    let compact = compact_json(formatted);
    assert_eq!(compact, REVIEWED);
    assert_eq!(compact_json(&compact), REVIEWED);
    assert_eq!(check(&compact), Ok(()));

    let edited = formatted.replace("Reviewed  folder", "Reviewed folder");
    assert_eq!(check(&compact_json(&edited)), Err(Denial::DigestMismatch));
    assert_eq!(check(&compact_json(formatted)), Ok(()));
    Ok(())
}
