//! Stage B preflight for cross-app evidence (#1013) and assistant processing (#1008).
//! Supply independent server snapshots at each use. The caller authenticates principals,
//! resolves live grants and review eligibility, and serializes the check with the effect.
#![forbid(unsafe_code)]

use setjoin_contracts::ids::{ActorId, Digest, Generation, OperationId, ReferenceId};
use std::collections::{BTreeMap, BTreeSet};
use std::fmt;

const MAX_UNIX_SECONDS: i64 = 253_402_300_799;
const MAX_EVIDENCE: usize = 128 * 5;
const MAX_REASON_BYTES: usize = 512;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Denial {
    InvalidScope,
    InvalidWindow,
    Revoked,
    NotYetValid,
    Expired,
    InvalidEvidence,
    DuplicateEvidence,
    EvidenceMismatch,
    DigestMismatch,
    InvalidRequest,
    RequestMismatch,
    InvalidGrants,
    MissingGrant(Permission),
    HumanApprovalRequired,
    SelfApproval,
    InvalidReason,
}

#[derive(Clone, Copy, Eq, PartialEq)]
pub struct Scope {
    pub tenant_id: i64,
    pub owner: ActorId,
    pub generation: Generation,
}

impl Scope {
    fn check(self) -> Result<(), Denial> {
        if self.tenant_id <= 0 || self.generation.0 == 0 {
            return Err(Denial::InvalidScope);
        }
        Ok(())
    }
}

/// Trusted Unix seconds. Expiry is exclusive, even for a previously approved request.
#[derive(Clone, Copy, Eq, PartialEq)]
pub struct Validity {
    pub valid_from: i64,
    pub expires_at: i64,
    pub revoked: bool,
}

impl Validity {
    fn check(self, now: i64) -> Result<(), Denial> {
        if self.revoked {
            return Err(Denial::Revoked);
        }
        if self.valid_from < 0
            || self.expires_at <= self.valid_from
            || self.expires_at > MAX_UNIX_SECONDS
        {
            return Err(Denial::InvalidWindow);
        }
        if now < self.valid_from {
            return Err(Denial::NotYetValid);
        }
        if now >= self.expires_at {
            return Err(Denial::Expired);
        }
        Ok(())
    }
}

fn valid_key(key: &str, allow_dot: bool) -> bool {
    (1..=64).contains(&key.len())
        && key.starts_with(|c: char| c.is_ascii_alphanumeric())
        && key.bytes().all(|b| {
            b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_') || (allow_dot && b == b'.')
        })
}

#[derive(Clone, Copy, Debug, Eq, Ord, PartialEq, PartialOrd)]
pub enum Column {
    BusinessOutcome,
    FileRoundTrip,
    LegacyClient,
    Permissions,
    History,
}

/// One independently qualified workflow receipt. Freshness alone cannot qualify a run.
#[derive(Clone, Copy, Eq, PartialEq)]
pub struct Evidence<'a> {
    pub scope: Scope,
    pub app: &'a str,
    pub platform: &'a str,
    pub version: &'a str,
    pub workflow: &'a str,
    pub column: Column,
    pub receipt: ReferenceId,
    pub digest: Digest,
    pub validity: Validity,
}

impl<'a> Evidence<'a> {
    fn key(&self) -> (&'a str, &'a str, &'a str, &'a str, Column) {
        (
            self.app,
            self.platform,
            self.version,
            self.workflow,
            self.column,
        )
    }
}

/// Compare the complete reviewed set to current receipts in any order. Even a renewal
/// with unchanged bytes requires review. Never return a partially current set.
pub fn check_evidence(
    scope: Scope,
    reviewed: &[Evidence<'_>],
    live: &[Evidence<'_>],
    now: i64,
) -> Result<(), Denial> {
    scope.check()?;
    if !(1..=MAX_EVIDENCE).contains(&reviewed.len()) || reviewed.len() != live.len() {
        return Err(Denial::InvalidEvidence);
    }
    let mut expected = BTreeMap::new();
    let mut receipts = BTreeSet::new();
    for item in reviewed {
        if item.scope != scope {
            return Err(Denial::InvalidScope);
        }
        if ![item.app, item.platform, item.version, item.workflow]
            .into_iter()
            .all(|key| valid_key(key, true))
            || item.digest == Digest([0; 32])
        {
            return Err(Denial::InvalidEvidence);
        }
        item.validity.check(now)?;
        if !receipts.insert(item.receipt) || expected.insert(item.key(), item).is_some() {
            return Err(Denial::DuplicateEvidence);
        }
    }
    for item in live {
        if item.scope != scope {
            return Err(Denial::InvalidScope);
        }
        item.validity.check(now)?;
        let pin = expected
            .remove(&item.key())
            .ok_or(Denial::EvidenceMismatch)?;
        if item.digest != pin.digest {
            return Err(Denial::DigestMismatch);
        }
        if item != pin {
            return Err(Denial::EvidenceMismatch);
        }
    }
    Ok(())
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Effect {
    Read,
    Act,
}

#[derive(Clone, Copy, Eq, PartialEq)]
pub enum Processing<'a> {
    OnDevice,
    External { provider: &'a str, region: &'a str },
}

/// The host hashes the canonical action, target, revision, selection, input and terms,
/// including the exact result for writeback. Operation IDs must never be reused.
#[derive(Clone, Copy, Eq, PartialEq)]
pub struct Request<'a> {
    pub scope: Scope,
    pub requester: ActorId,
    pub operation: OperationId,
    pub payload_digest: Digest,
    pub effect: Effect,
    pub processing: Processing<'a>,
}

#[derive(Clone, Copy, Debug, Eq, Ord, PartialEq, PartialOrd)]
pub enum Permission {
    Read,
    Act,
    ExternalEgress,
}

#[derive(Clone, Copy)]
pub struct Grant<'a> {
    pub request: Request<'a>,
    pub permission: Permission,
    pub validity: Validity,
}

/// Only supply a positive decision. Set human_approver only for a verified, currently
/// eligible human in the bound tenant. The decision time is validity.valid_from.
#[derive(Clone, Copy)]
pub struct Approval<'a> {
    pub request: Request<'a>,
    pub reviewed: &'a [Evidence<'a>],
    pub human_approver: Option<ActorId>,
    pub audit_reason: &'a str,
    pub validity: Validity,
}

macro_rules! redacted_debug {
    ($($ty:ty),+) => {$(
        impl fmt::Debug for $ty {
            fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                f.write_str("[redacted]")
            }
        }
    )+};
}

redacted_debug!(
    Scope,
    Validity,
    Evidence<'_>,
    Processing<'_>,
    Request<'_>,
    Grant<'_>,
    Approval<'_>
);

/// Recheck immediately before dispatch or writeback. An approval grants no permissions.
pub fn authorize(
    request: &Request<'_>,
    grants: &[Grant<'_>],
    approval: Option<&Approval<'_>>,
    live: &[Evidence<'_>],
    now: i64,
) -> Result<(), Denial> {
    request.scope.check()?;
    if request.operation == OperationId([0; 16]) || request.payload_digest == Digest([0; 32]) {
        return Err(Denial::InvalidRequest);
    }
    if let Processing::External { provider, region } = request.processing {
        if !valid_key(provider, false) || !valid_key(region, false) {
            return Err(Denial::InvalidRequest);
        }
    }

    let mut permissions = BTreeSet::new();
    for grant in grants {
        if grant.request != *request {
            return Err(Denial::RequestMismatch);
        }
        grant.validity.check(now)?;
        if !permissions.insert(grant.permission) {
            return Err(Denial::InvalidGrants);
        }
    }
    for (permission, required) in [
        (Permission::Read, true),
        (Permission::Act, request.effect == Effect::Act),
        (
            Permission::ExternalEgress,
            matches!(request.processing, Processing::External { .. }),
        ),
    ] {
        if required && !permissions.contains(&permission) {
            return Err(Denial::MissingGrant(permission));
        }
    }

    let approval = approval.ok_or(Denial::HumanApprovalRequired)?;
    if approval.request != *request {
        return Err(Denial::RequestMismatch);
    }
    approval.validity.check(now)?;
    let reviewer = approval
        .human_approver
        .ok_or(Denial::HumanApprovalRequired)?;
    if reviewer == request.requester {
        return Err(Denial::SelfApproval);
    }
    let reason = approval.audit_reason;
    if reason.len() > MAX_REASON_BYTES
        || reason.contains(char::is_control)
        || !reason.contains(char::is_alphanumeric)
    {
        return Err(Denial::InvalidReason);
    }
    check_evidence(request.scope, approval.reviewed, live, now)?;
    for item in approval.reviewed {
        item.validity.check(approval.validity.valid_from)?;
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::Denial::*;
    use super::Permission::{Act, ExternalEgress, Read};
    use super::*;

    const NOW: i64 = 20;
    const WINDOW: Validity = Validity {
        valid_from: 10,
        expires_at: 30,
        revoked: false,
    };
    const EXTERNAL: Processing<'static> = Processing::External {
        provider: "processor",
        region: "zone-1",
    };

    fn actor(id: i64) -> ActorId {
        ActorId::new(id).unwrap()
    }

    fn request() -> Request<'static> {
        Request {
            scope: Scope {
                tenant_id: 1,
                owner: actor(2),
                generation: Generation(3),
            },
            requester: actor(4),
            operation: OperationId([5; 16]),
            payload_digest: Digest([6; 32]),
            effect: Effect::Act,
            processing: EXTERNAL,
        }
    }

    fn evidence() -> [Evidence<'static>; 2] {
        let mail = Evidence {
            scope: request().scope,
            app: "mail",
            platform: "web",
            version: "1.0",
            workflow: "share",
            column: Column::Permissions,
            receipt: ReferenceId::new(7).unwrap(),
            digest: Digest([8; 32]),
            validity: WINDOW,
        };
        let drive = Evidence {
            app: "drive",
            receipt: ReferenceId::new(9).unwrap(),
            digest: Digest([10; 32]),
            ..mail
        };
        [mail, drive]
    }

    fn grants(request: Request<'_>) -> [Grant<'_>; 3] {
        [Read, Act, ExternalEgress].map(|permission| Grant {
            request,
            permission,
            validity: WINDOW,
        })
    }

    fn approval<'a>(request: Request<'a>, reviewed: &'a [Evidence<'a>]) -> Approval<'a> {
        Approval {
            request,
            reviewed,
            human_approver: Some(actor(11)),
            audit_reason: "Reviewed source and destination",
            validity: WINDOW,
        }
    }

    #[test]
    fn grants_are_independent_for_every_effect_and_location() {
        let live = evidence();
        for (effect, processing, required) in [
            (Effect::Read, Processing::OnDevice, &[Read][..]),
            (Effect::Act, Processing::OnDevice, &[Read, Act][..]),
            (Effect::Read, EXTERNAL, &[Read, ExternalEgress][..]),
            (Effect::Act, EXTERNAL, &[Read, Act, ExternalEgress][..]),
        ] {
            let req = Request {
                effect,
                processing,
                ..request()
            };
            let review = approval(req, &live);
            for mask in 0..8 {
                let supplied: Vec<_> = grants(req)
                    .into_iter()
                    .enumerate()
                    .filter_map(|(i, grant)| (mask & (1 << i) != 0).then_some(grant))
                    .collect();
                let expected = required.iter().try_for_each(|&permission| {
                    if supplied.iter().any(|grant| grant.permission == permission) {
                        Ok(())
                    } else {
                        Err(MissingGrant(permission))
                    }
                });
                assert_eq!(
                    authorize(&req, &supplied, Some(&review), &live, NOW),
                    expected
                );
            }
        }
        let req = request();
        let read = grants(req)[0];
        assert_eq!(
            authorize(&req, &[read, read], Some(&approval(req, &live)), &live, NOW),
            Err(InvalidGrants)
        );
    }

    #[test]
    fn cross_app_evidence_must_be_complete_unique_and_exact() {
        let req = request();
        let reviewed = evidence();
        let [mail, drive] = reviewed;
        let review = approval(req, &reviewed);
        let check = |live: &[Evidence<'_>]| authorize(&req, &grants(req), Some(&review), live, NOW);
        assert_eq!(check(&[drive, mail]), Ok(()));
        assert_eq!(check(&[mail]), Err(InvalidEvidence));
        assert_eq!(check(&[mail, drive, drive]), Err(InvalidEvidence));
        assert_eq!(check(&[mail, mail]), Err(EvidenceMismatch));
        for changed in [
            Evidence {
                app: "Drive",
                ..drive
            },
            Evidence {
                platform: "desktop",
                ..drive
            },
            Evidence {
                version: "1.1",
                ..drive
            },
            Evidence {
                workflow: "export",
                ..drive
            },
            Evidence {
                column: Column::History,
                ..drive
            },
            Evidence {
                receipt: mail.receipt,
                ..drive
            },
            Evidence {
                validity: Validity {
                    expires_at: 31,
                    ..WINDOW
                },
                ..drive
            },
        ] {
            assert_eq!(check(&[mail, changed]), Err(EvidenceMismatch));
        }
        for digest in [mail.digest, Digest([0; 32])] {
            assert_eq!(
                check(&[mail, Evidence { digest, ..drive }]),
                Err(DigestMismatch)
            );
        }
        let same = |rows: &[Evidence<'_>]| check_evidence(req.scope, rows, rows, NOW);
        assert_eq!(same(&[]), Err(InvalidEvidence));
        assert_eq!(
            same(&[
                mail,
                Evidence {
                    app: "mail",
                    ..drive
                }
            ]),
            Err(DuplicateEvidence)
        );
        assert_eq!(
            same(&[
                mail,
                Evidence {
                    receipt: mail.receipt,
                    ..drive
                }
            ]),
            Err(DuplicateEvidence)
        );
        assert_eq!(
            same(&[Evidence {
                digest: Digest([0; 32]),
                ..mail
            }]),
            Err(InvalidEvidence)
        );
        for app in ["", "-mail", "a/b", &"a".repeat(65)] {
            assert_eq!(same(&[Evidence { app, ..mail }]), Err(InvalidEvidence));
        }
        assert_eq!(
            same(&[Evidence {
                app: &"a".repeat(64),
                ..mail
            }]),
            Ok(())
        );
    }

    #[test]
    fn evidence_limit_accepts_the_last_complete_row() {
        let [mail, _] = evidence();
        let apps: Vec<_> = (0..128).map(|n| format!("app-{n}")).collect();
        let mut rows = Vec::new();
        for app in &apps {
            for column in [
                Column::BusinessOutcome,
                Column::FileRoundTrip,
                Column::LegacyClient,
                Column::Permissions,
                Column::History,
            ] {
                rows.push(Evidence {
                    app,
                    column,
                    receipt: ReferenceId::new(rows.len() as i64 + 1).unwrap(),
                    ..mail
                });
            }
        }
        assert_eq!(rows.len(), MAX_EVIDENCE);
        assert_eq!(check_evidence(mail.scope, &rows, &rows, NOW), Ok(()));
        rows.push(mail);
        assert_eq!(
            check_evidence(mail.scope, &rows, &rows, NOW),
            Err(InvalidEvidence)
        );
    }

    #[test]
    fn tenant_owner_and_generation_cannot_be_substituted() {
        let req = request();
        let scope = req.scope;
        let reviewed = evidence();
        for other in [
            Scope {
                tenant_id: 2,
                ..scope
            },
            Scope {
                owner: req.requester,
                ..scope
            },
            Scope {
                generation: Generation(2),
                ..scope
            },
            Scope {
                generation: Generation(4),
                ..scope
            },
        ] {
            let mut foreign = reviewed;
            foreign[1].scope = other;
            assert_eq!(
                check_evidence(scope, &foreign, &reviewed, NOW),
                Err(InvalidScope)
            );
            assert_eq!(
                check_evidence(scope, &reviewed, &foreign, NOW),
                Err(InvalidScope)
            );
            assert_eq!(
                check_evidence(scope, &foreign, &foreign, NOW),
                Err(InvalidScope)
            );
        }
        for invalid in [
            Scope {
                tenant_id: 0,
                ..scope
            },
            Scope {
                tenant_id: -1,
                ..scope
            },
            Scope {
                generation: Generation(0),
                ..scope
            },
        ] {
            let rows = reviewed.map(|row| Evidence {
                scope: invalid,
                ..row
            });
            let bad = Request {
                scope: invalid,
                ..req
            };
            assert_eq!(
                check_evidence(invalid, &rows, &rows, NOW),
                Err(InvalidScope)
            );
            assert_eq!(
                authorize(&bad, &grants(bad), Some(&approval(bad, &rows)), &rows, NOW),
                Err(InvalidScope)
            );
        }
        for id in [i64::MIN, -1, 0] {
            assert!(ActorId::new(id).is_err());
            assert!(ReferenceId::new(id).is_err());
        }
    }

    #[test]
    fn every_grant_and_decision_binds_the_exact_request() {
        let req = request();
        let scope = req.scope;
        let live = evidence();
        let review = approval(req, &live);
        for other in [
            Request {
                requester: actor(12),
                ..req
            },
            Request {
                scope: Scope {
                    tenant_id: 2,
                    ..scope
                },
                ..req
            },
            Request {
                scope: Scope {
                    owner: actor(13),
                    ..scope
                },
                ..req
            },
            Request {
                scope: Scope {
                    generation: Generation(4),
                    ..scope
                },
                ..req
            },
            Request {
                operation: OperationId([7; 16]),
                ..req
            },
            Request {
                payload_digest: Digest([7; 32]),
                ..req
            },
            Request {
                effect: Effect::Read,
                ..req
            },
            Request {
                processing: Processing::OnDevice,
                ..req
            },
            Request {
                processing: Processing::External {
                    provider: "other",
                    region: "zone-1",
                },
                ..req
            },
            Request {
                processing: Processing::External {
                    provider: "processor",
                    region: "zone-2",
                },
                ..req
            },
        ] {
            let wrong = approval(other, &live);
            assert_eq!(
                authorize(&req, &grants(req), Some(&wrong), &live, NOW),
                Err(RequestMismatch)
            );
            for index in 0..3 {
                let mut supplied = grants(req);
                supplied[index].request = other;
                assert_eq!(
                    authorize(&req, &supplied, Some(&review), &live, NOW),
                    Err(RequestMismatch)
                );
            }
        }
    }

    #[test]
    fn matching_placeholders_do_not_authorize_processing() {
        let live = evidence();
        let req = request();
        for bad in [
            Request {
                operation: OperationId([0; 16]),
                ..req
            },
            Request {
                payload_digest: Digest([0; 32]),
                ..req
            },
            Request {
                processing: Processing::External {
                    provider: "",
                    region: "zone-1",
                },
                ..req
            },
            Request {
                processing: Processing::External {
                    provider: "processor",
                    region: "a.b",
                },
                ..req
            },
        ] {
            assert_eq!(
                authorize(&bad, &grants(bad), Some(&approval(bad, &live)), &live, NOW),
                Err(InvalidRequest)
            );
        }
    }

    #[test]
    fn windows_are_half_open_for_each_source_of_authority() {
        let req = request();
        let live = evidence();
        let review = approval(req, &live);
        for (now, expected) in [
            (-1, Err(NotYetValid)),
            (9, Err(NotYetValid)),
            (10, Ok(())),
            (29, Ok(())),
            (30, Err(Expired)),
            (i64::MAX, Err(Expired)),
        ] {
            assert_eq!(
                authorize(&req, &grants(req), Some(&review), &live, now),
                expected
            );
        }
        for (valid_from, expires_at, revoked, error) in [
            (10, 30, true, Revoked),
            (21, 30, false, NotYetValid),
            (10, NOW, false, Expired),
            (-1, 30, false, InvalidWindow),
            (10, 10, false, InvalidWindow),
            (10, 9, false, InvalidWindow),
            (10, MAX_UNIX_SECONDS + 1, false, InvalidWindow),
        ] {
            let validity = Validity {
                valid_from,
                expires_at,
                revoked,
            };
            let mut bad = live;
            bad[1].validity = validity;
            assert_eq!(
                authorize(&req, &grants(req), Some(&review), &bad, NOW),
                Err(error)
            );
            let invalid = Approval {
                reviewed: &bad,
                ..review
            };
            assert_eq!(
                authorize(&req, &grants(req), Some(&invalid), &live, NOW),
                Err(error)
            );
            let invalid = Approval { validity, ..review };
            assert_eq!(
                authorize(&req, &grants(req), Some(&invalid), &live, NOW),
                Err(error)
            );
            for index in 0..3 {
                let mut supplied = grants(req);
                supplied[index].validity = validity;
                assert_eq!(
                    authorize(&req, &supplied, Some(&review), &live, NOW),
                    Err(error)
                );
            }
        }
        let early = Approval {
            validity: Validity {
                valid_from: 9,
                ..WINDOW
            },
            ..review
        };
        assert_eq!(
            authorize(&req, &grants(req), Some(&early), &live, NOW),
            Err(NotYetValid)
        );
    }

    #[test]
    fn only_an_independent_human_with_a_bounded_reason_can_approve() {
        let req = request();
        let live = evidence();
        let review = approval(req, &live);
        let check =
            |decision: Option<&Approval<'_>>| authorize(&req, &grants(req), decision, &live, NOW);
        assert_eq!(check(None), Err(HumanApprovalRequired));
        let automated = Approval {
            human_approver: None,
            ..review
        };
        assert_eq!(check(Some(&automated)), Err(HumanApprovalRequired));
        let own = Approval {
            human_approver: Some(req.requester),
            ..review
        };
        assert_eq!(check(Some(&own)), Err(SelfApproval));
        for audit_reason in [
            "",
            " \u{2003}",
            "\u{200b}",
            "ok\n",
            "a\0b",
            &"a".repeat(513),
        ] {
            assert_eq!(
                check(Some(&Approval {
                    audit_reason,
                    ..review
                })),
                Err(InvalidReason)
            );
        }
        let reason = "é".repeat(256);
        assert_eq!(
            check(Some(&Approval {
                audit_reason: &reason,
                ..review
            })),
            Ok(())
        );
    }

    #[test]
    fn debug_hides_all_sensitive_metadata() {
        let req = request();
        let live = evidence();
        let review = approval(req, &live);
        for value in [
            &req as &dyn fmt::Debug,
            &req.scope,
            &req.processing,
            &live[0],
            &review,
            &grants(req)[0],
            &WINDOW,
        ] {
            assert_eq!(format!("{value:#?}"), "[redacted]");
        }
    }
}
