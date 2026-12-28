//! I16 (#1008) metadata-only assistant preflight. No provider calls or writes.
//! The host supplies authenticated snapshots, unique operation IDs and verified
//! digests. Serialize each live check with its effect and never cache a plan.
#![forbid(unsafe_code)]

use setjoin_contracts::ids::{ActorId, Digest, OperationId};
use std::num::NonZeroU16;

const MAX_INPUT_BYTES: u32 = 524_288;
const MAX_KEY_BYTES: usize = 64;
const MAX_UNIX_SECONDS: i64 = 253_402_300_799;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Action {
    Rewrite,
    Translate,
    Summarize,
    Analyze,
}

/// Half-open byte offsets in the verified revision. The host resolves UTF-8
/// boundaries and hashes exactly the selected bytes, with no extra context.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Extent {
    WholeObject,
    Selection { start: u32, end: u32 },
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Scope {
    pub tenant_id: i64,
    pub object_id: i64,
    pub revision: i64,
    pub object_bytes: u32,
    pub extent: Extent,
    pub input_digest: Digest,
    pub action: Action,
}

impl Scope {
    fn valid(self) -> bool {
        let size = match self.extent {
            Extent::WholeObject => Some(self.object_bytes),
            Extent::Selection { start, end } if end <= self.object_bytes => end.checked_sub(start),
            Extent::Selection { .. } => None,
        };
        self.tenant_id > 0
            && self.object_id > 0
            && self.revision > 0
            && self.input_digest != Digest([0; 32])
            && size.is_some_and(|n| (1..=MAX_INPUT_BYTES).contains(&n))
    }
}

/// Explicit, immutable registry keys. No default provider or fallback location.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Location<'a> {
    OnDevice,
    External { provider: &'a str, region: &'a str },
}

fn valid_key(key: &str) -> bool {
    (1..=MAX_KEY_BYTES).contains(&key.len())
        && key.starts_with(|c: char| c.is_ascii_alphanumeric())
        && key
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_'))
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Retention {
    None,
    Days(NonZeroU16),
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Exit {
    RevokeInSettings,
    ContactAdministrator,
}

/// One organization approval for one actor and exact scope, in Unix seconds.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Approval<'a> {
    pub grant_id: i64,
    pub actor: ActorId,
    pub scope: Scope,
    pub location: Location<'a>,
    pub retention: Retention,
    pub exit: Exit,
    pub valid_from: i64,
    pub expires_at: i64,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Access {
    Revoked,
    Read,
    Edit,
}

/// Derive tenant and actor from verified membership, scope and ACL from the
/// current source, and approval independently from policy (None on revocation).
#[derive(Clone, Copy, Debug)]
pub struct Live<'a> {
    pub tenant_id: i64,
    pub actor: ActorId,
    pub operation: OperationId,
    pub scope: Scope,
    pub access: Access,
    pub approval: Option<Approval<'a>>,
    pub online: bool,
    pub now: i64,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Denial {
    Offline,
    InvalidInput,
    AccessDenied,
    MissingApproval,
    OutsideGrantWindow,
    ScopeMismatch,
    ConsentRequired,
    StalePreview,
    ResultMismatch,
    ConfirmationRequired,
}

/// Display the approved scope and terms before requesting a decision.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Preview<'a> {
    operation: OperationId,
    approval: Approval<'a>,
    at: i64,
}

impl<'a> Preview<'a> {
    pub fn approval(&self) -> &Approval<'a> {
        &self.approval
    }

    pub fn operation(&self) -> OperationId {
        self.operation
    }
}

pub fn preview<'a>(live: &Live<'a>) -> Result<Preview<'a>, Denial> {
    if !live.online {
        return Err(Denial::Offline);
    }
    if live.access == Access::Revoked {
        return Err(Denial::AccessDenied);
    }
    let approval = live.approval.ok_or(Denial::MissingApproval)?;
    if live.operation == OperationId([0; 16])
        || !live.scope.valid()
        || approval.grant_id <= 0
        || approval.valid_from < 0
        || approval.valid_from >= approval.expires_at
        || approval.expires_at > MAX_UNIX_SECONDS
    {
        return Err(Denial::InvalidInput);
    }
    if let Location::External { provider, region } = approval.location {
        if !valid_key(provider) || !valid_key(region) {
            return Err(Denial::InvalidInput);
        }
    }
    if !(approval.valid_from..approval.expires_at).contains(&live.now) {
        return Err(Denial::OutsideGrantWindow);
    }
    if live.tenant_id != live.scope.tenant_id
        || live.actor != approval.actor
        || live.scope != approval.scope
    {
        return Err(Denial::ScopeMismatch);
    }
    Ok(Preview {
        operation: live.operation,
        approval,
        at: live.now,
    })
}

/// Supply the currently active human decision for this operation at each gate.
#[derive(Clone, Copy, Debug)]
pub enum Consent<'a> {
    Missing,
    Declined,
    Withdrawn,
    Granted(&'a Preview<'a>),
}

#[derive(Debug)]
pub struct ProcessingPlan<'a> {
    disclosed: Preview<'a>,
    planned_at: i64,
}

fn verify_consent<'a>(live: &Live<'a>, consent: Consent<'_>) -> Result<Preview<'a>, Denial> {
    let current = preview(live)?;
    let Consent::Granted(shown) = consent else {
        return Err(Denial::ConsentRequired);
    };
    if shown.operation != current.operation
        || shown.approval != current.approval
        || shown.at > live.now
    {
        return Err(Denial::StalePreview);
    }
    Ok(Preview {
        at: shown.at,
        ..current
    })
}

pub fn plan_processing<'a>(
    live: &Live<'a>,
    consent: Consent<'_>,
) -> Result<ProcessingPlan<'a>, Denial> {
    Ok(ProcessingPlan {
        disclosed: verify_consent(live, consent)?,
        planned_at: live.now,
    })
}

impl<'a> ProcessingPlan<'a> {
    pub fn preview(&self) -> &Preview<'a> {
        &self.disclosed
    }

    /// Bind a correlated reply to its original request. This consumes the plan
    /// and produces a pending result with no permission to edit the source.
    pub fn record_result(
        self,
        operation: OperationId,
        digest: Digest,
    ) -> Result<PendingResult<'a>, Denial> {
        if operation != self.disclosed.operation || digest == Digest([0; 32]) {
            return Err(Denial::ResultMismatch);
        }
        Ok(PendingResult { plan: self, digest })
    }
}

#[derive(Debug)]
pub struct PendingResult<'a> {
    plan: ProcessingPlan<'a>,
    digest: Digest,
}

/// Only an explicit human acceptance of the displayed output supplies this
/// record. Missing or rejected decisions supply None.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Confirmation {
    pub tenant_id: i64,
    pub actor: ActorId,
    pub operation: OperationId,
    pub result_digest: Digest,
}

impl<'a> PendingResult<'a> {
    pub fn preview(&self) -> &Preview<'a> {
        self.plan.preview()
    }

    pub fn digest(&self) -> Digest {
        self.digest
    }

    /// Only the original extent at the original revision may be replaced.
    pub fn plan_writeback(
        self,
        live: &Live<'_>,
        consent: Consent<'_>,
        confirmation: Option<Confirmation>,
    ) -> Result<WritebackPlan<'a>, Denial> {
        let current = verify_consent(live, consent)?;
        if current != self.plan.disclosed || live.now < self.plan.planned_at {
            return Err(Denial::StalePreview);
        }
        if live.access != Access::Edit {
            return Err(Denial::AccessDenied);
        }
        let required = Confirmation {
            tenant_id: live.tenant_id,
            actor: live.actor,
            operation: live.operation,
            result_digest: self.digest,
        };
        if confirmation != Some(required) {
            return Err(Denial::ConfirmationRequired);
        }
        Ok(WritebackPlan { result: self })
    }
}

#[derive(Debug)]
pub struct WritebackPlan<'a> {
    result: PendingResult<'a>,
}

impl<'a> WritebackPlan<'a> {
    pub fn result(&self) -> &PendingResult<'a> {
        &self.result
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const OUTPUT: Digest = Digest([8; 32]);

    // Change one field per case while keeping the original snapshot intact.
    fn changed<T>(mut value: T, edit: impl FnOnce(&mut T)) -> T {
        edit(&mut value);
        value
    }

    fn actor(id: i64) -> Result<ActorId, Denial> {
        ActorId::new(id).map_err(|_| Denial::InvalidInput)
    }

    fn fixture() -> Result<Live<'static>, Denial> {
        let scope = Scope {
            tenant_id: 1,
            object_id: 22,
            revision: 3,
            object_bytes: 100,
            extent: Extent::Selection { start: 10, end: 30 },
            input_digest: Digest([4; 32]),
            action: Action::Rewrite,
        };
        let approval = Approval {
            grant_id: 6,
            actor: actor(7)?,
            scope,
            location: Location::External {
                provider: "synthetic",
                region: "test-1",
            },
            retention: Retention::None,
            exit: Exit::RevokeInSettings,
            valid_from: 10,
            expires_at: 20,
        };
        Ok(Live {
            tenant_id: 1,
            actor: actor(7)?,
            operation: OperationId([9; 16]),
            scope,
            access: Access::Edit,
            approval: Some(approval),
            online: true,
            now: 12,
        })
    }

    #[derive(Default)]
    struct ProviderSpy {
        contacted: Option<OperationId>,
    }

    impl ProviderSpy {
        fn dispatch(&mut self, live: &Live<'_>, consent: Consent<'_>) -> Result<(), Denial> {
            let plan = plan_processing(live, consent)?;
            if matches!(
                plan.preview().approval().location,
                Location::External { .. }
            ) {
                self.contacted = Some(plan.preview().operation());
            }
            Ok(())
        }
    }

    #[test]
    fn denials_stop_before_provider_contact() -> Result<(), Denial> {
        let live = fixture()?;
        let shown = preview(&live)?;
        let mut spy = ProviderSpy::default();
        for consent in [Consent::Missing, Consent::Declined, Consent::Withdrawn] {
            assert_eq!(spy.dispatch(&live, consent), Err(Denial::ConsentRequired));
        }
        let consent = Consent::Granted(&shown);
        let other = actor(8)?;
        for (snapshot, reason) in [
            (
                changed(live, |l| l.approval = None),
                Denial::MissingApproval,
            ),
            (changed(live, |l| l.online = false), Denial::Offline),
            (changed(live, |l| l.now = 9), Denial::OutsideGrantWindow),
            (changed(live, |l| l.now = 20), Denial::OutsideGrantWindow),
            (changed(live, |l| l.now = 11), Denial::StalePreview),
            (
                changed(live, |l| l.access = Access::Revoked),
                Denial::AccessDenied,
            ),
            (changed(live, |l| l.actor = other), Denial::ScopeMismatch),
            (changed(live, |l| l.tenant_id = 2), Denial::ScopeMismatch),
            (
                changed(live, |l| l.operation = OperationId([1; 16])),
                Denial::StalePreview,
            ),
        ] {
            assert_eq!(spy.dispatch(&snapshot, consent), Err(reason));
        }
        assert_eq!(spy.contacted, None);
        spy.dispatch(
            &Live {
                now: 19,
                access: Access::Read,
                ..live
            },
            consent,
        )?;
        assert_eq!(spy.contacted, Some(live.operation));
        Ok(())
    }

    #[test]
    fn changes_to_source_or_approved_terms_need_fresh_disclosure() -> Result<(), Denial> {
        let live = fixture()?;
        let shown = preview(&live)?;
        let grant = *shown.approval();
        let consent = Consent::Granted(&shown);
        let mut spy = ProviderSpy::default();
        let original = live.scope;
        for scope in [
            changed(original, |s| s.tenant_id = 2),
            changed(original, |s| s.object_id = 23),
            changed(original, |s| s.revision = 4),
            changed(original, |s| s.extent = Extent::WholeObject),
            changed(original, |s| {
                s.extent = Extent::Selection { start: 11, end: 31 }
            }),
            changed(original, |s| s.input_digest = Digest([5; 32])),
            changed(original, |s| s.action = Action::Translate),
        ] {
            let requested = Live { scope, ..live };
            assert_eq!(
                spy.dispatch(&requested, consent),
                Err(Denial::ScopeMismatch)
            );
            let reapproved = Live {
                tenant_id: scope.tenant_id,
                approval: Some(Approval { scope, ..grant }),
                ..requested
            };
            assert_eq!(
                spy.dispatch(&reapproved, consent),
                Err(Denial::StalePreview)
            );
        }
        for approval in [
            changed(grant, |a| a.grant_id = 7),
            changed(grant, |a| a.location = Location::OnDevice),
            Approval {
                location: Location::External {
                    provider: "other",
                    region: "test-1",
                },
                ..grant
            },
            Approval {
                location: Location::External {
                    provider: "synthetic",
                    region: "test-2",
                },
                ..grant
            },
            changed(grant, |a| a.retention = Retention::Days(NonZeroU16::MIN)),
            changed(grant, |a| a.exit = Exit::ContactAdministrator),
            changed(grant, |a| a.expires_at = 21),
        ] {
            let updated = changed(live, |l| l.approval = Some(approval));
            assert_eq!(spy.dispatch(&updated, consent), Err(Denial::StalePreview));
        }
        assert_eq!(spy.contacted, None);
        Ok(())
    }

    #[test]
    fn local_actions_disclose_whole_object_without_external_fallback() -> Result<(), Denial> {
        let live = fixture()?;
        let mut spy = ProviderSpy::default();
        for action in [
            Action::Rewrite,
            Action::Translate,
            Action::Summarize,
            Action::Analyze,
        ] {
            let scope = Scope {
                action,
                extent: Extent::WholeObject,
                object_bytes: MAX_INPUT_BYTES,
                ..live.scope
            };
            let approval = Approval {
                scope,
                location: Location::OnDevice,
                ..live.approval.ok_or(Denial::MissingApproval)?
            };
            let local = Live {
                now: 10,
                scope,
                approval: Some(approval),
                ..live
            };
            let shown = preview(&local)?;
            assert_eq!(shown.approval(), &approval);
            spy.dispatch(&local, Consent::Granted(&shown))?;
        }
        assert_eq!(spy.contacted, None);
        Ok(())
    }

    #[test]
    fn malformed_scopes_keys_and_windows_fail_closed() -> Result<(), Denial> {
        let live = fixture()?;
        let grant = *preview(&live)?.approval();
        let scope = live.scope;
        for invalid in [
            changed(scope, |s| s.tenant_id = 0),
            changed(scope, |s| s.object_id = -1),
            changed(scope, |s| s.revision = 0),
            changed(scope, |s| s.input_digest = Digest([0; 32])),
            changed(scope, |s| s.extent = Extent::Selection { start: 1, end: 1 }),
            Scope {
                extent: Extent::Selection {
                    start: u32::MAX,
                    end: 1,
                },
                ..scope
            },
            changed(scope, |s| {
                s.extent = Extent::Selection { start: 1, end: 101 }
            }),
            Scope {
                extent: Extent::WholeObject,
                object_bytes: 524_289,
                ..scope
            },
        ] {
            assert_eq!(
                preview(&changed(live, |l| l.scope = invalid)),
                Err(Denial::InvalidInput)
            );
        }
        assert!(valid_key(&"a".repeat(MAX_KEY_BYTES)));
        let oversized = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef0";
        for (provider, region) in [("", "test"), ("a", "*"), ("a\n", "test"), ("a", oversized)] {
            let approval = changed(grant, |a| {
                a.location = Location::External { provider, region }
            });
            assert_eq!(
                preview(&changed(live, |l| l.approval = Some(approval))),
                Err(Denial::InvalidInput)
            );
        }
        for approval in [
            changed(grant, |a| a.grant_id = 0),
            changed(grant, |a| a.valid_from = -1),
            changed(grant, |a| a.valid_from = 20),
            changed(grant, |a| a.expires_at = i64::MAX),
        ] {
            assert_eq!(
                preview(&changed(live, |l| l.approval = Some(approval))),
                Err(Denial::InvalidInput)
            );
        }
        assert_eq!(
            preview(&changed(live, |l| l.operation = OperationId([0; 16]))),
            Err(Denial::InvalidInput)
        );
        Ok(())
    }

    #[test]
    fn only_the_correlated_reviewed_result_can_be_written_back() -> Result<(), Denial> {
        let live = fixture()?;
        let shown = preview(&live)?;
        let consent = Consent::Granted(&shown);
        let other = OperationId([3; 16]);
        for (operation, digest) in [(other, OUTPUT), (live.operation, Digest([0; 32]))] {
            let plan = plan_processing(&live, consent)?;
            assert_eq!(
                plan.record_result(operation, digest).err(),
                Some(Denial::ResultMismatch)
            );
        }
        let pending = || plan_processing(&live, consent)?.record_result(live.operation, OUTPUT);
        let confirmed = Confirmation {
            tenant_id: live.tenant_id,
            actor: live.actor,
            operation: live.operation,
            result_digest: OUTPUT,
        };
        let other_actor = actor(8)?;
        for decision in [
            None,
            Some(changed(confirmed, |c| c.tenant_id = 2)),
            Some(changed(confirmed, |c| c.actor = other_actor)),
            Some(changed(confirmed, |c| c.operation = other)),
            Some(changed(confirmed, |c| c.result_digest = Digest([7; 32]))),
        ] {
            assert_eq!(
                pending()?.plan_writeback(&live, consent, decision).err(),
                Some(Denial::ConfirmationRequired)
            );
        }
        let plan = pending()?.plan_writeback(&live, consent, Some(confirmed))?;
        assert_eq!(plan.result().preview(), &shown);
        assert_eq!(plan.result().digest(), OUTPUT);
        Ok(())
    }

    #[test]
    fn human_confirmation_cannot_override_lost_access_or_source_changes() -> Result<(), Denial> {
        let live = fixture()?;
        let shown = preview(&live)?;
        let consent = Consent::Granted(&shown);
        let pending = || {
            plan_processing(&changed(live, |l| l.now = 14), consent)?
                .record_result(live.operation, OUTPUT)
        };
        let confirmation = Some(Confirmation {
            tenant_id: 1,
            actor: live.actor,
            operation: live.operation,
            result_digest: OUTPUT,
        });
        let current = changed(live, |l| l.now = 15);
        assert_eq!(
            pending()?
                .plan_writeback(&current, Consent::Withdrawn, confirmation)
                .err(),
            Some(Denial::ConsentRequired)
        );
        for (snapshot, reason) in [
            (
                changed(current, |l| l.access = Access::Read),
                Denial::AccessDenied,
            ),
            (changed(current, |l| l.now = 20), Denial::OutsideGrantWindow),
            (changed(current, |l| l.now = 13), Denial::StalePreview),
            (
                changed(current, |l| l.approval = None),
                Denial::MissingApproval,
            ),
            (changed(current, |l| l.online = false), Denial::Offline),
            (
                changed(current, |l| l.scope.revision = 4),
                Denial::ScopeMismatch,
            ),
        ] {
            assert_eq!(
                pending()?
                    .plan_writeback(&snapshot, consent, confirmation)
                    .err(),
                Some(reason)
            );
        }
        let replacement = preview(&current)?;
        assert_eq!(
            pending()?
                .plan_writeback(&current, Consent::Granted(&replacement), confirmation)
                .err(),
            Some(Denial::StalePreview)
        );
        Ok(())
    }
}
