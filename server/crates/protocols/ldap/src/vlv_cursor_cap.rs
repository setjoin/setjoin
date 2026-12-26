//! Bounded VLV contextIDs for one tenant. Serialize admission and epoch
//! notifications, sampling live policy and monotonic seconds under that lock.
//! Keep the number of guards bounded and drop bind-local state on rebind.
//! Admission never grants directory access. Recheck visibility and plan the
//! actual window over the full authorized result on every request.
#![forbid(unsafe_code)]

use crate::paged_cookie_guard::MAX_TTL_SECONDS;
use crate::vlv_sort_plan::{plan, PlanError, Scope, SortKey, VlvRequest, MAX_WINDOW};
use std::collections::HashMap;

pub const MAX_CURSORS: usize = 256;
pub type ContextId = [u8; 32];

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct CursorLimits {
    pub max_cursors: usize,
    pub max_before: usize,
    pub max_after: usize,
    pub idle_seconds: u64,
}

/// Positive, monotonically increasing server generations for this tenant.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Epochs {
    pub acl: u64,
    pub schema: u64,
}

/// Resolve the viewer and principal from the authenticated bind. Compute the
/// digest server-side over the filter and invariant search parameters including
/// base, scope and projection. Only the target and window counts may move.
#[derive(Clone, Copy)]
pub struct CursorRequest<'a> {
    pub viewer: Scope<'a>,
    pub principal_id: i64,
    pub filter_digest: [u8; 32],
    pub epochs: Epochs,
    pub window: VlvRequest<'a>,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum CursorError {
    InvalidConfiguration,
    InvalidContext,
    InvalidRequest(PlanError),
    ClockRegression,
    TimeOverflow,
    Capacity,
    IdUnavailable,
}

struct Cursor {
    principal_id: i64,
    segment: String,
    filter_digest: [u8; 32],
    sort_keys: Vec<SortKey>,
    idle_until: u64,
}

/// Tenant and epochs are common to all entries. An epoch change drops the
/// whole tenant's table before another context can be looked up or issued.
pub struct VlvCursorCap {
    tenant_id: i64,
    epochs: Epochs,
    limits: CursorLimits,
    last_now: u64,
    cursors: HashMap<ContextId, Cursor>,
}

impl VlvCursorCap {
    pub fn new(tenant_id: i64, epochs: Epochs, limits: CursorLimits) -> Result<Self, CursorError> {
        if tenant_id <= 0
            || epochs.acl == 0
            || epochs.schema == 0
            || !(1..=MAX_CURSORS).contains(&limits.max_cursors)
            || limits.max_before >= MAX_WINDOW
            || limits.max_after >= MAX_WINDOW
            || !(1..=MAX_TTL_SECONDS).contains(&limits.idle_seconds)
        {
            return Err(CursorError::InvalidConfiguration);
        }
        Ok(Self {
            tenant_id,
            epochs,
            limits,
            last_now: 0,
            cursors: HashMap::new(),
        })
    }

    /// Apply trusted notifications immediately, even without a new search.
    /// A mixed snapshot can advance one generation but cannot roll back the
    /// other or authorize a request until both are current.
    pub fn observe_epochs(&mut self, tenant_id: i64, live: Epochs) -> Result<(), CursorError> {
        if tenant_id != self.tenant_id {
            return Err(CursorError::InvalidContext);
        }
        if live.acl > self.epochs.acl || live.schema > self.epochs.schema {
            self.cursors.clear();
            self.epochs.acl = self.epochs.acl.max(live.acl);
            self.epochs.schema = self.epochs.schema.max(live.schema);
        }
        if live != self.epochs {
            return Err(CursorError::InvalidContext);
        }
        Ok(())
    }

    /// Pass the decoded contextID unchanged. Only absence starts a search.
    /// Supply a server CSPRNG returning a fresh, never reused ID or None on
    /// failure. It is called only for an admissible first window. Return the
    /// same opaque ID for subsequent windows, including backwards navigation.
    pub fn admit(
        &mut self,
        context_id: Option<&[u8]>,
        current: CursorRequest<'_>,
        now: u64,
        mint: impl FnOnce() -> Option<ContextId>,
    ) -> Result<ContextId, CursorError> {
        // Only representable deadlines advance the clock, even on stale
        // policy reads. Revocations still apply on overflow or regression.
        let tenant_id = current.viewer.tenant_id;
        let idle_until = now.checked_add(self.limits.idle_seconds);
        if tenant_id == self.tenant_id && idle_until.is_some() && now > self.last_now {
            self.last_now = now;
            self.cursors.retain(|_, cursor| now < cursor.idle_until);
        }
        self.observe_epochs(tenant_id, current.epochs)?;
        let idle_until = idle_until.ok_or(CursorError::TimeOverflow)?;
        if now < self.last_now {
            return Err(CursorError::ClockRegression);
        }

        if current.principal_id <= 0 || current.filter_digest == [0; 32] {
            return Err(CursorError::InvalidContext);
        }
        let window = current.window;
        if window.before_count > self.limits.max_before
            || window.after_count > self.limits.max_after
        {
            return Err(CursorError::InvalidRequest(PlanError::WindowTooLarge));
        }
        // The planner validates scope, distinct ordered keys, target syntax
        // and the checked sum of both sides plus the target even on zero rows.
        plan(current.viewer, window, &[]).map_err(CursorError::InvalidRequest)?;
        let segment = current
            .viewer
            .abp_segment
            .ok_or(CursorError::InvalidContext)?;

        if let Some(bytes) = context_id {
            let id = ContextId::try_from(bytes).map_err(|_| CursorError::InvalidContext)?;
            let cursor = self
                .cursors
                .get_mut(&id)
                .ok_or(CursorError::InvalidContext)?;
            if cursor.principal_id != current.principal_id
                || cursor.segment != segment
                || cursor.filter_digest != current.filter_digest
                || cursor.sort_keys != window.sort_keys
            {
                return Err(CursorError::InvalidContext);
            }
            cursor.idle_until = idle_until;
            return Ok(id);
        }

        if self.cursors.len() >= self.limits.max_cursors {
            return Err(CursorError::Capacity);
        }
        let id = mint().ok_or(CursorError::IdUnavailable)?;
        if id == [0; 32] || self.cursors.contains_key(&id) {
            return Err(CursorError::IdUnavailable);
        }
        self.cursors.insert(
            id,
            Cursor {
                principal_id: current.principal_id,
                segment: segment.to_owned(),
                filter_digest: current.filter_digest,
                sort_keys: window.sort_keys.to_vec(),
                idle_until,
            },
        );
        Ok(id)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::vlv_sort_plan::{Target, MAX_SORT_KEYS};
    use CursorError::*;

    const EPOCHS: Epochs = Epochs { acl: 4, schema: 8 };
    const LIMITS: CursorLimits = CursorLimits {
        max_cursors: 2,
        max_before: 400,
        max_after: 600,
        idle_seconds: 10,
    };
    const ID: ContextId = [17; 32];
    const OTHER: ContextId = [18; 32];

    fn request(keys: &[SortKey]) -> CursorRequest<'_> {
        CursorRequest {
            viewer: Scope {
                tenant_id: 7,
                abp_segment: Some("North"),
            },
            principal_id: 11,
            filter_digest: [3; 32],
            epochs: EPOCHS,
            window: VlvRequest {
                sort_keys: keys,
                before_count: 0,
                after_count: 0,
                target: Target::Offset(1),
            },
        }
    }

    fn key(name: &str, reverse: bool) -> SortKey {
        SortKey::new(name, reverse).unwrap()
    }

    fn guard() -> VlvCursorCap {
        VlvCursorCap::new(7, EPOCHS, LIMITS).unwrap()
    }

    #[test]
    fn only_absent_context_can_mint_and_collisions_never_replace() {
        let mut cap = guard();
        let keys = [key("cn", false)];
        let first = request(&keys);
        for value in [None, Some([0; 32])] {
            assert_eq!(cap.admit(None, first, 0, || value), Err(IdUnavailable));
        }
        assert_eq!(cap.admit(None, first, 0, || Some(ID)), Ok(ID));
        let other = CursorRequest {
            principal_id: 12,
            ..first
        };
        assert_eq!(cap.admit(None, other, 1, || Some(ID)), Err(IdUnavailable));
        for bad in [&[][..], &[0; 32], &[17; 31], &[17; 33], &OTHER] {
            assert_eq!(
                cap.admit(Some(bad), first, 2, || Some(OTHER)),
                Err(InvalidContext)
            );
        }
        assert_eq!(cap.admit(Some(&ID), first, 2, || None), Ok(ID));
        assert_eq!(cap.admit(None, other, 2, || Some(OTHER)), Ok(OTHER));
    }

    #[test]
    fn every_binding_field_matters_and_mismatches_do_not_consume() {
        let mut cap = guard();
        let cn = key("cn", false);
        let mail = key("mail", true);
        let keys = [cn, mail];
        let original = request(&keys);
        assert_eq!(cap.admit(None, original, 0, || Some(ID)), Ok(ID));
        let mut foreign = original;
        foreign.viewer.tenant_id = 8;
        foreign.epochs.acl += 1;
        let mut segment = original;
        segment.viewer.abp_segment = Some("north");
        for changed in [
            foreign,
            segment,
            CursorRequest {
                principal_id: 12,
                ..original
            },
            CursorRequest {
                filter_digest: [4; 32],
                ..original
            },
            request(&[mail, cn]),
            request(&[cn]),
            request(&[cn, key("mail", false)]),
            request(&[cn, key("displayName", true)]),
        ] {
            assert_eq!(
                cap.admit(Some(&ID), changed, 1, || None),
                Err(InvalidContext)
            );
        }
        let mut moved = original;
        moved.window.target = Target::Assertion("Ada");
        moved.window.before_count = 3;
        assert_eq!(cap.admit(Some(&ID), moved, 2, || None), Ok(ID));
        assert_eq!(cap.admit(Some(&ID), original, 3, || None), Ok(ID));
    }

    #[test]
    fn planner_key_and_window_caps_apply_to_first_and_later_requests() {
        let mut cap = guard();
        let cn = key("cn", false);
        let keys = [cn, key("mail", false), key("displayName", true)];
        let mut full = request(&keys);
        full.window.before_count = LIMITS.max_before;
        full.window.after_count = MAX_WINDOW - LIMITS.max_before - 1;
        assert_eq!(cap.admit(None, full, 0, || Some(ID)), Ok(ID));
        for context in [None, Some(ID.as_slice())] {
            for keys in [&[][..], &[cn, key("CN", true)], &[cn; MAX_SORT_KEYS + 1]] {
                assert_eq!(
                    cap.admit(context, request(keys), 1, || Some(OTHER)),
                    Err(InvalidRequest(PlanError::InvalidSortKeys))
                );
            }
            for (before, after) in [
                (401, 0),
                (0, 601),
                (400, 600),
                (usize::MAX, 1),
                (1, usize::MAX),
            ] {
                let mut invalid = full;
                invalid.window.before_count = before;
                invalid.window.after_count = after;
                assert_eq!(
                    cap.admit(context, invalid, 1, || Some(OTHER)),
                    Err(InvalidRequest(PlanError::WindowTooLarge))
                );
            }
        }
        full.window.before_count = 0;
        full.window.after_count = LIMITS.max_after;
        assert_eq!(cap.admit(Some(&ID), full, 2, || None), Ok(ID));
    }

    #[test]
    fn only_success_slides_idle_deadline_and_expiry_frees_capacity() {
        let mut cap = guard();
        let keys = [key("mail", true)];
        let original = request(&keys);
        let wrong = CursorRequest {
            principal_id: 99,
            ..original
        };
        assert_eq!(cap.admit(None, original, 0, || Some(ID)), Ok(ID));
        assert_eq!(cap.admit(None, original, 0, || Some(OTHER)), Ok(OTHER));
        assert_eq!(cap.admit(None, original, 1, || None), Err(Capacity));
        assert_eq!(cap.admit(Some(&ID), original, 9, || None), Ok(ID));
        assert_eq!(
            cap.admit(Some(&OTHER), wrong, 9, || None),
            Err(InvalidContext)
        );
        assert_eq!(
            cap.admit(Some(&OTHER), original, 10, || None),
            Err(InvalidContext)
        );
        assert_eq!(
            cap.admit(None, original, 10, || Some([19; 32])),
            Ok([19; 32])
        );
        assert_eq!(cap.admit(Some(&ID), original, 18, || None), Ok(ID));
        assert_eq!(
            cap.admit(Some(&ID), original, 28, || None),
            Err(InvalidContext)
        );
        assert_eq!(
            cap.admit(Some(&ID), original, 27, || None),
            Err(ClockRegression)
        );
        assert_eq!(
            cap.admit(None, original, u64::MAX, || Some(ID)),
            Err(TimeOverflow)
        );
    }

    #[test]
    fn deadline_overflow_preserves_clock_and_cursors_but_not_revoked_epochs() {
        let mut cap = guard();
        let keys = [key("cn", false)];
        let mut current = request(&keys);
        assert_eq!(cap.admit(None, current, 1, || Some(ID)), Ok(ID));
        for context in [None, Some(ID.as_slice())] {
            assert_eq!(
                cap.admit(context, current, u64::MAX, || Some(OTHER)),
                Err(TimeOverflow)
            );
        }
        assert_eq!(cap.admit(Some(&ID), current, 2, || None), Ok(ID));

        current.epochs.acl += 1;
        assert_eq!(
            cap.admit(Some(&ID), current, u64::MAX, || None),
            Err(TimeOverflow)
        );
        assert_eq!(
            cap.admit(Some(&ID), request(&keys), 3, || None),
            Err(InvalidContext)
        );
        assert_eq!(
            cap.admit(Some(&ID), current, 3, || None),
            Err(InvalidContext)
        );
    }

    #[test]
    fn clock_and_epoch_checks_cannot_mask_each_other() {
        let mut cap = guard();
        let keys = [key("cn", false)];
        let original = request(&keys);
        assert_eq!(cap.admit(None, original, 0, || Some(ID)), Ok(ID));

        let mut foreign = original;
        foreign.viewer.tenant_id = 8;
        assert_eq!(
            cap.admit(Some(&ID), foreign, u64::MAX, || None),
            Err(InvalidContext)
        );
        assert_eq!(cap.admit(Some(&ID), original, 1, || None), Ok(ID));

        let mut stale = original;
        stale.epochs.acl -= 1;
        assert_eq!(
            cap.admit(Some(&ID), stale, 11, || None),
            Err(InvalidContext)
        );
        assert_eq!(
            cap.admit(Some(&ID), original, 10, || None),
            Err(ClockRegression)
        );
        assert_eq!(
            cap.admit(Some(&ID), original, 11, || None),
            Err(InvalidContext)
        );

        assert_eq!(cap.admit(None, original, 11, || Some(OTHER)), Ok(OTHER));
        let mut revoked = original;
        revoked.epochs.schema += 1;
        assert_eq!(
            cap.admit(Some(&OTHER), revoked, 10, || None),
            Err(ClockRegression)
        );
        assert_eq!(
            cap.admit(Some(&OTHER), revoked, 11, || None),
            Err(InvalidContext)
        );
    }

    #[test]
    fn either_epoch_revokes_all_contexts_and_stale_snapshots_cannot_reopen() {
        let keys = [key("cn", false)];
        let original = request(&keys);
        for next in [
            Epochs { acl: 5, ..EPOCHS },
            Epochs {
                schema: 9,
                ..EPOCHS
            },
        ] {
            let mut cap = guard();
            let current = CursorRequest {
                epochs: next,
                ..original
            };
            assert_eq!(cap.admit(None, original, 0, || Some(ID)), Ok(ID));
            assert_eq!(cap.admit(None, original, 0, || Some(OTHER)), Ok(OTHER));
            assert_eq!(
                cap.admit(Some(&ID), current, 0, || None),
                Err(InvalidContext)
            );
            assert_eq!(
                cap.admit(Some(&OTHER), current, 0, || None),
                Err(InvalidContext)
            );
            assert_eq!(
                cap.admit(None, original, 0, || Some(ID)),
                Err(InvalidContext)
            );
            assert_eq!(cap.admit(None, current, 0, || Some([20; 32])), Ok([20; 32]));
        }
    }

    #[test]
    fn notifications_are_tenant_scoped_and_never_lower_either_generation() {
        let mut cap = guard();
        let keys = [key("cn", false)];
        let mut current = request(&keys);
        assert_eq!(cap.admit(None, current, 0, || Some(ID)), Ok(ID));
        let bump = Epochs { acl: 5, schema: 9 };
        assert_eq!(cap.observe_epochs(8, bump), Err(InvalidContext));
        assert_eq!(cap.admit(Some(&ID), current, 1, || None), Ok(ID));
        assert_eq!(cap.observe_epochs(7, bump), Ok(()));
        current.epochs = bump;
        assert_eq!(
            cap.admit(Some(&ID), current, 1, || None),
            Err(InvalidContext)
        );
        assert_eq!(cap.admit(None, current, 1, || Some(OTHER)), Ok(OTHER));
        let mixed = Epochs { acl: 4, schema: 10 };
        assert_eq!(cap.observe_epochs(7, mixed), Err(InvalidContext));
        assert_eq!(cap.observe_epochs(7, bump), Err(InvalidContext));
        current.epochs.schema = 10;
        assert_eq!(
            cap.admit(Some(&OTHER), current, 1, || None),
            Err(InvalidContext)
        );
    }

    #[test]
    fn invalid_limits_and_missing_authority_fail_closed() {
        for limits in [
            CursorLimits {
                max_cursors: 0,
                ..LIMITS
            },
            CursorLimits {
                max_cursors: MAX_CURSORS + 1,
                ..LIMITS
            },
            CursorLimits {
                max_before: MAX_WINDOW,
                ..LIMITS
            },
            CursorLimits {
                max_after: MAX_WINDOW,
                ..LIMITS
            },
            CursorLimits {
                idle_seconds: 0,
                ..LIMITS
            },
            CursorLimits {
                idle_seconds: MAX_TTL_SECONDS + 1,
                ..LIMITS
            },
        ] {
            assert!(matches!(
                VlvCursorCap::new(7, EPOCHS, limits),
                Err(InvalidConfiguration)
            ));
        }
        assert!(VlvCursorCap::new(0, EPOCHS, LIMITS).is_err());
        assert!(VlvCursorCap::new(7, Epochs { acl: 0, ..EPOCHS }, LIMITS).is_err());
        assert!(VlvCursorCap::new(
            7,
            Epochs {
                schema: 0,
                ..EPOCHS
            },
            LIMITS
        )
        .is_err());
        let mut cap = guard();
        let keys = [key("cn", false)];
        let original = request(&keys);
        for bad in [
            CursorRequest {
                principal_id: 0,
                ..original
            },
            CursorRequest {
                filter_digest: [0; 32],
                ..original
            },
        ] {
            assert_eq!(cap.admit(None, bad, 0, || Some(ID)), Err(InvalidContext));
        }
    }
}
