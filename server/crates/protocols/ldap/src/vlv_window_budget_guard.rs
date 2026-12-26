//! Admission for VLV byOffset requests with RFC 2891 sort keys. Share one
//! guard across all binds of a tenant, in a bounded server-owned registry.
//! Serialize policy changes and admission with the monotonic clock sample.
//! Recheck search visibility and sort grants on every window.
#![forbid(unsafe_code)]

use crate::address_list_eval::MAX_LITERAL_BYTES;
use crate::vlv_cursor_cap::{
    ContextId, CursorError, CursorLimits, CursorRequest, Epochs, VlvCursorCap,
};
use crate::vlv_sort_plan::{
    plan, PlanError, Scope, SortKey, Target, VlvRequest, MAX_CANDIDATES, MAX_WINDOW,
};

/// Resolve from the live authenticated bind and policy. Compute the digest
/// server-side over the validated filter, base, scope, projection and other
/// invariant search parameters. Pass the complete ordered keys from the sort
/// permit. No DN or filter text is needed in cursor state or diagnostics.
#[derive(Clone, Copy)]
pub struct SearchBinding<'a> {
    pub viewer: Scope<'a>,
    pub principal_id: i64,
    pub epochs: Epochs,
    pub filter_digest: [u8; 32],
    pub sort_keys: &'a [SortKey],
}

/// Preserve signed values until admission. Only an absent contextID opens
/// a new cursor. A present empty octet string is invalid.
#[derive(Clone, Copy)]
pub struct WindowRequest<'a> {
    pub offset: i64,
    pub content_count: i64,
    pub before_count: i64,
    pub after_count: i64,
    pub context_id: Option<&'a [u8]>,
}

/// The GAL planner uses absolute one-based offsets. A nonzero contentCount
/// bounds the client's offset estimate. It never supplies the actual result
/// size, a reservation size or a reason to shrink the charged window.
#[must_use]
pub struct AdmittedWindow<'a> {
    pub context_id: ContextId,
    pub window: VlvRequest<'a>,
    pub span: usize,
}

pub struct VlvWindowBudgetGuard {
    cursors: VlvCursorCap,
    tenant_id: i64,
    limits: CursorLimits,
    max_span: usize,
}

impl VlvWindowBudgetGuard {
    /// Both side limits exclude the target. The inclusive span includes it.
    pub fn new(
        tenant_id: i64,
        epochs: Epochs,
        limits: CursorLimits,
        max_span: usize,
    ) -> Result<Self, CursorError> {
        if !(1..=MAX_WINDOW).contains(&max_span)
            || limits.max_before >= max_span
            || limits.max_after >= max_span
        {
            return Err(CursorError::InvalidConfiguration);
        }
        Ok(Self {
            cursors: VlvCursorCap::new(tenant_id, epochs, limits)?,
            tenant_id,
            limits,
            max_span,
        })
    }

    /// Apply trusted revocation notifications independently of request traffic.
    pub fn observe_epochs(&mut self, tenant_id: i64, live: Epochs) -> Result<(), CursorError> {
        if live.acl == 0 || live.schema == 0 {
            return Err(CursorError::InvalidContext);
        }
        self.cursors.observe_epochs(tenant_id, live)
    }

    /// Supply trusted monotonic seconds and a server CSPRNG that returns a
    /// fresh, never reused 32-byte contextID or None on failure. The cursor
    /// table calls it only after admitting a new search within tenant capacity.
    pub fn admit<'a>(
        &mut self,
        binding: Option<SearchBinding<'a>>,
        request: WindowRequest<'_>,
        now: i64,
        mint: impl FnOnce() -> Option<ContextId>,
    ) -> Result<AdmittedWindow<'a>, CursorError> {
        let binding = binding.ok_or(CursorError::InvalidContext)?;
        if binding.viewer.tenant_id != self.tenant_id
            || binding.principal_id <= 0
            || binding.filter_digest == [0; 32]
            || binding.epochs.acl == 0
            || binding.epochs.schema == 0
            || !binding.viewer.abp_segment.is_some_and(safe_segment)
        {
            return Err(CursorError::InvalidContext);
        }
        // The cursor table uses unsigned seconds. Reject deadlines outside
        // the caller's signed clock domain before it can sweep or revoke.
        let now = u64::try_from(now).map_err(|_| CursorError::ClockRegression)?;
        now.checked_add(self.limits.idle_seconds)
            .and_then(|deadline| i64::try_from(deadline).ok())
            .ok_or(CursorError::TimeOverflow)?;
        let (window, span) =
            request.checked_window(binding.sort_keys, self.limits, self.max_span)?;
        // Validate the ABP and distinct ordered keys before mutating the table.
        plan(binding.viewer, window, &[]).map_err(CursorError::InvalidRequest)?;
        let current = CursorRequest {
            viewer: binding.viewer,
            principal_id: binding.principal_id,
            filter_digest: binding.filter_digest,
            epochs: binding.epochs,
            window,
        };
        let context_id = self.cursors.admit(request.context_id, current, now, mint)?;
        Ok(AdmittedWindow {
            context_id,
            window,
            span,
        })
    }
}

impl WindowRequest<'_> {
    fn checked_window<'a>(
        self,
        sort_keys: &'a [SortKey],
        limits: CursorLimits,
        max_span: usize,
    ) -> Result<(VlvRequest<'a>, usize), CursorError> {
        let invalid = CursorError::InvalidRequest(PlanError::InvalidOffset);
        let offset = usize::try_from(self.offset).map_err(|_| invalid)?;
        let estimate = usize::try_from(self.content_count).map_err(|_| invalid)?;
        if !(1..=MAX_CANDIDATES).contains(&offset)
            || estimate > MAX_CANDIDATES
            || (estimate != 0 && offset > estimate)
        {
            return Err(invalid);
        }
        let too_large = CursorError::InvalidRequest(PlanError::WindowTooLarge);
        let before_count = usize::try_from(self.before_count).map_err(|_| too_large)?;
        let after_count = usize::try_from(self.after_count).map_err(|_| too_large)?;
        if before_count > limits.max_before || after_count > limits.max_after {
            return Err(too_large);
        }
        let span = before_count
            .checked_add(1)
            .and_then(|n| n.checked_add(after_count))
            .filter(|&n| n <= max_span)
            .ok_or(too_large)?;
        let window = VlvRequest {
            sort_keys,
            before_count,
            after_count,
            target: Target::Offset(offset),
        };
        Ok((window, span))
    }
}

fn safe_segment(segment: &str) -> bool {
    segment.len() <= MAX_LITERAL_BYTES
        && !segment.chars().any(|c| {
            c.is_control()
                || matches!(
                    c,
                    '\u{00ad}' | '\u{034f}' | '\u{061c}' | '\u{180e}'
                        | '\u{200b}'..='\u{200f}' | '\u{2028}'..='\u{202e}'
                        | '\u{2060}'..='\u{206f}' | '\u{feff}' | '\u{e0000}'..='\u{e007f}'
                )
        })
}

#[cfg(test)]
mod tests {
    use super::*;
    use CursorError::*;

    const EPOCHS: Epochs = Epochs { acl: 2, schema: 3 };
    const LIMITS: CursorLimits = CursorLimits {
        max_cursors: 1,
        max_before: 2,
        max_after: 3,
        idle_seconds: 10,
    };
    const ID: ContextId = [7; 32];
    const FIRST: WindowRequest<'static> = WindowRequest {
        offset: 1,
        content_count: 0,
        before_count: 0,
        after_count: 0,
        context_id: None,
    };
    const NEXT: WindowRequest<'static> = WindowRequest {
        context_id: Some(&ID),
        ..FIRST
    };

    fn guard(tenant: i64) -> VlvWindowBudgetGuard {
        VlvWindowBudgetGuard::new(tenant, EPOCHS, LIMITS, 5).unwrap()
    }

    fn binding(sort_keys: &[SortKey]) -> SearchBinding<'_> {
        SearchBinding {
            viewer: Scope {
                tenant_id: 1,
                abp_segment: Some("North"),
            },
            principal_id: 11,
            epochs: EPOCHS,
            filter_digest: [4; 32],
            sort_keys,
        }
    }

    #[test]
    fn invalid_policy_cannot_open_a_guard() {
        for span in [0, LIMITS.max_before, LIMITS.max_after, MAX_WINDOW + 1] {
            assert!(matches!(
                VlvWindowBudgetGuard::new(1, EPOCHS, LIMITS, span),
                Err(InvalidConfiguration)
            ));
        }
        for limits in [
            CursorLimits {
                max_cursors: 0,
                ..LIMITS
            },
            CursorLimits {
                idle_seconds: 0,
                ..LIMITS
            },
        ] {
            assert!(VlvWindowBudgetGuard::new(1, EPOCHS, limits, 5).is_err());
        }
        assert!(VlvWindowBudgetGuard::new(0, EPOCHS, LIMITS, 5).is_err());
    }

    #[test]
    fn both_edges_charge_the_full_span_and_navigation_reuses_one_slot() -> Result<(), CursorError> {
        let mut guard = guard(1);
        let keys = [SortKey::new("cn", false).unwrap()];
        let search = Some(binding(&keys));
        let first = WindowRequest {
            before_count: 2,
            after_count: 2,
            ..FIRST
        };
        let admitted = guard.admit(search, first, 0, || Some(ID))?;
        assert_eq!(admitted.span, 5);
        assert_eq!(admitted.context_id, ID);
        let last = WindowRequest {
            offset: MAX_CANDIDATES as i64,
            content_count: MAX_CANDIDATES as i64,
            before_count: 1,
            after_count: 3,
            ..NEXT
        };
        let moved = guard.admit(search, last, 9, || None)?;
        assert_eq!(moved.span, 5);
        assert!(matches!(
            moved.window.target,
            Target::Offset(MAX_CANDIDATES)
        ));
        assert_eq!(moved.window.after_count, 3);
        assert_eq!(guard.admit(search, NEXT, 18, || None)?.span, 1);
        Ok(())
    }

    #[test]
    fn bad_numbers_never_sweep_mint_or_advance_the_clock() -> Result<(), CursorError> {
        let mut guard = guard(1);
        let keys = [SortKey::new("cn", false).unwrap()];
        let search = Some(binding(&keys));
        assert_eq!(guard.admit(search, FIRST, 1, || Some(ID))?.context_id, ID);
        let over = MAX_CANDIDATES as i64 + 1;
        for base in [FIRST, NEXT] {
            for (offset, content_count) in [
                (i64::MIN, 0),
                (-1, 0),
                (0, 0),
                (over, 0),
                (i64::MAX, 0),
                (1, -1),
                (1, over),
                (1, i64::MAX),
                (3, 2),
            ] {
                let bad = WindowRequest {
                    offset,
                    content_count,
                    ..base
                };
                assert_eq!(
                    guard.admit(search, bad, 100, || None).err(),
                    Some(InvalidRequest(PlanError::InvalidOffset))
                );
            }
            for (before_count, after_count) in [
                (-1, 0),
                (0, -1),
                (3, 0),
                (0, 4),
                (2, 3),
                (i64::MAX, i64::MAX),
            ] {
                let bad = WindowRequest {
                    before_count,
                    after_count,
                    ..base
                };
                assert_eq!(
                    guard.admit(search, bad, 100, || None).err(),
                    Some(InvalidRequest(PlanError::WindowTooLarge))
                );
            }
        }
        assert_eq!(guard.admit(search, NEXT, 2, || None)?.context_id, ID);
        Ok(())
    }

    #[test]
    fn invalid_clock_or_foreign_tenant_cannot_apply_epoch_changes() -> Result<(), CursorError> {
        let mut guard = guard(1);
        let keys = [SortKey::new("cn", false).unwrap()];
        let original = binding(&keys);
        let mut changed = original;
        changed.epochs.acl += 1;
        assert_eq!(guard.admit(Some(original), FIRST, 1, || Some(ID))?.span, 1);
        for (now, error) in [(-1, ClockRegression), (i64::MAX, TimeOverflow)] {
            assert_eq!(
                guard.admit(Some(changed), NEXT, now, || None).err(),
                Some(error)
            );
        }
        changed.viewer.tenant_id = 2;
        assert_eq!(
            guard.admit(Some(changed), NEXT, 100, || None).err(),
            Some(InvalidContext)
        );
        assert_eq!(
            guard.admit(Some(original), NEXT, 2, || None)?.context_id,
            ID
        );
        guard.observe_epochs(1, changed.epochs)?;
        assert_eq!(
            guard.admit(Some(original), NEXT, 3, || None).err(),
            Some(InvalidContext)
        );
        Ok(())
    }

    #[test]
    fn anonymous_invalid_or_ambiguous_bindings_are_denied() {
        let mut guard = guard(1);
        let key = SortKey::new("cn", false).unwrap();
        let keys = [key];
        let search = binding(&keys);
        for bad in [
            None,
            Some(SearchBinding {
                principal_id: 0,
                ..search
            }),
            Some(SearchBinding {
                filter_digest: [0; 32],
                ..search
            }),
            Some(SearchBinding {
                epochs: Epochs { acl: 0, ..EPOCHS },
                ..search
            }),
        ] {
            assert_eq!(
                guard.admit(bad, FIRST, 0, || Some(ID)).err(),
                Some(InvalidContext)
            );
        }
        for ch in [
            '\n',
            '\t',
            '\u{00ad}',
            '\u{034f}',
            '\u{061c}',
            '\u{180e}',
            '\u{200b}',
            '\u{2028}',
            '\u{2029}',
            '\u{202e}',
            '\u{2066}',
            '\u{feff}',
            '\u{e0061}',
        ] {
            let segment = format!("N{ch}orth");
            let mut bad = search;
            bad.viewer.abp_segment = Some(&segment);
            assert_eq!(
                guard.admit(Some(bad), FIRST, 0, || Some(ID)).err(),
                Some(InvalidContext)
            );
        }
        for keys in [&[] as &[SortKey], &[key, key]] {
            assert_eq!(
                guard
                    .admit(Some(binding(keys)), FIRST, 0, || Some(ID))
                    .err(),
                Some(InvalidRequest(PlanError::InvalidSortKeys))
            );
        }
    }

    #[test]
    fn mismatches_are_opaque_and_do_not_extend_expiry() -> Result<(), CursorError> {
        let mut guard = guard(1);
        let cn = SortKey::new("cn", false).unwrap();
        let mail = SortKey::new("mail", false).unwrap();
        let keys = [cn, mail];
        let original = binding(&keys);
        assert_eq!(
            guard
                .admit(Some(original), FIRST, 0, || Some(ID))?
                .context_id,
            ID
        );
        let mut segment = original;
        segment.viewer.abp_segment = Some("north");
        for changed in [
            segment,
            SearchBinding {
                principal_id: 12,
                ..original
            },
            SearchBinding {
                filter_digest: [5; 32],
                ..original
            },
            binding(&[mail, cn]),
            binding(&[cn, SortKey::new("mail", true).unwrap()]),
            binding(&[cn]),
        ] {
            let error = guard.admit(Some(changed), NEXT, 9, || None).err();
            assert_eq!(error, Some(InvalidContext));
            assert_eq!(format!("{error:?}"), "Some(InvalidContext)");
        }
        assert_eq!(
            guard.admit(Some(original), NEXT, 10, || None).err(),
            Some(InvalidContext)
        );
        Ok(())
    }

    #[test]
    fn only_new_admitted_searches_mint_and_tenants_have_independent_capacity(
    ) -> Result<(), CursorError> {
        let mut north = guard(1);
        let mut south = guard(2);
        let keys = [SortKey::new("mail", false).unwrap()];
        let one = binding(&keys);
        let mut two = one;
        two.viewer.tenant_id = 2;
        let mut calls = 0;
        let mut mint = || {
            calls += 1;
            Some([calls; 32])
        };
        for bytes in [&[] as &[u8], &[0; 32], &[1; 31], &[1; 33], &ID] {
            let bad = WindowRequest {
                context_id: Some(bytes),
                ..FIRST
            };
            assert_eq!(
                north.admit(Some(one), bad, 0, &mut mint).err(),
                Some(InvalidContext)
            );
        }
        let issued = north.admit(Some(one), FIRST, 0, &mut mint)?;
        assert_eq!(issued.context_id, [1; 32]);
        assert_eq!(
            north.admit(Some(one), FIRST, 1, &mut mint).err(),
            Some(Capacity)
        );
        assert_eq!(
            south.admit(Some(two), FIRST, 1, &mut mint)?.context_id,
            [2; 32]
        );
        let stolen = WindowRequest {
            context_id: Some(&issued.context_id),
            ..FIRST
        };
        assert_eq!(
            south.admit(Some(two), stolen, 2, &mut mint).err(),
            Some(InvalidContext)
        );
        assert_eq!(
            north.admit(Some(one), FIRST, 10, &mut mint)?.context_id,
            [3; 32]
        );
        assert_eq!(calls, 3);
        Ok(())
    }
}
