//! Shared admission for RFC 2696 GAL searches. Serialize access across binds
//! and sample trusted monotonic seconds inside that critical section. Keep
//! handles private to the originating bind. Recheck live directory access
//! before each page and finish outstanding searches on disconnect or rebind.
//! The ABP names in the initial bindings must outlive the tracker.
#![forbid(unsafe_code)]

use crate::paged_cookie_guard::{
    CookieBinding, CookieError, CookieSigner, PagedCookieGuard, MAX_PAGE_SIZE, MAX_TTL_SECONDS,
};
use std::collections::{BTreeMap, VecDeque};
use std::sync::Arc;

pub const MAX_SESSIONS: usize = 4096;
pub const MAX_RATE_PRINCIPALS: usize = 4096;
pub const MAX_PAGES_PER_WINDOW: usize = 256;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct SessionLimits {
    pub max_total: usize,
    pub max_per_tenant: usize,
    pub max_per_principal: usize,
    pub max_page_size: i64,
    pub idle_seconds: u64,
    /// First pages and authenticated continuations in a rolling window.
    pub pages_per_window: usize,
    pub window_seconds: u64,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum SessionError {
    InvalidLimits,
    ClockRegression,
    TimeOverflow,
    DuplicateSearch,
    InactiveSearch,
    GlobalLimit,
    TenantLimit,
    PrincipalLimit,
    RateLimited,
    RateTableFull,
    Cookie(CookieError),
}

impl From<CookieError> for SessionError {
    fn from(error: CookieError) -> Self {
        Self::Cookie(error)
    }
}

type Principal = (i64, i64);

/// Server-side capability. A cookie's public search ID cannot recreate it.
#[must_use]
pub struct SessionHandle(Arc<[u8; 16]>);

struct Slot<'a> {
    handle: Arc<[u8; 16]>,
    owner: Principal,
    guard: PagedCookieGuard<'a>,
    idle_until: u64,
    expires_at: u64,
}

pub struct PagedSessionCap<'a> {
    limits: SessionLimits,
    last_now: u64,
    slots: BTreeMap<[u8; 16], Slot<'a>>,
    // Keep charges after release so repeatedly abandoning cannot bypass the limit.
    charges: BTreeMap<Principal, VecDeque<u64>>,
}

impl<'a> PagedSessionCap<'a> {
    pub fn new(limits: SessionLimits) -> Result<Self, SessionError> {
        if !(1..=MAX_SESSIONS).contains(&limits.max_total)
            || !(1..=limits.max_total).contains(&limits.max_per_tenant)
            || !(1..=limits.max_per_tenant).contains(&limits.max_per_principal)
            || !(1..=MAX_PAGE_SIZE).contains(&limits.max_page_size)
            || !(1..=MAX_TTL_SECONDS).contains(&limits.idle_seconds)
            || !(1..=MAX_PAGES_PER_WINDOW).contains(&limits.pages_per_window)
            || !(1..=MAX_TTL_SECONDS).contains(&limits.window_seconds)
        {
            return Err(SessionError::InvalidLimits);
        }
        Ok(Self {
            limits,
            last_now: 0,
            slots: BTreeMap::new(),
            charges: BTreeMap::new(),
        })
    }

    /// Also called before every timed operation. Deadlines are exclusive.
    /// A refused request still advances the clock high-water mark.
    pub fn evict_idle(&mut self, now: u64) -> Result<(), SessionError> {
        if now < self.last_now {
            return Err(SessionError::ClockRegression);
        }
        if now == self.last_now {
            return Ok(());
        }
        self.last_now = now;
        self.slots
            .retain(|_, slot| now < slot.idle_until && now < slot.expires_at);
        self.charges.retain(|_, queue| {
            while queue.front().is_some_and(|&until| until <= now) {
                queue.pop_front();
            }
            !queue.is_empty()
        });
        Ok(())
    }

    /// Check both deadlines and capacity before spending a single-use cookie.
    fn check_page(&self, owner: Principal, now: u64) -> Result<(u64, u64), SessionError> {
        if let Some(queue) = self.charges.get(&owner) {
            if queue.len() >= self.limits.pages_per_window {
                return Err(SessionError::RateLimited);
            }
        } else if self.charges.len() >= MAX_RATE_PRINCIPALS {
            return Err(SessionError::RateTableFull);
        }
        let deadline = |seconds| now.checked_add(seconds).ok_or(SessionError::TimeOverflow);
        Ok((
            deadline(self.limits.idle_seconds)?,
            deadline(self.limits.window_seconds)?,
        ))
    }

    /// Admit a first page only for an empty request cookie. Generate a fresh
    /// random search ID server-side. The absolute cookie TTL never slides.
    pub fn open(
        &mut self,
        search_id: [u8; 16],
        binding: CookieBinding<'a>,
        now: u64,
    ) -> Result<SessionHandle, SessionError> {
        self.evict_idle(now)?;
        if !(1..=self.limits.max_page_size).contains(&binding.page_size) {
            return Err(CookieError::InvalidSearch.into());
        }
        let expires_at = now
            .checked_add(MAX_TTL_SECONDS)
            .ok_or(SessionError::TimeOverflow)?;
        let guard = PagedCookieGuard::new(search_id, binding, now, MAX_TTL_SECONDS)?;
        if self.slots.contains_key(&search_id) {
            return Err(SessionError::DuplicateSearch);
        }
        if self.slots.len() >= self.limits.max_total {
            return Err(SessionError::GlobalLimit);
        }
        let owner = (binding.tenant_id, binding.viewer_id);
        let tenant = self.slots.values().filter(|slot| slot.owner.0 == owner.0);
        if tenant.clone().count() >= self.limits.max_per_tenant {
            return Err(SessionError::TenantLimit);
        }
        if tenant.filter(|slot| slot.owner == owner).count() >= self.limits.max_per_principal {
            return Err(SessionError::PrincipalLimit);
        }
        let (idle_until, charge_until) = self.check_page(owner, now)?;
        let handle = SessionHandle(Arc::new(search_id));
        self.slots.insert(
            search_id,
            Slot {
                handle: Arc::clone(&handle.0),
                owner,
                guard,
                idle_until,
                expires_at,
            },
        );
        self.charges
            .entry(owner)
            .or_default()
            .push_back(charge_until);
        Ok(handle)
    }

    fn slot(&mut self, handle: &SessionHandle) -> Result<&mut Slot<'a>, SessionError> {
        // Even a stale handle with a colliding ID cannot affect a new search.
        self.slots
            .get_mut(handle.0.as_ref())
            .filter(|slot| Arc::ptr_eq(&slot.handle, &handle.0))
            .ok_or(SessionError::InactiveSearch)
    }

    /// Issue after a non-final page. Signing alone does not refresh idle time.
    pub fn issue(
        &mut self,
        handle: &SessionHandle,
        signer: &dyn CookieSigner,
        now: u64,
    ) -> Result<[u8; 48], SessionError> {
        self.evict_idle(now)?;
        Ok(self.slot(handle)?.guard.issue(signer, now)?)
    }

    /// Admit one continuation. The guard checks the original page size and
    /// all live binding fields. A refusal never starts a replacement search.
    pub fn next_page(
        &mut self,
        handle: &SessionHandle,
        signer: &dyn CookieSigner,
        current: CookieBinding<'_>,
        cookie: &[u8],
        now: u64,
    ) -> Result<u64, SessionError> {
        self.evict_idle(now)?;
        let owner = self.slot(handle)?.owner;
        let (idle_until, charge_until) = self.check_page(owner, now)?;
        let slot = self.slot(handle)?;
        let sequence = slot
            .guard
            .validate_and_consume(signer, current, cookie, now)?;
        slot.idle_until = idle_until;
        self.charges
            .entry(owner)
            .or_default()
            .push_back(charge_until);
        Ok(sequence)
    }

    /// Authenticate size-zero abandon even when the page budget is exhausted.
    pub fn abandon(
        &mut self,
        handle: &SessionHandle,
        signer: &dyn CookieSigner,
        current: CookieBinding<'_>,
        cookie: &[u8],
        now: u64,
    ) -> Result<(), SessionError> {
        self.evict_idle(now)?;
        self.slot(handle)?
            .guard
            .abandon(signer, current, cookie, now)?;
        self.slots.remove(handle.0.as_ref());
        Ok(())
    }

    /// Trusted completion, cancellation or teardown. Cleanup needs no clock.
    pub fn finish(&mut self, handle: SessionHandle) -> Result<(), SessionError> {
        self.slot(&handle)?;
        self.slots.remove(handle.0.as_ref());
        Ok(())
    }

    /// Drop all live cursors for this authenticated principal across binds.
    /// The caller enforces durable revocation before admitting any new search.
    pub fn revoke_principal(&mut self, tenant_id: i64, viewer_id: i64) {
        self.slots
            .retain(|_, slot| slot.owner != (tenant_id, viewer_id));
    }

    pub fn revoke_tenant(&mut self, tenant_id: i64) {
        self.slots.retain(|_, slot| slot.owner.0 != tenant_id);
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::cell::RefCell;
    use SessionError::*;

    const LIMITS: SessionLimits = SessionLimits {
        max_total: 4,
        max_per_tenant: 3,
        max_per_principal: 2,
        max_page_size: 50,
        idle_seconds: 10,
        pages_per_window: 4,
        window_seconds: 5,
    };
    const USER: CookieBinding<'static> = CookieBinding {
        tenant_id: 1,
        viewer_id: 7,
        abp_segment: "north",
        filter_digest: [1; 32],
        page_size: 50,
    };
    const CANCEL: CookieBinding<'static> = CookieBinding {
        page_size: 0,
        ..USER
    };
    const PEER: CookieBinding<'static> = CookieBinding {
        viewer_id: 8,
        ..USER
    };
    const OTHER: CookieBinding<'static> = CookieBinding {
        tenant_id: 2,
        ..USER
    };

    // Each test signer remembers the exact message for its latest tag.
    #[derive(Default)]
    struct Signer(RefCell<Vec<u8>>);

    impl CookieSigner for Signer {
        fn sign(&self, message: &[u8]) -> Option<[u8; 32]> {
            self.0.replace(message.to_vec());
            Some([1; 32])
        }

        fn verify(&self, message: &[u8], tag: &[u8; 32]) -> bool {
            tag == &[1; 32] && self.0.borrow().as_slice() == message
        }
    }

    #[test]
    fn rejects_invalid_limits_and_searches_without_allocating_slots_or_charges() {
        for limits in [
            SessionLimits {
                max_total: MAX_SESSIONS + 1,
                ..LIMITS
            },
            SessionLimits {
                max_per_tenant: 5,
                ..LIMITS
            },
            SessionLimits {
                max_per_principal: 4,
                ..LIMITS
            },
            SessionLimits {
                max_per_principal: 0,
                ..LIMITS
            },
            SessionLimits {
                max_page_size: MAX_PAGE_SIZE + 1,
                ..LIMITS
            },
            SessionLimits {
                max_page_size: 0,
                ..LIMITS
            },
            SessionLimits {
                idle_seconds: 0,
                ..LIMITS
            },
            SessionLimits {
                idle_seconds: MAX_TTL_SECONDS + 1,
                ..LIMITS
            },
            SessionLimits {
                pages_per_window: MAX_PAGES_PER_WINDOW + 1,
                ..LIMITS
            },
            SessionLimits {
                pages_per_window: 0,
                ..LIMITS
            },
            SessionLimits {
                window_seconds: 0,
                ..LIMITS
            },
            SessionLimits {
                window_seconds: u64::MAX,
                ..LIMITS
            },
        ] {
            assert!(matches!(PagedSessionCap::new(limits), Err(InvalidLimits)));
        }
        let mut cap = PagedSessionCap::new(LIMITS).unwrap();
        for binding in [
            CookieBinding {
                tenant_id: 0,
                ..USER
            },
            CookieBinding {
                viewer_id: -1,
                ..USER
            },
            CookieBinding {
                page_size: i64::MIN,
                ..USER
            },
            CANCEL,
            CookieBinding {
                page_size: 51,
                ..USER
            },
        ] {
            assert_eq!(
                cap.open([1; 16], binding, 0).err(),
                Some(Cookie(CookieError::InvalidSearch))
            );
        }
        assert!(cap.open([0; 16], USER, 0).is_err());
        assert_eq!(cap.open([1; 16], USER, u64::MAX).err(), Some(TimeOverflow));
        assert!(cap.slots.is_empty());
        assert!(cap.charges.is_empty());
    }

    #[test]
    fn concurrent_limits_apply_across_binds_and_release_immediately() {
        let mut cap = PagedSessionCap::new(LIMITS).unwrap();
        let first = cap.open([1; 16], USER, 1).unwrap();
        assert_eq!(cap.open([1; 16], OTHER, 1).err(), Some(DuplicateSearch));
        let second = cap.open([2; 16], USER, 1).unwrap();
        assert_eq!(cap.open([3; 16], USER, 1).err(), Some(PrincipalLimit));
        let peer = cap.open([3; 16], PEER, 1).unwrap();
        assert_eq!(cap.open([4; 16], PEER, 1).err(), Some(TenantLimit));
        let other = cap.open([4; 16], OTHER, 1).unwrap();
        assert_eq!(cap.open([5; 16], OTHER, 1).err(), Some(GlobalLimit));
        cap.revoke_principal(USER.tenant_id, USER.viewer_id);
        assert_eq!(cap.slots.len(), 2);
        assert_eq!(cap.finish(first), Err(InactiveSearch));
        assert_eq!(cap.finish(second), Err(InactiveSearch));
        let replacement = cap.open([5; 16], USER, 1).unwrap();
        cap.revoke_tenant(USER.tenant_id);
        assert_eq!(cap.finish(replacement), Err(InactiveSearch));
        assert_eq!(cap.finish(peer), Err(InactiveSearch));
        assert_eq!(cap.finish(other), Ok(()));
        assert!(cap.slots.is_empty());
    }

    #[test]
    fn idle_eviction_precedes_admission_and_only_valid_pages_refresh() {
        let mut cap = PagedSessionCap::new(LIMITS).unwrap();
        let signer = Signer::default();
        let idle = cap.open([1; 16], USER, 0).unwrap();
        let active = cap.open([2; 16], USER, 0).unwrap();
        let token = cap.issue(&active, &signer, 1).unwrap();
        assert_eq!(cap.next_page(&active, &signer, USER, &token, 9), Ok(1));
        let token = cap.issue(&idle, &signer, 9).unwrap();
        for wrong in [
            PEER,
            OTHER,
            CookieBinding {
                page_size: 49,
                ..USER
            },
            CANCEL,
        ] {
            assert_eq!(
                cap.next_page(&idle, &signer, wrong, &token, 9),
                Err(Cookie(CookieError::InvalidCookie))
            );
        }
        let replacement = cap.open([3; 16], USER, 10).unwrap();
        assert_eq!(
            cap.next_page(&idle, &signer, USER, &token, 10),
            Err(InactiveSearch)
        );
        assert!(cap.issue(&active, &signer, 18).is_ok());
        cap.evict_idle(19).unwrap();
        assert_eq!(cap.finish(active), Err(InactiveSearch));
        assert_eq!(cap.finish(replacement), Ok(()));
    }

    #[test]
    fn rolling_budget_survives_cleanup_and_denial_does_not_consume_cookie() {
        let mut cap = PagedSessionCap::new(SessionLimits {
            pages_per_window: 2,
            ..LIMITS
        })
        .unwrap();
        let signer = Signer::default();
        let handle = cap.open([1; 16], USER, 0).unwrap();
        let first = cap.issue(&handle, &signer, 0).unwrap();
        assert_eq!(cap.next_page(&handle, &signer, USER, &first, 3), Ok(1));
        let second = cap.issue(&handle, &signer, 3).unwrap();
        assert_eq!(
            cap.next_page(&handle, &signer, USER, &second, 4),
            Err(RateLimited)
        );
        assert_eq!(cap.next_page(&handle, &signer, USER, &second, 5), Ok(2));
        let third = cap.issue(&handle, &signer, 5).unwrap();
        let mut forged = third;
        forged[16] ^= 1;
        assert!(cap.abandon(&handle, &signer, CANCEL, &forged, 5).is_err());
        assert!(cap.abandon(&handle, &signer, USER, &third, 5).is_err());
        cap.abandon(&handle, &signer, CANCEL, &third, 5).unwrap();
        assert_eq!(cap.issue(&handle, &signer, 5), Err(InactiveSearch));
        cap.revoke_principal(1, 7);
        assert_eq!(cap.open([2; 16], USER, 7).err(), Some(RateLimited));
        let other = cap.open([2; 16], OTHER, 7).unwrap();
        let peer = cap.open([3; 16], PEER, 7).unwrap();
        let next = cap.open([4; 16], USER, 8).unwrap();
        cap.finish(next).unwrap();
        assert_eq!(cap.open([5; 16], USER, 8).err(), Some(RateLimited));
        cap.finish(other).unwrap();
        cap.finish(peer).unwrap();
    }

    #[test]
    fn clock_regression_cannot_resurrect_or_refresh_and_teardown_still_works() {
        let mut cap = PagedSessionCap::new(LIMITS).unwrap();
        let signer = Signer::default();
        let handle = cap.open([1; 16], USER, 1).unwrap();
        let token = cap.issue(&handle, &signer, 1).unwrap();
        assert!(cap.open([0; 16], OTHER, 9).is_err());
        assert_eq!(
            cap.next_page(&handle, &signer, USER, &token, 8),
            Err(ClockRegression)
        );
        assert_eq!(
            cap.abandon(&handle, &signer, CANCEL, &token, 8),
            Err(ClockRegression)
        );
        assert_eq!(cap.issue(&handle, &signer, 8), Err(ClockRegression));
        assert_eq!(cap.evict_idle(8), Err(ClockRegression));
        assert_eq!(cap.open([2; 16], USER, 8).err(), Some(ClockRegression));
        let peer = cap.open([2; 16], PEER, 9).unwrap();
        cap.evict_idle(11).unwrap();
        assert_eq!(
            cap.next_page(&handle, &signer, USER, &token, 10),
            Err(ClockRegression)
        );
        cap.finish(peer).unwrap();
        assert_eq!(cap.finish(handle), Err(InactiveSearch));
    }

    #[test]
    fn absolute_expiry_and_stale_handle_survive_id_collision() {
        let mut cap = PagedSessionCap::new(SessionLimits {
            idle_seconds: MAX_TTL_SECONDS,
            ..LIMITS
        })
        .unwrap();
        let signer = Signer::default();
        let old = cap.open([1; 16], USER, 0).unwrap();
        let token = cap.issue(&old, &signer, 0).unwrap();
        assert_eq!(cap.next_page(&old, &signer, USER, &token, 1), Ok(1));
        cap.evict_idle(MAX_TTL_SECONDS).unwrap();
        let new = cap.open([1; 16], USER, MAX_TTL_SECONDS).unwrap();
        assert_eq!(
            cap.issue(&old, &signer, MAX_TTL_SECONDS),
            Err(InactiveSearch)
        );
        assert_eq!(cap.finish(old), Err(InactiveSearch));
        cap.finish(new).unwrap();
    }

    #[test]
    fn overflowing_refresh_does_not_spend_cookie() {
        let mut cap = PagedSessionCap::new(SessionLimits {
            idle_seconds: MAX_TTL_SECONDS,
            ..LIMITS
        })
        .unwrap();
        let start = u64::MAX - MAX_TTL_SECONDS;
        let signer = Signer::default();
        let handle = cap.open([1; 16], USER, start).unwrap();
        let token = cap.issue(&handle, &signer, start).unwrap();
        assert_eq!(
            cap.next_page(&handle, &signer, USER, &token, start + 1),
            Err(TimeOverflow)
        );
        cap.abandon(&handle, &signer, CANCEL, &token, start + 1)
            .unwrap();
    }

    #[test]
    fn principal_churn_cannot_grow_the_table_or_displace_live_charges() {
        let mut cap = PagedSessionCap::new(SessionLimits {
            pages_per_window: 1,
            ..LIMITS
        })
        .unwrap();
        for id in 1..=MAX_RATE_PRINCIPALS {
            let binding = CookieBinding {
                viewer_id: i64::try_from(id).unwrap(),
                ..USER
            };
            let handle = cap.open([1; 16], binding, 0).unwrap();
            cap.finish(handle).unwrap();
        }
        assert_eq!(cap.open([2; 16], OTHER, 1).err(), Some(RateTableFull));
        assert_eq!(cap.open([2; 16], USER, 1).err(), Some(RateLimited));
        assert!(cap.slots.is_empty());
        let admitted = cap.open([2; 16], OTHER, LIMITS.window_seconds).unwrap();
        assert_eq!(cap.charges.len(), 1);
        cap.finish(admitted).unwrap();
    }
}
