//! RFC 2696 single-use continuations. Keep one shared ledger per admitted
//! tenant and sample trusted monotonic seconds under the ledger lock. Recheck
//! live directory access and the aggregate search limit on every page.
//! Only an empty request cookie starts a search. Return an empty response
//! cookie on completion, dropping the page without issuing a successor.
#![forbid(unsafe_code)]

pub use crate::paged_cookie_guard::{CookieSigner, MAX_PAGE_SIZE, MAX_TTL_SECONDS};
use std::collections::HashMap;

pub const MAX_ACTIVE_PER_TENANT: usize = 256;
const DOMAIN: &[u8] = b"setjoin/ldap/paged-results/v1\0";

/// The authenticated bind supplies both IDs. Hash validated search inputs
/// server-side, including invariant scope, projection and visibility policy
/// in the filter hash. RFC 2696 permits changing the requested page size.
#[derive(Clone, Copy)]
pub struct SearchBinding {
    pub tenant_id: i64,
    pub principal_id: i64,
    pub base_dn_hash: [u8; 32],
    pub filter_hash: [u8; 32],
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum CookieError {
    InvalidConfiguration,
    InvalidRequest,
    InvalidCookie,
    Capacity,
    Unavailable,
}

/// Define a named CookieSigner in a host with hmac 0.12 and sha2 0.10.
/// LDAP has neither direct dependency. Use a dedicated random 32-byte key.
/// Invoke as `setjoin_ldap::ldap_paged_results_hmac!(PagingKey);`
/// and pass `PagingKey::new(&key)?` to the ledger.
#[macro_export]
macro_rules! ldap_paged_results_hmac {
    ($name:ident) => {
        pub struct $name(::hmac::Hmac<::sha2::Sha256>);

        impl $name {
            pub fn new(
                key: &[u8; 32],
            ) -> Result<Self, $crate::paged_results_cookie_guard::CookieError> {
                use ::hmac::{digest::CtOutput, Hmac, Mac};
                use $crate::paged_results_cookie_guard::CookieError::InvalidConfiguration;
                type Output = CtOutput<Hmac<::sha2::Sha256>>;
                if Output::new((*key).into()) == Output::new(Default::default()) {
                    return Err(InvalidConfiguration);
                }
                Hmac::new_from_slice(key)
                    .map(Self)
                    .map_err(|_| InvalidConfiguration)
            }

            fn mac(&self, message: &[u8]) -> ::hmac::Hmac<::sha2::Sha256> {
                use ::hmac::Mac;
                let mut mac = self.0.clone();
                mac.update(message);
                mac
            }
        }

        impl $crate::paged_results_cookie_guard::CookieSigner for $name {
            fn sign(&self, message: &[u8]) -> Option<[u8; 32]> {
                use ::hmac::Mac;
                Some(self.mac(message).finalize().into_bytes().into())
            }

            fn verify(&self, message: &[u8], tag: &[u8; 32]) -> bool {
                use ::hmac::Mac;
                self.mac(message).verify_slice(tag).is_ok()
            }
        }
    };
}

struct Cursor {
    offset: i64,
    expires_at: i64,
}

/// A page can issue at most one successor. Keep it private to the operation.
#[must_use]
pub struct Page {
    instance: [u8; 16],
    binding: SearchBinding,
    cursor: Cursor,
    page_size: i64,
}

impl Page {
    pub fn offset(&self) -> i64 {
        self.cursor.offset
    }

    pub fn page_size(&self) -> i64 {
        self.page_size
    }
}

/// Only the unique serial and full HMAC travel on the wire. The ledger
/// retains the offset and absolute expiry, never the DN or filter.
pub struct PagedResultsCookieLedger<S> {
    tenant_id: i64,
    instance: [u8; 16],
    signer: S,
    ttl: i64,
    max_active: usize,
    last_now: i64,
    serial: u64,
    active: HashMap<u64, Cursor>,
}

impl<S: CookieSigner> PagedResultsCookieLedger<S> {
    /// Generate a fresh random instance ID for every ledger, including
    /// restarts with the same signing key. Never restore state from the wire.
    pub fn new(
        tenant_id: i64,
        instance: [u8; 16],
        signer: S,
        ttl_seconds: u64,
        max_active: usize,
    ) -> Result<Self, CookieError> {
        if tenant_id <= 0
            || instance == [0; 16]
            || !(1..=MAX_TTL_SECONDS).contains(&ttl_seconds)
            || !(1..=MAX_ACTIVE_PER_TENANT).contains(&max_active)
        {
            return Err(CookieError::InvalidConfiguration);
        }
        Ok(Self {
            tenant_id,
            instance,
            signer,
            ttl: i64::try_from(ttl_seconds).map_err(|_| CookieError::InvalidConfiguration)?,
            max_active,
            last_now: 0,
            serial: 0,
            active: HashMap::new(),
        })
    }

    fn check(&self, binding: &SearchBinding, now: i64) -> Result<i64, CookieError> {
        if now < 0
            || now < self.last_now
            || binding.tenant_id != self.tenant_id
            || binding.principal_id <= 0
            || binding.base_dn_hash == [0; 32]
            || binding.filter_hash == [0; 32]
        {
            return Err(CookieError::InvalidRequest);
        }
        now.checked_add(self.ttl).ok_or(CookieError::InvalidRequest)
    }

    fn message(&self, binding: &SearchBinding, serial: u64) -> Result<Vec<u8>, CookieError> {
        // All fields have fixed lengths. Authenticate before looking up the serial.
        let mut message = Vec::new();
        message
            .try_reserve_exact(DOMAIN.len() + 16 + 8 + 8 + 32 + 32 + 8)
            .map_err(|_| CookieError::Unavailable)?;
        message.extend_from_slice(DOMAIN);
        message.extend_from_slice(&self.instance);
        message.extend_from_slice(&binding.tenant_id.to_be_bytes());
        message.extend_from_slice(&binding.principal_id.to_be_bytes());
        message.extend_from_slice(&binding.base_dn_hash);
        message.extend_from_slice(&binding.filter_hash);
        message.extend_from_slice(&serial.to_be_bytes());
        Ok(message)
    }

    /// Consume a continuation before fetching rows. A size-zero request
    /// with a valid continuation abandons the search and returns None.
    pub fn admit(
        &mut self,
        binding: SearchBinding,
        page_size: i64,
        cookie: &[u8],
        now: i64,
    ) -> Result<Option<Page>, CookieError> {
        let expires_at = self.check(&binding, now)?;
        if !(0..=MAX_PAGE_SIZE).contains(&page_size) || (page_size == 0 && cookie.is_empty()) {
            return Err(CookieError::InvalidRequest);
        }
        let cursor = if cookie.is_empty() {
            Cursor {
                offset: 0,
                expires_at,
            }
        } else {
            let (id, tag) = cookie
                .split_first_chunk::<8>()
                .ok_or(CookieError::InvalidCookie)?;
            let tag = tag.try_into().map_err(|_| CookieError::InvalidCookie)?;
            let serial = u64::from_be_bytes(*id);
            if !self.signer.verify(&self.message(&binding, serial)?, tag) {
                return Err(CookieError::InvalidCookie);
            }
            self.active
                .remove(&serial)
                .ok_or(CookieError::InvalidCookie)?
        };
        self.last_now = now;
        if now >= cursor.expires_at {
            return Err(CookieError::InvalidCookie);
        }
        if page_size == 0 {
            return Ok(None);
        }
        Ok(Some(Page {
            instance: self.instance,
            binding,
            cursor,
            page_size,
        }))
    }

    /// Call only for a non-final page. Advance by the actual number of
    /// authorized rows delivered. No continuation extends the initial TTL.
    pub fn issue(&mut self, page: Page, returned: i64, now: i64) -> Result<[u8; 40], CookieError> {
        self.check(&page.binding, now)?;
        if page.instance != self.instance || !(1..=page.page_size).contains(&returned) {
            return Err(CookieError::InvalidRequest);
        }
        let offset = page
            .cursor
            .offset
            .checked_add(returned)
            .ok_or(CookieError::InvalidRequest)?;
        let serial = self.serial.checked_add(1).ok_or(CookieError::Unavailable)?;
        self.last_now = now;
        self.active.retain(|_, cursor| now < cursor.expires_at);
        if now >= page.cursor.expires_at {
            return Err(CookieError::InvalidCookie);
        }
        if self.active.len() >= self.max_active {
            return Err(CookieError::Capacity);
        }
        self.active
            .try_reserve(1)
            .map_err(|_| CookieError::Unavailable)?;
        let tag = self
            .signer
            .sign(&self.message(&page.binding, serial)?)
            .ok_or(CookieError::Unavailable)?;
        let mut cookie = [0; 40];
        let (id, rest) = cookie
            .split_first_chunk_mut::<8>()
            .ok_or(CookieError::Unavailable)?;
        let mac: &mut [u8; 32] = rest.try_into().map_err(|_| CookieError::Unavailable)?;
        *id = serial.to_be_bytes();
        *mac = tag;
        self.active.insert(
            serial,
            Cursor {
                offset,
                ..page.cursor
            },
        );
        self.serial = serial;
        Ok(cookie)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::cell::RefCell;
    use CookieError::*;

    const USER: SearchBinding = SearchBinding {
        tenant_id: 1,
        principal_id: 2,
        base_dn_hash: [3; 32],
        filter_hash: [4; 32],
    };
    const PEER: SearchBinding = SearchBinding {
        principal_id: 3,
        ..USER
    };
    const OTHER: SearchBinding = SearchBinding {
        tenant_id: 2,
        ..USER
    };

    // Keep every signed message verifiable, even after its cursor is spent.
    #[derive(Default)]
    struct Recorder {
        messages: RefCell<Vec<Vec<u8>>>,
        unavailable: bool,
    }

    impl CookieSigner for Recorder {
        fn sign(&self, message: &[u8]) -> Option<[u8; 32]> {
            if self.unavailable {
                return None;
            }
            let mut messages = self.messages.borrow_mut();
            let index = u8::try_from(messages.len()).ok()?;
            messages.push(message.to_vec());
            Some([index; 32])
        }

        fn verify(&self, message: &[u8], tag: &[u8; 32]) -> bool {
            tag == &[tag[0]; 32]
                && self
                    .messages
                    .borrow()
                    .get(usize::from(tag[0]))
                    .is_some_and(|record| record == message)
        }
    }

    type Ledger = PagedResultsCookieLedger<Recorder>;

    fn ledger(tenant: i64) -> Ledger {
        Ledger::new(tenant, [1; 16], Recorder::default(), 10, 1).unwrap()
    }

    fn first(ledger: &mut Ledger, binding: SearchBinding, now: i64) -> Page {
        ledger.admit(binding, 10, &[], now).unwrap().unwrap()
    }

    fn start(ledger: &mut Ledger) -> [u8; 40] {
        let page = first(ledger, USER, 0);
        assert_eq!(page.offset(), 0);
        ledger.issue(page, 7, 1).unwrap()
    }

    #[test]
    fn advances_by_delivered_rows_only_and_never_slides_the_deadline() {
        let mut ledger = ledger(1);
        let cookie = start(&mut ledger);
        let next = ledger
            .admit(USER, MAX_PAGE_SIZE, &cookie, 2)
            .unwrap()
            .unwrap();
        assert_eq!((next.offset(), next.page_size()), (7, MAX_PAGE_SIZE));
        assert!(matches!(
            ledger.admit(USER, 1, &cookie, 2),
            Err(InvalidCookie)
        ));
        let second = ledger.issue(next, 2, 3).unwrap();
        assert_ne!(cookie, second);
        assert!(matches!(
            ledger.admit(USER, 0, &cookie, 3),
            Err(InvalidCookie)
        ));
        let next = ledger.admit(USER, 1, &second, 9).unwrap().unwrap();
        assert_eq!(next.offset(), 9);
        let last = ledger.issue(next, 1, 9).unwrap();
        for now in [10, 9, 11] {
            assert!(ledger.admit(USER, 1, &last, now).is_err());
        }
        assert!(ledger.active.is_empty());
    }

    #[test]
    fn binding_mismatch_cannot_spend_or_abandon_a_cursor() {
        let mut ledger = ledger(1);
        let cookie = start(&mut ledger);
        for binding in [
            OTHER,
            PEER,
            SearchBinding {
                base_dn_hash: [5; 32],
                ..USER
            },
            SearchBinding {
                filter_hash: [6; 32],
                ..USER
            },
        ] {
            assert_ne!(ledger.message(&binding, 1), ledger.message(&USER, 1));
            for size in [0, 1] {
                assert!(ledger.admit(binding, size, &cookie, 20).is_err());
            }
        }
        assert_eq!(ledger.last_now, 1);
        assert!(ledger.admit(USER, 0, &cookie, 2).unwrap().is_none());
        assert!(matches!(
            ledger.admit(USER, 0, &cookie, 2),
            Err(InvalidCookie)
        ));
        assert!(ledger.active.is_empty());
    }

    #[test]
    fn rejects_truncated_extended_and_modified_cookies_without_fallback() {
        let mut ledger = ledger(1);
        let cookie = start(&mut ledger);
        for i in 0..cookie.len() {
            let mut changed = cookie;
            changed[i] ^= 1;
            assert!(matches!(
                ledger.admit(USER, 1, &changed, 20),
                Err(InvalidCookie)
            ));
            if i > 0 {
                assert!(matches!(
                    ledger.admit(USER, 1, &cookie[..i], 20),
                    Err(InvalidCookie)
                ));
            }
        }
        let mut extended = cookie.to_vec();
        extended.push(0);
        assert!(matches!(
            ledger.admit(USER, 1, &extended, 20),
            Err(InvalidCookie)
        ));
        assert_eq!(
            ledger.admit(USER, 1, &cookie, 2).unwrap().unwrap().offset(),
            7
        );
    }

    #[test]
    fn tenant_limit_is_shared_by_principals_and_reclaims_expired_slots() {
        let mut a = ledger(1);
        let mut b = ledger(2);
        let cookie = start(&mut a);
        let peer = first(&mut a, PEER, 2);
        assert_eq!(a.issue(peer, 1, 2), Err(Capacity));
        assert_eq!(a.serial, 1);
        let other = first(&mut b, OTHER, 2);
        let independent = b.issue(other, 1, 2).unwrap();
        let peer = first(&mut a, PEER, 10);
        let replacement = a.issue(peer, 1, 10).unwrap();
        assert!(matches!(a.admit(USER, 1, &cookie, 10), Err(InvalidCookie)));
        assert!(a.admit(PEER, 0, &replacement, 10).unwrap().is_none());
        assert!(b.admit(OTHER, 0, &independent, 10).unwrap().is_none());
    }

    #[test]
    fn identical_searches_have_independent_cursors_and_opaque_refusals() {
        let mut ledger = Ledger::new(1, [1; 16], Recorder::default(), 10, 2).unwrap();
        let a = start(&mut ledger);
        let page = first(&mut ledger, USER, 1);
        let b = ledger.issue(page, 3, 1).unwrap();
        let mut splice = a;
        splice[8..].copy_from_slice(&b[8..]);
        for (binding, token) in [(PEER, a), (USER, splice)] {
            let error = ledger.admit(binding, 1, &token, 2).err().unwrap();
            assert_eq!(format!("{error:?}"), "InvalidCookie");
        }
        assert_eq!(ledger.admit(USER, 1, &b, 2).unwrap().unwrap().offset(), 3);
        assert_eq!(ledger.admit(USER, 1, &a, 2).unwrap().unwrap().offset(), 7);
    }

    #[test]
    fn invalid_limits_and_missing_bindings_are_rejected() {
        for (tenant, id, ttl, cap) in [
            (0, [1; 16], 1, 1),
            (1, [0; 16], 1, 1),
            (1, [1; 16], 0, 1),
            (1, [1; 16], MAX_TTL_SECONDS + 1, 1),
            (1, [1; 16], 1, 0),
            (1, [1; 16], 1, MAX_ACTIVE_PER_TENANT + 1),
        ] {
            assert!(matches!(
                Ledger::new(tenant, id, Recorder::default(), ttl, cap),
                Err(InvalidConfiguration)
            ));
        }
        let mut ledger = ledger(1);
        for binding in [
            OTHER,
            SearchBinding {
                principal_id: 0,
                ..USER
            },
            SearchBinding {
                base_dn_hash: [0; 32],
                ..USER
            },
            SearchBinding {
                filter_hash: [0; 32],
                ..USER
            },
        ] {
            assert!(matches!(
                ledger.admit(binding, 1, &[], 10),
                Err(InvalidRequest)
            ));
        }
        assert!(matches!(
            ledger.admit(USER, 0, &[], 10),
            Err(InvalidRequest)
        ));
        assert_eq!(ledger.last_now, 0);
    }

    #[test]
    fn bad_times_and_sizes_do_not_change_the_clock_or_spend_a_cookie() {
        let mut ledger = ledger(1);
        let cookie = start(&mut ledger);
        for bad in [i64::MIN, -1, 0, i64::MAX] {
            assert!(matches!(
                ledger.admit(USER, 1, &cookie, bad),
                Err(InvalidRequest)
            ));
        }
        for size in [i64::MIN, -1, MAX_PAGE_SIZE + 1, i64::MAX] {
            assert!(matches!(
                ledger.admit(USER, size, &cookie, 20),
                Err(InvalidRequest)
            ));
        }
        assert_eq!(ledger.last_now, 1);
        assert!(ledger.admit(USER, 0, &cookie, 1).unwrap().is_none());
    }

    #[test]
    fn issue_refuses_overflow_foreign_pages_and_signing_failure() {
        let mut a = ledger(1);
        let mut b = ledger(2);
        let foreign = first(&mut b, OTHER, 0);
        assert_eq!(a.issue(foreign, 1, 0), Err(InvalidRequest));
        for (returned, now) in [(0, 1), (11, 1), (1, -1), (1, i64::MAX)] {
            let page = first(&mut a, USER, 0);
            assert_eq!(a.issue(page, returned, now), Err(InvalidRequest));
        }
        let mut page = first(&mut a, USER, 0);
        page.cursor.offset = i64::MAX;
        assert_eq!(a.issue(page, 1, 1), Err(InvalidRequest));
        a.serial = u64::MAX;
        let page = first(&mut a, USER, 0);
        assert_eq!(a.issue(page, 1, 1), Err(Unavailable));
        assert_eq!(a.last_now, 0);
        a.serial = 0;
        a.signer.unavailable = true;
        let page = first(&mut a, USER, 0);
        assert_eq!(a.issue(page, 1, 1), Err(Unavailable));
        assert_eq!(a.serial, 0);
        assert!(a.active.is_empty());
        let page = first(&mut a, USER, 2);
        assert_eq!(a.issue(page, 1, 12), Err(InvalidCookie));
    }
}
