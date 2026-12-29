//! RFC 2696 continuation cookies for a single authorized GAL search.
//! Keep one guard per live search in bounded, bind-local state. Drop it on
//! completion, authenticated abandon or rebind. An empty cookie starts a
//! separate search. For size-zero abandon, call PagedCookieGuard::abandon
//! and discard the guard on success without fetching a page.
//! Recheck directory authorization on every page, even after validation.
#![forbid(unsafe_code)]

pub const MAX_PAGE_SIZE: i64 = 1_000;
pub const MAX_SEGMENT_BYTES: usize = 256;
pub const MAX_TTL_SECONDS: u64 = 300;
const DOMAIN: &[u8] = b"setjoin/ldap/rfc2696/v1\0";

/// Use a dedicated HMAC-SHA256 key. Implementations must authenticate the
/// entire message and use the provider's constant-time verification for the
/// full tag. Signing failure returns None and verification errors return false.
pub trait CookieSigner {
    fn sign(&self, message: &[u8]) -> Option<[u8; 32]>;
    fn verify(&self, message: &[u8], tag: &[u8; 32]) -> bool;
}

/// Resolve identity and case-sensitive ABP from the current authenticated
/// principal. Compute the digest server-side over the validated filter and
/// invariant search parameters (including base, scope and projection).
#[derive(Clone, Copy, Eq, PartialEq)]
pub struct CookieBinding<'a> {
    pub tenant_id: i64,
    pub abp_segment: &'a str,
    pub viewer_id: i64,
    pub filter_digest: [u8; 32],
    pub page_size: i64,
}

impl CookieBinding<'_> {
    fn valid(&self) -> bool {
        let segment = self.abp_segment;
        self.tenant_id > 0
            && self.viewer_id > 0
            && self.filter_digest != [0; 32]
            && (1..=MAX_PAGE_SIZE).contains(&self.page_size)
            && (1..=MAX_SEGMENT_BYTES).contains(&segment.len())
            && segment.trim() == segment
            && !segment.contains('*')
            && !segment.contains(char::is_control)
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum CookieError {
    InvalidSearch,
    InvalidCookie,
    Expired,
    AlreadyIssued,
    SequenceExhausted,
    SigningFailed,
}

/// The first 16 cookie bytes are a public lookup hint, followed by a 32-byte
/// tag. Never authorize or discard a search based on the hint alone. The
/// server retains the sequence and deadline, so the client can never choose
/// either. Serialize access to this guard across concurrent continuations.
pub struct PagedCookieGuard<'a> {
    search_id: [u8; 16],
    binding: CookieBinding<'a>,
    page_size: u32,
    last_now: u64,
    expires_at: u64,
    cursor_seq: u64,
    outstanding: bool,
}

impl<'a> PagedCookieGuard<'a> {
    /// Supply a fresh, cryptographically random server-generated ID for each
    /// search, even for identical requests. Never reconstruct a missing guard
    /// from a cookie. Times are trusted server seconds on the same clock.
    pub fn new(
        search_id: [u8; 16],
        binding: CookieBinding<'a>,
        now: u64,
        ttl_seconds: u64,
    ) -> Result<Self, CookieError> {
        if search_id == [0; 16] || !binding.valid() || !(1..=MAX_TTL_SECONDS).contains(&ttl_seconds)
        {
            return Err(CookieError::InvalidSearch);
        }
        let page_size = u32::try_from(binding.page_size).map_err(|_| CookieError::InvalidSearch)?;
        let expires_at = now
            .checked_add(ttl_seconds)
            .ok_or(CookieError::InvalidSearch)?;
        Ok(Self {
            search_id,
            binding,
            page_size,
            last_now: now,
            expires_at,
            cursor_seq: 0,
            outstanding: false,
        })
    }

    /// Original page size, validated at construction to be in 1..=1,000.
    pub fn page_size(&self) -> u32 {
        self.page_size
    }

    fn check_time(&mut self, now: u64) -> Result<(), CookieError> {
        if now < self.last_now {
            return Err(CookieError::Expired);
        }
        self.last_now = now;
        if now >= self.expires_at {
            return Err(CookieError::Expired);
        }
        Ok(())
    }

    fn message(&self, cursor_seq: u64) -> Vec<u8> {
        // Fixed-width big-endian fields followed by the only variable field.
        [
            DOMAIN,
            &self.search_id,
            &self.binding.tenant_id.to_be_bytes(),
            &self.binding.viewer_id.to_be_bytes(),
            &self.binding.filter_digest,
            &self.binding.page_size.to_be_bytes(),
            &cursor_seq.to_be_bytes(),
            &self.expires_at.to_be_bytes(),
            self.binding.abp_segment.as_bytes(),
        ]
        .concat()
    }

    /// Issue the next continuation after returning a non-final page. The
    /// sequence starts at one and issuing does not extend the search TTL.
    pub fn issue(&mut self, signer: &dyn CookieSigner, now: u64) -> Result<[u8; 48], CookieError> {
        self.check_time(now)?;
        if self.outstanding {
            return Err(CookieError::AlreadyIssued);
        }
        let next = self
            .cursor_seq
            .checked_add(1)
            .ok_or(CookieError::SequenceExhausted)?;
        let tag = signer
            .sign(&self.message(next))
            .ok_or(CookieError::SigningFailed)?;
        let mut cookie = [0; 48];
        let (id, signature) = cookie
            .split_at_mut_checked(self.search_id.len())
            .ok_or(CookieError::SigningFailed)?;
        id.copy_from_slice(&self.search_id);
        signature.copy_from_slice(&tag);
        self.cursor_seq = next;
        self.outstanding = true;
        Ok(cookie)
    }

    /// Consume exactly once and return the authenticated continuation number.
    /// Treat every refusal as a failed continuation, never as a first page.
    pub fn validate_and_consume(
        &mut self,
        signer: &dyn CookieSigner,
        current: CookieBinding<'_>,
        cookie: &[u8],
        now: u64,
    ) -> Result<u64, CookieError> {
        self.check_time(now)?;
        let (id, rest) = cookie
            .split_first_chunk::<16>()
            .ok_or(CookieError::InvalidCookie)?;
        let tag = rest.try_into().map_err(|_| CookieError::InvalidCookie)?;
        if !self.outstanding
            || id != &self.search_id
            || !current.valid()
            || current != self.binding
            || !signer.verify(&self.message(self.cursor_seq), tag)
        {
            return Err(CookieError::InvalidCookie);
        }
        self.outstanding = false;
        Ok(self.cursor_seq)
    }

    /// Authenticate a size-zero request against the original signed page
    /// size. Only a valid, outstanding continuation can retire this search.
    pub fn abandon(
        &mut self,
        signer: &dyn CookieSigner,
        mut current: CookieBinding<'_>,
        cookie: &[u8],
        now: u64,
    ) -> Result<(), CookieError> {
        if current.page_size != 0 {
            self.check_time(now)?;
            return Err(CookieError::InvalidCookie);
        }
        current.page_size = self.binding.page_size;
        self.validate_and_consume(signer, current, cookie, now)?;
        // The exclusive deadline also prevents reissue before the caller drops us.
        self.expires_at = now;
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::cell::RefCell;
    use CookieError::*;

    const SEARCH: [u8; 16] = [1; 16];
    const BINDING: CookieBinding<'static> = CookieBinding {
        tenant_id: 3,
        viewer_id: 7,
        abp_segment: "north",
        filter_digest: [5; 32],
        page_size: 50,
    };

    // Test double: each tag indexes its exact input. Old signatures stay
    // verifiable so replay protection must come from the guard.
    #[derive(Default)]
    struct RecordedSigner(RefCell<Vec<Vec<u8>>>);

    impl CookieSigner for RecordedSigner {
        fn sign(&self, message: &[u8]) -> Option<[u8; 32]> {
            let mut records = self.0.borrow_mut();
            let index = u8::try_from(records.len()).ok()?;
            records.push(message.to_vec());
            Some([index; 32])
        }

        fn verify(&self, message: &[u8], tag: &[u8; 32]) -> bool {
            tag == &[tag[0]; 32]
                && self
                    .0
                    .borrow()
                    .get(usize::from(tag[0]))
                    .is_some_and(|m| m == message)
        }
    }

    fn guard() -> PagedCookieGuard<'static> {
        PagedCookieGuard::new(SEARCH, BINDING, 100, 30).unwrap()
    }

    #[test]
    fn page_size_preserves_bounds_and_rejects_values_that_would_wrap() {
        for page_size in [1, MAX_PAGE_SIZE] {
            let binding = CookieBinding {
                page_size,
                ..BINDING
            };
            let guard = PagedCookieGuard::new(SEARCH, binding, 100, 30).unwrap();
            assert_eq!(i64::from(guard.page_size()), page_size);
        }
        for page_size in [1 - (1_i64 << 32), 1 + (1_i64 << 32)] {
            let binding = CookieBinding {
                page_size,
                ..BINDING
            };
            assert!(matches!(
                PagedCookieGuard::new(SEARCH, binding, 100, 30),
                Err(InvalidSearch)
            ));
        }
    }

    #[test]
    fn zero_digest_cannot_bind_or_consume_a_search() {
        let empty = CookieBinding {
            filter_digest: [0; 32],
            ..BINDING
        };
        assert!(matches!(
            PagedCookieGuard::new(SEARCH, empty, 100, 30),
            Err(InvalidSearch)
        ));
        let signer = RecordedSigner::default();
        let mut guard = guard();
        let cookie = guard.issue(&signer, 100).unwrap();
        assert_eq!(
            guard.validate_and_consume(&signer, empty, &cookie, 101),
            Err(InvalidCookie)
        );
        assert_eq!(
            guard.validate_and_consume(&signer, BINDING, &cookie, 101),
            Ok(1)
        );
    }

    #[test]
    fn only_authenticated_size_zero_abandon_retires_the_search() {
        let signer = RecordedSigner::default();
        let mut guard = guard();
        assert_eq!(guard.page_size(), 50);
        let cookie = guard.issue(&signer, 100).unwrap();
        let cancel = CookieBinding {
            page_size: 0,
            ..BINDING
        };
        let other = CookieBinding {
            viewer_id: 8,
            ..cancel
        };
        let mut forged = cookie;
        forged[16] ^= 1;
        for (current, token) in [(BINDING, &cookie), (other, &cookie), (cancel, &forged)] {
            assert_eq!(
                guard.abandon(&signer, current, token, 101),
                Err(InvalidCookie)
            );
        }
        assert_eq!(guard.abandon(&signer, cancel, &cookie, 101), Ok(()));
        assert_eq!(guard.abandon(&signer, cancel, &cookie, 101), Err(Expired));
        assert_eq!(guard.issue(&signer, 102), Err(Expired));
    }

    #[test]
    fn only_the_latest_unconsumed_cursor_can_advance() {
        let signer = RecordedSigner::default();
        let mut guard = guard();
        let first = guard.issue(&signer, 100).unwrap();
        assert_eq!(guard.issue(&signer, 100), Err(AlreadyIssued));
        assert_eq!(
            guard.validate_and_consume(&signer, BINDING, &first, 101),
            Ok(1)
        );
        assert_eq!(
            guard.validate_and_consume(&signer, BINDING, &first, 101),
            Err(InvalidCookie)
        );
        let second = guard.issue(&signer, 101).unwrap();
        assert_eq!(
            guard.validate_and_consume(&signer, BINDING, &first, 101),
            Err(InvalidCookie)
        );
        assert_eq!(
            guard.validate_and_consume(&signer, BINDING, &second, 102),
            Ok(2)
        );
    }

    #[test]
    fn every_binding_is_checked_against_live_context_and_signed() {
        let signer = RecordedSigner::default();
        let mut original = guard();
        let cookie = original.issue(&signer, 100).unwrap();
        for other in [
            CookieBinding {
                tenant_id: 4,
                ..BINDING
            },
            CookieBinding {
                abp_segment: "North",
                ..BINDING
            },
            CookieBinding {
                abp_segment: "north/east",
                ..BINDING
            },
            CookieBinding {
                viewer_id: 8,
                ..BINDING
            },
            CookieBinding {
                filter_digest: [6; 32],
                ..BINDING
            },
            CookieBinding {
                page_size: 51,
                ..BINDING
            },
        ] {
            assert_eq!(
                original.validate_and_consume(&signer, other, &cookie, 100),
                Err(InvalidCookie)
            );
            // Hold the ID, sequence and expiry fixed to isolate each field.
            let mut foreign = PagedCookieGuard::new(SEARCH, other, 100, 30).unwrap();
            let transplant = foreign.issue(&signer, 100).unwrap();
            assert_eq!(
                original.validate_and_consume(&signer, BINDING, &transplant, 100),
                Err(InvalidCookie)
            );
        }
        assert_eq!(
            original.validate_and_consume(&signer, BINDING, &cookie, 100),
            Ok(1)
        );
    }

    #[test]
    fn cannot_transplant_tags_across_searches_or_deadlines() {
        let signer = RecordedSigner::default();
        let mut original = guard();
        let cookie = original.issue(&signer, 100).unwrap();
        for (id, ttl) in [([2; 16], 30), (SEARCH, 31)] {
            let mut other = PagedCookieGuard::new(id, BINDING, 100, ttl).unwrap();
            let mut transplant = other.issue(&signer, 100).unwrap();
            transplant[..16].copy_from_slice(&SEARCH);
            assert_eq!(
                original.validate_and_consume(&signer, BINDING, &transplant, 100),
                Err(InvalidCookie)
            );
        }
        assert_eq!(
            original.validate_and_consume(&signer, BINDING, &cookie, 100),
            Ok(1)
        );
    }

    #[test]
    fn malformed_or_modified_cookies_do_not_spend_the_cursor() {
        let signer = RecordedSigner::default();
        let mut guard = guard();
        let cookie = guard.issue(&signer, 100).unwrap();
        for i in 0..cookie.len() {
            let mut modified = cookie;
            modified[i] ^= 1;
            for bad in [&cookie[..i], modified.as_slice()] {
                assert_eq!(
                    guard.validate_and_consume(&signer, BINDING, bad, 100),
                    Err(InvalidCookie)
                );
            }
        }
        let mut extended = cookie.to_vec();
        extended.push(0);
        assert_eq!(
            guard.validate_and_consume(&signer, BINDING, &extended, 100),
            Err(InvalidCookie)
        );
        assert_eq!(
            guard.validate_and_consume(&RecordedSigner::default(), BINDING, &cookie, 100),
            Err(InvalidCookie)
        );
        assert_eq!(
            guard.validate_and_consume(&signer, BINDING, &cookie, 100),
            Ok(1)
        );
    }

    #[test]
    fn malformed_abandon_cannot_hide_expiry_from_a_later_clock_rollback() {
        let signer = RecordedSigner::default();
        let mut guard = guard();
        let cookie = guard.issue(&signer, 100).unwrap();
        assert_eq!(guard.abandon(&signer, BINDING, &cookie, 130), Err(Expired));
        assert_eq!(
            guard.validate_and_consume(&signer, BINDING, &cookie, 129),
            Err(Expired)
        );
    }

    #[test]
    fn deadline_is_exclusive_and_cannot_slide_or_roll_back() {
        let signer = RecordedSigner::default();
        let mut guard = guard();
        let first = guard.issue(&signer, 100).unwrap();
        assert_eq!(
            guard.validate_and_consume(&signer, BINDING, &first, 99),
            Err(Expired)
        );
        assert_eq!(
            guard.validate_and_consume(&signer, BINDING, &first, 129),
            Ok(1)
        );
        let second = guard.issue(&signer, 129).unwrap();
        for now in [130, 131, 129] {
            assert_eq!(
                guard.validate_and_consume(&signer, BINDING, &second, now),
                Err(Expired)
            );
        }
        assert_eq!(guard.issue(&signer, 132), Err(Expired));
    }

    #[test]
    fn rejects_invalid_or_unbounded_search_inputs() {
        let valid = |binding| PagedCookieGuard::new(SEARCH, binding, 100, MAX_TTL_SECONDS).is_ok();
        assert!(!valid(CookieBinding {
            tenant_id: 0,
            ..BINDING
        }));
        assert!(!valid(CookieBinding {
            viewer_id: -1,
            ..BINDING
        }));
        for page_size in [i64::MIN, 0, MAX_PAGE_SIZE + 1, i64::MAX] {
            assert!(!valid(CookieBinding {
                page_size,
                ..BINDING
            }));
        }
        let max = "é".repeat(MAX_SEGMENT_BYTES / 2);
        assert!(valid(CookieBinding {
            abp_segment: &max,
            page_size: MAX_PAGE_SIZE,
            ..BINDING
        }));
        for abp_segment in ["", " n", "n ", "n*", "n\0", "n\u{85}x", &format!("{max}x")] {
            assert!(!valid(CookieBinding {
                abp_segment,
                ..BINDING
            }));
        }
        assert!(PagedCookieGuard::new([0; 16], BINDING, 100, 1).is_err());
        for (now, ttl) in [(100, 0), (100, MAX_TTL_SECONDS + 1), (u64::MAX, 1)] {
            assert!(PagedCookieGuard::new(SEARCH, BINDING, now, ttl).is_err());
        }
    }

    #[test]
    fn signing_failure_and_sequence_overflow_fail_closed() {
        let signer = RecordedSigner::default();
        let mut guard = guard();
        let full = RecordedSigner(RefCell::new(vec![vec![]; 256]));
        assert_eq!(guard.issue(&full, 100), Err(SigningFailed));
        assert_eq!(guard.cursor_seq, 0);
        guard.cursor_seq = u64::MAX;
        assert_eq!(guard.issue(&signer, 100), Err(SequenceExhausted));
        assert!(!guard.outstanding);
    }
}
