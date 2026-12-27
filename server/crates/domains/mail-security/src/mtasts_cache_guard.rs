//! In-memory RFC 8461 cache decisions for exact policy domains. The caller
//! owns DNS discovery, bounded HTTPS, policy parsing and MX checks. Bind the
//! validated policy body to the returned generation. A missing body, cache
//! miss or error requires refresh or deferral, never a plaintext retry.
//!
//! Use seconds from one monotonic clock. TXT ids are opaque (§3.1). Start
//! refreshes in discovery order, even when several start in the same second.
//! A live id cannot change mode. Replaced ids remain blocked until their
//! original deadlines. At capacity, refuse new entries or rotations to
//! preserve live policies, pending requests and unexpired id history.
#![forbid(unsafe_code)]

use std::{
    collections::BTreeMap,
    sync::{Arc, Weak},
};

pub const MAX_AGE_SECONDS: u64 = 31_557_600;
pub const MAX_DOMAINS: usize = 1024;
pub const MAX_RETIRED_IDS: usize = 64;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Mode {
    Enforce,
    Testing,
    None,
}

/// Only a parsed policy from a direct, authenticated HTTPS 200 for this
/// refresh's domain may supply a mode. Treat invalid responses as Failed.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Fetch {
    Authenticated { mode: Mode, max_age: u64 },
    Unauthenticated,
    Failed,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum CacheError {
    InvalidDomain,
    InvalidId,
    ClockRegression,
    RefreshRequired,
    StaleRefresh,
    ConflictingId,
    Capacity,
    DeadlineOverflow,
    GenerationOverflow,
}

/// Metadata for one accepted HTTPS response. Generation is local to this
/// cache and increases on every successful fetch, including revalidation.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct Policy {
    pub id: String,
    pub mode: Mode,
    pub generation: u64,
    /// Exclusive. A zero lifetime applies to this delivery attempt only.
    pub expires_at: u64,
}

#[derive(Debug, Eq, PartialEq)]
pub enum Resolution {
    Fetched(Policy),
    /// Report the failed refresh. Keep using the original body and deadline.
    Fallback(Policy),
}

/// Single-use handle bound to one cache, domain and case-sensitive TXT id.
/// Dropping it cancels the fetch without pinning a cache slot.
pub struct Refresh {
    domain: String,
    id: String,
    token: Arc<()>,
}

impl Refresh {
    /// Exact canonical policy domain for the caller's HTTPS fetch.
    pub fn domain(&self) -> &str {
        &self.domain
    }
}

#[derive(Default)]
struct Slot {
    pending: Weak<()>,
    current: Option<Policy>,
    // Refuse A -> B -> A replay while A could still be served from cache.
    retired: Vec<(String, u64)>,
}

impl Slot {
    fn fresh(&self, now: u64) -> Option<&Policy> {
        self.current.as_ref().filter(|p| now < p.expires_at)
    }

    fn in_use(&self, now: u64) -> bool {
        self.pending.strong_count() != 0
            || self.fresh(now).is_some()
            || self.retired.iter().any(|(_, deadline)| now < *deadline)
    }

    fn install(&mut self, policy: &Policy, now: u64) -> Result<(), CacheError> {
        self.retired.retain(|(_, deadline)| now < *deadline);
        if self.retired.iter().any(|(id, _)| *id == policy.id) {
            return Err(CacheError::ConflictingId);
        }
        let cacheable = now < policy.expires_at;
        if let Some(previous) = self.fresh(now) {
            if previous.id == policy.id && previous.mode != policy.mode {
                return Err(CacheError::ConflictingId);
            }
            // A zero lifetime also removes a live policy on same-id revalidation.
            if previous.id != policy.id || !cacheable {
                if self.retired.len() >= MAX_RETIRED_IDS {
                    return Err(CacheError::Capacity);
                }
                let retired = (previous.id.clone(), previous.expires_at);
                self.retired
                    .try_reserve(1)
                    .map_err(|_| CacheError::Capacity)?;
                self.retired.push(retired);
            }
        }
        self.current = cacheable.then(|| policy.clone());
        Ok(())
    }
}

#[derive(Default)]
pub struct PolicyCache {
    slots: BTreeMap<String, Slot>,
    last_seen: u64,
    generation: u64,
}

impl PolicyCache {
    fn observe(&mut self, now: u64) -> Result<(), CacheError> {
        if now < self.last_seen {
            return Err(CacheError::ClockRegression);
        }
        self.last_seen = now;
        Ok(())
    }

    /// Compare the advertised id with the returned id to detect a change.
    /// DNS alone cannot replace a policy or renew its lifetime.
    pub fn lookup(&mut self, domain: &str, now: u64) -> Result<&Policy, CacheError> {
        let domain = policy_domain(domain)?;
        self.observe(now)?;
        self.slots
            .get(&domain)
            .and_then(|slot| slot.fresh(now))
            .ok_or(CacheError::RefreshRequired)
    }

    /// Supersede any in-flight request for this domain. The old policy
    /// remains available until expiry or authenticated replacement.
    pub fn begin_refresh(
        &mut self,
        domain: &str,
        id: &str,
        now: u64,
    ) -> Result<Refresh, CacheError> {
        let domain = policy_domain(domain)?;
        if !(1..=32).contains(&id.len()) || !id.bytes().all(|b| b.is_ascii_alphanumeric()) {
            return Err(CacheError::InvalidId);
        }
        self.observe(now)?;
        if self.slots.len() >= MAX_DOMAINS && !self.slots.contains_key(&domain) {
            self.slots.retain(|_, slot| slot.in_use(now));
            if self.slots.len() >= MAX_DOMAINS {
                return Err(CacheError::Capacity);
            }
        }
        let token = Arc::new(());
        self.slots.entry(domain.clone()).or_default().pending = Arc::downgrade(&token);
        Ok(Refresh {
            domain,
            id: id.to_owned(),
            token,
        })
    }

    /// Complete the latest request only. A failed fetch with no fresh
    /// fallback defers, including when a previous enforce policy expired.
    pub fn finish_refresh(
        &mut self,
        refresh: Refresh,
        fetch: Fetch,
        now: u64,
    ) -> Result<Resolution, CacheError> {
        self.observe(now)?;
        let slot = self
            .slots
            .get_mut(&refresh.domain)
            .filter(|slot| slot.pending.ptr_eq(&Arc::downgrade(&refresh.token)))
            .ok_or(CacheError::StaleRefresh)?;
        let Fetch::Authenticated { mode, max_age } = fetch else {
            return slot
                .fresh(now)
                .cloned()
                .map(Resolution::Fallback)
                .ok_or(CacheError::RefreshRequired);
        };
        // Authenticated mode=none withdraws the active policy (§8.3).
        let ttl = if mode == Mode::None {
            0
        } else {
            max_age.min(MAX_AGE_SECONDS)
        };
        let policy = Policy {
            id: refresh.id,
            mode,
            generation: self
                .generation
                .checked_add(1)
                .ok_or(CacheError::GenerationOverflow)?,
            expires_at: now.checked_add(ttl).ok_or(CacheError::DeadlineOverflow)?,
        };
        slot.install(&policy, now)?;
        self.generation = policy.generation;
        Ok(Resolution::Fetched(policy))
    }
}

fn policy_domain(input: &str) -> Result<String, CacheError> {
    let name = input.strip_suffix('.').unwrap_or(input);
    // Leave room for the discovery owner name, including its separating dot.
    if name.len() > 253 - "_mta-sts.".len()
        || !name.split('.').all(|label| {
            (1..=63).contains(&label.len())
                && !label.starts_with('-')
                && !label.ends_with('-')
                && label
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || b == b'-')
        })
    {
        return Err(CacheError::InvalidDomain);
    }
    let (_, tld) = name.rsplit_once('.').ok_or(CacheError::InvalidDomain)?;
    if !tld.bytes().any(|b| b.is_ascii_alphabetic())
        || tld
            .strip_prefix("0x")
            .or_else(|| tld.strip_prefix("0X"))
            .is_some_and(|s| s.bytes().all(|b| b.is_ascii_hexdigit()))
    {
        return Err(CacheError::InvalidDomain);
    }
    Ok(name.to_ascii_lowercase())
}

#[cfg(test)]
mod tests {
    use super::*;
    use CacheError::*;
    use Fetch::{Authenticated, Failed, Unauthenticated};
    use Mode::{Enforce, Testing};
    use Resolution::{Fallback, Fetched};

    const DOMAIN: &str = "example.org";

    fn fetch(
        cache: &mut PolicyCache,
        id: &str,
        mode: Mode,
        max_age: u64,
        now: u64,
    ) -> Result<Resolution, CacheError> {
        let request = cache.begin_refresh(DOMAIN, id, now)?;
        cache.finish_refresh(request, Authenticated { mode, max_age }, now)
    }

    #[test]
    fn ttl_is_clamped_from_completion_and_expires_at_the_boundary() {
        for (age, ttl) in [
            (0, 0),
            (1, 1),
            (31_557_600, 31_557_600),
            (u64::MAX, 31_557_600),
        ] {
            let mut cache = PolicyCache::default();
            let request = cache.begin_refresh(DOMAIN, "A", 1).unwrap();
            let response = Authenticated {
                mode: Enforce,
                max_age: age,
            };
            let policy = Policy {
                id: "A".into(),
                mode: Enforce,
                generation: 1,
                expires_at: 10 + ttl,
            };
            assert_eq!(
                cache.finish_refresh(request, response, 10),
                Ok(Fetched(policy.clone()))
            );
            if ttl != 0 {
                assert_eq!(cache.lookup(DOMAIN, 9 + ttl), Ok(&policy));
            }
            assert_eq!(cache.lookup(DOMAIN, 10 + ttl), Err(RefreshRequired));
        }
    }

    #[test]
    fn untrusted_results_never_install_rotate_or_prolong_a_policy() {
        for failure in [Failed, Unauthenticated] {
            let mut cache = PolicyCache::default();
            let request = cache.begin_refresh(DOMAIN, "x", 0).unwrap();
            assert_eq!(
                cache.finish_refresh(request, failure, 0),
                Err(RefreshRequired)
            );
            fetch(&mut cache, "A", Enforce, 10, 1).unwrap();
            let original = cache.lookup(DOMAIN, 1).unwrap().clone();
            for (id, now) in [("A", 9), ("B", 10)] {
                let request = cache.begin_refresh(DOMAIN, id, now).unwrap();
                assert_eq!(
                    cache.finish_refresh(request, failure, now),
                    Ok(Fallback(original.clone()))
                );
                assert_eq!(cache.lookup(DOMAIN, now), Ok(&original));
            }
            let late = cache.begin_refresh(DOMAIN, "B", 10).unwrap();
            assert_eq!(
                cache.finish_refresh(late, failure, 11),
                Err(RefreshRequired)
            );
            assert_eq!(cache.lookup(DOMAIN, 11), Err(RefreshRequired));
            assert_eq!(cache.lookup(DOMAIN, 10), Err(ClockRegression));
        }
    }

    #[test]
    fn ids_are_opaque_and_authenticated_rotation_is_explicit() {
        let mut cache = PolicyCache::default();
        fetch(&mut cache, "z", Enforce, 10, 0).unwrap();
        for mode in [Testing, Mode::None] {
            assert_eq!(fetch(&mut cache, "z", mode, 10, 1), Err(ConflictingId));
        }
        assert_eq!(cache.lookup(DOMAIN, 1).unwrap().expires_at, 10);
        fetch(&mut cache, "z", Enforce, 10, 2).unwrap();
        assert_eq!(cache.lookup(DOMAIN, 2).unwrap().expires_at, 12);
        fetch(&mut cache, "Z", Testing, 10, 3).unwrap();
        let current = cache.lookup(DOMAIN, 3).unwrap();
        assert_eq!(
            (current.id.as_str(), current.mode, current.generation),
            ("Z", Testing, 3)
        );
        fetch(&mut cache, "A", Enforce, 10, 4).unwrap();
        assert_eq!(fetch(&mut cache, "Z", Testing, 10, 5), Err(ConflictingId));
        assert_eq!(cache.lookup(DOMAIN, 5).unwrap().mode, Enforce);
        assert_eq!(
            fetch(&mut cache, "B", Mode::None, 60, 6),
            Ok(Fetched(Policy {
                id: "B".into(),
                mode: Mode::None,
                generation: 5,
                expires_at: 6,
            }))
        );
        assert_eq!(cache.lookup(DOMAIN, 6), Err(RefreshRequired));
    }

    #[test]
    fn zero_age_revalidation_retires_the_id_until_its_original_deadline() {
        let mut cache = PolicyCache::default();
        fetch(&mut cache, "A", Enforce, 10, 0).unwrap();
        fetch(&mut cache, "A", Enforce, 0, 2).unwrap();
        assert_eq!(cache.lookup(DOMAIN, 2), Err(RefreshRequired));
        for mode in [Enforce, Testing] {
            assert_eq!(fetch(&mut cache, "A", mode, 10, 9), Err(ConflictingId));
        }
        fetch(&mut cache, "A", Testing, 10, 10).unwrap();
    }

    #[test]
    fn delayed_downgrade_cannot_win_even_in_the_same_second() {
        for mode in [Testing, Mode::None] {
            let mut cache = PolicyCache::default();
            let stale = cache.begin_refresh(DOMAIN, "old", 5).unwrap();
            fetch(&mut cache, "new", Enforce, 10, 5).unwrap();
            let downgrade = Authenticated { mode, max_age: 60 };
            assert_eq!(cache.finish_refresh(stale, downgrade, 6), Err(StaleRefresh));
            assert_eq!(cache.lookup(DOMAIN, 6).unwrap().mode, Enforce);

            let older = cache.begin_refresh(DOMAIN, "next", 6).unwrap();
            let latest = cache.begin_refresh(DOMAIN, "next", 6).unwrap();
            assert!(matches!(
                cache.finish_refresh(latest, Failed, 6),
                Ok(Fallback(_))
            ));
            assert_eq!(cache.finish_refresh(older, downgrade, 7), Err(StaleRefresh));
            assert_eq!(cache.lookup(DOMAIN, 7).unwrap().id, "new");
        }
    }

    #[test]
    fn authority_is_scoped_to_one_cache_and_exact_dns_name() {
        let mut cache = PolicyCache::default();
        let mut other = PolicyCache::default();
        let local = cache.begin_refresh("EXAMPLE.Org.", "A", 1).unwrap();
        assert_eq!(local.domain(), DOMAIN);
        let foreign = other.begin_refresh(DOMAIN, "A", 1).unwrap();
        assert_eq!(cache.finish_refresh(foreign, Failed, 1), Err(StaleRefresh));
        let policy = Authenticated {
            mode: Enforce,
            max_age: 60,
        };
        cache.finish_refresh(local, policy, 1).unwrap();
        assert_eq!(cache.lookup(DOMAIN, 1).unwrap().mode, Enforce);
        assert_eq!(cache.lookup("mx.example.org", 1), Err(RefreshRequired));
        assert_eq!(other.lookup(DOMAIN, 1), Err(RefreshRequired));
    }

    #[test]
    fn malformed_keys_never_allocate_slots() {
        let mut cache = PolicyCache::default();
        for name in [
            "",
            ".",
            "localhost",
            ".example.org",
            "example.org..",
            "a..org",
            "-a.org",
            "a-.org",
            "a_b.org",
            "a.org\n",
            "é.org",
            "a.org:443",
            "192.0.2.1",
            "a.0x7f",
            &format!("{}.org", "a".repeat(64)),
            &"x.".repeat(125),
        ] {
            assert!(matches!(
                cache.begin_refresh(name, "A", 0),
                Err(InvalidDomain)
            ));
            assert_eq!(cache.lookup(name, 0), Err(InvalidDomain));
        }
        for id in ["", "é", "a-b", "a.b", "a\n", "a ", &"a".repeat(33)] {
            assert!(matches!(cache.begin_refresh(DOMAIN, id, 0), Err(InvalidId)));
        }
        assert!(cache.slots.is_empty());
        let name = format!(
            "{}.{}.{}.{}",
            "a".repeat(63),
            "b".repeat(63),
            "c".repeat(63),
            "d".repeat(52)
        );
        assert!(cache.begin_refresh(&name, &"Z".repeat(32), 0).is_ok());
    }

    #[test]
    fn overflow_and_clock_regression_preserve_committed_state() {
        let mut cache = PolicyCache::default();
        fetch(&mut cache, "A", Enforce, 9, u64::MAX - 10).unwrap();
        let now = u64::MAX - 5;
        assert_eq!(
            fetch(&mut cache, "B", Testing, 6, now),
            Err(DeadlineOverflow)
        );
        assert_eq!(
            fetch(&mut cache, "B", Testing, 1, now - 1),
            Err(ClockRegression)
        );
        cache.generation = u64::MAX;
        assert_eq!(
            fetch(&mut cache, "B", Testing, 1, now),
            Err(GenerationOverflow)
        );
        assert_eq!(cache.lookup(DOMAIN, now).unwrap().id, "A");
    }

    #[test]
    fn capacity_reclaims_only_idle_or_expired_domains() {
        let mut cache = PolicyCache::default();
        let pending = cache.begin_refresh(DOMAIN, "A", 1).unwrap();
        for n in 1..MAX_DOMAINS {
            let domain = format!("d{n}.example.org");
            let request = cache.begin_refresh(&domain, "A", 1).unwrap();
            let policy = Authenticated {
                mode: Enforce,
                max_age: 1,
            };
            cache.finish_refresh(request, policy, 1).unwrap();
        }
        assert!(matches!(
            cache.begin_refresh("new.org", "B", 1),
            Err(Capacity)
        ));
        assert_eq!(cache.slots.len(), MAX_DOMAINS);
        assert_eq!(cache.lookup("d1.example.org", 1).unwrap().mode, Enforce);
        drop(pending);
        let request = cache.begin_refresh("new.org", "B", 1).unwrap();
        assert!(!cache.slots.contains_key(DOMAIN));
        fetch(&mut cache, "B", Enforce, 5, 2).unwrap();
        assert_eq!(cache.slots.len(), 2);
        assert_eq!(cache.lookup(DOMAIN, 2).unwrap().mode, Enforce);
        assert_eq!(
            cache.finish_refresh(request, Failed, 2),
            Err(RefreshRequired)
        );
    }

    #[test]
    fn rotation_history_is_bounded_and_released_on_expiry() {
        let mut cache = PolicyCache::default();
        for n in 0..=MAX_RETIRED_IDS {
            fetch(&mut cache, &n.to_string(), Enforce, 10, 0).unwrap();
        }
        assert_eq!(fetch(&mut cache, "new", Testing, 10, 1), Err(Capacity));
        let current = MAX_RETIRED_IDS.to_string();
        assert_eq!(fetch(&mut cache, &current, Enforce, 0, 1), Err(Capacity));
        assert_eq!(fetch(&mut cache, "0", Testing, 10, 1), Err(ConflictingId));
        assert_eq!(cache.lookup(DOMAIN, 1).unwrap().mode, Enforce);
        fetch(&mut cache, "new", Testing, 10, 10).unwrap();
        assert_eq!(cache.lookup(DOMAIN, 10).unwrap().mode, Testing);
    }
}
