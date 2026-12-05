//! Bounded in-memory negative cache for MX hosts whose middlebox drops or
//! stalls hybrid PQC `STARTTLS` ClientHello messages.
use std::{
    collections::HashMap,
    time::{Duration, Instant},
};

pub(super) const MAX_ENTRIES: usize = 4096;
pub(super) const DEFAULT_TTL: Duration = Duration::from_secs(24 * 60 * 60);

struct Entry {
    expires_at: Instant,
    seq: u64,
}

pub(super) struct PqcNegativeCache {
    ttl: Duration,
    entries: HashMap<String, Entry>,
    next_seq: u64,
}

impl PqcNegativeCache {
    pub(super) fn new(ttl: Duration) -> Self {
        Self {
            ttl,
            entries: HashMap::new(),
            next_seq: 0,
        }
    }

    pub(super) fn set_ttl(&mut self, ttl: Duration) {
        self.ttl = ttl;
    }

    pub(super) fn is_skipped(&mut self, host: &str) -> bool {
        self.is_skipped_at(host, Instant::now())
    }

    pub(super) fn record(&mut self, host: &str) {
        self.record_at(host, Instant::now());
    }

    pub(super) fn is_skipped_at(&mut self, host: &str, now: Instant) -> bool {
        let key = normalize_host(host);
        if key.is_empty() {
            return false;
        }
        let Some(entry) = self.entries.get(&key) else {
            return false;
        };
        if now < entry.expires_at {
            true
        } else {
            self.entries.remove(&key);
            false
        }
    }

    pub(super) fn record_at(&mut self, host: &str, now: Instant) {
        let key = normalize_host(host);
        if key.is_empty() {
            return;
        }
        if self.ttl.is_zero() {
            self.entries.remove(&key);
            return;
        }
        let expires_at = now
            .checked_add(self.ttl)
            .unwrap_or_else(|| now + DEFAULT_TTL);
        let seq = self.next_seq;
        self.next_seq = self.next_seq.wrapping_add(1);

        if let Some(existing) = self.entries.get_mut(&key) {
            existing.expires_at = expires_at;
            existing.seq = seq;
            return;
        }

        if self.entries.len() >= MAX_ENTRIES {
            self.entries.retain(|_, entry| now < entry.expires_at);
            if self.entries.len() >= MAX_ENTRIES {
                if let Some(oldest_key) = self
                    .entries
                    .iter()
                    .min_by_key(|(_, entry)| entry.seq)
                    .map(|(k, _)| k.clone())
                {
                    self.entries.remove(&oldest_key);
                }
            }
        }

        self.entries.insert(key, Entry { expires_at, seq });
    }
}

fn normalize_host(host: &str) -> String {
    host.trim_end_matches('.').to_ascii_lowercase()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn normalizes_case_and_trailing_dots() {
        let mut cache = PqcNegativeCache::new(DEFAULT_TTL);
        let t0 = Instant::now();
        assert!(!cache.is_skipped_at("mx1.example.test", t0));

        cache.record_at("MX1.Example.TEST.", t0);
        assert!(cache.is_skipped_at("mx1.example.test", t0));
        assert!(cache.is_skipped_at("MX1.EXAMPLE.TEST..", t0));
        assert!(cache.is_skipped_at("mx1.example.test.", t0));
    }

    #[test]
    fn expires_at_ttl_boundary() {
        let ttl = Duration::from_secs(60);
        let mut cache = PqcNegativeCache::new(ttl);
        let t0 = Instant::now();
        cache.record_at("mx.expired.test.", t0);

        assert!(cache.is_skipped_at("mx.expired.test", t0 + Duration::from_secs(59)));
        assert!(!cache.is_skipped_at("mx.expired.test", t0 + ttl));
        assert_eq!(cache.entries.len(), 0);
    }

    #[test]
    fn evicts_oldest_when_full_and_none_expired() {
        let mut cache = PqcNegativeCache::new(DEFAULT_TTL);
        let t0 = Instant::now();
        for i in 0..MAX_ENTRIES {
            cache.record_at(&format!("mx{i}.example.test"), t0);
        }
        assert_eq!(cache.entries.len(), MAX_ENTRIES);

        // Refreshing an existing entry must not evict any other entry.
        cache.record_at("mx0.example.test.", t0);
        assert_eq!(cache.entries.len(), MAX_ENTRIES);
        assert!(cache.is_skipped_at("mx1.example.test", t0));

        // Now mx1 is the oldest by sequence; inserting a new host evicts mx1.
        cache.record_at("mx-new.example.test", t0);
        assert_eq!(cache.entries.len(), MAX_ENTRIES);
        assert!(!cache.is_skipped_at("mx1.example.test", t0));
        assert!(cache.is_skipped_at("mx0.example.test", t0));
        assert!(cache.is_skipped_at("mx-new.example.test", t0));
    }

    #[test]
    fn evicts_expired_entries_before_live_entries_when_full() {
        let ttl = Duration::from_secs(100);
        let mut cache = PqcNegativeCache::new(ttl);
        let t0 = Instant::now();
        for i in 0..10 {
            cache.record_at(&format!("stale{i}.example.test"), t0);
        }
        let t1 = t0 + Duration::from_secs(50);
        for i in 10..MAX_ENTRIES {
            cache.record_at(&format!("live{i}.example.test"), t1);
        }
        assert_eq!(cache.entries.len(), MAX_ENTRIES);

        // At t2 = t0 + 100s, stale0..stale9 are expired while live10..live4095 are still valid.
        let t2 = t0 + ttl;
        cache.record_at("fresh.example.test", t2);
        assert_eq!(cache.entries.len(), MAX_ENTRIES - 10 + 1);
        assert!(!cache.is_skipped_at("stale0.example.test", t2));
        assert!(cache.is_skipped_at("live10.example.test", t2));
        assert!(cache.is_skipped_at("fresh.example.test", t2));
    }

    #[test]
    fn empty_hosts_and_zero_ttl_are_not_retained() {
        let mut cache = PqcNegativeCache::new(DEFAULT_TTL);
        let t0 = Instant::now();
        cache.record_at("", t0);
        cache.record_at(".", t0);
        assert!(!cache.is_skipped_at("", t0));
        assert!(!cache.is_skipped_at(".", t0));
        assert_eq!(cache.entries.len(), 0);

        cache.record_at("mx.zero.test", t0);
        assert!(cache.is_skipped("mx.zero.test"));
        cache.set_ttl(Duration::ZERO);
        cache.record("mx.zero.test");
        assert!(!cache.is_skipped_at("mx.zero.test", t0));
        assert_eq!(cache.entries.len(), 0);
    }
}
