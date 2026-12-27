//! Bounded RFC 8461 MX pins. Keep one cache per authenticated tenant. The
//! caller owns DNS discovery, authenticated HTTPS, durable terminal evidence
//! and a monotonic seconds clock. Check each actual MX, including on retries.
//! Errors require deferral. A match alone never authorizes plaintext or
//! replaces certificate verification.
//!
//! TXT ids are opaque and case-sensitive (§3.1). Assign a strictly increasing
//! generation at discovery, before starting each fetch. Never derive ordering
//! from the id or renew a TTL from a DNS response.
#![forbid(unsafe_code)]

use crate::mta_sts_enforcement_guard::{parse_policy, Policy};
pub use crate::mta_sts_enforcement_guard::{Mode, MAX_AGE_SECONDS, MAX_DOMAINS_PER_TENANT};
pub use crate::mtasts_cache_guard::MAX_RETIRED_IDS;

#[derive(Clone, Copy)]
pub struct Binding<'a> {
    pub tenant_id: i64,
    pub domain: &'a str,
}

#[derive(Clone, Copy)]
pub enum Status {
    Active,
    Revoked,
    DowngradeBlocked,
}

/// Trusted state for the exact destination, independent of the fetch result.
#[derive(Clone, Copy)]
pub struct Live<'a> {
    pub binding: Binding<'a>,
    pub status: Status,
}

pub enum Fetch<'a> {
    /// Also used after failed discovery or transport. Only a live pin can match.
    Cached,
    /// A direct authenticated HTTPS 200 for the bound policy domain.
    Authenticated {
        id: &'a str,
        generation: u64,
        fetched_at: i64,
        body: &'a [u8],
    },
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Denial {
    InvalidBinding,
    InvalidClock,
    InvalidPolicy,
    InvalidId,
    StaleRefresh,
    ConflictingId,
    RefreshRequired,
    InvalidMx,
    MxMismatch,
    DowngradeBlocked,
    Revoked,
    Capacity,
}

#[must_use]
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Decision {
    Matched(Mode),
    ReportOnlyMismatch,
    Withdrawn,
}

fn unrooted(name: &str) -> &str {
    name.strip_suffix('.').unwrap_or(name)
}

// Reject URL syntax and Unicode before URL normalization. The host parser
// also identifies short, octal and hexadecimal IPv4 spellings.
fn dns_host(raw: &str, limit: usize) -> Option<String> {
    let name = unrooted(raw);
    if name.len() > limit
        || !name.contains('.')
        || !name.split('.').all(|label| {
            (1..=63).contains(&label.len())
                && !label.starts_with('-')
                && !label.ends_with('-')
                && label
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || b == b'-')
        })
    {
        return None;
    }
    match url::Host::parse(name).ok()? {
        url::Host::Domain(host) if host.eq_ignore_ascii_case(name) => Some(host),
        _ => None,
    }
}

fn check_clock(now: i64, floor: i64) -> Result<(), Denial> {
    let headroom = i64::try_from(MAX_AGE_SECONDS).map_err(|_| Denial::InvalidClock)?;
    if now < 0 || now < floor || now.checked_add(headroom).is_none() {
        return Err(Denial::InvalidClock);
    }
    Ok(())
}

struct Pin {
    id: String,
    generation: u64,
    fetched_at: i64,
    expires_at: i64,
    policy: Policy,
}

impl Pin {
    fn check_mx(&self, mx: &str) -> Result<Decision, Denial> {
        let mode = self.policy.mode();
        if mode != Mode::None && self.policy.matches_mx(mx) {
            return Ok(Decision::Matched(mode));
        }
        // A malformed host must never become a report-only decision.
        dns_host(mx, 253).ok_or(Denial::InvalidMx)?;
        match mode {
            Mode::None => Ok(Decision::Withdrawn),
            Mode::Testing => Ok(Decision::ReportOnlyMismatch),
            Mode::Enforce => Err(Denial::MxMismatch),
        }
    }
}

/// Admission is separate from observation so an existing binding can always
/// record terminal evidence, even when the tenant bucket is full.
pub struct PolicyCache {
    tenant_id: i64,
    guards: Vec<Guard>,
    reclaimed_at: i64,
}

impl PolicyCache {
    pub fn new(tenant_id: i64) -> Result<Self, Denial> {
        if tenant_id <= 0 {
            return Err(Denial::InvalidBinding);
        }
        Ok(Self {
            tenant_id,
            guards: Vec::new(),
            reclaimed_at: 0,
        })
    }

    /// Bind only trusted delivery destinations. Reuse the same guard across
    /// MX changes, refresh failures and retries.
    pub fn bind(&mut self, binding: Binding<'_>) -> Result<&mut Guard, Denial> {
        if self.tenant_id != binding.tenant_id {
            return Err(Denial::InvalidBinding);
        }
        let domain =
            dns_host(binding.domain, 253 - "_mta-sts.".len()).ok_or(Denial::InvalidBinding)?;
        if let Some(index) = self.guards.iter().position(|g| g.domain == domain) {
            return self.guards.get_mut(index).ok_or(Denial::InvalidBinding);
        }
        if self.guards.len() >= MAX_DOMAINS_PER_TENANT {
            return Err(Denial::Capacity);
        }
        self.guards.try_reserve(1).map_err(|_| Denial::Capacity)?;
        self.guards.push(Guard {
            tenant_id: self.tenant_id,
            domain,
            terminal: None,
            last_now: self.reclaimed_at,
            enforce_until: 0,
            current: None,
            retired: Vec::new(),
        });
        self.guards.last_mut().ok_or(Denial::Capacity)
    }

    /// Run under the tenant's refresh lock, after draining in-flight fetches.
    /// Release idle bindings and expired replay history, including at capacity.
    pub fn reclaim(&mut self, now: i64) -> Result<(), Denial> {
        check_clock(now, self.reclaimed_at)?;
        if self.guards.iter().any(|g| now < g.last_now) {
            return Err(Denial::InvalidClock);
        }
        self.reclaimed_at = now;
        self.guards.retain_mut(|g| {
            g.last_now = now;
            g.retired.retain(|(_, until)| now < *until);
            g.terminal.is_some()
                || now < g.enforce_until
                || g.current.as_ref().is_some_and(|p| now < p.expires_at)
                || !g.retired.is_empty()
        });
        Ok(())
    }
}

pub struct Guard {
    tenant_id: i64,
    domain: String,
    terminal: Option<Denial>,
    last_now: i64,
    enforce_until: i64,
    current: Option<Pin>,
    retired: Vec<(String, i64)>,
}

impl Guard {
    /// An authoritative terminal report permanently fences this binding.
    /// A local refusal of a weaker refresh applies only during the pinned TTL.
    pub fn observe(&mut self, live: Live<'_>) -> Result<(), Denial> {
        if live.binding.tenant_id != self.tenant_id
            || !self
                .domain
                .eq_ignore_ascii_case(unrooted(live.binding.domain))
        {
            return Err(Denial::InvalidBinding);
        }
        if let Some(reason) = self.terminal {
            return Err(reason);
        }
        let reason = match live.status {
            Status::Active => return Ok(()),
            Status::Revoked => Denial::Revoked,
            Status::DowngradeBlocked => Denial::DowngradeBlocked,
        };
        self.terminal = Some(reason);
        self.current = None;
        self.retired = Vec::new();
        Err(reason)
    }

    /// The TTL starts at fetch completion. A valid refresh takes effect even
    /// if this particular MX fails. Zero age and withdrawal are single-use.
    pub fn evaluate(
        &mut self,
        live: Live<'_>,
        now: i64,
        fetch: Fetch<'_>,
        mx: &str,
    ) -> Result<Decision, Denial> {
        self.observe(live)?;
        check_clock(now, self.last_now)?;
        let Fetch::Authenticated {
            id,
            generation,
            fetched_at,
            body,
        } = fetch
        else {
            self.last_now = now;
            return self
                .current
                .as_ref()
                .filter(|p| now < p.expires_at)
                .ok_or(Denial::RefreshRequired)?
                .check_mx(mx);
        };

        // After reclamation there is no generation history. Reject responses
        // completed before the new binding's clock floor.
        let earliest = self
            .current
            .as_ref()
            .map_or(self.last_now, |p| p.fetched_at);
        if generation == 0 || fetched_at < earliest || fetched_at > now {
            return Err(Denial::StaleRefresh);
        }
        if !(1..=32).contains(&id.len()) || !id.bytes().all(|b| b.is_ascii_alphanumeric()) {
            return Err(Denial::InvalidId);
        }
        // The shared parser enforces the strict max_age ceiling in every
        // mode and validates every MX pattern, including unused alternatives.
        let policy = parse_policy(body).map_err(|_| Denial::InvalidPolicy)?;
        let ttl = i64::try_from(policy.max_age_seconds()).map_err(|_| Denial::InvalidPolicy)?;
        let deadline = fetched_at.checked_add(ttl).ok_or(Denial::InvalidClock)?;
        if now >= deadline && !(ttl == 0 && fetched_at == now) {
            return Err(Denial::StaleRefresh);
        }
        if policy.mode() != Mode::Enforce && fetched_at < self.enforce_until {
            return Err(Denial::DowngradeBlocked);
        }
        if let Some(old) = &self.current {
            if generation <= old.generation {
                return Err(Denial::StaleRefresh);
            }
            if old.id == id && old.policy != policy {
                return Err(Denial::ConflictingId);
            }
        }
        if self
            .retired
            .iter()
            .any(|(other, until)| other == id && now < *until)
        {
            return Err(Denial::ConflictingId);
        }

        let mut owned_id = String::new();
        owned_id
            .try_reserve_exact(id.len())
            .map_err(|_| Denial::Capacity)?;
        owned_id.push_str(id);
        let expires_at = if policy.mode() == Mode::None {
            fetched_at
        } else {
            deadline
        };
        let next = Pin {
            id: owned_id,
            generation,
            fetched_at,
            expires_at,
            policy,
        };
        self.install(next, now, mx)
    }

    fn install(&mut self, next: Pin, now: i64, mx: &str) -> Result<Decision, Denial> {
        self.retired.retain(|(_, until)| now < *until);
        let rotate = self
            .current
            .as_ref()
            .is_some_and(|old| old.id != next.id && now < old.expires_at);
        if rotate {
            if self.retired.len() >= MAX_RETIRED_IDS {
                return Err(Denial::Capacity);
            }
            self.retired.try_reserve(1).map_err(|_| Denial::Capacity)?;
        }
        // A shorter enforce refresh may change the MX list but cannot
        // shorten the original downgrade protection.
        if next.policy.mode() == Mode::Enforce {
            self.enforce_until = self.enforce_until.max(next.expires_at);
        }
        let decision = next.check_mx(mx);
        if let Some(old) = self.current.replace(next).filter(|_| rotate) {
            self.retired.push((old.id, old.expires_at));
        }
        self.last_now = now;
        decision
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use Decision::*;
    use Denial::*;

    const KEY: Binding<'_> = Binding {
        tenant_id: 7,
        domain: "recipient.example",
    };
    const LIVE: Live<'_> = Live {
        binding: KEY,
        status: Status::Active,
    };
    const MX: &str = "mx.provider.example";
    const STRONG: &str = "version: STSv1\nmode: enforce\nmx: *.provider.example\nmax_age: 10";
    const TEST: &str = "version: STSv1\nmode: testing\nmx: mx.provider.example\nmax_age: 10";
    const NONE: &str = "version: STSv1\nmode: none\nmax_age: 10";

    fn fetch<'a>(id: &'a str, generation: u64, fetched_at: i64, policy: &'a str) -> Fetch<'a> {
        Fetch::Authenticated {
            id,
            generation,
            fetched_at,
            body: policy.as_bytes(),
        }
    }

    fn cache() -> PolicyCache {
        PolicyCache::new(KEY.tenant_id).unwrap()
    }

    #[test]
    fn expiry_uses_fetch_time_and_cached_decisions_never_extend_it() {
        let mut cache = cache();
        let g = cache.bind(KEY).unwrap();
        assert_eq!(g.evaluate(LIVE, 1, Fetch::Cached, MX), Err(RefreshRequired));
        assert_eq!(
            g.evaluate(LIVE, 8, fetch("A", 1, 2, STRONG), MX),
            Ok(Matched(Mode::Enforce))
        );
        assert_eq!(
            g.evaluate(LIVE, 11, Fetch::Cached, MX),
            Ok(Matched(Mode::Enforce))
        );
        assert_eq!(
            g.evaluate(LIVE, 12, Fetch::Cached, MX),
            Err(RefreshRequired)
        );
        assert_eq!(g.evaluate(LIVE, 11, Fetch::Cached, MX), Err(InvalidClock));
        assert_eq!(
            g.evaluate(LIVE, 12, fetch("B", 2, 2, TEST), MX),
            Err(StaleRefresh)
        );
        let zero = STRONG.replace("10", "0");
        assert_eq!(
            g.evaluate(LIVE, 13, fetch("B", 2, 12, &zero), MX),
            Err(StaleRefresh)
        );
        assert_eq!(
            g.evaluate(LIVE, 13, fetch("B", 2, 13, &zero), MX),
            Ok(Matched(Mode::Enforce))
        );
        assert_eq!(
            g.evaluate(LIVE, 13, Fetch::Cached, MX),
            Err(RefreshRequired)
        );
    }

    #[test]
    fn shorter_enforce_rotation_cannot_launder_a_downgrade() {
        for weaker in [TEST, NONE] {
            let mut cache = cache();
            let g = cache.bind(KEY).unwrap();
            let short = STRONG.replace("10", "1");
            assert_eq!(
                g.evaluate(LIVE, 0, fetch("A", 1, 0, STRONG), MX),
                Ok(Matched(Mode::Enforce))
            );
            for id in ["A", "B"] {
                assert_eq!(
                    g.evaluate(LIVE, 1, fetch(id, 2, 1, weaker), MX),
                    Err(DowngradeBlocked)
                );
            }
            assert_eq!(
                g.evaluate(LIVE, 1, Fetch::Cached, MX),
                Ok(Matched(Mode::Enforce))
            );
            assert_eq!(
                g.evaluate(LIVE, 2, fetch("B", 2, 2, &short), MX),
                Ok(Matched(Mode::Enforce))
            );
            cache.reclaim(3).unwrap();
            let g = cache.bind(KEY).unwrap();
            assert_eq!(g.evaluate(LIVE, 3, Fetch::Cached, MX), Err(RefreshRequired));
            assert_eq!(
                g.evaluate(LIVE, 9, fetch("C", 3, 9, weaker), MX),
                Err(DowngradeBlocked)
            );
            assert_eq!(
                g.evaluate(LIVE, 10, fetch("C", 3, 9, weaker), MX),
                Err(DowngradeBlocked)
            );
            let expected = if weaker == NONE {
                Withdrawn
            } else {
                Matched(Mode::Testing)
            };
            assert_eq!(
                g.evaluate(LIVE, 10, fetch("C", 3, 10, weaker), MX),
                Ok(expected)
            );
            if weaker == NONE {
                assert_eq!(
                    g.evaluate(LIVE, 10, Fetch::Cached, MX),
                    Err(RefreshRequired)
                );
            }
        }
    }

    #[test]
    fn binding_precedes_terminal_evidence_and_latches_precede_clock_and_policy() {
        for (status, denial) in [
            (Status::Revoked, Revoked),
            (Status::DowngradeBlocked, DowngradeBlocked),
        ] {
            let mut cache = cache();
            let g = cache.bind(KEY).unwrap();
            let other = Binding {
                domain: "other.example",
                ..KEY
            };
            let foreign = Binding {
                tenant_id: 8,
                ..KEY
            };
            for binding in [other, foreign] {
                assert_eq!(g.observe(Live { binding, status }), Err(InvalidBinding));
            }
            assert_eq!(g.observe(LIVE), Ok(()));
            let evidence = Live { status, ..LIVE };
            assert_eq!(
                g.evaluate(evidence, -1, fetch("", 0, -1, ""), ""),
                Err(denial)
            );
            assert_eq!(g.observe(LIVE), Err(denial));
            for binding in [other, foreign] {
                assert_eq!(g.observe(Live { binding, status }), Err(InvalidBinding));
            }
            assert_eq!(g.evaluate(LIVE, i64::MAX, Fetch::Cached, MX), Err(denial));
            cache.reclaim(500).unwrap();
            let alias = Binding {
                domain: "RECIPIENT.EXAMPLE.",
                ..KEY
            };
            assert_eq!(cache.bind(alias).unwrap().observe(LIVE), Err(denial));
            let g = cache.bind(other).unwrap();
            assert_eq!(
                g.observe(Live {
                    binding: other,
                    ..LIVE
                }),
                Ok(())
            );
            assert_eq!(
                g.observe(Live {
                    binding: other,
                    status
                }),
                Err(denial)
            );
            assert_eq!(
                g.observe(Live {
                    binding: other,
                    ..LIVE
                }),
                Err(denial)
            );
        }
    }

    #[test]
    fn invalid_clock_and_policy_never_age_or_replace_a_pin() {
        let mut cache = cache();
        let g = cache.bind(KEY).unwrap();
        assert_eq!(
            g.evaluate(LIVE, 4, fetch("A", 1, 4, TEST), MX),
            Ok(Matched(Mode::Testing))
        );
        for now in [-1, 3, i64::MAX - 1, i64::MAX] {
            assert_eq!(g.evaluate(LIVE, now, Fetch::Cached, MX), Err(InvalidClock));
            assert_eq!(
                g.evaluate(LIVE, now, fetch("B", 2, now, STRONG), MX),
                Err(InvalidClock)
            );
        }
        for policy in [STRONG, TEST, NONE] {
            for value in ["31557601", "-1", "+1", "18446744073709551616"] {
                let invalid = policy.replace("10", value);
                assert_eq!(
                    g.evaluate(LIVE, 100, fetch("B", 2, 100, &invalid), MX),
                    Err(InvalidPolicy)
                );
                assert_eq!(g.last_now, 4);
            }
        }
        for id in ["", "a-b", "a.b", "id\x0c", "id\u{fe0f}", &"a".repeat(33)] {
            assert_eq!(
                g.evaluate(LIVE, 100, fetch(id, 2, 100, TEST), MX),
                Err(InvalidId)
            );
        }
        assert_eq!(
            g.evaluate(LIVE, 4, Fetch::Cached, MX),
            Ok(Matched(Mode::Testing))
        );
        let maximum = STRONG.replace("10", "31557600");
        let id = "9".repeat(32);
        assert_eq!(
            g.evaluate(LIVE, 5, fetch(&id, 2, 5, &maximum), MX),
            Ok(Matched(Mode::Enforce))
        );
        assert_eq!(
            g.evaluate(LIVE, 31_557_604, Fetch::Cached, MX),
            Ok(Matched(Mode::Enforce))
        );
        assert_eq!(
            g.evaluate(LIVE, 31_557_605, Fetch::Cached, MX),
            Err(RefreshRequired)
        );
    }

    #[test]
    fn generations_order_opaque_ids_and_live_ids_bind_the_entire_policy() {
        let mut cache = cache();
        let g = cache.bind(KEY).unwrap();
        assert_eq!(
            g.evaluate(LIVE, 2, fetch("z", 1, 2, TEST), MX),
            Ok(Matched(Mode::Testing))
        );
        for changed in [
            STRONG,
            NONE,
            &TEST.replace("10", "9"),
            &TEST.replace("mx.", "new."),
        ] {
            assert_eq!(
                g.evaluate(LIVE, 3, fetch("z", 2, 3, changed), MX),
                Err(ConflictingId)
            );
        }
        for (generation, at) in [(0, 3), (1, 3), (2, -1), (2, 1), (2, 4)] {
            assert_eq!(
                g.evaluate(LIVE, 3, fetch("Z", generation, at, STRONG), MX),
                Err(StaleRefresh)
            );
        }
        assert_eq!(
            g.evaluate(LIVE, 3, fetch("Z", 3, 3, STRONG), MX),
            Ok(Matched(Mode::Enforce))
        );
        assert_eq!(
            g.evaluate(LIVE, 3, fetch("A", 2, 3, STRONG), MX),
            Err(StaleRefresh)
        );
        assert_eq!(
            g.evaluate(LIVE, 4, fetch("z", 4, 4, STRONG), MX),
            Err(ConflictingId)
        );
        assert_eq!(
            g.evaluate(LIVE, 12, fetch("z", 4, 12, STRONG), MX),
            Ok(Matched(Mode::Enforce))
        );
    }

    #[test]
    fn mx_matching_is_exact_or_one_label_and_rechecked_per_attempt() {
        let mut cache = cache();
        let g = cache.bind(KEY).unwrap();
        let body = format!("{STRONG}\nmx: backup.example");
        assert_eq!(
            g.evaluate(LIVE, 1, fetch("A", 1, 1, &body), "bad.example"),
            Err(MxMismatch)
        );
        for host in ["a.PROVIDER.example.", "BACKUP.example", MX] {
            assert_eq!(
                g.evaluate(LIVE, 1, Fetch::Cached, host),
                Ok(Matched(Mode::Enforce))
            );
        }
        for host in [
            "provider.example",
            "a.b.provider.example",
            "badprovider.example",
            "a.provider.example.org",
            "a.backup.example",
        ] {
            assert_eq!(g.evaluate(LIVE, 1, Fetch::Cached, host), Err(MxMismatch));
        }
        assert_eq!(
            g.evaluate(LIVE, 11, fetch("B", 2, 11, TEST), "other.example"),
            Ok(ReportOnlyMismatch)
        );
        assert_eq!(
            g.evaluate(LIVE, 11, Fetch::Cached, "*.provider.example"),
            Err(InvalidMx)
        );
    }

    #[test]
    fn invalid_names_are_rejected_in_bindings_patterns_and_mx_even_in_testing() {
        let mut cache = cache();
        assert!(PolicyCache::new(0).is_err());
        assert!(cache
            .bind(Binding {
                tenant_id: 9,
                ..KEY
            })
            .is_err());
        let invalid = [
            "",
            ".",
            "local",
            "127.1",
            "0x7f.1",
            "0177.0.0.1",
            "2130706433",
            "192.0.2.1",
            "[2001:db8::1]",
            "2001:db8::1",
            "a.0xff",
            "a..example",
            "a.example..",
            "a-.example",
            "-a.example",
            "mx.ex_ample",
            "%61.example",
            "mx.example:25",
            "mx.example/",
            "a.*.example",
            "*.*.example",
            "*.example",
            "*.127.1",
            "*a.example",
            &format!("{}.example", "x".repeat(64)),
            &"ab.".repeat(86),
        ];
        for name in invalid {
            assert!(matches!(
                cache.bind(Binding {
                    domain: name,
                    ..KEY
                }),
                Err(InvalidBinding)
            ));
        }
        let g = cache.bind(KEY).unwrap();
        assert_eq!(
            g.evaluate(LIVE, 0, fetch("A", 1, 0, TEST), MX),
            Ok(Matched(Mode::Testing))
        );
        let mut reject = |name: &str| {
            let body = format!("{TEST}\nmx: {name}");
            assert_eq!(
                g.evaluate(LIVE, 7, fetch("B", 2, 7, &body), MX),
                Err(InvalidPolicy)
            );
            assert_eq!(g.evaluate(LIVE, 0, Fetch::Cached, name), Err(InvalidMx));
        };
        for name in invalid {
            reject(name);
        }
        for c in [
            '\0',
            '\t',
            '\r',
            '\n',
            '\x0c',
            '\x7f',
            '\u{85}',
            '\u{a0}',
            '\u{34f}',
            '\u{115f}',
            '\u{1160}',
            '\u{200b}',
            '\u{202e}',
            '\u{2066}',
            '\u{3164}',
            '\u{ffa0}',
            '\u{fe00}',
            '\u{fe0f}',
            '\u{e0100}',
            '\u{e01ef}',
        ] {
            reject(&format!("m{c}x.provider.example"));
        }
    }

    #[test]
    fn capacity_is_per_binding_and_per_tenant_and_reclaimed_at_expiry() {
        let mut cache = cache();
        let g = cache.bind(KEY).unwrap();
        for n in 0..=MAX_RETIRED_IDS {
            let id = n.to_string();
            assert_eq!(
                g.evaluate(LIVE, 0, fetch(&id, n as u64 + 1, 0, STRONG), MX),
                Ok(Matched(Mode::Enforce))
            );
        }
        assert_eq!(
            g.evaluate(LIVE, 1, fetch("more", 1000, 1, STRONG), MX),
            Err(Capacity)
        );
        assert_eq!(
            g.evaluate(LIVE, 1, Fetch::Cached, MX),
            Ok(Matched(Mode::Enforce))
        );
        for n in 1..MAX_DOMAINS_PER_TENANT {
            let domain = format!("d{n}.example");
            let binding = Binding {
                domain: &domain,
                ..KEY
            };
            let g = cache.bind(binding).unwrap();
            assert_eq!(
                g.evaluate(Live { binding, ..LIVE }, 0, fetch("0", 1, 0, TEST), MX),
                Ok(Matched(Mode::Testing))
            );
        }
        let extra = Binding {
            domain: "extra.example",
            ..KEY
        };
        assert!(matches!(cache.bind(extra), Err(Capacity)));
        assert_eq!(cache.reclaim(i64::MAX), Err(InvalidClock));
        assert_eq!(cache.reclaim(0), Err(InvalidClock));
        cache.reclaim(9).unwrap();
        assert!(matches!(cache.bind(extra), Err(Capacity)));
        let g = cache.bind(KEY).unwrap();
        assert_eq!(
            g.evaluate(LIVE, 10, fetch("more", 1000, 10, STRONG), MX),
            Ok(Matched(Mode::Enforce))
        );
        cache.reclaim(10).unwrap();
        assert_eq!(cache.guards.len(), 1);
        assert!(cache.bind(extra).is_ok());
    }

    #[test]
    fn reclaim_cannot_turn_a_delayed_response_into_a_new_first_pin() {
        let mut cache = cache();
        let g = cache.bind(KEY).unwrap();
        let short = STRONG.replace("10", "1");
        assert_eq!(
            g.evaluate(LIVE, 2, fetch("B", 2, 2, &short), MX),
            Ok(Matched(Mode::Enforce))
        );
        cache.reclaim(3).unwrap();
        assert!(cache.guards.is_empty());
        let g = cache.bind(KEY).unwrap();
        assert_eq!(
            g.evaluate(LIVE, 3, fetch("A", 1, 1, TEST), MX),
            Err(StaleRefresh)
        );
        assert_eq!(g.evaluate(LIVE, 3, Fetch::Cached, MX), Err(RefreshRequired));
        assert_eq!(
            g.evaluate(LIVE, 3, fetch("C", 3, 3, TEST), MX),
            Ok(Matched(Mode::Testing))
        );
    }

    #[test]
    fn diagnostics_carry_no_destination_policy_id_or_mx() {
        let mut cache = cache();
        let g = cache.bind(KEY).unwrap();
        let result = g.evaluate(LIVE, 1, fetch("privateId", 1, 1, STRONG), "private.example");
        assert_eq!(format!("{result:?}"), "Err(MxMismatch)");
        assert_eq!(
            format!("{:?}", g.evaluate(LIVE, 1, Fetch::Cached, MX)),
            "Ok(Matched(Enforce))"
        );
    }
}
