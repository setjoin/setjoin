//! One DKIM alignment penalty per resolved recipient delivery. Keep a single
//! serialized guard per tenant. Admit before verification, then supply the
//! complete local verifier results and live tenant policy. Never trust inbound
//! Authentication-Results. A denial stops scoring, including on retries.
//!
//! Replay protection here is process-local. The host owns durable claims,
//! stable delivery identities, and enforcement of independent DMARC/SPF and
//! scanner dispositions. Alignment alone cannot authorize delivery.
#![forbid(unsafe_code)]

pub use crate::spf_dmarc_weight_guard::MAX_WEIGHT;
use std::collections::HashMap;

// Match DKIM verification admission, counting failures and duplicates too.
pub const MAX_SIGNATURES: usize = 16;
pub const MAX_DELIVERIES_PER_TENANT: usize = 4096;
pub const MAX_DELIVERIES_PER_USER: usize = 256;
pub const WINDOW_SECONDS: i64 = 300;
const MAX_UNIX_SECONDS: i64 = 253_402_300_799;

#[derive(Clone, Copy, Debug, Eq, Ord, PartialEq, PartialOrd)]
pub enum Alignment {
    Relaxed,
    Strict,
}

/// Live receiver configuration. A successful score pins the tenant minimum
/// against downgrade. The sender's published adkim applies to one message only.
/// All three penalties must fit the inclusive local cap, even on a pass.
#[derive(Clone, Copy)]
pub struct Policy {
    pub tenant_id: i64,
    pub minimum: Alignment,
    pub max_signatures: usize,
    pub max_weight: f64,
    pub misaligned: f64,
    pub failed: f64,
    pub unsigned: f64,
}

impl Policy {
    fn validate(self, tenant_id: i64, held_floor: Alignment) -> Result<(), Denial> {
        if self.tenant_id != tenant_id
            || self.minimum < held_floor
            || !(1..=MAX_SIGNATURES).contains(&self.max_signatures)
            || !self.max_weight.is_finite()
            || self.max_weight.is_sign_negative()
            || self.max_weight > MAX_WEIGHT
            || [self.misaligned, self.failed, self.unsigned]
                .iter()
                .any(|w| !w.is_finite() || w.is_sign_negative() || *w > self.max_weight)
        {
            return Err(Denial::InvalidPolicy);
        }
        Ok(())
    }
}

/// Immutable receiver metadata, including the original arrival time in Unix
/// seconds. Never use a sender's Message-ID or refresh arrival on a retry.
#[derive(Clone, Copy, Eq, PartialEq)]
pub struct Binding {
    pub tenant_id: i64,
    pub user_id: i64,
    pub message_id: i64,
    pub received_at: i64,
}

#[derive(Clone, Copy)]
pub enum Verification {
    /// Full, locally verified signature over this message.
    Pass,
    Fail,
    /// Temporary errors, incomplete coverage or unavailable verification.
    Unknown,
}

#[derive(Clone, Copy)]
pub struct Signature<'a> {
    /// DKIM d=, never the i= identity.
    pub domain: &'a str,
    pub selector: &'a str,
    pub verification: Verification,
}

/// Independent receiver evidence for an admitted binding. Provide replay
/// observations even when the remaining evidence cannot be obtained.
#[derive(Clone, Copy)]
pub struct Evidence<'a> {
    pub binding: Binding,
    pub replayed: bool,
    pub adkim: Alignment,
    /// Parsed author domains per From field, preserving duplicates.
    pub from_headers: &'a [&'a [&'a str]],
    pub signatures: &'a [Signature<'a>],
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Finding {
    Aligned,
    Misaligned,
    Failed,
    Unsigned,
}

#[must_use]
#[derive(Debug, PartialEq)]
pub struct Decision {
    pub alignment: Alignment,
    pub finding: Finding,
    pub score: f64,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Denial {
    BindingMismatch,
    Forbidden,
    InvalidClock,
    InvalidPolicy,
    Capacity,
    Replay,
    TooManySignatures,
    InvalidFrom,
    InvalidDomain,
    UnknownOrganization,
    InvalidSelector,
    UnknownVerification,
}

/// Construct in the host with sealed principals, url 2, and a trusted Public
/// Suffix List lookup including private suffixes (e.g. psl::suffix_str).
#[macro_export]
macro_rules! spam_dkim_align_score_guard {
    ($tenant:expr, $public_suffix:expr $(,)?) => {
        $crate::dkim_align_score_guard::DkimAlignScoreGuard::with_host(
            $tenant,
            |user: &::setjoin_authz::principals::UserPrincipal, tenant_id, owner_id| {
                user.domain_id() == Some(tenant_id)
                    && user.user().get() == owner_id
                    && user.generation().0 != 0
                    && !user.is_guest()
                    && user.impersonator().is_none()
                    && user.agent_grant_id().is_none()
            },
            |name| {
                matches!(::url::Host::parse(name), Ok(::url::Host::Domain(host)) if host == name)
            },
            $public_suffix,
        )
    };
}

struct Slot {
    received_at: i64,
    expires_at: i64,
    spent: bool,
}

pub struct DkimAlignScoreGuard<User> {
    tenant_id: i64,
    require_direct_user: fn(&User, i64, i64) -> bool,
    is_domain: fn(&str) -> bool,
    public_suffix: fn(&str) -> Option<&str>,
    slots: HashMap<(i64, i64), Slot>,
    held_floor: Alignment,
    last_now: i64,
}

impl<User> DkimAlignScoreGuard<User> {
    /// Trusted adapters for the host macro. Never select them from a request.
    #[doc(hidden)]
    pub fn with_host(
        tenant_id: i64,
        require_direct_user: fn(&User, i64, i64) -> bool,
        is_domain: fn(&str) -> bool,
        public_suffix: fn(&str) -> Option<&str>,
    ) -> Result<Self, Denial> {
        if tenant_id <= 0 {
            return Err(Denial::BindingMismatch);
        }
        Ok(Self {
            tenant_id,
            require_direct_user,
            is_domain,
            public_suffix,
            slots: HashMap::new(),
            held_floor: Alignment::Relaxed,
            last_now: 0,
        })
    }

    fn check_time(&self, now: i64) -> Result<(), Denial> {
        if !(self.last_now..=MAX_UNIX_SECONDS).contains(&now) {
            return Err(Denial::InvalidClock);
        }
        Ok(())
    }

    /// Reserve a slot before accepting any verifier evidence. A spent slot
    /// stays occupied until the original delivery is too old to admit again.
    pub fn admit(&mut self, user: &User, binding: Binding, now: i64) -> Result<(), Denial> {
        if binding.tenant_id != self.tenant_id || binding.user_id <= 0 || binding.message_id <= 0 {
            return Err(Denial::BindingMismatch);
        }
        if !(self.require_direct_user)(user, self.tenant_id, binding.user_id) {
            return Err(Denial::Forbidden);
        }
        self.check_time(now)?;
        let expires_at = binding
            .received_at
            .checked_add(WINDOW_SECONDS)
            .filter(|&end| (0..=now).contains(&binding.received_at) && now < end)
            .ok_or(Denial::InvalidClock)?;
        let key = (binding.user_id, binding.message_id);
        if self.slots.contains_key(&key) {
            return Err(Denial::Replay);
        }
        let active = self.slots.iter().filter(|(_, slot)| slot.expires_at > now);
        if self.slots.len() >= MAX_DELIVERIES_PER_TENANT
            && active.clone().count() >= MAX_DELIVERIES_PER_TENANT
        {
            return Err(Denial::Capacity);
        }
        if self.slots.len() >= MAX_DELIVERIES_PER_USER
            && active
                .filter(|((owner, _), _)| *owner == binding.user_id)
                .count()
                >= MAX_DELIVERIES_PER_USER
        {
            return Err(Denial::Capacity);
        }
        self.slots.try_reserve(1).map_err(|_| Denial::Capacity)?;
        // Only reclaim when committing the corresponding clock advance.
        self.slots.retain(|_, slot| slot.expires_at > now);
        self.slots.insert(
            key,
            Slot {
                received_at: binding.received_at,
                expires_at,
                spent: false,
            },
        );
        self.last_now = now;
        Ok(())
    }

    /// Matching replay evidence is terminal even without a valid clock,
    /// actor or policy. Never inspect another binding's latch.
    pub fn observe(&mut self, target: Binding, live: Evidence<'_>) -> Result<(), Denial> {
        if target.tenant_id != self.tenant_id || target != live.binding {
            return Err(Denial::BindingMismatch);
        }
        let slot = self
            .slots
            .get_mut(&(target.user_id, target.message_id))
            .filter(|s| s.received_at == target.received_at)
            .ok_or(Denial::BindingMismatch)?;
        if live.replayed {
            slot.spent = true;
        }
        if slot.spent {
            return Err(Denial::Replay);
        }
        Ok(())
    }

    pub fn evaluate(
        &mut self,
        user: &User,
        target: Binding,
        live: Evidence<'_>,
        policy: Policy,
        now: i64,
    ) -> Result<Decision, Denial> {
        self.observe(target, live)?;
        if !(self.require_direct_user)(user, self.tenant_id, target.user_id) {
            return Err(Denial::Forbidden);
        }
        self.check_time(now)?;
        policy.validate(self.tenant_id, self.held_floor)?;
        let slot = self
            .slots
            .get_mut(&(target.user_id, target.message_id))
            .ok_or(Denial::BindingMismatch)?;
        if now >= slot.expires_at {
            return Err(Denial::InvalidClock);
        }
        let decision = score(live, policy, self.is_domain, self.public_suffix)?;
        slot.spent = true;
        self.held_floor = policy.minimum;
        self.last_now = now;
        Ok(decision)
    }
}

fn valid_label(label: &str) -> bool {
    (1..=63).contains(&label.len())
        && !label.starts_with('-')
        && !label.ends_with('-')
        && label
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'-')
}

fn domain(raw: &str, is_domain: fn(&str) -> bool) -> Result<String, Denial> {
    let name = raw.strip_suffix('.').unwrap_or(raw);
    // ASCII DNS labels only, before URL parsing can strip controls, map
    // Unicode or decode escapes. IDNs must arrive as validated A-labels.
    if name.len() > 253 || !name.contains('.') || !name.split('.').all(valid_label) {
        return Err(Denial::InvalidDomain);
    }
    let mut canonical = String::new();
    canonical
        .try_reserve(name.len())
        .map_err(|_| Denial::Capacity)?;
    canonical.push_str(name);
    canonical.make_ascii_lowercase();
    if !is_domain(&canonical) {
        return Err(Denial::InvalidDomain);
    }
    Ok(canonical)
}

// Take exactly one label before the prevailing suffix. Reject bare public
// suffixes, partial-label matches and unavailable PSL results.
fn organization(name: &str, lookup: fn(&str) -> Option<&str>) -> Result<&str, Denial> {
    let suffix = lookup(name).ok_or(Denial::UnknownOrganization)?;
    let prefix = name
        .strip_suffix(suffix)
        .and_then(|s| s.strip_suffix('.'))
        .ok_or(Denial::UnknownOrganization)?;
    match prefix.rsplit_once('.') {
        Some((parent, _)) => name
            .strip_prefix(parent)
            .and_then(|s| s.strip_prefix('.'))
            .ok_or(Denial::UnknownOrganization),
        None => Ok(name),
    }
}

fn score(
    live: Evidence<'_>,
    policy: Policy,
    is_domain: fn(&str) -> bool,
    public_suffix: fn(&str) -> Option<&str>,
) -> Result<Decision, Denial> {
    if live.signatures.len() > policy.max_signatures {
        return Err(Denial::TooManySignatures);
    }
    let &[&[author]] = live.from_headers else {
        return Err(Denial::InvalidFrom);
    };
    let from = domain(author, is_domain)?;
    let org = organization(&from, public_suffix)?;
    let alignment = policy.minimum.max(live.adkim);
    let mut finding = if live.signatures.is_empty() {
        Finding::Unsigned
    } else {
        Finding::Failed
    };
    for signature in live.signatures {
        let signer = domain(signature.domain, is_domain)?;
        let selector = signature.selector;
        if selector
            .len()
            .checked_add("._domainkey.".len())
            .and_then(|n| n.checked_add(signer.len()))
            .is_none_or(|n| n > 253)
            || !selector.split('.').all(valid_label)
        {
            return Err(Denial::InvalidSelector);
        }
        match signature.verification {
            Verification::Unknown => return Err(Denial::UnknownVerification),
            Verification::Fail => continue,
            Verification::Pass => {}
        }
        let aligned = match alignment {
            Alignment::Strict => signer == from,
            Alignment::Relaxed => organization(&signer, public_suffix)? == org,
        };
        // Validate the entire tail after a pass. Multiple signatures can
        // neither multiply the penalty nor undo an aligned pass.
        if aligned {
            finding = Finding::Aligned;
        } else if finding != Finding::Aligned {
            finding = Finding::Misaligned;
        }
    }
    let score = match finding {
        Finding::Aligned => 0.0,
        Finding::Misaligned => policy.misaligned,
        Finding::Failed => policy.failed,
        Finding::Unsigned => policy.unsigned,
    };
    Ok(Decision {
        alignment,
        finding,
        score,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use Alignment::{Relaxed, Strict};
    use Denial::*;

    const TARGET: Binding = Binding {
        tenant_id: 7,
        user_id: 20,
        message_id: 1,
        received_at: 10,
    };
    const NEXT: Binding = Binding {
        message_id: 2,
        ..TARGET
    };
    const POLICY: Policy = Policy {
        tenant_id: 7,
        minimum: Relaxed,
        max_signatures: MAX_SIGNATURES,
        max_weight: MAX_WEIGHT,
        misaligned: 3.0,
        failed: 6.0,
        unsigned: 1.0,
    };
    const PASS: Signature<'static> = Signature {
        domain: "news.example.co.uk",
        selector: "s1.key",
        verification: Verification::Pass,
    };
    const OTHER: Signature<'static> = Signature {
        domain: "other.co.uk",
        ..PASS
    };
    const FAIL: Signature<'static> = Signature {
        verification: Verification::Fail,
        ..PASS
    };
    const LIVE: Evidence<'static> = Evidence {
        binding: TARGET,
        replayed: false,
        adkim: Relaxed,
        from_headers: &[&["News.Example.CO.UK."]],
        signatures: &[PASS],
    };

    // Stand-ins for host-owned sealed identity, URL parser and PSL.
    type Guard = DkimAlignScoreGuard<i64>;
    fn suffix(name: &str) -> Option<&str> {
        ["co.uk", "private.test", "test"]
            .into_iter()
            .find(|s| name.ends_with(s))
    }

    fn guard() -> Result<Guard, Denial> {
        Guard::with_host(
            TARGET.tenant_id,
            |user, _, owner| *user == owner,
            |name| !name.contains("xn--a.") && name.ends_with(|c: char| c.is_ascii_alphabetic()),
            suffix,
        )
    }

    fn admitted() -> Result<Guard, Denial> {
        let mut guard = guard()?;
        guard.admit(&TARGET.user_id, TARGET, 10)?;
        Ok(guard)
    }

    fn evaluate(live: Evidence<'_>) -> Result<Decision, Denial> {
        admitted()?.evaluate(&TARGET.user_id, TARGET, live, POLICY, 10)
    }

    #[test]
    fn strict_compares_dns_names_relaxed_uses_registrable_domains() -> Result<(), Denial> {
        for (author, signer, strict, relaxed) in [
            ("News.Example.co.uk.", "NEWS.example.co.UK", true, true),
            ("news.example.co.uk", "example.co.uk", false, true),
            ("news.example.co.uk", "a.b.example.co.uk", false, true),
            ("example.co.uk", "notexample.co.uk", false, false),
            ("example.co.uk", "example.co.uk.other.test", false, false),
            ("a.private.test", "b.private.test", false, false),
        ] {
            for (adkim, aligned) in [(Strict, strict), (Relaxed, relaxed)] {
                let decision = evaluate(Evidence {
                    adkim,
                    from_headers: &[&[author]],
                    signatures: &[Signature {
                        domain: signer,
                        ..PASS
                    }],
                    ..LIVE
                })?;
                assert_eq!(decision.alignment, adkim);
                assert_eq!(decision.finding == Finding::Aligned, aligned);
                assert_eq!(
                    decision.score,
                    if aligned { 0.0 } else { POLICY.misaligned }
                );
            }
        }
        for author in [
            "co.uk",
            "private.test",
            "unknown.invalid",
            "example.notco.uk",
        ] {
            assert_eq!(
                evaluate(Evidence {
                    from_headers: &[&[author]],
                    ..LIVE
                }),
                Err(UnknownOrganization)
            );
        }
        assert_eq!(
            evaluate(Evidence {
                signatures: &[Signature {
                    domain: "co.uk",
                    ..PASS
                }],
                ..LIVE
            }),
            Err(UnknownOrganization)
        );
        Ok(())
    }

    #[test]
    fn only_verified_passes_align_and_duplicates_never_stack() -> Result<(), Denial> {
        for (signatures, finding, score) in [
            (&[][..], Finding::Unsigned, 1.0),
            (&[FAIL, FAIL], Finding::Failed, 6.0),
            (&[OTHER, FAIL, OTHER], Finding::Misaligned, 3.0),
            (&[OTHER, PASS, FAIL], Finding::Aligned, 0.0),
            (&[PASS, OTHER, FAIL], Finding::Aligned, 0.0),
            (&[OTHER; MAX_SIGNATURES], Finding::Misaligned, 3.0),
        ] {
            assert_eq!(
                evaluate(Evidence { signatures, ..LIVE })?,
                Decision {
                    alignment: Relaxed,
                    finding,
                    score
                }
            );
        }
        assert_eq!(
            evaluate(Evidence {
                signatures: &[FAIL; MAX_SIGNATURES + 1],
                ..LIVE
            }),
            Err(TooManySignatures)
        );
        let mut guard = admitted()?;
        let limit = Policy {
            max_signatures: 1,
            ..POLICY
        };
        for tail in [PASS, FAIL] {
            let live = Evidence {
                signatures: &[PASS, tail],
                ..LIVE
            };
            assert_eq!(
                guard.evaluate(&20, TARGET, live, limit, 10),
                Err(TooManySignatures)
            );
        }
        let unknown = Signature {
            verification: Verification::Unknown,
            ..PASS
        };
        assert_eq!(
            evaluate(Evidence {
                signatures: &[PASS, unknown],
                ..LIVE
            }),
            Err(UnknownVerification)
        );
        Ok(())
    }

    #[test]
    fn invalid_or_ambiguous_evidence_never_hides_behind_a_pass() {
        for from_headers in [
            &[][..],
            &[&[][..]],
            &[&["a.test", "b.test"]],
            &[&["a.test"], &["a.test"]],
        ] {
            assert_eq!(
                evaluate(Evidence {
                    from_headers,
                    ..LIVE
                }),
                Err(InvalidFrom)
            );
        }
        for domain in [
            "",
            "localhost",
            "a..test",
            "-x.test",
            "x-.test",
            "x.test..",
            "a_b.test",
            "a%2eb.test",
            "user@a.test",
            "xn--a.test",
            "127.0.0.1",
            "127.1",
            "0177.0.0.1",
            "0x7f.0.0.1",
            "0x7f.0x1",
            "2130706433",
            "[::1]",
            "::1",
            &format!("{}.test", "x".repeat(64)),
            &"a.".repeat(128),
        ] {
            assert_eq!(
                evaluate(Evidence {
                    from_headers: &[&[domain]],
                    ..LIVE
                }),
                Err(InvalidDomain)
            );
            let bad = Signature { domain, ..FAIL };
            assert_eq!(
                evaluate(Evidence {
                    signatures: &[PASS, bad],
                    ..LIVE
                }),
                Err(InvalidDomain)
            );
        }
        for selector in [
            "",
            ".",
            "a..b",
            "x-",
            "_key",
            &"s".repeat(64),
            &"s.".repeat(120),
        ] {
            let bad = Signature { selector, ..PASS };
            assert_eq!(
                evaluate(Evidence {
                    signatures: &[PASS, bad],
                    ..LIVE
                }),
                Err(InvalidSelector)
            );
        }
    }

    #[test]
    fn reject_invisible_input_before_normalization() {
        for c in [
            '\0',
            '\t',
            '\r',
            '\n',
            '\u{c}',
            '\u{7f}',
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
            '\u{feff}',
            '\u{e0100}',
            '\u{e01ef}',
        ] {
            let field = format!("a{c}b.test");
            assert_eq!(
                evaluate(Evidence {
                    from_headers: &[&[&field]],
                    ..LIVE
                }),
                Err(InvalidDomain)
            );
            let signer = Signature {
                domain: &field,
                ..PASS
            };
            let key = Signature {
                selector: &field,
                ..PASS
            };
            assert_eq!(
                evaluate(Evidence {
                    signatures: &[signer],
                    ..LIVE
                }),
                Err(InvalidDomain)
            );
            assert_eq!(
                evaluate(Evidence {
                    signatures: &[key],
                    ..LIVE
                }),
                Err(InvalidSelector)
            );
        }
    }

    #[test]
    fn bad_policy_never_spends_a_delivery_or_moves_either_floor() -> Result<(), Denial> {
        let mut guard = admitted()?;
        let strict = Policy {
            minimum: Strict,
            ..POLICY
        };
        for bad in [
            f64::NAN,
            f64::INFINITY,
            f64::NEG_INFINITY,
            -0.0,
            -f64::MIN_POSITIVE,
            MAX_WEIGHT.next_up(),
            f64::MAX,
        ] {
            for policy in [
                Policy {
                    max_weight: bad,
                    ..strict
                },
                Policy {
                    misaligned: bad,
                    ..strict
                },
                Policy {
                    failed: bad,
                    ..strict
                },
                Policy {
                    unsigned: bad,
                    ..strict
                },
            ] {
                // All weights must validate, including those unused by a pass.
                assert_eq!(
                    guard.evaluate(&20, TARGET, LIVE, policy, 90),
                    Err(InvalidPolicy)
                );
            }
        }
        for policy in [
            Policy {
                tenant_id: 8,
                ..strict
            },
            Policy {
                max_weight: POLICY.failed.next_down(),
                ..strict
            },
            Policy {
                max_signatures: 0,
                ..strict
            },
            Policy {
                max_signatures: MAX_SIGNATURES + 1,
                ..strict
            },
        ] {
            assert_eq!(
                guard.evaluate(&20, TARGET, LIVE, policy, 90),
                Err(InvalidPolicy)
            );
        }
        assert_eq!((guard.held_floor, guard.last_now), (Relaxed, 10));
        let at_cap = Policy {
            misaligned: MAX_WEIGHT,
            unsigned: 0.0,
            ..POLICY
        };
        let live = Evidence {
            signatures: &[OTHER],
            ..LIVE
        };
        assert_eq!(
            guard.evaluate(&20, TARGET, live, at_cap, 11)?.score,
            MAX_WEIGHT
        );
        Ok(())
    }

    #[test]
    fn only_receiver_policy_tightens_the_tenant_floor() -> Result<(), Denial> {
        let mut guard = admitted()?;
        let sibling = Signature {
            domain: "other.example.co.uk",
            ..PASS
        };
        let live = Evidence {
            adkim: Strict,
            signatures: &[sibling],
            ..LIVE
        };
        assert_eq!(
            guard.evaluate(&20, TARGET, live, POLICY, 10)?.finding,
            Finding::Misaligned
        );
        assert_eq!(guard.held_floor, Relaxed);
        guard.admit(&20, NEXT, 11)?;
        let strict = Policy {
            minimum: Strict,
            ..POLICY
        };
        let live = Evidence {
            binding: NEXT,
            adkim: Relaxed,
            ..live
        };
        assert_eq!(
            guard.evaluate(&20, NEXT, live, strict, 11)?.finding,
            Finding::Misaligned
        );
        let third = Binding {
            message_id: 3,
            ..TARGET
        };
        guard.admit(&20, third, 11)?;
        let live = Evidence {
            binding: third,
            ..live
        };
        assert_eq!(
            guard.evaluate(&20, third, live, POLICY, 12),
            Err(InvalidPolicy)
        );
        assert_eq!(
            guard.evaluate(&20, third, live, strict, 11)?.alignment,
            Strict
        );
        Ok(())
    }

    #[test]
    fn replay_is_terminal_only_for_the_matching_delivery() -> Result<(), Denial> {
        let mut guard = admitted()?;
        guard.admit(&20, NEXT, 10)?;
        let replay = Evidence {
            replayed: true,
            ..LIVE
        };
        for target in [
            NEXT,
            Binding {
                tenant_id: 8,
                ..TARGET
            },
            Binding {
                user_id: 21,
                ..TARGET
            },
            Binding {
                received_at: 11,
                ..TARGET
            },
        ] {
            assert_eq!(guard.observe(target, replay), Err(BindingMismatch));
        }
        guard.observe(TARGET, LIVE)?;
        let bad = Policy {
            failed: f64::NAN,
            ..POLICY
        };
        assert_eq!(guard.evaluate(&21, TARGET, replay, bad, -1), Err(Replay));
        assert_eq!(
            guard.evaluate(&20, TARGET, LIVE, POLICY, i64::MAX),
            Err(Replay)
        );
        assert_eq!(guard.observe(NEXT, LIVE), Err(BindingMismatch));
        let next = Evidence {
            binding: NEXT,
            signatures: &[],
            ..LIVE
        };
        assert_eq!(guard.evaluate(&20, NEXT, next, POLICY, 10)?.score, 1.0);
        assert_eq!(guard.evaluate(&20, NEXT, next, POLICY, 10), Err(Replay));
        assert_eq!(guard.admit(&20, NEXT, 10), Err(Replay));
        assert_eq!(guard.last_now, 10);
        Ok(())
    }

    #[test]
    fn invalid_scope_clock_and_evidence_do_not_advance_state() -> Result<(), Denial> {
        let mut guard = admitted()?;
        for target in [
            Binding {
                tenant_id: 8,
                ..NEXT
            },
            Binding { user_id: 0, ..NEXT },
            Binding {
                message_id: 0,
                ..NEXT
            },
        ] {
            assert_eq!(
                guard.admit(&target.user_id, target, 10),
                Err(BindingMismatch)
            );
        }
        for received_at in [-1, 11, i64::MAX] {
            assert_eq!(
                guard.admit(
                    &20,
                    Binding {
                        received_at,
                        ..NEXT
                    },
                    10
                ),
                Err(InvalidClock)
            );
        }
        assert_eq!(guard.admit(&21, NEXT, 10), Err(Forbidden));
        assert_eq!(
            guard.evaluate(&21, TARGET, LIVE, POLICY, 11),
            Err(Forbidden)
        );
        let strict = Policy {
            minimum: Strict,
            ..POLICY
        };
        for now in [-1, 9, 10 + WINDOW_SECONDS, i64::MAX] {
            assert_eq!(
                guard.evaluate(&20, TARGET, LIVE, strict, now),
                Err(InvalidClock)
            );
        }
        let malformed = Evidence {
            from_headers: &[],
            ..LIVE
        };
        assert_eq!(
            guard.evaluate(&20, TARGET, malformed, strict, 15),
            Err(InvalidFrom)
        );
        assert_eq!((guard.last_now, guard.held_floor), (10, Relaxed));
        assert_eq!(guard.slots.len(), 1);
        assert_eq!(
            guard.evaluate(&20, TARGET, LIVE, POLICY, 10)?.finding,
            Finding::Aligned
        );
        Ok(())
    }

    #[test]
    fn user_capacity_is_isolated_and_expiry_cannot_resurrect_claims() -> Result<(), Denial> {
        let mut guard = guard()?;
        for message_id in 1..=i64::try_from(MAX_DELIVERIES_PER_USER).unwrap() {
            let target = Binding {
                message_id,
                ..TARGET
            };
            guard.admit(&20, target, 10)?;
            let live = Evidence {
                binding: target,
                replayed: true,
                ..LIVE
            };
            assert_eq!(guard.observe(target, live), Err(Replay));
        }
        let full = Binding {
            message_id: 500,
            ..TARGET
        };
        assert_eq!(guard.admit(&20, full, 11), Err(Capacity));
        let other = Binding {
            user_id: 21,
            ..TARGET
        };
        guard.admit(&21, other, 11)?;
        let decision = guard.evaluate(
            &21,
            other,
            Evidence {
                binding: other,
                ..LIVE
            },
            POLICY,
            11,
        )?;
        assert_eq!(decision.finding, Finding::Aligned);
        let end = 10 + WINDOW_SECONDS;
        guard.admit(
            &20,
            Binding {
                received_at: end,
                ..full
            },
            end,
        )?;
        assert_eq!(guard.slots.len(), 1);
        assert_eq!(guard.admit(&20, TARGET, end), Err(InvalidClock));
        assert_eq!(guard.admit(&20, TARGET, 10), Err(InvalidClock));
        assert_eq!(guard.observe(TARGET, LIVE), Err(BindingMismatch));
        Ok(())
    }

    #[test]
    fn tenant_limit_holds_until_the_exclusive_deadline() -> Result<(), Denial> {
        let mut guard = guard()?;
        for user_id in 1..=i64::try_from(MAX_DELIVERIES_PER_TENANT).unwrap() {
            guard.admit(&user_id, Binding { user_id, ..TARGET }, 10)?;
        }
        let end = 10 + WINDOW_SECONDS;
        let fresh = Binding {
            received_at: end - 1,
            ..NEXT
        };
        assert_eq!(guard.admit(&20, fresh, end - 1), Err(Capacity));
        assert_eq!(guard.last_now, 10);
        // No allocation is required to fence an existing slot at capacity.
        assert_eq!(
            guard.observe(
                TARGET,
                Evidence {
                    replayed: true,
                    ..LIVE
                }
            ),
            Err(Replay)
        );
        assert_eq!(guard.observe(TARGET, LIVE), Err(Replay));
        guard.admit(&20, fresh, end)?;
        assert_eq!(guard.slots.len(), 1);
        Ok(())
    }

    #[test]
    fn diagnostics_reveal_only_categories_and_points() -> Result<(), Denial> {
        let invalid = Signature {
            selector: "private selector",
            ..PASS
        };
        let error = evaluate(Evidence {
            signatures: &[invalid],
            ..LIVE
        })
        .unwrap_err();
        assert_eq!(format!("{error:?}"), "InvalidSelector");
        assert_eq!(
            format!("{:?}", evaluate(LIVE)?),
            "Decision { alignment: Relaxed, finding: Aligned, score: 0.0 }"
        );
        Ok(())
    }
}
