//! Admission for one SPF evaluation over already expanded, canonical domains
//! (RFC 7208 §§4.6.4, 5.2 and 6.1). The caller selects the initial TXT policy,
//! evaluates mechanisms in order and follows redirect only after all miss.
//! Charge each reached DNS term before resolution, including cache hits.
//! The initial TXT, all, ip4, ip6 and exp do not consume the term budget.
//! Report each result and require a successful finish before using the verdict.
#![forbid(unsafe_code)]

pub use crate::spf_macro_guard::{DnsOutcome, DnsTerm, MAX_DNS_LOOKUPS, MAX_VOID_LOOKUPS};

const MAX_ADDRESSES: u8 = 10;

#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub enum PtrPolicy {
    #[default]
    Strict,
    Allow,
}

/// Terminal reasons contain no query names or resolver diagnostics.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum GuardError {
    InvalidDomain,
    PtrForbidden,
    Cycle,
    LookupLimit,
    VoidLimit,
    AddressLimit,
    InvalidPolicy,
    InvalidSequence,
    TemporaryFailure,
    Capacity,
}

impl GuardError {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::TemporaryFailure | Self::Capacity => "temperror",
            _ => "permerror",
        }
    }
}

struct Child {
    domain: String,
    via_redirect: bool,
}

#[derive(Clone, Copy)]
enum Phase {
    Ready,
    Pending(DnsTerm),
    Addresses(u8),
    PendingAddress(u8),
    Redirected,
    Failed(GuardError),
}

/// One shared budget for the root and all descendants. Each active child
/// costs one term, so even a chain of distinct domains has bounded depth.
pub struct SpfEvalGuard {
    root: String,
    policy: PtrPolicy,
    path: Vec<Child>,
    lookups: u8,
    voids: u8,
    phase: Phase,
}

// An SPF DNS operand can use labels such as _spf. Envelope domains and
// MX/PTR address targets must instead be hostnames, as in spf_macro_guard.
fn dns_name(name: &str) -> Result<String, GuardError> {
    if name.len() > 253
        || !matches!(name.rsplit_once('.'), Some((_, tld)) if !tld.starts_with('_'))
        || !name.split('.').all(|label| {
            if label.len() > 63 {
                return false;
            }
            let label = label.strip_prefix('_').unwrap_or(label);
            !label.is_empty()
                && !label.starts_with('-')
                && !label.ends_with('-')
                && label
                    .bytes()
                    .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-')
        })
    {
        return Err(GuardError::InvalidDomain);
    }
    match url::Host::parse(name) {
        Ok(url::Host::Domain(host)) if host == name => Ok(host),
        _ => Err(GuardError::InvalidDomain),
    }
}

fn hostname(name: &str) -> Result<String, GuardError> {
    let host = dns_name(name)?;
    if host.contains('_') {
        return Err(GuardError::InvalidDomain);
    }
    Ok(host)
}

impl SpfEvalGuard {
    /// Require lower-case ASCII host labels without a trailing root dot.
    pub fn new(root: &str, policy: PtrPolicy) -> Result<Self, GuardError> {
        Ok(Self {
            root: hostname(root)?,
            policy,
            path: Vec::new(),
            lookups: 0,
            voids: 0,
            phase: Phase::Ready,
        })
    }

    pub fn dns_lookups(&self) -> u8 {
        self.lookups
    }

    pub fn void_lookups(&self) -> u8 {
        self.voids
    }

    fn fail(&mut self, error: GuardError) -> Result<(), GuardError> {
        if let Phase::Failed(first) = self.phase {
            return Err(first);
        }
        self.phase = Phase::Failed(error);
        Err(error)
    }

    /// Submit the absolute target, or the comparison domain for PTR.
    /// Reserve a child on the active path before its TXT lookup. No further
    /// traversal is possible until the caller reports a usable policy.
    pub fn begin_lookup(&mut self, term: DnsTerm, target: &str) -> Result<(), GuardError> {
        if !matches!(self.phase, Phase::Ready | Phase::Addresses(_)) {
            return self.fail(GuardError::InvalidSequence);
        }
        if term == DnsTerm::Ptr && self.policy == PtrPolicy::Strict {
            return self.fail(GuardError::PtrForbidden);
        }
        let Some(next) = self
            .lookups
            .checked_add(1)
            .filter(|&n| n <= MAX_DNS_LOOKUPS)
        else {
            return self.fail(GuardError::LookupLimit);
        };
        let target = dns_name(target).inspect_err(|&e| self.phase = Phase::Failed(e))?;
        if matches!(term, DnsTerm::Include | DnsTerm::Redirect) {
            if target == self.root || self.path.iter().any(|child| child.domain == target) {
                return self.fail(GuardError::Cycle);
            }
            if self.path.try_reserve(1).is_err() {
                return self.fail(GuardError::Capacity);
            }
            self.path.push(Child {
                domain: target,
                via_redirect: term == DnsTerm::Redirect,
            });
        }
        self.lookups = next;
        self.phase = Phase::Pending(term);
        Ok(())
    }

    /// An MX or permitted PTR address query costs no additional term.
    /// Its result still counts against the evaluation-wide void limit.
    pub fn begin_address(&mut self, host: &str) -> Result<(), GuardError> {
        let Phase::Addresses(left) = self.phase else {
            return self.fail(GuardError::InvalidSequence);
        };
        let Some(next) = left.checked_sub(1) else {
            return self.fail(GuardError::AddressLimit);
        };
        hostname(host).inspect_err(|&e| self.phase = Phase::Failed(e))?;
        self.phase = Phase::PendingAddress(next);
        Ok(())
    }

    /// For include and redirect, Answer means exactly one usable SPF policy.
    /// A missing child is terminal even within the void allowance.
    pub fn record_result(&mut self, outcome: DnsOutcome) -> Result<(), GuardError> {
        if !matches!(self.phase, Phase::Pending(_) | Phase::PendingAddress(_)) {
            return self.fail(GuardError::InvalidSequence);
        }
        match outcome {
            DnsOutcome::TemporaryFailure => return self.fail(GuardError::TemporaryFailure),
            DnsOutcome::InvalidPolicy => return self.fail(GuardError::InvalidPolicy),
            DnsOutcome::NxDomain | DnsOutcome::NoData => {
                let Some(next) = self.voids.checked_add(1).filter(|&n| n <= MAX_VOID_LOOKUPS)
                else {
                    return self.fail(GuardError::VoidLimit);
                };
                self.voids = next;
                if matches!(
                    self.phase,
                    Phase::Pending(DnsTerm::Include | DnsTerm::Redirect)
                ) {
                    return self.fail(GuardError::InvalidPolicy);
                }
            }
            DnsOutcome::Answer => {}
        }
        self.phase = match self.phase {
            Phase::Pending(DnsTerm::Mx | DnsTerm::Ptr) if outcome == DnsOutcome::Answer => {
                Phase::Addresses(MAX_ADDRESSES)
            }
            Phase::PendingAddress(left) => Phase::Addresses(left),
            _ => Phase::Ready,
        };
        Ok(())
    }

    /// Return from one child. A redirect supplies its parent's final result.
    /// Only a completed include can resume evaluation of sibling terms.
    pub fn leave_policy(&mut self) -> Result<(), GuardError> {
        if !matches!(
            self.phase,
            Phase::Ready | Phase::Addresses(_) | Phase::Redirected
        ) {
            return self.fail(GuardError::InvalidSequence);
        }
        let Some(child) = self.path.pop() else {
            return self.fail(GuardError::InvalidSequence);
        };
        self.phase = if child.via_redirect {
            Phase::Redirected
        } else {
            Phase::Ready
        };
        Ok(())
    }

    pub fn finish(self) -> Result<(), GuardError> {
        match self.phase {
            Phase::Failed(error) => Err(error),
            Phase::Ready | Phase::Addresses(_) | Phase::Redirected if self.path.is_empty() => {
                Ok(())
            }
            _ => Err(GuardError::InvalidSequence),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use DnsOutcome::{Answer, NoData, NxDomain};
    use DnsTerm::{Exists, Include, Mx, Ptr, Redirect, A};

    const ROOT: &str = "example.org";
    const CHILD: &str = "child.example.org";

    fn guard() -> Result<SpfEvalGuard, GuardError> {
        SpfEvalGuard::new(ROOT, PtrPolicy::default())
    }

    #[test]
    fn ten_nested_terms_can_finish_but_an_eleventh_cannot_start() -> Result<(), GuardError> {
        for term in [Include, Redirect] {
            for overflow in [false, true] {
                let mut g = guard()?;
                assert_eq!(g.dns_lookups(), 0);
                for n in 0..10 {
                    g.begin_lookup(term, &format!("p{n}.example.org"))?;
                    g.record_result(Answer)?;
                }
                if overflow {
                    assert_eq!(g.begin_lookup(term, CHILD), Err(GuardError::LookupLimit));
                    assert_eq!(g.dns_lookups(), 10);
                    assert_eq!(g.finish(), Err(GuardError::LookupLimit));
                } else {
                    for _ in 0..10 {
                        g.leave_policy()?;
                    }
                    g.finish()?;
                }
            }
        }
        Ok(())
    }

    #[test]
    fn both_edges_reject_self_root_and_active_ancestor_cycles() -> Result<(), GuardError> {
        for term in [Include, Redirect] {
            assert_eq!(guard()?.begin_lookup(term, ROOT), Err(GuardError::Cycle));
            for target in [ROOT, CHILD, "other.example.org"] {
                let mut g = guard()?;
                g.begin_lookup(Include, CHILD)?;
                g.record_result(Answer)?;
                g.begin_lookup(Redirect, "other.example.org")?;
                g.record_result(Answer)?;
                assert_eq!(g.begin_lookup(term, target), Err(GuardError::Cycle));
                assert_eq!(g.dns_lookups(), 2);
                assert_eq!(g.leave_policy(), Err(GuardError::Cycle));
                assert_eq!(g.finish(), Err(GuardError::Cycle));
            }
        }
        Ok(())
    }

    #[test]
    fn completed_siblings_and_cached_names_still_spend_terms() -> Result<(), GuardError> {
        let mut g = guard()?;
        for _ in 0..5 {
            g.begin_lookup(Include, CHILD)?;
            g.record_result(Answer)?;
            g.begin_lookup(A, CHILD)?;
            g.record_result(Answer)?;
            g.leave_policy()?;
        }
        assert_eq!(g.begin_lookup(Mx, ROOT), Err(GuardError::LookupLimit));
        assert_eq!(g.dns_lookups(), 10);
        Ok(())
    }

    #[test]
    fn redirect_completes_the_parent() -> Result<(), GuardError> {
        let mut g = guard()?;
        g.begin_lookup(Redirect, CHILD)?;
        g.record_result(Answer)?;
        g.leave_policy()?;
        assert_eq!(g.begin_lookup(A, ROOT), Err(GuardError::InvalidSequence));
        assert_eq!(g.finish(), Err(GuardError::InvalidSequence));
        Ok(())
    }

    #[test]
    fn voids_span_policies_and_address_queries() -> Result<(), GuardError> {
        for overflow in [false, true] {
            let mut g = guard()?;
            g.begin_lookup(Exists, ROOT)?;
            g.record_result(NxDomain)?;
            g.begin_lookup(Include, CHILD)?;
            g.record_result(Answer)?;
            g.begin_lookup(Mx, CHILD)?;
            g.record_result(Answer)?;
            g.begin_address("mx.example.org")?;
            g.record_result(NoData)?;
            g.leave_policy()?;
            assert_eq!((g.dns_lookups(), g.void_lookups()), (3, 2));
            if overflow {
                g.begin_lookup(A, ROOT)?;
                assert_eq!(g.record_result(NxDomain), Err(GuardError::VoidLimit));
                assert_eq!(g.void_lookups(), 2);
                assert_eq!(g.begin_lookup(A, ROOT), Err(GuardError::VoidLimit));
                assert_eq!(g.finish(), Err(GuardError::VoidLimit));
            } else {
                g.finish()?;
            }
        }
        Ok(())
    }

    #[test]
    fn ptr_requires_opt_in_and_address_caps_are_per_term() -> Result<(), GuardError> {
        let mut strict = guard()?;
        assert_eq!(
            strict.begin_lookup(Ptr, ROOT),
            Err(GuardError::PtrForbidden)
        );
        assert_eq!(strict.dns_lookups(), 0);
        assert_eq!(strict.finish(), Err(GuardError::PtrForbidden));

        let mut g = SpfEvalGuard::new(ROOT, PtrPolicy::Allow)?;
        for term in [Ptr, Mx] {
            g.begin_lookup(term, ROOT)?;
            g.record_result(Answer)?;
            for _ in 0..10 {
                g.begin_address(CHILD)?;
                g.record_result(Answer)?;
            }
        }
        assert_eq!(g.dns_lookups(), 2);
        assert_eq!(g.begin_address(CHILD), Err(GuardError::AddressLimit));
        Ok(())
    }

    #[test]
    fn spf_owner_names_are_cycle_checked_but_cannot_be_hosts() -> Result<(), GuardError> {
        let owner = "_spf.example.org";
        let mut g = guard()?;
        g.begin_lookup(Include, owner)?;
        g.record_result(Answer)?;
        assert_eq!(g.begin_lookup(Redirect, owner), Err(GuardError::Cycle));
        assert_eq!(
            SpfEvalGuard::new(owner, PtrPolicy::Strict).err(),
            Some(GuardError::InvalidDomain)
        );
        let mut mx = guard()?;
        mx.begin_lookup(Mx, ROOT)?;
        mx.record_result(Answer)?;
        assert_eq!(mx.begin_address(owner), Err(GuardError::InvalidDomain));
        Ok(())
    }

    #[test]
    fn canonical_domains_are_required_before_admission() -> Result<(), GuardError> {
        let label = "a".repeat(63);
        let longest = format!("{label}.{label}.{label}.{}", "b".repeat(61));
        SpfEvalGuard::new(&longest, PtrPolicy::Strict)?.finish()?;
        guard()?.begin_lookup(Include, "xn--bcher-kva.example")?;
        for name in [
            "",
            "single",
            "Example.org",
            "example.org.",
            ".example.org",
            "a..org",
            "-a.org",
            "a-.org",
            "a_b.org",
            "a._org",
            "_.example.org",
            &format!("_{label}.org"),
            "a%2eexample.org",
            "a@b.org",
            "a.org:53",
            "a.org/path",
            "a\t.org",
            "a.org\r\n",
            "a\u{200b}.org",
            "a\u{202e}.org",
            "a\u{e0001}.org",
            "bücher.example",
            "xn--a.example",
            "192.0.2.1",
            "0xc0.0x00.0x02.0x01",
            "127.1",
            "[2001:db8::1]",
            "2001:db8::1",
            &format!("{label}a.org"),
            &format!("{longest}b"),
        ] {
            let error = GuardError::InvalidDomain;
            assert_eq!(
                SpfEvalGuard::new(name, PtrPolicy::Strict).err(),
                Some(error)
            );
            let mut g = guard()?;
            assert_eq!(g.begin_lookup(Redirect, name), Err(error));
            assert_eq!(g.dns_lookups(), 0);
            assert_eq!(g.finish(), Err(error));
            let mut mx = guard()?;
            mx.begin_lookup(Mx, ROOT)?;
            mx.record_result(Answer)?;
            assert_eq!(mx.begin_address(name), Err(error));
        }
        Ok(())
    }

    #[test]
    fn child_errors_are_terminal_and_distinguish_temporary_dns_failure() -> Result<(), GuardError> {
        for term in [Include, Redirect] {
            for outcome in [NxDomain, NoData, DnsOutcome::InvalidPolicy] {
                let mut g = guard()?;
                g.begin_lookup(term, CHILD)?;
                assert_eq!(g.record_result(outcome), Err(GuardError::InvalidPolicy));
                assert_eq!(g.finish(), Err(GuardError::InvalidPolicy));
            }
        }
        let mut g = guard()?;
        g.begin_lookup(A, ROOT)?;
        let error = GuardError::TemporaryFailure;
        assert_eq!(g.record_result(DnsOutcome::TemporaryFailure), Err(error));
        assert_eq!(g.void_lookups(), 0);
        assert_eq!(g.finish(), Err(error));
        assert_eq!(error.as_str(), "temperror");
        assert_eq!(GuardError::Cycle.as_str(), "permerror");
        Ok(())
    }

    #[test]
    fn out_of_order_or_incomplete_traversal_fails_closed() -> Result<(), GuardError> {
        let error = Err(GuardError::InvalidSequence);
        assert_eq!(guard()?.leave_policy(), error);
        assert_eq!(guard()?.record_result(Answer), error);
        assert_eq!(guard()?.begin_address(ROOT), error);
        let mut g = guard()?;
        g.begin_lookup(A, ROOT)?;
        assert_eq!(g.begin_lookup(Mx, ROOT), error);
        assert_eq!(g.record_result(Answer), error);
        for answered in [false, true] {
            let mut g = guard()?;
            g.begin_lookup(Include, CHILD)?;
            if answered {
                g.record_result(Answer)?;
            }
            assert_eq!(g.finish(), error);
        }
        Ok(())
    }
}
