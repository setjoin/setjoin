//! Preflight a complete tenant snapshot of enabled mailbox forwards, including
//! the proposed change. Resolve aliases and groups to bare primary addresses
//! first. The directory supplies rule ownership and source after authorization.
//! Recheck on every change and use [crate::auto_forward_gate] at delivery time.
#![forbid(unsafe_code)]

pub use crate::auto_forward_gate::{MAX_DOMAINS, MAX_HOPS};
pub use crate::inbox_rule_quota::ExternalForwarding;
use std::collections::{hash_set, HashMap, HashSet};

/// Per tenant, before deduplication or source selection.
pub const MAX_FORWARDS: usize = 4096;

pub struct Policy<'a> {
    pub tenant_id: i64,
    /// Exact accepted DNS names. Subdomains require separate entries.
    pub internal_domains: &'a [&'a str],
    pub external: ExternalForwarding,
    /// Inclusive, counting the final edge to an internal or external leaf.
    pub max_hops: usize,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Source {
    User,
    Admin,
}

/// One row per expanded destination. Never accept source from a request.
#[derive(Clone, Copy)]
pub struct Forward<'a> {
    pub tenant_id: i64,
    pub mailbox: &'a str,
    pub target: &'a str,
    pub source: Source,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Denial {
    InvalidScope,
    InvalidPolicy,
    TooManyForwards,
    InvalidMailbox,
    InvalidTarget,
    ExternalBlocked,
    ForwardingLoop,
    HopLimit,
    AllocationFailed,
}

/// Fixed-size result with no addresses or directory identifiers.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Summary {
    pub effective_forwards: usize,
    pub longest_hops: usize,
}

struct Routes {
    source: Source,
    targets: HashSet<String>,
    external: bool,
}

type Graph = HashMap<String, Routes>;

/// Check all components, including disconnected ones. Admin destinations
/// replace all user destinations for that mailbox. Validate even shadowed rows
/// for scope and syntax, then apply organization limits to every winning edge.
/// An empty slice means a confirmed empty inventory. Fail closed on read errors.
pub fn evaluate(
    tenant_id: i64,
    policy: &Policy<'_>,
    forwards: &[Forward<'_>],
) -> Result<Summary, Denial> {
    if tenant_id <= 0 || tenant_id != policy.tenant_id {
        return Err(Denial::InvalidScope);
    }
    if !(1..=MAX_HOPS).contains(&policy.max_hops)
        || !(1..=MAX_DOMAINS).contains(&policy.internal_domains.len())
        || !policy.internal_domains.iter().all(|d| valid_domain(d))
    {
        return Err(Denial::InvalidPolicy);
    }
    if forwards.len() > MAX_FORWARDS {
        return Err(Denial::TooManyForwards);
    }
    if forwards.iter().any(|row| row.tenant_id != tenant_id) {
        return Err(Denial::InvalidScope);
    }

    let internal = |domain: &str| {
        policy
            .internal_domains
            .iter()
            .any(|name| name.eq_ignore_ascii_case(domain))
    };
    let mut graph = Graph::new();
    graph
        .try_reserve(forwards.len())
        .map_err(|_| Denial::AllocationFailed)?;
    for row in forwards {
        let domain = address_domain(row.mailbox).ok_or(Denial::InvalidMailbox)?;
        if !internal(domain) {
            return Err(Denial::InvalidMailbox);
        }
        let target_domain = address_domain(row.target).ok_or(Denial::InvalidTarget)?;
        let routes = graph
            .entry(row.mailbox.to_ascii_lowercase())
            .or_insert_with(|| Routes {
                source: row.source,
                targets: HashSet::new(),
                external: false,
            });
        match (routes.source, row.source) {
            (Source::Admin, Source::User) => continue,
            (Source::User, Source::Admin) => {
                routes.targets.clear();
                routes.external = false;
                routes.source = Source::Admin;
            }
            _ => {}
        }
        routes
            .targets
            .try_reserve(1)
            .map_err(|_| Denial::AllocationFailed)?;
        routes.targets.insert(row.target.to_ascii_lowercase());
        routes.external |= !internal(target_domain);
    }

    if policy.external == ExternalForwarding::Block && graph.values().any(|r| r.external) {
        return Err(Denial::ExternalBlocked);
    }
    let longest_hops = longest_path(&graph)?;
    if longest_hops > policy.max_hops {
        return Err(Denial::HopLimit);
    }
    let effective_forwards = graph.values().try_fold(0usize, |count, routes| {
        count
            .checked_add(routes.targets.len())
            .ok_or(Denial::TooManyForwards)
    })?;
    Ok(Summary {
        effective_forwards,
        longest_hops,
    })
}

enum Visit {
    Active,
    Done(usize),
}

struct Frame<'a> {
    mailbox: &'a str,
    children: hash_set::Iter<'a, String>,
    longest: usize,
}

impl<'a> Frame<'a> {
    fn new(mailbox: &'a str, routes: &'a Routes) -> Self {
        Self {
            mailbox,
            children: routes.targets.iter(),
            longest: 0,
        }
    }

    fn include(&mut self, suffix: usize) -> Result<(), Denial> {
        self.longest = self
            .longest
            .max(suffix.checked_add(1).ok_or(Denial::HopLimit)?);
        Ok(())
    }
}

// Only active ancestors close a cycle. Cache the longest remaining path at
// each finished mailbox so a longer prefix cannot bypass the hop limit.
fn longest_path(graph: &Graph) -> Result<usize, Denial> {
    let mut visits = HashMap::new();
    let mut stack = Vec::new();
    visits
        .try_reserve(graph.len())
        .map_err(|_| Denial::AllocationFailed)?;
    stack
        .try_reserve_exact(graph.len())
        .map_err(|_| Denial::AllocationFailed)?;
    let mut longest = 0;
    for (root, routes) in graph {
        if visits.contains_key(root.as_str()) {
            continue;
        }
        visits.insert(root.as_str(), Visit::Active);
        stack.push(Frame::new(root, routes));
        while let Some(frame) = stack.last_mut() {
            if let Some(child) = frame.children.next() {
                match visits.get(child.as_str()) {
                    Some(Visit::Active) => return Err(Denial::ForwardingLoop),
                    Some(Visit::Done(hops)) => frame.include(*hops)?,
                    None => {
                        if let Some(next) = graph.get(child) {
                            visits.insert(child.as_str(), Visit::Active);
                            stack.push(Frame::new(child, next));
                        } else {
                            frame.include(0)?;
                        }
                    }
                }
            } else {
                let hops = frame.longest;
                visits.insert(frame.mailbox, Visit::Done(hops));
                stack.pop();
                if let Some(parent) = stack.last_mut() {
                    parent.include(hops)?;
                } else {
                    longest = longest.max(hops);
                }
            }
        }
    }
    Ok(longest)
}

fn address_domain(address: &str) -> Option<&str> {
    if address.len() > 254 {
        return None;
    }
    let (local, domain) = address.split_once('@')?;
    (local.len() <= 64
        && local.split('.').all(|atom| {
            !atom.is_empty()
                && atom
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || b"!#$%&'*+-/=?^_`{|}~".contains(&b))
        })
        && valid_domain(domain))
    .then_some(domain)
}

fn valid_domain(name: &str) -> bool {
    if name.len() > 253
        || !name.split('.').all(|label| {
            (1..=63).contains(&label.len())
                && !label.starts_with('-')
                && !label.ends_with('-')
                && label
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || b == b'-')
        })
    {
        return false;
    }
    let Some((_, last)) = name.rsplit_once('.') else {
        return false;
    };
    // authz parses HTTPS with the same host parser as url::Host::parse,
    // including IDNA checks. It permits public IPs, so reject all numeric
    // endings first, including shortened, octal and hexadecimal IPv4.
    if last.bytes().all(|b| b.is_ascii_digit())
        || last
            .strip_prefix("0x")
            .or_else(|| last.strip_prefix("0X"))
            .is_some_and(|digits| digits.bytes().all(|b| b.is_ascii_hexdigit()))
    {
        return false;
    }
    setjoin_authz::ssrf::valid_url(&format!("https://{name}"))
}

#[cfg(test)]
mod tests {
    use super::Denial::*;
    use super::*;

    const POLICY: Policy<'static> = Policy {
        tenant_id: 7,
        internal_domains: &["EXAMPLE.test", "branch.test"],
        external: ExternalForwarding::Block,
        max_hops: 3,
    };
    const A: &str = "one@example.test";
    const B: &str = "two@branch.test";
    const C: &str = "three@example.test";
    const D: &str = "four@example.test";

    fn forward<'a>(mailbox: &'a str, target: &'a str) -> Forward<'a> {
        Forward {
            tenant_id: 7,
            mailbox,
            target,
            source: Source::User,
        }
    }

    fn admin<'a>(mailbox: &'a str, target: &'a str) -> Forward<'a> {
        Forward {
            source: Source::Admin,
            ..forward(mailbox, target)
        }
    }

    #[test]
    fn scope_and_entire_policy_are_required_even_without_routes() {
        assert_eq!(
            evaluate(7, &POLICY, &[]),
            Ok(Summary {
                effective_forwards: 0,
                longest_hops: 0,
            })
        );
        assert_eq!(evaluate(8, &POLICY, &[]), Err(InvalidScope));
        for tenant_id in [0, -1] {
            let policy = Policy {
                tenant_id,
                ..POLICY
            };
            assert_eq!(evaluate(tenant_id, &policy, &[]), Err(InvalidScope));
        }
        for max_hops in [0, MAX_HOPS + 1, usize::MAX] {
            let policy = Policy { max_hops, ..POLICY };
            assert_eq!(evaluate(7, &policy, &[]), Err(InvalidPolicy));
        }
        let excess = ["example.test"; MAX_DOMAINS + 1];
        for internal_domains in [&[][..], &excess, &["example.test", "single"]] {
            let policy = Policy {
                internal_domains,
                ..POLICY
            };
            assert_eq!(evaluate(7, &policy, &[]), Err(InvalidPolicy));
        }
    }

    #[test]
    fn admin_overrides_per_mailbox_in_either_order_and_duplicates_collapse() {
        let mut rows = [
            forward(A, A),
            forward(A, "outside@other.test"),
            admin("ONE@EXAMPLE.TEST", B),
            admin(A, "Two@Branch.TEST"),
            admin(A, C),
            forward(B, D),
        ];
        let expected = Ok(Summary {
            effective_forwards: 3,
            longest_hops: 2,
        });
        assert_eq!(evaluate(7, &POLICY, &rows), expected);
        rows.reverse();
        assert_eq!(evaluate(7, &POLICY, &rows), expected);
        rows[0] = forward(B, A);
        assert_eq!(evaluate(7, &POLICY, &rows), Err(ForwardingLoop));
    }

    #[test]
    fn priority_cannot_hide_bad_evidence() {
        let foreign = Forward {
            tenant_id: 8,
            ..forward(A, B)
        };
        for (bad, denial) in [
            (foreign, InvalidScope),
            (forward("x@other.test", B), InvalidMailbox),
            (forward("a..b@example.test", B), InvalidMailbox),
            (forward(A, "invalid"), InvalidTarget),
        ] {
            assert_eq!(evaluate(7, &POLICY, &[admin(A, C), bad]), Err(denial));
        }
    }

    #[test]
    fn organization_prohibition_covers_both_sources_and_indirect_exits() {
        let allow = Policy {
            external: ExternalForwarding::Allow,
            ..POLICY
        };
        for target in [
            "x@sub.example.test",
            "x@notexample.test",
            "x@example.test.other.test",
            "x@xn--bcher-kva.test",
        ] {
            for edge in [admin(B, target), forward(B, target)] {
                let rows = [forward(A, B), edge];
                assert_eq!(evaluate(7, &POLICY, &rows), Err(ExternalBlocked));
                assert_eq!(
                    evaluate(7, &allow, &rows),
                    Ok(Summary {
                        effective_forwards: 2,
                        longest_hops: 2
                    })
                );
                let one = Policy {
                    max_hops: 1,
                    ..allow
                };
                assert_eq!(evaluate(7, &one, &rows), Err(HopLimit));
            }
        }
    }

    #[test]
    fn shared_suffix_is_charged_to_the_longest_branch() {
        let rows = [
            forward(A, C),
            forward(A, B),
            forward(B, "THREE@EXAMPLE.test"),
            forward(C, D),
        ];
        assert_eq!(
            evaluate(7, &POLICY, &rows),
            Ok(Summary {
                effective_forwards: 4,
                longest_hops: 3
            })
        );
        let short = Policy {
            max_hops: 2,
            ..POLICY
        };
        assert_eq!(evaluate(7, &short, &rows), Err(HopLimit));
    }

    #[test]
    fn detects_self_loops_and_cycles_in_disconnected_components() {
        assert_eq!(
            evaluate(7, &POLICY, &[admin(A, "One@Example.Test")]),
            Err(ForwardingLoop)
        );
        let rows = [forward(A, B), forward(C, D), admin(D, "THREE@example.test")];
        assert_eq!(evaluate(7, &POLICY, &rows), Err(ForwardingLoop));
    }

    #[test]
    fn bounded_iterative_walk_handles_a_full_ring() {
        let names: Vec<_> = (0..MAX_FORWARDS)
            .map(|i| format!("m{i}@example.test"))
            .collect();
        let rows: Vec<_> = names
            .iter()
            .zip(names.iter().cycle().skip(1))
            .map(|(from, to)| forward(from, to))
            .collect();
        assert_eq!(evaluate(7, &POLICY, &rows), Err(ForwardingLoop));
        let excess = vec![forward(A, B); MAX_FORWARDS + 1];
        assert_eq!(evaluate(7, &POLICY, &excess), Err(TooManyForwards));
    }

    #[test]
    fn malformed_hosts_are_rejected_even_with_external_forwarding_enabled() {
        let allow = Policy {
            external: ExternalForwarding::Allow,
            ..POLICY
        };
        for name in [
            "single",
            "example.test.",
            ".test",
            "a..test",
            "a_b.test",
            "-bad.test",
            "bad-.test",
            "a%2etest",
            "example.test:443",
            "192.0.2.1",
            "0xc0.0X00.0x02.0X01",
            "0x8.0x80808",
            "8.0x",
            "010.010.010.010",
            "0x08080808",
            "[::1]",
            "xn--a.test",
            "sub.xn--a.test",
            "example\u{3002}test",
            &format!("{}.test", "a".repeat(64)),
        ] {
            let target = format!("x@{name}");
            let policy = Policy {
                internal_domains: &["example.test", name],
                ..allow
            };
            assert_eq!(evaluate(7, &policy, &[]), Err(InvalidPolicy));
            assert_eq!(
                evaluate(7, &allow, &[forward(A, &target)]),
                Err(InvalidTarget)
            );
        }
    }

    #[test]
    fn reject_non_bare_addresses_without_echoing_input() {
        for bad in [
            "a b@example.test",
            "Name <x@example.test>",
            "x@example.test\r\n",
            "x\t@example.test",
            "x\u{202e}@example.test",
            "x\u{e0061}@example.test",
            "x@a@example.test",
            ".x@example.test",
            "x.@example.test",
            "@example.test",
            &format!("{}@example.test", "x".repeat(65)),
        ] {
            let result = evaluate(7, &POLICY, &[forward(A, bad)]);
            assert_eq!(result, Err(InvalidTarget));
            assert_eq!(format!("{result:?}"), "Err(InvalidTarget)");
            assert_eq!(
                evaluate(7, &POLICY, &[forward(bad, A)]),
                Err(InvalidMailbox)
            );
        }
    }
}
