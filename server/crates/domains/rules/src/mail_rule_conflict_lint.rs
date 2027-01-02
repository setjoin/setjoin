//! Offline diagnostics for one authorized Exchange-style rule inventory.
//! Supply enforcing rules with resolved SMTP addresses, including disabled slots.
//! Only stable conjunctions are representable. Never drop an exception or an
//! unsupported predicate to make a rule fit. No actions are executed here.
#![forbid(unsafe_code)]

use std::collections::{BTreeMap, BTreeSet};

pub const MAX_RULES: usize = 200;
pub const MAX_RULES_PER_SCOPE: usize = 100;
pub const MAX_ACTIONS: usize = 20;
pub const MAX_INTERNAL_DOMAINS: usize = 100;
const MAX_SUBJECT_BYTES: usize = 996;
const MAX_EDGE_VISITS: usize = 1_000_000;
const MAX_SEARCH_STATES: usize = 4096;

#[derive(Clone, Copy, Default, PartialEq, Eq, PartialOrd, Ord)]
pub enum AddressMatch<'a> {
    #[default]
    Any,
    Domain(&'a str),
    Address(&'a str),
}

#[derive(Clone, Copy)]
pub enum Scope<'a> {
    /// All transport rules share one priority sequence.
    Transport { recipient: AddressMatch<'a> },
    /// Each inbox has its own priority sequence and implicit recipient.
    Inbox(&'a str),
}

/// Exact subject equality and a sender restriction, joined by AND.
#[derive(Clone, Copy, Default, PartialEq, Eq, PartialOrd, Ord)]
pub struct Filter<'a> {
    pub sender: AddressMatch<'a>,
    pub subject: Option<&'a str>,
}

#[derive(Clone, Copy)]
pub enum Action<'a> {
    Delete,
    Allow,
    Redirect(&'a str),
    Forward(&'a str),
    /// For known actions such as mark-read that leave routing and filters intact.
    NonRouting,
}

/// Supply a positive, inventory-wide ID and a priority unique within the
/// transport tier or owning inbox (0 through 100, lowest runs first).
#[derive(Clone, Copy)]
pub struct Rule<'a> {
    pub id: i64,
    pub priority: i32,
    pub enabled: bool,
    pub scope: Scope<'a>,
    pub filter: Filter<'a>,
    pub actions: &'a [Action<'a>],
    pub stop_processing: bool,
}

/// Diagnostics contain no addresses, subjects or rule names.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Finding {
    Shadowed {
        rule_id: i64,
        by: i64,
    },
    Contradiction {
        first: i64,
        second: i64,
    },
    /// Member of a potential redirect cycle. This is a static routing check,
    /// independent of runtime hop limits and delivery outcomes.
    RedirectLoop {
        rule_id: i64,
    },
    ExternalAutoForward {
        rule_id: i64,
    },
    /// IDs of the two rules bordering the gap.
    PriorityGap {
        after: i64,
        before: i64,
    },
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Error {
    Limit,
    InvalidRule,
    DuplicatePriority,
    InvalidDomain,
    InvalidAddress,
}

// Same resolved, unquoted SMTP subset as the Exchange evaluator.
fn valid_domain(s: &str) -> bool {
    s.len() <= 253
        && s.split('.').all(|label| {
            !label.is_empty()
                && label.len() <= 63
                && !label.starts_with('-')
                && !label.ends_with('-')
                && label
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || b == b'-')
        })
}

fn host(address: &str) -> Option<&str> {
    address.split_once('@').map(|(_, domain)| domain)
}

fn validate_address(address: &str) -> Result<(), Error> {
    if address.len() <= 254
        && address.split_once('@').is_some_and(|(local, domain)| {
            local.len() <= 64
                && local.split('.').all(|atom| {
                    !atom.is_empty()
                        && atom
                            .bytes()
                            .all(|b| b.is_ascii_alphanumeric() || b"!#$%&'*+-/=?^_~".contains(&b))
                })
                && valid_domain(domain)
        })
    {
        Ok(())
    } else {
        Err(Error::InvalidAddress)
    }
}

impl<'a> AddressMatch<'a> {
    fn validate(self) -> Result<(), Error> {
        match self {
            Self::Address(s) => validate_address(s),
            Self::Domain(s) if !valid_domain(s) => Err(Error::InvalidDomain),
            _ => Ok(()),
        }
    }

    fn covers(self, other: Self) -> bool {
        use AddressMatch::*;
        match (self, other) {
            (Any, _) => true,
            (Domain(a), Domain(b)) | (Address(a), Address(b)) => a.eq_ignore_ascii_case(b),
            (Domain(a), Address(b)) => host(b).is_some_and(|d| a.eq_ignore_ascii_case(d)),
            _ => false,
        }
    }

    // Exact addresses and domains are either disjoint or nested.
    fn intersection(self, other: Self) -> Option<Self> {
        if self.covers(other) {
            Some(other)
        } else {
            other.covers(self).then_some(self)
        }
    }
}

impl Filter<'_> {
    fn covers(self, other: Self) -> bool {
        self.sender.covers(other.sender)
            && (self.subject.is_none() || self.subject == other.subject)
    }

    fn intersection(self, other: Self) -> Option<Self> {
        if self.subject.is_some() && other.subject.is_some() && self.subject != other.subject {
            return None;
        }
        Some(Self {
            sender: self.sender.intersection(other.sender)?,
            subject: self.subject.or(other.subject),
        })
    }
}

impl<'a> Rule<'a> {
    fn recipient(&self) -> AddressMatch<'a> {
        match self.scope {
            Scope::Transport { recipient } => recipient,
            Scope::Inbox(address) => AddressMatch::Address(address),
        }
    }

    fn validate(&self) -> Result<(), Error> {
        if self.actions.len() > MAX_ACTIONS {
            return Err(Error::Limit);
        }
        if self.id <= 0
            || !(0..=100).contains(&self.priority)
            || (self.actions.is_empty() && !self.stop_processing)
            || self.filter.subject.is_some_and(|s| {
                s.len() > MAX_SUBJECT_BYTES
                    || s.trim().is_empty()
                    || s.chars().any(char::is_control)
            })
        {
            return Err(Error::InvalidRule);
        }
        self.recipient().validate()?;
        self.filter.sender.validate()?;
        for action in self.actions {
            if let Action::Forward(to) | Action::Redirect(to) = action {
                validate_address(to)?;
            }
        }
        Ok(())
    }

    fn covers(&self, recipient: AddressMatch<'_>, filter: Filter<'_>) -> bool {
        self.recipient().covers(recipient) && self.filter.covers(filter)
    }

    fn external_auto_forward(&self, domains: &[&str]) -> bool {
        let unrestricted = matches!(
            self.scope,
            Scope::Inbox(_)
                | Scope::Transport {
                    recipient: AddressMatch::Any
                }
        );
        unrestricted && self.filter == Filter::default() && self.actions.iter().any(|a| {
            matches!(a, Action::Forward(to) | Action::Redirect(to) if !internal(to, domains))
        })
    }

    fn redirects(&self) -> impl Iterator<Item = &'a str> + '_ {
        self.actions.iter().filter_map(|a| match a {
            Action::Redirect(to) => Some(*to),
            _ => None,
        })
    }
}

fn conflict(a: &Rule<'_>, b: &Rule<'_>, stops: &[&Rule<'_>]) -> bool {
    use Action::*;
    let Some(recipient) = a.recipient().intersection(b.recipient()) else {
        return false;
    };
    let Some(filter) = a.filter.intersection(b.filter) else {
        return false;
    };
    // Both rules may be reachable while their intersection is already stopped.
    if stops.iter().any(|s| s.covers(recipient, filter)) {
        return false;
    }
    a.actions.iter().any(|left| {
        b.actions.iter().any(|right| {
            matches!(
                (left, right),
                (Delete, Allow | Redirect(_))
                    | (Allow, Delete | Redirect(_))
                    | (Redirect(_), Delete | Allow)
            )
        })
    }) || (a.redirects().next().is_some()
        && b.redirects().next().is_some()
        && (different_target(a, b) || different_target(b, a)))
}

fn different_target(a: &Rule<'_>, b: &Rule<'_>) -> bool {
    a.redirects()
        .any(|to| !b.redirects().any(|other| to.eq_ignore_ascii_case(other)))
}

fn internal(address: &str, domains: &[&str]) -> bool {
    host(address).is_some_and(|d| domains.iter().any(|local| d.eq_ignore_ascii_case(local)))
}

/// Lint a complete snapshot or return a content-free error. Internal domains
/// are exact, case-insensitive names. An empty list treats all targets as external.
/// Gaps are between configured priorities (including disabled slots). Stops,
/// adjacent conflicts and forwarding risks use reachable enabled rules only.
/// Results follow transport then canonical inbox order, then loop members by ID.
pub fn lint(rules: &[Rule<'_>], internal_domains: &[&str]) -> Result<Vec<Finding>, Error> {
    if rules.len() > MAX_RULES || internal_domains.len() > MAX_INTERNAL_DOMAINS {
        return Err(Error::Limit);
    }
    if !internal_domains.iter().all(|d| valid_domain(d)) {
        return Err(Error::InvalidDomain);
    }

    let mut ids = BTreeSet::new();
    let mut scopes = BTreeMap::<_, BTreeMap<_, _>>::new();
    for rule in rules {
        rule.validate()?;
        if !ids.insert(rule.id) {
            return Err(Error::InvalidRule);
        }
        let key = match rule.scope {
            Scope::Transport { .. } => None,
            Scope::Inbox(address) => Some(address.to_ascii_lowercase()),
        };
        let scope = scopes.entry(key).or_default();
        if scope.insert(rule.priority, rule).is_some() {
            return Err(Error::DuplicatePriority);
        }
        if scope.len() > MAX_RULES_PER_SCOPE {
            return Err(Error::Limit);
        }
    }

    // At most one of each finding per rule, regardless of target or gap count.
    let mut findings = Vec::new();
    let mut redirects = Vec::new();
    for scope in scopes.into_values() {
        let mut previous: Option<&Rule<'_>> = None;
        let mut stops: Vec<&Rule<'_>> = Vec::new();
        for rule in scope.into_values() {
            let adjacent = match previous.replace(rule) {
                Some(prev) if prev.priority.checked_add(1) != Some(rule.priority) => {
                    findings.push(Finding::PriorityGap {
                        after: prev.id,
                        before: rule.id,
                    });
                    None
                }
                prior => prior,
            };
            if !rule.enabled {
                continue;
            }
            if let Some(stop) = stops
                .iter()
                .find(|s| s.covers(rule.recipient(), rule.filter))
            {
                findings.push(Finding::Shadowed {
                    rule_id: rule.id,
                    by: stop.id,
                });
                continue;
            }
            if let Some(prev) = adjacent.filter(|p| p.enabled && conflict(p, rule, &stops)) {
                findings.push(Finding::Contradiction {
                    first: prev.id,
                    second: rule.id,
                });
            }
            if rule.external_auto_forward(internal_domains) {
                findings.push(Finding::ExternalAutoForward { rule_id: rule.id });
            }
            if rule.redirects().next().is_some() {
                redirects.push(Route {
                    rule,
                    stops: stops.clone(),
                });
            }
            if rule.stop_processing {
                stops.push(rule);
            }
        }
    }
    redirect_loops(&redirects, internal_domains, &mut findings)?;
    Ok(findings)
}

struct Route<'a> {
    rule: &'a Rule<'a>,
    stops: Vec<&'a Rule<'a>>,
}

impl Route<'_> {
    fn reachable_from(&self, targets: &[(&str, bool)], filter: Filter<'_>) -> bool {
        let recipient = self.rule.recipient();
        targets.iter().any(|&(to, local)| {
            let target = AddressMatch::Address(to);
            (local || recipient != AddressMatch::Any)
                && recipient.covers(target)
                && !self.stops.iter().any(|s| s.covers(target, filter))
        })
    }
}

// Build one edge per possible next rule, even for repeated destinations.
// A global transport redirect re-enters its own tier for local targets.
// Explicit recipient scopes can also describe known routes outside the domain list.
fn redirect_loops(
    routes: &[Route<'_>],
    domains: &[&str],
    findings: &mut Vec<Finding>,
) -> Result<(), Error> {
    let mut edges = BTreeMap::new();
    for Route { rule, .. } in routes {
        let targets: Vec<_> = rule
            .redirects()
            .map(|to| (to, internal(to, domains)))
            .collect();
        let next: Vec<_> = routes
            .iter()
            .filter_map(|next| {
                let common = rule.filter.intersection(next.rule.filter)?;
                next.reachable_from(&targets, common).then_some(next)
            })
            .collect();
        edges.insert(rule.id, (rule.filter, targets, next));
    }

    // Find a return path for each origin. A tail leading into a cycle is not
    // a member. The envelope recipient changes at each hop, the filter does not.
    // Cap both traversal work and retained states for highly branching graphs.
    let mut budget = MAX_EDGE_VISITS;
    let has_stops = routes.iter().any(|route| !route.stops.is_empty());
    for (&origin, (initial, ..)) in &edges {
        let mut seen = BTreeSet::new();
        let mut stack = vec![(origin, *initial)];
        'search: while let Some((current, filter)) = stack.pop() {
            let (_, targets, neighbors) = edges.get(&current).ok_or(Error::InvalidRule)?;
            for route in neighbors {
                budget = budget.checked_sub(1).ok_or(Error::Limit)?;
                let rule = route.rule;
                let Some(common) = filter.intersection(rule.filter) else {
                    continue;
                };
                if !route.stops.is_empty() && !route.reachable_from(targets, common) {
                    continue;
                }
                // A narrower sender or subject can activate a stop on an earlier hop.
                // Recheck from the origin under that filter before claiming a cycle.
                let restart = has_stops && !rule.filter.covers(filter);
                if !restart && rule.id == origin {
                    findings.push(Finding::RedirectLoop { rule_id: origin });
                    break 'search;
                }
                let next = if restart { origin } else { rule.id };
                if seen.insert((next, common)) {
                    if seen.len() > MAX_SEARCH_STATES {
                        return Err(Error::Limit);
                    }
                    stack.push((next, common));
                }
            }
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::Action::*;
    use super::AddressMatch::*;
    use super::Finding::*;
    use super::Scope::*;
    use super::*;

    const A: &str = "a@example.test";
    const B: &str = "b@example.test";
    const C: &str = "c@example.test";
    const OUT: &str = "outside@elsewhere.test";
    const LOCAL: &[&str] = &["EXAMPLE.test"];

    fn rule<'a>(id: i64, priority: i32, actions: &'a [Action<'a>]) -> Rule<'a> {
        Rule {
            id,
            priority,
            enabled: true,
            scope: Inbox(A),
            filter: Filter::default(),
            actions,
            stop_processing: false,
        }
    }

    #[test]
    fn stops_cover_narrower_filters_only_in_the_same_scope() {
        let mut stop = rule(9, 0, &[]);
        stop.filter.sender = Domain("example.test");
        stop.stop_processing = true;
        let mut narrow = rule(2, 1, &[Redirect(A)]);
        narrow.filter.sender = Address(B);
        narrow.filter.subject = Some("updates");
        narrow.scope = Inbox("A@EXAMPLE.TEST");
        let mut other = rule(3, 2, &[Allow]);
        other.filter.sender = Address(OUT);
        let broad = rule(4, 3, &[NonRouting]);
        let mut transport = rule(5, 0, &[NonRouting]);
        transport.scope = Transport { recipient: Any };
        transport.stop_processing = true;
        let mut inbox = rule(6, 1, &[Allow]);
        inbox.scope = Inbox(B);
        assert_eq!(
            lint(&[other, transport, inbox, broad, narrow, stop], LOCAL),
            Ok(vec![Shadowed { rule_id: 2, by: 9 }])
        );
    }

    #[test]
    fn first_catch_all_stop_wins_and_dead_rules_have_no_effects() {
        let mut stop = rule(7, 1, &[]);
        stop.stop_processing = true;
        let mut earlier = rule(1, 0, &[Forward(OUT)]);
        earlier.enabled = false;
        earlier.stop_processing = true;
        let later = Rule {
            id: 2,
            priority: 2,
            ..stop
        };
        let dead = rule(3, 3, &[Forward(OUT), Redirect(A)]);
        assert_eq!(
            lint(&[dead, earlier, later, stop], LOCAL),
            Ok(vec![
                Shadowed { rule_id: 2, by: 7 },
                Shadowed { rule_id: 3, by: 7 }
            ])
        );
    }

    #[test]
    fn every_pair_of_distinct_dispositions_conflicts_in_either_order() {
        for (left, right) in [(Delete, Allow), (Delete, Redirect(B)), (Allow, Redirect(B))] {
            for (a, b) in [(left, right), (right, left)] {
                let first = [NonRouting, a];
                let second = [b, b];
                let mut prev = rule(2, 99, &first);
                prev.filter.sender = Domain("example.test");
                let mut next = rule(1, 100, &second);
                next.filter.sender = Address(A);
                assert_eq!(
                    lint(&[next, prev], LOCAL),
                    Ok(vec![Contradiction {
                        first: 2,
                        second: 1
                    }])
                );
            }
        }
    }

    #[test]
    fn stop_can_cover_only_the_overlap_or_a_redirect_destination() {
        let mut stop = rule(1, 0, &[]);
        stop.stop_processing = true;
        stop.filter.sender = Address(B);
        stop.filter.subject = Some("news");
        let mut delete = rule(2, 1, &[Delete]);
        delete.filter.sender = Address(B);
        let mut allow = rule(3, 2, &[Allow]);
        allow.filter.subject = Some("news");
        assert_eq!(lint(&[stop, delete, allow], LOCAL), Ok(vec![]));
        stop.filter = Filter::default();
        stop.scope = Transport {
            recipient: Address(A),
        };
        let mut redirect = rule(2, 1, &[Redirect(A)]);
        redirect.scope = Transport { recipient: Any };
        assert_eq!(lint(&[stop, redirect], LOCAL), Ok(vec![]));
        stop.enabled = false;
        assert_eq!(
            lint(&[stop, redirect], LOCAL),
            Ok(vec![RedirectLoop { rule_id: 2 }])
        );
    }

    #[test]
    fn redirect_target_sets_ignore_case_order_and_duplicates() {
        let a = rule(1, 0, &[Redirect(B), Redirect(C)]);
        let b = rule(
            2,
            1,
            &[Redirect(C), Redirect("B@example.test"), Redirect(B)],
        );
        assert_eq!(lint(&[a, b], LOCAL), Ok(vec![]));
        let c = rule(3, 2, &[Redirect(C)]);
        assert_eq!(
            lint(&[b, c], LOCAL),
            Ok(vec![Contradiction {
                first: 2,
                second: 3
            }])
        );
    }

    #[test]
    fn gaps_use_configured_slots_and_conflicts_require_overlap_and_adjacency() {
        let mut first = rule(1, 0, &[Delete]);
        first.filter.subject = Some("one");
        let mut second = rule(2, 1, &[Allow]);
        second.filter.subject = Some("two");
        let mut disabled = rule(3, 2, &[Delete]);
        disabled.enabled = false;
        let fourth = rule(4, 3, &[Allow]);
        let last = rule(5, 100, &[Delete]);
        assert_eq!(
            lint(&[last, fourth, disabled, second, first], LOCAL),
            Ok(vec![PriorityGap {
                after: 4,
                before: 5
            }])
        );
        second.actions = &[Delete];
        second.filter = Filter::default();
        assert_eq!(lint(&[first, second], LOCAL), Ok(vec![]));
    }

    #[test]
    fn external_auto_forward_requires_unrestricted_mail_and_exact_domain_membership() {
        let mixed = rule(1, 0, &[Forward(B), Forward(OUT), Forward(OUT)]);
        let local = rule(2, 1, &[Forward("x@Example.Test")]);
        let mut limited = rule(3, 2, &[Forward(OUT)]);
        limited.filter.subject = Some("only this");
        let mut transport = rule(4, 0, &[Redirect("x@sub.example.test")]);
        transport.scope = Transport { recipient: Any };
        let mut scoped = rule(5, 1, &[Forward(OUT)]);
        scoped.scope = Transport {
            recipient: Address(C),
        };
        assert_eq!(
            lint(&[mixed, local, limited, transport, scoped], LOCAL),
            Ok(vec![
                ExternalAutoForward { rule_id: 4 },
                ExternalAutoForward { rule_id: 1 }
            ])
        );
        assert_eq!(
            lint(&[local], &[]),
            Ok(vec![ExternalAutoForward { rule_id: 2 }])
        );
    }

    #[test]
    fn branching_redirects_report_each_cycle_member_once_without_tails() {
        let a = rule(
            3,
            0,
            &[Redirect("unused@example.test"), Redirect(B), Redirect(B)],
        );
        let mut b = rule(2, 0, &[Redirect(C)]);
        b.scope = Transport {
            recipient: Address(B),
        };
        let mut c = rule(1, 0, &[Redirect("A@EXAMPLE.TEST")]);
        c.scope = Inbox(C);
        let mut tail = rule(4, 0, &[Redirect(A)]);
        tail.scope = Inbox("tail@example.test");
        let mut direct = rule(5, 0, &[Redirect("SELF@example.test")]);
        direct.scope = Inbox("self@example.test");
        assert_eq!(
            lint(&[a, b, c, direct, tail], LOCAL),
            Ok(vec![
                RedirectLoop { rule_id: 1 },
                RedirectLoop { rule_id: 2 },
                RedirectLoop { rule_id: 3 },
                RedirectLoop { rule_id: 5 },
            ])
        );
        b.enabled = false;
        assert_eq!(lint(&[c, b, a, tail], LOCAL), Ok(vec![]));
    }

    #[test]
    fn maximum_inventory_distinguishes_a_long_chain_from_a_ring() {
        let addresses: Vec<_> = (0..=MAX_RULES)
            .map(|i| format!("box{i}@example.test"))
            .collect();
        let actions: Vec<_> = addresses.iter().skip(1).map(|to| [Redirect(to)]).collect();
        let mut rules: Vec<_> = addresses
            .iter()
            .zip(&actions)
            .enumerate()
            .map(|(i, (from, actions))| Rule {
                scope: Inbox(from),
                ..rule(i as i64 + 1, 0, actions)
            })
            .collect();
        assert_eq!(lint(&rules, LOCAL), Ok(vec![]));
        rules[0].scope = Inbox(&addresses[MAX_RULES]);
        let expected = (1..=MAX_RULES as i64)
            .map(|rule_id| RedirectLoop { rule_id })
            .collect();
        assert_eq!(lint(&rules, LOCAL), Ok(expected));
    }

    #[test]
    fn a_later_filter_can_activate_an_earlier_stop_on_a_redirect_cycle() {
        let mut a = rule(1, 0, &[Redirect(B)]);
        a.filter.subject = Some("news");
        let mut b = rule(2, 0, &[Redirect(C)]);
        b.scope = Inbox(B);
        let mut stop = rule(4, 0, &[]);
        stop.scope = Inbox(C);
        stop.filter.subject = Some("news");
        stop.stop_processing = true;
        let mut c = rule(3, 1, &[Redirect(A)]);
        c.scope = Inbox(C);
        assert_eq!(lint(&[a, b, c, stop], LOCAL), Ok(vec![]));
        stop.filter.subject = Some("other");
        assert_eq!(
            lint(&[a, b, c, stop], LOCAL),
            Ok(vec![
                RedirectLoop { rule_id: 1 },
                RedirectLoop { rule_id: 2 },
                RedirectLoop { rule_id: 3 },
            ])
        );
    }

    #[test]
    fn incompatible_filters_across_nonadjacent_hops_cannot_close_a_cycle() {
        let mut a = rule(1, 0, &[Redirect(B)]);
        a.filter.sender = Address(A);
        let mut b = rule(2, 0, &[Redirect(C)]);
        b.scope = Inbox(B);
        let mut c = rule(3, 0, &[Redirect("d@example.test")]);
        c.scope = Inbox(C);
        c.filter.sender = Address(OUT);
        let mut d = rule(4, 0, &[Redirect(A)]);
        d.scope = Inbox("d@example.test");
        assert_eq!(lint(&[a, b, c, d], LOCAL), Ok(vec![]));
    }

    #[test]
    fn invalid_or_oversized_snapshots_never_return_partial_findings() {
        let first = rule(1, 0, &[Forward(OUT)]);
        let mut bad = rule(2, 1, &[Redirect("bad@@example.test")]);
        bad.enabled = false;
        assert_eq!(lint(&[first, bad], LOCAL), Err(Error::InvalidAddress));
        assert_eq!(lint(&[first, first], LOCAL), Err(Error::InvalidRule));
        assert_eq!(
            lint(&[first, rule(2, 0, &[Allow])], LOCAL),
            Err(Error::DuplicatePriority)
        );
        for p in [-1, 101, i32::MAX] {
            assert_eq!(
                lint(&[rule(1, p, &[Allow])], LOCAL),
                Err(Error::InvalidRule)
            );
        }
        assert_eq!(
            lint(&[first], &["*.example.test"]),
            Err(Error::InvalidDomain)
        );
        assert_eq!(lint(&[first; MAX_RULES + 1], LOCAL), Err(Error::Limit));
        assert_eq!(
            lint(&[], &["example.test"; MAX_INTERNAL_DOMAINS + 1]),
            Err(Error::Limit)
        );
        assert_eq!(
            lint(&[rule(1, 0, &[Allow; MAX_ACTIONS + 1])], LOCAL),
            Err(Error::Limit)
        );
        let rows: Vec<_> = (0..=100)
            .map(|p| rule(i64::from(p) + 1, p, &[Allow]))
            .collect();
        assert_eq!(lint(&rows, LOCAL), Err(Error::Limit));
        assert_eq!(lint(&rows[..MAX_RULES_PER_SCOPE], LOCAL), Ok(vec![]));
    }
}
