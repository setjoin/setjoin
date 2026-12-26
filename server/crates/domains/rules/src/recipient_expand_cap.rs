//! Offline preflight for one transport envelope. Supply the authenticated tenant
//! and a single trusted directory snapshot with aliases resolved to primary SMTP
//! addresses. Never accept group classification, grants or costs from mail text.
//! The directory must bound its own queries. This guard checks their evidence
//! and returns the complete delivery set or a content-free denial.
#![forbid(unsafe_code)]

use std::collections::{HashMap, HashSet};
use std::fmt;

pub const MAX_ROOTS: usize = 1_000;
pub const MAX_GROUPS: usize = 4_096;
/// Counts roots and raw member slots on every path, including duplicates.
pub const MAX_VISITS: usize = 65_536;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Limits {
    /// Nested group edges. A group directly on the envelope has depth zero.
    pub max_depth: usize,
    /// Distinct mailboxes across all roots.
    pub max_recipients: usize,
    /// Immediate members before deduplication, including nested groups.
    pub max_fan_out: usize,
    /// Zero forbids dynamic expansion, even for an empty result.
    pub max_dynamic_groups: usize,
    /// Total directory candidates examined, including nonmatches.
    pub max_dynamic_candidates: usize,
}

pub const MAX_LIMITS: Limits = Limits {
    max_depth: 10,
    max_recipients: 1_000,
    max_fan_out: 1_000,
    max_dynamic_groups: 32,
    max_dynamic_candidates: 100_000,
};

impl Limits {
    fn validate(self) -> Result<(), Error> {
        if self.max_depth > MAX_LIMITS.max_depth
            || !(1..=MAX_LIMITS.max_recipients).contains(&self.max_recipients)
            || !(1..=MAX_LIMITS.max_fan_out).contains(&self.max_fan_out)
            || self.max_dynamic_groups > MAX_LIMITS.max_dynamic_groups
            || self.max_dynamic_candidates > MAX_LIMITS.max_dynamic_candidates
        {
            return Err(Error::InvalidLimits);
        }
        Ok(())
    }
}

#[derive(Clone, Copy)]
pub struct GroupRef<'a> {
    pub tenant_id: i64,
    pub address: &'a str,
}

#[derive(Clone, Copy)]
pub enum Recipient<'a> {
    Mailbox(&'a str),
    Group(GroupRef<'a>),
}

#[derive(Clone, Copy)]
pub enum Membership<'a> {
    Static(&'a [Recipient<'a>]),
    Dynamic {
        members: &'a [Recipient<'a>],
        candidates_scanned: usize,
    },
    /// Includes partial, timed-out and uncosted dynamic results.
    Unavailable,
}

#[derive(Clone, Copy)]
pub struct Group<'a> {
    pub key: GroupRef<'a>,
    pub hidden: bool,
    pub restricted: bool,
    /// Live approval for this actor and group covering every applicable restriction.
    pub expansion_authorized: bool,
    pub membership: Membership<'a>,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Error {
    InvalidScope,
    InvalidLimits,
    InvalidAddress,
    InvalidInventory,
    CrossTenant,
    UnknownGroup,
    GroupAsMailbox,
    Unauthorized,
    IncompleteMembership,
    Cycle,
    DepthLimit,
    FanOutLimit,
    RecipientLimit,
    DynamicGroupLimit,
    DynamicCandidateLimit,
    VisitLimit,
    EmptyEnvelope,
    Capacity,
}

impl fmt::Display for Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        fmt::Debug::fmt(self, f)
    }
}

impl std::error::Error for Error {}

#[must_use]
pub struct Expansion {
    /// Lowercase primary SMTP addresses in deterministic lexical order.
    pub recipients: Vec<String>,
}

impl fmt::Debug for Expansion {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Expansion")
            .field("recipient_count", &self.recipients.len())
            .finish()
    }
}

// Same unquoted ASCII SMTP subset as exchange_transport_rules.
fn canonical(address: &str) -> Result<String, Error> {
    if address.len() > 254 {
        return Err(Error::InvalidAddress);
    }
    let (local, domain) = address.split_once('@').ok_or(Error::InvalidAddress)?;
    if local.len() > 64
        || !local.split('.').all(|atom| {
            !atom.is_empty()
                && atom
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || b"!#$%&'*+-/=?^_~".contains(&b))
        })
        || !domain.split('.').all(|label| {
            (1..=63).contains(&label.len())
                && !label.starts_with('-')
                && !label.ends_with('-')
                && label
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || b == b'-')
        })
    {
        return Err(Error::InvalidAddress);
    }
    let mut key = String::new();
    key.try_reserve_exact(address.len())
        .map_err(|_| Error::Capacity)?;
    key.push_str(address);
    key.make_ascii_lowercase();
    Ok(key)
}

impl GroupRef<'_> {
    fn resolve_key(self, tenant_id: i64) -> Result<String, Error> {
        if self.tenant_id != tenant_id {
            return Err(Error::CrossTenant);
        }
        canonical(self.address)
    }
}

struct Budget {
    visits: usize,
    dynamic_groups: usize,
    candidates: usize,
}

impl Budget {
    fn admit<'a>(
        &mut self,
        group: &Group<'a>,
        max_fan_out: usize,
    ) -> Result<&'a [Recipient<'a>], Error> {
        if (group.hidden || group.restricted) && !group.expansion_authorized {
            return Err(Error::Unauthorized);
        }
        let (members, evaluations, scanned) = match group.membership {
            Membership::Unavailable => return Err(Error::IncompleteMembership),
            Membership::Static(members) => (members, 0, 0),
            Membership::Dynamic {
                members,
                candidates_scanned,
            } => {
                if candidates_scanned < members.len() {
                    return Err(Error::InvalidInventory);
                }
                (members, 1, candidates_scanned)
            }
        };
        if members.len() > max_fan_out {
            return Err(Error::FanOutLimit);
        }
        *self = Self {
            visits: self
                .visits
                .checked_sub(members.len())
                .ok_or(Error::VisitLimit)?,
            dynamic_groups: self
                .dynamic_groups
                .checked_sub(evaluations)
                .ok_or(Error::DynamicGroupLimit)?,
            candidates: self
                .candidates
                .checked_sub(scanned)
                .ok_or(Error::DynamicCandidateLimit)?,
        };
        Ok(members)
    }
}

struct Frame<'a> {
    group: &'a str,
    siblings: std::slice::Iter<'a, Recipient<'a>>,
}

/// Expand all original and rule-added recipients together. Only the active DFS
/// path denotes a cycle. Revisit shared groups so a longer path must satisfy
/// depth and work limits independently, including its full dynamic cost.
pub fn expand(
    tenant_id: i64,
    roots: &[Recipient<'_>],
    groups: &[Group<'_>],
    limits: Limits,
) -> Result<Expansion, Error> {
    if tenant_id <= 0 {
        return Err(Error::InvalidScope);
    }
    limits.validate()?;
    if roots.len() > MAX_ROOTS || groups.len() > MAX_GROUPS {
        return Err(Error::InvalidInventory);
    }
    let mut directory = HashMap::new();
    directory
        .try_reserve(groups.len())
        .map_err(|_| Error::Capacity)?;
    for group in groups {
        let key = group.key.resolve_key(tenant_id)?;
        if directory.insert(key, group).is_some() {
            return Err(Error::InvalidInventory);
        }
    }

    let mut budget = Budget {
        visits: MAX_VISITS
            .checked_sub(roots.len())
            .ok_or(Error::VisitLimit)?,
        dynamic_groups: limits.max_dynamic_groups,
        candidates: limits.max_dynamic_candidates,
    };
    let mut unique = HashSet::new();
    unique
        .try_reserve(limits.max_recipients)
        .map_err(|_| Error::Capacity)?;
    let mut path: Vec<Frame<'_>> = Vec::new();
    path.try_reserve_exact(limits.max_depth.checked_add(1).ok_or(Error::DepthLimit)?)
        .map_err(|_| Error::Capacity)?;
    let mut pending = roots.iter();
    loop {
        match pending.next() {
            None => match path.pop() {
                Some(frame) => pending = frame.siblings,
                None => break,
            },
            Some(Recipient::Mailbox(address)) => {
                let key = canonical(address)?;
                if directory.contains_key(&key) {
                    return Err(Error::GroupAsMailbox);
                }
                if unique.len() == limits.max_recipients {
                    if unique.contains(&key) {
                        continue;
                    }
                    return Err(Error::RecipientLimit);
                }
                unique.insert(key);
            }
            Some(Recipient::Group(reference)) => {
                let key = reference.resolve_key(tenant_id)?;
                let (address, group) = directory.get_key_value(&key).ok_or(Error::UnknownGroup)?;
                if path.iter().any(|frame| frame.group == address) {
                    return Err(Error::Cycle);
                }
                if path.len() > limits.max_depth {
                    return Err(Error::DepthLimit);
                }
                let members = budget.admit(group, limits.max_fan_out)?;
                path.push(Frame {
                    group: address,
                    siblings: pending,
                });
                pending = members.iter();
            }
        }
    }

    if unique.is_empty() {
        return Err(Error::EmptyEnvelope);
    }
    let mut recipients = Vec::new();
    recipients
        .try_reserve_exact(unique.len())
        .map_err(|_| Error::Capacity)?;
    recipients.extend(unique);
    recipients.sort_unstable();
    Ok(Expansion { recipients })
}

#[cfg(test)]
mod tests {
    use super::*;
    use Recipient::{Group as Nested, Mailbox};

    const TENANT: i64 = 7;
    const A: GroupRef<'static> = reference("a@example.test");
    const B: GroupRef<'static> = reference("b@example.test");
    const C: GroupRef<'static> = reference("c@example.test");
    const FIRST: Recipient<'static> = Mailbox("One+Tag@Example.TEST");
    const SECOND: Recipient<'static> = Mailbox("two@example.test");

    const fn reference(address: &str) -> GroupRef<'_> {
        GroupRef {
            tenant_id: TENANT,
            address,
        }
    }

    fn group<'a>(key: GroupRef<'a>, members: &'a [Recipient<'a>]) -> Group<'a> {
        Group {
            key,
            hidden: false,
            restricted: false,
            expansion_authorized: false,
            membership: Membership::Static(members),
        }
    }

    fn dynamic<'a>(
        key: GroupRef<'a>,
        members: &'a [Recipient<'a>],
        candidates_scanned: usize,
    ) -> Group<'a> {
        Group {
            membership: Membership::Dynamic {
                members,
                candidates_scanned,
            },
            ..group(key, members)
        }
    }

    fn denied(roots: &[Recipient<'_>], groups: &[Group<'_>], limits: Limits, expected: Error) {
        let result = expand(TENANT, roots, groups, limits);
        assert_eq!(result.err(), Some(expected));
    }

    #[test]
    fn shared_groups_and_direct_recipients_share_one_distinct_cap() -> Result<(), Error> {
        let groups = [
            group(A, &[Nested(C), SECOND]),
            group(B, &[Nested(C)]),
            group(C, &[FIRST]),
        ];
        let roots = [
            SECOND,
            Nested(A),
            Nested(B),
            Mailbox("oNE+tAG@EXAMPLE.test"),
        ];
        let limits = Limits {
            max_recipients: 2,
            max_depth: 1,
            ..MAX_LIMITS
        };
        let plan = expand(TENANT, &roots, &groups, limits)?;
        let expected = ["one+tag@example.test", "two@example.test"];
        assert!(plan.recipients == expected);
        assert!(format!("{plan:?}") == "Expansion { recipient_count: 2 }");
        denied(
            &roots,
            &groups,
            Limits {
                max_recipients: 1,
                ..limits
            },
            Error::RecipientLimit,
        );
        Ok(())
    }

    #[test]
    fn self_and_indirect_cycles_are_case_insensitive() {
        let alias = Nested(reference("A@EXAMPLE.test"));
        denied(
            &[Nested(A)],
            &[group(A, &[alias])],
            MAX_LIMITS,
            Error::Cycle,
        );
        let back_edge = [FIRST, alias];
        let groups = [
            group(A, &[Nested(B)]),
            dynamic(B, &[Nested(C)], 1),
            group(C, &back_edge),
        ];
        denied(&[FIRST, Nested(A)], &groups, MAX_LIMITS, Error::Cycle);
    }

    #[test]
    fn deeper_revisit_cannot_skip_a_descendant_depth_check() -> Result<(), Error> {
        let groups = [
            group(A, &[Nested(B)]),
            group(B, &[Nested(C)]),
            group(C, &[FIRST]),
        ];
        let roots = [Nested(B), Nested(A)];
        let limits = Limits {
            max_depth: 2,
            ..MAX_LIMITS
        };
        assert_eq!(expand(TENANT, &roots, &groups, limits)?.recipients.len(), 1);
        denied(
            &roots,
            &groups,
            Limits {
                max_depth: 1,
                ..limits
            },
            Error::DepthLimit,
        );
        let flat = Limits {
            max_depth: 0,
            ..limits
        };
        assert!(expand(TENANT, &[Nested(C)], &groups, flat).is_ok());
        denied(&[Nested(B)], &groups, flat, Error::DepthLimit);
        Ok(())
    }

    #[test]
    fn scope_and_limits_checked_even_for_an_empty_envelope() {
        for tenant in [0, -1] {
            assert_eq!(
                expand(tenant, &[], &[], MAX_LIMITS).err(),
                Some(Error::InvalidScope)
            );
        }
        for limits in [
            Limits {
                max_depth: usize::MAX,
                ..MAX_LIMITS
            },
            Limits {
                max_recipients: 0,
                ..MAX_LIMITS
            },
            Limits {
                max_recipients: usize::MAX,
                ..MAX_LIMITS
            },
            Limits {
                max_fan_out: 0,
                ..MAX_LIMITS
            },
            Limits {
                max_fan_out: usize::MAX,
                ..MAX_LIMITS
            },
            Limits {
                max_dynamic_groups: usize::MAX,
                ..MAX_LIMITS
            },
            Limits {
                max_dynamic_candidates: usize::MAX,
                ..MAX_LIMITS
            },
        ] {
            denied(&[], &[], limits, Error::InvalidLimits);
        }
        denied(&[], &[], MAX_LIMITS, Error::EmptyEnvelope);
        denied(
            &[Nested(A)],
            &[group(A, &[])],
            MAX_LIMITS,
            Error::EmptyEnvelope,
        );
    }

    #[test]
    fn tenant_checked_on_roots_nested_edges_and_directory_rows() {
        let foreign = GroupRef { tenant_id: 8, ..B };
        let edge = [Nested(foreign)];
        let groups = [group(A, &edge), group(B, &[FIRST])];
        denied(&edge, &groups, MAX_LIMITS, Error::CrossTenant);
        denied(&[Nested(A)], &groups, MAX_LIMITS, Error::CrossTenant);
        denied(
            &[Nested(B)],
            &[group(foreign, &[FIRST])],
            MAX_LIMITS,
            Error::CrossTenant,
        );
    }

    #[test]
    fn each_protected_group_needs_its_own_grant() {
        for (hidden, restricted) in [(true, false), (false, true), (true, true)] {
            let parent = Group {
                hidden: true,
                expansion_authorized: true,
                ..group(A, &[Nested(B)])
            };
            let child = Group {
                hidden,
                restricted,
                ..dynamic(B, &[FIRST], 1)
            };
            let roots = [SECOND, Nested(A)];
            denied(&roots, &[parent, child], MAX_LIMITS, Error::Unauthorized);
            let approved = Group {
                expansion_authorized: true,
                ..child
            };
            assert!(expand(TENANT, &roots, &[parent, approved], MAX_LIMITS).is_ok());
        }
    }

    #[test]
    fn missing_ambiguous_or_misclassified_groups_never_become_leaves() {
        let roots = [FIRST, Nested(A)];
        denied(&roots, &[], MAX_LIMITS, Error::UnknownGroup);
        let unavailable = Group {
            membership: Membership::Unavailable,
            ..group(A, &[])
        };
        denied(
            &roots,
            &[unavailable],
            MAX_LIMITS,
            Error::IncompleteMembership,
        );
        let same = reference("A@Example.TEST");
        let groups = [group(A, &[FIRST]), group(same, &[SECOND])];
        denied(&roots, &groups, MAX_LIMITS, Error::InvalidInventory);
        denied(
            &[Mailbox(same.address)],
            &[group(A, &[FIRST])],
            MAX_LIMITS,
            Error::GroupAsMailbox,
        );
    }

    #[test]
    fn fan_out_counts_raw_mailbox_and_group_edges() {
        let groups = [group(A, &[FIRST, FIRST, Nested(B)]), group(B, &[FIRST])];
        let limits = Limits {
            max_fan_out: 3,
            max_recipients: 1,
            ..MAX_LIMITS
        };
        assert!(expand(TENANT, &[Nested(A)], &groups, limits).is_ok());
        denied(
            &[Nested(A)],
            &groups,
            Limits {
                max_fan_out: 2,
                ..limits
            },
            Error::FanOutLimit,
        );
    }

    #[test]
    fn dynamic_budget_counts_nonmatches_empty_results_and_repeated_paths() {
        let groups = [dynamic(A, &[FIRST], 3), dynamic(B, &[], 2)];
        let roots = [Nested(A), Nested(B), Nested(A)];
        let limits = Limits {
            max_dynamic_groups: 3,
            max_dynamic_candidates: 8,
            ..MAX_LIMITS
        };
        assert!(expand(TENANT, &roots, &groups, limits).is_ok());
        denied(
            &roots,
            &groups,
            Limits {
                max_dynamic_groups: 2,
                ..limits
            },
            Error::DynamicGroupLimit,
        );
        denied(
            &roots,
            &groups,
            Limits {
                max_dynamic_candidates: 7,
                ..limits
            },
            Error::DynamicCandidateLimit,
        );
        denied(
            &[FIRST, Nested(B)],
            &groups,
            Limits {
                max_dynamic_groups: 0,
                ..limits
            },
            Error::DynamicGroupLimit,
        );
        denied(
            &[Nested(A)],
            &[dynamic(A, &[FIRST], 0)],
            limits,
            Error::InvalidInventory,
        );
        denied(
            &[Nested(A)],
            &[dynamic(A, &[FIRST], usize::MAX)],
            limits,
            Error::DynamicCandidateLimit,
        );
    }

    #[test]
    fn raw_work_and_inventory_have_independent_bounds() {
        let roots = [Nested(A); 256];
        let exact = [FIRST; 255];
        assert!(expand(TENANT, &roots, &[group(A, &exact)], MAX_LIMITS).is_ok());
        let over = [FIRST; 256];
        denied(&roots, &[group(A, &over)], MAX_LIMITS, Error::VisitLimit);
        denied(
            &vec![FIRST; MAX_ROOTS + 1],
            &[],
            MAX_LIMITS,
            Error::InvalidInventory,
        );
        let names: Vec<_> = (0..MAX_GROUPS)
            .map(|n| format!("g{n}@example.test"))
            .collect();
        let mut groups: Vec<_> = names
            .iter()
            .map(|name| group(reference(name), &[]))
            .collect();
        assert!(expand(TENANT, &[FIRST], &groups, MAX_LIMITS).is_ok());
        groups.push(group(A, &[FIRST]));
        denied(&[FIRST], &groups, MAX_LIMITS, Error::InvalidInventory);
    }

    #[test]
    fn invalid_mailboxes_and_group_names_fail_without_echoing_input() {
        for address in [
            "",
            "missing",
            "a@@example.test",
            "a..b@example.test",
            "a@-example.test",
            "a@example..test",
            "a b@example.test",
            "a\t@example.test",
            "a@example.test\r\n",
            "a\u{0}@example.test",
            "a\u{202e}@example.test",
            "a@\u{2066}example.test",
            "a\u{2028}@example.test",
            "a@example.test\u{2029}",
            &format!("{}@example.test", "a".repeat(65)),
            &format!("a@{}.test", "b".repeat(64)),
            &format!("a@{}", "x.".repeat(130)),
        ] {
            let members = [FIRST, Mailbox(address)];
            let error = expand(TENANT, &[Nested(A)], &[group(A, &members)], MAX_LIMITS)
                .expect_err("malformed mailbox admitted");
            assert_eq!(error, Error::InvalidAddress);
            assert!(format!("{error:?} {error}") == "InvalidAddress InvalidAddress");
            denied(
                &[Nested(reference(address))],
                &[],
                MAX_LIMITS,
                Error::InvalidAddress,
            );
            denied(
                &[FIRST],
                &[group(reference(address), &[])],
                MAX_LIMITS,
                Error::InvalidAddress,
            );
        }
    }
}
