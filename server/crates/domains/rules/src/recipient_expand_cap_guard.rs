//! Sender-aware preflight for one transport envelope and one tenant. Supply
//! all original and rule-added roots together, with aliases resolved and group
//! classification from a complete, authorized static directory snapshot.
//! Missing or partial membership must never be represented as an empty list.
//! No lookups outside the snapshot, delivery, or state shared across tenants.
#![forbid(unsafe_code)]

pub use crate::recipient_expand_cap::{
    Error, Expansion, GroupRef, Recipient, MAX_GROUPS, MAX_ROOTS, MAX_VISITS,
};
use std::collections::{HashMap, HashSet};

/// Trusted transport evidence scoped to the receiving tenant. The address
/// must be verified, and internal status must never be inferred from a header
/// or a matching domain.
#[derive(Clone, Copy)]
pub struct Sender<'a> {
    pub tenant_id: i64,
    pub address: &'a str,
    pub internal: bool,
}

#[derive(Clone, Copy)]
pub struct Group<'a> {
    pub key: GroupRef<'a>,
    pub internal_only: bool,
    /// Additional exact sender restriction. None is unrestricted, Some(&[])
    /// denies everyone. A parent grant never authorizes a child.
    pub sender_allowlist: Option<&'a [&'a str]>,
    pub members: &'a [Recipient<'a>],
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Limits {
    /// A root group has depth zero.
    pub max_depth: usize,
    /// Immediate member slots per group, including duplicates and groups.
    pub max_fan_out: usize,
    /// Raw mailbox occurrences across all paths, including direct roots.
    pub max_expanded: usize,
    /// Distinct delivery addresses after ASCII case folding.
    pub max_recipients: usize,
}

const BASE: crate::recipient_expand_cap::Limits = crate::recipient_expand_cap::MAX_LIMITS;
pub const MAX_LIMITS: Limits = Limits {
    max_depth: BASE.max_depth,
    max_fan_out: BASE.max_fan_out,
    max_expanded: MAX_VISITS,
    max_recipients: BASE.max_recipients,
};

// Match the transport rules' bare ASCII dot-atom subset. Like forward_target_guard,
// use authz's HTTPS special-host parser (same IDNA checks as url::Host::parse).
// It also accepts public IPs, so exclude every numeric final label first.
fn validate_address(address: &str) -> Result<(), Error> {
    if address.len() > 254 {
        return Err(Error::InvalidAddress);
    }
    let (local, domain) = address.split_once('@').ok_or(Error::InvalidAddress)?;
    let (_, last) = domain.rsplit_once('.').ok_or(Error::InvalidAddress)?;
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
        || last.bytes().all(|b| b.is_ascii_digit())
        || last
            .strip_prefix("0x")
            .or_else(|| last.strip_prefix("0X"))
            .is_some_and(|hex| hex.bytes().all(|b| b.is_ascii_hexdigit()))
    {
        return Err(Error::InvalidAddress);
    }
    let mut url = String::new();
    url.try_reserve_exact("https://".len() + 253)
        .map_err(|_| Error::Capacity)?;
    url.push_str("https://");
    url.push_str(domain);
    if !setjoin_authz::ssrf::valid_url(&url) {
        return Err(Error::InvalidAddress);
    }
    Ok(())
}

fn canonical(address: &str) -> Result<String, Error> {
    validate_address(address)?;
    let mut key = String::new();
    key.try_reserve_exact(address.len())
        .map_err(|_| Error::Capacity)?;
    key.push_str(address);
    key.make_ascii_lowercase();
    Ok(key)
}

// Check even unreferenced edges before indexing any group or testing a grant.
// Bound the whole supplied inventory independently of work on repeated paths.
fn check_scope(tenant_id: i64, roots: &[Recipient<'_>], groups: &[Group<'_>]) -> Result<(), Error> {
    if roots.len() > MAX_ROOTS || groups.len() > MAX_GROUPS {
        return Err(Error::InvalidInventory);
    }
    let mut slots = MAX_VISITS;
    for group in groups {
        if group.key.tenant_id != tenant_id {
            return Err(Error::CrossTenant);
        }
        let senders = group.sender_allowlist.unwrap_or_default();
        slots = slots
            .checked_sub(group.members.len())
            .and_then(|left| left.checked_sub(senders.len()))
            .ok_or(Error::InvalidInventory)?;
    }
    for recipient in roots.iter().chain(groups.iter().flat_map(|g| g.members)) {
        if matches!(recipient, Recipient::Group(key) if key.tenant_id != tenant_id) {
            return Err(Error::CrossTenant);
        }
    }
    Ok(())
}

impl Group<'_> {
    fn permits(&self, sender: Sender<'_>) -> Result<bool, Error> {
        let mut listed = self.sender_allowlist.is_none();
        for address in self.sender_allowlist.unwrap_or_default() {
            // Validate the entire list, even after a match.
            validate_address(address)?;
            listed |= address.eq_ignore_ascii_case(sender.address);
        }
        Ok(listed && (!self.internal_only || sender.internal))
    }
}

// Retain denied keys so a mailbox classification cannot bypass a restriction.
type Directory<'a> = HashMap<String, Option<&'a [Recipient<'a>]>>;

struct Walk<'a> {
    directory: &'a Directory<'a>,
    limits: Limits,
    visits_left: usize,
    expanded_left: usize,
    visited: HashSet<&'a str>,
    unique: HashSet<String>,
}

impl<'a> Walk<'a> {
    // Recursion is bounded by the hard depth ceiling, regardless of input.
    // Remove completed groups so shared subtrees are charged on every path.
    fn visit(&mut self, recipients: &[Recipient<'_>], depth: usize) -> Result<(), Error> {
        self.visits_left = self
            .visits_left
            .checked_sub(recipients.len())
            .ok_or(Error::VisitLimit)?;
        for recipient in recipients {
            match recipient {
                Recipient::Mailbox(address) => {
                    self.expanded_left = self
                        .expanded_left
                        .checked_sub(1)
                        .ok_or(Error::RecipientLimit)?;
                    let key = canonical(address)?;
                    if self.directory.contains_key(&key) {
                        return Err(Error::GroupAsMailbox);
                    }
                    if !self.unique.contains(&key) {
                        if self.unique.len() >= self.limits.max_recipients {
                            return Err(Error::RecipientLimit);
                        }
                        self.unique.insert(key);
                    }
                }
                Recipient::Group(reference) => {
                    if depth > self.limits.max_depth {
                        return Err(Error::DepthLimit);
                    }
                    let key = canonical(reference.address)?;
                    let (name, members) = self
                        .directory
                        .get_key_value(&key)
                        .ok_or(Error::UnknownGroup)?;
                    let members = members.ok_or(Error::Unauthorized)?;
                    if members.len() > self.limits.max_fan_out {
                        return Err(Error::FanOutLimit);
                    }
                    self.visited.try_reserve(1).map_err(|_| Error::Capacity)?;
                    if !self.visited.insert(name) {
                        return Err(Error::Cycle);
                    }
                    self.visit(members, depth.checked_add(1).ok_or(Error::DepthLimit)?)?;
                    self.visited.remove(name.as_str());
                }
            }
        }
        Ok(())
    }
}

/// Return only a complete, nonempty, sorted delivery set. Errors and the
/// expansion's Debug representation contain no addresses or group names.
pub fn expand(
    tenant_id: i64,
    sender: Sender<'_>,
    roots: &[Recipient<'_>],
    groups: &[Group<'_>],
    limits: Limits,
) -> Result<Expansion, Error> {
    if tenant_id <= 0 || sender.tenant_id != tenant_id {
        return Err(Error::InvalidScope);
    }
    if limits.max_depth > MAX_LIMITS.max_depth
        || !(1..=MAX_LIMITS.max_fan_out).contains(&limits.max_fan_out)
        || !(1..=MAX_LIMITS.max_expanded).contains(&limits.max_expanded)
        || !(1..=MAX_LIMITS.max_recipients).contains(&limits.max_recipients)
    {
        return Err(Error::InvalidLimits);
    }
    validate_address(sender.address)?;
    check_scope(tenant_id, roots, groups)?;
    let mut directory = Directory::new();
    directory
        .try_reserve(groups.len())
        .map_err(|_| Error::Capacity)?;
    for group in groups {
        let key = canonical(group.key.address)?;
        let members = group.permits(sender)?.then_some(group.members);
        if directory.insert(key, members).is_some() {
            return Err(Error::InvalidInventory);
        }
    }
    let mut walk = Walk {
        directory: &directory,
        limits,
        visits_left: MAX_VISITS,
        expanded_left: limits.max_expanded,
        visited: HashSet::new(),
        unique: HashSet::new(),
    };
    walk.unique
        .try_reserve(limits.max_recipients)
        .map_err(|_| Error::Capacity)?;
    walk.visit(roots, 0)?;
    if walk.unique.is_empty() {
        return Err(Error::EmptyEnvelope);
    }
    let mut recipients = Vec::new();
    recipients
        .try_reserve_exact(walk.unique.len())
        .map_err(|_| Error::Capacity)?;
    recipients.extend(walk.unique);
    recipients.sort_unstable();
    Ok(Expansion { recipients })
}

#[cfg(test)]
mod tests {
    use super::*;
    use Recipient::{Group as Nested, Mailbox};

    const TENANT: i64 = 7;
    const SENDER: Sender<'static> = Sender {
        tenant_id: TENANT,
        address: "Alice+Ops@Example.test",
        internal: true,
    };
    const A: GroupRef<'static> = key("private@example.test");
    const B: GroupRef<'static> = key("nested@example.test");
    const C: GroupRef<'static> = key("shared@example.test");
    const ONE: Recipient<'static> = Mailbox("One@Example.TEST");
    const TWO: Recipient<'static> = Mailbox("two@example.test");

    const fn key(address: &str) -> GroupRef<'_> {
        GroupRef {
            tenant_id: TENANT,
            address,
        }
    }

    fn group<'a>(key: GroupRef<'a>, members: &'a [Recipient<'a>]) -> Group<'a> {
        Group {
            key,
            members,
            internal_only: false,
            sender_allowlist: None,
        }
    }

    fn denied(roots: &[Recipient<'_>], groups: &[Group<'_>], limits: Limits, reason: Error) {
        assert_eq!(
            expand(TENANT, SENDER, roots, groups, limits).err(),
            Some(reason)
        );
    }

    #[test]
    fn scope_precedes_directory_resolution_and_grants() {
        let foreign = GroupRef {
            tenant_id: 8,
            address: "invalid",
        };
        let roots = [Nested(A)];
        for tenant_id in [0, -1, 8] {
            let sender = Sender {
                tenant_id,
                address: "invalid",
                ..SENDER
            };
            assert_eq!(
                expand(TENANT, sender, &roots, &[], MAX_LIMITS).err(),
                Some(Error::InvalidScope)
            );
            if tenant_id <= 0 {
                assert_eq!(
                    expand(tenant_id, sender, &roots, &[], MAX_LIMITS).err(),
                    Some(Error::InvalidScope)
                );
            }
        }
        denied(
            &[Nested(A), Nested(foreign)],
            &[],
            MAX_LIMITS,
            Error::CrossTenant,
        );
        denied(
            &roots,
            &[group(foreign, &[ONE])],
            MAX_LIMITS,
            Error::CrossTenant,
        );
        let edges = [Nested(foreign)];
        denied(&roots, &[group(A, &edges)], MAX_LIMITS, Error::CrossTenant);
    }

    #[test]
    fn sender_rules_are_conjunctive_and_apply_to_every_group() {
        let parent = Group {
            sender_allowlist: Some(&["ALICE+ops@EXAMPLE.TEST"]),
            ..group(A, &[Nested(B)])
        };
        let child = Group {
            internal_only: true,
            sender_allowlist: Some(&["other@example.test", "alice+ops@example.test"]),
            ..group(B, &[ONE])
        };
        let roots = [TWO, Nested(A)];
        assert!(expand(TENANT, SENDER, &roots, &[parent, child], MAX_LIMITS).is_ok());
        let external = Sender {
            internal: false,
            ..SENDER
        };
        assert_eq!(
            expand(TENANT, external, &roots, &[parent, child], MAX_LIMITS).err(),
            Some(Error::Unauthorized)
        );
        let public = Group {
            internal_only: false,
            ..child
        };
        assert!(expand(TENANT, external, &roots, &[parent, public], MAX_LIMITS).is_ok());
        for list in [
            &[][..],
            &["alice@example.test"],
            &["alice+ops@example.test.evil"],
        ] {
            let restricted = Group {
                sender_allowlist: Some(list),
                ..child
            };
            denied(
                &roots,
                &[parent, restricted],
                MAX_LIMITS,
                Error::Unauthorized,
            );
        }
        let denied_parent = Group {
            sender_allowlist: Some(&[]),
            ..parent
        };
        let error = expand(TENANT, SENDER, &roots, &[denied_parent, child], MAX_LIMITS)
            .expect_err("restricted parent");
        assert_eq!(format!("{error:?} {error}"), "Unauthorized Unauthorized");
    }

    #[test]
    fn ambiguous_missing_or_misclassified_groups_never_deliver() {
        let alias = key("PRIVATE@EXAMPLE.TEST");
        let roots = [ONE, Nested(A)];
        denied(&roots, &[], MAX_LIMITS, Error::UnknownGroup);
        denied(
            &roots,
            &[group(A, &[ONE]), group(alias, &[TWO])],
            MAX_LIMITS,
            Error::InvalidInventory,
        );
        let restricted = Group {
            sender_allowlist: Some(&[]),
            ..group(A, &[ONE])
        };
        denied(
            &[Mailbox(alias.address)],
            &[restricted],
            MAX_LIMITS,
            Error::GroupAsMailbox,
        );
        denied(
            &[Nested(A)],
            &[group(A, &[])],
            MAX_LIMITS,
            Error::EmptyEnvelope,
        );
        denied(&[], &[], MAX_LIMITS, Error::EmptyEnvelope);
    }

    #[test]
    fn active_set_catches_direct_and_indirect_case_folded_cycles() {
        let back = [TWO, Nested(key("PRIVATE@Example.TEST"))];
        let roots = [ONE, Nested(A)];
        denied(&roots, &[group(A, &back)], MAX_LIMITS, Error::Cycle);
        let groups = [
            group(A, &[Nested(B)]),
            group(B, &[Nested(C)]),
            group(C, &back),
        ];
        let error = expand(TENANT, SENDER, &roots, &groups, MAX_LIMITS).expect_err("cycle");
        assert_eq!(format!("{error:?} {error}"), "Cycle Cycle");
    }

    #[test]
    fn shared_descendants_are_rechecked_at_their_actual_depth() {
        let roots = [Nested(B), Nested(A)];
        let groups = [
            group(A, &[Nested(B)]),
            group(B, &[Nested(C)]),
            group(C, &[ONE]),
        ];
        let limits = Limits {
            max_depth: 2,
            ..MAX_LIMITS
        };
        assert!(expand(TENANT, SENDER, &roots, &groups, limits).is_ok());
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
        assert!(expand(TENANT, SENDER, &[Nested(C)], &groups, flat).is_ok());
        denied(&[Nested(B)], &groups, flat, Error::DepthLimit);
    }

    #[test]
    fn cumulative_occurrences_distinct_delivery_and_fan_out_are_independent() -> Result<(), Error> {
        let roots = [TWO, Nested(A), Nested(B), Mailbox("one@example.test")];
        let groups = [
            group(A, &[Nested(C), TWO]),
            group(B, &[Nested(C)]),
            group(C, &[ONE]),
        ];
        let limits = Limits {
            max_expanded: 5,
            max_recipients: 2,
            max_fan_out: 2,
            max_depth: 1,
        };
        let expansion = expand(TENANT, SENDER, &roots, &groups, limits)?;
        assert!(expansion.recipients == ["one@example.test", "two@example.test"]);
        assert_eq!(format!("{expansion:?}"), "Expansion { recipient_count: 2 }");
        denied(
            &roots,
            &groups,
            Limits {
                max_expanded: 4,
                ..limits
            },
            Error::RecipientLimit,
        );
        denied(
            &roots,
            &groups,
            Limits {
                max_recipients: 1,
                ..limits
            },
            Error::RecipientLimit,
        );
        denied(
            &roots,
            &groups,
            Limits {
                max_fan_out: 1,
                ..limits
            },
            Error::FanOutLimit,
        );
        Ok(())
    }

    #[test]
    fn repeated_empty_paths_cannot_evade_the_work_budget() {
        let roots = [Nested(A); 256];
        let exact = [Nested(B); 255];
        let over = [Nested(B); 256];
        let empty = group(B, &[]);
        denied(
            &roots,
            &[group(A, &exact), empty],
            MAX_LIMITS,
            Error::EmptyEnvelope,
        );
        denied(
            &roots,
            &[group(A, &over), empty],
            MAX_LIMITS,
            Error::VisitLimit,
        );
    }

    #[test]
    fn invalid_limits_and_oversized_snapshots_fail_before_lookup() {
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
                max_expanded: 0,
                ..MAX_LIMITS
            },
            Limits {
                max_expanded: usize::MAX,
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
        ] {
            denied(&[Nested(A)], &[], limits, Error::InvalidLimits);
        }
        denied(
            &vec![ONE; MAX_ROOTS + 1],
            &[],
            MAX_LIMITS,
            Error::InvalidInventory,
        );
        denied(
            &[ONE],
            &vec![group(A, &[]); MAX_GROUPS + 1],
            MAX_LIMITS,
            Error::InvalidInventory,
        );
        let senders = vec![SENDER.address; MAX_VISITS];
        let oversized = Group {
            sender_allowlist: Some(&senders),
            ..group(A, &[ONE])
        };
        denied(
            &[Nested(A)],
            &[oversized],
            MAX_LIMITS,
            Error::InvalidInventory,
        );
    }

    #[test]
    fn malformed_addresses_are_rejected_in_every_role_without_echo() {
        for address in [
            "",
            "a..b@test.example",
            "a@@example.test",
            "a@localhost",
            "a@-bad.test",
            "a@example..test",
            "a@example.test:443",
            "a@xn--a.test",
            "a@0x08080808",
            "a@0x08.0X08.0x08.0X08",
            "a@8.8.8.8",
            "a@010.010.010.010",
            "a\t@example.test",
            "a@example.test\r\n",
            "a\u{202e}@example.test",
            "a\u{200b}@example.test",
            "a\u{feff}@example.test",
            "a\u{ad}@example.test",
            "a\u{34f}@example.test",
            "a\u{180e}@example.test",
            "a\u{2028}@example.test",
            "a\u{2029}@example.test",
            "a\u{e0061}@example.test",
            &format!("{}@example.test", "x".repeat(65)),
            &format!("a@{}.test", "x".repeat(64)),
            &format!("a@{}", "x.".repeat(130)),
        ] {
            let sender = Sender { address, ..SENDER };
            let error = expand(TENANT, sender, &[ONE], &[], MAX_LIMITS).expect_err("sender");
            assert_eq!(
                format!("{error:?} {error}"),
                "InvalidAddress InvalidAddress"
            );
            let members = [ONE, Mailbox(address)];
            denied(
                &[Nested(A)],
                &[group(A, &members)],
                MAX_LIMITS,
                Error::InvalidAddress,
            );
            denied(
                &[Nested(key(address))],
                &[],
                MAX_LIMITS,
                Error::InvalidAddress,
            );
            denied(
                &[ONE],
                &[group(key(address), &[])],
                MAX_LIMITS,
                Error::InvalidAddress,
            );
            let list = [SENDER.address, address];
            let malformed = Group {
                sender_allowlist: Some(&list),
                ..group(A, &[ONE])
            };
            denied(
                &[Nested(A)],
                &[malformed],
                MAX_LIMITS,
                Error::InvalidAddress,
            );
        }
        assert!(validate_address("user@xn--bcher-kva.test").is_ok());
    }
}
