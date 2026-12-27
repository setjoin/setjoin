//! Offline RulesQuota and forwarding checks for one mailbox's proposed rule set.
//! Supply a trusted tenant directory and decoded rules from the same snapshot.
//! Only enabled rules consume quota or participate in delivery. Recheck on enable.
//! All report indices refer to the original input, starting at zero.
#![forbid(unsafe_code)]

use std::collections::{btree_map::Entry, BTreeMap, BTreeSet};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum QuotaError {
    OutOfRange,
    UsageOverflow,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct RulesQuota(u64);

impl RulesQuota {
    pub const MIN_BYTES: u64 = 64 * 1024;
    pub const MAX_BYTES: u64 = 256 * 1024;

    pub fn from_bytes(bytes: u64) -> Result<Self, QuotaError> {
        if !(Self::MIN_BYTES..=Self::MAX_BYTES).contains(&bytes) {
            return Err(QuotaError::OutOfRange);
        }
        Ok(Self(bytes))
    }

    pub fn from_kib(kib: u64) -> Result<Self, QuotaError> {
        Self::from_bytes(kib.checked_mul(1024).ok_or(QuotaError::OutOfRange)?)
    }

    pub fn bytes(self) -> u64 {
        self.0
    }
}

/// Expand multi-recipient actions into one entry per destination. Local actions
/// carry their encoded payload and must never hide a forwarding destination.
#[derive(Clone, Copy)]
pub enum Action<'a> {
    Local(&'a [u8]),
    ForwardTo(&'a str),
    ForwardAsAttachmentTo(&'a str),
    RedirectTo(&'a str),
}

#[derive(Clone, Copy)]
pub struct InboxRule<'a> {
    pub name: &'a str,
    pub enabled: bool,
    pub priority: u32,
    pub stop_processing: bool,
    /// Canonical encoded predicates. Empty slices mean no restrictions.
    pub conditions: &'a [u8],
    pub exceptions: &'a [u8],
    pub actions: &'a [Action<'a>],
    /// Source-specific bytes outside the payloads above, including rule and
    /// action framing, flags, priority, provider data and recipient metadata.
    pub overhead_bytes: u64,
}

impl InboxRule<'_> {
    /// Size if enabled. Count binary payloads verbatim and the original name
    /// and each SMTP destination as NUL-terminated UTF-16LE. Exact for this
    /// representation. Native store estimates depend on supplied overhead.
    pub fn estimate_bytes(&self) -> Result<u64, QuotaError> {
        let mut bytes = self.overhead_bytes;
        for size in [
            utf16z_bytes(self.name)?,
            checked_len(self.conditions.len())?,
            checked_len(self.exceptions.len())?,
        ] {
            bytes = bytes.checked_add(size).ok_or(QuotaError::UsageOverflow)?;
        }
        for action in self.actions {
            let size = match action {
                Action::Local(payload) => checked_len(payload.len())?,
                Action::ForwardTo(to)
                | Action::ForwardAsAttachmentTo(to)
                | Action::RedirectTo(to) => utf16z_bytes(to)?,
            };
            bytes = bytes.checked_add(size).ok_or(QuotaError::UsageOverflow)?;
        }
        Ok(bytes)
    }
}

fn checked_len(len: usize) -> Result<u64, QuotaError> {
    u64::try_from(len).map_err(|_| QuotaError::UsageOverflow)
}

fn utf16z_bytes(text: &str) -> Result<u64, QuotaError> {
    checked_len(text.encode_utf16().count())?
        .checked_add(1)
        .and_then(|units| units.checked_mul(2))
        .ok_or(QuotaError::UsageOverflow)
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ExternalForwarding {
    Block,
    Allow,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum PolicyError {
    InvalidAddress,
    InvalidDomain,
    ConflictingAlias,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum BlockReason {
    InvalidRecipient,
    ExternalForwarding,
    ForwardingLoop,
}

pub struct ForwardingPolicy {
    mailbox: String,
    domains: BTreeSet<String>,
    aliases: BTreeMap<String, String>,
    external: ExternalForwarding,
}

impl ForwardingPolicy {
    /// Supply exact accepted domains and (alias, destination) pairs, including
    /// aliases of this mailbox. Use bare ASCII dot-atom addresses and DNS names.
    /// The policy applies to every hop, even through an internal alias.
    pub fn new(
        mailbox: &str,
        internal_domains: &[&str],
        aliases: &[(&str, &str)],
        external: ExternalForwarding,
    ) -> Result<Self, PolicyError> {
        let mailbox = address(mailbox).ok_or(PolicyError::InvalidAddress)?;
        let mut domains = BTreeSet::new();
        for domain in internal_domains {
            let domain = domain.trim_matches(' ');
            if !valid_domain(domain) {
                return Err(PolicyError::InvalidDomain);
            }
            domains.insert(domain.to_ascii_lowercase());
        }
        let mut routes = BTreeMap::new();
        for &(alias, target) in aliases {
            let alias = address(alias).ok_or(PolicyError::InvalidAddress)?;
            let target = address(target).ok_or(PolicyError::InvalidAddress)?;
            if routes.get(&alias).is_some_and(|old| old != &target) {
                return Err(PolicyError::ConflictingAlias);
            }
            routes.insert(alias, target);
        }
        Ok(Self {
            mailbox,
            domains,
            aliases: routes,
            external,
        })
    }

    fn check_recipient(&self, recipient: &str) -> Result<(), BlockReason> {
        let recipient = address(recipient).ok_or(BlockReason::InvalidRecipient)?;
        let mut current = recipient.as_str();
        let mut visited = BTreeSet::new();
        let mut external = false;
        loop {
            if current == self.mailbox {
                return Err(BlockReason::ForwardingLoop);
            }
            let (_, domain) = current
                .split_once('@')
                .ok_or(BlockReason::InvalidRecipient)?;
            external |= !self.domains.contains(domain);
            let Some(next) = self.aliases.get(current) else {
                break;
            };
            if !visited.insert(current) {
                return Err(BlockReason::ForwardingLoop);
            }
            current = next;
        }
        if external && self.external == ExternalForwarding::Block {
            return Err(BlockReason::ExternalForwarding);
        }
        Ok(())
    }
}

fn valid_domain(domain: &str) -> bool {
    domain.len() <= 253
        && domain.split('.').all(|label| {
            (1..=63).contains(&label.len())
                && !label.starts_with('-')
                && !label.ends_with('-')
                && label
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || b == b'-')
        })
}

fn address(value: &str) -> Option<String> {
    let value = value.trim_matches(' ');
    let (local, domain) = value.split_once('@')?;
    if value.len() > 254
        || local.len() > 64
        || !valid_domain(domain)
        || !local.split('.').all(|atom| {
            !atom.is_empty()
                && atom
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || b"!#$%&'*+-/=?^_`{|}~".contains(&b))
        })
    {
        return None;
    }
    Some(value.to_ascii_lowercase())
}

#[derive(Debug, PartialEq, Eq)]
pub struct BlockedAction {
    pub rule_index: usize,
    pub action_index: usize,
    pub reason: BlockReason,
}

#[derive(Debug, PartialEq, Eq)]
pub struct DuplicateStop {
    pub first_index: usize,
    pub shadowed_index: usize,
}

#[derive(Debug, PartialEq, Eq)]
pub struct Report {
    pub quota: RulesQuota,
    pub used_bytes: u64,
    pub execution_order: Vec<usize>,
    pub blocked: Vec<BlockedAction>,
    pub conflicts: Vec<DuplicateStop>,
}

impl Report {
    pub fn over_quota(&self) -> bool {
        self.used_bytes > self.quota.bytes()
    }

    /// Duplicate stops are advisory. A blocked action rejects the whole set.
    pub fn is_allowed(&self) -> bool {
        !self.over_quota() && self.blocked.is_empty()
    }
}

/// Check the entire proposed snapshot, including shadowed and blocked rules.
/// Lower priority numbers run first, with input order breaking ties. Two stops
/// conflict when both their conditions and exceptions are byte-identical,
/// regardless of name, priority or actions. Report the first blocker each time.
pub fn evaluate(
    quota: RulesQuota,
    policy: &ForwardingPolicy,
    rules: &[InboxRule<'_>],
) -> Result<Report, QuotaError> {
    let mut ordered: Vec<_> = rules
        .iter()
        .enumerate()
        .filter(|(_, r)| r.enabled)
        .collect();
    ordered.sort_by_key(|(_, r)| r.priority);
    let mut stops = BTreeMap::new();
    let mut report = Report {
        quota,
        used_bytes: 0,
        execution_order: Vec::with_capacity(ordered.len()),
        blocked: Vec::new(),
        conflicts: Vec::new(),
    };
    for (rule_index, rule) in ordered {
        report.execution_order.push(rule_index);
        report.used_bytes = report
            .used_bytes
            .checked_add(rule.estimate_bytes()?)
            .ok_or(QuotaError::UsageOverflow)?;
        if rule.stop_processing {
            match stops.entry((rule.conditions, rule.exceptions)) {
                Entry::Vacant(entry) => {
                    entry.insert(rule_index);
                }
                Entry::Occupied(entry) => report.conflicts.push(DuplicateStop {
                    first_index: *entry.get(),
                    shadowed_index: rule_index,
                }),
            }
        }
        for (action_index, action) in rule.actions.iter().enumerate() {
            let recipient = match action {
                Action::Local(_) => continue,
                Action::ForwardTo(to)
                | Action::ForwardAsAttachmentTo(to)
                | Action::RedirectTo(to) => to,
            };
            if let Err(reason) = policy.check_recipient(recipient) {
                report.blocked.push(BlockedAction {
                    rule_index,
                    action_index,
                    reason,
                });
            }
        }
    }
    Ok(report)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn rule<'a>(actions: &'a [Action<'a>]) -> InboxRule<'a> {
        InboxRule {
            name: "A",
            enabled: true,
            priority: 0,
            stop_processing: false,
            conditions: &[],
            exceptions: &[],
            actions,
            overhead_bytes: 0,
        }
    }

    fn policy(external: ExternalForwarding) -> ForwardingPolicy {
        ForwardingPolicy::new(
            "Owner@Example.test",
            &["EXAMPLE.test", "other.test"],
            &[
                ("alias@example.test", "owner@example.test"),
                ("indirect@other.test", "ALIAS@EXAMPLE.TEST"),
                ("a@example.test", "b@example.test"),
                ("B@example.test", "a@EXAMPLE.test"),
                ("out@example.test", "user@outside.test"),
                ("back@outside.test", "user@example.test"),
            ],
            external,
        )
        .expect("valid test directory")
    }

    #[test]
    fn quota_range_is_inclusive_and_byte_precise() -> Result<(), QuotaError> {
        assert_eq!(RulesQuota::from_kib(64)?.bytes(), 65_536);
        assert_eq!(RulesQuota::from_kib(256)?.bytes(), 262_144);
        assert_eq!(RulesQuota::from_bytes(65_537)?.bytes(), 65_537);
        for bytes in [0, 65_535, 262_145, u64::MAX] {
            assert_eq!(RulesQuota::from_bytes(bytes), Err(QuotaError::OutOfRange));
        }
        for kib in [63, 257, u64::MAX] {
            assert_eq!(RulesQuota::from_kib(kib), Err(QuotaError::OutOfRange));
        }
        Ok(())
    }

    #[test]
    fn counts_utf16_terminators_binary_payloads_and_overhead() {
        let actions = [
            Action::Local(&[0, 255, 0]),
            Action::ForwardTo("a@b"),
            Action::RedirectTo("c@d"),
            Action::ForwardAsAttachmentTo("e@f"),
        ];
        let item = InboxRule {
            name: "é📬",
            conditions: &[0, 1],
            exceptions: &[2],
            overhead_bytes: 11,
            ..rule(&actions)
        };
        // Four UTF-16 units for the name including NUL, four per recipient.
        assert_eq!(item.estimate_bytes(), Ok(11 + 8 + 2 + 1 + 3 + 3 * 8));
    }

    #[test]
    fn checks_the_combined_total_without_rounding_or_early_exit() -> Result<(), QuotaError> {
        let quota = RulesQuota::from_kib(64)?;
        let policy = policy(ExternalForwarding::Block);
        let first = InboxRule {
            overhead_bytes: 65_528,
            ..rule(&[])
        };
        let second = rule(&[]);
        let exact = evaluate(quota, &policy, &[first, second])?;
        assert_eq!(exact.used_bytes, 65_536);
        assert!(exact.is_allowed());

        let extra = InboxRule {
            conditions: &[1],
            ..second
        };
        let over = evaluate(quota, &policy, &[first, extra])?;
        assert_eq!(over.used_bytes, 65_537);
        assert!(over.over_quota());
        assert!(!over.is_allowed());

        let blocked = rule(&[Action::RedirectTo("user@outside.test")]);
        let all = evaluate(quota, &policy, &[first, extra, blocked])?;
        assert_eq!(all.blocked.len(), 1);
        assert_eq!(all.used_bytes, 65_577);
        Ok(())
    }

    #[test]
    fn distinguishes_per_rule_and_aggregate_overflow() -> Result<(), QuotaError> {
        let mut item = InboxRule {
            overhead_bytes: u64::MAX,
            ..rule(&[])
        };
        assert_eq!(item.estimate_bytes(), Err(QuotaError::UsageOverflow));
        item.overhead_bytes = u64::MAX - 4;
        assert_eq!(item.estimate_bytes(), Ok(u64::MAX));
        assert_eq!(
            evaluate(
                RulesQuota::from_kib(256)?,
                &policy(ExternalForwarding::Allow),
                &[item, rule(&[])]
            ),
            Err(QuotaError::UsageOverflow)
        );
        Ok(())
    }

    #[test]
    fn accepts_underscores_in_mailbox_alias_and_forwarding_addresses() -> Result<(), QuotaError> {
        let policy = ForwardingPolicy::new(
            "first_last@example.test",
            &["example.test"],
            &[("svc_alerts@example.test", "on_call@example.test")],
            ExternalForwarding::Block,
        )
        .expect("underscores are valid in local parts");
        let actions = [Action::ForwardTo("svc_alerts@example.test")];
        let report = evaluate(RulesQuota::from_kib(64)?, &policy, &[rule(&actions)])?;
        assert!(report.is_allowed());
        Ok(())
    }

    #[test]
    fn blocks_every_external_action_and_checks_alias_hops() -> Result<(), QuotaError> {
        let actions = [
            Action::Local(b"read"),
            Action::ForwardTo(" Team@OTHER.test "),
            Action::ForwardTo("user@outside.test"),
            Action::RedirectTo("user@sub.example.test"),
            Action::ForwardAsAttachmentTo("user@example.test.invalid"),
            Action::ForwardTo("out@example.test"),
            Action::RedirectTo("back@outside.test"),
        ];
        let rules = [rule(&actions)];
        let quota = RulesQuota::from_kib(128)?;
        let denied = evaluate(quota, &policy(ExternalForwarding::Block), &rules)?;
        assert!(!denied.is_allowed());
        assert_eq!(
            denied.blocked,
            (2..=6)
                .map(|action_index| BlockedAction {
                    rule_index: 0,
                    action_index,
                    reason: BlockReason::ExternalForwarding,
                })
                .collect::<Vec<_>>()
        );
        let allowed = evaluate(quota, &policy(ExternalForwarding::Allow), &rules)?;
        assert!(allowed.is_allowed());
        assert_eq!(denied.used_bytes, allowed.used_bytes);
        Ok(())
    }

    #[test]
    fn self_and_alias_cycles_are_blocked_even_when_external_is_allowed() {
        let policy = policy(ExternalForwarding::Allow);
        for target in [
            " OWNER@example.test ",
            "alias@example.test",
            "indirect@other.test",
            "b@example.test",
        ] {
            assert_eq!(
                policy.check_recipient(target),
                Err(BlockReason::ForwardingLoop)
            );
        }
        assert_eq!(policy.check_recipient("another@example.test"), Ok(()));
    }

    #[test]
    fn invalid_addresses_and_ambiguous_directory_entries_fail_closed() {
        let allow = ExternalForwarding::Allow;
        let policy = policy(allow);
        for invalid in [
            "",
            "@example.test",
            "x@@example.test",
            "x@a..b",
            "x@y,other@example.test",
            "x@y\r\n",
            "x..y@example.test",
        ] {
            assert_eq!(
                policy.check_recipient(invalid),
                Err(BlockReason::InvalidRecipient)
            );
        }
        assert!(matches!(
            ForwardingPolicy::new("owner@example.test", &["*.test"], &[], allow),
            Err(PolicyError::InvalidDomain)
        ));
        assert!(matches!(
            ForwardingPolicy::new(
                "owner@example.test",
                &[],
                &[("a@b", "c@d"), ("A@B", "e@f")],
                allow
            ),
            Err(PolicyError::ConflictingAlias)
        ));
        assert!(matches!(
            ForwardingPolicy::new("owner@example.test", &[], &[("a@b", "")], allow),
            Err(PolicyError::InvalidAddress)
        ));
    }

    #[test]
    fn shadowed_redirect_still_counts_and_blocks_the_set() -> Result<(), QuotaError> {
        let first = InboxRule {
            stop_processing: true,
            ..rule(&[])
        };
        let later = InboxRule {
            priority: 1,
            actions: &[Action::RedirectTo("indirect@other.test")],
            ..first
        };
        let report = evaluate(
            RulesQuota::from_kib(64)?,
            &policy(ExternalForwarding::Allow),
            &[later, first],
        )?;
        assert_eq!(report.execution_order, [1, 0]);
        assert_eq!(report.used_bytes, 48);
        assert_eq!(
            report.conflicts,
            [DuplicateStop {
                first_index: 1,
                shadowed_index: 0
            }]
        );
        assert_eq!(
            report.blocked,
            [BlockedAction {
                rule_index: 0,
                action_index: 0,
                reason: BlockReason::ForwardingLoop,
            }]
        );
        assert!(!report.is_allowed());
        Ok(())
    }

    #[test]
    fn orders_enabled_rules_and_matches_stop_predicates() -> Result<(), QuotaError> {
        let stop = InboxRule {
            priority: 7,
            stop_processing: true,
            conditions: b"from",
            ..rule(&[])
        };
        let rules = [
            InboxRule {
                priority: 9,
                name: "later",
                ..stop
            },
            InboxRule {
                enabled: false,
                priority: 0,
                overhead_bytes: u64::MAX,
                actions: &[Action::ForwardTo("owner@example.test")],
                ..stop
            },
            InboxRule {
                stop_processing: false,
                ..stop
            },
            stop,
            InboxRule {
                exceptions: b"except",
                ..stop
            },
            InboxRule {
                conditions: b"subject",
                ..stop
            },
            InboxRule {
                actions: &[Action::Local(b"move")],
                ..stop
            },
        ];
        let report = evaluate(
            RulesQuota::from_kib(64)?,
            &policy(ExternalForwarding::Block),
            &rules,
        )?;
        assert_eq!(report.execution_order, [2, 3, 4, 5, 6, 0]);
        assert_eq!(
            report.conflicts,
            [
                DuplicateStop {
                    first_index: 3,
                    shadowed_index: 6
                },
                DuplicateStop {
                    first_index: 3,
                    shadowed_index: 0
                },
            ]
        );
        assert!(report.is_allowed());
        Ok(())
    }
}
