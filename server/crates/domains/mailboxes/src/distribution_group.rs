//! In-memory delivery planning for distribution and mail-enabled security groups.
//! The caller supplies a trusted, tenant-scoped directory snapshot with aliases
//! resolved to primary addresses and only deliverable mailbox members.
//! This module neither grants security permissions nor sends mail.
#![forbid(unsafe_code)]

use std::collections::{BTreeMap, BTreeSet};

/// ASCII case-insensitive key for an already validated directory address.
#[derive(Clone, Debug, Eq, PartialEq, Ord, PartialOrd)]
pub struct Address(String);

impl Address {
    pub fn new(primary: &str) -> Option<Self> {
        let primary = primary.trim();
        (!primary.is_empty()).then(|| Self(primary.to_ascii_lowercase()))
    }

    pub fn as_str(&self) -> &str {
        &self.0
    }
}

/// Only authenticated senders can gain posting or moderation privileges.
/// A supplied identity still participates in reject rules. Leave it absent
/// for an unresolved sender, even when the From header looks local.
#[derive(Clone, Copy, Debug)]
pub struct Sender<'a> {
    pub authenticated: bool,
    pub identity: Option<&'a Address>,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum GroupKind {
    Distribution,
    MailEnabledSecurity,
}

/// An explicit group reference must resolve. A missing group cannot silently
/// turn into a leaf recipient or an empty reject list.
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum Member {
    Mailbox(Address),
    Group(Address),
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct DeliveryPolicy {
    pub require_sender_authentication_enabled: bool,
    /// An empty allow list places no additional restriction on the sender.
    pub accept_messages_only_from_senders_or_members: Vec<Member>,
    pub reject_messages_from_senders_or_members: Vec<Member>,
    pub moderation_enabled: bool,
    /// Approver mailboxes, including any owner fallback resolved by the caller.
    pub moderated_by: BTreeSet<Address>,
    pub bypass_moderation_from_senders_or_members: Vec<Member>,
}

impl Default for DeliveryPolicy {
    fn default() -> Self {
        Self {
            require_sender_authentication_enabled: true,
            accept_messages_only_from_senders_or_members: Vec::new(),
            reject_messages_from_senders_or_members: Vec::new(),
            moderation_enabled: false,
            moderated_by: BTreeSet::new(),
            bypass_moderation_from_senders_or_members: Vec::new(),
        }
    }
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct Group {
    pub kind: GroupKind,
    pub policy: DeliveryPolicy,
    pub members: Vec<Member>,
}

#[derive(Clone, Copy, Debug)]
pub struct ExpansionLimits {
    /// Number of nested group edges. A root with only mailboxes has depth zero.
    pub max_depth: usize,
    /// Maximum distinct deliverable mailboxes across the entire message.
    pub max_members: usize,
    /// Total member and rule entries visited, plus approvers checked.
    pub max_visits: usize,
}

impl Default for ExpansionLimits {
    fn default() -> Self {
        Self {
            max_depth: 10,
            max_members: 100_000,
            max_visits: 1_000_000,
        }
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Rejection {
    AuthenticationRequired,
    SenderRejected,
    SenderNotAllowed,
}

/// Rejected and held groups stop expansion of their branch. A held group's
/// value is the set of moderators who can approve it.
#[derive(Debug, Default, Eq, PartialEq)]
pub struct DeliveryPlan {
    pub recipients: BTreeSet<Address>,
    pub rejected: BTreeMap<Address, Rejection>,
    pub pending_approval: BTreeMap<Address, BTreeSet<Address>>,
}

#[derive(Debug, Eq, PartialEq)]
pub enum ExpansionError {
    UnknownGroup(Address),
    GroupAsMailbox(Address),
    MissingModerators(Address),
    Cycle(Address),
    DepthLimit,
    MemberLimit,
    VisitLimit,
}

/// Evaluate each reachable group's delivery restrictions before expanding it.
/// A malformed graph or exceeded budget discards the entire plan.
pub fn evaluate(
    groups: &BTreeMap<Address, Group>,
    root: &Address,
    sender: Sender<'_>,
    limits: ExpansionLimits,
) -> Result<DeliveryPlan, ExpansionError> {
    let mut evaluator = Evaluator {
        groups,
        sender,
        limits,
        remaining: limits.max_visits,
        completed: BTreeMap::new(),
        plan: DeliveryPlan::default(),
    };
    evaluator.walk(root, Mode::Delivery)?;
    Ok(evaluator.plan)
}

// Membership tests ignore posting restrictions and never emit recipients.
// Separate caches prevent a rule lookup from suppressing subsequent delivery.
#[derive(Clone, Copy, Eq, PartialEq, Ord, PartialOrd)]
enum Mode {
    Membership,
    Delivery,
}

#[derive(Clone, Copy, Default)]
struct Summary {
    contains_sender: bool,
    height: usize,
}

impl Summary {
    fn include(&mut self, child: Self) {
        self.contains_sender |= child.contains_sender;
        self.height = self.height.max(child.height.saturating_add(1));
    }
}

struct Frame<'a> {
    address: &'a Address,
    members: std::slice::Iter<'a, Member>,
    summary: Summary,
}

struct Evaluator<'a> {
    groups: &'a BTreeMap<Address, Group>,
    sender: Sender<'a>,
    limits: ExpansionLimits,
    remaining: usize,
    completed: BTreeMap<(Mode, &'a Address), Summary>,
    plan: DeliveryPlan,
}

impl<'a> Evaluator<'a> {
    fn charge(&mut self, entries: usize) -> Result<(), ExpansionError> {
        self.remaining = self
            .remaining
            .checked_sub(entries)
            .ok_or(ExpansionError::VisitLimit)?;
        Ok(())
    }

    fn require_mailbox(&self, address: &Address) -> Result<(), ExpansionError> {
        if self.groups.contains_key(address) {
            return Err(ExpansionError::GroupAsMailbox(address.clone()));
        }
        Ok(())
    }

    fn matches(&mut self, rules: &'a [Member]) -> Result<bool, ExpansionError> {
        // A match cannot hide a later unresolved group or an exceeded budget.
        let mut matched = false;
        for rule in rules {
            self.charge(1)?;
            matched |= match rule {
                Member::Mailbox(address) => {
                    self.require_mailbox(address)?;
                    self.sender.identity == Some(address)
                }
                Member::Group(group) => self.walk(group, Mode::Membership)?.contains_sender,
            };
        }
        Ok(matched)
    }

    fn admit(
        &mut self,
        address: &Address,
        policy: &'a DeliveryPolicy,
    ) -> Result<bool, ExpansionError> {
        let allowed = &policy.accept_messages_only_from_senders_or_members;
        let sender = self.sender;
        let rejection = if policy.require_sender_authentication_enabled && !sender.authenticated {
            Some(Rejection::AuthenticationRequired)
        } else if self.matches(&policy.reject_messages_from_senders_or_members)? {
            Some(Rejection::SenderRejected)
        } else if !allowed.is_empty() && (!sender.authenticated || !self.matches(allowed)?) {
            Some(Rejection::SenderNotAllowed)
        } else {
            None
        };
        if let Some(reason) = rejection {
            self.plan.rejected.insert(address.clone(), reason);
            return Ok(false);
        }

        if !policy.moderation_enabled {
            return Ok(true);
        }
        let moderators = &policy.moderated_by;
        self.charge(moderators.len())?;
        for moderator in moderators {
            self.require_mailbox(moderator)?;
        }
        let bypass = self.matches(&policy.bypass_moderation_from_senders_or_members)?;
        let moderator = sender.identity.is_some_and(|id| moderators.contains(id));
        if sender.authenticated && (moderator || bypass) {
            return Ok(true);
        }
        if moderators.is_empty() {
            return Err(ExpansionError::MissingModerators(address.clone()));
        }
        self.plan
            .pending_approval
            .insert(address.clone(), moderators.clone());
        Ok(false)
    }

    fn frame(&mut self, address: &'a Address, mode: Mode) -> Result<Frame<'a>, ExpansionError> {
        let group = self
            .groups
            .get(address)
            .ok_or_else(|| ExpansionError::UnknownGroup(address.clone()))?;
        let members = if mode == Mode::Delivery && !self.admit(address, &group.policy)? {
            [].iter()
        } else {
            group.members.iter()
        };
        Ok(Frame {
            address,
            members,
            summary: Summary::default(),
        })
    }

    // Use an explicit DFS stack so a large caller-supplied depth cannot overflow
    // the call stack. Only delivery can start a separate membership walk.
    fn walk(&mut self, root: &'a Address, mode: Mode) -> Result<Summary, ExpansionError> {
        if let Some(summary) = self.completed.get(&(mode, root)) {
            return Ok(*summary);
        }
        let mut active = BTreeSet::from([root]);
        let mut parents: Vec<Frame<'a>> = Vec::new();
        let mut frame = self.frame(root, mode)?;
        loop {
            match frame.members.next() {
                None => {
                    let summary = frame.summary;
                    active.remove(frame.address);
                    self.completed.insert((mode, frame.address), summary);
                    let Some(parent) = parents.pop() else {
                        return Ok(summary);
                    };
                    frame = parent;
                    frame.summary.include(summary);
                }
                Some(Member::Mailbox(address)) => {
                    self.charge(1)?;
                    // Returning a group to transport as a leaf would start a
                    // fresh expansion outside this walk's cycle and depth guards.
                    self.require_mailbox(address)?;
                    if mode == Mode::Membership {
                        frame.summary.contains_sender |= self.sender.identity == Some(address);
                    } else if self.plan.recipients.insert(address.clone())
                        && self.plan.recipients.len() > self.limits.max_members
                    {
                        return Err(ExpansionError::MemberLimit);
                    }
                }
                Some(Member::Group(child)) => {
                    self.charge(1)?;
                    if active.contains(child) {
                        return Err(ExpansionError::Cycle(child.clone()));
                    }
                    // The same subtree can be reached later via a longer path.
                    if parents.len() >= self.limits.max_depth {
                        return Err(ExpansionError::DepthLimit);
                    }
                    if let Some(summary) = self.completed.get(&(mode, child)) {
                        if summary.height >= self.limits.max_depth - parents.len() {
                            return Err(ExpansionError::DepthLimit);
                        }
                        frame.summary.include(*summary);
                    } else {
                        active.insert(child);
                        parents.push(frame);
                        frame = self.frame(child, mode)?;
                    }
                }
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn addr(name: &str) -> Address {
        Address::new(&format!("{name}@example.test")).unwrap()
    }

    fn mailbox(name: &str) -> Member {
        Member::Mailbox(addr(name))
    }

    fn nested(name: &str) -> Member {
        Member::Group(addr(name))
    }

    fn group(members: Vec<Member>) -> Group {
        Group {
            kind: GroupKind::Distribution,
            policy: DeliveryPolicy::default(),
            members,
        }
    }

    fn moderated() -> Group {
        let mut list = group(vec![mailbox("recipient")]);
        list.policy.moderation_enabled = true;
        list.policy.moderated_by.insert(addr("moderator"));
        list
    }

    fn run(
        groups: &[(&str, Group)],
        limits: ExpansionLimits,
    ) -> Result<DeliveryPlan, ExpansionError> {
        let directory = groups
            .iter()
            .map(|(name, g)| (addr(name), g.clone()))
            .collect();
        let sender = Sender {
            authenticated: true,
            identity: Some(&addr("alice")),
        };
        evaluate(&directory, &addr("root"), sender, limits)
    }

    #[test]
    fn authentication_is_required_by_default_for_both_kinds() {
        let anonymous = Sender {
            authenticated: false,
            identity: None,
        };
        for kind in [GroupKind::Distribution, GroupKind::MailEnabledSecurity] {
            let mut root = group(vec![mailbox("recipient")]);
            root.kind = kind;
            let directory = BTreeMap::from([(addr("root"), root.clone())]);
            let plan = evaluate(
                &directory,
                &addr("root"),
                anonymous,
                ExpansionLimits::default(),
            )
            .unwrap();
            assert_eq!(
                plan.rejected[&addr("root")],
                Rejection::AuthenticationRequired
            );
            assert!(plan.recipients.is_empty());

            root.policy.require_sender_authentication_enabled = false;
            let directory = BTreeMap::from([(addr("root"), root)]);
            let plan = evaluate(
                &directory,
                &addr("root"),
                anonymous,
                ExpansionLimits::default(),
            )
            .unwrap();
            assert_eq!(plan.recipients, BTreeSet::from([addr("recipient")]));
        }
    }

    fn run_unauthenticated(mut root: Group) -> DeliveryPlan {
        root.policy.require_sender_authentication_enabled = false;
        let directory = BTreeMap::from([
            (addr("root"), root),
            (addr("staff"), group(vec![mailbox("alice")])),
        ]);
        let sender = Sender {
            authenticated: false,
            identity: Some(&addr("alice")),
        };
        let limits = ExpansionLimits::default();
        evaluate(&directory, &addr("root"), sender, limits).unwrap()
    }

    #[test]
    fn unauthenticated_identity_cannot_satisfy_an_allowlist() {
        for rule in [mailbox("alice"), nested("staff")] {
            let mut root = group(vec![mailbox("recipient")]);
            root.policy.accept_messages_only_from_senders_or_members = vec![rule];
            let plan = run_unauthenticated(root);
            assert_eq!(plan.rejected[&addr("root")], Rejection::SenderNotAllowed);
            assert!(plan.recipients.is_empty() && plan.pending_approval.is_empty());
        }
    }

    #[test]
    fn unauthenticated_identity_still_matches_reject_rules() {
        let mut root = group(vec![mailbox("recipient")]);
        root.policy.reject_messages_from_senders_or_members = vec![nested("staff")];
        let plan = run_unauthenticated(root);
        assert_eq!(plan.rejected[&addr("root")], Rejection::SenderRejected);
        assert!(plan.recipients.is_empty());
    }

    #[test]
    fn unauthenticated_identity_cannot_act_as_a_moderator() {
        let mut root = moderated();
        root.policy.moderated_by.insert(addr("alice"));
        let moderators = root.policy.moderated_by.clone();
        let plan = run_unauthenticated(root);
        assert_eq!(plan.pending_approval[&addr("root")], moderators);
        assert!(plan.recipients.is_empty());
    }

    #[test]
    fn unauthenticated_identity_cannot_bypass_moderation() {
        for rule in [mailbox("alice"), nested("staff")] {
            let mut root = moderated();
            root.policy.bypass_moderation_from_senders_or_members = vec![rule];
            let plan = run_unauthenticated(root);
            assert_eq!(
                plan.pending_approval[&addr("root")],
                BTreeSet::from([addr("moderator")])
            );
            assert!(plan.recipients.is_empty());
        }
    }

    #[test]
    fn sender_matches_cannot_mask_dangling_policy_groups() {
        let limits = ExpansionLimits::default();
        for rules in [
            vec![mailbox("alice"), nested("missing")],
            vec![nested("missing"), mailbox("alice")],
        ] {
            let mut root = group(vec![mailbox("recipient")]);
            root.policy.accept_messages_only_from_senders_or_members = rules;
            assert_eq!(
                run(&[("root", root)], limits),
                Err(ExpansionError::UnknownGroup(addr("missing")))
            );
        }
        let mut root = moderated();
        root.policy.moderated_by.insert(addr("alice"));
        root.policy.bypass_moderation_from_senders_or_members = vec![nested("missing")];
        assert_eq!(
            run(&[("root", root)], limits),
            Err(ExpansionError::UnknownGroup(addr("missing")))
        );
    }

    #[test]
    fn unresolved_sender_does_not_skip_reject_group_validation() {
        let mut root = group(vec![mailbox("recipient")]);
        root.policy.require_sender_authentication_enabled = false;
        root.policy.reject_messages_from_senders_or_members = vec![nested("missing")];
        let groups = BTreeMap::from([(addr("root"), root)]);
        let sender = Sender {
            authenticated: false,
            identity: None,
        };
        assert_eq!(
            evaluate(&groups, &addr("root"), sender, ExpansionLimits::default()),
            Err(ExpansionError::UnknownGroup(addr("missing")))
        );
    }

    #[test]
    fn mislabeled_group_in_reject_rules_fails_closed() {
        let mut root = group(vec![mailbox("recipient")]);
        root.policy.reject_messages_from_senders_or_members = vec![mailbox("BLOCKED")];
        let groups = [("root", root), ("blocked", group(vec![mailbox("alice")]))];
        assert_eq!(
            run(&groups, ExpansionLimits::default()),
            Err(ExpansionError::GroupAsMailbox(addr("blocked")))
        );
    }

    #[test]
    fn group_cannot_be_a_moderator() {
        let mut root = moderated();
        root.policy.moderated_by.insert(addr("STAFF"));
        let groups = [("root", root), ("staff", group(vec![mailbox("bob")]))];
        assert_eq!(
            run(&groups, ExpansionLimits::default()),
            Err(ExpansionError::GroupAsMailbox(addr("staff")))
        );
    }

    #[test]
    fn moderator_validation_counts_against_the_visit_limit_even_on_bypass() {
        let mut root = moderated();
        root.policy.moderated_by.insert(addr("alice"));
        let groups = [("root", root)];
        let mut limits = ExpansionLimits {
            max_visits: 2,
            ..ExpansionLimits::default()
        };
        assert_eq!(run(&groups, limits), Err(ExpansionError::VisitLimit));
        limits.max_visits = 3;
        let plan = run(&groups, limits).unwrap();
        assert_eq!(plan.recipients, BTreeSet::from([addr("recipient")]));
    }

    #[test]
    fn deny_wins_over_direct_allow_moderator_and_bypass() {
        let mut root = moderated();
        root.policy.moderated_by.insert(addr("alice"));
        root.policy.bypass_moderation_from_senders_or_members = vec![mailbox("alice")];
        root.policy.accept_messages_only_from_senders_or_members = vec![mailbox("ALICE")];
        root.policy.reject_messages_from_senders_or_members = vec![nested("blocked")];
        let groups = [
            ("root", root),
            ("blocked", group(vec![nested("team")])),
            ("team", group(vec![mailbox("alice")])),
        ];
        let plan = run(&groups, ExpansionLimits::default()).unwrap();
        assert_eq!(plan.rejected[&addr("root")], Rejection::SenderRejected);
        assert!(plan.pending_approval.is_empty() && plan.recipients.is_empty());
    }

    #[test]
    fn bypass_never_grants_posting_rights() {
        let mut root = moderated();
        root.policy.bypass_moderation_from_senders_or_members = vec![mailbox("alice")];
        root.policy.accept_messages_only_from_senders_or_members = vec![mailbox("bob")];
        let plan = run(&[("root", root)], ExpansionLimits::default()).unwrap();
        assert_eq!(plan.rejected[&addr("root")], Rejection::SenderNotAllowed);
        assert!(plan.pending_approval.is_empty() && plan.recipients.is_empty());
    }

    #[test]
    fn moderation_holds_for_effective_approvers_or_fails_closed() {
        let mut root = moderated();
        root.policy.moderated_by.insert(addr("other"));
        let plan = run(&[("root", root.clone())], ExpansionLimits::default()).unwrap();
        assert_eq!(
            plan.pending_approval[&addr("root")],
            root.policy.moderated_by
        );
        assert!(plan.recipients.is_empty());
        root.policy.moderated_by.clear();
        assert_eq!(
            run(&[("root", root)], ExpansionLimits::default()),
            Err(ExpansionError::MissingModerators(addr("root")))
        );
    }

    #[test]
    fn moderator_direct_sender_and_nested_members_can_bypass() {
        let mut moderator = moderated();
        moderator.policy.moderated_by.insert(addr("ALICE"));
        let mut direct = moderated();
        direct.policy.bypass_moderation_from_senders_or_members = vec![mailbox("alice")];
        let mut member = moderated();
        member.policy.bypass_moderation_from_senders_or_members = vec![nested("staff")];
        for mut root in [moderator, direct, member] {
            root.policy.accept_messages_only_from_senders_or_members = vec![mailbox("alice")];
            let groups = [
                ("root", root),
                ("staff", group(vec![nested("team")])),
                ("team", group(vec![mailbox("alice"), mailbox("bob")])),
            ];
            let plan = run(&groups, ExpansionLimits::default()).unwrap();
            assert_eq!(plan.recipients, BTreeSet::from([addr("recipient")]));
            assert!(plan.pending_approval.is_empty());
        }
    }

    #[test]
    fn membership_lookup_does_not_bypass_nested_delivery_policies() {
        let mut root = group(vec![nested("staff"), nested("held"), mailbox("direct")]);
        root.policy.accept_messages_only_from_senders_or_members = vec![nested("staff")];
        let mut staff = group(vec![mailbox("alice")]);
        staff.kind = GroupKind::MailEnabledSecurity;
        staff.policy.reject_messages_from_senders_or_members = vec![mailbox("alice")];
        let groups = [("root", root), ("staff", staff), ("held", moderated())];
        let plan = run(&groups, ExpansionLimits::default()).unwrap();
        assert_eq!(plan.recipients, BTreeSet::from([addr("direct")]));
        assert_eq!(plan.rejected[&addr("staff")], Rejection::SenderRejected);
        assert_eq!(
            plan.pending_approval[&addr("held")],
            BTreeSet::from([addr("moderator")])
        );
    }

    #[test]
    fn diamond_deduplicates_case_insensitively_and_counts_unique_recipients() {
        let groups = [
            ("root", group(vec![nested("left"), nested("right")])),
            ("left", group(vec![nested("shared"), mailbox("one")])),
            ("right", group(vec![nested("SHARED"), mailbox("two")])),
            ("shared", group(vec![mailbox("ONE")])),
        ];
        let mut limits = ExpansionLimits {
            max_members: 2,
            max_depth: 2,
            ..ExpansionLimits::default()
        };
        let plan = run(&groups, limits).unwrap();
        assert_eq!(plan.recipients, BTreeSet::from([addr("one"), addr("two")]));
        limits.max_members = 1;
        assert_eq!(run(&groups, limits), Err(ExpansionError::MemberLimit));
    }

    #[test]
    fn cached_subtree_cannot_hide_a_longer_path() {
        let groups = [
            ("root", group(vec![nested("shared"), nested("detour")])),
            ("detour", group(vec![nested("shared")])),
            ("shared", group(vec![nested("leaf")])),
            ("leaf", group(vec![mailbox("one")])),
        ];
        let mut limits = ExpansionLimits {
            max_depth: 2,
            ..ExpansionLimits::default()
        };
        assert_eq!(run(&groups, limits), Err(ExpansionError::DepthLimit));
        limits.max_depth = 3;
        assert_eq!(run(&groups, limits).unwrap().recipients.len(), 1);
    }

    #[test]
    fn cycles_and_dangling_references_discard_partial_plans() {
        let root = group(vec![mailbox("one"), nested("other")]);
        for (child, error) in [
            ("ROOT", ExpansionError::Cycle(addr("root"))),
            ("other", ExpansionError::Cycle(addr("other"))),
            ("missing", ExpansionError::UnknownGroup(addr("missing"))),
        ] {
            let groups = [
                ("root", root.clone()),
                ("other", group(vec![nested(child)])),
            ];
            assert_eq!(run(&groups, ExpansionLimits::default()), Err(error));
        }
    }

    #[test]
    fn sender_rule_walks_share_limits_and_detect_cycles() {
        let mut root = moderated();
        root.policy.bypass_moderation_from_senders_or_members = vec![nested("team")];
        let groups = [("root", root), ("team", group(vec![nested("team")]))];
        let limits = ExpansionLimits {
            max_visits: 1,
            ..ExpansionLimits::default()
        };
        assert_eq!(run(&groups, limits), Err(ExpansionError::VisitLimit));
        assert_eq!(
            run(&groups, ExpansionLimits::default()),
            Err(ExpansionError::Cycle(addr("team")))
        );
    }

    #[test]
    fn mislabeled_group_cannot_escape_as_a_leaf() {
        let groups = [("root", group(vec![mailbox("ROOT")]))];
        assert_eq!(
            run(&groups, ExpansionLimits::default()),
            Err(ExpansionError::GroupAsMailbox(addr("root")))
        );
    }

    #[test]
    fn zero_depth_and_member_limits_still_allow_an_empty_root() {
        let limits = ExpansionLimits {
            max_depth: 0,
            max_members: 0,
            ..ExpansionLimits::default()
        };
        assert_eq!(
            run(&[("root", group(vec![]))], limits),
            Ok(DeliveryPlan::default())
        );
        assert_eq!(
            run(&[("root", group(vec![mailbox("one")]))], limits),
            Err(ExpansionError::MemberLimit)
        );
        let groups = [
            ("root", group(vec![nested("child")])),
            ("child", group(vec![])),
        ];
        assert_eq!(run(&groups, limits), Err(ExpansionError::DepthLimit));
    }

    #[test]
    fn duplicate_entries_consume_work_even_with_one_recipient() {
        let groups = [("root", group(vec![mailbox("one"); 3]))];
        let mut limits = ExpansionLimits {
            max_members: 1,
            max_depth: 0,
            max_visits: 2,
        };
        assert_eq!(run(&groups, limits), Err(ExpansionError::VisitLimit));
        limits.max_visits = 3;
        assert_eq!(run(&groups, limits).unwrap().recipients.len(), 1);
    }
}
