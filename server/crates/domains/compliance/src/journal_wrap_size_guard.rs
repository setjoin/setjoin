//! Size admission for one rule-selected journal copy. Use complete, trusted
//! transport measurements, never estimates or request fields. Keep one guard
//! per binding across attempts and restore durable fences before use. Serialize
//! the check with publication and verify the exact report length before delivery.
//! A denial must stop delivery, never silently bypass journaling.
//!
//! Routing, header validation and serialization remain with journal_wrap_policy.
//! Only counts cross this boundary. No addresses, message identifiers or content
//! are needed to enforce the limits.
#![forbid(unsafe_code)]

use crate::journal_wrap_envelope::{MAX_METADATA_BYTES, MAX_ORIGINAL_BYTES, MAX_RECIPIENTS};
use crate::journal_wrap_policy::MAX_ATTACHMENTS;
use setjoin_authz::principals::{AdminPrincipal, UserPrincipal};
use setjoin_contracts::ids::{ActorId, Generation};
use std::collections::BTreeSet;

const WRITE: &str = "compliance.write";
// Security column of admin-identity's private roles::PERM_CLASSES, including
// shared reads. A security role label alone cannot classify its other grants.
const SECURITY_PERMISSIONS: &[&str] = &[
    "users.read",
    "users.suspend",
    "users.password_reset",
    "roles.manage",
    "security.write",
    "mail.security",
    "identity.write",
    "mam.write",
    WRITE,
    "compliance.read",
    "scope_sets.manage",
    "approvals.view",
    "approvals.manage",
    "sharing.read",
    "sharing.manage",
    "access.policy_read",
    "access.policy_write",
    "exchange.assessment.read",
    "exchange.assessment.decide",
    "exchange.assessment.publish",
];

// Same framing allowance as journal_wrap_envelope::parse_journal_envelope.
const MAX_WRAPPER_BYTES: usize = MAX_METADATA_BYTES + 1024;

#[derive(Clone, Copy, Eq, PartialEq)]
pub struct Binding {
    pub tenant_id: i64,
    pub rule_id: i64,
    pub actor_id: ActorId,
    pub generation: Generation,
}

/// Positive, inclusive limits. The live policy may only narrow the ceiling
/// established for this binding.
#[derive(Clone, Copy)]
pub struct Policy {
    pub max_wrapped_bytes: usize,
    pub max_recipients: usize,
    pub max_attachments: usize,
    pub max_attachment_bytes: usize,
    pub max_envelope_depth: usize,
}

impl Policy {
    pub const MAX: Self = Self {
        max_wrapped_bytes: MAX_ORIGINAL_BYTES + MAX_WRAPPER_BYTES,
        max_recipients: MAX_RECIPIENTS,
        max_attachments: MAX_ATTACHMENTS,
        max_attachment_bytes: MAX_ORIGINAL_BYTES,
        // Match the MIME preflight's message/rfc822 nesting ceiling.
        max_envelope_depth: 8,
    };

    fn validate(self, ceiling: Self) -> Result<(), Denial> {
        if !(1..=ceiling.max_wrapped_bytes).contains(&self.max_wrapped_bytes)
            || !(1..=ceiling.max_recipients).contains(&self.max_recipients)
            || !(1..=ceiling.max_attachments).contains(&self.max_attachments)
            || !(1..=ceiling.max_attachment_bytes).contains(&self.max_attachment_bytes)
            || !(1..=ceiling.max_envelope_depth).contains(&self.max_envelope_depth)
        {
            return Err(Denial::InvalidPolicy);
        }
        Ok(())
    }
}

/// Independent server evidence. Supply terminal flags even when policy
/// resolution failed or the requesting principal is no longer eligible.
#[derive(Clone, Copy)]
pub struct Snapshot {
    pub binding: Binding,
    pub immutable: bool,
    pub legal_hold: bool,
    pub revoked: bool,
    pub policy: Option<Policy>,
}

/// Complete original attachment inventory in parent-before-child order.
/// Include every embedded message, even inline. Sizes are spans in the
/// original wire representation, inclusive of any contained attachments.
#[derive(Clone, Copy)]
pub struct Attachment {
    /// Index of the enclosing message attachment. None for the original.
    pub parent: Option<usize>,
    pub is_message: bool,
    pub encoded_bytes: usize,
}

#[derive(Clone, Copy)]
pub struct Wrap<'a> {
    pub binding: Binding,
    /// Trusted transport marker, independent of any sender-supplied header.
    pub already_journaled: bool,
    /// Complete P2 including all encoded attachments.
    pub original_bytes: usize,
    /// All additional wire bytes including P1, MIME framing and closing CRLF.
    pub wrapper_bytes: usize,
    /// All deliveries including Bcc and duplicates, plus separate P1 expansion
    /// records. Each record costs one slot even if its member also got a copy.
    pub recipients: usize,
    pub expanded: usize,
    /// None for missing or partial evidence. Some(&[]) for verified empty.
    pub attachments: Option<&'a [Attachment]>,
}

#[must_use]
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Admission {
    pub wrapped_bytes: usize,
    pub recipients: usize,
    pub attachments: usize,
    pub attachment_bytes: usize,
    pub envelope_depth: usize,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Denial {
    BindingMismatch,
    Forbidden,
    Immutable,
    LegalHold,
    Revoked,
    InvalidClock,
    InvalidPolicy,
    AlreadyJournaled,
    WrappedSize,
    RecipientLimit,
    AttachmentLimit,
    InvalidInventory,
    DepthLimit,
    AllocationFailed,
}

fn require_direct_user(
    binding: Binding,
    domain: Option<i64>,
    user: (ActorId, Generation),
    admin: (ActorId, Generation),
    guest: bool,
    impersonator: Option<ActorId>,
    agent_grant: Option<&str>,
) -> Result<(), Denial> {
    if domain != Some(binding.tenant_id)
        || user != (binding.actor_id, binding.generation)
        || user != admin
        || guest
        || impersonator.is_some()
        || agent_grant.is_some()
    {
        return Err(Denial::Forbidden);
    }
    Ok(())
}

fn require_writer(
    tenant: i64,
    admin_scope: Option<i64>,
    roles: usize,
    unconfined: bool,
    enforced_classes: Option<&BTreeSet<String>>,
    permissions: &BTreeSet<String>,
    global_any: impl FnOnce(&[&str]) -> bool,
) -> Result<(), Denial> {
    // With multiple roles an unrelated unconfined assignment cannot establish
    // that the role carrying compliance.write is itself unrestricted.
    if admin_scope.is_some_and(|id| id != tenant)
        || roles == 0
        || !unconfined
        || enforced_classes.is_none_or(|set| set.len() != 1 || !set.contains("security"))
        || permissions.len() > SECURITY_PERMISSIONS.len()
        || !permissions.contains(WRITE)
        || permissions
            .iter()
            .any(|p| !SECURITY_PERMISSIONS.contains(&p.as_str()))
        || ((roles > 1 || admin_scope.is_none()) && !global_any(&[WRITE]))
    {
        return Err(Denial::Forbidden);
    }
    Ok(())
}

pub struct JournalWrapSizeGuard {
    binding: Binding,
    ceiling: Policy,
    immutable: bool,
    legal_hold: bool,
    revoked: bool,
    last_now: i64,
}

impl JournalWrapSizeGuard {
    pub fn new(binding: Binding, ceiling: Policy) -> Result<Self, Denial> {
        if binding.tenant_id <= 0 || binding.rule_id <= 0 || binding.generation == Generation(0) {
            return Err(Denial::BindingMismatch);
        }
        ceiling.validate(Policy::MAX)?;
        Ok(Self {
            binding,
            ceiling,
            immutable: false,
            legal_hold: false,
            revoked: false,
            last_now: 0,
        })
    }

    /// Clockless and independent of authorization. Record all matching evidence,
    /// including a stronger protection arriving after an earlier revocation.
    pub fn observe(&mut self, live: Snapshot) -> Result<(), Denial> {
        if live.binding != self.binding {
            return Err(Denial::BindingMismatch);
        }
        self.immutable |= live.immutable;
        self.legal_hold |= live.legal_hold;
        self.revoked |= live.revoked;
        if self.legal_hold {
            Err(Denial::LegalHold)
        } else if self.immutable {
            Err(Denial::Immutable)
        } else if self.revoked {
            Err(Denial::Revoked)
        } else {
            Ok(())
        }
    }

    /// Use sealed principals from the same live request and UTC Unix seconds.
    pub fn check(
        &mut self,
        user: &UserPrincipal,
        admin: &AdminPrincipal,
        live: Snapshot,
        wrap: Wrap<'_>,
        now: i64,
    ) -> Result<Admission, Denial> {
        self.check_with(live, wrap, now, |binding| {
            require_direct_user(
                binding,
                user.domain_id(),
                (user.user(), user.generation()),
                (admin.actor(), admin.generation()),
                user.is_guest(),
                user.impersonator(),
                user.agent_grant_id(),
            )?;
            require_writer(
                binding.tenant_id,
                admin.enforced_domain_scope(),
                admin.role_group_ids().len(),
                admin.is_unconfined(),
                admin.sod_enforced().then(|| admin.active_sod_classes()),
                admin.permissions(),
                |wanted| admin.global_any(wanted),
            )
        })
    }

    fn check_with(
        &mut self,
        live: Snapshot,
        wrap: Wrap<'_>,
        now: i64,
        authorize: impl FnOnce(Binding) -> Result<(), Denial>,
    ) -> Result<Admission, Denial> {
        let observed = self.observe(live);
        if wrap.binding != self.binding {
            return Err(Denial::BindingMismatch);
        }
        observed?;
        if now < 0 || now < self.last_now {
            return Err(Denial::InvalidClock);
        }
        authorize(self.binding)?;
        let policy = live.policy.ok_or(Denial::InvalidPolicy)?;
        policy.validate(self.ceiling)?;
        let admission = wrap.measure(policy)?;
        self.last_now = now;
        Ok(admission)
    }
}

impl Wrap<'_> {
    fn measure(self, policy: Policy) -> Result<Admission, Denial> {
        if self.already_journaled {
            return Err(Denial::AlreadyJournaled);
        }
        let wrapped_bytes = self
            .original_bytes
            .checked_add(self.wrapper_bytes)
            .ok_or(Denial::WrappedSize)?;
        if !(1..=MAX_ORIGINAL_BYTES).contains(&self.original_bytes)
            || !(1..=MAX_WRAPPER_BYTES).contains(&self.wrapper_bytes)
            || wrapped_bytes > policy.max_wrapped_bytes
        {
            return Err(Denial::WrappedSize);
        }
        let recipients = self
            .recipients
            .checked_add(self.expanded)
            .ok_or(Denial::RecipientLimit)?;
        if self.recipients == 0 || recipients > policy.max_recipients {
            return Err(Denial::RecipientLimit);
        }
        let files = self.attachments.ok_or(Denial::InvalidInventory)?;
        if files.len() > policy.max_attachments {
            return Err(Denial::AttachmentLimit);
        }

        // Each parent owns a separate remaining byte budget. Children are
        // already inside their enclosing message and must not be billed twice.
        // Only earlier message parts may be parents, ruling out cycles.
        struct Container {
            depth: usize,
            remaining: usize,
        }
        let mut messages: Vec<Option<Container>> = Vec::new();
        messages
            .try_reserve(files.len())
            .map_err(|_| Denial::AllocationFailed)?;
        // The new report embeds the original as message/rfc822 at depth one.
        let mut original = Container {
            depth: 1,
            remaining: self.original_bytes,
        };
        let mut envelope_depth = original.depth;
        for file in files {
            let parent = match file.parent {
                None => &mut original,
                Some(index) => messages
                    .get_mut(index)
                    .and_then(Option::as_mut)
                    .ok_or(Denial::InvalidInventory)?,
            };
            parent.remaining = parent
                .remaining
                .checked_sub(file.encoded_bytes)
                .ok_or(Denial::InvalidInventory)?;
            let child = if file.is_message {
                if file.encoded_bytes == 0 {
                    return Err(Denial::InvalidInventory);
                }
                let depth = parent.depth.checked_add(1).ok_or(Denial::DepthLimit)?;
                if depth > policy.max_envelope_depth {
                    return Err(Denial::DepthLimit);
                }
                envelope_depth = envelope_depth.max(depth);
                Some(Container {
                    depth,
                    remaining: file.encoded_bytes,
                })
            } else {
                None
            };
            messages.push(child);
        }
        let attachment_bytes = self
            .original_bytes
            .checked_sub(original.remaining)
            .ok_or(Denial::InvalidInventory)?;
        if attachment_bytes > policy.max_attachment_bytes {
            return Err(Denial::AttachmentLimit);
        }
        Ok(Admission {
            wrapped_bytes,
            recipients,
            attachments: files.len(),
            attachment_bytes,
            envelope_depth,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::Denial::*;
    use super::*;
    use crate::journal_wrap_envelope::{
        build_journal_envelope, Expansion, JournalEnvelope, Recipient,
    };

    const fn limits(
        bytes: usize,
        recipients: usize,
        files: usize,
        file_bytes: usize,
        depth: usize,
    ) -> Policy {
        Policy {
            max_wrapped_bytes: bytes,
            max_recipients: recipients,
            max_attachments: files,
            max_attachment_bytes: file_bytes,
            max_envelope_depth: depth,
        }
    }

    const POLICY: Policy = limits(1200, 3, 3, 80, 2);
    const MESSAGE: Attachment = Attachment {
        parent: None,
        is_message: true,
        encoded_bytes: 60,
    };
    const FILE: Attachment = Attachment {
        parent: None,
        is_message: false,
        encoded_bytes: 20,
    };

    fn binding() -> Binding {
        Binding {
            tenant_id: 7,
            rule_id: 8,
            actor_id: ActorId::new(9).unwrap(),
            generation: Generation(10),
        }
    }

    fn live() -> Snapshot {
        Snapshot {
            binding: binding(),
            immutable: false,
            legal_hold: false,
            revoked: false,
            policy: Some(POLICY),
        }
    }

    fn wrap() -> Wrap<'static> {
        Wrap {
            binding: binding(),
            already_journaled: false,
            original_bytes: 500,
            wrapper_bytes: 700,
            recipients: 2,
            expanded: 1,
            attachments: Some(&[
                MESSAGE,
                Attachment {
                    parent: Some(0),
                    ..FILE
                },
                FILE,
            ]),
        }
    }

    fn guard() -> JournalWrapSizeGuard {
        JournalWrapSizeGuard::new(binding(), POLICY).unwrap()
    }

    fn allowed(expected: Binding) -> Result<(), Denial> {
        assert!(expected == binding());
        Ok(())
    }

    #[test]
    fn exact_binding_before_latching_or_disclosing_terminal_state() {
        let mut guard = guard();
        let b = binding();
        let mut evidence = live();
        evidence.legal_hold = true;
        for foreign in [
            Binding { tenant_id: 1, ..b },
            Binding { rule_id: 1, ..b },
            Binding {
                actor_id: ActorId::new(1).unwrap(),
                ..b
            },
            Binding {
                generation: Generation(1),
                ..b
            },
        ] {
            evidence.binding = foreign;
            assert_eq!(guard.observe(evidence), Err(BindingMismatch));
            let mut other = wrap();
            other.binding = foreign;
            assert_eq!(
                guard.check_with(live(), other, -1, allowed),
                Err(BindingMismatch)
            );
        }
        assert!(guard.check_with(live(), wrap(), 1, allowed).is_ok());
        let mut revoked = live();
        revoked.revoked = true;
        assert_eq!(guard.observe(revoked), Err(Revoked));
        assert_eq!(guard.observe(evidence), Err(BindingMismatch));
        let mut foreign = wrap();
        foreign.binding = evidence.binding;
        assert_eq!(
            guard.check_with(live(), foreign, 1, allowed),
            Err(BindingMismatch)
        );
        assert_eq!(guard.observe(live()), Err(Revoked));

        for bad in [
            Binding { tenant_id: 0, ..b },
            Binding { rule_id: -1, ..b },
            Binding {
                generation: Generation(0),
                ..b
            },
        ] {
            assert_eq!(
                JournalWrapSizeGuard::new(bad, POLICY).err(),
                Some(BindingMismatch)
            );
        }
    }

    #[test]
    fn clockless_observation_precedes_auth_clock_policy_and_message_checks() {
        for (immutable, legal_hold, expected) in [
            (false, false, Revoked),
            (true, false, Immutable),
            (false, true, LegalHold),
            (true, true, LegalHold),
        ] {
            let mut guard = guard();
            let stop = Snapshot {
                immutable,
                legal_hold,
                revoked: true,
                policy: None,
                ..live()
            };
            let invalid = Wrap {
                already_journaled: true,
                ..wrap()
            };
            let mut called = false;
            assert_eq!(
                guard.check_with(stop, invalid, -1, |_| {
                    called = true;
                    Err(Forbidden)
                }),
                Err(expected)
            );
            assert!(!called);
            assert_eq!(
                guard.check_with(live(), invalid, -1, allowed),
                Err(expected)
            );
            assert_eq!(guard.check_with(live(), wrap(), 1, allowed), Err(expected));
            assert_eq!(guard.last_now, 0);
        }
    }

    #[test]
    fn protection_can_strengthen_and_never_clears() {
        let mut revoked = live();
        revoked.revoked = true;
        let mut immutable = live();
        immutable.immutable = true;
        let mut held = live();
        held.legal_hold = true;
        let mut first = guard();
        for (evidence, reason) in [
            (revoked, Revoked),
            (immutable, Immutable),
            (held, LegalHold),
        ] {
            assert_eq!(first.observe(evidence), Err(reason));
            assert_eq!(first.observe(live()), Err(reason));
        }
        assert!(first.immutable && first.legal_hold && first.revoked);

        // Independent trusted evidence survives a mismatched proposal.
        let mut other = guard();
        let mut foreign = wrap();
        foreign.binding.rule_id = 3;
        assert_eq!(
            other.check_with(immutable, foreign, -1, allowed),
            Err(BindingMismatch)
        );
        assert_eq!(other.observe(live()), Err(Immutable));
    }

    #[test]
    fn invalid_policy_never_clamps_or_advances_time() {
        let mut guard = guard();
        assert!(guard.check_with(live(), wrap(), 5, allowed).is_ok());
        let mut reject = |policy| {
            assert_eq!(
                guard.check_with(Snapshot { policy, ..live() }, wrap(), i64::MAX, allowed),
                Err(InvalidPolicy)
            );
            assert_eq!(guard.last_now, 5);
        };
        reject(None);
        for n in [0, usize::MAX] {
            for bad in [
                limits(n, 3, 3, 80, 2),
                limits(1200, n, 3, 80, 2),
                limits(1200, 3, n, 80, 2),
                limits(1200, 3, 3, n, 2),
                limits(1200, 3, 3, 80, n),
            ] {
                assert_eq!(
                    JournalWrapSizeGuard::new(binding(), bad).err(),
                    Some(InvalidPolicy)
                );
                reject(Some(bad));
            }
        }
        for bad in [
            limits(1201, 3, 3, 80, 2),
            limits(1200, 4, 3, 80, 2),
            limits(1200, 3, 4, 80, 2),
            limits(1200, 3, 3, 81, 2),
            limits(1200, 3, 3, 80, 3),
        ] {
            reject(Some(bad));
        }
        assert_eq!(
            guard.check_with(live(), wrap(), 7, |_| Err(Forbidden)),
            Err(Forbidden)
        );
        for time in [-1, 4] {
            assert_eq!(
                guard.check_with(live(), wrap(), time, allowed),
                Err(InvalidClock)
            );
        }
        assert!(guard.check_with(live(), wrap(), 5, allowed).is_ok());
        assert!(guard.check_with(live(), wrap(), 6, allowed).is_ok());
    }

    #[test]
    fn sealed_direct_actor_and_tenant_must_match_both_principals() {
        let b = binding();
        let pair = (b.actor_id, b.generation);
        let other = (ActorId::new(55).unwrap(), b.generation);
        let stale = (b.actor_id, Generation(0));
        assert_eq!(
            require_direct_user(b, Some(7), pair, pair, false, None, None),
            Ok(())
        );
        for (tenant, user, admin, guest, act, grant) in [
            (None, pair, pair, false, None, None),
            (Some(8), pair, pair, false, None, None),
            (Some(7), pair, other, false, None, None),
            (Some(7), other, other, false, None, None),
            (Some(7), stale, stale, false, None, None),
            (Some(7), pair, stale, false, None, None),
            (Some(7), pair, pair, true, None, None),
            (Some(7), pair, pair, false, Some(b.actor_id), None),
            (Some(7), pair, pair, false, None, Some("")),
        ] {
            assert_eq!(
                require_direct_user(b, tenant, user, admin, guest, act, grant),
                Err(Forbidden)
            );
        }
    }

    #[test]
    fn only_enforced_security_writers_with_proven_scope() {
        let security = BTreeSet::from(["security".to_owned()]);
        let write = BTreeSet::from([WRITE.to_owned()]);
        fn check(
            scope: Option<i64>,
            roles: usize,
            unconfined: bool,
            classes: Option<&BTreeSet<String>>,
            permissions: &BTreeSet<String>,
            global: bool,
        ) -> Result<(), Denial> {
            require_writer(
                7,
                scope,
                roles,
                unconfined,
                classes,
                permissions,
                |wanted| global && wanted == ["compliance.write"],
            )
        }
        for (scope, roles, unconfined, global, expected) in [
            (Some(7), 1, true, false, Ok(())),
            (Some(7), 2, true, false, Err(Forbidden)),
            (Some(7), 2, true, true, Ok(())),
            (Some(8), 2, true, true, Err(Forbidden)),
            (Some(7), 1, false, true, Err(Forbidden)),
            (None, 0, true, true, Err(Forbidden)),
            (None, 1, true, false, Err(Forbidden)),
            (None, 1, true, true, Ok(())),
        ] {
            assert_eq!(
                check(scope, roles, unconfined, Some(&security), &write, global),
                expected
            );
        }
        for wrong in [
            None,
            Some(BTreeSet::new()),
            Some(BTreeSet::from(["audit".into()])),
            Some(BTreeSet::from(["security".into(), "system".into()])),
        ] {
            assert_eq!(
                check(None, 1, true, wrong.as_ref(), &write, true),
                Err(Forbidden)
            );
        }
        for permission in [
            "users.impersonate",
            "audit.export",
            "users.create",
            "compliance.write.more",
            "security.unknown",
        ] {
            let grants = BTreeSet::from([WRITE.to_owned(), permission.to_owned()]);
            assert_eq!(
                check(None, 1, true, Some(&security), &grants, true),
                Err(Forbidden)
            );
        }
        for wrong in [
            "security.write",
            "compliance.read",
            "compliance.write.extra",
        ] {
            let grants = BTreeSet::from([wrong.to_owned()]);
            assert_eq!(
                check(None, 1, true, Some(&security), &grants, true),
                Err(Forbidden)
            );
        }
        let grants = BTreeSet::from([
            WRITE.to_owned(),
            "users.read".into(),
            "exchange.assessment.read".into(),
        ]);
        assert_eq!(check(None, 1, true, Some(&security), &grants, true), Ok(()));
    }

    #[test]
    fn inclusive_limits_charge_framing_expansions_and_each_nested_file() {
        let usage = Admission {
            wrapped_bytes: 1200,
            recipients: 3,
            attachments: 3,
            attachment_bytes: 80,
            envelope_depth: 2,
        };
        assert_eq!(guard().check_with(live(), wrap(), 0, allowed), Ok(usage));
        for (policy, reason) in [
            (limits(1199, 3, 3, 80, 2), WrappedSize),
            (limits(1200, 2, 3, 80, 2), RecipientLimit),
            (limits(1200, 3, 2, 80, 2), AttachmentLimit),
            (limits(1200, 3, 3, 79, 2), AttachmentLimit),
            (limits(1200, 3, 3, 80, 1), DepthLimit),
        ] {
            let mut snapshot = live();
            snapshot.policy = Some(policy);
            assert_eq!(
                guard().check_with(snapshot, wrap(), 0, allowed),
                Err(reason)
            );
        }
    }

    #[test]
    fn absolute_caps_and_overflow_are_independent_of_tenant_policy() {
        let files = [FILE; MAX_ATTACHMENTS];
        let mut max = wrap();
        max.original_bytes = MAX_ORIGINAL_BYTES;
        max.wrapper_bytes = MAX_WRAPPER_BYTES;
        max.expanded = MAX_RECIPIENTS - max.recipients;
        max.attachments = Some(&files);
        let receipt = max.measure(Policy::MAX).unwrap();
        assert_eq!(receipt.wrapped_bytes, Policy::MAX.max_wrapped_bytes);
        assert_eq!(receipt.recipients, MAX_RECIPIENTS);
        assert_eq!(receipt.attachments, MAX_ATTACHMENTS);
        for n in [0, MAX_ORIGINAL_BYTES + 1, usize::MAX] {
            let mut input = wrap();
            input.original_bytes = n;
            assert_eq!(input.measure(Policy::MAX), Err(WrappedSize));
        }
        for n in [0, MAX_WRAPPER_BYTES + 1, usize::MAX] {
            let mut input = wrap();
            input.wrapper_bytes = n;
            assert_eq!(input.measure(Policy::MAX), Err(WrappedSize));
        }
        for n in [0, MAX_RECIPIENTS, usize::MAX] {
            let mut input = wrap();
            input.recipients = n;
            assert_eq!(input.measure(Policy::MAX), Err(RecipientLimit));
        }
        let mut input = wrap();
        input.expanded = usize::MAX;
        assert_eq!(input.measure(POLICY), Err(RecipientLimit));
        let mut report = wrap();
        report.already_journaled = true;
        assert_eq!(report.measure(POLICY), Err(AlreadyJournaled));
    }

    fn inspect(files: Option<&[Attachment]>) -> Result<Admission, Denial> {
        Wrap {
            attachments: files,
            ..wrap()
        }
        .measure(Policy::MAX)
    }

    #[test]
    fn reject_partial_cyclic_non_message_and_overlapping_attachment_inventories() {
        assert_eq!(inspect(None), Err(InvalidInventory));
        let child = Attachment {
            parent: Some(0),
            encoded_bytes: 31,
            ..FILE
        };
        for files in [
            &[child][..],
            &[
                Attachment {
                    parent: Some(1),
                    ..MESSAGE
                },
                MESSAGE,
            ],
            &[Attachment {
                parent: Some(usize::MAX),
                ..FILE
            }],
            &[FILE, child],
            &[MESSAGE, child, child],
            &[Attachment {
                encoded_bytes: 0,
                ..MESSAGE
            }],
            &[Attachment {
                encoded_bytes: usize::MAX,
                ..FILE
            }],
        ] {
            assert_eq!(inspect(Some(files)), Err(InvalidInventory));
        }
        let files = [FILE; MAX_ATTACHMENTS + 1];
        assert_eq!(inspect(Some(&files)), Err(AttachmentLimit));
    }

    #[test]
    fn depth_is_longest_message_path_including_new_wrapper() {
        let mut files = Vec::new();
        for depth in 1..=Policy::MAX.max_envelope_depth {
            assert_eq!(inspect(Some(&files)).unwrap().envelope_depth, depth);
            files.push(Attachment {
                parent: files.len().checked_sub(1),
                encoded_bytes: 100 - depth,
                ..MESSAGE
            });
        }
        assert_eq!(inspect(Some(&files)), Err(DepthLimit));
        let siblings = [MESSAGE, MESSAGE];
        assert_eq!(inspect(Some(&siblings)).unwrap().envelope_depth, 2);
    }

    #[test]
    fn actual_wire_length_includes_blind_copies_without_exposing_content() {
        let original = b"Subject: private topic\r\n\r\ncontent";
        let envelope = JournalEnvelope {
            sender: "from@example.test",
            message_id: "<secret@example.test>",
            recipients: vec![Recipient::Bcc("blind@example.test"); 2],
            expanded: vec![Expansion {
                list: "team",
                member: "blind@example.test",
            }],
            on_behalf_of: None,
            timestamp_unix: 0,
        };
        let report = build_journal_envelope(&envelope, original, false).unwrap();
        let input = Wrap {
            original_bytes: original.len(),
            wrapper_bytes: report.len() - original.len(),
            recipients: envelope.recipients.len(),
            expanded: envelope.expanded.len(),
            attachments: Some(&[]),
            ..wrap()
        };
        let mut policy = Policy {
            max_wrapped_bytes: report.len(),
            ..POLICY
        };
        let receipt = input.measure(policy).unwrap();
        assert_eq!(receipt.wrapped_bytes, report.len());
        assert_eq!(receipt.recipients, 3);
        policy.max_wrapped_bytes -= 1;
        let denial = input.measure(policy).unwrap_err();
        assert_eq!(format!("{denial:?}"), "WrappedSize");
        for private in [
            "example.test",
            "blind",
            "secret",
            "private topic",
            "content",
        ] {
            assert!(!format!("{receipt:?}").contains(private));
        }
    }
}
