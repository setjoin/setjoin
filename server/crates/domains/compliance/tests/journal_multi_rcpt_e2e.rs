//! Follow one delegated send from directory-expanded deliveries to two archives.

use setjoin_compliance::{
    audit_hash_chain::{AuditChain, Error as ChainError},
    auto_expand_archive::{Access, ArchivePlanner, ArchivePolicy, ShardQuota},
    exchange_governance_engine::{Decision, GovernanceEngine, Plan, Request as GovernanceRequest},
    journal_delivery_policy::{Denial as PolicyDenial, FailurePlan, JournalDeliveryPolicy},
    journal_envelope_guard::{
        build, Binding, CommitReceipt, Denial, Envelope, FailureCode, JournalFailureMode, Request,
        Snapshot, State, Target,
    },
    journal_rule::{JournalCopy, JournalRule, Message, Participant, Scope},
    journal_wrap_envelope::{parse_journal_envelope, Expansion, JournalEnvelope, Recipient},
    journal_wrap_policy::Mailbox,
    mailbox_audit_log::{Action, Decision as AuditDecision, LogonType, MailboxAccess},
};
use setjoin_contracts::ids::OperationId;
use sha2::{Digest, Sha256};
use std::collections::BTreeSet;

const TRANSPORT: &str = "transport-000039";
const ORIGINAL: &[u8] = b"From: owner@example.test\r\nTo: team@example.test\r\n\
    Cc: editor@example.test\r\nMessage-ID: <draft@example.test>\r\n\r\nDraft\r\n";
const EDITOR: &str = "editor@example.test";
const GUEST: &str = "reviewer@outside.test";
const ACCESS: MailboxAccess = MailboxAccess {
    tenant_id: 11,
    mailbox_id: 12,
    owner_user_id: 13,
    actor_user_id: 14,
    admin_access: false,
    action: Action::SendOnBehalf,
    message_id: Some(15),
    occurred_at_us: 1_750_000_000_000_000,
};
const INTERNAL: Binding = Binding {
    tenant_id: ACCESS.tenant_id,
    company_id: 21,
    source_mailbox_id: ACCESS.mailbox_id,
    rule_id: 31,
    rule_revision: 3,
    journal_mailbox_id: 41,
    alternate_mailbox_id: 51,
    mode: JournalFailureMode::DeadLetterWithAlert,
};
const EXTERNAL: Binding = Binding {
    rule_id: 32,
    journal_mailbox_id: 42,
    mode: JournalFailureMode::FailClosedReject,
    ..INTERNAL
};

fn envelope() -> JournalEnvelope<'static> {
    JournalEnvelope {
        sender: "delegate@example.test",
        on_behalf_of: Some("owner@example.test"),
        message_id: "<draft@example.test>",
        timestamp_unix: 1_750_000_000,
        recipients: vec![
            Recipient::To("team@example.test"),
            Recipient::Cc(EDITOR),
            Recipient::Bcc(EDITOR),
            Recipient::Bcc(GUEST),
            Recipient::Bcc(GUEST),
        ],
        expanded: vec![
            Expansion {
                list: "Reviewers",
                member: EDITOR,
            },
            Expansion {
                list: "Reviewers",
                member: GUEST,
            },
            Expansion {
                list: "Partners",
                member: GUEST,
            },
        ],
    }
}

fn directory(p1: &JournalEnvelope<'_>) -> Vec<Participant<'static>> {
    p1.recipients
        .iter()
        .map(|recipient| match recipient {
            Recipient::Cc(EDITOR) | Recipient::Bcc(EDITOR) => Participant {
                internal: true,
                group_ids: &[7, 8],
            },
            Recipient::Bcc(GUEST) => Participant {
                internal: false,
                group_ids: &[8, 9],
            },
            _ => Participant {
                internal: true,
                group_ids: &[],
            },
        })
        .collect()
}

fn select<'a>(recipients: &'a [Participant<'a>]) -> Plan<'a> {
    let quota = ShardQuota {
        warning_bytes: 5,
        auto_expand_bytes: 8,
        prohibit_bytes: 10,
    };
    let policy = ArchivePolicy {
        primary: quota,
        auxiliary: quota,
        max_shards: 2,
        max_tenant_bytes: 20,
    };
    let internal = JournalRule {
        enabled: true,
        scope: Scope::Internal,
        recipient_group_id: Some(7),
        journal_mailbox_id: INTERNAL.journal_mailbox_id,
    };
    let external = JournalRule {
        scope: Scope::External,
        recipient_group_id: Some(8),
        journal_mailbox_id: EXTERNAL.journal_mailbox_id,
        ..internal
    };
    let partners = JournalRule {
        recipient_group_id: Some(9),
        ..external
    };
    // Only the editor belongs to group 7. The guest cannot satisfy the
    // external scope on the editor's behalf.
    let unrelated = JournalRule {
        scope: Scope::External,
        journal_mailbox_id: 43,
        ..internal
    };
    let engine = GovernanceEngine {
        tenant_id: ACCESS.tenant_id,
        holds: &Default::default(),
        audit_policy: &Default::default(),
        bypass: &Default::default(),
        dlp_rules: &[],
        journal_rules: &[internal, external, partners, unrelated],
        archive: &ArchivePlanner::new(ACCESS.tenant_id, policy, Access::Active)
            .expect("valid archive policy"),
    };
    let message = Message {
        message_id: TRANSPORT,
        sender: Participant {
            internal: true,
            group_ids: &[],
        },
        recipients,
        already_journaled: false,
    };
    engine
        .evaluate(
            ACCESS,
            GovernanceRequest::Send {
                envelope: message,
                findings: &[],
                policy_override: None,
            },
        )
        .expect("valid delegated send")
}

fn route(binding: Binding, address: &'static str) -> Snapshot<'static> {
    let target = |mailbox_id, address| Target {
        mailbox: Mailbox {
            tenant_id: binding.tenant_id,
            mailbox_id,
            address,
        },
        company_id: binding.company_id,
        state: State::Active,
    };
    Snapshot {
        binding,
        state: State::Active,
        journal: target(binding.journal_mailbox_id, address),
        alternate: target(binding.alternate_mailbox_id, "failures@example.test"),
        alternate_journaled: Some(false),
    }
}

fn dispatch<'a>(live: Snapshot<'a>, p1: &'a JournalEnvelope<'a>) -> Result<Envelope<'a>, Denial> {
    build(
        live,
        Request {
            binding: live.binding,
            transport_id: OperationId(TRANSPORT.as_bytes().try_into().expect("16-byte key")),
            already_journaled: false,
            envelope: p1,
            original: ORIGINAL,
        },
    )
}

#[test]
fn overlapping_blind_lists_preserve_deliveries_once_per_archive() -> Result<(), Denial> {
    let p1 = envelope();
    let recipients = directory(&p1);
    let key = |binding: Binding| JournalCopy {
        message_id: TRANSPORT,
        journal_mailbox_id: binding.journal_mailbox_id,
    };
    let visible = select(&recipients[..2]);
    assert_eq!(visible.journal_copies, BTreeSet::from([key(INTERNAL)]));
    assert_eq!(visible.audit.journal_count, 1);

    let plan = select(&recipients);
    assert_eq!(plan.audit.decision, Decision::AllowSend);
    assert_eq!(
        plan.journal_copies,
        BTreeSet::from([key(INTERNAL), key(EXTERNAL)])
    );
    assert_eq!(plan.audit.journal_count, 2);

    for live in [
        route(INTERNAL, "internal@example.test"),
        route(EXTERNAL, "external@example.test"),
    ] {
        let copy = dispatch(live, &p1)?;
        let selected = plan
            .journal_copies
            .get(&key(live.binding))
            .expect("selected archive");
        assert_eq!(
            copy.transport_id().0.as_slice(),
            selected.message_id.as_bytes()
        );
        let report = copy.report();
        assert_eq!(report.journal.mailbox_id, selected.journal_mailbox_id);
        assert!(report.already_journaled);
        let (parsed, original) = parse_journal_envelope(&report.bytes).expect("complete report");
        assert!(parsed == p1);
        assert_eq!(original, ORIGINAL);
        assert_eq!(
            copy.participants().collect::<Vec<_>>(),
            [
                "delegate@example.test",
                "owner@example.test",
                "team@example.test",
                EDITOR,
                EDITOR,
                GUEST,
                GUEST,
                EDITOR,
                GUEST,
                GUEST,
            ]
        );
    }

    Ok(())
}

#[test]
fn audit_chain_binds_the_delegated_attempt_even_on_strict_rejection() -> Result<(), Denial> {
    let p1 = envelope();
    let recipients = directory(&p1);
    let plan = select(&recipients);
    let strict = route(EXTERNAL, "external@example.test");
    let copy = dispatch(strict, &p1)?;
    assert!(plan.journal_copies.contains(&JournalCopy {
        message_id: TRANSPORT,
        journal_mailbox_id: copy.report().journal.mailbox_id,
    }));
    // Governance audits the attempt before the worker learns of the outage.
    let AuditDecision::Audit(event) = plan.audit.mailbox else {
        panic!("delegated send requires a mailbox audit event");
    };
    assert_eq!(event.tenant_id, copy.binding().tenant_id);
    assert_eq!(event.mailbox_id, copy.binding().source_mailbox_id);
    assert_eq!(event.actor_user_id, ACCESS.actor_user_id);
    assert_eq!(event.logon_type, LogonType::Delegate);
    assert_eq!(event.action, Action::SendOnBehalf);
    assert_eq!(event.message_id, ACCESS.message_id);
    assert_eq!(event.occurred_at_us, ACCESS.occurred_at_us);
    let audit_text = format!("{:?}", plan.audit);
    for private in [TRANSPORT, p1.message_id, EDITOR, GUEST, "Partners"] {
        assert!(!audit_text.contains(private));
    }
    let verifier = AuditChain::new(ACCESS.tenant_id, 0).expect("tenant audit chain");
    let mut writer = verifier.clone();
    let mut entry = writer.append(event).expect("audit the send attempt");
    let head = writer.checkpoint();
    assert_eq!(
        copy.plan_failure(strict, FailureCode::Terminal, p1.timestamp_unix + 1)
            .err(),
        Some(Denial::RejectPrimary)
    );
    let verified = verifier.verify(&[entry], head).expect("original event");
    assert_eq!(verified.checked, 1);
    entry.event.message_id = Some(16);
    assert_eq!(
        verifier.verify(&[entry], head),
        Err(ChainError::DigestMismatch)
    );
    Ok(())
}

#[test]
fn a_committed_sibling_cannot_relax_strict_rejection() -> Result<(), Denial> {
    let p1 = envelope();
    let deferred = route(INTERNAL, "internal@example.test");
    let strict = route(EXTERNAL, "external@example.test");
    let policy = JournalDeliveryPolicy {
        tenant_id: EXTERNAL.tenant_id,
        rule_id: EXTERNAL.rule_id,
        journal_mailbox_id: EXTERNAL.journal_mailbox_id,
        mode: EXTERNAL.mode,
    };
    let now = p1.timestamp_unix + 1;
    for code in [FailureCode::Transient, FailureCode::Terminal] {
        let copy = dispatch(strict, &p1)?;
        let sibling = dispatch(deferred, &p1)?.plan_failure(deferred, code, now)?;
        assert_eq!(copy.report().bytes, sibling.envelope().report().bytes);
        let receipt = CommitReceipt {
            binding: INTERNAL,
            transport_id: sibling.envelope().transport_id(),
            report_sha256: Sha256::digest(&sibling.envelope().report().bytes).into(),
            failure_code: code,
        };
        sibling.confirm_commit(deferred, Some(receipt))?;
        let wrong_archive = CommitReceipt {
            binding: Binding {
                journal_mailbox_id: EXTERNAL.journal_mailbox_id,
                ..INTERNAL
            },
            ..receipt
        };
        assert_eq!(
            sibling.confirm_commit(deferred, Some(wrong_archive)),
            Err(Denial::UnconfirmedCommit)
        );
        assert_eq!(
            sibling.confirm_commit(strict, Some(receipt)),
            Err(Denial::Forbidden)
        );
        assert!(matches!(
            policy.plan_failure(Some(copy.report()), code, now),
            FailurePlan::RejectPrimary(PolicyDenial::DeliveryFailed(actual)) if actual == code
        ));
        assert_eq!(
            copy.plan_failure(strict, code, now).err(),
            Some(Denial::RejectPrimary)
        );
    }
    Ok(())
}

#[test]
fn a_loop_in_the_last_expansion_blocks_the_entire_report() {
    let strict = route(EXTERNAL, "external@example.test");
    for member in ["EXTERNAL@example.test", "Failures@EXAMPLE.test"] {
        let mut p1 = envelope();
        p1.expanded.push(Expansion {
            list: "Partners",
            member,
        });
        assert_eq!(dispatch(strict, &p1).err(), Some(Denial::InvalidEnvelope));
    }
}
