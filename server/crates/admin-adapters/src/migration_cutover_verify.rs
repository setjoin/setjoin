//! Offline checks over complete, independently measured mailbox inventories.
//! Use stable delivery identities across systems, never content hashes or
//! RFC Message-ID alone. Digests are SHA-256 over the same bytes on each side.
#![forbid(unsafe_code)]

use serde::Serialize;
use setjoin_mailboxes::{
    exchange_estate_facts::{self, Status},
    permission_migrator::{plan_permissions_decoupled, ExchangePermission, MailboxGrant},
    write_fence::{FenceScope, Sha256Digest},
};
use sha2::{Digest, Sha256};
use std::borrow::Cow;
use std::collections::{BTreeMap, BTreeSet};

#[derive(Clone, Debug, Eq, Ord, PartialEq, PartialOrd, Serialize)]
pub struct Attachment {
    pub sha256: [u8; 32],
    pub size_bytes: u64,
}

#[derive(Clone, Debug, Serialize)]
pub struct Message {
    pub id: String,
    /// Stable logical recipient mailbox, independent of storage location.
    pub owner: String,
    pub content_sha256: [u8; 32],
    pub attachments: Vec<Attachment>,
    pub folder: String,
    pub tags: BTreeSet<String>,
    pub received_unix_ms: i64,
    pub sent_unix_ms: Option<i64>,
    pub read: bool,
    pub flagged: bool,
}

#[derive(Clone, Debug, Default, Serialize)]
pub struct Snapshot {
    pub messages: Vec<Message>,
    /// Items the collector could not represent, with a reason for each.
    pub unsupported: Vec<(String, String)>,
}

/// Renames applied only to source names. Unlisted names retain their identity.
#[derive(Default, Serialize)]
pub struct Mapping {
    pub folders: BTreeMap<String, String>,
    pub tags: BTreeMap<String, String>,
}

#[derive(Clone, Copy, Debug, Eq, Ord, PartialEq, PartialOrd)]
pub enum Side {
    Source,
    Target,
    Accepted,
    Recovered,
}

#[derive(Debug, Eq, Ord, PartialEq, PartialOrd)]
pub enum Difference {
    Unsupported { side: Side, reason: String },
    InvalidIdentity(Side),
    Duplicate { side: Side, copies: usize },
    Missing,
    Unexpected,
    Owner,
    ContentSha256,
    Attachments,
    Folder,
    Tags,
    Received,
    Sent,
    Read,
    Flagged,
}

#[derive(Debug, Default, Eq, PartialEq)]
#[must_use]
pub struct Ledger {
    pub by_id: BTreeMap<String, Vec<Difference>>,
}

impl Ledger {
    pub fn allows_cutover(&self) -> bool {
        self.by_id.is_empty()
    }

    fn record(&mut self, id: &str, difference: Difference) {
        self.by_id
            .entry(id.to_owned())
            .or_default()
            .push(difference);
    }

    fn index<'a>(
        &mut self,
        snapshot: &'a Snapshot,
        extra: Option<&'a Message>,
        side: Side,
    ) -> BTreeMap<&'a str, Vec<&'a Message>> {
        for (id, reason) in &snapshot.unsupported {
            self.record(
                id,
                Difference::Unsupported {
                    side,
                    reason: reason.clone(),
                },
            );
        }
        let mut index = BTreeMap::<&str, Vec<&Message>>::new();
        for message in snapshot.messages.iter().chain(extra) {
            if message.id.trim().is_empty() || message.owner.trim().is_empty() {
                self.record(&message.id, Difference::InvalidIdentity(side));
            }
            index.entry(&message.id).or_default().push(message);
        }
        for (id, copies) in &index {
            if copies.len() > 1 {
                self.record(
                    id,
                    Difference::Duplicate {
                        side,
                        copies: copies.len(),
                    },
                );
            }
        }
        index
    }
}

fn mapped<'a>(names: &'a BTreeMap<String, String>, name: &'a str) -> &'a str {
    names.get(name).map_or(name, String::as_str)
}

fn attachments(message: &Message) -> Vec<&Attachment> {
    let mut parts: Vec<_> = message.attachments.iter().collect();
    parts.sort_unstable();
    parts
}

fn compare(expected: &Message, actual: &Message, mapping: &Mapping, ledger: &mut Ledger) {
    let tags: BTreeSet<_> = expected
        .tags
        .iter()
        .map(|tag| mapped(&mapping.tags, tag))
        .collect();
    let checks = [
        (expected.owner == actual.owner, Difference::Owner),
        (
            expected.content_sha256 == actual.content_sha256,
            Difference::ContentSha256,
        ),
        (
            attachments(expected) == attachments(actual),
            Difference::Attachments,
        ),
        (
            mapped(&mapping.folders, &expected.folder) == actual.folder,
            Difference::Folder,
        ),
        (
            tags.into_iter().eq(actual.tags.iter().map(String::as_str)),
            Difference::Tags,
        ),
        (
            expected.received_unix_ms == actual.received_unix_ms,
            Difference::Received,
        ),
        (
            expected.sent_unix_ms == actual.sent_unix_ms,
            Difference::Sent,
        ),
        (expected.read == actual.read, Difference::Read),
        (expected.flagged == actual.flagged, Difference::Flagged),
    ];
    for (matches, difference) in checks {
        if !matches {
            ledger.record(&expected.id, difference);
        }
    }
}

pub fn verify_fidelity(source: &Snapshot, target: &Snapshot, mapping: &Mapping) -> Ledger {
    reconcile(source, None, Side::Source, target, Side::Target, mapping)
}

/// Independently authorized mapping for ONE report. Hashes from the collector
/// are report-local, so neither a hash nor a provider address is a principal.
pub struct EstateBinding<'a> {
    pub scope: FenceScope,
    pub report_sha256: Sha256Digest,
    pub mailbox_hash: &'a str,
    /// Exact individual resolutions after group, inheritance and deny review.
    pub trustees: &'a BTreeMap<String, Trustee>,
}

pub struct Trustee {
    pub tenant_id: i64,
    pub user_id: i64,
    pub effective: BTreeSet<MailboxGrant>,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum VerificationError {
    Manifest(exchange_estate_facts::Error),
    Digest,
    Incomplete,
    Scope,
    /// The source recipient type has no supported delegate mapping.
    SharedMailboxUnsupported,
    UnresolvedDelegate,
    Mail,
    Meetings,
}

/// Only the validator can construct the plan used for grants and sign-off.
pub struct VerifiedProperties {
    pub(crate) scope: FenceScope,
    pub(crate) digest: Sha256Digest,
    pub(crate) grants: BTreeMap<i64, BTreeSet<MailboxGrant>>,
    pub(crate) sent_as_copy: bool,
    pub(crate) behalf_copy: bool,
}

pub fn verify_property_manifest(
    report: &[u8],
    binding: &EstateBinding<'_>,
) -> Result<VerifiedProperties, VerificationError> {
    let facts = exchange_estate_facts::validate(report).map_err(VerificationError::Manifest)?;
    if Sha256Digest::from(Sha256::digest(report)) != binding.report_sha256 {
        return Err(VerificationError::Digest);
    }
    let scope = binding.scope;
    if [
        scope.tenant_id,
        scope.run_id,
        scope.mailbox_id,
        scope.holder_id,
    ]
    .iter()
    .any(|id| *id <= 0)
    {
        return Err(VerificationError::Scope);
    }
    let complete = |status| matches!(status, Status::Complete | Status::CompleteZero);
    let mailbox = &facts
        .mailboxes()
        .items
        .iter()
        .find(|m| m.0.mailbox_id == binding.mailbox_hash)
        .ok_or(VerificationError::Scope)?
        .0;
    // A shared source can map to an independently resolved, owned target.
    // The runner checks the live holder against that mailbox before granting.
    if !matches!(
        mailbox.recipient_type_details.as_str(),
        "UserMailbox" | "LinkedMailbox" | "SharedMailbox"
    ) {
        return Err(VerificationError::SharedMailboxUnsupported);
    }
    if !complete(facts.mailboxes().status)
        || !complete(facts.accepted_domains().status)
        || !complete(facts.address_book_policies().status)
        || mailbox
            .calendar_processing
            .as_ref()
            .is_some_and(|p| !complete(p.0.status))
    {
        return Err(VerificationError::Incomplete);
    }
    // Use the V025 planner directly. The legacy plan_for path withholds
    // explicit send-only rights. FullAccess maps conservatively to Read,
    // since full_access on the target also allows calendar responses.
    let mut rights = BTreeMap::<&str, Vec<ExchangePermission<'static>>>::new();
    for (probe, right) in [
        (
            &mailbox.full_access.0,
            ExchangePermission::MailboxPermission("FullAccess"),
        ),
        (
            &mailbox.send_as.0,
            ExchangePermission::RecipientPermission("SendAs"),
        ),
        (
            &mailbox.grant_send_on_behalf_to.0,
            ExchangePermission::GrantSendOnBehalfTo,
        ),
    ] {
        if !complete(probe.status) {
            return Err(VerificationError::Incomplete);
        }
        for hash in &probe.items {
            rights.entry(hash).or_default().push(right);
        }
    }
    if rights.len() != binding.trustees.len() {
        return Err(VerificationError::UnresolvedDelegate);
    }
    let mut grants = BTreeMap::new();
    for (hash, permissions) in rights {
        let trustee = binding
            .trustees
            .get(hash)
            .ok_or(VerificationError::UnresolvedDelegate)?;
        if trustee.tenant_id != scope.tenant_id
            || trustee.user_id <= 0
            || trustee.user_id == scope.holder_id
        {
            return Err(VerificationError::Scope);
        }
        let plan = plan_permissions_decoupled(scope.mailbox_id, trustee.user_id, &permissions);
        if plan.mailbox_grants != trustee.effective
            || grants
                .insert(trustee.user_id, plan.mailbox_grants)
                .is_some()
        {
            return Err(VerificationError::UnresolvedDelegate);
        }
    }
    let mut hash = Sha256::new();
    hash.update(b"setjoin.exchange.resolved-estate/v2\0");
    serde_json::to_writer(
        &mut hash,
        &(scope, binding.report_sha256, binding.mailbox_hash, &grants),
    )
    .map_err(|_| VerificationError::Digest)?;
    Ok(VerifiedProperties {
        scope,
        digest: hash.finalize().into(),
        grants,
        sent_as_copy: mailbox.message_copy_for_sent_as_enabled,
        behalf_copy: mailbox.message_copy_for_send_on_behalf_enabled,
    })
}

/// A detached instance keeps its original UTC slot even when start changes.
#[derive(Clone, Eq, PartialEq, Ord, PartialOrd, Serialize)]
pub struct Meeting {
    pub uid: String,
    pub recurrence_id: Option<i64>,
    pub start: i64,
    pub end: Option<i64>,
    pub timezone: String,
    pub cancelled: bool,
    pub recurrence_rule: String,
}

pub struct Inventory<'a> {
    pub scope: FenceScope,
    /// Use the decimal target mailbox ID as the mapped owner on both sides.
    pub mail: &'a Snapshot,
    pub meetings: &'a [Meeting],
}

pub struct CutoverEvidence<'a> {
    pub source: Inventory<'a>,
    pub target: Inventory<'a>,
    pub mapping: &'a Mapping,
}

// Called only after reconciliation has rejected duplicate IDs and unsupported
// items. Preserve attachment multiplicity while removing collector order.
fn canonical_mail(mail: &Snapshot) -> BTreeMap<&str, Cow<'_, Message>> {
    mail.messages
        .iter()
        .map(|message| {
            let mut sorted = Cow::Borrowed(message);
            if !message.attachments.is_sorted() {
                sorted.to_mut().attachments.sort_unstable();
            }
            (message.id.as_str(), sorted)
        })
        .collect()
}

type MeetingIndex<'a> = BTreeMap<(&'a str, Option<i64>), &'a Meeting>;

fn meeting_index(meetings: &[Meeting]) -> Result<MeetingIndex<'_>, VerificationError> {
    let mut index = BTreeMap::new();
    for event in meetings {
        if event.uid.is_empty()
            || event.uid.trim() != event.uid
            || event.uid.contains(char::is_control)
            || event.end.is_some_and(|end| end <= event.start)
            || (event.recurrence_id.is_some() && !event.recurrence_rule.is_empty())
            || index
                .insert((event.uid.as_str(), event.recurrence_id), event)
                .is_some()
        {
            return Err(VerificationError::Meetings);
        }
    }
    for &(uid, slot) in index.keys() {
        if slot.is_some()
            && index
                .get(&(uid, None))
                .is_none_or(|master| master.recurrence_rule.trim().is_empty())
        {
            return Err(VerificationError::Meetings);
        }
    }
    Ok(index)
}

impl VerifiedProperties {
    pub(crate) fn evidence_digest(
        &self,
        evidence: &CutoverEvidence<'_>,
    ) -> Result<Sha256Digest, VerificationError> {
        let source = &evidence.source;
        let target = &evidence.target;
        let owner = self.scope.mailbox_id.to_string();
        if source.scope != self.scope
            || target.scope != self.scope
            || source
                .mail
                .messages
                .iter()
                .chain(&target.mail.messages)
                .any(|message| message.owner != owner)
        {
            return Err(VerificationError::Scope);
        }
        if !verify_fidelity(source.mail, target.mail, evidence.mapping).allows_cutover() {
            return Err(VerificationError::Mail);
        }
        let expected = meeting_index(source.meetings)?;
        if expected != meeting_index(target.meetings)? {
            return Err(VerificationError::Meetings);
        }
        let mut hash = Sha256::new();
        hash.update(b"setjoin.exchange.verified-cutover/v3\0");
        serde_json::to_writer(
            &mut hash,
            &(
                self.digest,
                canonical_mail(source.mail),
                canonical_mail(target.mail),
                evidence.mapping,
                expected.into_values().collect::<Vec<_>>(),
            ),
        )
        .map_err(|_| VerificationError::Digest)?;
        Ok(hash.finalize().into())
    }
}

fn reconcile(
    source: &Snapshot,
    extra: Option<&Message>,
    from: Side,
    target: &Snapshot,
    to: Side,
    mapping: &Mapping,
) -> Ledger {
    let mut ledger = Ledger::default();
    let expected = ledger.index(source, extra, from);
    let mut actual = ledger.index(target, None, to);
    for (id, originals) in expected {
        match actual.remove(id) {
            None => ledger.record(id, Difference::Missing),
            Some(copies) => {
                // An ambiguous identity already blocks cutover. Never pick a
                // winner based on the collector's iteration order.
                if let ([original], [copy]) = (originals.as_slice(), copies.as_slice()) {
                    compare(original, copy, mapping, &mut ledger);
                }
            }
        }
    }
    for id in actual.keys() {
        ledger.record(id, Difference::Unexpected);
    }
    for differences in ledger.by_id.values_mut() {
        differences.sort_unstable();
    }
    ledger
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum RecoveryAction {
    Replay,
    RestoreAndReconcile,
    DnsFlipOnly,
}

/// Sequence numbers come from the ordered event log of one cutover drill.
/// The acceptance record is independent of the final delivery inventory.
pub struct RecoveryDrill<'a> {
    pub cutover_succeeded_at: u64,
    pub target_accepted_at: u64,
    pub new_mail: &'a Message,
    pub failed_at: u64,
    pub recovery_completed_at: u64,
    pub action: RecoveryAction,
    /// All authoritative deliveries across both systems after recovery.
    pub recovered: &'a Snapshot,
    /// Include deferred and in-flight deliveries in each queue.
    pub source_pending: usize,
    pub target_pending: usize,
}

#[derive(Debug, Eq, PartialEq)]
pub enum RecoveryFailure {
    CutoverBlocked(Ledger),
    InvalidSequence,
    NotNewMail,
    DnsFlipOnly,
    QueuesNotDrained { source: usize, target: usize },
    Reconciliation(Ledger),
}

/// Verify one mailbox's cutover, then require exactly one authoritative delivery
/// per original and newly accepted identity in the target naming scheme.
/// The originals must establish one exact logical owner for the new delivery.
/// This checks consistency of offline evidence and grants no authority.
pub fn verify_recovery(
    source: &Snapshot,
    target_at_cutover: &Snapshot,
    mapping: &Mapping,
    drill: &RecoveryDrill<'_>,
) -> Result<(), RecoveryFailure> {
    let baseline = verify_fidelity(source, target_at_cutover, mapping);
    if !baseline.allows_cutover() {
        return Err(RecoveryFailure::CutoverBlocked(baseline));
    }
    if !(drill.cutover_succeeded_at < drill.target_accepted_at
        && drill.target_accepted_at < drill.failed_at
        && drill.failed_at < drill.recovery_completed_at)
    {
        return Err(RecoveryFailure::InvalidSequence);
    }
    if drill.action == RecoveryAction::DnsFlipOnly {
        return Err(RecoveryFailure::DnsFlipOnly);
    }
    if target_at_cutover
        .messages
        .iter()
        .any(|m| m.id == drill.new_mail.id)
    {
        return Err(RecoveryFailure::NotNewMail);
    }
    if drill.source_pending != 0 || drill.target_pending != 0 {
        return Err(RecoveryFailure::QueuesNotDrained {
            source: drill.source_pending,
            target: drill.target_pending,
        });
    }
    let mut ledger = reconcile(
        target_at_cutover,
        Some(drill.new_mail),
        Side::Accepted,
        drill.recovered,
        Side::Recovered,
        &Mapping::default(),
    );
    // Acceptance and recovery can agree on the wrong mailbox. Only the verified
    // originals establish the baseline, and aliases cannot substitute for it.
    let originals = &source.messages;
    if originals.is_empty() || originals.iter().any(|m| m.owner != drill.new_mail.owner) {
        let differences = ledger.by_id.entry(drill.new_mail.id.clone()).or_default();
        if let Err(index) = differences.binary_search(&Difference::Owner) {
            differences.insert(index, Difference::Owner);
        }
    }
    if ledger.allows_cutover() {
        Ok(())
    } else {
        Err(RecoveryFailure::Reconciliation(ledger))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::{json, Value};

    const SCOPE: FenceScope = FenceScope {
        run_id: 31,
        tenant_id: 9,
        mailbox_id: 47,
        holder_id: 4,
    };

    fn report() -> Value {
        let empty = json!({"status":"complete_zero","count":0,"items":[]});
        let one = |item: Value| json!({"status":"complete","count":1,"items":[item]});
        let mailbox = json!({
            "mailboxId":"a".repeat(64),"recipientTypeDetails":"UserMailbox",
            "messageCopyForSentAsEnabled":true,"messageCopyForSendOnBehalfEnabled":false,
            "hiddenFromAddressListsEnabled":false,"legacyExchangeDnPresent":false,
            "legacyExchangeDnHash":"","emailAddresses":{"primarySmtp":1,"secondarySmtp":0,"x500":0,"sip":0,"other":0},
            "issueWarningQuota":1,"prohibitSendQuota":2,"prohibitSendReceiveQuota":3,
            "fullAccess":one(json!("b".repeat(64))),"sendAs":one(json!("c".repeat(64))),
            "grantSendOnBehalfTo":empty
        });
        json!({"schemaVersion":exchange_estate_facts::SCHEMA_VERSION,
            "mailboxes":one(mailbox),
            "acceptedDomains":{"status":"complete","count":1,"domainTypes":{"authoritative":1,"internalRelay":0,"externalRelay":0}},
            "addressBookPolicies":{"status":"complete_zero","count":0}})
    }

    fn trustees() -> BTreeMap<String, Trustee> {
        [("b", 5, MailboxGrant::Read), ("c", 6, MailboxGrant::SendAs)]
            .into_iter()
            .map(|(key, user_id, right)| {
                (
                    key.repeat(64),
                    Trustee {
                        tenant_id: 9,
                        user_id,
                        effective: BTreeSet::from([right]),
                    },
                )
            })
            .collect()
    }

    fn verified(
        doc: Value,
        map: &BTreeMap<String, Trustee>,
    ) -> Result<VerifiedProperties, VerificationError> {
        let raw = doc.to_string();
        verify_property_manifest(
            raw.as_bytes(),
            &EstateBinding {
                scope: SCOPE,
                report_sha256: Sha256::digest(raw.as_bytes()).into(),
                mailbox_hash: &"a".repeat(64),
                trustees: map,
            },
        )
    }

    #[test]
    fn a_valid_report_cannot_replace_the_pinned_source_manifest() {
        let raw = report().to_string();
        let binding = EstateBinding {
            scope: SCOPE,
            report_sha256: Sha256::digest(raw.as_bytes()).into(),
            mailbox_hash: &"a".repeat(64),
            trustees: &trustees(),
        };
        let modified = raw.replace("UserMailbox", "SharedMailbox");
        assert!(matches!(
            verify_property_manifest(modified.as_bytes(), &binding),
            Err(VerificationError::Digest)
        ));
    }

    #[test]
    fn shared_mailbox_binds_exact_grants_and_copy_flags() -> Result<(), VerificationError> {
        let mut shared = report();
        shared["mailboxes"]["items"][0]["recipientTypeDetails"] = json!("SharedMailbox");
        let mut map = trustees();
        let plan = verified(shared.clone(), &map)?;
        assert_eq!(plan.scope, SCOPE);
        assert_eq!(
            plan.grants,
            BTreeMap::from([
                (5, BTreeSet::from([MailboxGrant::Read])),
                (6, BTreeSet::from([MailboxGrant::SendAs])),
            ])
        );
        assert!(plan.sent_as_copy);
        assert!(!plan.behalf_copy);
        assert_ne!(plan.digest, verified(report(), &map)?.digest);

        map.remove(&"c".repeat(64));
        assert!(matches!(
            verified(shared.clone(), &map),
            Err(VerificationError::UnresolvedDelegate)
        ));
        shared["mailboxes"]["items"][0]["sendAs"]["status"] = json!("partial");
        assert!(matches!(
            verified(shared, &trustees()),
            Err(VerificationError::Incomplete)
        ));
        Ok(())
    }

    #[test]
    fn shared_source_still_requires_a_resolved_target_and_holder() {
        let mut shared = report();
        shared["mailboxes"]["items"][0]["recipientTypeDetails"] = json!("SharedMailbox");
        let raw = shared.to_string();
        let mut binding = EstateBinding {
            scope: SCOPE,
            report_sha256: Sha256::digest(raw.as_bytes()).into(),
            mailbox_hash: &"a".repeat(64),
            trustees: &trustees(),
        };
        for (mailbox, holder) in [(0, SCOPE.holder_id), (SCOPE.mailbox_id, 0)] {
            binding.scope.mailbox_id = mailbox;
            binding.scope.holder_id = holder;
            assert!(matches!(
                verify_property_manifest(raw.as_bytes(), &binding),
                Err(VerificationError::Scope)
            ));
        }
    }

    #[test]
    fn resource_mailboxes_never_use_owner_scoped_grants() {
        for kind in ["RoomMailbox", "EquipmentMailbox", "LinkedRoomMailbox"] {
            let mut doc = report();
            let mailbox = &mut doc["mailboxes"]["items"][0];
            mailbox["recipientTypeDetails"] = json!(kind);
            mailbox["calendarProcessing"] = json!({
                "status":"complete","count":1,"items":[{
                    "automateProcessing":"AutoAccept","bookingWindowInDays":180,
                    "maximumDurationInMinutes":120,"allowConflicts":false,
                    "allBookInPolicy":true,"resourceDelegatesCount":0
                }]
            });
            assert!(
                matches!(
                    verified(doc, &trustees()),
                    Err(VerificationError::SharedMailboxUnsupported)
                ),
                "{kind}"
            );
        }
    }

    #[test]
    fn v025_full_access_never_mints_send_as_or_the_reverse() -> Result<(), VerificationError> {
        let mut map = trustees();
        let plan = verified(report(), &map)?;
        assert_eq!(
            plan.grants.get(&5),
            Some(&BTreeSet::from([MailboxGrant::Read]))
        );
        assert_eq!(
            plan.grants.get(&6),
            Some(&BTreeSet::from([MailboxGrant::SendAs]))
        );
        map.get_mut(&"b".repeat(64))
            .ok_or(VerificationError::Scope)?
            .effective
            .insert(MailboxGrant::SendAs);
        assert!(matches!(
            verified(report(), &map),
            Err(VerificationError::UnresolvedDelegate)
        ));
        Ok(())
    }

    #[test]
    fn manifest_rejects_foreign_or_missing_trustees_partial_and_legacy_reports(
    ) -> Result<(), VerificationError> {
        let mut map = trustees();
        map.get_mut(&"b".repeat(64))
            .ok_or(VerificationError::Scope)?
            .tenant_id = 10;
        assert!(matches!(
            verified(report(), &map),
            Err(VerificationError::Scope)
        ));
        map.remove(&"b".repeat(64));
        assert!(matches!(
            verified(report(), &map),
            Err(VerificationError::UnresolvedDelegate)
        ));
        let mut partial = report();
        partial["mailboxes"]["items"][0]["sendAs"]["status"] = json!("partial");
        assert!(matches!(
            verified(partial, &trustees()),
            Err(VerificationError::Incomplete)
        ));
        let mut legacy = report();
        legacy["schemaVersion"] = json!("setjoin.exchange.collector-output/v1");
        assert!(matches!(
            verified(legacy, &trustees()),
            Err(VerificationError::Manifest(_))
        ));
        Ok(())
    }

    #[test]
    fn equal_mail_does_not_hide_a_changed_slot_or_foreign_inventory(
    ) -> Result<(), VerificationError> {
        let plan = verified(report(), &trustees())?;
        let master = Meeting {
            uid: "series".into(),
            recurrence_id: None,
            start: 1,
            end: Some(3601),
            timezone: "UTC".into(),
            cancelled: false,
            recurrence_rule: "FREQ=DAILY".into(),
        };
        let moved = Meeting {
            recurrence_id: Some(86401),
            start: 90001,
            end: Some(93601),
            recurrence_rule: String::new(),
            ..master.clone()
        };
        let series = [master, moved];
        let mut mail = snapshot(&["a", "b"]);
        for message in &mut mail.messages {
            message.owner = SCOPE.mailbox_id.to_string();
        }
        let mut reordered = mail.clone();
        reordered.messages.reverse();
        reordered.messages[0].attachments.reverse();
        let digest = |source: &[Meeting], target: &[Meeting], source_mail: &Snapshot, scope| {
            plan.evidence_digest(&CutoverEvidence {
                source: Inventory {
                    scope: SCOPE,
                    mail: source_mail,
                    meetings: source,
                },
                target: Inventory {
                    scope,
                    mail: &mail,
                    meetings: target,
                },
                mapping: &Mapping::default(),
            })
        };
        let original = digest(&series, &series, &mail, SCOPE)?;
        let reversed = [series[1].clone(), series[0].clone()];
        assert_eq!(digest(&reversed, &series, &reordered, SCOPE)?, original);
        let foreign = FenceScope {
            tenant_id: 10,
            ..SCOPE
        };
        assert_eq!(
            digest(&series, &series, &mail, foreign),
            Err(VerificationError::Scope)
        );
        let mut shifted = series.clone();
        shifted[1].recurrence_id = Some(shifted[1].start);
        let mut shorter = series.clone();
        shorter[1].end = Some(91801);
        let mut zoned = series.clone();
        zoned[0].timezone = "Europe/Berlin".into();
        for changed in [shifted, shorter, zoned] {
            assert_eq!(
                digest(&series, &changed, &mail, SCOPE),
                Err(VerificationError::Meetings)
            );
            assert_ne!(digest(&changed, &changed, &mail, SCOPE)?, original);
        }
        let mut reversed_time = series.clone();
        reversed_time[0].end = Some(series[0].start - 1);
        let mut zero_duration = series.clone();
        zero_duration[1].end = Some(series[1].start);
        let mut blank_rule = series.clone();
        blank_rule[0].recurrence_rule = " ".into();
        let mut invalid = series.clone();
        invalid[1].recurrence_rule = "FREQ=DAILY".into();
        let mut padded = series.clone();
        for meeting in &mut padded {
            meeting.uid.push(' ');
        }
        for bad in [
            reversed_time,
            zero_duration,
            blank_rule,
            invalid,
            padded,
            [series[0].clone(), series[0].clone()],
        ] {
            assert_eq!(
                digest(&bad, &bad, &mail, SCOPE),
                Err(VerificationError::Meetings)
            );
        }
        Ok(())
    }

    fn mail(id: &str) -> Message {
        Message {
            id: id.into(),
            owner: "recipient".into(),
            content_sha256: [1; 32],
            attachments: vec![
                Attachment {
                    sha256: [2; 32],
                    size_bytes: 10,
                },
                Attachment {
                    sha256: [3; 32],
                    size_bytes: 20,
                },
            ],
            folder: "Inbox".into(),
            tags: BTreeSet::from(["Work".into(), "Urgent".into()]),
            received_unix_ms: 1234,
            sent_unix_ms: Some(1000),
            read: true,
            flagged: true,
        }
    }

    fn snapshot(ids: &[&str]) -> Snapshot {
        Snapshot {
            messages: ids.iter().map(|id| mail(id)).collect(),
            unsupported: vec![],
        }
    }

    #[test]
    fn mapped_match_ignores_message_and_attachment_order() {
        let source = snapshot(&["a", "b"]);
        let mut target = snapshot(&["b", "a"]);
        for m in &mut target.messages {
            m.attachments.reverse();
            m.folder = "Received".into();
            m.tags.remove("Work");
            m.tags.insert("Projects".into());
        }
        let mapping = Mapping {
            folders: BTreeMap::from([("Inbox".into(), "Received".into())]),
            tags: BTreeMap::from([("Work".into(), "Projects".into())]),
        };
        assert!(verify_fidelity(&source, &target, &mapping).allows_cutover());
        let ledger = verify_fidelity(&source, &target, &Mapping::default());
        assert_eq!(ledger.by_id["a"], [Difference::Folder, Difference::Tags]);
    }

    #[test]
    fn silent_body_corruption_blocks_even_with_equal_counts() {
        let source = snapshot(&["a"]);
        let mut target = source.clone();
        target.messages[0].content_sha256[31] ^= 1;
        let ledger = verify_fidelity(&source, &target, &Mapping::default());
        assert!(!ledger.allows_cutover());
        assert_eq!(ledger.by_id["a"], [Difference::ContentSha256]);
    }

    #[test]
    fn missing_attachment_flags_and_timestamp_changes_are_all_reported() {
        let source = snapshot(&["a"]);
        let mut target = source.clone();
        let m = &mut target.messages[0];
        m.attachments.pop();
        m.read = false;
        m.flagged = false;
        m.received_unix_ms += 1;
        m.sent_unix_ms = None;
        let ledger = verify_fidelity(&source, &target, &Mapping::default());
        assert_eq!(
            ledger.by_id["a"],
            [
                Difference::Attachments,
                Difference::Received,
                Difference::Sent,
                Difference::Read,
                Difference::Flagged,
            ]
        );
    }

    #[test]
    fn attachment_digest_size_and_multiplicity_each_matter() {
        let source = snapshot(&["a", "b", "c"]);
        let mut target = source.clone();
        target.messages[0].attachments[0].sha256[0] ^= 1;
        target.messages[1].attachments[0].size_bytes += 1;
        let part = target.messages[2].attachments[0].clone();
        target.messages[2].attachments.push(part);
        let ledger = verify_fidelity(&source, &target, &Mapping::default());
        for id in ["a", "b", "c"] {
            assert_eq!(ledger.by_id[id], [Difference::Attachments]);
        }
    }

    #[test]
    fn duplicate_and_substituted_identities_are_order_independent() {
        let source = snapshot(&["a", "a", "b", "c"]);
        let mut target = snapshot(&["a", "b", "b", "d"]);
        target.messages[1].read = false;
        let ledger = verify_fidelity(&source, &target, &Mapping::default());
        target.messages.reverse();
        assert_eq!(
            ledger,
            verify_fidelity(&source, &target, &Mapping::default())
        );
        assert_eq!(
            ledger.by_id["a"],
            [Difference::Duplicate {
                side: Side::Source,
                copies: 2
            }]
        );
        assert_eq!(
            ledger.by_id["b"],
            [Difference::Duplicate {
                side: Side::Target,
                copies: 2
            }]
        );
        assert_eq!(ledger.by_id["c"], [Difference::Missing]);
        assert_eq!(ledger.by_id["d"], [Difference::Unexpected]);
    }

    #[test]
    fn unsupported_items_alone_block_on_either_side() {
        let mut source = snapshot(&[]);
        source
            .unsupported
            .push(("x".into(), "unknown format".into()));
        let ledger = verify_fidelity(&source, &source, &Mapping::default());
        assert!(!ledger.allows_cutover());
        assert_eq!(
            ledger.by_id["x"],
            [Side::Source, Side::Target].map(|side| Difference::Unsupported {
                side,
                reason: "unknown format".into()
            })
        );
    }

    fn drill<'a>(new_mail: &'a Message, recovered: &'a Snapshot) -> RecoveryDrill<'a> {
        RecoveryDrill {
            cutover_succeeded_at: 1,
            target_accepted_at: 2,
            new_mail,
            failed_at: 3,
            recovery_completed_at: 4,
            action: RecoveryAction::Replay,
            recovered,
            source_pending: 0,
            target_pending: 0,
        }
    }

    fn check(drill: &RecoveryDrill<'_>) -> Result<(), RecoveryFailure> {
        let baseline = snapshot(&["old"]);
        verify_recovery(&baseline, &baseline, &Mapping::default(), drill)
    }

    #[test]
    fn recovery_requires_actual_new_mail_in_sequence_and_verified_cutover() {
        let new = mail("new");
        let recovered = snapshot(&["old", "new"]);
        let mut run = drill(&new, &recovered);
        assert_eq!(check(&run), Ok(()));
        assert!(matches!(
            verify_recovery(
                &snapshot(&["old"]),
                &snapshot(&[]),
                &Mapping::default(),
                &run
            ),
            Err(RecoveryFailure::CutoverBlocked(_))
        ));
        run.target_accepted_at = 3;
        assert_eq!(check(&run), Err(RecoveryFailure::InvalidSequence));
        assert_eq!(
            check(&drill(&mail("old"), &recovered)),
            Err(RecoveryFailure::NotNewMail)
        );
    }

    #[test]
    fn dns_only_and_nonempty_queues_fail_even_with_matching_mail() {
        let new = mail("new");
        let recovered = snapshot(&["old", "new"]);
        let mut run = drill(&new, &recovered);
        run.action = RecoveryAction::DnsFlipOnly;
        assert_eq!(check(&run), Err(RecoveryFailure::DnsFlipOnly));
        run.action = RecoveryAction::RestoreAndReconcile;
        for (source, target) in [(1, 0), (0, 1)] {
            run.source_pending = source;
            run.target_pending = target;
            assert_eq!(
                check(&run),
                Err(RecoveryFailure::QueuesNotDrained { source, target })
            );
        }
    }

    #[test]
    fn replay_and_restore_require_exact_pre_and_post_mx_deliveries() {
        let mut accepted = mail("new");
        accepted.content_sha256 = [4; 32];
        accepted.attachments[0].sha256 = [5; 32];
        let mut recovered = snapshot(&["old"]);
        recovered.messages.push(accepted.clone());
        for action in [RecoveryAction::Replay, RecoveryAction::RestoreAndReconcile] {
            let verify = |snapshot: &Snapshot| {
                check(&RecoveryDrill {
                    action,
                    ..drill(&accepted, snapshot)
                })
            };
            assert_eq!(verify(&recovered), Ok(()));
            for (index, id) in [(0, "old"), (1, "new")] {
                let mut corrupted = recovered.clone();
                corrupted.messages[index].content_sha256[0] ^= 1;
                corrupted.messages[index].attachments[0].sha256[0] ^= 1;
                assert_eq!(
                    verify(&corrupted),
                    Err(RecoveryFailure::Reconciliation(Ledger {
                        by_id: BTreeMap::from([(
                            id.into(),
                            vec![Difference::ContentSha256, Difference::Attachments],
                        )]),
                    }))
                );
            }

            // Matching totals can conceal a duplicate final page and lost SMTP mail.
            assert_eq!(
                verify(&snapshot(&["old", "old"])),
                Err(RecoveryFailure::Reconciliation(Ledger {
                    by_id: BTreeMap::from([
                        ("new".into(), vec![Difference::Missing]),
                        (
                            "old".into(),
                            vec![Difference::Duplicate {
                                side: Side::Recovered,
                                copies: 2,
                            }]
                        ),
                    ]),
                }))
            );
        }
    }

    #[test]
    fn recovery_rejects_loss_duplicates_and_wrong_new_mail_owner() {
        let new = mail("new");
        let mut misdelivered = snapshot(&["old", "new"]);
        misdelivered.messages[1].owner = "other".into();
        for (recovered, id, difference) in [
            (snapshot(&["old"]), "new", Difference::Missing),
            (snapshot(&["new"]), "old", Difference::Missing),
            (
                snapshot(&["old", "new", "new"]),
                "new",
                Difference::Duplicate {
                    side: Side::Recovered,
                    copies: 2,
                },
            ),
            (misdelivered, "new", Difference::Owner),
        ] {
            let result = check(&drill(&new, &recovered));
            assert_eq!(
                result,
                Err(RecoveryFailure::Reconciliation(Ledger {
                    by_id: BTreeMap::from([(id.into(), vec![difference])]),
                }))
            );
        }
    }
}
