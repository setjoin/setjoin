//! Offline Exchange estate properties (#1563). Report-local hashes identify
//! observations, never principals. No writes, identity lookups or authorization.
#![forbid(unsafe_code)]

use crate::permission_migrator::{map_permissions, ExchangePermission, PermissionReport};
use crate::sent_copy_policy::SentCopyPolicy;
use serde::{de, Deserialize, Deserializer};
use setjoin_contracts::json::{parse_json, Object};
use std::collections::HashSet;

pub const SCHEMA_VERSION: &str = "setjoin.exchange.estate-properties/v2";
const MAX_BYTES: usize = 64 * 1024 * 1024;
const MAX_COUNT: u32 = 100_000;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Error {
    Oversize,
    InvalidDocument,
    SchemaVersion,
    InvalidProbe,
    InvalidIdentity,
    InvalidMailbox,
    InvalidQuota,
    InvalidCalendar,
    IncompleteEvidence,
    UnknownMailbox,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Status {
    Complete,
    CompleteZero,
    Partial,
    Failed,
    NotPermitted,
}

impl<'de> Deserialize<'de> for Status {
    fn deserialize<D: Deserializer<'de>>(decoder: D) -> Result<Self, D::Error> {
        // Only string tokens, never externally tagged objects such as {"complete": null}.
        match String::deserialize(decoder)?.as_str() {
            "complete" => Ok(Self::Complete),
            "complete_zero" => Ok(Self::CompleteZero),
            "partial" => Ok(Self::Partial),
            "failed" => Ok(Self::Failed),
            "not_permitted" => Ok(Self::NotPermitted),
            _ => Err(de::Error::custom("invalid probe status")),
        }
    }
}

impl Status {
    fn validate(self, count: u32) -> Result<(), Error> {
        let valid = match self {
            Self::Complete => count > 0,
            Self::CompleteZero | Self::Failed | Self::NotPermitted => count == 0,
            Self::Partial => true,
        };
        if valid && count <= MAX_COUNT {
            Ok(())
        } else {
            Err(Error::InvalidProbe)
        }
    }

    fn observed(self) -> bool {
        matches!(self, Self::Complete | Self::CompleteZero)
    }
}

/// Count is the number of retained observations. Only complete_zero proves absence.
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Probe<T> {
    pub status: Status,
    pub count: u32,
    #[serde(
        deserialize_with = "bounded_items",
        bound(deserialize = "T: Deserialize<'de>")
    )]
    pub items: Vec<T>,
}

// Do not allocate millions of empty trustee strings before checking the count.
fn bounded_items<'de, T: Deserialize<'de>, D: Deserializer<'de>>(
    decoder: D,
) -> Result<Vec<T>, D::Error> {
    struct Items<T>(std::marker::PhantomData<T>);
    impl<'de, T: Deserialize<'de>> de::Visitor<'de> for Items<T> {
        type Value = Vec<T>;

        fn expecting(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
            f.write_str("a bounded probe array")
        }

        fn visit_seq<A: de::SeqAccess<'de>>(self, mut seq: A) -> Result<Vec<T>, A::Error> {
            let mut items = Vec::new();
            while let Some(item) = seq.next_element()? {
                if items.len() >= MAX_COUNT as usize {
                    return Err(de::Error::custom("too many probe rows"));
                }
                items.push(item);
            }
            Ok(items)
        }
    }
    decoder.deserialize_seq(Items(std::marker::PhantomData))
}

impl<T> Probe<T> {
    fn validate(&self) -> Result<(), Error> {
        self.status.validate(self.count)?;
        if self.count as usize != self.items.len() {
            return Err(Error::InvalidProbe);
        }
        Ok(())
    }
}

fn valid_id(id: &str) -> bool {
    id.len() == 64
        && id
            .bytes()
            .all(|b| b.is_ascii_digit() || matches!(b, b'a'..=b'f'))
}

impl Probe<String> {
    fn validate_ids(&self) -> Result<(), Error> {
        self.validate()?;
        let mut seen = HashSet::new();
        if self
            .items
            .iter()
            .any(|id| !valid_id(id) || !seen.insert(id))
        {
            return Err(Error::InvalidIdentity);
        }
        Ok(())
    }
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct DomainTypes {
    pub authoritative: u32,
    pub internal_relay: u32,
    pub external_relay: u32,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct AcceptedDomains {
    pub status: Status,
    pub count: u32,
    pub domain_types: Object<DomainTypes>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AddressBookPolicies {
    pub status: Status,
    pub count: u32,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct AddressSchemes {
    pub primary_smtp: u32,
    pub secondary_smtp: u32,
    pub x500: u32,
    pub sip: u32,
    pub other: u32,
}

/// Exact bytes or the Exchange "Unlimited" token. Missing is never unlimited.
#[derive(Deserialize)]
#[serde(untagged)]
pub enum Quota {
    Bytes(u64),
    Label(String),
}

impl Quota {
    fn limit(&self) -> Result<u64, Error> {
        match self {
            Self::Bytes(bytes) if *bytes <= i64::MAX as u64 => Ok(*bytes),
            Self::Label(label) if label == "Unlimited" => Ok(u64::MAX),
            _ => Err(Error::InvalidQuota),
        }
    }
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct CalendarProcessing {
    pub automate_processing: String,
    pub booking_window_in_days: u32,
    pub maximum_duration_in_minutes: u32,
    pub allow_conflicts: bool,
    pub all_book_in_policy: bool,
    pub resource_delegates_count: u32,
}

impl CalendarProcessing {
    fn validate(&self) -> Result<(), Error> {
        if !matches!(
            self.automate_processing.as_str(),
            "AutoAccept" | "AutoUpdate" | "None"
        ) || self.booking_window_in_days > 1080
            || self.maximum_duration_in_minutes > i32::MAX as u32
            || self.resource_delegates_count > MAX_COUNT
        {
            return Err(Error::InvalidCalendar);
        }
        Ok(())
    }
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct Mailbox {
    pub mailbox_id: String,
    pub recipient_type_details: String,
    pub message_copy_for_sent_as_enabled: bool,
    pub message_copy_for_send_on_behalf_enabled: bool,
    pub hidden_from_address_lists_enabled: bool,
    pub legacy_exchange_dn_present: bool,
    pub legacy_exchange_dn_hash: String,
    pub email_addresses: Object<AddressSchemes>,
    pub issue_warning_quota: Quota,
    pub prohibit_send_quota: Quota,
    pub prohibit_send_receive_quota: Quota,
    pub grant_send_on_behalf_to: Object<Probe<String>>,
    pub full_access: Object<Probe<String>>,
    pub send_as: Object<Probe<String>>,
    pub calendar_processing: Option<Object<Probe<Object<CalendarProcessing>>>>,
}

impl Mailbox {
    fn validate(&self) -> Result<(), Error> {
        let resource = match self.recipient_type_details.as_str() {
            "RoomMailbox" | "EquipmentMailbox" | "LinkedRoomMailbox" => true,
            "UserMailbox" | "SharedMailbox" | "LinkedMailbox" | "TeamMailbox"
            | "DiscoveryMailbox" | "SchedulingMailbox" => false,
            _ => return Err(Error::InvalidMailbox),
        };
        if !valid_id(&self.mailbox_id)
            || (self.legacy_exchange_dn_present && !valid_id(&self.legacy_exchange_dn_hash))
            || (!self.legacy_exchange_dn_present && !self.legacy_exchange_dn_hash.is_empty())
        {
            return Err(Error::InvalidIdentity);
        }
        let schemes = &self.email_addresses.0;
        let total: u64 = [
            schemes.primary_smtp,
            schemes.secondary_smtp,
            schemes.x500,
            schemes.sip,
            schemes.other,
        ]
        .into_iter()
        .map(u64::from)
        .sum();
        if total > u64::from(MAX_COUNT) {
            return Err(Error::InvalidMailbox);
        }
        let warning = self.issue_warning_quota.limit()?;
        let send = self.prohibit_send_quota.limit()?;
        let receive = self.prohibit_send_receive_quota.limit()?;
        if warning > send || send > receive {
            return Err(Error::InvalidQuota);
        }
        self.full_access.0.validate_ids()?;
        self.send_as.0.validate_ids()?;
        self.grant_send_on_behalf_to.0.validate_ids()?;
        match (resource, &self.calendar_processing) {
            (false, None) => Ok(()),
            (true, Some(Object(probe))) => {
                probe.validate()?;
                match probe.items.as_slice() {
                    [Object(policy)] => policy.validate(),
                    [] if !probe.status.observed() => Ok(()),
                    _ => Err(Error::InvalidCalendar),
                }
            }
            _ => Err(Error::InvalidCalendar),
        }
    }
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct Document {
    schema_version: String,
    mailboxes: Object<Probe<Object<Mailbox>>>,
    accepted_domains: Object<AcceptedDomains>,
    address_book_policies: Object<AddressBookPolicies>,
}

/// Only constructed after validating the entire document, including partial rows.
pub struct EstateFacts(Document);

/// Errors never include untrusted field names, values or serde diagnostics.
pub fn validate(input: &[u8]) -> Result<EstateFacts, Error> {
    if input.len() > MAX_BYTES {
        return Err(Error::Oversize);
    }
    let Object(doc): Object<Document> = parse_json(input).map_err(|_| Error::InvalidDocument)?;
    if doc.schema_version != SCHEMA_VERSION {
        return Err(Error::SchemaVersion);
    }
    let domains = &doc.accepted_domains.0;
    domains.status.validate(domains.count)?;
    let types = &domains.domain_types.0;
    if u64::from(types.authoritative)
        + u64::from(types.internal_relay)
        + u64::from(types.external_relay)
        != u64::from(domains.count)
    {
        return Err(Error::InvalidProbe);
    }
    let policies = &doc.address_book_policies.0;
    policies.status.validate(policies.count)?;
    let mailboxes = &doc.mailboxes.0;
    mailboxes.validate()?;
    let mut seen = HashSet::new();
    for Object(mailbox) in &mailboxes.items {
        mailbox.validate()?;
        if !seen.insert(&mailbox.mailbox_id) {
            return Err(Error::InvalidIdentity);
        }
    }
    Ok(EstateFacts(doc))
}

#[derive(Debug, PartialEq, Eq)]
#[must_use = "Review permissions and withheld grants before migration"]
pub struct MigrationPlan {
    pub message_copy_for_sent_as_enabled: bool,
    pub message_copy_for_send_on_behalf_enabled: bool,
    pub sent_copy: SentCopyPolicy,
    pub permissions: PermissionReport<'static>,
}

impl EstateFacts {
    pub fn mailboxes(&self) -> &Probe<Object<Mailbox>> {
        &self.0.mailboxes.0
    }

    pub fn accepted_domains(&self) -> &AcceptedDomains {
        &self.0.accepted_domains.0
    }

    pub fn address_book_policies(&self) -> &AddressBookPolicies {
        &self.0.address_book_policies.0
    }

    /// The caller must resolve the two hashes to individual target IDs and
    /// confirm effective access (including group membership and inherited denies).
    /// Missing matches never imply grants. Unrelated organization probes cannot
    /// confer rights or substitute for missing mailbox evidence.
    pub fn plan_for(
        &self,
        mailbox_hash: &str,
        trustee_hash: &str,
        mailbox_id: i64,
        user_id: i64,
    ) -> Result<MigrationPlan, Error> {
        if !valid_id(mailbox_hash) || !valid_id(trustee_hash) || mailbox_id <= 0 || user_id <= 0 {
            return Err(Error::InvalidIdentity);
        }
        if !self.mailboxes().status.observed() {
            return Err(Error::IncompleteEvidence);
        }
        let Object(mailbox) = self
            .mailboxes()
            .items
            .iter()
            .find(|Object(m)| m.mailbox_id == mailbox_hash)
            .ok_or(Error::UnknownMailbox)?;
        if mailbox
            .calendar_processing
            .as_ref()
            .is_some_and(|Object(p)| !p.status.observed())
        {
            return Err(Error::IncompleteEvidence);
        }

        let mut rights = Vec::new();
        for (Object(probe), right) in [
            (
                &mailbox.full_access,
                ExchangePermission::MailboxPermission("FullAccess"),
            ),
            (
                &mailbox.send_as,
                ExchangePermission::RecipientPermission("SendAs"),
            ),
            (
                &mailbox.grant_send_on_behalf_to,
                ExchangePermission::GrantSendOnBehalfTo,
            ),
        ] {
            if !probe.status.observed() {
                return Err(Error::IncompleteEvidence);
            }
            if probe.items.iter().any(|id| id == trustee_hash) {
                rights.push(right);
            }
        }
        let as_enabled = mailbox.message_copy_for_sent_as_enabled;
        let behalf_enabled = mailbox.message_copy_for_send_on_behalf_enabled;
        Ok(MigrationPlan {
            message_copy_for_sent_as_enabled: as_enabled,
            message_copy_for_send_on_behalf_enabled: behalf_enabled,
            sent_copy: SentCopyPolicy::from_exchange_flags(as_enabled, behalf_enabled),
            permissions: map_permissions(mailbox_id, user_id, &rights),
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::permission_migrator::MailboxGrant::{Read, SendAs, SendOnBehalf};
    use crate::sent_copy_policy::SentCopyLocation::{BothCopies, SenderOnly};
    use serde_json::{json, Value};
    use std::collections::BTreeSet;

    fn empty() -> Value {
        json!({"status": "complete_zero", "count": 0, "items": []})
    }

    fn one(item: Value) -> Value {
        json!({"status": "complete", "count": 1, "items": [item]})
    }

    fn estate() -> Value {
        let mailbox = json!({
            "mailboxId": "a".repeat(64), "recipientTypeDetails": "SharedMailbox",
            "messageCopyForSentAsEnabled": false, "messageCopyForSendOnBehalfEnabled": false,
            "hiddenFromAddressListsEnabled": true,
            "legacyExchangeDnPresent": true, "legacyExchangeDnHash": "b".repeat(64),
            "emailAddresses": {"primarySmtp": 1, "secondarySmtp": 2, "x500": 1, "sip": 0, "other": 0},
            "issueWarningQuota": 10, "prohibitSendQuota": 20, "prohibitSendReceiveQuota": 30,
            "grantSendOnBehalfTo": empty(), "fullAccess": one(json!("c".repeat(64))), "sendAs": empty()
        });
        json!({
            "schemaVersion": "setjoin.exchange.estate-properties/v2",
            "mailboxes": one(mailbox),
            "acceptedDomains": {"status": "complete", "count": 3,
                "domainTypes": {"authoritative": 1, "internalRelay": 1, "externalRelay": 1}},
            "addressBookPolicies": {"status": "complete_zero", "count": 0}
        })
    }

    fn mailbox(doc: &mut Value) -> &mut Value {
        &mut doc["mailboxes"]["items"][0]
    }

    fn check(doc: &Value) -> Result<EstateFacts, Error> {
        validate(doc.to_string().as_bytes())
    }

    fn plan(doc: &Value) -> Result<MigrationPlan, Error> {
        check(doc)?.plan_for(&"a".repeat(64), &"c".repeat(64), 90, 70)
    }

    #[test]
    fn only_one_named_v2_document() {
        let mut doc = estate();
        let raw = doc.to_string();
        for bad in [
            format!("{raw}{{}}"),
            raw.replace("\"count\":3", "\"count\":3,\"count\":3"),
        ] {
            assert!(matches!(
                validate(bad.as_bytes()),
                Err(Error::InvalidDocument)
            ));
        }
        doc["schemaVersion"] = json!("setjoin.exchange.collector-output/v1");
        assert!(matches!(check(&doc), Err(Error::SchemaVersion)));
        let mut doc = estate();
        doc["addressBookPolicies"] = json!(["complete_zero", 0]);
        assert!(check(&doc).is_err());
        let mut doc = estate();
        doc["mailboxes"]["status"] = json!({"complete": null});
        assert!(check(&doc).is_err());
        let mut doc = estate();
        mailbox(&mut doc)["displayName"] = json!("unexpected");
        assert!(check(&doc).is_err());
    }

    #[test]
    fn complete_requires_all_properties_including_explicit_booleans() {
        for key in [
            "recipientTypeDetails",
            "messageCopyForSentAsEnabled",
            "messageCopyForSendOnBehalfEnabled",
            "legacyExchangeDnHash",
            "emailAddresses",
            "prohibitSendQuota",
            "grantSendOnBehalfTo",
            "fullAccess",
            "sendAs",
        ] {
            let mut doc = estate();
            mailbox(&mut doc).as_object_mut().unwrap().remove(key);
            assert!(check(&doc).is_err(), "{key}");
        }
    }

    #[test]
    fn probe_terminals_preserve_unknown_and_enforce_counts() {
        let mut doc = estate();
        doc["mailboxes"] = empty();
        assert_eq!(
            check(&doc).unwrap().mailboxes().status,
            Status::CompleteZero
        );
        doc["mailboxes"]["status"] = json!("complete");
        assert!(check(&doc).is_err());
        for status in ["failed", "partial", "not_permitted"] {
            let mut doc = estate();
            mailbox(&mut doc)["sendAs"]["status"] = json!(status);
            assert_eq!(plan(&doc), Err(Error::IncompleteEvidence));
            doc["mailboxes"]["status"] = json!(status);
            assert_eq!(check(&doc).is_ok(), status == "partial");
            doc["mailboxes"] = empty();
            doc["mailboxes"]["status"] = json!(status);
            assert_eq!(plan(&doc), Err(Error::IncompleteEvidence));
        }
        let mut doc = estate();
        doc["acceptedDomains"]["status"] = json!("complete_zero");
        assert!(check(&doc).is_err());
        doc["acceptedDomains"]["count"] = json!(0);
        assert!(check(&doc).is_err());
        let mut doc = estate();
        mailbox(&mut doc)["fullAccess"]["count"] = json!(2);
        assert!(check(&doc).is_err());
        doc["mailboxes"]["status"] = json!("partial");
        assert!(check(&doc).is_err());
    }

    #[test]
    fn counts_hashes_and_identity_uniqueness_are_bounded() {
        let mut doc = estate();
        doc["addressBookPolicies"] = json!({"status":"complete", "count": MAX_COUNT + 1});
        assert!(check(&doc).is_err());
        for id in [
            "a".repeat(65),
            "A".repeat(64),
            "z".repeat(64),
            String::new(),
        ] {
            let mut doc = estate();
            mailbox(&mut doc)["fullAccess"]["items"][0] = json!(id);
            assert!(check(&doc).is_err());
        }
        let mut doc = estate();
        mailbox(&mut doc)["legacyExchangeDnPresent"] = json!(false);
        assert!(check(&doc).is_err());
        mailbox(&mut doc)["legacyExchangeDnHash"] = json!("");
        assert!(check(&doc).is_ok());
        let row = mailbox(&mut doc).clone();
        doc["mailboxes"] = json!({"status":"complete", "count":2, "items":[row,row]});
        assert!(matches!(check(&doc), Err(Error::InvalidIdentity)));
    }

    #[test]
    fn quotas_are_exact_nonnegative_and_nondecreasing() {
        for (key, value) in [
            ("issueWarningQuota", json!(-1)),
            ("issueWarningQuota", json!(21)),
            ("prohibitSendQuota", json!(31)),
            ("prohibitSendQuota", json!("Unlimited")),
            ("prohibitSendReceiveQuota", json!("30 GB")),
            ("prohibitSendReceiveQuota", json!(u64::MAX)),
        ] {
            let mut doc = estate();
            mailbox(&mut doc)[key] = value;
            assert!(check(&doc).is_err(), "{key}");
        }
        let mut doc = estate();
        mailbox(&mut doc)["issueWarningQuota"] = json!(20);
        mailbox(&mut doc)["prohibitSendReceiveQuota"] = json!("Unlimited");
        assert!(check(&doc).is_ok());
    }

    #[test]
    fn grant_modes_are_independent_and_trustee_scoped() {
        let mut doc = estate();
        let report = plan(&doc).unwrap().permissions;
        assert_eq!(report.mailbox_grants, BTreeSet::from([Read]));
        assert!(report.withheld_send_grants.is_empty());
        mailbox(&mut doc)["sendAs"] = one(json!("d".repeat(64)));
        mailbox(&mut doc)["grantSendOnBehalfTo"] = one(json!("c".repeat(64)));
        assert_eq!(
            plan(&doc).unwrap().permissions.mailbox_grants,
            BTreeSet::from([Read, SendOnBehalf])
        );
        mailbox(&mut doc)["sendAs"] = one(json!("c".repeat(64)));
        assert_eq!(
            plan(&doc).unwrap().permissions.mailbox_grants,
            BTreeSet::from([Read, SendAs, SendOnBehalf])
        );
        mailbox(&mut doc)["fullAccess"] = empty();
        let report = plan(&doc).unwrap().permissions;
        assert!(report.mailbox_grants.is_empty());
        assert_eq!(
            report.withheld_send_grants,
            BTreeSet::from([SendAs, SendOnBehalf])
        );
        mailbox(&mut doc)["fullAccess"]["status"] = json!("failed");
        assert_eq!(plan(&doc), Err(Error::IncompleteEvidence));
    }

    #[test]
    fn both_sent_copy_flags_are_preserved_verbatim() -> Result<(), Error> {
        for (as_enabled, behalf_enabled) in
            [(false, false), (false, true), (true, false), (true, true)]
        {
            let mut doc = estate();
            mailbox(&mut doc)["messageCopyForSentAsEnabled"] = json!(as_enabled);
            mailbox(&mut doc)["messageCopyForSendOnBehalfEnabled"] = json!(behalf_enabled);
            let result = plan(&doc)?;
            assert_eq!(result.message_copy_for_sent_as_enabled, as_enabled);
            assert_eq!(
                result.message_copy_for_send_on_behalf_enabled,
                behalf_enabled
            );
            assert_eq!(
                result.sent_copy.send_as,
                if as_enabled { BothCopies } else { SenderOnly }
            );
            assert_eq!(
                result.sent_copy.send_on_behalf,
                if behalf_enabled {
                    BothCopies
                } else {
                    SenderOnly
                }
            );
            assert_eq!(result.permissions.mailbox_grants, BTreeSet::from([Read]));

            // #1548 US5 Q2 applies only at creation. Adding both send grants
            // to an existing SharedMailbox must preserve even mixed settings.
            mailbox(&mut doc)["sendAs"] = one(json!("c".repeat(64)));
            mailbox(&mut doc)["grantSendOnBehalfTo"] = one(json!("c".repeat(64)));
            let delegated = plan(&doc)?;
            assert_eq!(
                delegated.permissions.mailbox_grants,
                BTreeSet::from([Read, SendAs, SendOnBehalf])
            );
            assert_eq!(delegated.message_copy_for_sent_as_enabled, as_enabled);
            assert_eq!(
                delegated.message_copy_for_send_on_behalf_enabled,
                behalf_enabled
            );
            assert_eq!(delegated.sent_copy, result.sent_copy);
        }
        Ok(())
    }

    #[test]
    fn resource_policy_is_required_only_for_resources_and_never_grants_access() {
        let policy = one(json!({
            "automateProcessing": "AutoAccept", "bookingWindowInDays": 180,
            "maximumDurationInMinutes": 120, "allowConflicts": false,
            "allBookInPolicy": true, "resourceDelegatesCount": 2
        }));
        let mut doc = estate();
        mailbox(&mut doc)["calendarProcessing"] = policy.clone();
        assert!(check(&doc).is_err());
        for kind in ["RoomMailbox", "EquipmentMailbox"] {
            let mut doc = estate();
            mailbox(&mut doc)["recipientTypeDetails"] = json!(kind);
            assert!(check(&doc).is_err());
            mailbox(&mut doc)["calendarProcessing"] = policy.clone();
            assert!(plan(&doc).unwrap().permissions.calendar_grants.is_empty());
            for (field, bad) in [
                ("automateProcessing", json!("accept")),
                ("bookingWindowInDays", json!(1081)),
                ("maximumDurationInMinutes", json!(-1)),
                ("resourceDelegatesCount", json!(100001)),
                ("allBookInPolicy", json!(null)),
                ("allowConflicts", json!("false")),
            ] {
                let mut broken = doc.clone();
                mailbox(&mut broken)["calendarProcessing"]["items"][0][field] = bad;
                assert!(check(&broken).is_err(), "{field}");
            }
            mailbox(&mut doc)["calendarProcessing"] = empty();
            assert!(check(&doc).is_err());
            mailbox(&mut doc)["calendarProcessing"]["status"] = json!("not_permitted");
            assert_eq!(plan(&doc), Err(Error::IncompleteEvidence));
        }
    }
}
