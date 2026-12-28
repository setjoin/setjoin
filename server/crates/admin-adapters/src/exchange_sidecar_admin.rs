//! Read-only Exchange policy previews (#1565, #1566, #1567) and sidecar review (#1536).
//! The host supplies authenticated scope and complete snapshots under one read
//! fence per operation. V028 owns mutations. SMTP, the journal worker and the
//! runtime must independently recheck live policy before acting.
#![forbid(unsafe_code)]

use crate::sidecar_admin::{
    craft_sidecar_catalog::{self as catalog, CraftAppTier},
    sidecar_admin_policy::SidecarAdminPolicy,
    ApprovedRelease, ReleaseInventory,
};
use jiff::Timestamp;
use setjoin_authz::principals::{AdminPrincipal, UserPrincipal};
use setjoin_contracts::ids::{Generation, MailboxId, OperationId};
use setjoin_directory_sync::{
    abp_assignment_guard::AbpAssignmentGuard,
    abp_gal_segmentation_guard::{
        AbpGalSegmentationGuard, Binding, LiveAssignment, Protocol, Recipient,
    },
};
pub use setjoin_platform::sidecar_license_admission_gate::Scope;
use setjoin_platform::sidecar_license_admission_gate::{
    AdmissionGate, Approval, Candidate, Component, ComponentKind, Release, Tier,
};
use setjoin_platform::APPS_MANAGE;

const MAX_GAL_ROWS: usize = 4096;
const MAX_JOURNAL_RECIPIENTS: usize = 1000;
const MAX_COMPONENTS: usize = 4096;

/// Only fixed diagnostics may leave the review boundary.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Denial {
    Forbidden,
    InvalidDomain,
    NotAccepted,
    MissingConnector,
    DirectoryUnavailable,
    InvalidJournal,
    JournalLoop,
    Disabled,
    Unqualified,
    Limit,
}

/// A single request for a host-selected tenant, company and mailbox.
pub struct ExchangeSidecarAdmin<'a> {
    admin: AdminSource<'a>,
    target: Scope,
    now_utc: Timestamp,
    sidecars: AdmissionGate,
}

impl<'a> ExchangeSidecarAdmin<'a> {
    pub fn new(
        user: &UserPrincipal,
        admin: &'a AdminPrincipal,
        target: Scope,
        now_utc: Timestamp,
    ) -> Result<Self, Denial> {
        if target.tenant_id <= 0
            || target.company_id <= 0
            || target.mailbox_id <= 0
            || user.domain_id() != Some(target.tenant_id)
            || user.user() != admin.actor()
            || user.generation() == Generation(0)
            || user.generation() != admin.generation()
            || user.is_guest()
            || user.impersonator().is_some()
            || user.agent_grant_id().is_some()
            || now_utc < Timestamp::UNIX_EPOCH
        {
            return Err(Denial::Forbidden);
        }
        Ok(Self {
            admin: AdminSource::Live(admin),
            target,
            now_utc,
            sidecars: AdmissionGate::default(),
        })
    }

    fn require(&self, permission: &str) -> Result<(), Denial> {
        self.admin
            .principal()?
            .require_global_permission(&[permission])
            .map(|_| ())
            .map_err(|_| Denial::Forbidden)
    }

    /// Only an explicit host rollout may opt into release review.
    #[must_use]
    pub fn with_sidecar_review(mut self) -> Self {
        self.sidecars = AdmissionGate::Review;
        self
    }

    pub fn accepted_domain(&self, lookup: DomainLookup<'_>) -> Result<Route, Denial> {
        self.require("domains.write")?;
        lookup.route(self.target.tenant_id)
    }

    /// Filter before search, counting, pagination or offline publication.
    pub fn visible_gal_ids(&self, page: GalSnapshot<'_>) -> Result<Vec<i64>, Denial> {
        self.require("identity.write")?;
        page.visible_ids(self.target)
    }

    pub fn journal_envelope(
        &self,
        rule: &JournalRule,
        envelope: &Envelope<'_>,
    ) -> Result<JournalPlan, Denial> {
        self.require("compliance.write")?;
        rule.preview(self.target, self.now_utc, envelope)
    }

    /// The host supplies the live approval and its UTC validity window independently
    /// of the inventory. Review the exact verified artifact without launching it.
    pub fn admit_sidecar(
        &self,
        approval: &Approval<'_>,
        valid_from_utc: Timestamp,
        expires_utc: Timestamp,
        inventory: &dyn ReleaseInventory,
    ) -> Result<(), Denial> {
        if self.sidecars != AdmissionGate::Review {
            return Err(Denial::Disabled);
        }
        authorize_review(
            self.admin.reviewer(),
            self.sidecars,
            self.target,
            self.now_utc,
            approval,
            valid_from_utc,
            expires_utc,
        )?;
        let artifact = inventory
            .approved(self.target.tenant_id, approval.pin.app_id)
            .ok_or(Denial::Unqualified)?;
        let components = qualify(&artifact, approval.pin)?;
        let record = &artifact.evidence;
        let candidate = Candidate {
            scope: self.target,
            release: Release {
                app_id: record.app_id,
                commit_sha: record.upstream_commit_sha,
                source_sha256: record.source_archive_sha256,
                image_digest: artifact.digest,
            },
            repo: record.repo_name,
            tier: match record.artifact_kind {
                CraftAppTier::CoreOfficeEngine => Tier::CoreOfficeEngine,
                CraftAppTier::ThirdPartySidecar => Tier::ThirdPartySidecar,
                CraftAppTier::OperatorDesktopOnly => return Err(Denial::Unqualified),
            },
            default_enabled: false,
            declared_spdx: record.declared_spdx,
            mit_license_sha256: record.mit_license_sha256,
            apache_license_sha256: record.apache_license_sha256,
            inventory: Some(&components),
        };
        self.sidecars
            .check(self.admin.principal()?, approval, &candidate)
            .map_err(|_| Denial::Unqualified)
    }
}

#[derive(Clone, Copy)]
pub enum DomainKind {
    Authoritative,
    InternalRelay(i64),
    ExternalRelay(i64),
}

#[derive(Clone, Copy)]
pub struct AcceptedDomain<'a> {
    pub tenant_id: i64,
    pub name: &'a str,
    pub enabled: bool,
    pub kind: DomainKind,
}

#[derive(Clone, Copy)]
pub struct Connector<'a> {
    pub tenant_id: i64,
    pub id: i64,
    pub destination: &'a str,
    pub enabled: bool,
}

/// Complete V028 candidates, excluding names registered to another tenant.
/// A failed directory lookup is None, never a local miss.
pub struct DomainLookup<'a> {
    pub domain: &'a str,
    pub local_recipient: Option<bool>,
    pub rules: &'a [AcceptedDomain<'a>],
    pub connectors: &'a [Connector<'a>],
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Route {
    DeliverLocal,
    RejectUnknownRecipient,
    InternalRelay(i64),
    ExternalRelay(i64),
}

// V028 accepts exact ASCII DNS names with alphabetic or encoded suffixes.
fn valid_domain(name: &str) -> bool {
    if !(4..=253).contains(&name.len())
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
    let Some((_, suffix)) = name.rsplit_once('.') else {
        return false;
    };
    let suffix = suffix.to_ascii_lowercase();
    (suffix.len() >= 2 && suffix.bytes().all(|b| b.is_ascii_alphabetic()))
        || suffix.strip_prefix("xn--").is_some_and(|encoded| {
            encoded.len() >= 2
                && !encoded.starts_with('-')
                && encoded.ends_with(|c: char| c.is_ascii_alphabetic())
        })
}

impl DomainLookup<'_> {
    fn route(&self, tenant_id: i64) -> Result<Route, Denial> {
        if !valid_domain(self.domain) {
            return Err(Denial::InvalidDomain);
        }
        let local = self.local_recipient.ok_or(Denial::DirectoryUnavailable)?;
        let mut rules = self
            .rules
            .iter()
            .filter(|r| r.name.eq_ignore_ascii_case(self.domain));
        let rule = rules.next().ok_or(Denial::NotAccepted)?;
        if rules.next().is_some() || !rule.enabled || rule.tenant_id != tenant_id {
            return Err(Denial::NotAccepted);
        }
        let id = match rule.kind {
            DomainKind::Authoritative => {
                return Ok(if local {
                    Route::DeliverLocal
                } else {
                    Route::RejectUnknownRecipient
                })
            }
            DomainKind::InternalRelay(id) if local && id > 0 => return Ok(Route::DeliverLocal),
            DomainKind::InternalRelay(id) | DomainKind::ExternalRelay(id) => id,
        };
        let mut matches = self
            .connectors
            .iter()
            .filter(|c| c.tenant_id == tenant_id && c.id == id);
        let connector = matches.next().ok_or(Denial::MissingConnector)?;
        if id <= 0
            || matches.next().is_some()
            || !connector.enabled
            || !connector.destination.eq_ignore_ascii_case(self.domain)
        {
            return Err(Denial::MissingConnector);
        }
        Ok(if matches!(rule.kind, DomainKind::ExternalRelay(_)) {
            Route::ExternalRelay(id)
        } else {
            Route::InternalRelay(id)
        })
    }
}

pub struct GalSnapshot<'a> {
    pub directory: &'a AbpAssignmentGuard<'a>,
    pub expected: Binding,
    pub live: Option<&'a LiveAssignment>,
    pub protocol: Protocol,
    pub recipients: &'a [Recipient<'a>],
}

impl GalSnapshot<'_> {
    fn visible_ids(&self, target: Scope) -> Result<Vec<i64>, Denial> {
        if self.expected.assignment.tenant_id != target.tenant_id
            || self.expected.company_id != target.company_id
            || self.expected.mailbox_id.get() != target.mailbox_id
        {
            return Err(Denial::Forbidden);
        }
        if self.recipients.len() > MAX_GAL_ROWS {
            return Err(Denial::Limit);
        }
        let guard = AbpGalSegmentationGuard::resolve(
            self.directory,
            &self.expected,
            self.live,
            self.protocol,
        )
        .map_err(|_| Denial::DirectoryUnavailable)?;
        Ok(self
            .recipients
            .iter()
            .filter(|row| guard.allows(row))
            .map(|row| row.object.id)
            .collect())
    }
}

#[derive(Clone, Copy)]
pub enum JournalScope {
    Global,
    Internal,
    External,
}

#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub enum FailurePolicy {
    #[default]
    FailClosed,
    /// Primary delivery must wait for durable report, failure and alert evidence.
    Defer,
}

/// Supply independently resolved, active archive and alternate NDR mailboxes.
/// Missing or ambiguous routing evidence must never be treated as live.
#[derive(Clone, Copy)]
pub struct JournalRule {
    pub source: Scope,
    pub rule_id: i64,
    pub revision: i64,
    pub live: bool,
    pub scope: JournalScope,
    pub group_id: Option<i64>,
    pub archive: Scope,
    pub alternate: Scope,
    pub alternate_journaled: Option<bool>,
    pub failure: FailurePolicy,
}

/// Canonical identities after alias resolution. External requires a confirmed
/// non-local endpoint. Unknown identities must stop the preview upstream.
#[derive(Clone, Copy)]
pub enum Endpoint {
    Internal(MailboxId),
    External,
}

#[derive(Clone, Copy)]
pub struct Participant<'a> {
    pub endpoint: Endpoint,
    pub groups: &'a [i64],
}

#[derive(Clone, Copy)]
pub struct Delivery<'a> {
    pub recipient: Participant<'a>,
    pub expanded_from: Option<MailboxId>,
}

/// Trusted P1 snapshot, including every expanded member. Never infer
/// participants or the report marker from headers.
pub struct Envelope<'a> {
    pub source: Scope,
    pub transport_id: OperationId,
    pub sent_utc: Timestamp,
    pub already_journaled: bool,
    pub sender: Participant<'a>,
    pub on_behalf_of: Option<MailboxId>,
    /// Independent final recipient count from the transport manifest, including
    /// duplicates and blind copies. Expansion links consume additional capacity.
    pub expected_deliveries: usize,
    pub to: &'a [Delivery<'a>],
    pub cc: &'a [Delivery<'a>],
    pub bcc: &'a [Delivery<'a>],
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum JournalPlan {
    OutOfScope,
    /// One copy of the entire envelope, including non-matching deliveries.
    /// The worker deduplicates by transport identity and archive mailbox.
    Required {
        rule_id: i64,
        revision: i64,
        archive_id: i64,
        alternate_id: i64,
        failure: FailurePolicy,
    },
}

impl JournalRule {
    fn preview(
        &self,
        target: Scope,
        now_utc: Timestamp,
        envelope: &Envelope<'_>,
    ) -> Result<JournalPlan, Denial> {
        let valid_destination = |dest: Scope| {
            dest.tenant_id == target.tenant_id
                && dest.company_id == target.company_id
                && dest.mailbox_id > 0
        };
        if self.source != target
            || envelope.source != target
            || !self.live
            || self.rule_id <= 0
            || self.revision <= 0
            || self.group_id.is_some_and(|id| id <= 0)
            || !valid_destination(self.archive)
            || !valid_destination(self.alternate)
            || self.alternate_journaled != Some(false)
            || envelope.transport_id.0 == [0; 16]
            || envelope.sent_utc < Timestamp::UNIX_EPOCH
            || envelope.sent_utc > now_utc
            || envelope.expected_deliveries == 0
        {
            return Err(Denial::InvalidJournal);
        }
        let archive_id = self.archive.mailbox_id;
        let alternate_id = self.alternate.mailbox_id;
        let is_sink = |id: MailboxId| [archive_id, alternate_id].contains(&id.get());
        if envelope.already_journaled
            || archive_id == alternate_id
            || [archive_id, alternate_id].contains(&target.mailbox_id)
            || envelope.on_behalf_of.is_some_and(is_sink)
        {
            return Err(Denial::JournalLoop);
        }
        let matches_group = |party: Participant<'_>| {
            if matches!(party.endpoint, Endpoint::Internal(id) if is_sink(id)) {
                return Err(Denial::JournalLoop);
            }
            if party.groups.len() > 1024 || party.groups.iter().any(|&id| id <= 0) {
                return Err(Denial::InvalidJournal);
            }
            Ok(self.group_id.is_none_or(|id| party.groups.contains(&id)))
        };
        let sender_matches = matches_group(envelope.sender)?;
        let sender_internal = matches!(envelope.sender.endpoint, Endpoint::Internal(_));
        let mut count = envelope
            .to
            .len()
            .saturating_add(envelope.cc.len())
            .saturating_add(envelope.bcc.len());
        if count > MAX_JOURNAL_RECIPIENTS {
            return Err(Denial::Limit);
        }
        if count != envelope.expected_deliveries {
            return Err(Denial::InvalidJournal);
        }
        let mut required = false;
        // Scope and group must match the same delivery. Check later rows for
        // loops even after finding a match.
        for delivery in envelope.to.iter().chain(envelope.cc).chain(envelope.bcc) {
            if let Some(list) = delivery.expanded_from {
                if is_sink(list) {
                    return Err(Denial::JournalLoop);
                }
                count += 1;
                if count > MAX_JOURNAL_RECIPIENTS {
                    return Err(Denial::Limit);
                }
            }
            let recipient_matches = matches_group(delivery.recipient)?;
            let internal =
                sender_internal && matches!(delivery.recipient.endpoint, Endpoint::Internal(_));
            let in_scope = match self.scope {
                JournalScope::Global => true,
                JournalScope::Internal => internal,
                JournalScope::External => !internal,
            };
            required |= in_scope && (sender_matches || recipient_matches);
        }
        Ok(if required {
            JournalPlan::Required {
                rule_id: self.rule_id,
                revision: self.revision,
                archive_id,
                alternate_id,
                failure: self.failure,
            }
        } else {
            JournalPlan::OutOfScope
        })
    }
}

// Only a live apps.manage proof supplies these facts. Deny before inspecting the app ID.
#[derive(Clone, Copy)]
struct Reviewer {
    actor_id: i64,
    generation: u64,
    domain: Option<i64>,
    unconfined: bool,
    global: bool,
    role_count: usize,
}

enum AdminSource<'a> {
    Live(&'a AdminPrincipal),
    // Exercise denial paths without minting a sealed principal.
    #[cfg(test)]
    ReviewFixture(Option<Reviewer>),
}

impl AdminSource<'_> {
    fn principal(&self) -> Result<&AdminPrincipal, Denial> {
        match self {
            Self::Live(admin) => Ok(admin),
            #[cfg(test)]
            Self::ReviewFixture(_) => Err(Denial::Forbidden),
        }
    }

    fn reviewer(&self) -> Option<Reviewer> {
        let admin = match self {
            Self::Live(admin) => admin,
            #[cfg(test)]
            Self::ReviewFixture(reviewer) => return *reviewer,
        };
        let proof = admin.require_any_permission(&APPS_MANAGE).ok()?;
        Some(Reviewer {
            actor_id: proof.actor().get(),
            generation: proof.generation().0,
            domain: proof.enforced_domain_scope(),
            unconfined: admin.is_unconfined(),
            global: admin.global_any(&APPS_MANAGE),
            role_count: admin.role_group_ids().len(),
        })
    }
}

fn authorize_review(
    reviewer: Option<Reviewer>,
    gate: AdmissionGate,
    target: Scope,
    now_utc: Timestamp,
    approval: &Approval<'_>,
    valid_from_utc: Timestamp,
    expires_utc: Timestamp,
) -> Result<(), Denial> {
    let reviewer = reviewer.ok_or(Denial::Forbidden)?;
    if reviewer.actor_id != approval.actor_id
        || reviewer.generation != approval.generation
        || reviewer.domain.is_some_and(|id| id != target.tenant_id)
        || !reviewer.unconfined
        || !(reviewer.global || (reviewer.domain.is_some() && reviewer.role_count == 1))
    {
        return Err(Denial::Forbidden);
    }
    check_review(gate, target, now_utc, approval, valid_from_utc, expires_utc)
}

fn check_review(
    gate: AdmissionGate,
    target: Scope,
    now_utc: Timestamp,
    approval: &Approval<'_>,
    valid_from_utc: Timestamp,
    expires_utc: Timestamp,
) -> Result<(), Denial> {
    if gate != AdmissionGate::Review {
        return Err(Denial::Disabled);
    }
    // Compare full timestamps so the last fractional second before 1970 is rejected too.
    if now_utc < Timestamp::UNIX_EPOCH
        || valid_from_utc < Timestamp::UNIX_EPOCH
        || expires_utc < Timestamp::UNIX_EPOCH
        || valid_from_utc >= expires_utc
    {
        return Err(Denial::Forbidden);
    }
    if approval.scope != target
        || approval.revoked
        || approval.generation == 0
        || approval.actor_id <= 0
        || now_utc < valid_from_utc
        || now_utc >= expires_utc
    {
        return Err(Denial::Forbidden);
    }
    let entry = catalog::lookup(approval.pin.app_id).ok_or(Denial::Unqualified)?;
    if catalog::CRAFT_SIDECAR_CATALOG.len() != 20
        || catalog::validate_catalog(catalog::CRAFT_SIDECAR_CATALOG).is_err()
        || !entry.sidecar_allowed_in_server
        || entry.default_enabled
        || entry.tier == CraftAppTier::OperatorDesktopOnly
    {
        return Err(Denial::Unqualified);
    }
    Ok(())
}

/// Adapt Stage A inventory to the independent platform review. Bound labels
/// before the Office policy normalizes dependency names and classes.
fn qualify<'a>(
    artifact: &'a ApprovedRelease<'a>,
    pin: Release<'_>,
) -> Result<Vec<Component<'a>>, Denial> {
    let record = &artifact.evidence;
    if artifact.pin.app_id != pin.app_id
        || artifact.pin.upstream_commit_sha != pin.commit_sha
        || artifact.pin.source_archive_sha256 != pin.source_sha256
        || artifact.digest != pin.image_digest
    {
        return Err(Denial::Unqualified);
    }
    let dependencies = &record.resolved_dependencies;
    let assets = &record.bundled_assets;
    if dependencies.len().saturating_add(assets.len()) > MAX_COMPONENTS
        || dependencies.iter().any(|dep| {
            dep.name.len() > 256
                || dep.classes.len() > 32
                || dep.classes.iter().any(|class| class.len() > 256)
        })
        || assets
            .iter()
            .any(|asset| asset.name.len() > 256 || asset.provenance.len() > 1024)
    {
        return Err(Denial::Limit);
    }
    SidecarAdminPolicy::default_off()
        .evaluate_activation_request(artifact.pin, Some(record))
        .map_err(|_| Denial::Unqualified)?;
    let packages = dependencies.iter().map(|dep| Component {
        name: dep.name,
        spdx: dep.spdx,
        kind: ComponentKind::Dependency {
            classes: dep.classes,
        },
    });
    let bundled = assets.iter().map(|asset| Component {
        name: asset.name,
        spdx: asset.spdx,
        kind: ComponentKind::Asset {
            provenance: asset.provenance,
        },
    });
    Ok(packages.chain(bundled).collect())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::sidecar_admin::sidecar_admin_policy::{
        ArtifactPin, ArtifactQualification, BundledAsset, ResolvedDependency,
    };
    use setjoin_contracts::ids::ActorId;
    use setjoin_directory_sync::{
        abp_assignment_guard::MailboxAssignment,
        abp_segmentation::{AddressBookPolicy, AddressList, DirectoryObject, ListKind, ObjectKind},
    };
    use setjoin_http_wire::oab_binpatch::Scope as Publication;
    use setjoin_platform::sidecar_license_admission_gate::CATALOG;

    const TARGET: Scope = Scope {
        tenant_id: 1,
        company_id: 2,
        mailbox_id: 3,
    };
    const DOMAIN: AcceptedDomain<'static> = AcceptedDomain {
        tenant_id: 1,
        name: "mail.example",
        enabled: true,
        kind: DomainKind::InternalRelay(7),
    };
    const CONNECTOR: Connector<'static> = Connector {
        tenant_id: 1,
        id: 7,
        destination: "mail.example",
        enabled: true,
    };

    fn lookup<'a>(
        rules: &'a [AcceptedDomain<'a>],
        connectors: &'a [Connector<'a>],
    ) -> DomainLookup<'a> {
        DomainLookup {
            domain: "MAIL.Example",
            local_recipient: Some(false),
            rules,
            connectors,
        }
    }

    #[test]
    fn accepted_domain_matrix() {
        for (kind, known, unknown) in [
            (
                DomainKind::Authoritative,
                Route::DeliverLocal,
                Route::RejectUnknownRecipient,
            ),
            (
                DomainKind::InternalRelay(7),
                Route::DeliverLocal,
                Route::InternalRelay(7),
            ),
            (
                DomainKind::ExternalRelay(7),
                Route::ExternalRelay(7),
                Route::ExternalRelay(7),
            ),
        ] {
            let rules = [AcceptedDomain { kind, ..DOMAIN }];
            let mut query = lookup(&rules, &[CONNECTOR]);
            assert_eq!(query.route(1), Ok(unknown));
            query.local_recipient = Some(true);
            assert_eq!(query.route(1), Ok(known));
            query.local_recipient = None;
            assert_eq!(query.route(1), Err(Denial::DirectoryUnavailable));
        }
    }

    #[test]
    fn exact_names_only_and_no_ambiguous_fallback() {
        for name in [
            "",
            "single",
            "*.example",
            "a..test",
            "a.test.",
            "-a.test",
            "a-.test",
            "a.123",
            "a.b",
            "a.test\n",
            "a@b.test",
            "é.test",
            "a.xn--a1",
        ] {
            assert!(!valid_domain(name));
        }
        assert!(valid_domain("mail.xn--p1ai"));
        assert!(!valid_domain(&format!("{}.test", "a".repeat(64))));
        let mut query = lookup(&[DOMAIN], &[CONNECTOR]);
        query.domain = "sub.mail.example";
        assert_eq!(query.route(1), Err(Denial::NotAccepted));
        query.domain = "*.example";
        assert_eq!(query.route(1), Err(Denial::InvalidDomain));
        let disabled = AcceptedDomain {
            enabled: false,
            ..DOMAIN
        };
        for rules in [&[][..], &[disabled], &[DOMAIN, disabled], &[DOMAIN, DOMAIN]] {
            assert_eq!(
                lookup(rules, &[CONNECTOR]).route(1),
                Err(Denial::NotAccepted)
            );
        }
        assert_eq!(
            lookup(&[DOMAIN], &[CONNECTOR]).route(2),
            Err(Denial::NotAccepted)
        );
    }

    #[test]
    fn relay_requires_one_live_bound_connector() {
        for bad in [
            Connector {
                enabled: false,
                ..CONNECTOR
            },
            Connector {
                tenant_id: 2,
                ..CONNECTOR
            },
            Connector {
                destination: "other.example",
                ..CONNECTOR
            },
            Connector { id: 8, ..CONNECTOR },
        ] {
            assert_eq!(
                lookup(&[DOMAIN], &[bad]).route(1),
                Err(Denial::MissingConnector)
            );
        }
        assert_eq!(
            lookup(&[DOMAIN], &[CONNECTOR, CONNECTOR]).route(1),
            Err(Denial::MissingConnector)
        );
        let mut query = lookup(&[DOMAIN], &[]);
        assert_eq!(query.route(1), Err(Denial::MissingConnector));
        query.local_recipient = Some(true);
        assert_eq!(query.route(1), Ok(Route::DeliverLocal));
    }

    fn mailbox(id: i64) -> MailboxId {
        MailboxId::new(id).unwrap()
    }

    #[test]
    fn gal_filters_before_projection_and_rechecks_every_binding() {
        let generation = Generation(5);
        let viewer = MailboxAssignment {
            tenant_id: 1,
            user_id: ActorId::new(4).unwrap(),
            abp_id: Some(10),
            hidden_from_address_lists: false,
            disabled: false,
        };
        let policies = [AddressBookPolicy {
            id: 10,
            tenant_id: 1,
            name: "West".into(),
            global_address_list_id: 11,
            offline_address_book_id: 12,
            room_list_id: 13,
            address_list_ids: [14].into(),
        }];
        let lists = [
            (11, ListKind::GlobalAddressList),
            (12, ListKind::OfflineAddressBook),
            (13, ListKind::RoomList),
            (14, ListKind::AddressList),
        ]
        .map(|(id, kind)| AddressList {
            id,
            tenant_id: 1,
            kind,
            enabled: true,
            filter: Default::default(),
        });
        let directory =
            AbpAssignmentGuard::new(1, generation, &[viewer], &policies, &lists).unwrap();
        let binding = Binding {
            assignment: directory
                .resolve(1, viewer.user_id, generation, None)
                .unwrap()
                .snapshot(),
            mailbox_id: mailbox(3),
            company_id: 2,
            assignment_generation: Generation(6),
            policy_generation: Generation(7),
        };
        let live = LiveAssignment {
            binding,
            revoked: false,
            policy_enabled: true,
        };
        let object = DirectoryObject {
            id: 20,
            tenant_id: 1,
            object_kind: ObjectKind::Mailbox,
            hidden_from_address_lists: false,
            department: None,
            company: None,
            office: None,
            country: None,
            custom_attributes: Default::default(),
            membership_list_ids: [11, 12].into(),
        };
        let hidden = DirectoryObject {
            id: 21,
            hidden_from_address_lists: true,
            ..object.clone()
        };
        let gal_only = DirectoryObject {
            id: 22,
            membership_list_ids: [11].into(),
            ..object.clone()
        };
        let book_only = DirectoryObject {
            id: 23,
            membership_list_ids: [12].into(),
            ..object.clone()
        };
        let row = Recipient {
            object: &object,
            company_id: 2,
            abp_id: Some(10),
            directory_generation: generation,
            disabled: false,
            revoked: false,
        };
        let rows = [
            Recipient {
                object: &hidden,
                ..row
            },
            Recipient {
                object: &gal_only,
                ..row
            },
            Recipient {
                company_id: 9,
                ..row
            },
            Recipient {
                abp_id: Some(9),
                ..row
            },
            Recipient {
                revoked: true,
                ..row
            },
            Recipient {
                disabled: true,
                ..row
            },
            Recipient {
                directory_generation: Generation(4),
                ..row
            },
            Recipient {
                object: &book_only,
                ..row
            },
            row,
        ];
        let mut page = GalSnapshot {
            directory: &directory,
            expected: binding,
            live: Some(&live),
            protocol: Protocol::Ldap,
            recipients: &rows,
        };
        for protocol in [Protocol::Ldap, Protocol::Eas, Protocol::Nspi] {
            page.protocol = protocol;
            assert_eq!(page.visible_ids(TARGET), Ok(vec![22, 20]));
        }
        page.protocol = Protocol::Oab {
            publication: Publication {
                tenant_id: 1,
                abp_id: 10,
            },
            book_id: 12,
        };
        assert_eq!(page.visible_ids(TARGET), Ok(vec![20]));
        assert_eq!(
            page.visible_ids(Scope {
                mailbox_id: 8,
                ..TARGET
            }),
            Err(Denial::Forbidden)
        );
        for stale in [
            Binding {
                policy_generation: Generation(8),
                ..binding
            },
            Binding {
                assignment_generation: Generation(8),
                ..binding
            },
        ] {
            page.expected = stale;
            assert_eq!(page.visible_ids(TARGET), Err(Denial::DirectoryUnavailable));
        }
        page.expected = binding;
        page.live = None;
        assert_eq!(page.visible_ids(TARGET), Err(Denial::DirectoryUnavailable));
    }

    fn utc(second: i64) -> Timestamp {
        Timestamp::from_second(second).unwrap()
    }

    fn rule() -> JournalRule {
        JournalRule {
            source: TARGET,
            rule_id: 40,
            revision: 3,
            live: true,
            scope: JournalScope::Global,
            group_id: None,
            archive: Scope {
                mailbox_id: 41,
                ..TARGET
            },
            alternate: Scope {
                mailbox_id: 42,
                ..TARGET
            },
            alternate_journaled: Some(false),
            failure: FailurePolicy::default(),
        }
    }

    const EXTERNAL: Delivery<'static> = Delivery {
        recipient: Participant {
            endpoint: Endpoint::External,
            groups: &[],
        },
        expanded_from: None,
    };

    fn local(id: i64) -> Delivery<'static> {
        Delivery {
            recipient: Participant {
                endpoint: Endpoint::Internal(mailbox(id)),
                groups: &[9],
            },
            expanded_from: None,
        }
    }

    fn envelope<'a>(deliveries: &'a [Delivery<'a>]) -> Envelope<'a> {
        Envelope {
            source: TARGET,
            transport_id: OperationId([1; 16]),
            sent_utc: utc(50),
            already_journaled: false,
            sender: local(3).recipient,
            on_behalf_of: None,
            expected_deliveries: deliveries.len(),
            to: deliveries,
            cc: &[],
            bcc: &[],
        }
    }

    #[test]
    fn blind_members_are_in_scope_and_missing_deliveries_block_the_preview() {
        let blind = [local(6)];
        let mut message = Envelope {
            expected_deliveries: 3,
            cc: &[EXTERNAL],
            bcc: &blind,
            ..envelope(&[EXTERNAL])
        };
        let policy = JournalRule {
            scope: JournalScope::Internal,
            ..rule()
        };
        assert!(matches!(
            policy.preview(TARGET, utc(50), &message),
            Ok(JournalPlan::Required { .. })
        ));
        message.bcc = &[];
        assert_eq!(
            policy.preview(TARGET, utc(50), &message),
            Err(Denial::InvalidJournal)
        );
    }

    #[test]
    fn mixed_envelope_group_and_scope_must_match_one_delivery() {
        let deliveries = [
            EXTERNAL,
            Delivery {
                expanded_from: Some(mailbox(5)),
                ..local(6)
            },
            local(7),
        ];
        let mut message = envelope(&deliveries);
        message.sender.groups = &[];
        let mut policy = rule();
        policy.group_id = Some(9);
        policy.scope = JournalScope::External;
        assert_eq!(
            policy.preview(TARGET, utc(50), &message),
            Ok(JournalPlan::OutOfScope)
        );
        policy.scope = JournalScope::Internal;
        assert_eq!(
            policy.preview(TARGET, utc(50), &message),
            Ok(JournalPlan::Required {
                rule_id: 40,
                revision: 3,
                archive_id: 41,
                alternate_id: 42,
                failure: FailurePolicy::FailClosed,
            })
        );
        policy.scope = JournalScope::External;
        policy.failure = FailurePolicy::Defer;
        message.sender.groups = &[9];
        assert!(matches!(
            policy.preview(TARGET, utc(51), &message),
            Ok(JournalPlan::Required {
                failure: FailurePolicy::Defer,
                ..
            })
        ));
    }

    #[test]
    fn journal_checks_all_participants_even_after_a_match() {
        for id in [41, 42] {
            let late = [EXTERNAL, local(id)];
            let expanded = [Delivery {
                expanded_from: Some(mailbox(id)),
                ..EXTERNAL
            }];
            for message in [
                envelope(&late),
                envelope(&expanded),
                Envelope {
                    sender: local(id).recipient,
                    ..envelope(&[EXTERNAL])
                },
                Envelope {
                    on_behalf_of: Some(mailbox(id)),
                    ..envelope(&[EXTERNAL])
                },
            ] {
                assert_eq!(
                    rule().preview(TARGET, utc(60), &message),
                    Err(Denial::JournalLoop)
                );
            }
        }
        let mut report = envelope(&[EXTERNAL]);
        report.already_journaled = true;
        assert_eq!(
            rule().preview(TARGET, utc(60), &report),
            Err(Denial::JournalLoop)
        );
    }

    #[test]
    fn journal_requires_complete_live_evidence_and_distinct_destinations() {
        let message = envelope(&[EXTERNAL]);
        let other = Scope {
            tenant_id: 9,
            ..TARGET
        };
        for policy in [
            JournalRule {
                live: false,
                ..rule()
            },
            JournalRule {
                revision: 0,
                ..rule()
            },
            JournalRule {
                group_id: Some(0),
                ..rule()
            },
            JournalRule {
                source: other,
                ..rule()
            },
            JournalRule {
                archive: other,
                ..rule()
            },
            JournalRule {
                alternate_journaled: None,
                ..rule()
            },
            JournalRule {
                alternate_journaled: Some(true),
                ..rule()
            },
        ] {
            assert_eq!(
                policy.preview(TARGET, utc(60), &message),
                Err(Denial::InvalidJournal)
            );
        }
        for alternate in [TARGET, rule().archive] {
            let policy = JournalRule {
                alternate,
                ..rule()
            };
            assert_eq!(
                policy.preview(TARGET, utc(60), &message),
                Err(Denial::JournalLoop)
            );
        }
        assert_eq!(
            rule().preview(TARGET, utc(49), &message),
            Err(Denial::InvalidJournal)
        );
        for invalid in [
            envelope(&[]),
            Envelope {
                source: other,
                ..envelope(&[EXTERNAL])
            },
            Envelope {
                transport_id: OperationId([0; 16]),
                ..envelope(&[EXTERNAL])
            },
            Envelope {
                sent_utc: utc(-1),
                ..envelope(&[EXTERNAL])
            },
            Envelope {
                sent_utc: Timestamp::new(0, -1).unwrap(),
                ..envelope(&[EXTERNAL])
            },
        ] {
            assert_eq!(
                rule().preview(TARGET, utc(60), &invalid),
                Err(Denial::InvalidJournal)
            );
        }
    }

    #[test]
    fn expansions_and_duplicate_deliveries_consume_the_same_budget() {
        let mut deliveries = vec![EXTERNAL; 1000];
        assert!(matches!(
            rule().preview(TARGET, utc(60), &envelope(&deliveries)),
            Ok(JournalPlan::Required { .. })
        ));
        deliveries[0].expanded_from = Some(mailbox(5));
        assert_eq!(
            rule().preview(TARGET, utc(60), &envelope(&deliveries)),
            Err(Denial::Limit)
        );
        deliveries.push(EXTERNAL);
        assert_eq!(
            rule().preview(TARGET, utc(60), &envelope(&deliveries)),
            Err(Denial::Limit)
        );
    }

    const PIN: Release<'static> = Release {
        app_id: "pdfcraft",
        commit_sha: "0123456789abcdef0123456789abcdef01234567",
        source_sha256: "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
        image_digest: "sha256:bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb",
    };

    fn approval() -> Approval<'static> {
        Approval {
            scope: TARGET,
            actor_id: 4,
            generation: 5,
            revoked: false,
            pin: PIN,
        }
    }

    const REVIEWER: Reviewer = Reviewer {
        actor_id: 4,
        generation: 5,
        domain: Some(TARGET.tenant_id),
        unconfined: true,
        global: false,
        role_count: 1,
    };

    #[test]
    fn disabled_sidecar_review_precedes_missing_and_mismatched_reviewers() {
        struct UnreachableInventory;

        impl ReleaseInventory for UnreachableInventory {
            fn approved(&self, _: i64, _: &str) -> Option<ApprovedRelease<'_>> {
                unreachable!("denied reviews must not read inventory")
            }
        }

        let mismatched = Reviewer {
            actor_id: 9,
            ..REVIEWER
        };
        for reviewer in [None, Some(mismatched)] {
            let admin = ExchangeSidecarAdmin {
                admin: AdminSource::ReviewFixture(reviewer),
                target: TARGET,
                now_utc: utc(55),
                sidecars: AdmissionGate::default(),
            };
            assert_eq!(
                admin.admit_sidecar(&approval(), utc(50), utc(60), &UnreachableInventory),
                Err(Denial::Disabled)
            );
            assert_eq!(
                admin.with_sidecar_review().admit_sidecar(
                    &approval(),
                    utc(50),
                    utc(60),
                    &UnreachableInventory,
                ),
                Err(Denial::Forbidden)
            );
        }
    }

    #[test]
    fn unauthorized_reviewers_cannot_distinguish_unknown_apps() {
        for app_id in [PIN.app_id, "unknown", ""] {
            let mut request = approval();
            request.pin.app_id = app_id;
            let review = |reviewer| {
                authorize_review(
                    reviewer,
                    AdmissionGate::Review,
                    TARGET,
                    utc(55),
                    &request,
                    utc(50),
                    utc(60),
                )
            };
            assert_eq!(review(None), Err(Denial::Forbidden));
            for denied in [
                Reviewer {
                    actor_id: 9,
                    ..REVIEWER
                },
                Reviewer {
                    generation: 6,
                    ..REVIEWER
                },
                Reviewer {
                    domain: Some(9),
                    global: true,
                    ..REVIEWER
                },
                Reviewer {
                    unconfined: false,
                    ..REVIEWER
                },
                Reviewer {
                    role_count: 2,
                    ..REVIEWER
                },
            ] {
                assert_eq!(review(Some(denied)), Err(Denial::Forbidden));
            }
            let expected = if app_id == PIN.app_id {
                Ok(())
            } else {
                Err(Denial::Unqualified)
            };
            assert_eq!(review(Some(REVIEWER)), expected);
        }
    }

    #[test]
    fn sidecar_review_rejects_pre_epoch_times_and_empty_or_inverted_windows() {
        let check = |now, start, end| {
            check_review(AdmissionGate::Review, TARGET, now, &approval(), start, end)
        };
        assert_eq!(check(utc(0), utc(0), utc(1)), Ok(()));
        for (now, start, end) in [
            (utc(-1), utc(-2), utc(1)),
            (utc(0), utc(-1), utc(1)),
            (utc(0), Timestamp::new(0, -1).unwrap(), utc(1)),
            (utc(0), utc(0), utc(-1)),
            (utc(-2), utc(-3), utc(-1)),
            (utc(50), utc(50), utc(50)),
            (utc(55), utc(60), utc(50)),
        ] {
            assert_eq!(check(now, start, end), Err(Denial::Forbidden));
            assert_eq!(
                check_review(
                    AdmissionGate::default(),
                    TARGET,
                    now,
                    &approval(),
                    start,
                    end
                ),
                Err(Denial::Disabled)
            );
        }
    }

    #[test]
    fn all_twenty_entries_default_off_and_desktop_never_qualifies() {
        let apps = catalog::CRAFT_SIDECAR_CATALOG;
        assert_eq!(apps.len(), 20);
        assert_eq!(catalog::validate_catalog(apps), Ok(()));
        let mut counts = [0; 3];
        for (entry, (id, tier)) in apps.iter().zip(CATALOG) {
            assert_eq!(entry.id, id);
            let index = match (entry.tier, tier) {
                (CraftAppTier::CoreOfficeEngine, Tier::CoreOfficeEngine) => 0,
                (CraftAppTier::ThirdPartySidecar, Tier::ThirdPartySidecar) => 1,
                (CraftAppTier::OperatorDesktopOnly, Tier::OperatorDesktopOnly) => 2,
                _ => unreachable!("catalog tier mismatch"),
            };
            counts[index] += 1;
            let mut request = approval();
            request.pin.app_id = id;
            let check = |gate| check_review(gate, TARGET, utc(50), &request, utc(50), utc(60));
            assert_eq!(check(AdmissionGate::default()), Err(Denial::Disabled));
            let expected = if id == "boxcraft" {
                Err(Denial::Unqualified)
            } else {
                Ok(())
            };
            assert_eq!(check(AdmissionGate::Review), expected);
        }
        assert_eq!(counts, [4, 15, 1]);
    }

    #[test]
    fn sidecar_review_has_a_half_open_window_and_exact_scope() {
        let check = |a: &Approval<'_>, now| {
            check_review(AdmissionGate::Review, TARGET, utc(now), a, utc(50), utc(60))
        };
        assert_eq!(check(&approval(), 49), Err(Denial::Forbidden));
        assert_eq!(check(&approval(), 59), Ok(()));
        assert_eq!(check(&approval(), 60), Err(Denial::Forbidden));
        for invalid in [
            Approval {
                revoked: true,
                ..approval()
            },
            Approval {
                generation: 0,
                ..approval()
            },
            Approval {
                scope: Scope {
                    company_id: 7,
                    ..TARGET
                },
                ..approval()
            },
            Approval {
                scope: Scope {
                    mailbox_id: 8,
                    ..TARGET
                },
                ..approval()
            },
            Approval {
                scope: Scope {
                    tenant_id: 9,
                    ..TARGET
                },
                ..approval()
            },
        ] {
            assert_eq!(check(&invalid, 55), Err(Denial::Forbidden));
        }
        for id in ["unknown", "tokencraft", "PDFCraft", "craft-launcher"] {
            let mut request = approval();
            request.pin.app_id = id;
            assert_eq!(check(&request, 55), Err(Denial::Unqualified));
        }
    }

    fn artifact() -> ApprovedRelease<'static> {
        ApprovedRelease {
            digest: PIN.image_digest,
            pin: ArtifactPin {
                app_id: PIN.app_id,
                upstream_commit_sha: PIN.commit_sha,
                source_archive_sha256: PIN.source_sha256,
            },
            evidence: ArtifactQualification {
                app_id: PIN.app_id,
                repo_name: "storytold/pdfcraft",
                artifact_kind: CraftAppTier::CoreOfficeEngine,
                upstream_commit_sha: PIN.commit_sha,
                source_archive_sha256: PIN.source_sha256,
                declared_spdx: "MIT OR Apache-2.0",
                mit_license_sha256:
                    "cccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccc",
                apache_license_sha256:
                    "dddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddd",
                resolved_dependencies: vec![ResolvedDependency {
                    name: "codec",
                    spdx: "MIT",
                    classes: &["media"],
                }],
                bundled_assets: vec![BundledAsset {
                    name: "font",
                    provenance: "upstream",
                    spdx: "MIT",
                }],
            },
        }
    }

    #[test]
    fn qualification_preserves_inventory_and_binds_every_pin() {
        let release = artifact();
        let items = qualify(&release, PIN).unwrap();
        assert_eq!(items.len(), 2);
        assert!(matches!(
            items[0].kind,
            ComponentKind::Dependency { classes: ["media"] }
        ));
        assert!(matches!(
            items[1].kind,
            ComponentKind::Asset {
                provenance: "upstream"
            }
        ));
        for pin in [
            Release {
                app_id: "wordcraft",
                ..PIN
            },
            Release {
                commit_sha: "other",
                ..PIN
            },
            Release {
                source_sha256: "other",
                ..PIN
            },
            Release {
                image_digest: "other",
                ..PIN
            },
        ] {
            assert_eq!(qualify(&release, pin).err(), Some(Denial::Unqualified));
        }
    }

    #[test]
    fn admission_rejects_forbidden_dependencies_licenses_and_oversized_evidence() {
        let mut release = artifact();
        release.evidence.declared_spdx = "Apache-2.0";
        assert_eq!(qualify(&release, PIN).err(), Some(Denial::Unqualified));
        release.evidence.declared_spdx = "MIT OR Apache-2.0";
        release.evidence.bundled_assets[0].provenance = "";
        assert_eq!(qualify(&release, PIN).err(), Some(Denial::Unqualified));
        release.evidence.bundled_assets.clear();
        for classes in [&["egui"], &["cloud"], &["http_server"], &["suite-account"]] {
            let mut candidate = artifact();
            candidate.evidence.resolved_dependencies[0].classes = classes;
            assert_eq!(qualify(&candidate, PIN).err(), Some(Denial::Unqualified));
        }
        let dep = release.evidence.resolved_dependencies[0].clone();
        release.evidence.resolved_dependencies = vec![dep; 4097];
        assert_eq!(qualify(&release, PIN).err(), Some(Denial::Limit));
    }
}
