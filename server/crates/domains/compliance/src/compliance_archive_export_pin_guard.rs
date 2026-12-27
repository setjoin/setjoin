//! In-memory preflight for one archive generation, shared across sessions.
//! Serialize checks with publication. The caller supplies independent policy,
//! custody and transport evidence, enforces the route's export permission,
//! and durably preserves fences, limits, time and consumption across restarts.
//! Deliver only the checked bytes on the checked connection, with verified TLS,
//! no redirects, proxies or fresh DNS lookup. This guard performs no I/O.
//! Only aggregate admissions and fixed denials are suitable for logging.
#![forbid(unsafe_code)]

pub use crate::ediscovery_bundle_verify::Format;
use crate::ediscovery_export_cap_guard::MAX_TTL_SECONDS;
use crate::ediscovery_export_manifest::{MAX_EXPORT_BYTES, MAX_ITEMS};
use setjoin_authz::principals::{AdminPrincipal, UserPrincipal};
use setjoin_authz::ssrf;
use setjoin_contracts::ids::{ActorId, Digest, Generation};
use sha2::{digest::CtOutput, Digest as _, Sha256};
use std::collections::BTreeSet;
use std::net::IpAddr;

const MAX_UNIX_SECONDS: i64 = 253_402_300_799;
const MAX_REPLAYS: usize = 4096;
const MAX_URL_BYTES: usize = 2048;
const WRITE: &str = "compliance.write";

// Exact security column of admin-identity's private roles::PERM_CLASSES.
// The parity test includes shared permissions.
const PERM_CLASSES: &[&str] = &[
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

#[derive(Clone, Copy, Eq, PartialEq)]
pub struct Binding {
    pub tenant_id: i64,
    pub archive_id: i64,
    pub generation: Generation,
}

/// HTTPS pins the complete URL and one specific address, including for
/// private DNS. Internal destinations are tenant-local directory identities.
#[derive(Clone, Copy)]
pub enum Sink<'a> {
    Https { url: &'a str, peer: IpAddr },
    Internal { tenant_id: i64, sink_id: i64 },
}

#[derive(Clone, Copy, Eq, PartialEq)]
pub struct Limits {
    pub max_items: usize,
    pub max_bytes: u64,
    pub max_age_seconds: i64,
    pub allow_eml: bool,
    pub allow_pst: bool,
    /// Additional to mandatory encryption of the exported package.
    pub require_encrypted_storage: bool,
}

impl Limits {
    fn validate(self) -> Result<Self, Denial> {
        if !(1..=MAX_ITEMS).contains(&self.max_items)
            || !(1..=MAX_EXPORT_BYTES).contains(&self.max_bytes)
            || !(1..=MAX_TTL_SECONDS).contains(&self.max_age_seconds)
            || !(self.allow_eml || self.allow_pst)
        {
            return Err(Denial::InvalidPolicy);
        }
        Ok(self)
    }

    fn tighten(self, live: Self) -> Result<Self, Denial> {
        live.validate()?;
        Self {
            max_items: self.max_items.min(live.max_items),
            max_bytes: self.max_bytes.min(live.max_bytes),
            max_age_seconds: self.max_age_seconds.min(live.max_age_seconds),
            allow_eml: self.allow_eml && live.allow_eml,
            allow_pst: self.allow_pst && live.allow_pst,
            require_encrypted_storage: self.require_encrypted_storage
                || live.require_encrypted_storage,
        }
        .validate()
    }
}

#[derive(Clone, Copy)]
pub struct Policy<'a> {
    pub binding: Binding,
    pub sink: Sink<'a>,
    pub limits: Limits,
}

#[derive(Clone, Copy, Eq, PartialEq)]
pub enum State {
    Active,
    Quarantined,
    Compromised,
    Revoked,
    Disabled,
}

/// Authenticated together by the packager. Preserve the original issuance
/// time for this digest across retries. All times are UTC Unix seconds.
#[derive(Clone, Copy)]
pub struct Package {
    pub binding: Binding,
    pub actor_id: ActorId,
    pub issued_at: i64,
    pub items: usize,
    pub format: Format,
    pub encrypted: bool,
    pub sha256: Digest,
}

/// Report known fences even when the remainder of the read is incomplete.
#[derive(Clone, Copy)]
pub struct Live<'a> {
    pub binding: Binding,
    pub legal_hold: Option<bool>,
    pub immutable: Option<bool>,
    pub locked: Option<bool>,
    pub state: Option<State>,
    pub policy: Option<Policy<'a>>,
    pub package: Option<Package>,
    pub encrypted_storage: bool,
}

/// The sink describes the actual transport peer or resolved local mailbox.
#[derive(Clone, Copy)]
pub struct Request<'a> {
    pub binding: Binding,
    pub sink: Sink<'a>,
    pub format: Format,
    pub bytes: &'a [u8],
}

#[must_use]
#[derive(Debug, Eq, PartialEq)]
pub struct Admission {
    pub items: usize,
    pub bytes: u64,
    pub expires_at: i64,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Denial {
    BindingMismatch,
    LegalHold,
    Immutable,
    Locked,
    Compromised,
    Revoked,
    Disabled,
    Forbidden,
    Quarantined,
    IncompleteEvidence,
    InvalidPolicy,
    InvalidTime,
    SinkMismatch,
    InvalidPackage,
    FormatDenied,
    EncryptionRequired,
    ItemLimit,
    ByteLimit,
    ChecksumMismatch,
    Replay,
    Capacity,
}

struct Authority<'a> {
    user: (ActorId, Generation),
    admin: (ActorId, Generation),
    direct: bool,
    domain: Option<i64>,
    admin_scope: Option<i64>,
    roles: usize,
    unconfined: bool,
    global: bool,
    classes: Option<&'a BTreeSet<String>>,
    permissions: &'a BTreeSet<String>,
}

impl Authority<'_> {
    fn require_direct_user(self, tenant: i64) -> Result<ActorId, Denial> {
        // The generation authenticates the session, independently of the
        // archive. Multiple roles can splice a tenant grant with OU reach.
        if !self.direct
            || self.user.1 == Generation(0)
            || self.user != self.admin
            || self.domain != Some(tenant)
            || self.admin_scope != Some(tenant)
            || self.roles != 1
            || !self.unconfined
            || self.global
            || self
                .classes
                .is_none_or(|c| c.len() != 1 || !c.contains("security"))
            || self.permissions.len() > PERM_CLASSES.len()
            || !self.permissions.contains(WRITE)
            || self.permissions.contains("users.impersonate")
            || self
                .permissions
                .iter()
                .any(|p| !PERM_CLASSES.contains(&p.as_str()))
        {
            return Err(Denial::Forbidden);
        }
        Ok(self.user.0)
    }
}

fn authorize(tenant: i64, user: &UserPrincipal, admin: &AdminPrincipal) -> Result<ActorId, Denial> {
    Authority {
        user: (user.user(), user.generation()),
        admin: (admin.actor(), admin.generation()),
        direct: !user.is_guest()
            && user.impersonator().is_none()
            && user.agent_grant_id().is_none(),
        domain: user.domain_id(),
        admin_scope: admin.enforced_domain_scope(),
        roles: admin.role_group_ids().len(),
        unconfined: admin.is_unconfined(),
        global: !admin.global_permissions().is_empty(),
        classes: admin.sod_enforced().then(|| admin.active_sod_classes()),
        permissions: admin.permissions(),
    }
    .require_direct_user(tenant)
}

type Pin = CtOutput<Sha256>;

#[derive(Eq, PartialEq)]
enum PinnedSink {
    Https { url: Pin, peer: IpAddr },
    Internal(i64),
}

impl Sink<'_> {
    fn pin(self, tenant: i64) -> Option<PinnedSink> {
        match self {
            Self::Internal { tenant_id, sink_id } if tenant_id == tenant && sink_id > 0 => {
                Some(PinnedSink::Internal(sink_id))
            }
            Self::Internal { .. } => None,
            Self::Https { url, peer } => {
                let peer = peer.to_canonical();
                if !valid_peer(peer) || !valid_https(url) {
                    return None;
                }
                let url = Pin::new(Sha256::digest(url.as_bytes()));
                (url != Pin::new([0; 32].into())).then_some(PinnedSink::Https { url, peer })
            }
        }
    }
}

// RFC 1918 and unique-local peers require the same exact pre-approved IP pin
// as public peers. Never exempt loopback, link-local or transition addresses.
fn valid_peer(peer: IpAddr) -> bool {
    match peer {
        IpAddr::V4(ip) => ip.is_private() || !ssrf::blocked(peer),
        IpAddr::V6(ip) => {
            ip.is_unique_local()
                || (matches!(ip.segments(), [0x2000..=0x3fff, ..])
                    && !matches!(ip.segments(), [0x2001, 0, ..] | [0x2002, ..])
                    && !ssrf::blocked(peer))
        }
    }
}

fn valid_https(url: &str) -> bool {
    if url.len() > MAX_URL_BYTES || !url.is_ascii() {
        return false;
    }
    let Some(rest) = url.strip_prefix("https://") else {
        return false;
    };
    let (host, path) = rest.split_once('/').unwrap_or((rest, ""));
    // Only lowercase DNS names on the default port. Alphabetic TLDs exclude
    // alternate numeric IPv4 spellings. Reject escapes and path normalization.
    if host.len() > 253
        || !host
            .rsplit_once('.')
            .is_some_and(|(_, tld)| tld.len() >= 2 && tld.bytes().all(|b| b.is_ascii_lowercase()))
        || !host.split('.').all(|label| {
            (1..=63).contains(&label.len())
                && !label.starts_with('-')
                && !label.ends_with('-')
                && label
                    .bytes()
                    .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-')
        })
        || (!path.is_empty()
            && !path.split('/').all(|part| {
                !matches!(part, "" | "." | "..")
                    && part
                        .bytes()
                        .all(|b| b.is_ascii_alphanumeric() || b"-._~".contains(&b))
            }))
    {
        return false;
    }
    // As in journal_wrap_policy, authz runs the url::Host::parse special-host
    // parser (including IDNA) after canonicalization of the transport peer.
    ssrf::valid_url(url)
}

struct ReplayEntry {
    digest: Pin,
    expires_at: i64,
}

pub struct ComplianceArchiveExportPinGuard {
    binding: Binding,
    sink: PinnedSink,
    held_floor: Limits,
    last_now: i64,
    terminal: Option<Denial>,
    seen: Vec<ReplayEntry>,
}

impl ComplianceArchiveExportPinGuard {
    /// Seed from the independently approved archive policy. A destination
    /// change requires a new archive generation.
    pub fn new(approved: Policy<'_>) -> Result<Self, Denial> {
        let binding = approved.binding;
        if binding.tenant_id <= 0 || binding.archive_id <= 0 || binding.generation == Generation(0)
        {
            return Err(Denial::BindingMismatch);
        }
        Ok(Self {
            binding,
            sink: approved
                .sink
                .pin(binding.tenant_id)
                .ok_or(Denial::InvalidPolicy)?,
            held_floor: approved.limits.validate()?,
            last_now: 0,
            terminal: None,
            seen: Vec::new(),
        })
    }

    /// Clockless terminal evidence only. A clear observation grants no access.
    pub fn observe(&mut self, live: &Live<'_>) -> Result<(), Denial> {
        if live.binding != self.binding {
            return Err(Denial::BindingMismatch);
        }
        for (present, reason) in [
            (live.legal_hold == Some(true), Denial::LegalHold),
            (live.immutable == Some(true), Denial::Immutable),
            (live.locked == Some(true), Denial::Locked),
            (live.state == Some(State::Compromised), Denial::Compromised),
            (live.state == Some(State::Revoked), Denial::Revoked),
            (live.state == Some(State::Disabled), Denial::Disabled),
        ] {
            if present || self.terminal == Some(reason) {
                self.terminal = Some(reason);
                return Err(reason);
            }
        }
        Ok(())
    }

    pub fn check(
        &mut self,
        user: &UserPrincipal,
        admin: &AdminPrincipal,
        live: &Live<'_>,
        request: Request<'_>,
        now: i64,
    ) -> Result<Admission, Denial> {
        self.check_with(live, request, now, |tenant| authorize(tenant, user, admin))
    }

    fn check_with(
        &mut self,
        live: &Live<'_>,
        request: Request<'_>,
        now: i64,
        authorize: impl FnOnce(i64) -> Result<ActorId, Denial>,
    ) -> Result<Admission, Denial> {
        if request.binding != self.binding {
            return Err(Denial::BindingMismatch);
        }
        self.observe(live)?;
        let tenant = self.binding.tenant_id;
        let actor = authorize(tenant)?;
        let policy = live.policy.ok_or(Denial::InvalidPolicy)?;
        if policy.binding != self.binding || policy.sink.pin(tenant).as_ref() != Some(&self.sink) {
            return Err(Denial::InvalidPolicy);
        }
        let floor = self.held_floor.tighten(policy.limits)?;
        if now < 0 || now < self.last_now || now >= MAX_UNIX_SECONDS {
            return Err(Denial::InvalidTime);
        }

        // Commit only a valid intersection and clock, even if the proposed
        // delivery itself fails. A stale snapshot can never relax this floor.
        self.held_floor = floor;
        self.last_now = now;
        self.seen.retain(|entry| entry.expires_at > now);
        if live.state == Some(State::Quarantined) {
            return Err(Denial::Quarantined);
        }
        if live.state != Some(State::Active)
            || live.legal_hold != Some(false)
            || live.immutable != Some(false)
            || live.locked != Some(false)
        {
            return Err(Denial::IncompleteEvidence);
        }
        if request.sink.pin(tenant).as_ref() != Some(&self.sink) {
            return Err(Denial::SinkMismatch);
        }
        let package = live.package.ok_or(Denial::IncompleteEvidence)?;
        if package.binding != self.binding
            || package.actor_id != actor
            || package.format != request.format
        {
            return Err(Denial::InvalidPackage);
        }
        if !package.encrypted || (floor.require_encrypted_storage && !live.encrypted_storage) {
            return Err(Denial::EncryptionRequired);
        }
        let allowed = match package.format {
            Format::Eml => floor.allow_eml,
            Format::Pst => floor.allow_pst,
        };
        if !allowed {
            return Err(Denial::FormatDenied);
        }
        if !(1..=floor.max_items).contains(&package.items) {
            return Err(Denial::ItemLimit);
        }
        let bytes = u64::try_from(request.bytes.len()).map_err(|_| Denial::ByteLimit)?;
        if !(1..=floor.max_bytes).contains(&bytes) {
            return Err(Denial::ByteLimit);
        }
        let expires_at = package
            .issued_at
            .checked_add(floor.max_age_seconds)
            .filter(|&end| {
                package.issued_at >= 0
                    && package.issued_at <= now
                    && now < end
                    && end <= MAX_UNIX_SECONDS
            })
            .ok_or(Denial::InvalidPackage)?;
        let digest = Pin::new(package.sha256.0.into());
        if digest == Pin::new([0; 32].into()) {
            return Err(Denial::ChecksumMismatch);
        }
        let mut replay = false;
        for entry in &self.seen {
            replay |= entry.digest == digest;
        }
        if replay {
            return Err(Denial::Replay);
        }
        if self.seen.len() >= MAX_REPLAYS {
            return Err(Denial::Capacity);
        }
        if Pin::new(Sha256::digest(request.bytes)) != digest {
            return Err(Denial::ChecksumMismatch);
        }
        self.seen.try_reserve(1).map_err(|_| Denial::Capacity)?;
        self.seen.push(ReplayEntry { digest, expires_at });
        Ok(Admission {
            items: package.items,
            bytes,
            expires_at,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::{Ipv4Addr, Ipv6Addr};
    use ComplianceArchiveExportPinGuard as Guard;
    use Denial::*;

    const BINDING: Binding = Binding {
        tenant_id: 7,
        archive_id: 11,
        generation: Generation(5),
    };
    const OTHER: Binding = Binding {
        archive_id: 12,
        ..BINDING
    };
    const INTERNAL: Sink<'static> = Sink::Internal {
        tenant_id: 7,
        sink_id: 31,
    };
    const LIMITS: Limits = Limits {
        max_items: 100,
        max_bytes: 1024,
        max_age_seconds: 100,
        allow_eml: true,
        allow_pst: true,
        require_encrypted_storage: false,
    };
    const POLICY: Policy<'static> = Policy {
        binding: BINDING,
        sink: INTERNAL,
        limits: LIMITS,
    };
    const REQUEST: Request<'static> = Request {
        binding: BINDING,
        sink: INTERNAL,
        format: Format::Eml,
        bytes: b"package",
    };
    const URL: &str = "https://vault.example/export/a-1";

    fn actor() -> ActorId {
        ActorId::new(13).unwrap()
    }

    fn package() -> Package {
        Package {
            binding: BINDING,
            actor_id: actor(),
            issued_at: 0,
            items: 1,
            format: Format::Eml,
            encrypted: true,
            sha256: Digest(Sha256::digest(REQUEST.bytes).into()),
        }
    }

    fn live() -> Live<'static> {
        Live {
            binding: BINDING,
            legal_hold: Some(false),
            immutable: Some(false),
            locked: Some(false),
            state: Some(State::Active),
            policy: Some(POLICY),
            package: Some(package()),
            encrypted_storage: true,
        }
    }

    fn guard() -> Guard {
        Guard::new(POLICY).unwrap()
    }

    fn check(
        g: &mut Guard,
        facts: Live<'_>,
        req: Request<'_>,
        now: i64,
    ) -> Result<Admission, Denial> {
        g.check_with(&facts, req, now, |tenant| {
            assert_eq!(tenant, BINDING.tenant_id);
            Ok(actor())
        })
    }

    #[test]
    fn security_column_matches_role_catalog_including_shared_grants() {
        let (_, source) = include_str!("../../admin-identity/src/roles.rs")
            .split_once("const PERM_CLASSES:")
            .unwrap();
        let (table, _) = source.split_once("];").unwrap();
        let expected: BTreeSet<_> = table
            .lines()
            .filter_map(|line| line.split_once(", &["))
            .filter(|(_, classes)| classes.split('"').any(|s| s == "security"))
            .map(|(key, _)| key.split('"').nth(1).unwrap())
            .collect();
        assert_eq!(expected, PERM_CLASSES.iter().copied().collect());
        assert_eq!(expected.len(), PERM_CLASSES.len());
    }

    #[test]
    fn one_direct_tenant_role_and_same_session_independent_of_resource_generation() {
        let classes = BTreeSet::from(["security".to_owned()]);
        let permissions = BTreeSet::from([WRITE.to_owned()]);
        let session = (actor(), Generation(19));
        let valid = || Authority {
            user: session,
            admin: session,
            direct: true,
            domain: Some(7),
            admin_scope: Some(7),
            roles: 1,
            unconfined: true,
            global: false,
            classes: Some(&classes),
            permissions: &permissions,
        };
        assert!(guard()
            .check_with(&live(), REQUEST, 0, |tenant| valid()
                .require_direct_user(tenant))
            .is_ok());
        let zero = (actor(), Generation(0));
        let mixed = BTreeSet::from(["security".to_owned(), "audit".to_owned()]);
        for invalid in [
            Authority {
                direct: false,
                ..valid()
            },
            Authority {
                user: zero,
                admin: zero,
                ..valid()
            },
            Authority {
                admin: (actor(), Generation(5)),
                ..valid()
            },
            Authority {
                admin: (ActorId::new(14).unwrap(), session.1),
                ..valid()
            },
            Authority {
                domain: None,
                ..valid()
            },
            Authority {
                domain: Some(8),
                ..valid()
            },
            Authority {
                admin_scope: None,
                ..valid()
            },
            Authority {
                admin_scope: Some(8),
                ..valid()
            },
            Authority {
                roles: 0,
                ..valid()
            },
            Authority {
                roles: 2,
                ..valid()
            },
            Authority {
                unconfined: false,
                ..valid()
            },
            Authority {
                global: true,
                ..valid()
            },
            Authority {
                classes: None,
                ..valid()
            },
            Authority {
                classes: Some(&mixed),
                ..valid()
            },
        ] {
            assert_eq!(invalid.require_direct_user(7), Err(Forbidden));
        }
        for grants in [
            vec!["compliance.read"],
            vec![WRITE, "users.impersonate"],
            vec![WRITE, "audit.export"],
            vec![WRITE, "unknown"],
        ] {
            let bad = grants.into_iter().map(str::to_owned).collect();
            assert_eq!(
                Authority {
                    permissions: &bad,
                    ..valid()
                }
                .require_direct_user(7),
                Err(Forbidden)
            );
        }
        let all = PERM_CLASSES.iter().map(|s| (*s).to_owned()).collect();
        assert_eq!(
            Authority {
                permissions: &all,
                ..valid()
            }
            .require_direct_user(7),
            Ok(actor())
        );
    }

    #[test]
    fn foreign_requests_neither_mutate_nor_reveal_latches() {
        for binding in [
            Binding {
                tenant_id: -1,
                ..BINDING
            },
            Binding {
                archive_id: 0,
                ..BINDING
            },
            Binding {
                generation: Generation(0),
                ..BINDING
            },
        ] {
            assert!(matches!(
                Guard::new(Policy { binding, ..POLICY }),
                Err(BindingMismatch)
            ));
        }
        let mut g = guard();
        let held = Live {
            legal_hold: Some(true),
            ..live()
        };
        for binding in [
            OTHER,
            Binding {
                tenant_id: 8,
                ..BINDING
            },
            Binding {
                generation: Generation(6),
                ..BINDING
            },
        ] {
            let req = Request { binding, ..REQUEST };
            assert_eq!(check(&mut g, held, req, 0), Err(BindingMismatch));
            assert_eq!(
                check(
                    &mut g,
                    Live {
                        state: Some(State::Quarantined),
                        ..live()
                    },
                    req,
                    0
                ),
                Err(BindingMismatch)
            );
            assert_eq!(g.observe(&Live { binding, ..held }), Err(BindingMismatch));
            assert_eq!(g.terminal, None);
        }
        assert_eq!(g.observe(&held), Err(LegalHold));
        assert_eq!(
            check(
                &mut g,
                live(),
                Request {
                    binding: OTHER,
                    ..REQUEST
                },
                0
            ),
            Err(BindingMismatch)
        );
        assert_eq!(
            check(
                &mut g,
                Live {
                    binding: OTHER,
                    ..live()
                },
                REQUEST,
                0
            ),
            Err(BindingMismatch)
        );
    }

    #[test]
    fn clockless_terminal_evidence_strengthens_even_without_authority() {
        let mut g = guard();
        for (facts, reason) in [
            (
                Live {
                    state: Some(State::Disabled),
                    ..live()
                },
                Disabled,
            ),
            (
                Live {
                    state: Some(State::Revoked),
                    ..live()
                },
                Revoked,
            ),
            (
                Live {
                    state: Some(State::Compromised),
                    ..live()
                },
                Compromised,
            ),
            (
                Live {
                    locked: Some(true),
                    ..live()
                },
                Locked,
            ),
            (
                Live {
                    immutable: Some(true),
                    ..live()
                },
                Immutable,
            ),
            (
                Live {
                    legal_hold: Some(true),
                    immutable: Some(true),
                    ..live()
                },
                LegalHold,
            ),
        ] {
            let partial = Live {
                policy: None,
                package: None,
                ..facts
            };
            assert_eq!(
                g.check_with(&partial, REQUEST, i64::MAX, |_| unreachable!()),
                Err(reason)
            );
            assert_eq!(g.observe(&live()), Err(reason));
            assert_eq!(
                g.observe(&Live {
                    state: Some(State::Disabled),
                    ..live()
                }),
                Err(reason)
            );
        }
    }

    #[test]
    fn authorization_precedes_transient_evidence_policy_clock_and_payload() {
        let mut g = guard();
        let quarantine = Live {
            state: Some(State::Quarantined),
            ..live()
        };
        for facts in [
            quarantine,
            Live {
                policy: None,
                ..live()
            },
            Live {
                package: None,
                ..live()
            },
            live(),
        ] {
            assert_eq!(
                g.check_with(
                    &facts,
                    Request {
                        bytes: &[],
                        ..REQUEST
                    },
                    i64::MAX,
                    |_| Err(Forbidden)
                ),
                Err(Forbidden)
            );
        }
        assert_eq!(g.last_now, 0);
        assert_eq!(g.observe(&quarantine), Ok(()));
        assert_eq!(check(&mut g, quarantine, REQUEST, 0), Err(Quarantined));
        for facts in [
            Live {
                state: None,
                ..live()
            },
            Live {
                legal_hold: None,
                ..live()
            },
            Live {
                immutable: None,
                ..live()
            },
            Live {
                locked: None,
                ..live()
            },
            Live {
                package: None,
                ..live()
            },
        ] {
            assert_eq!(check(&mut g, facts, REQUEST, 0), Err(IncompleteEvidence));
        }
        assert!(check(&mut g, live(), REQUEST, 0).is_ok());
    }

    fn https(url: &str, peer: IpAddr) -> Sink<'_> {
        Sink::Https { url, peer }
    }

    #[test]
    fn exact_https_route_and_canonical_peer_or_exact_internal_identity() {
        let private = Ipv4Addr::new(192, 168, 0, 1);
        let sink = https(URL, private.into());
        let policy = Policy { sink, ..POLICY };
        let facts = Live {
            policy: Some(policy),
            ..live()
        };
        let mut g = Guard::new(policy).unwrap();
        for changed in [
            INTERNAL,
            https("https://vault.example/export/a-2", private.into()),
            https("https://vault.example.evil/export/a-1", private.into()),
            https(URL, Ipv4Addr::new(192, 168, 0, 2).into()),
            https(URL, Ipv6Addr::LOCALHOST.into()),
        ] {
            assert_eq!(
                check(
                    &mut g,
                    facts,
                    Request {
                        sink: changed,
                        ..REQUEST
                    },
                    1
                ),
                Err(SinkMismatch)
            );
        }
        let mapped = https(URL, private.to_ipv6_mapped().into());
        assert!(check(
            &mut g,
            facts,
            Request {
                sink: mapped,
                ..REQUEST
            },
            1
        )
        .is_ok());

        let mut local = guard();
        for target in [
            sink,
            Sink::Internal {
                tenant_id: 8,
                sink_id: 31,
            },
            Sink::Internal {
                tenant_id: 7,
                sink_id: 32,
            },
            Sink::Internal {
                tenant_id: 7,
                sink_id: 0,
            },
        ] {
            assert_eq!(
                check(
                    &mut local,
                    live(),
                    Request {
                        sink: target,
                        ..REQUEST
                    },
                    1
                ),
                Err(SinkMismatch)
            );
        }
        assert!(check(&mut local, live(), REQUEST, 1).is_ok());
    }

    #[test]
    fn reject_ambiguous_urls_and_unsafe_peers_even_during_enrollment() {
        let peer = IpAddr::V4(Ipv4Addr::new(8, 8, 8, 8));
        assert!(https(URL, peer).pin(7).is_some());
        for raw in [
            "http://vault.example",
            "https://user@vault.example",
            "https://vault.example:443",
            "https://vault.example.",
            "https://vault.example//a",
            "https://vault.example/a/../b",
            "https://vault.example/a%2fb",
            "https://vault.example/a?b",
            "https://vault.example/#a",
            "https://vault.example\\evil",
            "https://vault.example/a b",
            "https://127.1",
            "https://0177.0.0.1",
            "https://0x7f000001",
            "https://[::1]",
            "https://169.254.169.254",
            "https://xn--.example",
        ] {
            assert!(https(raw, peer).pin(7).is_none());
        }
        for ch in [
            '\u{c}',
            '\u{a0}',
            '\u{034f}',
            '\u{115f}',
            '\u{1160}',
            '\u{3164}',
            '\u{ffa0}',
            '\u{fe00}',
            '\u{fe0f}',
            '\u{e0100}',
            '\u{e01ef}',
        ] {
            assert!(https(&format!("{URL}{ch}"), peer).pin(7).is_none());
        }
        assert!(https(&format!("{URL}{}", "a".repeat(MAX_URL_BYTES)), peer)
            .pin(7)
            .is_none());
        let metadata = Ipv4Addr::new(169, 254, 169, 254);
        for addr in [
            metadata.into(),
            metadata.to_ipv6_mapped().into(),
            Ipv4Addr::LOCALHOST.into(),
            Ipv6Addr::LOCALHOST.into(),
            Ipv6Addr::UNSPECIFIED.into(),
        ] {
            assert!(matches!(
                Guard::new(Policy {
                    sink: https(URL, addr),
                    ..POLICY
                }),
                Err(InvalidPolicy)
            ));
        }
    }

    #[test]
    fn package_must_be_fresh_encrypted_and_match_independent_custody_evidence() {
        let mut g = guard();
        for (record, reason) in [
            (
                Package {
                    binding: OTHER,
                    ..package()
                },
                InvalidPackage,
            ),
            (
                Package {
                    actor_id: ActorId::new(14).unwrap(),
                    ..package()
                },
                InvalidPackage,
            ),
            (
                Package {
                    format: Format::Pst,
                    ..package()
                },
                InvalidPackage,
            ),
            (
                Package {
                    issued_at: -1,
                    ..package()
                },
                InvalidPackage,
            ),
            (
                Package {
                    issued_at: 2,
                    ..package()
                },
                InvalidPackage,
            ),
            (
                Package {
                    issued_at: i64::MAX,
                    ..package()
                },
                InvalidPackage,
            ),
            (
                Package {
                    items: 0,
                    ..package()
                },
                ItemLimit,
            ),
            (
                Package {
                    encrypted: false,
                    ..package()
                },
                EncryptionRequired,
            ),
            (
                Package {
                    sha256: Digest([0; 32]),
                    ..package()
                },
                ChecksumMismatch,
            ),
            (
                Package {
                    sha256: Digest([1; 32]),
                    ..package()
                },
                ChecksumMismatch,
            ),
        ] {
            assert_eq!(
                check(
                    &mut g,
                    Live {
                        package: Some(record),
                        ..live()
                    },
                    REQUEST,
                    1
                ),
                Err(reason)
            );
        }
        assert_eq!(
            check(
                &mut g,
                live(),
                Request {
                    bytes: b"changed",
                    ..REQUEST
                },
                1
            ),
            Err(ChecksumMismatch)
        );
        assert_eq!(
            check(
                &mut g,
                live(),
                Request {
                    bytes: &[],
                    ..REQUEST
                },
                1
            ),
            Err(ByteLimit)
        );
        assert!(g.seen.is_empty());
        assert_eq!(
            check(&mut g, live(), REQUEST, 1),
            Ok(Admission {
                items: 1,
                bytes: 7,
                expires_at: 100
            })
        );
    }

    const TIGHT: Limits = Limits {
        max_items: 1,
        max_bytes: 7,
        max_age_seconds: 10,
        allow_pst: false,
        require_encrypted_storage: true,
        ..LIMITS
    };

    fn with_limits(limits: Limits) -> Live<'static> {
        Live {
            policy: Some(Policy { limits, ..POLICY }),
            ..live()
        }
    }

    #[test]
    fn stale_policy_cannot_undo_any_tightening_even_after_a_denial() {
        let mut g = guard();
        let weak_storage = Live {
            encrypted_storage: false,
            ..with_limits(TIGHT)
        };
        assert_eq!(
            check(&mut g, weak_storage, REQUEST, 1),
            Err(EncryptionRequired)
        );
        assert_eq!(
            check(
                &mut g,
                Live {
                    encrypted_storage: false,
                    ..live()
                },
                REQUEST,
                2
            ),
            Err(EncryptionRequired)
        );
        let pst = Live {
            package: Some(Package {
                format: Format::Pst,
                ..package()
            }),
            ..live()
        };
        assert_eq!(
            check(
                &mut g,
                pst,
                Request {
                    format: Format::Pst,
                    ..REQUEST
                },
                2
            ),
            Err(FormatDenied)
        );
        let many = Live {
            package: Some(Package {
                items: 2,
                ..package()
            }),
            ..live()
        };
        assert_eq!(check(&mut g, many, REQUEST, 2), Err(ItemLimit));
        assert_eq!(
            check(
                &mut g,
                live(),
                Request {
                    bytes: b"oversize",
                    ..REQUEST
                },
                2
            ),
            Err(ByteLimit)
        );
        assert_eq!(check(&mut g, live(), REQUEST, 9).unwrap().expires_at, 10);
        assert_eq!(check(&mut g, live(), REQUEST, 10), Err(InvalidPackage));
        assert!(g.held_floor == TIGHT);
    }

    #[test]
    fn disjoint_but_valid_formats_cannot_change_floor_clock_or_replays() {
        let mut g = guard();
        assert!(check(&mut g, with_limits(TIGHT), REQUEST, 1).is_ok());
        let disjoint = Limits {
            allow_eml: false,
            max_bytes: 1,
            ..LIMITS
        };
        assert!(disjoint.validate().is_ok());
        assert_eq!(
            check(&mut g, with_limits(disjoint), REQUEST, 100),
            Err(InvalidPolicy)
        );
        assert!(g.held_floor == TIGHT);
        assert_eq!(g.last_now, 1);
        assert_eq!(g.seen.len(), 1);
        assert_eq!(check(&mut g, live(), REQUEST, 2), Err(Replay));
    }

    #[test]
    fn invalid_policy_or_clock_cannot_poison_future_admissions() {
        let mut g = guard();
        for limits in [
            Limits {
                max_items: 0,
                ..TIGHT
            },
            Limits {
                max_bytes: u64::MAX,
                ..TIGHT
            },
            Limits {
                max_age_seconds: 0,
                ..TIGHT
            },
            Limits {
                max_age_seconds: i64::MAX,
                ..TIGHT
            },
            Limits {
                allow_eml: false,
                ..TIGHT
            },
        ] {
            assert_eq!(
                check(&mut g, with_limits(limits), REQUEST, 50),
                Err(InvalidPolicy)
            );
        }
        for policy in [
            None,
            Some(Policy {
                binding: OTHER,
                ..POLICY
            }),
            Some(Policy {
                sink: Sink::Internal {
                    tenant_id: 7,
                    sink_id: 99,
                },
                ..POLICY
            }),
        ] {
            assert_eq!(
                check(&mut g, Live { policy, ..live() }, REQUEST, 50),
                Err(InvalidPolicy)
            );
        }
        for now in [-1, MAX_UNIX_SECONDS, i64::MAX] {
            assert_eq!(
                check(&mut g, with_limits(TIGHT), REQUEST, now),
                Err(InvalidTime)
            );
        }
        assert!(g.held_floor == LIMITS);
        assert_eq!(g.last_now, 0);
        assert!(check(&mut g, live(), REQUEST, 2).is_ok());
        assert_eq!(
            check(&mut g, with_limits(TIGHT), REQUEST, 1),
            Err(InvalidTime)
        );
        assert!(g.held_floor == LIMITS);
    }

    #[test]
    fn replay_is_scoped_to_the_package_and_expired_entries_free_capacity() {
        let mut g = guard();
        assert!(check(&mut g, live(), REQUEST, 0).is_ok());
        assert_eq!(check(&mut g, live(), REQUEST, 1), Err(Replay));
        let next = Request {
            bytes: b"another",
            ..REQUEST
        };
        let facts = Live {
            package: Some(Package {
                issued_at: 1,
                sha256: Digest(Sha256::digest(next.bytes).into()),
                ..package()
            }),
            ..live()
        };
        assert!(check(&mut g, facts, next, 1).is_ok());
        assert_eq!(check(&mut g, live(), REQUEST, 1), Err(Replay));
        g.seen.resize_with(MAX_REPLAYS, || ReplayEntry {
            digest: Pin::new([3; 32].into()),
            expires_at: 2,
        });
        let third = Request {
            bytes: b"third",
            ..REQUEST
        };
        let fresh = Live {
            package: Some(Package {
                sha256: Digest(Sha256::digest(third.bytes).into()),
                ..package()
            }),
            ..live()
        };
        assert_eq!(check(&mut g, fresh, third, 1), Err(Capacity));
        assert!(check(&mut g, fresh, third, 2).is_ok());
        assert_eq!(g.seen.len(), 3);
        assert_eq!(check(&mut g, facts, next, 100), Err(Replay));
        assert_eq!(g.seen.len(), 1);
    }
}
