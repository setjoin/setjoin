//! Personal RFC 8621 §6 Identity/set preflight. Serialize one guard per
//! binding with directory refresh and the writer across both transports.
//! Resolve patches, removals and creation IDs against the locked snapshot.
//! Check the complete resulting list and commit only that projection.
//! The reducer still owns durable authorization and atomic writes. These
//! replay keys are process-local. After state loss require a fresh binding
//! and reestablish policy and terminal evidence from authority.
#![forbid(unsafe_code)]

pub use crate::jmap_email_submission_cap_guard::{IdentityId, MAX_IDENTITIES};
pub use crate::jmap_query_changes_cap_guard::{Binding, Status};
use setjoin_authz::{
    principals::{AdminPrincipal, MailboxPrincipal, UserPrincipal},
    AuthContext,
};
use setjoin_contracts::ids::{ActorId, Digest, Generation, MailboxId};
use setjoin_smtp::envelope_sender_size_guard::MAX_MAILBOX_BYTES;
use setjoin_smtp::inbound::loop_breaker::LoopBreaker;
use sha2::{digest::CtOutput, Digest as _, Sha256};
use std::{collections::BTreeSet, net::IpAddr};
use zeroize::Zeroizing;

pub const MAX_DOMAINS: usize = MAX_IDENTITIES;
pub const MAX_REPLY_TO: usize = 16;
pub const MAX_REPLAYS: usize = 1024;
pub const REPLAY_SECS: i64 = 300;
const MAX_DATE: i64 = 253_402_300_799;

#[derive(Clone, Copy)]
pub struct Policy<'a> {
    pub tenant_id: i64,
    /// Includes the mandatory primary identity.
    pub max_identities: usize,
    /// Require individual verification for aliases as well as the primary.
    /// Verified tenant ownership and an explicit grant are always required.
    pub require_verified: bool,
    pub allowed_domains: &'a [&'a str],
}

/// Fresh independent directory evidence, never derived from a set request.
/// Hash the complete bare ASCII mailbox in lowercase, preserving dots and
/// plus tags, exactly as for the submission guard.
#[derive(Clone, Copy)]
pub struct AddressPin {
    pub binding: Binding,
    pub id: IdentityId,
    pub address_sha256: Digest,
    /// Directory attestation of verified ownership by this exact tenant.
    pub tenant_owned: bool,
    pub authorized: bool,
    pub verified: bool,
}

#[derive(Clone, Copy)]
pub struct Live<'a> {
    pub binding: Binding,
    pub status: Status,
    pub policy: Option<Policy<'a>>,
    pub pins: &'a [AddressPin],
}

#[derive(Clone, Copy)]
pub struct Identity<'a> {
    pub id: IdentityId,
    pub email: &'a str,
    /// Every effective replyTo mailbox, including any retained by a patch.
    pub reply_to: &'a [&'a str],
}

#[derive(Clone, Copy)]
pub struct Request<'a> {
    pub binding: Binding,
    /// Server-derived operation key, stable across retries.
    pub operation_sha256: Digest,
    pub identities: &'a [Identity<'a>],
}

/// Internal categories only. Never report which address or grant failed.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Denial {
    Forbidden,
    LegalHold,
    Immutable,
    Locked,
    Compromised,
    Revoked,
    Disabled,
    Quarantined,
    InvalidPolicy,
    InvalidTime,
    TooManyIdentities,
    Replay,
    Capacity,
}

// Exact security column of the private roles::PERM_CLASSES catalog.
// identity.write belongs only to this class. The parity test covers shared reads.
const SECURITY_PERMISSIONS: &[&str] = &[
    "users.read",
    "users.suspend",
    "users.password_reset",
    "roles.manage",
    "security.write",
    "mail.security",
    "identity.write",
    "mam.write",
    "compliance.write",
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

struct Admin<'a> {
    actor: (ActorId, Generation),
    admin_scope: Option<i64>,
    roles: usize,
    unconfined: bool,
    global: bool,
    classes: Option<&'a BTreeSet<String>>,
    permissions: &'a BTreeSet<String>,
}

/// Project all principals from one fresh admission. Admin grants may only
/// restrict a direct owner. A signed admin cannot omit live RBAC evidence.
pub struct Proof<'a> {
    domain: Option<i64>,
    user: (ActorId, Generation),
    mailbox_actor: (ActorId, Generation),
    account: MailboxId,
    direct_owner: bool,
    signed_admin: bool,
    signed_permissions: &'a [String],
    admin: Option<Admin<'a>>,
}

impl<'a> Proof<'a> {
    pub fn new(
        session: &'a AuthContext,
        user: &UserPrincipal,
        mailbox: &MailboxPrincipal,
        admin: Option<&'a AdminPrincipal>,
    ) -> Self {
        Self {
            domain: user.domain_id(),
            user: (user.user(), user.generation()),
            mailbox_actor: (mailbox.actor(), mailbox.generation()),
            account: mailbox.mailbox(),
            direct_owner: session.user_id() == user.user().get()
                && session.mailbox_id() == mailbox.mailbox().get()
                && session
                    .signed_domain_scope()
                    .is_none_or(|id| Some(id) == user.domain_id())
                && !session.is_guest()
                && !session.mailbox_blocked()
                && session.actor_id().is_none()
                && mailbox.authority().is_owner()
                && !user.is_guest()
                && user.impersonator().is_none()
                && mailbox.impersonator().is_none()
                && user.agent_grant_id().is_none()
                && mailbox.agent_grant_id().is_none(),
            signed_admin: session.signed_admin(),
            signed_permissions: session.signed_permissions(),
            admin: admin.map(|admin| Admin {
                actor: (admin.actor(), admin.generation()),
                admin_scope: admin.enforced_domain_scope(),
                roles: admin.role_group_ids().len(),
                unconfined: admin.is_unconfined(),
                global: !admin.global_permissions().is_empty(),
                classes: admin.sod_enforced().then(|| admin.active_sod_classes()),
                permissions: admin.permissions(),
            }),
        }
    }

    fn require_direct_user(&self, binding: Binding) -> Result<(), Denial> {
        if !self.direct_owner
            || self.domain != Some(binding.tenant_id)
            || self.user != (binding.user_id, binding.generation)
            || self.mailbox_actor != self.user
            || self.account != binding.account_id
        {
            return Err(Denial::Forbidden);
        }
        Ok(())
    }

    fn authorize(&self, binding: Binding) -> Result<(), Denial> {
        self.require_direct_user(binding)?;
        let signed = self.signed_permissions;
        let admin = match (self.signed_admin, &self.admin) {
            (false, None) if signed.is_empty() => return Ok(()),
            (true, Some(admin)) => admin,
            _ => return Err(Denial::Forbidden),
        };
        let classes = admin.classes.ok_or(Denial::Forbidden)?;
        if admin.actor != self.user
            || admin.admin_scope != Some(binding.tenant_id)
            || admin.roles != 1
            || !admin.unconfined
            || admin.global
            || classes.len() != 1
            || !classes.contains("security")
            || admin.permissions.len() > SECURITY_PERMISSIONS.len()
            || !admin.permissions.contains("identity.write")
            || admin.permissions.contains("users.impersonate")
            || admin
                .permissions
                .iter()
                .any(|p| !SECURITY_PERMISSIONS.contains(&p.as_str()))
            || signed.len() > admin.permissions.len()
            || signed
                .iter()
                .any(|p| p.len() > 64 || !admin.permissions.contains(p))
        {
            return Err(Denial::Forbidden);
        }
        Ok(())
    }
}

type Pin = CtOutput<Sha256>;

fn nonzero(pin: Pin) -> Result<Pin, Denial> {
    if pin == Pin::new([0; 32].into()) {
        return Err(Denial::Forbidden);
    }
    Ok(pin)
}

fn canonical_pin(value: &str) -> Result<Pin, Denial> {
    let mut buffer = Zeroizing::new([0u8; MAX_MAILBOX_BYTES]);
    let bytes = buffer.get_mut(..value.len()).ok_or(Denial::Forbidden)?;
    bytes.copy_from_slice(value.as_bytes());
    bytes.make_ascii_lowercase();
    nonzero(Pin::new(Sha256::digest(bytes)))
}

fn domain_pin(domain: &str) -> Result<Pin, Denial> {
    if domain.len() > 253
        || !domain.contains('.')
        || !domain.split('.').all(|label| {
            (1..=63).contains(&label.len())
                && !label.starts_with('-')
                && !label.ends_with('-')
                && label
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || b == b'-')
        })
        || domain.parse::<IpAddr>().map(|ip| ip.to_canonical()).is_ok()
        || !matches!(url::Host::parse(domain), Ok(url::Host::Domain(host)) if host.eq_ignore_ascii_case(domain))
    {
        return Err(Denial::Forbidden);
    }
    canonical_pin(domain)
}

struct Floor {
    max_identities: usize,
    require_verified: bool,
    allowed_domains: Vec<Pin>,
}

impl Floor {
    fn new(tenant: i64, policy: Policy<'_>) -> Result<Self, Denial> {
        if policy.tenant_id != tenant
            || !(1..=MAX_IDENTITIES).contains(&policy.max_identities)
            || !(1..=MAX_DOMAINS).contains(&policy.allowed_domains.len())
        {
            return Err(Denial::InvalidPolicy);
        }
        let mut allowed_domains = reserved(policy.allowed_domains.len())?;
        for domain in policy.allowed_domains {
            let pin = domain_pin(domain).map_err(|_| Denial::InvalidPolicy)?;
            if allowed_domains.contains(&pin) {
                return Err(Denial::InvalidPolicy);
            }
            allowed_domains.push(pin);
        }
        Ok(Self {
            max_identities: policy.max_identities,
            require_verified: policy.require_verified,
            allowed_domains,
        })
    }

    fn tighten(&self, tenant: i64, policy: Policy<'_>) -> Result<Self, Denial> {
        let mut next = Self::new(tenant, policy)?;
        next.allowed_domains
            .retain(|pin| self.allowed_domains.contains(pin));
        if next.allowed_domains.is_empty() {
            return Err(Denial::InvalidPolicy);
        }
        next.max_identities = self.max_identities.min(next.max_identities);
        next.require_verified |= self.require_verified;
        Ok(next)
    }

    fn address(&self, value: &str) -> Result<Pin, Denial> {
        // SMTP also accepts header wrappers and padding. Require a bare
        // graphic ASCII address before invoking the shared dot-atom parser.
        if value.len() > MAX_MAILBOX_BYTES
            || value.starts_with('<')
            || !value.bytes().all(|b| b.is_ascii_graphic())
            || LoopBreaker::default().check(&[], value).is_err()
        {
            return Err(Denial::Forbidden);
        }
        let (_, domain) = value.split_once('@').ok_or(Denial::Forbidden)?;
        if !self.allowed_domains.contains(&domain_pin(domain)?) {
            return Err(Denial::Forbidden);
        }
        canonical_pin(value)
    }
}

struct Entry {
    id: IdentityId,
    pin: Pin,
    allowed: bool,
}

fn reserved<T>(size: usize) -> Result<Vec<T>, Denial> {
    let mut entries = Vec::new();
    entries.try_reserve(size).map_err(|_| Denial::Capacity)?;
    Ok(entries)
}

impl Floor {
    fn validate(&self, live: Live<'_>, identities: &[Identity<'_>]) -> Result<(), Denial> {
        if identities.len() > self.max_identities {
            return Err(Denial::TooManyIdentities);
        }
        if identities.is_empty() || !(1..=MAX_IDENTITIES).contains(&live.pins.len()) {
            return Err(Denial::Forbidden);
        }
        // A directory grant can exist without a configured identity. Refuse
        // ambiguous IDs and addresses even if only one row is authorized.
        let mut directory = reserved::<Entry>(live.pins.len())?;
        for row in live.pins {
            let require_verified = match row.id {
                IdentityId::Primary(owner) if owner == live.binding.user_id => true,
                IdentityId::Alias(id) if id > 0 => self.require_verified,
                _ => return Err(Denial::Forbidden),
            };
            let pin = nonzero(Pin::new(row.address_sha256.0.into()))?;
            if row.binding != live.binding
                || directory.iter().any(|e| e.id == row.id || e.pin == pin)
            {
                return Err(Denial::Forbidden);
            }
            directory.push(Entry {
                id: row.id,
                pin,
                allowed: row.tenant_owned && row.authorized && (row.verified || !require_verified),
            });
        }

        let mut seen = reserved(identities.len())?;
        let mut replies = reserved(MAX_REPLY_TO)?;
        for identity in identities {
            if seen.contains(&identity.id) || identity.reply_to.len() > MAX_REPLY_TO {
                return Err(Denial::Forbidden);
            }
            let email = self.address(identity.email)?;
            if !directory
                .iter()
                .any(|e| e.id == identity.id && e.allowed && e.pin == email)
            {
                return Err(Denial::Forbidden);
            }
            // Distinct IDs have distinct pinned emails by construction.
            seen.push(identity.id);
            replies.clear();
            for address in identity.reply_to {
                let reply = self.address(address)?;
                if replies.contains(&reply)
                    || !directory.iter().any(|e| e.allowed && e.pin == reply)
                {
                    return Err(Denial::Forbidden);
                }
                replies.push(reply);
            }
        }
        if !seen.contains(&IdentityId::Primary(live.binding.user_id)) {
            return Err(Denial::Forbidden);
        }
        Ok(())
    }
}

struct ReplayKey {
    key: Pin,
    expires_at: i64,
}

pub struct Guard {
    binding: Binding,
    terminal: Option<Denial>,
    held_floor: Floor,
    last_now: i64,
    replays: Vec<ReplayKey>,
}

impl Guard {
    pub fn new(binding: Binding, policy: Policy<'_>) -> Result<Self, Denial> {
        if binding.tenant_id <= 0 || binding.generation == Generation(0) {
            return Err(Denial::Forbidden);
        }
        Ok(Self {
            binding,
            terminal: None,
            held_floor: Floor::new(binding.tenant_id, policy)?,
            last_now: 0,
            replays: Vec::new(),
        })
    }

    /// Clockless trusted evidence intake, including when policy or proof is
    /// unavailable. A clear observation does not authorize a write.
    pub fn observe(&mut self, binding: Binding, status: Status) -> Result<(), Denial> {
        if binding != self.binding {
            return Err(Denial::Forbidden);
        }
        for (present, reason) in [
            (status.legal_hold, Denial::LegalHold),
            (status.immutable, Denial::Immutable),
            (status.locked, Denial::Locked),
            (status.compromised, Denial::Compromised),
            (status.revoked, Denial::Revoked),
            (status.disabled, Denial::Disabled),
        ] {
            if present || self.terminal == Some(reason) {
                self.terminal = Some(reason);
                return Err(reason);
            }
        }
        Ok(())
    }

    /// Reserve the operation key only on successful admission. A refused
    /// proposal cannot undo valid policy evidence or refresh a replay key.
    pub fn admit(
        &mut self,
        proof: &Proof<'_>,
        live: Live<'_>,
        request: Request<'_>,
        now: i64,
    ) -> Result<(), Denial> {
        if request.binding != self.binding || live.binding != self.binding {
            return Err(Denial::Forbidden);
        }
        self.observe(live.binding, live.status)?;
        proof.authorize(self.binding)?;
        if live.status.quarantined {
            return Err(Denial::Quarantined);
        }
        let next = self.held_floor.tighten(
            self.binding.tenant_id,
            live.policy.ok_or(Denial::InvalidPolicy)?,
        )?;
        if !(self.last_now..=MAX_DATE).contains(&now) {
            return Err(Denial::InvalidTime);
        }
        let expires_at = now.checked_add(REPLAY_SECS).ok_or(Denial::InvalidTime)?;
        self.held_floor = next;
        self.last_now = now;
        self.replays.retain(|entry| entry.expires_at > now);
        let key = nonzero(Pin::new(request.operation_sha256.0.into()))?;
        if self.replays.iter().any(|entry| entry.key == key) {
            return Err(Denial::Replay);
        }
        if self.replays.len() >= MAX_REPLAYS {
            return Err(Denial::Capacity);
        }
        self.held_floor.validate(live, request.identities)?;
        self.replays.try_reserve(1).map_err(|_| Denial::Capacity)?;
        self.replays.push(ReplayKey { key, expires_at });
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use Denial::*;

    const POLICY: Policy<'static> = Policy {
        tenant_id: 1,
        max_identities: 3,
        require_verified: false,
        allowed_domains: &["example.test", "other.test"],
    };
    const STRICT: Policy<'static> = Policy {
        max_identities: 1,
        require_verified: true,
        allowed_domains: &["EXAMPLE.TEST"],
        ..POLICY
    };
    const ALIAS: Identity<'static> = Identity {
        id: IdentityId::Alias(5),
        email: "alias+tag@example.test",
        reply_to: &[],
    };

    fn binding() -> Binding {
        Binding {
            tenant_id: 1,
            account_id: MailboxId::new(2).unwrap(),
            user_id: ActorId::new(3).unwrap(),
            generation: Generation(4),
        }
    }

    fn proof() -> Proof<'static> {
        let b = binding();
        Proof {
            domain: Some(b.tenant_id),
            user: (b.user_id, b.generation),
            mailbox_actor: (b.user_id, b.generation),
            account: b.account_id,
            direct_owner: true,
            signed_admin: false,
            signed_permissions: &[],
            admin: None,
        }
    }

    fn primary() -> Identity<'static> {
        Identity {
            id: IdentityId::Primary(binding().user_id),
            email: "Owner@Example.Test",
            reply_to: &[],
        }
    }

    fn pin(row: Identity<'_>) -> AddressPin {
        AddressPin {
            binding: binding(),
            id: row.id,
            address_sha256: Digest(Sha256::digest(row.email.to_ascii_lowercase()).into()),
            tenant_owned: true,
            authorized: true,
            verified: true,
        }
    }

    fn live(pins: &[AddressPin]) -> Live<'_> {
        Live {
            binding: binding(),
            status: Status::default(),
            policy: Some(POLICY),
            pins,
        }
    }

    fn request<'a>(identities: &'a [Identity<'a>], key: u8) -> Request<'a> {
        Request {
            binding: binding(),
            operation_sha256: Digest([key; 32]),
            identities,
        }
    }

    fn guard() -> Guard {
        Guard::new(binding(), POLICY).unwrap()
    }

    #[test]
    fn foreign_bindings_never_latch_or_disclose_state() {
        let mut g = guard();
        let b = binding();
        let held = Status {
            legal_hold: true,
            quarantined: true,
            ..Status::default()
        };
        let evidence = Live {
            status: held,
            ..live(&[])
        };
        for foreign in [
            Binding { tenant_id: 8, ..b },
            Binding {
                account_id: MailboxId::new(8).unwrap(),
                ..b
            },
            Binding {
                user_id: ActorId::new(8).unwrap(),
                ..b
            },
            Binding {
                generation: Generation(8),
                ..b
            },
        ] {
            let wrong = Request {
                binding: foreign,
                ..request(&[], 1)
            };
            assert_eq!(g.admit(&proof(), evidence, wrong, 0), Err(Forbidden));
            assert_eq!(g.observe(foreign, held), Err(Forbidden));
            assert_eq!(
                g.admit(
                    &proof(),
                    Live {
                        binding: foreign,
                        ..evidence
                    },
                    wrong,
                    0
                ),
                Err(Forbidden)
            );
            assert_eq!(g.observe(b, Status::default()), Ok(()));
            let mut terminal = guard();
            assert_eq!(terminal.observe(b, held), Err(LegalHold));
            assert_eq!(
                terminal.admit(&proof(), live(&[]), wrong, 0),
                Err(Forbidden)
            );
            assert_eq!(terminal.observe(foreign, Status::default()), Err(Forbidden));
        }
        for invalid in [
            Binding {
                generation: Generation(0),
                ..b
            },
            Binding { tenant_id: 0, ..b },
        ] {
            assert_eq!(Guard::new(invalid, POLICY).err(), Some(Forbidden));
        }
    }

    #[test]
    fn clockless_terminal_priority_precedes_authorization() {
        let mut g = guard();
        let clear = Status::default();
        for (status, reason) in [
            (
                Status {
                    disabled: true,
                    ..clear
                },
                Disabled,
            ),
            (
                Status {
                    revoked: true,
                    ..clear
                },
                Revoked,
            ),
            (
                Status {
                    compromised: true,
                    ..clear
                },
                Compromised,
            ),
            (
                Status {
                    locked: true,
                    ..clear
                },
                Locked,
            ),
            (
                Status {
                    immutable: true,
                    ..clear
                },
                Immutable,
            ),
            (
                Status {
                    legal_hold: true,
                    revoked: true,
                    ..clear
                },
                LegalHold,
            ),
        ] {
            let evidence = Live {
                status,
                policy: None,
                ..live(&[])
            };
            let denied = Proof {
                direct_owner: false,
                ..proof()
            };
            assert_eq!(
                g.admit(&denied, evidence, request(&[], 0), i64::MAX),
                Err(reason)
            );
            assert_eq!(g.observe(binding(), clear), Err(reason));
        }
        assert_eq!(
            g.observe(
                binding(),
                Status {
                    revoked: true,
                    ..clear
                }
            ),
            Err(LegalHold)
        );
    }

    #[test]
    fn direct_owner_before_quarantine_and_validation() {
        let mut g = guard();
        let blocked = Live {
            status: Status {
                quarantined: true,
                ..Status::default()
            },
            policy: None,
            ..live(&[])
        };
        for bad in [
            Proof {
                direct_owner: false,
                ..proof()
            },
            Proof {
                domain: None,
                ..proof()
            },
            Proof {
                domain: Some(2),
                ..proof()
            },
            Proof {
                user: (binding().user_id, Generation(0)),
                ..proof()
            },
            Proof {
                mailbox_actor: (binding().user_id, Generation(5)),
                ..proof()
            },
            Proof {
                account: MailboxId::new(7).unwrap(),
                ..proof()
            },
            Proof {
                signed_admin: true,
                ..proof()
            },
        ] {
            for evidence in [
                blocked,
                Live {
                    status: Status::default(),
                    ..blocked
                },
                live(&[]),
            ] {
                assert_eq!(g.admit(&bad, evidence, request(&[], 0), -1), Err(Forbidden));
            }
        }
        assert_eq!(
            g.admit(&proof(), blocked, request(&[], 0), -1),
            Err(Quarantined)
        );
        assert_eq!(
            g.admit(
                &proof(),
                live(&[pin(primary())]),
                request(&[primary()], 1),
                0
            ),
            Ok(())
        );
    }

    #[test]
    fn scoped_admin_requires_exact_security_class_and_current_permissions() {
        let table = include_str!("../../admin-identity/src/roles.rs")
            .split_once("const PERM_CLASSES:")
            .unwrap()
            .1
            .split_once("];")
            .unwrap()
            .0;
        let expected: BTreeSet<_> = table
            .lines()
            .filter_map(|line| line.split_once(", &["))
            .filter(|(_, classes)| classes.contains("\"security\""))
            .map(|(name, _)| name.split('"').nth(1).unwrap())
            .collect();
        assert_eq!(expected, SECURITY_PERMISSIONS.iter().copied().collect());
        let permissions = expected
            .into_iter()
            .map(String::from)
            .collect::<BTreeSet<_>>();
        let signed: Vec<_> = permissions.iter().cloned().collect();
        let security = BTreeSet::from(["security".to_owned()]);
        let mixed = BTreeSet::from(["security".to_owned(), "system".to_owned()]);
        let admin = || Admin {
            actor: proof().user,
            admin_scope: Some(1),
            roles: 1,
            unconfined: true,
            global: false,
            classes: Some(&security),
            permissions: &permissions,
        };
        fn check(admin: Admin<'_>, signed_permissions: &[String]) -> Result<(), Denial> {
            Proof {
                signed_admin: true,
                signed_permissions,
                admin: Some(admin),
                ..proof()
            }
            .authorize(binding())
        }
        assert_eq!(check(admin(), &signed), Ok(()));
        assert_eq!(check(admin(), &["identity.write".into()]), Ok(()));
        let read_only = BTreeSet::from(["users.read".to_owned()]);
        assert_eq!(
            check(
                Admin {
                    permissions: &read_only,
                    ..admin()
                },
                &["users.read".into()]
            ),
            Err(Forbidden)
        );
        assert_eq!(
            check(admin(), &["users.impersonate".into()]),
            Err(Forbidden)
        );
        for bad in [
            Admin {
                roles: 0,
                ..admin()
            },
            Admin {
                roles: 2,
                ..admin()
            },
            Admin {
                unconfined: false,
                ..admin()
            },
            Admin {
                global: true,
                ..admin()
            },
            Admin {
                admin_scope: None,
                ..admin()
            },
            Admin {
                admin_scope: Some(2),
                ..admin()
            },
            Admin {
                classes: None,
                ..admin()
            },
            Admin {
                classes: Some(&mixed),
                ..admin()
            },
            Admin {
                actor: (binding().user_id, Generation(6)),
                ..admin()
            },
        ] {
            assert_eq!(check(bad, &signed), Err(Forbidden));
        }
        for extra in [
            "users.impersonate",
            "identity.write.extra",
            "system.config",
            "audit.read",
        ] {
            let bad = BTreeSet::from(["identity.write".to_owned(), extra.to_owned()]);
            assert_eq!(
                check(
                    Admin {
                        permissions: &bad,
                        ..admin()
                    },
                    &[]
                ),
                Err(Forbidden)
            );
        }
    }

    #[test]
    fn sender_is_pinned_to_id_and_every_reply_needs_its_own_grant() {
        let mut g = guard();
        let pins = [pin(primary()), pin(ALIAS)];
        let evidence = live(&pins);
        for email in [
            "other@example.test",
            "alias@example.test",
            ALIAS.email,
            "owner@other.test",
        ] {
            let row = Identity { email, ..primary() };
            assert_eq!(
                g.admit(&proof(), evidence, request(&[row], 1), 0),
                Err(Forbidden)
            );
        }
        for reply in [
            "outsider@example.test",
            "owner@other.test",
            "alias@example.test",
        ] {
            let row = Identity {
                reply_to: &[ALIAS.email, reply],
                ..primary()
            };
            assert_eq!(
                g.admit(&proof(), evidence, request(&[row], 1), 0),
                Err(Forbidden)
            );
        }
        let row = Identity {
            reply_to: &["ALIAS+TAG@EXAMPLE.TEST"],
            ..primary()
        };
        let alias = pin(ALIAS);
        for bad in [
            AddressPin {
                tenant_owned: false,
                ..alias
            },
            AddressPin {
                authorized: false,
                ..alias
            },
            AddressPin {
                address_sha256: Digest([0; 32]),
                ..alias
            },
            AddressPin {
                binding: Binding {
                    tenant_id: 9,
                    ..binding()
                },
                ..alias
            },
            AddressPin {
                binding: Binding {
                    account_id: MailboxId::new(8).unwrap(),
                    ..binding()
                },
                ..alias
            },
            AddressPin {
                id: IdentityId::Alias(0),
                ..alias
            },
            AddressPin {
                id: IdentityId::Primary(ActorId::new(9).unwrap()),
                ..alias
            },
        ] {
            let rows = [pin(primary()), bad];
            assert_eq!(
                g.admit(&proof(), live(&rows), request(&[row], 1), 0),
                Err(Forbidden)
            );
            assert_eq!(
                g.admit(&proof(), live(&rows), request(&[primary(), ALIAS], 1), 0),
                Err(Forbidden)
            );
        }
        assert_eq!(
            g.admit(&proof(), evidence, request(&[row, ALIAS], 1), 0),
            Ok(())
        );
    }

    #[test]
    fn primary_always_needs_verification_and_alias_authority_is_rechecked() {
        let mut g = guard();
        let rows = [primary(), ALIAS];
        let owner = pin(primary());
        let alias = pin(ALIAS);
        let pending = [
            AddressPin {
                verified: false,
                ..owner
            },
            alias,
        ];
        assert_eq!(
            g.admit(&proof(), live(&pending), request(&rows, 1), 0),
            Err(Forbidden)
        );

        let policy = Policy {
            max_identities: rows.len(),
            require_verified: true,
            ..POLICY
        };
        let pins = [owner, alias];
        let evidence = Live {
            policy: Some(policy),
            ..live(&pins)
        };
        assert_eq!(g.admit(&proof(), evidence, request(&rows, 1), 0), Ok(()));
        for invalid in [
            AddressPin {
                verified: false,
                ..alias
            },
            AddressPin {
                authorized: false,
                ..alias
            },
            AddressPin {
                binding: Binding {
                    generation: Generation(5),
                    ..binding()
                },
                ..alias
            },
            AddressPin {
                binding: Binding {
                    user_id: ActorId::new(6).unwrap(),
                    ..binding()
                },
                ..alias
            },
        ] {
            assert_eq!(
                g.admit(&proof(), live(&[owner, invalid]), request(&rows, 2), 1),
                Err(Forbidden)
            );
        }
        assert_eq!(g.admit(&proof(), evidence, request(&rows, 2), 1), Ok(()));
    }

    #[test]
    fn ambiguous_or_oversize_lists_and_missing_primary_fail_closed() {
        let mut g = guard();
        let owner = pin(primary());
        let alias = pin(ALIAS);
        let pins = [owner, alias];
        let evidence = live(&pins);
        for rows in [
            [
                owner,
                AddressPin {
                    id: owner.id,
                    ..alias
                },
            ],
            [
                owner,
                AddressPin {
                    address_sha256: owner.address_sha256,
                    ..alias
                },
            ],
        ] {
            assert_eq!(
                g.admit(&proof(), live(&rows), request(&[primary()], 1), 0),
                Err(Forbidden)
            );
        }
        let oversized = vec![owner; MAX_IDENTITIES + 1];
        assert_eq!(
            g.admit(&proof(), live(&oversized), request(&[primary()], 1), 0),
            Err(Forbidden)
        );
        let duplicate = Identity {
            reply_to: &[ALIAS.email, "ALIAS+TAG@example.test"],
            ..primary()
        };
        let too_many = Identity {
            reply_to: &[ALIAS.email; MAX_REPLY_TO + 1],
            ..primary()
        };
        for rows in [
            vec![],
            vec![ALIAS],
            vec![primary(), primary()],
            vec![duplicate],
            vec![too_many],
        ] {
            assert_eq!(
                g.admit(&proof(), evidence, request(&rows, 1), 0),
                Err(Forbidden)
            );
        }
        let oversized = vec![primary(); MAX_IDENTITIES + 1];
        assert_eq!(
            g.admit(&proof(), evidence, request(&oversized, 1), 0),
            Err(TooManyIdentities)
        );
    }

    #[test]
    fn bare_ascii_only_even_when_an_invalid_address_has_a_matching_digest() {
        let mut g = guard();
        let check = |g: &mut Guard, email: &str| {
            let row = Identity { email, ..primary() };
            let pins = [pin(row)];
            assert_eq!(
                g.admit(&proof(), live(&pins), request(&[row], 1), 0),
                Err(Forbidden)
            );
        };
        for email in [
            "<a@example.test>",
            "a..b@example.test",
            "a@@example.test",
            "a@bad.test",
            "a@example.test\r\nBcc:x@example.test",
            "a@example.test ",
            "a b@example.test",
        ] {
            check(&mut g, email);
        }
        check(
            &mut g,
            &format!("{}@example.test", "a".repeat(MAX_MAILBOX_BYTES)),
        );
        for ch in [
            '\u{000c}',
            '\u{00a0}',
            '\u{034f}',
            '\u{115f}',
            '\u{1160}',
            '\u{3164}',
            '\u{ffa0}',
            '\u{fe00}',
            '\u{fe0f}',
            '\u{e0100}',
            '\u{e01ef}',
            '\u{2028}',
            '\u{3000}',
        ] {
            check(&mut g, &format!("a{ch}@example.test"));
        }
        for domain in [
            "-0.0",
            "127.1",
            "0x7f.1",
            "::ffff:127.0.0.1",
            "example.test.",
            ".test",
            "a..b",
            "example%2etest",
            "localhost",
            "ex_ample.test",
            "example.test:80",
        ] {
            let policy = Policy {
                allowed_domains: &[domain],
                ..POLICY
            };
            assert_eq!(Guard::new(binding(), policy).err(), Some(InvalidPolicy));
        }
    }

    #[test]
    fn stale_policy_cannot_restore_cap_verification_or_domain_after_refusal() {
        let mut g = guard();
        let other = Identity {
            email: "alias@other.test",
            ..ALIAS
        };
        let pins = [pin(primary()), pin(other)];
        let evidence = live(&pins);
        let both = [primary(), other];
        let request_both = request(&both, 1);
        let unverified = AddressPin {
            verified: false,
            ..pin(ALIAS)
        };
        let pending = [pin(primary()), unverified];
        let reply = Identity {
            reply_to: &[ALIAS.email],
            ..primary()
        };
        assert_eq!(
            g.admit(&proof(), live(&pending), request(&[reply], 2), 0),
            Ok(())
        );
        assert_eq!(
            g.admit(
                &proof(),
                Live {
                    policy: Some(STRICT),
                    ..evidence
                },
                request_both,
                1
            ),
            Err(TooManyIdentities)
        );
        assert_eq!(
            g.admit(&proof(), evidence, request_both, 2),
            Err(TooManyIdentities)
        );
        assert_eq!(
            g.admit(&proof(), live(&pending), request(&[reply], 1), 2),
            Err(Forbidden)
        );
        let unverified_owner = AddressPin {
            verified: false,
            ..pin(primary())
        };
        assert_eq!(
            g.admit(
                &proof(),
                live(&[unverified_owner]),
                request(&[primary()], 1),
                2
            ),
            Err(Forbidden)
        );
        let removed_domain = Identity {
            reply_to: &[other.email],
            ..primary()
        };
        assert_eq!(
            g.admit(&proof(), evidence, request(&[removed_domain], 1), 2),
            Err(Forbidden)
        );
        assert_eq!(
            g.admit(&proof(), evidence, request(&[primary()], 1), 2),
            Ok(())
        );
    }

    #[test]
    fn disjoint_intersection_and_invalid_inputs_leave_floor_clock_and_keys_untouched() {
        let mut g = guard();
        let pins = [pin(primary()), pin(ALIAS)];
        let rows = [primary(), ALIAS];
        let req = request(&rows, 1);
        let evidence = live(&pins);
        let narrowed = Policy {
            allowed_domains: &["example.test"],
            ..POLICY
        };
        assert_eq!(
            g.admit(
                &proof(),
                Live {
                    policy: Some(narrowed),
                    ..evidence
                },
                req,
                2
            ),
            Ok(())
        );
        for policy in [
            None,
            Some(Policy {
                allowed_domains: &["other.test"],
                ..STRICT
            }),
            Some(Policy {
                allowed_domains: &[],
                ..STRICT
            }),
            Some(Policy {
                allowed_domains: &["example.test", "EXAMPLE.TEST"],
                ..STRICT
            }),
            Some(Policy {
                allowed_domains: &["example.test"; MAX_DOMAINS + 1],
                ..STRICT
            }),
            Some(Policy {
                max_identities: 0,
                ..STRICT
            }),
            Some(Policy {
                max_identities: usize::MAX,
                ..STRICT
            }),
            Some(Policy {
                tenant_id: 9,
                ..STRICT
            }),
        ] {
            assert_eq!(
                g.admit(&proof(), Live { policy, ..evidence }, req, REPLAY_SECS + 10),
                Err(InvalidPolicy)
            );
        }
        for now in [-1, 1, MAX_DATE + 1, i64::MAX] {
            assert_eq!(
                g.admit(
                    &proof(),
                    Live {
                        policy: Some(STRICT),
                        ..evidence
                    },
                    req,
                    now
                ),
                Err(InvalidTime)
            );
        }
        assert_eq!(g.last_now, 2);
        assert_eq!(g.held_floor.max_identities, POLICY.max_identities);
        assert!(!g.held_floor.require_verified);
        assert_eq!(g.held_floor.allowed_domains.len(), 1);
        assert_eq!(g.admit(&proof(), evidence, req, 2), Err(Replay));
        assert_eq!(g.admit(&proof(), evidence, request(&rows, 2), 2), Ok(()));
    }

    #[test]
    fn replay_is_key_local_and_expires_without_refresh_or_early_eviction() {
        let mut g = guard();
        let pins = [pin(primary())];
        let rows = [primary()];
        let evidence = live(&pins);
        let first = request(&rows, 1);
        let second = request(&rows, 2);
        assert_eq!(
            g.admit(&proof(), evidence, request(&rows, 0), 0),
            Err(Forbidden)
        );
        assert_eq!(g.admit(&proof(), evidence, first, 0), Ok(()));
        assert_eq!(g.admit(&proof(), evidence, second, 1), Ok(()));
        assert_eq!(
            g.admit(&proof(), evidence, first, REPLAY_SECS - 1),
            Err(Replay)
        );
        assert_eq!(g.admit(&proof(), evidence, first, REPLAY_SECS), Ok(()));
        assert_eq!(
            g.admit(&proof(), evidence, second, REPLAY_SECS),
            Err(Replay)
        );
        assert_eq!(g.replays.len(), 2);
        for i in 2..MAX_REPLAYS {
            let operation_sha256 = Digest(Sha256::digest(i.to_be_bytes()).into());
            let req = Request {
                operation_sha256,
                ..first
            };
            assert_eq!(g.admit(&proof(), evidence, req, REPLAY_SECS), Ok(()));
        }
        let third = request(&rows, 3);
        assert_eq!(
            g.admit(&proof(), evidence, third, REPLAY_SECS),
            Err(Capacity)
        );
        assert_eq!(g.admit(&proof(), evidence, third, REPLAY_SECS + 1), Ok(()));
        assert_eq!(
            g.admit(&proof(), evidence, first, REPLAY_SECS + 1),
            Err(Replay)
        );
    }
}
