//! Preflight a single ownerless shared mailbox delegation. Pin the mode at
//! approval and keep the guard across retries. Rotate the generation after
//! revocation, replacement or loss of the guard. Never reconstruct an approval
//! from a queued message. The reducer must serialize the live directory read,
//! approval or handoff, and audit. A successful check is for this attempt only.
#![forbid(unsafe_code)]

pub use crate::delegate_sent_items_guard::Binding;
use crate::delegation_drift_diff::Mailbox;
pub use crate::sent_copy_policy::SendMode;
use crate::shared_delegation_depth_guard::Grant;
use setjoin_authz::principals::{
    AdminPrincipal, DelegatePermission, MailboxAuthority, MailboxPrincipal, UserPrincipal,
};
use setjoin_contracts::ids::{ActorId, Generation, MailboxId};
use std::collections::BTreeSet;

const MAX_TIME: i64 = 253_402_300_799; // Last Unix second of year 9999.
const MANAGE: &str = "sharing.manage";

// Security column of admin-identity's private roles::PERM_CLASSES. Shared
// reads are compatible with this class but never authorize a delegation.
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
    MANAGE,
    "access.policy_read",
    "access.policy_write",
    "exchange.assessment.read",
    "exchange.assessment.decide",
    "exchange.assessment.publish",
];

#[derive(Clone, Copy, Eq, PartialEq)]
pub enum State {
    Active,
    Quarantined,
    Revoked,
}

/// Supply known fences even when other lookups fail. None is unknown.
/// Report a withdrawn grant or disabled delegation as Revoked.
#[derive(Clone, Copy)]
pub struct Evidence {
    pub binding: Binding,
    pub legal_hold: Option<bool>,
    pub immutable: Option<bool>,
    pub locked: Option<bool>,
    pub state: Option<State>,
}

#[derive(Clone, Copy)]
pub struct Policy {
    pub binding: Binding,
    pub mode: SendMode,
    /// Exclusive Unix second. A renewal requires a new approval.
    pub expires_at: i64,
}

/// Trusted join for the proposed right at approval or the effective right at
/// submission. Supply None for a missing, ambiguous or incomplete read.
#[derive(Clone, Copy)]
pub struct Snapshot<'a> {
    pub evidence: Evidence,
    pub policy: Option<Policy>,
    pub grant: Option<Grant>,
    pub mailbox_address: &'a str,
    pub delegate_address: &'a str,
}

/// All occurrences of each final unfolded field, without field names. Check
/// the actual originators after rendering, including on scheduled retries.
#[derive(Clone, Copy)]
pub struct Submission<'a> {
    pub mode: SendMode,
    pub from: &'a [&'a str],
    pub sender: &'a [&'a str],
}

/// Internal codes only. Return a uniform refusal to untrusted callers.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Denial {
    InvalidScope,
    Forbidden,
    LegalHold,
    Immutable,
    Locked,
    Revoked,
    Unavailable,
    InvalidTime,
    InvalidPolicy,
    Expired,
    InvalidOriginator,
    AllocationFailed,
}

#[derive(Clone, Copy)]
struct Session {
    identity: (ActorId, Generation),
    domain: Option<i64>,
    direct: bool,
}

impl From<&UserPrincipal> for Session {
    fn from(user: &UserPrincipal) -> Self {
        Self {
            identity: (user.user(), user.generation()),
            domain: user.domain_id(),
            direct: !user.is_guest()
                && user.impersonator().is_none()
                && user.agent_grant_id().is_none(),
        }
    }
}

impl Session {
    fn require_direct_user(
        self,
        tenant: i64,
        authority: (ActorId, Generation),
    ) -> Result<(), Denial> {
        if !self.direct
            || self.domain != Some(tenant)
            || self.identity != authority
            || authority.1 == Generation(0)
        {
            return Err(Denial::Forbidden);
        }
        Ok(())
    }
}

struct Manager<'a> {
    identity: (ActorId, Generation),
    admin_scope: Option<i64>,
    roles: usize,
    unconfined: bool,
    classes: Option<&'a BTreeSet<String>>,
    permissions: &'a BTreeSet<String>,
}

impl Manager<'_> {
    fn authorize(
        &self,
        user: Session,
        binding: Binding,
        global_any: impl FnOnce(&[&str]) -> bool,
    ) -> Result<(), Denial> {
        let tenant = binding.tenant_id;
        user.require_direct_user(tenant, self.identity)?;
        let expected = "security";
        if self.identity.0 == binding.actor_id
            || self.admin_scope.is_some_and(|id| id != tenant)
            || !self.unconfined
            || self.roles == 0
            || self.classes.is_none()
            || self.classes.is_some_and(|c| c.len() != 1 || !c.contains(expected))
            || self.permissions.len() > SECURITY_PERMISSIONS.len()
            || self.permissions.iter().any(|p| !SECURITY_PERMISSIONS.contains(&p.as_str()))
            || !self.permissions.contains(MANAGE)
            // An unrelated unrestricted assignment cannot lift OU confinement.
            || ((self.roles > 1 || self.admin_scope.is_none()) && !global_any(&[MANAGE]))
        {
            return Err(Denial::Forbidden);
        }
        Ok(())
    }
}

struct Delegate<'a> {
    user: Session,
    identity: (ActorId, Generation),
    mailbox: MailboxId,
    direct: bool,
    authority: &'a MailboxAuthority,
}

impl Delegate<'_> {
    fn authorize(&self, binding: Binding, mode: SendMode) -> Result<(), Denial> {
        self.user
            .require_direct_user(binding.tenant_id, self.identity)?;
        if !self.direct
            || self.identity != (binding.actor_id, binding.generation)
            || self.mailbox != binding.mailbox_id
        {
            return Err(Denial::Forbidden);
        }
        match self.authority {
            MailboxAuthority::Delegated(rights) if rights.contains(&permission(mode)) => Ok(()),
            _ => Err(Denial::Forbidden),
        }
    }
}

fn permission(mode: SendMode) -> DelegatePermission {
    match mode {
        SendMode::SendAs => DelegatePermission::SendAs,
        SendMode::SendOnBehalf => DelegatePermission::SendOnBehalf,
    }
}

pub struct SharedSendOnBehalfGuard {
    binding: Binding,
    mode: SendMode,
    approved_until: Option<i64>,
    terminal: Option<Denial>,
    last_now: i64,
}

impl SharedSendOnBehalfGuard {
    pub fn new(binding: Binding, mode: SendMode) -> Result<Self, Denial> {
        if binding.tenant_id <= 0 || binding.generation == Generation(0) {
            return Err(Denial::InvalidScope);
        }
        Ok(Self {
            binding,
            mode,
            approved_until: None,
            terminal: None,
            last_now: 0,
        })
    }

    /// Clockless observation never grants authority. A stronger protection
    /// supersedes an earlier fence. No subsequent clear read releases it.
    pub fn observe(&mut self, evidence: Evidence) -> Result<(), Denial> {
        if evidence.binding != self.binding {
            return Err(Denial::InvalidScope);
        }
        for (present, reason) in [
            (evidence.legal_hold == Some(true), Denial::LegalHold),
            (evidence.immutable == Some(true), Denial::Immutable),
            (evidence.locked == Some(true), Denial::Locked),
            (evidence.state == Some(State::Revoked), Denial::Revoked),
        ] {
            if present || self.terminal == Some(reason) {
                self.terminal = Some(reason);
                return Err(reason);
            }
        }
        if let Some(reason) = self.terminal {
            return Err(reason);
        }
        if evidence.legal_hold != Some(false)
            || evidence.immutable != Some(false)
            || evidence.locked != Some(false)
            || evidence.state != Some(State::Active)
        {
            return Err(Denial::Unavailable);
        }
        Ok(())
    }

    fn preflight(&mut self, live: &Snapshot<'_>, now: i64) -> Result<(Mailbox, i64), Denial> {
        self.observe(live.evidence)?;
        if !(self.last_now..=MAX_TIME).contains(&now) {
            return Err(Denial::InvalidTime);
        }
        let policy = live.policy.ok_or(Denial::InvalidPolicy)?;
        if policy.binding != self.binding
            || policy.mode != self.mode
            || !(1..=self.approved_until.unwrap_or(MAX_TIME)).contains(&policy.expires_at)
        {
            return Err(Denial::InvalidPolicy);
        }
        let grant = live.grant.ok_or(Denial::Unavailable)?;
        let tenant = self.binding.tenant_id;
        if grant.tenant_id != tenant
            || grant.mailbox.tenant_id != tenant
            || grant.mailbox.mailbox_id != self.binding.mailbox_id
            || !grant.mailbox_enabled
            || grant.owner.is_some()
            || grant.delegate.tenant_id != tenant
            || grant.delegate.actor_id != self.binding.actor_id
            || !grant.delegate.active
            || grant.guest
            || grant.agent
            || grant.permission != permission(self.mode)
        {
            return Err(Denial::Forbidden);
        }
        if now >= policy.expires_at {
            self.terminal = Some(Denial::Expired);
            return Err(Denial::Expired);
        }
        Ok((grant.mailbox, policy.expires_at))
    }

    /// Approve once with a distinct, direct administrator. Check live target
    /// reach under the grant lock. Approval alone cannot authorize a send.
    pub fn approve(
        &mut self,
        user: &UserPrincipal,
        admin: &AdminPrincipal,
        live: &Snapshot<'_>,
        now: i64,
        check_reach: impl FnOnce(ActorId, Mailbox) -> bool,
    ) -> Result<(), Denial> {
        self.approve_with(live, now, |binding, mailbox| {
            Manager {
                identity: (admin.actor(), admin.generation()),
                admin_scope: admin.enforced_domain_scope(),
                roles: admin.role_group_ids().len(),
                unconfined: admin.is_unconfined(),
                classes: admin.sod_enforced().then(|| admin.active_sod_classes()),
                permissions: admin.permissions(),
            }
            .authorize(Session::from(user), binding, |wanted| {
                admin.global_any(wanted)
            })?;
            if !check_reach(admin.actor(), mailbox) {
                return Err(Denial::Forbidden);
            }
            Ok(())
        })
    }

    fn approve_with(
        &mut self,
        live: &Snapshot<'_>,
        now: i64,
        authorize: impl FnOnce(Binding, Mailbox) -> Result<(), Denial>,
    ) -> Result<(), Denial> {
        let (mailbox, expires_at) = self.preflight(live, now)?;
        if self.approved_until.is_some() {
            return Err(Denial::Forbidden);
        }
        authorize(self.binding, mailbox)?;
        self.approved_until = Some(expires_at);
        self.last_now = now;
        Ok(())
    }

    /// Use fresh sealed principals from the same delegate session. Neither
    /// FullAccess nor a different send permission can satisfy the pinned mode.
    pub fn evaluate(
        &mut self,
        user: &UserPrincipal,
        mailbox: &MailboxPrincipal,
        live: &Snapshot<'_>,
        submission: Submission<'_>,
        now: i64,
    ) -> Result<(), Denial> {
        self.evaluate_with(live, submission, now, || Delegate {
            user: Session::from(user),
            identity: (mailbox.actor(), mailbox.generation()),
            mailbox: mailbox.mailbox(),
            direct: mailbox.impersonator().is_none() && mailbox.agent_grant_id().is_none(),
            authority: mailbox.authority(),
        })
    }

    fn evaluate_with<'a>(
        &mut self,
        live: &Snapshot<'_>,
        submission: Submission<'_>,
        now: i64,
        delegate: impl FnOnce() -> Delegate<'a>,
    ) -> Result<(), Denial> {
        let (_, expires_at) = self.preflight(live, now)?;
        if self.approved_until.is_none() {
            return Err(Denial::Forbidden);
        }
        // A rejected submission cannot undo a shorter live grant lifetime.
        self.approved_until = Some(expires_at);
        if submission.mode != self.mode {
            return Err(Denial::Forbidden);
        }
        delegate().authorize(self.binding, self.mode)?;
        submission.check_originators(live)?;
        self.last_now = now;
        Ok(())
    }
}

impl Submission<'_> {
    fn check_originators(&self, live: &Snapshot<'_>) -> Result<(), Denial> {
        let shared = live.mailbox_address;
        let actor = live.delegate_address;
        validate_address(shared)?;
        validate_address(actor)?;
        if shared.eq_ignore_ascii_case(actor) || !single_address(self.from, shared) {
            return Err(Denial::InvalidOriginator);
        }
        match self.mode {
            SendMode::SendAs if self.sender.is_empty() => Ok(()),
            SendMode::SendOnBehalf if single_address(self.sender, actor) => Ok(()),
            _ => Err(Denial::InvalidOriginator),
        }
    }
}

// Accept only the renderer's bare address or angle-address with optional
// surrounding RFC 5322 whitespace. Compare ASCII local parts and domains
// case-insensitively without allocating or decoding any header a second time.
fn single_address(fields: &[&str], expected: &str) -> bool {
    let [value] = fields else {
        return false;
    };
    if setjoin_mime::header_folding_abuse_guard::validate_unfolded_value(value).is_err() {
        return false;
    }
    let value = value.trim_matches([' ', '\t']);
    let address = value
        .strip_prefix('<')
        .and_then(|s| s.strip_suffix('>'))
        .unwrap_or(value);
    address.eq_ignore_ascii_case(expected)
}

fn validate_address(address: &str) -> Result<(), Denial> {
    use Denial::InvalidOriginator;

    if address.len() > 254 {
        return Err(InvalidOriginator);
    }
    let (local, domain) = address.split_once('@').ok_or(InvalidOriginator)?;
    if local.len() > 64
        || !local.split('.').all(|atom| {
            !atom.is_empty()
                && atom
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || b"!#$%&'*+-/=?^_`{|}~".contains(&b))
        })
        || setjoin_http_wire::input::domain(domain).is_err()
    {
        return Err(InvalidOriginator);
    }

    // Authz parses HTTPS with the same IDNA host parser as url::Host::parse.
    // Exclude its IPv4 exception, including shortened, octal and hex forms.
    let (_, last) = domain.rsplit_once('.').ok_or(InvalidOriginator)?;
    let hex = last.strip_prefix("0x").or_else(|| last.strip_prefix("0X"));
    if last.bytes().all(|b| b.is_ascii_digit())
        || hex.is_some_and(|digits| digits.bytes().all(|b| b.is_ascii_hexdigit()))
    {
        return Err(InvalidOriginator);
    }
    let mut url = String::new();
    url.try_reserve(
        "https://"
            .len()
            .checked_add(domain.len())
            .ok_or(InvalidOriginator)?,
    )
    .map_err(|_| Denial::AllocationFailed)?;
    url.push_str("https://");
    url.push_str(domain);
    if !setjoin_authz::ssrf::valid_url(&url) {
        return Err(InvalidOriginator);
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::delegation_drift_diff::Grantee;
    use Denial::*;
    use SendMode::*;

    type Guard = SharedSendOnBehalfGuard;

    fn actor(id: i64) -> ActorId {
        ActorId::new(id).unwrap()
    }

    fn binding() -> Binding {
        Binding {
            tenant_id: 7,
            mailbox_id: MailboxId::new(31).unwrap(),
            actor_id: actor(21),
            generation: Generation(5),
        }
    }

    fn live(mode: SendMode) -> Snapshot<'static> {
        let b = binding();
        Snapshot {
            evidence: Evidence {
                binding: b,
                legal_hold: Some(false),
                immutable: Some(false),
                locked: Some(false),
                state: Some(State::Active),
            },
            policy: Some(Policy {
                binding: b,
                mode,
                expires_at: 100,
            }),
            grant: Some(Grant {
                tenant_id: 7,
                mailbox: Mailbox {
                    tenant_id: 7,
                    mailbox_id: b.mailbox_id,
                },
                mailbox_enabled: true,
                owner: None,
                delegate: Grantee {
                    actor_id: b.actor_id,
                    tenant_id: 7,
                    active: true,
                },
                guest: false,
                agent: false,
                permission: permission(mode),
            }),
            mailbox_address: "team@example.test",
            delegate_address: "delegate@example.test",
        }
    }

    fn submission(mode: SendMode) -> Submission<'static> {
        Submission {
            mode,
            from: &["\t<TEAM@example.test> "],
            sender: match mode {
                SendOnBehalf => &["Delegate@EXAMPLE.test\t"],
                SendAs => &[],
            },
        }
    }

    fn session(id: i64) -> Session {
        Session {
            identity: (actor(id), Generation(5)),
            domain: Some(7),
            direct: true,
        }
    }

    fn delegate(authority: &MailboxAuthority) -> Delegate<'_> {
        Delegate {
            user: session(21),
            identity: session(21).identity,
            mailbox: binding().mailbox_id,
            direct: true,
            authority,
        }
    }

    fn approved(mode: SendMode) -> Guard {
        let mut guard = Guard::new(binding(), mode).unwrap();
        guard.approve_with(&live(mode), 0, |_, _| Ok(())).unwrap();
        guard
    }

    fn send(
        guard: &mut Guard,
        live: &Snapshot<'_>,
        request: Submission<'_>,
        now: i64,
    ) -> Result<(), Denial> {
        let both = MailboxAuthority::Delegated(BTreeSet::from([
            DelegatePermission::SendAs,
            DelegatePermission::SendOnBehalf,
        ]));
        guard.evaluate_with(live, request, now, || delegate(&both))
    }

    #[test]
    fn mode_is_explicit_even_with_both_rights_and_never_falls_back() {
        for (mode, other) in [(SendOnBehalf, SendAs), (SendAs, SendOnBehalf)] {
            let snapshot = live(mode);
            let request = submission(mode);
            let mut guard = Guard::new(binding(), mode).unwrap();
            assert_eq!(send(&mut guard, &snapshot, request, 0), Err(Forbidden));
            assert_eq!(
                guard.approve_with(&snapshot, 2, |_, _| Err(Forbidden)),
                Err(Forbidden)
            );
            assert_eq!(send(&mut guard, &snapshot, request, 0), Err(Forbidden));
            guard.approve_with(&snapshot, 0, |_, _| Ok(())).unwrap();
            assert_eq!(
                guard.approve_with(&snapshot, 2, |_, _| unreachable!()),
                Err(Forbidden)
            );
            assert_eq!(
                send(&mut guard, &snapshot, submission(other), 1),
                Err(Forbidden)
            );
            for authority in [
                MailboxAuthority::Owner,
                MailboxAuthority::Delegated(BTreeSet::new()),
                MailboxAuthority::Delegated(BTreeSet::from([
                    DelegatePermission::FullAccess,
                    permission(other),
                ])),
            ] {
                assert_eq!(
                    guard.evaluate_with(&snapshot, request, 1, || delegate(&authority)),
                    Err(Forbidden)
                );
            }
            let right = MailboxAuthority::Delegated(BTreeSet::from([permission(mode)]));
            assert_eq!(
                guard.evaluate_with(&snapshot, request, 1, || delegate(&right)),
                Ok(())
            );
            assert_eq!(send(&mut guard, &snapshot, request, 1), Ok(()));
        }
    }

    #[test]
    fn sender_must_be_the_single_direct_delegate_only_on_behalf() {
        let snapshot = live(SendOnBehalf);
        let mut guard = approved(SendOnBehalf);
        let req = submission(SendOnBehalf);
        for sender in [
            &[][..],
            &[""],
            &["team@example.test"],
            &["other@example.test"],
            &["delegate@example.test", "delegate@example.test"],
            &["delegate@example.test, other@example.test"],
            &["delegate@example.test\r\nSubject: hidden"],
            &["<delegate@example.test"],
            &["Fake <delegate@example.test>"],
        ] {
            assert_eq!(
                send(&mut guard, &snapshot, Submission { sender, ..req }, 1),
                Err(InvalidOriginator)
            );
        }
        for from in [
            &[][..],
            req.sender,
            &["team@example.test", "team@example.test"],
        ] {
            assert_eq!(
                send(&mut guard, &snapshot, Submission { from, ..req }, 1),
                Err(InvalidOriginator)
            );
        }
        assert_eq!(
            send(
                &mut guard,
                &snapshot,
                Submission {
                    sender: &["\t<Delegate@example.test>"],
                    ..req
                },
                1
            ),
            Ok(())
        );
        let as_request = Submission {
            mode: SendAs,
            ..req
        };
        assert_eq!(
            send(&mut approved(SendAs), &live(SendAs), as_request, 1),
            Err(InvalidOriginator)
        );
        assert_eq!(format!("{InvalidOriginator:?}"), "InvalidOriginator");
    }

    #[test]
    fn invalid_directory_data_cannot_validate_itself() {
        let long = format!("{}@example.test", "A".repeat(65));
        for address in [
            &long,
            "a..b@example.test",
            "a@xn--a.test",
            "a@8.8.8.8",
            "a@010.010.010.010",
            "a@0x8.0X8",
            "a@8.8",
            "a@bad_host.test",
            "TEAM@example.test",
        ] {
            let snapshot = Snapshot {
                delegate_address: address,
                ..live(SendOnBehalf)
            };
            let req = Submission {
                sender: &[address],
                ..submission(SendOnBehalf)
            };
            assert_eq!(req.check_originators(&snapshot), Err(InvalidOriginator));
        }
        for c in [
            '\u{c}',
            '\u{85}',
            '\u{a0}',
            '\u{202e}',
            '\u{200b}',
            '\u{115f}',
            '\u{1160}',
            '\u{3164}',
            '\u{ffa0}',
            '\u{fe00}',
            '\u{fe0f}',
            '\u{e0100}',
            '\u{e01ef}',
        ] {
            let field = format!("{c}delegate@example.test");
            let req = Submission {
                sender: &[&field],
                ..submission(SendOnBehalf)
            };
            assert_eq!(
                req.check_originators(&live(SendOnBehalf)),
                Err(InvalidOriginator)
            );
        }
    }

    #[test]
    fn security_permissions_match_canonical_perm_classes() {
        let (_, source) = include_str!("../../admin-identity/src/roles.rs")
            .split_once("const PERM_CLASSES:")
            .unwrap();
        let (table, _) = source.split_once("];").unwrap();
        let catalog: BTreeSet<_> = table
            .lines()
            .filter_map(|row| row.split_once(", &["))
            .filter(|(_, classes)| classes.contains("\"security\""))
            .map(|(name, _)| name.split('"').nth(1).unwrap())
            .collect();
        assert_eq!(catalog, SECURITY_PERMISSIONS.iter().copied().collect());
    }

    #[test]
    fn enforced_single_class_exact_permission_and_ou_reach_are_mandatory() {
        let user = session(11);
        let classes = BTreeSet::from(["security".to_owned()]);
        let permissions = BTreeSet::from([MANAGE.to_owned(), "compliance.read".to_owned()]);
        let manager = Manager {
            identity: user.identity,
            admin_scope: Some(7),
            roles: 1,
            unconfined: true,
            classes: Some(&classes),
            permissions: &permissions,
        };
        let b = binding();
        assert_eq!(manager.authorize(user, b, |_| unreachable!()), Ok(()));
        for bad in [
            Manager {
                admin_scope: Some(8),
                ..manager
            },
            Manager {
                unconfined: false,
                ..manager
            },
            Manager {
                roles: 0,
                ..manager
            },
            Manager {
                classes: None,
                ..manager
            },
            Manager {
                identity: session(12).identity,
                ..manager
            },
        ] {
            assert_eq!(bad.authorize(user, b, |_| unreachable!()), Err(Forbidden));
        }
        for classes in [
            BTreeSet::new(),
            BTreeSet::from(["system".into()]),
            BTreeSet::from(["audit".into(), "security".into()]),
        ] {
            let bad = Manager {
                classes: Some(&classes),
                ..manager
            };
            assert_eq!(bad.authorize(user, b, |_| unreachable!()), Err(Forbidden));
        }
        for keys in [
            vec!["sharing.read"],
            vec!["sharing.manage.extra"],
            vec![MANAGE, "users.impersonate"],
            vec![MANAGE, "users.create"],
            vec![MANAGE, "sharing.manage.extra"],
        ] {
            let permissions = keys.into_iter().map(str::to_owned).collect();
            let bad = Manager {
                permissions: &permissions,
                ..manager
            };
            assert_eq!(bad.authorize(user, b, |_| unreachable!()), Err(Forbidden));
        }
        for scoped in [
            Manager {
                roles: 2,
                ..manager
            },
            Manager {
                admin_scope: None,
                ..manager
            },
        ] {
            assert_eq!(scoped.authorize(user, b, |_| false), Err(Forbidden));
            assert_eq!(
                scoped.authorize(user, b, |wanted| wanted == ["sharing.manage"]),
                Ok(())
            );
        }
        let self_grant = Manager {
            identity: session(21).identity,
            ..manager
        };
        assert_eq!(
            self_grant.authorize(session(21), b, |_| true),
            Err(Forbidden)
        );
    }

    #[test]
    fn both_principals_must_match_the_same_direct_session() {
        let right = MailboxAuthority::Delegated(BTreeSet::from([DelegatePermission::SendOnBehalf]));
        let access = delegate(&right);
        let user = access.user;
        for bad in [
            Session {
                domain: None,
                ..user
            },
            Session {
                domain: Some(8),
                ..user
            },
            Session {
                direct: false,
                ..user
            },
            Session {
                identity: (actor(21), Generation(0)),
                ..user
            },
            Session {
                identity: (actor(21), Generation(6)),
                ..user
            },
            session(22),
        ] {
            let mismatched = Delegate {
                user: bad,
                ..access
            };
            assert_eq!(
                mismatched.authorize(binding(), SendOnBehalf),
                Err(Forbidden)
            );
            let matching = Delegate {
                identity: bad.identity,
                ..mismatched
            };
            assert_eq!(matching.authorize(binding(), SendOnBehalf), Err(Forbidden));
        }
        for bad in [
            Delegate {
                direct: false,
                ..access
            },
            Delegate {
                mailbox: MailboxId::new(32).unwrap(),
                ..access
            },
            Delegate {
                identity: session(22).identity,
                ..access
            },
        ] {
            assert_eq!(bad.authorize(binding(), SendOnBehalf), Err(Forbidden));
        }
    }

    #[test]
    fn ineligible_or_foreign_directory_rows_fail_before_reach_or_send() {
        let snapshot = live(SendOnBehalf);
        let g = snapshot.grant.unwrap();
        let d = g.delegate;
        for grant in [
            Grant { tenant_id: 8, ..g },
            Grant {
                mailbox: Mailbox {
                    tenant_id: 8,
                    ..g.mailbox
                },
                ..g
            },
            Grant {
                mailbox: Mailbox {
                    mailbox_id: MailboxId::new(32).unwrap(),
                    ..g.mailbox
                },
                ..g
            },
            Grant {
                mailbox_enabled: false,
                ..g
            },
            Grant {
                owner: Some(d),
                ..g
            },
            Grant {
                delegate: Grantee { tenant_id: 8, ..d },
                ..g
            },
            Grant {
                delegate: Grantee {
                    actor_id: actor(22),
                    ..d
                },
                ..g
            },
            Grant {
                delegate: Grantee { active: false, ..d },
                ..g
            },
            Grant { agent: true, ..g },
            Grant { guest: true, ..g },
            Grant {
                permission: DelegatePermission::FullAccess,
                ..g
            },
            Grant {
                permission: DelegatePermission::SendAs,
                ..g
            },
        ] {
            let bad = Snapshot {
                grant: Some(grant),
                ..snapshot
            };
            let mut guard = Guard::new(binding(), SendOnBehalf).unwrap();
            assert_eq!(
                guard.approve_with(&bad, 1, |_, _| unreachable!()),
                Err(Forbidden)
            );
            assert_eq!(
                approved(SendOnBehalf).evaluate_with(
                    &bad,
                    submission(SendOnBehalf),
                    1,
                    || unreachable!()
                ),
                Err(Forbidden)
            );
        }
    }

    #[test]
    fn binding_precedes_latches_and_terminal_events_precede_all_other_checks() {
        let b = binding();
        for invalid in [
            Binding { tenant_id: 0, ..b },
            Binding {
                generation: Generation(0),
                ..b
            },
        ] {
            assert!(matches!(
                Guard::new(invalid, SendOnBehalf),
                Err(InvalidScope)
            ));
        }
        let snapshot = live(SendOnBehalf);
        let revoked = Evidence {
            state: Some(State::Revoked),
            ..snapshot.evidence
        };
        let locked = Evidence {
            locked: Some(true),
            ..revoked
        };
        let immutable = Evidence {
            immutable: Some(true),
            ..locked
        };
        let held = Evidence {
            legal_hold: Some(true),
            ..immutable
        };
        let mut guard = approved(SendOnBehalf);
        let wrong = [
            Binding { tenant_id: 8, ..b },
            Binding {
                mailbox_id: MailboxId::new(32).unwrap(),
                ..b
            },
            Binding {
                actor_id: actor(22),
                ..b
            },
            Binding {
                generation: Generation(6),
                ..b
            },
        ];
        for binding in wrong {
            assert_eq!(
                guard.observe(Evidence { binding, ..held }),
                Err(InvalidScope)
            );
        }
        assert_eq!(guard.observe(snapshot.evidence), Ok(()));
        for (evidence, reason) in [
            (revoked, Revoked),
            (locked, Locked),
            (immutable, Immutable),
            (held, LegalHold),
        ] {
            let bad = Snapshot {
                evidence,
                policy: None,
                grant: None,
                ..snapshot
            };
            let mut pending = Guard::new(b, SendOnBehalf).unwrap();
            assert_eq!(
                pending.approve_with(&bad, -1, |_, _| unreachable!()),
                Err(reason)
            );
            assert_eq!(pending.observe(snapshot.evidence), Err(reason));
            assert_eq!(
                guard.evaluate_with(&bad, submission(SendAs), i64::MAX, || unreachable!()),
                Err(reason)
            );
            assert_eq!(
                guard.observe(Evidence {
                    state: None,
                    ..snapshot.evidence
                }),
                Err(reason)
            );
            assert_eq!(
                send(&mut guard, &snapshot, submission(SendOnBehalf), 0),
                Err(reason)
            );
            for binding in wrong {
                assert_eq!(
                    guard.observe(Evidence { binding, ..held }),
                    Err(InvalidScope)
                );
            }
        }
        assert_eq!(guard.observe(revoked), Err(LegalHold));
        let mut other = approved(SendOnBehalf);
        assert_eq!(
            other.observe(Evidence {
                legal_hold: None,
                state: None,
                ..immutable
            }),
            Err(Immutable)
        );
    }

    #[test]
    fn partial_reads_and_quarantine_deny_without_latching() {
        let mut guard = approved(SendAs);
        let snapshot = live(SendAs);
        let clear = snapshot.evidence;
        for evidence in [
            Evidence {
                legal_hold: None,
                ..clear
            },
            Evidence {
                locked: None,
                ..clear
            },
            Evidence {
                immutable: None,
                ..clear
            },
            Evidence {
                state: None,
                ..clear
            },
            Evidence {
                state: Some(State::Quarantined),
                ..clear
            },
        ] {
            let bad = Snapshot {
                evidence,
                ..snapshot
            };
            assert_eq!(
                send(&mut guard, &bad, submission(SendAs), 50),
                Err(Unavailable)
            );
        }
        let missing = Snapshot {
            grant: None,
            ..snapshot
        };
        assert_eq!(
            send(&mut guard, &missing, submission(SendAs), 50),
            Err(Unavailable)
        );
        assert_eq!(send(&mut guard, &snapshot, submission(SendAs), 0), Ok(()));
    }

    #[test]
    fn a_shorter_lifetime_cannot_be_extended_by_replaying_an_older_policy() {
        let mut guard = approved(SendOnBehalf);
        let original = live(SendOnBehalf);
        let shorter = Snapshot {
            policy: Some(Policy {
                expires_at: 20,
                ..original.policy.unwrap()
            }),
            ..original
        };
        let req = submission(SendOnBehalf);
        assert_eq!(send(&mut guard, &shorter, req, 10), Ok(()));
        assert_eq!(send(&mut guard, &original, req, 21), Err(InvalidPolicy));
        assert_eq!(send(&mut guard, &shorter, req, 19), Ok(()));
        assert_eq!(send(&mut guard, &shorter, req, 20), Err(Expired));
    }

    #[test]
    fn rejected_submission_still_pins_shorter_grant_expiry() {
        for mode in [SendAs, SendOnBehalf] {
            let mut guard = approved(mode);
            let original = live(mode);
            let mut shorter = original;
            shorter.policy = Some(Policy {
                binding: binding(),
                mode,
                expires_at: 20,
            });
            let req = submission(mode);
            let invalid = Submission { from: &[], ..req };
            assert_eq!(
                send(&mut guard, &shorter, invalid, 10),
                Err(InvalidOriginator)
            );
            assert_eq!(send(&mut guard, &original, req, 20), Err(InvalidPolicy));
            assert_eq!(send(&mut guard, &shorter, req, 20), Err(Expired));
        }
    }

    #[test]
    fn invalid_policy_or_clock_never_poisons_a_retry() {
        let mut guard = approved(SendOnBehalf);
        let snapshot = live(SendOnBehalf);
        let req = submission(SendOnBehalf);
        let p = snapshot.policy.unwrap();
        assert_eq!(send(&mut guard, &snapshot, req, 10), Ok(()));
        for now in [-1, 9, i64::MAX] {
            assert_eq!(
                guard.evaluate_with(&snapshot, req, now, || unreachable!()),
                Err(InvalidTime)
            );
        }
        for policy in [
            None,
            Some(Policy { expires_at: 0, ..p }),
            Some(Policy {
                expires_at: 101,
                ..p
            }),
            Some(Policy {
                expires_at: i64::MAX,
                ..p
            }),
            Some(Policy { mode: SendAs, ..p }),
            Some(Policy {
                binding: Binding {
                    generation: Generation(0),
                    ..binding()
                },
                ..p
            }),
        ] {
            let bad = Snapshot { policy, ..snapshot };
            assert_eq!(
                guard.evaluate_with(&bad, req, 150, || unreachable!()),
                Err(InvalidPolicy)
            );
        }
        assert_eq!(guard.last_now, 10);
        assert_eq!(send(&mut guard, &snapshot, req, 10), Ok(()));
        assert_eq!(send(&mut guard, &snapshot, req, 99), Ok(()));
        assert_eq!(send(&mut guard, &snapshot, req, 100), Err(Expired));
        assert_eq!(send(&mut guard, &snapshot, req, -1), Err(Expired));
        assert_eq!(send(&mut guard, &snapshot, req, 99), Err(Expired));
    }
}
