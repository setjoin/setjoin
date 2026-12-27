//! Process-local RFC 8621 §7 admission for one personal EmailSubmission/set
//! creation. Share one guard per account across transports and identities.
//! Sample fresh evidence and time under the same lock. Submit only the exact
//! checked envelope. The reducer still owns durable replay protection and
//! authorization at commit. Restore fences and usage before replacing a guard.
//! Cancellation and dispatch belong to the submission undo guard.
#![forbid(unsafe_code)]

pub use crate::jmap_submission_undo_guard::MAX_HOLD_SECS;
pub use crate::submission_rate_guard::{MAX_EVENTS, MAX_RECIPIENTS, MAX_WINDOW_SECS};
pub use crate::submission_undo_window_guard::MAX_UNDO_SECS;
use setjoin_authz::principals::{AdminPrincipal, MailboxPrincipal, UserPrincipal};
use setjoin_contracts::ids::{ActorId, Digest, Generation, MailboxId};
use setjoin_smtp::envelope_sender_size_guard::MAX_MAILBOX_BYTES;
use setjoin_smtp::inbound::loop_breaker::LoopBreaker;
use sha2::{digest::CtOutput, Digest as _, Sha256};
use std::collections::{BTreeSet, HashMap};
use std::net::IpAddr;

const MAX_DATE: i64 = 253_402_300_799;
/// One primary and up to 255 aliases.
pub const MAX_IDENTITIES: usize = 256;

#[derive(Clone, Copy, Eq, Hash, PartialEq)]
pub enum IdentityId {
    Primary(ActorId),
    Alias(i64),
}

impl IdentityId {
    /// Accept only canonical Identity/get selectors. No retired delegates.
    pub fn parse(raw: &str) -> Result<Self, Denial> {
        if raw.len() > 20 {
            return Err(Denial::Forbidden);
        }
        let digits = raw.strip_prefix(['i', 'a']).ok_or(Denial::Forbidden)?;
        if digits.starts_with('0') || !digits.bytes().all(|b| b.is_ascii_digit()) {
            return Err(Denial::Forbidden);
        }
        let id = digits.parse::<i64>().map_err(|_| Denial::Forbidden)?;
        if raw.starts_with('i') {
            Ok(Self::Primary(
                ActorId::new(id).map_err(|_| Denial::Forbidden)?,
            ))
        } else {
            Ok(Self::Alias(id))
        }
    }
}

#[derive(Clone, Copy, Eq, PartialEq)]
pub struct Binding {
    pub tenant_id: i64,
    pub account_id: MailboxId,
    pub identity_id: IdentityId,
    pub user_id: ActorId,
    pub generation: Generation,
}

/// Independently verified directory row at generation start.
#[derive(Clone, Copy)]
pub struct Identity<'a> {
    pub binding: Binding,
    pub address: &'a str,
}

/// Account ceilings may tighten during a generation. Window length is fixed
/// so a refresh cannot discard a charge or resurrect a retired replay key.
#[derive(Clone, Copy, Eq, PartialEq)]
pub struct Policy {
    pub tenant_id: i64,
    pub window_secs: i64,
    pub max_submissions: usize,
    pub max_recipients: usize,
    pub max_undo_secs: i64,
    pub max_hold_secs: i64,
}

impl Policy {
    fn validate(self, tenant: i64) -> Result<(), Denial> {
        if self.tenant_id != tenant
            || !(1..=MAX_WINDOW_SECS).contains(&self.window_secs)
            || !(1..=MAX_EVENTS).contains(&self.max_submissions)
            || !(1..=MAX_RECIPIENTS).contains(&self.max_recipients)
            || !(0..=MAX_UNDO_SECS).contains(&self.max_undo_secs)
            || !(0..=MAX_HOLD_SECS).contains(&self.max_hold_secs)
        {
            return Err(Denial::InvalidPolicy);
        }
        Ok(())
    }

    fn tighten(self, live: Self) -> Result<Self, Denial> {
        live.validate(self.tenant_id)?;
        if live.window_secs != self.window_secs {
            return Err(Denial::InvalidPolicy);
        }
        Ok(Self {
            max_submissions: self.max_submissions.min(live.max_submissions),
            max_recipients: self.max_recipients.min(live.max_recipients),
            max_undo_secs: self.max_undo_secs.min(live.max_undo_secs),
            max_hold_secs: self.max_hold_secs.min(live.max_hold_secs),
            ..self
        })
    }
}

/// Trusted observations for this identity. Supply terminal evidence even
/// when authorization, policy or the live sender row is unavailable.
#[derive(Clone, Copy)]
pub struct Live<'a> {
    pub binding: Binding,
    pub legal_hold: bool,
    pub immutable: bool,
    pub locked: bool,
    pub compromised: bool,
    pub revoked: bool,
    pub disabled: bool,
    pub quarantined: bool,
    pub policy: Option<Policy>,
    /// None for missing, ambiguous or unverified identity evidence.
    pub sender: Option<&'a str>,
}

/// Resolve exactly one delay before admission. Zero means immediate send.
#[derive(Clone, Copy)]
pub enum Delay {
    Undo(i64),
    HoldFor(i64),
}

impl Delay {
    /// RFC 4865 HOLDFOR is a decimal string of one to nine ASCII digits.
    /// Never coerce floats, signed zero or whitespace to immediate delivery.
    pub fn parse_hold_for(value: &str) -> Result<Self, Denial> {
        if !(1..=9).contains(&value.len()) || !value.bytes().all(|b| b.is_ascii_digit()) {
            return Err(Denial::InvalidDelay);
        }
        value
            .parse()
            .map(Self::HoldFor)
            .map_err(|_| Denial::InvalidDelay)
    }

    fn send_at(self, policy: Policy, now: i64) -> Result<i64, Denial> {
        let (seconds, limit) = match self {
            Self::Undo(seconds) => (seconds, policy.max_undo_secs),
            Self::HoldFor(seconds) => (seconds, policy.max_hold_secs),
        };
        if !(0..=limit).contains(&seconds) {
            return Err(Denial::InvalidDelay);
        }
        now.checked_add(seconds)
            .filter(|&at| at <= MAX_DATE)
            .ok_or(Denial::InvalidTime)
    }
}

#[derive(Clone, Copy)]
pub struct Request<'a> {
    pub binding: Binding,
    /// Server-derived key stable across retries of this operation and creation.
    pub creation_sha256: Digest,
    /// Single parsed From and effective reverse path, both bare mailboxes.
    pub from: &'a str,
    pub mail_from: &'a str,
    /// Complete expanded envelope including Bcc, before deduplication.
    pub rcpt_to: &'a [&'a str],
    pub delay: Delay,
}

/// Internal classifications only. Never echo selectors, pins or message data.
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
    InvalidDelay,
    InvalidRecipients,
    InvalidKey,
    Replay,
    RateLimit,
    Capacity,
}

// Exact system column of roles::PERM_CLASSES, including shared reads.
const SYSTEM_PERMISSIONS: &[&str] = &[
    "users.read",
    "users.create",
    "users.delete",
    "domains.read",
    "domains.write",
    "queue.read",
    "queue.write",
    "backup.read",
    "backup.write",
    "system.config",
    "system.upgrade",
    "mail.pipeline",
    "mail.offline_policy",
    "reports.read",
    "exchange.assessment.read",
    "exchange.assessment.run",
    "exchange.assessment.delete",
];

struct Admin<'a> {
    actor: (ActorId, Generation),
    admin_scope: Option<i64>,
    unconfined: bool,
    roles: usize,
    classes: Option<&'a BTreeSet<String>>,
    permissions: &'a BTreeSet<String>,
    global_pipeline: bool,
}

impl<'a> From<&'a AdminPrincipal> for Admin<'a> {
    fn from(admin: &'a AdminPrincipal) -> Self {
        Self {
            actor: (admin.actor(), admin.generation()),
            admin_scope: admin.enforced_domain_scope(),
            unconfined: admin.is_unconfined(),
            roles: admin.role_group_ids().len(),
            classes: admin.sod_enforced().then(|| admin.active_sod_classes()),
            permissions: admin.permissions(),
            global_pipeline: admin.global_any(&["mail.pipeline"]),
        }
    }
}

/// Supply fresh sealed principals from one admission. Include the admin
/// principal for privileged pipeline calls. It can only restrict the owner.
pub struct Proof<'a> {
    pub user: &'a UserPrincipal,
    pub mailbox: &'a MailboxPrincipal,
    pub admin: Option<&'a AdminPrincipal>,
}

struct Access<'a> {
    user: (ActorId, Generation),
    domain: Option<i64>,
    mailbox_actor: (ActorId, Generation),
    account: MailboxId,
    direct: bool,
    owner_submit: bool,
    admin: Option<Admin<'a>>,
}

impl<'a> From<Proof<'a>> for Access<'a> {
    fn from(proof: Proof<'a>) -> Self {
        let Proof {
            user,
            mailbox,
            admin,
        } = proof;
        Self {
            user: (user.user(), user.generation()),
            domain: user.domain_id(),
            mailbox_actor: (mailbox.actor(), mailbox.generation()),
            account: mailbox.mailbox(),
            direct: !user.is_guest()
                && user.impersonator().is_none()
                && mailbox.impersonator().is_none()
                && user.agent_grant_id().is_none()
                && mailbox.agent_grant_id().is_none(),
            owner_submit: mailbox.authority().is_owner() && mailbox.authority().can_submit(),
            admin: admin.map(Admin::from),
        }
    }
}

impl Access<'_> {
    fn require_direct_user(&self, binding: Binding) -> Result<(), Denial> {
        if self.domain != Some(binding.tenant_id)
            || self.user != (binding.user_id, binding.generation)
            || self.mailbox_actor != self.user
            || self.account != binding.account_id
            || !self.direct
            || !self.owner_submit
        {
            return Err(Denial::Forbidden);
        }
        Ok(())
    }

    fn authorize(self, binding: Binding) -> Result<(), Denial> {
        self.require_direct_user(binding)?;
        let Some(admin) = self.admin else {
            return Ok(());
        };
        let tenant = binding.tenant_id;
        let classes = admin.classes.ok_or(Denial::Forbidden)?;
        if admin.actor != self.user
            || admin.admin_scope.is_some_and(|id| id != tenant)
            || !admin.unconfined
            || admin.roles == 0
            || classes.len() != 1
            || !classes.contains("system")
            || admin.permissions.len() > SYSTEM_PERMISSIONS.len()
            || !admin.permissions.contains("mail.pipeline")
            || admin.permissions.contains("users.impersonate")
            || admin
                .permissions
                .iter()
                .any(|p| !SYSTEM_PERMISSIONS.contains(&p.as_str()))
            || ((admin.roles > 1 || admin.admin_scope.is_none()) && !admin.global_pipeline)
        {
            return Err(Denial::Forbidden);
        }
        Ok(())
    }
}

type Pin = CtOutput<Sha256>;

fn nonzero(pin: Pin) -> Result<Pin, Denial> {
    if pin == Pin::new([0; 32].into()) {
        return Err(Denial::InvalidKey);
    }
    Ok(pin)
}

// The SMTP validator accepts header wrappers. Require a bare graphic ASCII
// address first, excluding all controls, whitespace and invisible Unicode.
fn valid_mailbox(address: &str) -> bool {
    if address.len() > MAX_MAILBOX_BYTES
        || address.starts_with('<')
        || !address.bytes().all(|b| b.is_ascii_graphic())
        || LoopBreaker::default().check(&[], address).is_err()
    {
        return false;
    }
    let Some((_, domain)) = address.split_once('@') else {
        return false;
    };
    // Reject literals (including mapped addresses) and URL numeric aliases.
    domain.contains('.')
        && domain
            .parse::<IpAddr>()
            .map(|ip| ip.to_canonical())
            .is_err()
        && matches!(url::Host::parse(domain), Ok(url::Host::Domain(host)) if host.eq_ignore_ascii_case(domain))
}

fn sender_pin(address: &str) -> Result<Pin, Denial> {
    if !valid_mailbox(address) {
        return Err(Denial::Forbidden);
    }
    let mut buffer = [0; MAX_MAILBOX_BYTES];
    let canonical = buffer.get_mut(..address.len()).ok_or(Denial::Forbidden)?;
    canonical.copy_from_slice(address.as_bytes());
    canonical.make_ascii_lowercase();
    nonzero(Pin::new(Sha256::digest(canonical)))
}

struct Sender {
    binding: Binding,
    pin: Pin,
    terminal: Option<Denial>,
}

struct Charge {
    expires_at: i64,
    send_at: i64,
    identity_id: IdentityId,
    key: Pin,
}

pub struct Guard {
    senders: HashMap<IdentityId, Sender>,
    held_floor: Policy,
    last_now: i64,
    charges: Vec<Charge>,
}

impl Guard {
    /// Only a bounded, trusted roster can create identity latches.
    pub fn new(roster: &[Identity<'_>], policy: Policy) -> Result<Self, Denial> {
        let first = roster.first().ok_or(Denial::Forbidden)?.binding;
        if first.tenant_id <= 0 || first.generation == Generation(0) {
            return Err(Denial::Forbidden);
        }
        if roster.len() > MAX_IDENTITIES {
            return Err(Denial::Capacity);
        }
        policy.validate(first.tenant_id)?;
        let mut senders = HashMap::new();
        senders
            .try_reserve(roster.len())
            .map_err(|_| Denial::Capacity)?;
        for identity in roster {
            let binding = identity.binding;
            let id = binding.identity_id;
            if binding
                != (Binding {
                    identity_id: id,
                    ..first
                })
                || match id {
                    IdentityId::Primary(owner) => owner != binding.user_id,
                    IdentityId::Alias(alias) => alias <= 0,
                }
            {
                return Err(Denial::Forbidden);
            }
            let sender = Sender {
                binding,
                pin: sender_pin(identity.address)?,
                terminal: None,
            };
            if senders.insert(id, sender).is_some() {
                return Err(Denial::Forbidden);
            }
        }
        Ok(Self {
            senders,
            held_floor: policy,
            last_now: 0,
            charges: Vec::new(),
        })
    }

    /// Clockless evidence intake. Quarantine is transient and visible only
    /// after authorization. A clear observation conveys no permission.
    pub fn observe(&mut self, live: Live<'_>) -> Result<(), Denial> {
        let sender = self
            .senders
            .get_mut(&live.binding.identity_id)
            .filter(|s| s.binding == live.binding)
            .ok_or(Denial::Forbidden)?;
        for (present, reason) in [
            (live.legal_hold, Denial::LegalHold),
            (live.immutable, Denial::Immutable),
            (live.locked, Denial::Locked),
            (live.compromised, Denial::Compromised),
            (live.revoked, Denial::Revoked),
            (live.disabled, Denial::Disabled),
        ] {
            if present || sender.terminal == Some(reason) {
                sender.terminal = Some(reason);
                return Err(reason);
            }
        }
        Ok(())
    }

    /// Charge once at admission, including deferred sends. Return the Unix
    /// second at which the undo window closes and dispatch may start.
    pub fn admit(
        &mut self,
        proof: Proof<'_>,
        live: Live<'_>,
        request: Request<'_>,
        now: i64,
    ) -> Result<i64, Denial> {
        self.admit_for(proof, live, request, now)
    }

    fn admit_for<'a>(
        &mut self,
        access: impl Into<Access<'a>>,
        live: Live<'_>,
        request: Request<'_>,
        now: i64,
    ) -> Result<i64, Denial> {
        if request.binding != live.binding {
            return Err(Denial::Forbidden);
        }
        self.observe(live)?;
        access.into().authorize(request.binding)?;
        if live.quarantined {
            return Err(Denial::Quarantined);
        }
        let id = request.binding.identity_id;
        let sender = self.senders.get(&id).ok_or(Denial::Forbidden)?;
        let address = live.sender.ok_or(Denial::Forbidden)?;
        if sender_pin(address)? != sender.pin
            || !address.eq_ignore_ascii_case(request.from)
            || !address.eq_ignore_ascii_case(request.mail_from)
        {
            return Err(Denial::Forbidden);
        }

        let policy = self
            .held_floor
            .tighten(live.policy.ok_or(Denial::InvalidPolicy)?)?;
        if !(self.last_now..=MAX_DATE).contains(&now) {
            return Err(Denial::InvalidTime);
        }
        let expires_at = now
            .checked_add(policy.window_secs)
            .ok_or(Denial::InvalidTime)?;
        let send_at = request.delay.send_at(policy, now)?;
        // A valid policy observation survives a refused creation.
        self.held_floor = policy;
        self.last_now = now;

        // Holds can outlast the rate window and end out of order. Keep
        // their keys without charging them twice or extending the rate slot.
        self.charges
            .retain(|charge| charge.expires_at > now || charge.send_at > now);
        let key = nonzero(Pin::new(request.creation_sha256.0.into()))?;
        if self
            .charges
            .iter()
            .any(|charge| charge.identity_id == id && charge.key == key)
        {
            return Err(Denial::Replay);
        }
        if self.charges.iter().filter(|c| c.expires_at > now).count() >= policy.max_submissions {
            return Err(Denial::RateLimit);
        }
        if self.charges.len() >= MAX_EVENTS {
            return Err(Denial::Capacity);
        }
        if !(1..=policy.max_recipients).contains(&request.rcpt_to.len())
            || !request.rcpt_to.iter().all(|address| valid_mailbox(address))
        {
            return Err(Denial::InvalidRecipients);
        }
        self.charges.try_reserve(1).map_err(|_| Denial::Capacity)?;
        self.charges.push(Charge {
            expires_at,
            send_at,
            identity_id: id,
            key,
        });
        Ok(send_at)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use Denial::*;

    const POLICY: Policy = Policy {
        tenant_id: 1,
        window_secs: 10,
        max_submissions: 2,
        max_recipients: 2,
        max_undo_secs: 5,
        max_hold_secs: 60,
    };
    const PRIMARY: &str = "owner@example.test";
    const ALIAS: &str = "alias@example.test";
    const RCPT: &str = "blind@example.test";

    fn binding() -> Binding {
        let user_id = ActorId::new(3).unwrap();
        Binding {
            tenant_id: 1,
            account_id: MailboxId::new(2).unwrap(),
            identity_id: IdentityId::Primary(user_id),
            user_id,
            generation: Generation(4),
        }
    }

    fn access() -> Access<'static> {
        let b = binding();
        Access {
            user: (b.user_id, b.generation),
            domain: Some(b.tenant_id),
            mailbox_actor: (b.user_id, b.generation),
            account: b.account_id,
            direct: true,
            owner_submit: true,
            admin: None,
        }
    }

    fn live() -> Live<'static> {
        Live {
            binding: binding(),
            legal_hold: false,
            immutable: false,
            locked: false,
            compromised: false,
            revoked: false,
            disabled: false,
            quarantined: false,
            policy: Some(POLICY),
            sender: Some(PRIMARY),
        }
    }

    fn request() -> Request<'static> {
        Request {
            binding: binding(),
            creation_sha256: Digest([1; 32]),
            from: "OWNER@EXAMPLE.TEST",
            mail_from: PRIMARY,
            rcpt_to: &[RCPT],
            delay: Delay::Undo(0),
        }
    }

    fn alias() -> Binding {
        Binding {
            identity_id: IdentityId::Alias(5),
            ..binding()
        }
    }

    fn guard() -> Guard {
        Guard::new(
            &[
                Identity {
                    binding: binding(),
                    address: PRIMARY,
                },
                Identity {
                    binding: alias(),
                    address: ALIAS,
                },
            ],
            POLICY,
        )
        .unwrap()
    }

    #[test]
    fn canonical_roster_only() {
        assert!(IdentityId::parse("i3") == Ok(binding().identity_id));
        assert!(IdentityId::parse("a5") == Ok(alias().identity_id));
        for id in [
            "",
            "i",
            "i0",
            "a01",
            "d5",
            "a-1",
            "i+3",
            "a9223372036854775808",
            "i3\u{fe00}",
        ] {
            assert!(IdentityId::parse(id).is_err());
        }
        for binding in [
            Binding {
                tenant_id: 0,
                ..binding()
            },
            Binding {
                generation: Generation(0),
                ..binding()
            },
            Binding {
                identity_id: IdentityId::Alias(0),
                ..binding()
            },
            Binding {
                user_id: ActorId::new(7).unwrap(),
                ..binding()
            },
        ] {
            assert!(matches!(
                Guard::new(
                    &[Identity {
                        binding,
                        address: PRIMARY
                    }],
                    POLICY
                ),
                Err(Forbidden)
            ));
        }
        let row = Identity {
            binding: binding(),
            address: PRIMARY,
        };
        assert!(matches!(Guard::new(&[row, row], POLICY), Err(Forbidden)));
        assert!(matches!(
            Guard::new(&[row; MAX_IDENTITIES + 1], POLICY),
            Err(Capacity)
        ));
    }

    #[test]
    fn both_bindings_precede_any_observation_or_disclosure() {
        let mut g = guard();
        let held = Live {
            legal_hold: true,
            ..live()
        };
        for binding in [
            Binding {
                tenant_id: 2,
                ..binding()
            },
            Binding {
                account_id: MailboxId::new(7).unwrap(),
                ..binding()
            },
            Binding {
                user_id: ActorId::new(7).unwrap(),
                ..binding()
            },
            Binding {
                generation: Generation(5),
                ..binding()
            },
            Binding {
                identity_id: IdentityId::Alias(7),
                ..binding()
            },
        ] {
            let foreign = Request {
                binding,
                ..request()
            };
            assert_eq!(g.admit_for(access(), held, foreign, 0), Err(Forbidden));
            assert_eq!(
                g.admit_for(access(), Live { binding, ..held }, foreign, 0),
                Err(Forbidden)
            );
            assert_eq!(g.observe(live()), Ok(()));
        }
        let foreign = Request {
            binding: alias(),
            ..request()
        };
        assert_eq!(
            g.admit_for(
                access(),
                Live {
                    quarantined: true,
                    ..live()
                },
                foreign,
                0
            ),
            Err(Forbidden)
        );
        assert_eq!(g.observe(held), Err(LegalHold));
        assert_eq!(g.admit_for(access(), live(), foreign, 0), Err(Forbidden));
        assert_eq!(
            g.observe(Live {
                binding: alias(),
                ..live()
            }),
            Ok(())
        );
    }

    #[test]
    fn terminal_evidence_only_escalates_even_without_authority_or_time() {
        let mut g = guard();
        let base = Live {
            policy: None,
            sender: None,
            quarantined: true,
            ..live()
        };
        for (fact, reason) in [
            (
                Live {
                    disabled: true,
                    ..base
                },
                Disabled,
            ),
            (
                Live {
                    revoked: true,
                    ..base
                },
                Revoked,
            ),
            (
                Live {
                    compromised: true,
                    ..base
                },
                Compromised,
            ),
            (
                Live {
                    locked: true,
                    ..base
                },
                Locked,
            ),
            (
                Live {
                    immutable: true,
                    ..base
                },
                Immutable,
            ),
            (
                Live {
                    legal_hold: true,
                    revoked: true,
                    ..base
                },
                LegalHold,
            ),
        ] {
            let denied = Access {
                direct: false,
                ..access()
            };
            assert_eq!(g.admit_for(denied, fact, request(), -1), Err(reason));
            assert_eq!(g.observe(live()), Err(reason));
            assert_eq!(
                g.observe(Live {
                    disabled: true,
                    ..base
                }),
                Err(reason)
            );
        }
        assert_eq!(
            guard().observe(Live {
                legal_hold: true,
                revoked: true,
                ..base
            }),
            Err(LegalHold)
        );
    }

    #[test]
    fn authorization_precedes_quarantine_policy_clock_and_inventory() {
        let mut g = guard();
        let quarantine = Live {
            quarantined: true,
            ..live()
        };
        assert_eq!(g.observe(quarantine), Ok(()));
        let invalid = Request {
            rcpt_to: &[],
            ..request()
        };
        for denied in [
            Access {
                domain: None,
                ..access()
            },
            Access {
                domain: Some(2),
                ..access()
            },
            Access {
                owner_submit: false,
                ..access()
            },
            Access {
                direct: false,
                ..access()
            },
            Access {
                mailbox_actor: (binding().user_id, Generation(0)),
                ..access()
            },
            Access {
                account: MailboxId::new(9).unwrap(),
                ..access()
            },
        ] {
            assert_eq!(
                g.admit_for(denied, quarantine, request(), 0),
                Err(Forbidden)
            );
        }
        for evidence in [
            Live {
                policy: None,
                ..live()
            },
            live(),
        ] {
            for now in [0, i64::MAX] {
                assert_eq!(
                    g.admit_for(
                        Access {
                            direct: false,
                            ..access()
                        },
                        evidence,
                        invalid,
                        now
                    ),
                    Err(Forbidden)
                );
            }
        }
        assert_eq!(
            g.admit_for(access(), quarantine, request(), 0),
            Err(Quarantined)
        );
        assert_eq!(g.admit_for(access(), live(), request(), 0), Ok(0));
    }

    #[test]
    fn system_permission_subset_matches_canonical_sod_table() {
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
            .filter(|(_, classes)| classes.contains("\"system\""))
            .map(|(name, _)| name.split('"').nth(1).unwrap())
            .collect();
        assert_eq!(expected, SYSTEM_PERMISSIONS.iter().copied().collect());
    }

    #[test]
    fn privileged_calls_require_same_owner_single_class_and_pipeline_reach() {
        let system = BTreeSet::from(["system".to_owned()]);
        let mixed = BTreeSet::from(["system".to_owned(), "security".to_owned()]);
        let permissions = BTreeSet::from(["mail.pipeline".to_owned()]);
        let admin = || Admin {
            actor: access().user,
            admin_scope: Some(1),
            unconfined: true,
            roles: 1,
            classes: Some(&system),
            permissions: &permissions,
            global_pipeline: false,
        };
        let check = |admin| {
            Access {
                admin: Some(admin),
                ..access()
            }
            .authorize(binding())
        };
        assert_eq!(check(admin()), Ok(()));
        assert_eq!(
            check(Admin {
                admin_scope: None,
                global_pipeline: true,
                ..admin()
            }),
            Ok(())
        );
        for denied in [
            Admin {
                actor: (binding().user_id, Generation(3)),
                ..admin()
            },
            Admin {
                admin_scope: Some(2),
                global_pipeline: true,
                ..admin()
            },
            Admin {
                admin_scope: None,
                ..admin()
            },
            Admin {
                roles: 2,
                ..admin()
            },
            Admin {
                roles: 0,
                ..admin()
            },
            Admin {
                unconfined: false,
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
        ] {
            assert_eq!(check(denied), Err(Forbidden));
        }
        for extra in [
            "users.impersonate",
            "mail.security",
            "mail.*",
            "mail.pipeline.extra",
        ] {
            let grants = BTreeSet::from(["mail.pipeline".to_owned(), extra.to_owned()]);
            assert_eq!(
                Access {
                    admin: Some(Admin {
                        permissions: &grants,
                        ..admin()
                    }),
                    ..access()
                }
                .authorize(binding()),
                Err(Forbidden)
            );
        }
    }

    #[test]
    fn sender_must_match_original_pin_live_row_and_both_originators() {
        let mut g = guard();
        for (evidence, send) in [
            (
                Live {
                    sender: None,
                    ..live()
                },
                request(),
            ),
            (
                live(),
                Request {
                    from: ALIAS,
                    ..request()
                },
            ),
            (
                live(),
                Request {
                    mail_from: ALIAS,
                    ..request()
                },
            ),
            (
                Live {
                    sender: Some(ALIAS),
                    ..live()
                },
                Request {
                    from: ALIAS,
                    mail_from: ALIAS,
                    ..request()
                },
            ),
        ] {
            assert_eq!(g.admit_for(access(), evidence, send, 0), Err(Forbidden));
        }
        assert_eq!(
            g.admit_for(
                access(),
                live(),
                Request {
                    creation_sha256: Digest([0; 32]),
                    ..request()
                },
                0
            ),
            Err(InvalidKey)
        );
        assert!(g.charges.is_empty());
    }

    #[test]
    fn reject_invisible_text_in_all_mailboxes_and_numeric_hosts() {
        for c in ('\0'..='\u{1f}')
            .chain('\u{7f}'..='\u{9f}')
            .chain([
                ' ', '\u{a0}', '\u{34f}', '\u{115f}', '\u{1160}', '\u{200b}', '\u{202e}',
                '\u{2066}', '\u{3000}', '\u{3164}', '\u{ffa0}',
            ])
            .chain('\u{fe00}'..='\u{fe0f}')
            .chain('\u{e0100}'..='\u{e01ef}')
        {
            assert!(!valid_mailbox(&format!("a{c}b@example.test")));
            assert!(!valid_mailbox(&format!("a@exam{c}ple.test")));
        }
        for invalid in [
            "<a@example.test>",
            "a@127.1",
            "a@0x7f.1",
            "a@[::1]",
            "a@localhost",
            "a@bad..test",
            "a..b@example.test",
            "a@xn--.test",
        ] {
            assert!(!valid_mailbox(invalid));
        }
        let bad = format!("{}@example.test", "a".repeat(65));
        assert!(!valid_mailbox(&bad));
        assert!(valid_mailbox("user+tag@sub.example.test"));
    }

    #[test]
    fn complete_envelope_is_counted_before_deduplication_and_errors_are_fixed() {
        let mut g = guard();
        for rcpt_to in [&[][..], &[RCPT, RCPT, RCPT], &[RCPT, "invalid"]] {
            let result = g.admit_for(
                access(),
                live(),
                Request {
                    rcpt_to,
                    ..request()
                },
                0,
            );
            assert_eq!(format!("{result:?}"), "Err(InvalidRecipients)");
        }
        let exact = Request {
            rcpt_to: &[RCPT, RCPT],
            ..request()
        };
        assert_eq!(g.admit_for(access(), live(), exact, 0), Ok(0));
        assert_eq!(g.charges.len(), 1);
    }

    #[test]
    fn malformed_policy_and_bad_clocks_never_change_floors_or_expire_keys() {
        let mut g = guard();
        assert_eq!(g.admit_for(access(), live(), request(), 1), Ok(1));
        let tight = Policy {
            max_recipients: 1,
            ..POLICY
        };
        for invalid in [
            Policy {
                tenant_id: 2,
                ..tight
            },
            Policy {
                max_recipients: 0,
                ..POLICY
            },
            Policy {
                max_recipients: MAX_RECIPIENTS + 1,
                ..POLICY
            },
            Policy {
                max_submissions: 0,
                ..tight
            },
            Policy {
                max_submissions: MAX_EVENTS + 1,
                ..tight
            },
            Policy {
                window_secs: 0,
                ..tight
            },
            Policy {
                window_secs: 1,
                ..tight
            },
            Policy {
                window_secs: MAX_WINDOW_SECS + 1,
                ..tight
            },
            Policy {
                max_hold_secs: -1,
                ..tight
            },
            Policy {
                max_hold_secs: MAX_HOLD_SECS + 1,
                ..tight
            },
            Policy {
                max_undo_secs: MAX_UNDO_SECS + 1,
                ..tight
            },
        ] {
            let evidence = Live {
                policy: Some(invalid),
                ..live()
            };
            assert_eq!(
                g.admit_for(access(), evidence, request(), 100),
                Err(InvalidPolicy)
            );
        }
        let evidence = Live {
            policy: Some(tight),
            ..live()
        };
        for now in [-1, 0, MAX_DATE + 1, i64::MAX] {
            assert_eq!(
                g.admit_for(access(), evidence, request(), now),
                Err(InvalidTime)
            );
        }
        assert!(g.held_floor == POLICY);
        assert_eq!(g.last_now, 1);
        assert_eq!(g.admit_for(access(), live(), request(), 2), Err(Replay));
        let send = Request {
            creation_sha256: Digest([2; 32]),
            rcpt_to: &[RCPT, RCPT],
            ..request()
        };
        assert_eq!(
            g.admit_for(access(), evidence, send, 2),
            Err(InvalidRecipients)
        );
        assert_eq!(
            g.admit_for(access(), live(), send, 3),
            Err(InvalidRecipients)
        );
    }

    #[test]
    fn replay_keys_are_per_identity_but_rolling_limit_is_shared() {
        let mut g = guard();
        let evidence = Live {
            binding: alias(),
            sender: Some(ALIAS),
            ..live()
        };
        let send = Request {
            binding: alias(),
            from: ALIAS,
            mail_from: ALIAS,
            ..request()
        };
        let next = Request {
            creation_sha256: Digest([2; 32]),
            ..request()
        };
        assert_eq!(g.admit_for(access(), live(), request(), 0), Ok(0));
        assert_eq!(g.admit_for(access(), live(), request(), 1), Err(Replay));
        assert_eq!(g.admit_for(access(), evidence, send, 2), Ok(2));
        assert_eq!(g.admit_for(access(), live(), next, 9), Err(RateLimit));
        assert_eq!(g.admit_for(access(), live(), next, 8), Err(InvalidTime));
        assert_eq!(g.admit_for(access(), live(), request(), 10), Ok(10));
        assert_eq!(g.admit_for(access(), evidence, send, 11), Err(Replay));
        assert_eq!(g.admit_for(access(), live(), next, 12), Ok(12));
        assert_eq!(g.admit_for(access(), evidence, send, 22), Ok(22));
        assert_eq!(g.charges.len(), 1);
    }

    #[test]
    fn delayed_replay_outlives_rate_charge_and_expires_independently() {
        let mut g = guard();
        let held = Request {
            delay: Delay::HoldFor(60),
            ..request()
        };
        let other = Request {
            creation_sha256: Digest([2; 32]),
            ..request()
        };
        let evidence = Live {
            policy: Some(Policy {
                max_submissions: 1,
                ..POLICY
            }),
            ..live()
        };
        assert_eq!(g.admit_for(access(), evidence, held, 0), Ok(60));
        assert_eq!(g.admit_for(access(), live(), other, 9), Err(RateLimit));
        assert_eq!(g.admit_for(access(), live(), other, 10), Ok(10));
        assert_eq!(g.admit_for(access(), live(), request(), 59), Err(Replay));
        assert_eq!(g.charges.len(), 1);
        assert_eq!(g.admit_for(access(), live(), request(), 60), Ok(60));
        assert_eq!(g.charges.len(), 1);
    }

    #[test]
    fn undo_and_hold_limits_are_inclusive_and_never_clamped() {
        for raw in [
            "",
            "0.0",
            "-0.0",
            "-0",
            "+1",
            " 1",
            "1\u{c}",
            "1\u{a0}",
            "1000000000",
        ] {
            assert!(matches!(Delay::parse_hold_for(raw), Err(InvalidDelay)));
        }
        assert!(matches!(
            Delay::parse_hold_for("60"),
            Ok(Delay::HoldFor(60))
        ));
        let mut g = guard();
        for delay in [
            Delay::Undo(-1),
            Delay::Undo(6),
            Delay::HoldFor(-1),
            Delay::HoldFor(61),
            Delay::HoldFor(i64::MAX),
        ] {
            assert_eq!(
                g.admit_for(access(), live(), Request { delay, ..request() }, 0),
                Err(InvalidDelay)
            );
        }
        let undo = Request {
            delay: Delay::Undo(5),
            ..request()
        };
        let hold = Request {
            delay: Delay::HoldFor(60),
            creation_sha256: Digest([2; 32]),
            ..request()
        };
        assert_eq!(g.admit_for(access(), live(), undo, 0), Ok(5));
        assert_eq!(g.admit_for(access(), live(), hold, 0), Ok(60));
        assert_eq!(
            g.admit_for(access(), live(), hold, MAX_DATE - 60),
            Ok(MAX_DATE)
        );
        assert_eq!(
            g.admit_for(access(), live(), undo, MAX_DATE),
            Err(InvalidTime)
        );
        assert_eq!(g.last_now, MAX_DATE - 60);
    }
}
