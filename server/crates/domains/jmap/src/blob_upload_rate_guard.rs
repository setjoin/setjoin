//! Process-local admission for JMAP uploads (RFC 8620 §6.1). Share one roster
//! per tenant across transports. Restore terminal evidence before serving and
//! preserve outstanding permits and charges across configuration changes.
//! The writer still owns durable quota and must recheck authority before commit.
#![forbid(unsafe_code)]

use setjoin_authz::principals::{MailboxPrincipal, UserPrincipal};
use setjoin_contracts::ids::{ActorId, Generation, MailboxId};
use std::collections::{HashMap, VecDeque};
use std::sync::{Mutex, MutexGuard};

pub use crate::blob_copy_quota_guard::MAX_BLOB_BYTES as MAX_UPLOAD_BYTES;
pub use crate::mailbox_import_quota_guard::MAX_MAILBOXES_PER_TENANT;

/// Discovery advertises four simultaneous uploads per user.
pub const MAX_CONCURRENT_UPLOADS: usize = 4;
/// At most one charge per second is retained per owner.
pub const MAX_WINDOW_SECS: i64 = 3_600;
pub const MAX_WINDOW_BYTES: u64 = 1 << 40;

#[derive(Clone, Copy, Eq, PartialEq)]
pub struct Binding {
    pub tenant_id: i64,
    pub account_id: MailboxId,
    pub owner: ActorId,
    pub generation: Generation,
}

#[derive(Clone, Copy)]
pub struct Policy {
    pub max_upload_bytes: u64,
    pub max_concurrent_uploads: usize,
    pub bytes_per_window: u64,
}

impl Policy {
    fn validate(self) -> Result<(), Denial> {
        if !(1..=MAX_UPLOAD_BYTES).contains(&self.max_upload_bytes)
            || !(1..=MAX_CONCURRENT_UPLOADS).contains(&self.max_concurrent_uploads)
            || !(self.max_upload_bytes..=MAX_WINDOW_BYTES).contains(&self.bytes_per_window)
        {
            return Err(Denial::InvalidPolicy);
        }
        Ok(())
    }
}

/// Trusted current evidence, independent of the requested account. Supply
/// terminal facts even when other fields are missing or stale.
#[derive(Clone, Copy)]
pub struct Live {
    pub binding: Binding,
    pub quota_locked: bool,
    pub suspended: bool,
    pub revoked: bool,
    pub writable: bool,
    /// Exclusive Unix second.
    pub valid_until: i64,
    pub policy: Policy,
}

#[derive(Clone, Copy)]
pub struct Upload<'a> {
    pub account_id: MailboxId,
    /// Server-enforced body bound. Never trust Content-Length alone.
    pub bytes: u64,
    /// None denotes an absent header (application/octet-stream).
    pub media_type: Option<&'a str>,
}

/// Fixed internal decisions only. Never echo selectors or header content.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Denial {
    Forbidden,
    QuotaLocked,
    Suspended,
    Revoked,
    InvalidTime,
    InvalidPolicy,
    InvalidSize,
    InvalidMediaType,
    ConcurrentLimit,
    ByteLimit,
    Capacity,
}

// RFC 6838 restricted names only. No wildcards, whitespace, parameters,
// quoted strings or decoding of encoded words.
fn valid_media_type(value: &str) -> bool {
    const MAX_NAME: usize = 127;
    fn name(s: &str) -> bool {
        let mut bytes = s.bytes();
        s.len() <= MAX_NAME
            && bytes.next().is_some_and(|b| b.is_ascii_alphanumeric())
            && bytes.all(|b| b.is_ascii_alphanumeric() || b"!#$&-^_.+".contains(&b))
    }
    value.len() <= 2 * MAX_NAME + 1
        && value
            .split_once('/')
            .is_some_and(|(ty, sub)| name(ty) && name(sub))
}

// Private projection from sealed principals. No request field supplies identity.
#[derive(Clone, Copy)]
struct Access {
    domain_id: Option<i64>,
    user: (ActorId, Generation),
    mailbox_actor: (ActorId, Generation),
    account_id: MailboxId,
    owner: bool,
    guest: bool,
    impersonated: bool,
    agent: bool,
}

impl From<(&UserPrincipal, &MailboxPrincipal)> for Access {
    fn from((user, mailbox): (&UserPrincipal, &MailboxPrincipal)) -> Self {
        Self {
            domain_id: user.domain_id(),
            user: (user.user(), user.generation()),
            mailbox_actor: (mailbox.actor(), mailbox.generation()),
            account_id: mailbox.mailbox(),
            owner: mailbox.authority().is_owner(),
            guest: user.is_guest(),
            impersonated: user.impersonator().is_some() || mailbox.impersonator().is_some(),
            agent: user.agent_grant_id().is_some() || mailbox.agent_grant_id().is_some(),
        }
    }
}

impl Access {
    fn require_direct_user(self, binding: Binding, requested: MailboxId) -> Result<(), Denial> {
        if self.domain_id != Some(binding.tenant_id)
            || self.user.1 == Generation(0)
            || self.user != (binding.owner, binding.generation)
            || self.mailbox_actor != self.user
            || self.account_id != binding.account_id
            || requested != binding.account_id
            || !self.owner
            || self.guest
            || self.impersonated
            || self.agent
        {
            return Err(Denial::Forbidden);
        }
        Ok(())
    }
}

struct Charge {
    expires_at: i64,
    bytes: u64,
}

#[derive(Default)]
struct Usage {
    last_now: i64,
    active: usize,
    bytes: u64,
    charges: VecDeque<Charge>,
}

impl Usage {
    // The window length is fixed for the roster's lifetime. Expiry order
    // therefore matches admission order, including after policy changes.
    fn charge(
        &mut self,
        now: i64,
        expires_at: i64,
        bytes: u64,
        policy: Policy,
    ) -> Result<(), Denial> {
        self.last_now = now;
        if self.active >= policy.max_concurrent_uploads {
            return Err(Denial::ConcurrentLimit);
        }
        let active = self.active.checked_add(1).ok_or(Denial::Capacity)?;
        while let Some(old) = self.charges.front() {
            if old.expires_at > now {
                break;
            }
            self.bytes = self.bytes.checked_sub(old.bytes).ok_or(Denial::Capacity)?;
            self.charges.pop_front();
        }
        let total = self.bytes.checked_add(bytes).ok_or(Denial::Capacity)?;
        if total > policy.bytes_per_window {
            return Err(Denial::ByteLimit);
        }
        if let Some(last) = self
            .charges
            .back_mut()
            .filter(|c| c.expires_at == expires_at)
        {
            last.bytes = last.bytes.checked_add(bytes).ok_or(Denial::Capacity)?;
        } else {
            self.charges.try_reserve(1).map_err(|_| Denial::Capacity)?;
            self.charges.push_back(Charge { expires_at, bytes });
        }
        self.bytes = total;
        self.active = active;
        Ok(())
    }
}

struct Bucket {
    binding: Binding,
    fence: Mutex<Option<Denial>>,
}

impl Bucket {
    // Admission holds this lock until the owner's counters are updated.
    fn observe(&self, live: Live) -> Result<MutexGuard<'_, Option<Denial>>, Denial> {
        if live.binding != self.binding {
            return Err(Denial::Forbidden);
        }
        let mut latch = self.fence.lock().map_err(|_| Denial::Capacity)?;
        if let Some(fence) = *latch {
            return Err(fence);
        }
        let fence = if live.quota_locked {
            Denial::QuotaLocked
        } else if live.suspended {
            Denial::Suspended
        } else if live.revoked {
            Denial::Revoked
        } else {
            return Ok(latch);
        };
        *latch = Some(fence);
        Err(fence)
    }
}

/// Keep alive through completion or cancellation. Dropping frees exactly
/// one slot and never refunds bytes, even if the upload failed.
#[must_use]
pub struct UploadPermit<'a>(&'a Mutex<Usage>);

impl Drop for UploadPermit<'_> {
    fn drop(&mut self) {
        if let Ok(mut state) = self.0.lock() {
            if let Some(active) = state.active.checked_sub(1) {
                state.active = active;
            }
        }
    }
}

pub struct BlobUploadRateGuard {
    tenant_id: i64,
    window_secs: i64,
    accounts: HashMap<MailboxId, Bucket>,
    // maxConcurrentUpload is per user, including across owned mailboxes.
    usage: HashMap<ActorId, Mutex<Usage>>,
}

impl BlobUploadRateGuard {
    /// Preallocate one latch per trusted physical mailbox. Requests can
    /// neither create buckets nor replace a binding by changing generation.
    pub fn new(tenant_id: i64, window_secs: i64, roster: &[Binding]) -> Result<Self, Denial> {
        if tenant_id <= 0 || roster.is_empty() {
            return Err(Denial::Forbidden);
        }
        if !(1..=MAX_WINDOW_SECS).contains(&window_secs) {
            return Err(Denial::InvalidPolicy);
        }
        if roster.len() > MAX_MAILBOXES_PER_TENANT {
            return Err(Denial::Capacity);
        }
        let mut accounts = HashMap::new();
        accounts
            .try_reserve(roster.len())
            .map_err(|_| Denial::Capacity)?;
        let mut usage = HashMap::new();
        usage
            .try_reserve(roster.len())
            .map_err(|_| Denial::Capacity)?;
        for &binding in roster {
            if binding.tenant_id != tenant_id || binding.generation == Generation(0) {
                return Err(Denial::Forbidden);
            }
            let bucket = Bucket {
                binding,
                fence: Mutex::default(),
            };
            if accounts.insert(binding.account_id, bucket).is_some() {
                return Err(Denial::Forbidden);
            }
            usage.entry(binding.owner).or_default();
        }
        Ok(Self {
            tenant_id,
            window_secs,
            accounts,
            usage,
        })
    }

    fn bucket(&self, binding: Binding) -> Result<&Bucket, Denial> {
        if binding.tenant_id != self.tenant_id || binding.generation == Generation(0) {
            return Err(Denial::Forbidden);
        }
        self.accounts
            .get(&binding.account_id)
            .ok_or(Denial::Forbidden)
    }

    /// Record terminal evidence even without a request or usable principals.
    /// A clear result here conveys no upload authority.
    pub fn observe(&self, live: Live) -> Result<(), Denial> {
        self.bucket(live.binding)?.observe(live).map(drop)
    }

    /// Charge the owner's shared budget once at admission. Use the same
    /// rate policy across owned accounts. Enforce the reserved byte bound while
    /// streaming and obtain fresh evidence for each subsequent attempt.
    pub fn admit(
        &self,
        user: &UserPrincipal,
        mailbox: &MailboxPrincipal,
        live: Live,
        upload: Upload<'_>,
        now: i64,
    ) -> Result<UploadPermit<'_>, Denial> {
        self.admit_for((user, mailbox), live, upload, now)
    }

    fn admit_for(
        &self,
        access: impl Into<Access>,
        live: Live,
        upload: Upload<'_>,
        now: i64,
    ) -> Result<UploadPermit<'_>, Denial> {
        // Lock in binding-then-owner order. Observation cannot interleave
        // between the latch check and committing a successful reservation.
        let _latch = self.bucket(live.binding)?.observe(live)?;
        access
            .into()
            .require_direct_user(live.binding, upload.account_id)?;
        if !live.writable {
            return Err(Denial::Forbidden);
        }
        if now < 0 || now >= live.valid_until {
            return Err(Denial::InvalidTime);
        }
        let expires_at = now
            .checked_add(self.window_secs)
            .ok_or(Denial::InvalidTime)?;
        live.policy.validate()?;
        if !(1..=live.policy.max_upload_bytes).contains(&upload.bytes) {
            return Err(Denial::InvalidSize);
        }
        if upload
            .media_type
            .is_some_and(|value| !valid_media_type(value))
        {
            return Err(Denial::InvalidMediaType);
        }
        let usage = self
            .usage
            .get(&live.binding.owner)
            .ok_or(Denial::Forbidden)?;
        let mut state = usage.lock().map_err(|_| Denial::Capacity)?;
        if now < state.last_now {
            return Err(Denial::InvalidTime);
        }
        state.charge(now, expires_at, upload.bytes, live.policy)?;
        Ok(UploadPermit(usage))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const POLICY: Policy = Policy {
        max_upload_bytes: 60,
        max_concurrent_uploads: 2,
        bytes_per_window: 100,
    };

    fn binding() -> Binding {
        Binding {
            tenant_id: 1,
            account_id: MailboxId::new(2).unwrap(),
            owner: ActorId::new(3).unwrap(),
            generation: Generation(4),
        }
    }

    fn live() -> Live {
        Live {
            binding: binding(),
            quota_locked: false,
            suspended: false,
            revoked: false,
            writable: true,
            valid_until: i64::MAX,
            policy: POLICY,
        }
    }

    fn owner(b: Binding) -> Access {
        Access {
            domain_id: Some(b.tenant_id),
            user: (b.owner, b.generation),
            mailbox_actor: (b.owner, b.generation),
            account_id: b.account_id,
            owner: true,
            guest: false,
            impersonated: false,
            agent: false,
        }
    }

    fn upload(bytes: u64) -> Upload<'static> {
        Upload {
            account_id: binding().account_id,
            bytes,
            media_type: Some("application/octet-stream"),
        }
    }

    fn guard() -> BlobUploadRateGuard {
        BlobUploadRateGuard::new(1, 10, &[binding()]).unwrap()
    }

    impl BlobUploadRateGuard {
        fn start(&self, bytes: u64, now: i64) -> Result<UploadPermit<'_>, Denial> {
            self.admit_for(owner(binding()), live(), upload(bytes), now)
        }
    }

    #[test]
    fn roster_and_window_are_bounded_and_cannot_alias() {
        let b = binding();
        for tenant in [-1, 0, 2] {
            assert!(matches!(
                BlobUploadRateGuard::new(tenant, 10, &[b]),
                Err(Denial::Forbidden)
            ));
        }
        for window in [-1, 0, MAX_WINDOW_SECS + 1, i64::MAX] {
            assert!(matches!(
                BlobUploadRateGuard::new(1, window, &[b]),
                Err(Denial::InvalidPolicy)
            ));
        }
        let zero = Binding {
            generation: Generation(0),
            ..b
        };
        let duplicate = Binding {
            generation: Generation(5),
            ..b
        };
        for roster in [&[][..], &[zero], &[b, duplicate]] {
            assert!(matches!(
                BlobUploadRateGuard::new(1, 10, roster),
                Err(Denial::Forbidden)
            ));
        }
        assert!(matches!(
            BlobUploadRateGuard::new(1, 10, &[b; MAX_MAILBOXES_PER_TENANT + 1]),
            Err(Denial::Capacity)
        ));
    }

    #[test]
    fn only_the_direct_owner_can_advance_the_clock() {
        let guard = guard();
        let a = owner(binding());
        let other_actor = (ActorId::new(5).unwrap(), a.user.1);
        let stale = (a.user.0, Generation(5));
        let zero = (a.user.0, Generation(0));
        let other = MailboxId::new(6).unwrap();
        for access in [
            Access {
                domain_id: None,
                ..a
            },
            Access {
                domain_id: Some(2),
                ..a
            },
            Access {
                user: other_actor,
                mailbox_actor: other_actor,
                ..a
            },
            Access {
                mailbox_actor: other_actor,
                ..a
            },
            Access {
                user: stale,
                mailbox_actor: stale,
                ..a
            },
            Access {
                mailbox_actor: stale,
                ..a
            },
            Access {
                user: zero,
                mailbox_actor: zero,
                ..a
            },
            Access {
                account_id: other,
                ..a
            },
            Access { owner: false, ..a },
            Access { guest: true, ..a },
            Access { agent: true, ..a },
            Access {
                impersonated: true,
                ..a
            },
        ] {
            for now in [-1, 50] {
                assert_eq!(
                    guard.admit_for(access, live(), upload(60), now).err(),
                    Some(Denial::Forbidden)
                );
            }
        }
        let wrong = Upload {
            account_id: other,
            ..upload(60)
        };
        assert_eq!(
            guard.admit_for(a, live(), wrong, 50).err(),
            Some(Denial::Forbidden)
        );
        let closed = Live {
            writable: false,
            ..live()
        };
        assert_eq!(
            guard.admit_for(a, closed, upload(60), 50).err(),
            Some(Denial::Forbidden)
        );
        assert!(guard.start(60, 0).is_ok());
    }

    #[test]
    fn foreign_evidence_can_neither_set_nor_read_a_latch() {
        let guard = guard();
        let b = binding();
        for revoked in [false, true] {
            for binding in [
                Binding { tenant_id: 2, ..b },
                Binding {
                    owner: ActorId::new(5).unwrap(),
                    ..b
                },
                Binding {
                    generation: Generation(0),
                    ..b
                },
                Binding {
                    generation: Generation(5),
                    ..b
                },
                Binding {
                    account_id: MailboxId::new(6).unwrap(),
                    ..b
                },
            ] {
                let wrong = Live {
                    binding,
                    revoked: true,
                    ..live()
                };
                assert_eq!(guard.observe(wrong), Err(Denial::Forbidden));
                assert_eq!(
                    guard.admit_for(owner(b), wrong, upload(1), -1).err(),
                    Some(Denial::Forbidden)
                );
            }
            if !revoked {
                assert!(guard.start(1, 0).is_ok());
                assert_eq!(
                    guard.observe(Live {
                        revoked: true,
                        ..live()
                    }),
                    Err(Denial::Revoked)
                );
            }
        }
        assert_eq!(guard.observe(live()), Err(Denial::Revoked));
    }

    #[test]
    fn terminal_evidence_precedes_every_other_check_and_first_reason_wins() {
        let revoked = Live {
            revoked: true,
            ..live()
        };
        let suspended = Live {
            suspended: true,
            ..revoked
        };
        let locked = Live {
            quota_locked: true,
            ..suspended
        };
        for (evidence, reason) in [
            (revoked, Denial::Revoked),
            (suspended, Denial::Suspended),
            (locked, Denial::QuotaLocked),
        ] {
            let guard = guard();
            let invalid = Live {
                writable: false,
                policy: Policy {
                    max_upload_bytes: 0,
                    ..POLICY
                },
                valid_until: 0,
                ..evidence
            };
            let guest = Access {
                guest: true,
                ..owner(binding())
            };
            assert_eq!(
                guard.admit_for(guest, invalid, upload(0), -1).err(),
                Some(reason)
            );
            assert_eq!(guard.observe(locked), Err(reason));
            assert_eq!(guard.observe(revoked), Err(reason));
            assert_eq!(
                guard
                    .admit_for(
                        guest,
                        Live {
                            writable: false,
                            ..live()
                        },
                        upload(1),
                        -1
                    )
                    .err(),
                Some(reason)
            );
            assert_eq!(guard.start(1, 10).err(), Some(reason));
        }
    }

    #[test]
    fn invalid_limits_size_or_clock_cannot_age_charges() {
        let guard = guard();
        let actor = owner(binding());
        assert!(guard.start(60, 1).is_ok());
        for policy in [
            Policy {
                max_upload_bytes: 0,
                ..POLICY
            },
            Policy {
                max_upload_bytes: MAX_UPLOAD_BYTES + 1,
                bytes_per_window: MAX_WINDOW_BYTES,
                ..POLICY
            },
            Policy {
                max_concurrent_uploads: 0,
                ..POLICY
            },
            Policy {
                max_concurrent_uploads: MAX_CONCURRENT_UPLOADS + 1,
                ..POLICY
            },
            Policy {
                bytes_per_window: 0,
                ..POLICY
            },
            Policy {
                bytes_per_window: 59,
                ..POLICY
            },
            Policy {
                bytes_per_window: MAX_WINDOW_BYTES + 1,
                ..POLICY
            },
        ] {
            assert_eq!(
                guard
                    .admit_for(actor, Live { policy, ..live() }, upload(1), 11)
                    .err(),
                Some(Denial::InvalidPolicy)
            );
        }
        for bytes in [0, 61, u64::MAX] {
            assert_eq!(guard.start(bytes, 11).err(), Some(Denial::InvalidSize));
        }
        for now in [-1, 0, i64::MAX - 9, i64::MAX] {
            assert_eq!(guard.start(1, now).err(), Some(Denial::InvalidTime));
        }
        let stale = Live {
            valid_until: 11,
            ..live()
        };
        assert_eq!(
            guard.admit_for(actor, stale, upload(1), 11).err(),
            Some(Denial::InvalidTime)
        );
        assert_eq!(guard.start(41, 2).err(), Some(Denial::ByteLimit));
        assert!(guard.start(40, 2).is_ok());
        assert!(guard.start(60, i64::MAX - 10).is_ok());
    }

    #[test]
    fn only_bare_bounded_media_types_are_accepted_and_errors_are_opaque() {
        let guard = guard();
        let actor = owner(binding());
        let long = "a".repeat(128);
        for value in [
            "",
            "text",
            "/plain",
            "text/",
            "text//plain",
            "*/plain",
            "text/*",
            "text/plain ",
            " text/plain",
            "text/pl ain",
            "text/plain,evil",
            "text/.plain",
            "text/plain\r\nInjected: value",
            "text/plain\t",
            "text/pl\u{c}ain",
            "text/plain; name=private.txt",
            "text/plain;charset=utf-8",
            "text/private@example.test",
            "application/x;blobId=private",
            &format!("{long}/x"),
            &format!("x/{long}"),
        ] {
            let request = Upload {
                media_type: Some(value),
                ..upload(1)
            };
            let denial = guard.admit_for(actor, live(), request, 20).err();
            assert_eq!(format!("{denial:?}"), "Some(InvalidMediaType)");
        }
        for ch in [
            '\0',
            '\u{7f}',
            '\u{85}',
            '\u{034f}',
            '\u{115f}',
            '\u{1160}',
            '\u{3164}',
            '\u{ffa0}',
            '\u{200b}',
            '\u{202e}',
            '\u{fe00}',
            '\u{fe0f}',
            '\u{e0100}',
            '\u{e0fff}',
        ] {
            assert!(!valid_media_type(&format!("text/p{ch}lain")));
        }
        let name = "X".repeat(127);
        for media_type in [
            None,
            Some("Text/PLAIN"),
            Some("application/vnd.example+json"),
            Some(&format!("{name}/{name}")),
        ] {
            let request = Upload {
                media_type,
                ..upload(1)
            };
            assert!(guard.admit_for(actor, live(), request, 0).is_ok());
        }
    }

    #[test]
    fn dropping_a_permit_only_releases_concurrency() {
        let guard = guard();
        let a = guard.start(30, 0).unwrap();
        let b = guard.start(30, 0).unwrap();
        assert_eq!(guard.start(1, 1).err(), Some(Denial::ConcurrentLimit));
        drop(a);
        assert_eq!(guard.start(41, 1).err(), Some(Denial::ByteLimit));
        let c = guard.start(40, 1).unwrap();
        assert_eq!(guard.start(1, 10).err(), Some(Denial::ConcurrentLimit));
        drop(b);
        assert_eq!(guard.start(1, 9).err(), Some(Denial::InvalidTime));
        assert!(guard.start(60, 10).is_ok());
        drop(c);
        assert_eq!(guard.start(1, 10).err(), Some(Denial::ByteLimit));
    }

    #[test]
    fn rolling_window_expires_each_second_separately_and_keeps_denial_watermarks() {
        let guard = guard();
        assert!(guard.start(20, 3).is_ok());
        assert!(guard.start(30, 3).is_ok());
        assert!(guard.start(50, 8).is_ok());
        assert_eq!(guard.start(1, 12).err(), Some(Denial::ByteLimit));
        assert_eq!(guard.start(1, 11).err(), Some(Denial::InvalidTime));
        assert_eq!(guard.start(51, 13).err(), Some(Denial::ByteLimit));
        assert!(guard.start(50, 13).is_ok());
        assert_eq!(guard.start(1, 17).err(), Some(Denial::ByteLimit));
        assert!(guard.start(50, 18).is_ok());
        let state = guard.usage.get(&binding().owner).unwrap().lock().unwrap();
        assert_eq!(state.charges.len(), 2);
        assert_eq!(state.bytes, 100);
    }

    #[test]
    fn tighter_policy_accounts_for_outstanding_work_and_unlock_never_reopens() {
        let guard = guard();
        let permit = guard.start(60, 0).unwrap();
        let tighter = Live {
            policy: Policy {
                max_concurrent_uploads: 1,
                bytes_per_window: 60,
                ..POLICY
            },
            ..live()
        };
        let start = || guard.admit_for(owner(binding()), tighter, upload(1), 1);
        assert_eq!(start().err(), Some(Denial::ConcurrentLimit));
        drop(permit);
        assert_eq!(start().err(), Some(Denial::ByteLimit));
        let permit = guard.start(40, 1).unwrap();
        assert_eq!(
            guard.observe(Live {
                quota_locked: true,
                ..live()
            }),
            Err(Denial::QuotaLocked)
        );
        drop(permit);
        assert_eq!(guard.start(1, 11).err(), Some(Denial::QuotaLocked));
    }

    #[test]
    fn different_owners_have_independent_usage_and_latches() {
        let other = Binding {
            account_id: MailboxId::new(5).unwrap(),
            owner: ActorId::new(6).unwrap(),
            ..binding()
        };
        let guard = BlobUploadRateGuard::new(1, 10, &[binding(), other]).unwrap();
        let _a = guard.start(60, 10).unwrap();
        let _b = guard.start(40, 10).unwrap();
        let request = Upload {
            account_id: other.account_id,
            ..upload(50)
        };
        let start = || {
            guard.admit_for(
                owner(other),
                Live {
                    binding: other,
                    ..live()
                },
                request,
                0,
            )
        };
        let _c = start().unwrap();
        assert_eq!(
            guard.observe(Live {
                suspended: true,
                ..live()
            }),
            Err(Denial::Suspended)
        );
        assert!(start().is_ok());
        assert_eq!(start().err(), Some(Denial::ByteLimit));
    }

    #[test]
    fn owned_mailboxes_share_usage_but_cannot_fence_each_other() {
        let other = Binding {
            account_id: MailboxId::new(5).unwrap(),
            ..binding()
        };
        let guard = BlobUploadRateGuard::new(1, 10, &[binding(), other]).unwrap();
        let request = Upload {
            account_id: other.account_id,
            ..upload(1)
        };
        let start = |now| {
            guard.admit_for(
                owner(other),
                Live {
                    binding: other,
                    ..live()
                },
                request,
                now,
            )
        };
        let first = guard.start(60, 0).unwrap();
        let second = guard.start(40, 0).unwrap();
        assert_eq!(start(1).err(), Some(Denial::ConcurrentLimit));
        drop(first);
        assert_eq!(start(1).err(), Some(Denial::ByteLimit));
        assert_eq!(
            guard.observe(Live {
                revoked: true,
                ..live()
            }),
            Err(Denial::Revoked)
        );
        drop(second);
        assert!(start(10).is_ok());
        assert_eq!(guard.start(1, 10).err(), Some(Denial::Revoked));
    }

    #[test]
    fn simultaneous_attempts_cannot_oversubscribe() {
        let guard = guard();
        std::thread::scope(|scope| {
            // Keep every returned permit alive until all attempts have finished.
            let attempts: Vec<_> = (0..8).map(|_| scope.spawn(|| guard.start(1, 0))).collect();
            let results: Vec<_> = attempts.into_iter().map(|t| t.join().unwrap()).collect();
            assert_eq!(results.iter().filter(|r| r.is_ok()).count(), 2);
            assert_eq!(
                results
                    .iter()
                    .filter(|r| matches!(r, Err(Denial::ConcurrentLimit)))
                    .count(),
                6
            );
        });
        assert!(guard.start(60, 0).is_ok());
        assert!(guard.start(38, 0).is_ok());
        assert_eq!(guard.start(1, 0).err(), Some(Denial::ByteLimit));
    }
}
