//! Owner-only preflight for one strictly decoded RFC 8621 Email/import call.
//! Keep one guard per binding. Replay terminal evidence before reuse and
//! serialize admission with revocation. The writer must recheck the same
//! pins, grants, fences and quota under lock before committing any imports.
#![forbid(unsafe_code)]

pub use crate::email_import_mime_cap_guard::{MAX_BATCH_BYTES, MAX_EMAILS, MAX_SKEW_SECS};
pub use crate::jmap_email_parse_cap_guard::{Binding, Blob};
pub use crate::mailbox_import_quota_guard::MAX_FOLDER_REFS;
use setjoin_authz::principals::{MailboxPrincipal, UserPrincipal};
use setjoin_contracts::ids::{ActorId, Digest, Generation, MailboxId};
use sha2::{digest::CtOutput, Digest as _, Sha256};
use std::collections::HashSet;

// Last Unix second expressible as a four-digit UTCDate.
const MAX_DATE: i64 = 253_402_300_799;

/// Project fresh sealed principals from the same admission for each call.
pub struct Proof {
    domain_id: Option<i64>,
    user: (ActorId, Generation),
    mailbox_actor: (ActorId, Generation),
    account_id: MailboxId,
    owner: bool,
    guest: bool,
    impersonated: bool,
    agent: bool,
}

impl Proof {
    pub fn new(user: &UserPrincipal, mailbox: &MailboxPrincipal) -> Self {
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

    fn require_direct_user(&self, binding: Binding, requested: MailboxId) -> Result<(), Denial> {
        if self.domain_id != Some(binding.tenant_id)
            || self.user != (binding.user_id, binding.generation)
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

#[derive(Clone, Copy)]
pub struct Policy {
    pub tenant_id: i64,
    pub max_emails: usize,
    pub max_batch_bytes: u64,
    /// Zero allows no future timestamps. Older messages have no skew limit.
    pub max_future_skew_secs: u64,
}

impl Policy {
    fn validate(self, tenant_id: i64) -> Result<(), Denial> {
        if self.tenant_id != tenant_id
            || !(1..=MAX_EMAILS).contains(&self.max_emails)
            || !(1..=MAX_BATCH_BYTES).contains(&self.max_batch_bytes)
            || self.max_future_skew_secs > MAX_SKEW_SECS
        {
            return Err(Denial::InvalidPolicy);
        }
        Ok(())
    }
}

/// Independent server observations. Include all known holds, including on
/// destinations, even when revoked or unable to obtain principals or policy.
#[derive(Clone, Copy)]
pub struct Live {
    pub binding: Binding,
    pub legal_hold: bool,
    pub revoked: bool,
    pub writable: bool,
    pub policy: Option<Policy>,
}

/// Current effective destination rights, including inherited protection.
#[derive(Clone, Copy)]
pub struct Folder {
    pub binding: Binding,
    pub folder_id: i64,
    pub may_add_items: bool,
    pub read_only: bool,
    pub legal_hold: bool,
}

#[derive(Clone, Copy)]
pub struct Email<'a> {
    pub creation_id: &'a str,
    /// Decode the original lowercase SHA-256 selector with Digest::from_hex.
    pub blob_id: Digest,
    /// Preserve every mailboxIds key before deduplication.
    pub folder_ids: &'a [i64],
    /// Nonnegative UTCDate in Unix seconds. Omission defaults to admission time.
    pub received_at: Option<i64>,
}

#[derive(Clone, Copy)]
pub struct Request<'a> {
    pub account_id: MailboxId,
    pub emails: &'a [Email<'a>],
}

/// Internal categories only. No selectors, positions or partial results.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Denial {
    Forbidden,
    LegalHold,
    Revoked,
    InvalidClock,
    InvalidPolicy,
    InvalidBatch,
    InvalidReceivedAt,
    BatchTooLarge,
    Overflow,
    Capacity,
}

fn pin(id: Digest) -> CtOutput<Sha256> {
    CtOutput::new(id.0.into())
}

fn validate_batch(emails: &[Email<'_>], policy: Policy, now: i64) -> Result<(), Denial> {
    if !(1..=policy.max_emails).contains(&emails.len()) {
        return Err(Denial::InvalidBatch);
    }
    let mut creations = HashSet::new();
    creations
        .try_reserve(emails.len())
        .map_err(|_| Denial::Capacity)?;
    let mut remaining = MAX_FOLDER_REFS;
    let mut folders = HashSet::new();
    let empty = CtOutput::<Sha256>::new(Sha256::digest([]));
    for email in emails {
        let id = email.creation_id;
        if !(1..=255).contains(&id.len())
            || !id
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_'))
            || !creations.insert(id)
        {
            return Err(Denial::InvalidBatch);
        }
        if let Some(at) = email.received_at {
            if !(0..=MAX_DATE).contains(&at)
                || (at > now && at.abs_diff(now) > policy.max_future_skew_secs)
            {
                return Err(Denial::InvalidReceivedAt);
            }
        }
        let digest = pin(email.blob_id);
        if digest == pin(Digest([0; 32])) || digest == empty {
            return Err(Denial::Forbidden);
        }
        remaining = remaining
            .checked_sub(email.folder_ids.len())
            .ok_or(Denial::InvalidBatch)?;
        folders.clear();
        folders
            .try_reserve(email.folder_ids.len())
            .map_err(|_| Denial::Capacity)?;
        if email.folder_ids.is_empty()
            || email
                .folder_ids
                .iter()
                .any(|&id| id <= 0 || !folders.insert(id))
        {
            return Err(Denial::InvalidBatch);
        }
    }
    Ok(())
}

pub struct Guard {
    binding: Binding,
    terminal: Option<Denial>,
    last_now: i64,
}

impl Guard {
    pub fn new(binding: Binding) -> Result<Self, Denial> {
        if binding.tenant_id <= 0 || binding.generation == Generation(0) {
            return Err(Denial::Forbidden);
        }
        Ok(Self {
            binding,
            terminal: None,
            last_now: 0,
        })
    }

    /// Clockless fence delivery. A later hold also upgrades a prior revocation.
    /// Success alone grants no write authority.
    pub fn observe(&mut self, live: Live) -> Result<(), Denial> {
        if live.binding != self.binding {
            return Err(Denial::Forbidden);
        }
        if live.legal_hold {
            self.terminal = Some(Denial::LegalHold);
        } else if live.revoked && self.terminal.is_none() {
            self.terminal = Some(Denial::Revoked);
        }
        if let Some(reason) = self.terminal {
            return Err(reason);
        }
        if !live.writable {
            return Err(Denial::Forbidden);
        }
        Ok(())
    }

    /// Resolve from one authoritative snapshot. Return None for missing,
    /// inaccessible or ambiguous records. Blob evidence must establish
    /// ownership in the selected account and the measured stored length.
    pub fn admit(
        &mut self,
        proof: &Proof,
        live: Live,
        request: Request<'_>,
        now: i64,
        mut folder: impl FnMut(Binding, i64) -> Option<Folder>,
        mut blob: impl FnMut(Binding, Digest) -> Option<Blob>,
    ) -> Result<(), Denial> {
        self.observe(live)?;
        proof.require_direct_user(self.binding, request.account_id)?;
        if !(self.last_now..=MAX_DATE).contains(&now) {
            return Err(Denial::InvalidClock);
        }
        let policy = live.policy.ok_or(Denial::InvalidPolicy)?;
        policy.validate(self.binding.tenant_id)?;
        validate_batch(request.emails, policy, now)?;

        for &id in request.emails.iter().flat_map(|email| email.folder_ids) {
            let grant = folder(self.binding, id).ok_or(Denial::Forbidden)?;
            if grant.binding != self.binding || grant.folder_id != id {
                return Err(Denial::Forbidden);
            }
            if grant.legal_hold {
                return self.observe(Live {
                    legal_hold: true,
                    ..live
                });
            }
            if grant.read_only || !grant.may_add_items {
                return Err(Denial::Forbidden);
            }
        }

        // Charge repeated blobs per creation. Withhold size diagnostics
        // until every reference has passed its ownership check.
        let mut total = Some(0_u64);
        for email in request.emails {
            let owned = blob(self.binding, email.blob_id).ok_or(Denial::Forbidden)?;
            if owned.binding != self.binding
                || pin(owned.sha256) != pin(email.blob_id)
                || owned.bytes == 0
            {
                return Err(Denial::Forbidden);
            }
            total = total.and_then(|n| n.checked_add(owned.bytes));
        }
        if total.ok_or(Denial::Overflow)? > policy.max_batch_bytes {
            return Err(Denial::BatchTooLarge);
        }
        self.last_now = now;
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use Denial::*;

    const POLICY: Policy = Policy {
        tenant_id: 1,
        max_emails: 2,
        max_batch_bytes: 10,
        max_future_skew_secs: 5,
    };
    const EMAIL: Email<'static> = Email {
        creation_id: "a",
        blob_id: Digest([7; 32]),
        folder_ids: &[11, 12],
        received_at: None,
    };
    const SECOND: Email<'static> = Email {
        creation_id: "b",
        ..EMAIL
    };

    fn binding() -> Binding {
        Binding {
            tenant_id: 1,
            account_id: MailboxId::new(2).unwrap(),
            user_id: ActorId::new(3).unwrap(),
            generation: Generation(4),
        }
    }

    fn foreign() -> [Binding; 4] {
        let b = binding();
        [
            Binding { tenant_id: 9, ..b },
            Binding {
                account_id: MailboxId::new(9).unwrap(),
                ..b
            },
            Binding {
                user_id: ActorId::new(9).unwrap(),
                ..b
            },
            Binding {
                generation: Generation(9),
                ..b
            },
        ]
    }

    fn proof() -> Proof {
        let b = binding();
        Proof {
            domain_id: Some(b.tenant_id),
            user: (b.user_id, b.generation),
            mailbox_actor: (b.user_id, b.generation),
            account_id: b.account_id,
            owner: true,
            guest: false,
            impersonated: false,
            agent: false,
        }
    }

    fn live() -> Live {
        Live {
            binding: binding(),
            legal_hold: false,
            revoked: false,
            writable: true,
            policy: Some(POLICY),
        }
    }

    fn request<'a>(emails: &'a [Email<'a>]) -> Request<'a> {
        Request {
            account_id: binding().account_id,
            emails,
        }
    }

    fn guard() -> Guard {
        Guard::new(binding()).unwrap()
    }

    fn folder(binding: Binding, folder_id: i64) -> Option<Folder> {
        assert!(binding == live().binding);
        Some(Folder {
            binding,
            folder_id,
            may_add_items: true,
            read_only: false,
            legal_hold: false,
        })
    }

    fn blob(binding: Binding, sha256: Digest) -> Option<Blob> {
        assert!(binding == live().binding);
        Some(Blob {
            binding,
            sha256,
            bytes: 5,
        })
    }

    fn preflight(
        g: &mut Guard,
        p: &Proof,
        l: Live,
        r: Request<'_>,
        now: i64,
    ) -> Result<(), Denial> {
        g.admit(
            p,
            l,
            r,
            now,
            |_, _| panic!("folder lookup"),
            |_, _| panic!("blob lookup"),
        )
    }

    #[test]
    fn requires_a_positive_binding_and_same_direct_owner_before_lookups() {
        for b in [
            Binding {
                tenant_id: 0,
                ..binding()
            },
            Binding {
                tenant_id: -1,
                ..binding()
            },
            Binding {
                generation: Generation(0),
                ..binding()
            },
        ] {
            assert!(matches!(Guard::new(b), Err(Forbidden)));
        }
        let other = ActorId::new(9).unwrap();
        let account = MailboxId::new(9).unwrap();
        let r = request(&[EMAIL]);
        for p in [
            Proof {
                domain_id: None,
                ..proof()
            },
            Proof {
                domain_id: Some(9),
                ..proof()
            },
            Proof {
                user: (other, Generation(4)),
                ..proof()
            },
            Proof {
                mailbox_actor: (other, Generation(4)),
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
                account_id: account,
                ..proof()
            },
            Proof {
                owner: false,
                ..proof()
            },
            Proof {
                guest: true,
                ..proof()
            },
            Proof {
                impersonated: true,
                ..proof()
            },
            Proof {
                agent: true,
                ..proof()
            },
        ] {
            assert_eq!(preflight(&mut guard(), &p, live(), r, 0), Err(Forbidden));
        }
        let wrong = Request {
            account_id: account,
            ..r
        };
        assert_eq!(
            preflight(&mut guard(), &proof(), live(), wrong, 0),
            Err(Forbidden)
        );
    }

    #[test]
    fn only_matching_evidence_can_set_or_read_terminal_state() {
        let mut g = guard();
        let closed = Live {
            legal_hold: true,
            revoked: true,
            ..live()
        };
        for binding in foreign() {
            assert_eq!(g.observe(Live { binding, ..closed }), Err(Forbidden));
        }
        assert_eq!(
            g.observe(Live {
                writable: false,
                ..live()
            }),
            Err(Forbidden)
        );
        assert_eq!(g.observe(live()), Ok(()));
        assert_eq!(g.observe(closed), Err(LegalHold));
        for binding in foreign() {
            assert_eq!(g.observe(Live { binding, ..live() }), Err(Forbidden));
        }
        assert_eq!(g.observe(live()), Err(LegalHold));
    }

    #[test]
    fn hold_wins_even_with_revocation_bad_actor_clock_and_missing_policy() {
        for (legal_hold, revoked, reason) in [
            (false, true, Revoked),
            (true, false, LegalHold),
            (true, true, LegalHold),
        ] {
            let mut g = guard();
            let l = Live {
                legal_hold,
                revoked,
                writable: false,
                policy: None,
                ..live()
            };
            let guest = Proof {
                guest: true,
                ..proof()
            };
            assert_eq!(preflight(&mut g, &guest, l, request(&[]), -1), Err(reason));
            assert_eq!(
                preflight(&mut g, &proof(), live(), request(&[EMAIL]), i64::MAX),
                Err(reason)
            );
            assert_eq!(
                g.observe(Live {
                    legal_hold: true,
                    ..live()
                }),
                Err(LegalHold)
            );
            assert_eq!(
                g.observe(Live {
                    revoked: true,
                    ..live()
                }),
                Err(LegalHold)
            );
        }
    }

    #[test]
    fn clock_floor_advances_only_on_success_and_policy_never_clamps() {
        let mut g = guard();
        let r = request(&[EMAIL]);
        assert_eq!(g.admit(&proof(), live(), r, 0, folder, blob), Ok(()));
        for now in [i64::MIN, -1, MAX_DATE + 1, i64::MAX] {
            assert_eq!(
                preflight(&mut g, &proof(), live(), r, now),
                Err(InvalidClock)
            );
        }
        for policy in [
            None,
            Some(Policy {
                tenant_id: 2,
                ..POLICY
            }),
            Some(Policy {
                max_emails: 0,
                ..POLICY
            }),
            Some(Policy {
                max_emails: MAX_EMAILS + 1,
                ..POLICY
            }),
            Some(Policy {
                max_batch_bytes: 0,
                ..POLICY
            }),
            Some(Policy {
                max_batch_bytes: MAX_BATCH_BYTES + 1,
                ..POLICY
            }),
            Some(Policy {
                max_future_skew_secs: MAX_SKEW_SECS + 1,
                ..POLICY
            }),
        ] {
            let l = Live { policy, ..live() };
            assert_eq!(
                preflight(&mut g, &proof(), l, r, MAX_DATE),
                Err(InvalidPolicy)
            );
        }
        assert_eq!(g.admit(&proof(), live(), r, 1, folder, blob), Ok(()));
        assert_eq!(preflight(&mut g, &proof(), live(), r, 0), Err(InvalidClock));
        assert_eq!(g.admit(&proof(), live(), r, 1, folder, blob), Ok(()));
    }

    #[test]
    fn skew_is_future_only_inclusive_and_bounded_by_utc_date() {
        let dated = |at| Email {
            received_at: Some(at),
            ..EMAIL
        };
        for at in [0, 100, 105, MAX_DATE] {
            let now = if at == MAX_DATE { MAX_DATE } else { 100 };
            assert_eq!(
                guard().admit(&proof(), live(), request(&[dated(at)]), now, folder, blob),
                Ok(())
            );
        }
        for (now, at) in [
            (100, -1),
            (100, 106),
            (MAX_DATE, MAX_DATE + 1),
            (MAX_DATE, i64::MAX),
        ] {
            let emails = [SECOND, dated(at)];
            assert_eq!(
                preflight(&mut guard(), &proof(), live(), request(&emails), now),
                Err(InvalidReceivedAt)
            );
        }
        let strict = Live {
            policy: Some(Policy {
                max_future_skew_secs: 0,
                ..POLICY
            }),
            ..live()
        };
        assert_eq!(
            guard().admit(&proof(), strict, request(&[dated(0)]), 0, folder, blob),
            Ok(())
        );
        assert_eq!(
            preflight(&mut guard(), &proof(), strict, request(&[dated(1)]), 0),
            Err(InvalidReceivedAt)
        );
    }

    #[test]
    fn checks_entire_batch_before_lookups() {
        let check =
            |emails: &[Email<'_>]| preflight(&mut guard(), &proof(), live(), request(emails), 0);
        assert_eq!(check(&[]), Err(InvalidBatch));
        assert_eq!(
            check(&[
                EMAIL,
                SECOND,
                Email {
                    creation_id: "c",
                    ..EMAIL
                }
            ]),
            Err(InvalidBatch)
        );
        for bad in [
            EMAIL,
            Email {
                creation_id: "",
                ..SECOND
            },
            Email {
                creation_id: "b\u{c}",
                ..SECOND
            },
            Email {
                creation_id: &"a".repeat(256),
                ..SECOND
            },
            Email {
                folder_ids: &[],
                ..SECOND
            },
            Email {
                folder_ids: &[0],
                ..SECOND
            },
            Email {
                folder_ids: &[1, 1],
                ..SECOND
            },
        ] {
            assert_eq!(check(&[EMAIL, bad]), Err(InvalidBatch));
        }
        let ids: Vec<_> = (1..=MAX_FOLDER_REFS as i64).collect();
        let full = Email {
            folder_ids: &ids,
            ..SECOND
        };
        assert_eq!(check(&[EMAIL, full]), Err(InvalidBatch));
        for blob_id in [Digest([0; 32]), Digest(Sha256::digest([]).into())] {
            assert_eq!(check(&[EMAIL, Email { blob_id, ..SECOND }]), Err(Forbidden));
        }
    }

    #[test]
    fn only_a_matching_held_destination_closes_the_guard() {
        let r = request(&[EMAIL]);
        let mut g = guard();
        let held = Folder {
            legal_hold: true,
            read_only: true,
            ..folder(binding(), 12).unwrap()
        };
        let mut check = |second| {
            g.admit(
                &proof(),
                live(),
                r,
                10,
                |b, id| if id == 12 { second } else { folder(b, id) },
                |_, _| panic!("blob lookup"),
            )
        };
        for binding in foreign() {
            assert_eq!(check(Some(Folder { binding, ..held })), Err(Forbidden));
        }
        assert_eq!(
            check(Some(Folder {
                folder_id: 13,
                ..held
            })),
            Err(Forbidden)
        );
        assert_eq!(check(None), Err(Forbidden));
        assert_eq!(
            check(Some(Folder {
                legal_hold: false,
                ..held
            })),
            Err(Forbidden)
        );
        assert_eq!(
            check(Some(Folder {
                may_add_items: false,
                ..folder(binding(), 12).unwrap()
            })),
            Err(Forbidden)
        );
        assert_eq!(check(Some(held)), Err(LegalHold));
        assert_eq!(g.observe(live()), Err(LegalHold));
        assert_eq!(g.last_now, 0);
    }

    #[test]
    fn blobs_require_the_exact_owner_generation_digest_and_positive_length() {
        let r = request(&[EMAIL]);
        let owned = blob(binding(), EMAIL.blob_id).unwrap();
        let mut g = guard();
        let mut check = |evidence| g.admit(&proof(), live(), r, 10, folder, |_, _| evidence);
        for binding in foreign() {
            assert_eq!(check(Some(Blob { binding, ..owned })), Err(Forbidden));
        }
        for evidence in [
            None,
            Some(Blob {
                sha256: Digest([0; 32]),
                ..owned
            }),
            Some(Blob {
                sha256: Digest([8; 32]),
                ..owned
            }),
            Some(Blob { bytes: 0, ..owned }),
        ] {
            assert_eq!(check(evidence), Err(Forbidden));
        }
        assert_eq!(g.admit(&proof(), live(), r, 0, folder, blob), Ok(()));
    }

    #[test]
    fn accepts_the_inclusive_resource_ceilings() {
        let policy = Policy {
            tenant_id: binding().tenant_id,
            max_emails: MAX_EMAILS,
            max_batch_bytes: MAX_BATCH_BYTES,
            max_future_skew_secs: MAX_SKEW_SECS,
        };
        let ids: Vec<_> = (0..MAX_EMAILS).map(|n| n.to_string()).collect();
        let emails: Vec<_> = ids
            .iter()
            .map(|id| Email {
                creation_id: id,
                received_at: Some(i64::try_from(MAX_SKEW_SECS).unwrap()),
                ..EMAIL
            })
            .collect();
        let l = Live {
            policy: Some(policy),
            ..live()
        };
        assert_eq!(
            guard().admit(
                &proof(),
                l,
                request(&emails),
                0,
                folder,
                |binding, sha256| {
                    Some(Blob {
                        binding,
                        sha256,
                        bytes: crate::email_set_batch_cap_guard::MAX_MIME_BYTES,
                    })
                }
            ),
            Ok(())
        );
    }

    #[test]
    fn charges_each_creation_and_withholds_size_errors_until_authorized() {
        let mut g = guard();
        let r = request(&[EMAIL, SECOND]);
        assert_eq!(g.admit(&proof(), live(), r, 1, folder, blob), Ok(()));
        let smaller = Live {
            policy: Some(Policy {
                max_batch_bytes: 9,
                ..POLICY
            }),
            ..live()
        };
        assert_eq!(
            g.admit(&proof(), smaller, r, 2, folder, blob),
            Err(BatchTooLarge)
        );

        let different = Email {
            blob_id: Digest([8; 32]),
            ..SECOND
        };
        let batch = [EMAIL, different];
        for (second, reason) in [(None, Forbidden), (Some(1), Overflow)] {
            let result = g.admit(
                &proof(),
                live(),
                request(&batch),
                2,
                folder,
                |binding, sha256| {
                    let bytes = if sha256 == EMAIL.blob_id {
                        u64::MAX
                    } else {
                        second?
                    };
                    Some(Blob {
                        binding,
                        sha256,
                        bytes,
                    })
                },
            );
            assert_eq!(result, Err(reason));
        }
        assert_eq!(g.last_now, 1);
    }
}
