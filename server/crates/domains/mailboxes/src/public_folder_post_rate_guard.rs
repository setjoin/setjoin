//! Public Folder post admission. Keep one guard per server-issued binding
//! across retries and one rate table per tenant across actors and generations.
//! Start empty only with known zero usage. Restore fences before reuse of a
//! binding. Serialize the check and write with ACL and lifecycle changes.
//! Durable enforcement belongs in the reducer. A successful check spends one
//! post even if delivery fails.
#![forbid(unsafe_code)]

use crate::folder_acl_inherit_guard as acl;
pub use crate::public_folder_acl_depth_guard::{Binding, FolderAcl, Principal, MAX_DEPTH};
use setjoin_authz::principals::UserPrincipal;
use setjoin_contracts::ids::{ActorId, Generation};
use std::collections::{HashMap, VecDeque};

pub const MAX_FOLDERS_PER_TENANT: usize = 1_024;
pub const MAX_POSTS_PER_WINDOW: usize = 1_024;
pub const MAX_WINDOW_SECONDS: i64 = 86_400;
pub const MAX_ITEM_BYTES: u64 = 64 * 1024 * 1024;
const MAX_TIME: i64 = 253_402_300_799; // Last Unix second of year 9999.

/// Live tenant limits for the target. All numeric limits are positive and
/// inclusive. The root counts as one level.
#[derive(Clone, Copy)]
pub struct Policy {
    pub tenant_id: i64,
    pub allow_anonymous: bool,
    pub allow_guests: bool,
    pub max_depth: usize,
    pub max_item_bytes: u64,
    pub max_posts: usize,
    /// Change the duration only after the folder's previous charges expire.
    pub window_seconds: i64,
}

impl Policy {
    fn validate(self, tenant: i64) -> Result<(), Denial> {
        if self.tenant_id != tenant {
            return Err(Denial::Forbidden);
        }
        if !(1..=MAX_DEPTH).contains(&self.max_depth)
            || !(1..=MAX_ITEM_BYTES).contains(&self.max_item_bytes)
            || !(1..=MAX_POSTS_PER_WINDOW).contains(&self.max_posts)
            || !(1..=MAX_WINDOW_SECONDS).contains(&self.window_seconds)
        {
            return Err(Denial::InvalidPolicy);
        }
        Ok(())
    }
}

/// Server-measured components of the complete item, counted exactly once.
/// An empty item still consumes one post.
/// Anonymous presentation still requires a verified posting principal.
#[derive(Clone, Copy)]
pub struct Post {
    pub anonymous: bool,
    pub message_bytes: u64,
    pub attachment_bytes: u64,
}

#[derive(Clone, Copy, Eq, PartialEq)]
pub enum State {
    /// Directory confirms an active actor and folder for this binding.
    Active,
    Quarantined,
    Revoked,
    Unavailable,
}

/// Supply known fences even on partial reads. Use None for unknown flags,
/// missing policy or an unverified owner. Resolve the root independently of
/// the complete, current root-to-target path and expand groups to individuals.
#[derive(Clone, Copy)]
pub struct Live<'a> {
    pub binding: Binding,
    pub state: State,
    pub legal_hold: Option<bool>,
    pub locked: Option<bool>,
    pub policy: Option<Policy>,
    pub active_owner: Option<Principal>,
    pub root_id: i64,
    pub path: &'a [FolderAcl<'a>],
}

/// Fixed internal reasons only. Return a uniform refusal to untrusted callers.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Denial {
    Forbidden,
    LegalHold,
    Locked,
    Revoked,
    Unavailable,
    InvalidTime,
    InvalidPolicy,
    DepthExceeded,
    Overflow,
    ItemLimit,
    RateLimit,
    Capacity,
}

struct Access {
    actor: ActorId,
    generation: Generation,
    domain: Option<i64>,
    guest: bool,
    impersonated: bool,
    agent: bool,
}

impl Access {
    fn require_direct_user(&self, binding: Binding, policy: Policy) -> Result<(), Denial> {
        if self.domain != Some(binding.target.tenant_id)
            || self.actor != binding.actor
            || self.generation != binding.generation
            || self.impersonated
            || self.agent
            || (self.guest && !policy.allow_guests)
        {
            return Err(Denial::Forbidden);
        }
        Ok(())
    }
}

impl Live<'_> {
    fn require_create_items(&self, max_depth: usize) -> Result<(), Denial> {
        if self.path.len() > max_depth {
            return Err(Denial::DepthExceeded);
        }
        let root = self.path.first().ok_or(Denial::Forbidden)?;
        if root.folder.folder_id != self.root_id {
            return Err(Denial::Forbidden);
        }
        // Public folders require an uncontested direct owner Admin ACE at
        // every level, regardless of the ordinary folder's system flag.
        let mut rows = [*root; MAX_DEPTH];
        let path = rows
            .get_mut(..self.path.len())
            .ok_or(Denial::DepthExceeded)?;
        for (row, source) in path.iter_mut().zip(self.path) {
            *row = FolderAcl {
                system: true,
                ..*source
            };
        }
        let scope = acl::Scope {
            target: self.binding.target,
            owner: self.active_owner.ok_or(Denial::Forbidden)?,
        };
        let actor = Principal {
            tenant_id: scope.target.tenant_id,
            actor_id: self.binding.actor.get(),
        };
        acl::evaluate(scope, path, actor, acl::Right::CreateItems).map_err(|_| Denial::Forbidden)
    }
}

pub struct Guard {
    binding: Binding,
    terminal: Option<Denial>,
}

impl Guard {
    pub fn new(binding: Binding) -> Result<Self, Denial> {
        if binding.target.tenant_id <= 0
            || binding.target.mailbox_id <= 0
            || binding.target.folder_id <= 0
            || binding.generation == Generation(0)
        {
            return Err(Denial::Forbidden);
        }
        Ok(Self {
            binding,
            terminal: None,
        })
    }

    /// Matching positive evidence is permanent for this generation. A stronger
    /// fence can supersede an earlier one. Success conveys no posting rights.
    pub fn observe(&mut self, live: &Live<'_>) -> Result<(), Denial> {
        if live.binding != self.binding {
            return Err(Denial::Forbidden);
        }
        self.terminal = match self.terminal {
            Some(Denial::LegalHold) => Some(Denial::LegalHold),
            _ if live.legal_hold == Some(true) => Some(Denial::LegalHold),
            Some(Denial::Locked) => Some(Denial::Locked),
            _ if live.locked == Some(true) => Some(Denial::Locked),
            _ if live.state == State::Revoked => Some(Denial::Revoked),
            prior => prior,
        };
        self.terminal.map_or(Ok(()), Err)
    }

    /// Use trusted Unix seconds, a fresh sealed user and the same snapshot
    /// used to resolve this post. Folder Admin alone grants no content rights.
    pub fn evaluate(
        &mut self,
        user: &UserPrincipal,
        live: &Live<'_>,
        post: Post,
        now: i64,
        rates: &mut TenantRates,
    ) -> Result<(), Denial> {
        self.check(live, post, now, rates, || Access {
            actor: user.user(),
            generation: user.generation(),
            domain: user.domain_id(),
            guest: user.is_guest(),
            impersonated: user.impersonator().is_some(),
            agent: user.agent_grant_id().is_some(),
        })
    }

    fn check(
        &mut self,
        live: &Live<'_>,
        post: Post,
        now: i64,
        rates: &mut TenantRates,
        access: impl FnOnce() -> Access,
    ) -> Result<(), Denial> {
        self.observe(live)?;
        let target = self.binding.target;
        if rates.tenant_id != target.tenant_id {
            return Err(Denial::Forbidden);
        }
        if !(0..=MAX_TIME).contains(&now) || now < rates.last_now {
            return Err(Denial::InvalidTime);
        }
        if live.state != State::Active
            || live.legal_hold != Some(false)
            || live.locked != Some(false)
        {
            return Err(Denial::Unavailable);
        }
        let policy = live.policy.ok_or(Denial::InvalidPolicy)?;
        policy.validate(target.tenant_id)?;
        access().require_direct_user(self.binding, policy)?;
        if post.anonymous && !policy.allow_anonymous {
            return Err(Denial::Forbidden);
        }
        let bytes = post
            .message_bytes
            .checked_add(post.attachment_bytes)
            .ok_or(Denial::Overflow)?;
        if bytes > policy.max_item_bytes {
            return Err(Denial::ItemLimit);
        }
        live.require_create_items(policy.max_depth)?;
        rates.charge(target.folder_id, policy, now)
    }
}

struct Bucket {
    window_seconds: i64,
    expiries: VecDeque<i64>,
}

impl Bucket {
    fn expired(&self, now: i64) -> bool {
        self.expiries.back().is_none_or(|end| *end <= now)
    }

    fn charge(&mut self, policy: Policy, now: i64, end: i64) -> Result<(), Denial> {
        // A shorter window must never discard live charges. Change duration
        // only after the previous window drains. Count changes apply at once.
        if self.window_seconds != policy.window_seconds && !self.expired(now) {
            return Err(Denial::InvalidPolicy);
        }
        let expired = self.expiries.partition_point(|expiry| *expiry <= now);
        let count = self
            .expiries
            .len()
            .checked_sub(expired)
            .ok_or(Denial::Overflow)?;
        if count >= policy.max_posts {
            return Err(Denial::RateLimit);
        }
        if expired == 0 {
            self.expiries.try_reserve(1).map_err(|_| Denial::Capacity)?;
        }
        for _ in 0..expired {
            self.expiries.pop_front();
        }
        self.expiries.push_back(end);
        self.window_seconds = policy.window_seconds;
        Ok(())
    }
}

/// Rolling window (now - window_seconds, now]. Only admitted posts advance
/// the tenant clock. Idle slots are reclaimed on demand, never by evicting
/// live charges or removing a binding's independent terminal evidence.
pub struct TenantRates {
    tenant_id: i64,
    last_now: i64,
    buckets: HashMap<i64, Bucket>,
}

impl TenantRates {
    pub fn new(tenant_id: i64) -> Result<Self, Denial> {
        if tenant_id <= 0 {
            return Err(Denial::Forbidden);
        }
        Ok(Self {
            tenant_id,
            last_now: 0,
            buckets: HashMap::new(),
        })
    }

    fn charge(&mut self, folder_id: i64, policy: Policy, now: i64) -> Result<(), Denial> {
        let end = now
            .checked_add(policy.window_seconds)
            .ok_or(Denial::InvalidTime)?;
        if let Some(bucket) = self.buckets.get_mut(&folder_id) {
            bucket.charge(policy, now, end)?;
        } else {
            let full = self.buckets.len() >= MAX_FOLDERS_PER_TENANT;
            if full && !self.buckets.values().any(|bucket| bucket.expired(now)) {
                return Err(Denial::Capacity);
            }
            // Complete fallible work before reclaiming slots. On failure the
            // previous clock still applies and those posts may still count.
            self.buckets.try_reserve(1).map_err(|_| Denial::Capacity)?;
            let mut bucket = Bucket {
                window_seconds: policy.window_seconds,
                expiries: VecDeque::new(),
            };
            bucket.charge(policy, now, end)?;
            if full {
                self.buckets.retain(|_, bucket| !bucket.expired(now));
            }
            self.buckets.insert(folder_id, bucket);
        }
        self.last_now = now;
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use acl::{Ace, Effect, Folder, Right};
    use Denial::*;

    const TARGET: Folder = Folder {
        tenant_id: 7,
        mailbox_id: 8,
        folder_id: 9,
    };
    const OWNER: Principal = Principal {
        tenant_id: 7,
        actor_id: 10,
    };
    const ADMIN: Ace = Ace {
        principal: OWNER,
        right: Right::Admin,
        effect: Effect::Allow,
        inheritable: false,
    };
    const CREATE: Ace = Ace {
        principal: Principal {
            actor_id: 11,
            ..OWNER
        },
        right: Right::CreateItems,
        inheritable: true,
        ..ADMIN
    };
    const OTHER: Ace = Ace {
        principal: Principal {
            actor_id: 12,
            ..OWNER
        },
        ..CREATE
    };
    const ROOT: FolderAcl<'static> = FolderAcl {
        folder: Folder {
            folder_id: 1,
            ..TARGET
        },
        parent_id: None,
        system: false,
        entries: &[ADMIN, CREATE, OTHER],
    };
    const LEAF: FolderAcl<'static> = FolderAcl {
        folder: TARGET,
        parent_id: Some(1),
        entries: &[ADMIN],
        ..ROOT
    };
    const POLICY: Policy = Policy {
        tenant_id: 7,
        allow_anonymous: false,
        allow_guests: false,
        max_depth: 2,
        max_item_bytes: 100,
        max_posts: 2,
        window_seconds: 10,
    };
    const POST: Post = Post {
        anonymous: false,
        message_bytes: 90,
        attachment_bytes: 10,
    };

    fn live() -> Live<'static> {
        Live {
            binding: Binding {
                target: TARGET,
                actor: ActorId::new(11).unwrap(),
                generation: Generation(3),
            },
            state: State::Active,
            legal_hold: Some(false),
            locked: Some(false),
            policy: Some(POLICY),
            active_owner: Some(OWNER),
            root_id: 1,
            path: &[ROOT, LEAF],
        }
    }

    fn access() -> Access {
        let binding = live().binding;
        Access {
            actor: binding.actor,
            generation: binding.generation,
            domain: Some(TARGET.tenant_id),
            guest: false,
            impersonated: false,
            agent: false,
        }
    }

    fn setup() -> (Guard, TenantRates) {
        (
            Guard::new(live().binding).unwrap(),
            TenantRates::new(7).unwrap(),
        )
    }

    #[test]
    fn invalid_and_foreign_bindings_cannot_set_or_read_fences() {
        let binding = live().binding;
        for target in [
            Folder {
                tenant_id: 0,
                ..TARGET
            },
            Folder {
                mailbox_id: -1,
                ..TARGET
            },
            Folder {
                folder_id: 0,
                ..TARGET
            },
        ] {
            assert!(matches!(
                Guard::new(Binding { target, ..binding }),
                Err(Forbidden)
            ));
        }
        assert!(matches!(
            Guard::new(Binding {
                generation: Generation(0),
                ..binding
            }),
            Err(Forbidden)
        ));
        assert!(matches!(TenantRates::new(0), Err(Forbidden)));
        for foreign in [
            Binding {
                target: Folder {
                    tenant_id: 6,
                    ..TARGET
                },
                ..binding
            },
            Binding {
                target: Folder {
                    mailbox_id: 6,
                    ..TARGET
                },
                ..binding
            },
            Binding {
                target: ROOT.folder,
                ..binding
            },
            Binding {
                actor: ActorId::new(12).unwrap(),
                ..binding
            },
            Binding {
                generation: Generation(4),
                ..binding
            },
        ] {
            let (mut guard, mut rates) = setup();
            let wrong = Live {
                binding: foreign,
                legal_hold: Some(true),
                ..live()
            };
            assert_eq!(guard.observe(&wrong), Err(Forbidden));
            assert_eq!(guard.check(&live(), POST, 0, &mut rates, access), Ok(()));
            assert_eq!(
                guard.observe(&Live {
                    state: State::Revoked,
                    ..live()
                }),
                Err(Revoked)
            );
            assert_eq!(guard.observe(&wrong), Err(Forbidden));
            assert_eq!(guard.observe(&live()), Err(Revoked));
        }
    }

    #[test]
    fn fences_precede_authorization_clock_and_partial_reads_and_only_strengthen() {
        let revoked = Live {
            state: State::Revoked,
            locked: None,
            legal_hold: None,
            policy: None,
            path: &[],
            ..live()
        };
        let locked = Live {
            locked: Some(true),
            ..revoked
        };
        let held = Live {
            legal_hold: Some(true),
            ..locked
        };
        let (mut guard, mut rates) = setup();
        for (row, expected) in [(revoked, Revoked), (locked, Locked), (held, LegalHold)] {
            let mut fresh = Guard::new(row.binding).unwrap();
            assert_eq!(
                fresh.check(&row, POST, -1, &mut rates, || panic!(
                    "unexpected authorization"
                )),
                Err(expected)
            );
            assert_eq!(
                fresh.check(&live(), POST, 1, &mut rates, access),
                Err(expected)
            );
            assert_eq!(guard.observe(&row), Err(expected));
            assert_eq!(
                guard.check(&live(), POST, i64::MAX, &mut rates, access),
                Err(expected)
            );
        }
        assert_eq!(guard.observe(&revoked), Err(LegalHold));
        assert!(rates.buckets.is_empty());
    }

    #[test]
    fn incomplete_or_quarantined_evidence_is_transient() {
        let (mut guard, mut rates) = setup();
        for row in [
            Live {
                state: State::Quarantined,
                ..live()
            },
            Live {
                state: State::Unavailable,
                ..live()
            },
            Live {
                locked: None,
                ..live()
            },
            Live {
                legal_hold: None,
                ..live()
            },
        ] {
            assert_eq!(
                guard.check(&row, POST, 5, &mut rates, access),
                Err(Unavailable)
            );
        }
        assert_eq!(guard.check(&live(), POST, 0, &mut rates, access), Ok(()));
    }

    #[test]
    fn direct_identity_and_tenant_must_match_even_with_permissive_policy() {
        let (mut guard, mut rates) = setup();
        let row = Live {
            policy: Some(Policy {
                allow_guests: true,
                allow_anonymous: true,
                ..POLICY
            }),
            ..live()
        };
        for invalid in [
            Access {
                domain: None,
                ..access()
            },
            Access {
                domain: Some(6),
                ..access()
            },
            Access {
                actor: ActorId::new(12).unwrap(),
                ..access()
            },
            Access {
                generation: Generation(0),
                ..access()
            },
            Access {
                generation: Generation(4),
                ..access()
            },
            Access {
                agent: true,
                ..access()
            },
            Access {
                impersonated: true,
                ..access()
            },
        ] {
            assert_eq!(
                guard.check(&row, POST, 2, &mut rates, || invalid),
                Err(Forbidden)
            );
        }
        let mut foreign = TenantRates::new(6).unwrap();
        assert_eq!(
            guard.check(&row, POST, 2, &mut foreign, access),
            Err(Forbidden)
        );
        let wrong = Live {
            policy: Some(Policy {
                tenant_id: 6,
                ..POLICY
            }),
            ..row
        };
        assert_eq!(
            guard.check(&wrong, POST, 2, &mut rates, access),
            Err(Forbidden)
        );
        assert!(foreign.buckets.is_empty() && rates.buckets.is_empty());
    }

    #[test]
    fn guest_and_anonymous_permissions_are_independent_and_both_required() {
        for allow_guests in [false, true] {
            for allow_anonymous in [false, true] {
                let row = Live {
                    policy: Some(Policy {
                        allow_guests,
                        allow_anonymous,
                        ..POLICY
                    }),
                    ..live()
                };
                for guest in [false, true] {
                    for anonymous in [false, true] {
                        let (mut guard, mut rates) = setup();
                        let result =
                            guard.check(&row, Post { anonymous, ..POST }, 1, &mut rates, || {
                                Access { guest, ..access() }
                            });
                        if (guest && !allow_guests) || (anonymous && !allow_anonymous) {
                            assert_eq!(result, Err(Forbidden));
                            assert!(rates.buckets.is_empty());
                        } else {
                            assert_eq!(result, Ok(()));
                        }
                    }
                }
            }
        }
    }

    #[test]
    fn require_complete_path_and_uncontested_create_items_within_depth() {
        let (mut guard, mut rates) = setup();
        let shallow = Live {
            policy: Some(Policy {
                max_depth: 1,
                ..POLICY
            }),
            ..live()
        };
        assert_eq!(
            guard.check(&shallow, POST, 1, &mut rates, access),
            Err(DepthExceeded)
        );
        let deny = Ace {
            effect: Effect::Deny,
            ..CREATE
        };
        let denied = [ADMIN, deny];
        let admin_only = [
            ADMIN,
            Ace {
                right: Right::Admin,
                ..CREATE
            },
        ];
        for row in [
            Live {
                path: &[],
                ..live()
            },
            Live {
                root_id: 2,
                ..live()
            },
            Live {
                active_owner: None,
                ..live()
            },
            Live {
                path: &[
                    ROOT,
                    FolderAcl {
                        parent_id: None,
                        ..LEAF
                    },
                ],
                ..live()
            },
            Live {
                path: &[
                    ROOT,
                    FolderAcl {
                        entries: &[],
                        ..LEAF
                    },
                ],
                ..live()
            },
            Live {
                path: &[
                    ROOT,
                    FolderAcl {
                        entries: &denied,
                        ..LEAF
                    },
                ],
                ..live()
            },
            Live {
                path: &[
                    FolderAcl {
                        entries: &admin_only,
                        ..ROOT
                    },
                    LEAF,
                ],
                ..live()
            },
        ] {
            assert_eq!(
                guard.check(&row, POST, 2, &mut rates, access),
                Err(Forbidden)
            );
        }
        assert_eq!(guard.check(&live(), POST, 1, &mut rates, access), Ok(()));
    }

    #[test]
    fn policy_and_clock_errors_cannot_expire_history_or_poison_time() {
        let (mut guard, mut rates) = setup();
        assert_eq!(guard.check(&live(), POST, 5, &mut rates, access), Ok(()));
        for policy in [
            Policy {
                max_depth: 0,
                ..POLICY
            },
            Policy {
                max_depth: MAX_DEPTH + 1,
                ..POLICY
            },
            Policy {
                max_posts: 0,
                ..POLICY
            },
            Policy {
                max_posts: MAX_POSTS_PER_WINDOW + 1,
                ..POLICY
            },
            Policy {
                window_seconds: 0,
                ..POLICY
            },
            Policy {
                window_seconds: MAX_WINDOW_SECONDS + 1,
                ..POLICY
            },
            Policy {
                max_item_bytes: 0,
                ..POLICY
            },
            Policy {
                max_item_bytes: MAX_ITEM_BYTES + 1,
                ..POLICY
            },
        ] {
            let row = Live {
                policy: Some(policy),
                ..live()
            };
            assert_eq!(
                guard.check(&row, POST, MAX_TIME, &mut rates, access),
                Err(InvalidPolicy)
            );
        }
        let missing = Live {
            policy: None,
            ..live()
        };
        assert_eq!(
            guard.check(&missing, POST, 20, &mut rates, access),
            Err(InvalidPolicy)
        );
        for now in [-1, 4, MAX_TIME + 1, i64::MAX] {
            assert_eq!(
                guard.check(&live(), POST, now, &mut rates, access),
                Err(InvalidTime)
            );
        }
        assert_eq!(rates.last_now, 5);
        assert_eq!(guard.check(&live(), POST, 5, &mut rates, access), Ok(()));
        assert_eq!(
            guard.check(&live(), POST, 5, &mut rates, access),
            Err(RateLimit)
        );
    }

    #[test]
    fn item_total_is_checked_before_debit_and_empty_posts_still_count() {
        let (mut guard, mut rates) = setup();
        for (attachment_bytes, reason) in [(11, ItemLimit), (u64::MAX, Overflow)] {
            let post = Post {
                attachment_bytes,
                ..POST
            };
            assert_eq!(
                guard.check(&live(), post, 100, &mut rates, access),
                Err(reason)
            );
        }
        let empty = Post {
            message_bytes: 0,
            attachment_bytes: 0,
            ..POST
        };
        assert_eq!(guard.check(&live(), POST, 0, &mut rates, access), Ok(()));
        assert_eq!(guard.check(&live(), empty, 0, &mut rates, access), Ok(()));
        assert_eq!(
            guard.check(&live(), empty, 0, &mut rates, access),
            Err(RateLimit)
        );
    }

    #[test]
    fn rolling_limit_is_shared_across_actors_and_generations() {
        let (mut guard, mut rates) = setup();
        let mut other = live();
        other.binding.actor = ActorId::new(12).unwrap();
        other.binding.generation = Generation(4);
        let mut second = Guard::new(other.binding).unwrap();
        let other_user = || Access {
            actor: other.binding.actor,
            generation: other.binding.generation,
            ..access()
        };
        assert_eq!(guard.check(&live(), POST, 0, &mut rates, access), Ok(()));
        assert_eq!(
            second.check(&other, POST, 9, &mut rates, other_user),
            Ok(())
        );
        assert_eq!(
            guard.check(&live(), POST, 9, &mut rates, access),
            Err(RateLimit)
        );
        assert_eq!(guard.check(&live(), POST, 10, &mut rates, access), Ok(()));
        assert_eq!(
            second.check(&other, POST, 18, &mut rates, other_user),
            Err(RateLimit)
        );
        assert_eq!(
            second.check(&other, POST, 19, &mut rates, other_user),
            Ok(())
        );
    }

    #[test]
    fn changing_limits_cannot_reset_active_history() {
        let (mut guard, mut rates) = setup();
        let changed = Live {
            policy: Some(Policy {
                window_seconds: 1,
                ..POLICY
            }),
            ..live()
        };
        let tight = Live {
            policy: Some(Policy {
                max_posts: 1,
                ..POLICY
            }),
            ..live()
        };
        assert_eq!(guard.check(&live(), POST, 1, &mut rates, access), Ok(()));
        assert_eq!(
            guard.check(&changed, POST, 10, &mut rates, access),
            Err(InvalidPolicy)
        );
        assert_eq!(
            guard.check(&tight, POST, 2, &mut rates, access),
            Err(RateLimit)
        );
        assert_eq!(guard.check(&changed, POST, 11, &mut rates, access), Ok(()));
    }

    #[test]
    fn full_tenant_reclaims_only_expired_folders_at_the_exact_boundary() {
        let mut rates = TenantRates::new(7).unwrap();
        let last = i64::try_from(MAX_FOLDERS_PER_TENANT).unwrap();
        let policy = Policy {
            max_posts: 1,
            ..POLICY
        };
        for id in 1..=last {
            assert_eq!(rates.charge(id, policy, i64::from(id > 1)), Ok(()));
        }
        let mut separate = TenantRates::new(8).unwrap();
        assert_eq!(
            separate.charge(
                1,
                Policy {
                    tenant_id: 8,
                    ..policy
                },
                0
            ),
            Ok(())
        );
        assert_eq!(rates.charge(last + 1, policy, 9), Err(Capacity));
        assert_eq!(rates.charge(last + 1, policy, 10), Ok(()));
        assert!(!rates.buckets.contains_key(&1));
        assert_eq!(rates.charge(last, policy, 10), Err(RateLimit));
        assert_eq!(rates.charge(1, policy, 11), Ok(()));
        assert_eq!(rates.charge(last + 1, policy, 11), Err(RateLimit));
        assert_eq!(rates.buckets.len(), 2);
    }
}
