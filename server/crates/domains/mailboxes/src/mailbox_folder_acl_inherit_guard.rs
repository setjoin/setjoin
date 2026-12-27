//! Console preflight for ordinary mailbox folders. Serialize the check and
//! effect with ACL, reach and directory changes. Recheck affected descendants
//! on inheritance changes. Success covers only the selected folder and right.
//! Keep one guard per server-issued binding across retries. Restore durable
//! fences or rotate the generation before resuming after a restart.
#![forbid(unsafe_code)]

pub use crate::folder_acl_inherit_guard::{
    Effect, Folder, Principal, MAX_ACES_PER_FOLDER, MAX_DEPTH,
};
pub use crate::mailbox_quota_warn_guard::{Binding, State};
pub use crate::recoverable_items::Hold;
use setjoin_authz::principals::{AdminPrincipal, UserPrincipal};
use setjoin_contracts::ids::{ActorId, Generation};
use std::collections::{BTreeSet, HashMap};

const MAX_TIME: i64 = 253_402_300_799; // Last UTC second of year 9999.
const MAX_ROLES: usize = 256;

// System column of admin-identity's private PERM_CLASSES, including shared
// reads. The catalog parity test checks every key.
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

#[derive(Clone, Copy)]
pub struct Policy {
    pub binding: Binding,
    /// Inclusive, counting the root as level one.
    pub max_depth: usize,
    pub max_aces_per_folder: usize,
}

#[derive(Clone, Copy, Eq, PartialEq)]
pub enum Right {
    ViewFolder,
    CreateSubfolder,
    ReadItems,
    CreateItems,
    EditItems,
    DeleteItems,
    DeleteSubtree,
    ChangeAcl,
}

#[derive(Clone, Copy, Eq, PartialEq)]
pub enum Delegate {
    Anonymous,
    Named(Principal),
}

/// Trusted directory classification. External delegates use tenant-local IDs.
#[derive(Clone, Copy)]
pub struct Trustee {
    pub principal: Principal,
    pub external: bool,
}

#[derive(Clone, Copy)]
pub struct Ace {
    pub delegate: Delegate,
    pub right: Right,
    pub effect: Effect,
    pub inheritable: bool,
}

#[derive(Clone, Copy)]
pub struct FolderAcl<'a> {
    pub folder: Folder,
    pub parent_id: Option<i64>,
    pub entries: &'a [Ace],
}

/// Trusted live facts. Forward known fences even on partial reads. Active
/// confirms current actor and mailbox eligibility and write reach. Pass None
/// for incomplete inventories. Resolve groups before constructing entries.
#[derive(Clone, Copy)]
pub struct Snapshot<'a> {
    pub binding: Binding,
    pub state: State,
    pub hold: Option<Hold>,
    pub immutable: Option<bool>,
    pub locked: Option<bool>,
    pub policy: Option<Policy>,
    /// Resolve the mailbox root independently of the supplied path.
    pub root_id: i64,
    /// Complete current root-to-target chain, including the old target ACL.
    pub path: Option<&'a [FolderAcl<'a>]>,
    /// One row per named trustee in current and proposed entries.
    pub trustees: Option<&'a [Trustee]>,
}

#[derive(Clone, Copy)]
pub enum Operation<'a> {
    /// Check only the sealed actor's effective right.
    Check(Right),
    /// Replace the target's explicit ACL using the actor's current ChangeAcl.
    Replace(&'a [Ace]),
}

/// Internal categories only. Give untrusted callers a uniform refusal.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Denial {
    Forbidden,
    LegalHold,
    Immutable,
    Locked,
    Revoked,
    Unavailable,
    InvalidTime,
    InvalidPolicy,
    DepthExceeded,
    AceLimit,
    AllocationFailed,
}

#[derive(Clone, Copy)]
struct Access<'a> {
    user: (ActorId, Generation),
    admin: (ActorId, Generation),
    domain: Option<i64>,
    direct: bool,
    admin_scope: Option<i64>,
    unconfined: bool,
    roles: usize,
    classes: Option<&'a BTreeSet<String>>,
    permissions: &'a BTreeSet<String>,
}

impl Access<'_> {
    fn require_direct_user(
        self,
        binding: Binding,
        global_any: impl FnOnce(&[&str]) -> bool,
    ) -> Result<(), Denial> {
        let tenant = binding.tenant_id;
        let expected = "system";
        let [permission] = crate::USERS_CREATE;
        if self.user != (binding.actor_id, binding.generation)
            || self.admin != self.user
            || self.domain != Some(tenant)
            || !self.direct
            || self.admin_scope.is_some_and(|id| id != tenant)
            || !self.unconfined
            || !(1..=MAX_ROLES).contains(&self.roles)
            || self.classes.is_none()
            || self.classes.is_some_and(|c| c.len() != 1 || !c.contains(expected))
            || self.permissions.len() > SYSTEM_PERMISSIONS.len()
            || self.permissions.iter().any(|p| !SYSTEM_PERMISSIONS.contains(&p.as_str()))
            || !self.permissions.contains(permission)
            // An unrelated role cannot lift the writer's OU restriction.
            || ((self.roles > 1 || self.admin_scope.is_none()) && !global_any(&[permission]))
        {
            return Err(Denial::Forbidden);
        }
        Ok(())
    }
}

pub struct MailboxFolderAclInheritGuard {
    ceiling: Policy,
    terminal: Option<Denial>,
    last_now: i64,
}

impl MailboxFolderAclInheritGuard {
    /// Pin the binding and independently provisioned tenant ceilings.
    pub fn new(ceiling: Policy) -> Result<Self, Denial> {
        if ceiling.binding.tenant_id <= 0 || ceiling.binding.generation == Generation(0) {
            return Err(Denial::Forbidden);
        }
        if !(1..=MAX_DEPTH).contains(&ceiling.max_depth)
            || !(1..=MAX_ACES_PER_FOLDER).contains(&ceiling.max_aces_per_folder)
        {
            return Err(Denial::InvalidPolicy);
        }
        Ok(Self {
            ceiling,
            terminal: None,
            last_now: 0,
        })
    }

    /// Clockless observation confers no authority. Stronger evidence upgrades
    /// a fence. No clearance can release it within the same generation.
    pub fn observe(&mut self, live: &Snapshot<'_>) -> Result<(), Denial> {
        if live.binding != self.ceiling.binding {
            return Err(Denial::Forbidden);
        }
        let held = matches!(live.hold, Some(Hold::Litigation | Hold::Discovery));
        for (present, reason) in [
            (held, Denial::LegalHold),
            (live.immutable == Some(true), Denial::Immutable),
            (live.locked == Some(true), Denial::Locked),
            (live.state == State::Revoked, Denial::Revoked),
        ] {
            if present || self.terminal == Some(reason) {
                self.terminal = Some(reason);
                return Err(reason);
            }
        }
        Ok(())
    }

    pub fn evaluate(
        &mut self,
        user: &UserPrincipal,
        admin: &AdminPrincipal,
        live: &Snapshot<'_>,
        target: Folder,
        operation: Operation<'_>,
        now: i64,
    ) -> Result<(), Denial> {
        self.check(live, target, operation, now, |binding| {
            Access {
                user: (user.user(), user.generation()),
                admin: (admin.actor(), admin.generation()),
                domain: user.domain_id(),
                direct: !user.is_guest()
                    && user.impersonator().is_none()
                    && user.agent_grant_id().is_none(),
                admin_scope: admin.enforced_domain_scope(),
                unconfined: admin.is_unconfined(),
                roles: admin.role_group_ids().len(),
                classes: admin.sod_enforced().then(|| admin.active_sod_classes()),
                permissions: admin.permissions(),
            }
            .require_direct_user(binding, |keys| admin.global_any(keys))
        })
    }

    fn check(
        &mut self,
        live: &Snapshot<'_>,
        target: Folder,
        operation: Operation<'_>,
        now: i64,
        authorize: impl FnOnce(Binding) -> Result<(), Denial>,
    ) -> Result<(), Denial> {
        let observed = self.observe(live);
        let binding = self.ceiling.binding;
        if target.tenant_id != binding.tenant_id
            || target.mailbox_id != binding.mailbox_id.get()
            || target.folder_id <= 0
        {
            return Err(Denial::Forbidden);
        }
        observed?;
        authorize(binding)?;
        if !(self.last_now..=MAX_TIME).contains(&now) {
            return Err(Denial::InvalidTime);
        }
        if live.state != State::Active
            || live.hold != Some(Hold::None)
            || live.immutable != Some(false)
            || live.locked != Some(false)
        {
            return Err(Denial::Unavailable);
        }
        let policy = live.policy.ok_or(Denial::InvalidPolicy)?;
        if policy.binding != binding
            || !(1..=self.ceiling.max_depth).contains(&policy.max_depth)
            || !(1..=self.ceiling.max_aces_per_folder).contains(&policy.max_aces_per_folder)
        {
            return Err(Denial::InvalidPolicy);
        }
        live.check_path(target, operation, policy)?;
        self.last_now = now;
        Ok(())
    }
}

// Ascending precedence. All ancestors share one tier regardless of distance.
#[derive(Clone, Copy, Eq, Ord, PartialEq, PartialOrd)]
enum Decision {
    NoGrant,
    InheritedAllow,
    InheritedDeny,
    ExplicitAllow,
    ExplicitDeny,
}

impl Snapshot<'_> {
    fn check_path(
        &self,
        target: Folder,
        operation: Operation<'_>,
        policy: Policy,
    ) -> Result<(), Denial> {
        use Denial::*;
        let path = self.path.ok_or(Unavailable)?;
        if path.len() > policy.max_depth {
            return Err(DepthExceeded);
        }
        if path.first().map(|row| row.folder.folder_id) != Some(self.root_id)
            || path.last().map(|row| row.folder) != Some(target)
        {
            return Err(Forbidden);
        }
        let (required, proposed): (_, &[Ace]) = match operation {
            Operation::Check(right) => (right, &[]),
            Operation::Replace(entries) => (Right::ChangeAcl, entries),
        };
        if proposed.len() > policy.max_aces_per_folder {
            return Err(AceLimit);
        }
        let mut count = proposed.len();
        let mut parent = None;
        for (index, row) in path.iter().enumerate() {
            let folder = row.folder;
            if folder.tenant_id != target.tenant_id
                || folder.mailbox_id != target.mailbox_id
                || folder.folder_id <= 0
                || row.parent_id != parent
                || path.iter().take(index).any(|seen| seen.folder == folder)
            {
                return Err(Forbidden);
            }
            parent = Some(folder.folder_id);
            if row.entries.len() > policy.max_aces_per_folder {
                return Err(AceLimit);
            }
            count = count.checked_add(row.entries.len()).ok_or(AceLimit)?;
        }

        let directory = self.directory(count)?;
        let actor = self.binding.actor_id.get();
        if directory.get(&actor).is_none_or(|row| row.external) {
            return Err(Forbidden);
        }
        let mut decision = Decision::NoGrant;
        for row in path {
            let explicit = row.folder == target;
            for ace in row.entries {
                let id = ace.validate(target.tenant_id, &directory)?;
                if id != Some(actor) || ace.right != required || !(explicit || ace.inheritable) {
                    continue;
                }
                decision = decision.max(match (explicit, ace.effect) {
                    (true, Effect::Deny) => Decision::ExplicitDeny,
                    (true, Effect::Allow) => Decision::ExplicitAllow,
                    (false, Effect::Deny) => Decision::InheritedDeny,
                    (false, Effect::Allow) => Decision::InheritedAllow,
                });
            }
        }
        if !matches!(decision, Decision::ExplicitAllow | Decision::InheritedAllow) {
            return Err(Forbidden);
        }
        for ace in proposed {
            ace.validate(target.tenant_id, &directory)?;
        }
        Ok(())
    }

    fn directory(&self, count: usize) -> Result<HashMap<i64, &Trustee>, Denial> {
        let trustees = self.trustees.ok_or(Denial::Unavailable)?;
        if trustees.len() > count {
            return Err(Denial::Forbidden);
        }
        let mut directory = HashMap::new();
        directory
            .try_reserve(trustees.len())
            .map_err(|_| Denial::AllocationFailed)?;
        for row in trustees {
            let id = row.principal.actor_id;
            if row.principal.tenant_id != self.binding.tenant_id
                || id <= 0
                || directory.insert(id, row).is_some()
            {
                return Err(Denial::Forbidden);
            }
        }
        Ok(directory)
    }
}

impl Ace {
    // Validate even shadowed and non-inheritable allows. Anonymous is never
    // a wildcard for the direct session.
    fn validate(
        &self,
        tenant: i64,
        directory: &HashMap<i64, &Trustee>,
    ) -> Result<Option<i64>, Denial> {
        let (id, restricted) = match self.delegate {
            Delegate::Anonymous => (None, true),
            Delegate::Named(p) if p.tenant_id == tenant && p.actor_id > 0 => {
                let trustee = directory.get(&p.actor_id).ok_or(Denial::Forbidden)?;
                (Some(p.actor_id), trustee.external)
            }
            Delegate::Named(_) => return Err(Denial::Forbidden),
        };
        if restricted
            && self.effect == Effect::Allow
            && matches!(self.right, Right::DeleteSubtree | Right::ChangeAcl)
        {
            return Err(Denial::Forbidden);
        }
        Ok(id)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use setjoin_contracts::ids::MailboxId;
    use Denial::*;
    use Operation::{Check, Replace};
    use Right::{ChangeAcl, DeleteSubtree, ReadItems};

    const ACTOR: Principal = Principal {
        tenant_id: 7,
        actor_id: 11,
    };
    const OTHER: Principal = Principal {
        actor_id: 12,
        ..ACTOR
    };
    const LOCAL: Trustee = Trustee {
        principal: ACTOR,
        external: false,
    };
    const GUEST: Trustee = Trustee {
        principal: OTHER,
        external: true,
    };
    const TARGET: Folder = Folder {
        tenant_id: 7,
        mailbox_id: 20,
        folder_id: 3,
    };
    const READ: Ace = Ace {
        delegate: Delegate::Named(ACTOR),
        right: ReadItems,
        effect: Effect::Allow,
        inheritable: true,
    };
    const DENY: Ace = Ace {
        effect: Effect::Deny,
        ..READ
    };
    const CONTROL: Ace = Ace {
        right: ChangeAcl,
        ..READ
    };
    const ROOT: FolderAcl<'static> = FolderAcl {
        folder: Folder {
            folder_id: 1,
            ..TARGET
        },
        parent_id: None,
        entries: &[READ],
    };
    const LEAF: FolderAcl<'static> = FolderAcl {
        folder: TARGET,
        parent_id: Some(1),
        entries: &[],
    };
    const READ_CHECK: Operation<'static> = Check(ReadItems);

    fn binding() -> Binding {
        Binding {
            tenant_id: ACTOR.tenant_id,
            mailbox_id: MailboxId::new(TARGET.mailbox_id).unwrap(),
            actor_id: ActorId::new(ACTOR.actor_id).unwrap(),
            generation: Generation(4),
        }
    }

    fn policy() -> Policy {
        Policy {
            binding: binding(),
            max_depth: 3,
            max_aces_per_folder: 4,
        }
    }

    fn guard() -> MailboxFolderAclInheritGuard {
        MailboxFolderAclInheritGuard::new(policy()).unwrap()
    }

    fn live() -> Snapshot<'static> {
        Snapshot {
            binding: binding(),
            state: State::Active,
            hold: Some(Hold::None),
            immutable: Some(false),
            locked: Some(false),
            policy: Some(policy()),
            root_id: 1,
            path: Some(&[ROOT, LEAF]),
            trustees: Some(&[LOCAL]),
        }
    }

    fn allow(b: Binding) -> Result<(), Denial> {
        assert!(b == binding());
        Ok(())
    }

    fn no_lookup(_: Binding) -> Result<(), Denial> {
        panic!("authorization must not run")
    }

    fn check(snapshot: Snapshot<'_>, operation: Operation<'_>) -> Result<(), Denial> {
        guard().check(&snapshot, TARGET, operation, 0, allow)
    }

    fn chain<'a>(root: &'a [Ace], leaf: &'a [Ace]) -> [FolderAcl<'a>; 2] {
        [
            FolderAcl {
                entries: root,
                ..ROOT
            },
            FolderAcl {
                entries: leaf,
                ..LEAF
            },
        ]
    }

    fn on_path<'a>(path: &'a [FolderAcl<'a>]) -> Snapshot<'a> {
        Snapshot {
            path: Some(path),
            ..live()
        }
    }

    #[test]
    fn explicit_then_inherited_deny_before_allow_in_either_order() {
        let variants: &[&[Ace]] = &[&[], &[READ], &[DENY], &[READ, DENY], &[DENY, READ]];
        for &inherited in variants {
            for &explicit in variants {
                let path = chain(inherited, explicit);
                let applicable = if explicit.is_empty() {
                    inherited
                } else {
                    explicit
                };
                let expected = if matches!(applicable, [ace] if ace.effect == Effect::Allow) {
                    Ok(())
                } else {
                    Err(Forbidden)
                };
                assert_eq!(check(on_path(&path), READ_CHECK), expected);
            }
        }
    }

    #[test]
    fn distant_denies_apply_only_to_matching_inheritable_rights() {
        let middle = FolderAcl {
            folder: Folder {
                folder_id: 2,
                ..TARGET
            },
            parent_id: Some(1),
            entries: &[READ],
        };
        let leaf = FolderAcl {
            parent_id: Some(2),
            ..LEAF
        };
        for (ace, expected) in [
            (DENY, Err(Forbidden)),
            (
                Ace {
                    inheritable: false,
                    ..DENY
                },
                Ok(()),
            ),
            (
                Ace {
                    right: ChangeAcl,
                    ..DENY
                },
                Ok(()),
            ),
            (
                Ace {
                    delegate: Delegate::Named(OTHER),
                    ..DENY
                },
                Ok(()),
            ),
            (
                Ace {
                    delegate: Delegate::Anonymous,
                    ..DENY
                },
                Ok(()),
            ),
        ] {
            let entries = [ace];
            let path = [
                FolderAcl {
                    entries: &entries,
                    ..ROOT
                },
                middle,
                leaf,
            ];
            let snapshot = Snapshot {
                path: Some(&path),
                trustees: Some(&[LOCAL, GUEST]),
                ..live()
            };
            assert_eq!(check(snapshot, READ_CHECK), expected);
        }
        let local_only = Ace {
            inheritable: false,
            ..READ
        };
        assert_eq!(
            check(on_path(&chain(&[local_only], &[])), READ_CHECK),
            Err(Forbidden)
        );
        assert_eq!(check(live(), Check(ChangeAcl)), Err(Forbidden));
    }

    #[test]
    fn replacement_needs_current_authority_and_checks_shadowed_grants() {
        assert_eq!(check(live(), Replace(&[CONTROL])), Err(Forbidden));
        let denied = Ace {
            effect: Effect::Deny,
            ..CONTROL
        };
        let path = chain(&[CONTROL], std::slice::from_ref(&denied));
        assert_eq!(check(on_path(&path), Replace(&[CONTROL])), Err(Forbidden));
        let path = chain(&[CONTROL], &[]);
        let snapshot = Snapshot {
            path: Some(&path),
            trustees: Some(&[LOCAL, GUEST]),
            ..live()
        };
        for delegate in [Delegate::Anonymous, Delegate::Named(OTHER)] {
            let safe = Ace { delegate, ..READ };
            assert_eq!(check(snapshot, Replace(&[safe])), Ok(()));
            for right in [DeleteSubtree, ChangeAcl] {
                let grant = Ace {
                    right,
                    inheritable: false,
                    ..safe
                };
                let deny = Ace {
                    effect: Effect::Deny,
                    ..grant
                };
                assert_eq!(check(snapshot, Replace(&[deny])), Ok(()));
                assert_eq!(check(snapshot, Replace(&[deny, grant])), Err(Forbidden));
                let stored = [CONTROL, grant];
                let old = chain(&stored, &[]);
                assert_eq!(
                    check(
                        Snapshot {
                            path: Some(&old),
                            ..snapshot
                        },
                        Check(ChangeAcl)
                    ),
                    Err(Forbidden)
                );
                let local = [
                    LOCAL,
                    Trustee {
                        external: false,
                        ..GUEST
                    },
                ];
                let internal = Ace {
                    delegate: Delegate::Named(OTHER),
                    ..grant
                };
                assert_eq!(
                    check(
                        Snapshot {
                            trustees: Some(&local),
                            ..snapshot
                        },
                        Replace(&[internal])
                    ),
                    Ok(())
                );
            }
        }
    }

    #[test]
    fn missing_duplicate_foreign_and_conflicting_directory_facts_fail_closed() {
        let foreign = Principal {
            tenant_id: 8,
            ..OTHER
        };
        let path = chain(&[READ], &[CONTROL]);
        for trustees in [
            None,
            Some(&[][..]),
            Some(&[LOCAL, LOCAL]),
            Some(&[
                LOCAL,
                Trustee {
                    external: true,
                    ..LOCAL
                },
            ]),
            Some(&[Trustee {
                external: true,
                ..LOCAL
            }]),
            Some(&[
                LOCAL,
                Trustee {
                    principal: foreign,
                    ..GUEST
                },
            ]),
            Some(&[
                LOCAL,
                Trustee {
                    principal: Principal {
                        actor_id: 0,
                        ..OTHER
                    },
                    ..GUEST
                },
            ]),
        ] {
            let snapshot = Snapshot {
                path: Some(&path),
                trustees,
                ..live()
            };
            assert_eq!(
                check(snapshot, READ_CHECK),
                Err(if trustees.is_none() {
                    Unavailable
                } else {
                    Forbidden
                })
            );
        }
        for principal in [
            foreign,
            Principal {
                tenant_id: 8,
                ..ACTOR
            },
            OTHER,
            Principal {
                actor_id: 0,
                ..OTHER
            },
        ] {
            let ace = Ace {
                delegate: Delegate::Named(principal),
                ..DENY
            };
            assert_eq!(check(on_path(&path), Replace(&[ace])), Err(Forbidden));
            assert_eq!(
                check(on_path(&chain(&[READ], &[READ, ace])), READ_CHECK),
                Err(Forbidden)
            );
        }
    }

    #[test]
    fn path_must_be_complete_acyclic_and_scoped_to_the_selected_folder() {
        for path in [
            None,
            Some(&[][..]),
            Some(&[ROOT]),
            Some(&[LEAF]),
            Some(&[
                FolderAcl {
                    parent_id: Some(2),
                    ..ROOT
                },
                LEAF,
            ]),
            Some(&[
                ROOT,
                FolderAcl {
                    parent_id: None,
                    ..LEAF
                },
            ]),
            Some(&[
                ROOT,
                FolderAcl {
                    parent_id: Some(2),
                    ..LEAF
                },
            ]),
            Some(&[
                ROOT,
                FolderAcl {
                    parent_id: Some(1),
                    ..ROOT
                },
                LEAF,
            ]),
        ] {
            assert_eq!(
                check(Snapshot { path, ..live() }, READ_CHECK),
                Err(if path.is_none() {
                    Unavailable
                } else {
                    Forbidden
                })
            );
        }
        assert_eq!(
            check(
                Snapshot {
                    root_id: 2,
                    ..live()
                },
                READ_CHECK
            ),
            Err(Forbidden)
        );
        for folder in [
            Folder {
                tenant_id: 8,
                ..ROOT.folder
            },
            Folder {
                mailbox_id: 21,
                ..ROOT.folder
            },
            Folder {
                folder_id: 0,
                ..ROOT.folder
            },
        ] {
            let path = [
                FolderAcl { folder, ..ROOT },
                FolderAcl {
                    parent_id: Some(folder.folder_id),
                    ..LEAF
                },
            ];
            let snapshot = Snapshot {
                root_id: folder.folder_id,
                path: Some(&path),
                ..live()
            };
            assert_eq!(check(snapshot, READ_CHECK), Err(Forbidden));
            assert_eq!(
                guard().check(&live(), folder, READ_CHECK, 1, no_lookup),
                Err(Forbidden)
            );
        }
        let wrong = Folder {
            folder_id: 4,
            ..TARGET
        };
        assert_eq!(
            guard().check(&live(), wrong, READ_CHECK, 1, allow),
            Err(Forbidden)
        );
    }

    #[test]
    fn depth_includes_root_and_limits_count_every_ace_per_folder() {
        let maximum = Policy {
            max_depth: MAX_DEPTH,
            max_aces_per_folder: MAX_ACES_PER_FOLDER,
            ..policy()
        };
        let mut guard = MailboxFolderAclInheritGuard::new(maximum).unwrap();
        let entries = vec![CONTROL; MAX_ACES_PER_FOLDER];
        let mut path = Vec::new();
        for id in 1..=i64::try_from(MAX_DEPTH).unwrap() + 1 {
            let folder = Folder {
                folder_id: id,
                ..TARGET
            };
            path.push(FolderAcl {
                folder,
                parent_id: (id > 1).then_some(id - 1),
                entries: &entries,
            });
            if path.len() == 1 || path.len() >= MAX_DEPTH {
                let snapshot = Snapshot {
                    path: Some(&path),
                    policy: Some(maximum),
                    ..live()
                };
                let expected = if path.len() > MAX_DEPTH {
                    Err(DepthExceeded)
                } else {
                    Ok(())
                };
                assert_eq!(
                    guard.check(&snapshot, folder, Replace(&entries), 0, allow),
                    expected
                );
            }
        }
        let strict = Policy {
            max_depth: 1,
            ..policy()
        };
        assert_eq!(
            check(
                Snapshot {
                    policy: Some(strict),
                    ..live()
                },
                READ_CHECK
            ),
            Err(DepthExceeded)
        );
        let full = [CONTROL; 4];
        let excess = [CONTROL; 5];
        for (root, leaf, proposed, expected) in [
            (&full[..], &full[..], &full[..], Ok(())),
            (&excess[..], &full, &full, Err(AceLimit)),
            (&full, &excess, &full, Err(AceLimit)),
            (&full, &full, &excess, Err(AceLimit)),
        ] {
            assert_eq!(
                check(on_path(&chain(root, leaf)), Replace(proposed)),
                expected
            );
        }
    }

    #[test]
    fn invalid_policy_and_bad_clocks_cannot_advance_time() {
        for (depth, aces) in [
            (0, 1),
            (MAX_DEPTH + 1, 1),
            (1, 0),
            (1, MAX_ACES_PER_FOLDER + 1),
        ] {
            let invalid = Policy {
                max_depth: depth,
                max_aces_per_folder: aces,
                ..policy()
            };
            assert!(matches!(
                MailboxFolderAclInheritGuard::new(invalid),
                Err(InvalidPolicy)
            ));
        }
        let mut guard = guard();
        assert_eq!(guard.check(&live(), TARGET, READ_CHECK, 2, allow), Ok(()));
        for now in [-1, 1, MAX_TIME + 1, i64::MAX] {
            assert_eq!(
                guard.check(&live(), TARGET, READ_CHECK, now, |_| Err(Forbidden)),
                Err(Forbidden)
            );
            assert_eq!(
                guard.check(&live(), TARGET, READ_CHECK, now, allow),
                Err(InvalidTime)
            );
        }
        let foreign = Binding {
            tenant_id: 8,
            ..binding()
        };
        for policy in [
            None,
            Some(Policy {
                binding: foreign,
                ..policy()
            }),
            Some(Policy {
                max_depth: 0,
                ..policy()
            }),
            Some(Policy {
                max_depth: 4,
                ..policy()
            }),
            Some(Policy {
                max_aces_per_folder: 0,
                ..policy()
            }),
            Some(Policy {
                max_aces_per_folder: 5,
                ..policy()
            }),
            Some(Policy {
                max_aces_per_folder: usize::MAX,
                ..policy()
            }),
        ] {
            let snapshot = Snapshot { policy, ..live() };
            assert_eq!(
                guard.check(&snapshot, TARGET, READ_CHECK, MAX_TIME, |_| Err(Forbidden)),
                Err(Forbidden)
            );
            assert_eq!(
                guard.check(&snapshot, TARGET, READ_CHECK, MAX_TIME, allow),
                Err(InvalidPolicy)
            );
        }
        assert_eq!(guard.last_now, 2);
        assert_eq!(guard.check(&live(), TARGET, READ_CHECK, 2, allow), Ok(()));
        assert_eq!(
            guard.check(&live(), TARGET, READ_CHECK, MAX_TIME, allow),
            Ok(())
        );
    }

    #[test]
    fn binding_precedes_even_a_latched_hold() {
        for binding in [
            Binding {
                generation: Generation(0),
                ..binding()
            },
            Binding {
                tenant_id: 0,
                ..binding()
            },
        ] {
            let invalid = Policy {
                binding,
                ..policy()
            };
            assert!(matches!(
                MailboxFolderAclInheritGuard::new(invalid),
                Err(Forbidden)
            ));
        }
        for binding in [
            Binding {
                tenant_id: 8,
                ..binding()
            },
            Binding {
                mailbox_id: MailboxId::new(21).unwrap(),
                ..binding()
            },
            Binding {
                actor_id: ActorId::new(12).unwrap(),
                ..binding()
            },
            Binding {
                generation: Generation(0),
                ..binding()
            },
            Binding {
                generation: Generation(5),
                ..binding()
            },
        ] {
            let mut guard = guard();
            let foreign = Snapshot {
                binding,
                hold: Some(Hold::Litigation),
                ..live()
            };
            assert_eq!(guard.observe(&foreign), Err(Forbidden));
            assert_eq!(guard.check(&live(), TARGET, READ_CHECK, 1, allow), Ok(()));
            let held = Snapshot {
                hold: Some(Hold::Discovery),
                ..live()
            };
            assert_eq!(guard.observe(&held), Err(LegalHold));
            assert_eq!(
                guard.check(&foreign, TARGET, READ_CHECK, -1, no_lookup),
                Err(Forbidden)
            );
            assert_eq!(guard.observe(&live()), Err(LegalHold));
        }
    }

    #[test]
    fn terminal_evidence_preempts_every_other_check_and_only_upgrades() {
        let revoked = Snapshot {
            state: State::Revoked,
            policy: None,
            path: None,
            ..live()
        };
        let locked = Snapshot {
            locked: Some(true),
            ..revoked
        };
        let immutable = Snapshot {
            immutable: Some(true),
            ..locked
        };
        let held = Snapshot {
            hold: Some(Hold::Litigation),
            ..immutable
        };
        let mut cumulative = guard();
        for (snapshot, reason) in [
            (revoked, Revoked),
            (locked, Locked),
            (immutable, Immutable),
            (held, LegalHold),
        ] {
            let mut fresh = guard();
            assert_eq!(
                fresh.check(&snapshot, TARGET, READ_CHECK, i64::MAX, no_lookup),
                Err(reason)
            );
            let transient = Snapshot {
                state: State::Quarantined,
                ..live()
            };
            assert_eq!(
                fresh.check(&transient, TARGET, READ_CHECK, -1, no_lookup),
                Err(reason)
            );
            assert_eq!(
                fresh.check(&live(), TARGET, READ_CHECK, 1, no_lookup),
                Err(reason)
            );
            assert_eq!(cumulative.observe(&snapshot), Err(reason));
            assert_eq!(cumulative.observe(&revoked), Err(reason));
        }
    }

    #[test]
    fn quarantine_and_unknown_facts_deny_without_latching() {
        let mut guard = guard();
        for snapshot in [
            Snapshot {
                state: State::Quarantined,
                ..live()
            },
            Snapshot {
                state: State::Unavailable,
                ..live()
            },
            Snapshot {
                hold: None,
                ..live()
            },
            Snapshot {
                immutable: None,
                ..live()
            },
            Snapshot {
                locked: None,
                ..live()
            },
        ] {
            assert_eq!(
                guard.check(&snapshot, TARGET, READ_CHECK, 50, |_| Err(Forbidden)),
                Err(Forbidden)
            );
            assert_eq!(
                guard.check(&snapshot, TARGET, READ_CHECK, 50, allow),
                Err(Unavailable)
            );
        }
        assert_eq!(
            guard.check(&live(), TARGET, READ_CHECK, 50, |_| Err(Forbidden)),
            Err(Forbidden)
        );
        assert_eq!(guard.check(&live(), TARGET, READ_CHECK, 0, allow), Ok(()));
    }

    #[test]
    fn system_permissions_match_canonical_perm_classes() {
        let (_, source) = include_str!("../../admin-identity/src/roles.rs")
            .split_once("const PERM_CLASSES:")
            .unwrap();
        let (table, _) = source.split_once("];").unwrap();
        let canonical: BTreeSet<_> = table
            .lines()
            .filter_map(|line| line.split_once(", &["))
            .filter(|(_, classes)| classes.split('"').any(|class| class == "system"))
            .map(|(key, _)| key.split('"').nth(1).unwrap())
            .collect();
        assert_eq!(canonical, SYSTEM_PERMISSIONS.iter().copied().collect());
    }

    #[test]
    fn direct_identity_sod_and_unrestricted_permission_must_agree() {
        let classes = BTreeSet::from(["system".to_owned()]);
        let permissions = BTreeSet::from(["users.create".to_owned()]);
        let id = (binding().actor_id, binding().generation);
        let access = Access {
            user: id,
            admin: id,
            direct: true,
            domain: Some(7),
            admin_scope: Some(7),
            unconfined: true,
            roles: 1,
            classes: Some(&classes),
            permissions: &permissions,
        };
        let never = |_: &[&str]| panic!("unexpected global grant lookup");
        assert_eq!(access.require_direct_user(binding(), never), Ok(()));
        let other = (ActorId::new(12).unwrap(), id.1);
        for denied in [
            Access {
                user: other,
                admin: other,
                ..access
            },
            Access {
                admin: other,
                ..access
            },
            Access {
                admin: (id.0, Generation(0)),
                ..access
            },
            Access {
                direct: false,
                ..access
            },
            Access {
                domain: None,
                ..access
            },
            Access {
                domain: Some(8),
                admin_scope: None,
                ..access
            },
            Access {
                admin_scope: Some(8),
                ..access
            },
            Access {
                unconfined: false,
                ..access
            },
            Access { roles: 0, ..access },
            Access {
                roles: MAX_ROLES + 1,
                ..access
            },
            Access {
                classes: None,
                ..access
            },
        ] {
            assert_eq!(denied.require_direct_user(binding(), never), Err(Forbidden));
        }
        for wrong in [
            BTreeSet::new(),
            BTreeSet::from(["security".to_owned()]),
            BTreeSet::from(["system".to_owned(), "audit".to_owned()]),
        ] {
            let denied = Access {
                classes: Some(&wrong),
                ..access
            };
            assert_eq!(denied.require_direct_user(binding(), never), Err(Forbidden));
        }
        for wrong in [
            "users.impersonate",
            "users.create.more",
            "users",
            "audit.read",
            "sharing.manage",
        ] {
            let mixed = BTreeSet::from(["users.create".to_owned(), wrong.to_owned()]);
            let denied = Access {
                permissions: &mixed,
                ..access
            };
            assert_eq!(denied.require_direct_user(binding(), never), Err(Forbidden));
        }
        let missing = BTreeSet::from(["users.read".to_owned()]);
        let denied = Access {
            permissions: &missing,
            ..access
        };
        assert_eq!(denied.require_direct_user(binding(), never), Err(Forbidden));
        for scoped in [
            Access { roles: 2, ..access },
            Access {
                admin_scope: None,
                ..access
            },
        ] {
            assert_eq!(
                scoped.require_direct_user(binding(), |_| false),
                Err(Forbidden)
            );
            assert_eq!(
                scoped.require_direct_user(binding(), |keys| keys == ["users.create"]),
                Ok(())
            );
        }
    }
}
