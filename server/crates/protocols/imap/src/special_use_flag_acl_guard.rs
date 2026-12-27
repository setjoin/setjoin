//! RFC 6154 assignment preflight for a resolved personal mailbox. Keep the
//! guard across commands for this binding. Serialize observations, the full
//! user assignment snapshot and the write under the same lock. This guard
//! neither resolves names nor authorizes CREATE or removal of a role.
//! Assignment requires the direct owner and effective lookup and write rights.
#![forbid(unsafe_code)]

use crate::shared_namespace::{Grant, Permission};
use crate::special_use_mapper::Role;
use setjoin_authz::principals::{MailboxPrincipal, UserPrincipal};
use setjoin_contracts::ids::Generation;

const ATTRIBUTES: [&str; 7] = [
    r"\All",
    Role::Archive.attribute(),
    Role::Drafts.attribute(),
    r"\Flagged",
    Role::Junk.attribute(),
    Role::Sent.attribute(),
    Role::Trash.attribute(),
];
pub const MAX_ATTRIBUTES_PER_MAILBOX: usize = ATTRIBUTES.len();

#[derive(Clone, Copy, Eq, PartialEq)]
pub struct Binding {
    pub tenant_id: i64,
    pub mailbox_id: i64,
    pub user_id: i64,
    pub generation: Generation,
}

#[derive(Clone, Copy)]
pub struct Policy {
    /// Cap the raw list before checking for duplicates and conflicts.
    pub max_attributes_per_mailbox: usize,
}

#[derive(Clone, Copy)]
pub struct Assignment<'a> {
    pub binding: Binding,
    pub attribute: &'a str,
}

/// Trusted evidence for the exact target. Supply effective rights after
/// negative ACLs. Use None for an incomplete assignment inventory and
/// Some(&[]) only for a confirmed empty inventory.
#[derive(Clone, Copy)]
pub struct Snapshot<'a> {
    pub binding: Binding,
    pub revoked: bool,
    pub aborted: bool,
    pub eligible: bool,
    pub read_only: bool,
    pub grant: Grant<'a>,
    pub policy: Policy,
    pub assignments: Option<&'a [Assignment<'a>]>,
}

/// Fixed internal reasons. Return a generic failure to the client.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Denial {
    AccessDenied,
    Revoked,
    Aborted,
    InvalidTime,
    InvalidPolicy,
    LimitExceeded,
    InvalidAttribute,
    DuplicateAttribute,
    ConflictingAssignment,
    Unavailable,
}

impl Binding {
    fn validate(self) -> Result<(), Denial> {
        if self.tenant_id <= 0
            || self.mailbox_id <= 0
            || self.user_id <= 0
            || self.generation == Generation(0)
        {
            return Err(Denial::AccessDenied);
        }
        Ok(())
    }

    fn require_direct_user(
        self,
        user: &UserPrincipal,
        mailbox: &MailboxPrincipal,
    ) -> Result<(), Denial> {
        if user.domain_id() != Some(self.tenant_id)
            || user.user().get() != self.user_id
            || user.generation() != self.generation
            || mailbox.actor() != user.user()
            || mailbox.mailbox().get() != self.mailbox_id
            || mailbox.generation() != self.generation
            || user.is_guest()
            || user.impersonator().is_some()
            || user.agent_grant_id().is_some()
            || mailbox.impersonator().is_some()
            || mailbox.agent_grant_id().is_some()
            || !mailbox.authority().is_owner()
        {
            return Err(Denial::AccessDenied);
        }
        Ok(())
    }
}

pub struct Guard {
    binding: Binding,
    terminal: Option<Denial>,
    last_now: i64,
}

impl Guard {
    pub fn bind(
        user: &UserPrincipal,
        mailbox: &MailboxPrincipal,
        binding: Binding,
    ) -> Result<Self, Denial> {
        binding.validate()?;
        binding.require_direct_user(user, mailbox)?;
        Ok(Self {
            binding,
            terminal: None,
            last_now: 0,
        })
    }

    /// Record the first matching terminal observation even when the clock,
    /// policy or principals are unavailable. Success grants no access.
    pub fn observe(&mut self, live: Snapshot<'_>) -> Result<(), Denial> {
        if live.binding != self.binding {
            return Err(Denial::AccessDenied);
        }
        if let Some(reason) = self.terminal {
            return Err(reason);
        }
        let reason = if live.revoked || matches!(live.grant, Grant::Revoked) {
            Denial::Revoked
        } else if live.aborted {
            Denial::Aborted
        } else {
            return Ok(());
        };
        self.terminal = Some(reason);
        Err(reason)
    }

    /// Pass the original decoded tokens without folding or deduplication.
    /// Only the canonical constant for the admitted assignment escapes.
    pub fn check(
        &mut self,
        user: &UserPrincipal,
        mailbox: &MailboxPrincipal,
        live: Snapshot<'_>,
        requested: &[&str],
        now: i64,
    ) -> Result<&'static str, Denial> {
        self.admit(live, requested, now, || {
            live.binding.require_direct_user(user, mailbox)
        })
    }

    fn admit(
        &mut self,
        live: Snapshot<'_>,
        requested: &[&str],
        now: i64,
        authorize: impl FnOnce() -> Result<(), Denial>,
    ) -> Result<&'static str, Denial> {
        self.observe(live)?;
        authorize()?;
        if !(0..i64::MAX).contains(&now) || now < self.last_now {
            return Err(Denial::InvalidTime);
        }
        let Grant::Active(rights) = live.grant else {
            return Err(Denial::Revoked);
        };
        // As for SETMETADATA, require both lookup and write.
        if !live.eligible
            || live.read_only
            || rights.len() > 11
            || !rights.contains(&Permission::Lookup)
            || !rights.contains(&Permission::WriteFlags)
        {
            return Err(Denial::AccessDenied);
        }
        let limit = live.policy.max_attributes_per_mailbox;
        if !(1..=MAX_ATTRIBUTES_PER_MAILBOX).contains(&limit) {
            return Err(Denial::InvalidPolicy);
        }
        if requested.len() > limit {
            return Err(Denial::LimitExceeded);
        }
        let (first, rest) = requested.split_first().ok_or(Denial::InvalidAttribute)?;
        let attribute = canonical(first)?;
        if let Some(second) = rest.first() {
            return Err(if canonical(second)? == attribute {
                Denial::DuplicateAttribute
            } else {
                Denial::ConflictingAssignment
            });
        }
        live.check_unique(attribute)?;
        self.last_now = now;
        Ok(attribute)
    }
}

fn canonical(value: &str) -> Result<&'static str, Denial> {
    if value.len() > r"\Archive".len() {
        return Err(Denial::InvalidAttribute);
    }
    ATTRIBUTES
        .into_iter()
        .find(|&allowed| allowed == value)
        .ok_or(Denial::InvalidAttribute)
}

impl Snapshot<'_> {
    // Like SpecialUseMap, require one mailbox per role and one role per
    // mailbox. Reasserting an existing pair is idempotent.
    fn check_unique(self, requested: &str) -> Result<(), Denial> {
        let rows = self.assignments.ok_or(Denial::Unavailable)?;
        if rows.len() > ATTRIBUTES.len() {
            return Err(Denial::LimitExceeded);
        }
        let mut seen = Vec::new();
        seen.try_reserve(rows.len())
            .map_err(|_| Denial::Unavailable)?;
        for row in rows {
            let key = row.binding;
            if key.tenant_id != self.binding.tenant_id
                || key.user_id != self.binding.user_id
                || key.generation != self.binding.generation
                || key.mailbox_id <= 0
            {
                return Err(Denial::AccessDenied);
            }
            let attribute = canonical(row.attribute)?;
            let same_mailbox = key.mailbox_id == self.binding.mailbox_id;
            let same_role = attribute == requested;
            if same_mailbox != same_role
                || seen
                    .iter()
                    .any(|&(id, role)| id == key.mailbox_id || role == attribute)
            {
                return Err(Denial::ConflictingAssignment);
            }
            seen.push((key.mailbox_id, attribute));
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use Denial::*;
    use Permission::{Lookup, Read, WriteFlags};

    const KEY: Binding = Binding {
        tenant_id: 1,
        mailbox_id: 2,
        user_id: 3,
        generation: Generation(4),
    };
    const OTHER: Binding = Binding {
        mailbox_id: 5,
        ..KEY
    };
    const SENT: Assignment<'static> = Assignment {
        binding: KEY,
        attribute: r"\Sent",
    };
    const LIVE: Snapshot<'static> = Snapshot {
        binding: KEY,
        revoked: false,
        aborted: false,
        eligible: true,
        read_only: false,
        grant: Grant::Active(&[Lookup, WriteFlags]),
        policy: Policy {
            max_attributes_per_mailbox: MAX_ATTRIBUTES_PER_MAILBOX,
        },
        assignments: Some(&[]),
    };

    fn guard() -> Guard {
        Guard {
            binding: KEY,
            terminal: None,
            last_now: 0,
        }
    }

    fn check(live: Snapshot<'_>, requested: &[&str]) -> Result<&'static str, Denial> {
        guard().admit(live, requested, 0, || Ok(()))
    }

    #[test]
    fn only_exact_attributes_survive_and_every_pair_is_rejected() {
        let flags = [
            r"\All",
            r"\Archive",
            r"\Drafts",
            r"\Flagged",
            r"\Junk",
            r"\Sent",
            r"\Trash",
        ];
        for flag in flags {
            assert_eq!(check(LIVE, &[flag]), Ok(flag));
            for other in flags {
                let reason = if flag == other {
                    DuplicateAttribute
                } else {
                    ConflictingAssignment
                };
                assert_eq!(check(LIVE, &[flag, other]), Err(reason));
            }
        }
        assert_eq!(check(LIVE, &[]), Err(InvalidAttribute));
        for bad in [
            "",
            "Sent",
            r"\sent",
            r"\SENT",
            r"\SentMore",
            r"\Inbox",
            r"\Draft",
            r"\Deleted",
            r"\*",
            " \\Sent",
            "\\Sent ",
            "\\Sent\r\n",
            "\\All\u{c}",
            "\\Junk\u{115f}",
            "\\All\u{fe0f}",
            "\\All\u{e0100}",
            &"x".repeat(65536),
        ] {
            assert_eq!(check(LIVE, &[bad]), Err(InvalidAttribute));
            assert_eq!(check(LIVE, &[r"\All", bad]), Err(InvalidAttribute));
        }
    }

    #[test]
    fn require_complete_unique_inventory_in_the_same_user_generation() {
        let other_sent = Assignment {
            binding: OTHER,
            ..SENT
        };
        let trash = Assignment {
            attribute: r"\Trash",
            ..SENT
        };
        let other_trash = Assignment {
            binding: OTHER,
            ..trash
        };
        let assign = |rows: &[Assignment<'_>]| {
            check(
                Snapshot {
                    assignments: Some(rows),
                    ..LIVE
                },
                &[r"\Sent"],
            )
        };
        assert_eq!(assign(&[other_trash, SENT]), Ok(r"\Sent"));
        assert_eq!(assign(&[other_trash]), Ok(r"\Sent"));
        assert_eq!(assign(&[trash]), Err(ConflictingAssignment));
        assert_eq!(assign(&[other_sent]), Err(ConflictingAssignment));
        assert_eq!(assign(&[SENT, SENT]), Err(ConflictingAssignment));
        assert_eq!(
            assign(&[other_trash, other_trash]),
            Err(ConflictingAssignment)
        );
        let junk = Assignment {
            attribute: r"\Junk",
            ..other_trash
        };
        assert_eq!(assign(&[junk, other_trash]), Err(ConflictingAssignment));
        let third = Assignment {
            binding: Binding {
                mailbox_id: 6,
                ..KEY
            },
            ..other_trash
        };
        assert_eq!(assign(&[third, other_trash]), Err(ConflictingAssignment));
        assert_eq!(
            assign(&[
                SENT,
                Assignment {
                    attribute: "private",
                    ..other_trash
                }
            ]),
            Err(InvalidAttribute)
        );
        assert_eq!(assign(&[SENT; 8]), Err(LimitExceeded));
        assert_eq!(
            check(
                Snapshot {
                    assignments: None,
                    ..LIVE
                },
                &[r"\Sent"]
            ),
            Err(Unavailable)
        );
        for binding in [
            Binding {
                tenant_id: 9,
                ..KEY
            },
            Binding {
                mailbox_id: 0,
                ..KEY
            },
            Binding { user_id: 9, ..KEY },
            Binding {
                generation: Generation(9),
                ..KEY
            },
        ] {
            assert_eq!(assign(&[Assignment { binding, ..SENT }]), Err(AccessDenied));
        }
    }

    #[test]
    fn a_full_inventory_allows_only_the_existing_pair() {
        let mut rows = ATTRIBUTES.map(|attribute| Assignment {
            binding: KEY,
            attribute,
        });
        for (row, id) in rows.iter_mut().zip(KEY.mailbox_id..) {
            row.binding.mailbox_id = id;
        }
        let live = Snapshot {
            assignments: Some(&rows),
            ..LIVE
        };
        assert_eq!(check(live, &[r"\All"]), Ok(r"\All"));
        assert_eq!(check(live, &[r"\Trash"]), Err(ConflictingAssignment));
    }

    #[test]
    fn diagnostics_omit_names_and_identifiers() {
        let mut g = guard();
        let invalid = g.admit(LIVE, &["Private mailbox"], 0, || Ok(()));
        assert_eq!(format!("{invalid:?}"), "Err(InvalidAttribute)");
        let binding = Binding {
            user_id: 7_654_321,
            ..KEY
        };
        let foreign = g.observe(Snapshot { binding, ..LIVE });
        assert_eq!(format!("{foreign:?}"), "Err(AccessDenied)");
    }

    #[test]
    fn eligibility_and_both_rights_are_required_before_inspecting_input() {
        let rights = [Lookup, WriteFlags].repeat(6);
        for live in [
            Snapshot {
                eligible: false,
                ..LIVE
            },
            Snapshot {
                read_only: true,
                ..LIVE
            },
            Snapshot {
                grant: Grant::Active(&[Lookup, Read]),
                ..LIVE
            },
            Snapshot {
                grant: Grant::Active(&[WriteFlags, Read]),
                ..LIVE
            },
            Snapshot {
                grant: Grant::Active(&rights),
                ..LIVE
            },
        ] {
            let mut g = guard();
            assert_eq!(g.admit(live, &[], 10, || Ok(())), Err(AccessDenied));
            assert_eq!(g.admit(LIVE, &[r"\Sent"], 0, || Ok(())), Ok(r"\Sent"));
        }
        assert_eq!(
            guard().admit(LIVE, &[], 0, || Err(AccessDenied)),
            Err(AccessDenied)
        );
    }

    #[test]
    fn policy_is_never_clamped_and_only_success_advances_time() {
        let mut g = guard();
        let mut assign = |limit, now, flags: &[&str]| {
            let policy = Policy {
                max_attributes_per_mailbox: limit,
            };
            g.admit(Snapshot { policy, ..LIVE }, flags, now, || Ok(()))
        };
        let sent = &[r"\Sent"];
        assert_eq!(assign(1, 5, sent), Ok(r"\Sent"));
        for limit in [0, MAX_ATTRIBUTES_PER_MAILBOX + 1, usize::MAX] {
            assert_eq!(assign(limit, 100, sent), Err(InvalidPolicy));
        }
        for now in [i64::MIN, -1, 4, i64::MAX] {
            assert_eq!(assign(1, now, sent), Err(InvalidTime));
        }
        assert_eq!(assign(1, 90, &[r"\Sent", r"\Trash"]), Err(LimitExceeded));
        assert_eq!(assign(7, 80, &[r"\Sent"; 8]), Err(LimitExceeded));
        assert_eq!(assign(1, 70, &["private"]), Err(InvalidAttribute));
        assert_eq!(assign(1, 5, sent), Ok(r"\Sent"));
        assert_eq!(assign(1, 6, sent), Ok(r"\Sent"));
    }

    #[test]
    fn foreign_observations_cannot_install_or_discover_a_latch() {
        for binding in [
            Binding {
                tenant_id: 0,
                ..KEY
            },
            Binding {
                mailbox_id: -1,
                ..KEY
            },
            Binding { user_id: 0, ..KEY },
            Binding {
                generation: Generation(0),
                ..KEY
            },
        ] {
            assert_eq!(binding.validate(), Err(AccessDenied));
        }
        for binding in [
            Binding {
                tenant_id: 9,
                ..KEY
            },
            OTHER,
            Binding { user_id: 9, ..KEY },
            Binding {
                generation: Generation(9),
                ..KEY
            },
        ] {
            let mut g = guard();
            let foreign = Snapshot {
                binding,
                revoked: true,
                ..LIVE
            };
            assert_eq!(g.observe(foreign), Err(AccessDenied));
            assert_eq!(g.observe(LIVE), Ok(()));
            assert_eq!(
                g.observe(Snapshot {
                    aborted: true,
                    ..LIVE
                }),
                Err(Aborted)
            );
            assert_eq!(g.observe(foreign), Err(AccessDenied));
            assert_eq!(g.observe(LIVE), Err(Aborted));
        }
    }

    #[test]
    fn terminal_evidence_precedes_authority_clock_policy_and_request() {
        let bad = Snapshot {
            eligible: false,
            read_only: true,
            policy: Policy {
                max_attributes_per_mailbox: 0,
            },
            assignments: None,
            ..LIVE
        };
        for (live, reason) in [
            (
                Snapshot {
                    revoked: true,
                    ..bad
                },
                Revoked,
            ),
            (
                Snapshot {
                    grant: Grant::Revoked,
                    ..bad
                },
                Revoked,
            ),
            (
                Snapshot {
                    aborted: true,
                    ..bad
                },
                Aborted,
            ),
            (
                Snapshot {
                    revoked: true,
                    aborted: true,
                    ..bad
                },
                Revoked,
            ),
        ] {
            let mut g = guard();
            assert_eq!(g.admit(live, &[], -1, || Err(AccessDenied)), Err(reason));
            assert_eq!(
                g.admit(bad, &[], i64::MAX, || Err(AccessDenied)),
                Err(reason)
            );
            assert_eq!(
                g.observe(Snapshot {
                    revoked: true,
                    ..LIVE
                }),
                Err(reason)
            );
            assert_eq!(g.admit(LIVE, &[r"\Sent"], 0, || Ok(())), Err(reason));
        }
    }
}
