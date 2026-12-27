//! RFC 9208 admission for one resolved mailbox. Supply the authenticated scope
//! separately from a complete snapshot of current mailbox rights and roots.
//! Refresh both for every command. Only receipts and errors are safe to log.
//!
//! Preflight neither authorizes a write nor reserves capacity. Recheck the
//! command's write rights and all limits in the committing transaction.
#![forbid(unsafe_code)]

use crate::acl_rights_matrix::EffectiveRights;
use crate::quota_move::{QuotaResource, QuotaRoot};
pub use crate::quota_tree_guard::{Scope, MAX_ROOTS};
use crate::shared_namespace::Permission;

pub const MAX_NAME_BYTES: usize = 4096;
const MAX_RESOURCES: usize = 4;

/// Bind each row independently, even when multiple tenants use the default root.
#[derive(Clone, Copy)]
pub struct ScopedRoot<'a> {
    pub scope: Scope,
    pub root: QuotaRoot<'a>,
}

/// The host resolves rights for this exact scope. An empty slice on a read
/// means a confirmed absence of roots. Never substitute it for a failed read.
pub struct Snapshot<'a> {
    pub scope: Scope,
    pub rights: &'a EffectiveRights,
    pub roots: &'a [ScopedRoot<'a>],
}

#[derive(Clone, Copy, Default)]
pub struct Delta {
    /// STORAGE units of 1024 octets, rounded up before admission.
    pub storage: u64,
    pub messages: u64,
    pub mailboxes: u64,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Operation {
    GetQuota,
    GetQuotaRoot,
    Preflight,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Receipt {
    pub operation: Operation,
    pub root_count: usize,
    pub resource_count: usize,
}

/// Keep response data out of diagnostics. Pass only the authorized data to
/// the corresponding encoder in [crate::quota_move].
pub struct Disclosure<T> {
    pub data: T,
    pub receipt: Receipt,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Error {
    AccessDenied,
    InvalidRoot,
    DuplicateRoot,
    InvalidResources,
    MissingLimit,
    Capacity,
    Overflow,
    OverQuota(QuotaResource),
}

// Root names are opaque and case-sensitive. The default root is named "".
fn validate_name(name: &str) -> Result<(), Error> {
    if name.len() > MAX_NAME_BYTES
        || name.chars().any(|ch| {
            ch.is_control()
                || matches!(
                    ch,
                    '\u{061c}' | '\u{200b}' | '\u{200e}' | '\u{200f}'
                        | '\u{2028}'..='\u{202e}'
                        | '\u{2066}'..='\u{206f}'
                        | '\u{feff}'
                )
        })
    {
        return Err(Error::InvalidRoot);
    }
    Ok(())
}

impl<'a> Snapshot<'a> {
    fn validate(&self, authenticated: Scope) -> Result<usize, Error> {
        if authenticated.tenant_id <= 0
            || authenticated.user_id <= 0
            || authenticated.mailbox_id <= 0
            || self.scope != authenticated
            || !self.rights.allows(Permission::Lookup)
            || !self.rights.allows(Permission::Read)
        {
            return Err(Error::AccessDenied);
        }
        if self.roots.len() > MAX_ROOTS {
            return Err(Error::Capacity);
        }
        // Check ownership of the entire set before inspecting any quota data.
        if self.roots.iter().any(|row| row.scope != authenticated) {
            return Err(Error::AccessDenied);
        }

        let mut count = 0usize;
        let mut rows = self.roots;
        while let Some((row, rest)) = rows.split_first() {
            let root = row.root;
            validate_name(root.name)?;
            if rest.iter().any(|other| other.root.name == root.name) {
                return Err(Error::DuplicateRoot);
            }
            let mut resources = root.resources;
            if resources.len() > MAX_RESOURCES {
                return Err(Error::InvalidResources);
            }
            count = count.checked_add(resources.len()).ok_or(Error::Overflow)?;
            while let Some((quota, others)) = resources.split_first() {
                if others.iter().any(|q| q.resource == quota.resource) {
                    return Err(Error::InvalidResources);
                }
                resources = others;
            }
            rows = rest;
        }
        Ok(count)
    }

    /// Return only the exact requested root. An unknown root and a foreign
    /// root are indistinguishable. Existing overages remain visible on reads.
    pub fn get_quota(
        &self,
        authenticated: Scope,
        name: &str,
    ) -> Result<Disclosure<QuotaRoot<'a>>, Error> {
        self.validate(authenticated)?;
        validate_name(name)?;
        let row = self
            .roots
            .iter()
            .find(|row| row.root.name == name)
            .ok_or(Error::AccessDenied)?;
        Ok(Disclosure {
            data: row.root,
            receipt: Receipt {
                operation: Operation::GetQuota,
                root_count: 1,
                resource_count: row.root.resources.len(),
            },
        })
    }

    /// Return the complete ordered QUOTAROOT and QUOTA data or nothing.
    pub fn get_quota_root(
        &self,
        authenticated: Scope,
    ) -> Result<Disclosure<Vec<QuotaRoot<'a>>>, Error> {
        let resource_count = self.validate(authenticated)?;
        let mut data = Vec::new();
        data.try_reserve_exact(self.roots.len())
            .map_err(|_| Error::Capacity)?;
        data.extend(self.roots.iter().map(|row| row.root));
        Ok(Disclosure {
            data,
            receipt: Receipt {
                operation: Operation::GetQuotaRoot,
                root_count: self.roots.len(),
                resource_count,
            },
        })
    }

    /// Apply the full charge to every applicable root. A positive charge
    /// requires an explicit limit somewhere in the snapshot. Even a zero
    /// charge must fit any existing limit, including a hard limit of zero.
    pub fn preflight(&self, authenticated: Scope, delta: Delta) -> Result<Receipt, Error> {
        let resource_count = self.validate(authenticated)?;
        if resource_count == 0 {
            return Err(Error::MissingLimit);
        }
        for (resource, charge) in [
            (QuotaResource::Storage, delta.storage),
            (QuotaResource::Message, delta.messages),
            (QuotaResource::Mailbox, delta.mailboxes),
            // This preflight does not cover annotation writes.
            (QuotaResource::AnnotationStorage, 0),
        ] {
            let mut covered = false;
            for quota in self.roots.iter().flat_map(|row| row.root.resources) {
                if quota.resource == resource {
                    covered = true;
                    if quota.usage.checked_add(charge).ok_or(Error::Overflow)? > quota.limit {
                        return Err(Error::OverQuota(resource));
                    }
                }
            }
            if charge != 0 && !covered {
                return Err(Error::MissingLimit);
            }
        }
        Ok(Receipt {
            operation: Operation::Preflight,
            root_count: self.roots.len(),
            resource_count,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::acl_rights_matrix::{evaluate, DelegateRole};
    use crate::quota_move::{encode_getquotaroot, encode_quota, Quota};
    use crate::shared_namespace::Grant;
    use QuotaResource::{AnnotationStorage, Mailbox, Message, Storage};

    const SCOPE: Scope = Scope {
        tenant_id: 101,
        user_id: 202,
        mailbox_id: 303,
    };

    fn reader() -> EffectiveRights {
        evaluate(DelegateRole::Reviewer.grant(), "")
    }

    fn quota(resource: QuotaResource, usage: u64, limit: u64) -> Quota {
        Quota {
            resource,
            usage,
            limit,
        }
    }

    fn row<'a>(name: &'a str, resources: &'a [Quota]) -> ScopedRoot<'a> {
        ScopedRoot {
            scope: SCOPE,
            root: QuotaRoot { name, resources },
        }
    }

    fn snapshot<'a>(rights: &'a EffectiveRights, roots: &'a [ScopedRoot<'a>]) -> Snapshot<'a> {
        Snapshot {
            scope: SCOPE,
            rights,
            roots,
        }
    }

    fn rejected(view: &Snapshot<'_>, auth: Scope, error: Error) {
        assert_eq!(view.get_quota(auth, "").err(), Some(error));
        assert_eq!(view.get_quota_root(auth).err(), Some(error));
        assert_eq!(view.preflight(auth, Delta::default()), Err(error));
    }

    #[test]
    fn exact_root_and_ordered_mailbox_reads_keep_receipts_private() -> Result<(), Error> {
        let rights = reader();
        let resources = [quota(Message, 9876, 4567), quota(Storage, 12, 20)];
        let roots = [row("", &[]), row("Private", &resources)];
        let view = snapshot(&rights, &roots);
        let single = view.get_quota(SCOPE, "Private")?;
        assert_eq!(
            encode_quota(single.data).as_deref(),
            Ok("* QUOTA \"Private\" (MESSAGE 9876 4567 STORAGE 12 20)\r\n")
        );
        assert_eq!(
            single.receipt,
            Receipt {
                operation: Operation::GetQuota,
                root_count: 1,
                resource_count: 2,
            }
        );
        assert_eq!(
            view.get_quota(SCOPE, "private").err(),
            Some(Error::AccessDenied)
        );
        let all = view.get_quota_root(SCOPE)?;
        assert_eq!(
            encode_getquotaroot("Inbox", &all.data).as_deref(),
            Ok(concat!(
                "* QUOTAROOT \"Inbox\" \"\" \"Private\"\r\n",
                "* QUOTA \"\" ()\r\n",
                "* QUOTA \"Private\" (MESSAGE 9876 4567 STORAGE 12 20)\r\n"
            ))
        );
        assert_eq!(
            format!("{:?}", all.receipt),
            "Receipt { operation: GetQuotaRoot, root_count: 2, resource_count: 2 }"
        );
        assert_eq!(
            view.preflight(SCOPE, Delta::default()),
            Err(Error::OverQuota(Message))
        );
        Ok(())
    }

    #[test]
    fn scope_and_acl_precede_names_counters_and_empty_results() {
        let rights = reader();
        let malformed = [row("\n", &[])];
        for denied in [
            evaluate(Grant::Revoked, ""),
            evaluate(DelegateRole::Owner.grant(), "-l"),
            evaluate(DelegateRole::Owner.grant(), "-r"),
            evaluate(DelegateRole::Reviewer.grant(), "-?"),
        ] {
            rejected(&snapshot(&denied, &malformed), SCOPE, Error::AccessDenied);
            rejected(&snapshot(&denied, &[]), SCOPE, Error::AccessDenied);
        }
        for invalid in [
            Scope {
                tenant_id: 0,
                ..SCOPE
            },
            Scope {
                user_id: -1,
                ..SCOPE
            },
            Scope {
                mailbox_id: 0,
                ..SCOPE
            },
        ] {
            let view = Snapshot {
                scope: invalid,
                ..snapshot(&rights, &[])
            };
            rejected(&view, invalid, Error::AccessDenied);
        }
        for foreign in [
            Scope {
                tenant_id: 102,
                ..SCOPE
            },
            Scope {
                user_id: 203,
                ..SCOPE
            },
            Scope {
                mailbox_id: 304,
                ..SCOPE
            },
        ] {
            rejected(&snapshot(&rights, &[]), foreign, Error::AccessDenied);
            let resources = [quota(Storage, u64::MAX, 0)];
            let roots = [
                row("", &resources),
                ScopedRoot {
                    scope: foreign,
                    ..row("\n", &[])
                },
            ];
            rejected(&snapshot(&rights, &roots), SCOPE, Error::AccessDenied);
        }
    }

    #[test]
    fn names_are_byte_bounded_and_checked_on_both_sides_of_lookup() {
        let rights = reader();
        let boundary = "é".repeat(MAX_NAME_BYTES / 2);
        let roots = [row(&boundary, &[])];
        let view = snapshot(&rights, &roots);
        assert!(view.get_quota(SCOPE, &boundary).is_ok());
        let oversized = format!("{boundary}x");
        for name in [
            oversized.as_str(),
            "\0",
            "a\r\n",
            "\u{0085}",
            "\u{061c}",
            "\u{200e}",
            "\u{200f}",
            "\u{2028}",
            "\u{2029}",
            "\u{202e}",
            "\u{2066}",
            "\u{2069}",
        ] {
            assert_eq!(view.get_quota(SCOPE, name).err(), Some(Error::InvalidRoot));
            let bad = [row("", &[]), row(name, &[])];
            rejected(&snapshot(&rights, &bad), SCOPE, Error::InvalidRoot);
        }
    }

    #[test]
    fn reject_ambiguous_or_oversized_sets_before_returning_a_valid_prefix() {
        let rights = reader();
        let q = quota(Storage, 1, 0);
        let resources = [q];
        let first = row("", &resources);
        for roots in [[first, first], [first, row("", &[])]] {
            rejected(&snapshot(&rights, &roots), SCOPE, Error::DuplicateRoot);
        }
        for invalid in [&[q, q][..], &[q; MAX_RESOURCES + 1][..]] {
            let roots = [first, row("second", invalid)];
            rejected(&snapshot(&rights, &roots), SCOPE, Error::InvalidResources);
        }
        let names: Vec<_> = (0..MAX_ROOTS).map(|n| n.to_string()).collect();
        let mut roots: Vec<_> = names.iter().map(|name| row(name, &resources)).collect();
        assert!(snapshot(&rights, &roots).get_quota_root(SCOPE).is_ok());
        roots.push(first);
        rejected(&snapshot(&rights, &roots), SCOPE, Error::Capacity);
    }

    #[test]
    fn every_root_must_fit_the_full_charge_in_each_resource() {
        let rights = reader();
        let delta = Delta {
            storage: 3,
            messages: 2,
            mailboxes: 1,
        };
        let first = [
            quota(Storage, 7, 10),
            quota(Message, 6, 8),
            quota(Mailbox, 0, 1),
            quota(AnnotationStorage, 0, 0),
        ];
        for (resource, charge) in [(Storage, 3), (Message, 2), (Mailbox, 1)] {
            for (usage, limit, expected) in [
                (
                    u64::MAX - charge,
                    u64::MAX,
                    Ok(Receipt {
                        operation: Operation::Preflight,
                        root_count: 2,
                        resource_count: 5,
                    }),
                ),
                (0, charge - 1, Err(Error::OverQuota(resource))),
                (u64::MAX, u64::MAX, Err(Error::Overflow)),
            ] {
                let second = [quota(resource, usage, limit)];
                let roots = [row("", &first), row("secondary", &second)];
                assert_eq!(snapshot(&rights, &roots).preflight(SCOPE, delta), expected);
            }
        }
    }

    #[test]
    fn no_roots_empty_resources_and_missing_limits_do_not_grant_capacity() -> Result<(), Error> {
        let rights = reader();
        let empty = snapshot(&rights, &[]);
        assert!(empty.get_quota_root(SCOPE)?.data.is_empty());
        assert_eq!(empty.get_quota(SCOPE, "").err(), Some(Error::AccessDenied));
        let roots = [row("", &[])];
        let default_root = snapshot(&rights, &roots);
        assert!(default_root.get_quota(SCOPE, "")?.data.resources.is_empty());
        for view in [empty, default_root] {
            assert_eq!(
                view.preflight(SCOPE, Delta::default()),
                Err(Error::MissingLimit)
            );
        }
        let storage = [quota(Storage, 0, 0)];
        let messages = [quota(Message, 1, 2)];
        let roots = [row("", &storage), row("other", &messages)];
        let view = snapshot(&rights, &roots);
        let mut delta = Delta {
            messages: 1,
            ..Delta::default()
        };
        assert!(view.preflight(SCOPE, delta).is_ok());
        delta.mailboxes = 1;
        assert_eq!(view.preflight(SCOPE, delta), Err(Error::MissingLimit));
        Ok(())
    }
}
