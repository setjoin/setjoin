//! NoteSet and ERP references (ARCH-049, #1960, #1981).
//!
//! Use one trusted link for both directions. Supply fresh decisions from the
//! same snapshot on every read, including retries. Never cache a projection
//! across requests. A reducer must recheck any link plan before committing.

use crate::recovery::PageId;

/// Verified session, active mailbox and CompanyTx after both feature gates.
/// Never derive this scope from the requested link.
#[derive(Clone, Copy)]
pub struct Scope {
    pub actor_id: i64,
    pub tenant_id: i64,
    pub mailbox_id: i64,
    pub company_id: i64,
}

#[derive(Clone, Copy, Eq, PartialEq)]
pub struct NoteKey {
    pub tenant_id: i64,
    pub mailbox_id: i64,
    pub page: PageId,
}

/// Numeric IDs are local to a record kind within the active company.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum RecordKind {
    Project,
    ProjectTask,
    Party,
    JournalEntry,
}

#[derive(Clone, Copy, Eq, PartialEq)]
pub struct ErpKey {
    pub tenant_id: i64,
    pub company_id: i64,
    pub kind: RecordKind,
    pub record_id: i64,
}

#[derive(Clone, Copy, Eq, PartialEq)]
pub enum Permission {
    Revoked,
    Read,
    /// Includes read access and explicit permission to create a reference.
    Link,
}

#[derive(Clone, Copy)]
pub struct Grant<K> {
    pub actor_id: i64,
    pub key: K,
    pub permission: Permission,
}

impl<K: Eq> Grant<K> {
    fn permits(&self, actor_id: i64, key: &K, required: Permission) -> bool {
        self.actor_id == actor_id
            && self.key == *key
            && matches!(
                (self.permission, required),
                (Permission::Read | Permission::Link, Permission::Read)
                    | (Permission::Link, Permission::Link)
            )
    }
}

/// Effective page and record decisions include mailbox access, page protection,
/// active company membership and resource ACLs. Use None for stale, deleted,
/// missing or unresolved resources. Only trusted callers supply these facts.
#[derive(Clone, Copy)]
pub struct Access {
    pub scope: Scope,
    pub note: Option<Grant<NoteKey>>,
    pub erp: Option<Grant<ErpKey>>,
}

/// Internal storage snapshot. Revoking the link removes both directions.
/// A reader losing access only affects that reader's projection.
pub enum Reference {
    Active { note: NoteKey, erp: ErpKey },
    Revoked,
}

pub enum Source {
    Note(NoteKey),
    Erp(ErpKey),
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum LinkError {
    Unavailable,
}

/// Only the authorized opposite endpoint is visible. A tombstone carries
/// neither an identifier nor a reason, direction, label or record kind.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum View {
    Note(PageId),
    Erp { kind: RecordKind, record_id: i64 },
    Tombstone,
}

impl Access {
    fn permits(&self, note: &NoteKey, erp: &ErpKey, required: Permission) -> bool {
        let scope = self.scope;
        let page_id = match note.page {
            PageId::PrivateOriginal(id) | PageId::SharedCopy(id) => id,
        };
        scope.actor_id > 0
            && scope.tenant_id > 0
            && scope.mailbox_id > 0
            && scope.company_id > 0
            && note.tenant_id == scope.tenant_id
            && erp.tenant_id == scope.tenant_id
            && note.mailbox_id == scope.mailbox_id
            && erp.company_id == scope.company_id
            && page_id != [0; 16]
            && erp.record_id > 0
            && self
                .note
                .is_some_and(|g| g.permits(scope.actor_id, note, required))
            && self
                .erp
                .is_some_and(|g| g.permits(scope.actor_id, erp, required))
    }

    /// Preflight a new link. Neither side can confer access to the other.
    pub fn plan_link(&self, note: NoteKey, erp: ErpKey) -> Result<Reference, LinkError> {
        if !self.permits(&note, &erp, Permission::Link) {
            return Err(LinkError::Unavailable);
        }
        Ok(Reference::Active { note, erp })
    }

    /// Resolve only from the exact source being displayed. Load the current
    /// reference independently of the request, using None on lookup failure.
    #[must_use]
    pub fn resolve(&self, source: Source, current: Option<&Reference>) -> View {
        let Some(Reference::Active { note, erp }) = current else {
            return View::Tombstone;
        };
        if !self.permits(note, erp, Permission::Read) {
            return View::Tombstone;
        }
        match source {
            Source::Note(key) if key == *note => View::Erp {
                kind: erp.kind,
                record_id: erp.record_id,
            },
            Source::Erp(key) if key == *erp => View::Note(note.page),
            _ => View::Tombstone,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const SCOPE: Scope = Scope {
        actor_id: 1,
        tenant_id: 2,
        mailbox_id: 3,
        company_id: 4,
    };
    const NOTE: NoteKey = NoteKey {
        tenant_id: SCOPE.tenant_id,
        mailbox_id: SCOPE.mailbox_id,
        page: PageId::PrivateOriginal([5; 16]),
    };
    const ERP: ErpKey = ErpKey {
        tenant_id: SCOPE.tenant_id,
        company_id: SCOPE.company_id,
        kind: RecordKind::Project,
        record_id: 6,
    };

    fn grant<K>(scope: Scope, key: K, permission: Permission) -> Grant<K> {
        Grant {
            actor_id: scope.actor_id,
            key,
            permission,
        }
    }

    fn granted(scope: Scope, note: NoteKey, erp: ErpKey) -> Access {
        Access {
            scope,
            note: Some(grant(scope, note, Permission::Link)),
            erp: Some(grant(scope, erp, Permission::Link)),
        }
    }

    fn views(access: &Access, link: Option<&Reference>, note: NoteKey, erp: ErpKey) -> [View; 2] {
        [
            access.resolve(Source::Note(note), link),
            access.resolve(Source::Erp(erp), link),
        ]
    }

    fn denied(access: Access, note: NoteKey, erp: ErpKey) {
        assert_eq!(
            access.plan_link(note, erp).err(),
            Some(LinkError::Unavailable)
        );
        let stored = Reference::Active { note, erp };
        assert_eq!(
            views(&access, Some(&stored), note, erp),
            [View::Tombstone; 2]
        );
    }

    #[test]
    fn one_link_resolves_both_directions_for_each_namespace() -> Result<(), LinkError> {
        for page in [NOTE.page, PageId::SharedCopy([5; 16])] {
            let note = NoteKey { page, ..NOTE };
            for kind in [
                RecordKind::Project,
                RecordKind::ProjectTask,
                RecordKind::Party,
                RecordKind::JournalEntry,
            ] {
                let erp = ErpKey { kind, ..ERP };
                let access = granted(SCOPE, note, erp);
                let link = access.plan_link(note, erp)?;
                let expected = [View::Erp { kind, record_id: 6 }, View::Note(page)];
                assert_eq!(views(&access, Some(&link), note, erp), expected);
            }
        }
        Ok(())
    }

    #[test]
    fn each_endpoint_requires_its_own_current_permission() {
        use Permission::{Link, Read, Revoked};
        let stored = Reference::Active {
            note: NOTE,
            erp: ERP,
        };
        for note in [None, Some(Revoked), Some(Read), Some(Link)] {
            for erp in [None, Some(Revoked), Some(Read), Some(Link)] {
                let access = Access {
                    scope: SCOPE,
                    note: note.map(|p| grant(SCOPE, NOTE, p)),
                    erp: erp.map(|p| grant(SCOPE, ERP, p)),
                };
                if !matches!(note, Some(Read | Link)) || !matches!(erp, Some(Read | Link)) {
                    denied(access, NOTE, ERP);
                    continue;
                }
                assert_eq!(
                    access.plan_link(NOTE, ERP).is_ok(),
                    note == Some(Link) && erp == Some(Link)
                );
                assert_eq!(
                    views(&access, Some(&stored), NOTE, ERP),
                    [
                        View::Erp {
                            kind: ERP.kind,
                            record_id: ERP.record_id
                        },
                        View::Note(NOTE.page)
                    ]
                );
            }
        }
    }

    #[test]
    fn revocation_on_retry_and_absent_links_are_opaque() -> Result<(), LinkError> {
        let access = granted(SCOPE, NOTE, ERP);
        let link = access.plan_link(NOTE, ERP)?;
        let visible = views(&access, Some(&link), NOTE, ERP);
        assert_eq!(visible[1], View::Note(NOTE.page));
        let mut revoked = access;
        revoked.erp = Some(grant(SCOPE, ERP, Permission::Revoked));
        assert_eq!(
            views(&revoked, Some(&link), NOTE, ERP),
            [View::Tombstone; 2]
        );
        // Loss of one viewer's grant does not destroy the stored reference.
        let other = granted(
            Scope {
                actor_id: 9,
                ..SCOPE
            },
            NOTE,
            ERP,
        );
        assert_eq!(views(&other, Some(&link), NOTE, ERP), visible);
        assert_eq!(views(&other, None, NOTE, ERP), [View::Tombstone; 2]);
        assert_eq!(
            views(&other, Some(&Reference::Revoked), NOTE, ERP),
            [View::Tombstone; 2]
        );
        assert_eq!(format!("{:?}", View::Tombstone), "Tombstone");
        assert_eq!(format!("{:?}", LinkError::Unavailable), "Unavailable");
        Ok(())
    }

    #[test]
    fn matching_grants_cannot_override_the_active_scope() {
        for note in [
            NoteKey {
                tenant_id: 9,
                ..NOTE
            },
            NoteKey {
                mailbox_id: 9,
                ..NOTE
            },
        ] {
            denied(granted(SCOPE, note, ERP), note, ERP);
        }
        for erp in [
            ErpKey {
                tenant_id: 9,
                ..ERP
            },
            ErpKey {
                company_id: 9,
                ..ERP
            },
        ] {
            denied(granted(SCOPE, NOTE, erp), NOTE, erp);
        }
    }

    #[test]
    fn grants_must_belong_to_the_current_actor() {
        let access = granted(SCOPE, NOTE, ERP);
        let scope = Scope {
            actor_id: 9,
            ..SCOPE
        };
        let Access { note, erp, .. } = granted(scope, NOTE, ERP);
        denied(Access { note, ..access }, NOTE, ERP);
        denied(Access { erp, ..access }, NOTE, ERP);
        denied(Access { scope, ..access }, NOTE, ERP);
    }

    #[test]
    fn wrong_source_or_substituted_grant_cannot_resolve_an_unrelated_link() {
        let access = granted(SCOPE, NOTE, ERP);
        let stored = Some(&Reference::Active {
            note: NOTE,
            erp: ERP,
        });
        for note in [
            NoteKey {
                page: PageId::SharedCopy([5; 16]),
                ..NOTE
            },
            NoteKey {
                page: PageId::PrivateOriginal([9; 16]),
                ..NOTE
            },
            NoteKey {
                mailbox_id: 9,
                ..NOTE
            },
            NoteKey {
                tenant_id: 9,
                ..NOTE
            },
        ] {
            assert_eq!(access.resolve(Source::Note(note), stored), View::Tombstone);
            denied(granted(SCOPE, note, ERP), NOTE, ERP);
        }
        for erp in [
            ErpKey {
                kind: RecordKind::ProjectTask,
                ..ERP
            },
            ErpKey {
                record_id: 9,
                ..ERP
            },
            ErpKey {
                company_id: 9,
                ..ERP
            },
            ErpKey {
                tenant_id: 9,
                ..ERP
            },
        ] {
            assert_eq!(access.resolve(Source::Erp(erp), stored), View::Tombstone);
            denied(granted(SCOPE, NOTE, erp), NOTE, ERP);
        }
    }

    #[test]
    fn invalid_ids_fail_even_when_all_snapshots_agree() {
        fn invalid_scope(scope: Scope) {
            let note = NoteKey {
                tenant_id: scope.tenant_id,
                mailbox_id: scope.mailbox_id,
                ..NOTE
            };
            let erp = ErpKey {
                tenant_id: scope.tenant_id,
                company_id: scope.company_id,
                ..ERP
            };
            denied(granted(scope, note, erp), note, erp);
        }

        for bad in [0, -1, i64::MIN] {
            invalid_scope(Scope {
                actor_id: bad,
                ..SCOPE
            });
            invalid_scope(Scope {
                tenant_id: bad,
                ..SCOPE
            });
            invalid_scope(Scope {
                mailbox_id: bad,
                ..SCOPE
            });
            invalid_scope(Scope {
                company_id: bad,
                ..SCOPE
            });
            let erp = ErpKey {
                record_id: bad,
                ..ERP
            };
            denied(granted(SCOPE, NOTE, erp), NOTE, erp);
        }
        for page in [
            PageId::PrivateOriginal([0; 16]),
            PageId::SharedCopy([0; 16]),
        ] {
            let note = NoteKey { page, ..NOTE };
            denied(granted(SCOPE, note, ERP), note, ERP);
        }
    }
}
