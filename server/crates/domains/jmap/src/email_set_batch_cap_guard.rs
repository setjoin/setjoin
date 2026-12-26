//! All-or-nothing preflight for one decoded `Email/set` call. Count all entries
//! before filtering or splitting snoozes. Supply live server evidence, never
//! client assertions of authority, draft status, protection or measured size.
//! Count every attachment reference, including inline parts. Recheck the
//! same targets and grants under the writer's lock before effects.
#![forbid(unsafe_code)]

/// Core maxObjectsInSet, shared across all three phases.
pub const MAX_OBJECTS: usize = 128;
/// Match jmap_email_set_create's attachment and logical message limits.
pub const MAX_ATTACHMENTS: usize = 100;
pub const MAX_MIME_BYTES: u64 = 25 * 1024 * 1024;
/// Match SMTP submission's envelope ceiling.
pub const MAX_RECIPIENTS: usize = 1_000;

#[derive(Clone, Copy, Eq, PartialEq)]
pub struct Scope {
    pub tenant_id: i64,
    pub account_id: i64,
}

/// Project only a current `MutateCapability` (owner or full_access) for an
/// enabled mailbox. Take the tenant from the mailbox record. Read, send-as
/// and submit grants alone must yield no write grant.
#[derive(Clone, Copy)]
pub struct WriteGrant {
    pub scope: Scope,
    pub actor_id: i64,
    /// Additional effective permission for creating, editing or deleting drafts.
    pub can_write_drafts: bool,
}

/// Verified session and independently resolved grant. Use None for any
/// missing, revoked or uncertain write authority.
#[derive(Clone, Copy)]
pub struct Access {
    pub tenant_id: i64,
    pub actor_id: i64,
    pub guest: bool,
    pub impersonated: bool,
    pub agent: bool,
    pub grant: Option<WriteGrant>,
}

impl Access {
    fn require_direct_user(self, scope: Scope) -> Result<WriteGrant, Denial> {
        let grant = self.grant.ok_or(Denial::Forbidden)?;
        if self.guest
            || self.impersonated
            || self.agent
            || self.actor_id <= 0
            || self.actor_id != grant.actor_id
            || scope.tenant_id <= 0
            || scope.account_id <= 0
            || self.tenant_id != scope.tenant_id
            || scope != grant.scope
        {
            return Err(Denial::Forbidden);
        }
        Ok(grant)
    }
}

/// Inclusive limits for the admitted account. Each phase also consumes the
/// combined object budget. Invalid configuration denies the whole call.
#[derive(Clone, Copy)]
pub struct Limits {
    pub max_create: usize,
    pub max_update: usize,
    pub max_destroy: usize,
    pub max_objects: usize,
    pub max_attachments: usize,
    pub max_blob_bytes: u64,
    pub max_mime_bytes: u64,
    pub max_recipients: usize,
}

impl Limits {
    fn validate(self) -> Result<(), Denial> {
        let counts = [
            self.max_create,
            self.max_update,
            self.max_destroy,
            self.max_objects,
        ];
        if counts
            .into_iter()
            .any(|count| !(1..=MAX_OBJECTS).contains(&count))
            || !(1..=MAX_ATTACHMENTS).contains(&self.max_attachments)
            || !(1..=MAX_MIME_BYTES).contains(&self.max_mime_bytes)
            || !(1..=self.max_mime_bytes).contains(&self.max_blob_bytes)
            || !(1..=MAX_RECIPIENTS).contains(&self.max_recipients)
        {
            return Err(Denial::InvalidPolicy);
        }
        Ok(())
    }
}

/// Successful ownership/read check for this actor in this account. The
/// digest identifies the object whose stored size was measured.
#[derive(Clone, Copy)]
pub struct Blob {
    pub scope: Scope,
    pub actor_id: i64,
    pub sha256: [u8; 32],
    pub bytes: u64,
}

#[derive(Clone, Copy)]
pub struct Attachment {
    pub blob_id: [u8; 32],
    pub declared_bytes: u64,
    pub verified: Option<Blob>,
}

/// Complete resulting draft, including unchanged parts on replacement.
/// Count recipient occurrences before deduplication. Empty lists are valid.
#[derive(Clone, Copy)]
pub struct Draft<'a> {
    /// Measured headers and body, excluding the separately stored blobs.
    pub raw_mime_bytes: u64,
    pub attachments: &'a [Attachment],
    pub to: usize,
    pub cc: usize,
    pub bcc: usize,
}

#[derive(Clone, Copy, Eq, PartialEq)]
pub enum Protection {
    Clear,
    Immutable,
    LegalHold,
}

#[derive(Clone, Copy)]
pub struct StoredMessage {
    pub scope: Scope,
    pub message_id: i64,
    pub is_draft: bool,
    /// Only a positive Clear observation permits destruction.
    pub protection: Option<Protection>,
}

#[derive(Clone, Copy)]
pub struct Target {
    pub message_id: i64,
    pub current: Option<StoredMessage>,
}

#[derive(Clone, Copy)]
pub struct Update<'a> {
    pub target: Target,
    /// None only for metadata changes such as keywords, labels or snooze.
    pub replacement: Option<Draft<'a>>,
}

#[derive(Clone, Copy, Default)]
pub struct Batch<'a> {
    pub create: &'a [Draft<'a>],
    pub update: &'a [Update<'a>],
    pub destroy: &'a [Target],
}

impl<'a> Batch<'a> {
    fn drafts(self) -> impl Iterator<Item = Draft<'a>> {
        self.create
            .iter()
            .copied()
            .chain(self.update.iter().filter_map(|u| u.replacement))
    }
}

/// No request text, identifiers, per-item positions or partial totals.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Denial {
    Forbidden,
    InvalidPolicy,
    TooManyObjects,
    TooManyAttachments,
    InvalidAttachment,
    BlobTooLarge,
    MimeTooLarge,
    TooManyRecipients,
    Protected,
    Overflow,
}

impl Target {
    fn authorize(self, grant: WriteGrant) -> Result<StoredMessage, Denial> {
        let current = self.current.ok_or(Denial::Forbidden)?;
        if self.message_id <= 0
            || self.message_id != current.message_id
            || current.scope != grant.scope
            || (current.is_draft && !grant.can_write_drafts)
        {
            return Err(Denial::Forbidden);
        }
        Ok(current)
    }
}

impl Draft<'_> {
    fn authorize_blobs(self, grant: WriteGrant) -> Result<(), Denial> {
        if self.attachments.len() > MAX_ATTACHMENTS {
            return Err(Denial::TooManyAttachments);
        }
        for attachment in self.attachments {
            let blob = attachment.verified.ok_or(Denial::Forbidden)?;
            if blob.scope != grant.scope
                || blob.actor_id != grant.actor_id
                || blob.sha256 != attachment.blob_id
            {
                return Err(Denial::Forbidden);
            }
        }
        Ok(())
    }

    fn check(self, limits: Limits) -> Result<(), Denial> {
        if self.attachments.len() > limits.max_attachments {
            return Err(Denial::TooManyAttachments);
        }
        let recipients = self
            .to
            .checked_add(self.cc)
            .and_then(|count| count.checked_add(self.bcc))
            .ok_or(Denial::Overflow)?;
        if recipients > limits.max_recipients {
            return Err(Denial::TooManyRecipients);
        }

        // Charge every occurrence, including repeated references to one blob.
        let mut bytes = self.raw_mime_bytes;
        for attachment in self.attachments {
            let blob = attachment.verified.ok_or(Denial::Forbidden)?;
            if blob.bytes != attachment.declared_bytes {
                return Err(Denial::InvalidAttachment);
            }
            if blob.bytes > limits.max_blob_bytes {
                return Err(Denial::BlobTooLarge);
            }
            bytes = bytes.checked_add(blob.bytes).ok_or(Denial::Overflow)?;
        }
        if bytes > limits.max_mime_bytes {
            return Err(Denial::MimeTooLarge);
        }
        Ok(())
    }
}

/// Admit only the complete batch. An authorized zero-phase call remains valid.
pub fn admit(scope: Scope, access: Access, limits: Limits, batch: Batch<'_>) -> Result<(), Denial> {
    let grant = access.require_direct_user(scope)?;
    if !batch.create.is_empty() && !grant.can_write_drafts {
        return Err(Denial::Forbidden);
    }
    let count = batch
        .create
        .len()
        .checked_add(batch.update.len())
        .and_then(|n| n.checked_add(batch.destroy.len()))
        .ok_or(Denial::Overflow)?;
    if count > MAX_OBJECTS {
        return Err(Denial::TooManyObjects);
    }

    // Authorize every target before exposing policy or protection diagnostics.
    for update in batch.update {
        let message = update.target.authorize(grant)?;
        if update.replacement.is_some() && !message.is_draft {
            return Err(Denial::Forbidden);
        }
    }
    for target in batch.destroy {
        target.authorize(grant)?;
    }
    for draft in batch.drafts() {
        draft.authorize_blobs(grant)?;
    }

    limits.validate()?;
    if count > limits.max_objects
        || batch.create.len() > limits.max_create
        || batch.update.len() > limits.max_update
        || batch.destroy.len() > limits.max_destroy
    {
        return Err(Denial::TooManyObjects);
    }
    for update in batch.update {
        if update.replacement.is_some()
            && update
                .target
                .current
                .and_then(|message| message.protection)
                != Some(Protection::Clear)
        {
            return Err(Denial::Protected);
        }
    }
    for target in batch.destroy {
        if target.current.and_then(|message| message.protection) != Some(Protection::Clear) {
            return Err(Denial::Protected);
        }
    }
    for draft in batch.drafts() {
        draft.check(limits)?;
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    const SCOPE: Scope = Scope {
        tenant_id: 1,
        account_id: 2,
    };
    const FOREIGN: Scope = Scope {
        tenant_id: 9,
        ..SCOPE
    };
    const GRANT: WriteGrant = WriteGrant {
        scope: SCOPE,
        actor_id: 3,
        can_write_drafts: true,
    };
    const ACCESS: Access = Access {
        tenant_id: SCOPE.tenant_id,
        actor_id: GRANT.actor_id,
        guest: false,
        impersonated: false,
        agent: false,
        grant: Some(GRANT),
    };
    const LIMITS: Limits = Limits {
        max_create: 2,
        max_update: 2,
        max_destroy: 2,
        max_objects: 3,
        max_attachments: 2,
        max_blob_bytes: 4,
        max_mime_bytes: 10,
        max_recipients: 3,
    };
    const BLOB: Blob = Blob {
        scope: SCOPE,
        actor_id: GRANT.actor_id,
        sha256: [7; 32],
        bytes: 4,
    };
    const PART: Attachment = Attachment {
        blob_id: BLOB.sha256,
        declared_bytes: 4,
        verified: Some(BLOB),
    };
    const DRAFT: Draft<'static> = Draft {
        raw_mime_bytes: 2,
        attachments: &[PART, PART],
        to: 1,
        cc: 1,
        bcc: 1,
    };
    const STORED: StoredMessage = StoredMessage {
        scope: SCOPE,
        message_id: 4,
        is_draft: false,
        protection: Some(Protection::Clear),
    };
    const TARGET: Target = Target {
        message_id: STORED.message_id,
        current: Some(STORED),
    };
    const DRAFT_TARGET: Target = Target {
        message_id: 5,
        current: Some(StoredMessage {
            message_id: 5,
            is_draft: true,
            ..STORED
        }),
    };
    const EDIT: Update<'static> = Update {
        target: DRAFT_TARGET,
        replacement: Some(DRAFT),
    };
    const MIXED: Batch<'static> = Batch {
        create: &[DRAFT],
        update: &[EDIT],
        destroy: &[TARGET],
    };

    #[test]
    fn scope_and_direct_write_authority_precede_all_diagnostics() {
        let invalid = Limits {
            max_objects: 0,
            ..LIMITS
        };
        let oversized = Batch {
            create: &[DRAFT; MAX_OBJECTS + 1],
            ..MIXED
        };
        for access in [
            Access {
                guest: true,
                ..ACCESS
            },
            Access {
                impersonated: true,
                ..ACCESS
            },
            Access {
                agent: true,
                ..ACCESS
            },
            Access {
                grant: None,
                ..ACCESS
            },
            Access {
                tenant_id: 9,
                ..ACCESS
            },
            Access {
                actor_id: 6,
                ..ACCESS
            },
            Access {
                actor_id: 0,
                grant: Some(WriteGrant {
                    actor_id: 0,
                    ..GRANT
                }),
                ..ACCESS
            },
            Access {
                grant: Some(WriteGrant {
                    scope: FOREIGN,
                    ..GRANT
                }),
                ..ACCESS
            },
        ] {
            assert_eq!(
                admit(SCOPE, access, invalid, oversized),
                Err(Denial::Forbidden)
            );
        }
        for scope in [
            FOREIGN,
            Scope {
                account_id: 9,
                ..SCOPE
            },
        ] {
            assert_eq!(
                admit(scope, ACCESS, invalid, oversized),
                Err(Denial::Forbidden)
            );
        }
        for scope in [
            Scope {
                tenant_id: 0,
                ..SCOPE
            },
            Scope {
                account_id: -1,
                ..SCOPE
            },
        ] {
            let access = Access {
                tenant_id: scope.tenant_id,
                grant: Some(WriteGrant { scope, ..GRANT }),
                ..ACCESS
            };
            assert_eq!(
                admit(scope, access, invalid, oversized),
                Err(Denial::Forbidden)
            );
        }
    }

    #[test]
    fn draft_acl_covers_each_phase_without_blocking_ordinary_metadata() {
        let access = Access {
            grant: Some(WriteGrant {
                can_write_drafts: false,
                ..GRANT
            }),
            ..ACCESS
        };
        let empty = Batch::default();
        for batch in [
            Batch {
                create: &[DRAFT],
                ..empty
            },
            Batch {
                update: &[EDIT],
                ..empty
            },
            Batch {
                update: &[Update {
                    target: DRAFT_TARGET,
                    replacement: None,
                }],
                ..empty
            },
            Batch {
                destroy: &[DRAFT_TARGET],
                ..empty
            },
        ] {
            assert_eq!(admit(SCOPE, access, LIMITS, batch), Err(Denial::Forbidden));
        }
        let metadata = [Update {
            target: TARGET,
            replacement: None,
        }];
        let batch = Batch {
            update: &metadata,
            ..empty
        };
        assert_eq!(admit(SCOPE, access, LIMITS, batch), Ok(()));
        let rewrite = [Update {
            target: TARGET,
            ..EDIT
        }];
        let batch = Batch {
            update: &rewrite,
            ..empty
        };
        assert_eq!(admit(SCOPE, ACCESS, LIMITS, batch), Err(Denial::Forbidden));
    }

    #[test]
    fn rejects_out_of_range_limits_even_on_an_empty_call() {
        let empty = Batch::default();
        assert_eq!(admit(SCOPE, ACCESS, LIMITS, empty), Ok(()));
        for limits in [
            Limits {
                max_create: 0,
                ..LIMITS
            },
            Limits {
                max_update: MAX_OBJECTS + 1,
                ..LIMITS
            },
            Limits {
                max_destroy: usize::MAX,
                ..LIMITS
            },
            Limits {
                max_objects: MAX_OBJECTS + 1,
                ..LIMITS
            },
            Limits {
                max_attachments: MAX_ATTACHMENTS + 1,
                ..LIMITS
            },
            Limits {
                max_blob_bytes: 0,
                ..LIMITS
            },
            Limits {
                max_blob_bytes: LIMITS.max_mime_bytes + 1,
                ..LIMITS
            },
            Limits {
                max_mime_bytes: MAX_MIME_BYTES + 1,
                ..LIMITS
            },
            Limits {
                max_recipients: MAX_RECIPIENTS + 1,
                ..LIMITS
            },
        ] {
            assert_eq!(
                admit(SCOPE, ACCESS, limits, empty),
                Err(Denial::InvalidPolicy)
            );
        }
    }

    #[test]
    fn phase_and_combined_limits_charge_every_entry() {
        assert_eq!(admit(SCOPE, ACCESS, LIMITS, MIXED), Ok(()));
        let empty = Batch::default();
        for batch in [
            Batch {
                create: &[DRAFT; 3],
                ..empty
            },
            Batch {
                update: &[EDIT; 3],
                ..empty
            },
            Batch {
                destroy: &[TARGET; 3],
                ..empty
            },
            Batch {
                create: &[DRAFT; 2],
                ..MIXED
            },
            Batch {
                destroy: &[TARGET; MAX_OBJECTS + 1],
                ..empty
            },
        ] {
            assert_eq!(
                admit(SCOPE, ACCESS, LIMITS, batch),
                Err(Denial::TooManyObjects)
            );
        }
        let limits = Limits {
            max_create: MAX_OBJECTS,
            max_objects: MAX_OBJECTS,
            ..LIMITS
        };
        let full = Batch {
            create: &[DRAFT; MAX_OBJECTS],
            ..empty
        };
        assert_eq!(admit(SCOPE, ACCESS, limits, full), Ok(()));
    }

    #[test]
    fn hard_message_limits_are_inclusive() {
        let limits = Limits {
            max_attachments: MAX_ATTACHMENTS,
            max_blob_bytes: MAX_MIME_BYTES,
            max_mime_bytes: MAX_MIME_BYTES,
            max_recipients: MAX_RECIPIENTS,
            ..LIMITS
        };
        let parts = [PART; MAX_ATTACHMENTS];
        let draft = Draft {
            raw_mime_bytes: MAX_MIME_BYTES - 100 * PART.declared_bytes,
            attachments: &parts,
            to: MAX_RECIPIENTS,
            cc: 0,
            bcc: 0,
        };
        let batch = Batch {
            create: &[draft],
            ..MIXED
        };
        assert_eq!(admit(SCOPE, ACCESS, limits, batch), Ok(()));

        let oversized = Draft {
            attachments: &[PART; MAX_ATTACHMENTS + 1],
            ..draft
        };
        let batch = Batch {
            create: &[oversized],
            ..MIXED
        };
        assert_eq!(
            admit(SCOPE, ACCESS, limits, batch),
            Err(Denial::TooManyAttachments)
        );
    }

    fn check_draft(draft: Draft<'_>, expected: Result<(), Denial>) {
        let create = [draft];
        let update = [Update {
            replacement: Some(draft),
            ..EDIT
        }];
        for batch in [
            Batch {
                create: &create,
                ..MIXED
            },
            Batch {
                update: &update,
                ..MIXED
            },
        ] {
            assert_eq!(admit(SCOPE, ACCESS, LIMITS, batch), expected);
        }
    }

    #[test]
    fn blob_evidence_binds_the_account_actor_and_exact_object() {
        for verified in [
            None,
            Some(Blob {
                scope: FOREIGN,
                ..BLOB
            }),
            Some(Blob {
                actor_id: 8,
                ..BLOB
            }),
            Some(Blob {
                sha256: [8; 32],
                ..BLOB
            }),
        ] {
            let parts = [Attachment { verified, ..PART }];
            check_draft(
                Draft {
                    attachments: &parts,
                    bcc: usize::MAX,
                    ..DRAFT
                },
                Err(Denial::Forbidden),
            );
        }
    }

    #[test]
    fn attachment_count_size_and_total_use_stored_bytes_per_occurrence() {
        check_draft(DRAFT, Ok(()));
        check_draft(
            Draft {
                attachments: &[PART; 3],
                ..DRAFT
            },
            Err(Denial::TooManyAttachments),
        );
        let mismatch = Attachment {
            declared_bytes: 0,
            ..PART
        };
        check_draft(
            Draft {
                attachments: &[mismatch],
                ..DRAFT
            },
            Err(Denial::InvalidAttachment),
        );
        let large = Attachment {
            declared_bytes: 5,
            verified: Some(Blob { bytes: 5, ..BLOB }),
            ..PART
        };
        check_draft(
            Draft {
                attachments: &[large],
                ..DRAFT
            },
            Err(Denial::BlobTooLarge),
        );
        check_draft(
            Draft {
                raw_mime_bytes: 3,
                ..DRAFT
            },
            Err(Denial::MimeTooLarge),
        );
        check_draft(
            Draft {
                raw_mime_bytes: 11,
                attachments: &[],
                ..DRAFT
            },
            Err(Denial::MimeTooLarge),
        );
        check_draft(
            Draft {
                raw_mime_bytes: u64::MAX,
                ..DRAFT
            },
            Err(Denial::Overflow),
        );
    }

    #[test]
    fn counts_all_recipient_lists_per_message_with_checked_addition() {
        check_draft(
            Draft {
                to: 0,
                cc: 0,
                bcc: 0,
                ..DRAFT
            },
            Ok(()),
        );
        check_draft(Draft { bcc: 2, ..DRAFT }, Err(Denial::TooManyRecipients));
        check_draft(
            Draft {
                to: usize::MAX,
                ..DRAFT
            },
            Err(Denial::Overflow),
        );
        check_draft(
            Draft {
                bcc: usize::MAX,
                ..DRAFT
            },
            Err(Denial::Overflow),
        );
    }

    #[test]
    fn destroy_requires_explicit_clear_and_denies_the_entire_batch() {
        for protection in [
            None,
            Some(Protection::Immutable),
            Some(Protection::LegalHold),
        ] {
            let target = Target {
                current: Some(StoredMessage {
                    protection,
                    ..STORED
                }),
                ..TARGET
            };
            let batch = Batch {
                destroy: &[target],
                ..MIXED
            };
            assert_eq!(admit(SCOPE, ACCESS, LIMITS, batch), Err(Denial::Protected));
        }
    }

    #[test]
    fn missing_or_foreign_targets_mask_earlier_diagnostics() {
        let bad = Draft {
            to: usize::MAX,
            ..DRAFT
        };
        for current in [
            None,
            Some(StoredMessage {
                scope: FOREIGN,
                ..STORED
            }),
            Some(StoredMessage {
                message_id: 99,
                ..STORED
            }),
        ] {
            let target = Target { current, ..TARGET };
            let destroy = [target];
            let update = [Update {
                target,
                replacement: None,
            }];
            let batch = Batch {
                create: &[bad],
                ..MIXED
            };
            for attempt in [
                Batch {
                    destroy: &destroy,
                    ..batch
                },
                Batch {
                    update: &update,
                    ..batch
                },
            ] {
                let denial = admit(SCOPE, ACCESS, LIMITS, attempt);
                assert_eq!(denial, Err(Denial::Forbidden));
                assert_eq!(format!("{denial:?}"), "Err(Forbidden)");
            }
        }
    }
}
