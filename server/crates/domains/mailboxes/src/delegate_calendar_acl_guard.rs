//! Exchange delegate access to one owner's calendar. Resolve the delegate and
//! guest status from authentication, the target and entries from storage, and
//! the effective grant from the live ACL. Never take these facts from a client.
//! Recheck on every use, including retries, under the same protection against
//! revocation and item changes as the read or write. Do not cache an allow.
#![forbid(unsafe_code)]

#[derive(Clone, Copy, Eq, PartialEq)]
pub struct Scope {
    pub tenant_id: i64,
    pub owner_mailbox_id: i64,
    pub delegate_id: i64,
}

#[derive(Clone, Copy)]
pub struct Context {
    pub scope: Scope,
    pub is_guest: bool,
    /// Trusted Unix seconds.
    pub now: i64,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum DelegateRole {
    AvailabilityOnly,
    LimitedDetails,
    Reviewer,
    Editor,
}

/// All refusals look alike, including missing and concealed entries.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Denied;

/// Only exact Exchange calendar folder rights. A mailbox right or a sharing
/// flag alone cannot establish a calendar role.
impl std::str::FromStr for DelegateRole {
    type Err = Denied;

    fn from_str(right: &str) -> Result<Self, Self::Err> {
        match right {
            "AvailabilityOnly" => Ok(Self::AvailabilityOnly),
            "LimitedDetails" => Ok(Self::LimitedDetails),
            "Reviewer" => Ok(Self::Reviewer),
            "Editor" => Ok(Self::Editor),
            _ => Err(Denied),
        }
    }
}

impl TryFrom<&str> for DelegateRole {
    type Error = Denied;

    fn try_from(right: &str) -> Result<Self, Self::Error> {
        right.parse()
    }
}

#[derive(Clone, Copy)]
pub struct LiveGrant {
    pub scope: Scope,
    pub role: DelegateRole,
    pub revoked: bool,
    /// First excluded Unix second. None means explicitly non-expiring.
    pub expires_at: Option<i64>,
    pub can_view_private: bool,
}

/// Stored entry before any change. Supply None for a missing entry or
/// uncertain privacy classification.
#[derive(Clone, Copy)]
pub struct Entry {
    pub tenant_id: i64,
    pub owner_mailbox_id: i64,
    pub private: bool,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum ReadLevel {
    /// Time interval and free/busy status only.
    Availability,
    /// Availability plus subject and location only.
    Limited,
    Full,
}

#[derive(Clone, Copy)]
pub enum Operation {
    Read {
        entry: Option<Entry>,
        level: ReadLevel,
    },
    Create {
        private: bool,
    },
    Update {
        entry: Option<Entry>,
        new_private: bool,
    },
    Delete(Option<Entry>),
    ModifyDelegates,
}

/// Supply exactly one resolved grant for this scope. Pass an empty slice on
/// incomplete reads. Success covers only this operation and read projection.
/// Check each entry before exposing even its availability. Sending invitations
/// and administering the owner's delegates require separate authority.
pub fn evaluate(
    context: Context,
    grants: &[LiveGrant],
    operation: Operation,
) -> Result<(), Denied> {
    let [grant] = grants else {
        return Err(Denied);
    };
    let scope = context.scope;
    if scope.tenant_id <= 0
        || scope.owner_mailbox_id <= 0
        || scope.delegate_id <= 0
        || grant.scope != scope
        || context.is_guest
        || context.now < 0
        || grant.revoked
        || grant.expires_at.is_some_and(|end| context.now >= end)
    {
        return Err(Denied);
    }

    let stored_private = |entry: Option<Entry>| {
        entry
            .filter(|item| {
                item.tenant_id == scope.tenant_id && item.owner_mailbox_id == scope.owner_mailbox_id
            })
            .map(|item| item.private)
            .ok_or(Denied)
    };
    let editor = grant.role == DelegateRole::Editor;
    let (private, permitted) = match operation {
        Operation::Read { entry, level } => {
            let readable = match grant.role {
                DelegateRole::AvailabilityOnly => level == ReadLevel::Availability,
                DelegateRole::LimitedDetails => {
                    matches!(level, ReadLevel::Availability | ReadLevel::Limited)
                }
                DelegateRole::Reviewer | DelegateRole::Editor => true,
            };
            (stored_private(entry)?, readable)
        }
        Operation::Create { private } => (private, editor),
        Operation::Update { entry, new_private } => (stored_private(entry)? || new_private, editor),
        Operation::Delete(entry) => (stored_private(entry)?, editor),
        Operation::ModifyDelegates => return Err(Denied),
    };
    if permitted && (!private || grant.can_view_private) {
        Ok(())
    } else {
        Err(Denied)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use Operation::*;
    use ReadLevel::*;

    const SCOPE: Scope = Scope {
        tenant_id: 11,
        owner_mailbox_id: 22,
        delegate_id: 33,
    };
    const CONTEXT: Context = Context {
        scope: SCOPE,
        is_guest: false,
        now: 99,
    };
    const GRANT: LiveGrant = LiveGrant {
        scope: SCOPE,
        role: DelegateRole::Editor,
        revoked: false,
        expires_at: Some(100),
        can_view_private: true,
    };
    const ENTRY: Entry = Entry {
        tenant_id: SCOPE.tenant_id,
        owner_mailbox_id: SCOPE.owner_mailbox_id,
        private: false,
    };

    fn operations(private: bool) -> [Operation; 7] {
        let entry = Some(Entry { private, ..ENTRY });
        let read = |level| Read { entry, level };
        [
            read(Availability),
            read(Limited),
            read(Full),
            Create { private },
            Update {
                entry,
                new_private: private,
            },
            Delete(entry),
            ModifyDelegates,
        ]
    }

    #[test]
    fn private_permission_never_increases_the_calendar_role() -> Result<(), Denied> {
        // Availability, limited, full, create, update, delete, delegate list.
        for (right, expected) in [
            (
                "AvailabilityOnly",
                [true, false, false, false, false, false, false],
            ),
            (
                "LimitedDetails",
                [true, true, false, false, false, false, false],
            ),
            ("Reviewer", [true, true, true, false, false, false, false]),
            ("Editor", [true, true, true, true, true, true, false]),
        ] {
            for can_view_private in [false, true] {
                let grant = LiveGrant {
                    role: DelegateRole::try_from(right)?,
                    can_view_private,
                    ..GRANT
                };
                for private in [false, true] {
                    let actual =
                        operations(private).map(|op| evaluate(CONTEXT, &[grant], op).is_ok());
                    let allowed = if private && !can_view_private {
                        [false; 7]
                    } else {
                        expected
                    };
                    assert_eq!(
                        actual, allowed,
                        "{right}, private={private}, permission={can_view_private}"
                    );
                }
            }
        }
        Ok(())
    }

    #[test]
    fn editor_needs_private_access_on_both_sides_of_an_update() {
        for private in [false, true] {
            let op = Update {
                entry: Some(Entry { private, ..ENTRY }),
                new_private: !private,
            };
            let restricted = LiveGrant {
                can_view_private: false,
                ..GRANT
            };
            assert_eq!(evaluate(CONTEXT, &[restricted], op), Err(Denied));
            assert_eq!(evaluate(CONTEXT, &[GRANT], op), Ok(()));
        }
    }

    fn assert_denied(context: Context, grants: &[LiveGrant]) {
        for op in operations(false) {
            assert_eq!(evaluate(context, grants, op), Err(Denied));
        }
    }

    #[test]
    fn all_scope_keys_must_match_and_be_positive_even_when_equal() {
        for id in [44, 0, -1, i64::MIN] {
            for scope in [
                Scope {
                    tenant_id: id,
                    ..SCOPE
                },
                Scope {
                    owner_mailbox_id: id,
                    ..SCOPE
                },
                Scope {
                    delegate_id: id,
                    ..SCOPE
                },
            ] {
                let context = Context { scope, ..CONTEXT };
                assert_denied(context, &[GRANT]);
                if id <= 0 {
                    assert_denied(context, &[LiveGrant { scope, ..GRANT }]);
                }
            }
        }
    }

    #[test]
    fn guests_missing_ambiguous_and_revoked_grants_never_authorize() {
        let revoked = LiveGrant {
            revoked: true,
            ..GRANT
        };
        assert_denied(
            Context {
                is_guest: true,
                ..CONTEXT
            },
            &[GRANT],
        );
        assert_denied(CONTEXT, &[]);
        assert_denied(CONTEXT, &[GRANT, GRANT]);
        assert_denied(CONTEXT, &[GRANT, revoked]);
        assert_denied(CONTEXT, &[revoked]);
    }

    #[test]
    fn expiry_is_exclusive_and_time_never_wraps() {
        let op = Read {
            entry: Some(ENTRY),
            level: Availability,
        };
        for now in [0, 99] {
            assert_eq!(evaluate(Context { now, ..CONTEXT }, &[GRANT], op), Ok(()));
        }
        for now in [i64::MIN, -1, 100, 101, i64::MAX] {
            assert_denied(Context { now, ..CONTEXT }, &[GRANT]);
        }
        for end in [i64::MIN, -1, 0] {
            assert_denied(
                CONTEXT,
                &[LiveGrant {
                    expires_at: Some(end),
                    ..GRANT
                }],
            );
        }
        let permanent = LiveGrant {
            expires_at: None,
            ..GRANT
        };
        assert_eq!(
            evaluate(
                Context {
                    now: i64::MAX,
                    ..CONTEXT
                },
                &[permanent],
                op
            ),
            Ok(())
        );
        assert_denied(Context { now: -1, ..CONTEXT }, &[permanent]);
    }

    #[test]
    fn missing_foreign_and_concealed_entries_have_identical_opaque_denials() {
        let grant = LiveGrant {
            can_view_private: false,
            ..GRANT
        };
        for entry in [
            None,
            Some(Entry {
                tenant_id: 12,
                ..ENTRY
            }),
            Some(Entry {
                owner_mailbox_id: 23,
                ..ENTRY
            }),
            Some(Entry {
                private: true,
                ..ENTRY
            }),
        ] {
            for op in [
                Read {
                    entry,
                    level: Availability,
                },
                Read {
                    entry,
                    level: Limited,
                },
                Read { entry, level: Full },
                Update {
                    entry,
                    new_private: false,
                },
                Delete(entry),
            ] {
                assert_eq!(evaluate(CONTEXT, &[grant], op), Err(Denied));
            }
        }
        assert_eq!(format!("{Denied:?}"), "Denied");
    }

    #[test]
    fn reject_unrelated_or_malformed_rights_without_echoing_input() {
        for right in [
            "",
            "Owner",
            "Author",
            "Delegate",
            "FullAccess",
            "editor",
            " Editor",
            "Editor\t",
            "Editor\n",
            "Editor\u{202e}",
            "\u{feff}Reviewer",
            "LimitedDetails\0",
            &"A".repeat(4096),
        ] {
            assert_eq!(DelegateRole::try_from(right), Err(Denied));
        }
    }
}
