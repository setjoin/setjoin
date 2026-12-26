//! Delegate access to one ordinary Exchange mail folder. Resolve the actor from
//! authentication and the folder and item from storage. Check each item before
//! counting, listing, notifying or disclosing any of its fields or attachments.
//! Folder visibility alone never authorizes any of those operations.
//!
//! Read the effective grant again at use, including retries and delivery. The
//! caller must serialize the check and effect with revocation. Never cache an
//! allow decision. Sending and ACL administration require separate authority.
#![forbid(unsafe_code)]

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum DelegateRole {
    None,
    Reviewer,
    Contributor,
    NoneditingAuthor,
    Author,
    PublishingAuthor,
    Editor,
    PublishingEditor,
    Owner,
    Unknown,
}

/// Exact EWS PermissionLevel spellings for ordinary folders. No normalization,
/// calendar-only levels, custom overrides or mailbox-wide grants.
impl From<&str> for DelegateRole {
    fn from(level: &str) -> Self {
        if level.len() > "PublishingAuthor".len() {
            return Self::Unknown;
        }
        match level {
            "None" => Self::None,
            "Reviewer" => Self::Reviewer,
            "Contributor" => Self::Contributor,
            "NoneditingAuthor" => Self::NoneditingAuthor,
            "Author" => Self::Author,
            "PublishingAuthor" => Self::PublishingAuthor,
            "Editor" => Self::Editor,
            "PublishingEditor" => Self::PublishingEditor,
            "Owner" => Self::Owner,
            _ => Self::Unknown,
        }
    }
}

#[derive(Clone, Copy, Eq, PartialEq)]
pub struct Principal {
    pub tenant_id: i64,
    pub actor_id: i64,
}

#[derive(Clone, Copy, Eq, PartialEq)]
pub struct Folder {
    pub tenant_id: i64,
    pub mailbox_id: i64,
    pub folder_id: i64,
}

/// Pin the original server-issued generation for queued work. Rotate it on
/// grant changes, including suspension, removal and reissue. Never reuse it.
#[derive(Clone, Copy, Eq, PartialEq)]
pub struct Scope {
    pub delegate: Principal,
    pub folder: Folder,
    pub generation: u64,
}

impl Scope {
    fn valid(self) -> bool {
        self.delegate.tenant_id > 0
            && self.delegate.actor_id > 0
            && self.delegate.tenant_id == self.folder.tenant_id
            && self.folder.mailbox_id > 0
            && self.folder.folder_id > 0
            && self.generation != 0
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum GrantState {
    /// Requires an enabled delegate and mailbox as well as a live grant.
    Active,
    Suspended,
    Revoked,
}

#[derive(Clone, Copy)]
pub struct LiveGrant {
    pub scope: Scope,
    pub state: GrantState,
    pub role: DelegateRole,
    pub can_see_private_items: bool,
}

#[derive(Clone, Copy)]
pub struct Item {
    pub folder: Folder,
    /// Stored creator, never the From address. Received mail may have none.
    pub created_by: Option<Principal>,
    pub private: bool,
}

/// Supply None on a missing item or uncertain classification. Check the
/// stored privacy flag before any edit, even one that would clear it.
#[derive(Clone, Copy)]
pub enum Operation {
    ViewFolder,
    CreateSubfolder,
    CreateItem { private: bool },
    ReadItem(Option<Item>),
    EditItem(Option<Item>),
    DeleteItem(Option<Item>),
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Outcome {
    Allowed,
    Denied,
    Revoked,
    Suspended,
    /// Omit entirely from collections and treat as absent on direct lookup.
    Hidden,
}

/// Safe for audit. No user input, identifiers, item metadata or privacy
/// indicator. A missing item and a concealed item produce identical records.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
#[must_use = "Only Allowed authorizes the operation being checked"]
pub struct Decision {
    operation: &'static str,
    pub outcome: Outcome,
}

impl Decision {
    pub fn audit_descriptor(&self) -> (&'static str, &'static str) {
        let result = match self.outcome {
            Outcome::Allowed => "allowed",
            Outcome::Denied => "denied",
            Outcome::Revoked => "revoked",
            Outcome::Suspended => "suspended",
            Outcome::Hidden => "hidden",
        };
        (self.operation, result)
    }
}

/// Pass exactly one resolved effective grant for this folder. Missing, partial
/// or ambiguous reads must supply None. No parent or sibling folder fallback.
pub fn evaluate(scope: Scope, live: Option<&LiveGrant>, operation: Operation) -> Decision {
    let name = match operation {
        Operation::ViewFolder => "view_folder",
        Operation::CreateSubfolder => "create_subfolder",
        Operation::CreateItem { .. } => "create_item",
        Operation::ReadItem(_) => "read_item",
        Operation::EditItem(_) => "edit_item",
        Operation::DeleteItem(_) => "delete_item",
    };
    let outcome = match live {
        Some(grant) if scope.valid() && grant.scope == scope => match grant.state {
            GrantState::Revoked => Outcome::Revoked,
            GrantState::Suspended => Outcome::Suspended,
            GrantState::Active => grant.check(operation),
        },
        _ => Outcome::Denied,
    };
    Decision {
        operation: name,
        outcome,
    }
}

impl LiveGrant {
    fn check(&self, operation: Operation) -> Outcome {
        use Operation::*;

        let own = match operation {
            ViewFolder | CreateSubfolder => false,
            CreateItem { private } => {
                if private && !self.can_see_private_items {
                    return Outcome::Denied;
                }
                false
            }
            ReadItem(item) | EditItem(item) | DeleteItem(item) => {
                let Some(item) = item else {
                    return Outcome::Hidden;
                };
                if item.folder != self.scope.folder
                    || (item.private && !self.can_see_private_items)
                    || matches!(
                        self.role,
                        DelegateRole::None | DelegateRole::Unknown | DelegateRole::Contributor
                    )
                {
                    return Outcome::Hidden;
                }
                item.created_by == Some(self.scope.delegate)
            }
        };

        // Ordinary EWS folder rights. Even Owner is a folder role only.
        let allowed = match self.role {
            DelegateRole::None | DelegateRole::Unknown => false,
            DelegateRole::Reviewer => matches!(operation, ViewFolder | ReadItem(_)),
            DelegateRole::Contributor => matches!(operation, ViewFolder | CreateItem { .. }),
            DelegateRole::NoneditingAuthor => {
                matches!(operation, ViewFolder | ReadItem(_) | CreateItem { .. })
                    || (own && matches!(operation, DeleteItem(_)))
            }
            DelegateRole::Author | DelegateRole::PublishingAuthor => {
                matches!(operation, ViewFolder | ReadItem(_) | CreateItem { .. })
                    || (own && matches!(operation, EditItem(_) | DeleteItem(_)))
                    || (self.role == DelegateRole::PublishingAuthor
                        && matches!(operation, CreateSubfolder))
            }
            DelegateRole::Editor => !matches!(operation, CreateSubfolder),
            DelegateRole::PublishingEditor | DelegateRole::Owner => true,
        };
        if allowed {
            Outcome::Allowed
        } else {
            Outcome::Denied
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use Operation::*;

    const ACTOR: Principal = Principal {
        tenant_id: 11,
        actor_id: 22,
    };
    const INBOX: Folder = Folder {
        tenant_id: 11,
        mailbox_id: 33,
        folder_id: 44,
    };
    const SCOPE: Scope = Scope {
        delegate: ACTOR,
        folder: INBOX,
        generation: 55,
    };
    const GRANT: LiveGrant = LiveGrant {
        scope: SCOPE,
        state: GrantState::Active,
        role: DelegateRole::Owner,
        can_see_private_items: false,
    };
    const OWN: Item = Item {
        folder: INBOX,
        created_by: Some(ACTOR),
        private: false,
    };
    const OTHER: Item = Item {
        created_by: Some(Principal {
            actor_id: 23,
            ..ACTOR
        }),
        ..OWN
    };

    // Columns follow operations() below. Check both ownership cases for
    // each write, including the delete-only exception for NoneditingAuthor.
    const MATRIX: [(&str, [bool; 8]); 9] = [
        (
            "None",
            [false, false, false, false, false, false, false, false],
        ),
        (
            "Reviewer",
            [true, true, false, false, false, false, false, false],
        ),
        (
            "Contributor",
            [true, false, true, false, false, false, false, false],
        ),
        (
            "NoneditingAuthor",
            [true, true, true, false, false, true, false, false],
        ),
        (
            "Author",
            [true, true, true, true, false, true, false, false],
        ),
        (
            "PublishingAuthor",
            [true, true, true, true, false, true, false, true],
        ),
        ("Editor", [true, true, true, true, true, true, true, false]),
        ("PublishingEditor", [true; 8]),
        ("Owner", [true; 8]),
    ];

    fn operations(private: bool) -> [Operation; 8] {
        let own = Some(Item { private, ..OWN });
        let other = Some(Item { private, ..OTHER });
        [
            ViewFolder,
            ReadItem(other),
            CreateItem { private },
            EditItem(own),
            EditItem(other),
            DeleteItem(own),
            DeleteItem(other),
            CreateSubfolder,
        ]
    }

    #[test]
    fn ordinary_folder_matrix_is_exact_even_with_private_visibility() {
        for (name, expected) in MATRIX {
            let role = DelegateRole::from(name);
            assert_ne!(role, DelegateRole::Unknown);
            for private in [false, true] {
                let grant = LiveGrant {
                    role,
                    can_see_private_items: private,
                    ..GRANT
                };
                let actual = operations(private)
                    .map(|op| evaluate(SCOPE, Some(&grant), op).outcome == Outcome::Allowed);
                assert_eq!(actual, expected, "{name}, private={private}");
            }
        }
    }

    #[test]
    fn private_is_absent_even_for_creator_and_folder_owner() {
        for (name, _) in MATRIX {
            let grant = LiveGrant {
                role: name.into(),
                ..GRANT
            };
            for op in [ReadItem, EditItem, DeleteItem] {
                let missing = evaluate(SCOPE, Some(&grant), op(None));
                assert_eq!(missing.outcome, Outcome::Hidden);
                for item in [OWN, OTHER] {
                    let private = Some(Item {
                        private: true,
                        ..item
                    });
                    assert_eq!(
                        evaluate(SCOPE, Some(&grant), op(private)),
                        missing,
                        "{name}"
                    );
                }
            }
            assert_eq!(
                evaluate(SCOPE, Some(&grant), CreateItem { private: true }).outcome,
                Outcome::Denied
            );
        }
    }

    #[test]
    fn suspension_revocation_and_reissue_invalidate_even_an_open_folder() {
        for op in operations(false) {
            let mut live = GRANT;
            assert_eq!(evaluate(SCOPE, Some(&live), op).outcome, Outcome::Allowed);
            live.state = GrantState::Suspended;
            assert_eq!(evaluate(SCOPE, Some(&live), op).outcome, Outcome::Suspended);
            live.state = GrantState::Revoked;
            assert_eq!(evaluate(SCOPE, Some(&live), op).outcome, Outcome::Revoked);
            assert_eq!(evaluate(SCOPE, None, op).outcome, Outcome::Denied);
            live.state = GrantState::Active;
            live.scope.generation = 56;
            assert_eq!(evaluate(SCOPE, Some(&live), op).outcome, Outcome::Denied);
            assert_eq!(
                evaluate(live.scope, Some(&live), op).outcome,
                Outcome::Allowed
            );
        }
    }

    #[test]
    fn scope_must_be_valid_even_when_the_grant_matches() {
        for invalid in [0, -1, i64::MIN] {
            for scope in [
                Scope {
                    delegate: Principal {
                        tenant_id: invalid,
                        ..ACTOR
                    },
                    folder: Folder {
                        tenant_id: invalid,
                        ..INBOX
                    },
                    ..SCOPE
                },
                Scope {
                    delegate: Principal {
                        actor_id: invalid,
                        ..ACTOR
                    },
                    ..SCOPE
                },
                Scope {
                    folder: Folder {
                        mailbox_id: invalid,
                        ..INBOX
                    },
                    ..SCOPE
                },
                Scope {
                    folder: Folder {
                        folder_id: invalid,
                        ..INBOX
                    },
                    ..SCOPE
                },
                Scope {
                    generation: 0,
                    ..SCOPE
                },
                Scope {
                    folder: Folder {
                        tenant_id: 12,
                        ..INBOX
                    },
                    ..SCOPE
                },
            ] {
                let live = LiveGrant { scope, ..GRANT };
                assert_eq!(
                    evaluate(scope, Some(&live), ViewFolder).outcome,
                    Outcome::Denied
                );
            }
        }
    }

    #[test]
    fn grants_and_items_cannot_cross_tenants_mailboxes_or_folders() {
        let wrong_actor = Scope {
            delegate: Principal {
                actor_id: 23,
                ..ACTOR
            },
            ..SCOPE
        };
        assert_eq!(
            evaluate(wrong_actor, Some(&GRANT), ViewFolder).outcome,
            Outcome::Denied
        );
        for folder in [
            Folder {
                tenant_id: 12,
                ..INBOX
            },
            Folder {
                mailbox_id: 34,
                ..INBOX
            },
            Folder {
                folder_id: 45,
                ..INBOX
            },
        ] {
            let scope = Scope {
                delegate: Principal {
                    tenant_id: folder.tenant_id,
                    ..ACTOR
                },
                folder,
                ..SCOPE
            };
            assert_eq!(
                evaluate(scope, Some(&GRANT), ViewFolder).outcome,
                Outcome::Denied
            );
            for op in [ReadItem, EditItem, DeleteItem] {
                let item = Some(Item { folder, ..OWN });
                assert_eq!(
                    evaluate(SCOPE, Some(&GRANT), op(item)).outcome,
                    Outcome::Hidden
                );
            }
        }
    }

    #[test]
    fn own_requires_a_stored_creator_in_the_same_tenant() {
        let grant = LiveGrant {
            role: DelegateRole::Author,
            ..GRANT
        };
        for created_by in [
            None,
            Some(Principal {
                tenant_id: 12,
                ..ACTOR
            }),
        ] {
            let item = Some(Item { created_by, ..OWN });
            for op in [EditItem(item), DeleteItem(item)] {
                assert_eq!(evaluate(SCOPE, Some(&grant), op).outcome, Outcome::Denied);
            }
        }
    }

    #[test]
    fn malformed_and_unrelated_grants_never_authorize() {
        for name in [
            "",
            "editor",
            " Owner",
            "Owner ",
            "Custom",
            "FullAccess",
            "SendAs",
            "SendOnBehalf",
            "FreeBusyTimeOnly",
            "Editor\n",
            "Owner\0",
            "Author\u{202e}",
            "\u{2066}Owner",
            "Editor\u{2028}",
            "Editor\u{2029}",
            &"A".repeat(4096),
        ] {
            let role = DelegateRole::from(name);
            assert_eq!(role, DelegateRole::Unknown);
            let live = LiveGrant {
                role,
                can_see_private_items: true,
                ..GRANT
            };
            for op in operations(false) {
                assert_ne!(evaluate(SCOPE, Some(&live), op).outcome, Outcome::Allowed);
            }
        }
    }

    #[test]
    fn audit_contains_only_fixed_action_and_result_codes() {
        let names = [
            "view_folder",
            "read_item",
            "create_item",
            "edit_item",
            "edit_item",
            "delete_item",
            "delete_item",
            "create_subfolder",
        ];
        for (op, name) in operations(false).into_iter().zip(names) {
            for (state, result) in [
                (GrantState::Active, "allowed"),
                (GrantState::Suspended, "suspended"),
                (GrantState::Revoked, "revoked"),
            ] {
                let grant = LiveGrant { state, ..GRANT };
                assert_eq!(
                    evaluate(SCOPE, Some(&grant), op).audit_descriptor(),
                    (name, result)
                );
            }
            assert_eq!(
                evaluate(SCOPE, None, op).audit_descriptor(),
                (name, "denied")
            );
        }
        let private = Some(Item {
            private: true,
            ..OWN
        });
        assert_eq!(
            evaluate(SCOPE, Some(&GRANT), ReadItem(private)).audit_descriptor(),
            ("read_item", "hidden")
        );
    }
}
