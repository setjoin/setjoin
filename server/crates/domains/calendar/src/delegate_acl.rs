//! In-memory Exchange delegate policy for one calendar. Supply a current grant
//! snapshot and verified, positive actor IDs. Re-evaluate at read or delivery
//! time, including retries. All timestamps are Unix seconds.

#![forbid(unsafe_code)]

use std::{collections::BTreeMap, fmt};

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum DelegateRole {
    None,
    Reviewer,
    Author,
    Editor,
    Unknown,
}

impl From<&str> for DelegateRole {
    fn from(level: &str) -> Self {
        match level {
            "None" => Self::None,
            "Reviewer" => Self::Reviewer,
            "Author" => Self::Author,
            "Editor" => Self::Editor,
            _ => Self::Unknown,
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Delegate {
    pub actor_id: i64,
    pub role: DelegateRole,
    pub can_view_private_items: bool,
    pub receive_copies_of_meeting_messages: bool,
    /// The first instant at which the grant is no longer usable.
    pub revoked_at: Option<i64>,
}

#[derive(Clone, Copy, PartialEq, Eq)]
pub struct CalendarItem<'a> {
    pub created_by: i64,
    pub is_private: bool,
    pub subject: &'a str,
    pub body: &'a str,
    pub location: &'a str,
}

impl fmt::Debug for CalendarItem<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("CalendarItem")
            .field("is_private", &self.is_private)
            .finish_non_exhaustive()
    }
}

/// Only the full-detail variants carry any of the original item fields.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ItemAccess<'a> {
    Denied,
    BusyOnly,
    ReadOnly(CalendarItem<'a>),
    ReadWrite(CalendarItem<'a>),
}

impl Delegate {
    fn active_role(self, now: i64) -> DelegateRole {
        if self.revoked_at.is_some_and(|cutoff| now >= cutoff) {
            DelegateRole::None
        } else {
            self.role
        }
    }

    fn access(self, item: CalendarItem<'_>, now: i64) -> ItemAccess<'_> {
        let writable = match self.active_role(now) {
            DelegateRole::None | DelegateRole::Unknown => return ItemAccess::Denied,
            DelegateRole::Reviewer => false,
            DelegateRole::Author => item.created_by == self.actor_id,
            DelegateRole::Editor => true,
        };
        if item.is_private && !self.can_view_private_items {
            ItemAccess::BusyOnly
        } else if writable {
            ItemAccess::ReadWrite(item)
        } else {
            ItemAccess::ReadOnly(item)
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum MeetingDelivery {
    DelegatesOnly,
    DelegatesAndMe,
    DelegatesAndSendInformationToMe,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum OwnerCopy {
    None,
    Actionable,
    Informational,
}

#[derive(Debug, PartialEq, Eq)]
pub struct MeetingRoute {
    pub owner: OwnerCopy,
    /// Actor IDs receiving actionable requests, in ascending order.
    pub delegates: Vec<i64>,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum AclError {
    InvalidActor,
    OwnerAsDelegate,
    DuplicateDelegate(i64),
}

#[derive(Debug)]
pub struct DelegateAcl {
    delegates: BTreeMap<i64, Delegate>,
}

impl DelegateAcl {
    /// Validate the entire snapshot before any grant can be used. Even
    /// revoked rows must be unique to prevent an older grant winning by order.
    pub fn new(
        owner_id: i64,
        grants: impl IntoIterator<Item = Delegate>,
    ) -> Result<Self, AclError> {
        if owner_id <= 0 {
            return Err(AclError::InvalidActor);
        }
        let mut delegates = BTreeMap::new();
        for grant in grants {
            if grant.actor_id <= 0 {
                return Err(AclError::InvalidActor);
            }
            if grant.actor_id == owner_id {
                return Err(AclError::OwnerAsDelegate);
            }
            if delegates.insert(grant.actor_id, grant).is_some() {
                return Err(AclError::DuplicateDelegate(grant.actor_id));
            }
        }
        Ok(Self { delegates })
    }

    /// Evaluate a delegate only. Owner access is handled separately.
    pub fn evaluate<'a>(&self, actor_id: i64, item: CalendarItem<'a>, now: i64) -> ItemAccess<'a> {
        self.delegates
            .get(&actor_id)
            .map_or(ItemAccess::Denied, |grant| grant.access(item, now))
    }

    pub fn can_create(&self, actor_id: i64, now: i64) -> bool {
        self.delegates.get(&actor_id).is_some_and(|grant| {
            matches!(
                grant.active_role(now),
                DelegateRole::Author | DelegateRole::Editor
            )
        })
    }

    /// An actionable request includes full details. Only opted-in editors
    /// with access to this item may receive it. The configured owner mode
    /// applies even when the delegate list is empty.
    pub fn route_meeting_request(
        &self,
        delivery: MeetingDelivery,
        item: CalendarItem<'_>,
        now: i64,
    ) -> MeetingRoute {
        let owner = match delivery {
            MeetingDelivery::DelegatesOnly => OwnerCopy::None,
            MeetingDelivery::DelegatesAndMe => OwnerCopy::Actionable,
            MeetingDelivery::DelegatesAndSendInformationToMe => OwnerCopy::Informational,
        };
        let delegates = self
            .delegates
            .values()
            .filter(|grant| {
                grant.receive_copies_of_meeting_messages
                    && grant.role == DelegateRole::Editor
                    && matches!(grant.access(item, now), ItemAccess::ReadWrite(_))
            })
            .map(|grant| grant.actor_id)
            .collect();
        MeetingRoute { owner, delegates }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const OWNER: i64 = 1;
    const EDITOR: Delegate = Delegate {
        actor_id: 2,
        role: DelegateRole::Editor,
        can_view_private_items: false,
        receive_copies_of_meeting_messages: true,
        revoked_at: None,
    };
    const MEETING: CalendarItem<'static> = CalendarItem {
        created_by: OWNER,
        is_private: false,
        subject: "Review",
        body: "Agenda",
        location: "Room 4",
    };
    const PRIVATE: CalendarItem<'static> = CalendarItem {
        is_private: true,
        ..MEETING
    };

    #[test]
    fn debug_omits_item_details_even_through_access_results() {
        for item in [MEETING, PRIVATE] {
            let read = ItemAccess::ReadOnly(item);
            let write = ItemAccess::ReadWrite(item);
            let rendered = format!("{item:?} {read:?} {write:#?}");
            for detail in [item.subject, item.body, item.location] {
                assert!(!rendered.contains(detail));
            }
        }
    }

    #[test]
    fn role_controls_creation_and_editing_others_items() -> Result<(), AclError> {
        let own = CalendarItem {
            created_by: 2,
            ..MEETING
        };
        for (level, create, edit_others) in [
            ("Reviewer", false, false),
            ("Author", true, false),
            ("Editor", true, true),
        ] {
            let grant = Delegate {
                role: level.into(),
                ..EDITOR
            };
            let acl = DelegateAcl::new(OWNER, [grant])?;
            assert_eq!(acl.can_create(2, 10), create);
            for (item, writable) in [(own, create), (MEETING, edit_others)] {
                let expected = if writable {
                    ItemAccess::ReadWrite(item)
                } else {
                    ItemAccess::ReadOnly(item)
                };
                assert_eq!(acl.evaluate(2, item, 10), expected);
            }
        }
        Ok(())
    }

    #[test]
    fn private_details_require_explicit_permission_even_for_the_creator() -> Result<(), AclError> {
        let private = CalendarItem {
            created_by: 2,
            ..PRIVATE
        };
        for role in [
            DelegateRole::Reviewer,
            DelegateRole::Author,
            DelegateRole::Editor,
        ] {
            let grant = Delegate { role, ..EDITOR };
            let acl = DelegateAcl::new(OWNER, [grant])?;
            assert_eq!(acl.evaluate(2, private, 10), ItemAccess::BusyOnly);

            let allowed = Delegate {
                can_view_private_items: true,
                ..grant
            };
            let acl = DelegateAcl::new(OWNER, [allowed])?;
            let expected = if role == DelegateRole::Reviewer {
                ItemAccess::ReadOnly(private)
            } else {
                ItemAccess::ReadWrite(private)
            };
            assert_eq!(acl.evaluate(2, private, 10), expected);
        }
        Ok(())
    }

    #[test]
    fn missing_and_unknown_grants_deny_even_with_both_flags() -> Result<(), AclError> {
        for level in ["None", "Custom", "EditorPlus", ""] {
            let grant = Delegate {
                role: level.into(),
                can_view_private_items: true,
                ..EDITOR
            };
            let acl = DelegateAcl::new(OWNER, [grant])?;
            for actor in [2, 3] {
                assert!(!acl.can_create(actor, 10));
                for item in [MEETING, PRIVATE] {
                    assert_eq!(acl.evaluate(actor, item, 10), ItemAccess::Denied);
                }
            }
            let route = acl.route_meeting_request(MeetingDelivery::DelegatesOnly, MEETING, 10);
            assert_eq!(
                route,
                MeetingRoute {
                    owner: OwnerCopy::None,
                    delegates: vec![]
                }
            );
        }
        Ok(())
    }

    #[test]
    fn rejects_duplicate_grants_in_either_order_and_invalid_actors() {
        let revoked = Delegate {
            revoked_at: Some(10),
            ..EDITOR
        };
        for grants in [[EDITOR, EDITOR], [EDITOR, revoked], [revoked, EDITOR]] {
            assert_eq!(
                DelegateAcl::new(OWNER, grants).err(),
                Some(AclError::DuplicateDelegate(2))
            );
        }
        assert_eq!(
            DelegateAcl::new(2, [EDITOR]).err(),
            Some(AclError::OwnerAsDelegate)
        );
        assert_eq!(
            DelegateAcl::new(0, [EDITOR]).err(),
            Some(AclError::InvalidActor)
        );
        let invalid = Delegate {
            actor_id: -1,
            ..EDITOR
        };
        assert_eq!(
            DelegateAcl::new(OWNER, [invalid]).err(),
            Some(AclError::InvalidActor)
        );
    }

    #[test]
    fn routing_distinguishes_owner_modes_and_filters_each_delegate() -> Result<(), AclError> {
        let acl = DelegateAcl::new(
            OWNER,
            [
                Delegate {
                    actor_id: 3,
                    can_view_private_items: true,
                    ..EDITOR
                },
                Delegate {
                    actor_id: 4,
                    receive_copies_of_meeting_messages: false,
                    ..EDITOR
                },
                Delegate {
                    actor_id: 5,
                    role: DelegateRole::Reviewer,
                    ..EDITOR
                },
                Delegate {
                    actor_id: 6,
                    role: DelegateRole::Author,
                    ..EDITOR
                },
                EDITOR,
            ],
        )?;
        let public = CalendarItem {
            created_by: 6,
            ..MEETING
        };
        for (delivery, owner) in [
            (MeetingDelivery::DelegatesOnly, OwnerCopy::None),
            (MeetingDelivery::DelegatesAndMe, OwnerCopy::Actionable),
            (
                MeetingDelivery::DelegatesAndSendInformationToMe,
                OwnerCopy::Informational,
            ),
        ] {
            for (item, delegates) in [(public, vec![2, 3]), (PRIVATE, vec![3])] {
                assert_eq!(
                    acl.route_meeting_request(delivery, item, 10),
                    MeetingRoute { owner, delegates }
                );
            }
        }
        Ok(())
    }

    #[test]
    fn revocation_cuts_off_reads_writes_and_copies_at_the_same_instant() -> Result<(), AclError> {
        let grant = Delegate {
            revoked_at: Some(10),
            can_view_private_items: true,
            ..EDITOR
        };
        let acl = DelegateAcl::new(OWNER, [grant])?;
        let route = |now| acl.route_meeting_request(MeetingDelivery::DelegatesAndMe, PRIVATE, now);
        assert_eq!(acl.evaluate(2, PRIVATE, 9), ItemAccess::ReadWrite(PRIVATE));
        assert!(acl.can_create(2, 9));
        assert_eq!(route(9).delegates, vec![2]);
        for now in [10, 11] {
            assert_eq!(acl.evaluate(2, PRIVATE, now), ItemAccess::Denied);
            assert!(!acl.can_create(2, now));
            assert_eq!(
                route(now),
                MeetingRoute {
                    owner: OwnerCopy::Actionable,
                    delegates: vec![]
                }
            );
        }
        Ok(())
    }
}
