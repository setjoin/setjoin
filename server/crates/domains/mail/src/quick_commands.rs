//! Personal quick commands (#991, U13 Stage A). A rendered view records which
//! controls existed. Every edit and activation also needs fresh access and order.

#![forbid(unsafe_code)]

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum App {
    Mail,
    Calendar,
    Contacts,
    Tasks,
    Notes,
    Approvals,
    Drive,
    Chat,
    Meet,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Command {
    Compose,
    Open(App),
}

// Keep the picker in Webmail APP_IDS order, independent of grant order.
const APPS: [App; 9] = [
    App::Mail,
    App::Calendar,
    App::Contacts,
    App::Tasks,
    App::Notes,
    App::Approvals,
    App::Drive,
    App::Chat,
    App::Meet,
];
const MAX_PINS: usize = APPS.len().saturating_add(1);
const DEFAULTS: [Command; 2] = [Command::Compose, Command::Open(App::Calendar)];

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Owner {
    pub tenant_id: i64,
    pub user_id: i64,
    pub primary_mailbox_id: i64,
}

/// Supplied by the trusted caller, independently of the saved order.
#[derive(Clone, Copy, Debug)]
pub struct Access<'a> {
    pub owner: Owner,
    /// True only for an authenticated member in their own personal primary
    /// session, with matching discovery and no delegation or impersonation.
    pub personal_member: bool,
    pub enabled_apps: &'a [App],
    /// Requires both mailbox ownership and a writable primary account.
    pub writable_mailbox: bool,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Edit {
    Pin(Command),
    Earlier(Command),
    Later(Command),
    Unpin(Command),
    Reset,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Error {
    InvalidOwner,
    InvalidOrder,
    InvalidGrants,
    Denied,
    StaleView,
    InvalidEdit,
}

fn bounded_unique<T: Eq>(items: &[T], limit: usize) -> bool {
    if items.len() > limit {
        return false;
    }
    let mut remaining = items;
    while let Some((item, rest)) = remaining.split_first() {
        if rest.contains(item) {
            return false;
        }
        remaining = rest;
    }
    true
}

impl Access<'_> {
    fn allows(&self, command: Command) -> bool {
        match command {
            Command::Compose => self.writable_mailbox && self.enabled_apps.contains(&App::Mail),
            Command::Open(app) => self.enabled_apps.contains(&app),
        }
    }
}

/// A bounded, owner-bound preference, including any temporarily hidden pins.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct Preferences {
    owner: Owner,
    order: Vec<Command>,
}

impl Preferences {
    /// Only an absent record inherits defaults. An explicit empty order survives reload.
    pub fn load(owner: Owner, saved: Option<&[Command]>) -> Result<Self, Error> {
        // Webmail keys use a JS number for the user and a decimal string for the mailbox.
        if owner.tenant_id <= 0
            || !(1..=9_007_199_254_740_991).contains(&owner.user_id)
            || owner.primary_mailbox_id <= 0
        {
            return Err(Error::InvalidOwner);
        }
        let order = saved.unwrap_or(&DEFAULTS);
        if !bounded_unique(order, MAX_PINS) {
            return Err(Error::InvalidOrder);
        }
        Ok(Self {
            owner,
            order: order.to_vec(),
        })
    }

    /// Keep the storage key with the complete order when saving a successful edit.
    pub fn record(&self, access: Access<'_>) -> Result<(Owner, &[Command]), Error> {
        self.verify(access)?;
        Ok((self.owner, &self.order))
    }

    fn verify(&self, access: Access<'_>) -> Result<(), Error> {
        if !access.personal_member || access.owner != self.owner || access.enabled_apps.is_empty() {
            return Err(Error::Denied);
        }
        if !bounded_unique(access.enabled_apps, APPS.len()) {
            return Err(Error::InvalidGrants);
        }
        Ok(())
    }

    pub fn view(&self, access: Access<'_>) -> Result<View, Error> {
        self.verify(access)?;
        let pinned = self
            .order
            .iter()
            .copied()
            .filter(|&id| access.allows(id))
            .collect();
        let available = std::iter::once(Command::Compose)
            .chain(APPS.map(Command::Open))
            .filter(|&id| access.allows(id) && !self.order.contains(&id))
            .collect();
        Ok(View {
            owner: self.owner,
            pinned,
            available,
        })
    }
}

#[derive(Debug, Eq, PartialEq)]
pub struct View {
    owner: Owner,
    pinned: Vec<Command>,
    available: Vec<Command>,
}

#[derive(Debug, Eq, PartialEq)]
pub struct Plan {
    pub preferences: Preferences,
    /// Editor row to focus after the edit. Reset keeps focus on the reset control.
    pub focus: Option<Command>,
}

impl View {
    pub fn pinned(&self) -> &[Command] {
        &self.pinned
    }

    pub fn available(&self) -> &[Command] {
        &self.available
    }

    /// The client measures usable pin slots after reserving editor and menu
    /// controls. Even with zero slots, the full order stays keyboard editable.
    pub fn toolbar(&self, slots: usize) -> (&[Command], &[Command]) {
        self.pinned
            .split_at_checked(slots)
            .unwrap_or((&self.pinned, &[]))
    }

    /// Check a toolbar or overflow activation immediately before dispatch.
    pub fn guard(
        &self,
        current: &Preferences,
        access: Access<'_>,
        command: Command,
    ) -> Result<(), Error> {
        current.verify(access)?;
        if self.owner != current.owner
            || !self.pinned.contains(&command)
            || !current.order.contains(&command)
            || !access.allows(command)
        {
            return Err(Error::Denied);
        }
        Ok(())
    }

    /// An edit refers to the rows the member saw. Refresh a changed editor
    /// before interpreting movement or resetting the order.
    pub fn plan(
        &self,
        current: &Preferences,
        access: Access<'_>,
        edit: Edit,
    ) -> Result<Plan, Error> {
        if &current.view(access)? != self {
            return Err(Error::StaleView);
        }
        let mut preferences = current.clone();
        let order = &mut preferences.order;
        let focus = match edit {
            Edit::Pin(id) if self.available.contains(&id) && order.len() < MAX_PINS => {
                order.push(id);
                Some(id)
            }
            Edit::Unpin(id) => {
                let index = self.position(id)?;
                order.retain(|&item| item != id);
                self.neighbor(index, true)
                    .or_else(|| self.neighbor(index, false))
                    .or(Some(id))
            }
            Edit::Earlier(id) | Edit::Later(id) => {
                let other = self
                    .neighbor(self.position(id)?, matches!(edit, Edit::Later(_)))
                    .ok_or(Error::InvalidEdit)?;
                // Swap by identity so hidden commands keep their exact slots.
                for item in order {
                    if *item == id {
                        *item = other;
                    } else if *item == other {
                        *item = id;
                    }
                }
                Some(id)
            }
            Edit::Reset => {
                *order = DEFAULTS.to_vec();
                None
            }
            Edit::Pin(_) => return Err(Error::InvalidEdit),
        };
        Ok(Plan { preferences, focus })
    }

    fn position(&self, id: Command) -> Result<usize, Error> {
        self.pinned
            .iter()
            .position(|&item| item == id)
            .ok_or(Error::InvalidEdit)
    }

    fn neighbor(&self, index: usize, later: bool) -> Option<Command> {
        let next = if later {
            index.checked_add(1)
        } else {
            index.checked_sub(1)
        }?;
        self.pinned.get(next).copied()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use Command::{Compose, Open};

    const OWNER: Owner = Owner {
        tenant_id: 1,
        user_id: 7,
        primary_mailbox_id: 42,
    };
    const ACCESS: Access<'static> = Access {
        owner: OWNER,
        personal_member: true,
        enabled_apps: &[App::Contacts, App::Calendar, App::Mail],
        writable_mailbox: true,
    };
    const CALENDAR: Command = Open(App::Calendar);
    const CONTACTS: Command = Open(App::Contacts);
    const MAIL: Command = Open(App::Mail);

    #[test]
    fn keyboard_edits_survive_reload_and_reset() -> Result<(), Error> {
        let initial = Preferences::load(OWNER, None)?;
        let view = initial.view(ACCESS)?;
        assert_eq!(view.pinned(), &[Compose, CALENDAR]);
        assert_eq!(view.available(), &[MAIL, CONTACTS]);
        let pin = view.plan(&initial, ACCESS, Edit::Pin(CONTACTS))?;
        assert_eq!(pin.focus, Some(CONTACTS));
        let pinned = pin.preferences;
        assert_eq!(
            pinned.view(ACCESS)?.pinned(),
            &[Compose, CALENDAR, CONTACTS]
        );
        let moved = pinned
            .view(ACCESS)?
            .plan(&pinned, ACCESS, Edit::Earlier(CONTACTS))?;
        assert_eq!(moved.focus, Some(CONTACTS));
        let (owner, order) = moved.preferences.record(ACCESS)?;
        assert_eq!(owner, OWNER);
        let loaded = Preferences::load(owner, Some(order))?;
        let editor = loaded.view(ACCESS)?;
        assert_eq!(editor.pinned(), &[Compose, CONTACTS, CALENDAR]);
        let removed = editor.plan(&loaded, ACCESS, Edit::Unpin(CONTACTS))?;
        assert_eq!(removed.focus, Some(CALENDAR));
        assert_eq!(removed.preferences, initial);
        let reset = editor.plan(&loaded, ACCESS, Edit::Reset)?;
        assert_eq!(reset.focus, None);
        assert_eq!(reset.preferences, initial);
        Ok(())
    }

    #[test]
    fn removal_focus_falls_back_to_previous_then_available_row() -> Result<(), Error> {
        let initial = Preferences::load(OWNER, None)?;
        let remove = initial
            .view(ACCESS)?
            .plan(&initial, ACCESS, Edit::Unpin(CALENDAR))?;
        assert_eq!(remove.focus, Some(Compose));
        let last = remove.preferences;
        let empty = last
            .view(ACCESS)?
            .plan(&last, ACCESS, Edit::Unpin(Compose))?;
        assert_eq!(empty.focus, Some(Compose));
        let (owner, order) = empty.preferences.record(ACCESS)?;
        let loaded = Preferences::load(owner, Some(order))?;
        let view = loaded.view(ACCESS)?;
        assert!(view.pinned().is_empty());
        assert_eq!(view.available(), &[Compose, MAIL, CALENDAR, CONTACTS]);
        assert_eq!(
            view.plan(&loaded, ACCESS, Edit::Reset)?.preferences,
            initial
        );
        Ok(())
    }

    #[test]
    fn overflow_keeps_all_edits_and_rechecks_activation() -> Result<(), Error> {
        let prefs = Preferences::load(OWNER, None)?;
        let view = prefs.view(ACCESS)?;
        for slots in 0..=MAX_PINS {
            let (bar, menu) = view.toolbar(slots);
            assert_eq!(bar.len(), slots.min(2));
            assert_eq!([bar, menu].concat(), [Compose, CALENDAR]);
        }
        view.guard(&prefs, ACCESS, CALENDAR)?;
        let reduced = Access {
            enabled_apps: &[App::Mail],
            ..ACCESS
        };
        assert_eq!(view.guard(&prefs, reduced, CALENDAR), Err(Error::Denied));
        let removed = view.plan(&prefs, ACCESS, Edit::Unpin(CALENDAR))?;
        assert_eq!(
            view.guard(&removed.preferences, ACCESS, CALENDAR),
            Err(Error::Denied)
        );
        assert_eq!(view.guard(&prefs, ACCESS, CONTACTS), Err(Error::Denied));
        let pinned = view.plan(&prefs, ACCESS, Edit::Pin(CONTACTS))?;
        assert_eq!(
            view.guard(&pinned.preferences, ACCESS, CONTACTS),
            Err(Error::Denied)
        );
        Ok(())
    }

    #[test]
    fn move_skips_revoked_pin_without_displacing_it() -> Result<(), Error> {
        let prefs = Preferences::load(OWNER, Some(&[Compose, CALENDAR, CONTACTS]))?;
        let reduced = Access {
            enabled_apps: &[App::Mail, App::Contacts],
            ..ACCESS
        };
        let view = prefs.view(reduced)?;
        assert_eq!(view.pinned(), &[Compose, CONTACTS]);
        assert_eq!(view.available(), &[MAIL]);
        let moved = view.plan(&prefs, reduced, Edit::Later(Compose))?;
        let restored = moved.preferences.view(ACCESS)?;
        assert_eq!(restored.pinned(), &[CONTACTS, CALENDAR, Compose]);
        assert_eq!(
            view.plan(&moved.preferences, reduced, Edit::Unpin(Compose)),
            Err(Error::StaleView)
        );
        let reset = view.plan(&prefs, reduced, Edit::Reset)?.preferences;
        assert_eq!(reset.view(reduced)?.pinned(), &[Compose]);
        assert_eq!(reset.view(ACCESS)?.pinned(), &[Compose, CALENDAR]);
        Ok(())
    }

    #[test]
    fn compose_needs_both_mail_and_write_access() -> Result<(), Error> {
        let prefs = Preferences::load(OWNER, None)?;
        let old = prefs.view(ACCESS)?;
        for access in [
            Access {
                writable_mailbox: false,
                ..ACCESS
            },
            Access {
                enabled_apps: &[App::Calendar],
                ..ACCESS
            },
        ] {
            assert_eq!(prefs.view(access)?.pinned(), &[CALENDAR]);
            assert_eq!(old.guard(&prefs, access, Compose), Err(Error::Denied));
            assert_eq!(old.plan(&prefs, access, Edit::Reset), Err(Error::StaleView));
            old.guard(&prefs, access, CALENDAR)?;
        }
        Ok(())
    }

    #[test]
    fn reject_hidden_duplicate_missing_and_boundary_edits() -> Result<(), Error> {
        let prefs = Preferences::load(OWNER, None)?;
        let view = prefs.view(ACCESS)?;
        for edit in [
            Edit::Pin(Compose),
            Edit::Pin(Open(App::Chat)),
            Edit::Unpin(MAIL),
            Edit::Earlier(MAIL),
            Edit::Earlier(Compose),
            Edit::Later(CALENDAR),
        ] {
            assert_eq!(view.plan(&prefs, ACCESS, edit), Err(Error::InvalidEdit));
        }
        let reduced = Access {
            enabled_apps: &[App::Mail],
            ..ACCESS
        };
        let hidden = prefs.view(reduced)?;
        for edit in [Edit::Unpin(CALENDAR), Edit::Earlier(CALENDAR)] {
            assert_eq!(hidden.plan(&prefs, reduced, edit), Err(Error::InvalidEdit));
        }
        assert_eq!(prefs.record(ACCESS)?.1, &[Compose, CALENDAR]);
        Ok(())
    }

    #[test]
    fn isolate_records_and_controls_by_tenant_user_and_primary() -> Result<(), Error> {
        let prefs = Preferences::load(OWNER, None)?;
        let old = prefs.view(ACCESS)?;
        for owner in [
            Owner {
                tenant_id: 2,
                ..OWNER
            },
            Owner {
                user_id: 8,
                ..OWNER
            },
            Owner {
                primary_mailbox_id: 43,
                ..OWNER
            },
        ] {
            let access = Access { owner, ..ACCESS };
            let other = Preferences::load(owner, None)?;
            assert_eq!(prefs.record(access), Err(Error::Denied));
            assert_eq!(prefs.view(access), Err(Error::Denied));
            assert_eq!(old.guard(&prefs, access, Compose), Err(Error::Denied));
            assert_eq!(old.guard(&other, access, Compose), Err(Error::Denied));
            assert_eq!(
                old.plan(&other, access, Edit::Unpin(Compose)),
                Err(Error::StaleView)
            );
        }
        Ok(())
    }

    #[test]
    fn require_personal_access_and_bounded_distinct_grants() -> Result<(), Error> {
        let prefs = Preferences::load(OWNER, None)?;
        let old = prefs.view(ACCESS)?;
        for access in [
            Access {
                personal_member: false,
                ..ACCESS
            },
            Access {
                enabled_apps: &[],
                ..ACCESS
            },
        ] {
            assert_eq!(prefs.view(access), Err(Error::Denied));
            assert_eq!(old.guard(&prefs, access, Compose), Err(Error::Denied));
            assert_eq!(old.plan(&prefs, access, Edit::Reset), Err(Error::Denied));
        }
        for apps in [[App::Mail; 2].as_slice(), [App::Mail; 10].as_slice()] {
            let access = Access {
                enabled_apps: apps,
                ..ACCESS
            };
            assert_eq!(prefs.view(access), Err(Error::InvalidGrants));
        }
        Ok(())
    }

    #[test]
    fn validate_owner_and_order_before_projection() -> Result<(), Error> {
        for owner in [
            Owner {
                tenant_id: 0,
                ..OWNER
            },
            Owner {
                user_id: -1,
                ..OWNER
            },
            Owner {
                user_id: 9_007_199_254_740_992,
                ..OWNER
            },
            Owner {
                primary_mailbox_id: 0,
                ..OWNER
            },
        ] {
            assert_eq!(Preferences::load(owner, None), Err(Error::InvalidOwner));
        }
        for order in [[Compose; 2].as_slice(), [Compose; 11].as_slice()] {
            assert_eq!(
                Preferences::load(OWNER, Some(order)),
                Err(Error::InvalidOrder)
            );
        }
        let access = Access {
            enabled_apps: &APPS,
            ..ACCESS
        };
        let empty = Preferences::load(OWNER, Some(&[]))?.view(access)?;
        let full = Preferences::load(OWNER, Some(empty.available()))?.view(access)?;
        assert_eq!(full.pinned().len(), MAX_PINS);
        assert!(full.available().is_empty());
        Ok(())
    }
}
