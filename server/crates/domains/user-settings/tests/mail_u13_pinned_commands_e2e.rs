//! #991 — exercise the personal command editor and reorder guard through their public APIs.

use setjoin_user_settings::quick_command_guard::{Authority, Error as GuardError, Pins, Scope};
use setjoin_user_settings::quick_commands::{
    Access, App, Command,
    Command::{Compose, Open},
    Edit, Error, Owner, Preferences,
};

const OWNER: Owner = Owner {
    tenant_id: 13,
    user_id: 27,
    primary_mailbox_id: 45,
};
const ACCESS: Access<'static> = Access {
    owner: OWNER,
    personal_member: true,
    writable_mailbox: true,
    enabled_apps: &[
        App::Meet,
        App::Chat,
        App::Drive,
        App::Approvals,
        App::Notes,
        App::Tasks,
        App::Contacts,
        App::Calendar,
        App::Mail,
    ],
};
const SCOPE: Scope = Scope {
    owner: OWNER,
    generation: 6,
};
const AUTHORITY: Authority<'static> = Authority {
    access: ACCESS,
    generation: SCOPE.generation,
    organization_id: None,
};
const MAIL: Command = Open(App::Mail);
const CALENDAR: Command = Open(App::Calendar);
const DRIVE: Command = Open(App::Drive);
const CHAT: Command = Open(App::Chat);
const CATALOG: [Command; 10] = [
    Compose,
    MAIL,
    CALENDAR,
    Open(App::Contacts),
    Open(App::Tasks),
    Open(App::Notes),
    Open(App::Approvals),
    DRIVE,
    CHAT,
    Open(App::Meet),
];

#[test]
fn pin_all_ten_in_custom_order_and_reopen_at_every_toolbar_width() -> Result<(), Error> {
    let mut prefs = Preferences::load(OWNER, Some(&[]))?;
    assert_eq!(prefs.view(ACCESS)?.available(), &CATALOG);
    let mut expected = CATALOG;
    expected.rotate_right(3);
    for command in expected {
        let plan = prefs
            .view(ACCESS)?
            .plan(&prefs, ACCESS, Edit::Pin(command))?;
        assert_eq!(plan.focus, Some(command));
        prefs = plan.preferences;
    }

    let (owner, order) = prefs.record(ACCESS)?;
    assert_eq!(owner, OWNER);
    assert_eq!(order, &expected);
    let loaded = Preferences::load(owner, Some(order))?;
    let view = loaded.view(ACCESS)?;
    assert!(view.available().is_empty());
    for slots in (0..=10).chain([usize::MAX]) {
        assert_eq!(view.toolbar(slots), expected.split_at(slots.min(10)));
    }
    for edit in [
        Edit::Pin(MAIL),
        Edit::Earlier(expected[0]),
        Edit::Later(expected[9]),
    ] {
        assert_eq!(view.plan(&loaded, ACCESS, edit), Err(Error::InvalidEdit));
    }
    Ok(())
}

#[test]
fn clearing_defaults_survives_reload_until_explicit_reset() -> Result<(), Error> {
    let defaults = Preferences::load(OWNER, None)?;
    let original = defaults.view(ACCESS)?;
    assert_eq!(original.pinned(), &[Compose, CALENDAR]);
    assert_eq!(
        original.plan(&defaults, ACCESS, Edit::Pin(Compose)),
        Err(Error::InvalidEdit)
    );
    let first = original.plan(&defaults, ACCESS, Edit::Unpin(Compose))?;
    assert_eq!(first.focus, Some(CALENDAR));
    let remaining = first.preferences;
    assert_eq!(
        original.guard(&remaining, ACCESS, Compose),
        Err(Error::Denied)
    );
    assert_eq!(
        original.plan(&remaining, ACCESS, Edit::Reset),
        Err(Error::StaleView)
    );
    let last = remaining
        .view(ACCESS)?
        .plan(&remaining, ACCESS, Edit::Unpin(CALENDAR))?;
    let (owner, order) = last.preferences.record(ACCESS)?;
    assert!(order.is_empty());
    let empty = Preferences::load(owner, Some(order))?;
    let editor = empty.view(ACCESS)?;
    assert!(editor.pinned().is_empty());
    assert_eq!(editor.available(), &CATALOG);
    let reset = editor.plan(&empty, ACCESS, Edit::Reset)?;
    assert_eq!(reset.focus, None);
    assert_eq!(reset.preferences, defaults);
    Ok(())
}

#[test]
fn overflow_edits_and_reorder_preserve_hidden_slots_across_grant_changes() -> Result<(), Error> {
    let prefs = Preferences::load(OWNER, Some(&[MAIL, Compose, DRIVE, CHAT, CALENDAR]))?;
    let original = prefs.view(ACCESS)?;
    let reduced = Access {
        enabled_apps: &[App::Calendar, App::Drive, App::Mail],
        writable_mailbox: false,
        ..ACCESS
    };
    for command in [Compose, CHAT] {
        original.guard(&prefs, ACCESS, command)?;
        assert_eq!(original.guard(&prefs, reduced, command), Err(Error::Denied));
    }
    original.guard(&prefs, reduced, MAIL)?;
    let editor = prefs.view(reduced)?;
    assert_eq!(editor.pinned(), &[MAIL, DRIVE, CALENDAR]);
    assert_eq!(editor.toolbar(1).1, &[DRIVE, CALENDAR]);
    assert_eq!(
        editor.plan(&prefs, reduced, Edit::Unpin(CHAT)),
        Err(Error::InvalidEdit)
    );

    let earlier = editor.plan(&prefs, reduced, Edit::Earlier(CALENDAR))?;
    assert_eq!(earlier.focus, Some(CALENDAR));
    let moved = earlier.preferences;
    let moved_view = moved.view(reduced)?;
    assert_eq!(moved_view.pinned(), &[MAIL, CALENDAR, DRIVE]);
    let later = moved_view.plan(&moved, reduced, Edit::Later(MAIL))?;
    let requested = later.preferences.view(reduced)?;
    assert_eq!(requested.pinned(), &[CALENDAR, MAIL, DRIVE]);

    let saved = Pins {
        scope: SCOPE,
        order: prefs.record(reduced)?.1,
    };
    let auth = Authority {
        access: reduced,
        ..AUTHORITY
    };
    let request = Pins {
        order: requested.pinned(),
        ..saved
    };
    let plan = auth
        .reorder_pins(saved, request)
        .expect("the editor supplied exactly the visible pins");
    let record = plan.record();
    assert_eq!(record.scope, SCOPE);
    assert_eq!(record.order, &[CALENDAR, Compose, MAIL, CHAT, DRIVE]);
    let reopened = Preferences::load(record.scope.owner, Some(record.order))?;
    assert_eq!(reopened, later.preferences);
    assert_eq!(reopened.view(ACCESS)?.pinned(), record.order);
    assert_eq!(editor.guard(&reopened, ACCESS, CHAT), Err(Error::Denied));
    reopened.view(ACCESS)?.guard(&reopened, ACCESS, CHAT)?;
    Ok(())
}

#[test]
fn owner_and_grant_bounds_apply_before_rendering_or_activating_pins() -> Result<(), Error> {
    let owner = Owner {
        user_id: 9_007_199_254_740_991,
        ..OWNER
    };
    let access = Access { owner, ..ACCESS };
    let prefs = Preferences::load(owner, Some(&CATALOG))?;
    let view = prefs.view(access)?;
    assert_eq!(view.pinned(), &CATALOG);
    view.guard(&prefs, access, Compose)?;
    for user_id in [0, owner.user_id + 1] {
        assert_eq!(
            Preferences::load(Owner { user_id, ..owner }, Some(&CATALOG)),
            Err(Error::InvalidOwner)
        );
    }

    let mut too_many = access.enabled_apps.to_vec();
    too_many.push(App::Mail);
    for enabled_apps in [too_many.as_slice(), &[App::Mail, App::Mail]] {
        let invalid = Access {
            enabled_apps,
            ..access
        };
        assert_eq!(prefs.view(invalid), Err(Error::InvalidGrants));
        assert_eq!(
            view.guard(&prefs, invalid, Compose),
            Err(Error::InvalidGrants)
        );
    }
    let revoked = Access {
        personal_member: false,
        ..access
    };
    assert_eq!(prefs.record(revoked), Err(Error::Denied));
    assert_eq!(view.guard(&prefs, revoked, Compose), Err(Error::Denied));
    Ok(())
}

#[test]
fn reject_duplicate_and_oversized_orders_on_load_and_reorder() -> Result<(), GuardError> {
    let full = Pins {
        scope: SCOPE,
        order: &CATALOG,
    };
    let mut extra = CATALOG.to_vec();
    extra.push(Compose);
    let mut duplicate = CATALOG;
    duplicate[9] = Compose;
    for order in [duplicate.as_slice(), extra.as_slice()] {
        assert_eq!(
            Preferences::load(OWNER, Some(order)),
            Err(Error::InvalidOrder)
        );
        let invalid = Pins { order, ..full };
        assert_eq!(
            AUTHORITY.reorder_pins(full, invalid),
            Err(GuardError::InvalidOrder)
        );
        assert_eq!(
            AUTHORITY.reorder_pins(invalid, full),
            Err(GuardError::InvalidOrder)
        );
    }
    let mut rotated = CATALOG;
    rotated.rotate_left(1);
    let request = Pins {
        order: &rotated,
        ..full
    };
    assert_eq!(AUTHORITY.reorder_pins(full, request)?.record(), request);
    Ok(())
}

#[test]
fn reorder_requires_the_current_visible_permutation_and_scope() -> Result<(), GuardError> {
    let saved = Pins {
        scope: SCOPE,
        order: &[Compose, DRIVE, CALENDAR],
    };
    let auth = Authority {
        access: Access {
            enabled_apps: &[App::Mail, App::Calendar],
            ..ACCESS
        },
        ..AUTHORITY
    };
    for order in [
        &[CALENDAR][..],
        &[CALENDAR, DRIVE],
        &[CALENDAR, MAIL],
        saved.order,
    ] {
        assert_eq!(
            auth.reorder_pins(saved, Pins { order, ..saved }),
            Err(GuardError::InvalidOrder)
        );
    }
    let request = Pins {
        order: &[CALENDAR, Compose],
        ..saved
    };
    let plan = auth.reorder_pins(saved, request)?;
    assert_eq!(plan.record().order, &[CALENDAR, DRIVE, Compose]);
    let next = Authority {
        generation: 7,
        ..auth
    };
    assert_eq!(
        next.reorder_pins(plan.record(), request),
        Err(GuardError::Denied)
    );
    let other = Scope {
        owner: Owner {
            primary_mailbox_id: 46,
            ..OWNER
        },
        ..SCOPE
    };
    assert_eq!(
        auth.reorder_pins(
            saved,
            Pins {
                scope: other,
                ..request
            }
        ),
        Err(GuardError::Denied)
    );
    Ok(())
}
