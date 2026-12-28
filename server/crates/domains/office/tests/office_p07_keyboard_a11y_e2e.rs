//! P07 (#1064) checks the commands and announcements handed to the editor host.

use setjoin_office::office_a11y_keymap::{
    Binding,
    Command::{DismissModal, FocusFirst, FocusLast, FocusNext, FocusPrevious, LeaveToolbar},
    FocusScope::{Editor, Modal, Toolbar},
    Keymap, KeymapError, Shortcut, MAX_ANNOUNCEMENT_BYTES,
};

fn key(key: &str) -> Shortcut<'_> {
    Shortcut {
        key,
        ..Shortcut::default()
    }
}

fn bindings(entry: &str) -> Vec<Binding<'_>> {
    let bind = |scope, shortcut, command, announcement| Binding {
        scope,
        shortcut,
        command,
        announcement,
    };
    let tab = key("Tab");
    let back = Shortcut { shift: true, ..tab };
    vec![
        bind(Editor, tab, FocusNext, entry),
        bind(Editor, back, FocusPrevious, "Previous region"),
        bind(Toolbar, key("ArrowDown"), FocusNext, "Next tool"),
        bind(Toolbar, key("ArrowUp"), FocusPrevious, "Previous tool"),
        bind(Toolbar, key("Home"), FocusFirst, "First tool"),
        bind(Toolbar, key("End"), FocusLast, "Last tool"),
        bind(Toolbar, key("Escape"), LeaveToolbar, "Document body"),
        bind(Modal, tab, FocusNext, "Next field"),
        bind(Modal, back, FocusPrevious, "Previous field"),
        bind(Modal, key("Escape"), DismissModal, "Back to tools"),
    ]
}

#[test]
fn navigation_and_escape_announce_only_the_active_scope() -> Result<(), KeymapError> {
    let mut layout = bindings("Formatting tools");
    // Neither a shared Tab nor a shared Escape may depend on registration order.
    for _ in 0..2 {
        let map = Keymap::new(&layout)?;
        for binding in &layout {
            assert_eq!(map.resolve(binding.scope, binding.shortcut), Some(binding));
        }
        for shortcut in [key("Home"), key("End"), key("ArrowUp"), key("ArrowDown")] {
            assert_eq!(map.resolve(Modal, shortcut), None);
            assert_eq!(map.resolve(Editor, shortcut), None);
        }
        assert_eq!(map.resolve(Toolbar, key("Tab")), None);
        assert_eq!(map.resolve(Editor, key("Escape")), None);
        layout.reverse();
    }
    Ok(())
}

#[test]
fn modified_and_unrecognized_keys_stay_with_the_host() -> Result<(), KeymapError> {
    let layout = bindings("Formatting tools");
    let map = Keymap::new(&layout)?;
    for (index, binding) in layout.iter().enumerate() {
        let shortcut = binding.shortcut;
        for chord in [
            Shortcut {
                ctrl: true,
                ..shortcut
            },
            Shortcut {
                alt: true,
                ..shortcut
            },
            Shortcut {
                meta: true,
                ..shortcut
            },
            Shortcut {
                shift: true,
                ..key("Escape")
            },
            key("Enter"),
            key("tab"),
            key("Tab "),
            key("Esc"),
        ] {
            assert_eq!(map.resolve(binding.scope, chord), None, "{chord:?}");
            let mut changed = layout.clone();
            changed[index].shortcut = chord;
            assert_eq!(
                Keymap::new(&changed).unwrap_err(),
                KeymapError::ReservedOrUnsupportedShortcut,
                "{chord:?}"
            );
        }
    }
    Ok(())
}

#[test]
fn only_home_and_end_are_optional_in_this_layout() {
    let mut required = bindings("Formatting tools");
    required.retain(|b| !matches!(b.command, FocusFirst | FocusLast));
    Keymap::new(&required).expect("Home and End are optional");
    for index in 0..required.len() {
        let mut incomplete = required.clone();
        let missing = incomplete.remove(index);
        assert_eq!(
            Keymap::new(&incomplete).unwrap_err(),
            KeymapError::MissingCommand(missing.scope, missing.command)
        );
    }
}

#[test]
fn escape_cannot_dispatch_another_scopes_exit() {
    for (scope, wrong_exit) in [
        (Editor, LeaveToolbar),
        (Toolbar, DismissModal),
        (Modal, LeaveToolbar),
    ] {
        let mut changed = bindings("Formatting tools");
        changed.retain(|b| b.scope != scope || b.shortcut != key("Escape"));
        changed.push(Binding {
            scope,
            shortcut: key("Escape"),
            command: wrong_exit,
            announcement: "Return",
        });
        assert_eq!(
            Keymap::new(&changed).unwrap_err(),
            KeymapError::InvalidBinding(scope, wrong_exit)
        );
    }
}

#[test]
fn distinct_shortcuts_cannot_reverse_tab_or_swap_home_and_end() {
    for (scope, first, second) in [
        (Editor, FocusNext, FocusPrevious),
        (Modal, FocusNext, FocusPrevious),
        (Toolbar, FocusFirst, FocusLast),
    ] {
        let mut layout = bindings("Formatting tools");
        for binding in layout.iter_mut().filter(|b| b.scope == scope) {
            if binding.command == first {
                binding.command = second;
            } else if binding.command == second {
                binding.command = first;
            }
        }
        assert_eq!(
            Keymap::new(&layout).unwrap_err(),
            KeymapError::InvalidBinding(scope, second)
        );
    }
}

#[test]
fn toolbar_conflicts_cannot_shadow_a_navigation_announcement() {
    let mut layout = bindings("Formatting tools");
    let previous = layout
        .iter()
        .position(|b| b.scope == Toolbar && b.command == FocusPrevious)
        .unwrap();
    layout[previous].shortcut = key("ArrowDown");
    assert_eq!(
        Keymap::new(&layout).unwrap_err(),
        KeymapError::DuplicateShortcut(Toolbar)
    );
    layout[previous].shortcut = key("ArrowLeft");
    layout[previous].command = FocusNext;
    assert_eq!(
        Keymap::new(&layout).unwrap_err(),
        KeymapError::DuplicateCommand(Toolbar, FocusNext)
    );
}

#[test]
fn edit_entry_preserves_labels_within_the_utf8_byte_limit() -> Result<(), KeymapError> {
    let full = format!(" {}é ", "编辑".repeat(42));
    assert_eq!(full.len(), MAX_ANNOUNCEMENT_BYTES);
    let over = format!("{full}x");
    for label in ["A", "作成者 👩\u{200d}💻", full.as_str()] {
        let layout = bindings(label);
        let map = Keymap::new(&layout)?;
        assert_eq!(
            map.resolve(Editor, key("Tab"))
                .map(|b| (b.command, b.announcement)),
            Some((FocusNext, label))
        );
    }
    for label in [
        "",
        " \u{3000}",
        "\u{200d}\u{fe0f}\u{2060}",
        "Edit\rfield",
        "Edit\u{2029}field",
        "Edit\u{2066}field",
        "Edit\u{202e}field",
        over.as_str(),
    ] {
        assert_eq!(
            Keymap::new(&bindings(label)).unwrap_err(),
            KeymapError::InvalidAnnouncement(Editor, FocusNext),
            "{label:?}"
        );
    }
    Ok(())
}
