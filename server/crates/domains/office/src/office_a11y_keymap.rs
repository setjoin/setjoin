//! Office keyboard focus and screen-reader commands (#1064, P07 Stage A).
//! Resolve only in the active scope. The host moves focus and announces the
//! returned label together, leaving unmatched events to the platform.
#![forbid(unsafe_code)]

pub const MAX_ANNOUNCEMENT_BYTES: usize = 256;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum FocusScope {
    Editor,
    Toolbar,
    Modal,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Command {
    FocusNext,
    FocusPrevious,
    FocusFirst,
    FocusLast,
    /// Return focus to the editing surface.
    LeaveToolbar,
    /// Close the dialog and restore focus to its invoker.
    DismissModal,
}

impl FocusScope {
    fn exit(self) -> Option<Command> {
        match self {
            Self::Editor => None,
            Self::Toolbar => Some(Command::LeaveToolbar),
            Self::Modal => Some(Command::DismissModal),
        }
    }
}

/// Exact KeyboardEvent.key and modifier states. Never strip a modifier or
/// translate an unknown key to a navigation key before lookup.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Shortcut<'a> {
    pub key: &'a str,
    pub shift: bool,
    pub ctrl: bool,
    pub alt: bool,
    pub meta: bool,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Binding<'a> {
    pub scope: FocusScope,
    pub shortcut: Shortcut<'a>,
    pub command: Command,
    pub announcement: &'a str,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum KeymapError {
    ReservedOrUnsupportedShortcut,
    DuplicateShortcut(FocusScope),
    DuplicateCommand(FocusScope, Command),
    InvalidAnnouncement(FocusScope, Command),
    InvalidBinding(FocusScope, Command),
    MissingCommand(FocusScope, Command),
}

impl Binding<'_> {
    pub(super) fn validate(&self) -> Result<(), KeymapError> {
        use Command::*;

        let shortcut = self.shortcut;
        // Allow only focus keys. This also protects browser history, tab
        // switching, OS window management and assistive technology chords.
        if shortcut.ctrl || shortcut.alt || shortcut.meta {
            return Err(KeymapError::ReservedOrUnsupportedShortcut);
        }
        let valid = match (shortcut.key, shortcut.shift) {
            ("Tab", false) => self.command == FocusNext,
            ("Tab", true) => self.command == FocusPrevious,
            ("ArrowLeft" | "ArrowRight" | "ArrowUp" | "ArrowDown", false) => {
                matches!(self.command, FocusNext | FocusPrevious)
            }
            ("Home", false) => self.command == FocusFirst,
            ("End", false) => self.command == FocusLast,
            ("Escape", false) => self.scope.exit() == Some(self.command),
            _ => return Err(KeymapError::ReservedOrUnsupportedShortcut),
        };
        if !valid {
            return Err(KeymapError::InvalidBinding(self.scope, self.command));
        }
        if !valid_announcement(self.announcement) {
            return Err(KeymapError::InvalidAnnouncement(self.scope, self.command));
        }
        Ok(())
    }
}

fn valid_announcement(label: &str) -> bool {
    if label.len() > MAX_ANNOUNCEMENT_BYTES {
        return false;
    }
    let mut has_text = false;
    for c in label.chars() {
        match c {
            _ if c.is_control() => return false,
            // Unicode line separators and bidi controls outside the Cc category.
            '\u{061c}'
            | '\u{200e}'..='\u{200f}'
            | '\u{2028}'..='\u{202e}'
            | '\u{2066}'..='\u{2069}' => return false,
            // Preserve joiners in localized text, but they cannot form a label alone.
            '\u{ad}'
            | '\u{200b}'..='\u{200d}'
            | '\u{2060}'
            | '\u{fe00}'..='\u{fe0f}'
            | '\u{feff}' => continue,
            _ => has_text |= !c.is_whitespace(),
        }
    }
    has_text
}

/// A complete, immutable set of bindings for mutually exclusive focus scopes.
#[derive(Debug)]
pub struct Keymap<'a> {
    bindings: &'a [Binding<'a>],
}

impl<'a> Keymap<'a> {
    pub fn new(bindings: &'a [Binding<'a>]) -> Result<Self, KeymapError> {
        // The validated prefix has at most one binding per command per scope.
        for (index, binding) in bindings.iter().enumerate() {
            let scope = binding.scope;
            for prior in bindings.iter().take(index).filter(|b| b.scope == scope) {
                if prior.shortcut == binding.shortcut {
                    return Err(KeymapError::DuplicateShortcut(scope));
                }
                if prior.command == binding.command {
                    return Err(KeymapError::DuplicateCommand(scope, binding.command));
                }
            }
            binding.validate()?;
        }

        for scope in [FocusScope::Editor, FocusScope::Toolbar, FocusScope::Modal] {
            let navigation = [Command::FocusNext, Command::FocusPrevious];
            for command in navigation.into_iter().chain(scope.exit()) {
                if !bindings
                    .iter()
                    .any(|b| b.scope == scope && b.command == command)
                {
                    return Err(KeymapError::MissingCommand(scope, command));
                }
            }
        }
        Ok(Self { bindings })
    }

    /// Never fall through a modal to a toolbar or editor binding.
    pub fn resolve(&self, scope: FocusScope, shortcut: Shortcut<'_>) -> Option<&Binding<'a>> {
        self.bindings
            .iter()
            .find(|b| b.scope == scope && b.shortcut == shortcut)
    }
}

#[cfg(test)]
mod tests {
    use super::{Command::*, FocusScope::*, KeymapError::*, *};

    fn key(key: &str) -> Shortcut<'_> {
        Shortcut {
            key,
            ..Shortcut::default()
        }
    }

    fn required_bindings<'a>() -> Vec<Binding<'a>> {
        let bind = |scope, shortcut, command, announcement| Binding {
            scope,
            shortcut,
            command,
            announcement,
        };
        let tab = key("Tab");
        let back = Shortcut { shift: true, ..tab };
        vec![
            bind(Editor, tab, FocusNext, "Next region"),
            bind(Editor, back, FocusPrevious, "Previous region"),
            bind(Toolbar, key("ArrowRight"), FocusNext, "Next tool"),
            bind(Toolbar, key("ArrowLeft"), FocusPrevious, "Previous tool"),
            bind(Toolbar, key("Escape"), LeaveToolbar, "Back to document"),
            bind(Modal, tab, FocusNext, "Next field"),
            bind(Modal, back, FocusPrevious, "Previous field"),
            bind(Modal, key("Escape"), DismissModal, "Dialog closed"),
        ]
    }

    #[test]
    fn resolves_command_and_label_only_in_the_active_scope() -> Result<(), KeymapError> {
        let mut bindings = required_bindings();
        for (shortcut, command, announcement) in [
            (key("Home"), FocusFirst, "First tool"),
            (key("End"), FocusLast, "Last tool"),
        ] {
            bindings.push(Binding {
                scope: Toolbar,
                shortcut,
                command,
                announcement,
            });
        }
        let map = Keymap::new(&bindings)?;
        for binding in &bindings {
            assert_eq!(map.resolve(binding.scope, binding.shortcut), Some(binding));
        }
        assert_eq!(map.resolve(Editor, key("Escape")), None);
        assert_eq!(map.resolve(Modal, key("Home")), None);
        Ok(())
    }

    #[test]
    fn rejects_conflicting_keys_and_duplicate_commands_in_either_order() {
        for (shortcut, command, error) in [
            (key("ArrowRight"), FocusPrevious, DuplicateShortcut(Toolbar)),
            (
                key("ArrowUp"),
                FocusNext,
                DuplicateCommand(Toolbar, FocusNext),
            ),
        ] {
            let mut bindings = required_bindings();
            let previous = bindings
                .iter_mut()
                .find(|b| b.scope == Toolbar && b.command == FocusPrevious)
                .unwrap();
            previous.shortcut = shortcut;
            previous.command = command;
            assert_eq!(Keymap::new(&bindings).unwrap_err(), error);
            bindings.reverse();
            assert_eq!(Keymap::new(&bindings).unwrap_err(), error);
        }
    }

    #[test]
    fn every_scope_needs_both_directions_and_each_trap_needs_its_own_exit() {
        assert_eq!(
            Keymap::new(&[]).unwrap_err(),
            MissingCommand(Editor, FocusNext)
        );
        let required = required_bindings();
        for (i, binding) in required.iter().enumerate() {
            let mut incomplete = required.clone();
            incomplete.remove(i);
            assert_eq!(
                Keymap::new(&incomplete).unwrap_err(),
                MissingCommand(binding.scope, binding.command)
            );
        }
    }

    #[test]
    fn escape_must_be_unmodified_and_actually_leave_the_active_scope() {
        for (command, wrong_exit) in [(LeaveToolbar, DismissModal), (DismissModal, LeaveToolbar)] {
            let mut bindings = required_bindings();
            let index = bindings.iter().position(|b| b.command == command).unwrap();
            let exit = bindings[index];
            bindings[index].shortcut.shift = true;
            assert_eq!(
                Keymap::new(&bindings).unwrap_err(),
                ReservedOrUnsupportedShortcut
            );
            bindings[index].shortcut = key("Home");
            assert_eq!(
                Keymap::new(&bindings).unwrap_err(),
                InvalidBinding(exit.scope, exit.command)
            );
            bindings[index] = Binding {
                command: wrong_exit,
                ..exit
            };
            assert_eq!(
                Keymap::new(&bindings).unwrap_err(),
                InvalidBinding(exit.scope, wrong_exit)
            );
        }
    }

    #[test]
    fn announcements_are_bounded_and_preserved_verbatim() -> Result<(), KeymapError> {
        let full = format!(" {} ", "é".repeat((MAX_ANNOUNCEMENT_BYTES - 2) / 2));
        assert_eq!(full.len(), MAX_ANNOUNCEMENT_BYTES);
        let overlong = format!("{full}x");
        let mut bindings = required_bindings();
        let index = bindings
            .iter()
            .position(|b| b.command == DismissModal)
            .unwrap();
        for label in [
            "",
            " \u{3000}",
            "\u{200b} \u{200d}",
            "exit\n",
            "\tclose",
            "a\0b",
            "a\u{85}b",
            "a\u{2028}b",
            "a\u{202e}b",
            &overlong,
        ] {
            bindings[index].announcement = label;
            assert_eq!(
                Keymap::new(&bindings).unwrap_err(),
                InvalidAnnouncement(Modal, DismissModal)
            );
        }
        bindings[index].announcement = &full;
        let map = Keymap::new(&bindings)?;
        assert_eq!(
            map.resolve(Modal, key("Escape")).map(|b| b.announcement),
            Some(full.as_str())
        );
        Ok(())
    }

    #[test]
    fn reserved_and_unknown_chords_cannot_be_bound_or_dispatched() -> Result<(), KeymapError> {
        let valid = required_bindings();
        let map = Keymap::new(&valid)?;
        for shortcut in [
            Shortcut {
                ctrl: true,
                ..key("w")
            },
            Shortcut {
                ctrl: true,
                shift: true,
                ..key("Tab")
            },
            Shortcut {
                meta: true,
                ..key("q")
            },
            Shortcut {
                meta: true,
                ..key("Tab")
            },
            Shortcut {
                alt: true,
                ..key("F4")
            },
            Shortcut {
                alt: true,
                ..key("ArrowLeft")
            },
            Shortcut {
                alt: true,
                ..key("Tab")
            },
            key("F5"),
            key("Ctrl+Tab"),
            key(""),
        ] {
            let mut bindings = valid.clone();
            bindings[0].shortcut = shortcut;
            assert_eq!(
                Keymap::new(&bindings).unwrap_err(),
                ReservedOrUnsupportedShortcut
            );
            assert_eq!(map.resolve(Editor, shortcut), None);
        }
        Ok(())
    }
}
