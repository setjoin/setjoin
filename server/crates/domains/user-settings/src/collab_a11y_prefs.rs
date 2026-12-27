//! Collaboration terminal preferences (#1195, G25 Stage A). Resolve against the
//! current committed tenant floor on every change. Display preferences grant no
//! permission to capture audio, start transcription or retain captions.

#![forbid(unsafe_code)]

use std::collections::BTreeMap;

#[derive(Clone, Copy, Debug, Eq, PartialEq, Ord, PartialOrd)]
pub enum Action {
    ToggleMicrophone,
    ToggleCamera,
    ToggleCaptions,
    RaiseHand,
    FocusChat,
    FocusControls,
}

/// Only modified letters are customizable. Navigation, function keys, bare
/// typing and Ctrl+Alt (AltGr or assistive technology) stay with the platform.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Modifiers {
    Control,
    ControlShift,
    Meta,
    MetaShift,
    AltShift,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Shortcut {
    pub modifiers: Modifiers,
    pub key: char,
}

impl Shortcut {
    fn canonical(mut self) -> Result<Self, PreferenceError> {
        if !self.key.is_ascii_alphabetic() {
            return Err(PreferenceError::InvalidKey);
        }
        self.key = self.key.to_ascii_uppercase();
        // Limit unshifted commands to the Meet camera and microphone keys.
        // Meta+M belongs to window management. Reserve browser, clipboard
        // and session commands even with Shift held.
        let reserved = match self.modifiers {
            Modifiers::Control => !matches!(self.key, 'E' | 'M'),
            Modifiers::Meta => self.key != 'E',
            Modifiers::ControlShift | Modifiers::MetaShift => {
                matches!(
                    self.key,
                    'B' | 'C' | 'D' | 'I' | 'J' | 'N' | 'P' | 'Q' | 'R' | 'T' | 'V' | 'W' | 'Z'
                )
            }
            Modifiers::AltShift => false,
        };
        if reserved {
            return Err(PreferenceError::ReservedShortcut);
        }
        Ok(self)
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum CaptionFont {
    SansSerif,
    Serif,
    Monospace,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Captions<'a> {
    pub enabled: bool,
    pub font: CaptionFont,
    pub size_px: u16,
    /// Contrast ratio in tenths, e.g. 45 represents 4.5:1.
    pub contrast_tenths: u16,
    pub language: &'a str,
}

impl Captions<'_> {
    fn validate(self) -> Result<(), PreferenceError> {
        if !(12..=72).contains(&self.size_px) {
            return Err(PreferenceError::InvalidSize);
        }
        if !(45..=210).contains(&self.contrast_tenths) {
            return Err(PreferenceError::InvalidContrast);
        }
        if !valid_language(self.language) {
            return Err(PreferenceError::InvalidLanguage);
        }
        Ok(())
    }
}

/// BCP 47 subset for caption selection: language, optional script and region.
fn valid_language(tag: &str) -> bool {
    fn letters(part: &str) -> bool {
        part.bytes().all(|b| b.is_ascii_alphabetic())
    }

    if tag.len() > 12 {
        return false;
    }
    let mut parts = tag.split('-');
    if !parts
        .next()
        .is_some_and(|p| matches!(p.len(), 2 | 3) && letters(p))
    {
        return false;
    }
    let region = match parts.next() {
        Some(script) if script.len() == 4 && letters(script) => parts.next(),
        other => other,
    };
    region.is_none_or(|p| {
        (p.len() == 2 && letters(p)) || (p.len() == 3 && p.bytes().all(|b| b.is_ascii_digit()))
    }) && parts.next().is_none()
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Accessibility<'a> {
    pub captions: Captions<'a>,
    pub high_contrast: bool,
    pub screen_reader: bool,
}

#[derive(Clone, Copy, Debug)]
pub struct TenantFloor<'a> {
    pub tenant_id: i64,
    pub defaults: Accessibility<'a>,
}

/// Scope comes from the authenticated user's settings record. Keep bindings
/// as a list until validation so repeated actions cannot overwrite each other.
#[derive(Clone, Copy, Debug)]
pub struct UserPreferences<'a> {
    pub tenant_id: i64,
    pub accessibility: Option<Accessibility<'a>>,
    pub bindings: &'a [(Action, Shortcut)],
}

#[derive(Debug, Eq, PartialEq)]
pub struct EffectivePreferences<'a> {
    tenant_id: i64,
    accessibility: Accessibility<'a>,
    captions_required: bool,
    bindings: BTreeMap<Action, Shortcut>,
}

impl<'a> EffectivePreferences<'a> {
    pub fn tenant_id(&self) -> i64 {
        self.tenant_id
    }

    pub fn accessibility(&self) -> Accessibility<'a> {
        self.accessibility
    }

    /// Disable built-in caption toggles while this requirement is in force.
    pub fn captions_required(&self) -> bool {
        self.captions_required
    }

    pub fn bindings(&self) -> &BTreeMap<Action, Shortcut> {
        &self.bindings
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum PreferenceError {
    WrongTenant,
    InvalidSize,
    InvalidContrast,
    InvalidLanguage,
    CaptionsRequired,
    BelowFloor,
    InvalidKey,
    ReservedShortcut,
    DuplicateShortcut,
    DuplicateAction,
}

impl<'a> TenantFloor<'a> {
    /// Supply the verified tenant independently of both records. Missing
    /// accessibility settings inherit the floor, including mandatory captions.
    pub fn resolve(
        self,
        authenticated_tenant: i64,
        user: UserPreferences<'a>,
    ) -> Result<EffectivePreferences<'a>, PreferenceError> {
        if authenticated_tenant <= 0
            || self.tenant_id != authenticated_tenant
            || user.tenant_id != authenticated_tenant
        {
            return Err(PreferenceError::WrongTenant);
        }

        let floor = self.defaults;
        floor.captions.validate()?;
        let accessibility = user.accessibility.unwrap_or(floor);
        let captions = accessibility.captions;
        captions.validate()?;
        if floor.captions.enabled && !captions.enabled {
            return Err(PreferenceError::CaptionsRequired);
        }
        if captions.size_px < floor.captions.size_px
            || captions.contrast_tenths < floor.captions.contrast_tenths
            || (floor.high_contrast && !accessibility.high_contrast)
            || (floor.screen_reader && !accessibility.screen_reader)
        {
            return Err(PreferenceError::BelowFloor);
        }

        // At most one entry per action, so the scan is bounded by the enum.
        let mut bindings = BTreeMap::new();
        for &(action, shortcut) in user.bindings {
            if floor.captions.enabled && action == Action::ToggleCaptions {
                return Err(PreferenceError::CaptionsRequired);
            }
            let shortcut = shortcut.canonical()?;
            if bindings.values().any(|existing| *existing == shortcut) {
                return Err(PreferenceError::DuplicateShortcut);
            }
            if bindings.insert(action, shortcut).is_some() {
                return Err(PreferenceError::DuplicateAction);
            }
        }
        Ok(EffectivePreferences {
            tenant_id: authenticated_tenant,
            accessibility,
            captions_required: floor.captions.enabled,
            bindings,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const FLOOR: TenantFloor<'static> = TenantFloor {
        tenant_id: 7,
        defaults: Accessibility {
            captions: Captions {
                enabled: false,
                font: CaptionFont::SansSerif,
                size_px: 12,
                contrast_tenths: 45,
                language: "en",
            },
            high_contrast: false,
            screen_reader: false,
        },
    };
    const USER: UserPreferences<'static> = UserPreferences {
        tenant_id: 7,
        accessibility: None,
        bindings: &[],
    };

    fn shortcut(key: char) -> Shortcut {
        Shortcut {
            modifiers: Modifiers::ControlShift,
            key,
        }
    }

    #[test]
    fn duplicate_chords_and_duplicate_actions_are_conflicts() {
        let mut bindings = [
            (Action::ToggleMicrophone, shortcut('m')),
            (Action::FocusChat, shortcut('M')),
        ];
        assert_eq!(
            FLOOR.resolve(
                7,
                UserPreferences {
                    bindings: &bindings,
                    ..USER
                }
            ),
            Err(PreferenceError::DuplicateShortcut)
        );
        bindings[1] = (Action::ToggleMicrophone, shortcut('K'));
        assert_eq!(
            FLOOR.resolve(
                7,
                UserPreferences {
                    bindings: &bindings,
                    ..USER
                }
            ),
            Err(PreferenceError::DuplicateAction)
        );
    }

    #[test]
    fn different_modifiers_are_distinct_and_keys_are_canonical() -> Result<(), PreferenceError> {
        let bindings = [
            (Action::ToggleMicrophone, shortcut('m')),
            (
                Action::FocusChat,
                Shortcut {
                    modifiers: Modifiers::AltShift,
                    key: 'M',
                },
            ),
        ];
        let effective = FLOOR.resolve(
            7,
            UserPreferences {
                bindings: &bindings,
                ..USER
            },
        )?;
        assert_eq!(effective.bindings().len(), 2);
        assert_eq!(
            effective.bindings().get(&Action::ToggleMicrophone),
            Some(&shortcut('M'))
        );
        Ok(())
    }

    #[test]
    fn platform_commands_and_non_letters_are_rejected() {
        for (modifiers, key) in [
            (Modifiers::Control, 'w'),
            (Modifiers::Meta, 'Q'),
            (Modifiers::ControlShift, 't'),
            (Modifiers::MetaShift, 'V'),
        ] {
            assert_eq!(
                Shortcut { modifiers, key }.canonical(),
                Err(PreferenceError::ReservedShortcut)
            );
        }
        for key in ['\t', ' ', 'ß', '7'] {
            assert_eq!(shortcut(key).canonical(), Err(PreferenceError::InvalidKey));
        }
    }

    #[test]
    fn mandatory_captions_survive_reset_and_cannot_be_toggled() -> Result<(), PreferenceError> {
        let mut floor = FLOOR;
        floor.defaults.captions.enabled = true;
        let inherited = floor.resolve(7, USER)?;
        assert_eq!(inherited.tenant_id(), 7);
        assert_eq!(inherited.accessibility(), floor.defaults);
        assert!(inherited.captions_required());
        let disable = UserPreferences {
            accessibility: Some(FLOOR.defaults),
            ..USER
        };
        assert_eq!(
            floor.resolve(7, disable),
            Err(PreferenceError::CaptionsRequired)
        );
        let bindings = [(Action::ToggleCaptions, shortcut('K'))];
        let toggle = UserPreferences {
            bindings: &bindings,
            ..USER
        };
        assert_eq!(
            floor.resolve(7, toggle),
            Err(PreferenceError::CaptionsRequired)
        );
        assert!(FLOOR.resolve(7, toggle).is_ok());
        Ok(())
    }

    #[test]
    fn enhancements_preserve_user_choices_at_upper_bounds() -> Result<(), PreferenceError> {
        let enhanced = Accessibility {
            captions: Captions {
                enabled: true,
                font: CaptionFont::Monospace,
                size_px: 72,
                contrast_tenths: 210,
                language: "zh-Hant-TW",
            },
            high_contrast: true,
            screen_reader: true,
        };
        let user = UserPreferences {
            accessibility: Some(enhanced),
            ..USER
        };
        let effective = FLOOR.resolve(7, user)?;
        assert_eq!(effective.accessibility(), enhanced);
        assert!(!effective.captions_required());
        Ok(())
    }

    #[test]
    fn each_tenant_minimum_is_enforced_independently() {
        let mut floor = FLOOR;
        floor.defaults.captions.size_px = 18;
        floor.defaults.captions.contrast_tenths = 70;
        floor.defaults.high_contrast = true;
        floor.defaults.screen_reader = true;
        let mut weaker = [floor.defaults; 4];
        weaker[0].captions.size_px = 17;
        weaker[1].captions.contrast_tenths = 69;
        weaker[2].high_contrast = false;
        weaker[3].screen_reader = false;
        for settings in weaker {
            let user = UserPreferences {
                accessibility: Some(settings),
                ..USER
            };
            assert_eq!(floor.resolve(7, user), Err(PreferenceError::BelowFloor));
        }
    }

    #[test]
    fn validate_both_records_even_when_captions_are_off() {
        for (size_px, contrast_tenths, error) in [
            (11, 45, PreferenceError::InvalidSize),
            (73, 45, PreferenceError::InvalidSize),
            (12, 44, PreferenceError::InvalidContrast),
            (12, 211, PreferenceError::InvalidContrast),
        ] {
            let mut settings = FLOOR.defaults;
            settings.captions.size_px = size_px;
            settings.captions.contrast_tenths = contrast_tenths;
            let user = UserPreferences {
                accessibility: Some(settings),
                ..USER
            };
            assert_eq!(FLOOR.resolve(7, user), Err(error));
            let invalid_floor = TenantFloor {
                defaults: settings,
                ..FLOOR
            };
            let valid_user = UserPreferences {
                accessibility: Some(FLOOR.defaults),
                ..USER
            };
            assert_eq!(invalid_floor.resolve(7, valid_user), Err(error));
        }
    }

    #[test]
    fn caption_languages_are_bounded_and_structured() {
        for tag in ["en", "de-DE", "es-419", "zh-Hans", "yue-Hant-001"] {
            assert!(valid_language(tag));
        }
        for language in [
            "",
            "e",
            "en_US",
            "en--US",
            "en-1",
            "en-US-x",
            "en\n",
            "en-Latn-US-XX",
        ] {
            let captions = Captions {
                language,
                ..FLOOR.defaults.captions
            };
            assert_eq!(captions.validate(), Err(PreferenceError::InvalidLanguage));
        }
    }

    #[test]
    fn both_records_must_match_the_authenticated_tenant() {
        let foreign_floor = TenantFloor {
            tenant_id: 8,
            ..FLOOR
        };
        let foreign_user = UserPreferences {
            tenant_id: 8,
            ..USER
        };
        for (floor, user) in [
            (foreign_floor, USER),
            (FLOOR, foreign_user),
            (foreign_floor, foreign_user),
        ] {
            assert_eq!(floor.resolve(7, user), Err(PreferenceError::WrongTenant));
        }
        for tenant_id in [0, -1] {
            let floor = TenantFloor { tenant_id, ..FLOOR };
            let user = UserPreferences { tenant_id, ..USER };
            assert_eq!(
                floor.resolve(tenant_id, user),
                Err(PreferenceError::WrongTenant)
            );
        }
    }
}
