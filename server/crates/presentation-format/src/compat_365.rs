//! Synthetic D19 review fixtures. Neither profile describes a measured Office build.
//! These comparisons never grant editor or slideshow capabilities.
#![forbid(unsafe_code)]

use std::collections::BTreeMap;
use std::fmt;

use Capability::{Editable, PlayOnly, Preview, Unavailable};
use Effect::{Animation, Font, Media, Transition};

/// Exact fixture identity. Transitions use (family, variant_key) from the
/// transition catalogs. An object animation cannot cover a slide transition.
#[derive(Clone, Copy, Debug, Eq, Ord, PartialEq, PartialOrd)]
pub enum Effect {
    Font(&'static str),
    Media(&'static str),
    Animation(&'static str),
    Transition(&'static str, &'static str),
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Capability {
    /// Explicit absence in this profile. An omitted observation stays pending.
    Unavailable,
    /// Stable behavior identifier, so changes can retain edit access.
    Editable(&'static str),
    Preview,
    PlayOnly,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Operation {
    Open,
    Play,
    Select,
    ReEdit,
}

impl Capability {
    /// Expected operations on the effect in a synthetic legacy deck. Opening
    /// the enclosing package is a separate decision. Preview remains unverified.
    pub fn allows(self, operation: Operation) -> Option<bool> {
        match self {
            Unavailable => Some(false),
            Editable(_) => Some(true),
            Preview => None,
            PlayOnly => Some(matches!(operation, Operation::Open | Operation::Play)),
        }
    }
}

/// Frozen independently of the candidate inventory and renderer support.
pub const LTSC_2024: &[(Effect, Capability)] = &[
    (Font("fallback"), Editable("per-script")),
    (Font("variable-axes"), Unavailable),
    (Media("audio-trim"), Editable("whole-seconds")),
    (Media("legacy-narration"), PlayOnly),
    (Animation("fade"), Editable("on-click")),
    (Animation("ink-replay"), Unavailable),
    (Animation("legacy-build"), PlayOnly),
    (Transition("fade", "smooth"), Editable("duration")),
    (Transition("fade", "thruBlk"), Editable("duration")),
    (Transition("ripple", "center"), Unavailable),
    (Transition("random", "default"), PlayOnly),
];

/// Independent synthetic Microsoft 365 snapshot. The behavior identifiers
/// describe only the fixture operations under comparison.
pub const M365: &[(Effect, Capability)] = &[
    (Font("fallback"), Editable("per-run")),
    (Font("variable-axes"), Editable("weight")),
    (Media("audio-trim"), Editable("milliseconds")),
    (Media("legacy-narration"), PlayOnly),
    (Animation("fade"), Editable("on-click")),
    (Animation("ink-replay"), Preview),
    (Animation("legacy-build"), PlayOnly),
    (Transition("fade", "smooth"), Editable("duration-and-sound")),
    (Transition("fade", "thruBlk"), Editable("duration")),
    (Transition("ripple", "center"), Editable("origin")),
    (Transition("random", "default"), PlayOnly),
];

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum DeltaGroup {
    Added,
    Changed,
    Preview,
    LegacyPlayOnly,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Comparison {
    pub effect: Effect,
    pub ltsc_2024: Option<Capability>,
    pub m365: Option<Capability>,
}

impl Comparison {
    pub fn pending(&self) -> bool {
        self.ltsc_2024.is_none() || self.m365.is_none()
    }

    /// Keep preview and playback restrictions visible even when both profiles
    /// agree. Pending and unchanged ordinary rows have no delta group.
    pub fn group(&self) -> Option<DeltaGroup> {
        let baseline = self.ltsc_2024?;
        match self.m365? {
            Preview => Some(DeltaGroup::Preview),
            PlayOnly => Some(DeltaGroup::LegacyPlayOnly),
            Editable(_) if baseline == Unavailable => Some(DeltaGroup::Added),
            current if current != baseline => Some(DeltaGroup::Changed),
            _ => None,
        }
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct DuplicateEffect(pub Effect);

impl fmt::Display for DuplicateEffect {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "duplicate effect in one profile: {:?}", self.0)
    }
}

impl std::error::Error for DuplicateEffect {}

#[derive(Debug, Eq, PartialEq)]
pub struct Catalog {
    rows: BTreeMap<Effect, Comparison>,
}

impl Catalog {
    /// Compare a complete candidate snapshot (e.g. [`M365`]) to [`LTSC_2024`].
    /// Reject duplicate keys instead of letting input order decide access.
    pub fn compare(m365: &[(Effect, Capability)]) -> Result<Self, DuplicateEffect> {
        let mut rows = BTreeMap::new();
        for &(effect, capability) in LTSC_2024 {
            let row = Comparison {
                effect,
                ltsc_2024: Some(capability),
                m365: None,
            };
            if rows.insert(effect, row).is_some() {
                return Err(DuplicateEffect(effect));
            }
        }
        for &(effect, capability) in m365 {
            let row = rows.entry(effect).or_insert(Comparison {
                effect,
                ltsc_2024: None,
                m365: None,
            });
            if row.m365.replace(capability).is_some() {
                return Err(DuplicateEffect(effect));
            }
        }
        Ok(Self { rows })
    }

    /// Full union in effect order, including unchanged and pending observations.
    pub fn rows(&self) -> impl Iterator<Item = &Comparison> {
        self.rows.values()
    }

    /// Look up one exact effect. Unknown variants never inherit a family default.
    pub fn get(&self, effect: Effect) -> Option<&Comparison> {
        self.rows.get(&effect)
    }

    pub fn group(&self, group: DeltaGroup) -> impl Iterator<Item = &Comparison> {
        self.rows().filter(move |row| row.group() == Some(group))
    }
}
