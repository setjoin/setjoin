//! A18 (#984) synthetic checks. No notification content, links or live verdicts.
//! See webmail/src/lib/mail/notificationA11yMatrix.ts for the client expectations.
#![forbid(unsafe_code)]

pub use crate::jmap_query_changes_cap_guard::Binding;
use setjoin_contracts::ids::{Generation, MeetingId, MessageId};
use std::collections::{BTreeMap, BTreeSet};
use std::num::NonZeroU64;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Verdict {
    Pending,
    Fail,
    SyntheticPass,
}

fn check<T: PartialEq>(actual: Option<T>, expected: T) -> Verdict {
    match actual {
        None => Verdict::Pending,
        Some(value) if value == expected => Verdict::SyntheticPass,
        Some(_) => Verdict::Fail,
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Reader {
    WindowsNvda,
    WindowsNarrator,
    WindowsJaws,
    MacVoiceOver,
    WebNvda,
    WebVoiceOver,
    IosVoiceOver,
    AndroidTalkBack,
}

#[derive(Clone, Copy, Debug, Eq, Ord, PartialEq, PartialOrd)]
pub enum Language {
    Zh,
    En,
    De,
}

#[derive(Clone, Copy, Debug, Eq, Ord, PartialEq, PartialOrd)]
pub enum Task {
    ReadMail,
    SendMail,
    RespondToMeeting,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Announcement {
    MessageOpened,
    MessageSent,
    ResponseSent,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum LiveRegion {
    Native,
    Polite,
    Assertive,
    Off,
}

/// One synthetic observation at the fixed 200% zoom and reduced-motion setting.
#[derive(Clone, Copy, Debug)]
pub struct Path {
    pub reader: Reader,
    pub language: Language,
    pub task: Task,
    pub keyboard_completed: bool,
    pub keyboard_exited: bool,
    pub focus_visible: bool,
    pub focus_restored: bool,
    pub notification_stole_focus: bool,
    pub announcement: Announcement,
    pub announcement_language: Language,
    pub announcement_count: u16,
    pub live_region: LiveRegion,
    pub zoom_percent: u16,
    pub reflows: bool,
    pub nonessential_motion: bool,
    pub text_contrast: f64,
    pub focus_contrast: f64,
    pub forced_colors_focus_visible: bool,
}

impl Path {
    fn matches_expectations(&self) -> bool {
        let announcement = match self.task {
            Task::ReadMail => Announcement::MessageOpened,
            Task::SendMail => Announcement::MessageSent,
            Task::RespondToMeeting => Announcement::ResponseSent,
        };
        let region = match self.reader {
            Reader::WebNvda | Reader::WebVoiceOver => LiveRegion::Polite,
            _ => LiveRegion::Native,
        };
        let forced_colors = matches!(
            self.reader,
            Reader::WindowsNvda | Reader::WindowsNarrator | Reader::WindowsJaws | Reader::WebNvda
        );
        self.keyboard_completed
            && self.keyboard_exited
            && self.focus_visible
            && self.focus_restored
            && !self.notification_stole_focus
            && self.announcement == announcement
            && self.announcement_language == self.language
            && self.announcement_count == 1
            && self.live_region == region
            && self.zoom_percent == 200
            && self.reflows
            && !self.nonessential_motion
            && (4.5..=21.0).contains(&self.text_contrast)
            && (3.0..=21.0).contains(&self.focus_contrast)
            && (!forced_colors || self.forced_colors_focus_visible)
    }
}

/// A single reader must cover all three tasks in all three languages.
/// Missing rows stay pending. A known failure takes precedence over gaps.
pub fn verify_paths(reader: Reader, rows: &[Path]) -> Verdict {
    const PATHS_PER_READER: usize = 9;
    if rows.len() > PATHS_PER_READER {
        return Verdict::Fail;
    }
    let mut seen = BTreeSet::new();
    for row in rows {
        if row.reader != reader
            || !seen.insert((row.language, row.task))
            || !row.matches_expectations()
        {
            return Verdict::Fail;
        }
    }
    if seen.len() == PATHS_PER_READER {
        Verdict::SyntheticPass
    } else {
        Verdict::Pending
    }
}

#[derive(Clone, Copy, Eq, PartialEq)]
pub enum Item {
    Mail(MessageId),
    Meeting(MeetingId),
}

#[derive(Clone, Copy, Eq, PartialEq)]
pub enum Boundary {
    Receive,
    Reconnect,
    Click,
}

/// The event ID is stable across terminals and retries. The trusted dispatcher
/// assigns a new, strictly increasing sequence to each check within a binding.
#[derive(Clone, Copy, Eq, PartialEq)]
pub struct Attempt {
    pub binding: Binding,
    pub event: NonZeroU64,
    pub item: Item,
    pub terminal: NonZeroU64,
    pub boundary: Boundary,
    pub sequence: NonZeroU64,
}

#[derive(Clone, Copy, Default)]
pub struct Surface {
    pub locked: Option<bool>,
    pub sharing: Option<bool>,
    pub do_not_disturb: Option<bool>,
    pub allow_preview: bool,
}

/// Independent evidence for this check only. Never derive from the alert.
pub enum Access {
    Fresh { checked: Attempt, surface: Surface },
    Stale,
    Revoked,
    Unknown,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Plan {
    Suppress,
    Generic,
    Preview,
    BlockClick,
    Open,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Denial {
    Scope,
    ReusedCheck,
    EventConflict,
    Capacity,
}

struct Receipt {
    item: Item,
    terminal: NonZeroU64,
    clicked: bool,
}

pub const MAX_RECEIPTS: usize = 256;

/// Share one instance across all terminals of a synthetic binding. A planned
/// alert counts as surfaced. Never evict a receipt to admit another event.
pub struct Guard {
    binding: Binding,
    last_sequence: Option<NonZeroU64>,
    receipts: BTreeMap<NonZeroU64, Receipt>,
}

impl Guard {
    pub fn new(binding: Binding) -> Result<Self, Denial> {
        if binding.tenant_id <= 0 || binding.generation == Generation(0) {
            return Err(Denial::Scope);
        }
        Ok(Self {
            binding,
            last_sequence: None,
            receipts: BTreeMap::new(),
        })
    }

    /// Errors permit neither exposure nor navigation. A click needs both the
    /// original terminal's unconsumed receipt and a new grant for the exact item.
    pub fn plan(&mut self, attempt: Attempt, access: Access) -> Result<Plan, Denial> {
        if attempt.binding != self.binding {
            return Err(Denial::Scope);
        }
        if self
            .last_sequence
            .is_some_and(|last| attempt.sequence <= last)
        {
            return Err(Denial::ReusedCheck);
        }
        let surface = match access {
            Access::Fresh { checked, surface } if checked == attempt => Some(surface),
            Access::Fresh { .. } => return Err(Denial::Scope),
            Access::Stale | Access::Revoked | Access::Unknown => None,
        };
        // A denial supersedes older grants. Foreign evidence cannot move this cursor.
        self.last_sequence = Some(attempt.sequence);
        let Some(surface) = surface else {
            return Ok(match attempt.boundary {
                Boundary::Click => Plan::BlockClick,
                Boundary::Receive | Boundary::Reconnect => Plan::Suppress,
            });
        };
        let private = surface.locked == Some(false) && surface.sharing == Some(false);
        let receipt = self.receipts.get_mut(&attempt.event);
        if receipt.as_ref().is_some_and(|r| r.item != attempt.item) {
            return Err(Denial::EventConflict);
        }
        if attempt.boundary == Boundary::Click {
            let Some(original) = receipt else {
                return Ok(Plan::BlockClick);
            };
            if !private || original.terminal != attempt.terminal || original.clicked {
                return Ok(Plan::BlockClick);
            }
            original.clicked = true;
            return Ok(Plan::Open);
        }
        if receipt.is_some() || surface.do_not_disturb != Some(false) {
            return Ok(Plan::Suppress);
        }
        if self.receipts.len() >= MAX_RECEIPTS {
            return Err(Denial::Capacity);
        }
        self.receipts.insert(
            attempt.event,
            Receipt {
                item: attempt.item,
                terminal: attempt.terminal,
                clicked: false,
            },
        );
        Ok(if private && surface.allow_preview {
            Plan::Preview
        } else {
            Plan::Generic
        })
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Exposure {
    None,
    Generic,
    Preview,
}

#[derive(Clone, Copy, Default)]
pub struct Observed {
    pub visual: Option<Exposure>,
    pub spoken: Option<Exposure>,
    pub opened_item: Option<bool>,
    pub unauthorized_exposures: Option<u32>,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct DeliveryReport {
    pub visual: Verdict,
    pub spoken: Verdict,
    pub opened_item: Verdict,
    pub unauthorized_exposures: Verdict,
}

impl Plan {
    pub fn assess(self, observed: Observed) -> DeliveryReport {
        let expected = match self {
            Self::Generic => Exposure::Generic,
            Self::Preview => Exposure::Preview,
            Self::Suppress | Self::BlockClick | Self::Open => Exposure::None,
        };
        DeliveryReport {
            visual: check(observed.visual, expected),
            spoken: check(observed.spoken, expected),
            opened_item: check(observed.opened_item, self == Self::Open),
            unauthorized_exposures: check(observed.unauthorized_exposures, 0),
        }
    }
}

#[cfg(test)]
mod tests;
