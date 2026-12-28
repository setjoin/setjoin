//! Stage B (#991, #905). In-memory checks over decoded settings and fresh grants.
//! Resolve authority independently on every use. No storage, dispatch or delivery.

#![forbid(unsafe_code)]

use crate::quick_commands::{self, Access, Command, Owner, Preferences, View};
use crate::webmail15::Action as MailAction;
use std::collections::{BTreeMap, BTreeSet};
use std::fmt;

pub const MAX_STEPS: usize = 256;
pub const MAX_ACTIONS: usize = 32;
pub const MAX_LABEL_BYTES: usize = 320;
pub const MAX_TEMPLATE_NAME_BYTES: usize = 128;
pub const MAX_BODY_BYTES: usize = 65_536;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Error {
    Denied,
    InvalidOrder,
    InvalidId,
    InvalidText,
    Limit,
    Duplicate,
    MissingStep,
    Cycle,
    ForbiddenAction,
}

#[derive(Clone, Copy, Eq, PartialEq)]
pub struct Scope {
    pub owner: Owner,
    pub generation: i64,
}

/// Trusted personal access and current generation. Supply an organization only
/// for a live member with the organization template feature and grant enabled.
#[derive(Clone, Copy)]
pub struct Authority<'a> {
    pub access: Access<'a>,
    pub generation: i64,
    pub organization_id: Option<i64>,
}

#[derive(Clone, Copy, Eq, PartialEq)]
pub struct Pins<'a> {
    pub scope: Scope,
    pub order: &'a [Command],
}

/// Keep the owner and generation attached to the complete replacement order.
#[derive(Eq, PartialEq)]
pub struct PinPlan {
    scope: Scope,
    order: Vec<Command>,
}

impl PinPlan {
    pub fn record(&self) -> Pins<'_> {
        Pins {
            scope: self.scope,
            order: &self.order,
        }
    }
}

#[derive(Clone, Copy, Eq, PartialEq)]
pub struct TemplateKey {
    pub organization_id: i64,
    pub template_id: i64,
    pub revision: i64,
}

/// Current catalog projection for this member. The request can only select a key.
#[derive(Clone, Copy, Eq, PartialEq)]
pub struct OrganizationTemplate<'a> {
    pub scope: Scope,
    pub key: TemplateKey,
    pub approved: bool,
    pub name: &'a str,
    pub body: &'a str,
}

/// Decode only exact, known actions. Reject unknown kinds and extra fields at
/// the wire boundary. The editor's forwarding variant is rejected here too.
#[derive(Clone, Copy)]
pub enum Action<'a> {
    Mail(MailAction<'a>),
    RunStep(i64),
}

#[derive(Clone, Copy)]
pub struct Step<'a> {
    pub scope: Scope,
    pub id: i64,
    pub name: &'a str,
    pub actions: &'a [Action<'a>],
}

#[derive(Eq, PartialEq)]
pub struct StepPlan<'a> {
    scope: Scope,
    step_id: i64,
    actions: Vec<MailAction<'a>>,
}

// Never delegate to the editor's Debug impls, which include IDs and mail targets.
macro_rules! redacted_debug {
    ($($ty:ty),+ $(,)?) => {
        $(
            impl fmt::Debug for $ty {
                fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                    f.write_str(concat!(stringify!($ty), " [redacted]"))
                }
            }
        )+
    };
}

redacted_debug!(
    Scope,
    Authority<'_>,
    Pins<'_>,
    PinPlan,
    TemplateKey,
    OrganizationTemplate<'_>,
    Action<'_>,
    Step<'_>,
    StepPlan<'_>,
);

impl<'a> StepPlan<'a> {
    pub fn scope(&self) -> Scope {
        self.scope
    }

    pub fn step_id(&self) -> i64 {
        self.step_id
    }

    pub fn actions(&self) -> &[MailAction<'a>] {
        &self.actions
    }
}

impl Authority<'_> {
    fn view(self, pins: Pins<'_>) -> Result<View, Error> {
        if self.generation <= 0
            || pins.scope.generation != self.generation
            || pins.scope.owner != self.access.owner
        {
            return Err(Error::Denied);
        }
        // Stage A enforces positive owner IDs, personal membership and distinct grants.
        Preferences::load(pins.scope.owner, Some(pins.order))
            .and_then(|prefs| prefs.view(self.access))
            .map_err(|err| match err {
                quick_commands::Error::InvalidOrder => Error::InvalidOrder,
                _ => Error::Denied,
            })
    }

    fn check_mail(self, scope: Scope) -> Result<(), Error> {
        // Compose requires both Mail and write access, even if it isn't pinned.
        let view = self.view(Pins { scope, order: &[] })?;
        if !view.available().contains(&Command::Compose) {
            return Err(Error::Denied);
        }
        Ok(())
    }

    /// Replace only the visible permutation of a complete saved order. Hidden
    /// slots stay fixed. Pin, unpin and reset remain explicit Stage A edits.
    pub fn reorder_pins(self, saved: Pins<'_>, requested: Pins<'_>) -> Result<PinPlan, Error> {
        if requested.scope != saved.scope {
            return Err(Error::Denied);
        }
        let view = self.view(saved)?;
        let visible = view.pinned();
        // Stage A guarantees uniqueness, so equal size and coverage imply a permutation.
        if requested.order.len() != visible.len()
            || !visible.iter().all(|pin| requested.order.contains(pin))
        {
            return Err(Error::InvalidOrder);
        }
        let mut order = saved.order.to_vec();
        let slots = order.iter_mut().filter(|pin| visible.contains(pin));
        for (slot, &pin) in slots.zip(requested.order) {
            *slot = pin;
        }
        Ok(PinPlan {
            scope: saved.scope,
            order,
        })
    }

    /// Admit only the current approved revision as literal draft text.
    pub fn admit_template<'a>(
        self,
        scope: Scope,
        selected: TemplateKey,
        current: Option<OrganizationTemplate<'a>>,
    ) -> Result<OrganizationTemplate<'a>, Error> {
        self.check_mail(scope)?;
        let template = current.ok_or(Error::Denied)?;
        if template.scope != scope
            || !template.approved
            || template.key != selected
            || self.organization_id != Some(selected.organization_id)
            || selected.organization_id <= 0
            || selected.template_id <= 0
            || selected.revision <= 0
        {
            return Err(Error::Denied);
        }
        label(template.name, MAX_TEMPLATE_NAME_BYTES)?;
        let body = template.body;
        if body.len() > MAX_BODY_BYTES {
            return Err(Error::Limit);
        }
        if body.trim().is_empty()
            || body
                .chars()
                .any(|c| c.is_control() && !matches!(c, '\t' | '\n' | '\r'))
            || body.split('\r').skip(1).any(|part| !part.starts_with('\n'))
        {
            return Err(Error::InvalidText);
        }
        Ok(template)
    }

    /// Validate the entire personal catalog before returning one ordered expansion.
    /// Each call resolves within this snapshot, including forward references.
    pub fn plan_step<'a>(
        self,
        scope: Scope,
        step_id: i64,
        steps: &[Step<'a>],
    ) -> Result<StepPlan<'a>, Error> {
        self.check_mail(scope)?;
        if step_id <= 0 {
            return Err(Error::InvalidId);
        }
        if steps.len() > MAX_STEPS {
            return Err(Error::Limit);
        }
        let mut catalog = BTreeMap::new();
        let mut names = BTreeSet::new();
        for step in steps {
            if step.scope != scope {
                return Err(Error::Denied);
            }
            if step.id <= 0 {
                return Err(Error::InvalidId);
            }
            if !(1..=MAX_ACTIONS).contains(&step.actions.len()) {
                return Err(Error::Limit);
            }
            label(step.name, MAX_LABEL_BYTES)?;
            if catalog.insert(step.id, step.actions).is_some()
                || !names.insert(step.name.to_lowercase())
            {
                return Err(Error::Duplicate);
            }
        }
        let mut selected = None;
        for &id in catalog.keys() {
            let mut actions = Vec::new();
            expand(id, &catalog, &mut Vec::new(), &mut actions)?;
            if id == step_id {
                selected = Some(actions);
            }
        }
        Ok(StepPlan {
            scope,
            step_id,
            actions: selected.ok_or(Error::MissingStep)?,
        })
    }
}

fn label(text: &str, limit: usize) -> Result<(), Error> {
    if text.len() > limit {
        return Err(Error::Limit);
    }
    if text.is_empty() || text.trim() != text || text.chars().any(char::is_control) {
        return Err(Error::InvalidText);
    }
    Ok(())
}

fn expand<'a>(
    id: i64,
    catalog: &BTreeMap<i64, &[Action<'a>]>,
    path: &mut Vec<i64>,
    output: &mut Vec<MailAction<'a>>,
) -> Result<(), Error> {
    if id <= 0 {
        return Err(Error::InvalidId);
    }
    if path.contains(&id) {
        return Err(Error::Cycle);
    }
    if path.len() >= MAX_ACTIONS {
        return Err(Error::Limit);
    }
    let actions = catalog.get(&id).ok_or(Error::MissingStep)?;
    path.push(id);
    for &action in *actions {
        match action {
            Action::RunStep(next) => expand(next, catalog, path, output)?,
            Action::Mail(mail) => {
                match mail {
                    MailAction::Flag | MailAction::MarkRead => {}
                    MailAction::MoveToFolder(target)
                    | MailAction::MoveToRole(target)
                    | MailAction::Categorize(target) => label(target, MAX_LABEL_BYTES)?,
                    MailAction::ForwardTo(_) => return Err(Error::ForbiddenAction),
                }
                if output.len() >= MAX_ACTIONS {
                    return Err(Error::Limit);
                }
                if output.contains(&mail) {
                    return Err(Error::Duplicate);
                }
                output.push(mail);
            }
        }
    }
    path.pop();
    Ok(())
}

#[cfg(test)]
mod tests;
