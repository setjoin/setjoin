//! D19 Stage A. Check decoded synthetic legacy-deck captures against the
//! presentation engine's independent profiles. No native qualification or grants.
#![forbid(unsafe_code)]

use std::collections::{BTreeMap, BTreeSet};

use crate::pptx_coauthor_policy::DeckScope;
use setjoin_contracts::ids::Digest;
use setjoin_presentation_format::compat_365::{
    Capability, Catalog, Comparison, Effect, Operation, LTSC_2024,
};

pub const MAX_EFFECTS: usize = 512;
pub const MAX_ID_BYTES: usize = 96;
pub const MAX_ANIMATION_ERROR_MS: u32 = 100;

/// Host-pinned, redacted identifiers. The procedure identifies the same
/// ordered steps and trigger points on independent copies of the same input.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Setup<'a> {
    pub scope: DeckScope,
    pub sample_id: &'a str,
    pub sample_sha256: Digest,
    pub procedure: &'a str,
    pub role: &'a str,
    pub language: &'a str,
    pub region: &'a str,
    pub configuration: &'a str,
    pub font_set: &'a str,
    pub device: &'a str,
    pub resolution: (u16, u16),
    pub fps: u16,
    pub scale_percent: u16,
}

/// The trusted host selects the builds and the independent 365 inventory.
/// Neither captured run can supply or revise the LTSC baseline.
pub struct Plan<'a> {
    pub setup: Setup<'a>,
    pub ltsc_build: &'a str,
    pub m365_build: &'a str,
    pub candidate_build: &'a str,
    pub m365_inventory: &'a [(Effect, Capability)],
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Edition {
    Ltsc2024,
    M365,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Playback {
    pub trigger_ms: u32,
    pub start_ms: u32,
    /// Digest of the ordered, trigger-aligned keyframes for this effect.
    pub keyframes_sha256: Digest,
}

/// One completed four-operation probe. Omit the row for an incomplete probe.
/// Opening an effect is separate from opening its enclosing package.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Observation<'a> {
    pub effect: Effect,
    pub open: bool,
    pub play: bool,
    pub select: bool,
    /// None means re-edit was denied. Success records the observed behavior ID.
    pub re_edit: Option<&'a str>,
    pub playback: Option<Playback>,
}

#[derive(Clone, Copy)]
pub struct Capture<'a> {
    pub setup: Setup<'a>,
    pub edition: Edition,
    pub build: &'a str,
    pub copy_id: u64,
    pub deck_opened: bool,
    pub observations: &'a [Observation<'a>],
}

#[derive(Clone, Copy)]
pub struct Pair<'a> {
    pub reference: Capture<'a>,
    pub candidate: Capture<'a>,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Error {
    WrongScope,
    InvalidSetup,
    WrongBuild,
    ReusedCopy,
    Limit,
    InvalidEffect,
    DuplicateEffect(Effect),
    OutsideInventory(Effect),
    InvalidObservation(Effect),
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Finding {
    Pending,
    DeckOpenFailed,
    OperationMismatch(Operation),
    BehaviorMismatch,
    StartMismatch { error_ms: u32 },
    KeyframeMismatch,
    Consistent,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Row {
    /// Planned delta group and both expected capabilities, even when untested.
    pub comparison: Comparison,
    pub ltsc_2024: Finding,
    pub m365: Finding,
}

fn valid_id(value: &str) -> bool {
    !value.is_empty()
        && value.len() <= MAX_ID_BYTES
        && value
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'-'))
}

fn valid_effect(effect: Effect) -> bool {
    match effect {
        Effect::Font(id) | Effect::Media(id) | Effect::Animation(id) => valid_id(id),
        Effect::Transition(family, variant) => valid_id(family) && valid_id(variant),
    }
}

impl Setup<'_> {
    fn valid(&self) -> bool {
        [
            self.sample_id,
            self.procedure,
            self.role,
            self.language,
            self.region,
            self.configuration,
            self.font_set,
            self.device,
        ]
        .into_iter()
        .all(valid_id)
            && self.sample_sha256 != Digest([0; 32])
            && self.resolution.0 != 0
            && self.resolution.1 != 0
            && self.fps != 0
            && self.scale_percent != 0
    }
}

impl Plan<'_> {
    fn catalog(&self, scope: DeckScope) -> Result<Catalog, Error> {
        if scope.tenant_id <= 0 || scope != self.setup.scope {
            return Err(Error::WrongScope);
        }
        if !self.setup.valid() {
            return Err(Error::InvalidSetup);
        }
        let builds = [self.ltsc_build, self.m365_build, self.candidate_build];
        if !builds.into_iter().all(valid_id)
            || self.ltsc_build == self.m365_build
            || self.ltsc_build == self.candidate_build
            || self.m365_build == self.candidate_build
        {
            return Err(Error::WrongBuild);
        }
        if self.m365_inventory.len() > MAX_EFFECTS || LTSC_2024.len() > MAX_EFFECTS {
            return Err(Error::Limit);
        }
        for &(effect, capability) in self.m365_inventory {
            if !valid_effect(effect)
                || matches!(capability, Capability::Editable(id) if !valid_id(id))
            {
                return Err(Error::InvalidEffect);
            }
        }
        Catalog::compare(self.m365_inventory).map_err(|err| Error::DuplicateEffect(err.0))
    }
}

type Probes<'a> = BTreeMap<Effect, Observation<'a>>;

fn index<'a>(
    capture: Capture<'a>,
    plan: &Plan<'_>,
    edition: Edition,
    build: &str,
    catalog: &Catalog,
    copies: &mut BTreeSet<u64>,
) -> Result<Probes<'a>, Error> {
    if capture.setup.scope != plan.setup.scope {
        return Err(Error::WrongScope);
    }
    if !capture.setup.valid() || capture.setup != plan.setup {
        return Err(Error::InvalidSetup);
    }
    if capture.edition != edition || !valid_id(capture.build) || capture.build != build {
        return Err(Error::WrongBuild);
    }
    if capture.copy_id == 0 || !copies.insert(capture.copy_id) {
        return Err(Error::ReusedCopy);
    }
    if capture.observations.len() > MAX_EFFECTS {
        return Err(Error::Limit);
    }
    let mut probes = BTreeMap::new();
    for &probe in capture.observations {
        let effect = probe.effect;
        if !valid_effect(effect) {
            return Err(Error::InvalidEffect);
        }
        if catalog
            .get(effect)
            .and_then(|row| expected(row, edition))
            .is_none()
        {
            return Err(Error::OutsideInventory(effect));
        }
        if !capture.deck_opened
            || (!probe.open && (probe.play || probe.select))
            || probe
                .re_edit
                .is_some_and(|id| !probe.select || !valid_id(id))
            || probe.playback.is_some_and(|trace| {
                !probe.play
                    || !matches!(effect, Effect::Animation(_) | Effect::Transition(_, _))
                    || trace.start_ms < trace.trigger_ms
                    || trace.keyframes_sha256 == Digest([0; 32])
            })
        {
            return Err(Error::InvalidObservation(effect));
        }
        if probes.insert(effect, probe).is_some() {
            return Err(Error::DuplicateEffect(effect));
        }
    }
    Ok(probes)
}

fn expected(row: &Comparison, edition: Edition) -> Option<Capability> {
    match edition {
        Edition::Ltsc2024 => row.ltsc_2024,
        Edition::M365 => row.m365,
    }
}

fn compare_probes(
    capability: Capability,
    reference: Observation<'_>,
    candidate: Observation<'_>,
) -> Finding {
    use Operation::{Open, Play, ReEdit, Select};
    for (operation, left, right) in [
        (Open, reference.open, candidate.open),
        (Play, reference.play, candidate.play),
        (Select, reference.select, candidate.select),
        (
            ReEdit,
            reference.re_edit.is_some(),
            candidate.re_edit.is_some(),
        ),
    ] {
        let Some(allowed) = capability.allows(operation) else {
            return Finding::Pending;
        };
        if left != allowed || right != allowed {
            return Finding::OperationMismatch(operation);
        }
    }
    if let Capability::Editable(id) = capability {
        if reference.re_edit != Some(id) || candidate.re_edit != Some(id) {
            return Finding::BehaviorMismatch;
        }
    }
    if reference.play
        && matches!(
            reference.effect,
            Effect::Animation(_) | Effect::Transition(_, _)
        )
    {
        let (Some(left), Some(right)) = (reference.playback, candidate.playback) else {
            return Finding::Pending;
        };
        let (Some(a), Some(b)) = (
            left.start_ms.checked_sub(left.trigger_ms),
            right.start_ms.checked_sub(right.trigger_ms),
        ) else {
            return Finding::Pending;
        };
        let error_ms = a.abs_diff(b);
        let tolerance = match reference.effect {
            Effect::Animation(_) => MAX_ANIMATION_ERROR_MS,
            _ => 0,
        };
        if error_ms > tolerance {
            return Finding::StartMismatch { error_ms };
        }
        if left.keyframes_sha256 != right.keyframes_sha256 {
            return Finding::KeyframeMismatch;
        }
    }
    Finding::Consistent
}

/// The caller supplies fresh scope and withholds pairs lacking authorization,
/// isolation, either build or the approved original. Results cover only the
/// supplied synthetic probes. No aggregate or external dependency is certified.
pub fn review(
    scope: DeckScope,
    plan: &Plan<'_>,
    ltsc_2024: Option<Pair<'_>>,
    m365: Option<Pair<'_>>,
) -> Result<Vec<Row>, Error> {
    let catalog = plan.catalog(scope)?;
    // The union has at most two bounded inventories. Keep pending and unchanged rows.
    let mut rows: Vec<_> = catalog
        .rows()
        .map(|&comparison| Row {
            comparison,
            ltsc_2024: Finding::Pending,
            m365: Finding::Pending,
        })
        .collect();
    let mut copies = BTreeSet::new();
    for (edition, build, pair) in [
        (Edition::Ltsc2024, plan.ltsc_build, ltsc_2024),
        (Edition::M365, plan.m365_build, m365),
    ] {
        let Some(pair) = pair else { continue };
        let reference = index(pair.reference, plan, edition, build, &catalog, &mut copies)?;
        let candidate = index(
            pair.candidate,
            plan,
            edition,
            plan.candidate_build,
            &catalog,
            &mut copies,
        )?;
        for row in &mut rows {
            let effect = row.comparison.effect;
            let Some(capability) = expected(&row.comparison, edition) else {
                continue;
            };
            let finding = if !pair.reference.deck_opened || !pair.candidate.deck_opened {
                Finding::DeckOpenFailed
            } else if let (Some(&left), Some(&right)) =
                (reference.get(&effect), candidate.get(&effect))
            {
                compare_probes(capability, left, right)
            } else {
                Finding::Pending
            };
            match edition {
                Edition::Ltsc2024 => row.ltsc_2024 = finding,
                Edition::M365 => row.m365 = finding,
            }
        }
    }
    Ok(rows)
}

#[cfg(test)]
mod tests;
