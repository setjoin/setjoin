//! T62. A successful complete read is the only way to obtain a registry.
use super::{text, Access, Error, Read, Scope, SystemAccess};
use crate::{features, registry_data::SWITCHES};
use setjoin_edge_contract::AdminSwitch;
use std::collections::{BTreeMap, BTreeSet};

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Relation {
    Unknown,
    Same,
    Different,
}

#[derive(Debug, Eq, PartialEq)]
pub struct Row {
    pub name: String,
    pub switch: AdminSwitch,
}

impl Row {
    /// Keep the gateway source, impact and technical details on the original row.
    pub fn relation(&self) -> Relation {
        match self.switch.stored_enabled {
            None => Relation::Unknown,
            Some(value) if value == self.switch.gateway_effective => Relation::Same,
            Some(_) => Relation::Different,
        }
    }

    fn valid(&self) -> bool {
        let s = &self.switch;
        let mut dependencies = BTreeSet::new();
        text(&self.name, 256)
            && features::valid_key(&s.key)
            && features::lookup(&s.key) == Some(s.default_enabled)
            && s.enabled == s.stored_enabled.unwrap_or(s.default_enabled)
            && text(&s.display_group, 256)
            && text(&s.description, 2048)
            && text(&s.impact, 2048)
            && s.sidecars.len() <= 5
            && s.dependencies.len() <= SWITCHES.len()
            && s.dependencies.iter().all(|k| {
                features::valid_key(k)
                    && k != &s.key
                    && features::lookup(k).is_some()
                    && dependencies.insert(k)
            })
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Mode {
    Observe,
    Enforce,
}

pub struct Snapshot {
    pub rows: Vec<Row>,
    pub mode: Mode,
    pub has_unknown_keys: bool,
}

#[derive(Debug, Eq, PartialEq)]
pub struct Registry {
    scope: Scope,
    rows: BTreeMap<String, Row>,
    mode: Mode,
    has_unknown_keys: bool,
}

impl Registry {
    pub fn load(access: Access, scope: Scope, read: Read<Snapshot>) -> Result<Self, Error> {
        access.check(scope, access.system != SystemAccess::None)?;
        let snapshot = match read {
            Read::Loading => return Err(Error::Loading),
            Read::Failed => return Err(Error::Failed),
            Read::Ready(snapshot) => snapshot,
        };
        if snapshot.rows.len() != SWITCHES.len() {
            return Err(Error::Invalid);
        }
        let mut rows = BTreeMap::new();
        for row in snapshot.rows {
            if !row.valid() || rows.insert(row.switch.key.clone(), row).is_some() {
                return Err(Error::Invalid);
            }
        }
        Ok(Self {
            scope,
            rows,
            mode: snapshot.mode,
            has_unknown_keys: snapshot.has_unknown_keys,
        })
    }

    pub fn search(&self, query: &str, differences_only: bool) -> Result<Vec<&Row>, Error> {
        if query.len() > 256 || query.chars().any(char::is_control) {
            return Err(Error::Invalid);
        }
        let query = query.trim().to_lowercase();
        Ok(self
            .rows
            .values()
            .filter(|row| {
                (!differences_only || row.relation() == Relation::Different)
                    && (row.switch.key.contains(&query) || row.name.to_lowercase().contains(&query))
            })
            .collect())
    }

    pub fn guard_mode(&self, access: Access, mode: Mode, reason: &str) -> Result<(), Error> {
        access.check(self.scope, access.can_configure())?;
        if !text(reason, 512)
            || self.mode == mode
            || (mode == Mode::Enforce && self.has_unknown_keys)
        {
            return Err(Error::Invalid);
        }
        Ok(())
    }

    /// Single toggles and presets share a single ordered confirmation surface.
    pub fn preview(&self, access: Access, targets: &[(&str, bool)]) -> Result<Preview<'_>, Error> {
        access.check(
            self.scope,
            access.system == SystemAccess::ConfigureOrganization,
        )?;
        if targets.is_empty() || targets.len() > SWITCHES.len() {
            return Err(Error::Invalid);
        }
        let mut items = Vec::with_capacity(targets.len());
        let mut seen = BTreeSet::new();
        for &(key, enabled) in targets {
            if !features::valid_key(key) || key == features::SOD_MODE_KEY || !seen.insert(key) {
                return Err(Error::Invalid);
            }
            let row = self.rows.get(key).ok_or(Error::Invalid)?;
            let action = match (row.switch.enabled, enabled) {
                (false, true) => Action::Enable,
                (true, false) => Action::Disable,
                _ => Action::Unchanged,
            };
            items.push(Item { row, action });
        }
        Ok(Preview {
            registry: self,
            items,
        })
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Action {
    Enable,
    Disable,
    Unchanged,
}

pub struct Item<'a> {
    pub row: &'a Row,
    pub action: Action,
}

pub struct Preview<'a> {
    registry: &'a Registry,
    items: Vec<Item<'a>>,
}

impl<'a> Preview<'a> {
    pub fn items(&self) -> &[Item<'a>] {
        &self.items
    }

    pub fn count(&self, action: Action) -> usize {
        self.items.iter().filter(|i| i.action == action).count()
    }

    pub fn confirm(
        self,
        access: Access,
        current: &Registry,
        reason: &'a str,
    ) -> Result<Submission<'a>, Error> {
        access.check(
            self.registry.scope,
            access.system == SystemAccess::ConfigureOrganization,
        )?;
        if self.registry != current {
            return Err(Error::Stale);
        }
        if !text(reason, 512) {
            return Err(Error::Invalid);
        }
        let writes = self
            .items
            .into_iter()
            .filter(|item| item.action != Action::Unchanged)
            .map(|item| (item.row.switch.key.as_str(), item.action == Action::Enable))
            .collect();
        Ok(Submission {
            scope: current.scope,
            reason,
            writes,
        })
    }
}

pub struct Submission<'a> {
    scope: Scope,
    reason: &'a str,
    writes: Vec<(&'a str, bool)>,
}

impl<'a> Submission<'a> {
    pub fn writes(&self) -> &[(&'a str, bool)] {
        &self.writes
    }

    pub fn reason(&self) -> &str {
        self.reason
    }

    /// Receipts are in request order. A gateway override cannot confirm a write.
    pub fn verify(self, receipts: &[(&str, bool)], refreshed: &Registry) -> Result<(), Error> {
        if refreshed.scope != self.scope
            || receipts.len() != self.writes.len()
            || receipts.iter().any(|(key, _)| !features::valid_key(key))
            || self.writes != receipts
            || self.writes.iter().any(|&(key, value)| {
                refreshed
                    .rows
                    .get(key)
                    .and_then(|r| r.switch.stored_enabled)
                    != Some(value)
            })
        {
            return Err(Error::Unconfirmed);
        }
        Ok(())
    }
}
