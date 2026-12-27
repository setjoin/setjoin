//! X30 Stage A. Verify decoded rich-data accesses against one immutable tenant
//! snapshot. Numeric links only resolve locally. Text, including URLs, is inert.
#![forbid(unsafe_code)]

use setjoin_spreadsheet::entity_fields::{
    resolve_field_value, EntityValue, MAX_DEPTH, MAX_FIELDS, MAX_NAME_BYTES,
};
pub use setjoin_spreadsheet::entity_fields::{
    CachedField, EntityAccessPolicy, EntityError, EntityField, EntityFieldValue, EntitySourceKind,
};
use setjoin_spreadsheet::CellValue;
use std::collections::{BTreeMap, BTreeSet};

/// Supply fresh authority from the host for every read, never from a workbook.
#[derive(Clone, Copy)]
pub struct Access {
    pub tenant_id: u64,
    pub policy: EntityAccessPolicy,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct EntityKey {
    pub tenant_id: u64,
    pub entity_id: u64,
}

/// Inline fields and named links share one case-insensitive namespace.
pub struct EntityRecord {
    pub key: EntityKey,
    pub fields: Vec<EntityField>,
    pub links: Vec<(String, EntityKey)>,
}

/// Decoded FIELDVALUE arguments after ordinary worksheet error propagation.
pub enum Argument<'a> {
    Entity(EntityKey),
    Text(&'a str),
    Other,
}

struct Record {
    value: EntityValue,
    links: BTreeMap<String, u64>,
}

pub struct EntityRegistry {
    tenant_id: u64,
    source: EntitySourceKind,
    records: BTreeMap<u64, Record>,
}

impl EntityRegistry {
    /// Consume a host-supplied snapshot of one provenance. Reject mixed tenants
    /// before dropping the tenant component of any key.
    pub fn new(
        tenant_id: u64,
        source: EntitySourceKind,
        records: Vec<EntityRecord>,
    ) -> Result<Self, EntityError> {
        if tenant_id == 0 {
            return Err(EntityError::Blocked);
        }
        let mut registry = Self {
            tenant_id,
            source,
            records: BTreeMap::new(),
        };
        for EntityRecord {
            key,
            mut fields,
            links,
        } in records
        {
            if key.tenant_id != tenant_id {
                return Err(EntityError::Blocked);
            }
            if key.entity_id == 0 || fields.len().saturating_add(links.len()) > MAX_FIELDS {
                return Err(EntityError::Field);
            }
            let mut targets = BTreeMap::new();
            for (name, target) in links {
                if target.tenant_id != tenant_id {
                    return Err(EntityError::Blocked);
                }
                if target.entity_id == 0 || name.len() > MAX_NAME_BYTES {
                    return Err(EntityError::Field);
                }
                targets.insert(name.to_lowercase(), target.entity_id);
                // Reserve the name in the engine's validated tree so duplicate
                // names, case collisions and field budgets include links too.
                fields.push(EntityField {
                    name,
                    value: EntityFieldValue::Null,
                });
            }
            let record = Record {
                value: EntityValue::new(source, fields)?,
                links: targets,
            };
            if registry.records.insert(key.entity_id, record).is_some() {
                return Err(EntityError::Field);
            }
        }
        Ok(registry)
    }

    /// FIELDVALUE and its OOXML alias use the same projection as dot access.
    pub fn field_value(
        &self,
        access: Access,
        args: &[Argument<'_>],
    ) -> Result<CellValue, EntityError> {
        let [input, Argument::Text(path)] = args else {
            return Err(EntityError::Value);
        };
        let Argument::Entity(root) = input else {
            return Err(EntityError::Field);
        };
        self.dot_field(access, *root, path)
    }

    /// For a bound cell such as B1 in B1.HQ.City, pass its key and "HQ.City".
    pub fn dot_field(
        &self,
        access: Access,
        root: EntityKey,
        path: &str,
    ) -> Result<CellValue, EntityError> {
        if access.policy == EntityAccessPolicy::Revoked
            || (self.source == EntitySourceKind::LinkedService
                && access.policy != EntityAccessPolicy::OnlineEntitled)
        {
            return Err(EntityError::Blocked);
        }
        let (entity, tail) = self.locate(access, root, path)?;
        match resolve_field_value(entity, tail, access.policy)? {
            EntityFieldValue::Text(s) => Ok(CellValue::Text(s)),
            EntityFieldValue::Number(n) | EntityFieldValue::DateSerial(n) => {
                Ok(CellValue::Number(n))
            }
            EntityFieldValue::Bool(b) => Ok(CellValue::Boolean(b)),
            EntityFieldValue::Null | EntityFieldValue::NestedEntity(_) => Err(EntityError::Value),
        }
    }

    /// Explicit stale display only. Worksheet evaluation never falls back here.
    pub fn resolve_cached_readonly(
        &self,
        access: Access,
        root: EntityKey,
        path: &str,
    ) -> Result<CachedField, EntityError> {
        if self.source != EntitySourceKind::LinkedService
            || !matches!(
                access.policy,
                EntityAccessPolicy::Offline | EntityAccessPolicy::UnentitledLtsc
            )
        {
            return Err(EntityError::Blocked);
        }
        let (entity, tail) = self.locate(access, root, path)?;
        let cached = entity.resolve_cached_readonly(tail, access.policy)?;
        // Do not detach an unscoped subtree from the tenant registry.
        if matches!(cached.value, EntityFieldValue::NestedEntity(_)) {
            return Err(EntityError::Value);
        }
        Ok(cached)
    }

    /// Follow only the selected links. The engine resolves the remaining inline
    /// tree. Charge the entire path once so crossing a link never resets depth.
    fn locate<'a>(
        &self,
        access: Access,
        root: EntityKey,
        mut path: &'a str,
    ) -> Result<(&EntityValue, &'a str), EntityError> {
        if access.tenant_id != self.tenant_id || root.tenant_id != self.tenant_id {
            return Err(EntityError::Blocked);
        }
        if path.len() >= MAX_DEPTH * (MAX_NAME_BYTES + 1)
            || path
                .split('.')
                .enumerate()
                .any(|(i, s)| i >= MAX_DEPTH || s.len() > MAX_NAME_BYTES || s.trim().is_empty())
        {
            return Err(EntityError::Field);
        }
        let mut visited = BTreeSet::new();
        let mut id = root.entity_id;
        loop {
            if !visited.insert(id) {
                return Err(EntityError::Value);
            }
            let record = self.records.get(&id).ok_or(EntityError::Field)?;
            if path.is_empty() {
                // The link exists but still needs a scalar selector.
                return Err(EntityError::Value);
            }
            let (name, rest) = path.split_once('.').unwrap_or((path, ""));
            let Some(target) = record.links.get(&name.to_lowercase()) else {
                return Ok((&record.value, path));
            };
            id = *target;
            path = rest;
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use EntityAccessPolicy::{Offline, OnlineEntitled, Revoked, UnentitledLtsc};
    use EntityError::{Blocked, Field, Value};
    use EntityFieldValue::{Bool, DateSerial, NestedEntity, Null, Number, Text};
    use EntitySourceKind::{LinkedService, SyntheticLocal};

    const ROOT: EntityKey = EntityKey {
        tenant_id: 1,
        entity_id: 1,
    };
    const HQ: EntityKey = EntityKey {
        entity_id: 2,
        ..ROOT
    };
    const FOREIGN: EntityKey = EntityKey {
        tenant_id: 2,
        ..ROOT
    };

    fn access(policy: EntityAccessPolicy) -> Access {
        Access {
            tenant_id: 1,
            policy,
        }
    }

    fn field(name: &str, value: EntityFieldValue) -> EntityField {
        EntityField {
            name: name.into(),
            value,
        }
    }

    fn record(key: EntityKey, name: &str) -> EntityRecord {
        EntityRecord {
            key,
            fields: vec![field("Name", Text(name.into()))],
            links: vec![],
        }
    }

    fn fixture(source: EntitySourceKind) -> EntityRegistry {
        let mut company = record(ROOT, "Company");
        company.links = vec![
            ("HQ".into(), HQ),
            ("Self".into(), ROOT),
            (
                "Gone".into(),
                EntityKey {
                    entity_id: 3,
                    ..ROOT
                },
            ),
        ];
        let mut office = record(HQ, "Oslo");
        office.links.push(("Owner".into(), ROOT));
        let info = EntityValue::new(source, vec![field("As Of", DateSerial(45678.25))]).unwrap();
        office.fields.extend([
            field("Info", NestedEntity(info)),
            field("Open", Bool(true)),
            field("Price", Number(42.5)),
            field("Unknown", Null),
            field("Website", Text("https://example.invalid".into())),
        ]);
        EntityRegistry::new(1, source, vec![company, office]).unwrap()
    }

    #[test]
    fn both_syntaxes_project_the_same_typed_scalars() {
        let registry = fixture(SyntheticLocal);
        let auth = access(Offline);
        for (path, expected) in [
            ("hq.NAME", CellValue::Text("Oslo".into())),
            ("HQ.Price", CellValue::Number(42.5)),
            ("HQ.Open", CellValue::Boolean(true)),
            ("HQ.Info.as of", CellValue::Number(45678.25)),
            (
                "HQ.Website",
                CellValue::Text("https://example.invalid".into()),
            ),
        ] {
            let args = [Argument::Entity(ROOT), Argument::Text(path)];
            assert_eq!(registry.field_value(auth, &args), Ok(expected.clone()));
            assert_eq!(registry.dot_field(auth, ROOT, path), Ok(expected));
        }
        assert_eq!(
            registry.dot_field(auth, ROOT, "HQ.Website.Name"),
            Err(Field)
        );
    }

    #[test]
    fn fieldvalue_checks_arity_selector_and_non_entity_inputs() {
        use Argument::{Entity, Other, Text};
        let registry = fixture(SyntheticLocal);
        let read = |args: &[Argument<'_>]| registry.field_value(access(Offline), args);
        assert_eq!(read(&[]), Err(Value));
        assert_eq!(read(&[Entity(ROOT)]), Err(Value));
        assert_eq!(read(&[Entity(ROOT), Text("Name"), Other]), Err(Value));
        assert_eq!(read(&[Entity(ROOT), Other]), Err(Value));
        assert_eq!(read(&[Other, Text("Name")]), Err(Field));
        assert_eq!(read(&[Text("1"), Text("Name")]), Err(Field));
    }

    #[test]
    fn cycles_and_non_scalars_are_distinct_from_missing_fields() {
        let registry = fixture(SyntheticLocal);
        let read = |path| registry.dot_field(access(Offline), ROOT, path);
        for path in ["Self.Name", "HQ.Owner.Name", "HQ", "HQ.Info", "HQ.Unknown"] {
            assert_eq!(read(path).unwrap_err().literal(), "#VALUE!", "{path}");
        }
        for path in [
            "",
            ".HQ",
            "HQ.",
            "HQ..Name",
            "HQ. ",
            "HQ.Missing",
            "Name.X",
            "Gone",
            "Gone.Name",
        ] {
            assert_eq!(read(path).unwrap_err().literal(), "#FIELD!", "{path}");
        }
        assert_eq!(read("HQ.Name"), Ok(CellValue::Text("Oslo".into())));
    }

    #[test]
    fn links_and_inline_fields_share_one_depth_budget() {
        let key = |i| EntityKey {
            entity_id: i,
            ..ROOT
        };
        let mut records = Vec::new();
        for i in 1..=MAX_DEPTH as u64 {
            let mut row = record(key(i), "end");
            row.links.push(("Next".into(), key(i + 1)));
            row.fields.push(field(
                "Info",
                NestedEntity(
                    EntityValue::new(SyntheticLocal, vec![field("Id", Number(1.0))]).unwrap(),
                ),
            ));
            records.push(row);
        }
        let registry = EntityRegistry::new(1, SyntheticLocal, records).unwrap();
        let prefix = "Next.".repeat(MAX_DEPTH - 1);
        let read = |path: &str| registry.dot_field(access(Offline), ROOT, path);
        assert_eq!(
            read(&format!("{prefix}Name")),
            Ok(CellValue::Text("end".into()))
        );
        assert_eq!(read(&format!("{prefix}Info.Id")), Err(Field));
        assert_eq!(read(&"x".repeat(MAX_NAME_BYTES + 1)), Err(Field));
    }

    #[test]
    fn tenant_checks_cover_ingestion_roots_links_and_stale_reads() {
        let mut mixed = record(ROOT, "first");
        mixed.links.push(("Next".into(), FOREIGN));
        for row in [mixed, record(FOREIGN, "second")] {
            assert!(matches!(
                EntityRegistry::new(1, LinkedService, vec![row]),
                Err(Blocked)
            ));
        }
        let first = fixture(LinkedService);
        let second =
            EntityRegistry::new(2, LinkedService, vec![record(FOREIGN, "second")]).unwrap();
        let other = Access {
            tenant_id: 2,
            policy: OnlineEntitled,
        };
        assert_eq!(
            second.dot_field(other, FOREIGN, "Name"),
            Ok(CellValue::Text("second".into()))
        );
        assert_eq!(first.dot_field(other, ROOT, "Name"), Err(Blocked));
        assert_eq!(
            first.dot_field(access(OnlineEntitled), FOREIGN, "Name"),
            Err(Blocked)
        );
        assert_eq!(
            second.resolve_cached_readonly(access(Offline), FOREIGN, "Name"),
            Err(Blocked)
        );
        assert_eq!(
            first.resolve_cached_readonly(access(Offline), FOREIGN, "Name"),
            Err(Blocked)
        );
    }

    #[test]
    fn stale_snapshots_never_supply_formula_results_or_bypass_revocation() {
        let registry = fixture(LinkedService);
        let path = "HQ.Name";
        let args = [Argument::Entity(ROOT), Argument::Text(path)];
        assert_eq!(
            registry.field_value(access(OnlineEntitled), &args),
            Ok(CellValue::Text("Oslo".into()))
        );
        for policy in [Offline, UnentitledLtsc] {
            let auth = access(policy);
            assert_eq!(registry.field_value(auth, &args), Err(Blocked));
            assert_eq!(registry.dot_field(auth, ROOT, "Absent"), Err(Blocked));
            let cached = registry.resolve_cached_readonly(auth, ROOT, path).unwrap();
            assert!(cached.stale_readonly);
            assert_eq!(cached.value, Text("Oslo".into()));
            assert_eq!(
                registry.resolve_cached_readonly(auth, ROOT, "HQ.Info"),
                Err(Value)
            );
            assert_eq!(
                registry.resolve_cached_readonly(auth, ROOT, "HQ.Owner.Name"),
                Err(Value)
            );
        }
        for policy in [Revoked, OnlineEntitled] {
            assert_eq!(
                registry.resolve_cached_readonly(access(policy), ROOT, path),
                Err(Blocked)
            );
        }
        assert_eq!(registry.field_value(access(Revoked), &args), Err(Blocked));
        assert_eq!(
            fixture(SyntheticLocal).dot_field(access(Revoked), ROOT, path),
            Err(Blocked)
        );
    }

    #[test]
    fn ambiguous_or_invalid_snapshots_fail_construction() {
        let mut collision = record(ROOT, "first");
        collision.links.push(("NAME".into(), HQ));
        let mut invalid = record(ROOT, "first");
        invalid.fields.push(field("Price", Number(f64::NAN)));
        for records in [
            vec![record(ROOT, "first"), record(ROOT, "second")],
            vec![collision],
            vec![invalid],
        ] {
            assert!(matches!(
                EntityRegistry::new(1, SyntheticLocal, records),
                Err(Field)
            ));
        }
    }
}
