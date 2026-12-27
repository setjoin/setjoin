//! Bounded in-memory rich values. Only the caller can attest live service access.
#![forbid(unsafe_code)]

use std::collections::BTreeMap;

pub const MAX_DEPTH: usize = 8;
pub const MAX_FIELDS: usize = 256;
pub const MAX_NAME_BYTES: usize = 255;
pub const MAX_ENTITY_BYTES: usize = 64 * 1024;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum EntitySourceKind {
    SyntheticLocal,
    LinkedService,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum EntityAccessPolicy {
    OnlineEntitled,
    Offline,
    UnentitledLtsc,
    Revoked,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum EntityError {
    Field,
    Blocked,
    Value,
}

impl EntityError {
    pub fn literal(self) -> &'static str {
        match self {
            Self::Field => "#FIELD!",
            Self::Blocked => "#BLOCKED!",
            Self::Value => "#VALUE!",
        }
    }
}

#[derive(Clone, Debug, PartialEq)]
pub enum EntityFieldValue {
    Text(String),
    Number(f64),
    Bool(bool),
    DateSerial(f64),
    Null,
    NestedEntity(EntityValue),
}

#[derive(Clone, Debug, PartialEq)]
pub struct EntityField {
    pub name: String,
    pub value: EntityFieldValue,
}

#[derive(Clone, Debug, PartialEq)]
pub struct CachedField {
    pub value: EntityFieldValue,
    pub stale_readonly: bool,
}

/// Immutable once validated. Budgets cover the entire tree, including children.
#[derive(Clone, Debug, PartialEq)]
pub struct EntityValue {
    source: EntitySourceKind,
    fields: BTreeMap<String, EntityField>,
    count: usize,
    bytes: usize,
    depth: usize,
}

fn key(name: &str) -> Result<String, EntityError> {
    if name.len() > MAX_NAME_BYTES
        || name.trim().is_empty()
        || name.contains('.')
        || name.chars().any(char::is_control)
        || !crate::value::is_xml_safe_text(name)
    {
        return Err(EntityError::Field);
    }
    Ok(name.to_lowercase())
}

impl EntityValue {
    /// Require one provenance throughout so detaching a child cannot drop a service gate.
    pub fn new(source: EntitySourceKind, fields: Vec<EntityField>) -> Result<Self, EntityError> {
        use EntityFieldValue::*;
        if fields.is_empty() || fields.len() > MAX_FIELDS {
            return Err(EntityError::Field);
        }
        let mut entity = Self {
            source,
            fields: BTreeMap::new(),
            count: fields.len(),
            bytes: 0,
            depth: 1,
        };
        for field in fields {
            let folded = key(&field.name)?;
            let size = match &field.value {
                Text(s)
                    if s.len() <= MAX_ENTITY_BYTES && crate::value::validate_text(s).is_ok() =>
                {
                    s.len()
                }
                Number(n) | DateSerial(n) if n.is_finite() => 8,
                Bool(_) | Null => 1,
                NestedEntity(child) if child.source == source => {
                    entity.count += child.count;
                    entity.depth = entity.depth.max(1 + child.depth);
                    child.bytes
                }
                _ => return Err(EntityError::Field),
            };
            entity.bytes += field.name.len() + size;
            if entity.count > MAX_FIELDS
                || entity.depth > MAX_DEPTH
                || entity.bytes > MAX_ENTITY_BYTES
                || entity.fields.insert(folded, field).is_some()
            {
                return Err(EntityError::Field);
            }
        }
        Ok(entity)
    }

    pub fn field_names(&self) -> impl Iterator<Item = &str> {
        self.fields.values().map(|field| field.name.as_str())
    }

    /// An explicit snapshot read cannot be used by worksheet calculation.
    pub fn resolve_cached_readonly(
        &self,
        path: &str,
        policy: EntityAccessPolicy,
    ) -> Result<CachedField, EntityError> {
        if self.source != EntitySourceKind::LinkedService
            || !matches!(
                policy,
                EntityAccessPolicy::Offline | EntityAccessPolicy::UnentitledLtsc
            )
        {
            return Err(EntityError::Blocked);
        }
        Ok(CachedField {
            value: self.lookup(path)?.clone(),
            stale_readonly: true,
        })
    }

    fn lookup(&self, path: &str) -> Result<&EntityFieldValue, EntityError> {
        if path.len() > MAX_DEPTH * (MAX_NAME_BYTES + 1) - 1 {
            return Err(EntityError::Field);
        }
        let mut current = self;
        let mut segments = path.split('.').peekable();
        while let Some(segment) = segments.next() {
            let field = current
                .fields
                .get(&key(segment)?)
                .ok_or(EntityError::Field)?;
            if segments.peek().is_none() {
                return match &field.value {
                    EntityFieldValue::Null => Err(EntityError::Value),
                    value => Ok(value),
                };
            }
            let EntityFieldValue::NestedEntity(child) = &field.value else {
                return Err(EntityError::Field);
            };
            current = child;
        }
        Err(EntityError::Field)
    }
}

pub fn resolve_field_value(
    entity: &EntityValue,
    field_path: &str,
    policy: EntityAccessPolicy,
) -> Result<EntityFieldValue, EntityError> {
    resolve_field_ref(entity, field_path, policy).cloned()
}

// Worksheet evaluation charges text before copying it and never clones a subtree.
pub(crate) fn resolve_field_ref<'a>(
    entity: &'a EntityValue,
    field_path: &str,
    policy: EntityAccessPolicy,
) -> Result<&'a EntityFieldValue, EntityError> {
    if entity.source == EntitySourceKind::LinkedService
        && policy != EntityAccessPolicy::OnlineEntitled
    {
        return Err(EntityError::Blocked);
    }
    entity.lookup(field_path)
}

#[cfg(test)]
mod tests {
    use super::*;
    use EntityAccessPolicy::*;
    use EntityError::*;
    use EntityFieldValue::*;
    use EntitySourceKind::*;

    fn field(name: &str, value: EntityFieldValue) -> EntityField {
        EntityField {
            name: name.into(),
            value,
        }
    }

    fn fixture(source: EntitySourceKind) -> EntityValue {
        let hq = EntityValue::new(source, vec![field("City", Text("Oslo".into()))]).unwrap();
        EntityValue::new(
            source,
            vec![
                field("HQ", NestedEntity(hq)),
                field("Price", Number(12.5)),
                field("Active", Bool(true)),
                field("As Of", DateSerial(45678.25)),
                field("Missing Data", Null),
            ],
        )
        .unwrap()
    }

    #[test]
    fn local_fields_keep_names_types_and_paths() {
        let entity = fixture(SyntheticLocal);
        assert!(entity.field_names().any(|name| name == "Price"));
        let read = |path| resolve_field_value(&entity, path, Offline);
        assert_eq!(read("pRICE"), Ok(Number(12.5)));
        assert_eq!(read("active"), Ok(Bool(true)));
        assert_eq!(read("as of"), Ok(DateSerial(45678.25)));
        assert_eq!(read("Missing Data"), Err(Value));
        assert!(matches!(read("hq"), Ok(NestedEntity(_))));
        assert_eq!(read("hQ.cITY"), Ok(Text("Oslo".into())));
        for path in [
            "",
            " ",
            "Absent",
            ".HQ",
            "HQ.",
            "HQ..City",
            "HQ.  ",
            "Price.City",
            "HQ.Country",
        ] {
            assert_eq!(read(path), Err(Field), "{path}");
        }
    }

    #[test]
    fn stale_reads_are_explicit_and_revocable() {
        let entity = fixture(LinkedService);
        let path = "HQ.City";
        let city = Text("Oslo".into());
        assert_eq!(
            resolve_field_value(&entity, path, OnlineEntitled),
            Ok(city.clone())
        );
        for policy in [Offline, UnentitledLtsc, Revoked] {
            for selector in [path, "absent", "HQ"] {
                assert_eq!(resolve_field_value(&entity, selector, policy), Err(Blocked));
            }
        }
        for policy in [Offline, UnentitledLtsc] {
            let cached = entity.resolve_cached_readonly(path, policy).unwrap();
            assert!(cached.stale_readonly);
            assert_eq!(cached.value, city);
        }
        assert_eq!(entity.resolve_cached_readonly(path, Revoked), Err(Blocked));
    }

    #[test]
    fn depth_and_payload_limits_include_children() {
        let wrap = |v| EntityValue::new(SyntheticLocal, vec![field("x", v)]);
        let mut entity = wrap(Bool(true)).unwrap();
        for _ in 1..MAX_DEPTH {
            entity = wrap(NestedEntity(entity)).unwrap();
        }
        let path = ["x"; MAX_DEPTH].join(".");
        assert_eq!(resolve_field_value(&entity, &path, Offline), Ok(Bool(true)));
        assert_eq!(
            resolve_field_value(&entity, &format!("{path}.x"), Offline),
            Err(Field)
        );
        assert_eq!(wrap(NestedEntity(entity)), Err(Field));
        let full = EntityValue::new(
            SyntheticLocal,
            (0..MAX_FIELDS)
                .map(|i| field(&i.to_string(), Null))
                .collect(),
        )
        .unwrap();
        assert_eq!(wrap(NestedEntity(full)), Err(Field));
        let large = EntityValue::new(
            SyntheticLocal,
            vec![
                field("a", Text("a".repeat(32767))),
                field("b", Text("b".repeat(32767))),
            ],
        )
        .unwrap();
        assert_eq!(wrap(NestedEntity(large)), Err(Field));
    }

    #[test]
    fn invalid_fields_fail_construction() {
        for fields in [
            vec![],
            vec![field("Name", Null), field("NAME", Bool(true))],
            vec![field("a.b", Null)],
            vec![field(" ", Null)],
            vec![field(&"x".repeat(MAX_NAME_BYTES + 1), Null)],
            vec![field("x", Text("x".repeat(MAX_ENTITY_BYTES + 1)))],
            vec![field("x", Number(f64::NAN))],
            vec![field("x", DateSerial(f64::INFINITY))],
            vec![field("x", NestedEntity(fixture(LinkedService)))],
            (0..=MAX_FIELDS)
                .map(|i| field(&i.to_string(), Null))
                .collect(),
        ] {
            assert_eq!(EntityValue::new(SyntheticLocal, fields), Err(Field));
        }
    }
}
