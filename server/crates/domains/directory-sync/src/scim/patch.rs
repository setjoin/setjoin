//! Go `patch.go`: user PATCH operations applied to the current resource, and the
//! group PATCH operation plan. Paths compare case-insensitively over ASCII.
use super::wire::{self, Op, User};
use std::collections::BTreeSet;

/// A SCIM error answer (status, detail, scimType).
#[derive(Debug, Clone)]
pub struct HttpError {
    pub status: u16,
    pub detail: String,
    pub scim_type: &'static str,
}
pub fn http(status: u16, detail: impl Into<String>, scim_type: &'static str) -> HttpError {
    HttpError {
        status,
        detail: detail.into(),
        scim_type,
    }
}

/// Only ASCII case variants can match supported SCIM attribute paths.
pub fn lower(text: &str) -> String {
    text.to_ascii_lowercase()
}

const DEPARTMENT: &str = "urn:ietf:params:scim:schemas:extension:enterprise:2.0:user:department";

pub type Touched = BTreeSet<String>;

fn canonical(path: &str) -> String {
    let path = lower(path);
    match path.as_str() {
        "" | "active" => "active".into(),
        "displayname" => "displayName".into(),
        "title" => "title".into(),
        "name.givenname" => "givenName".into(),
        "name.familyname" => "familyName".into(),
        "emails" => "emails".into(),
        "phonenumbers" | "phonenumbers.value" => "phoneNumbers".into(),
        DEPARTMENT => "department".into(),
        _ => path,
    }
}

fn invalid(what: &str) -> HttpError {
    http(400, format!("Invalid value for {what}"), "invalidValue")
}

pub fn apply_user(user: &mut User, ops: &[Op]) -> Result<Touched, HttpError> {
    // RFC 7644 §3.5.2 requires rollback if any operation fails.
    let mut staged = user.clone();
    let mut touched = Touched::new();
    for op in ops {
        match op.op.to_ascii_lowercase().as_str() {
            "replace" | "add" => replace(&mut staged, &op.path, op.value.as_ref())?,
            "remove" => remove(&mut staged, &op.path)?,
            other => {
                return Err(http(
                    400,
                    format!("Unsupported PATCH operation: {other}"),
                    "invalidValue",
                ))
            }
        }
        touched.insert(canonical(&op.path));
    }
    *user = staged;
    Ok(touched)
}

fn replace(
    user: &mut User,
    raw_path: &str,
    value: Option<&serde_json::Value>,
) -> Result<(), HttpError> {
    let path = lower(raw_path);
    match path.as_str() {
        "" | "active" => {
            let active = wire::raw_bool(value).map_err(|_| invalid("active"))?;
            user.active = Some(active);
        }
        "displayname" => {
            user.display_name = wire::raw_string(value).map_err(|_| invalid("displayName"))?;
        }
        "title" => user.title = wire::raw_string(value).map_err(|_| invalid("title"))?,
        "name.givenname" | "name.familyname" => {
            let given = path == "name.givenname";
            let text = wire::raw_string(value).map_err(|_| {
                invalid(if given {
                    "name.givenName"
                } else {
                    "name.familyName"
                })
            })?;
            let name = user.name.get_or_insert_with(Default::default);
            if given {
                name.given = text;
            } else {
                name.family = text;
            }
        }
        "emails" => {
            let emails = match value {
                None => Err(()),
                Some(v) => wire::emails(v),
            }
            .map_err(|_| invalid("emails"))?;
            if wire::primary_email(&emails).is_some_and(|e| !e.value.is_empty()) {
                user.emails = emails;
            }
        }
        "phonenumbers" => {
            let phones = match value {
                None => Err(()),
                Some(v) => wire::phones(v),
            }
            .map_err(|_| invalid("phoneNumbers"))?;
            if !phones.is_empty() {
                user.phones = phones;
            }
        }
        DEPARTMENT => {
            let text = wire::raw_string(value).map_err(|_| invalid("department"))?;
            user.enterprise
                .get_or_insert_with(Default::default)
                .department = text;
        }
        _ => {
            return Err(http(
                400,
                format!("Unsupported PATCH path: {raw_path}"),
                "invalidPath",
            ))
        }
    }
    Ok(())
}

fn remove(user: &mut User, raw_path: &str) -> Result<(), HttpError> {
    match lower(raw_path).as_str() {
        "" | "active" => Err(http(
            400,
            "Cannot remove required attribute: active",
            "noTarget",
        )),
        "phonenumbers" | "phonenumbers.value" => {
            user.phones.clear();
            Ok(())
        }
        "title" => {
            user.title.clear();
            Ok(())
        }
        _ => Err(http(
            400,
            format!("Cannot remove attribute via PATCH: {raw_path}"),
            "noTarget",
        )),
    }
}

/// One planned group reducer call in the PATCH transaction.
pub enum GroupStep {
    /// `scim_upsert_group(.., ext_id, name)`; must return the PATCHed group id.
    Rename(String),
    Replace(Vec<String>),
    Add(Vec<String>),
    Remove(Vec<String>),
}

/// Validate every step before executing the group mutation.
pub fn group_step(op: &Op) -> Result<GroupStep, HttpError> {
    let path = lower(&op.path);
    match op.op.to_ascii_lowercase().as_str() {
        "replace" => match path.as_str() {
            "displayname" => {
                let name =
                    wire::raw_string(op.value.as_ref()).map_err(|_| invalid("displayName"))?;
                if name.trim().is_empty() || name.contains('\0') {
                    return Err(invalid("displayName"));
                }
                Ok(GroupStep::Rename(name))
            }
            "members" => group_member_ids(op.value.as_ref(), true).map(GroupStep::Replace),
            _ => Err(http(
                400,
                format!("Unsupported PATCH path: {}", op.path),
                "invalidPath",
            )),
        },
        action @ ("add" | "remove") => {
            let remove = action == "remove";
            if path != "members" {
                return Err(if remove {
                    http(
                        400,
                        format!("Cannot remove attribute: {}", op.path),
                        "noTarget",
                    )
                } else {
                    http(
                        400,
                        format!("Unsupported PATCH path: {}", op.path),
                        "invalidPath",
                    )
                });
            }
            let ids = group_member_ids(op.value.as_ref(), false)?;
            Ok(if remove {
                GroupStep::Remove(ids)
            } else {
                GroupStep::Add(ids)
            })
        }
        other => Err(http(
            400,
            format!("Unsupported PATCH operation: {other}"),
            "invalidValue",
        )),
    }
}

fn group_member_ids(
    value: Option<&serde_json::Value>,
    replace: bool,
) -> Result<Vec<String>, HttpError> {
    use serde_json::Value;
    let items = match value {
        Some(Value::Array(items)) if replace || !items.is_empty() => items.as_slice(),
        Some(item @ Value::Object(_)) if !replace => std::slice::from_ref(item),
        _ => return Err(invalid("members")),
    };
    items
        .iter()
        .map(|item| {
            let id = wire::member(item).map_err(|_| invalid("members"))?.value;
            if id.trim().is_empty() || id.contains('\0') {
                return Err(invalid("members"));
            }
            Ok(id)
        })
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn pathless_replace_preserves_invalid_active_detail() {
        let mut user = User {
            active: Some(true),
            ..Default::default()
        };
        for value in [json!(null), json!({"active": false})] {
            let ops = wire::decode_patch(&json!({
                "Operations": [{"op": "replace", "value": value}]
            }))
            .unwrap();
            let err = apply_user(&mut user, &ops).unwrap_err();
            assert_eq!((err.status, err.scim_type), (400, "invalidValue"));
            assert_eq!(err.detail, "Invalid value for active");
            assert_eq!(user.active, Some(true));
        }
    }

    #[test]
    fn non_ascii_paths_cannot_alias_supported_attributes() {
        let mut user = User {
            active: Some(true),
            ..Default::default()
        };
        let mut op = Op {
            op: "replace".into(),
            path: "act\u{130}ve".into(),
            value: Some(json!(false)),
        };
        let err = apply_user(&mut user, std::slice::from_ref(&op)).unwrap_err();
        assert_eq!((err.status, err.scim_type), (400, "invalidPath"));
        assert_eq!(user.active, Some(true));

        op.path = "d\u{130}splayName".into();
        op.value = Some(json!("Team"));
        assert!(matches!(
            group_step(&op),
            Err(e) if e.status == 400 && e.scim_type == "invalidPath"
        ));
    }

    #[test]
    fn invalid_department_suffix_rolls_back_earlier_operations() {
        let mut user = User {
            active: Some(true),
            ..Default::default()
        };
        let mut ops = [
            Op {
                op: "replace".into(),
                path: "active".into(),
                value: Some(json!(false)),
            },
            Op {
                op: "replace".into(),
                path: format!("{DEPARTMENT}Number"),
                value: Some(json!("Sales")),
            },
        ];
        assert!(matches!(
            apply_user(&mut user, &ops),
            Err(e) if e.status == 400 && e.scim_type == "invalidPath"
        ));
        assert_eq!(user.active, Some(true));
        assert!(user.enterprise.is_none());
        ops[1].path = DEPARTMENT.to_ascii_uppercase();
        ops[1].op = "Replace".into();
        let touched = apply_user(&mut user, &ops).unwrap();
        assert_eq!(
            touched,
            Touched::from(["active".into(), "department".into()])
        );
        assert_eq!(user.active, Some(false));
        assert_eq!(user.enterprise.unwrap().department, "Sales");
    }

    #[test]
    fn group_rename_requires_a_display_name() {
        let mut op = Op {
            op: "replace".into(),
            path: "displayName".into(),
            value: Some(json!("Team A")),
        };
        assert!(matches!(group_step(&op), Ok(GroupStep::Rename(name)) if name == "Team A"));
        for value in [json!(null), json!(""), json!(" "), json!("Team\0A")] {
            op.value = Some(value);
            assert!(matches!(
                group_step(&op),
                Err(e) if e.status == 400 && e.scim_type == "invalidValue"
            ));
        }
    }

    #[test]
    fn group_membership_requires_ids_and_only_explicit_empty_replacement_clears() {
        for action in ["replace", "add", "remove"] {
            let mut op = Op {
                op: action.into(),
                path: "members".into(),
                value: Some(json!([])),
            };
            if action == "replace" {
                assert!(matches!(group_step(&op), Ok(GroupStep::Replace(ids)) if ids.is_empty()));
                op.value = Some(json!([{"value": "alice"}]));
                assert!(matches!(group_step(&op), Ok(GroupStep::Replace(ids)) if ids == ["alice"]));
            } else {
                assert!(matches!(group_step(&op), Err(e) if e.scim_type == "invalidValue"));
                op.value = Some(json!({"value": "alice"}));
                assert!(group_step(&op).is_ok());
            }
            for value in [
                json!(null),
                json!([{"value": "alice"}, null]),
                json!([{"display": "Bob"}]),
                json!([{"value": " "}]),
                json!([{"value": "a\0b"}]),
            ] {
                op.value = Some(value);
                assert!(matches!(
                    group_step(&op),
                    Err(e) if e.status == 400 && e.scim_type == "invalidValue"
                ));
            }
        }
    }

    #[test]
    fn group_membership_steps_never_ignore_a_path_suffix() {
        for action in ["add", "remove"] {
            let mut op = Op {
                op: action.into(),
                path: "Members".into(),
                value: Some(json!([{"value": "alice"}])),
            };
            assert!(matches!(
                (action, group_step(&op)),
                ("add", Ok(GroupStep::Add(ids))) | ("remove", Ok(GroupStep::Remove(ids)))
                    if ids == ["alice"]
            ));
            for path in ["memberships", r#"members[value eq "bob"]"#] {
                op.path = path.into();
                let expected = if action == "add" {
                    "invalidPath"
                } else {
                    "noTarget"
                };
                assert!(matches!(
                    group_step(&op),
                    Err(e) if e.status == 400 && e.scim_type == expected
                ));
            }
        }
    }
}
