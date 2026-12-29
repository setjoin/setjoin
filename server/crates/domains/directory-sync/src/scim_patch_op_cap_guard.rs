//! Read-only preflight for a complete, decoded SCIM PATCH. Only admit paths
//! that the directory's User and Group appliers can honor exactly. Neither
//! evaluates value filters, so even a well-formed selector must fail closed.
//! The caller still owns strict bounded wire decoding, live target reach,
//! group membership checks and atomic application under the source fence.
#![forbid(unsafe_code)]

use crate::scim::wire::{Op, SCHEMA_ENTERPRISE};
use serde_json::Value;
use setjoin_authz::principals::{AdminPrincipal, UserPrincipal};
use setjoin_contracts::ids::{ActorId, Generation};
use std::collections::BTreeSet;

pub use crate::scim_group_member_cap_guard::MAX_PATCH_OPS;
pub const MAX_PATH_BYTES: usize = 256;
pub const MAX_PATH_DEPTH: usize = 2;
pub const MAX_VALUE_BYTES: usize = 1_048_576;

#[derive(Clone, Copy, PartialEq, Eq)]
pub enum Resource {
    User,
    Group,
}

/// Inclusive limits. A schema URN is a qualifier, not an attribute level.
/// Count compact JSON bytes across all values, including superseded writes.
#[derive(Clone, Copy)]
pub struct Policy {
    pub max_ops: usize,
    pub max_path_depth: usize,
    pub max_value_bytes: usize,
}

impl Default for Policy {
    fn default() -> Self {
        Self {
            max_ops: MAX_PATCH_OPS,
            max_path_depth: MAX_PATH_DEPTH,
            max_value_bytes: MAX_VALUE_BYTES,
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Denial {
    Forbidden,
    InvalidPolicy,
    EmptyPatch,
    TooManyOperations,
    InvalidOperation,
    InvalidPath,
    PathTooDeep,
    ProtectedAttribute,
    InvalidValue,
    ValueTooLarge,
    Capacity,
}

use Denial::*;

fn require_direct_user(
    user: (ActorId, Generation),
    admin: (ActorId, Generation),
    domain_id: Option<i64>,
    tenant_id: i64,
    guest: bool,
    impersonated: bool,
    agent: bool,
) -> Result<(), Denial> {
    if tenant_id <= 0
        || domain_id != Some(tenant_id)
        || guest
        || impersonated
        || agent
        || user != admin
        || user.1 == Generation(0)
    {
        return Err(Forbidden);
    }
    Ok(())
}

fn require_scope(
    tenant: i64,
    admin_scope: Option<i64>,
    roles: usize,
    unconfined: bool,
    global_write: bool,
    sod_classes: Option<&BTreeSet<String>>,
) -> Result<(), Denial> {
    // An unrelated unrestricted role cannot lift an OU-bound write grant.
    if admin_scope.is_some_and(|id| id != tenant)
        || roles == 0
        || !unconfined
        || ((roles > 1 || admin_scope.is_none()) && !global_write)
        || sod_classes.is_some_and(|classes| classes.len() != 1 || !classes.contains("security"))
    {
        return Err(Forbidden);
    }
    Ok(())
}

/// Use current principals from the same direct session and the tenant and
/// resource resolved for the target. No partial plan or input text escapes.
pub fn validate_patch(
    user: &UserPrincipal,
    admin: &AdminPrincipal,
    tenant_id: i64,
    resource: Resource,
    operations: &[Op],
    policy: Policy,
) -> Result<(), Denial> {
    require_direct_user(
        (user.user(), user.generation()),
        (admin.actor(), admin.generation()),
        user.domain_id(),
        tenant_id,
        user.is_guest(),
        user.impersonator().is_some(),
        user.agent_grant_id().is_some(),
    )?;
    let [permission] = crate::IDENTITY_WRITE;
    let proof = admin
        .require_permission(permission)
        .map_err(|_| Forbidden)?;
    require_scope(
        tenant_id,
        proof.enforced_domain_scope(),
        admin.role_group_ids().len(),
        admin.is_unconfined(),
        admin.global_any(&crate::IDENTITY_WRITE),
        proof.sod_enforced().then(|| admin.active_sod_classes()),
    )?;
    check_operations(resource, operations, policy)
}

fn check_operations(resource: Resource, operations: &[Op], policy: Policy) -> Result<(), Denial> {
    if !(1..=MAX_PATCH_OPS).contains(&policy.max_ops)
        || !(1..=MAX_PATH_DEPTH).contains(&policy.max_path_depth)
        || !(1..=MAX_VALUE_BYTES).contains(&policy.max_value_bytes)
    {
        return Err(InvalidPolicy);
    }
    if operations.is_empty() {
        return Err(EmptyPatch);
    }
    if operations.len() > policy.max_ops {
        return Err(TooManyOperations);
    }
    let mut path = String::new();
    path.try_reserve(MAX_PATH_BYTES).map_err(|_| Capacity)?;
    let mut budget = Budget(policy.max_value_bytes);
    for operation in operations {
        let op = operation.op.as_str();
        if !matches!(op, "add" | "replace" | "remove") {
            return Err(InvalidOperation);
        }
        normalize_path(&operation.path, policy.max_path_depth, &mut path)?;
        let value = operation.value.as_ref();
        // Closed lists also block newly introduced role, tenant, immutable
        // and extension attributes until each has an explicit write contract.
        match (resource, path.as_str(), op) {
            (Resource::User, "title" | "phonenumbers" | "phonenumbers.value", "remove") => {
                if value.is_some() {
                    return Err(InvalidValue);
                }
            }
            (Resource::User, "active", "add" | "replace") => budget.boolean(value)?,
            (
                Resource::User,
                "displayname" | "name.givenname" | "name.familyname" | "title" | "department",
                "add" | "replace",
            )
            | (Resource::Group, "displayname", "replace") => budget.text(value)?,
            (Resource::User, "emails", "add" | "replace") => {
                budget.records(value, Record::Email, op)?
            }
            (Resource::User, "phonenumbers", "add" | "replace") => {
                budget.records(value, Record::Phone, op)?
            }
            (Resource::Group, "members", _) => budget.records(value, Record::Member, op)?,
            _ => return Err(ProtectedAttribute),
        }
    }
    Ok(())
}

fn normalize_path(raw: &str, max_depth: usize, path: &mut String) -> Result<(), Denial> {
    if raw.is_empty() || raw.len() > MAX_PATH_BYTES {
        return Err(InvalidPath);
    }
    let attribute = match raw.rsplit_once(':') {
        Some((urn, name))
            if urn.eq_ignore_ascii_case(SCHEMA_ENTERPRISE)
                && name.eq_ignore_ascii_case("department") =>
        {
            name
        }
        Some(_) => return Err(ProtectedAttribute),
        None if raw.eq_ignore_ascii_case("department") => return Err(InvalidPath),
        None => raw,
    };
    for (level, part) in attribute.split('.').enumerate() {
        if level >= max_depth {
            return Err(PathTooDeep);
        }
        if !part.as_bytes().first().is_some_and(u8::is_ascii_alphabetic)
            || !part
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_'))
        {
            return Err(InvalidPath);
        }
    }
    path.clear();
    path.push_str(attribute);
    path.make_ascii_lowercase();
    Ok(())
}

fn forbidden(c: char) -> bool {
    c.is_control()
        || (c.is_whitespace() && c != ' ')
        || matches!(c,
            '\u{00ad}' | '\u{034f}' | '\u{0600}'..='\u{0605}' | '\u{061c}' | '\u{06dd}'
            | '\u{070f}' | '\u{0890}'..='\u{0891}' | '\u{08e2}' | '\u{115f}' | '\u{1160}'
            | '\u{17b4}'..='\u{17b5}' | '\u{180b}'..='\u{180f}' | '\u{200b}'..='\u{200f}'
            | '\u{2028}'..='\u{202e}' | '\u{2060}'..='\u{206f}' | '\u{2800}' | '\u{3164}'
            | '\u{fe00}'..='\u{fe0f}' | '\u{feff}' | '\u{ffa0}' | '\u{fff0}'..='\u{fffb}'
            | '\u{110bd}' | '\u{110cd}' | '\u{13430}'..='\u{1343f}'
            | '\u{1bca0}'..='\u{1bca3}' | '\u{1d173}'..='\u{1d17a}' | '\u{e0000}'..='\u{e0fff}'
        )
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum Record {
    Email,
    Phone,
    Member,
}

// Charge syntax and scalar bytes while checking the closed wire shapes.
// Never serialize, clone or recurse through untrusted JSON subtrees.
struct Budget(usize);

impl Budget {
    fn charge(&mut self, bytes: usize) -> Result<(), Denial> {
        self.0 = self.0.checked_sub(bytes).ok_or(ValueTooLarge)?;
        Ok(())
    }

    // Two delimiters and one comma between adjacent entries.
    fn container(&mut self, entries: usize) -> Result<(), Denial> {
        self.charge(entries.max(1).checked_add(1).ok_or(ValueTooLarge)?)
    }

    fn boolean(&mut self, value: Option<&Value>) -> Result<(), Denial> {
        match value {
            Some(Value::Bool(true)) => self.charge(4),
            Some(Value::Bool(false)) => self.charge(5),
            _ => Err(InvalidValue),
        }
    }

    fn text(&mut self, value: Option<&Value>) -> Result<(), Denial> {
        let text = value.and_then(Value::as_str).ok_or(InvalidValue)?;
        self.charge(2)?;
        self.charge(text.len())?;
        if text.is_empty() || text.trim() != text || text.chars().any(forbidden) {
            return Err(InvalidValue);
        }
        // Controls were refused, so only quotes and backslashes need escaping.
        self.charge(text.matches(['"', '\\']).count())
    }

    fn records(&mut self, value: Option<&Value>, kind: Record, op: &str) -> Result<(), Denial> {
        let items = match value {
            Some(Value::Array(items)) => {
                if items.is_empty() && !(kind == Record::Member && op == "replace") {
                    return Err(InvalidValue);
                }
                self.container(items.len())?;
                items.as_slice()
            }
            Some(item @ Value::Object(_)) if kind == Record::Member && op != "replace" => {
                std::slice::from_ref(item)
            }
            _ => return Err(InvalidValue),
        };
        let allowed: &[&str] = match kind {
            Record::Email => &["value", "type", "display", "primary"],
            Record::Phone => &["value", "type"],
            Record::Member => &["value", "type", "display", "$ref"],
        };
        let mut seen = Vec::new();
        seen.try_reserve(allowed.len()).map_err(|_| Capacity)?;
        let mut primary_seen = false;
        for item in items {
            let fields = item.as_object().ok_or(InvalidValue)?;
            if fields.is_empty() || fields.len() > allowed.len() {
                return Err(InvalidValue);
            }
            self.container(fields.len())?;
            seen.clear();
            for (key, scalar) in fields {
                let &field = allowed
                    .iter()
                    .find(|name| key.eq_ignore_ascii_case(name))
                    .ok_or(ProtectedAttribute)?;
                if seen.contains(&field) {
                    return Err(InvalidValue);
                }
                seen.push(field);
                self.charge(3)?; // two quotes and a colon
                self.charge(field.len())?;
                if field == "primary" {
                    self.boolean(Some(scalar))?;
                    if matches!(scalar, Value::Bool(true)) {
                        if primary_seen {
                            return Err(InvalidValue);
                        }
                        primary_seen = true;
                    }
                } else {
                    self.text(Some(scalar))?;
                }
            }
            if !seen.contains(&"value") {
                return Err(InvalidValue);
            }
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::scim::{patch, wire};
    use serde_json::json;
    use Resource::{Group, User};

    fn op(verb: &str, path: &str, value: Option<Value>) -> Op {
        Op {
            op: verb.into(),
            path: path.into(),
            value,
        }
    }

    fn replace(path: &str, value: Value) -> Op {
        op("replace", path, Some(value))
    }

    fn check(resource: Resource, ops: &[Op]) -> Result<(), Denial> {
        check_operations(resource, ops, Policy::default())
    }

    #[test]
    fn only_same_direct_session_in_sealed_positive_tenant() {
        let actor = ActorId::new(1).unwrap();
        let session = (actor, Generation(3));
        let direct = |user, admin, domain, tenant| {
            require_direct_user(user, admin, domain, tenant, false, false, false)
        };
        assert_eq!(direct(session, session, Some(7), 7), Ok(()));
        for (domain, tenant) in [(None, 7), (Some(8), 7), (Some(0), 0), (Some(-1), -1)] {
            assert_eq!(direct(session, session, domain, tenant), Err(Forbidden));
        }
        let zero = (actor, Generation(0));
        assert_eq!(direct(zero, zero, Some(7), 7), Err(Forbidden));
        for admin in [
            (actor, Generation(4)),
            (ActorId::new(2).unwrap(), Generation(3)),
        ] {
            assert_eq!(direct(session, admin, Some(7), 7), Err(Forbidden));
        }
        for (guest, impersonated, agent) in [
            (true, false, false),
            (false, true, false),
            (false, false, true),
        ] {
            assert_eq!(
                require_direct_user(session, session, Some(7), 7, guest, impersonated, agent),
                Err(Forbidden)
            );
        }
    }

    #[test]
    fn unrestricted_role_cannot_lend_reach_to_a_different_permission() {
        assert_eq!(crate::IDENTITY_WRITE, ["identity.write"]);
        let scope = |domain, roles, unconfined, global| {
            require_scope(7, domain, roles, unconfined, global, None)
        };
        assert_eq!(scope(Some(7), 1, true, false), Ok(()));
        assert_eq!(scope(None, 1, true, true), Ok(()));
        assert_eq!(scope(Some(7), 2, true, true), Ok(()));
        for result in [
            scope(Some(7), 0, true, true),
            scope(Some(7), 1, false, false),
            scope(Some(7), 2, true, false),
            scope(None, 1, true, false),
            scope(None, 2, false, true),
            scope(Some(8), 2, true, true),
        ] {
            assert_eq!(result, Err(Forbidden));
        }
    }

    #[test]
    fn enforced_sod_requires_exactly_security() {
        let check_classes = |names: &[&str]| {
            let classes = names.iter().map(|s| (*s).to_owned()).collect();
            require_scope(7, Some(7), 1, true, false, Some(&classes))
        };
        assert_eq!(check_classes(&["security"]), Ok(()));
        for classes in [
            &[][..],
            &["audit"],
            &["system"],
            &["Security"],
            &["security.write"],
            &["security", "audit"],
        ] {
            assert_eq!(check_classes(classes), Err(Forbidden));
        }
    }

    #[test]
    fn policy_rejects_zero_and_overflow_instead_of_clamping() {
        let p = Policy::default();
        for policy in [
            Policy { max_ops: 0, ..p },
            Policy {
                max_ops: MAX_PATCH_OPS + 1,
                ..p
            },
            Policy {
                max_path_depth: 0,
                ..p
            },
            Policy {
                max_path_depth: MAX_PATH_DEPTH + 1,
                ..p
            },
            Policy {
                max_value_bytes: 0,
                ..p
            },
            Policy {
                max_value_bytes: MAX_VALUE_BYTES + 1,
                ..p
            },
            Policy {
                max_value_bytes: usize::MAX,
                ..p
            },
        ] {
            assert_eq!(check_operations(User, &[], policy), Err(InvalidPolicy));
        }
    }

    #[test]
    fn counts_all_operations_before_inspecting_any_path() {
        assert_eq!(check(User, &[]), Err(EmptyPatch));
        let mut ops: Vec<_> = (0..MAX_PATCH_OPS)
            .map(|_| op("remove", "title", None))
            .collect();
        assert_eq!(check(User, &ops), Ok(()));
        ops.push(replace("roles", json!("blocked")));
        assert_eq!(check(User, &ops), Err(TooManyOperations));
        let policy = Policy {
            max_ops: 1,
            ..Policy::default()
        };
        let ops = [replace("title", json!("a")), replace("title", json!("b"))];
        assert_eq!(check_operations(User, &ops, policy), Err(TooManyOperations));
    }

    #[test]
    fn decoded_user_paths_match_the_applier_and_ignore_urn_version_dot() {
        let ops = wire::decode_patch(&json!({"Operations":[
            {"op":"add","path":"name.GivenName","value":"A"},
            {"op":"replace","path":"displayName","value":"Example"},
            {"op":"replace","path":"active","value":false},
            {"op":"replace","path":"phoneNumbers","value":[{"type":"work","value":"123"}]},
            {"op":"remove","path":"phoneNumbers.value"},
            {"op":"remove","path":"title"}
        ]}))
        .unwrap();
        assert_eq!(check(User, &ops), Ok(()));
        assert!(patch::apply_user(&mut wire::User::default(), &ops).is_ok());
        let policy = Policy {
            max_path_depth: 1,
            ..Policy::default()
        };
        assert_eq!(check_operations(User, &ops, policy), Err(PathTooDeep));
        let department = [replace(
            &format!("{SCHEMA_ENTERPRISE}:department"),
            json!("A"),
        )];
        assert_eq!(check_operations(User, &department, policy), Ok(()));
        assert!(patch::apply_user(&mut wire::User::default(), &department).is_ok());
        assert_eq!(
            check(User, &[replace("name.givenName.extra", json!("A"))]),
            Err(PathTooDeep)
        );
    }

    #[test]
    fn preflight_and_applier_reject_competing_primary_emails_per_operation() {
        let first = json!({"value":"a@example.org","primary":true});
        let second = json!({"value":"b@example.org","PRIMARY":true});
        let ops = [replace("emails", json!([first, second]))];
        assert_eq!(check(User, &ops), Err(InvalidValue));
        assert!(patch::apply_user(&mut wire::User::default(), &ops).is_err());

        let ops = [
            replace("emails", json!([first])),
            replace("emails", json!([second])),
        ];
        assert_eq!(check(User, &ops), Ok(()));
        assert!(patch::apply_user(&mut wire::User::default(), &ops).is_ok());
    }

    #[test]
    fn compact_json_budget_counts_escapes_utf8_and_repeated_values() {
        let ops = [
            replace("displayName", json!("é\"\\")),
            replace("displayName", json!("例")),
            replace("active", json!(false)),
            replace(
                "emails",
                json!([{"value":"a","primary":true,"type":"work"},{"value":"b"}]),
            ),
        ];
        let bytes = ops
            .iter()
            .map(|o| serde_json::to_vec(o.value.as_ref().unwrap()).unwrap().len())
            .sum();
        let mut policy = Policy {
            max_value_bytes: bytes,
            ..Policy::default()
        };
        assert_eq!(check_operations(User, &ops, policy), Ok(()));
        policy.max_value_bytes -= 1;
        assert_eq!(check_operations(User, &ops, policy), Err(ValueTooLarge));
        let large = replace("title", json!("x".repeat(MAX_VALUE_BYTES)));
        assert_eq!(check(User, &[large]), Err(ValueTooLarge));
    }

    #[test]
    fn rejects_protected_and_unknown_attributes_for_every_verb() {
        for path in [
            "ROLES",
            "roles.value",
            "role",
            "isAdmin",
            "permissions",
            "entitlements",
            "groups",
            "tenantId",
            "tenant_id",
            "domainId",
            "id",
            "externalId",
            "userName",
            "immutableId",
            "schemas",
            "meta.version",
            "password",
            "name.roles",
            "urn:ietf:params:scim:schemas:core:2.0:User:roles",
            "urn:ietf:params:scim:schemas:extension:enterprise:2.0:User:department.roles",
        ] {
            for verb in ["add", "replace", "remove"] {
                let ops = [replace("displayName", json!("A")), op(verb, path, None)];
                for resource in [User, Group] {
                    assert_eq!(check(resource, &ops), Err(ProtectedAttribute));
                }
            }
        }
        assert!(check(User, &[replace("", json!({"roles":["admin"]}))]).is_err());
        assert!(check(User, &[replace("displayName", json!({"roles":"a"}))]).is_err());
        for item in [
            json!({"value":"a","RoLeS":"b"}),
            json!({"value":"a","tenantId":1}),
            json!({"value":{"id":"a"}}),
            json!({"value":"a","Value":"b"}),
        ] {
            assert!(check(User, &[replace("emails", json!([item]))]).is_err());
            assert!(check(Group, &[op("add", "members", Some(item))]).is_err());
        }
    }

    #[test]
    fn refuses_malformed_paths_and_filters_that_would_be_ignored() {
        for path in [
            "",
            " title",
            "title ",
            "name.",
            ".title",
            "name..givenName",
            "name.*",
            "*",
            "emails[*]",
            "emails[type eq \"work\"].value",
            "members[]",
            "members[value eq \"*\"]",
            "members[value eq \"one\"]",
            "members[value eq",
            "membersOther",
            "members.value",
            "members%5B*%5D",
            "members/../roles",
            "department",
            "urn:unknown:displayName",
        ] {
            for result in [
                check(User, &[replace(path, json!("A"))]),
                check(User, &[replace(path, json!([{"value":"a"}]))]),
                check(Group, &[op("add", path, Some(json!({"value":"a"})))]),
            ] {
                assert!(matches!(
                    result,
                    Err(InvalidPath | PathTooDeep | ProtectedAttribute)
                ));
            }
        }
        assert_eq!(
            check(
                User,
                &[replace(&"x".repeat(MAX_PATH_BYTES + 1), json!("x"))]
            ),
            Err(InvalidPath)
        );
    }

    #[test]
    fn group_member_shapes_match_group_step_but_cannot_cross_resources() {
        let ops = [
            replace("displayName", json!("Group A")),
            op("add", "MEMBERS", Some(json!({"value":"a"}))),
            op("remove", "members", Some(json!([{"value":"b"}]))),
            replace("members", json!([])),
        ];
        assert_eq!(check(Group, &ops), Ok(()));
        assert!(ops.iter().all(|op| patch::group_step(op).is_ok()));
        assert_eq!(check(User, &ops), Err(ProtectedAttribute));
        for invalid in [
            op("remove", "members", None),
            op("add", "members", Some(json!([]))),
            replace("members", json!({"value":"a"})),
            replace("members", json!([{"display":"a"}])),
            replace("members", json!([null])),
        ] {
            assert_eq!(check(Group, &[invalid]), Err(InvalidValue));
        }
    }

    #[test]
    fn rejects_invalid_verbs_shapes_and_unexpected_remove_values() {
        for verb in ["", "move", "remove ", "add\0"] {
            assert_eq!(
                check(User, &[op(verb, "title", None)]),
                Err(InvalidOperation)
            );
        }
        for invalid in [
            op("remove", "title", Some(json!(null))),
            op("add", "title", None),
            replace("title", json!("")),
            replace("title", json!(-0.0)),
            replace("active", json!("false")),
            replace("active", Value::Null),
            replace("emails", json!([{"value":"a","primary":0}])),
            replace("phoneNumbers", json!([{"value":"a","primary":true}])),
        ] {
            assert!(check(User, &[invalid]).is_err());
        }
    }

    #[test]
    fn rejects_invisible_characters_in_paths_keys_and_decoded_values() {
        for c in [
            '\0',
            '\t',
            '\r',
            '\n',
            '\u{7f}',
            '\u{85}',
            '\u{9f}',
            '\u{ad}',
            '\u{34f}',
            '\u{61c}',
            '\u{115f}',
            '\u{1160}',
            '\u{180e}',
            '\u{200b}',
            '\u{200f}',
            '\u{2028}',
            '\u{2029}',
            '\u{202e}',
            '\u{2066}',
            '\u{2069}',
            '\u{3164}',
            '\u{fe00}',
            '\u{fe0f}',
            '\u{feff}',
            '\u{ffa0}',
            '\u{e0001}',
            '\u{e0100}',
            '\u{e0fff}',
        ] {
            let value = format!("a{c}b");
            assert!(check(User, &[replace(&format!("ti{c}tle"), json!("a"))]).is_err());
            assert_eq!(
                check(User, &[replace("title", json!(value))]),
                Err(InvalidValue)
            );
            assert_eq!(
                check(User, &[replace("emails", json!([{"value":value}]))]),
                Err(InvalidValue)
            );
            assert!(check(
                Group,
                &[replace("members", json!([{(format!("val{c}ue")):"a"}]))]
            )
            .is_err());
        }
    }

    #[test]
    fn denials_do_not_echo_paths_or_values() {
        let result = check(
            Group,
            &[op(
                "add",
                "members[value eq \"private@example.invalid\"]",
                Some(json!({"value":"CN=Private,OU=Example"})),
            )],
        );
        assert_eq!(format!("{result:?}"), "Err(InvalidPath)");
        let result = check(
            User,
            &[replace(
                "title",
                json!("CN=Private\nprivate@example.invalid"),
            )],
        );
        assert_eq!(format!("{result:?}"), "Err(InvalidValue)");
    }
}
