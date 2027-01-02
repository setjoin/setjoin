//! #375 AddressBook/* and ContactGroup/* (frozen Go contacts.go:18-85, contact_group.go).
use std::collections::BTreeMap;

use serde_json::value::RawValue;

use super::args::{self, Kind};
use super::seam::{
    not_found, parse_id_list, read, read_sql, resolve, set_batch, set_sql, since_state, write,
    write_sql, Cx, Type,
};
use super::{compact_json, parse_arg, Answer, Gate, Method, MethodError, Reply};

const CAPABILITY: &str = "urn:ietf:params:jmap:contacts";
const APP: &str = "contacts";

const fn method(
    name: &'static str,
    mutator: bool,
    state: bool,
    run: for<'a> fn(&'a Cx<'a>) -> Reply<'a>,
) -> Method {
    Method {
        name,
        capability: CAPABILITY,
        app: APP,
        gate: Gate::Personal,
        account: true,
        mutator,
        state,
        run,
    }
}

pub(super) const METHODS: &[Method] = &[
    method("AddressBook/get", false, false, address_book_get),
    method("AddressBook/changes", false, true, address_book_changes),
    method("AddressBook/set", true, false, address_book_set),
    method("ContactGroup/get", false, false, contact_group_get),
    method("ContactGroup/query", false, false, contact_group_query),
    method("ContactGroup/set", true, false, contact_group_set),
    method("ContactGroup/expand", false, false, contact_group_expand),
];

fn address_book_get<'a>(cx: &'a Cx<'a>) -> Reply<'a> {
    Box::pin(async move {
        let args = args::decode(
            cx.args(),
            &[
                ("accountId", Kind::Str),
                ("ids", Kind::Strings),
                ("properties", Kind::Strings),
            ],
        )?;
        let scope = resolve(cx, args.str("accountId")).await?;
        let (ids, bad) = match args.strings("ids") {
            Some(raw) => parse_id_list(raw),
            None => (None, Vec::new()),
        };
        let raw = read(
            cx,
            &scope,
            read_sql!(FAMILY_JMAP_ADDRESSBOOK_GET),
            &[(&ids, Type::INT8_ARRAY)],
        )
        .await?;
        Ok(Answer {
            name: "AddressBook/get",
            args: not_found(&raw, &bad),
        })
    })
}

fn address_book_changes<'a>(cx: &'a Cx<'a>) -> Reply<'a> {
    Box::pin(async move {
        let args = args::decode(
            cx.args(),
            &[("accountId", Kind::Str), ("sinceState", Kind::Str)],
        )?;
        let scope = resolve(cx, args.str("accountId")).await?;
        let since = args.str("sinceState");
        since_state(since)?;
        let raw = read(
            cx,
            &scope,
            read_sql!(FAMILY_JMAP_ADDRESSBOOK_CHANGES),
            &[(&since, Type::TEXT)],
        )
        .await?;
        Ok(Answer {
            name: "AddressBook/changes",
            args: raw,
        })
    })
}

fn address_book_set<'a>(cx: &'a Cx<'a>) -> Reply<'a> {
    Box::pin(async move {
        let args = args::decode(
            cx.args(),
            &[
                ("accountId", Kind::Str),
                ("create", Kind::Raw),
                ("update", Kind::Raw),
                ("destroy", Kind::Strings),
            ],
        )?;
        let scope = resolve(cx, args.str("accountId")).await?;
        let raw = set_batch(
            cx,
            &scope,
            set_sql!("jmap_addressbook"),
            args.raw("create"),
            args.raw("update"),
            args.strings("destroy"),
        )
        .await?;
        Ok(Answer {
            name: "AddressBook/set",
            args: raw,
        })
    })
}

fn contact_group_get<'a>(cx: &'a Cx<'a>) -> Reply<'a> {
    Box::pin(async move {
        let args = args::decode(
            cx.args(),
            &[("accountId", Kind::Str), ("ids", Kind::Strings)],
        )?;
        let scope = resolve(cx, args.str("accountId")).await?;
        let (ids, bad) = match args.strings("ids") {
            Some(raw) => parse_id_list(raw),
            None => (None, Vec::new()),
        };
        let raw = read(
            cx,
            &scope,
            read_sql!(FAMILY_JMAP_CONTACT_GROUP_GET),
            &[(&ids, Type::INT8_ARRAY)],
        )
        .await?;
        Ok(Answer {
            name: "ContactGroup/get",
            args: not_found(&raw, &bad),
        })
    })
}

fn contact_group_query<'a>(cx: &'a Cx<'a>) -> Reply<'a> {
    Box::pin(async move {
        let args = args::decode(
            cx.args(),
            &[("accountId", Kind::Str), ("filter", Kind::Raw)],
        )?;
        let scope = resolve(cx, args.str("accountId")).await?;
        let filter = args.raw("filter");
        let raw = read(
            cx,
            &scope,
            read_sql!(FAMILY_JMAP_CONTACT_GROUP_QUERY),
            &[(&filter, Type::TEXT)],
        )
        .await?;
        Ok(Answer {
            name: "ContactGroup/query",
            args: raw,
        })
    })
}

struct MembersPatch {
    group_id: i64,
    add: String,
    remove: String,
}

fn raw_list_to_json(raw: Option<&str>) -> Option<String> {
    let Some(raw) = raw.filter(|text| *text != "null") else {
        return Some("[]".to_owned());
    };
    let items: Vec<Box<RawValue>> = serde_json::from_str(raw).ok()?;
    if items.is_empty() {
        return Some("[]".to_owned());
    }
    serde_json::to_string(&items).ok()
}

fn parse_members_patch(raw: Option<&str>) -> Result<Option<MembersPatch>, MethodError> {
    let Some(raw) = raw.filter(|text| *text != "null") else {
        return Ok(None);
    };
    let args = args::decode(
        raw,
        &[
            ("groupId", Kind::Str),
            ("add", Kind::Raw),
            ("remove", Kind::Raw),
        ],
    )?;
    let group_id = parse_arg(args.str("groupId"), "members.groupId")?;
    let add = raw_list_to_json(args.raw("add"))
        .ok_or_else(|| MethodError::new("invalidArguments", "members.add must be an array"))?;
    let remove = raw_list_to_json(args.raw("remove"))
        .ok_or_else(|| MethodError::new("invalidArguments", "members.remove must be an array"))?;
    Ok(Some(MembersPatch {
        group_id,
        add,
        remove,
    }))
}

fn merge_members_result(set_result: &str, members_result: String) -> Result<String, MethodError> {
    let mut merged: BTreeMap<String, Box<RawValue>> =
        serde_json::from_str(set_result).unwrap_or_default();
    merged.insert(
        "members".to_owned(),
        RawValue::from_string(members_result).map_err(|_| MethodError::server_fail())?,
    );
    let encoded = serde_json::to_string(&merged).map_err(|_| MethodError::server_fail())?;
    compact_json(&encoded).ok_or_else(MethodError::server_fail)
}

fn contact_group_set<'a>(cx: &'a Cx<'a>) -> Reply<'a> {
    Box::pin(async move {
        let args = args::decode(
            cx.args(),
            &[
                ("accountId", Kind::Str),
                ("create", Kind::Raw),
                ("update", Kind::Raw),
                ("destroy", Kind::Strings),
                ("members", Kind::Raw),
            ],
        )?;
        let scope = resolve(cx, args.str("accountId")).await?;
        let members = parse_members_patch(args.raw("members"))?;
        let mut raw = set_batch(
            cx,
            &scope,
            set_sql!("jmap_contact_group"),
            args.raw("create"),
            args.raw("update"),
            args.strings("destroy"),
        )
        .await?;
        if let Some(patch) = members {
            let members_result = write(
                cx,
                &scope,
                write_sql!(FAMILY_CONTACT_GROUP_MEMBERS_SET),
                &[
                    (&patch.group_id, Type::INT8),
                    (&patch.add, Type::TEXT),
                    (&patch.remove, Type::TEXT),
                ],
            )
            .await?;
            raw = merge_members_result(&raw, members_result)?;
        }
        Ok(Answer {
            name: "ContactGroup/set",
            args: raw,
        })
    })
}

fn contact_group_expand<'a>(cx: &'a Cx<'a>) -> Reply<'a> {
    Box::pin(async move {
        let args = args::decode(
            cx.args(),
            &[("accountId", Kind::Str), ("groupId", Kind::Str)],
        )?;
        let scope = resolve(cx, args.str("accountId")).await?;
        let group_id = parse_arg(args.str("groupId"), "groupId")?;
        let list = read(
            cx,
            &scope,
            read_sql!(FAMILY_EXPAND_CONTACT_GROUP),
            &[(&group_id, Type::INT8)],
        )
        .await?;
        let mut out: BTreeMap<&str, Box<RawValue>> = BTreeMap::new();
        out.insert(
            "accountId",
            RawValue::from_string(super::seam::json_string(args.str("accountId")))
                .map_err(|_| MethodError::server_fail())?,
        );
        out.insert(
            "list",
            RawValue::from_string(list).map_err(|_| MethodError::server_fail())?,
        );
        let encoded = serde_json::to_string(&out).map_err(|_| MethodError::server_fail())?;
        let raw = compact_json(&encoded).ok_or_else(MethodError::server_fail)?;
        Ok(Answer {
            name: "ContactGroup/expand",
            args: raw,
        })
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn contact_group_members_are_validated_before_set_batch() -> Result<(), MethodError> {
        for raw in [
            r#"{}"#,
            r#"{"groupId":"0"}"#,
            r#"{"groupId":"9223372036854775808"}"#,
            r#"{"groupId":7}"#,
            r#"{"groupId":"7","add":{}}"#,
            r#"{"groupId":"7","remove":"8"}"#,
        ] {
            assert!(matches!(
                parse_members_patch(Some(raw)),
                Err(error) if error.kind == "invalidArguments"
            ));
        }
        assert!(parse_members_patch(None)?.is_none());
        assert!(parse_members_patch(Some("null"))?.is_none());
        let patch = parse_members_patch(Some(r#"{"groupId":"7","add":["8"],"remove":null}"#))?;
        assert!(matches!(
            patch,
            Some(p) if p.group_id == 7 && p.add == r#"["8"]"# && p.remove == "[]"
        ));
        Ok(())
    }
}
