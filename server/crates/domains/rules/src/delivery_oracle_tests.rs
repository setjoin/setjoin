//! DB-free contract checks for offline server-side rule delivery and the merged
//! V011 rule-audit metadata migration.
//!
//! The live PostgreSQL/pgTAP delivery matrix runs in the SQL lane. These tests
//! keep the Rust validation whitelists, the SQL reducers, the SMTP worker wiring
//! and the V011 forward migration from drifting on a host without PostgreSQL.

use crate::input;
use sha2::{Digest, Sha256};
use std::collections::{BTreeMap, BTreeSet};
use std::path::PathBuf;

const REDUCER_FUNCTIONS: [(&str, &str); 7] = [
    ("rule_config_create", "sql/reducers/rule_config_create.sql"),
    ("rule_config_delete", "sql/reducers/rule_config_delete.sql"),
    (
        "rule_config_template_create",
        "sql/reducers/rule_config_template_create.sql",
    ),
    ("rule_config_update", "sql/reducers/rule_config_update.sql"),
    (
        "rule_template_create",
        "sql/reducers/rule_template_crud.sql",
    ),
    (
        "rule_template_update",
        "sql/reducers/rule_template_crud.sql",
    ),
    (
        "rule_template_delete",
        "sql/reducers/rule_template_crud.sql",
    ),
];

fn repo_root() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../../../..")
}

fn read_repo(relative: &str) -> String {
    let path = repo_root().join(relative);
    std::fs::read_to_string(&path)
        .unwrap_or_else(|error| panic!("cannot read {}: {error}", path.display()))
        .replace("\r\n", "\n")
}

fn normalize_sql(sql: &str) -> String {
    sql.split_whitespace().collect::<Vec<_>>().join(" ")
}

fn sql_string_literals(text: &str) -> Vec<String> {
    let mut literals = Vec::new();
    let mut chars = text.chars().peekable();
    while let Some(ch) = chars.next() {
        if ch != '\'' {
            continue;
        }
        let mut value = String::new();
        while let Some(inner) = chars.next() {
            if inner == '\'' {
                if chars.peek() == Some(&'\'') {
                    value.push('\'');
                    chars.next();
                } else {
                    break;
                }
            } else {
                value.push(inner);
            }
        }
        literals.push(value);
    }
    literals
}

fn literals_between(text: &str, start: &str, end: &str) -> Vec<String> {
    let start_at = text
        .find(start)
        .unwrap_or_else(|| panic!("missing SQL marker {start:?}"))
        + start.len();
    let rest = &text[start_at..];
    let end_at = rest
        .find(end)
        .unwrap_or_else(|| panic!("missing SQL terminator {end:?} after {start:?}"));
    sql_string_literals(&rest[..end_at])
}

/// Extract label lists from top-level `WHEN '<literal>', ... THEN` branches.
/// Nested SQL `CASE WHEN <expression>` clauses do not start with a literal and
/// are ignored.
fn action_when_branches(block: &str) -> Vec<Vec<String>> {
    block
        .split("WHEN ")
        .skip(1)
        .filter_map(|segment| {
            let header = segment.split(" THEN").next()?;
            header
                .trim_start()
                .starts_with('\'')
                .then(|| sql_string_literals(header))
        })
        .collect()
}

fn is_sha256_hex(value: &str) -> bool {
    value.len() == 64
        && value
            .bytes()
            .all(|byte| matches!(byte, b'0'..=b'9' | b'a'..=b'f'))
}

fn sha256_hex(text: &str) -> String {
    Sha256::digest(text.as_bytes())
        .iter()
        .map(|byte| format!("{byte:02x}"))
        .collect()
}

fn dollar_quoted_body(rest: &str, name: &str) -> String {
    let as_at = rest
        .find(" AS $")
        .unwrap_or_else(|| panic!("{name}: missing AS dollar-quote"));
    let after_as = &rest[as_at + " AS $".len()..];
    let tag_end = after_as
        .find('$')
        .unwrap_or_else(|| panic!("{name}: incomplete dollar-quote tag"));
    let tag = &after_as[..tag_end];
    assert!(
        tag.chars()
            .all(|ch| ch.is_ascii_alphanumeric() || ch == '_'),
        "{name}: invalid dollar-quote tag {tag:?}"
    );
    let delimiter = format!("${tag}$");
    let body_start = as_at + " AS $".len() + tag_end + 1;
    let body_and_rest = &rest[body_start..];
    let body_end = body_and_rest
        .find(&delimiter)
        .unwrap_or_else(|| panic!("{name}: missing closing {delimiter:?}"));
    body_and_rest[..body_end].to_owned()
}

/// Extract the dollar-quoted body of the first top-level definition of `name`.
fn function_body(sql: &str, name: &str) -> String {
    const MARKER: &str = "CREATE OR REPLACE FUNCTION ";
    let mut offset = 0usize;
    while let Some(found) = sql[offset..].find(MARKER) {
        let signature_start = offset + found + MARKER.len();
        let after_marker = &sql[signature_start..];
        let after_schema = after_marker.strip_prefix("public.").unwrap_or(after_marker);
        if let Some(rest) = after_schema.strip_prefix(name) {
            if rest
                .chars()
                .next()
                .is_some_and(|ch| ch == '(' || ch.is_whitespace())
            {
                return dollar_quoted_body(rest, name);
            }
        }
        offset = signature_start;
    }
    panic!("function {name} not found in SQL fixture");
}

/// Collect balanced SQL calls (`name(...)`) while ignoring comments and strings.
fn sql_calls<'a>(body: &'a str, name: &str) -> Vec<&'a str> {
    let needle = format!("{name}(");
    let mut calls = Vec::new();
    let mut offset = 0usize;
    while let Some(found) = body[offset..].find(&needle) {
        let start = offset + found;
        let open = start + needle.len() - 1;
        let bytes = body.as_bytes();
        let mut depth = 0usize;
        let mut index = open;
        let mut in_string = false;
        let mut in_comment = false;
        let end = loop {
            assert!(index < bytes.len(), "unbalanced {name} call");
            let byte = bytes[index];
            if in_comment {
                if byte == b'\n' {
                    in_comment = false;
                }
                index += 1;
                continue;
            }
            if in_string {
                if byte == b'\'' {
                    if bytes.get(index + 1) == Some(&b'\'') {
                        index += 2;
                        continue;
                    }
                    in_string = false;
                }
                index += 1;
                continue;
            }
            match byte {
                b'-' if bytes.get(index + 1) == Some(&b'-') => {
                    in_comment = true;
                    index += 2;
                }
                b'\'' => {
                    in_string = true;
                    index += 1;
                }
                b'(' => {
                    depth += 1;
                    index += 1;
                }
                b')' => {
                    depth -= 1;
                    index += 1;
                    if depth == 0 {
                        break index;
                    }
                }
                _ => index += 1,
            }
        };
        calls.push(&body[start..end]);
        offset = end;
    }
    calls
}

fn jsonb_keys(call: &str) -> Vec<String> {
    let prefix = "jsonb_build_object(";
    assert!(call.starts_with(prefix) && call.ends_with(')'));
    let inner = &call[prefix.len()..call.len() - 1];
    let mut args = Vec::new();
    let mut current = String::new();
    let mut depth = 0usize;
    let mut in_string = false;
    let mut chars = inner.chars().peekable();
    while let Some(ch) = chars.next() {
        if in_string {
            current.push(ch);
            if ch == '\'' {
                if chars.peek() == Some(&'\'') {
                    current.push(chars.next().expect("escaped quote"));
                } else {
                    in_string = false;
                }
            }
            continue;
        }
        match ch {
            '\'' => {
                in_string = true;
                current.push(ch);
            }
            '(' => {
                depth += 1;
                current.push(ch);
            }
            ')' => {
                depth -= 1;
                current.push(ch);
            }
            ',' if depth == 0 => {
                args.push(current.trim().to_owned());
                current.clear();
            }
            _ => current.push(ch),
        }
    }
    if !current.trim().is_empty() {
        args.push(current.trim().to_owned());
    }
    assert_eq!(
        args.len() % 2,
        0,
        "jsonb_build_object must have key/value pairs: {call}"
    );
    args.into_iter()
        .step_by(2)
        .map(|key| {
            assert!(
                key.starts_with('\'') && key.ends_with('\''),
                "jsonb_build_object key must be a SQL literal: {key:?} in {call}"
            );
            key[1..key.len() - 1].to_owned()
        })
        .collect()
}

fn v011_specs(sql: &str) -> BTreeMap<String, (String, String)> {
    let mut specs = BTreeMap::new();
    let mut occurrences = BTreeMap::<String, usize>::new();
    for line in sql.lines() {
        let trimmed = line.trim();
        if !trimmed.starts_with("('rule_") {
            continue;
        }
        let literals = sql_string_literals(trimmed);
        let name = literals
            .first()
            .unwrap_or_else(|| panic!("missing V011 routine name in {trimmed}"));
        let hashes = literals
            .iter()
            .filter(|value| is_sha256_hex(value))
            .cloned()
            .collect::<Vec<_>>();
        assert_eq!(
            hashes.len(),
            2,
            "expected old/new prosrc SHA-256 for {name}"
        );
        let pair = (hashes[0].clone(), hashes[1].clone());
        if let Some(previous) = specs.get(name) {
            assert_eq!(
                previous, &pair,
                "V011 preflight and postcondition disagree for {name}"
            );
        } else {
            specs.insert(name.clone(), pair);
        }
        *occurrences.entry(name.clone()).or_default() += 1;
    }
    let expected = REDUCER_FUNCTIONS
        .iter()
        .map(|&(name, _)| name.to_owned())
        .collect::<BTreeSet<_>>();
    let actual = specs.keys().cloned().collect::<BTreeSet<_>>();
    assert_eq!(actual, expected);
    for (name, count) in occurrences {
        assert_eq!(
            count, 2,
            "V011 spec {name} must appear in preflight and postcondition"
        );
    }
    specs
}

#[test]
fn schema_migrations_stay_contiguous_and_include_v011() {
    let directory = repo_root().join("sql/dbschema");
    let mut migrations = Vec::new();
    for entry in std::fs::read_dir(&directory).expect("read sql/dbschema") {
        let entry = entry.expect("migration directory entry");
        let name = entry.file_name().to_string_lossy().into_owned();
        let Some(rest) = name.strip_prefix('V') else {
            continue;
        };
        let Some((number, _)) = rest.split_once("__") else {
            continue;
        };
        let version: u32 = number.parse().expect("numeric migration version");
        migrations.push((version, name));
    }
    migrations.sort_unstable();
    assert!(!migrations.is_empty());
    for (index, (version, name)) in migrations.iter().enumerate() {
        assert_eq!(
            *version,
            index as u32 + 1,
            "gap or duplicate migration number at {name}"
        );
    }
    assert!(
        migrations
            .iter()
            .any(|(version, name)| *version == 11 && name == "V011__rule_audit_metadata.sql"),
        "merged V011 migration is required"
    );
}

#[test]
fn merged_v011_matches_reducers_and_projects_only_audit_metadata() {
    let v011 = read_repo("sql/dbschema/V011__rule_audit_metadata.sql");
    assert!(v011.contains("INSERT INTO public.schema_migrations (version) VALUES (11);"));
    let specs = v011_specs(&v011);
    let allowed_keys = [
        "mailbox_id",
        "is_transport_rule",
        "enabled",
        "priority",
        "source",
        "sort_order",
        "user_id",
        "hidden",
    ]
    .into_iter()
    .collect::<BTreeSet<_>>();
    let expected_projection = BTreeMap::from([
        (
            "rule_config_create",
            vec!["mailbox_id", "is_transport_rule", "enabled", "priority"],
        ),
        (
            "rule_config_delete",
            vec!["mailbox_id", "is_transport_rule"],
        ),
        ("rule_config_template_create", vec!["mailbox_id", "source"]),
        (
            "rule_config_update",
            vec![
                "mailbox_id",
                "is_transport_rule",
                "enabled",
                "priority",
                "mailbox_id",
                "is_transport_rule",
                "enabled",
                "priority",
            ],
        ),
        ("rule_template_create", vec!["enabled", "sort_order"]),
        (
            "rule_template_update",
            vec!["enabled", "sort_order", "enabled", "sort_order"],
        ),
        ("rule_template_delete", vec!["enabled", "sort_order"]),
    ]);
    let forbidden_identifiers = [
        "p_name",
        "v_before.name",
        "v_after.name",
        "description",
        "category",
        "conditions",
        "actions",
        "parameters",
        "address",
        "email",
        "subject",
        "body",
    ];
    for (name, file) in REDUCER_FUNCTIONS {
        let reducer_body = function_body(&read_repo(file), name);
        let v011_body = function_body(&v011, name);
        assert_eq!(
            v011_body, reducer_body,
            "V011 body must equal the reducer body in {file}"
        );
        let (old_sha, new_sha) = &specs[name];
        assert_ne!(old_sha, new_sha, "V011 hash pair for {name}");
        assert_eq!(
            sha256_hex(&v011_body),
            *new_sha,
            "V011 new_sha must hash the delivered prosrc for {name}"
        );

        let calls = sql_calls(&v011_body, "audit_write");
        assert!(!calls.is_empty(), "missing audit_write call in {name}");
        for call in calls {
            let literals = sql_string_literals(call);
            assert!(
                literals.iter().any(|literal| literal == name),
                "audit_write action for {name}"
            );
            assert!(
                literals.iter().any(|literal| literal == "core"),
                "audit_write must remain core for {name}"
            );
            for literal in literals {
                assert!(
                    literal == name
                        || matches!(
                            literal.as_str(),
                            "rule" | "rule_template" | "core" | "template"
                        )
                        || allowed_keys.contains(literal.as_str()),
                    "audit_write in {name} leaked literal {literal:?}"
                );
            }
            for forbidden in forbidden_identifiers {
                assert!(
                    !call.contains(forbidden),
                    "audit_write in {name} referenced {forbidden}"
                );
            }
        }

        let projections = sql_calls(&v011_body, "jsonb_build_object");
        assert!(
            !projections.is_empty(),
            "missing audit projection in {name}"
        );
        let mut keys = Vec::new();
        for call in projections {
            for literal in sql_string_literals(call) {
                assert!(
                    literal == "template" || allowed_keys.contains(literal.as_str()),
                    "audit projection in {name} leaked literal {literal:?}"
                );
            }
            keys.extend(jsonb_keys(call));
        }
        let expected_keys = expected_projection
            .get(name)
            .unwrap_or_else(|| panic!("missing expected projection for {name}"));
        assert_eq!(
            keys,
            expected_keys
                .iter()
                .map(|key| (*key).to_owned())
                .collect::<Vec<_>>(),
            "audit projection keys for {name}"
        );
    }
}

#[test]
fn offline_delivery_path_is_worker_gated_and_enabled_without_clients() {
    let deliver_raw = read_repo("sql/reducers/deliver_internal.sql");
    let deliver = normalize_sql(&deliver_raw);
    let lock = "PERFORM 1 FROM mailboxes WHERE id = v_mailbox.id FOR UPDATE;";
    let rules = "IF current_setting('app.skip_rules', true) IS DISTINCT FROM 'true' THEN PERFORM apply_rules(v_message_id, now()::TIMESTAMPTZ, v_mailbox.id, 'server'); END IF;";
    let insert = "INSERT INTO messages (";
    let vacation = "IF current_setting('app.skip_vacation', true) IS DISTINCT FROM 'true' THEN SELECT * INTO v_vacation FROM vacation_settings WHERE mailbox_id = v_mailbox.id AND enabled = TRUE";
    let lock_at = deliver.find(lock).expect("deliver_internal mailbox lock");
    let insert_at = deliver
        .find(insert)
        .expect("deliver_internal message insert");
    let rules_at = deliver
        .find(rules)
        .expect("deliver_internal server rule step");
    let vacation_at = deliver
        .find(vacation)
        .expect("deliver_internal vacation step");
    assert!(
        lock_at < insert_at && insert_at < rules_at && rules_at < vacation_at,
        "delivery must lock the mailbox, store the message, apply server rules, then vacation"
    );
    assert!(
        !deliver.contains("apply_rules(v_message_id, now()::TIMESTAMPTZ, v_mailbox.id, 'client')")
    );

    let smtp_raw = read_repo("sql/reducers/smtp_inbound_deliver.sql");
    let smtp = normalize_sql(&smtp_raw);
    assert!(smtp.contains("v_message_id := deliver_json(p_params);"));
    assert!(smtp.contains(
        "GRANT EXECUTE ON FUNCTION smtp_inbound_deliver(jsonb,text,text) TO setjoin_worker;"
    ));
    assert!(smtp.contains(
        "REVOKE ALL ON FUNCTION smtp_inbound_deliver(jsonb,text,text) FROM setjoin_app;"
    ));
    assert!(!smtp_raw.to_ascii_lowercase().contains("set role"));

    let smtp_lib = read_repo("server/crates/protocols/smtp/src/lib.rs");
    let effective_at = smtp_lib
        .find("fn effective(&self) -> Effective")
        .expect("SMTP effective()");
    let flags_at = smtp_lib[effective_at..]
        .find("let Some(flags) = &self.flags else")
        .expect("SMTP flags branch")
        + effective_at;
    let branch = &smtp_lib[flags_at..];
    assert!(
        branch.contains("rules: true,"),
        "production SMTP flags must keep rules enabled"
    );
    assert!(
        branch.contains("vacation: true,"),
        "production SMTP flags must keep vacation enabled"
    );
    assert!(
        branch.contains("journaling: on(\"feature.journaling\")"),
        "SMTP flags branch boundary"
    );
    let delivery_rs = read_repo("server/crates/protocols/smtp/src/delivery.rs");
    assert!(delivery_rs.contains("smtp_inbound_deliver($1::jsonb,$2,$3)"));
    assert!(delivery_rs.contains("pub(crate) fn skip_guc_updates"));
    assert!(delivery_rs.contains("WorkerSkipGuc::Rules"));
    assert!(delivery_rs.contains("WorkerSkipGuc::Vacation"));
    assert!(!smtp_lib.to_ascii_lowercase().contains("set role"));
    assert!(!delivery_rs.to_ascii_lowercase().contains("set role"));

    let runtime = normalize_sql(&read_repo("server/bins/setjoind/src/smtp_runtime.rs"));
    assert!(runtime.contains("let worker_dsn = get(\"DB_WORKER_DSN\");"));
    assert!(runtime.contains("setjoin_pg::WorkerPool::from_dsn"));
    let inbound_start = runtime
        .find("let inbound_server = || -> Server")
        .expect("SMTP inbound server builder");
    let inbound_end = runtime[inbound_start..]
        .find("with_max_connections")
        .map(|offset| inbound_start + offset)
        .expect("SMTP inbound builder end");
    let inbound_builder = &runtime[inbound_start..inbound_end];
    assert!(inbound_builder.contains("Server::new()"));
    assert!(inbound_builder.contains(".with_database(db.clone())"));
    assert!(
        inbound_builder.contains(".with_flags(flags.clone())"),
        "production SMTP inbound server must use live flags so rules/vacation stay enabled"
    );
    assert!(!runtime.to_ascii_lowercase().contains("set role"));
}

#[test]
fn rule_engine_filters_orders_scopes_and_stops_processing() {
    let raw = read_repo("sql/reducers/rule_engine_or.sql");
    let engine = normalize_sql(&raw);
    assert!(engine.contains("SELECT r.* FROM rules r"));
    assert!(engine.contains("WHERE r.enabled = TRUE AND r.run_on IN ('server', 'both')"));
    assert!(engine.contains("ORDER BY r.is_transport_rule DESC, r.priority ASC, r.id ASC"));
    assert!(engine.contains(
        "(p_side = 'server' AND r.is_transport_rule = FALSE AND r.mailbox_id = p_mailbox_id)"
    ));
    assert!(engine.contains(
        "SELECT * INTO v_msg FROM messages WHERE id = p_message_id AND received_at = p_received_at AND mailbox_id = p_mailbox_id;"
    ));
    assert!(engine.contains(
        "IF p_side = 'server' AND NOT v_rule.is_transport_rule AND public.rls_caller_is_privileged() AND jsonb_array_length(v_rule.actions) > 0"
    ));
    assert!(engine.contains("INSERT INTO public.rule_applications"));
    assert!(engine.contains("ON CONFLICT DO NOTHING RETURNING id INTO v_claim_id;"));
    assert!(engine.contains("EXIT WHEN v_rule.stop_processing;"));
    assert!(engine.contains("IF v_discarded OR v_rule.stop_processing THEN EXIT;"));
    assert!(engine.contains("'status', 'skipped_invalid_condition'"));
    assert!(engine.contains("CONTINUE;"));
    assert!(
        !engine.contains("'client'"),
        "client-only rules must never enter server execution"
    );

    let fields = literals_between(&engine, "v_field NOT IN (", ")");
    assert_eq!(
        fields,
        input::CONDITION_FIELDS.map(str::to_owned).to_vec(),
        "SQL condition fields drifted from Rust validation"
    );
    let operators = literals_between(&engine, "v_op NOT IN (", ")");
    let mut expected_operators = input::TEXT_OPERATORS
        .into_iter()
        .chain(input::NON_TEXT_OPERATORS)
        .collect::<Vec<_>>();
    expected_operators.sort_unstable();
    let mut actual_operators = operators.clone();
    actual_operators.sort_unstable();
    assert_eq!(
        actual_operators,
        expected_operators
            .into_iter()
            .map(str::to_owned)
            .collect::<Vec<_>>(),
        "SQL condition operators drifted from Rust validation"
    );
}

#[test]
fn rule_and_audit_tables_keep_force_rls_mailbox_scope() {
    let baseline = read_repo("sql/dbschema/V001__baseline.sql");
    for table in ["rules", "rule_applications", "mailbox_audit_log"] {
        let enable = format!("ALTER TABLE public.{table} ENABLE ROW LEVEL SECURITY;");
        let force = format!("ALTER TABLE ONLY public.{table} FORCE ROW LEVEL SECURITY;");
        assert!(baseline.contains(&enable), "{table} must enable RLS");
        assert!(baseline.contains(&force), "{table} must force RLS");
    }
    for policy in [
        "CREATE POLICY rules_app_all ON public.rules TO setjoin_app USING (((mailbox_id IS NOT NULL) AND public.rls_mailbox_in_scope(mailbox_id))) WITH CHECK (((mailbox_id IS NOT NULL) AND public.rls_mailbox_in_scope(mailbox_id)));",
        "CREATE POLICY rule_applications_app_select ON public.rule_applications FOR SELECT TO setjoin_app USING (((mailbox_id = ( SELECT (NULLIF(current_setting('app.current_mailbox_id'::text, true), ''::text))::bigint AS \"nullif\")) AND (applied_at > (now() - '168:00:00'::interval)) AND (applied_at <= now())));",
        "CREATE POLICY mailbox_audit_log_app_all ON public.mailbox_audit_log TO setjoin_app USING ((mailbox_id = (NULLIF(current_setting('app.current_mailbox_id'::text, true), ''::text))::bigint)) WITH CHECK ((mailbox_id = (NULLIF(current_setting('app.current_mailbox_id'::text, true), ''::text))::bigint));",
    ] {
        assert!(
            baseline.contains(policy),
            "missing mailbox-scoped RLS policy: {policy}"
        );
    }
    let crud = normalize_sql(&read_repo("sql/reducers/rule_personal_crud.sql"));
    assert!(crud.contains(
        "DELETE FROM public.rules WHERE id = p_id AND mailbox_id = p_mailbox_id AND NOT is_transport_rule"
    ));
}

#[test]
fn rule_actions_and_sql_validator_match_rust_whitelists() {
    let validate = normalize_sql(&read_repo("sql/reducers/rule_validate_program.sql"));
    assert!(validate.contains("OR (NOT p_personal AND node->>'field' = 'protected')"));

    let case_start = validate.find("CASE v_kind").expect("action CASE v_kind");
    let case_block = &validate[case_start..];
    let else_at = case_block
        .find("ELSE RAISE invalid_text_representation USING MESSAGE = 'unknown rule action type';")
        .expect("action CASE ELSE");
    let mut sql_actions = BTreeSet::new();
    for branch in action_when_branches(&case_block[..else_at]) {
        for literal in branch {
            assert!(
                sql_actions.insert(literal.clone()),
                "duplicate SQL action branch {literal}"
            );
        }
    }
    assert_eq!(
        sql_actions,
        input::ACTION_TYPES
            .into_iter()
            .map(str::to_owned)
            .collect::<BTreeSet<_>>()
    );
    let personal_forbidden = literals_between(&validate, "IF p_personal AND v_kind IN (", ") THEN");
    assert_eq!(
        personal_forbidden,
        input::PERSONAL_FORBIDDEN_ACTIONS
            .into_iter()
            .map(str::to_owned)
            .collect::<Vec<_>>()
    );

    let apply = normalize_sql(&read_repo("sql/reducers/rule_apply_action.sql"));
    let apply_case_start = apply.find("CASE v_type").expect("action CASE v_type");
    let apply_block = &apply[apply_case_start..];
    let apply_else_at = apply_block
        .find("ELSE RAISE WARNING 'rule_engine: unknown action type")
        .expect("action CASE ELSE");
    let mut applied = BTreeSet::new();
    for branch in action_when_branches(&apply_block[..apply_else_at]) {
        for literal in branch {
            assert!(
                applied.insert(literal.clone()),
                "duplicate applied action branch {literal}"
            );
        }
    }
    assert_eq!(
        applied,
        input::ACTION_TYPES
            .into_iter()
            .map(str::to_owned)
            .collect::<BTreeSet<_>>()
    );
    assert!(apply.contains(
        "IF p_organize_only AND v_type IN ('forward_to','redirect','bcc','append_footer','add_header') THEN RETURN FALSE; END IF;"
    ));
    for required in [
        "SELECT id INTO v_folder_id FROM tags WHERE mailbox_id = p_mailbox_id",
        "UPDATE messages SET is_flagged = TRUE WHERE id = p_message_id AND received_at = p_received_at AND mailbox_id = p_mailbox_id;",
        "UPDATE messages SET is_read = TRUE WHERE id = p_message_id AND received_at = p_received_at AND mailbox_id = p_mailbox_id;",
        "INSERT INTO outbound_queue (message_id, from_addr, rcpt_addrs, raw_ref, status, forward_unwrap_links)",
        "FROM messages WHERE id = p_message_id AND received_at = p_received_at AND mailbox_id = p_mailbox_id",
        "UPDATE messages SET to_addrs = jsonb_build_array(jsonb_build_object('email', lower(v_params->>'address'))), cc_addrs = '[]'::JSONB, bcc_addrs = '[]'::JSONB WHERE id = p_message_id AND received_at = p_received_at AND mailbox_id = p_mailbox_id;",
        "PERFORM delete_draft_message(p_message_id, p_received_at, p_mailbox_id);",
    ] {
        assert!(
            apply.contains(required),
            "rule_apply_action missing ownership/action clause: {required}"
        );
    }
}

#[test]
fn personal_rule_reducers_enforce_mailbox_and_actor_ownership() {
    let crud = normalize_sql(&read_repo("sql/reducers/rule_personal_crud.sql"));
    let mailbox_lock = "PERFORM 1 FROM public.mailboxes WHERE id = p_mailbox_id AND user_id = p_actor_user_id AND is_primary FOR UPDATE;";
    assert_eq!(
        crud.matches(mailbox_lock).count(),
        3,
        "every personal mutation path must lock the actor's primary mailbox"
    );
    assert!(crud.contains(
        "SELECT * INTO v_existing FROM public.rules WHERE id = p_id AND mailbox_id = p_mailbox_id AND NOT is_transport_rule FOR UPDATE;"
    ));
    assert!(crud.contains(
        "UPDATE public.rules SET name = COALESCE(p_name, name), enabled = v_effective_enabled, priority = COALESCE(p_priority, priority), run_on = v_effective_run_on, conditions = v_conditions, actions = v_actions, stop_processing = COALESCE(p_stop, stop_processing), updated_at = now() WHERE id = p_id AND mailbox_id = p_mailbox_id AND NOT is_transport_rule;"
    ));
    assert!(crud.contains(
        "DELETE FROM public.rules WHERE id = p_id AND mailbox_id = p_mailbox_id AND NOT is_transport_rule AND EXISTS (SELECT 1 FROM public.mailboxes WHERE id = p_mailbox_id AND user_id = p_actor_user_id AND is_primary);"
    ));
    assert!(crud.contains(
        "INSERT INTO public.mailbox_audit_log(mailbox_id, actor_user_id, action, message_id, details) VALUES (p_mailbox_id, p_actor_user_id, p_action, NULL, jsonb_build_object('rule_id', p_rule_id));"
    ));
    let audit_body = function_body(&crud, "rule_personal_changed");
    assert!(audit_body.contains("jsonb_build_object('rule_id', p_rule_id)"));
    for forbidden in [
        "p_name",
        "p_conditions",
        "p_actions",
        "conditions",
        "actions",
        "stop_processing",
        "@",
    ] {
        assert!(
            !audit_body.contains(forbidden),
            "personal rule audit leaked {forbidden}"
        );
    }
}
