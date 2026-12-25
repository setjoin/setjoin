//! DB-free contract checks for offline server-side rule delivery and the merged
//! V011 rule-audit metadata migration.
//!
//! The live PostgreSQL/pgTAP delivery matrix runs in the SQL lane. These tests
//! keep the Rust validation whitelists, the SQL reducers, the SMTP worker wiring
//! and the V011 forward migration from drifting on a host without PostgreSQL.

use setjoin_edge_contract::generated::{RuleConditionProgram, RunOn};
use setjoin_rules::input;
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
    let effective_end = smtp_lib[flags_at..]
        .find("\n    pub fn ")
        .map(|offset| flags_at + offset)
        .expect("SMTP effective() end");
    let branch = &smtp_lib[flags_at..effective_end];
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
    assert!(runtime.contains("from_dsn(worker_dsn.as_deref().unwrap_or_default(), 8)"));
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

// ---------------------------------------------------------------------------
// Offline A07 (#978) oracle.
//
// The sample file `samples/A07.json` lives outside the repository, so the
// synthetic fixtures below mirror its four cases inline. These are executable
// Rust models of the PL/pgSQL delivery, replay and vacation predicates. The
// SQL contract assertions in the last test pin the actual reducer bodies to
// the same shapes; a Linux + PostgreSQL 17 run still owns real execution.
// ---------------------------------------------------------------------------

const ISOLATED_DOMAIN: &str = "isolated.invalid";

#[derive(Clone, Debug, PartialEq, Eq)]
enum OracleAction {
    MoveTo(String),
    ForwardTo(String),
    Archive,
    Flag,
    Discard,
}

impl OracleAction {
    fn parse(value: &serde_json::Value) -> Self {
        let kind = value["type"].as_str().expect("action type");
        assert!(
            input::ACTION_TYPES.contains(&kind),
            "oracle fixture uses unknown action type {kind}"
        );
        match kind {
            "move_to" => Self::MoveTo(
                value["params"]["folder"]
                    .as_str()
                    .expect("move_to folder")
                    .to_owned(),
            ),
            "forward_to" => Self::ForwardTo(
                value["params"]["address"]
                    .as_str()
                    .expect("forward_to address")
                    .to_owned(),
            ),
            "archive" => Self::Archive,
            "flag" => Self::Flag,
            "discard" => Self::Discard,
            other => panic!("oracle does not model action type {other}"),
        }
    }

    fn is_forward(&self) -> bool {
        matches!(self, Self::ForwardTo(_))
    }
}

fn parse_actions(value: &serde_json::Value) -> Vec<OracleAction> {
    value
        .as_array()
        .expect("actions array")
        .iter()
        .map(OracleAction::parse)
        .collect()
}

#[derive(Clone, Debug)]
struct OracleMessage {
    id: i64,
    mailbox_id: i64,
    received_at: i64,
    subject: String,
    from_addr: String,
    body: String,
    list_id: Option<String>,
    to_addrs: Vec<String>,
    cc_addrs: Vec<String>,
    size_bytes: i64,
    spam_score: Option<f64>,
    has_attachments: bool,
    folder: String,
    is_flagged: bool,
    replied: bool,
    trusted: bool,
    rescued: bool,
}

impl OracleMessage {
    fn new(id: i64, mailbox_id: i64, subject: &str, from_addr: &str, body: &str) -> Self {
        Self {
            id,
            mailbox_id,
            received_at: 1_000,
            subject: subject.to_owned(),
            from_addr: from_addr.to_owned(),
            body: body.to_owned(),
            list_id: None,
            to_addrs: Vec::new(),
            cc_addrs: Vec::new(),
            size_bytes: 100,
            spam_score: Some(0.0),
            has_attachments: false,
            folder: "Inbox".to_owned(),
            is_flagged: false,
            replied: false,
            trusted: false,
            rescued: false,
        }
    }

    fn key(&self) -> OracleMessageKey {
        OracleMessageKey {
            id: self.id,
            received_at: self.received_at,
            mailbox_id: self.mailbox_id,
        }
    }

    fn is_protected(&self) -> bool {
        self.replied || self.is_flagged || self.trusted || self.rescued
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
struct OracleMessageKey {
    id: i64,
    received_at: i64,
    mailbox_id: i64,
}

#[derive(Clone, Debug)]
struct OracleRule {
    id: i64,
    mailbox_id: Option<i64>,
    name: &'static str,
    enabled: bool,
    priority: i32,
    run_on: RunOn,
    is_transport_rule: bool,
    conditions: serde_json::Value,
    actions: Vec<OracleAction>,
    stop_processing: bool,
    // Synthetic reply label from samples/A07.json (T01/T02/T04). Real
    // personal rules have no reply action; the oracle uses the real
    // `forward_to` action to an isolated sink and records this label.
    reply_template: Option<&'static str>,
}

fn sample_rule(
    id: i64,
    mailbox_id: i64,
    name: &'static str,
    priority: i32,
    run_on: RunOn,
    conditions: serde_json::Value,
    actions: serde_json::Value,
) -> OracleRule {
    OracleRule {
        id,
        mailbox_id: Some(mailbox_id),
        name,
        enabled: true,
        priority,
        run_on,
        is_transport_rule: false,
        conditions,
        actions: parse_actions(&actions),
        stop_processing: false,
        reply_template: None,
    }
}

#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord)]
struct RuleApplicationKey {
    mailbox_id: i64,
    message_id: i64,
    received_at: i64,
    rule_id: i64,
    sweep_id: Option<u64>,
}

#[derive(Clone, Debug, PartialEq, Eq)]
struct RuleTrace {
    rule_id: i64,
    message_id: i64,
    status: &'static str,
}

#[derive(Clone, Debug, PartialEq, Eq)]
struct OracleOutbound {
    message_id: i64,
    rule_id: i64,
    template: &'static str,
    recipient: String,
}

#[derive(Clone, Debug, PartialEq, Eq)]
struct AuditMetadata {
    actor_user_id: i64,
    at: i64,
    object_id: i64,
    change: &'static str,
    result: &'static str,
}

#[derive(Clone, Debug, Default)]
struct RuleOracle {
    rules: Vec<OracleRule>,
    messages: Vec<OracleMessage>,
    claims: BTreeSet<RuleApplicationKey>,
    outbound: Vec<OracleOutbound>,
    traces: Vec<RuleTrace>,
    matched_rules: Vec<i64>,
    seen_rules: Vec<i64>,
    folders: BTreeSet<String>,
    audit: Vec<AuditMetadata>,
}

impl RuleOracle {
    fn new() -> Self {
        let mut oracle = Self::default();
        oracle.folders.extend(
            [
                "Inbox", "Trash", "Muted", "Archive", "F01", "F02", "F03", "F04",
            ]
            .into_iter()
            .map(str::to_owned),
        );
        oracle
    }

    fn add_rule(&mut self, rule: OracleRule) {
        self.rules.push(rule);
    }

    fn add_message(&mut self, message: OracleMessage) -> OracleMessageKey {
        let key = message.key();
        self.messages.push(message);
        key
    }

    fn find_message(&self, key: OracleMessageKey) -> Option<OracleMessage> {
        self.messages
            .iter()
            .find(|message| message.key() == key)
            .cloned()
    }

    fn find_message_mut(&mut self, key: OracleMessageKey) -> Option<&mut OracleMessage> {
        self.messages
            .iter_mut()
            .find(|message| message.key() == key)
    }

    fn folder_of(&self, key: OracleMessageKey) -> Option<String> {
        self.find_message(key).map(|message| message.folder)
    }

    fn outbound_count(&self, template: &str) -> usize {
        self.outbound
            .iter()
            .filter(|outbound| outbound.template == template)
            .count()
    }

    fn apply_rules(
        &mut self,
        key: OracleMessageKey,
        sweep_id: Option<u64>,
        only_rule_id: Option<i64>,
        organize_only: bool,
    ) -> bool {
        let Some(mut message) = self.find_message(key) else {
            return false;
        };
        let mut duplicate = false;
        let mut rules = self.rules.clone();
        rules.sort_by_key(|rule| (!rule.is_transport_rule, rule.priority, rule.id));

        for rule in rules {
            self.seen_rules.push(rule.id);
            if organize_only
                && rule
                    .actions
                    .iter()
                    .any(|action| matches!(action, OracleAction::ForwardTo(_)))
            {
                continue;
            }
            if only_rule_id.is_some_and(|id| id != rule.id) {
                continue;
            }
            let server_surface = input::server_executes(&rule.run_on);
            let scoped = rule.is_transport_rule
                || (rule.mailbox_id == Some(message.mailbox_id) && server_surface);
            if !rule.enabled || !server_surface || !scoped {
                continue;
            }
            let personal = !rule.is_transport_rule;
            match oracle_conditions_match(&message, &rule.conditions, personal) {
                Some(true) => {}
                Some(false) => continue,
                None => {
                    self.traces.push(RuleTrace {
                        rule_id: rule.id,
                        message_id: message.id,
                        status: "skipped_invalid_condition",
                    });
                    if let Some(reloaded) = self.find_message(key) {
                        message = reloaded;
                    }
                    continue;
                }
            }

            let mut claim = None;
            let mut acted = false;
            let mut discarded = false;
            if !rule.is_transport_rule
                && !rule.actions.is_empty()
                && (!organize_only || sweep_id.is_some())
            {
                let application = RuleApplicationKey {
                    mailbox_id: message.mailbox_id,
                    message_id: message.id,
                    received_at: message.received_at,
                    rule_id: rule.id,
                    sweep_id,
                };
                if !self.claims.insert(application.clone()) {
                    duplicate = true;
                    if rule.stop_processing {
                        break;
                    }
                    continue;
                }
                claim = Some(application);
            }

            let mut actions = rule.actions.clone();
            actions.sort_by_key(|action| !action.is_forward());
            for action in actions {
                if self.apply_action(key, &action, &rule) {
                    acted = true;
                }
                if self.find_message(key).is_none() {
                    discarded = true;
                    break;
                }
            }

            if let Some(application) = claim {
                if acted {
                    self.matched_rules.push(rule.id);
                } else {
                    self.claims.remove(&application);
                }
            }
            self.traces.push(RuleTrace {
                rule_id: rule.id,
                message_id: message.id,
                status: "rule_applied",
            });
            if discarded || rule.stop_processing {
                break;
            }
            if let Some(reloaded) = self.find_message(key) {
                message = reloaded;
            }
        }
        duplicate
    }

    fn apply_action(
        &mut self,
        key: OracleMessageKey,
        action: &OracleAction,
        rule: &OracleRule,
    ) -> bool {
        match action {
            OracleAction::MoveTo(folder) => {
                if !self.folders.contains(folder) {
                    return false;
                }
                let Some(message) = self.find_message_mut(key) else {
                    return false;
                };
                message.folder = folder.clone();
                true
            }
            OracleAction::ForwardTo(recipient) => {
                if recipient.is_empty()
                    || !recipient.contains('@')
                    || recipient.chars().any(char::is_whitespace)
                {
                    return false;
                }
                let Some(message) = self.find_message_mut(key) else {
                    return false;
                };
                let message_id = message.id;
                let template = rule.reply_template.unwrap_or("FORWARD");
                self.outbound.push(OracleOutbound {
                    message_id,
                    rule_id: rule.id,
                    template,
                    recipient: recipient.to_ascii_lowercase(),
                });
                true
            }
            OracleAction::Archive => {
                let Some(message) = self.find_message_mut(key) else {
                    return false;
                };
                message.folder = "Archive".to_owned();
                true
            }
            OracleAction::Flag => {
                let Some(message) = self.find_message_mut(key) else {
                    return false;
                };
                message.is_flagged = true;
                true
            }
            OracleAction::Discard => {
                self.messages.retain(|message| message.key() != key);
                true
            }
        }
    }
}

fn oracle_normalize_list_id(raw: &str) -> String {
    let trimmed = raw.trim();
    if let Some(start) = trimmed.find('<') {
        if let Some(end) = trimmed[start + 1..].find('>') {
            return trimmed[start + 1..start + 1 + end]
                .trim()
                .to_ascii_lowercase();
        }
    }
    trimmed.to_ascii_lowercase()
}

fn oracle_trim_header(value: &str) -> &str {
    value.trim_matches(|ch: char| ch.is_whitespace() || ch == '\x0b')
}

fn oracle_header_match(
    message: &OracleMessage,
    field: &str,
    op: &str,
    operand: &str,
) -> Option<bool> {
    let operand = oracle_trim_header(operand);
    if operand.is_empty() {
        return None;
    }
    let negative = matches!(op, "not_equals" | "not_contains");
    let choices = (op == "in_list").then(|| {
        operand
            .split(',')
            .map(|item| {
                let item = oracle_trim_header(item);
                if field == "list_id" {
                    oracle_normalize_list_id(item)
                } else {
                    item.to_ascii_lowercase()
                }
            })
            .collect::<Vec<_>>()
    });
    let candidates = if field == "list_id" {
        let value = oracle_trim_header(message.list_id.as_deref().unwrap_or(""));
        if value.is_empty() {
            Vec::new()
        } else {
            vec![oracle_normalize_list_id(value)]
        }
    } else {
        message
            .to_addrs
            .iter()
            .chain(message.cc_addrs.iter())
            .map(|address| oracle_trim_header(address).to_ascii_lowercase())
            .filter(|address| !address.is_empty())
            .collect::<Vec<_>>()
    };
    if candidates.is_empty() {
        return Some(false);
    }
    let expected = if field == "list_id" && matches!(op, "equals" | "not_equals") {
        oracle_normalize_list_id(operand)
    } else {
        operand.to_ascii_lowercase()
    };
    let matched = candidates.iter().any(|candidate| match op {
        "equals" | "not_equals" => candidate == &expected,
        "contains" | "not_contains" => candidate.contains(&expected),
        "starts_with" => candidate.starts_with(&expected),
        "matches_regex" => oracle_regex_matches(candidate, &operand.to_ascii_lowercase()),
        "in_list" => choices
            .as_ref()
            .is_some_and(|items| items.iter().any(|item| item == candidate)),
        _ => false,
    });
    Some(matched != negative)
}

fn oracle_regex_matches(text: &str, pattern: &str) -> bool {
    let anchored_start = pattern.starts_with('^');
    let anchored_end = pattern.ends_with('$');
    let core = pattern.strip_prefix('^').unwrap_or(pattern);
    let core = core.strip_suffix('$').unwrap_or(core);
    assert!(
        !core.chars().any(|ch| "[]()*+?{}|\\".contains(ch)),
        "oracle regex subset only supports literal patterns: {pattern}"
    );
    match (anchored_start, anchored_end) {
        (true, true) => text == core,
        (true, false) => text.starts_with(core),
        (false, true) => text.ends_with(core),
        (false, false) => text.contains(core),
    }
}

fn oracle_field_text(message: &OracleMessage, field: &str) -> Option<String> {
    match field {
        "from_addr" => Some(message.from_addr.to_ascii_lowercase()),
        "subject" => Some(message.subject.to_ascii_lowercase()),
        "body" => Some(message.body.to_ascii_lowercase()),
        "sender_domain" => Some(
            message
                .from_addr
                .rsplit_once('@')
                .map_or(String::new(), |(_, domain)| domain.to_ascii_lowercase()),
        ),
        "spam_score" => message.spam_score.map(|score| score.to_string()),
        "size_bytes" => Some(message.size_bytes.to_string()),
        "has_attachments" => Some(message.has_attachments.to_string()),
        _ => None,
    }
}

fn oracle_scalar_match(
    message: &OracleMessage,
    field: &str,
    op: &str,
    raw_value: Option<&serde_json::Value>,
) -> Option<bool> {
    let actual = oracle_field_text(message, field)?;
    if op == "is_true" {
        return Some(actual == "true");
    }
    let value = raw_value?;
    let operand = match value {
        serde_json::Value::String(text) => text.clone(),
        serde_json::Value::Number(number) => number.to_string(),
        serde_json::Value::Bool(flag) => flag.to_string(),
        _ => return None,
    };
    let lowered = operand.to_ascii_lowercase();
    match op {
        "equals" => Some(actual == lowered),
        "not_equals" => Some(actual != lowered),
        "contains" => Some(actual.contains(&lowered)),
        "not_contains" => Some(!actual.contains(&lowered)),
        "starts_with" => Some(actual.starts_with(&lowered)),
        "in_list" => Some(lowered.split(',').any(|item| item == actual)),
        "matches_regex" => Some(oracle_regex_matches(&actual, &lowered)),
        "gt" | "lt" => {
            let actual: f64 = actual.parse().ok()?;
            let operand: f64 = operand.parse().ok()?;
            Some(if op == "gt" {
                actual > operand
            } else {
                actual < operand
            })
        }
        "gt_bytes" | "lt_bytes" => {
            let actual: i64 = actual.parse().ok()?;
            let operand: i64 = operand.parse().ok()?;
            Some(if op == "gt_bytes" {
                actual > operand
            } else {
                actual < operand
            })
        }
        _ => None,
    }
}

fn oracle_condition_node(
    message: &OracleMessage,
    node: &serde_json::Value,
    personal: bool,
) -> Option<bool> {
    if node.get("field").is_some() {
        let field = node["field"].as_str()?;
        let op = node["op"].as_str()?;
        let value = node.get("value");
        if field == "protected" {
            if !personal || op != "is_true" || value.is_some() {
                return None;
            }
            return Some(message.is_protected());
        }
        if matches!(field, "list_id" | "to_or_cc") {
            return oracle_header_match(message, field, op, value?.as_str()?);
        }
        return oracle_scalar_match(message, field, op, value);
    }
    let operator = node
        .get("operator")
        .and_then(serde_json::Value::as_str)
        .unwrap_or("AND");
    let children = node.get("conditions")?.as_array()?;
    match operator {
        "AND" => {
            for child in children {
                if !oracle_condition_node(message, child, personal)? {
                    return Some(false);
                }
            }
            Some(true)
        }
        "OR" => {
            for child in children {
                if oracle_condition_node(message, child, personal)? {
                    return Some(true);
                }
            }
            Some(false)
        }
        "NOT" => {
            for child in children {
                if oracle_condition_node(message, child, personal)? {
                    return Some(false);
                }
            }
            Some(true)
        }
        _ => None,
    }
}

fn oracle_conditions_match(
    message: &OracleMessage,
    conditions: &serde_json::Value,
    personal: bool,
) -> Option<bool> {
    let program: RuleConditionProgram = serde_json::from_value(conditions.clone()).ok()?;
    input::validate_programs(Some(&program), None, personal).ok()?;
    if let Some(children) = conditions.as_array() {
        for child in children {
            if !oracle_condition_node(message, child, personal)? {
                return Some(false);
            }
        }
        return Some(true);
    }
    oracle_condition_node(message, conditions, personal)
}

// Vacation delivery oracle matching `deliver_internal` step 11.

#[derive(Clone, Debug)]
struct VacationSettings {
    mailbox_id: i64,
    enabled: bool,
    subject: String,
    body_text: String,
    body_external: Option<String>,
    external_audience: &'static str,
    only_contacts: bool,
    start_day: Option<i32>,
    end_day: Option<i32>,
}

impl VacationSettings {
    fn active_on(&self, today: i32) -> bool {
        self.enabled
            && self.start_day.is_none_or(|start| start <= today)
            && self.end_day.is_none_or(|end| end >= today)
    }
}

#[derive(Clone, Debug)]
struct VacationInbound {
    mailbox_id: i64,
    sender: String,
    list_id: Option<String>,
    spam_score: Option<f64>,
    folder_is_spam: bool,
    message_id: &'static str,
}

#[derive(Clone, Debug, PartialEq, Eq)]
struct VacationOutbound {
    mailbox_id: i64,
    sender: String,
    message_id: &'static str,
    subject: String,
    body: String,
}

#[derive(Clone, Debug, PartialEq, Eq)]
struct VacationReplyRow {
    sender_email: String,
    mailbox_id: i64,
    vacation_start: i32,
    replied_at: i64,
}

#[derive(Clone, Debug)]
struct VacationOracle {
    settings: Option<VacationSettings>,
    replies: Vec<VacationReplyRow>,
    contacts: Vec<(i64, String)>,
    local_addresses: Vec<String>,
    local_domains: Vec<String>,
    today: i32,
    now: i64,
    spam_threshold: f64,
    outbound: Vec<VacationOutbound>,
}

impl VacationOracle {
    fn new(today: i32, now: i64) -> Self {
        Self {
            settings: None,
            replies: Vec::new(),
            contacts: Vec::new(),
            local_addresses: Vec::new(),
            local_domains: Vec::new(),
            today,
            now,
            spam_threshold: 5.0,
            outbound: Vec::new(),
        }
    }

    fn configure(&mut self, settings: VacationSettings) {
        self.settings = Some(settings);
    }

    fn add_contact(&mut self, mailbox_id: i64, email: &str) {
        self.contacts.push((mailbox_id, email.to_ascii_lowercase()));
    }

    fn deliver(&mut self, inbound: &VacationInbound) -> bool {
        let Some(vacation) = self.settings.clone() else {
            return false;
        };
        if vacation.mailbox_id != inbound.mailbox_id || !vacation.active_on(self.today) {
            return false;
        }
        if inbound.folder_is_spam
            || inbound
                .spam_score
                .is_some_and(|score| score >= self.spam_threshold)
            || inbound.list_id.is_some()
            || inbound.sender.is_empty()
        {
            return false;
        }
        let sender = inbound.sender.to_ascii_lowercase();
        if self.replies.iter().any(|row| {
            row.sender_email == sender
                && row.mailbox_id == inbound.mailbox_id
                && row.replied_at > self.now - 86_400
        }) {
            return false;
        }
        let domain = sender.rsplit_once('@').map_or("", |(_, domain)| domain);
        let sender_is_internal = self
            .local_addresses
            .iter()
            .any(|address| address == &sender)
            || self.local_domains.iter().any(|local| local == domain);
        let mut send_reply = true;
        if vacation.only_contacts && !sender_is_internal {
            send_reply = false;
        }
        if send_reply && !sender_is_internal {
            match vacation.external_audience {
                "none" => send_reply = false,
                "contacts" => {
                    send_reply = self.contacts.iter().any(|(mailbox_id, email)| {
                        *mailbox_id == inbound.mailbox_id && *email == sender
                    });
                }
                "all" => {}
                other => panic!("invalid external_audience fixture {other}"),
            }
        }
        if !send_reply {
            return false;
        }
        let body = if sender_is_internal || vacation.body_external.is_none() {
            vacation.body_text.clone()
        } else {
            vacation
                .body_external
                .clone()
                .expect("external vacation body")
        };
        self.outbound.push(VacationOutbound {
            mailbox_id: inbound.mailbox_id,
            sender: sender.clone(),
            message_id: inbound.message_id,
            subject: vacation.subject.clone(),
            body,
        });
        let vacation_start = vacation.start_day.unwrap_or(self.today);
        if let Some(row) = self.replies.iter_mut().find(|row| {
            row.sender_email == sender
                && row.mailbox_id == inbound.mailbox_id
                && row.vacation_start == vacation_start
        }) {
            row.replied_at = self.now;
        } else {
            self.replies.push(VacationReplyRow {
                sender_email: sender,
                mailbox_id: inbound.mailbox_id,
                vacation_start,
                replied_at: self.now,
            });
        }
        true
    }
}

// Client-only capability inventory and migration preflight oracle.

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum RulePlacement {
    ServerOnly,
    ClientOnly,
    Both,
}

impl RulePlacement {
    fn classify(value: &RunOn) -> Self {
        match value {
            RunOn::Server => Self::ServerOnly,
            RunOn::Client => Self::ClientOnly,
            RunOn::Both => Self::Both,
        }
    }

    fn label(self) -> &'static str {
        match self {
            Self::ServerOnly => "server_only",
            Self::ClientOnly => "client_only",
            Self::Both => "server_and_client",
        }
    }

    fn server_executes(self) -> bool {
        matches!(self, Self::ServerOnly | Self::Both)
    }

    fn client_executes(self) -> bool {
        matches!(self, Self::ClientOnly | Self::Both)
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
struct CapabilityEntry {
    rule_id: i64,
    name: &'static str,
    enabled: bool,
    placement: RulePlacement,
    migration_status: &'static str,
    reason: Option<&'static str>,
}

fn capability_inventory(rules: &[OracleRule]) -> Vec<CapabilityEntry> {
    rules
        .iter()
        .map(|rule| {
            let placement = RulePlacement::classify(&rule.run_on);
            let (migration_status, reason) = match placement {
                RulePlacement::ClientOnly => (
                    "client_only_not_migratable",
                    Some(
                        "run_on=client requires a client engine and is not executable by server delivery",
                    ),
                ),
                RulePlacement::ServerOnly | RulePlacement::Both => ("server_executable", None),
            };
            CapabilityEntry {
                rule_id: rule.id,
                name: rule.name,
                enabled: rule.enabled,
                placement,
                migration_status,
                reason,
            }
        })
        .collect()
}

#[derive(Clone, Debug, Default, PartialEq, Eq)]
struct MigrationTarget {
    server_rule_ids: Vec<i64>,
    writes: usize,
}

#[derive(Clone, Debug, PartialEq, Eq)]
struct PreflightReport {
    entries: Vec<CapabilityEntry>,
    complete: bool,
    target_server_rules: usize,
    target_writes: usize,
}

fn preflight_migration(source: &[OracleRule], target: &MigrationTarget) -> PreflightReport {
    let entries = capability_inventory(source);
    let complete = entries
        .iter()
        .all(|entry| entry.migration_status == "server_executable");
    PreflightReport {
        entries,
        complete,
        target_server_rules: target.server_rule_ids.len(),
        target_writes: target.writes,
    }
}

fn assert_sql_contract(sql: &str, fragment: &str) {
    let expected = normalize_sql(fragment);
    assert!(
        sql.contains(&expected),
        "missing SQL contract fragment: {expected}"
    );
}

#[test]
fn run_on_classification_surfaces_client_only_rules_without_silent_drops() {
    let expectations = [
        (
            RunOn::Server,
            "server",
            RulePlacement::ServerOnly,
            "server_only",
            true,
            false,
        ),
        (
            RunOn::Client,
            "client",
            RulePlacement::ClientOnly,
            "client_only",
            false,
            true,
        ),
        (
            RunOn::Both,
            "both",
            RulePlacement::Both,
            "server_and_client",
            true,
            true,
        ),
    ];
    for (value, persisted, placement, label, server, client) in expectations {
        assert_eq!(input::run_on(&value), persisted);
        assert!(input::RUN_ON_VALUES.contains(&persisted));
        assert_eq!(RulePlacement::classify(&value), placement);
        assert_eq!(placement.label(), label);
        assert_eq!(input::server_executes(&value), server);
        assert_eq!(input::client_executes(&value), client);
        assert_eq!(placement.server_executes(), server);
        assert_eq!(placement.client_executes(), client);
    }

    let mut r06 = sample_rule(
        6,
        303,
        "R06 disabled server",
        4,
        RunOn::Server,
        serde_json::json!([{"field": "subject", "op": "equals", "value": "X"}]),
        serde_json::json!([{"type": "move_to", "params": {"folder": "F06"}}]),
    );
    r06.enabled = false;
    let rules = vec![
        r06,
        sample_rule(
            7,
            303,
            "R07 client only",
            2,
            RunOn::Client,
            serde_json::json!([{"field": "subject", "op": "equals", "value": "X"}]),
            serde_json::json!([{"type": "move_to", "params": {"folder": "F07"}}]),
        ),
        sample_rule(
            8,
            303,
            "R08 server",
            1,
            RunOn::Server,
            serde_json::json!([{"field": "subject", "op": "equals", "value": "X"}]),
            serde_json::json!([{"type": "move_to", "params": {"folder": "F08"}}]),
        ),
    ];
    let inventory = capability_inventory(&rules);
    assert_eq!(
        inventory.len(),
        3,
        "inventory includes every persisted rule"
    );
    let r07 = inventory
        .iter()
        .find(|entry| entry.rule_id == 7)
        .expect("client-only R07 must be surfaced explicitly");
    assert_eq!(r07.placement, RulePlacement::ClientOnly);
    assert_eq!(r07.migration_status, "client_only_not_migratable");
    assert!(r07
        .reason
        .is_some_and(|reason| reason.contains("run_on=client")));
    let r06 = inventory
        .iter()
        .find(|entry| entry.rule_id == 6)
        .expect("disabled R06 remains visible");
    assert!(!r06.enabled);
    let server_ids = inventory
        .iter()
        .filter(|entry| entry.enabled && entry.placement.server_executes())
        .map(|entry| entry.rule_id)
        .collect::<Vec<_>>();
    assert_eq!(
        server_ids,
        vec![8],
        "server delivery excludes client-only and disabled rules while inventory keeps them"
    );
    assert!(
        !server_ids.contains(&7),
        "client-only R07 never enters server delivery"
    );
}

#[test]
fn a07_sample_j03_preflight_lists_client_only_rule_and_keeps_target_untouched() {
    let source = vec![
        sample_rule(
            7,
            3,
            "R07 client only",
            1,
            RunOn::Client,
            serde_json::json!([{"field": "subject", "op": "contains", "value": "X"}]),
            serde_json::json!([{"type": "forward_to", "params": {"address": "T07@isolated.invalid"}}]),
        ),
        sample_rule(
            8,
            3,
            "R08 server",
            2,
            RunOn::Server,
            serde_json::json!([{"field": "subject", "op": "contains", "value": "X"}]),
            serde_json::json!([{"type": "move_to", "params": {"folder": "F08"}}]),
        ),
    ];
    let target = MigrationTarget::default();
    assert_eq!(target.server_rule_ids.len(), 0);
    let report = preflight_migration(&source, &target);
    assert_eq!(
        report.entries.len(),
        2,
        "preflight lists every source rule instead of silently skipping R07"
    );
    assert!(
        !report.complete,
        "a client-only rule prevents claiming the whole batch migrated"
    );
    assert_eq!(report.target_server_rules, 0);
    assert_eq!(report.target_writes, 0);
    assert_eq!(
        target,
        MigrationTarget::default(),
        "preflight writes nothing to the target"
    );
    let r07 = report
        .entries
        .iter()
        .find(|entry| entry.rule_id == 7)
        .expect("R07 must be listed with its reason");
    assert!(r07.enabled);
    assert_eq!(r07.placement, RulePlacement::ClientOnly);
    assert_eq!(r07.migration_status, "client_only_not_migratable");
    assert!(r07
        .reason
        .is_some_and(|reason| reason.contains("run_on=client")));
    let r08 = report
        .entries
        .iter()
        .find(|entry| entry.rule_id == 8)
        .expect("R08 server rule is listed");
    assert_eq!(r08.migration_status, "server_executable");
    assert_eq!(r08.reason, None);
}

#[test]
fn condition_oracle_matches_not_groups_exceptions_and_protected_predicate() {
    let mut message = OracleMessage::new(2, 202, "X", "sender@isolated.invalid", "Y");
    let exception = serde_json::json!({
        "operator": "AND",
        "conditions": [
            {"field": "subject", "op": "contains", "value": "X"},
            {"operator": "NOT", "conditions": [
                {"field": "body", "op": "contains", "value": "Y"}
            ]}
        ]
    });
    assert_eq!(
        oracle_conditions_match(&message, &exception, true),
        Some(false),
        "M02 carries X and exception token Y"
    );
    message.body = "Z".to_owned();
    assert_eq!(
        oracle_conditions_match(&message, &exception, true),
        Some(true),
        "the same rule matches when the exception token is absent"
    );

    let disjunction = serde_json::json!({
        "operator": "OR",
        "conditions": [
            {"field": "subject", "op": "equals", "value": "missing"},
            {"field": "subject", "op": "equals", "value": "x"}
        ]
    });
    assert_eq!(
        oracle_conditions_match(&message, &disjunction, true),
        Some(true)
    );
    let negation = serde_json::json!({
        "operator": "NOT",
        "conditions": [
            {"field": "subject", "op": "contains", "value": "X"},
            {"field": "body", "op": "contains", "value": "Z"}
        ]
    });
    assert_eq!(
        oracle_conditions_match(&message, &negation, true),
        Some(false),
        "NOT matches only when none of its children match"
    );
    message.subject = "Y".to_owned();
    message.body = "clean".to_owned();
    assert_eq!(
        oracle_conditions_match(&message, &negation, true),
        Some(true)
    );

    message.subject = "X".to_owned();
    let protected_exception = serde_json::json!([
        {"field": "subject", "op": "contains", "value": "X"},
        {"operator": "NOT", "conditions": [{"field": "protected", "op": "is_true"}]}
    ]);
    assert_eq!(
        oracle_conditions_match(&message, &protected_exception, true),
        Some(true)
    );
    message.replied = true;
    assert_eq!(
        oracle_conditions_match(&message, &protected_exception, true),
        Some(false),
        "protected exception excludes replied threads"
    );
    assert_eq!(
        oracle_conditions_match(&message, &protected_exception, false),
        None,
        "protected leaves are invalid outside personal rules"
    );

    let missing_list_negative = serde_json::json!({
        "field": "list_id",
        "op": "not_equals",
        "value": "other.example"
    });
    assert_eq!(
        oracle_conditions_match(&message, &missing_list_negative, true),
        Some(false),
        "a negative header comparison needs a visible candidate"
    );
    message.list_id = Some("News <NEWS.Example>".to_owned());
    assert_eq!(
        oracle_conditions_match(&message, &missing_list_negative, true),
        Some(true)
    );
    assert_eq!(
        oracle_conditions_match(
            &message,
            &serde_json::json!({"field": "list_id", "op": "equals", "value": "news.example"}),
            true
        ),
        Some(true)
    );
}

#[test]
fn a07_sample_m01_orders_rules_honors_stop_processing_and_single_reply() {
    let mut oracle = RuleOracle::new();
    let mailbox = 101;
    let mut r01 = sample_rule(
        1,
        mailbox,
        "R01",
        1,
        RunOn::Server,
        serde_json::json!([{"field": "subject", "op": "equals", "value": "X"}]),
        serde_json::json!([
            {"type": "move_to", "params": {"folder": "F01"}},
            {"type": "forward_to", "params": {"address": "T01@isolated.invalid"}}
        ]),
    );
    r01.reply_template = Some("T01");
    let mut r02 = sample_rule(
        2,
        mailbox,
        "R02",
        2,
        RunOn::Server,
        serde_json::json!([{"field": "subject", "op": "contains", "value": "X"}]),
        serde_json::json!([]),
    );
    r02.stop_processing = true;
    let r03 = sample_rule(
        3,
        mailbox,
        "R03",
        3,
        RunOn::Server,
        serde_json::json!([{"field": "subject", "op": "contains", "value": "X"}]),
        serde_json::json!([{"type": "move_to", "params": {"folder": "F02"}}]),
    );
    oracle.add_rule(r03);
    oracle.add_rule(r02);
    oracle.add_rule(r01);
    let key = oracle.add_message(OracleMessage::new(
        1,
        mailbox,
        "X",
        "sender@isolated.invalid",
        "body",
    ));
    assert!(!oracle.apply_rules(key, None, None, false));
    assert_eq!(
        oracle.folder_of(key).as_deref(),
        Some("F01"),
        "M01 is filed only into F01"
    );
    assert_eq!(oracle.outbound_count("T01"), 1, "T01 replies exactly once");
    assert_eq!(oracle.outbound.len(), 1);
    assert!(oracle
        .outbound
        .iter()
        .all(|outbound| outbound.recipient.ends_with(&format!("@{ISOLATED_DOMAIN}"))));
    assert!(
        !oracle.seen_rules.contains(&3),
        "R03 must not execute after R02 stop_processing"
    );
    assert_eq!(
        oracle
            .traces
            .iter()
            .map(|trace| trace.rule_id)
            .collect::<Vec<_>>(),
        vec![1, 2]
    );
}

#[test]
fn rule_oracle_orders_transport_priority_id_and_skips_disabled_and_client_only() {
    let mut oracle = RuleOracle::new();
    let mailbox = 505;
    let mut transport = sample_rule(
        99,
        mailbox,
        "transport",
        100,
        RunOn::Server,
        serde_json::json!([{"field": "subject", "op": "equals", "value": "X"}]),
        serde_json::json!([{"type": "move_to", "params": {"folder": "F04"}}]),
    );
    transport.is_transport_rule = true;
    transport.mailbox_id = None;
    let mut disabled_stop = sample_rule(
        1,
        mailbox,
        "disabled stop",
        0,
        RunOn::Server,
        serde_json::json!([{"field": "subject", "op": "equals", "value": "X"}]),
        serde_json::json!([{"type": "move_to", "params": {"folder": "F02"}}]),
    );
    disabled_stop.enabled = false;
    disabled_stop.stop_processing = true;
    let client_only = sample_rule(
        2,
        mailbox,
        "client only",
        0,
        RunOn::Client,
        serde_json::json!([{"field": "subject", "op": "equals", "value": "X"}]),
        serde_json::json!([{"type": "move_to", "params": {"folder": "F03"}}]),
    );
    oracle.add_rule(sample_rule(
        10,
        mailbox,
        "later id same priority",
        1,
        RunOn::Server,
        serde_json::json!([{"field": "subject", "op": "equals", "value": "X"}]),
        serde_json::json!([{"type": "move_to", "params": {"folder": "F01"}}]),
    ));
    oracle.add_rule(client_only);
    oracle.add_rule(sample_rule(
        5,
        mailbox,
        "earlier id same priority",
        1,
        RunOn::Server,
        serde_json::json!([{"field": "subject", "op": "equals", "value": "X"}]),
        serde_json::json!([{"type": "move_to", "params": {"folder": "F02"}}]),
    ));
    oracle.add_rule(disabled_stop);
    oracle.add_rule(transport);
    let key = oracle.add_message(OracleMessage::new(
        50,
        mailbox,
        "X",
        "sender@isolated.invalid",
        "body",
    ));
    oracle.apply_rules(key, None, None, false);
    assert_eq!(
        oracle
            .traces
            .iter()
            .map(|trace| trace.rule_id)
            .collect::<Vec<_>>(),
        vec![99, 5, 10],
        "transport first, then priority ASC, then id ASC"
    );
    assert_eq!(
        oracle.folder_of(key).as_deref(),
        Some("F01"),
        "client-only and disabled rules must not move the message"
    );
    assert_eq!(
        oracle.matched_rules,
        vec![5, 10],
        "personal claims track matches; transport delivery is not claimed"
    );
}

#[test]
fn a07_sample_m02_m03_exception_and_disabled_rules_do_not_act() {
    let mut oracle = RuleOracle::new();
    let mailbox = 202;
    let mut r04 = sample_rule(
        4,
        mailbox,
        "R04",
        1,
        RunOn::Server,
        serde_json::json!({
            "operator": "AND",
            "conditions": [
                {"field": "subject", "op": "contains", "value": "X"},
                {"operator": "NOT", "conditions": [
                    {"field": "body", "op": "contains", "value": "Y"}
                ]}
            ]
        }),
        serde_json::json!([
            {"type": "move_to", "params": {"folder": "F03"}},
            {"type": "forward_to", "params": {"address": "T02@isolated.invalid"}}
        ]),
    );
    r04.reply_template = Some("T02");
    let mut r06 = sample_rule(
        6,
        mailbox,
        "R06 disabled",
        2,
        RunOn::Server,
        serde_json::json!([{"field": "subject", "op": "contains", "value": "M03"}]),
        serde_json::json!([{"type": "move_to", "params": {"folder": "F04"}}]),
    );
    r06.enabled = false;
    oracle.add_rule(r04);
    oracle.add_rule(r06);
    let m02 = oracle.add_message(OracleMessage::new(
        20,
        mailbox,
        "X",
        "sender@isolated.invalid",
        "Y",
    ));
    oracle.apply_rules(m02, None, None, false);
    assert_eq!(
        oracle.folder_of(m02).as_deref(),
        Some("Inbox"),
        "M02 exception prevents F03"
    );
    assert_eq!(oracle.outbound_count("T02"), 0, "M02 must not send T02");
    assert!(oracle.traces.is_empty());

    let m03 = oracle.add_message(OracleMessage::new(
        21,
        mailbox,
        "M03",
        "sender@isolated.invalid",
        "clean",
    ));
    oracle.apply_rules(m03, None, None, false);
    assert_eq!(oracle.folder_of(m03).as_deref(), Some("Inbox"));
    assert_ne!(oracle.folder_of(m03).as_deref(), Some("F04"));
    assert!(
        !oracle.traces.iter().any(|trace| trace.rule_id == 6),
        "disabled R06 has the final result disabled/not executed"
    );
    assert_eq!(oracle.outbound_count("T02"), 0);

    let control = oracle.add_message(OracleMessage::new(
        22,
        mailbox,
        "X",
        "sender@isolated.invalid",
        "Z",
    ));
    oracle.apply_rules(control, None, None, false);
    assert_eq!(
        oracle.folder_of(control).as_deref(),
        Some("F03"),
        "without the exception token, R04 acts"
    );
    assert_eq!(oracle.outbound_count("T02"), 1);
}

#[test]
fn a07_sample_j04_replay_claims_once_and_audits_metadata_only() {
    let mut oracle = RuleOracle::new();
    let mailbox = 404;
    let mut r09 = sample_rule(
        9,
        mailbox,
        "R09",
        1,
        RunOn::Server,
        serde_json::json!([{"field": "subject", "op": "contains", "value": "X"}]),
        serde_json::json!([{
            "type": "forward_to",
            "params": {"address": "Q04@isolated.invalid"}
        }]),
    );
    r09.reply_template = Some("T04");
    oracle.add_rule(r09);
    let mut message = OracleMessage::new(40, mailbox, "X", "sender@isolated.invalid", "body");
    message.received_at = 500;
    let key = oracle.add_message(message);
    assert_eq!(oracle.outbound.len(), 0);
    assert!(oracle.audit.is_empty());

    assert!(
        !oracle.apply_rules(key, None, None, false),
        "first submission applies"
    );
    assert_eq!(oracle.outbound_count("T04"), 1, "Q04 receives one T04");
    oracle.audit.push(AuditMetadata {
        actor_user_id: 404,
        at: 500,
        object_id: 40,
        change: "rule.submit",
        result: "applied",
    });

    assert!(
        oracle.apply_rules(key, None, None, false),
        "second submission reports duplicate"
    );
    assert_eq!(
        oracle.outbound_count("T04"),
        1,
        "replay must not emit a second T04"
    );
    oracle.audit.push(AuditMetadata {
        actor_user_id: 404,
        at: 501,
        object_id: 40,
        change: "rule.submit",
        result: "duplicate",
    });
    assert_eq!(
        oracle
            .audit
            .iter()
            .map(|row| row.result)
            .collect::<Vec<_>>(),
        vec!["applied", "duplicate"]
    );
    assert!(oracle
        .outbound
        .iter()
        .all(|outbound| outbound.recipient.ends_with(&format!("@{ISOLATED_DOMAIN}"))));
    for row in &oracle.audit {
        let value = serde_json::json!({
            "actor": row.actor_user_id,
            "time": row.at,
            "object_id": row.object_id,
            "change": row.change,
            "result": row.result,
        });
        let keys = value
            .as_object()
            .expect("audit metadata object")
            .keys()
            .map(String::as_str)
            .collect::<BTreeSet<_>>();
        assert_eq!(
            keys,
            ["actor", "time", "object_id", "change", "result"]
                .into_iter()
                .collect::<BTreeSet<_>>()
        );
        let text = value.to_string();
        for forbidden in ["body", "@", "X", "sender"] {
            assert!(
                !text.contains(forbidden),
                "audit metadata leaked {forbidden}: {text}"
            );
        }
    }
}

#[test]
fn rule_claim_is_released_when_no_action_is_admitted() {
    let mut oracle = RuleOracle::new();
    let mailbox = 606;
    oracle.add_rule(sample_rule(
        60,
        mailbox,
        "missing folder",
        1,
        RunOn::Server,
        serde_json::json!([{"field": "subject", "op": "equals", "value": "X"}]),
        serde_json::json!([{"type": "move_to", "params": {"folder": "Missing"}}]),
    ));
    let key = oracle.add_message(OracleMessage::new(
        60,
        mailbox,
        "X",
        "sender@isolated.invalid",
        "body",
    ));
    oracle.apply_rules(key, None, None, false);
    assert!(
        oracle.claims.is_empty(),
        "no admitted action releases the replay reservation"
    );
    assert!(oracle.matched_rules.is_empty());
    assert_eq!(oracle.traces.len(), 1);
    assert!(!oracle.apply_rules(key, None, None, false));
    assert!(oracle.claims.is_empty());
}

#[test]
fn vacation_oracle_enforces_window_cooldown_guards_and_audience() {
    let settings = VacationSettings {
        mailbox_id: 404,
        enabled: true,
        subject: "Away".to_owned(),
        body_text: "INTERNAL-REPLY".to_owned(),
        body_external: Some("EXTERNAL-REPLY".to_owned()),
        external_audience: "all",
        only_contacts: false,
        start_day: Some(10),
        end_day: Some(20),
    };
    for (today, active) in [(9, false), (10, true), (15, true), (20, true), (21, false)] {
        assert_eq!(settings.active_on(today), active, "window day {today}");
    }
    let mut vacation = VacationOracle::new(15, 10_000);
    vacation.configure(settings.clone());
    vacation.local_domains.push("local.test".to_owned());
    let inbound = |sender: &str| VacationInbound {
        mailbox_id: 404,
        sender: sender.to_owned(),
        list_id: None,
        spam_score: Some(0.0),
        folder_is_spam: false,
        message_id: "<M04@isolated.invalid>",
    };

    assert!(vacation.deliver(&inbound("colleague@local.test")));
    assert_eq!(vacation.outbound.len(), 1);
    assert_eq!(vacation.outbound[0].body, "INTERNAL-REPLY");
    vacation.now += 86_399;
    assert!(
        !vacation.deliver(&inbound("colleague@local.test")),
        "one reply per sender per day"
    );
    assert_eq!(vacation.outbound.len(), 1);
    vacation.now = 10_000 + 86_400;
    assert!(
        vacation.deliver(&inbound("colleague@local.test")),
        "strictly older than one day permits another reply"
    );
    assert_eq!(vacation.outbound.len(), 2);
    assert_eq!(vacation.outbound[1].body, "INTERNAL-REPLY");
    let colleague_rows = vacation
        .replies
        .iter()
        .filter(|row| row.sender_email == "colleague@local.test")
        .collect::<Vec<_>>();
    assert_eq!(
        colleague_rows.len(),
        1,
        "vacation_replies upsert keeps one row per sender/mailbox/vacation_start"
    );
    assert_eq!(colleague_rows[0].replied_at, 10_000 + 86_400);
    assert_eq!(colleague_rows[0].vacation_start, 10);

    vacation.now = 10_000;
    assert!(vacation.deliver(&inbound("external@partner.test")));
    assert_eq!(vacation.outbound.len(), 3);
    assert_eq!(vacation.outbound[2].body, "EXTERNAL-REPLY");
    assert!(!vacation.deliver(&inbound("external@partner.test")));
    assert_eq!(vacation.outbound.len(), 3);

    let guard_settings = settings.clone();
    let guards = |configure: &dyn Fn(&mut VacationOracle), inbound: &VacationInbound| {
        let mut oracle = VacationOracle::new(15, 50_000);
        oracle.configure(guard_settings.clone());
        oracle.local_domains.push("local.test".to_owned());
        configure(&mut oracle);
        oracle.deliver(inbound)
    };
    assert!(!guards(
        &|_| {},
        &VacationInbound {
            spam_score: Some(5.0),
            ..inbound("a@external.test")
        }
    ));
    assert!(!guards(
        &|_| {},
        &VacationInbound {
            folder_is_spam: true,
            ..inbound("b@external.test")
        }
    ));
    assert!(!guards(
        &|_| {},
        &VacationInbound {
            list_id: Some("list.example".to_owned()),
            ..inbound("c@external.test")
        }
    ));
    assert!(!guards(&|_| {}, &inbound("")));
    assert!(!guards(
        &|oracle| oracle.settings.as_mut().expect("settings").enabled = false,
        &inbound("d@external.test")
    ));
    assert!(!guards(
        &|oracle| oracle.today = 21,
        &inbound("e@external.test")
    ));
    assert!(!guards(
        &|oracle| oracle.today = 9,
        &inbound("f@external.test")
    ));
    assert!(guards(
        &|oracle| oracle.today = 10,
        &inbound("g@external.test")
    ));
    assert!(guards(
        &|oracle| oracle.today = 20,
        &inbound("h@external.test")
    ));

    let mut audience = VacationOracle::new(15, 60_000);
    audience.configure(VacationSettings {
        external_audience: "none",
        ..settings.clone()
    });
    audience
        .local_addresses
        .push("colleague@local.test".to_owned());
    assert!(audience.deliver(&inbound("colleague@local.test")));
    assert!(!audience.deliver(&inbound("external@partner.test")));

    let mut contacts = VacationOracle::new(15, 70_000);
    contacts.configure(VacationSettings {
        external_audience: "contacts",
        ..settings.clone()
    });
    contacts.add_contact(404, "known@partner.test");
    assert!(contacts.deliver(&inbound("known@partner.test")));
    assert!(!contacts.deliver(&inbound("stranger@partner.test")));

    let mut only_contacts = VacationOracle::new(15, 80_000);
    only_contacts.configure(VacationSettings {
        only_contacts: true,
        ..settings.clone()
    });
    only_contacts.local_domains.push("local.test".to_owned());
    assert!(only_contacts.deliver(&inbound("colleague@local.test")));
    assert!(!only_contacts.deliver(&inbound("external@partner.test")));

    let mut fallback = VacationOracle::new(15, 90_000);
    fallback.configure(VacationSettings {
        body_external: None,
        ..settings
    });
    assert!(fallback.deliver(&inbound("external@partner.test")));
    assert_eq!(fallback.outbound[0].body, "INTERNAL-REPLY");
}

#[test]
fn offline_a07_sql_contracts_match_the_rust_oracle() {
    let engine_raw = read_repo("sql/reducers/rule_engine_or.sql");
    let engine = normalize_sql(&engine_raw);
    assert_eq!(
        engine.matches("r.run_on IN ('server', 'both')").count(),
        2,
        "guard count and execution loop both filter client-only rules explicitly"
    );
    assert!(
        !engine.contains("'client'"),
        "client-only rules must never enter server execution"
    );
    assert_sql_contract(
        &engine,
        r#"
        WHERE r.enabled = TRUE
          AND r.run_on IN ('server', 'both')
          AND (p_rule_id IS NULL OR r.id = p_rule_id)
          AND (NOT p_organize_only OR NOT (r.actions @> '[{"type":"forward_to"}]'::JSONB))
          AND (
            (r.is_transport_rule = TRUE)
            OR
            (p_side = 'server'
             AND r.is_transport_rule = FALSE
             AND r.mailbox_id = p_mailbox_id)
          )
        ORDER BY r.is_transport_rule DESC, r.priority ASC, r.id ASC
        "#,
    );
    assert_sql_contract(
        &engine,
        r#"
        IF p_node <> '{"field":"protected","op":"is_true"}'::jsonb THEN
          RAISE invalid_text_representation USING MESSAGE = 'invalid protected condition';
        END IF;
        "#,
    );
    assert_sql_contract(
        &engine,
        r#"
        v_result := v_operator <> 'OR';
        FOR v_item IN SELECT * FROM jsonb_array_elements(p_node->'conditions') LOOP
          v_compare_child := p_compare AND CASE WHEN v_operator = 'OR' THEN NOT v_result ELSE v_result END;
          v_child := public.rule_condition_node(p_message, v_item, v_compare_child, p_protected);
          IF v_compare_child THEN
            v_result := CASE WHEN v_operator = 'NOT' THEN NOT v_child ELSE v_child END;
          END IF;
        END LOOP;
        RETURN v_result;
        "#,
    );
    assert_sql_contract(
        &engine,
        r#"
        v_claim_id := NULL;
        v_acted := FALSE;
        IF p_side = 'server' AND NOT v_rule.is_transport_rule AND public.rls_caller_is_privileged()
           AND jsonb_array_length(v_rule.actions) > 0
           AND (NOT p_organize_only OR p_sweep_id IS NOT NULL) THEN
          INSERT INTO public.rule_applications (mailbox_id, message_id, received_at, rule_id, sweep_id)
          VALUES (p_mailbox_id, p_message_id, p_received_at, v_rule.id, p_sweep_id)
          ON CONFLICT DO NOTHING RETURNING id INTO v_claim_id;
          IF NOT FOUND THEN
            EXIT WHEN v_rule.stop_processing;
            CONTINUE;
          END IF;
        END IF;
        "#,
    );
    assert_sql_contract(
        &engine,
        r#"
        FOR v_action IN
          SELECT action FROM jsonb_array_elements(v_rule.actions) WITH ORDINALITY AS a(action, position)
          ORDER BY (action->>'type' IS DISTINCT FROM 'forward_to'), position
        LOOP
        "#,
    );
    assert_sql_contract(
        &engine,
        r#"
        IF v_claim_id IS NOT NULL THEN
          IF v_acted THEN
            UPDATE public.rules SET match_count = match_count + 1,
                                    last_matched_at = greatest(last_matched_at, now())
             WHERE mailbox_id = p_mailbox_id AND id = v_rule.id AND NOT is_transport_rule;
            IF NOT FOUND THEN
              RAISE no_data_found USING MESSAGE = 'acting rule no longer belongs to this mailbox';
            END IF;
            PERFORM public.rule_personal_changed(p_mailbox_id, NULL, 'rule.match', v_rule.id);
          ELSE
            DELETE FROM public.rule_applications WHERE id = v_claim_id AND mailbox_id = p_mailbox_id;
          END IF;
        END IF;
        "#,
    );
    assert_sql_contract(
        &engine,
        "IF v_discarded OR v_rule.stop_processing THEN EXIT; END IF;",
    );
    let claim_at = engine
        .find("INSERT INTO public.rule_applications")
        .expect("claim insert");
    let loop_at = engine
        .find("FOR v_action IN SELECT action FROM jsonb_array_elements")
        .expect("action loop");
    let settlement_at = engine
        .find("IF v_claim_id IS NOT NULL THEN IF v_acted THEN UPDATE public.rules")
        .expect("claim settlement");
    assert!(
        claim_at < loop_at && loop_at < settlement_at,
        "claim must gate the action loop and settle after actions"
    );

    let apply = normalize_sql(&read_repo("sql/reducers/rule_apply_action.sql"));
    assert_sql_contract(
        &apply,
        "IF p_organize_only AND v_type IN ('forward_to','redirect','bcc','append_footer','add_header') THEN RETURN FALSE; END IF;",
    );
    assert_sql_contract(
        &apply,
        "IF NOT rule_forwarding_address_valid(v_params->'address') THEN RAISE invalid_parameter_value USING MESSAGE = 'invalid forwarding recipient'; END IF;",
    );
    assert_sql_contract(
        &apply,
        "INSERT INTO outbound_queue (message_id, from_addr, rcpt_addrs, raw_ref, status, forward_unwrap_links) SELECT message_id,",
    );
    assert_sql_contract(
        &apply,
        "FROM messages WHERE id = p_message_id AND received_at = p_received_at AND mailbox_id = p_mailbox_id AND raw_ref ~ '[^[:space:]]';",
    );
    assert_sql_contract(
        &apply,
        "IF NOT FOUND THEN RAISE no_data_found USING MESSAGE = 'forwarding source message or raw data unavailable'; END IF;",
    );

    let deliver_raw = read_repo("sql/reducers/deliver_internal.sql");
    let deliver = normalize_sql(&deliver_raw);
    assert_sql_contract(
        &deliver,
        r#"
        SELECT * INTO v_vacation FROM vacation_settings
        WHERE mailbox_id = v_mailbox.id
          AND enabled = TRUE
          AND (start_date IS NULL OR start_date <= CURRENT_DATE)
          AND (end_date IS NULL OR end_date >= CURRENT_DATE);
        "#,
    );
    assert_sql_contract(
        &deliver,
        r#"
        IF v_vacation.mailbox_id IS NOT NULL
           AND v_folder_id IS DISTINCT FROM v_spam_tag_id
           AND NOT (p_spam_score IS NOT NULL AND p_spam_score >= v_spam_threshold)
           AND p_list_id IS NULL
           AND p_from_addr IS NOT NULL AND p_from_addr <> '' THEN
        "#,
    );
    assert_sql_contract(
        &deliver,
        r#"
        IF NOT EXISTS (
          SELECT 1 FROM vacation_replies
          WHERE sender_email = lower(p_from_addr)
            AND mailbox_id = v_mailbox.id
            AND replied_at > now() - interval '1 day'
        ) THEN
        "#,
    );
    assert_sql_contract(
        &deliver,
        r#"
        SELECT EXISTS(SELECT 1 FROM mailboxes WHERE email = lower(p_from_addr))
            OR EXISTS(SELECT 1 FROM domains WHERE lower(name) = v_domain AND is_local)
          INTO v_sender_is_internal;
        "#,
    );
    assert_sql_contract(
        &deliver,
        "IF v_vacation.only_contacts AND NOT v_sender_is_internal THEN v_send_reply := FALSE; END IF;",
    );
    assert_sql_contract(
        &deliver,
        r#"
        IF v_send_reply AND NOT v_sender_is_internal THEN
          IF v_vacation.external_audience = 'none' THEN
            v_send_reply := FALSE;
          ELSIF v_vacation.external_audience = 'contacts' THEN
            v_send_reply := EXISTS (
              SELECT 1
              FROM contacts c
              JOIN addressbooks ab ON ab.id = c.addressbook_id
              WHERE ab.mailbox_id = v_mailbox.id
                AND EXISTS (
                  SELECT 1 FROM jsonb_array_elements(c.emails) e
                  WHERE lower(e->>'address') = lower(p_from_addr)
                )
            );
          END IF;
        "#,
    );
    assert_sql_contract(
        &deliver,
        r#"
        IF v_sender_is_internal OR v_vacation.body_external IS NULL THEN
          v_reply_text := COALESCE(v_vacation.body_text, '');
          v_reply_html := COALESCE(v_vacation.body_html, v_vacation.body_text);
        ELSE
          v_reply_text := COALESCE(v_vacation.body_external, '');
          v_reply_html := COALESCE(v_vacation.body_external_html, v_vacation.body_external);
        END IF;
        "#,
    );
    assert_eq!(
        deliver.matches("PERFORM send(").count(),
        1,
        "vacation emits at most one outbound send call site"
    );
    let send_reply_at = deliver
        .find("IF v_send_reply THEN")
        .expect("send reply gate");
    let send_at = deliver.find("PERFORM send(").expect("vacation send");
    assert!(send_reply_at < send_at);
    assert_sql_contract(
        &deliver,
        r#"
        INSERT INTO vacation_replies (sender_email, mailbox_id, vacation_start, replied_at)
        VALUES (lower(p_from_addr), v_mailbox.id, COALESCE(v_vacation.start_date, CURRENT_DATE), now())
        ON CONFLICT (sender_email, mailbox_id, vacation_start) DO UPDATE SET replied_at = now();
        "#,
    );
    let rules_at = deliver
        .find("PERFORM apply_rules(v_message_id, now()::TIMESTAMPTZ, v_mailbox.id, 'server');")
        .expect("server rule step");
    assert!(
        rules_at
            < deliver
                .find("IF current_setting('app.skip_vacation'")
                .expect("vacation step")
    );

    let baseline = read_repo("sql/dbschema/V001__baseline.sql");
    let run_on_check =
        "CONSTRAINT rules_run_on_check CHECK ((run_on = ANY (ARRAY['server'::text, 'client'::text, 'both'::text])))";
    assert!(baseline.contains(run_on_check));
    assert_eq!(
        sql_string_literals(run_on_check),
        input::RUN_ON_VALUES.map(str::to_owned).to_vec(),
        "schema CHECK values drift from the Rust run_on vocabulary"
    );
    assert!(baseline.contains(
        "ADD CONSTRAINT rule_applications_mailbox_id_message_id_received_at_rule_id_key UNIQUE NULLS NOT DISTINCT (mailbox_id, message_id, received_at, rule_id, sweep_id);"
    ));

    let personal = normalize_sql(&read_repo("sql/reducers/rule_personal_crud.sql"));
    assert_sql_contract(
        &personal,
        r#"
        INSERT INTO public.rules(mailbox_id, name, enabled, priority, run_on, is_transport_rule,
                                 conditions, actions, stop_processing)
        VALUES (p_mailbox_id, p_name, p_enabled, p_priority, p_run_on, false,
                p_conditions, p_actions, p_stop)
        RETURNING id INTO v_id;
        "#,
    );
    assert_sql_contract(
        &personal,
        "v_effective_run_on := COALESCE(NULLIF(p_run_on, ''), v_existing.run_on);",
    );
    assert_sql_contract(
        &personal,
        "OR (v_effective_enabled AND v_existing.run_on = 'client' AND v_effective_run_on IN ('server', 'both')) THEN",
    );
    assert_sql_contract(&personal, "run_on = v_effective_run_on,");
    let create = normalize_sql(&read_repo("sql/reducers/rule_config_create.sql"));
    assert_sql_contract(&create, "COALESCE(NULLIF(p_run_on, ''), 'server')");
    let update = normalize_sql(&read_repo("sql/reducers/rule_config_update.sql"));
    assert_sql_contract(
        &update,
        "run_on = COALESCE(NULLIF(p_run_on, ''), r.run_on),",
    );
    let list = normalize_sql(setjoin_rules::sql::PERSONAL_LIST.sql);
    assert!(list.contains("run_on"), "personal list projects run_on");
    assert!(
        !list.contains("'client'") && !list.contains("run_on =") && !list.contains("run_on <>"),
        "personal list returns client-only rules instead of filtering them away"
    );
}
