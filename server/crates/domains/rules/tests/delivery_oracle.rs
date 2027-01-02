//! DB-free contract checks for A07 (#978) server-side rule delivery and the
//! merged V011 rule-audit metadata migration.
//!
//! These tests exercise the production `input::*` and `authority::*` APIs and
//! pin exact SQL/contract fragments in `sql/reducers/`, `sql/dbschema/` and
//! `protocols/smtp/`. DB-free route and audit-expectation checks live in
//! `bins/setjoind/tests/rules_offline.rs`; live HTTP/preview/audit coverage
//! runs through `rules_oracle`, and PostgreSQL 17 delivery, vacation, replay
//! and audit execution is tested by pgTAP.

use setjoin_edge_contract::generated::{RuleAction, RuleConditionProgram, RunOn};
use setjoin_rules::authority::{lookup_failed, Authority, DeniedOperation, MAIL_CONSOLE, PIPELINE};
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

fn balanced_brace_block(text: &str, open_at: usize) -> &str {
    assert_eq!(
        text.as_bytes().get(open_at),
        Some(&b'{'),
        "balanced block must start at an opening brace"
    );
    let mut depth = 0usize;
    for (offset, byte) in text[open_at..].bytes().enumerate() {
        match byte {
            b'{' => depth += 1,
            b'}' => {
                depth -= 1;
                if depth == 0 {
                    return &text[open_at..=open_at + offset];
                }
            }
            _ => {}
        }
    }
    panic!("unbalanced brace block");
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
    let wrapper_raw = read_repo("sql/reducers/deliver_internal.sql");
    let wrapper = normalize_sql(&wrapper_raw);
    assert!(
        wrapper.contains("RETURN public.mail_deliver_attributed("),
        "deliver_internal wrapper must delegate to public.mail_deliver_attributed"
    );
    let deliver_raw = read_repo("sql/reducers/mail_deliver_attributed.sql");
    let body = function_body(&deliver_raw, "mail_deliver_attributed_v3");
    let deliver = body
        .lines()
        .filter(|line| !line.trim_start().starts_with("--"))
        .flat_map(str::split_whitespace)
        .collect::<Vec<_>>()
        .join(" ");
    let lock = "PERFORM 1 FROM mailboxes WHERE id = v_mailbox.id FOR UPDATE;";
    let rules = normalize_sql(
        r#"
        IF current_setting('app.skip_rules', true) IS DISTINCT FROM 'true' THEN
          IF v_smtp AND NULLIF(current_setting('app.smtp_vacation_creates',true),'') IS NULL THEN
            v_transfer := NULLIF(current_setting('app.smtp_submission_transfer',true),'')::jsonb;
          END IF;
          IF v_transfer->'requires_binarymime'='true'::jsonb THEN
            PERFORM set_config('app.smtp_submission_transfer',(v_transfer || jsonb_build_object(
              'rule_target',jsonb_build_array(v_mailbox.id,v_message_id,v_received_at)))::text,true);
          END IF;
          v_discard_rule_id := public.apply_rules_result(
            v_message_id, v_received_at, v_mailbox.id, 'server', FALSE, NULL, NULL, NULL);
          IF v_transfer->'requires_binarymime'='true'::jsonb THEN
            PERFORM set_config('app.smtp_submission_transfer',v_transfer::text,true);
          END IF;
        END IF;
        "#,
    );
    assert_eq!(deliver.matches("apply_rules_result(").count(), 1);
    let insert = "INSERT INTO messages (";
    let vacation =
        "v_vacation := public.mail_vacation_reply(v_mailbox.id,p_reverse_path,p_message_id);";
    let lock_at = deliver.find(lock).expect("deliver_internal mailbox lock");
    let insert_at = deliver
        .find(insert)
        .expect("deliver_internal message insert");
    let rules_at = deliver
        .find(&rules)
        .expect("deliver_internal server rule step");
    let vacation_at = deliver
        .find(vacation)
        .expect("deliver_internal vacation step");
    assert!(
        lock_at < insert_at && insert_at < rules_at && rules_at < vacation_at,
        "delivery must lock the mailbox, store the message, apply server rules, then vacation"
    );
    assert!(!deliver_raw.contains("'client'"));

    let smtp_raw = read_repo("sql/reducers/smtp_inbound_deliver.sql");
    let smtp = normalize_sql(&smtp_raw);
    assert!(smtp.contains("delivery_evidence := public.deliver_internal_v3(p_params,p_envelope_to,NULL,p_envelope_from);"));
    assert!(smtp.contains("RETURN public.mail_deliver_attributed_v3(p_held_group, NULL,"));
    assert!(smtp.contains(
        "CASE WHEN p_params->'p_suppress_vacation'='false'::jsonb THEN p_reverse_path END"
    ));
    for signature in [
        "smtp_inbound_deliver_v2(jsonb,text,text)",
        "deliver_internal_v3(jsonb,text,bigint,text)",
    ] {
        assert!(smtp.contains(&format!(
            "REVOKE ALL ON FUNCTION public.{signature} FROM PUBLIC, setjoin_app, setjoin_owner;"
        )));
        assert!(smtp.contains(&format!(
            "GRANT EXECUTE ON FUNCTION public.{signature} TO setjoin_worker;"
        )));
    }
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
    let effective_rest = &smtp_lib[effective_at..];
    const ELSE_MARKER: &str = "let Some(flags) = &self.flags else {";
    let else_open = effective_rest
        .find(ELSE_MARKER)
        .map(|offset| offset + ELSE_MARKER.len() - 1)
        .expect("SMTP flags let-else");
    let else_block = balanced_brace_block(effective_rest, else_open);
    assert!(
        else_block.contains("features: self.features.clone(),"),
        "the no-flags fallback must use configured delivery features"
    );
    assert!(
        !else_block.contains("rules: true") && !else_block.contains("vacation: true"),
        "the no-flags fallback must not hardcode production rules/vacation features"
    );
    let flags_rest = &effective_rest[else_open + else_block.len()..];
    let effective_end = flags_rest
        .find("\n    pub fn ")
        .expect("SMTP effective() end");
    let branch = &flags_rest[..effective_end];
    assert!(
        branch.contains("rules: true,"),
        "production SMTP flags branch must keep rules enabled"
    );
    assert!(
        branch.contains("vacation: true,"),
        "production SMTP flags branch must keep vacation enabled"
    );
    assert!(
        branch.contains("journaling: on(\"feature.journaling\")"),
        "SMTP flags branch boundary"
    );
    let delivery_rs = read_repo("server/crates/protocols/smtp/src/delivery.rs");
    assert!(delivery_rs.contains("smtp_inbound_deliver_v2($1::jsonb,$2,$3)"));
    assert!(delivery_rs.contains("suppress_vacation(data)"));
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
        "INSERT INTO outbound_queue (message_id, from_addr, rcpt_addrs, raw_ref, status, forward_unwrap_links, requires_binarymime)",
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

fn assert_sql_contract(sql: &str, fragment: &str) {
    let expected = normalize_sql(fragment);
    assert!(
        sql.contains(&expected),
        "missing SQL contract fragment: {expected}"
    );
}

#[test]
fn client_only_run_on_classification_uses_production_input_helpers() {
    assert_eq!(input::DEFAULT_RUN_ON, "server");
    assert_eq!(input::DEFAULT_RUN_ON, input::run_on(&RunOn::Server));
    assert_eq!(input::RUN_ON_VALUES, ["server", "client", "both"]);
    // `input::run_on_or_default` is crate-private; the in-crate
    // `run_on_preserves_every_value_and_defaults_only_when_omitted` test pins it.
    for (value, persisted, server, client) in [
        (RunOn::Server, "server", true, false),
        (RunOn::Client, "client", false, true),
        (RunOn::Both, "both", true, true),
    ] {
        assert_eq!(input::run_on(&value), persisted);
        assert!(input::RUN_ON_VALUES.contains(&persisted));
        assert_eq!(
            input::server_executes(&value),
            server,
            "server execution for {value:?}"
        );
        assert_eq!(
            input::client_executes(&value),
            client,
            "client execution for {value:?}"
        );
    }
}

#[test]
fn personal_program_validation_uses_production_input_api() {
    let actions = input::ACTION_TYPES.into_iter().collect::<BTreeSet<_>>();
    assert_eq!(actions.len(), input::ACTION_TYPES.len());
    assert_eq!(actions.len(), 13);
    assert!(actions.contains("forward_to"));
    assert!(
        !actions.contains("reply"),
        "personal rules have no reply action"
    );
    let forbidden = input::PERSONAL_FORBIDDEN_ACTIONS
        .into_iter()
        .collect::<BTreeSet<_>>();
    assert_eq!(forbidden.len(), input::PERSONAL_FORBIDDEN_ACTIONS.len());
    assert!(forbidden.is_subset(&actions));

    let action = |name: &str| RuleAction {
        r#type: name.to_owned(),
        params: match name {
            "move_to" => Some(BTreeMap::from([("folder".to_owned(), "Inbox".to_owned())])),
            "forward_to" | "redirect" | "bcc" => Some(BTreeMap::from([(
                "address".to_owned(),
                "target@example.test".to_owned(),
            )])),
            "add_header" => Some(BTreeMap::from([(
                "value".to_owned(),
                "synthetic".to_owned(),
            )])),
            "append_footer" => Some(BTreeMap::from([(
                "text".to_owned(),
                "synthetic footer".to_owned(),
            )])),
            _ => None,
        },
    };
    for name in input::PERSONAL_FORBIDDEN_ACTIONS {
        let actions = vec![action(name)];
        assert_eq!(
            input::validate_programs(None, Some(&actions), true),
            Err("send-time action is not allowed on personal rules (organize-only)"),
            "personal rule must reject {name}"
        );
        assert!(
            input::validate_programs(None, Some(&actions), false).is_ok(),
            "admin rule must accept {name}"
        );
    }
    let organize = vec![action("move_to")];
    assert!(input::validate_programs(None, Some(&organize), true).is_ok());
    let unknown = vec![action("reply")];
    assert_eq!(
        input::validate_programs(None, Some(&unknown), false),
        Err("unknown rule action type")
    );
    assert_eq!(
        input::validate_programs(None, Some(&unknown), true),
        Err("unknown rule action type")
    );

    let protected_exception: RuleConditionProgram = serde_json::from_value(serde_json::json!({
        "operator": "NOT",
        "conditions": [{"field": "protected", "op": "is_true"}]
    }))
    .expect("protected exception program");
    assert!(input::validate_programs(Some(&protected_exception), None, true).is_ok());
    assert_eq!(
        input::validate_programs(Some(&protected_exception), None, false),
        Err("invalid protected condition")
    );
    let protected_operand: RuleConditionProgram = serde_json::from_value(serde_json::json!({
        "field": "protected", "op": "is_true", "value": false
    }))
    .expect("protected operand program");
    assert_eq!(
        input::validate_programs(Some(&protected_operand), None, true),
        Err("invalid protected condition")
    );
    let exception_program: RuleConditionProgram = serde_json::from_value(serde_json::json!({
        "operator": "AND",
        "conditions": [
            {"field": "subject", "op": "contains", "value": "X"},
            {"operator": "NOT", "conditions": [
                {"field": "body", "op": "contains", "value": "Y"}
            ]}
        ]
    }))
    .expect("exception program");
    assert!(input::validate_programs(Some(&exception_program), None, true).is_ok());

    let fields = input::CONDITION_FIELDS.into_iter().collect::<BTreeSet<_>>();
    assert_eq!(fields.len(), input::CONDITION_FIELDS.len());
    let operators = input::TEXT_OPERATORS
        .into_iter()
        .chain(input::NON_TEXT_OPERATORS)
        .collect::<BTreeSet<_>>();
    assert_eq!(
        operators.len(),
        input::TEXT_OPERATORS.len() + input::NON_TEXT_OPERATORS.len()
    );

    assert!(input::validate_name(Some("  "), true).is_ok());
    assert!(input::validate_name(Some(""), true).is_err());
    assert_eq!(
        input::validate_name(Some(&"a".repeat(201)), true),
        Err("name is too long")
    );
    assert!(input::validate_personal_program_size(16 << 10, 16 << 10).is_ok());
    assert!(input::validate_personal_program_size((16 << 10) + 1, 0).is_err());
    assert!(input::validate_personal_program_size(0, (16 << 10) + 1).is_err());
}

#[test]
fn denied_operation_metadata_is_exhaustive_and_content_free_via_production_api() {
    let expected = [
        (DeniedOperation::RuleList, ("rule", "list")),
        (DeniedOperation::RuleCreate, ("rule", "create")),
        (
            DeniedOperation::RuleForwardingCreate,
            ("rule", "forwarding_create"),
        ),
        (DeniedOperation::RuleInstantiate, ("rule", "instantiate")),
        (DeniedOperation::RuleRead, ("rule", "read")),
        (DeniedOperation::RuleUpdate, ("rule", "update")),
        (DeniedOperation::RuleDelete, ("rule", "delete")),
        (
            DeniedOperation::RuleForwardingUpdate,
            ("rule", "forwarding_update"),
        ),
        (DeniedOperation::RuleTemplateList, ("rule_template", "list")),
        (
            DeniedOperation::RuleTemplateCreate,
            ("rule_template", "create"),
        ),
        (DeniedOperation::RuleTemplateRead, ("rule_template", "read")),
        (
            DeniedOperation::RuleTemplateUpdate,
            ("rule_template", "update"),
        ),
        (
            DeniedOperation::RuleTemplateDelete,
            ("rule_template", "delete"),
        ),
        (
            DeniedOperation::RuleTemplateResolve,
            ("rule_template", "resolve"),
        ),
        (
            DeniedOperation::RuleTemplateVisibilityRead,
            ("rule_template", "visibility_read"),
        ),
        (
            DeniedOperation::RuleTemplateVisibilitySet,
            ("rule_template", "visibility_set"),
        ),
        (
            DeniedOperation::TransportReplay,
            ("transport_policy", "replay"),
        ),
        (DeniedOperation::DlpReplay, ("dlp_policy", "replay")),
        (DeniedOperation::Unknown, ("console", "unknown")),
    ];
    assert_eq!(DeniedOperation::ALL.len(), expected.len());
    let mut metadata = BTreeSet::new();
    for (operation, expected_metadata) in expected {
        assert_eq!(operation.metadata(), expected_metadata);
        for label in [operation.metadata().0, operation.metadata().1] {
            assert!(!label.is_empty());
            assert!(
                label
                    .bytes()
                    .all(|byte| byte.is_ascii_lowercase() || byte == b'_'),
                "denied metadata label {label:?} must stay content-free"
            );
        }
        assert!(
            metadata.insert(operation.metadata()),
            "duplicate denied metadata for {operation:?}"
        );
    }
    assert_eq!(metadata.len(), DeniedOperation::ALL.len());
    assert_eq!(
        DeniedOperation::ALL.map(DeniedOperation::metadata),
        expected.map(|(_, metadata)| metadata)
    );

    let authority = Authority {
        permissions: vec!["mail.pipeline".to_owned()],
        domain: None,
    };
    assert!(authority.allows(&PIPELINE));
    assert_eq!(authority.first_matching(&["domains.read"]), None);
    assert!(!authority.allows(&["domains.read"]));
    let failed = lookup_failed();
    assert!(!failed.allows(&MAIL_CONSOLE));
    assert!(!failed.allows(&PIPELINE));
    assert_eq!(failed.domain, None);
}

#[test]
fn a07_personal_match_audit_and_duplicate_claim_sql_contracts() {
    let engine = normalize_sql(&read_repo("sql/reducers/rule_engine_or.sql"));
    assert_eq!(
        engine
            .matches("PERFORM public.rule_personal_changed(")
            .count(),
        1,
        "server rule matching writes one content-free match audit call"
    );
    assert_sql_contract(
        &engine,
        "PERFORM public.rule_personal_changed(p_mailbox_id, NULL, 'rule.match', v_rule.id);",
    );
    assert!(
        !engine.contains("audit_write("),
        "match attribution must not write admin audit rows"
    );
    assert_eq!(
        engine
            .matches("INSERT INTO public.rule_applications")
            .count(),
        1,
        "server delivery has one replay claim insert"
    );
    assert_sql_contract(
        &engine,
        r#"
        INSERT INTO public.rule_applications (mailbox_id, message_id, received_at, rule_id, sweep_id)
        VALUES (p_mailbox_id, p_message_id, p_received_at, v_rule.id, p_sweep_id)
        ON CONFLICT DO NOTHING RETURNING id INTO v_claim_id;
        IF NOT FOUND THEN
          EXIT WHEN v_rule.stop_processing;
          CONTINUE;
        END IF;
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
    let conflict_at = engine
        .find("ON CONFLICT DO NOTHING RETURNING id INTO v_claim_id;")
        .expect("duplicate claim branch");
    let action_loop_at = engine
        .find("FOR v_action IN SELECT action FROM jsonb_array_elements")
        .expect("action loop");
    let audit_at = engine
        .find("PERFORM public.rule_personal_changed(p_mailbox_id, NULL, 'rule.match', v_rule.id);")
        .expect("match audit call");
    let unacted_release_at = engine
        .find("DELETE FROM public.rule_applications WHERE id = v_claim_id AND mailbox_id = p_mailbox_id;")
        .expect("unacted claim release");
    assert!(
        conflict_at < action_loop_at && action_loop_at < audit_at && audit_at < unacted_release_at,
        "a duplicate claim must skip actions and write no audit row; an unacted claim is released"
    );

    let crud_raw = read_repo("sql/reducers/rule_personal_crud.sql");
    let crud = normalize_sql(&crud_raw);
    let changed = normalize_sql(&function_body(&crud_raw, "rule_personal_changed"));
    assert_sql_contract(
        &changed,
        r#"
        INSERT INTO public.mailbox_audit_log(mailbox_id, actor_user_id, action, message_id, details)
        VALUES (p_mailbox_id, p_actor_user_id, p_action, NULL, jsonb_build_object('rule_id', p_rule_id));
        "#,
    );
    assert_sql_contract(
        &changed,
        "PERFORM public.bump_entity_state(p_mailbox_id, 'Rule');",
    );
    assert_sql_contract(
        &changed,
        "PERFORM public.emit_wakeup_bell('sync', 'mailbox:' || p_mailbox_id || ':0:Rule');",
    );
    for forbidden in [
        "p_name",
        "p_conditions",
        "p_actions",
        "conditions",
        "actions",
        "stop_processing",
        "@",
        "body",
        "subject",
        "rule.match",
    ] {
        assert!(
            !changed.contains(forbidden),
            "rule_personal_changed must not project {forbidden}"
        );
    }
    assert_sql_contract(
        &crud,
        "PERFORM public.rule_personal_changed(p_mailbox_id, p_actor_user_id, 'rule.create', v_id);",
    );
    assert_sql_contract(
        &crud,
        "PERFORM public.rule_personal_changed(p_mailbox_id, p_actor_user_id, 'rule.update', p_id);",
    );
    assert_sql_contract(
        &crud,
        "PERFORM public.rule_personal_changed(p_mailbox_id, p_actor_user_id, 'rule.delete', p_id);",
    );
    let baseline = normalize_sql(&read_repo("sql/dbschema/V001__baseline.sql"));
    assert_sql_contract(
        &baseline,
        "ADD CONSTRAINT rule_applications_mailbox_id_message_id_received_at_rule_id_key UNIQUE NULLS NOT DISTINCT (mailbox_id, message_id, received_at, rule_id, sweep_id);",
    );
}

#[test]
fn a07_delivery_vacation_and_apply_sql_contracts() {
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
        "INSERT INTO outbound_queue (message_id, from_addr, rcpt_addrs, raw_ref, status, forward_unwrap_links, requires_binarymime) SELECT message_id,",
    );
    assert_sql_contract(
        &apply,
        "FROM messages WHERE id = p_message_id AND received_at = p_received_at AND mailbox_id = p_mailbox_id AND raw_ref ~ '[^[:space:]]';",
    );
    assert_sql_contract(
        &apply,
        "IF NOT FOUND THEN RAISE no_data_found USING MESSAGE = 'forwarding source message or raw data unavailable'; END IF;",
    );

    let wrapper_raw = read_repo("sql/reducers/deliver_internal.sql");
    let wrapper = normalize_sql(&wrapper_raw);
    assert!(
        wrapper.contains("RETURN public.mail_deliver_attributed("),
        "deliver_internal wrapper must delegate to public.mail_deliver_attributed"
    );
    let deliver_raw = read_repo("sql/reducers/mail_deliver_attributed.sql");
    let deliver = normalize_sql(&deliver_raw);
    assert_sql_contract(
        &deliver,
        r#"
        IF current_setting('app.skip_vacation', true) IS DISTINCT FROM 'true'
           AND NULLIF(p_reverse_path, '') IS NOT NULL AND p_list_id IS NULL
           AND v_discard_rule_id IS NULL AND v_folder_id IS DISTINCT FROM v_spam_tag_id
           AND (p_spam_score IS NULL OR p_spam_score < v_spam_threshold)
           AND NOT EXISTS (
             SELECT 1 FROM public.message_tags mt JOIN public.tags t ON t.id=mt.tag_id
             WHERE t.mailbox_id=v_mailbox.id AND t.name IN ('Spam','Quarantined')
               AND mt.message_id=v_message_id AND mt.received_at=v_received_at
           ) THEN
          v_vacation := public.mail_vacation_reply(v_mailbox.id,p_reverse_path,p_message_id);
        END IF;
        "#,
    );
    let rules_at = deliver
        .find("v_discard_rule_id := public.apply_rules_result(")
        .expect("server rule step");
    assert!(
        rules_at
            < deliver
                .find("IF current_setting('app.skip_vacation'")
                .expect("vacation step")
    );
    assert_eq!(deliver.matches("public.mail_vacation_reply(").count(), 1);
    assert!(deliver.contains("p_reverse_path => p_reverse_path"));

    let vacation = normalize_sql(&read_repo("sql/reducers/mail_vacation_reply.sql"));
    assert!(!vacation.contains("p_from_addr") && !vacation.contains("p_sender_addr"));
    assert_sql_contract(
        &vacation,
        r#"
        SELECT * INTO v_vacation FROM public.vacation_settings v
         WHERE v.mailbox_id=p_mailbox_id AND v.enabled
           AND (v.start_date IS NULL OR v.start_date<=CURRENT_DATE)
           AND (v.end_date IS NULL OR v.end_date>=CURRENT_DATE)
         FOR SHARE;
        IF NOT FOUND OR EXISTS (
          SELECT 1 FROM public.vacation_replies r
           WHERE r.mailbox_id=p_mailbox_id AND r.sender_email=lower(p_reverse_path)
             AND r.replied_at>now()-interval '24 hours'
        ) THEN
          RETURN NULL;
        END IF;
        "#,
    );
    assert_sql_contract(
        &vacation,
        r#"
        v_internal := EXISTS (SELECT 1 FROM public.domains d
          WHERE d.is_local AND lower(d.name)=lower(split_part(p_reverse_path,'@',2)));
        IF NOT v_internal THEN
          IF v_vacation.only_contacts OR v_vacation.external_audience='none'
             OR (v_vacation.external_audience='contacts' AND NOT EXISTS (
               SELECT 1 FROM public.contacts c
                 JOIN public.addressbooks ab ON ab.id=c.addressbook_id
                 CROSS JOIN LATERAL jsonb_array_elements(c.emails) e
               WHERE ab.mailbox_id=p_mailbox_id AND lower(e->>'address')=lower(p_reverse_path)
             )) THEN
            RETURN NULL;
          END IF;
        END IF;
        "#,
    );
    assert_sql_contract(
        &vacation,
        r#"
        IF v_internal OR (v_vacation.body_external IS NULL AND v_vacation.body_external_html IS NULL) THEN
          v_text := v_vacation.body_text;
          v_html := v_vacation.body_html;
        ELSE
          v_text := COALESCE(v_vacation.body_external,'');
          v_html := v_vacation.body_external_html;
        END IF;
        "#,
    );
    assert_eq!(
        vacation.matches("public.send(").count(),
        1,
        "one vacation dispatch site"
    );
    let lock = vacation.find("FOR UPDATE;").expect("recipient lock");
    let window = vacation
        .find("FROM public.vacation_replies")
        .expect("rolling window");
    let audience = vacation
        .find("IF NOT v_internal THEN")
        .expect("external gate");
    let claim = vacation
        .find("INSERT INTO public.vacation_replies")
        .expect("reply claim");
    let send = vacation.find("v_sent := public.send(").expect("reply send");
    assert!(lock < window && window < audience && audience < claim && claim < send);
    assert_sql_contract(
        &vacation,
        r#"
        INSERT INTO public.vacation_replies AS r (sender_email,mailbox_id,vacation_start,replied_at)
        VALUES (lower(p_reverse_path),p_mailbox_id,COALESCE(v_vacation.start_date,CURRENT_DATE),now())
        ON CONFLICT (sender_email,mailbox_id,vacation_start) DO UPDATE SET replied_at=EXCLUDED.replied_at
         WHERE r.mailbox_id=p_mailbox_id AND r.replied_at<=EXCLUDED.replied_at-interval '24 hours';
        IF NOT FOUND THEN
          RETURN NULL;
        END IF;
        v_sent := public.send(NULL,p_mailbox_id,v_raw,v_id,v_from,
          jsonb_build_array(jsonb_build_object('email',p_reverse_path)),'[]','[]',
          v_subject,v_parent,'',v_text,v_html,octet_length(v_raw),false,NULL);
        "#,
    );
    assert!(vacation.contains("Auto-Submitted: auto-replied"));
    assert!(!vacation.contains("internal://"));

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
