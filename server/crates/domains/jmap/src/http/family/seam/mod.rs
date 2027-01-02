//! The only database and identity seam family handlers get (#369-#377).
//!
//! [`Cx`] and [`Scope`] keep their fields private to
//! this module tree, and family files are not inside it. Scoped SQL is one
//! reducer call in an [`Sql`] that only `read_sql!`/`write_sql!` (and
//! `set_sql!`'s `SetSql`) make from a source literal, checked again by
//! `call::owner_bound`; family code can never hand the seam a runtime-built
//! string, so the literals the source guards see are every statement. The seam binds
//! `$1` from a [`Scope`] that only [`resolve`] (Go `parseAccountID`) creates,
//! `$2` from the verified actor (the session user) and, on a write, `$3` from
//! the operation; family params follow and never take those places. A Go
//! statement that is not one reducer call is a reviewed [`ScopedQuery`]
//! variant; the delegate RSVP builds its manager scope only from a grant the
//! caller holds and never hands it out; iMIP egress is one gated hop into
//! `crate::http::imip`. Worker (BYPASSRLS) statements are a closed table in
//! `call.rs`: family code passes a variant and its non-identity params, never
//! SQL, and `$1` is the verified user. The registered method, never family
//! code, selects the reducer-error projection ([`CALENDAR_A3_METHODS`]).
//! `tests::family_files_use_only_the_seam` and
//! `call::db::actor_arguments_are_seam_bound` enforce the rest.
use crate::ports::JmapScope;
use setjoin_contracts::go_time;
pub(super) use setjoin_contracts::{
    command::request_digest_v1,
    ids::{parse_nonzero_uuid, parse_uuid},
};
pub(super) use setjoin_http_wire::{
    input::{parse_json, Fields, Object},
    json_string,
};

use super::Method;

/// Resolve a source application independently of the enclosing family gate.
pub(super) async fn app_entitled(cx: &Cx<'_>, app: &str) -> bool {
    actor_entitled(&cx.tx_factory, cx.primary, app).await
}

pub(in crate::http) async fn actor_entitled(
    tx: &setjoin_authz::principals::TxFactory,
    primary: &JmapScope,
    app: &str,
) -> bool {
    let user = primary.actor().get();
    tx.run_public_read_contract(&crate::sql::SEAM_APP_ENTITLED, &[&user, &app])
        .await
        .ok()
        .and_then(|rows| rows.first().and_then(|row| row.try_get::<_, bool>(0).ok()))
        == Some(true)
}

/// Validate and normalize an RFC 3339 timestamp while preserving its numeric offset.
pub(crate) fn parse_rfc3339(raw: &str) -> Option<String> {
    let (dt, offset, _) = go_time::parse_rfc3339_jiff(raw)?;
    let secs = offset.seconds();
    let sign = if secs < 0 { '-' } else { '+' };
    let abs = secs.abs();
    Some(format!(
        "{dt}{sign}{:02}:{:02}",
        abs / 3600,
        (abs % 3600) / 60
    ))
}

/// The shared parser validates with rfc3339::parse_strict before converting
/// the supplied offset. Refuse unsupported dates and sub-microsecond values
/// before comparing instants at the PostgreSQL timestamp resolution.
pub(super) fn availability_micros(raw: &str) -> Option<i64> {
    let (local, _, instant) = go_time::parse_rfc3339_jiff(raw)?;
    if local.year() < 1
        || instant.to_zoned(jiff::tz::TimeZone::UTC).year() < 1
        || instant.subsec_nanosecond() % 1_000 != 0
    {
        return None;
    }
    Some(instant.as_microsecond())
}

/// Family statements always name a catalog entry. The tests resolve each
/// name back to SQL and verify the actor and operation guards.
macro_rules! read_sql {
    ($id:ident) => {
        $crate::http::family::seam::Sql::from_seam_macro($crate::sql::$id.sql)
    };
}

macro_rules! write_sql {
    ($id:ident) => {
        $crate::http::family::seam::Sql::from_seam_macro($crate::sql::$id.sql)
    };
}

macro_rules! set_sql {
    ("jmap_task") => {
        $crate::http::family::seam::SetSql::new(
            $crate::sql::FAMILY_JMAP_TASK_SET_CREATE.sql,
            $crate::sql::FAMILY_JMAP_TASK_SET_UPDATE.sql,
            $crate::sql::FAMILY_JMAP_TASK_SET_DESTROY.sql,
        )
    };
    ("jmap_contact_group") => {
        $crate::http::family::seam::SetSql::new(
            $crate::sql::FAMILY_JMAP_CONTACT_GROUP_SET_CREATE.sql,
            $crate::sql::FAMILY_JMAP_CONTACT_GROUP_SET_UPDATE.sql,
            $crate::sql::FAMILY_JMAP_CONTACT_GROUP_SET_DESTROY.sql,
        )
    };
    ("jmap_contact") => {
        $crate::http::family::seam::SetSql::new(
            $crate::sql::FAMILY_JMAP_CONTACT_SET_CREATE.sql,
            $crate::sql::FAMILY_JMAP_CONTACT_SET_UPDATE.sql,
            $crate::sql::FAMILY_JMAP_CONTACT_SET_DESTROY.sql,
        )
    };
    ("jmap_addressbook") => {
        $crate::http::family::seam::SetSql::new(
            $crate::sql::FAMILY_JMAP_ADDRESSBOOK_SET_CREATE.sql,
            $crate::sql::FAMILY_JMAP_ADDRESSBOOK_SET_UPDATE.sql,
            $crate::sql::FAMILY_JMAP_ADDRESSBOOK_SET_DESTROY.sql,
        )
    };
}

pub(crate) use read_sql;
pub(crate) use set_sql;
pub(crate) use write_sql;

mod account;
mod call;
#[cfg(test)]
mod literals;

pub(super) use crate::http::set::add_not_destroyed;
pub(in crate::http) use account::app_allowed;
pub(crate) use account::resolve;
pub(crate) use call::{
    event_batch, not_found, parse_id_list, query, read, rsvp_on_behalf, send_imip, set_batch,
    since_state, worker_read, worker_write, write, EventStatements, ScopedQuery, SetSql, Sql,
    WorkerRead, WorkerWrite,
};

/// Pure iCalendar helpers (Go `caldav`) family files may call. `load_location`
/// reads only TZif files under the zoneinfo roots and refuses `..` and
/// absolute names (calendar-format lib.rs:478).
pub(crate) mod ics {
    pub(crate) use setjoin_calendar_format::{
        events_to_json, load_location, parse_component, split_components, Event, Zone,
    };
}
pub(crate) use setjoin_pg::{Param, Type};

/// The user-keyed worker methods without `parseAccountID` (task_lists.go:16-18).
pub(crate) const WORKER_TASK_METHODS: &[&str] = &[
    "TaskAssigned/get",
    "TaskAssigned/setStatus",
    "TaskList/get",
    "TaskList/set",
    "TaskList/taskSet",
    "TaskList/tasks",
    "TaskListMember/set",
];

/// Go handlers whose reducer errors go through `calendarA3Error`
/// (calendar_a3.go:30: BZ001 is `forbidden "not authorized for this
/// calendar"`); every other method uses `mapReducerErr`. The seam selects the
/// projection from this table by method; sorted and drift-tested against the shared method table.
pub(crate) const CALENDAR_A3_METHODS: &[&str] = &[
    "Calendar/delegateList",
    "Calendar/getShared",
    "Calendar/shareGet",
    "Calendar/shareSet",
    "CalendarEvent/counter",
    "CalendarEvent/getShared",
    "CalendarEvent/resourceList",
    "CalendarEvent/sendUpdate",
    "CalendarEvent/setOccurrence",
];

/// Every Go `h.workerPool` family handler (task_lists.go, calendar_a3.go:197).
/// Changing this list or the statement table requires a Fable plan review.
pub(crate) const WORKER_METHODS: &[&str] = &[
    "Calendar/delegateList",
    "TaskAssigned/get",
    "TaskAssigned/setStatus",
    "TaskList/get",
    "TaskList/set",
    "TaskList/taskSet",
    "TaskList/tasks",
    "TaskListMember/set",
];

/// Everything a handler may use; built only from the verified request.
pub(crate) struct Cx<'a> {
    tx_factory: setjoin_authz::principals::TxFactory,
    services: Option<&'a crate::http::JmapServices>,
    calendar: Option<&'a dyn crate::ports::CalendarEgress>,
    primary: &'a JmapScope,
    user: i64,
    mailbox: i64,
    method: &'static Method,
    args: &'a str,
    /// Go `user.Email`: the verified token's email claim ("" until attached).
    email: &'a str,
    /// iMIP messages this method call (this `Cx`) has handed to egress (`imip::MAX_MESSAGES_PER_REQUEST`).
    egress: std::sync::atomic::AtomicUsize,
}

impl<'a> Cx<'a> {
    pub(in crate::http) fn new(
        tx_factory: setjoin_authz::principals::TxFactory,
        services: Option<&'a crate::http::JmapServices>,
        primary: &'a JmapScope,
        user: i64,
        mailbox: i64,
        method: &'static Method,
        args: &'a str,
    ) -> Self {
        Self {
            tx_factory,
            services,
            calendar: None,
            primary,
            user,
            mailbox,
            method,
            args,
            email: "",
            egress: std::sync::atomic::AtomicUsize::new(0),
        }
    }

    pub(in crate::http) fn with_calendar(
        mut self,
        calendar: &'a dyn crate::ports::CalendarEgress,
    ) -> Self {
        self.calendar = Some(calendar);
        self
    }

    /// Attach the verified token email. The shared dispatcher is the only caller. Family
    /// code holds `&Cx` (not `Clone`) and the guard forbids `with_email`.
    pub(in crate::http) fn with_email(mut self, email: &'a str) -> Self {
        self.email = email;
        self
    }

    /// The call's arguments exactly as sent.
    pub(crate) fn args(&self) -> &'a str {
        self.args
    }

    pub(crate) fn method(&self) -> &'static Method {
        self.method
    }

    /// Go `user.Email`: the verified token claim ("" when absent, Go's zero value).
    pub(crate) fn email(&self) -> &'a str {
        self.email
    }

    /// Only Calendar constructs MIME. The method and actor are checked by send_imip.
    pub(crate) fn prepare_imip(
        &self,
        payload: &str,
        counter: bool,
    ) -> Option<crate::http::imip::Imip> {
        self.calendar?.prepare(payload, counter)
    }

    pub(in crate::http::family) async fn app_allowed(&self) -> bool {
        app_allowed(&self.tx_factory, self.primary, self.method.app).await
    }
}

/// The account a call runs against; only [`resolve`] creates one.
pub(crate) struct Scope {
    mailbox: i64,
    auth: JmapScope,
    delegated: bool,
    principal: Option<setjoin_authz::principals::MailboxPrincipal>,
}

impl Scope {
    pub(crate) fn id(&self) -> i64 {
        self.mailbox
    }

    pub(crate) fn delegated(&self) -> bool {
        self.delegated
    }

    pub(super) fn principal(
        &self,
    ) -> Result<&setjoin_authz::principals::MailboxPrincipal, setjoin_pg::StatementFailure> {
        self.principal
            .as_ref()
            .ok_or_else(|| setjoin_pg::StatementFailure {
                sqlstate: None,
                hint: None,
                message: "MailboxPrincipal unavailable".into(),
            })
    }
}

#[cfg(test)]
mod tests {
    use std::collections::BTreeSet;

    use regex::Regex;

    use super::literals;
    use super::{CALENDAR_A3_METHODS, WORKER_METHODS, WORKER_TASK_METHODS};

    const METHOD_METADATA: &str =
        include_str!("../../../../../../../bins/setjoind/data/jmap_methods.tsv");

    /// Substrings no scanned file may contain once its exact exceptions are removed.
    const FORBIDDEN: &[&str] = &[
        "setjoin_pg",
        "setjoin_db",
        "tokio_postgres",
        "JmapScope",
        "from_authenticated",
        "Pool",
        "request_tx",
        "setjoin_conformance",
        "read_scoped",
        "read_user_scoped",
        "protocol_",
        "JmapServices",
        "JmapCommands",
        ".exec",
        ".services",
        ".worker",
        "SetSql",
        "from_seam_macro",
        "unsafe",
        "include!",
        "include_str!",
        "include_bytes!",
        "#[path",
        "#[link",
        "extern crate",
        "env!(",
        "asm!(",
        "::std::",
        "std::env",
        "std::fs",
        "std::process",
        "std::net",
        "std::os",
        "std::io",
        "std::ffi",
        "tokio::",
        "Command::new",
        "Cx::new",
        "super::super",
        "with_email",
        "with_calendar",
        ".calendar",
        "concat!",
        "macro_rules!",
        "stringify!",
        "leak(",
    ];
    /// `crate::` may only continue with these.
    const CRATE_PATHS: &[&str] = &["http::family", "problem::", "guests_input::"];
    /// Allowed `use` path prefixes (whole segments).
    const USE_PREFIXES: &[&str] = &[
        "std::collections",
        "std::fmt",
        "std::future",
        "std::pin",
        "std::cmp",
        "std::str",
        "std::iter",
        "std::borrow",
        "std::convert",
        "std::ops",
        "std::sync::Arc",
        "std::sync::OnceLock",
        "serde",
        "serde_json",
        "base64",
        "sha2",
        "jiff",
        "regex",
        "super",
        "self",
        "crate::http::family",
        "crate::problem",
        "crate::guests_input",
    ];
    const WORKER_TOKENS: &[&str] = &["worker_read", "worker_write", "WorkerRead", "WorkerWrite"];
    const WORKER_FILES: &[&str] = &["calendar_delegate.rs", "task_list.rs"];
    /// The files whose methods own a `ScopedQuery` variant (#369, #371, #376).
    const SCOPED_QUERY_FILES: &[&str] = &["calendar.rs", "calendar_event.rs", "vendor_mail.rs"];
    /// Event mutations, delegate RSVP and iMIP egress: CalendarEvent/* only (#369).
    const CALENDAR_EVENT_TOKENS: &[&str] = &[
        "event_batch",
        "EventStatements",
        "rsvp_on_behalf",
        "send_imip",
        "prepare_imip",
        "Imip",
    ];

    // The reviewed core files next to the stubs.
    use literals::CORE_FILES;
    /// Narrow, exact exceptions for the core files, valid anywhere in the file (re-exports and types).
    const MOD_EXCEPTIONS: &[&str] = &[
        "pub(crate) use crate::http::get::parse_id;",
        "pub(crate) use seam::Cx;",
        "crate::http::reply::compact_json",
        "crate::http::ws_request::metadata",
    ];
    /// Exceptions valid only inside the core file's `#[cfg(test)] mod tests { .. }`
    /// (#427): constructing an executor, an auth context or a `Cx` is test harness
    /// use there and a tenant-isolation hole anywhere else in the file.
    const MOD_TEST_ONLY_EXCEPTIONS: &[&str] = &[
        "use setjoin_contracts::ids::{ActorId, Generation, MailboxId};",
        "use crate::ports::JmapScope;",
        "include_str!(",
        "std::fs::read_dir",
        "std::fs::read_to_string",
        "env!(\"CARGO_MANIFEST_DIR\")",
        "#[tokio::test]",
        "setjoin_conformance::harness::request_tx(",
        "JmapScope::for_mailbox(",
        "Cx::new(",
    ];
    const REDUCER_ERROR_EXCEPTIONS: &[&str] = &[
        "use setjoin_pg::StatementFailure;",
        "use Class::{",
        "include_str!(",
    ];

    fn exceptions(name: &str) -> &'static [&'static str] {
        match name {
            "mod.rs" => MOD_EXCEPTIONS,
            "reducer_error.rs" => REDUCER_ERROR_EXCEPTIONS,
            _ => &[],
        }
    }

    /// Removes the test-only exceptions from the tokens of the first
    /// `#[cfg(test)] mod tests { .. }` block (brace-matched) and from nowhere else.
    fn strip_test_only(tokens: Vec<literals::Token>) -> Vec<literals::Token> {
        let head = literals::tokens("#[cfg(test)] mod tests {").expect("head lexes");
        let Some(start) = (0..tokens.len()).find(|at| tokens[*at..].starts_with(&head)) else {
            return tokens;
        };
        let open = start + head.len() - 1;
        let mut depth = 0usize;
        let mut end = tokens.len();
        for (at, token) in tokens.iter().enumerate().skip(open) {
            match token {
                literals::Token::Punct('{') => depth += 1,
                literals::Token::Punct('}') => {
                    depth -= 1;
                    if depth == 0 {
                        end = at + 1;
                        break;
                    }
                }
                _ => {}
            }
        }
        let mut inside = tokens[open..end].to_vec();
        for exception in MOD_TEST_ONLY_EXCEPTIONS {
            let run = literals::tokens(exception).expect("exceptions lex");
            inside = literals::remove_runs(&inside, &run);
        }
        let mut out = tokens[..open].to_vec();
        out.extend(inside);
        out.extend_from_slice(&tokens[end..]);
        out
    }

    /// Every path a `use` declaration names, braces expanded, aliases and `self`
    /// dropped. Token-based: a comment inside the tree hides nothing.
    fn use_paths(tokens: &[literals::Token]) -> Vec<String> {
        let alias = Regex::new(r"\s+as\s+[A-Za-z_][A-Za-z0-9_]*").expect("alias pattern");
        let mut paths = Vec::new();
        for (index, token) in tokens.iter().enumerate() {
            if *token != literals::Token::Ident("use".to_owned()) {
                continue;
            }
            let rest = &tokens[index + 1..];
            let end = rest
                .iter()
                .position(|token| *token == literals::Token::Punct(';'))
                .unwrap_or(rest.len());
            let tree: String = alias
                .replace_all(&literals::render(&rest[..end]), "")
                .chars()
                .filter(|ch| !ch.is_whitespace())
                .collect();
            expand("", &tree, &mut paths);
        }
        paths
    }

    fn expand(prefix: &str, tree: &str, out: &mut Vec<String>) {
        match tree.find('{') {
            Some(open) if tree.ends_with('}') => {
                let base = format!("{prefix}{}", &tree[..open]);
                let inner = &tree[open + 1..tree.len() - 1];
                let (mut depth, mut start) = (0usize, 0usize);
                for (index, ch) in inner.char_indices() {
                    match ch {
                        '{' => depth += 1,
                        '}' => depth = depth.saturating_sub(1),
                        ',' if depth == 0 => {
                            expand(&base, &inner[start..index], out);
                            start = index + 1;
                        }
                        _ => {}
                    }
                }
                expand(&base, &inner[start..], out);
            }
            _ if tree.is_empty() => {}
            _ => {
                let path = format!("{prefix}{tree}");
                out.push(path.trim_end_matches("::self").to_owned());
            }
        }
    }

    fn use_allowed(path: &str) -> bool {
        if path.ends_with('*') {
            return path == "super::*";
        }
        if path.starts_with("::") || path.starts_with("super::super") {
            return false;
        }
        USE_PREFIXES
            .iter()
            .any(|prefix| path == *prefix || path.starts_with(&format!("{prefix}::")))
    }

    /// Every rule a scanned file breaks (empty when it only uses the seam).
    /// The rules read the comment-free token stream (exceptions removed as
    /// token runs), so no comment, spacing or literal form hides a token.
    fn violations(name: &str, source: &str) -> Vec<String> {
        let mut found = literals::family_sql(name, source).violations;
        let mut tokens = match literals::tokens(source) {
            Ok(tokens) => tokens,
            Err(_) => return found,
        };
        if name == "mod.rs" {
            tokens = strip_test_only(tokens);
        }
        for exception in exceptions(name) {
            let run = literals::tokens(exception).expect("exceptions lex");
            tokens = literals::remove_runs(&tokens, &run);
        }
        let text = literals::render(&tokens);
        for token in FORBIDDEN {
            let token = literals::render(&literals::tokens(token).expect("forbidden tokens lex"));
            if text.contains(&token) {
                found.push(format!("{name}: {token}"));
            }
        }
        let mut rest = text.as_str();
        while let Some(at) = rest.find("crate::") {
            rest = &rest[at + "crate::".len()..];
            if !CRATE_PATHS.iter().any(|allowed| rest.starts_with(allowed)) {
                found.push(format!(
                    "{name}: crate::{}",
                    rest.chars().take(40).collect::<String>()
                ));
            }
        }
        for path in use_paths(&tokens) {
            if !use_allowed(&path) {
                found.push(format!("{name}: use {path}"));
            }
        }
        if !SCOPED_QUERY_FILES.contains(&name) && text.contains("ScopedQuery") {
            found.push(format!("{name}: ScopedQuery"));
        }
        if name != "calendar_event.rs" {
            for token in CALENDAR_EVENT_TOKENS {
                if text.contains(token) {
                    found.push(format!("{name}: {token}"));
                }
            }
        }
        if !WORKER_FILES.contains(&name) {
            for token in WORKER_TOKENS {
                if text.contains(token) {
                    found.push(format!("{name}: {token}"));
                }
            }
        }
        found
    }

    #[test]
    fn family_files_use_only_the_seam() {
        let root = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("src/http/family");
        let mut scanned: Vec<(String, String)> = Vec::new();
        let mut stack = vec![root.clone()];
        while let Some(directory) = stack.pop() {
            for entry in std::fs::read_dir(&directory).expect("family directory") {
                let path = entry.expect("family entry").path();
                let relative = path
                    .strip_prefix(&root)
                    .expect("inside family")
                    .to_string_lossy()
                    .replace('\\', "/");
                if relative == "seam" {
                    continue;
                }
                if path.is_dir() {
                    stack.push(path);
                    continue;
                }
                let text = std::fs::read_to_string(&path).expect("family file");
                scanned.push((relative, text));
            }
        }
        scanned.sort();
        let names: BTreeSet<&str> = scanned.iter().map(|(name, _)| name.as_str()).collect();
        let expected: BTreeSet<&str> = super::super::FAMILY_FILES
            .iter()
            .chain(CORE_FILES.iter())
            .copied()
            .collect();
        assert_eq!(
            names, expected,
            "family/ may hold exactly the stub and core files"
        );
        for (name, text) in &scanned {
            let found = violations(name, text);
            assert!(found.is_empty(), "{found:#?}");
        }
    }

    #[test]
    fn the_guard_rejects_each_escape() {
        for fixture in [
            "use std::{env, process::Command};",
            "use std as s;",
            "use ::std::env::var;",
            "use std::*;",
            "use std::os::unix::process::CommandExt;",
            "pub(crate) use crate::http::reply::response;",
            "use crate::workers::Workers;",
            "use setjoin_pg::Type;",
            "use tokio::process::Command;",
            "use super::super::Cx;",
            "use serde_json as json; use json::Value; use crate::http::JmapServices;",
            "fn f() { let _ = std::env::var(\"DB_WORKER_DSN\"); }",
            "fn f() -> &'static str { env!(\"DB_DSN\") }",
            "fn f() { let _ = crate::http::random(); }",
            "include!(\"other.rs\");",
            "#[path = \"x.rs\"]\nmod x;",
            "extern crate std as s;",
            "fn f(cx: &Cx<'_>) { let _ = &cx.exec; }",
            "unsafe fn f() {}",
            "const S: SetSql = SetSql::new(\"\", \"\", \"\");",
            "fn f() { super::seam::worker_read(); }",
            "fn f() { let _ = tokio::fs::read(\"x\"); }",
            "const S: &str = concat!(\"SELECT f(\", \"$2,$1)\");",
            "macro_rules! q { () => { \"SELECT f($1)\" }; }",
            "const S: &str = stringify!(SELECT f);",
            "fn f() -> &'static str { String::from(\"x\").leak() }",
            "fn f() -> &'static str { Box::leak(Box::new(String::new())) }",
            "const S: &str = \"SELECT x FROM t WHERE mailbox_id = $1\";",
            "const S: &str = \"SELECT f($2,$1)::text\";",
            "const S: &str = \"WITH a AS (SELECT 1) SELECT f($1)\";",
            "const S: &str = \"DELETE FROM t WHERE mailbox_id = $1\";",
            "const S: &str = \"\\\n    SELECT f($2,$1)::text\";",
            "const S: &str = read_sql!(\"\\\n    SELECT f($2,$1)::text\");",
            "const S: &str = read_sql!(r#\"SELECT f($2,$1)::text\"#);",
            "const S: &str = read_sql!(r\"SELECT x FROM t\");",
            "const Q: &str = \"SELECT f($1)::text\"; const S: &str = read_sql!(Q);",
            "const S: &str = write_sql!(concat!(\"SELECT f(\", \"$1)\"));",
            "const S: &str = set_sql!(PREFIX);",
            "fn f(cx: Cx<'_>) { let _ = cx.with_calendar(&new); }",
            "fn f(cx: Cx<'_>) { let _ = cx.with_email(\"x\"); }",
            // Comments between tokens hide nothing; the scan reads tokens.
            "include/**/!(\"other.rs\");",
            "fn f() { let _ = std/**/::env::var(\"DB_DSN\"); }",
            "const S: &str = concat/**/!(\"SELECT f(\", \"$2,$1)\");",
            "fn f(cx: &Cx<'_>) { let _ = &cx./* */exec; }",
            "r#unsafe fn f() {}",
            "/* /* */ \" */ const S: &str = \"SELECT f($2,$1)::text\";",
            "use super::seam::read_sql as q; const S: Sql = q!(\"SELECT f($1,$3)::text\");",
            "use super::seam::{write_sql as read_sql};",
            "const S: Sql = super::seam::Sql::from_seam_macro(\"SELECT f($1)\");",
            "fn f() -> String { format!(\"{}\", 1) }",
            "const S: &str = \"open;",
        ] {
            assert!(!violations("reminder.rs", fixture).is_empty(), "{fixture}");
        }
        for clean in [
            "use super::Method;",
            "use super::seam::{read, resolve, write, write_sql, Type};",
            "use super::seam::{query, read, read_sql, resolve, write, write_sql};",
            "use super::seam::ics::{load_location, parse_component};",
            "const S: &str = read_sql!(\"SELECT f($1,$3::bigint[])::text\");",
            "const S: &str = read_sql!(\"\\\n    SELECT f($1,$3)::text\");",
            "const S: &str = read_sql!(r#\"SELECT f($1,$3)::text\"#);",
            "const S: &str = \"SELECT f($1,$4,$5::text::jsonb)::text\";",
            "const T: &str = \"update must be an object\";",
            "use std::collections::{BTreeMap, BTreeSet};",
            "use serde_json::{json, Value};",
            "use std::fmt::{self, Write};",
            "pub(super) const METHODS: &[super::Method] = &[];",
            "fn f() -> String { setjoin_http_wire::json_string(\"x\") }",
            "const S: Sql = read_sql/**/!(\"SELECT f($1,$3)::text\");",
            "const S: Sql = super::seam::write_sql!(\"SELECT f($1,$4)::text\");",
            "fn f(x: u8) -> String { format!(\"{x} /* not a comment */\") }",
        ] {
            let found = violations("reminder.rs", clean);
            assert!(found.is_empty(), "{clean}: {found:?}");
        }
        assert!(violations("task_list.rs", "fn f() { super::seam::worker_read(); }").is_empty());
        let scoped = "use super::seam::{query, ScopedQuery};";
        assert!(
            !violations("reminder.rs", scoped).is_empty(),
            "ScopedQuery outside its files"
        );
        for file in ["calendar.rs", "calendar_event.rs", "vendor_mail.rs"] {
            assert!(violations(file, scoped).is_empty(), "{file}");
        }
        for token in CALENDAR_EVENT_TOKENS {
            let fixture = format!("use super::seam::{token};");
            assert!(!violations("calendar.rs", &fixture).is_empty(), "{token}");
            assert!(
                violations("calendar_event.rs", &fixture).is_empty(),
                "{token}"
            );
        }
        assert!(
            !violations("mod.rs", "use std::{env, process::Command};").is_empty(),
            "core files are scanned too"
        );
        assert!(!violations("args.rs", "fn f() { let _ = std::fs::read(\"x\"); }").is_empty());
        // #427 S2: the harness uses are exempt only inside `mod tests`.
        for item in [
            "use crate::ports::JmapScope;",
            "use setjoin_contracts::ids::{ActorId, Generation, MailboxId};",
            "const G: &str = include_str!(\"x\");",
            "fn f() { let _ = std::fs::read_dir(\"x\"); }",
            "fn f() { let _ = std::fs::read_to_string(\"x\"); }",
            "fn f() -> &'static str { env!(\"CARGO_MANIFEST_DIR\") }",
            "#[tokio::test]\nasync fn t() {}",
        ] {
            assert!(!violations("mod.rs", item).is_empty(), "outside: {item}");
            let inside = format!("#[cfg(test)] mod tests {{ {item} }}");
            let found = violations("mod.rs", &inside);
            assert!(found.is_empty(), "inside mod tests: {item}: {found:?}");
        }
        // #427 item 4: the harness constructors are exempt only inside `mod tests`.
        for call in [
            "setjoin_conformance::harness::request_tx(\"x\", 1)",
            "JmapScope::for_mailbox(a, m, g)",
            "Cx::new(&e, None, &a, 1, 2, &M, \"{}\")",
        ] {
            let outside = format!("fn f() {{ let _ = {call}; }}");
            assert!(
                !violations("mod.rs", &outside).is_empty(),
                "outside: {call}"
            );
            let before = format!("#[cfg(test)] mod tests {{ }} fn f() {{ let _ = {call}; }}");
            assert!(
                !violations("mod.rs", &before).is_empty(),
                "after the test module: {call}"
            );
            let inside = format!("#[cfg(test)] mod tests {{ fn f() {{ let _ = {call}; }} }}");
            let found = violations("mod.rs", &inside);
            assert!(found.is_empty(), "inside mod tests: {call}: {found:?}");
            assert!(
                !violations("reminder.rs", &inside).is_empty(),
                "a family file never gets the exception: {call}"
            );
        }
    }

    #[test]
    fn worker_methods_live_only_in_the_worker_files() {
        let in_worker_files: Vec<&str> = super::super::task_list::METHODS
            .iter()
            .chain(super::super::calendar_delegate::METHODS.iter())
            .map(|method| method.name)
            .collect();
        for name in &in_worker_files {
            assert!(
                WORKER_METHODS.contains(name),
                "{name} is not a worker method"
            );
        }
        for method in super::super::registered() {
            if WORKER_METHODS.contains(&method.name) {
                assert!(
                    in_worker_files.contains(&method.name),
                    "{} must live in task_list.rs or calendar_delegate.rs",
                    method.name
                );
            }
        }
        let mut sorted = WORKER_METHODS.to_vec();
        sorted.sort_unstable();
        assert_eq!(sorted, WORKER_METHODS, "WORKER_METHODS stays sorted");
        for name in WORKER_TASK_METHODS {
            assert!(WORKER_METHODS.contains(name), "{name}");
        }
        for name in WORKER_METHODS {
            assert!(
                METHOD_METADATA
                    .lines()
                    .any(|line| line.starts_with(&format!("{name}\t"))),
                "{name} is not in jmap_methods.tsv"
            );
        }
    }

    /// `CALENDAR_A3_METHODS` stays sorted, unique, non-empty, and registered in
    /// `jmap_methods.tsv`.
    #[test]
    fn calendar_projection_methods_are_sorted_and_registered() {
        assert!(!CALENDAR_A3_METHODS.is_empty());
        let mut sorted = CALENDAR_A3_METHODS.to_vec();
        sorted.sort_unstable();
        sorted.dedup();
        assert_eq!(
            sorted, CALENDAR_A3_METHODS,
            "CALENDAR_A3_METHODS stays sorted and unique"
        );
        for name in CALENDAR_A3_METHODS {
            assert!(
                METHOD_METADATA
                    .lines()
                    .any(|line| line.starts_with(&format!("{name}\t"))),
                "{name} is not in jmap_methods.tsv"
            );
        }
    }

    #[test]
    fn parse_rfc3339_rejects_non_rfc3339_temporal_forms() {
        assert_eq!(
            super::parse_rfc3339("2026-11-01T00:00:00Z").as_deref(),
            Some("2026-11-01T00:00:00+00:00")
        );
        assert_eq!(
            super::parse_rfc3339("2026-11-01T12:34:56.5+02:30").as_deref(),
            Some("2026-11-01T12:34:56.5+02:30")
        );
        for bad in [
            "2026-11-01T00:00:00Z[UTC]",
            "2026-11-01T00:00+00:00",
            "2026-11-01T00:00:00+05",
            "2026-11-01T00:00:00+0530",
            "2026-11-01T00:00:00+05:30:15",
            "2026-11-01T00:00:00.Z",
            "2026-11-01T00:00:00,5Z",
            "2026-11-01T00:00:00z",
        ] {
            assert_eq!(super::parse_rfc3339(bad), None, "must reject {bad}");
        }
    }
}
