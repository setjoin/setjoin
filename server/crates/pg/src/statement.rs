//! Lexical admission of command statements sent through typed capability
//! transaction handles.
//!
//! The executor alone owns BEGIN, the tenant scope GUC and COMMIT/ROLLBACK.
//! A command statement may not change role, session or transaction state, or
//! acquire session-level advisory locks that survive pooled transactions, so
//! this refuses (before anything reaches the server):
//! - interior NUL bytes (`\0`);
//! - a statement whose first word is `SET`/`RESET` (so `SET [LOCAL] ROLE`,
//!   `SET SESSION AUTHORIZATION`), transaction control, savepoints, named
//!   prepared statements, `DISCARD`, `LISTEN`/`NOTIFY` commands, `DO` blocks,
//!   or `CALL`;
//! - any `set_config` call (including double-quoted `"set_config"`);
//! - any of the seven session-level advisory lock functions
//!   (`pg_advisory_lock`, `pg_try_advisory_lock`, `pg_advisory_unlock`,
//!   `pg_advisory_lock_shared`, `pg_try_advisory_lock_shared`,
//!   `pg_advisory_unlock_shared`, `pg_advisory_unlock_all`);
//! - more than one statement (`;`).
//!
//! Text inside single-quoted literals and SQL comments is ignored; text inside
//! dollar quotes is still scanned (conservative). This is defence in depth:
//! credentials, not this filter, carry privilege (never `SET ROLE`).

const REFUSED_FIRST_WORDS: [&str; 19] = [
    "set",
    "reset",
    "begin",
    "start",
    "commit",
    "end",
    "rollback",
    "abort",
    "savepoint",
    "release",
    "prepare",
    "execute",
    "deallocate",
    "discard",
    "listen",
    "unlisten",
    "notify",
    "do",
    "call",
];

const REFUSED_SESSION_ADVISORY_LOCKS: [&str; 7] = [
    "pg_advisory_lock",
    "pg_try_advisory_lock",
    "pg_advisory_unlock",
    "pg_advisory_lock_shared",
    "pg_try_advisory_lock_shared",
    "pg_advisory_unlock_shared",
    "pg_advisory_unlock_all",
];

/// `Ok(())` when `sql` is a single admissible command statement.
pub fn admit(sql: &str) -> Result<(), &'static str> {
    if sql.contains('\0') {
        return Err("statement contains NUL byte");
    }
    let code = strip_literals_and_comments(sql, true);
    let body = code.trim_end().trim_end_matches(';');
    if body.contains(';') {
        return Err("multiple statements");
    }
    let words: Vec<String> = extract_words(body);
    let Some(first) = words.first() else {
        return Err("empty statement");
    };
    if REFUSED_FIRST_WORDS.contains(&first.as_str()) {
        return Err("session, role or transaction control is owned by the executor");
    }
    // Scan with double-quoted identifiers preserved so `"set_config"(...)` and
    // `"pg_advisory_lock"(...)` cannot slip past lexical admission.
    let ident_code = strip_literals_and_comments(sql, false);
    for word in extract_words(&ident_code) {
        if word == "set_config" {
            return Err("set_config is owned by the executor");
        }
        if REFUSED_SESSION_ADVISORY_LOCKS.contains(&word.as_str()) {
            return Err("session-level advisory locks are forbidden on pooled connections");
        }
    }
    Ok(())
}

/// `Ok(())` when `sql` passes [`admit`] and begins with `SELECT`.
pub fn admit_select(sql: &str) -> Result<(), &'static str> {
    admit(sql)?;
    let code = strip_literals_and_comments(sql, true);
    let first = extract_words(&code).into_iter().next().unwrap_or_default();
    if first != "select" {
        return Err("read accepts only a SELECT");
    }
    Ok(())
}

fn extract_words(code: &str) -> Vec<String> {
    code.split(|c: char| !(c.is_ascii_alphanumeric() || c == '_'))
        .filter(|w| !w.is_empty())
        .map(|w| w.to_ascii_lowercase())
        .collect()
}

/// Blank out `'…'` literals, optionally `"…"` identifiers, `-- …` and `/* … */` comments.
fn strip_literals_and_comments(sql: &str, strip_double_quotes: bool) -> String {
    let mut out = String::with_capacity(sql.len());
    let mut chars = sql.chars().peekable();
    while let Some(c) = chars.next() {
        match c {
            '\'' => {
                // A doubled quote inside the literal re-opens it on the next loop turn.
                for d in chars.by_ref() {
                    if d == '\'' {
                        break;
                    }
                }
                out.push(' ');
            }
            '"' => {
                out.push(' ');
                for d in chars.by_ref() {
                    if d == '"' {
                        break;
                    }
                    if !strip_double_quotes {
                        out.push(d);
                    }
                }
                out.push(' ');
            }
            '-' if chars.peek() == Some(&'-') => {
                for d in chars.by_ref() {
                    if matches!(d, '\r' | '\n') {
                        break;
                    }
                }
                out.push(' ');
            }
            '/' if chars.peek() == Some(&'*') => {
                chars.next();
                let mut depth = 1usize;
                while let Some(d) = chars.next() {
                    if d == '/' && chars.peek() == Some(&'*') {
                        chars.next();
                        depth += 1;
                    } else if d == '*' && chars.peek() == Some(&'/') {
                        chars.next();
                        depth -= 1;
                        if depth == 0 {
                            break;
                        }
                    }
                }
                out.push(' ');
            }
            _ => out.push(c),
        }
    }
    out
}

use tokio_postgres::types::{ToSql, Type};

/// A typed statement parameter. The explicit type is what lets the driver
/// send Parse/Bind/Execute on the unnamed statement in one round trip.
pub type Param<'a> = (&'a (dyn ToSql + Sync), Type);

/// The one reducer statement selected after a credential read under its fence.
/// Values are server-derived proof results, never a new privilege context.
pub struct ProvenStatement {
    pub(crate) sql: &'static str,
    pub(crate) params: Vec<(Box<dyn ToSql + Sync + Send>, Type)>,
}

impl ProvenStatement {
    pub fn new(sql: &'static str) -> Self {
        Self {
            sql,
            params: Vec::new(),
        }
    }

    pub fn bind<T: ToSql + Sync + Send + 'static>(mut self, value: T, typ: Type) -> Self {
        self.params.push((Box::new(value), typ));
        self
    }

    pub(crate) fn bind_boxed(mut self, value: Box<dyn ToSql + Sync + Send>, typ: Type) -> Self {
        self.params.push((value, typ));
        self
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn admission_respects_postgres_comment_boundaries() {
        assert_eq!(
            admit_select("/* outer /* inner */ text */ SELECT 1"),
            Ok(())
        );
        for sql in [
            "SELECT 1 -- note\r, pg_advisory_lock(1)",
            "SELECT 1 AS \"--\", pg_advisory_lock(1)",
            "SELECT 1 AS \"/*\", pg_advisory_lock(1)",
            "SELECT 1 /* outer /* inner */ -- */ , pg_advisory_lock(1)",
        ] {
            assert_eq!(
                admit_select(sql),
                Err("session-level advisory locks are forbidden on pooled connections")
            );
        }
    }

    #[test]
    fn proven_statement_bind_records_param() {
        let stmt = ProvenStatement::new("SELECT $1::int8").bind(7_i64, Type::INT8);
        assert_eq!(stmt.sql, "SELECT $1::int8");
        assert_eq!(stmt.params.len(), 1);
    }
}
