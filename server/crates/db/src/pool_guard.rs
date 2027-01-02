//! Stage B admission for trusted, static reads and direct notification commands.
//! The driver supplies resolved identities and fresh observations from the same
//! backend that will execute the statement. Never accept these facts from a request.

use setjoin_contracts::ids::Digest;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Pool {
    /// DB_DSN
    Request,
    /// DB_DIRECT_DSN
    Direct,
    /// DB_WORKER_DSN
    Worker,
}

/// Resolved login and opaque equality tag for the effective credential material.
/// The resolver must use the same key across pools and exclude login, endpoint
/// and DSN spelling from the tag. Missing material must fail before tagging.
/// Deliberately no Debug and no raw DSN or password.
pub struct Credential<'a> {
    pub login: &'a str,
    pub tag: Digest,
}

/// Required role facts must decode successfully before construction. Unknown
/// settings are represented explicitly, never filled from connection defaults.
#[derive(Clone, Copy)]
pub struct SessionPosture<'a> {
    /// Tag of the credential used to open this connection, captured at connect time.
    pub credential_tag: Digest,
    pub session_user: &'a str,
    pub current_user: &'a str,
    pub superuser: bool,
    pub bypass_rls: bool,
    /// Includes ownership through membership.
    pub owns_forced_rls_tables: bool,
    pub default_transaction_read_only: Option<bool>,
    pub transaction_read_only: Option<bool>,
    pub time_zone: Option<&'a str>,
}

/// Safe for diagnostics even when the rejected inputs contain sensitive text.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum GuardError {
    InvalidLogin(Pool),
    MissingCredential(Pool),
    ReusedCredential(Pool, Pool),
    CredentialMismatch(Pool),
    SessionRole(Pool),
    Privileges(Pool),
    ReadOnlyRequired(Pool),
    UtcRequired(Pool),
    QueryRefused(Pool),
}

const APP: &str = "setjoin_app";
const WORKER: &str = "setjoin_worker";
const MAX_IDENTIFIER_BYTES: usize = 63;

/// Construct once per resolved configuration, including after credential rotation.
/// Only the dedicated listener's login varies across deployments.
pub struct PoolGuard<'a> {
    request: Credential<'a>,
    direct: Credential<'a>,
    worker: Credential<'a>,
}

impl<'a> PoolGuard<'a> {
    pub fn new(
        request: Credential<'a>,
        direct: Credential<'a>,
        worker: Credential<'a>,
    ) -> Result<Self, GuardError> {
        if request.login != APP {
            return Err(GuardError::InvalidLogin(Pool::Request));
        }
        if worker.login != WORKER {
            return Err(GuardError::InvalidLogin(Pool::Worker));
        }
        if !valid_direct_login(direct.login) {
            return Err(GuardError::InvalidLogin(Pool::Direct));
        }

        let credentials = [
            (Pool::Request, request.tag),
            (Pool::Direct, direct.tag),
            (Pool::Worker, worker.tag),
        ];
        for (index, &(pool, tag)) in credentials.iter().enumerate() {
            if tag == Digest([0; 32]) {
                return Err(GuardError::MissingCredential(pool));
            }
            for &(other, previous) in &credentials[..index] {
                if tag == previous {
                    return Err(GuardError::ReusedCredential(other, pool));
                }
            }
        }
        Ok(Self {
            request,
            direct,
            worker,
        })
    }

    /// Check the exact statement immediately before dispatch on the observed lease.
    /// A read-only transaction alone cannot establish a safe session default.
    pub fn check_query(
        &self,
        pool: Pool,
        session: &SessionPosture<'_>,
        sql: &str,
    ) -> Result<(), GuardError> {
        let expected = match pool {
            Pool::Request => &self.request,
            Pool::Direct => &self.direct,
            Pool::Worker => &self.worker,
        };
        if session.session_user != expected.login || session.current_user != expected.login {
            return Err(GuardError::SessionRole(pool));
        }
        if session.credential_tag != expected.tag {
            return Err(GuardError::CredentialMismatch(pool));
        }
        if session.superuser
            || session.owns_forced_rls_tables
            || session.bypass_rls != (pool == Pool::Worker)
        {
            return Err(GuardError::Privileges(pool));
        }
        if session.default_transaction_read_only != Some(true)
            || session.transaction_read_only != Some(true)
        {
            return Err(GuardError::ReadOnlyRequired(pool));
        }
        if session.time_zone != Some("UTC") {
            return Err(GuardError::UtcRequired(pool));
        }
        if !admit_statement(pool, sql) {
            return Err(GuardError::QueryRefused(pool));
        }
        Ok(())
    }
}

fn valid_direct_login(login: &str) -> bool {
    !matches!(login, APP | WORKER | "postgres" | "setjoin_owner")
        && !login.starts_with("pg_")
        && login.len() <= MAX_IDENTIFIER_BYTES
        && login.starts_with(|c: char| c.is_ascii_lowercase() || c == '_')
        && login
            .bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'_')
}

// Narrow lexical guard over code-owned SQL. Scan literal contents too, so role
// changes are refused even in quoted text. Reject ambiguous syntax outright.
fn admit_statement(pool: Pool, sql: &str) -> bool {
    let sql = sql.trim_ascii();
    let body = sql.strip_suffix(';').unwrap_or(sql);
    if body.contains(['\0', ';']) || body.contains("--") || body.contains("/*") {
        return false;
    }
    let mut parts = body.split_ascii_whitespace();
    let (Some(verb), Some(argument)) = (parts.next(), parts.next()) else {
        return false;
    };
    if pool == Pool::Direct {
        return ["LISTEN", "UNLISTEN", "NOTIFY"]
            .iter()
            .any(|v| verb.eq_ignore_ascii_case(v))
            && parts.next().is_none()
            && valid_channel(argument);
    }
    if !verb.eq_ignore_ascii_case("SELECT") || body.contains(['"', '\\']) {
        return false;
    }
    const REFUSED: &[&str] = &[
        "set",
        "reset",
        "set_config",
        "setseed",
        // These built-ins accept SQL text that is invisible to the static statement check.
        "query_to_xml",
        "query_to_xmlschema",
        "query_to_xml_and_xmlschema",
        "ts_stat",
        "ts_rewrite",
        // These exports return relation data or schema metadata without a caller-scoped predicate.
        "table_to_xml",
        "table_to_xmlschema",
        "table_to_xml_and_xmlschema",
        "schema_to_xml",
        "schema_to_xmlschema",
        "schema_to_xml_and_xmlschema",
        "database_to_xml",
        "database_to_xmlschema",
        "database_to_xml_and_xmlschema",
        "nextval",
        "setval",
        // Session-local sequence values can outlive the previous borrower's transaction.
        "currval",
        "lastval",
        // A held cursor can supply rows or metadata from a previous transaction.
        "cursor_to_xml",
        "cursor_to_xmlschema",
        // Both the views and their backing functions expose SQL from held cursors
        // and named statements that can survive a previous borrower's commit.
        "pg_cursors",
        "pg_cursor",
        "pg_prepared_statements",
        "pg_prepared_statement",
        // A shared login can see other backends' current or last query text.
        "pg_stat_activity",
        "pg_stat_get_activity",
        "pg_stat_get_backend_activity",
        "into",
        "insert",
        "update",
        "delete",
        "merge",
        "share",
        "pg_notify",
        // Nontransactional logical messages remain in WAL even after rollback.
        "pg_logical_emit_message",
        "pg_cancel_backend",
        "pg_terminate_backend",
        "pg_advisory_lock",
        "pg_advisory_lock_shared",
        "pg_try_advisory_lock",
        "pg_try_advisory_lock_shared",
        "pg_advisory_unlock",
        "pg_advisory_unlock_shared",
        "pg_advisory_unlock_all",
    ];
    !body
        .split(|c: char| !c.is_ascii_alphanumeric() && c != '_')
        .any(|word| REFUSED.iter().any(|token| word.eq_ignore_ascii_case(token)))
}

fn valid_channel(argument: &str) -> bool {
    // PostgreSQL truncates overlong identifiers, which can alias distinct channels.
    if let Some(channel) = argument.strip_prefix('"').and_then(|s| s.strip_suffix('"')) {
        return (1..=MAX_IDENTIFIER_BYTES).contains(&channel.len())
            && channel
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b"_:.-".contains(&b));
    }
    argument.len() <= MAX_IDENTIFIER_BYTES
        && argument.starts_with(|c: char| c.is_ascii_alphabetic() || c == '_')
        && argument
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'_')
}

#[cfg(test)]
mod tests;
