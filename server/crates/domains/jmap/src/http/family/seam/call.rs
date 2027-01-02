//! Reducer calls under a resolved [`Scope`] (Go `CallScoped`/`CallScopedBatch`),
//! the closed table of reviewed non-reducer scoped statements
//! ([`ScopedQuery`]), the delegate RSVP, the iMIP egress hop and the closed
//! table of user-keyed worker statements (Go `h.workerPool`).
//!
//! The seam binds these placeholders, never family code: `$1` the scope
//! mailbox, `$2` the verified actor (`scope.auth.actor()`, the session user,
//! the same value the command binds) and, on a write, `$3` the
//! operation. Family params follow them. A reducer parameter that carries the
//! acting user's authority receives `$2` and nothing else
//! (`db::actor_arguments_are_seam_bound`). The registered method selects the
//! reducer-error projection ([`CALENDAR_A3_METHODS`]).
use std::collections::BTreeMap;
use std::sync::OnceLock;
use std::time::Instant;

use regex::Regex;
use serde_json::value::RawValue;
use setjoin_authz::principals::PrincipalError;
use setjoin_contracts::command::CommandEnvelope;
use setjoin_contracts::ids::{Digest, MailboxId, OperationId};
use setjoin_pg::{
    operation_hex, CommandOutcome, MailboxTx, Param, ReadWrite, Rejection, Row, StatementFailure,
    Type,
};
use sha2::{Digest as _, Sha256};

use super::{Cx, Scope, CALENDAR_A3_METHODS, WORKER_METHODS};
use crate::http::family::{calendar_event, reducer_error, Gate, MethodError};
use crate::http::imip::Imip;
use crate::ports::JmapScope;

/// `read_sql!`'s tail: the seam-bound actor guard.
const READ_TAIL: &str = " WHERE $2::bigint>0";
/// `write_sql!`'s tail: the operation guard ($2 actor, $3 operation).
const WRITE_TAIL: &str = " WHERE $2::bigint>0 AND $3::text<>''";

fn reducer_call() -> &'static Regex {
    static PATTERN: OnceLock<Regex> = OnceLock::new();
    PATTERN.get_or_init(|| {
        Regex::new(
            r"^SELECT [a-z_][a-z0-9_]*\((\$1(?:,\$[1-9][0-9]*(?:::[a-z0-9_]+(?:\[\])?)*)*)\)(?:::text)?( WHERE \$2::bigint>0(?: AND \$3::text<>'')?)$",
        )
        .expect("reducer call pattern")
    })
}

/// The seam call a statement is checked for.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Shape {
    /// Reads and `set_batch`: the seam binds `$1` mailbox and `$2` actor.
    Read,
    /// `write`: the seam binds `$1` mailbox, `$2` actor and `$3` operation.
    Write,
}

impl Shape {
    fn tail(self) -> &'static str {
        match self {
            Shape::Read => READ_TAIL,
            Shape::Write => WRITE_TAIL,
        }
    }

    /// The last placeholder the seam binds; family params follow it.
    fn seam_bound(self) -> usize {
        match self {
            Shape::Read => 2,
            Shape::Write => 3,
        }
    }
}

/// The whole statement is one reducer call (Go `CallScoped`) whose arguments
/// are placeholders only, ending in the shape's tail. A seam-bound placeholder
/// sits only at its own position (`$1` first, the actor `$2` second, a write's
/// operation `$3` third), so a family param never takes the actor's place, and
/// the highest placeholder is the last of the `params` family params. Every
/// other scoped statement is a reviewed [`ScopedQuery`] variant, never free SQL.
fn owner_bound(sql: &str, shape: Shape, params: usize) -> bool {
    let Some(captures) = reducer_call().captures(sql) else {
        return false;
    };
    if &captures[2] != shape.tail() {
        return false;
    }
    let seam = shape.seam_bound();
    let mut highest = seam;
    for (index, argument) in captures[1].split(',').enumerate() {
        let digits: String = argument
            .chars()
            .skip(1)
            .take_while(|ch| ch.is_ascii_digit())
            .collect();
        let Ok(number) = digits.parse::<usize>() else {
            return false;
        };
        if number <= seam && number != index + 1 {
            return false;
        }
        highest = highest.max(number);
    }
    highest == seam + params
}

#[cfg(test)]
thread_local! {
    /// Seam refusals on this thread (the observable boundary for the refusal tests).
    static REFUSALS: std::cell::Cell<usize> = const { std::cell::Cell::new(0) };
}

fn refuse(cx: &Cx<'_>, what: &str) -> MethodError {
    #[cfg(test)]
    REFUSALS.with(|count| count.set(count.get() + 1));
    eprintln!(
        "setjoin-gateway: jmap {} {what} refused by the family seam",
        cx.method.name
    );
    MethodError::server_fail()
}

fn first_text(rows: &[Row]) -> Result<String, StatementFailure> {
    let failure = |message: &str| StatementFailure {
        sqlstate: None,
        message: message.to_owned(),
        hint: None,
    };
    let row = rows
        .first()
        .ok_or_else(|| failure("missing reducer result"))?;
    let value: Option<String> = row
        .try_get(0)
        .map_err(|_| failure("reducer result is not text"))?;
    Ok(value.unwrap_or_else(|| "null".to_owned()))
}

fn envelope(cx: &Cx<'_>, scope: &Scope, operation: [u8; 16]) -> CommandEnvelope<()> {
    CommandEnvelope {
        operation: OperationId(operation),
        authority: scope.auth.authority(),
        binding: setjoin_db::lifecycle::accepted_contract(),
        payload_digest: Digest(Sha256::digest(cx.args.as_bytes()).into()),
        command: (),
    }
}

fn settle<T>(
    outcome: CommandOutcome<T, StatementFailure>,
    project: fn(&StatementFailure) -> MethodError,
) -> Result<T, MethodError> {
    match outcome {
        CommandOutcome::Committed(value) => Ok(value),
        CommandOutcome::Unknown { .. } => {
            Err(MethodError::new("serverFail", "commit outcome unknown"))
        }
        CommandOutcome::RolledBack(Rejection::Statement(failure))
        | CommandOutcome::RolledBack(Rejection::Body(failure)) => Err(project(&failure)),
        CommandOutcome::RolledBack(_) => Err(MethodError::server_fail()),
    }
}

/// Go's reducer-error projection for `method`: `calendarA3Error`
/// (calendar_a3.go:30, any BZ001 is `forbidden`) at the calendar call sites
/// that use it, `mapReducerErr` everywhere else. The registered method selects
/// it, never family code, so no other method can change what an error reveals.
fn projection(method: &str) -> fn(&StatementFailure) -> MethodError {
    if CALENDAR_A3_METHODS.contains(&method) {
        reducer_error::project_calendar
    } else {
        reducer_error::project
    }
}

/// Go `CallScoped` of a read reducer: READ ONLY, `$1` scope mailbox, `$2`
/// verified actor, params from `$3`; the statement is built with `read_sql!`.
pub(crate) async fn read(
    cx: &Cx<'_>,
    scope: &Scope,
    sql: Sql,
    params: &[Param<'_>],
) -> Result<String, MethodError> {
    let Sql(sql) = sql;
    if !owner_bound(sql, Shape::Read, params.len()) {
        return Err(refuse(cx, "read"));
    }
    scoped_read(cx, scope, sql, params).await
}

/// The rows of one READ ONLY scoped statement with the seam's `$1` and `$2`.
async fn scoped_rows(
    cx: &Cx<'_>,
    scope: &Scope,
    sql: &'static str,
    params: &[Param<'_>],
) -> Result<Vec<Row>, MethodError> {
    let project = projection(cx.method.name);
    let tx_factory = &cx.tx_factory;
    let principal = scope.principal().map_err(|failure| project(&failure))?;
    let cap = principal.require_read().map_err(|_| {
        MethodError::new(
            "forbidden",
            "insufficient delegate permission for this method",
        )
    })?;
    let actor = scope.auth.actor().get();
    let mut bindings: Vec<Param<'_>> = vec![(&scope.mailbox, Type::INT8), (&actor, Type::INT8)];
    bindings.extend(params.iter().map(|(value, ty)| (*value, ty.clone())));
    tx_factory
        .run_mailbox_read_pipelined(&cap, sql, &bindings)
        .await
        .map_err(|failure| project(&failure))
}

/// One READ ONLY scoped statement's single text result.
async fn scoped_read(
    cx: &Cx<'_>,
    scope: &Scope,
    sql: &'static str,
    params: &[Param<'_>],
) -> Result<String, MethodError> {
    let rows = scoped_rows(cx, scope, sql, params).await?;
    first_text(&rows).map_err(|failure| projection(cx.method.name)(&failure))
}

/// Go `CallScoped` of a writing reducer: `$1` mailbox, `$2` actor, `$3`
/// operation (all bound by the executor), params from `$4`; the statement is
/// built with `write_sql!`.
pub(crate) async fn write(
    cx: &Cx<'_>,
    scope: &Scope,
    sql: Sql,
    params: &[Param<'_>],
) -> Result<String, MethodError> {
    let Sql(sql) = sql;
    if !owner_bound(sql, Shape::Write, params.len()) {
        return Err(refuse(cx, "write"));
    }
    scoped_write(cx, scope, sql, params).await
}

/// One scoped statement with the seam's `$1`, `$2` and `$3`.
async fn scoped_write(
    cx: &Cx<'_>,
    scope: &Scope,
    sql: &'static str,
    params: &[Param<'_>],
) -> Result<String, MethodError> {
    let project = projection(cx.method.name);
    let tx_factory = &cx.tx_factory;
    let principal = scope.principal().map_err(|failure| project(&failure))?;
    let forbidden = || {
        MethodError::new(
            "forbidden",
            "insufficient delegate permission for this method",
        )
    };
    let Ok(operation) = crate::http::random_bytes() else {
        return Err(MethodError::server_fail());
    };
    let envelope = envelope(cx, scope, operation);
    let mailbox = scope.auth.mailbox_optional().map_or(0, |m| m.get());
    let actor = scope.auth.actor().get();
    let op_hex = operation_hex(envelope.operation);
    let mut bindings: Vec<Param<'_>> = vec![
        (&mailbox, Type::INT8),
        (&actor, Type::INT8),
        (&op_hex, Type::TEXT),
    ];
    bindings.extend(params.iter().map(|(value, ty)| (*value, ty.clone())));
    let deadline = Instant::now() + crate::http::COMMAND_DEADLINE;
    let outcome = match cx.method.gate {
        Gate::Submit => {
            let cap = principal.require_submit().map_err(|_| forbidden())?;
            tx_factory
                .run_mailbox_submit_pipelined(&cap, &envelope, deadline, sql, &bindings, |rows| {
                    first_text(&rows)
                })
                .await
        }
        Gate::Collaborate => {
            let cap = principal.require_collaborate().map_err(|_| forbidden())?;
            tx_factory
                .run_mailbox_collaborate_pipelined(
                    &cap,
                    &envelope,
                    deadline,
                    sql,
                    &bindings,
                    |rows| first_text(&rows),
                )
                .await
        }
        Gate::Personal => {
            principal.require_owner().map_err(|_| forbidden())?;
            let cap = principal.require_mutate().map_err(|_| forbidden())?;
            tx_factory
                .run_mailbox_write_pipelined(&cap, &envelope, deadline, sql, &bindings, |rows| {
                    first_text(&rows)
                })
                .await
        }
        Gate::Mutate => {
            let cap = principal.require_mutate().map_err(|_| forbidden())?;
            tx_factory
                .run_mailbox_write_pipelined(&cap, &envelope, deadline, sql, &bindings, |rows| {
                    first_text(&rows)
                })
                .await
        }
        Gate::Read => return Err(forbidden()),
    };
    settle(outcome, project)
}

/// One scoped reducer statement; made only by `read_sql!`/`write_sql!` from a
/// source literal (the family guard forbids naming the constructor), so every
/// statement a family runs is a literal the source guards check.
#[derive(Clone, Copy, Debug)]
pub(crate) struct Sql(&'static str);

impl Sql {
    #[doc(hidden)]
    pub(in crate::http::family) const fn from_seam_macro(sql: &'static str) -> Self {
        Self(sql)
    }
}

/// Go `dispatchSet` statements; built only by `set_sql!`.
#[derive(Clone, Copy, Debug)]
pub(crate) struct SetSql {
    create: &'static str,
    update: &'static str,
    destroy: &'static str,
}

impl SetSql {
    pub(in crate::http::family) const fn new(
        create: &'static str,
        update: &'static str,
        destroy: &'static str,
    ) -> Self {
        Self {
            create,
            update,
            destroy,
        }
    }
}

/// Go `jsonIsObject`: the first non-whitespace byte is `{`.
fn is_object(raw: &str) -> bool {
    raw.trim_start_matches([' ', '\t', '\n', '\r'])
        .starts_with('{')
}

async fn phase(
    tx: &mut MailboxTx<ReadWrite>,
    sql: &str,
    params: &[Param<'_>],
) -> Result<String, StatementFailure> {
    let rows = tx.query(sql, params).await?;
    first_text(&rows)
}

/// The five catalog calls used by CalendarEvent/set. The invitation read
/// sees the pending creates and bookings on the same mailbox transaction.
#[derive(Clone, Copy)]
pub(crate) struct EventStatements {
    pub create: Sql,
    pub bookings: Sql,
    pub invites: Sql,
    pub update: Sql,
    pub destroy: Sql,
}

fn invalid_event_result() -> StatementFailure {
    StatementFailure {
        sqlstate: None,
        message: "invalid calendar event result".to_owned(),
        hint: None,
    }
}

/// Per-item errors are ordinary reducer results. A failed statement or
/// malformed response aborts the command, including any pending bookings.
pub(crate) async fn event_batch(
    cx: &Cx<'_>,
    scope: &Scope,
    sql: EventStatements,
    create: Option<&str>,
    update: Option<&str>,
    destroy: Option<&[String]>,
) -> Result<(String, Vec<String>), MethodError> {
    if cx.method.name != "CalendarEvent/set"
        || cx.method.gate != Gate::Personal
        || !owner_bound(sql.create.0, Shape::Write, 2)
        || !owner_bound(sql.bookings.0, Shape::Write, 1)
        || !owner_bound(sql.invites.0, Shape::Read, 3)
        || !owner_bound(sql.update.0, Shape::Write, 1)
        || !owner_bound(sql.destroy.0, Shape::Write, 1)
    {
        return Err(refuse(cx, "calendar event batch"));
    }
    if create.is_none() && update.is_none() && destroy.is_none() {
        return Ok(("{}".to_owned(), Vec::new()));
    }
    let project = projection(cx.method.name);
    let principal = scope.principal().map_err(|failure| project(&failure))?;
    let forbidden = || {
        MethodError::new(
            "forbidden",
            "insufficient delegate permission for this method",
        )
    };
    principal.require_owner().map_err(|_| forbidden())?;
    let cap = principal.require_mutate().map_err(|_| forbidden())?;
    let operation = crate::http::random_bytes().map_err(|_| MethodError::server_fail())?;
    let envelope = envelope(cx, scope, operation);
    let mailbox = scope.mailbox;
    let actor = scope.auth.actor().get();
    let op_hex = operation_hex(envelope.operation);
    let email = cx.email().to_owned();
    let create = create.map(str::to_owned);
    let update = update.map(str::to_owned);
    let (ids, bad) = destroy.map(parse_id_list).unwrap_or_default();
    let deadline = Instant::now() + crate::http::COMMAND_DEADLINE;
    let body = async move |tx: &mut MailboxTx<ReadWrite>| {
        let owner: Param<'_> = (&mailbox, Type::INT8);
        let user: Param<'_> = (&actor, Type::INT8);
        let op: Param<'_> = (&op_hex, Type::TEXT);
        let mut invitations = Vec::<String>::new();
        let mut created = None;
        if let Some(creates) = &create {
            let mut raw = phase(
                tx,
                sql.create.0,
                &[
                    owner.clone(),
                    user.clone(),
                    op.clone(),
                    (&email, Type::TEXT),
                    (creates, Type::TEXT),
                ],
            )
            .await?;
            let events =
                calendar_event::CreatedEvents::parse(&raw).ok_or_else(invalid_event_result)?;
            if !events.ids.is_empty() {
                let bookings = phase(
                    tx,
                    sql.bookings.0,
                    &[
                        owner.clone(),
                        user.clone(),
                        op.clone(),
                        (&events.ids, Type::INT8_ARRAY),
                    ],
                )
                .await?;
                let organizer = calendar_event::extract_delegated_from(creates);
                let organizer = organizer.as_deref().unwrap_or(&email);
                let rows = tx
                    .query(
                        sql.invites.0,
                        &[
                            owner.clone(),
                            user.clone(),
                            (&events.ids, Type::INT8_ARRAY),
                            (&organizer, Type::TEXT),
                            (&"", Type::TEXT),
                        ],
                    )
                    .await?;
                for row in rows {
                    invitations.push(row.try_get(0).map_err(|_| invalid_event_result())?);
                }
                raw = events
                    .with_bookings(&bookings)
                    .ok_or_else(invalid_event_result)?;
            }
            created = Some(raw);
        }
        let mut updated = None;
        if let Some(updates) = &update {
            updated = Some(
                phase(
                    tx,
                    sql.update.0,
                    &[
                        owner.clone(),
                        user.clone(),
                        op.clone(),
                        (updates, Type::TEXT),
                    ],
                )
                .await?,
            );
        }
        let mut destroyed = None;
        if let Some(ids) = &ids {
            destroyed = Some(
                phase(
                    tx,
                    sql.destroy.0,
                    &[owner, user, op, (ids, Type::INT8_ARRAY)],
                )
                .await?,
            );
        }
        let merged = calendar_event::merge_set_results(
            created.as_deref(),
            updated.as_deref(),
            destroyed.as_deref(),
            &bad,
        )
        .ok_or_else(invalid_event_result)?;
        Ok((merged, invitations))
    };
    let outcome = cx
        .tx_factory
        .run_mailbox_effect_write(&cap, &envelope, deadline, body)
        .await;
    settle(outcome, project)
}

/// Go `dispatchSet` (handler.go:1754): present phases in one scoped
/// transaction (create, update, destroy), merged with sorted keys, malformed
/// destroy ids folded into `notDestroyed`. `$1` mailbox, `$2` actor (Go's set
/// reducers do not take it; the tail guards it), payload `$3`.
pub(crate) async fn set_batch(
    cx: &Cx<'_>,
    scope: &Scope,
    sql: SetSql,
    create: Option<&str>,
    update: Option<&str>,
    destroy: Option<&[String]>,
) -> Result<String, MethodError> {
    if ![sql.create, sql.update, sql.destroy]
        .iter()
        .all(|statement| owner_bound(statement, Shape::Read, 1))
    {
        return Err(refuse(cx, "set"));
    }
    let create = create.filter(|raw| is_object(raw)).map(str::to_owned);
    let update = update.filter(|raw| is_object(raw)).map(str::to_owned);
    let (ids, bad) = match destroy {
        Some(ids) if !ids.is_empty() => {
            let (valid, bad) = parse_id_list(ids);
            (Some(valid.unwrap_or_default()), bad)
        }
        _ => (None, Vec::new()),
    };
    if create.is_none() && update.is_none() && ids.is_none() {
        return Ok("{}".to_owned());
    }
    let project = projection(cx.method.name);
    let tx_factory = &cx.tx_factory;
    let principal = scope.principal().map_err(|failure| project(&failure))?;
    let forbidden = || {
        MethodError::new(
            "forbidden",
            "insufficient delegate permission for this method",
        )
    };
    let Ok(operation) = crate::http::random_bytes() else {
        return Err(MethodError::server_fail());
    };
    let envelope = envelope(cx, scope, operation);
    let mailbox = scope.mailbox;
    let actor = scope.auth.actor().get();
    let deadline = Instant::now() + crate::http::COMMAND_DEADLINE;
    let body = async move |tx: &mut MailboxTx<ReadWrite>| {
        let mut parts = Vec::new();
        if let Some(create) = &create {
            parts.push(
                phase(
                    tx,
                    sql.create,
                    &[
                        (&mailbox, Type::INT8),
                        (&actor, Type::INT8),
                        (create, Type::TEXT),
                    ],
                )
                .await?,
            );
        }
        if let Some(update) = &update {
            parts.push(
                phase(
                    tx,
                    sql.update,
                    &[
                        (&mailbox, Type::INT8),
                        (&actor, Type::INT8),
                        (update, Type::TEXT),
                    ],
                )
                .await?,
            );
        }
        if let Some(ids) = &ids {
            parts.push(
                phase(
                    tx,
                    sql.destroy,
                    &[
                        (&mailbox, Type::INT8),
                        (&actor, Type::INT8),
                        (ids, Type::INT8_ARRAY),
                    ],
                )
                .await?,
            );
        }
        Ok(parts)
    };
    let outcome = match cx.method.gate {
        Gate::Submit => {
            let cap = principal.require_submit().map_err(|_| forbidden())?;
            tx_factory
                .run_mailbox_submit_effect_write(&cap, &envelope, deadline, body)
                .await
        }
        Gate::Collaborate => {
            let cap = principal.require_collaborate().map_err(|_| forbidden())?;
            tx_factory
                .run_mailbox_collaborate_effect_write(&cap, &envelope, deadline, body)
                .await
        }
        Gate::Personal => {
            principal.require_owner().map_err(|_| forbidden())?;
            let cap = principal.require_mutate().map_err(|_| forbidden())?;
            tx_factory
                .run_mailbox_effect_write(&cap, &envelope, deadline, body)
                .await
        }
        Gate::Mutate | Gate::Read => {
            let cap = principal.require_mutate().map_err(|_| forbidden())?;
            tx_factory
                .run_mailbox_effect_write(&cap, &envelope, deadline, body)
                .await
        }
    };
    let parts = settle(outcome, projection(cx.method.name))?;
    let mut merged: BTreeMap<String, Box<RawValue>> = BTreeMap::new();
    for part in &parts {
        // Go ignores a phase result that is not an object (mergeSetResults).
        if let Ok(object) = serde_json::from_str::<BTreeMap<String, Box<RawValue>>>(part) {
            merged.extend(object);
        }
    }
    let merged =
        crate::http::reply::marshal_sorted(&merged).ok_or_else(MethodError::server_fail)?;
    crate::http::set::add_not_destroyed(&merged, &bad).ok_or_else(MethodError::server_fail)
}

/// Calendar/getShared (calendar_a3.go:60): Go's unscoped
/// `Call(jmap_calendar_get_shared, user.UserID, ownerEmail)`. The viewer is
/// the seam-bound actor `$2`; the scope mailbox `$1` only sets the GUC.
const CALENDAR_GET_SHARED: &str = crate::sql::SEAM_CALENDAR_GET_SHARED.sql;

/// CalendarEvent/getShared (calendar_a3.go:97): Go's unscoped
/// `jmap_calendar_event_get_shared(user.UserID, ownerEmail, after, before)`.
const CALENDAR_EVENT_GET_SHARED: &str = crate::sql::SEAM_CALENDAR_EVENT_GET_SHARED.sql;

/// QuickStep/apply (quicksteps.go:147-165, one `dbscope.RunScoped`
/// transaction): the message lookup in the scope mailbox, then the reducer.
/// NULL when the message is not in the scope mailbox (the family answers Go's
/// `notFound "message not found"`); `''` (void) once the reducer ran.
const QUICK_STEP_APPLY: &str = crate::sql::SEAM_QUICK_STEP_APPLY.sql;

/// Reviewed non-reducer scoped statements: Go statements that are not one
/// `CallScoped` reducer call with `$1` first, ported scoped (template
/// requirement 3). Each variant names its method and its exact SQL with `$1` =
/// scope mailbox and `$2` = verified actor (`$3` = operation for a write), and
/// carries only non-identity params. Adding a variant is a seam edit and needs
/// a Fable review; family code passes a variant, never SQL.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum ScopedQuery<'a> {
    /// Calendar/getShared, calendar_a3.go:60 (READ ONLY).
    CalendarGetShared { owner_email: &'a str },
    /// CalendarEvent/getShared, calendar_a3.go:97 (READ ONLY; `None` is NULL).
    CalendarEventGetShared {
        owner_email: &'a str,
        after: Option<&'a str>,
        before: Option<&'a str>,
    },
    /// QuickStep/apply, quicksteps.go:147-165 (scoped write).
    QuickStepApply { id: i64, message: i64 },
}

impl ScopedQuery<'_> {
    /// The method and statement shape determine the bound prefix.
    fn spec(self) -> (&'static str, Shape, &'static str) {
        match self {
            ScopedQuery::CalendarGetShared { .. } => {
                ("Calendar/getShared", Shape::Read, CALENDAR_GET_SHARED)
            }
            ScopedQuery::CalendarEventGetShared { .. } => (
                "CalendarEvent/getShared",
                Shape::Read,
                CALENDAR_EVENT_GET_SHARED,
            ),
            ScopedQuery::QuickStepApply { .. } => {
                ("QuickStep/apply", Shape::Write, QUICK_STEP_APPLY)
            }
        }
    }

    /// Family params after the seam-bound placeholders.
    #[cfg(test)]
    fn arity(self) -> usize {
        match self {
            ScopedQuery::CalendarGetShared { .. } => 1,
            ScopedQuery::CalendarEventGetShared { .. } => 3,
            ScopedQuery::QuickStepApply { .. } => 2,
        }
    }
}

/// Run one reviewed scoped statement under its own method only: READ ONLY for
/// a read, read-write for a write; the seam binds `$1`, `$2` (and `$3`).
pub(crate) async fn query(
    cx: &Cx<'_>,
    scope: &Scope,
    statement: ScopedQuery<'_>,
) -> Result<String, MethodError> {
    let (method, shape, sql) = statement.spec();
    if method != cx.method.name {
        return Err(refuse(cx, "scoped query"));
    }
    match (statement, shape) {
        (ScopedQuery::CalendarGetShared { owner_email }, Shape::Read) => {
            scoped_read(cx, scope, sql, &[(&owner_email, Type::TEXT)]).await
        }
        (
            ScopedQuery::CalendarEventGetShared {
                owner_email,
                after,
                before,
            },
            Shape::Read,
        ) => {
            scoped_read(
                cx,
                scope,
                sql,
                &[
                    (&owner_email, Type::TEXT),
                    (&after, Type::TEXT),
                    (&before, Type::TEXT),
                ],
            )
            .await
        }
        (ScopedQuery::QuickStepApply { id, message }, Shape::Write) => {
            scoped_write(cx, scope, sql, &[(&id, Type::INT8), (&message, Type::INT8)]).await
        }
        _ => Err(refuse(cx, "scoped query")),
    }
}

/// The manager mailbox the caller may answer for: grant first (recorded
/// security divergence S-2), so an ungranted caller learns neither the mailbox
/// nor its events. `$1` is the session user (user GUC, FORCE RLS).
const DELEGATE_MAILBOX: &str = crate::sql::SEAM_DELEGATE_MAILBOX.sql;
/// calendar.go:716: `p_attendee_email` is the manager address, `p_on_behalf_of`
/// the seam-bound actor `$2` (the reducer checks and locks the grant).
const DELEGATE_RSVP: &str = crate::sql::SEAM_DELEGATE_RSVP.sql;

/// Go's CalendarEvent/rsvp delegate arm (calendar.go:701-720). The manager
/// scope is built here from a grant row the caller holds and never leaves this
/// function; a suspended or detached manager mailbox is not written (Rust-only,
/// recorded divergence).
pub(crate) async fn rsvp_on_behalf(
    cx: &Cx<'_>,
    manager_email: &str,
    event: i64,
    status: &str,
) -> Result<String, MethodError> {
    if cx.method.name != "CalendarEvent/rsvp" {
        return Err(refuse(cx, "rsvp on behalf"));
    }
    let missing = || MethodError::new("notFound", "manager mailbox not found");
    let tx_factory = &cx.tx_factory;
    let user_principal = tx_factory
        .mint_capability_user(cx.primary.actor(), "", "")
        .await
        .map_err(|_| missing())?;
    let rows = tx_factory
        .run_user_read_pipelined(
            &user_principal,
            DELEGATE_MAILBOX,
            &[(&cx.user, Type::INT8), (&manager_email, Type::TEXT)],
        )
        .await
        .map_err(|error| {
            eprintln!(
                "setjoin-gateway: jmap CalendarEvent/rsvp manager lookup failed: sqlstate={}",
                error.sqlstate.as_deref().unwrap_or("none")
            );
            missing()
        })?;
    let manager = rows
        .first()
        .and_then(|row| row.try_get::<_, i64>(0).ok())
        .ok_or_else(missing)?;
    let mb_id = MailboxId::new(manager).map_err(|_| missing())?;
    let principal = tx_factory
        .mint_capability_mailbox(cx.primary.actor(), mb_id, "", "")
        .await
        .map_err(|err| match err {
            PrincipalError::MailboxBlocked => {
                MethodError::new("forbidden", "mailbox access is suspended or detached")
            }
            _ => missing(),
        })?;
    let cap = principal.require_manage_calendar().map_err(|_| missing())?;
    let Ok(operation) = crate::http::random_bytes() else {
        return Err(MethodError::server_fail());
    };
    let envelope = CommandEnvelope {
        operation: OperationId(operation),
        authority: JmapScope::for_mailbox(
            principal.actor(),
            principal.mailbox(),
            crate::http::REQUEST_AUTHORITY_GENERATION,
        )
        .authority(),
        binding: setjoin_db::lifecycle::accepted_contract(),
        payload_digest: Digest(Sha256::digest(cx.args.as_bytes()).into()),
        command: (),
    };
    let actor = principal.actor().get();
    let op_hex = operation_hex(envelope.operation);
    let outcome = tx_factory
        .run_calendar_write_pipelined(
            &cap,
            &envelope,
            Instant::now() + crate::http::COMMAND_DEADLINE,
            DELEGATE_RSVP,
            &[
                (&manager, Type::INT8),
                (&actor, Type::INT8),
                (&op_hex, Type::TEXT),
                (&event, Type::INT8),
                (&manager_email, Type::TEXT),
                (&status, Type::TEXT),
            ],
            |rows| first_text(&rows),
        )
        .await;
    settle(outcome, projection(cx.method.name))
}

/// iMIP egress for the running method's verified caller. The egress rules
/// live in `crate::http::imip` (egress is not a database seam); this hop gates
/// the method, bounds the messages per method call (per `Cx`) and supplies the caller's
/// identity, never a family value. Every drop is logged with its uid.
pub(crate) fn send_imip(cx: &Cx<'_>, mail: Imip) {
    if !crate::http::imip::METHODS.contains(&cx.method.name) {
        let _ = refuse(cx, "imip egress");
        return;
    }
    let sent = cx.egress.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
    if sent >= crate::http::imip::MAX_MESSAGES_PER_REQUEST {
        crate::http::imip::dropped(
            cx.method.name,
            &mail.message_id,
            "per-request message bound",
        );
        return;
    }
    let Some(calendar) = cx
        .calendar
        .filter(|_| cx.services.is_some_and(|s| s.store.is_some()))
    else {
        crate::http::imip::dropped(cx.method.name, &mail.message_id, "no object store");
        return;
    };
    calendar.send(
        cx.tx_factory.clone(),
        cx.primary.actor(),
        cx.method.name,
        mail,
    )
}

/// Parse an explicit JMAP `ids` slice into `(Some(valid), bad)` (#252).
/// An empty slice returns `(Some(vec![]), vec![])` so reducers receive SQL
/// `ARRAY[]::bigint[]` (empty result) rather than `NULL` (all rows). Callers
/// handle omitted/`null` `ids` as `(None, vec![])` before calling this helper.
pub(crate) fn parse_id_list(ids: &[String]) -> (Option<Vec<i64>>, Vec<String>) {
    let mut valid = Vec::with_capacity(ids.len());
    let mut bad = Vec::new();
    for id in ids {
        match crate::http::get::parse_id(id) {
            Some(value) => valid.push(value),
            None => bad.push(id.clone()),
        }
    }
    (Some(valid), bad)
}

/// Go `addNotFound`.
pub(crate) fn not_found(raw: &str, bad: &[String]) -> String {
    crate::http::get::add_not_found(raw, bad).unwrap_or_else(|| raw.to_owned())
}

/// Go `sinceStateError`.
pub(crate) fn since_state(state: &str) -> Result<(), MethodError> {
    if crate::http::changes::since_state_is_well_formed(state) {
        Ok(())
    } else {
        Err(MethodError::new(
            "cannotCalculateChanges",
            "client must resync (malformed sinceState)",
        ))
    }
}

const CALENDAR_DELEGATES: &str = crate::sql::WORKER_CALENDAR_DELEGATES.sql;

/// Go `h.workerPool` reads (task_lists.go, calendar_a3.go:197). `$1` is the verified user.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum WorkerRead {
    /// TaskList/get, task_lists.go:56.
    TaskListGet,
    /// TaskList/tasks, task_lists.go:228.
    TaskListTasks { list: i64 },
    /// TaskListMember/set, task_lists.go:198.
    TaskListRoster { list: i64 },
    /// TaskAssigned/get, task_lists.go:287.
    TasksAssignedToMe,
    /// Calendar/delegateList, calendar_a3.go:197.
    CalendarDelegates,
}

impl WorkerRead {
    fn spec(self) -> (&'static str, &'static str) {
        match self {
            WorkerRead::TaskListGet => ("TaskList/get", crate::sql::WORKER_TASK_LIST_GET.sql),
            WorkerRead::TaskListTasks { .. } => {
                ("TaskList/tasks", crate::sql::WORKER_TASK_LIST_TASKS.sql)
            }
            WorkerRead::TaskListRoster { .. } => (
                "TaskListMember/set",
                crate::sql::WORKER_TASK_LIST_GET_ROSTER.sql,
            ),
            WorkerRead::TasksAssignedToMe => (
                "TaskAssigned/get",
                crate::sql::WORKER_TASKS_ASSIGNED_TO_ME.sql,
            ),
            WorkerRead::CalendarDelegates => ("Calendar/delegateList", CALENDAR_DELEGATES),
        }
    }

    fn arity(self) -> usize {
        match self {
            WorkerRead::TaskListTasks { .. } | WorkerRead::TaskListRoster { .. } => 2,
            _ => 1,
        }
    }
}

/// Go `h.workerPool` writes (autocommit single statements). `$1` is the verified user.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum WorkerWrite<'a> {
    /// TaskList/set create, task_lists.go:90 (`color` is Go's `*string`: `None` binds NULL).
    CreateList {
        name: &'a str,
        color: Option<&'a str>,
    },
    /// TaskList/set update, task_lists.go:114 (`patch` is the JSON patch object).
    UpdateList { list: i64, patch: &'a str },
    /// TaskList/set destroy, task_lists.go:133.
    DeleteList { list: i64 },
    /// TaskListMember/set add, task_lists.go:172.
    AddMember { list: i64, email: &'a str },
    /// TaskListMember/set remove, task_lists.go:185.
    RemoveMember { list: i64, member: i64 },
    /// TaskList/taskSet, task_lists.go:271 (JSON texts; `None` is NULL).
    SetTasks {
        list: i64,
        creates: Option<&'a str>,
        updates: Option<&'a str>,
        destroys: Option<&'a str>,
    },
    /// TaskAssigned/setStatus, task_lists.go:310.
    SetAssigneeStatus { task: i64, status: &'a str },
}

impl WorkerWrite<'_> {
    fn spec(self) -> (&'static str, &'static str) {
        match self {
            WorkerWrite::CreateList { .. } => {
                ("TaskList/set", crate::sql::WORKER_TASK_LIST_CREATE.sql)
            }
            WorkerWrite::UpdateList { .. } => {
                ("TaskList/set", crate::sql::WORKER_TASK_LIST_UPDATE.sql)
            }
            WorkerWrite::DeleteList { .. } => {
                ("TaskList/set", crate::sql::WORKER_TASK_LIST_DELETE.sql)
            }
            WorkerWrite::AddMember { .. } => (
                "TaskListMember/set",
                crate::sql::WORKER_TASK_LIST_ADD_MEMBER.sql,
            ),
            WorkerWrite::RemoveMember { .. } => (
                "TaskListMember/set",
                crate::sql::WORKER_TASK_LIST_REMOVE_MEMBER.sql,
            ),
            WorkerWrite::SetTasks { .. } => (
                "TaskList/taskSet",
                crate::sql::WORKER_TASK_LIST_TASK_SET.sql,
            ),
            WorkerWrite::SetAssigneeStatus { .. } => (
                "TaskAssigned/setStatus",
                crate::sql::WORKER_TASK_ASSIGNEE_SET_STATUS.sql,
            ),
        }
    }

    fn arity(self) -> usize {
        match self {
            WorkerWrite::DeleteList { .. } => 2,
            WorkerWrite::SetTasks { .. } => 5,
            _ => 3,
        }
    }
}

/// A Go worker-pool read: READ ONLY with the user GUC on the worker credential.
pub(crate) async fn worker_read(cx: &Cx<'_>, statement: WorkerRead) -> Result<String, MethodError> {
    let (method, sql) = statement.spec();
    if method != cx.method.name || !WORKER_METHODS.contains(&method) {
        return Err(refuse(cx, "worker read"));
    }
    let Some(services) = cx.services else {
        return Err(MethodError::server_fail());
    };
    let project = projection(cx.method.name);
    let list = match statement {
        WorkerRead::TaskListTasks { list } | WorkerRead::TaskListRoster { list } => Some(list),
        _ => None,
    };
    // The user binding is the authenticated actor itself, never `Cx::user` (#427).
    let user = cx.primary.actor().get();
    let mut bindings: Vec<Param<'_>> = vec![(&user, Type::INT8)];
    if let Some(list) = &list {
        bindings.push((list, Type::INT8));
    }
    let rows = worker_user_read(&services.worker, cx.primary.actor(), sql, &bindings)
        .await
        .map_err(|failure| project(&failure))?;
    first_text(&rows).map_err(|failure| project(&failure))
}

async fn worker_user_read(
    worker_pool: &crate::ports::Worker,
    actor: setjoin_contracts::ids::ActorId,
    sql: &'static str,
    params: &[Param<'_>],
) -> Result<Vec<Row>, StatementFailure> {
    worker_pool
        .scoped_read(crate::ports::ScopedStatement {
            actor,
            mailbox: None,
            sql,
            params,
        })
        .await
}

async fn worker_user_write(
    worker_pool: &crate::ports::Worker,
    actor: setjoin_contracts::ids::ActorId,
    operation: OperationId,
    sql: &'static str,
    params: &[Param<'_>],
    decode: crate::ports::DecodeText,
) -> CommandOutcome<String, StatementFailure> {
    let deadline = Instant::now() + std::time::Duration::from_secs(30);
    worker_pool
        .family_write(
            crate::ports::ScopedStatement {
                actor,
                mailbox: None,
                sql,
                params,
            },
            operation,
            deadline,
            decode,
        )
        .await
}

/// A Go worker-pool write: one statement in its own transaction with the user GUC.
pub(crate) async fn worker_write(
    cx: &Cx<'_>,
    statement: WorkerWrite<'_>,
) -> Result<String, MethodError> {
    let (method, sql) = statement.spec();
    if method != cx.method.name || !WORKER_METHODS.contains(&method) {
        return Err(refuse(cx, "worker write"));
    }
    let Some(services) = cx.services else {
        return Err(MethodError::server_fail());
    };
    let Ok(operation) = crate::http::random_bytes() else {
        return Err(MethodError::server_fail());
    };
    let worker = &services.worker;
    let actor = cx.primary.actor();
    let operation = OperationId(operation);
    let user = cx.primary.actor().get();
    let decode = first_text;
    let outcome = match statement {
        WorkerWrite::CreateList { name, color } => {
            worker_user_write(
                worker,
                actor,
                operation,
                sql,
                &[
                    (&user, Type::INT8),
                    (&name, Type::TEXT),
                    (&color, Type::TEXT),
                ],
                decode,
            )
            .await
        }
        WorkerWrite::UpdateList { list, patch } => {
            worker_user_write(
                worker,
                actor,
                operation,
                sql,
                &[
                    (&user, Type::INT8),
                    (&list, Type::INT8),
                    (&patch, Type::TEXT),
                ],
                decode,
            )
            .await
        }
        WorkerWrite::DeleteList { list } => {
            worker_user_write(
                worker,
                actor,
                operation,
                sql,
                &[(&user, Type::INT8), (&list, Type::INT8)],
                decode,
            )
            .await
        }
        WorkerWrite::AddMember { list, email } => {
            worker_user_write(
                worker,
                actor,
                operation,
                sql,
                &[
                    (&user, Type::INT8),
                    (&list, Type::INT8),
                    (&email, Type::TEXT),
                ],
                decode,
            )
            .await
        }
        WorkerWrite::RemoveMember { list, member } => {
            worker_user_write(
                worker,
                actor,
                operation,
                sql,
                &[
                    (&user, Type::INT8),
                    (&list, Type::INT8),
                    (&member, Type::INT8),
                ],
                decode,
            )
            .await
        }
        WorkerWrite::SetTasks {
            list,
            creates,
            updates,
            destroys,
        } => {
            worker_user_write(
                worker,
                actor,
                operation,
                sql,
                &[
                    (&user, Type::INT8),
                    (&list, Type::INT8),
                    (&creates, Type::TEXT),
                    (&updates, Type::TEXT),
                    (&destroys, Type::TEXT),
                ],
                decode,
            )
            .await
        }
        WorkerWrite::SetAssigneeStatus { task, status } => {
            worker_user_write(
                worker,
                actor,
                operation,
                sql,
                &[
                    (&user, Type::INT8),
                    (&task, Type::INT8),
                    (&status, Type::TEXT),
                ],
                decode,
            )
            .await
        }
    };
    settle(outcome, projection(cx.method.name))
}

/// Every worker read variant (tests and the schema guard).
#[cfg(test)]
const WORKER_READS: [WorkerRead; 5] = [
    WorkerRead::TaskListGet,
    WorkerRead::TaskListTasks { list: 1 },
    WorkerRead::TaskListRoster { list: 1 },
    WorkerRead::TasksAssignedToMe,
    WorkerRead::CalendarDelegates,
];

/// Every worker write variant (tests and the schema guard).
#[cfg(test)]
const WORKER_WRITES: [WorkerWrite<'static>; 7] = [
    WorkerWrite::CreateList {
        name: "",
        color: None,
    },
    WorkerWrite::UpdateList {
        list: 1,
        patch: "{}",
    },
    WorkerWrite::DeleteList { list: 1 },
    WorkerWrite::AddMember { list: 1, email: "" },
    WorkerWrite::RemoveMember { list: 1, member: 1 },
    WorkerWrite::SetTasks {
        list: 1,
        creates: None,
        updates: None,
        destroys: None,
    },
    WorkerWrite::SetAssigneeStatus {
        task: 1,
        status: "",
    },
];

/// Every scoped query variant (tests and the schema guard).
#[cfg(test)]
const SCOPED_QUERIES: [ScopedQuery<'static>; 3] = [
    ScopedQuery::CalendarGetShared { owner_email: "" },
    ScopedQuery::CalendarEventGetShared {
        owner_email: "",
        after: None,
        before: None,
    },
    ScopedQuery::QuickStepApply { id: 1, message: 1 },
];

/// Test-only scoped read without the shape check (the GUC probe in account.rs).
#[cfg(test)]
pub(super) async fn read_unchecked(
    cx: &Cx<'_>,
    scope: &Scope,
    sql: &'static str,
) -> Result<String, MethodError> {
    let tx = &cx.tx_factory;
    let cap = scope
        .principal()
        .map_err(|failure| reducer_error::project(&failure))?
        .require_read()
        .map_err(|_| MethodError::new("forbidden", "mailbox mail-read grant required"))?;
    let rows = tx
        .run_mailbox_read_pipelined(&cap, sql, &[])
        .await
        .map_err(|failure| reducer_error::project(&failure))?;
    first_text(&rows).map_err(|failure| reducer_error::project(&failure))
}

#[cfg(test)]
mod catalog_tests {
    use super::super::literals;

    #[test]
    fn production_set_macros_match_the_schema_and_actor_checks() {
        use crate::http::family::seam::set_sql;
        for (prefix, statements) in [
            ("jmap_task", set_sql!("jmap_task")),
            ("jmap_addressbook", set_sql!("jmap_addressbook")),
            ("jmap_contact_group", set_sql!("jmap_contact_group")),
            ("jmap_contact", set_sql!("jmap_contact")),
        ] {
            let fixture = format!(r#"const SET: SetSql=set_sql!("{prefix}");"#);
            let scanned = literals::family_sql("task.rs", &fixture);
            assert!(
                scanned.violations.is_empty(),
                "{prefix}: {:?}",
                scanned.violations
            );
            assert_eq!(
                scanned.statements,
                [statements.create, statements.update, statements.destroy],
                "{prefix}"
            );
        }
    }
}

#[cfg(test)]
mod tests {
    // Arbitrary statements are confined to negative probes in this test module.
    /// A scoped read statement: Go's reducer call plus the actor guard ($2 actor).
    /// Family params start at `$3`; `$2` may only be the reducer's second argument.
    macro_rules! read_sql {
        ($sql:literal) => {
            $crate::http::family::seam::Sql::from_seam_macro(concat!($sql, " WHERE $2::bigint>0"))
        };
    }

    /// A scoped write statement: Go's reducer call plus the operation guard ($2 actor, $3 operation).
    /// Family params start at `$4`.
    macro_rules! write_sql {
        ($sql:literal) => {
            $crate::http::family::seam::Sql::from_seam_macro(concat!(
                $sql,
                " WHERE $2::bigint>0 AND $3::text<>''"
            ))
        };
    }

    /// Go `dispatchSet` statements for reducer prefix `$p` (handler.go:1754):
    /// `$1` mailbox, `$2` actor (guard only), payload `$3`.
    macro_rules! set_sql {
        ($p:literal) => {
            $crate::http::family::seam::SetSql::new(
                concat!(
                    "SELECT ",
                    $p,
                    "_set_create($1,$3::text::jsonb)::text WHERE $2::bigint>0"
                ),
                concat!(
                    "SELECT ",
                    $p,
                    "_set_update($1,$3::text::jsonb)::text WHERE $2::bigint>0"
                ),
                concat!(
                    "SELECT ",
                    $p,
                    "_set_destroy($1,$3::bigint[])::text WHERE $2::bigint>0"
                ),
            )
        };
    }

    use std::collections::BTreeSet;

    use crate::ports::JmapScope;
    use setjoin_contracts::ids::{ActorId, Generation, MailboxId};

    use super::*;
    use crate::http::family::{Gate, Method, Reply};

    const METHOD_METADATA: &str =
        include_str!("../../../../../../../bins/setjoind/data/jmap_methods.tsv");

    #[test]
    fn occurrence_write_binds_actor_before_master_and_patch() {
        let entry = &crate::sql::FAMILY_JMAP_CALENDAR_EVENT_SET_OCCURRENCE;
        assert!(owner_bound(entry.sql, Shape::Write, 4));
        assert!(entry.sql.starts_with(
            "SELECT jmap_calendar_event_set_occurrence_as_actor($1,$2,$4,$5::text::timestamptz,$6,$7::text::jsonb)"
        ));
    }

    #[test]
    fn calendar_availability_binds_mailbox_and_actor_before_person_ids() {
        use setjoin_sql_catalog::{ColumnSpec, RlsCheck, SqlScope};

        let id = "jmap.family.calendar_query_availability";
        let mut matching = crate::sql::SQL_CONTRACTS
            .iter()
            .filter(|entry| entry.id == id);
        let entry = matching
            .next()
            .expect("availability read is in the audited catalog");
        assert!(matching.next().is_none());
        assert_eq!(entry.scope, SqlScope::MailboxReadOnly);
        assert_eq!(entry.rls_check, RlsCheck::PrepareAndExplain);
        assert_eq!(entry.sql, "SELECT calendar_query_availability($1,$2,$3::bigint[],$4::text::jsonb,$5,$6)::text WHERE $2::bigint>0");
        assert_eq!(
            entry.params,
            &[
                Type::INT8,
                Type::INT8,
                Type::INT8_ARRAY,
                Type::TEXT,
                Type::INT4,
                Type::TEXT
            ]
        );
        assert_eq!(entry.columns, &[ColumnSpec::unnamed(Type::TEXT)]);
        assert!(owner_bound(entry.sql, Shape::Read, 4));
        assert!(!owner_bound(entry.sql, Shape::Write, 4));
    }

    #[test]
    fn owner_bound_accepts_only_anchored_reducer_calls() {
        for (sql, params) in [
            (read_sql!("SELECT reminders_get($1,$3,$4)::text").0, 2),
            (read_sql!("SELECT reminder_list($1)::text").0, 0),
            (read_sql!("SELECT mail_work_get($1,$2,$3)::text").0, 1),
            (
                read_sql!("SELECT mail_draft_get($1,$2,$3::text[]::uuid[])::text").0,
                1,
            ),
            (
                read_sql!(
                    "SELECT mail_work_metrics_get($1,$2,$3::text::date,$4::text::date,$5)::text"
                )
                .0,
                3,
            ),
        ] {
            assert!(owner_bound(sql, Shape::Read, params), "{sql}");
        }
        for (sql, params) in [
            (
                write_sql!("SELECT reminder_snooze($1,$4,$5::text::timestamptz,$6)::text").0,
                3,
            ),
            (write_sql!("SELECT reminder_dismiss_all($1,$4)::text").0, 1),
            (write_sql!("SELECT mail_work_set($1,$2,$4)::text").0, 1),
            (
                write_sql!("SELECT mail_draft_replace($1,$2,$3::text::uuid,$4)::text").0,
                1,
            ),
        ] {
            assert!(owner_bound(sql, Shape::Write, params), "{sql}");
        }
        let set = set_sql!("jmap_task");
        for statement in [set.create, set.update, set.destroy] {
            assert!(owner_bound(statement, Shape::Read, 1), "{statement}");
        }
    }

    #[test]
    fn owner_bound_rejects_everything_else() {
        for (sql, params) in [
            ("SELECT f($1)::text", 0),
            (read_sql!("SELECT f($1) UNION SELECT g($2)").0, 0),
            (read_sql!("SELECT f($2,$1)::text").0, 0),
            (read_sql!("SELECT f($10)::text").0, 0),
            (read_sql!("SELECT f($1,(SELECT 1))::text").0, 0),
            ("SELECT f($1)::text WHERE $2::bigint>0; SELECT 1", 0),
            (read_sql!("SELECT x FROM t WHERE mailbox_id=$1").0, 0),
            (read_sql!("SELECT f($1,$0)::text").0, 0),
            (read_sql!("SELECT f($1,$02)::text").0, 0),
            ("SELECT f($1)::text WHERE $2::bigint>0 -- x", 0),
            ("SELECT f($1)::text/* x */ WHERE $2::bigint>0", 0),
            (read_sql!("select f($1)::text").0, 0),
            (read_sql!("SELECT public.f($1)::text").0, 0),
            (read_sql!("SELECT f($1, $3)::text").0, 1),
            ("SELECT f($1)::text WHERE $2::bigint>0 OR TRUE", 0),
            (write_sql!("SELECT f($1)::text").0, 0),
        ] {
            assert!(!owner_bound(sql, Shape::Read, params), "{sql}");
        }
        assert!(
            !owner_bound(read_sql!("SELECT f($1)::text").0, Shape::Write, 0),
            "a read tail on a write"
        );
        assert!(read_sql!("SELECT f($1)::text").0.ends_with(READ_TAIL));
        assert!(write_sql!("SELECT f($1)::text").0.ends_with(WRITE_TAIL));
    }

    /// `$2` is the seam-bound actor and `$1`/`$3` the seam's mailbox and
    /// operation: none of them may move, and the family params are exactly the
    /// placeholders above them. (Which reducer argument is the actor is a
    /// schema fact: `db::actor_arguments_are_seam_bound`.)
    #[test]
    fn the_actor_slot_takes_only_the_seam_actor() {
        for (sql, shape, params) in [
            (read_sql!("SELECT f($1,$3,$2)::text").0, Shape::Read, 1),
            (read_sql!("SELECT f($1,$2,$2)::text").0, Shape::Read, 0),
            (write_sql!("SELECT f($1,$4,$2)::text").0, Shape::Write, 1),
            (read_sql!("SELECT f($1,$2,$1)::text").0, Shape::Read, 0),
            (write_sql!("SELECT f($1,$3,$4)::text").0, Shape::Write, 1),
            (write_sql!("SELECT f($1,$4,$5,$3)::text").0, Shape::Write, 2),
            (
                read_sql!("SELECT f($1,$2::bigint[])::text").0,
                Shape::Read,
                1,
            ),
            (read_sql!("SELECT f($1,$3)::text").0, Shape::Read, 0),
            (read_sql!("SELECT f($1,$3)::text").0, Shape::Read, 2),
            (write_sql!("SELECT f($1,$4)::text").0, Shape::Write, 0),
            (write_sql!("SELECT f($1,$2)::text").0, Shape::Write, 1),
        ] {
            assert!(
                !owner_bound(sql, shape, params),
                "{sql} ({shape:?}, {params})"
            );
        }
    }

    #[test]
    fn worker_table_is_closed_and_user_keyed() {
        let highest = |sql: &str| {
            Regex::new(r"\$([0-9]+)")
                .expect("placeholder pattern")
                .captures_iter(sql)
                .map(|c| c[1].parse::<usize>().expect("placeholder"))
                .max()
                .unwrap_or(0)
        };
        let user_keyed = |sql: &str| {
            Regex::new(r"^SELECT [a-z_]+\(\$1[,)]")
                .expect("call pattern")
                .is_match(sql)
                || sql.contains("d.user_id = $1")
        };
        let mut methods = BTreeSet::new();
        for statement in WORKER_READS {
            let (method, sql) = statement.spec();
            assert!(user_keyed(sql), "{sql}");
            assert_eq!(highest(sql), statement.arity(), "{sql}");
            methods.insert(method);
        }
        for statement in WORKER_WRITES {
            let (method, sql) = statement.spec();
            assert!(user_keyed(sql), "{sql}");
            assert_eq!(highest(sql), statement.arity(), "{sql}");
            methods.insert(method);
        }
        let expected: BTreeSet<&str> = WORKER_METHODS.iter().copied().collect();
        assert_eq!(methods, expected);
        assert!(
            matches!(
                WORKER_WRITES[0],
                WorkerWrite::CreateList { color: None, .. }
            ),
            "Go's *string color: an absent color binds NULL"
        );
    }

    /// Exhaustive on purpose: a new variant does not compile until it is
    /// numbered here and listed in `SCOPED_QUERIES`.
    fn position(statement: ScopedQuery<'_>) -> usize {
        match statement {
            ScopedQuery::CalendarGetShared { .. } => 0,
            ScopedQuery::CalendarEventGetShared { .. } => 1,
            ScopedQuery::QuickStepApply { .. } => 2,
        }
    }

    #[test]
    fn scoped_queries_are_closed_and_bound() {
        let positions: Vec<usize> = SCOPED_QUERIES
            .iter()
            .map(|statement| position(*statement))
            .collect();
        assert_eq!(positions, (0..SCOPED_QUERIES.len()).collect::<Vec<_>>());
        let placeholder = Regex::new(r"\$([0-9]+)").expect("placeholder pattern");
        let mut methods = BTreeSet::new();
        for statement in SCOPED_QUERIES {
            let (method, shape, sql) = statement.spec();
            assert!(methods.insert(method), "{method} has exactly one statement");
            assert!(
                METHOD_METADATA
                    .lines()
                    .any(|line| line.starts_with(&format!("{method}\t"))),
                "{method} is not in jmap_methods.tsv"
            );
            assert!(!WORKER_METHODS.contains(&method), "{method}");
            let numbers: BTreeSet<usize> = placeholder
                .captures_iter(sql)
                .map(|c| c[1].parse().expect("placeholder"))
                .collect();
            let seam = shape.seam_bound();
            let expected: BTreeSet<usize> = (1..=seam + statement.arity()).collect();
            assert_eq!(
                numbers, expected,
                "{sql}: every seam placeholder and param is referenced"
            );
            if shape == Shape::Write {
                assert!(sql.ends_with(WRITE_TAIL), "{sql}");
            } else {
                assert!(sql.ends_with("$2::bigint>0"), "{sql}");
            }
            assert!(
                !sql.contains(';') && !sql.contains("--") && !sql.contains("/*"),
                "{sql}"
            );
            let upper = sql.to_ascii_uppercase();
            for word in [
                " OR ",
                " UNION ",
                " INTERSECT ",
                " EXCEPT ",
                " INTO ",
                "SET_CONFIG",
            ] {
                assert!(!upper.contains(word), "{sql}: {word}");
            }
            for registered in crate::http::family::registered() {
                if registered.name == method {
                    assert_eq!(
                        registered.mutator,
                        shape == Shape::Write,
                        "{method} mutator"
                    );
                    assert!(registered.account, "{method} resolves a scope");
                }
            }
        }
        assert!(CALENDAR_GET_SHARED.starts_with("SELECT jmap_calendar_get_shared($2,"));
        assert!(CALENDAR_EVENT_GET_SHARED.starts_with("SELECT jmap_calendar_event_get_shared($2,"));
        assert!(QUICK_STEP_APPLY.contains("FROM messages WHERE mailbox_id = $1 AND id = $5"));
        assert!(QUICK_STEP_APPLY.contains("quick_step_apply($1,$4,$5,r.received_at)"));
        assert!(DELEGATE_RSVP.contains("jmap_calendar_event_rsvp($1,$4,$5,$6,$2)"));
        assert!(DELEGATE_RSVP.ends_with(WRITE_TAIL));
        assert!(DELEGATE_MAILBOX.contains("d.user_id = $1"));
        assert!(DELEGATE_MAILBOX.contains("m.email = $2"));
        assert!(DELEGATE_MAILBOX.contains("m.is_primary = TRUE"));
        assert!(DELEGATE_MAILBOX.contains("d.permission IN ('full_access','manage_calendar')"));
    }

    #[test]
    fn the_method_selects_the_error_projection() {
        let missing = StatementFailure {
            sqlstate: Some("BZ001".to_owned()),
            message: "Calendar not found".to_owned(),
            hint: Some(r#"{"type":"forbidden"}"#.to_owned()),
        };
        let foreign = StatementFailure {
            sqlstate: Some("BZ001".to_owned()),
            message: "Calendar not found in this account".to_owned(),
            hint: Some(r#"{"type":"forbidden","calendar_id":"7"}"#.to_owned()),
        };
        let forbidden = MethodError::new("forbidden", "not authorized for this calendar");
        for method in CALENDAR_A3_METHODS {
            // A missing and a foreign calendar are indistinguishable.
            assert_eq!(projection(method)(&missing), forbidden, "{method}");
            assert_eq!(projection(method)(&foreign), forbidden, "{method}");
        }
        for method in [
            "Calendar/get",
            "Calendar/set",
            "CalendarEvent/rsvp",
            "Reminder/get",
            "QuickStep/apply",
            "TaskList/set",
        ] {
            assert_eq!(
                projection(method)(&missing),
                MethodError::server_fail(),
                "{method}"
            );
            assert_eq!(
                projection(method)(&foreign),
                MethodError::server_fail(),
                "{method}"
            );
        }
    }

    #[test]
    fn id_lists_follow_rfc8620() {
        assert_eq!(parse_id_list(&[]), (Some(vec![]), vec![]));
        assert_eq!(
            parse_id_list(&["x".to_owned()]),
            (Some(vec![]), vec!["x".to_owned()])
        );
        assert_eq!(
            parse_id_list(&["5".to_owned(), "0".to_owned()]),
            (Some(vec![5]), vec!["0".to_owned()])
        );
        assert!(since_state("0").is_ok());
        assert_eq!(
            since_state("-1").unwrap_err().kind,
            "cannotCalculateChanges"
        );
    }

    fn run_none<'a>(_: &'a Cx<'a>) -> Reply<'a> {
        Box::pin(async { Err(MethodError::server_fail()) })
    }

    static PROBE: Method = Method {
        name: "Probe/get",
        capability: "urn:test",
        app: "",
        gate: Gate::Personal,
        account: true,
        mutator: true,
        state: false,
        run: run_none,
    };

    static WORKER_PROBE: Method = Method {
        name: "TaskList/get",
        capability: "urn:test",
        app: "",
        gate: Gate::Personal,
        account: false,
        mutator: false,
        state: false,
        run: run_none,
    };

    static APPLY_PROBE: Method = Method {
        name: "QuickStep/apply",
        capability: "urn:test",
        app: "",
        gate: Gate::Personal,
        account: true,
        mutator: true,
        state: false,
        run: run_none,
    };

    static IMIP_PROBE: Method = Method {
        name: "CalendarEvent/counter",
        capability: "urn:test",
        app: "",
        gate: Gate::Personal,
        account: true,
        mutator: false,
        state: false,
        run: run_none,
    };

    fn refusals() -> usize {
        REFUSALS.with(|count| count.get())
    }

    fn probe_auth() -> JmapScope {
        JmapScope::for_mailbox(
            ActorId::new(1).expect("actor"),
            MailboxId::new(2).expect("mailbox"),
            Generation(1),
        )
    }

    /// Each bad statement is stopped by the seam (refusal counted), while a
    /// well-formed one passes it and only then fails on the closed port.
    #[tokio::test]
    async fn the_seam_refuses_before_touching_the_database() {
        let exec =
            setjoin_conformance::harness::request_tx("host=127.0.0.1 port=1 user=x dbname=x", 1)
                .expect("lazy pool");
        let auth = probe_auth();
        let cx = Cx::new(exec.clone(), None, &auth, 1, 2, &PROBE, "{}");
        let scope = Scope {
            mailbox: 2,
            auth: probe_auth(),
            delegated: false,
            principal: None,
        };
        let ids: Option<Vec<i64>> = None;
        let start = refusals();
        assert!(read(&cx, &scope, read_sql!("SELECT f($2,$1)::text"), &[])
            .await
            .is_err());
        assert_eq!(refusals(), start + 1, "rogue read refused by the seam");
        assert!(read(&cx, &scope, Sql("SELECT f($1)::text"), &[])
            .await
            .is_err());
        assert_eq!(refusals(), start + 2, "read without the actor tail refused");
        assert!(read(
            &cx,
            &scope,
            read_sql!("SELECT f($1,$2::bigint[])::text"),
            &[(&ids, Type::INT8_ARRAY)]
        )
        .await
        .is_err());
        assert_eq!(
            refusals(),
            start + 3,
            "an unrenumbered read (family param at $2) refused"
        );
        assert!(read(
            &cx,
            &scope,
            read_sql!("SELECT f($1,$3::bigint[])::text"),
            &[(&ids, Type::INT8_ARRAY)]
        )
        .await
        .is_err());
        assert_eq!(refusals(), start + 3, "well-formed read passed the seam");
        assert!(write(&cx, &scope, Sql("SELECT f($1)::text"), &[])
            .await
            .is_err());
        assert_eq!(
            refusals(),
            start + 4,
            "write without the operation tail refused"
        );
        assert!(write(&cx, &scope, write_sql!("SELECT f($1)::text"), &[])
            .await
            .is_err());
        assert_eq!(refusals(), start + 4, "well-formed write passed the seam");
        let rogue = SetSql::new(
            "SELECT f($2,$1)::text WHERE $2::bigint>0",
            "SELECT g($1,$3::text::jsonb)::text WHERE $2::bigint>0",
            "SELECT h($1,$3::bigint[])::text WHERE $2::bigint>0",
        );
        assert!(set_batch(&cx, &scope, rogue, Some("{}"), None, None)
            .await
            .is_err());
        assert_eq!(refusals(), start + 5, "rogue set statement refused");
        let stale = SetSql::new(
            "SELECT f_set_create($1,$2::text::jsonb)::text",
            "SELECT f_set_update($1,$2::text::jsonb)::text",
            "SELECT f_set_destroy($1,$2::bigint[])::text",
        );
        assert!(set_batch(&cx, &scope, stale, Some("{}"), None, None)
            .await
            .is_err());
        assert_eq!(
            refusals(),
            start + 6,
            "a set statement with the payload at $2 refused"
        );
        assert!(
            set_batch(&cx, &scope, set_sql!("f"), Some("{}"), None, None)
                .await
                .is_err()
        );
        assert_eq!(refusals(), start + 6, "set_sql! passes the seam");
        assert!(query(
            &cx,
            &scope,
            ScopedQuery::QuickStepApply { id: 1, message: 1 }
        )
        .await
        .is_err());
        assert_eq!(
            refusals(),
            start + 7,
            "scoped query under a foreign method refused"
        );
        let apply_cx = Cx::new(exec.clone(), None, &auth, 1, 2, &APPLY_PROBE, "{}");
        assert!(query(
            &apply_cx,
            &scope,
            ScopedQuery::QuickStepApply { id: 1, message: 1 }
        )
        .await
        .is_err());
        assert_eq!(
            refusals(),
            start + 7,
            "its own scoped query passes the seam"
        );
        assert!(query(
            &apply_cx,
            &scope,
            ScopedQuery::CalendarGetShared { owner_email: "x@y" }
        )
        .await
        .is_err());
        assert_eq!(
            refusals(),
            start + 8,
            "another method's scoped query refused"
        );
        assert!(worker_read(&cx, WorkerRead::TaskListGet).await.is_err());
        assert_eq!(
            refusals(),
            start + 9,
            "worker read under a foreign method refused"
        );
        assert!(worker_write(&cx, WorkerWrite::DeleteList { list: 1 })
            .await
            .is_err());
        assert_eq!(
            refusals(),
            start + 10,
            "worker write under a foreign method refused"
        );
        let worker_cx = Cx::new(exec.clone(), None, &auth, 1, 2, &WORKER_PROBE, "{}");
        assert!(worker_read(&worker_cx, WorkerRead::TaskListGet)
            .await
            .is_err());
        assert_eq!(
            refusals(),
            start + 10,
            "its own worker statement passes the seam (fails only for missing services)"
        );
        assert!(worker_read(&worker_cx, WorkerRead::TasksAssignedToMe)
            .await
            .is_err());
        assert_eq!(
            refusals(),
            start + 11,
            "another method's worker statement refused"
        );
        let method = crate::http::family::find("CalendarEvent/set").unwrap();
        let event_cx = Cx::new(exec.clone(), None, &auth, 1, 2, method, "{}");
        let sql = calendar_event::EVENT_STATEMENTS;
        let rogue = EventStatements {
            invites: Sql("SELECT f($1) UNION SELECT g($1)"),
            ..sql
        };
        assert!(event_batch(&event_cx, &scope, rogue, None, None, None)
            .await
            .is_err());
        assert_eq!(refusals(), start + 12, "rogue set-returning read refused");
        assert_eq!(
            event_batch(&event_cx, &scope, sql, None, None, None).await,
            Ok(("{}".to_owned(), Vec::new())),
            "valid empty event batch needs no transaction"
        );
        assert_eq!(refusals(), start + 12, "event statements passed the seam");
        assert!(rsvp_on_behalf(&cx, "o@x.test", 1, "accepted")
            .await
            .is_err());
        assert_eq!(
            refusals(),
            start + 13,
            "on-behalf RSVP under a foreign method refused"
        );
        send_imip(
            &cx,
            Imip {
                queue_context: String::new(),
                message_id: "u".into(),
                from: "a@x.test".into(),
                recipients: vec!["b@y.test".into()],
                mime: String::new(),
            },
        );
        assert_eq!(
            refusals(),
            start + 14,
            "egress under a foreign method refused"
        );
        assert!(query(
            &cx,
            &scope,
            ScopedQuery::CalendarEventGetShared {
                owner_email: "o@x.test",
                after: None,
                before: None
            }
        )
        .await
        .is_err());
        assert_eq!(
            refusals(),
            start + 15,
            "event getShared under a foreign method refused"
        );
        assert_eq!(cx.email(), "", "Go's zero value until attached");
        let attached =
            Cx::new(exec.clone(), None, &auth, 1, 2, &PROBE, "{}").with_email("v@x.test");
        assert_eq!(attached.email(), "v@x.test");
    }

    #[tokio::test]
    async fn valid_invites_without_storage_are_counted_and_dropped_before_send() {
        let tx =
            setjoin_conformance::harness::request_tx("host=127.0.0.1 port=1 user=x dbname=x", 1)
                .expect("lazy request transactions");
        let auth = probe_auth();
        struct CalendarProbe(std::sync::atomic::AtomicUsize);
        impl crate::ports::CalendarEgress for CalendarProbe {
            fn prepare(&self, payload: &str, counter: bool) -> Option<Imip> {
                assert!(!counter);
                let request: serde_json::Value = serde_json::from_str(payload).ok()?;
                Some(Imip {
                    queue_context: String::new(),
                    message_id: request["uid"].as_str()?.to_owned(),
                    from: request["organizerEmail"].as_str()?.to_owned(),
                    recipients: vec![request["attendees"][0]["email"].as_str()?.to_owned()],
                    mime: "METHOD:REQUEST".to_owned(),
                })
            }
            fn send(
                &self,
                _tx: crate::TxFactory,
                _actor: ActorId,
                _method: &'static str,
                _mail: Imip,
            ) {
                self.0.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
            }
        }
        let calendar = CalendarProbe(std::sync::atomic::AtomicUsize::new(0));
        let cx = Cx::new(tx, None, &auth, 1, 2, &IMIP_PROBE, "{}").with_calendar(&calendar);
        let payload = r#"{
            "method":"REQUEST","uid":"valid-invite@setjoin.test","title":"Review",
            "start":"2026-11-22T10:00:00Z","end":"2026-11-22T11:00:00Z",
            "organizerEmail":"org@setjoin.test","organizerName":"Org User",
            "attendees":[{"email":"guest@setjoin.test","name":"Guest","role":"required","participationStatus":"accepted","expectReply":true}]
        }"#;
        for index in 0..=crate::http::imip::MAX_MESSAGES_PER_REQUEST {
            let mail = cx
                .prepare_imip(payload, false)
                .expect("Calendar prepares valid invites even without storage");
            assert_eq!(mail.message_id, "valid-invite@setjoin.test");
            crate::http::imip::LAST_DROP.with(|last| last.set(None));
            send_imip(&cx, mail);
            let expected = if index == crate::http::imip::MAX_MESSAGES_PER_REQUEST {
                "per-request message bound"
            } else {
                "no object store"
            };
            assert_eq!(
                crate::http::imip::LAST_DROP.with(|last| last.get()),
                Some(expected)
            );
        }
        assert_eq!(calendar.0.load(std::sync::atomic::Ordering::Relaxed), 0);
    }

    /// F9: at most `MAX_MESSAGES_PER_REQUEST` messages leave per method call (per `Cx`); the
    /// next one is dropped and named, before any store or database use.
    #[tokio::test]
    async fn egress_is_bounded_per_request() {
        let exec =
            setjoin_conformance::harness::request_tx("host=127.0.0.1 port=1 user=x dbname=x", 1)
                .expect("lazy pool");
        let auth = probe_auth();
        let cx = Cx::new(exec.clone(), None, &auth, 1, 2, &IMIP_PROBE, "{}");
        let mail = || Imip {
            queue_context: String::new(),
            message_id: "u".into(),
            from: "a@x.test".into(),
            recipients: vec!["b@y.test".into()],
            mime: String::new(),
        };
        let last = || crate::http::imip::LAST_DROP.with(|reason| reason.get());
        let start = refusals();
        for _ in 0..crate::http::imip::MAX_MESSAGES_PER_REQUEST {
            send_imip(&cx, mail());
            assert_eq!(last(), Some("no object store"));
        }
        send_imip(&cx, mail());
        assert_eq!(last(), Some("per-request message bound"));
        assert_eq!(refusals(), start, "an egress method is never refused");
    }
}

/// Runs on the server-rust lane (nextest profile `lane`, per-test clone,
/// REQUIRE_DB=1: `Db::for_case` panics there instead of skipping).
#[cfg(test)]
mod db {
    use crate::ports::JmapScope;
    use futures_util::FutureExt;
    use serde_json::Value;
    use setjoin_conformance::fixture::{self, Account};
    use setjoin_conformance::harness::Db;
    use setjoin_contracts::ids::{ActorId, Generation, MailboxId};
    use tokio_postgres::Client;

    use super::super::literals;
    use super::super::resolve;
    use super::*;
    use crate::http::family::{Gate, Method, Reply};

    /// Reducer parameters that carry the acting user's authority. A scoped
    /// statement passes `$2` there and nowhere else; a worker statement `$1`.
    const ACTOR_ARGUMENTS: &[&str] = &[
        "p_actor",
        "p_actor_id",
        "p_actor_user_id",
        "p_caller_id",
        "p_caller_user_id",
        "p_on_behalf_of",
        "p_requester_id",
        "p_user",
        "p_user_id",
        "p_viewer",
        "p_viewer_id",
    ];
    /// The names a scoped statement's `$1` (the scope mailbox) lands on, and the
    /// only names it may land on (`$1` iff one of these).
    const MAILBOX_ARGUMENTS: &[&str] = &["p_account_id", "p_mailbox_id"];
    /// Reviewed (reducer, parameter, evidence): an authority-shaped parameter
    /// that takes a family value. Exact pairs only; a bare name is never
    /// evidence (#427). New ports add a pair with evidence from the reducer.
    const REVIEWED_PAIRS: &[(&str, &str, &str)] = &[
        (
            "jmap_calendar_get_shared",
            "p_owner_email",
            "calendar_sharing.sql:20: the viewer is the seam-bound p_viewer_id; the owner is \
             resolved from the email and gated by the calendar ACLs and defaults ladder",
        ),
        (
            "jmap_calendar_event_get_shared",
            "p_owner_email",
            "calendar_sharing.sql:108: same viewer and calendar-ACL gate as get_shared",
        ),
        (
            "jmap_calendar_event_rsvp",
            "p_attendee_email",
            "calendar_itip.sql:13,54: self-RSVP passes cx.email() via write(); delegate arm passes \
             p_on_behalf_of via rsvp_on_behalf only after verifying a full_access/manage_calendar grant",
        ),
        (
            "jmap_calendar_event_set_create",
            "p_actor_email",
            "jmap_calendar.sql:55: bound caller email from cx.email() alongside $2 actor id",
        ),
        (
            "calendar_finalize_create_invites",
            "p_organizer_email",
            "calendar_finalize_create_invites.sql:50: created events scoped to p_mailbox_id ($1); \
             organizer email is caller email or validated delegate",
        ),
        (
            "calendar_import_ics",
            "p_actor_email",
            "calendar_import_ics.sql:23,85: bound caller email from cx.email() alongside $2 actor id",
        ),
        (
            "calendar_free_busy",
            "p_user_ids",
            "calendar_freebusy.sql:548: scoped to caller mailbox ($1); peer availability filtered by \
             sharing ACLs/defaults inside calendar_free_busy",
        ),
        (
            "calendar_query_availability",
            "p_person_ids",
            "calendar_query_availability.sql:120-156: resolve positional targets from the caller's visible directory, primary mailbox, live eligibility and sharing ACLs after checking the bound actor and mailbox",
        ),
        (
            "calendar_find_free_slots",
            "p_user_ids",
            "calendar_freebusy.sql:643,686: delegates to calendar_free_busy under caller mailbox ($1)",
        ),
        (
            "jmap_calendar_event_counter",
            "p_attendee_email",
            "calendar_itip.sql:437,465: bound caller email from cx.email(); event must exist in p_mailbox_id ($1)",
        ),
        (
            "mail_work_action_enqueue",
            "p_target_id",
            "mail_work_action_enqueue.sql:38-46: chat_member_role(p_target_id, p_actor_user_id) \
             and drive_runtime_has_node_capability(p_actor_user_id, p_target_id, 'read_metadata') \
             authorize the target against the seam-bound actor",
        ),
        (
            "mail_work_set",
            "p_assignee_user_id",
            "mail_work_set.sql:83-88,40-42: another user only with full_access, and only a \
             collaboration-capable delegate of the bound mailbox (:87)",
        ),
        (
            "mail_draft_lease_action",
            "p_target_user_id",
            "mail_draft_lease_action.sql:52-55: handoff requires the bound actor as lease holder \
             (:53) and mail_work_can_collaborate(p_mailbox_id, p_target_user_id) (:54)",
        ),
        (
            "mail_comment_set",
            "p_mention_user_ids",
            "mail_comment_set.sql:99-105: each mentioned user must satisfy \
             mail_work_can_read(p_mailbox_id, v_mention) (:100); capability comes from \
             mail_work_can_collaborate (:103)",
        ),
        (
            "mail_comment_set",
            "p_handoff_user_id",
            "mail_comment_set.sql:88-90: requires full_access for the bound actor and \
             mail_work_can_collaborate(p_mailbox_id, p_handoff_user_id) (:89)",
        ),
        (
            "task_list_add_member",
            "p_member_email",
            "task_lists.sql:123: worker call; p_user_id (the verified user, $1) is the actor \
             the reducer authorizes the roster change against",
        ),
        (
            "task_list_remove_member",
            "p_member_user_id",
            "task_lists.sql:160: worker call; p_user_id (the verified user, $1) is the actor \
             the reducer authorizes the roster change against",
        ),
        (
            "task_comment_create",
            "p_mentioned_emails",
            "jmap_task_comment.sql:112-147: author is derived from the bound scope p_mailbox_id; \
             mentionedEmails are resolved via resolve_identity to record mentions and deliver \
             best-effort notifications after the task ownership check at :84-93",
        ),
    ];
    /// Reviewed neutral (reducer, parameter, why it is not authority): payload,
    /// row ids resolved under the bound actor/scope, and time bounds. Every
    /// parameter of every called reducer is an actor name on its actor
    /// placeholder, a scope mailbox on `$1`, a reviewed pair, or listed here.
    /// The `seam_probe_*` rows are the #427 test reducers.
    const REVIEWED_NEUTRAL_ARGUMENTS: &[(&str, &str, &str)] = &[
        (
            "jmap_calendar_get",
            "p_ids",
            "jmap_calendar.sql:19-20: row ids filtered under c.mailbox_id = p_mailbox_id (the bound scope)",
        ),
        (
            "jmap_calendar_changes",
            "p_since_state",
            "jmap_calendar.sql:283-288: state cursor passed to jmap_entity_changes scoped to p_mailbox_id",
        ),
        (
            "jmap_calendar_set_update",
            "p_updates",
            "jmap_calendar.sql:291-318: JSONB patch map updating only WHERE id = v_id AND mailbox_id = p_mailbox_id",
        ),
        (
            "jmap_calendar_share_get",
            "p_calendar_id",
            "calendar_sharing.sql:201-214: verifies calendars.mailbox_id = p_mailbox_id (the bound scope) before reading calendar_acls",
        ),
        (
            "jmap_calendar_share_set",
            "p_calendar_id",
            "calendar_sharing.sql:251-276: verifies calendar owner (mailbox_id = p_mailbox_id) or admin grant in calendar_acls for account_scope(p_mailbox_id).user_id before mutating",
        ),
        (
            "jmap_calendar_share_set",
            "p_grants",
            "calendar_sharing.sql:279-296: JSONB array of {userEmail, level} grants applied after owner/admin authorization",
        ),
        (
            "jmap_calendar_share_set",
            "p_revokes",
            "calendar_sharing.sql:299-308: JSONB array of {userEmail} revokes applied after owner/admin authorization",
        ),
        ("jmap_calendar_event_get", "p_ids", "jmap_calendar.sql:340: row ids filtered WHERE mailbox_id = p_mailbox_id"),
        ("jmap_calendar_event_query", "p_filter", "jmap_calendar.sql:459: JSON query filter under p_mailbox_id"),
        ("jmap_calendar_event_query", "p_sort", "jmap_calendar.sql:459: JSON sort spec under p_mailbox_id"),
        ("jmap_calendar_event_query", "p_position", "jmap_calendar.sql:459: pagination offset"),
        ("jmap_calendar_event_query", "p_limit", "jmap_calendar.sql:459: pagination limit"),
        ("jmap_calendar_event_changes", "p_since_state", "jmap_calendar.sql:529: state cursor under p_mailbox_id"),
        ("jmap_calendar_event_set_create", "p_creates", "jmap_calendar.sql:52: JSON creates payload"),
        ("calendar_finalize_create_bookings", "p_created_event_ids", "calendar_finalize_create_bookings.sql:28: created event ids under p_mailbox_id"),
        ("calendar_finalize_create_invites", "p_created_event_ids", "calendar_finalize_create_invites.sql:47: created event ids under p_mailbox_id"),
        ("calendar_finalize_create_invites", "p_organizer_name", "calendar_finalize_create_invites.sql:47: organizer display name"),
        ("jmap_calendar_event_set_update", "p_updates", "jmap_calendar.sql:537: JSON updates payload"),
        ("jmap_calendar_event_set_destroy", "p_ids", "jmap_calendar.sql:208: row ids filtered WHERE mailbox_id = p_mailbox_id"),
        ("calendar_import_ics", "p_calendar_id", "calendar_import_ics.sql:20: target calendar resolved under p_mailbox_id"),
        ("calendar_import_ics", "p_events", "calendar_import_ics.sql:20: parsed ICS JSONB events payload"),
        ("calendar_import_ics", "p_strategy", "calendar_import_ics.sql:20: conflict strategy enum payload"),
        ("calendar_free_busy", "p_start", "calendar_freebusy.sql:548: time bound"),
        ("calendar_free_busy", "p_end", "calendar_freebusy.sql:548: time bound"),
        ("calendar_query_availability", "p_windows", "calendar_query_availability.sql:77-118: validated time bounds"),
        ("calendar_query_availability", "p_duration_minutes", "calendar_query_availability.sql:65-83: requested slot length"),
        ("calendar_query_availability", "p_time_zone", "calendar_query_availability.sql:75-83,435-442: display zone for scoring"),
        ("calendar_find_free_slots", "p_start", "calendar_freebusy.sql:643: time bound"),
        ("calendar_find_free_slots", "p_end", "calendar_freebusy.sql:643: time bound"),
        ("calendar_find_free_slots", "p_duration_minutes", "calendar_freebusy.sql:643: slot duration"),
        ("calendar_find_free_slots", "p_slot_interval_min", "calendar_freebusy.sql:643: slot step interval"),
        ("calendar_find_free_slots", "p_working_start", "calendar_freebusy.sql:643: working window start time"),
        ("calendar_find_free_slots", "p_working_end", "calendar_freebusy.sql:643: working window end time"),
        ("calendar_find_free_slots", "p_max_slots", "calendar_freebusy.sql:643: result count limit"),
        (
            "jmap_task_get",
            "p_ids",
            "jmap_task.sql:28-29: optional task id filter; read is scoped by WHERE t.mailbox_id = p_mailbox_id",
        ),
        (
            "jmap_task_query",
            "p_filter",
            "jmap_task.sql:92-123: query filter JSON payload; v_where starts with mailbox_id = $1 AND list_id IS NULL",
        ),
        (
            "jmap_task_query",
            "p_sort",
            "jmap_task.sql:78-144: unused sort JSON payload",
        ),
        (
            "jmap_task_query",
            "p_position",
            "jmap_task.sql:130-133: pagination offset",
        ),
        (
            "jmap_task_query",
            "p_limit",
            "jmap_task.sql:130-133: pagination limit clamped in 1..=256",
        ),
        (
            "jmap_task_changes",
            "p_since_state",
            "jmap_task.sql:155, jmap_entity_changes.sql:13-34: state cursor token scoped to p_mailbox_id",
        ),
        (
            "jmap_task_set_create",
            "p_creates",
            "jmap_task.sql:254-365: JSON create payload; inserts only into p_mailbox_id and resolves assigneeEmail via resolve_identity",
        ),
        (
            "jmap_task_set_update",
            "p_updates",
            "jmap_task.sql:368-595: JSON update patch map; updates only WHERE id = v_id AND mailbox_id = p_mailbox_id",
        ),
        (
            "jmap_task_set_destroy",
            "p_ids",
            "jmap_task.sql:611-613: task id array; deletes only WHERE id = v_id AND mailbox_id = p_mailbox_id",
        ),
        (
            "task_activity_list",
            "p_task_id",
            "jmap_task_comment.sql:166-174: checks tasks.mailbox_id = p_mailbox_id or shared-list membership before reading activity for p_task_id",
        ),
        (
            "task_comment_create",
            "p_task_id",
            "jmap_task_comment.sql:84-93: checks tasks.mailbox_id = p_mailbox_id or shared-list membership before inserting comment",
        ),
        (
            "task_comment_create",
            "p_body",
            "jmap_task_comment.sql:95-104: comment body text payload",
        ),
        ("jmap_calendar_event_get_shared", "p_after", "time bound"),
        ("jmap_calendar_event_get_shared", "p_before", "time bound"),
        (
            "jmap_calendar_event_rsvp",
            "p_status",
            "RSVP status payload",
        ),
        (
            "jmap_calendar_event_rsvp",
            "p_on_behalf_of",
            "calendar_itip.sql:15,38: self-RSVP omits p_on_behalf_of (NULL); only rsvp_on_behalf binds it to $2",
        ),
        ("jmap_calendar_event_counter", "p_event_id", "calendar_itip.sql:437,452: event id resolved WHERE c.mailbox_id = p_mailbox_id"),
        ("jmap_calendar_event_counter", "p_start", "calendar_itip.sql:437: counter-proposal start time"),
        ("jmap_calendar_event_counter", "p_end", "calendar_itip.sql:437: counter-proposal end time"),
        ("jmap_calendar_event_counter", "p_attendee_name", "calendar_itip.sql:437: attendee display name"),
        ("jmap_calendar_event_set_occurrence_as_actor", "p_master_id", "calendar_recurrence.sql: calendar ownership or locked explicit write grant for the verified actor"),
        ("jmap_calendar_event_set_occurrence_as_actor", "p_recurrence_id", "calendar_recurrence.sql:28: occurrence timestamp"),
        ("jmap_calendar_event_set_occurrence_as_actor", "p_scope", "calendar_recurrence.sql:28: recurrence edit scope enum"),
        ("jmap_calendar_event_set_occurrence_as_actor", "p_patch", "calendar_recurrence.sql:28: JSON patch payload"),
        ("jmap_calendar_event_send_update", "p_event_id", "calendar_itip.sql:377,388: event id resolved WHERE c.mailbox_id = p_mailbox_id"),
        (
            "quick_step_apply",
            "p_id",
            "quick step row of the scope mailbox",
        ),
        (
            "quick_step_apply",
            "p_message_id",
            "message the statement looked up in the scope mailbox ($1)",
        ),
        (
            "quick_step_apply",
            "p_received_at",
            "timestamp of that message",
        ),
        (
            "task_assignee_set_status",
            "p_task_id",
            "task row resolved under the bound user",
        ),
        ("task_assignee_set_status", "p_status", "status payload"),
        ("task_list_create", "p_name", "name payload"),
        ("task_list_create", "p_color", "color payload"),
        (
            "task_list_delete",
            "p_list_id",
            "list row resolved under the bound user",
        ),
        (
            "task_list_get_roster",
            "p_list_id",
            "list row resolved under the bound user",
        ),
        (
            "jmap_calendar_event_rsvp",
            "p_event_id",
            "calendar_itip.sql locks the mailbox-scoped event and any authorizing delegate grant",
        ),
        (
            "task_list_add_member",
            "p_list_id",
            "task_lists.sql locks the list row for the bound owner",
        ),
        (
            "task_list_remove_member",
            "p_list_id",
            "task_lists.sql locks the list and verifies the bound owner's or member's authority",
        ),
        (
            "task_list_tasks",
            "p_list_id",
            "task_list_tasks.sql reads list state and tasks under one actor-scoped snapshot",
        ),
        (
            "task_list_task_set",
            "p_list_id",
            "task_list_tasks.sql scopes reads and mutations to the bound actor's list access",
        ),
        ("task_list_task_set", "p_creates", "JSON payload"),
        ("task_list_task_set", "p_updates", "JSON payload"),
        ("task_list_task_set", "p_destroys", "JSON payload"),
        (
            "task_list_update",
            "p_list_id",
            "list row resolved under the bound user",
        ),
        ("task_list_update", "p_patch", "JSON payload"),
        ("mail_work_get", "p_thread_ids", "mail_work_get.sql:28-29,35-36: every read is WHERE mailbox_id=p_mailbox_id (the bound scope); access gate at :13"),
        ("mail_work_set", "p_thread_id", "mail_work_set.sql:43-45,57-58,119-122: thread checked, locked and updated only WHERE mailbox_id=p_mailbox_id; collaboration gate for the bound actor at :37"),
        ("mail_work_set", "p_operation_id", "mail_work_set.sql:48-55: a replay returns only when mailbox and actor equal the bound ones, else BZ303; the insert at :137 stores them"),
        ("mail_work_set", "p_action", "mail_work_set.sql:25: closed set validated before any read"),
        ("mail_work_set", "p_expected_generation", "mail_work_set.sql:60,73: compared with the work row of the bound mailbox/thread"),
        ("mail_work_set", "p_status", "mail_work_set.sql:93: closed set; changing it requires the bound actor as assignee or full access (:96)"),
        ("mail_work_set", "p_due_at", "mail_work_set.sql:111-114: payload; requires the bound actor as assignee or full access"),
        ("mail_work_set", "p_reason", "mail_work_set.sql:28: length-validated audit text"),
        ("mail_work_set", "p_request_digest", "mail_work_set.sql:26,51: validated hex digest compared on replay"),
        (
            "jmap_addressbook_get",
            "p_ids",
            "jmap_contact.sql:18-19: addressbook id filter; rows scoped by ab.mailbox_id = p_mailbox_id",
        ),
        (
            "jmap_addressbook_changes",
            "p_since_state",
            "jmap_contact.sql:54: JMAP state cursor passed to jmap_entity_changes",
        ),
        (
            "jmap_addressbook_set_create",
            "p_creates",
            "jmap_contact.sql:72-88: JSON payload; inserts into p_mailbox_id only",
        ),
        (
            "jmap_addressbook_set_update",
            "p_updates",
            "jmap_contact.sql:126-140: JSON payload; updates WHERE id = v_id AND mailbox_id = p_mailbox_id",
        ),
        (
            "jmap_addressbook_set_destroy",
            "p_ids",
            "jmap_contact.sql:186-187: deletes WHERE id = v_id AND mailbox_id = p_mailbox_id",
        ),
        (
            "jmap_contact_group_get",
            "p_ids",
            "jmap_contact_group.sql:54-55: group id filter; rows scoped by g.mailbox_id = p_mailbox_id",
        ),
        (
            "jmap_contact_group_query",
            "p_filter",
            "jmap_contact_group.sql:113-119: JSON text filter; scoped by mailbox_id = p_mailbox_id",
        ),
        (
            "jmap_contact_group_set_create",
            "p_creates",
            "jmap_contact_group.sql:164-166: JSON payload; inserts into p_mailbox_id only",
        ),
        (
            "jmap_contact_group_set_update",
            "p_updates",
            "jmap_contact_group.sql:230-234: JSON payload; updates WHERE id = v_id AND mailbox_id = p_mailbox_id",
        ),
        (
            "jmap_contact_group_set_destroy",
            "p_ids",
            "jmap_contact_group.sql:286: deletes WHERE id = v_id AND mailbox_id = p_mailbox_id",
        ),
        (
            "contact_group_members_set",
            "p_group_id",
            "jmap_contact_group.sql:327,373: group verified owned by p_mailbox_id before member writes",
        ),
        (
            "contact_group_members_set",
            "p_add",
            "jmap_contact_group.sql:333-354: JSON member list; contactId ownership-checked against p_mailbox_id",
        ),
        (
            "contact_group_members_set",
            "p_remove",
            "jmap_contact_group.sql:357-369: JSON member list; removes only from verified group",
        ),
        (
            "expand_contact_group",
            "p_group_id",
            "jmap_contact_group.sql:396: group verified owned by p_mailbox_id before expanding",
        ),
        (
            "jmap_contact_get",
            "p_ids",
            "jmap_contact.sql:235-236: contact id filter; rows scoped by ab.mailbox_id = p_mailbox_id",
        ),
        (
            "jmap_contact_query",
            "p_filter",
            "jmap_contact.sql:284,292-303: JSON filter; query always prefixed by ab.mailbox_id = $1",
        ),
        (
            "jmap_contact_query",
            "p_sort",
            "jmap_contact.sql:276: unused sort payload",
        ),
        (
            "jmap_contact_query",
            "p_position",
            "jmap_contact.sql:312: pagination offset",
        ),
        (
            "jmap_contact_query",
            "p_limit",
            "jmap_contact.sql:312: pagination limit (clamped 1..=256)",
        ),
        (
            "jmap_contact_changes",
            "p_since_state",
            "jmap_contact.sql:336: JMAP state cursor passed to jmap_entity_changes",
        ),
        (
            "jmap_contact_set_create",
            "p_creates",
            "jmap_contact.sql: jmap_contact_set_create verifies the address book against p_mailbox_id",
        ),
        (
            "jmap_contact_set_update",
            "p_updates",
            "jmap_contact.sql: jmap_contact_set_update scopes the contact through addressbooks.mailbox_id = p_mailbox_id",
        ),
        (
            "jmap_contact_set_destroy",
            "p_ids",
            "jmap_contact.sql: jmap_contact_set_destroy deletes only through the same mailbox join",
        ),
        (
            "contact_merge",
            "p_keep_id",
            "jmap_contact.sql:633-636: keeper contact verified owned via addressbooks.mailbox_id = p_mailbox_id",
        ),
        (
            "contact_merge",
            "p_drop_id",
            "jmap_contact.sql:650-653,725-727: loser contact verified owned via addressbooks.mailbox_id = p_mailbox_id",
        ),
        (
            "gal_search",
            "p_text",
            "jmap_contact.sql:558-562: search text over directory_visible_users(p_mailbox_id)",
        ),
        (
            "gal_search",
            "p_limit",
            "jmap_contact.sql:564: result limit (clamped 1..=256)",
        ),
        (
            "directory_members",
            "p_department_id",
            "directory_browse.sql:183-192: department id filter over directory_visible_users(p_mailbox_id)",
        ),
        (
            "directory_members",
            "p_offset",
            "directory_browse.sql:192: pagination offset",
        ),
        (
            "directory_members",
            "p_limit",
            "directory_browse.sql:192: pagination limit (clamped 1..=256)",
        ),
        (
            "directory_search",
            "p_query",
            "directory_browse.sql:235-241: search text over directory_visible_users(p_mailbox_id)",
        ),
        (
            "directory_search",
            "p_limit",
            "directory_browse.sql:243: result limit (clamped 1..=256)",
        ),
        (
            "saved_search_set",
            "p_name",
            "saved_searches.sql:22-39: payload name validated non-empty and inserted for p_mailbox_id",
        ),
        (
            "saved_search_set",
            "p_query",
            "saved_searches.sql:26-39: payload query validated non-empty and stored verbatim for p_mailbox_id",
        ),
        (
            "saved_search_delete",
            "p_id",
            "saved_searches.sql:48: row id deleted WHERE id = p_id AND mailbox_id = p_mailbox_id",
        ),
        (
            "quick_step_set",
            "p_id",
            "quick_steps.sql:55-68: optional row id updated WHERE id = p_id AND mailbox_id = p_mailbox_id (NULL inserts)",
        ),
        (
            "quick_step_set",
            "p_name",
            "quick_steps.sql:35-62: payload name validated non-empty for p_mailbox_id",
        ),
        (
            "quick_step_set",
            "p_icon",
            "quick_steps.sql:57,61: payload icon text for p_mailbox_id",
        ),
        (
            "quick_step_set",
            "p_actions",
            "quick_steps.sql:39-53: JSONB action array checked against quick_step_action_allowed",
        ),
        (
            "quick_step_delete",
            "p_id",
            "quick_steps.sql:75: row id deleted WHERE id = p_id AND mailbox_id = p_mailbox_id",
        ),
        (
            "email_template_set",
            "p_name",
            "email_templates.sql:25-38: payload name validated non-empty and upserted on (mailbox_id, name)",
        ),
        (
            "email_template_set",
            "p_subject",
            "email_templates.sql:34-37: payload subject text stored for p_mailbox_id",
        ),
        (
            "email_template_set",
            "p_body_html",
            "email_templates.sql:34-37: payload HTML body stored verbatim for p_mailbox_id",
        ),
        (
            "email_template_delete",
            "p_id",
            "email_templates.sql:50: row id deleted WHERE id = p_id AND mailbox_id = p_mailbox_id",
        ),
        ("reminders_get", "p_allowed_source_types", "reminders_actions.sql: reminder_sources intersects app grants with the server-derived source filter"),
        ("reminder_dismiss_all", "p_allowed_source_types", "reminders_actions.sql: reminder_sources intersects app grants with the server-derived source filter"),
        ("reminder_dismiss", "p_allowed_source_types", "reminders_actions.sql: reminder_sources intersects app grants with the server-derived source filter"),
        ("reminder_snooze", "p_allowed_source_types", "reminders_actions.sql: reminder_sources intersects app grants with the server-derived source filter"),
        ("reminders_get", "p_limit", "reminders_get.sql: row limit clamped to 1..500; reads scoped WHERE r.mailbox_id = p_mailbox_id"),
        ("reminder_dismiss", "p_reminder_id", "reminders_actions.sql: updated only WHERE id = p_reminder_id AND mailbox_id = p_mailbox_id"),
        ("reminder_snooze", "p_reminder_id", "reminders_actions.sql: updated only WHERE id = p_reminder_id AND mailbox_id = p_mailbox_id"),
        ("reminder_snooze", "p_until", "reminders_actions.sql: future snooze timestamp payload"),
        (
            "mail_draft_get",
            "p_ids",
            "mail_draft_get.sql:23-24,26-28: every read filters by d.mailbox_id=p_mailbox_id; access gate mail_work_can_read at :12",
        ),
        (
            "mail_draft_session_open",
            "p_operation_id",
            "mail_draft_session_open.sql:41-48: replay returns only when mailbox_id and actor_user_id match the bound ones, else BZ303; inserted at :83-84",
        ),
        (
            "mail_draft_session_open",
            "p_message_id",
            "mail_draft_session_open.sql:30-31,51,55: draft message checked, read and locked WHERE mailbox_id=p_mailbox_id",
        ),
        (
            "mail_draft_session_open",
            "p_received_at",
            "mail_draft_session_open.sql:31,51,55: composite message timestamp key checked WHERE mailbox_id=p_mailbox_id",
        ),
        (
            "mail_draft_session_open",
            "p_final_sender_address",
            "mail_draft_session_open.sql:34-40: validated against the bound mailbox, its aliases, and the bound actor's user/aliases",
        ),
        (
            "mail_draft_session_open",
            "p_request_digest",
            "mail_draft_session_open.sql:19,44: validated hex digest compared on replay",
        ),
        (
            "mail_draft_lease_action",
            "p_operation_id",
            "mail_draft_lease_action.sql:29-35,73-74: replay returns only when mailbox_id and actor_user_id match the bound ones, else BZ303",
        ),
        (
            "mail_draft_lease_action",
            "p_draft_session_id",
            "mail_draft_lease_action.sql:36-37: session locked WHERE draft_session_id=p_draft_session_id AND mailbox_id=p_mailbox_id",
        ),
        (
            "mail_draft_lease_action",
            "p_action",
            "mail_draft_lease_action.sql:19: closed set renew/release/handoff/takeover validated before any write",
        ),
        (
            "mail_draft_lease_action",
            "p_expected_epoch",
            "mail_draft_lease_action.sql:20,39: compared with the locked draft row of the bound mailbox",
        ),
        (
            "mail_draft_lease_action",
            "p_reason",
            "mail_draft_lease_action.sql:20: length-validated reason text",
        ),
        (
            "mail_draft_lease_action",
            "p_request_digest",
            "mail_draft_lease_action.sql:21,33: validated hex digest compared on replay",
        ),
        (
            "mail_draft_revision_accept",
            "p_operation_id",
            "mail_draft_revision_accept.sql:18-25,50-51: replay returns only when mailbox_id and actor_user_id match the bound ones, else BZ303",
        ),
        (
            "mail_draft_revision_accept",
            "p_draft_session_id",
            "mail_draft_revision_accept.sql:26-28: session locked WHERE draft_session_id=p_draft_session_id AND mailbox_id=p_mailbox_id with lease_holder_user_id=p_actor_user_id",
        ),
        (
            "mail_draft_revision_accept",
            "p_expected_epoch",
            "mail_draft_revision_accept.sql:13,29: compared with the locked draft row of the bound mailbox",
        ),
        (
            "mail_draft_revision_accept",
            "p_base_revision",
            "mail_draft_revision_accept.sql:13,30: compared with the locked draft row of the bound mailbox",
        ),
        (
            "mail_draft_revision_accept",
            "p_message_id",
            "mail_draft_revision_accept.sql:30,34-35: matched against locked draft row and messages WHERE mailbox_id=p_mailbox_id",
        ),
        (
            "mail_draft_revision_accept",
            "p_received_at",
            "mail_draft_revision_accept.sql:31,35: matched against locked draft row and messages WHERE mailbox_id=p_mailbox_id",
        ),
        (
            "mail_draft_revision_accept",
            "p_content_digest",
            "mail_draft_revision_accept.sql:14,40: validated SHA-256 hex digest payload",
        ),
        (
            "mail_draft_revision_accept",
            "p_attachment_digest",
            "mail_draft_revision_accept.sql:15,40: validated SHA-256 hex digest payload",
        ),
        (
            "mail_draft_revision_accept",
            "p_request_digest",
            "mail_draft_revision_accept.sql:15,21: validated hex digest compared on replay",
        ),
        (
            "mail_draft_replace",
            "p_operation_id",
            "mail_draft_replace.sql:21-28,83-84: replay returns only when mailbox_id and actor_user_id match the bound ones, else BZ303",
        ),
        (
            "mail_draft_replace",
            "p_draft_session_id",
            "mail_draft_replace.sql:30-32: session locked WHERE draft_session_id=p_draft_session_id AND mailbox_id=p_mailbox_id with lease_holder_user_id=p_actor_user_id",
        ),
        (
            "mail_draft_replace",
            "p_expected_epoch",
            "mail_draft_replace.sql:16,33: compared with the locked draft row of the bound mailbox",
        ),
        (
            "mail_draft_replace",
            "p_base_revision",
            "mail_draft_replace.sql:17,34: compared with the locked draft row of the bound mailbox",
        ),
        (
            "mail_draft_replace",
            "p_draft",
            "mail_draft_replace.sql:17-18,42-50,57: JSON object payload whose from[0].email is checked against final_sender_address and passed to jmap_email_set_create(p_mailbox_id, ...)",
        ),
        (
            "mail_draft_replace",
            "p_request_digest",
            "mail_draft_replace.sql:18,24: validated hex digest compared on replay",
        ),
        (
            "mail_comment_get",
            "p_thread_id",
            "mail_comment_get.sql:34,43: filtered by mailbox_id=p_mailbox_id; access gate mail_work_can_read at :19",
        ),
        (
            "mail_comment_get",
            "p_before",
            "mail_comment_get.sql:35,44: time bound cursor",
        ),
        (
            "mail_comment_get",
            "p_limit",
            "mail_comment_get.sql:15,45: bounded 1..100 page size",
        ),
        (
            "mail_comment_set",
            "p_thread_id",
            "mail_comment_set.sql:45-47,60,80,114: thread checked, locked and updated WHERE mailbox_id=p_mailbox_id; collaboration gate at :40",
        ),
        (
            "mail_comment_set",
            "p_operation_id",
            "mail_comment_set.sql:50-58,126-129: replay returns only when mailbox_id and actor_user_id match the bound ones, else BZ303",
        ),
        (
            "mail_comment_set",
            "p_expected_generation",
            "mail_comment_set.sql:26,62,73: compared with the work row of the bound mailbox/thread",
        ),
        (
            "mail_comment_set",
            "p_body",
            "mail_comment_set.sql:28,98: length- and NUL-validated comment body payload",
        ),
        (
            "mail_comment_set",
            "p_replaces_comment_id",
            "mail_comment_set.sql:78-86: original comment locked and tombstoned WHERE id=p_replaces_comment_id AND mailbox_id=p_mailbox_id AND thread_id=p_thread_id",
        ),
        (
            "mail_comment_set",
            "p_request_digest",
            "mail_comment_set.sql:26,54: validated hex digest compared on replay",
        ),
        ("mail_work_action_enqueue", "p_thread_id", "mail_work_action_enqueue.sql:33-37: work row looked up and locked WHERE mailbox_id=p_mailbox_id AND thread_id=p_thread_id; collaboration gate at :22"),
        ("mail_work_action_enqueue", "p_operation_id", "mail_work_action_enqueue.sql:25-31,63-64: replay returns only when mailbox and actor equal the bound ones, else BZ303; insert stores them"),
        ("mail_work_action_enqueue", "p_expected_generation", "mail_work_action_enqueue.sql:35: compared with locked mail_thread_work row of the bound mailbox"),
        ("mail_work_action_enqueue", "p_action_kind", "mail_work_action_enqueue.sql:13,38-46: closed set ('task','chat','drive') gating target lookup"),
        ("mail_work_action_enqueue", "p_request_digest", "mail_work_action_enqueue.sql:15,28: validated hex digest compared on replay"),
        ("mail_work_changes", "p_since_state", "mail_work_changes.sql:14-25: monotonic state cursor validated >= 0 and checked against mailbox state"),
        ("mail_work_changes", "p_max_changes", "mail_work_changes.sql:21: page size clamped to 1..=256"),
        ("mail_work_collaborators_get", "p_query", "mail_work_collaborators_get.sql:13,23-24: length-validated filter over mailbox_delegates WHERE d.mailbox_id=p_mailbox_id"),
        ("mail_work_collaborators_get", "p_limit", "mail_work_collaborators_get.sql:13,25: page limit bounded 1..=50"),
        ("mail_work_metrics_get", "p_from", "mail_work_metrics_get.sql:14,23,30: date range lower bound over bound mailbox"),
        ("mail_work_metrics_get", "p_to", "mail_work_metrics_get.sql:14,23,30: date range upper bound over bound mailbox"),
        ("mail_work_metrics_get", "p_policy_version", "mail_work_metrics_get.sql:14,23,30: positive policy version filter over bound mailbox"),
        ("mail_work_notification_preferences_set", "p_operation_id", "mail_work_notification_preferences_set.sql:28-35,51-52: replay returns only when mailbox and actor equal the bound ones, else BZ303; insert stores them"),
        ("mail_work_notification_preferences_set", "p_category", "mail_work_notification_preferences_set.sql:19,37,46: closed category enum scoped to (p_mailbox_id, p_actor_user_id)"),
        ("mail_work_notification_preferences_set", "p_delivery", "mail_work_notification_preferences_set.sql:20: closed delivery mode ('immediate','digest','off')"),
        ("mail_work_notification_preferences_set", "p_timezone", "mail_work_notification_preferences_set.sql:21: length-validated timezone payload"),
        ("mail_work_notification_preferences_set", "p_digest_hour", "mail_work_notification_preferences_set.sql:22: hour payload bounded 0..=23"),
        ("mail_work_notification_preferences_set", "p_expected_generation", "mail_work_notification_preferences_set.sql:39,43: compared with locked preference row of (p_mailbox_id, p_actor_user_id, p_category)"),
        ("mail_work_notification_preferences_set", "p_request_digest", "mail_work_notification_preferences_set.sql:22,31: validated hex digest compared on replay"),
        ("mail_work_sla_policy_set", "p_operation_id", "mail_work_sla_policy_set.sql:39-46,72-73: replay returns only when mailbox and actor equal the bound ones, else BZ303; insert stores them"),
        ("mail_work_sla_policy_set", "p_expected_generation", "mail_work_sla_policy_set.sql:52,61: compared with locked mail_work_sla_policies row of the bound mailbox"),
        ("mail_work_sla_policy_set", "p_timezone", "mail_work_sla_policy_set.sql:22,28: length- and pg_timezone_names-validated SLA timezone"),
        ("mail_work_sla_policy_set", "p_weekday_mask", "mail_work_sla_policy_set.sql:22: bounded bitmask 1..=127"),
        ("mail_work_sla_policy_set", "p_workday_start", "mail_work_sla_policy_set.sql:23: workday start time payload"),
        ("mail_work_sla_policy_set", "p_workday_end", "mail_work_sla_policy_set.sql:23: workday end time payload"),
        ("mail_work_sla_policy_set", "p_holidays", "mail_work_sla_policy_set.sql:24,31: bounded distinct holiday date array"),
        ("mail_work_sla_policy_set", "p_sla_minutes", "mail_work_sla_policy_set.sql:24: bounded SLA minutes 1..=525600"),
        ("mail_work_sla_policy_set", "p_request_digest", "mail_work_sla_policy_set.sql:25,42: validated hex digest compared on replay"),
        ("seam_probe_expr", "p_x", "probe payload"),
        ("seam_probe_unbound", "p_x", "probe payload"),
        ("seam_probe_scope", "p_x", "probe payload"),
    ];
    /// Reviewed non-placeholder argument expressions: (reducer, expression, why).
    const REVIEWED_EXPRESSIONS: &[(&str, &str, &str)] = &[(
        "quick_step_apply",
        "r.received_at",
        "max(received_at) of the scope-mailbox message the statement just selected",
    )];
    fn reviewed_pair(function: &str, name: &str) -> bool {
        REVIEWED_PAIRS
            .iter()
            .any(|(reducer, parameter, _)| *reducer == function && *parameter == name)
    }

    fn reviewed_neutral(function: &str, name: &str) -> bool {
        REVIEWED_NEUTRAL_ARGUMENTS
            .iter()
            .any(|(reducer, parameter, _)| *reducer == function && *parameter == name)
    }

    /// The closed vocabulary. One parameter of `function`, given placeholder
    /// `argument` (`None`: omitted or an expression), is acceptable only when it is
    /// (a) an `ACTOR_ARGUMENTS` name bound to `actor`, (b) a `MAILBOX_ARGUMENTS`
    /// name bound to `$1` of a scoped statement, (c) a reviewed pair or
    /// (d) a reviewed neutral entry. Everything else, supplied or omitted, is a
    /// finding, whatever its spelling.
    fn parameter_problem(
        function: &str,
        name: &str,
        argument: Option<usize>,
        actor: usize,
        scoped: bool,
    ) -> Option<String> {
        if name.is_empty() {
            return Some(format!("{function}: unnamed parameter"));
        }
        if ACTOR_ARGUMENTS.contains(&name) {
            if argument.is_none()
                && (reviewed_pair(function, name) || reviewed_neutral(function, name))
            {
                return None;
            }
            return (argument != Some(actor)).then(|| {
                format!("{function}: actor parameter {name} is {argument:?}, not ${actor}")
            });
        }
        if argument == Some(actor) {
            return Some(format!("{function}: the actor lands in non-actor {name}"));
        }
        if MAILBOX_ARGUMENTS.contains(&name) {
            return (!(scoped && argument == Some(1)))
                .then(|| format!("{function}: scope mailbox parameter {name} is {argument:?}"));
        }
        if scoped && argument == Some(1) {
            return Some(format!("{function} gets the scope mailbox in {name}"));
        }
        if reviewed_pair(function, name) || reviewed_neutral(function, name) {
            return None;
        }
        Some(format!(
            "{function}: unreviewed parameter {name} ({argument:?})"
        ))
    }

    /// Input-argument names of every public function called `name`; an unnamed
    /// parameter is an empty name (so it fails), never a skipped signature.
    async fn signatures(owner: &Client, name: &str) -> Vec<Vec<String>> {
        owner
            .query(
                "SELECT CASE WHEN p.proargnames IS NULL THEN \
                 ARRAY(SELECT '' FROM generate_series(1, p.pronargs))::text[] ELSE \
                 ARRAY(SELECT a.n FROM unnest(p.proargnames, COALESCE(p.proargmodes, \
                 array_fill('i'::\"char\", ARRAY[cardinality(p.proargnames)]))) AS a(n, m) \
                 WHERE a.m IN ('i', 'b', 'v'))::text[] END FROM pg_proc p \
                 WHERE p.proname = $1 AND p.pronamespace = 'public'::regnamespace",
                &[&name],
            )
            .await
            .expect("pg_proc")
            .iter()
            .map(|row| row.get::<_, Vec<String>>(0))
            .collect()
    }

    /// Every `name(` call in `sql` with its top-level arguments, parentheses
    /// balanced (nested and parenthesised arguments stay in one argument; a
    /// quoted string hides its commas and parentheses). An unbalanced call
    /// takes the rest of the text, which makes its last argument non-plain.
    fn call_sites(sql: &str, call: &Regex) -> Vec<(String, Vec<String>)> {
        let mut sites = Vec::new();
        for found in call.captures_iter(sql) {
            let start = found.get(0).expect("match").end();
            let (mut depth, mut quoted) = (0usize, false);
            let (mut current, mut arguments) = (String::new(), Vec::new());
            let mut closed = false;
            for ch in sql[start..].chars() {
                if ch == '\'' {
                    quoted = !quoted;
                } else if !quoted {
                    match ch {
                        '(' | '[' => depth += 1,
                        ')' | ']' if depth > 0 => depth -= 1,
                        ')' => {
                            closed = true;
                            break;
                        }
                        ',' if depth == 0 => {
                            arguments.push(current.trim().to_owned());
                            current.clear();
                            continue;
                        }
                        _ => {}
                    }
                }
                current.push(ch);
            }
            arguments.push(if closed {
                current.trim().to_owned()
            } else {
                format!("{}<unbalanced>", current.trim())
            });
            sites.push((found[1].to_owned(), arguments));
        }
        sites
    }

    /// Every rule a statement breaks. `actor` is the placeholder holding the
    /// verified user (2 scoped, 1 worker); `scoped` adds the `$1` mailbox rule.
    async fn violations(
        owner: &Client,
        origin: &str,
        sql: &str,
        actor: usize,
        scoped: bool,
    ) -> Vec<String> {
        let call = Regex::new(r"([a-z_][a-z0-9_]*)\(").expect("call pattern");
        let placeholder = Regex::new(r"^\$([0-9]+)").expect("placeholder pattern");
        let plain =
            Regex::new(r"^\$[1-9][0-9]*(::[a-z_][a-z0-9_]*(\[\])?)*$").expect("plain pattern");
        let mut found = Vec::new();
        for (function, raw) in call_sites(sql, &call) {
            let function = function.as_str();
            let raw: Vec<&str> = raw.iter().map(String::as_str).collect();
            let arguments: Vec<Option<usize>> = raw
                .iter()
                .map(|argument| {
                    placeholder
                        .captures(argument)
                        .and_then(|number| number[1].parse().ok())
                })
                .collect();
            // No-argument calls and non-reducers (builtins live in pg_catalog)
            // are skipped; any call to a public function is validated whatever
            // its argument shape (`task_list_tasks(($2),($1))` is not skipped).
            if raw == [""] {
                continue;
            }
            if arguments.iter().all(Option::is_none) && signatures(owner, function).await.is_empty()
            {
                continue;
            }
            for (index, argument) in raw.iter().enumerate() {
                let reviewed = REVIEWED_EXPRESSIONS
                    .iter()
                    .any(|(reducer, text, _)| *reducer == function && text == argument);
                if !plain.is_match(argument) && !reviewed {
                    found.push(format!(
                        "{origin}: {function} argument {} is not a plain placeholder: {argument}",
                        index + 1
                    ));
                }
            }
            let fitting: Vec<Vec<String>> = signatures(owner, function)
                .await
                .into_iter()
                .filter(|names| names.len() >= arguments.len())
                .collect();
            if fitting.is_empty() {
                found.push(format!("{origin}: {function} has no public signature"));
                continue;
            }
            for names in &fitting {
                // Supplied and omitted (defaulted) parameters alike.
                for (index, name) in names.iter().enumerate() {
                    let argument = arguments.get(index).copied().flatten();
                    if let Some(problem) =
                        parameter_problem(function, name, argument, actor, scoped)
                    {
                        found.push(format!("{origin}: {problem}"));
                    }
                }
            }
        }
        found
    }

    /// The family files (the seam excluded), by file name.
    fn family_sources() -> Vec<(String, String)> {
        let root = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("src/http/family");
        let mut sources = Vec::new();
        for entry in std::fs::read_dir(&root).expect("family directory") {
            let path = entry.expect("family entry").path();
            if path.is_dir() {
                continue;
            }
            let name = path
                .file_name()
                .and_then(|name| name.to_str())
                .unwrap_or("?")
                .to_owned();
            sources.push((name, std::fs::read_to_string(&path).expect("family file")));
        }
        sources.sort();
        sources
    }

    /// The whole guard for one family source: the shared token scan (every
    /// SQL-looking literal and every seam macro expansion, fail closed on a
    /// lexing error or a non-canonical SQL identifier), then the actor and
    /// mailbox rules on each statement it found.
    async fn source_violations(owner: &Client, name: &str, text: &str) -> Vec<String> {
        let scan = literals::family_sql(name, text);
        let mut found = scan.violations;
        for sql in &scan.statements {
            found.extend(violations(owner, name, sql, 2, true).await);
        }
        found
    }

    /// End-to-end negatives (source text through `source_violations`); each
    /// names the statement the scan must surface when it does not refuse the
    /// source outright. `$3` in `mail_work_get`'s second argument is a family
    /// param in the actor slot.
    const SOURCE_FIXTURES: &[(&str, &str, Option<&str>)] = &[
        (
            "nested block comment (Codex round 2)",
            "/* /* */ \" */\nconst S: Sql = read_sql!(\"SELECT mail_work_get($1,$3,$4)::text\");",
            Some("SELECT mail_work_get($1,$3,$4)::text WHERE $2::bigint>0"),
        ),
        (
            "comment between read_sql and !",
            "const S: Sql = read_sql/**/!(\"SELECT mail_work_get($1,$3,$4)::text\");",
            Some("SELECT mail_work_get($1,$3,$4)::text WHERE $2::bigint>0"),
        ),
        (
            "comment between set_sql and !",
            "const S: SetSql = set_sql/**/!(\"no_such_seam_probe\");",
            Some("SELECT no_such_seam_probe_set_create($1,$3::text::jsonb)::text WHERE $2::bigint>0"),
        ),
        (
            "alias import",
            "use super::seam::read_sql as q;\nconst S: Sql = q!(\"SELECT mail_work_get($1,$3,$4)::text\");",
            Some("SELECT mail_work_get($1,$3,$4)::text"),
        ),
        (
            "bare literal outside any macro",
            "const S: &str = \"SELECT mail_work_get($1,$3,$4)::text\";",
            Some("SELECT mail_work_get($1,$3,$4)::text"),
        ),
        (
            "concat!-built SQL",
            "const S: &str = concat!(\"SELECT mail_work_get($1,\", \"$3,$4)::text\");",
            None,
        ),
    ];

    #[test]
    fn the_scan_surfaces_every_fixture_statement() {
        for (why, text, statement) in SOURCE_FIXTURES {
            let scan = literals::family_sql("reminder.rs", text);
            match statement {
                Some(statement) => assert!(
                    scan.statements.iter().any(|found| found == statement),
                    "{why}: {:?}",
                    scan.statements
                ),
                None => assert!(!scan.violations.is_empty(), "{why}"),
            }
        }
        for (name, text) in family_sources() {
            let scan = literals::family_sql(&name, &text);
            assert!(scan.violations.is_empty(), "{:?}", scan.violations);
        }
    }

    fn worker_statements() -> Vec<(&'static str, &'static str)> {
        WORKER_READS
            .iter()
            .map(|statement| statement.spec())
            .chain(WORKER_WRITES.iter().map(|statement| statement.spec()))
            .collect()
    }

    /// The closed vocabulary, without a database.
    #[test]
    fn parameters_are_a_closed_vocabulary() {
        let ok = |function, name, argument, scoped| {
            parameter_problem(function, name, argument, if scoped { 2 } else { 1 }, scoped)
        };
        assert_eq!(ok("f", "p_user_id", Some(1), false), None);
        assert_eq!(ok("f", "p_on_behalf_of", Some(2), true), None);
        assert_eq!(ok("f", "p_mailbox_id", Some(1), true), None);
        assert_eq!(
            ok("jmap_calendar_get_shared", "p_owner_email", Some(3), true),
            None
        );
        assert_eq!(ok("task_list_delete", "p_list_id", Some(2), false), None);
        assert_eq!(ok("task_list_tasks", "p_list_id", Some(2), false), None);
        // Authority-shaped or merely unknown names fail, supplied or omitted,
        // unless an exact reviewed pair exists.
        for name in [
            "p_booked_by",
            "p_attendee_email",
            "p_organizer_email",
            "p_member_email",
            "p_target_id",
            "p_created_by",
            "p_invited_by",
            "p_added_by",
            "p_admin_id",
            "p_assignee_id",
            "p_grantee",
            "p_domain_id",
            "p_mbx_id",
            "p_target",
            "p_tenant",
            "p_org_id",
            "p_principal",
            "p_delegate_id",
            "p_owner_mailbox_id",
            "p_widget_id",
            "",
        ] {
            for argument in [Some(3), None] {
                assert!(
                    ok("f", name, argument, true).is_some(),
                    "{name:?} {argument:?}"
                );
            }
        }
        // The actor and the scope mailbox land only where they belong.
        assert!(ok("f", "p_user_id", None, false).is_some(), "omitted actor");
        assert!(ok("f", "p_user_id", Some(3), false).is_some());
        assert!(
            ok("f", "p_widget_id", Some(2), true).is_some(),
            "actor in a neutral slot"
        );
        assert!(ok("f", "p_mailbox_id", Some(3), true).is_some());
        assert!(
            ok("f", "p_mailbox_id", None, true).is_some(),
            "omitted scope mailbox"
        );
        assert!(
            ok("f", "p_mailbox_id", Some(1), false).is_some(),
            "worker has no scope mailbox"
        );
        assert!(
            ok("f", "p_widget_id", Some(1), true).is_some(),
            "scope mailbox in a neutral slot"
        );
        // A pair is exact: the same name on another reducer still fails.
        assert!(ok("other", "p_owner_email", Some(3), true).is_some());
        assert!(ok("jmap_calendar_get_shared", "p_other", Some(3), true).is_some());
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn actor_arguments_are_seam_bound() {
        // No database: `for_case` panics under REQUIRE_DB=1 (the lane and the
        // PR pre-check) and otherwise prints `CONFORMANCE-SKIP (reason=no-db
        // case=actor_arguments_are_seam_bound)`, which scripts/guards/check-server-rust.sh
        // counts and turns red under REQUIRE_DB=1. It cannot pass silently (#427).
        let Some(db) = Db::for_case("actor_arguments_are_seam_bound") else {
            return;
        };
        let owner = db.connect().await.expect("owner connection");
        let mut found = Vec::new();
        for (name, text) in family_sources() {
            found.extend(source_violations(&owner, &name, &text).await);
        }
        for statement in SCOPED_QUERIES {
            let (method, _, sql) = statement.spec();
            found.extend(violations(&owner, method, sql, 2, true).await);
        }
        found.extend(violations(&owner, "CalendarEvent/rsvp", DELEGATE_RSVP, 2, true).await);
        for (method, sql) in worker_statements() {
            found.extend(violations(&owner, method, sql, 1, false).await);
        }
        assert!(found.is_empty(), "{found:#?}");
        // Probe reducers (the per-test clone is discarded) so the #427 shapes
        // do not depend on which real reducers exist.
        for ddl in [
            "CREATE OR REPLACE FUNCTION public.seam_probe_unbound(p_mailbox_id bigint, \
             p_x text, p_actor_id bigint DEFAULT NULL) RETURNS text LANGUAGE sql AS \
             $$ SELECT NULL::text $$",
            "CREATE OR REPLACE FUNCTION public.seam_probe_account(p_mailbox_id bigint, \
             p_target_account_id bigint) RETURNS text LANGUAGE sql AS $$ SELECT NULL::text $$",
            "CREATE OR REPLACE FUNCTION public.seam_probe_omit_principal(p_mailbox_id bigint, \
             p_principal bigint DEFAULT 42) RETURNS text LANGUAGE sql AS $$ SELECT NULL::text $$",
            "CREATE OR REPLACE FUNCTION public.seam_probe_omit_account(p_mailbox_id bigint, \
             p_target_account_id bigint DEFAULT NULL) RETURNS text LANGUAGE sql AS \
             $$ SELECT NULL::text $$",
            "CREATE OR REPLACE FUNCTION public.seam_probe_booked(p_mailbox_id bigint, \
             p_booked_by bigint) RETURNS text LANGUAGE sql AS $$ SELECT NULL::text $$",
            "CREATE OR REPLACE FUNCTION public.seam_probe_attendee(p_mailbox_id bigint, \
             p_attendee_email text) RETURNS text LANGUAGE sql AS $$ SELECT NULL::text $$",
            "CREATE OR REPLACE FUNCTION public.seam_probe_mbx(p_mailbox_id bigint, \
             p_mbx_id bigint) RETURNS text LANGUAGE sql AS $$ SELECT NULL::text $$",
            "CREATE OR REPLACE FUNCTION public.seam_probe_widget(p_mailbox_id bigint, \
             p_widget_id bigint) RETURNS text LANGUAGE sql AS $$ SELECT NULL::text $$",
            "CREATE OR REPLACE FUNCTION public.seam_probe_unnamed(bigint, bigint) \
             RETURNS text LANGUAGE sql AS $$ SELECT NULL::text $$",
            "CREATE OR REPLACE FUNCTION public.seam_probe_expr(p_mailbox_id bigint, \
             p_x bigint) RETURNS text LANGUAGE sql AS $$ SELECT NULL::text $$",
            "CREATE OR REPLACE FUNCTION public.seam_probe_owner(p_mailbox_id bigint, \
             p_owner_mailbox_id bigint) RETURNS text LANGUAGE sql AS $$ SELECT NULL::text $$",
            "CREATE OR REPLACE FUNCTION public.seam_probe_scope(p_x bigint, \
             p_mailbox_id bigint) RETURNS text LANGUAGE sql AS $$ SELECT NULL::text $$",
        ] {
            owner.batch_execute(ddl).await.expect("probe reducer");
        }
        for (sql, actor, scoped, why) in [
            (
                "SELECT seam_probe_unbound($1,$3)",
                2,
                true,
                "#427 item 1: the actor parameter is omitted, not supplied",
            ),
            (
                "SELECT seam_probe_booked($1,$3)",
                2,
                true,
                "#427 B1: p_booked_by is authority-shaped and unreviewed",
            ),
            (
                "SELECT seam_probe_attendee($1,$3)",
                2,
                true,
                "#427 B1: p_attendee_email is unreviewed on any other reducer",
            ),
            (
                "SELECT seam_probe_mbx($1,$3)",
                2,
                true,
                "#427 B1: p_mbx_id is a mailbox spelling no regex knows",
            ),
            (
                "SELECT seam_probe_widget($1,$3)",
                2,
                true,
                "#427 B1: an unknown neutral-looking name is not in the list",
            ),
            (
                "SELECT seam_probe_unnamed($1,$3)",
                2,
                true,
                "#427 B1: unnamed parameters fail",
            ),
            (
                "SELECT seam_probe_expr($1,0+$3)",
                2,
                true,
                "#427 S3: an expression argument",
            ),
            (
                "SELECT seam_probe_expr($1,p_x=>$3)",
                2,
                true,
                "#427 S3: named notation",
            ),
            (
                "SELECT seam_probe_expr($1,($3))",
                2,
                true,
                "#427 S3: a parenthesised argument",
            ),
            (
                "SELECT seam_probe_omit_principal($1)",
                2,
                true,
                "#427 item 1: an omitted unreviewed user-shaped parameter",
            ),
            (
                "SELECT seam_probe_omit_account($1)",
                2,
                true,
                "#427 item 1: an omitted account-shaped parameter",
            ),
            (
                "SELECT seam_probe_owner($1,$3)",
                2,
                true,
                "#427 item 2: p_owner_mailbox_id is no longer name-allowlisted",
            ),
            (
                "SELECT seam_probe_account($1,$3)",
                2,
                true,
                "#427 item 2: an unreviewed account-shaped parameter",
            ),
            (
                "SELECT seam_probe_scope($4,$3)",
                2,
                true,
                "#427 item 2: a family param in the scope mailbox parameter",
            ),
            (
                "SELECT mail_work_get($1,$3,$4)",
                2,
                true,
                "a family param in the actor slot",
            ),
            (
                "SELECT jmap_calendar_get($1,$2)",
                2,
                true,
                "the actor in a non-actor slot",
            ),
            (
                "SELECT jmap_calendar_get_shared($3,$2)",
                2,
                true,
                "the viewer from a family param",
            ),
            (
                "SELECT jmap_calendar_event_rsvp($1,$4,$5,$6,$3)",
                2,
                true,
                "the on-behalf user from a non-actor placeholder",
            ),
            (
                "SELECT no_such_reducer_seam_probe($1,$3)",
                2,
                true,
                "a missing signature",
            ),
            (
                "SELECT quick_step_action_allowed($1)",
                2,
                true,
                "the scope mailbox in a non-mailbox parameter",
            ),
            (
                "SELECT task_list_get($2)",
                1,
                false,
                "a worker user from a family param",
            ),
        ] {
            assert!(
                !violations(&owner, "fixture", sql, actor, scoped)
                    .await
                    .is_empty(),
                "{why}: {sql}"
            );
        }
        // The reviewed list argument is admitted independently of the exact SQL text.
        let scoped_list = violations(
            &owner,
            "TaskList/tasks",
            "SELECT task_list_tasks($1,$2::bigint)::text",
            1,
            false,
        )
        .await;
        assert!(
            scoped_list.is_empty(),
            "reviewed list query: {scoped_list:?}"
        );
        // The expression rule itself (p_x of seam_probe_expr is reviewed neutral).
        let control = violations(&owner, "fixture", "SELECT seam_probe_expr($1,$3)", 2, true).await;
        assert!(control.is_empty(), "plain control: {control:?}");
        for sql in [
            "SELECT seam_probe_expr($1,0+$3)",
            "SELECT seam_probe_expr($1,p_x=>$3)",
            "SELECT seam_probe_expr($1,($3))",
        ] {
            let found = violations(&owner, "fixture", sql, 2, true).await;
            assert!(
                found
                    .iter()
                    .any(|line| line.contains("not a plain placeholder")),
                "{sql}: {found:?}"
            );
        }
        let swapped = violations(
            &owner,
            "TaskList/tasks",
            "SELECT task_list_tasks(($2),($1))::text",
            1,
            false,
        )
        .await;
        assert!(
            swapped
                .iter()
                .any(|line| line.contains("not a plain placeholder")),
            "all-expression call to a known reducer: {swapped:?}"
        );
        for (sql, why) in [
            (
                "SELECT seam_probe_unbound($1,$3,$2)",
                "the actor supplied in the actor slot",
            ),
            (
                "SELECT jmap_calendar_get_shared($2,$3)",
                "a reviewed (reducer, parameter) pair",
            ),
        ] {
            let found = violations(&owner, "fixture", sql, 2, true).await;
            assert!(found.is_empty(), "{why}: {sql}: {found:?}");
        }
        let missing = violations(
            &owner,
            "fixture",
            "SELECT jmap_no_such_reducer($1,$3)",
            2,
            true,
        )
        .await;
        assert_eq!(
            missing,
            ["fixture: jmap_no_such_reducer has no public signature"]
        );
        for (why, text, _) in SOURCE_FIXTURES {
            assert!(
                !source_violations(&owner, "reminder.rs", text)
                    .await
                    .is_empty(),
                "end to end: {why}"
            );
        }
        let clean = "use super::seam::{read_sql, write_sql};\n\
            const A: Sql = read_sql!(\"SELECT mail_work_get($1,$2,$3)::text\");\n\
            const B: Sql = write_sql!(\"SELECT mail_work_set($1,$2,$4,$5::text::uuid,$6,$7::text::bigint,$8::text::bigint,$9,$10::text::timestamptz,$11,$12)::text\");";
        let found = source_violations(&owner, "mail_work.rs", clean).await;
        assert!(
            found.is_empty(),
            "legitimate family code passes: {found:#?}"
        );
    }

    fn run_none<'a>(_: &'a Cx<'a>) -> Reply<'a> {
        Box::pin(async { Err(MethodError::server_fail()) })
    }

    const fn probe(name: &'static str, gate: Gate, mutator: bool) -> Method {
        Method {
            name,
            capability: "urn:test",
            app: "",
            gate,
            account: true,
            mutator,
            state: false,
            run: run_none,
        }
    }

    /// Read gates so a delegated scope can be resolved too.
    static SHARED_PROBE: Method = probe("Calendar/getShared", Gate::Read, false);
    static EVENT_SHARED_PROBE: Method = probe("CalendarEvent/getShared", Gate::Read, false);
    static APPLY_PROBE: Method = probe("QuickStep/apply", Gate::Personal, true);
    static RSVP_PROBE: Method = probe("CalendarEvent/rsvp", Gate::Personal, true);

    async fn email(owner: &Client, mailbox: i64) -> String {
        owner
            .query_one("SELECT email FROM mailboxes WHERE id = $1", &[&mailbox])
            .await
            .expect("mailbox email")
            .get(0)
    }

    async fn grant(owner: &Client, mailbox: &Account, user: &Account, permission: &str) {
        owner
            .execute(
                "INSERT INTO mailbox_delegates (mailbox_id, user_id, permission, granted_by) \
                 VALUES ($1, $2, $3, $4)",
                &[&mailbox.mailbox, &user.user, &permission, &mailbox.user],
            )
            .await
            .expect("grant");
    }

    async fn revoke(owner: &Client, mailbox: &Account) {
        owner
            .execute(
                "DELETE FROM mailbox_delegates WHERE mailbox_id = $1",
                &[&mailbox.mailbox],
            )
            .await
            .expect("revoke");
    }

    async fn set_suspended(owner: &Client, mailbox: i64, suspended: bool) {
        owner
            .execute(
                "UPDATE mailboxes SET enabled = $2 WHERE id = $1",
                &[&mailbox, &!suspended],
            )
            .await
            .expect("mailbox enabled");
        let state = if suspended { "suspended" } else { "active" };
        owner
            .execute(
                "UPDATE mailbox_lifecycle SET access_state = $2, generation = generation + 1, \
                 updated_at = statement_timestamp() \
                 WHERE mailbox_id = $1 AND binding_state IN ('bound','shared')",
                &[&mailbox, &state],
            )
            .await
            .expect("lifecycle access state");
    }

    async fn quick_step(owner: &Client, mailbox: i64) -> i64 {
        owner
            .query_one(
                "INSERT INTO quick_steps (mailbox_id, name, actions) \
                 VALUES ($1, 'seam', '[{\"type\":\"mark_read\"}]'::jsonb) RETURNING id",
                &[&mailbox],
            )
            .await
            .expect("quick step")
            .get(0)
    }

    async fn message_row(owner: &Client, message: i64) -> String {
        owner
            .query_one(
                "SELECT row_to_json(m)::text FROM messages m WHERE id = $1",
                &[&message],
            )
            .await
            .expect("message row")
            .get(0)
    }

    async fn is_read(owner: &Client, message: i64) -> bool {
        owner
            .query_one("SELECT is_read FROM messages WHERE id = $1", &[&message])
            .await
            .expect("is_read")
            .get(0)
    }

    async fn scoped_query_cases(db: &Db, owner: &Client, a: &Account, f: &Account) {
        let dsn = db.app.as_deref().unwrap_or(&db.dsn);
        let exec = setjoin_conformance::harness::request_tx(dsn, 2).expect("app pool");
        let tx_factory = exec.clone();
        let primary = JmapScope::for_mailbox(
            ActorId::new(a.user).expect("actor"),
            MailboxId::new(a.mailbox).expect("mailbox"),
            Generation(1),
        );
        let foreign_email = email(owner, f.mailbox).await;
        grant(owner, f, a, "read").await;
        // Both getShared statements: the viewer is the session user on the
        // primary scope and on a delegated one, never the scope's owner.
        for (method, statement) in [
            (
                &SHARED_PROBE,
                ScopedQuery::CalendarGetShared {
                    owner_email: &foreign_email,
                },
            ),
            (
                &EVENT_SHARED_PROBE,
                ScopedQuery::CalendarEventGetShared {
                    owner_email: &foreign_email,
                    after: None,
                    before: None,
                },
            ),
        ] {
            let cx = Cx::new(
                tx_factory.clone(),
                None,
                &primary,
                a.user,
                a.mailbox,
                method,
                "{}",
            );
            let own = resolve(&cx, &a.mailbox.to_string())
                .await
                .expect("own scope");
            let delegated = resolve(&cx, &f.mailbox.to_string())
                .await
                .expect("delegated scope");
            assert!(!own.delegated() && delegated.delegated());
            for scope in [&own, &delegated] {
                let raw = query(&cx, scope, statement).await.expect("getShared");
                let value: Value = serde_json::from_str(&raw).expect("getShared json");
                assert_eq!(
                    value["accountId"],
                    Value::String(a.user.to_string()),
                    "{}: {raw}",
                    method.name
                );
            }
        }
        revoke(owner, f).await;

        // QuickStep/apply: the lookup and the reducer stay in the scope mailbox.
        let cx = Cx::new(
            tx_factory.clone(),
            None,
            &primary,
            a.user,
            a.mailbox,
            &APPLY_PROBE,
            "{}",
        );
        let scope = resolve(&cx, &a.mailbox.to_string())
            .await
            .expect("own scope");
        let step = quick_step(owner, a.mailbox).await;
        let foreign_step = quick_step(owner, f.mailbox).await;
        let foreign_before = message_row(owner, f.inbox_only).await;
        assert_eq!(
            query(
                &cx,
                &scope,
                ScopedQuery::QuickStepApply {
                    id: step,
                    message: f.inbox_only
                }
            )
            .await,
            Ok("null".to_owned()),
            "a foreign message is not found"
        );
        assert_eq!(
            message_row(owner, f.inbox_only).await,
            foreign_before,
            "the foreign message is unchanged"
        );
        assert_eq!(
            query(
                &cx,
                &scope,
                ScopedQuery::QuickStepApply {
                    id: foreign_step,
                    message: a.inbox_only
                }
            )
            .await
            .map_err(|error| error.kind),
            Err("notFound".to_owned()),
            "a foreign quick step is not found"
        );
        assert!(
            !is_read(owner, a.inbox_only).await,
            "the refused apply rolled back"
        );
        assert_eq!(
            query(
                &cx,
                &scope,
                ScopedQuery::QuickStepApply {
                    id: step,
                    message: a.inbox_only
                }
            )
            .await,
            Ok(String::new()),
            "the void reducer ran"
        );
        assert!(is_read(owner, a.inbox_only).await, "mark_read committed");
    }

    /// Probe reducers in the disposable clone make failures deterministic,
    /// independent of which event properties produce per-item rejections.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn mixed_calendar_events_commit_together_before_invitation_egress() {
        let Some(db) =
            Db::for_case("mixed_calendar_events_commit_together_before_invitation_egress")
        else {
            return;
        };
        let owner = db.connect().await.unwrap();
        let a = fixture::account(&owner, "famseamevent").await.unwrap();
        // The app pool needs committed probes. Install them in one implicit
        // transaction so a failed setup never leaves a partial set to drop.
        let setup = owner
            .batch_execute(
                r#"
                CREATE TABLE public.seam_event_log (
                    mailbox_id bigint, phase text, xid bigint DEFAULT txid_current()
                );
                GRANT SELECT, INSERT ON public.seam_event_log TO setjoin_app;
                CREATE FUNCTION public.seam_event_create(bigint,bigint,text,text,jsonb)
                RETURNS text LANGUAGE sql AS $$
                    INSERT INTO public.seam_event_log VALUES ($1,'create');
                    SELECT '{"created":{"k":"7"}}'::text
                $$;
                CREATE FUNCTION public.seam_event_book(bigint,bigint[]) RETURNS text LANGUAGE sql AS $$
                    INSERT INTO public.seam_event_log VALUES ($1,'book');
                    SELECT '{"7":{"status":"confirmed"}}'::text
                $$;
                CREATE FUNCTION public.seam_event_invite(bigint,bigint[],text,text)
                RETURNS SETOF text LANGUAGE sql AS $$
                    SELECT '{"id":"7"}'::text FROM public.seam_event_log
                    WHERE mailbox_id = $1 AND xid = txid_current() AND phase = 'book'
                      AND $2 = ARRAY[7]::bigint[] AND $3 = 'org@example.test'
                $$;
                CREATE FUNCTION public.seam_event_update(bigint,jsonb) RETURNS text LANGUAGE sql AS $$
                    INSERT INTO public.seam_event_log VALUES ($1,'update');
                    SELECT '{"updated":{"8":null}}'::text
                $$;
                CREATE FUNCTION public.seam_event_destroy(bigint,bigint[]) RETURNS text LANGUAGE sql AS $$
                    INSERT INTO public.seam_event_log VALUES ($1,'destroy');
                    SELECT '{"destroyed":["9"]}'::text WHERE $2 = ARRAY[9]::bigint[]
                $$;
                CREATE FUNCTION public.seam_event_fail(bigint,text,text DEFAULT NULL,text DEFAULT NULL)
                RETURNS text LANGUAGE plpgsql AS $$
                    BEGIN
                        RAISE EXCEPTION 'event probe' USING ERRCODE = 'BZ040';
                    END;
                $$;
                GRANT EXECUTE ON FUNCTION public.seam_event_create, public.seam_event_book,
                    public.seam_event_invite, public.seam_event_update, public.seam_event_destroy,
                    public.seam_event_fail TO setjoin_app;
                "#,
            )
            .await;
        if setup.is_err() {
            fixture::remove(&owner, &a).await.unwrap();
        }
        setup.unwrap();

        // Await both cleanups before propagating any assertion failure.
        let outcome = std::panic::AssertUnwindSafe(mixed_calendar_event_cases(&db, &owner, &a))
            .catch_unwind()
            .await;
        let dropped = owner
            .batch_execute(
                r#"
                DROP FUNCTION public.seam_event_create(bigint,bigint,text,text,jsonb),
                    public.seam_event_book(bigint,bigint[]),
                    public.seam_event_invite(bigint,bigint[],text,text),
                    public.seam_event_update(bigint,jsonb),
                    public.seam_event_destroy(bigint,bigint[]),
                    public.seam_event_fail(bigint,text,text,text);
                DROP TABLE public.seam_event_log;
                "#,
            )
            .await;
        fixture::remove(&owner, &a).await.unwrap();
        dropped.unwrap();
        if let Err(panic) = outcome {
            std::panic::resume_unwind(panic);
        }
    }

    async fn mixed_calendar_event_cases(db: &Db, owner: &Client, a: &Account) {
        use std::sync::atomic::{AtomicUsize, Ordering};

        struct Invitations(AtomicUsize);
        impl crate::ports::CalendarEgress for Invitations {
            fn prepare(&self, payload: &str, counter: bool) -> Option<Imip> {
                assert!(!counter);
                assert_eq!(payload, r#"{"id":"7"}"#);
                self.0.fetch_add(1, Ordering::Relaxed);
                None
            }

            fn send(&self, _: crate::TxFactory, _: ActorId, _: &'static str, _: Imip) {
                unreachable!("prepare returns no message")
            }
        }

        let tx = setjoin_conformance::harness::request_tx(db.app_dsn(), 2).unwrap();
        let primary = JmapScope::for_mailbox(
            ActorId::new(a.user).unwrap(),
            MailboxId::new(a.mailbox).unwrap(),
            Generation(1),
        );
        let method = crate::http::family::find("CalendarEvent/set").unwrap();
        let invitations = Invitations(AtomicUsize::new(0));
        let sql = EventStatements {
            create: Sql(
                "SELECT seam_event_create($1,$2,$3,$4,$5::text::jsonb) WHERE $2::bigint>0 AND $3::text<>''",
            ),
            bookings: Sql(
                "SELECT seam_event_book($1,$4::bigint[]) WHERE $2::bigint>0 AND $3::text<>''",
            ),
            invites: Sql("SELECT seam_event_invite($1,$3::bigint[],$4,$5) WHERE $2::bigint>0"),
            update: Sql(
                "SELECT seam_event_update($1,$4::text::jsonb) WHERE $2::bigint>0 AND $3::text<>''",
            ),
            destroy: Sql(
                "SELECT seam_event_destroy($1,$4::bigint[]) WHERE $2::bigint>0 AND $3::text<>''",
            ),
        };
        let fail_ids = Sql(
            "SELECT seam_event_fail($1,$4::bigint[]::text) WHERE $2::bigint>0 AND $3::text<>''",
        );
        let args = serde_json::json!({
            "accountId": a.mailbox.to_string(), "create": {"k": {}},
            "update": {"8": {}}, "destroy": ["9", "bad-id"]
        })
        .to_string();
        let context = || {
            Cx::new(tx.clone(), None, &primary, a.user, a.mailbox, method, &args)
                .with_email("org@example.test")
                .with_calendar(&invitations)
        };
        for failed in [
            EventStatements {
                bookings: fail_ids,
                ..sql
            },
            EventStatements {
                invites: Sql(
                    "SELECT seam_event_fail($1,$3::bigint[]::text,$4,$5) WHERE $2::bigint>0",
                ),
                ..sql
            },
            EventStatements {
                update: Sql("SELECT seam_event_fail($1,$4) WHERE $2::bigint>0 AND $3::text<>''"),
                ..sql
            },
            EventStatements {
                destroy: fail_ids,
                ..sql
            },
        ] {
            let cx = context();
            let error = calendar_event::set_events(&cx, failed).await.err().unwrap();
            assert_eq!(error.kind, "invalidArguments");
            assert_eq!(invitations.0.load(Ordering::Relaxed), 0);
            let rows = owner
                .query(
                    "SELECT phase FROM public.seam_event_log WHERE mailbox_id = $1",
                    &[&a.mailbox],
                )
                .await
                .unwrap();
            assert!(rows.is_empty(), "a failed batch committed {rows:?}");
        }

        let cx = context();
        let answer = calendar_event::set_events(&cx, sql).await.unwrap();
        assert_eq!(invitations.0.load(Ordering::Relaxed), 1);
        assert_eq!(
            serde_json::from_str::<Value>(&answer.args).unwrap(),
            serde_json::json!({
                "created": {"k": "7"}, "resourceBookings": {"k": {"status": "confirmed"}},
                "updated": {"8": null}, "destroyed": ["9"],
                "notDestroyed": {"bad-id": {"type":"notFound"}}
            })
        );
        let log = owner
            .query_one(
                "SELECT array_agg(phase ORDER BY phase), count(DISTINCT xid) \
                 FROM public.seam_event_log WHERE mailbox_id = $1",
                &[&a.mailbox],
            )
            .await
            .unwrap();
        assert_eq!(
            log.get::<_, Vec<String>>(0),
            ["book", "create", "destroy", "update"]
        );
        assert_eq!(log.get::<_, i64>(1), 1);
    }

    async fn rsvp_cases(db: &Db, owner: &Client, a: &Account, f: &Account) {
        let dsn = db.app.as_deref().unwrap_or(&db.dsn);
        let exec = setjoin_conformance::harness::request_tx(dsn, 2).expect("app pool");
        let tx_factory = exec.clone();
        let primary = JmapScope::for_mailbox(
            ActorId::new(a.user).expect("actor"),
            MailboxId::new(a.mailbox).expect("mailbox"),
            Generation(1),
        );
        let cx = Cx::new(
            tx_factory.clone(),
            None,
            &primary,
            a.user,
            a.mailbox,
            &RSVP_PROBE,
            "{}",
        );
        let manager = email(owner, f.mailbox).await;
        let own = email(owner, a.mailbox).await;
        let missing = MethodError::new("notFound", "manager mailbox not found");
        // No grant, an unknown address and one's own mailbox are identical.
        for address in [manager.as_str(), "nobody@nowhere.invalid", own.as_str()] {
            assert_eq!(
                rsvp_on_behalf(&cx, address, 0, "accepted").await,
                Err(missing.clone()),
                "{address}"
            );
        }
        for permission in ["read", "send_as", "send_on_behalf"] {
            grant(owner, f, a, permission).await;
            assert_eq!(
                rsvp_on_behalf(&cx, &manager, 0, "accepted").await,
                Err(missing.clone()),
                "{permission} is not a calendar-respond grant"
            );
            revoke(owner, f).await;
        }
        for permission in ["manage_calendar", "full_access"] {
            grant(owner, f, a, permission).await;
            let raw = rsvp_on_behalf(&cx, &manager, 0, "accepted")
                .await
                .unwrap_or_else(|error| panic!("{permission}: {error:?}"));
            assert!(raw.contains("Event not found in this account"), "{raw}");
            revoke(owner, f).await;
        }
        grant(owner, f, a, "manage_calendar").await;
        set_suspended(owner, f.mailbox, true).await;
        assert_eq!(
            rsvp_on_behalf(&cx, &manager, 0, "accepted").await,
            Err(MethodError::new(
                "forbidden",
                "mailbox access is suspended or detached"
            )),
            "a suspended manager mailbox is not written"
        );
        set_suspended(owner, f.mailbox, false).await;
        revoke(owner, f).await;
    }

    async fn finish(owner: &Client, a: &Account, f: &Account, outcome: std::thread::Result<()>) {
        let mailboxes = vec![a.mailbox, f.mailbox];
        let _ = owner
            .execute(
                "DELETE FROM mailbox_delegates WHERE mailbox_id = ANY($1)",
                &[&mailboxes],
            )
            .await;
        let _ = owner
            .execute(
                "DELETE FROM quick_steps WHERE mailbox_id = ANY($1)",
                &[&mailboxes],
            )
            .await;
        let _ = owner
            .execute(
                "UPDATE mailboxes SET enabled = true WHERE id = ANY($1)",
                &[&mailboxes],
            )
            .await;
        let _ = owner
            .execute(
                "UPDATE mailbox_lifecycle SET access_state = 'active', generation = generation + 1, \
                 updated_at = statement_timestamp() \
                 WHERE mailbox_id = ANY($1) AND access_state = 'suspended'",
                &[&mailboxes],
            )
            .await;
        fixture::remove(owner, f).await.expect("remove foreign");
        fixture::remove(owner, a).await.expect("remove own");
        if let Err(panic) = outcome {
            std::panic::resume_unwind(panic);
        }
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn scoped_queries_bind_the_session_actor() {
        let Some(db) = Db::for_case("scoped_queries_bind_the_session_actor") else {
            return;
        };
        let owner = db.connect().await.expect("owner connection");
        let a = fixture::account(&owner, "famseamq")
            .await
            .expect("own fixture");
        let f = fixture::account(&owner, "famseamq-foreign")
            .await
            .expect("foreign fixture");
        let outcome = std::panic::AssertUnwindSafe(scoped_query_cases(&db, &owner, &a, &f))
            .catch_unwind()
            .await;
        finish(&owner, &a, &f, outcome).await;
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn rsvp_on_behalf_requires_a_calendar_grant() {
        let Some(db) = Db::for_case("rsvp_on_behalf_requires_a_calendar_grant") else {
            return;
        };
        let owner = db.connect().await.expect("owner connection");
        let a = fixture::account(&owner, "famseamr")
            .await
            .expect("own fixture");
        let f = fixture::account(&owner, "famseamr-manager")
            .await
            .expect("manager fixture");
        let outcome = std::panic::AssertUnwindSafe(rsvp_cases(&db, &owner, &a, &f))
            .catch_unwind()
            .await;
        finish(&owner, &a, &f, outcome).await;
    }
}
