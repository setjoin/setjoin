//! Reducer calls under a resolved [`Scope`] (Go `CallScoped`/`CallScopedBatch`),
//! the closed table of reviewed non-reducer scoped statements
//! ([`ScopedQuery`]), the delegate RSVP, the iMIP egress hop and the closed
//! table of user-keyed worker statements (Go `h.workerPool`).
//!
//! The seam binds these placeholders, never family code: `$1` the scope
//! mailbox, `$2` the verified actor (`scope.scope.actor`, the session user,
//! the same value the receipted command binds) and, on a write, `$3` the
//! operation. Family params follow them. A reducer parameter that carries the
//! acting user's authority receives `$2` and nothing else.
use std::collections::BTreeMap;
use std::sync::OnceLock;
use std::time::Instant;

use regex::Regex;
use serde_json::value::RawValue;
use setjoin_authz::principals::PrincipalError;
use setjoin_contracts::authority::{AuthorityKey, ResourceScope};
use setjoin_contracts::command::CommandEnvelope;
use setjoin_contracts::ids::{Digest, MailboxId, OperationId};
use setjoin_pg::{
    operation_hex, CommandOutcome, MailboxTx, Param, ReadWrite, ReceiptCommand, Rejection, Row,
    StatementFailure, ToSql,
};
use setjoin_sql_catalog::SqlContract;
use sha2::{Digest as _, Sha256};

use super::{Cx, Scope, CALENDAR_A3_METHODS, WORKER_METHODS};
use crate::http::family::{reducer_error, Gate, MethodError};
use crate::http::imip::Imip;
use crate::ports::{FamilyWorkerRead, FamilyWorkerWrite};

const READ_TAIL: &str = " WHERE $2::bigint>0";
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

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Shape {
    Read,
    Write,
}

impl Shape {
    fn tail(self) -> &'static str {
        match self {
            Shape::Read => READ_TAIL,
            Shape::Write => WRITE_TAIL,
        }
    }

    fn seam_bound(self) -> usize {
        match self {
            Shape::Read => 2,
            Shape::Write => 3,
        }
    }
}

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
    static REFUSALS: std::cell::Cell<usize> = const { std::cell::Cell::new(0) };
}

fn refuse(cx: &Cx<'_>, what: &str) -> MethodError {
    #[cfg(test)]
    REFUSALS.with(|count| count.set(count.get() + 1));
    eprintln!(
        "setjoin-jmap: jmap {} {what} refused by the family seam",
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
        authority: scope
            .scope
            .authority(crate::http::REQUEST_AUTHORITY_GENERATION),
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
        CommandOutcome::Unknown { operation } => Err(MethodError::new(
            "serverFail",
            &format!(
                "commit outcome unknown; look up operation {}",
                crate::http::reply::hex(&operation.0)
            ),
        )),
        CommandOutcome::RolledBack(Rejection::Statement(failure))
        | CommandOutcome::RolledBack(Rejection::Body(failure)) => Err(project(&failure)),
        CommandOutcome::RolledBack(_) => Err(MethodError::server_fail()),
    }
}

fn projection(method: &str) -> fn(&StatementFailure) -> MethodError {
    if CALENDAR_A3_METHODS.contains(&method) {
        reducer_error::project_calendar
    } else {
        reducer_error::project
    }
}

pub(crate) async fn read(
    cx: &Cx<'_>,
    scope: &Scope,
    sql: Sql,
    params: &[Param<'_>],
) -> Result<String, MethodError> {
    if !owner_bound(sql.sql, Shape::Read, params.len()) {
        return Err(refuse(cx, "read"));
    }
    scoped_read(cx, scope, sql, params).await
}

pub(crate) async fn read_rows(
    cx: &Cx<'_>,
    scope: &Scope,
    sql: Sql,
    params: &[Param<'_>],
) -> Result<Vec<String>, MethodError> {
    if !owner_bound(sql.sql, Shape::Read, params.len()) {
        return Err(refuse(cx, "read rows"));
    }
    let rows = scoped_rows(cx, scope, sql, params).await?;
    rows.iter()
        .map(|row| {
            row.try_get::<_, Option<String>>(0)
                .map(|value| value.unwrap_or_else(|| "null".to_owned()))
                .map_err(|_| MethodError::server_fail())
        })
        .collect()
}

async fn scoped_rows(
    cx: &Cx<'_>,
    scope: &Scope,
    sql: &'static SqlContract,
    params: &[Param<'_>],
) -> Result<Vec<Row>, MethodError> {
    let project = projection(cx.method.name);
    let tx_factory = cx.tx_factory().map_err(|failure| project(&failure))?;
    let principal = scope.principal().map_err(|failure| project(&failure))?;
    let cap = principal.require_read().map_err(|_| {
        MethodError::new(
            "forbidden",
            "insufficient delegate permission for this method",
        )
    })?;
    let actor = scope.scope.actor.get();
    let mut values: Vec<&(dyn ToSql + Sync)> = vec![&scope.mailbox, &actor];
    values.extend(params.iter().map(|(value, _)| *value));
    tx_factory
        .run_mailbox_read_contract(&cap, sql, &values)
        .await
        .map_err(|failure| project(&failure))
}

async fn scoped_read(
    cx: &Cx<'_>,
    scope: &Scope,
    sql: &'static SqlContract,
    params: &[Param<'_>],
) -> Result<String, MethodError> {
    let rows = scoped_rows(cx, scope, sql, params).await?;
    first_text(&rows).map_err(|failure| projection(cx.method.name)(&failure))
}

pub(crate) async fn write(
    cx: &Cx<'_>,
    scope: &Scope,
    command: &'static str,
    sql: Sql,
    params: &[Param<'_>],
) -> Result<String, MethodError> {
    if !owner_bound(sql.sql, Shape::Write, params.len()) {
        return Err(refuse(cx, "write"));
    }
    scoped_write(cx, scope, command, sql, params).await
}

async fn scoped_write(
    cx: &Cx<'_>,
    scope: &Scope,
    command: &'static str,
    sql: &'static SqlContract,
    params: &[Param<'_>],
) -> Result<String, MethodError> {
    let project = projection(cx.method.name);
    let tx_factory = cx.tx_factory().map_err(|failure| project(&failure))?;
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
    let mailbox = scope.scope.mailbox.map_or(0, |m| m.get());
    let actor = scope.scope.actor.get();
    let op_hex = operation_hex(envelope.operation);
    let mut values: Vec<&(dyn ToSql + Sync)> = vec![&mailbox, &actor, &op_hex];
    values.extend(params.iter().map(|(value, _)| *value));
    let deadline = Instant::now() + crate::http::COMMAND_DEADLINE;
    let receipt = Some(ReceiptCommand {
        family: "jmap",
        command,
    });
    let outcome = match cx.method.gate {
        Gate::Submit | Gate::Collaborate => {
            let cap = principal.require_submit().map_err(|_| forbidden())?;
            tx_factory
                .run_mailbox_submit_contract_pipelined(
                    &cap,
                    &envelope,
                    deadline,
                    sql,
                    &values,
                    receipt,
                    |rows| first_text(&rows),
                )
                .await
        }
        Gate::Personal => {
            principal.require_owner().map_err(|_| forbidden())?;
            let cap = principal.require_mutate().map_err(|_| forbidden())?;
            tx_factory
                .run_mailbox_write_contract_pipelined(
                    &cap,
                    &envelope,
                    deadline,
                    sql,
                    &values,
                    receipt,
                    |rows| first_text(&rows),
                )
                .await
        }
        Gate::Mutate => {
            let cap = principal.require_mutate().map_err(|_| forbidden())?;
            tx_factory
                .run_mailbox_write_contract_pipelined(
                    &cap,
                    &envelope,
                    deadline,
                    sql,
                    &values,
                    receipt,
                    |rows| first_text(&rows),
                )
                .await
        }
        Gate::Read => {
            let cap = principal.require_read().map_err(|_| forbidden())?;
            tx_factory
                .run_mailbox_audited_read_contract(
                    &cap,
                    &envelope,
                    deadline,
                    sql,
                    &values,
                    receipt,
                    |rows| first_text(&rows),
                )
                .await
        }
    };
    settle(outcome, project)
}

pub(crate) type Sql = &'static SqlContract;

/// Go `dispatchSet` statements; built only by `set_sql!`.
#[derive(Clone, Copy, Debug)]
pub(crate) struct SetSql {
    create: Sql,
    update: Sql,
    destroy: Sql,
}

impl SetSql {
    pub(in crate::http::family) const fn new(create: Sql, update: Sql, destroy: Sql) -> Self {
        Self {
            create,
            update,
            destroy,
        }
    }
}

fn is_object(raw: &str) -> bool {
    raw.trim_start_matches([' ', '\t', '\n', '\r'])
        .starts_with('{')
}

async fn phase(
    tx: &mut MailboxTx<ReadWrite>,
    sql: &'static SqlContract,
    values: &[&(dyn ToSql + Sync)],
) -> Result<String, StatementFailure> {
    let rows = tx.query_contract(sql, values).await?;
    first_text(&rows)
}

pub(crate) async fn set_batch(
    cx: &Cx<'_>,
    scope: &Scope,
    sql: SetSql,
    command: &'static str,
    create: Option<&str>,
    update: Option<&str>,
    destroy: Option<&[String]>,
) -> Result<String, MethodError> {
    if ![sql.create.sql, sql.update.sql, sql.destroy.sql]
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
    let tx_factory = cx.tx_factory().map_err(|failure| project(&failure))?;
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
    let actor = scope.scope.actor.get();
    let deadline = Instant::now() + crate::http::COMMAND_DEADLINE;
    let receipt = ReceiptCommand {
        family: "jmap",
        command,
    };
    let body = async move |tx: &mut MailboxTx<ReadWrite>| {
        let mut parts = Vec::new();
        if let Some(create) = &create {
            parts.push(phase(tx, sql.create, &[&mailbox, &actor, create]).await?);
        }
        if let Some(update) = &update {
            parts.push(phase(tx, sql.update, &[&mailbox, &actor, update]).await?);
        }
        if let Some(ids) = &ids {
            parts.push(phase(tx, sql.destroy, &[&mailbox, &actor, ids]).await?);
        }
        Ok(parts)
    };
    let outcome = match cx.method.gate {
        Gate::Submit | Gate::Collaborate => {
            let cap = principal.require_submit().map_err(|_| forbidden())?;
            tx_factory
                .run_mailbox_submit_effect_write(&cap, receipt, &envelope, deadline, body)
                .await
        }
        Gate::Personal => {
            principal.require_owner().map_err(|_| forbidden())?;
            let cap = principal.require_mutate().map_err(|_| forbidden())?;
            tx_factory
                .run_mailbox_effect_write(&cap, receipt, &envelope, deadline, body)
                .await
        }
        Gate::Mutate | Gate::Read => {
            let cap = principal.require_mutate().map_err(|_| forbidden())?;
            tx_factory
                .run_mailbox_effect_write(&cap, receipt, &envelope, deadline, body)
                .await
        }
    };
    let parts = settle(outcome, projection(cx.method.name))?;
    let mut merged: BTreeMap<String, Box<RawValue>> = BTreeMap::new();
    for part in &parts {
        if let Ok(object) = serde_json::from_str::<BTreeMap<String, Box<RawValue>>>(part) {
            merged.extend(object);
        }
    }
    let merged =
        crate::http::reply::marshal_sorted(&merged).ok_or_else(MethodError::server_fail)?;
    crate::http::set::add_not_destroyed(&merged, &bad).ok_or_else(MethodError::server_fail)
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[doc(hidden)]
pub enum ScopedQuery<'a> {
    CalendarGetShared {
        owner_email: &'a str,
    },
    CalendarEventGetShared {
        owner_email: &'a str,
        after: Option<&'a str>,
        before: Option<&'a str>,
    },
    QuickStepApply {
        id: i64,
        message: i64,
    },
}

impl ScopedQuery<'_> {
    fn spec(self) -> (&'static str, Option<&'static str>, &'static SqlContract) {
        match self {
            ScopedQuery::CalendarGetShared { .. } => (
                "Calendar/getShared",
                None,
                &crate::sql::SEAM_CALENDAR_GET_SHARED,
            ),
            ScopedQuery::CalendarEventGetShared { .. } => (
                "CalendarEvent/getShared",
                None,
                &crate::sql::SEAM_CALENDAR_EVENT_GET_SHARED,
            ),
            ScopedQuery::QuickStepApply { .. } => (
                "QuickStep/apply",
                Some("quick_step_apply"),
                &crate::sql::SEAM_QUICK_STEP_APPLY,
            ),
        }
    }

    #[cfg(test)]
    fn arity(self) -> usize {
        match self {
            ScopedQuery::CalendarGetShared { .. } => 1,
            ScopedQuery::CalendarEventGetShared { .. } => 3,
            ScopedQuery::QuickStepApply { .. } => 2,
        }
    }
}

pub async fn query(
    cx: &Cx<'_>,
    scope: &Scope,
    statement: ScopedQuery<'_>,
) -> Result<String, MethodError> {
    use setjoin_pg::Type;
    let (method, command, sql) = statement.spec();
    if method != cx.method.name {
        return Err(refuse(cx, "scoped query"));
    }
    match (statement, command) {
        (ScopedQuery::CalendarGetShared { owner_email }, None) => {
            scoped_read(cx, scope, sql, &[(&owner_email, Type::TEXT)]).await
        }
        (
            ScopedQuery::CalendarEventGetShared {
                owner_email,
                after,
                before,
            },
            None,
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
        (ScopedQuery::QuickStepApply { id, message }, Some(command)) => {
            scoped_write(
                cx,
                scope,
                command,
                sql,
                &[(&id, Type::INT8), (&message, Type::INT8)],
            )
            .await
        }
        _ => Err(refuse(cx, "scoped query")),
    }
}

pub async fn rsvp_on_behalf(
    cx: &Cx<'_>,
    manager_email: &str,
    event: i64,
    status: &str,
) -> Result<String, MethodError> {
    if cx.method.name != "CalendarEvent/rsvp" {
        return Err(refuse(cx, "rsvp on behalf"));
    }
    let missing = || MethodError::new("notFound", "manager mailbox not found");
    let tx_factory = cx.tx_factory().map_err(|_| missing())?;
    let user_principal = tx_factory
        .mint_capability_user(cx.actor_id, "", "")
        .await
        .map_err(|_| missing())?;
    let rows = tx_factory
        .run_user_read_contract(
            &user_principal,
            &crate::sql::SEAM_DELEGATE_MAILBOX,
            &[&cx.user, &manager_email],
        )
        .await
        .map_err(|error| {
            eprintln!(
                "setjoin-jmap: jmap CalendarEvent/rsvp manager lookup failed: sqlstate={}",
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
        .mint_capability_mailbox(cx.actor_id, mb_id, "", "")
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
        authority: AuthorityKey {
            actor: principal.actor(),
            scope: ResourceScope::Mailbox(principal.mailbox()),
            generation: crate::http::REQUEST_AUTHORITY_GENERATION,
        },
        binding: setjoin_db::lifecycle::accepted_contract(),
        payload_digest: Digest(Sha256::digest(cx.args.as_bytes()).into()),
        command: (),
    };
    let actor = principal.actor().get();
    let op_hex = operation_hex(envelope.operation);
    let outcome = tx_factory
        .run_calendar_write_contract_pipelined(
            &cap,
            &envelope,
            Instant::now() + crate::http::COMMAND_DEADLINE,
            &crate::sql::SEAM_DELEGATE_RSVP,
            &[&manager, &actor, &op_hex, &event, &manager_email, &status],
            Some(ReceiptCommand {
                family: "jmap",
                command: "calendar_event.rsvp_on_behalf",
            }),
            |rows| first_text(&rows),
        )
        .await;
    settle(outcome, projection(cx.method.name))
}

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
    let Some(services) = cx.services else {
        crate::http::imip::dropped(cx.method.name, &mail.message_id, "no object store");
        return;
    };
    let Some(store) = services.store.clone() else {
        crate::http::imip::dropped(cx.method.name, &mail.message_id, "no object store");
        return;
    };
    let Ok(tx_factory) = cx.tx_factory() else {
        crate::http::imip::dropped(cx.method.name, &mail.message_id, "no tx factory");
        return;
    };
    crate::http::imip::spawn(
        tx_factory.clone(),
        services.worker.clone(),
        store,
        cx.actor_id,
        cx.user,
        cx.method.name,
        mail,
    );
}

pub async fn current_mailbox_guc(cx: &Cx<'_>, scope: &Scope) -> Result<String, MethodError> {
    let tx = cx
        .tx_factory()
        .map_err(|failure| reducer_error::project(&failure))?;
    let cap = scope
        .principal()
        .map_err(|failure| reducer_error::project(&failure))?
        .require_read()
        .map_err(|_| MethodError::new("forbidden", "mailbox mail-read grant required"))?;
    let rows = tx
        .run_mailbox_read_contract(&cap, &crate::sql::SEAM_CURRENT_MAILBOX_GUC, &[])
        .await
        .map_err(|failure| reducer_error::project(&failure))?;
    first_text(&rows).map_err(|failure| reducer_error::project(&failure))
}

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

pub(crate) fn not_found(raw: &str, bad: &[String]) -> String {
    crate::http::get::add_not_found(raw, bad).unwrap_or_else(|| raw.to_owned())
}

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

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum WorkerRead {
    TaskListGet,
    TaskListTasks { list: i64 },
    TaskListRoster { list: i64 },
    TasksAssignedToMe,
    CalendarDelegates,
}

impl WorkerRead {
    fn method_and_port(self) -> (&'static str, FamilyWorkerRead) {
        match self {
            WorkerRead::TaskListGet => ("TaskList/get", FamilyWorkerRead::TaskListGet),
            WorkerRead::TaskListTasks { list } => {
                ("TaskList/tasks", FamilyWorkerRead::TaskListTasks { list })
            }
            WorkerRead::TaskListRoster { list } => (
                "TaskListMember/set",
                FamilyWorkerRead::TaskListRoster { list },
            ),
            WorkerRead::TasksAssignedToMe => {
                ("TaskAssigned/get", FamilyWorkerRead::TasksAssignedToMe)
            }
            WorkerRead::CalendarDelegates => {
                ("Calendar/delegateList", FamilyWorkerRead::CalendarDelegates)
            }
        }
    }

    #[cfg(test)]
    fn arity(self) -> usize {
        match self {
            WorkerRead::TaskListTasks { .. } | WorkerRead::TaskListRoster { .. } => 2,
            _ => 1,
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum WorkerWrite<'a> {
    TaskListCreate {
        name: &'a str,
        color: Option<&'a str>,
    },
    TaskListUpdate {
        list: i64,
        patch: &'a str,
    },
    TaskListDelete {
        list: i64,
    },
    TaskListAddMember {
        list: i64,
        email: &'a str,
    },
    TaskListRemoveMember {
        list: i64,
        member: i64,
    },
    TaskListTaskSet {
        list: i64,
        creates: Option<&'a str>,
        updates: Option<&'a str>,
        destroys: Option<&'a str>,
    },
    TaskAssigneeSetStatus {
        task: i64,
        status: &'a str,
    },
}

impl<'a> WorkerWrite<'a> {
    fn method_and_port(self) -> (&'static str, FamilyWorkerWrite<'a>) {
        match self {
            WorkerWrite::TaskListCreate { name, color } => (
                "TaskList/set",
                FamilyWorkerWrite::TaskListCreate { name, color },
            ),
            WorkerWrite::TaskListUpdate { list, patch } => (
                "TaskList/set",
                FamilyWorkerWrite::TaskListUpdate { list, patch },
            ),
            WorkerWrite::TaskListDelete { list } => {
                ("TaskList/set", FamilyWorkerWrite::TaskListDelete { list })
            }
            WorkerWrite::TaskListAddMember { list, email } => (
                "TaskListMember/set",
                FamilyWorkerWrite::TaskListAddMember { list, email },
            ),
            WorkerWrite::TaskListRemoveMember { list, member } => (
                "TaskListMember/set",
                FamilyWorkerWrite::TaskListRemoveMember { list, member },
            ),
            WorkerWrite::TaskListTaskSet {
                list,
                creates,
                updates,
                destroys,
            } => (
                "TaskList/taskSet",
                FamilyWorkerWrite::TaskListTaskSet {
                    list,
                    creates,
                    updates,
                    destroys,
                },
            ),
            WorkerWrite::TaskAssigneeSetStatus { task, status } => (
                "TaskAssigned/setStatus",
                FamilyWorkerWrite::TaskAssigneeSetStatus { task, status },
            ),
        }
    }

    #[cfg(test)]
    fn arity(self) -> usize {
        match self {
            WorkerWrite::TaskListDelete { .. } => 2,
            WorkerWrite::TaskListTaskSet { .. } => 5,
            _ => 3,
        }
    }
}

pub(crate) async fn worker_read(cx: &Cx<'_>, statement: WorkerRead) -> Result<String, MethodError> {
    let (method, port_req) = statement.method_and_port();
    if method != cx.method.name || !WORKER_METHODS.contains(&method) {
        return Err(refuse(cx, "worker read"));
    }
    let Some(services) = cx.services else {
        return Err(MethodError::server_fail());
    };
    let project = projection(cx.method.name);
    services
        .worker
        .family_worker_read(cx.actor_id.get(), port_req)
        .await
        .map_err(|failure| project(&failure))
}

pub(crate) async fn worker_write(
    cx: &Cx<'_>,
    statement: WorkerWrite<'_>,
) -> Result<String, MethodError> {
    let (method, port_req) = statement.method_and_port();
    if method != cx.method.name || !WORKER_METHODS.contains(&method) {
        return Err(refuse(cx, "worker write"));
    }
    let Some(services) = cx.services else {
        return Err(MethodError::server_fail());
    };
    let Ok(operation) = crate::http::random_bytes() else {
        return Err(MethodError::server_fail());
    };
    let outcome = services
        .worker
        .family_worker_write(cx.actor_id.get(), operation, port_req)
        .await;
    settle(outcome, projection(cx.method.name))
}

#[cfg(test)]
const WORKER_READS: [WorkerRead; 5] = [
    WorkerRead::TaskListGet,
    WorkerRead::TaskListTasks { list: 1 },
    WorkerRead::TaskListRoster { list: 1 },
    WorkerRead::TasksAssignedToMe,
    WorkerRead::CalendarDelegates,
];

#[cfg(test)]
const WORKER_WRITES: [WorkerWrite<'static>; 7] = [
    WorkerWrite::TaskListCreate {
        name: "",
        color: None,
    },
    WorkerWrite::TaskListUpdate {
        list: 1,
        patch: "{}",
    },
    WorkerWrite::TaskListDelete { list: 1 },
    WorkerWrite::TaskListAddMember { list: 1, email: "" },
    WorkerWrite::TaskListRemoveMember { list: 1, member: 1 },
    WorkerWrite::TaskListTaskSet {
        list: 1,
        creates: None,
        updates: None,
        destroys: None,
    },
    WorkerWrite::TaskAssigneeSetStatus {
        task: 1,
        status: "",
    },
];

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

#[cfg(test)]
mod tests {
    use std::collections::BTreeSet;

    use setjoin_contracts::ids::{ActorId, MailboxId};
    use setjoin_pg::Type;
    use setjoin_sql_catalog::{RlsCheck, SqlAuditPosture, SqlScope};

    use super::*;
    use crate::http::family::{always, Gate, Method, Reply};
    use crate::ports::JmapScope;

    const GOLDEN: &str = include_str!("../../../../../../../bins/gateway/data/jmap_methods.golden");

    fn test_sql(sql: &'static str) -> &'static SqlContract {
        Box::leak(Box::new(SqlContract {
            id: "jmap.test_probe",
            domain: "jmap",
            sql,
            params: &[],
            columns: &[],
            scope: SqlScope::MailboxReadOnly,
            rls_check: RlsCheck::PrepareAndExplain,
            audit: SqlAuditPosture::Standard,
        }))
    }

    #[test]
    fn owner_bound_accepts_only_anchored_reducer_calls() {
        for (sql, params) in [
            (crate::sql::FAMILY_REMINDERS_GET.sql, 1),
            ("SELECT reminder_list($1)::text WHERE $2::bigint>0", 0),
            (crate::sql::FAMILY_MAIL_WORK_GET.sql, 1),
            (crate::sql::FAMILY_MAIL_DRAFT_GET.sql, 1),
            (crate::sql::FAMILY_MAIL_WORK_METRICS_GET.sql, 3),
        ] {
            assert!(owner_bound(sql, Shape::Read, params), "{sql}");
        }
        for (sql, params) in [
            (crate::sql::FAMILY_REMINDER_SNOOZE.sql, 2),
            (crate::sql::FAMILY_REMINDER_DISMISS_ALL.sql, 0),
            (crate::sql::FAMILY_MAIL_WORK_SET.sql, 9),
            (crate::sql::FAMILY_MAIL_DRAFT_REPLACE.sql, 6),
        ] {
            assert!(owner_bound(sql, Shape::Write, params), "{sql}");
        }
    }

    #[test]
    fn owner_bound_rejects_everything_else() {
        for (sql, shape, params) in [
            ("SELECT f($1)::text", Shape::Read, 0),
            ("SELECT f($1,$3)::text WHERE $2::bigint>0", Shape::Write, 1),
            (
                "SELECT f($1)::text WHERE $2::bigint>0 AND $3::text<>''",
                Shape::Read,
                0,
            ),
            ("SELECT f($2,$1)::text WHERE $2::bigint>0", Shape::Read, 0),
            ("SELECT f($1,$2)::text WHERE $2::bigint>0", Shape::Read, 1),
            (
                "SELECT f($1,$3)::text WHERE $2::bigint>0 AND $3::text<>''",
                Shape::Write,
                1,
            ),
            ("SELECT f($1)::text WHERE $2::bigint>0", Shape::Read, 1),
            ("SELECT f($1,$3)::text WHERE $2::bigint>0", Shape::Read, 0),
            (
                "SELECT f($1,$3)::text WHERE $2::bigint>0; SELECT 1",
                Shape::Read,
                1,
            ),
            ("SELECT f($1,1)::text WHERE $2::bigint>0", Shape::Read, 0),
        ] {
            assert!(!owner_bound(sql, shape, params), "{sql}");
        }
    }

    #[test]
    fn worker_table_is_closed_and_user_keyed() {
        let golden: BTreeSet<&str> = GOLDEN
            .lines()
            .filter_map(|line| line.split('\t').next())
            .filter(|name| !name.is_empty())
            .collect();
        let worker: BTreeSet<&str> = WORKER_METHODS.iter().copied().collect();
        for name in &worker {
            assert!(golden.contains(name), "{name} missing from methods.golden");
        }
        assert_eq!(WORKER_READS.len(), 5);
        assert_eq!(WORKER_WRITES.len(), 7);
        for statement in WORKER_READS {
            assert!(statement.arity() >= 1);
            assert!(worker.contains(statement.method_and_port().0));
        }
        for statement in WORKER_WRITES {
            assert!(statement.arity() >= 2);
            assert!(worker.contains(statement.method_and_port().0));
        }
    }

    #[test]
    fn scoped_queries_are_closed_and_bound() {
        assert_eq!(SCOPED_QUERIES.len(), 3);
        for statement in SCOPED_QUERIES {
            let (method, _, contract) = statement.spec();
            assert!(!method.is_empty());
            assert!(contract.sql.contains("$2::bigint>0"));
            assert!(statement.arity() >= 1);
        }
    }

    #[test]
    fn id_lists_follow_rfc8620() {
        let (valid, bad) = parse_id_list(&[]);
        assert_eq!(valid, Some(vec![]));
        assert!(bad.is_empty());
        let (valid, bad) = parse_id_list(&["1".into(), "bad".into(), "2".into(), "0".into()]);
        assert_eq!(valid, Some(vec![1, 2]));
        assert_eq!(bad, vec!["bad", "0"]);
    }

    fn run_none<'a>(_: &'a Cx<'a>) -> Reply<'a> {
        Box::pin(async { Err(MethodError::server_fail()) })
    }

    const PROBE: Method = Method {
        name: "Test/probe",
        capability: "urn:test",
        app: "",
        gate: Gate::Read,
        account: true,
        mutator: false,
        state: false,
        ready: always,
        run: run_none,
    };
    const APPLY_PROBE: Method = Method {
        name: "QuickStep/apply",
        mutator: true,
        ..PROBE
    };
    const WORKER_PROBE: Method = Method {
        name: "TaskList/get",
        account: false,
        ..PROBE
    };
    const IMIP_PROBE: Method = Method {
        name: "CalendarEvent/set",
        gate: Gate::Mutate,
        mutator: true,
        ..PROBE
    };

    fn refusals() -> usize {
        REFUSALS.with(|count| count.get())
    }

    fn probe_scope() -> Scope {
        Scope {
            mailbox: 2,
            scope: JmapScope {
                actor: ActorId::new(1).expect("actor"),
                mailbox: Some(MailboxId::new(2).expect("mailbox")),
            },
            delegated: false,
            principal: None,
        }
    }

    #[tokio::test]
    async fn the_seam_refuses_before_touching_the_database() {
        let actor = ActorId::new(1).expect("actor");
        let cx = Cx::new(None, None, actor, 1, 2, &PROBE, "{}");
        let scope = probe_scope();
        let ids: Option<Vec<i64>> = None;
        let start = refusals();

        let rogue_read = test_sql("SELECT f($2,$1)::text WHERE $2::bigint>0");
        let no_tail = test_sql("SELECT f($1)::text");
        assert!(read(&cx, &scope, rogue_read, &[]).await.is_err());
        assert_eq!(refusals(), start + 1, "rogue read refused by the seam");
        assert!(read(&cx, &scope, no_tail, &[]).await.is_err());
        assert_eq!(refusals(), start + 2, "read without the actor tail refused");
        assert!(read(
            &cx,
            &scope,
            &crate::sql::FAMILY_REMINDERS_GET,
            &[(&ids, Type::INT8_ARRAY)]
        )
        .await
        .is_err());
        assert_eq!(refusals(), start + 2, "well-formed read passed the seam");
        assert!(write(&cx, &scope, "probe", no_tail, &[]).await.is_err());
        assert_eq!(
            refusals(),
            start + 3,
            "write without the receipt tail refused"
        );
        assert!(write(
            &cx,
            &scope,
            "probe",
            &crate::sql::FAMILY_REMINDER_DISMISS_ALL,
            &[]
        )
        .await
        .is_err());
        assert_eq!(refusals(), start + 3, "well-formed write passed the seam");

        let rogue_set = SetSql::new(rogue_read, rogue_read, rogue_read);
        assert!(
            set_batch(&cx, &scope, rogue_set, "probe", Some("{}"), None, None)
                .await
                .is_err()
        );
        assert_eq!(refusals(), start + 4, "rogue set statement refused");
        assert!(set_batch(
            &cx,
            &scope,
            set_sql!(
                FAMILY_JMAP_TASK_SET_CREATE,
                FAMILY_JMAP_TASK_SET_UPDATE,
                FAMILY_JMAP_TASK_SET_DESTROY
            ),
            "probe",
            Some("{}"),
            None,
            None
        )
        .await
        .is_err());
        assert_eq!(refusals(), start + 4, "set_sql! passes the seam");
        assert!(query(
            &cx,
            &scope,
            ScopedQuery::QuickStepApply { id: 1, message: 1 }
        )
        .await
        .is_err());
        assert_eq!(
            refusals(),
            start + 5,
            "scoped query under a foreign method refused"
        );

        let apply_cx = Cx::new(None, None, actor, 1, 2, &APPLY_PROBE, "{}");
        assert!(query(
            &apply_cx,
            &scope,
            ScopedQuery::QuickStepApply { id: 1, message: 1 }
        )
        .await
        .is_err());
        assert_eq!(
            refusals(),
            start + 5,
            "its own scoped query passes the seam"
        );
        assert!(worker_read(&cx, WorkerRead::TaskListGet).await.is_err());
        assert_eq!(
            refusals(),
            start + 6,
            "worker read under a foreign method refused"
        );

        let worker_cx = Cx::new(None, None, actor, 1, 2, &WORKER_PROBE, "{}");
        assert!(worker_read(&worker_cx, WorkerRead::TaskListGet)
            .await
            .is_err());
        assert_eq!(
            refusals(),
            start + 6,
            "its own worker statement passes the seam"
        );
        assert!(rsvp_on_behalf(&cx, "o@x.test", 1, "accepted")
            .await
            .is_err());
        assert_eq!(
            refusals(),
            start + 7,
            "on-behalf RSVP under a foreign method refused"
        );
        send_imip(
            &cx,
            Imip {
                message_id: "u".into(),
                from: "a@x.test".into(),
                recipients: vec!["b@y.test".into()],
                mime: String::new(),
            },
        );
        assert_eq!(
            refusals(),
            start + 8,
            "egress under a foreign method refused"
        );
        assert_eq!(cx.email(), "", "Go's zero value until attached");
        let attached = Cx::new(None, None, actor, 1, 2, &PROBE, "{}").with_email("v@x.test");
        assert_eq!(attached.email(), "v@x.test");
    }

    #[tokio::test]
    async fn egress_is_bounded_per_request() {
        let actor = ActorId::new(1).expect("actor");
        let cx = Cx::new(None, None, actor, 1, 2, &IMIP_PROBE, "{}");
        let mail = || Imip {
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
