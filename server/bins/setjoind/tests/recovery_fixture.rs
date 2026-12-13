//! The database is observed through an owner connection. Only the HTTP
//! adapter receives the constrained application and dedicated worker pools.
use crate::{
    common::{self, BoxError},
    f16_http::{json_rows, Window},
};
use hyper::{body::Incoming, Response};
use serde_json::{json, Value};
use setjoin_conformance::{
    check,
    fixture::Account,
    harness::{Db, Listener},
};
use setjoin_http_adapters::{jmap::jwks::Jwks, recovery::RecoveryCommands};
use setjoin_worker_adapters::recovery_worker::S3Store;
use std::{net::SocketAddr, sync::Arc};
use tokio_postgres::Client;

pub async fn commands(
    db: &Db,
    endpoint: SocketAddr,
) -> Result<Arc<RecoveryCommands<Jwks>>, BoxError> {
    let app = common::patient_exec(db.app_dsn(), 4)?;
    let worker = common::patient_worker(db.worker_dsn(), 4)?;
    Ok(Arc::new(RecoveryCommands {
        tx_factory: common::tx_factory_with(&app, &worker),
        exec: app,
        worker_exec: worker,
        keys: common::recovery_keys(),
        issuer: "mailserver".into(),
        denylist: Some(common::loaded_denylist(db).await?),
        control_plane_ready: true,
        store: Some(Arc::new(S3Store::new(
            &format!("http://{endpoint}"),
            "mailblobs",
            "test-access",
            "test-secret",
        )?)),
    }))
}

pub enum Reply {
    Empty,
    Json(u16, Value),
    Problem(u16, &'static str),
    Denied(&'static str, String),
    SessionUnavailable,
}

impl Reply {
    pub async fn check(self, id: &str, response: Response<Incoming>) -> Result<(), BoxError> {
        let (status, doc, media, language) = match self {
            Self::Empty => (204, None, None, false),
            Self::Json(status, value) => (status, Some(value), Some("application/json"), false),
            Self::Problem(status, detail) => (
                status,
                Some(check::problem(status, "", detail)),
                Some("application/problem+json"),
                false,
            ),
            Self::SessionUnavailable => {
                let mut value = check::problem(
                    401,
                    "",
                    "Session verification unavailable \u{2014} re-authenticate.",
                );
                value["title"] = json!("session_revoked");
                (401, Some(value), Some("application/problem+json"), false)
            }
            Self::Denied(code, path) => {
                let detail = match code {
                    "BZ002" => "access denied",
                    "BZ003" => "not authorized to send from this address",
                    _ => return Err("unrecognized recovery denial".into()),
                };
                let mut value = check::problem(403, &path, detail);
                value["code"] = json!(code);
                value["type"] = json!(format!(
                    "https://setjoin.com/problems/reducer/{}",
                    code.to_ascii_lowercase()
                ));
                value["remediation"] = json!(
                    "Complete the required authorization, approval, or recovery step before retrying."
                );
                value["retryable"] = json!(false);
                (403, Some(value), Some("application/problem+json"), true)
            }
        };
        let actual = response.status().as_u16();
        let headers = response.headers().clone();
        let bytes = common::body_bytes(response).await;
        check::reply(actual, &headers, &bytes, status, media)?;
        let extra = if language {
            &[("content-language", "en")][..]
        } else {
            &[]
        };
        check::api_headers(&headers, id, extra)?;
        if status >= 400 {
            common::problem_bytes::check(status, &bytes)?;
        }
        if let Some(value) = doc {
            let body = setjoin_http_wire::input::parse_json(&bytes)?;
            check::same("recovery response", &value, &body)?;
        }
        Ok(())
    }
}

async fn state(owner: &Client, accounts: &[&Account]) -> Result<Value, BoxError> {
    let mailboxes = accounts.iter().map(|a| a.mailbox).collect::<Vec<_>>();
    let users = accounts.iter().map(|a| a.user).collect::<Vec<_>>();
    let mut state = json!({});
    state["incidents"]=json!(json_rows(owner,
        "SELECT to_jsonb(t)::text FROM mail_recovery_incidents t WHERE opened_by=ANY($1) ORDER BY id",&[&users]).await?);
    for (table, key, order) in [
        ("incident_accounts", "accounts", "incident_id,mailbox_id"),
        ("upload_sessions", "sessions", "id"),
        ("quarantine_artifacts", "artifacts", "id"),
        ("ledger", "ledger", "artifact_identity"),
    ] {
        let sql=format!("SELECT to_jsonb(t)::text FROM mail_recovery_{table} t WHERE mailbox_id=ANY($1) ORDER BY {order}");
        state[key] = json!(json_rows(owner, &sql, &[&mailboxes]).await?);
    }
    for (table, order) in [("items", "item_id"), ("chunks", "item_id,start_offset")] {
        let sql = format!(
            "SELECT to_jsonb(t)::text FROM mail_recovery_upload_{table} t \
            JOIN mail_recovery_upload_sessions s ON t.session_id=s.id \
            WHERE s.mailbox_id=ANY($1) ORDER BY t.session_id,{order}"
        );
        state[table] = json!(json_rows(owner, &sql, &[&mailboxes]).await?);
    }
    Ok(state)
}

/// One observation per HTTP call, including the initial call of every retry.
/// Start with the complete pre-call rows. Each endpoint changes only the
/// columns required by its contract and supplies its exact audit and event.
pub struct Attempt<'a> {
    owner: &'a Client,
    accounts: Vec<&'a Account>,
    window: Window,
    listener: Listener,
    pub expected: Value,
    audit: Option<Value>,
    event: Option<Value>,
}

impl<'a> Attempt<'a> {
    pub async fn open(
        db: &Db,
        owner: &'a Client,
        accounts: &[&'a Account],
    ) -> Result<Self, BoxError> {
        let window = Window::open(db, owner, accounts).await?;
        let listener = db.listen("mail_recovery_incident_changed").await?;
        Ok(Self {
            owner,
            accounts: accounts.to_vec(),
            window,
            listener,
            expected: state(owner, accounts).await?,
            audit: None,
            event: None,
        })
    }

    pub fn audit(&mut self, actor: i64, action: &str, target: &str, after: Value) {
        self.audit = Some(
            json!({"user_id":actor,"action":action,"target_type":target,"target_id":null,
            "before_state":null,"after_state":after,"ip":null,"notes":null}),
        );
    }

    pub fn event(&mut self, value: Value) {
        self.event = Some(value);
    }

    pub async fn generated(&self, value: &Value) -> Result<Value, BoxError> {
        self.window.generated(self.owner, value).await
    }

    pub async fn rows(&self) -> Result<Value, BoxError> {
        state(self.owner, &self.accounts).await
    }

    pub async fn check(mut self) -> Result<(), BoxError> {
        check::same("recovery state", &self.expected, &self.rows().await?)?;
        let events = self
            .listener
            .drain(self.owner)
            .await?
            .into_iter()
            .map(|raw| setjoin_http_wire::input::parse_json::<Value>(raw.as_bytes()))
            .collect::<Result<Vec<_>, _>>()?;
        check::same(
            "incident notifications",
            &json!(self.event.into_iter().collect::<Vec<_>>()),
            &json!(events),
        )?;
        self.window.check(self.owner, self.audit).await
    }
}

pub async fn cleanup(
    owner: &Client,
    incident: &str,
    account: &Account,
    foreign: &Account,
) -> Result<(), BoxError> {
    owner
        .execute(
            "DELETE FROM mail_recovery_ledger WHERE incident_id=$1::text::uuid AND mailbox_id=$2",
            &[&incident, &account.mailbox],
        )
        .await?;
    owner
        .execute(
            "DELETE FROM mail_recovery_quarantine_artifacts \
            WHERE incident_id=$1::text::uuid AND mailbox_id=$2",
            &[&incident, &account.mailbox],
        )
        .await?;
    owner
        .execute(
            "DELETE FROM mail_recovery_incidents WHERE id=$1::text::uuid AND opened_by=$2",
            &[&incident, &account.user],
        )
        .await?;
    owner
        .batch_execute("BEGIN; SET LOCAL session_replication_role=replica")
        .await?;
    owner
        .execute(
            "DELETE FROM admin_audit_log \
            WHERE user_id=ANY($1) AND action LIKE 'mail_recovery_%'",
            &[&vec![account.user, foreign.user]],
        )
        .await?;
    owner.batch_execute("COMMIT").await?;
    common::remove_blob_account(owner, account).await?;
    common::remove_blob_account(owner, foreign).await?;
    Ok(())
}
