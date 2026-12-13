//! HTTP lifecycle and state checks shared by the two F16 suites.
use crate::common::BoxError;
use serde_json::{json, Value};
use setjoin_conformance::{
    check,
    fixture::Account,
    harness::{Db, Listener},
};
use setjoin_http_adapters::{Intercept, TrustedProxies};
use setjoind::{Config, Gateway, RouteTable};
use tokio_postgres::Client;

pub struct Server {
    pub address: std::net::SocketAddr,
    task: tokio::task::AbortHandle,
}

impl Server {
    pub async fn start(route: impl Intercept) -> Result<Self, BoxError> {
        Self::routes(RouteTable::default().with(route)).await
    }

    pub async fn routes(routes: RouteTable) -> Result<Self, BoxError> {
        let gateway = Gateway::new(
            Config {
                trusted_proxies: TrustedProxies::parse("")?,
                upstream_header_timeout: setjoin_http_adapters::proxy::DEFAULT_HEADER_TIMEOUT,
                edge_limit: None,
            },
            routes,
        )?;
        Self::serve(gateway).await
    }

    pub async fn serve(gateway: Gateway) -> Result<Self, BoxError> {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await?;
        let address = listener.local_addr()?;
        let task = tokio::spawn(gateway.serve(listener)).abort_handle();
        Ok(Self { address, task })
    }
}

impl Drop for Server {
    fn drop(&mut self) {
        self.task.abort();
    }
}

/// Take the high water mark and listen before the request. The fixture runs in
/// a private database. Check all new audit entries, including unexpected actors.
pub struct Window {
    mailboxes: Vec<i64>,
    state: Value,
    audit_id: i64,
    start: jiff::Timestamp,
    tags: Vec<Listener>,
}

pub async fn json_rows(
    db: &Client,
    sql: &str,
    params: &[&(dyn tokio_postgres::types::ToSql + Sync)],
) -> Result<Vec<Value>, BoxError> {
    db.query(sql, params)
        .await?
        .iter()
        .map(|r| Ok(serde_json::from_str(r.get::<_, &str>(0))?))
        .collect()
}

async fn mailbox_state(db: &Client, ids: &[i64]) -> Result<Value, BoxError> {
    let mut state = json!({});
    for (table, key, order) in [
        ("mailboxes", "id", "id"),
        ("messages", "mailbox_id", "mailbox_id,id,received_at"),
        ("tags", "mailbox_id", "mailbox_id,id"),
        (
            "jmap_changes_journal",
            "mailbox_id",
            "mailbox_id,state_seq,entity_id",
        ),
        ("mailbox_audit_log", "mailbox_id", "mailbox_id,id"),
    ] {
        let sql =
            format!("SELECT to_jsonb(t)::text FROM {table} t WHERE {key}=ANY($1) ORDER BY {order}");
        state[table] = json!(json_rows(db, &sql, &[&ids]).await?);
    }
    Ok(state)
}

async fn now(owner: &Client) -> Result<jiff::Timestamp, BoxError> {
    Ok(owner
        .query_one("SELECT to_jsonb(clock_timestamp()) #>> '{}'", &[])
        .await?
        .get::<_, &str>(0)
        .parse()?)
}

impl Window {
    pub async fn open(db: &Db, owner: &Client, accounts: &[&Account]) -> Result<Self, BoxError> {
        let mut tags = Vec::new();
        let mailboxes = accounts.iter().map(|a| a.mailbox).collect::<Vec<_>>();
        let state = mailbox_state(owner, &mailboxes).await?;
        for id in &mailboxes {
            tags.push(db.listen(&format!("tag:{id}")).await?);
        }
        let audit_id = owner
            .query_one("SELECT COALESCE(max(id),0) FROM admin_audit_log", &[])
            .await?
            .get(0);
        Ok(Self {
            mailboxes,
            state,
            audit_id,
            start: now(owner).await?,
            tags,
        })
    }

    pub async fn generated(&self, db: &Client, value: &Value) -> Result<Value, BoxError> {
        let stamp = value
            .as_str()
            .ok_or("missing timestamp")?
            .parse::<jiff::Timestamp>()?;
        if stamp < self.start || stamp > now(db).await? {
            return Err("timestamp outside the request window".into());
        }
        Ok(value.clone())
    }

    pub async fn check(mut self, db: &Client, audit: Option<Value>) -> Result<(), BoxError> {
        check::same(
            "mailbox state",
            &self.state,
            &mailbox_state(db, &self.mailboxes).await?,
        )?;
        for tag in &mut self.tags {
            if !tag.drain(db).await?.is_empty() {
                return Err("unexpected mailbox notification".into());
            }
        }
        let rows = json_rows(
            db,
            "SELECT to_jsonb(a)::text FROM admin_audit_log a WHERE id>$1 ORDER BY id",
            &[&self.audit_id],
        )
        .await?;
        match (audit, rows.as_slice()) {
            (None, []) => Ok(()),
            (Some(mut expected), [row]) => {
                if row["id"].as_i64().is_none_or(|id| id <= self.audit_id)
                    || row["checksum"].as_str().is_none_or(str::is_empty)
                {
                    return Err("invalid audit id or checksum".into());
                }
                expected["id"] = row["id"].clone();
                expected["occurred_at"] = self.generated(db, &row["occurred_at"]).await?;
                expected["checksum"] = row["checksum"].clone();
                Ok(check::same("admin audit", &expected, row)?)
            }
            _ => Err("unexpected admin audit count".into()),
        }
    }
}
