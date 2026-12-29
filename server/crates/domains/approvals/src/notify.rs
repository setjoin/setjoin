//! approval-notify system worker. Only its explicit worker DSN can cross tenants.
use setjoin_contracts::json::{parse_json, Object};
use std::future::Future;
use tokio_postgres::{types::Type, NoTls};
type Error = Box<dyn std::error::Error + Send + Sync>;
pub struct ApprovalNotify {
    dsn: String,
    key: crate::email::LinkKey,
    base: String,
}
impl ApprovalNotify {
    pub fn new(dsn: String, key: crate::email::LinkKey, base: String) -> Self {
        Self { dsn, key, base }
    }
    /// One committed approval_created event for best-effort delivery.
    pub async fn tick(&self, payload: &str) -> Result<(), Error> {
        if self.base.is_empty() {
            return Ok(());
        }
        let Ok(Object(event)) = parse_json::<Object<Event>>(payload.as_bytes()) else {
            return Ok(());
        };
        if event.request_id <= 0 || !crate::email::supports(&event.consumer_type) {
            return Ok(());
        }
        let (client, connection) = tokio_postgres::connect(&self.dsn, NoTls).await?;
        let driver = tokio::spawn(connection);
        let result = self.deliver(&client, &event).await;
        drop(client);
        driver.await??;
        result
    }

    async fn deliver(&self, client: &tokio_postgres::Client, event: &Event) -> Result<(), Error> {
        let request = event.request_id;
        let consumer = &event.consumer_type;
        let rows = client
            .query_typed(
                crate::sql::NOTIFY_REQUEST_LOOKUP.sql,
                &[(&request, Type::INT8), (consumer, Type::TEXT)],
            )
            .await?;
        // Validate the entire batch before sending any mail.
        let recipients = rows
            .iter()
            .map(|row| -> Result<_, Error> {
                let user: i64 = row.try_get(0)?;
                let email: String = row.try_get(1)?;
                let subject: String = row.try_get(2)?;
                let expiry: i64 = row.try_get(3)?;
                let expiration: String = row.try_get(4)?;
                let revision: i64 = row.try_get(5)?;
                let link = |decision: &str| {
                    crate::email::sign(
                        request, user, decision, expiry, consumer, revision, &self.key,
                    )
                    .map(|token| format!("{}/approvals/email/{token}", self.base))
                    .ok_or("invalid approval recipient")
                };
                Ok((
                    user,
                    email,
                    subject,
                    revision,
                    expiry,
                    expiration,
                    link("approve")?,
                    link("deny")?,
                ))
            })
            .collect::<Result<Vec<_>, _>>()?;
        for (user, email, subject, revision, expiry, expiration, approve, deny) in recipients {
            let text=format!("You have an approval request pending action.\n\nRequest: {subject}\n\nApprove: {approve}\n\nDeny: {deny}\n\nThis link expires at {expiration}.");
            let escaped = subject
                .replace('&', "&amp;")
                .replace('<', "&lt;")
                .replace('>', "&gt;")
                .replace('"', "&#34;")
                .replace('\'', "&#39;");
            let mut html = String::new();
            let args = [
                escaped.as_str(),
                approve.as_str(),
                deny.as_str(),
                expiration.as_str(),
            ];
            let mut parts = include_str!("notification.html").split("%s");
            html.push_str(parts.next().unwrap_or(""));
            for arg in args {
                html.push_str(arg);
                html.push_str(parts.next().unwrap_or(""));
            }
            let domain = email
                .rsplit_once('@')
                .filter(|(_, d)| !d.is_empty())
                .map(|(_, d)| d)
                .unwrap_or(&email);
            let from = format!("noreply@{domain}");
            let nanos = std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)?
                .as_nanos();
            let message = format!("approval-{request}-{user}-{nanos}@setjoin");
            let raw = format!("system:approval-notify:{request}:{user}");
            let to = serde_json::json!([{"email":email,"name":""}]).to_string();
            let size = (text.len() + html.len()) as i64;
            // The reducer owns delivery. Do not retry an unknown commit.
            let delivery = client
                .query_typed(
                    crate::sql::NOTIFY_DELIVER.sql,
                    &[
                        (&request, Type::INT8),
                        (&user, Type::INT8),
                        (&revision, Type::INT8),
                        (consumer, Type::TEXT),
                        (&expiry, Type::INT8),
                        (&raw, Type::TEXT),
                        (&message, Type::TEXT),
                        (&from, Type::TEXT),
                        (&email, Type::TEXT),
                        (&to, Type::TEXT),
                        (&subject, Type::TEXT),
                        (&text, Type::TEXT),
                        (&html, Type::TEXT),
                        (&size, Type::INT8),
                    ],
                )
                .await?;
            if delivery.is_empty() {
                // The prepared notification is no longer current for this reviewer.
                continue;
            }
            let [row] = delivery.as_slice() else {
                return Err("unexpected approval delivery result".into());
            };
            if row.try_get::<_, i64>(0)? <= 0 {
                return Err("approval delivery failed".into());
            }
        }
        Ok(())
    }
    /// Direct LISTEN; cancellation closes the owned connection, reconnects after loss.
    pub async fn run_until(self, direct: String, stop: impl Future<Output = ()>) {
        tokio::pin!(stop);
        loop {
            let listener = tokio::select! {_=&mut stop=>return,result=setjoin_pg::workers::DirectListener::connect(&direct,"approval_created")=>result};
            match listener {
                Ok(mut listener) => loop {
                    let event = tokio::select! {_=&mut stop=>{let _=listener.close().await;return},event=listener.recv()=>event};
                    let Some(event) = event else {
                        let _ = listener.close().await;
                        break;
                    };
                    tokio::select! {_=&mut stop=>{let _=listener.close().await;return},result=self.tick(event.payload())=>{if result.is_err(){eprintln!("approval notify: event failed");}}}
                },
                Err(_) => eprintln!("approval notify: listener disconnected"),
            }
            tokio::select! {_=&mut stop=>return,_=tokio::time::sleep(std::time::Duration::from_secs(1))=>{}}
        }
    }

    /// Multiplex `approval_created` onto a shared [`setjoin_pg::ListenHub`] (#543).
    pub async fn run_with_hub(self, hub: setjoin_pg::ListenHub, stop: impl Future<Output = ()>) {
        tokio::pin!(stop);
        let Ok(mut sub) = hub.subscribe("approval_created").await else {
            stop.await;
            return;
        };
        loop {
            let event = tokio::select! {
                _ = &mut stop => return,
                event = sub.recv() => event,
            };
            let Some(event) = event else {
                return;
            };
            if let setjoin_pg::ListenEvent::Notification(notification) = event {
                tokio::select! {
                    _ = &mut stop => return,
                    result = self.tick(&notification.payload) => {
                        if result.is_err() {
                            eprintln!("approval notify: event failed");
                        }
                    }
                }
            }
        }
    }
}

#[derive(serde::Deserialize)]
#[serde(deny_unknown_fields)]
struct Event {
    request_id: i64,
    consumer_type: String,
}
