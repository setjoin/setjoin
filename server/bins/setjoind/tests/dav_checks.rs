//! Ordered DAV properties, HTTP representation and transaction checks.
use crate::calendar_mail_checks::{audit_id, audits, notices, Reply, Window};
use crate::common::BoxError;
use crate::dav_live::REQUEST_ID;
use quick_xml::{events::Event, Reader};
use serde_json::{json, Value};
use setjoin_conformance::{
    check,
    harness::{Db, Listener},
};
use tokio_postgres::Client;

pub const XML: &str = "application/xml; charset=utf-8";

/// A view is visible only to this case's request pool. The state and effect
/// checks keep using the original tables through the independent owner connection.
pub async fn read_fault(
    owner: &Client,
    db: &mut Db,
    restore: &mut Vec<String>,
    table: &'static str,
    column: &'static str,
    expression: &'static str,
) -> Result<(), BoxError> {
    let (role, dsn) = if table == "users" {
        ("setjoin_worker", &mut db.worker)
    } else {
        ("setjoin_app", &mut db.app)
    };
    let dsn = dsn.as_mut().ok_or("missing DAV fixture pool")?;
    let columns: String = owner
        .query_one(
            "SELECT string_agg(quote_ident(attname), ',' ORDER BY attnum)
             FROM pg_attribute WHERE attrelid=$1::text::regclass
               AND attnum > 0 AND NOT attisdropped AND attname <> $2",
            &[&table, &column],
        )
        .await?
        .get(0);
    owner
        .batch_execute(&format!(
            "CREATE SCHEMA dav_read_fault;
             GRANT USAGE ON SCHEMA dav_read_fault TO {role};
             CREATE VIEW dav_read_fault.{table} WITH (security_invoker=true) AS
                 SELECT {columns}, {expression} AS {column} FROM public.{table};
             GRANT SELECT ON dav_read_fault.{table} TO {role}"
        ))
        .await?;
    restore.push(format!(
        "DROP VIEW dav_read_fault.{table}; DROP SCHEMA dav_read_fault"
    ));
    dsn.push(if dsn.contains('?') { '&' } else { '?' });
    dsn.push_str("options=-csearch_path%3Ddav_read_fault%2Cpublic");
    Ok(())
}

/// Simulate a reducer that wrote a row but cannot supply the required version.
/// Missing ETags must abort the same transaction, including all its effects.
pub async fn missing_etag(
    owner: &Client,
    table: &'static str,
    restore: &mut Vec<String>,
) -> Result<(), BoxError> {
    owner
        .batch_execute(&format!(
            "CREATE FUNCTION dav_test_missing_etag() RETURNS trigger LANGUAGE plpgsql AS $$
             BEGIN NEW.etag := ''; RETURN NEW; END $$;
         CREATE TRIGGER dav_test_missing_etag BEFORE INSERT OR UPDATE ON {table}
         FOR EACH ROW EXECUTE FUNCTION dav_test_missing_etag()"
        ))
        .await?;
    restore.push(format!(
        "DROP TRIGGER dav_test_missing_etag ON {table}; DROP FUNCTION dav_test_missing_etag()"
    ));
    Ok(())
}

/// The reducer returns an apparently valid next token with a malformed
/// second change. A client must not be allowed to sync past that change.
pub async fn incomplete_sync(
    owner: &Client,
    directory: bool,
    restore: &mut Vec<String>,
) -> Result<(), BoxError> {
    let (signature, result) = if directory {
        (
            "gal_changes(bigint,bigint,bigint)",
            json!({"resync":false,"newMicros":10,"newCount":2,
                "changed":[{"id":1,"etag":"first"},{"id":2}],"removed":[]}),
        )
    } else {
        (
            "caldav_changes(bigint,text,bigint,text)",
            json!({"resync":false,"newToken":"2",
                "changed":[{"uid":"first","etag":"first"},{"uid":"second"}],"removed":[]}),
        )
    };
    let original: String = owner
        .query_one(
            "SELECT pg_get_functiondef($1::text::regprocedure)",
            &[&signature],
        )
        .await?
        .get(0);
    // Keep the real visibility journal writes. Corrupt only the final
    // successful projection to exercise rollback at the result boundary.
    let (body, _) = original
        .rsplit_once("RETURN jsonb_build_object(")
        .ok_or("sync result projection")?;
    owner
        .batch_execute(&format!("{body}RETURN '{result}'::jsonb; END $function$"))
        .await?;
    restore.push(original);
    Ok(())
}

pub fn folded(line: &str) -> String {
    let mut length = 0;
    let mut result = String::new();
    for ch in line.chars() {
        if length + ch.len_utf8() > 75 {
            result.push_str("\r\n ");
            length = 0;
        }
        result.push(ch);
        length += ch.len_utf8();
    }
    result
}

pub fn text(key: &str, value: impl Into<String>) -> Value {
    json!({"name":key,"attributes":{},"text":value.into(),"children":[]})
}
pub fn group(key: &str, children: Vec<Value>) -> Value {
    let mut node = text(key, "");
    node["children"] = Value::Array(children);
    node
}
pub fn attr(mut node: Value, key: &str, value: &str) -> Value {
    node["attributes"][key] = json!(value);
    node
}
pub fn ns(node: Value, namespace: &str) -> Value {
    attr(node, "xmlns", namespace)
}

pub fn resource(href: &str, ok: Vec<Value>, missing: Vec<Value>) -> Value {
    let mut parts = vec![text("href", href)];
    if !ok.is_empty() || missing.is_empty() {
        parts.push(group(
            "propstat",
            vec![group("prop", ok), text("status", "HTTP/1.1 200 OK")],
        ));
    }
    if !missing.is_empty() {
        parts.push(group(
            "propstat",
            vec![
                group("prop", missing),
                text("status", "HTTP/1.1 404 Not Found"),
            ],
        ));
    }
    group("response", parts)
}
pub fn reports(protocol: &str, kinds: &[&str]) -> Value {
    let supported = kinds
        .iter()
        .map(|name| {
            let namespace = if *name == "sync-collection" {
                "DAV:"
            } else {
                protocol
            };
            group(
                "supported-report",
                vec![group("report", vec![ns(text(name, ""), namespace)])],
            )
        })
        .collect();
    group("supported-report-set", supported)
}

/// Keep namespaces, attribute values, response order and character data.
/// Whitespace between nested property elements is indentation.
fn document(raw: &[u8]) -> Result<Value, BoxError> {
    let mut reader = Reader::from_str(std::str::from_utf8(raw)?);
    reader.config_mut().expand_empty_elements = true;
    let mut stack = vec![text("document", "")];
    let mut declaration = false;
    loop {
        let current = stack.last_mut().ok_or("DAV XML outside document")?;
        match reader.read_event()? {
            Event::Decl(version) if !declaration => {
                if version.version()?.as_ref() != b"1.0"
                    || !version
                        .encoding()
                        .transpose()?
                        .is_some_and(|v| v.eq_ignore_ascii_case(b"UTF-8"))
                {
                    return Err("unexpected XML declaration".into());
                }
                declaration = true;
            }
            Event::Start(e) => {
                let mut element = text(std::str::from_utf8(e.name().as_ref())?, "");
                for item in e.attributes() {
                    let item = item?;
                    let key = std::str::from_utf8(item.key.as_ref())?;
                    let content = item.decoded_and_normalized_value(
                        quick_xml::XmlVersion::Implicit1_0,
                        reader.decoder(),
                    )?;
                    element["attributes"][key] = json!(content.as_ref());
                }
                stack.push(element)
            }
            Event::End(_) => {
                let mut node = stack.pop().ok_or("unmatched DAV XML end tag")?;
                if !node["children"].as_array().unwrap().is_empty()
                    && node["text"].as_str().unwrap().trim().is_empty()
                {
                    node["text"] = json!("");
                }
                let parent = stack.last_mut().ok_or("unmatched DAV XML tag")?;
                parent["children"].as_array_mut().unwrap().push(node);
            }
            Event::Eof => break,
            token => {
                let chars = match token {
                    Event::Text(e) => e.xml10_content()?.into_owned(),
                    Event::GeneralRef(e) => {
                        if let Some(c) = e.resolve_char_ref()? {
                            c.to_string()
                        } else {
                            quick_xml::escape::resolve_predefined_entity(&e.decode()?)
                                .ok_or("unresolved DAV XML reference")?
                                .into()
                        }
                    }
                    _ => return Err("unexpected DAV XML construct".into()),
                };
                if let Value::String(value) = &mut current["text"] {
                    value.push_str(&chars);
                }
            }
        }
    }
    if !declaration
        || stack.len() != 1
        || !stack[0]["text"].as_str().unwrap().trim().is_empty()
        || stack[0]["children"].as_array().unwrap().len() != 1
    {
        return Err("DAV XML must be one complete document".into());
    }
    Ok(stack[0]["children"][0].take())
}

pub fn multistatus(
    reply: &Reply,
    namespace: &str,
    mut resources: Vec<Value>,
    sync: Option<String>,
) -> Result<(), BoxError> {
    if let Some(value) = sync {
        resources.push(text("sync-token", value));
    }
    let expected = attr(
        ns(group("multistatus", resources), "DAV:"),
        "xmlns:C",
        namespace,
    );
    xml(reply, 207, &expected)
}
pub fn xml(reply: &Reply, status: u16, expected: &Value) -> Result<(), BoxError> {
    if reply.body.len() > 2048 {
        if reply.status != status {
            return Err(format!("expected HTTP {status}, got {}", reply.status).into());
        }
        check::api_headers(
            &reply.headers,
            REQUEST_ID,
            &[("transfer-encoding", "chunked")],
        )?;
        check::header(&reply.headers, "content-length", None)?;
        check::header(&reply.headers, "content-type", Some(XML))?;
    } else {
        reply.api(REQUEST_ID, status, Some(XML), &[])?;
    }
    check::same("DAV XML", expected, &document(&reply.body)?)?;
    Ok(())
}
pub fn empty_head(reply: &Reply, status: u16) -> Result<(), BoxError> {
    if reply.status != status || !reply.body.is_empty() {
        return Err(format!("expected empty HTTP {status} HEAD").into());
    }
    check::api_headers(&reply.headers, REQUEST_ID, &[])?;
    check::header(&reply.headers, "content-length", None)?;
    check::header(&reply.headers, "content-type", None)?;
    Ok(())
}
pub fn empty(reply: &Reply, status: u16, extra: &[(&str, &str)]) -> Result<(), BoxError> {
    reply.api(REQUEST_ID, status, None, extra)?;
    if !reply.body.is_empty() {
        return Err("unexpected DAV response body".into());
    }
    Ok(())
}
pub fn too_large(reply: &Reply, path: &str) -> Result<(), BoxError> {
    let mut problem = check::problem(413, path, "request body exceeds the allowed size");
    problem["type"] = json!("https://setjoin.com/errors/too-large");
    reply.json(REQUEST_ID, 413, &problem, &[("content-language", "en")])
}
pub fn forbidden(reply: &Reply, path: &str) -> Result<(), BoxError> {
    let mut problem = check::problem(
        403,
        path,
        "Access to this application is not permitted for your account.",
    );
    problem["type"] = json!("https://setjoin.com/errors/forbidden");
    reply.json(REQUEST_ID, 403, &problem, &[("content-language", "en")])
}

#[derive(Default)]
pub struct Delta {
    pub events: Vec<Value>,
    pub bells: Vec<String>,
    pub audit: Vec<Value>,
}
impl Delta {
    pub fn blocked(&mut self, user: i64, app: &str) {
        self.audit.push(
            json!({"user_id":user,"action":"app_blocked","target_type":"app",
            "target_id":null,"ip":"127.0.0.1","before_state":null,"after_state":null,"notes":app}),
        );
    }
}

pub struct Watch {
    audit: i64,
    writes: Vec<String>,
    own: Listener,
    other: Listener,
    sync: Listener,
}

/// Open a separate, authenticated read after the transaction barrier.
pub async fn fresh_actor(
    app: &str,
    user: i64,
) -> Result<
    (
        setjoin_authz::principals::TxFactory,
        setjoin_authz::principals::UserPrincipal,
    ),
    BoxError,
> {
    let fresh = crate::common::patient_exec(app, 1)?;
    let factory = crate::common::tx_factory(&fresh, None);
    let keys = std::sync::Arc::new(crate::common::recovery_keys());
    let mut headers = hyper::HeaderMap::new();
    headers.insert(
        "authorization",
        format!("Bearer {}", crate::common::recovery_token(user)).parse()?,
    );
    let auth = setjoin_authz::authorize_user_request(&fresh, &keys, "mailserver", &headers, "http")
        .await
        .ok_or("fresh DAV authority unavailable")?;
    let principal = factory
        .mint_user_from_authorized(&auth, "127.0.0.1")
        .await
        .map_err(|_| "fresh DAV principal unavailable")?;
    Ok((factory, principal))
}

impl Watch {
    pub async fn start(
        c: &Client,
        db: &Db,
        channel: &str,
        owner: i64,
        peer: i64,
    ) -> Result<Self, BoxError> {
        Ok(Self {
            audit: audit_id(c).await?,
            writes: crate::common::operation_receipts(c).await?,
            own: db.listen(&format!("{channel}:{owner}")).await?,
            other: db.listen(&format!("{channel}:{peer}")).await?,
            sync: db.listen("sync").await?,
        })
    }
    pub async fn finish(
        mut self,
        c: &Client,
        window: &Window,
        want: Delta,
    ) -> Result<(), BoxError> {
        assert_eq!(crate::common::operation_receipts(c).await?, self.writes);
        audits(c, self.audit, window, want.audit).await?;
        notices(c, &mut self.own, want.events).await?;
        notices(c, &mut self.other, vec![]).await?;
        if self.sync.drain(c).await? != want.bells {
            return Err("wrong DAV sync wakeups".into());
        }
        Ok(())
    }
}
