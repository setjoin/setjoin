//! Expected effects for the chat preview cache, timeline, peers and object store.
use crate::common::{self, BoxError};
use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use std::sync::{Arc, Mutex};

pub(super) const IMAGE: &[u8] = b"chat4-image-bytes";
pub(super) type Traffic = Arc<Mutex<Vec<Value>>>;

pub(super) async fn object_store(log: Traffic) -> std::net::SocketAddr {
    common::fake_upstream(move |request| {
        let log = log.clone();
        async move {
            use http_body_util::BodyExt;
            let (parts, body) = request.into_parts();
            let bytes = body.collect().await.unwrap().to_bytes();
            let request = hyper::Request::from_parts(parts, ());
            if request.method() == hyper::Method::GET
                && request
                    .uri()
                    .query()
                    .is_some_and(|q| q.contains("versions"))
            {
                let address =
                    reqwest::Url::parse(&format!("http://store.test{}", request.uri())).unwrap();
                let mut query: Vec<_> = address.query_pairs().collect();
                query.sort();
                assert_eq!(query.len(), 2);
                assert_eq!(query[0].0, "prefix");
                assert_eq!(query[1].0, "versions");
                assert!(query[1].1.is_empty() && bytes.is_empty());
                assert!(request.headers().contains_key("authorization"));
                log.lock()
                    .unwrap()
                    .push(json!({"method":"GET","prefix":query[0].1}));
                return hyper::Response::builder()
                    .status(501)
                    .header("content-type", "application/xml")
                    .body(common::full("<Error><Code>NotImplemented</Code></Error>"))
                    .unwrap();
            }
            let mut event = common::s3::observe(&request, &bytes)
                .expect("valid signature, scope and body hash");
            assert_eq!(event["signature_valid"], true);
            if request.method() == hyper::Method::PUT {
                event["contentType"] = json!(request.headers()["content-type"].to_str().unwrap());
            }
            if let Some(condition) = request.headers().get("if-match") {
                event["condition"] = json!(condition.to_str().unwrap());
            }
            log.lock().unwrap().push(event);
            let body = if request.method() == hyper::Method::GET {
                "<LocationConstraint>us-east-1</LocationConstraint>"
            } else {
                ""
            };
            let status = if request.method() == hyper::Method::DELETE {
                204
            } else {
                200
            };
            hyper::Response::builder()
                .status(status)
                .header("content-type", "application/xml")
                .header("etag", "\"chat4-image\"")
                .body(common::full(body))
                .unwrap()
        }
    })
    .await
}

fn upload(event: &Value, content: &[u8], content_type: &str) {
    assert_eq!(event["method"], "PUT");
    assert_eq!(event["contentType"], content_type);
    assert_eq!(
        event["body"],
        json!({"length":content.len(),"sha256":format!("{:x}",Sha256::digest(content))})
    );
}

fn stored_image(events: &[Value], hash: &str) {
    // A store without bucket versioning receives a conditional-delete probe
    // before the temporary file is removed. Only the canonical image remains.
    assert_eq!(
        events.len(),
        8,
        "{:?}",
        events
            .iter()
            .map(|v| (&v["method"], &v["uri"]))
            .collect::<Vec<_>>()
    );
    assert_eq!(events[0]["method"], "GET");
    assert_eq!(events[0]["uri"], "/mailblobs/?location=");
    assert_eq!(events[0]["body"], "");
    upload(&events[1], IMAGE, "image/png");
    let staging = events[1]["uri"].as_str().unwrap();
    let id = staging.strip_prefix("/mailblobs/tmp/blob-upload/").unwrap();
    assert!(id.len() == 32 && id.bytes().all(|b| b.is_ascii_hexdigit()));
    upload(&events[2], IMAGE, "image/png");
    assert_eq!(events[2]["uri"], format!("/mailblobs/{hash}"));
    assert_eq!(
        events[3]["prefix"],
        staging.strip_prefix("/mailblobs/").unwrap()
    );
    upload(&events[4], b"probe", "application/octet-stream");
    let probe = events[4]["uri"].as_str().unwrap();
    let suffix = probe
        .strip_prefix("/mailblobs/tmp/blob-upload/.cond-delete-probe-")
        .unwrap();
    assert!(suffix.len() == 32 && suffix.bytes().all(|b| b.is_ascii_hexdigit()));
    for (event, key) in events[5..].iter().zip([probe, probe, staging]) {
        assert_eq!(event["method"], "DELETE");
        assert_eq!(event["uri"], key);
        assert_eq!(event["body"], "");
    }
    assert_eq!(events[5]["condition"], format!("\"{}\"", "0".repeat(32)));
    assert!(events[6].get("condition").is_none());
    assert!(events[7].get("condition").is_none());
}

pub(super) struct Preview<'a> {
    pub case: &'a str,
    pub hash: &'a str,
    pub url: &'a str,
    pub channel: i64,
    pub message: i64,
    pub user: i64,
}

impl Preview<'_> {
    pub fn applied(&self) -> bool {
        !matches!(
            self.case,
            "pending"
                | "error"
                | "private_redirect"
                | "userinfo_redirect"
                | "redirect_cap"
                | "bad_type"
                | "oversize_html"
                | "gzip_bomb"
                | "dns_private"
        )
    }

    pub fn requests(&self, http: &[Value], storage: &[Value]) {
        let mut paths = Vec::new();
        if !matches!(self.case, "cached" | "pending" | "error" | "dns_private") {
            paths.push(format!("/{}/{}", self.case, self.user));
        }
        match self.case {
            "redirect" => paths.push("/article".into()),
            "redirect_cap" => paths.extend(vec!["/redirect_cap/again".to_owned(); 3]),
            "image" | "image_wrong_type" | "image_oversize" => paths.push("/cover.png".into()),
            _ => {}
        }
        assert_eq!(http.len(), paths.len(), "{}", self.case);
        for (entry, path) in http.iter().zip(paths) {
            assert_eq!(entry["method"], "GET");
            assert_eq!(entry["uri"], path);
        }
        if self.case == "image" {
            stored_image(storage, &format!("{:x}", Sha256::digest(IMAGE)));
        } else {
            assert!(
                storage.is_empty(),
                "unexpected object storage request for {}",
                self.case
            );
        }
    }

    pub async fn database(
        &self,
        owner: &tokio_postgres::Client,
        previous: &[String],
    ) -> Result<(), BoxError> {
        let receipts=owner.query("SELECT command FROM rust_operation_receipts WHERE family='F12' AND NOT(operation_id::text=ANY($1)) ORDER BY command",&[&previous]).await?;
        let actual: Vec<_> = receipts.iter().map(|r| r.get::<_, &str>(0)).collect();
        let mut required = vec![];
        if !matches!(self.case, "cached" | "pending" | "error") {
            required.extend(["chat_link_preview_cache_write", "chat_link_preview_claim"]);
        }
        if self.applied() {
            required.push("chat_message_unfurl_apply");
        }
        if self.case == "image" {
            required.push("chat_unfurl_blob_insert");
        }
        assert_eq!(actual, required, "{} committed transactions", self.case);

        let (status, title, description) = match self.case {
            "cached" => ("ok", Some("Cached title"), Some("Cached description")),
            "pending" | "error" => (self.case, Some("Cached title"), Some("Cached description")),
            "metadata" => ("ok", Some("wrong"), Some("First brief")), // first duplicate attribute wins
            "fetch" | "gzip" | "redirect" => ("ok", Some("Fetched title"), None),
            "image" | "image_private" | "image_wrong_type" | "image_oversize" => {
                ("ok", Some("Picture article"), None)
            }
            "image_only_private" => ("ok", None, None),
            _ if !self.applied() => ("error", None, None),
            _ => panic!("missing preview expectations for {}", self.case),
        };
        let image = (self.case == "image").then(|| format!("{:x}", Sha256::digest(IMAGE)));
        let row=owner.query_one("SELECT url,status,title,description,image_blob_sha256 FROM chat_link_previews WHERE url_hash=$1",&[&self.hash]).await?;
        assert_eq!(row.get::<_, &str>(0), self.url);
        assert_eq!(row.get::<_, &str>(1), status);
        assert_eq!(row.get::<_, Option<&str>>(2), title);
        assert_eq!(row.get::<_, Option<&str>>(3), description);
        assert_eq!(row.get::<_, Option<String>>(4), image);
        let row=owner.query_one("SELECT m.payload::text,m.seq,c.change_seq FROM chat_messages m JOIN chat_channels c ON m.channel_id=c.id WHERE m.id=$1 AND m.channel_id=$2",&[&self.message,&self.channel]).await?;
        let payload = row
            .get::<_, Option<&str>>(0)
            .map(serde_json::from_str::<Value>)
            .transpose()?;
        assert_eq!(row.get::<_, i64>(1), 1);
        assert_eq!(row.get::<_, i64>(2), 1);
        let expected = self.applied().then(|| {
            json!({"preview":{
                "url":self.url,"title":title,"description":description,
                "imageSha256":image,"appliedBy":"chat_message_unfurl_apply"
            }})
        });
        assert_eq!(payload, expected);
        if let Some(sha) = image {
            let row=owner.query_one("SELECT size_bytes,content_type,minio_ref,public.blob_has_live_reference(sha256) FROM blobs WHERE sha256=$1",&[&sha]).await?;
            assert_eq!(row.get::<_, i64>(0), IMAGE.len() as i64);
            assert_eq!(row.get::<_, &str>(1), "image/png");
            assert_eq!(row.get::<_, &str>(2), format!("mailblobs/{sha}"));
            assert!(row.get::<_, bool>(3));
        }
        Ok(())
    }
}
