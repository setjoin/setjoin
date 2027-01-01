//! Local JSON peers for LiveKit and ASR, plus a signed path-style S3 endpoint.
use crate::{
    common,
    meet_peripherals::{verify, KEY, SECRET},
};
use http_body_util::BodyExt;
use hyper::Response;
use serde_json::{json, Value};
use std::collections::{BTreeMap, HashMap};
use std::net::SocketAddr;
use std::sync::{Arc, Mutex};

pub(super) const BUCKET: &str = "mailblobs";
pub(super) const ASR_TOKEN: &str = "meet5-asr";
pub(super) type Peers = Arc<Mutex<SfuState>>;

#[derive(Default)]
pub(super) struct SfuState {
    pub rooms: Vec<String>,
    pub participants: HashMap<String, Vec<String>>,
    /// Egress id, status number, started_at Unix ns.
    pub egress: Vec<(String, u8, i64)>,
    pub fail_list_rooms: bool,
    pub calls: Vec<Value>,
    pub asr_rooms: Vec<String>,
    pub asr_calls: Vec<Value>,
    pub objects: BTreeMap<String, (Vec<u8>, i64)>,
    pub s3_ops: Vec<Storage>,
    pub errors: Vec<String>,
}

#[derive(Debug, PartialEq, Eq)]
pub(super) enum Storage {
    Location,
    List(String),
    Head(String),
    Read(String, String),
    Upload(String, String, usize),
    Copy(String, String),
    Delete(String),
}

pub(super) fn now() -> i64 {
    jiff::Timestamp::now().as_second()
}

pub(super) async fn twirp(peers: Peers) -> SocketAddr {
    common::fake_upstream(move |req| serve_twirp(req, peers.clone())).await
}

async fn serve_twirp(
    req: hyper::Request<hyper::body::Incoming>,
    peers: Peers,
) -> Response<common::TestBody> {
    let (parts, body) = req.into_parts();
    let bytes = body.collect().await.unwrap().to_bytes();
    let body: Value = serde_json::from_slice(&bytes).unwrap_or(Value::Null);
    let path = parts.uri.path();
    let method = path.rsplit('/').next().unwrap();
    let claims = parts
        .headers
        .get("authorization")
        .and_then(|v| v.to_str().ok())
        .and_then(|v| v.strip_prefix("Bearer "))
        .and_then(|token| verify(token, SECRET))
        .unwrap_or(Value::Null);
    let mut st = peers.lock().unwrap();
    let issued = claims["iat"].as_i64().unwrap_or_default();
    if claims["iss"] != KEY
        || claims["nbf"] != issued
        || claims["exp"] != issued + 6 * 3600
        || !(issued..issued + 6 * 3600).contains(&now())
        || !claims["sub"].is_null()
    {
        st.errors.push(format!("{method} invalid service token"));
    }
    let service = if matches!(method, "ListEgress" | "StopEgress") {
        "Egress"
    } else {
        "RoomService"
    };
    if parts.method != hyper::Method::POST
        || parts.uri.query().is_some()
        || path != format!("/twirp/livekit.{service}/{method}")
        || !parts
            .headers
            .get("content-type")
            .is_some_and(|h| h == "application/json")
    {
        st.errors.push(format!("{method} invalid Twirp request"));
    }
    st.calls
        .push(json!({"method":method,"grant":claims["video"],"body":body}));
    let (status, result) = match method {
        "ListRooms" if st.fail_list_rooms => (500, json!({"code":"internal","msg":"injected"})),
        "ListRooms" => (
            200,
            json!({"rooms":st.rooms.iter().map(|r|json!({"name":r})).collect::<Vec<_>>()}),
        ),
        "ListParticipants" => {
            let names = st
                .participants
                .get(body["room"].as_str().unwrap_or_default())
                .into_iter()
                .flatten();
            (
                200,
                json!({"participants":names.map(|name|json!({"identity":name})).collect::<Vec<_>>()}),
            )
        }
        "ListEgress" => {
            let names = [
                "EGRESS_STARTING",
                "EGRESS_ACTIVE",
                "EGRESS_ENDING",
                "EGRESS_COMPLETE",
                "EGRESS_FAILED",
            ];
            let egress=st.egress.iter().map(|(id,status,started)|json!({"egressId":id,"status":names[*status as usize],"startedAt":started.to_string()})).collect::<Vec<_>>();
            (200, json!({"items":egress}))
        }
        _ => (200, json!({})),
    };
    Response::builder()
        .status(status)
        .header("content-type", "application/json")
        .body(common::full(result.to_string()))
        .unwrap()
}

pub(super) async fn asr(peers: Peers) -> SocketAddr {
    common::fake_upstream(move |req| {
        let peers = peers.clone();
        async move {
            let (parts, body) = req.into_parts();
            let bytes = body.collect().await.unwrap().to_bytes();
            let mut st = peers.lock().unwrap();
            if !parts
                .headers
                .get("authorization")
                .is_some_and(|h| h == format!("Bearer {ASR_TOKEN}").as_str())
            {
                st.errors.push("invalid ASR authorization".into());
            }
            let path = parts.uri.to_string();
            let body = if bytes.is_empty() {
                Value::Null
            } else {
                serde_json::from_slice(&bytes).unwrap_or_else(|_| json!("invalid ASR request"))
            };
            st.asr_calls
                .push(json!({"method":parts.method.as_str(),"path":path,"body":body}));
            let result = if path == "/status" {
                json!({"rooms":st.asr_rooms})
            } else {
                json!({})
            };
            Response::builder()
                .header("content-type", "application/json")
                .body(common::full(result.to_string()))
                .unwrap()
        }
    })
    .await
}

fn path_key(path: &str) -> String {
    let path = path.trim_start_matches('/');
    let path = path
        .strip_prefix(BUCKET)
        .unwrap_or(path)
        .trim_start_matches('/');
    path.replace("%2F", "/").replace("%2f", "/")
}

pub(super) async fn s3(peers: Peers) -> SocketAddr {
    common::fake_upstream(move |req| serve_s3(req, peers.clone())).await
}

async fn serve_s3(
    req: hyper::Request<hyper::body::Incoming>,
    peers: Peers,
) -> Response<common::TestBody> {
    use hyper::Method;
    use sha2::{Digest, Sha256};
    let (parts, body) = req.into_parts();
    let bytes = body.collect().await.unwrap().to_bytes();
    let request = hyper::Request::from_parts(parts, ());
    let query = request.uri().query().unwrap_or_default();
    let key = path_key(request.uri().path());
    let xml = |status: u16, body: String| {
        Response::builder()
            .status(status)
            .header("content-type", "application/xml")
            .body(common::full(body))
            .unwrap()
    };
    let mut st = peers.lock().unwrap();
    if !matches!(request.uri().path().split('/').nth(1), Some(BUCKET)) {
        st.errors.push("wrong S3 bucket".into());
    }
    if let Err(e) = common::s3::observe_list(&request, &bytes) {
        st.errors
            .push(format!("{} {key} {query} - {e}", request.method()));
    }
    match *request.method() {
        Method::GET if query.starts_with("location") => {
            st.s3_ops.push(Storage::Location);
            xml(
                200,
                "<LocationConstraint>us-east-1</LocationConstraint>".into(),
            )
        }
        Method::GET if key.is_empty() => {
            let url = reqwest::Url::parse(&format!("http://store.test{}", request.uri())).unwrap();
            let prefix = url
                .query_pairs()
                .find(|(k, _)| k == "prefix")
                .map(|(_, v)| v.into_owned())
                .unwrap_or_default();
            st.s3_ops.push(Storage::List(prefix.clone()));
            let mut contents = String::new();
            for (name, (data, at)) in st
                .objects
                .iter()
                .filter(|(name, _)| name.starts_with(&prefix))
            {
                let when = jiff::Timestamp::from_second(*at)
                    .unwrap()
                    .to_zoned(jiff::tz::TimeZone::UTC)
                    .strftime("%Y-%m-%dT%H:%M:%S.000Z");
                contents.push_str(&format!("<Contents><Key>{name}</Key><LastModified>{when}</LastModified><ETag>\"e\"</ETag><Size>{}</Size><StorageClass>STANDARD</StorageClass></Contents>",data.len()));
            }
            xml(200,format!("<ListBucketResult xmlns=\"http://s3.amazonaws.com/doc/2006-03-01/\"><Name>{BUCKET}</Name><Prefix>{prefix}</Prefix><MaxKeys>1000</MaxKeys><IsTruncated>false</IsTruncated>{contents}</ListBucketResult>"))
        }
        Method::HEAD | Method::GET => {
            let range = request
                .headers()
                .get("range")
                .and_then(|v| v.to_str().ok())
                .unwrap_or_default();
            let head = request.method() == Method::HEAD;
            st.s3_ops.push(if head {
                Storage::Head(key.clone())
            } else {
                Storage::Read(key.clone(), range.into())
            });
            let Some((data, at)) = st.objects.get(&key) else {
                return xml(404, "<Error><Code>NoSuchKey</Code></Error>".into());
            };
            let when = jiff::Timestamp::from_second(*at)
                .unwrap()
                .to_zoned(jiff::tz::TimeZone::UTC)
                .strftime("%a, %d %b %Y %H:%M:%S GMT")
                .to_string();
            let res = Response::builder()
                .header("last-modified", when)
                .header("etag", "\"e\"");
            if head {
                return res
                    .status(200)
                    .header("content-length", data.len().to_string())
                    .body(common::full(""))
                    .unwrap();
            }
            let bounds = range
                .strip_prefix("bytes=")
                .and_then(|r| r.split_once('-'))
                .and_then(|(a, b)| Some((a.parse::<usize>().ok()?, b.parse::<usize>().ok()?)));
            let total = data.len();
            let Some((start, end)) = bounds.filter(|&(a, b)| a <= b && b < total) else {
                return xml(416, "<Error><Code>InvalidRange</Code></Error>".into());
            };
            let requested = &data[start..=end];
            res.status(206)
                .header("content-range", format!("bytes {start}-{end}/{total}"))
                .header("content-length", requested.len().to_string())
                .body(common::full(requested.to_vec()))
                .unwrap()
        }
        Method::PUT => {
            if let Some(src) = request
                .headers()
                .get("x-amz-copy-source")
                .and_then(|v| v.to_str().ok())
            {
                let src = path_key(src);
                st.s3_ops.push(Storage::Copy(src.clone(), key.clone()));
                let Some((data, _)) = st.objects.get(&src).cloned() else {
                    return xml(404, "<Error><Code>NoSuchKey</Code></Error>".into());
                };
                st.objects.insert(key, (data, now()));
                return xml(200,format!("<CopyObjectResult><LastModified>{}</LastModified><ETag>\"e\"</ETag></CopyObjectResult>",jiff::Timestamp::now()));
            }
            if !request
                .headers()
                .get("content-type")
                .is_some_and(|v| v == "application/octet-stream")
            {
                st.errors.push("missing recording content type".into());
            }
            st.s3_ops.push(Storage::Upload(
                key.clone(),
                format!("{:x}", Sha256::digest(&bytes)),
                bytes.len(),
            ));
            st.objects.insert(key, (bytes.to_vec(), now()));
            Response::builder()
                .header("etag", "\"e\"")
                .body(common::full(""))
                .unwrap()
        }
        Method::DELETE => {
            st.s3_ops.push(Storage::Delete(key.clone()));
            st.objects.remove(&key);
            Response::builder()
                .status(204)
                .body(common::full(""))
                .unwrap()
        }
        _ => {
            st.errors.push("unexpected S3 operation".into());
            xml(405, "<Error><Code>MethodNotAllowed</Code></Error>".into())
        }
    }
}
