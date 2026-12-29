use crate::blob_store::ObjectStore;
use http_body_util::BodyExt;
// Office HTTP edge. Reducers resolve launch tokens and current file authority.
use crate::{Body, BoxFuture, Intercept, RequestContext};
use hyper::{Method, Request, Response};
use setjoin_pg::{AppPool, WorkerPool};
use setjoin_platform::http::office_response::{command_result, reducer_problem};
pub struct OfficeRoute {
    exec: AppPool,
    store: Option<std::sync::Arc<crate::blob_store::S3Store>>,
    proof: std::sync::Arc<crate::office_provider::ProofVerifier>,
    tx_factory: setjoin_authz::principals::TxFactory,
}
impl OfficeRoute {
    pub fn new(exec: AppPool, store: Option<std::sync::Arc<crate::blob_store::S3Store>>) -> Self {
        let tx_factory = setjoin_authz::principals::TxFactory::new(exec.clone());
        Self {
            exec,
            store,
            proof: std::sync::Arc::new(crate::office_provider::ProofVerifier::new()),
            tx_factory,
        }
    }
    pub fn with_tx_factory(mut self, tx_factory: setjoin_authz::principals::TxFactory) -> Self {
        self.tx_factory = tx_factory;
        self
    }
    pub fn with_proof(mut self, proof: crate::office_provider::ProofVerifier) -> Self {
        self.proof = std::sync::Arc::new(proof);
        self
    }
}
impl Intercept for OfficeRoute {
    fn matches(&self, r: &Request<Body>) -> bool {
        matches!(*r.method(), Method::GET | Method::HEAD | Method::POST)
            && [
                "/api/office/wopi/files/{id}",
                "/api/office/wopi/files/{id}/contents",
            ]
            .iter()
            .any(|p| crate::routes::path_score(p, r.uri().path()).is_some())
    }
    fn handle(&self, r: Request<Body>, c: RequestContext) -> BoxFuture<Response<Body>> {
        let _ = &self.exec;
        let factory = self.tx_factory.clone();
        let store = self.store.clone();
        let proof = self.proof.clone();
        Box::pin(async move {
            let request_id = request_id(&r);
            match setjoin_office::wopi_enabled(&factory).await {
                Ok(true) => {}
                _ => return problem(404, "not found", &c, request_id.clone()),
            }
            // Go's PathValue decodes one segment, never a path separator.
            let segments: Vec<_> = r.uri().path().split('/').collect();
            let contents = segments.len() == 7;
            let target = decoded_path(segments.get(5).copied().unwrap_or(""));
            let id = target.parse::<i64>().unwrap_or(0);
            if id <= 0 {
                return problem(400, "invalid WOPI file id", &c, request_id.clone());
            }
            let token =
                query_value(r.uri().query().unwrap_or(""), "access_token").unwrap_or_default();
            if token.is_empty() || token.len() > 4096 {
                return problem(404, "file not found", &c, request_id.clone());
            }
            let p = match setjoin_office::projection(&factory, id, &token).await {
                Ok(p) => p,
                Err(e) => {
                    return reducer_problem(
                        &e,
                        r.uri().path(),
                        false,
                        c.identity.proto,
                        &request_id,
                    )
                }
            };
            if p["proofMode"] != "test_disabled"
                && (p["proofDiscoveryUrl"].as_str().unwrap_or("").is_empty()
                    || p["wopiPublicBaseUrl"].as_str().unwrap_or("").is_empty()
                    || !proof
                        .verify(
                            &r,
                            &token,
                            p["proofDiscoveryUrl"].as_str().unwrap_or(""),
                            p["wopiPublicBaseUrl"].as_str().unwrap_or(""),
                        )
                        .await)
            {
                return problem(404, "file not found", &c, request_id.clone());
            }
            if r.method() == Method::POST && contents {
                if !put_file_override(r.headers()) {
                    return problem(400, "invalid PutFile override", &c, request_id);
                }
                let token = token.to_owned();
                return put_file(r, c, factory, p, token, store).await;
            }
            if r.method() == Method::POST && !contents {
                let value = header(&r, "x-wopi-lock");
                if value.is_empty() || value.len() > 4096 {
                    return problem(400, "X-WOPI-Lock is required", &c, request_id.clone());
                }
                let operation = header(&r, "x-wopi-override").trim().to_uppercase();
                let old = Some(header(&r, "x-wopi-oldlock")).filter(|v| !v.is_empty());
                let Some(id) = crate::jmap::random() else {
                    return problem(500, "request failed", &c, request_id.clone());
                };
                let Some(actor_id) = p.actor_user_id() else {
                    return problem(500, "request failed", &c, request_id.clone());
                };
                let user = match factory
                    .mint_capability_user(actor_id, "", &c.identity.client_ip.to_string())
                    .await
                {
                    Ok(u) => u,
                    Err(_) => return problem(500, "request failed", &c, request_id.clone()),
                };
                let result =
                    setjoin_office::lock(&factory, &user, &p, &token, &operation, value, old, id)
                        .await;
                let out =
                    match command_result(result, r.uri().path(), c.identity.proto, &request_id) {
                        Ok(out) => out,
                        Err(response) => return *response,
                    };
                let mut reply = setjoin_http_wire::response::empty_response(
                    hyper::StatusCode::OK,
                    c.identity.proto,
                    &request_id,
                );
                if out["conflict"] == true {
                    *reply.status_mut() = hyper::StatusCode::CONFLICT;
                    if let Ok(lock) = hyper::header::HeaderValue::from_str(
                        out["currentLock"].as_str().unwrap_or(""),
                    ) {
                        reply.headers_mut().insert("x-wopi-lock", lock);
                    }
                    reply.headers_mut().insert(
                        "x-wopi-lockfailurereason",
                        hyper::header::HeaderValue::from_static(
                            "The file is locked by another editor session",
                        ),
                    );
                }
                return reply;
            }
            if contents {
                let chunks = p["manifest"].as_array().cloned().unwrap_or_default();
                let size = p["size"].as_i64().unwrap_or(-1);
                if chunks.is_empty()
                    || chunks
                        .iter()
                        .try_fold(0i64, |sum, c| sum.checked_add(c["size"].as_i64()?))
                        != Some(size)
                {
                    return problem(
                        500,
                        "Office file content is unavailable",
                        &c,
                        request_id.clone(),
                    );
                }
                let Some(store) = store else {
                    return problem(
                        500,
                        "Office file content is unavailable",
                        &c,
                        request_id.clone(),
                    );
                };
                // Go buffers a small response before committing its head. An abort in
                // that buffer reaches the front door as 502, without a successful body.
                if size <= 2048 || r.method() == Method::HEAD {
                    let mut bytes = Vec::new();
                    for chunk in &chunks {
                        let n = chunk["size"].as_u64().unwrap_or(0) as usize;
                        let part = match store
                            .read_prefix(chunk["storageRef"].as_str().unwrap_or(""), n)
                            .await
                        {
                            Ok(v) => v,
                            Err(_) => {
                                return crate::proxy::status(
                                    hyper::StatusCode::BAD_GATEWAY,
                                    "bad gateway\n",
                                )
                            }
                        };
                        if part.len() != n
                            || setjoin_office::token_hash_bytes(&part)
                                != chunk["sha256"].as_str().unwrap_or("")
                        {
                            return crate::proxy::status(
                                hyper::StatusCode::BAD_GATEWAY,
                                "bad gateway\n",
                            );
                        }
                        if r.method() != Method::HEAD {
                            bytes.extend_from_slice(&part);
                        }
                    }
                    let mut reply = crate::jmap::reply::response(
                        String::new(),
                        c.identity.proto,
                        request_id.clone(),
                    );
                    *reply.body_mut() = http_body_util::Full::new(bytes::Bytes::from(bytes))
                        .map_err(|never| match never {})
                        .boxed();
                    reply.headers_mut().insert(
                        "content-type",
                        p["contentType"]
                            .as_str()
                            .and_then(|s| s.parse().ok())
                            .unwrap_or_else(|| {
                                hyper::header::HeaderValue::from_static("application/octet-stream")
                            }),
                    );
                    if let Ok(v) = size.to_string().parse() {
                        reply.headers_mut().insert("content-length", v);
                    }
                    if let Ok(v) = p["versionId"].to_string().parse() {
                        reply.headers_mut().insert("x-wopi-itemversion", v);
                    }
                    return reply;
                }
                let body = futures_util::stream::unfold(
                    (store, chunks, 0usize, false),
                    |(store, chunks, index, failed)| async move {
                        if failed {
                            return Some((
                                Err::<hyper::body::Frame<bytes::Bytes>, crate::BoxError>(
                                    "Office chunk verification failed".into(),
                                ),
                                (store, chunks, chunks_len_sentinel(), false),
                            ));
                        }
                        if index >= chunks.len() {
                            return None;
                        }
                        let chunk = &chunks[index];
                        let key = chunk["storageRef"].as_str().unwrap_or("");
                        let size = chunk["size"].as_u64().unwrap_or(0) as usize;
                        let bytes = match store.read_prefix(key, size).await {
                            Ok(b) => b,
                            Err(e) => {
                                return Some((
                                    Err(e.into()),
                                    (store, chunks, chunks_len_sentinel(), false),
                                ))
                            }
                        };
                        let valid = bytes.len() >= size
                            && setjoin_office::token_hash_bytes(&bytes[..bytes.len().min(size)])
                                == chunk["sha256"].as_str().unwrap_or("");
                        let data = bytes::Bytes::copy_from_slice(&bytes[..bytes.len().min(size)]);
                        Some((
                            Ok(hyper::body::Frame::data(data)),
                            (store, chunks, index + 1, !valid),
                        ))
                    },
                );
                let mut response = crate::jmap::reply::response(
                    String::new(),
                    c.identity.proto,
                    request_id.clone(),
                );
                *response.body_mut() = ChunkBody(std::sync::Mutex::new(Box::pin(body))).boxed();
                response.headers_mut().insert(
                    "content-type",
                    p["contentType"]
                        .as_str()
                        .and_then(|s| s.parse().ok())
                        .unwrap_or_else(|| {
                            hyper::header::HeaderValue::from_static("application/octet-stream")
                        }),
                );
                if let Ok(v) = size.to_string().parse() {
                    response.headers_mut().insert("content-length", v);
                }
                if let Ok(v) = p["versionId"].to_string().parse() {
                    response.headers_mut().insert("x-wopi-itemversion", v);
                }
                return response;
            }
            let value = serde_json::json!({"BaseFileName":p["name"],"OwnerId":p["spaceId"].to_string(),"Size":p["size"],"UserId":p["actorUserId"].to_string(),"UserFriendlyName":"Setjoin user","Version":p["versionId"].to_string(),"SupportsLocks":true,"SupportsUpdate":true,"UserCanWrite":p["canWrite"],"ReadOnly":p["canWrite"]==false});
            crate::jmap::reply::response(
                setjoin_http_wire::json_line(&value),
                c.identity.proto,
                request_id.clone(),
            )
        })
    }
}

fn problem(status: u16, detail: &str, c: &RequestContext, request_id: String) -> Response<Body> {
    setjoin_http_wire::response::problem_response(
        setjoin_http_wire::problem::Problem::new(status, detail).body(),
        hyper::StatusCode::from_u16(status).unwrap_or(hyper::StatusCode::INTERNAL_SERVER_ERROR),
        None,
        c.identity.proto,
        &request_id,
    )
}

fn chunks_len_sentinel() -> usize {
    usize::MAX
}

type ChunkStream = std::pin::Pin<
    Box<
        dyn futures_util::Stream<Item = Result<hyper::body::Frame<bytes::Bytes>, crate::BoxError>>
            + Send,
    >,
>;
struct ChunkBody(std::sync::Mutex<ChunkStream>);
impl hyper::body::Body for ChunkBody {
    type Data = bytes::Bytes;
    type Error = crate::BoxError;
    fn poll_frame(
        self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
    ) -> std::task::Poll<Option<Result<hyper::body::Frame<Self::Data>, Self::Error>>> {
        self.get_mut()
            .0
            .get_mut()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .as_mut()
            .poll_next(cx)
    }
}

fn put_file_override(headers: &hyper::HeaderMap) -> bool {
    let mut values = headers.get_all("x-wopi-override").iter();
    values.next().is_some_and(|value| value == "PUT") && values.next().is_none()
}

async fn put_file(
    mut r: Request<Body>,
    c: RequestContext,
    factory: setjoin_authz::principals::TxFactory,
    p: setjoin_office::Launch,
    token: String,
    store: Option<std::sync::Arc<crate::blob_store::S3Store>>,
) -> Response<Body> {
    use sha2::{Digest, Sha256};
    let path = decoded_path(r.uri().path());
    let request_id = request_id(&r);
    if p["canWrite"] != true {
        return problem(403, "file is read-only", &c, request_id.clone());
    }
    match setjoin_office::callback_allowed(&factory, &p, &token).await {
        Ok(true) => {}
        Ok(false) => {
            return problem(
                403,
                "Office write authority is no longer current",
                &c,
                request_id.clone(),
            )
        }
        Err(e) => return reducer_problem(&e, &path, false, c.identity.proto, &request_id),
    }
    let Some(actor_id) = p.actor_user_id() else {
        return problem(500, "Office save staging failed", &c, request_id.clone());
    };
    let user = match factory
        .mint_capability_user(actor_id, "", &c.identity.client_ip.to_string())
        .await
    {
        Ok(u) => u,
        Err(_) => return problem(500, "Office save staging failed", &c, request_id.clone()),
    };
    let Some(store) = store else {
        return problem(500, "Office save staging failed", &c, request_id.clone());
    };
    let mut whole = Sha256::new();
    let mut manifest = Vec::new();
    let mut buffer = Vec::with_capacity(4 << 20);
    let mut total = 0i64;
    while let Some(frame) = r.body_mut().frame().await {
        let Ok(frame) = frame else {
            return problem(
                400,
                "Office save body could not be read",
                &c,
                request_id.clone(),
            );
        };
        let Ok(data) = frame.into_data() else {
            continue;
        };
        let mut slice = data.as_ref();
        while !slice.is_empty() {
            let take = slice.len().min((4 << 20) - buffer.len());
            buffer.extend_from_slice(&slice[..take]);
            slice = &slice[take..];
            if total + buffer.len() as i64 > 200 << 20 {
                return problem(413, "Office save exceeds 200 MiB", &c, request_id.clone());
            }
            if buffer.len() == 4 << 20 {
                whole.update(&buffer);
                total += buffer.len() as i64;
                match stage_chunk(&factory, &user, &p, &store, &buffer, &path, &c, &request_id)
                    .await
                {
                    Ok(sha) => manifest.push(serde_json::json!({"sha256":sha,"size":buffer.len()})),
                    Err(reply) => return reply,
                }
                buffer.clear();
            }
        }
    }
    if !buffer.is_empty() {
        whole.update(&buffer);
        total += buffer.len() as i64;
        match stage_chunk(&factory, &user, &p, &store, &buffer, &path, &c, &request_id).await {
            Ok(sha) => manifest.push(serde_json::json!({"sha256":sha,"size":buffer.len()})),
            Err(reply) => return reply,
        }
    }
    let sha = format!("{:x}", whole.finalize());
    let supplied = header(&r, "x-setjoin-operation-key").trim();
    let key = if supplied.is_empty() {
        setjoin_office::token_hash(&format!(
            "{}:{}:{sha}",
            p["launchId"].as_str().unwrap_or(""),
            p["versionId"]
        ))
    } else {
        supplied.to_owned()
    };
    let lock = r
        .headers()
        .get("x-wopi-lock")
        .filter(|v| !v.is_empty())
        .map(|v| setjoin_office::token_hash_bytes(v.as_bytes()));
    let Ok(manifest) = serde_json::to_string(&manifest) else {
        return problem(500, "Office save result invalid", &c, request_id.clone());
    };
    let Some(operation) = crate::jmap::random() else {
        return problem(500, "Office save result invalid", &c, request_id.clone());
    };
    let result = setjoin_office::save(
        &factory,
        &user,
        &p,
        setjoin_office::Save {
            token: &token,
            key: &key,
            sha: &sha,
            size: total,
            manifest: &manifest,
            lock,
        },
        operation,
    )
    .await;
    let value = match command_result(result, &path, c.identity.proto, &request_id) {
        Ok(value) => value,
        Err(reply) => return *reply,
    };
    put_file_response(&value, c.identity.proto, &request_id)
        .unwrap_or_else(|| problem(500, "Office save result invalid", &c, request_id))
}

fn put_file_response(
    receipt: &serde_json::Value,
    scheme: &str,
    request_id: &str,
) -> Option<Response<Body>> {
    let version = receipt["versionId"].as_i64().filter(|id| *id > 0)?;
    let conflict = receipt["conflict"].as_bool()?;
    let replayed = receipt["replayed"].as_bool()?;
    // Replays omit responseClass, but always carry the original conflict flag.
    let class = if conflict { "branched" } else { "accepted" };
    if (!replayed || receipt.get("responseClass").is_some()) && receipt["responseClass"] != class {
        return None;
    }
    let body = setjoin_http_wire::json_line(receipt);
    if conflict {
        // The cohort stays on its base. Keep the recovery receipt, but never
        // advertise the diverted version as the item returned by GetFile.
        receipt["branchId"].as_i64().filter(|id| *id > 0)?;
        return Some(setjoin_http_wire::response::json_response(
            body,
            hyper::StatusCode::CONFLICT,
            scheme,
            request_id,
        ));
    }
    let mut reply = crate::jmap::reply::response(body, scheme, request_id.to_owned());
    reply
        .headers_mut()
        .insert("x-wopi-itemversion", version.to_string().parse().ok()?);
    Some(reply)
}

#[allow(clippy::too_many_arguments)]
async fn stage_chunk(
    factory: &setjoin_authz::principals::TxFactory,
    user: &setjoin_authz::principals::UserPrincipal,
    p: &setjoin_office::Launch,
    store: &std::sync::Arc<crate::blob_store::S3Store>,
    bytes: &[u8],
    path: &str,
    c: &RequestContext,
    request_id: &str,
) -> Result<String, Response<Body>> {
    let Some(operation) = crate::jmap::random() else {
        return Err(problem(
            500,
            "Office save staging failed",
            c,
            request_id.into(),
        ));
    };
    let key = format!("tmp/upload/{}", crate::jmap::reply::hex(&operation));
    let sha = setjoin_office::token_hash_bytes(bytes);
    if store
        .put(&key, bytes, "application/octet-stream")
        .await
        .is_err()
    {
        return Err(problem(
            500,
            "Office save staging failed",
            c,
            request_id.into(),
        ));
    }
    let from = key.clone();
    let target = store.clone();
    let outcome = setjoin_office::commit_chunk(
        factory,
        user,
        p,
        &sha,
        bytes.len() as i32,
        operation,
        move |to| async move {
            target
                .promote(&from, &to)
                .await
                .map_err(|_| setjoin_pg::StatementFailure {
                    sqlstate: None,
                    hint: None,
                    message: "Office copy failed".into(),
                })
        },
    )
    .await;
    let _ = store.remove(&key).await;
    command_result(outcome, path, c.identity.proto, request_id).map_err(|reply| *reply)?;
    Ok(sha)
}

pub struct OfficeAdminRoute<K: setjoin_authz::token::KeySource + 'static> {
    pub exec: AppPool,
    pub worker: WorkerPool,
    pub keys: std::sync::Arc<K>,
    pub issuer: String,
    pub provider_client: Option<reqwest::Client>,
    pub tx_factory: setjoin_authz::principals::TxFactory,
}
impl<K: setjoin_authz::token::KeySource + 'static> Intercept for OfficeAdminRoute<K> {
    fn requires_session(&self, _req: &Request<Body>) -> bool {
        true
    }
    fn matches(&self, r: &Request<Body>) -> bool {
        (matches!(*r.method(), Method::GET | Method::HEAD)
            && crate::routes::path_score("/api/admin/office", r.uri().path()).is_some())
            || (matches!(*r.method(), Method::PUT | Method::POST | Method::DELETE)
                && [
                    "/api/admin/office/providers/{providerId}",
                    "/api/admin/office/providers/{providerId}/qualify",
                    "/api/admin/office/providers/{providerId}/activate",
                ]
                .iter()
                .any(|p| crate::routes::path_score(p, r.uri().path()).is_some()))
    }
    fn admits_member(&self, h: hyper::HeaderMap, scheme: &'static str) -> BoxFuture<bool> {
        let exec = self.exec.clone();
        let keys = self.keys.clone();
        let issuer = self.issuer.clone();
        Box::pin(async move {
            setjoin_authz::authorize_request(&exec, &keys, &issuer, &h, scheme)
                .await
                .is_some()
        })
    }
    fn handle(&self, r: Request<Body>, c: RequestContext) -> BoxFuture<Response<Body>> {
        let exec = self.exec.clone();
        let _ = &self.worker;
        let keys = self.keys.clone();
        let issuer = self.issuer.clone();
        let provider_client = self.provider_client.clone();
        let factory = self.tx_factory.clone();
        Box::pin(async move {
            let request_id = request_id(&r);
            let verdict =
                crate::deny::admit(&exec, &keys, &issuer, &r, crate::deny::Scope::Member).await;
            let auth = match verdict {
                Ok(auth) => auth,
                Err(refusal) => return crate::deny::answer(refusal, r, &c).await,
            };
            let actor = auth.context();
            let client_ip = c.identity.client_ip.to_string();
            let is_read = matches!(*r.method(), Method::GET | Method::HEAD);
            let perm = if is_read {
                "office.view|office.manage"
            } else {
                "office.manage"
            };
            let required: &[&str] = if is_read {
                &["office.manage", "office.view"]
            } else {
                &["office.manage"]
            };
            let proof = if actor.signed_admin() {
                factory
                    .mint_admin_from_authorized(&auth, &client_ip)
                    .await
                    .ok()
                    .and_then(|admin| admin.require_any_permission(required).ok())
            } else {
                None
            };
            let Some(proof) = proof else {
                let path = r
                    .uri()
                    .path()
                    .strip_prefix("/api")
                    .unwrap_or(r.uri().path());
                let email = verified_email(r.headers());
                let before =
                    serde_json::json!({"actor":email,"target":path,"missingPermission":perm})
                        .to_string();
                if let (Ok(user), Some(operation)) = (
                    factory.mint_user_from_authorized(&auth, &client_ip).await,
                    crate::jmap::random(),
                ) {
                    let _ =
                        setjoin_office::console_denied(&factory, &user, &before, path, operation)
                            .await;
                }
                return problem(403, "Forbidden", &c, request_id.clone());
            };

            if !is_read && header(&r, "x-audit-reason").is_empty() {
                let required = setjoin_office::reason_required(&factory, &proof)
                    .await
                    .unwrap_or(false);
                if required {
                    if let (Ok(user), Some(operation)) = (
                        factory.mint_user_from_authorized(&auth, &client_ip).await,
                        crate::jmap::random(),
                    ) {
                        let _ =
                            setjoin_office::reason_missing(&factory, &user, &client_ip, operation)
                                .await;
                    }
                    return problem(400, "reason_required", &c, request_id.clone());
                }
            }
            if r.method() == Method::DELETE {
                let provider = provider_id(r.uri().path());
                let Some(operation) = crate::jmap::random() else {
                    return problem(500, "request failed", &c, request_id.clone());
                };
                let out = setjoin_office::remove(
                    &factory,
                    &proof,
                    &provider,
                    header(&r, "x-audit-reason"),
                    operation,
                )
                .await;
                return match command_result(out, r.uri().path(), c.identity.proto, &request_id) {
                    Ok(v) => crate::jmap::reply::response(
                        v.to_string(),
                        c.identity.proto,
                        request_id.clone(),
                    ),
                    Err(reply) => *reply,
                };
            }
            if r.method() == Method::POST && decoded_path(r.uri().path()).ends_with("/qualify") {
                let path = decoded_path(r.uri().path());
                let reason = header(&r, "x-audit-reason").to_owned();
                let provider = provider_id(r.uri().path());
                let body = match admin_body(
                    r,
                    &[
                        "expectedGeneration",
                        "syntheticReceiptId",
                        "buildDigest",
                        "routeRevision",
                    ],
                    &c,
                    &request_id,
                )
                .await
                {
                    Ok(v) => v,
                    Err(reply) => return reply,
                };
                let receipt = body
                    .get("syntheticReceiptId")
                    .and_then(|v| v.as_i64())
                    .unwrap_or(0);
                if receipt <= 0 {
                    return problem(
                        400,
                        "syntheticReceiptId must be positive",
                        &c,
                        request_id.clone(),
                    );
                }
                let generation = body
                    .get("expectedGeneration")
                    .and_then(|v| v.as_i64())
                    .unwrap_or(0);
                let target = match setjoin_office::qualification_target(
                    &factory, &proof, &provider, generation,
                )
                .await
                {
                    Ok(t) => t,
                    Err(e) => {
                        return reducer_problem(&e, &path, true, c.identity.proto, &request_id)
                    }
                };
                if target["providerId"].as_str().is_none_or(|v| v.is_empty())
                    || target["generation"].as_i64().unwrap_or(0) <= 0
                    || target["configSha256"].as_str().unwrap_or("").len() != 64
                {
                    return problem(
                        500,
                        "Office qualification target is invalid",
                        &c,
                        request_id.clone(),
                    );
                }
                let (checks, fingerprint) = match crate::office_provider::qualify_with_client(
                    &target,
                    provider_client.as_ref(),
                )
                .await
                {
                    Ok(v) => v,
                    Err(e) => {
                        return problem(
                            409,
                            &format!("Office provider qualification failed: {e}"),
                            &c,
                            request_id.clone(),
                        )
                    }
                };
                let revision = body
                    .get("routeRevision")
                    .and_then(|v| v.as_i64())
                    .unwrap_or(0)
                    .max(1);
                let build = body
                    .get("buildDigest")
                    .and_then(|v| v.as_str())
                    .filter(|v| !v.is_empty());
                let checks = checks.to_string();
                let Some(operation) = crate::jmap::random() else {
                    return problem(500, "request failed", &c, request_id.clone());
                };
                let (Some(provider_id_val), Some(target_gen), Some(config_sha)) = (
                    target["providerId"].as_str(),
                    target["generation"].as_i64(),
                    target["configSha256"].as_str(),
                ) else {
                    return problem(500, "request failed", &c, request_id.clone());
                };
                let out = setjoin_office::qualify(
                    &factory,
                    &proof,
                    setjoin_office::Qualification {
                        provider: provider_id_val,
                        generation: target_gen,
                        profile: target["profile"].as_str().unwrap_or(""),
                        config_sha,
                        checks: &checks,
                        fingerprint: &fingerprint,
                        build,
                        route_revision: revision,
                        receipt,
                        reason: &reason,
                    },
                    operation,
                )
                .await;
                return match command_result(out, &path, c.identity.proto, &request_id) {
                    Ok(v) => crate::jmap::reply::response(
                        v.to_string(),
                        c.identity.proto,
                        request_id.clone(),
                    ),
                    Err(reply) => *reply,
                };
            }
            if r.method() == Method::POST {
                let path = decoded_path(r.uri().path());
                let reason = header(&r, "x-audit-reason").to_owned();
                let provider = provider_id(r.uri().path());
                let body = match admin_body(
                    r,
                    &["expectedGeneration", "qualificationId", "scope"],
                    &c,
                    &request_id,
                )
                .await
                {
                    Ok(v) => v,
                    Err(reply) => return reply,
                };
                let Some(qualification) = body
                    .get("qualificationId")
                    .and_then(|v| v.as_str())
                    .and_then(setjoin_office::uuid)
                else {
                    return problem(
                        400,
                        "qualificationId must be a UUID",
                        &c,
                        request_id.clone(),
                    );
                };
                let Ok(scope) =
                    serde_json::to_string(body.get("scope").unwrap_or(&serde_json::json!({})))
                else {
                    return problem(400, "invalid scope", &c, request_id.clone());
                };
                let generation = body
                    .get("expectedGeneration")
                    .and_then(|v| v.as_i64())
                    .unwrap_or(0);
                let Some(operation) = crate::jmap::random() else {
                    return problem(500, "request failed", &c, request_id.clone());
                };
                let out = setjoin_office::activate(
                    &factory,
                    &proof,
                    &provider,
                    generation,
                    &qualification,
                    &scope,
                    &reason,
                    operation,
                )
                .await;
                return match command_result(out, &path, c.identity.proto, &request_id) {
                    Ok(value) => crate::jmap::reply::response(
                        value.to_string(),
                        c.identity.proto,
                        request_id.clone(),
                    ),
                    Err(reply) => *reply,
                };
            }
            if r.method() == Method::PUT {
                let provider = provider_id(r.uri().path());
                let path = decoded_path(r.uri().path());
                let reason = header(&r, "x-audit-reason").to_owned();
                let body = match admin_body(
                    r,
                    &[
                        "expectedGeneration",
                        "profile",
                        "entitlementState",
                        "buildId",
                        "config",
                    ],
                    &c,
                    &request_id,
                )
                .await
                {
                    Ok(v) => v,
                    Err(reply) => return reply,
                };
                let Some(config) = body.get("config") else {
                    return problem(400, "config is required", &c, request_id.clone());
                };
                let Some(operation) = crate::jmap::random() else {
                    return problem(500, "request failed", &c, request_id.clone());
                };
                let Ok(config) = serde_json::to_string(config) else {
                    return problem(400, "invalid config", &c, request_id.clone());
                };
                let out = setjoin_office::configure(
                    &factory,
                    &proof,
                    setjoin_office::Configure {
                        provider: &provider,
                        generation: body
                            .get("expectedGeneration")
                            .and_then(|v| v.as_i64())
                            .unwrap_or(0),
                        profile: body.get("profile").and_then(|v| v.as_str()).unwrap_or(""),
                        entitlement: body
                            .get("entitlementState")
                            .and_then(|v| v.as_str())
                            .unwrap_or(""),
                        build: body.get("buildId").and_then(|v| v.as_str()),
                        config: &config,
                        reason: &reason,
                    },
                    operation,
                )
                .await;
                return match command_result(out, &path, c.identity.proto, &request_id) {
                    Ok(value) => crate::jmap::reply::response(
                        crate::jmap::reply::compact_json(&value.to_string())
                            .unwrap_or_else(|| value.to_string()),
                        c.identity.proto,
                        request_id.clone(),
                    ),
                    Err(reply) => *reply,
                };
            }
            match setjoin_office::admin_list(&factory, &proof).await {
                Ok(raw) => crate::jmap::reply::response(raw, c.identity.proto, request_id.clone()),
                Err(e) => reducer_problem(&e, r.uri().path(), true, c.identity.proto, &request_id),
            }
        })
    }
}

// Go preserves valid UTF-8 in opaque locks and audit reasons. HeaderValue's
// to_str is ASCII-only; decode the actual bytes without changing their value.
fn header<'a>(r: &'a Request<Body>, name: &str) -> &'a str {
    r.headers()
        .get(name)
        .and_then(|v| std::str::from_utf8(v.as_bytes()).ok())
        .unwrap_or("")
}

async fn admin_body(
    mut r: Request<Body>,
    allowed: &[&str],
    c: &RequestContext,
    request_id: &str,
) -> Result<serde_json::Map<String, serde_json::Value>, Response<Body>> {
    use setjoin_http_wire::input::{read_bounded_json, JsonBodyError};
    let fields = read_bounded_json::<serde_json::Map<String, serde_json::Value>>(&mut r, 64 << 10)
        .await
        .map_err(|error| {
            let detail = match error {
                JsonBodyError::Trailing => "exactly one JSON value is required",
                _ => "invalid JSON body",
            };
            problem(400, detail, c, request_id.to_owned())
        })?;
    if fields.iter().any(|(k, v)| {
        !allowed.contains(&k.as_str())
            || (!v.is_null()
                && match k.as_str() {
                    "expectedGeneration" | "syntheticReceiptId" | "routeRevision" => {
                        v.as_i64().is_none()
                    }
                    "profile" | "entitlementState" | "buildId" | "qualificationId"
                    | "buildDigest" => !v.is_string(),
                    _ => false,
                })
    }) {
        return Err(problem(400, "invalid JSON body", c, request_id.to_owned()));
    }
    Ok(fields)
}

fn verified_email(headers: &hyper::HeaderMap) -> String {
    use base64::Engine;
    setjoin_authz::token::extract(headers)
        .and_then(|t| {
            t.split('.').nth(1).and_then(|s| {
                base64::engine::general_purpose::URL_SAFE_NO_PAD
                    .decode(s)
                    .ok()
            })
        })
        .and_then(|b| serde_json::from_slice::<serde_json::Value>(&b).ok())
        .and_then(|v| v["email"].as_str().map(str::to_owned))
        .unwrap_or_default()
}

fn query_value(raw: &str, name: &str) -> Option<String> {
    fn decode(s: &str) -> Option<String> {
        let mut out = Vec::new();
        let bytes = s.as_bytes();
        let mut i = 0;
        while i < bytes.len() {
            if bytes[i] == b'+' {
                out.push(b' ');
                i += 1;
            } else if bytes[i] == b'%' {
                let a = (*bytes.get(i + 1)? as char).to_digit(16)?;
                let b = (*bytes.get(i + 2)? as char).to_digit(16)?;
                out.push((a * 16 + b) as u8);
                i += 3;
            } else {
                out.push(bytes[i]);
                i += 1;
            }
        }
        String::from_utf8(out).ok()
    }
    for pair in raw.split('&') {
        if pair.contains(';') {
            continue;
        }
        let (k, v) = pair.split_once('=').unwrap_or((pair, ""));
        if decode(k).as_deref() == Some(name) {
            if let Some(value) = decode(v) {
                return Some(value);
            }
        }
    }
    None
}

fn request_id(r: &Request<Body>) -> String {
    crate::jmap::reply::request_id(
        r.headers().get("x-request-id"),
        crate::jmap::random().unwrap_or([0; 16]),
    )
}

fn decoded_path(raw: &str) -> String {
    setjoin_http_wire::query::path_text(raw)
}
fn provider_id(raw: &str) -> String {
    raw.split('/').nth(5).map(decoded_path).unwrap_or_default()
}

#[cfg(test)]
mod tests {
    use super::{put_file_override, put_file_response};
    use http_body_util::BodyExt;
    use hyper::StatusCode;
    use serde_json::{json, Value};

    #[test]
    fn put_file_requires_one_unambiguous_put_override() {
        use hyper::{header::HeaderValue, HeaderMap};
        let mut headers = HeaderMap::new();
        assert!(!put_file_override(&headers));
        for value in ["", "LOCK", "PUT, LOCK"] {
            headers.insert("x-wopi-override", HeaderValue::from_static(value));
            assert!(!put_file_override(&headers));
        }
        headers.insert("x-wopi-override", HeaderValue::from_static("PUT"));
        assert!(put_file_override(&headers));
        for extra in ["PUT", "LOCK"] {
            let mut duplicate = headers.clone();
            duplicate.append("x-wopi-override", HeaderValue::from_static(extra));
            assert!(!put_file_override(&duplicate));
        }
    }

    #[tokio::test]
    async fn branched_save_and_replay_keep_the_receipt_without_advertising_a_version() {
        for receipt in [
            json!({"versionId": 12, "branchId": 3, "conflict": true, "replayed": false,
                   "responseClass": "branched", "headVersionId": 11, "wormPending": false}),
            json!({"versionId": 12, "branchId": 3, "conflict": true, "replayed": true}),
        ] {
            let reply = put_file_response(&receipt, "https", "save").expect("branch receipt");
            assert_eq!(reply.status(), StatusCode::CONFLICT);
            assert!(!reply.headers().contains_key("x-wopi-itemversion"));
            assert_eq!(reply.headers()["x-request-id"], "save");
            let bytes = reply.into_body().collect().await.expect("body").to_bytes();
            let body: Value = serde_json::from_slice(&bytes).expect("JSON");
            assert_eq!(body, receipt);
        }
    }

    #[test]
    fn accepted_save_and_replay_advertise_the_saved_version() {
        for receipt in [
            json!({"versionId": 12, "branchId": null, "conflict": false, "replayed": false,
                   "responseClass": "accepted", "headVersionId": 12, "wormPending": false}),
            json!({"versionId": 12, "branchId": null, "conflict": false, "replayed": true}),
        ] {
            let reply = put_file_response(&receipt, "https", "save").expect("accepted receipt");
            assert_eq!(reply.status(), StatusCode::OK);
            assert_eq!(reply.headers()["x-wopi-itemversion"], "12");
        }
    }

    #[test]
    fn invalid_save_receipts_cannot_advertise_a_version() {
        for receipt in [
            json!({"versionId": 12, "replayed": true}),
            json!({"versionId": null, "conflict": false, "replayed": true}),
            json!({"versionId": 12, "conflict": false, "replayed": false,
                   "responseClass": "branched"}),
        ] {
            assert!(put_file_response(&receipt, "https", "save").is_none());
        }
    }
}
