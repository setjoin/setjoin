//! Authorization precedes both multipart parsing and object access.
use super::*;
use http_body_util::BodyExt;
use hyper::header::HeaderValue;
use setjoin_authz::{
    principals::{TxFactory, UserPrincipal},
    session_denylist::SessionDenylist,
    Authorized,
};
use setjoin_blobs::http::blobs::{publish_spool, PublicationError, Spool};
use setjoin_jmap::sync_hub::NotesSyncResolver;
use setjoin_notes::{
    canonical::{NotesError, FILES_MAX, UPLOAD_BYTES_MAX},
    sharing::{Download, FileFacts, Upload, UploadTarget},
};
use sha2::{Digest, Sha256};
use tempfile::TempPath;
use tokio::io::AsyncWriteExt;

#[derive(Clone)]
pub struct Transfers {
    pub store: Arc<setjoin_blobs::store::S3Store>,
    pub worker: setjoin_pg::WorkerPool,
    pub resolve: NotesSyncResolver,
    pub denylist: Arc<SessionDenylist>,
}

pub(super) struct TransferContext<'a> {
    pub factory: &'a TxFactory,
    pub user: &'a UserPrincipal,
    pub request: &'a RequestContext,
    pub path: &'a str,
    pub id: &'a str,
}

impl TransferContext<'_> {
    fn error(&self, error: NotesError) -> Response<Body> {
        self.failure(&error.failure(error.slug()))
    }
    fn failure(&self, error: &StatementFailure) -> Response<Body> {
        failure_response(error, self.path, self.request, self.id.to_owned())
    }

    async fn authorize(
        &self,
        parts: &[String],
        final_check: bool,
    ) -> Result<Download, StatementFailure> {
        let unavailable = || NotesError::BlobUnavailable.failure("attachment unavailable");
        let operation = crate::jmap::random().ok_or_else(unavailable)?;
        match sharing::resolve(
            self.factory,
            self.user,
            &parts[3],
            &parts[5],
            &parts[7],
            final_check,
            operation,
        )
        .await
        {
            CommandOutcome::Committed(descriptor) => Ok(descriptor),
            CommandOutcome::RolledBack(Rejection::Body(error) | Rejection::Statement(error)) => {
                Err(error)
            }
            _ => Err(unavailable()),
        }
    }
}

impl Transfers {
    pub(super) async fn download(
        &self,
        ctx: &TransferContext<'_>,
        req: &Request<Body>,
        auth: &Authorized,
    ) -> Response<Body> {
        let parts = decoded_segments(req.uri().path());
        let descriptor = match ctx.authorize(&parts, false).await {
            Ok(value) => value,
            Err(e) => return ctx.failure(&e),
        };
        let unavailable = || ctx.error(NotesError::BlobUnavailable);
        let Some(hub) = (self.resolve)() else {
            return unavailable();
        };
        let actor = ctx.user.user().get();
        let registration = hub.register_notes_download(
            actor,
            descriptor.scope,
            descriptor.acl,
            parts[3].clone(),
            parts[5].clone(),
        );
        let Ok(Some(guard)) =
            tokio::time::timeout(std::time::Duration::from_secs(5), registration).await
        else {
            return unavailable();
        };
        let token = guard.token();
        let close = token.clone();
        let Ok(iat) = jiff::Timestamp::from_second(auth.issued_at()) else {
            return unavailable();
        };
        let session = self.denylist.register_session(
            actor,
            iat,
            auth.token_id(),
            auth.token_family(),
            Arc::new(move || close.cancel()),
        );
        if self
            .denylist
            .is_revoked(actor, auth.token_id(), auth.token_family(), iat)
        {
            return ctx.error(NotesError::NotFound);
        }

        for before_stat in [true, false] {
            let current = tokio::select! {
                biased;
                _=token.cancelled()=>return ctx.error(NotesError::NotFound),
                result=ctx.authorize(&parts, !before_stat)=>result,
            };
            match current {
                Ok(fresh) if fresh == descriptor => {}
                Ok(_) => return ctx.error(NotesError::NotFound),
                Err(e) => return ctx.failure(&e),
            }
            if before_stat {
                let size = tokio::select! {
                    biased;
                    _=token.cancelled()=>return ctx.error(NotesError::NotFound),
                    result=self.store.stat_size(&descriptor.sha256)=>result,
                };
                if !matches!(size,Ok(Some(size)) if size==descriptor.size) {
                    return unavailable();
                }
            }
        }
        let mut response = setjoin_http_wire::response::json_response(
            String::new(),
            StatusCode::OK,
            ctx.request.identity.proto,
            ctx.id,
        );
        let encoded: String =
            url::form_urlencoded::byte_serialize(descriptor.filename.as_bytes()).collect();
        let Ok(name) = HeaderValue::from_str(&format!(
            "attachment; filename=\"download\"; filename*=UTF-8''{}",
            encoded.replace('+', "%20")
        )) else {
            return unavailable();
        };
        response.headers_mut().insert("content-disposition", name);
        response.headers_mut().insert(
            "content-type",
            HeaderValue::from_static("application/octet-stream"),
        );
        response.headers_mut().insert(
            "x-content-type-options",
            HeaderValue::from_static("nosniff"),
        );
        response.headers_mut().insert(
            "content-security-policy",
            HeaderValue::from_static("default-src 'none'; sandbox"),
        );
        response
            .headers_mut()
            .insert("referrer-policy", HeaderValue::from_static("no-referrer"));
        // Dropping the registration cancels the token. Keep it alive until
        // we distinguish revocation from a range preparation failure.
        let guard = Arc::new(guard);
        match setjoin_blobs::content::serve_live_ranges(
            req,
            response,
            self.store.clone(),
            &descriptor.sha256,
            descriptor.size,
            token.clone(),
            (Arc::clone(&guard), session),
        )
        .await
        {
            _ if token.is_cancelled() => ctx.error(NotesError::NotFound),
            Ok(response) => response,
            Err(_) => unavailable(),
        }
    }

    pub(super) async fn upload(
        &self,
        ctx: &TransferContext<'_>,
        request: Request<Body>,
        create: bool,
        mutation: Mutation<'_>,
    ) -> Response<Body> {
        let target = decoded_segments(request.uri().path())[if create { 4 } else { 3 }].clone();
        if let Err(e) = sharing::upload_allowed(ctx.factory, ctx.user, &target, create).await {
            return ctx.failure(&e);
        }
        let (metadata, facts, paths) = match spool(request, create).await {
            Ok(files) => files,
            Err(error) => return ctx.error(error),
        };
        let upload = match Upload::new(&target, metadata, &facts) {
            Ok(value) => value,
            Err(e) => return ctx.error(e),
        };
        let status = if create { 201 } else { 200 };
        match upload
            .replay(ctx.factory, ctx.user, mutation.operation)
            .await
        {
            Ok(Some(value)) => {
                return json_response(status, &value, ctx.request, ctx.id.to_owned())
            }
            Ok(None) => {}
            Err(e) => return ctx.failure(&e),
        }
        let db = crate::blobs::GatewayBlobStore {
            worker_exec: &self.worker,
            factory: ctx.factory,
            user: ctx.user.clone(),
        };
        for (file, path) in facts.iter().zip(paths.iter()) {
            let staged = Spool {
                path,
                hash: &file.sha256,
                size: file.size_bytes as i64,
                content_type: &file.content_type,
            };
            match publish_spool(&db, self.store.as_ref(), staged).await {
                Ok(()) => {}
                Err(PublicationError::Quota) => {
                    return notes_problem(
                        413,
                        "storage quota exceeded",
                        "notes_quota_exceeded",
                        ctx.path,
                        ctx.request,
                        ctx.id.to_owned(),
                        None,
                    )
                }
                Err(PublicationError::Unknown) => {
                    return notes_problem(
                        503,
                        "upload outcome unknown",
                        "notes_outcome_unknown",
                        ctx.path,
                        ctx.request,
                        ctx.id.to_owned(),
                        None,
                    )
                }
                Err(PublicationError::Unavailable) => {
                    return ctx.error(NotesError::BlobUnavailable)
                }
            }
            if !matches!(self.store.stat_size(&file.sha256).await,Ok(Some(size)) if size==file.size_bytes)
            {
                return ctx.error(NotesError::BlobUnavailable);
            }
        }
        let outcome = upload.publish(ctx.factory, ctx.user, &mutation).await;
        committed_json(outcome, status, ctx.path, ctx.request, ctx.id.to_owned())
    }
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct NewPage {
    title: String,
    content: Value,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
struct ExistingPage {
    base_revision: i64,
}

fn metadata(data: &[u8], create: bool) -> Result<UploadTarget, NotesError> {
    use setjoin_http_wire::input::parse_json;
    if create {
        let Object(NewPage { title, content }) =
            parse_json(data).map_err(|_| NotesError::InvalidRequest)?;
        Ok(UploadTarget::Section { title, content })
    } else {
        let Object(ExistingPage { base_revision }) =
            parse_json(data).map_err(|_| NotesError::InvalidRequest)?;
        Ok(UploadTarget::Page {
            revision: base_revision,
        })
    }
}

fn malformed(error: multer::Error) -> NotesError {
    match error {
        multer::Error::FieldSizeExceeded { .. } | multer::Error::StreamSizeExceeded { .. } => {
            NotesError::DocumentTooLarge
        }
        _ => NotesError::InvalidRequest,
    }
}

async fn spool(
    request: Request<Body>,
    create: bool,
) -> Result<(UploadTarget, Vec<FileFacts>, Vec<TempPath>), NotesError> {
    use NotesError::{BlobUnavailable, DocumentTooLarge, InvalidRequest};
    let header = request
        .headers()
        .get("content-type")
        .and_then(|v| v.to_str().ok())
        .ok_or(InvalidRequest)?;
    let boundary = multer::parse_boundary(header).map_err(|_| InvalidRequest)?;
    if boundary.is_empty() || boundary.len() > 70 {
        return Err(InvalidRequest);
    }
    // Limit encoded framing independently from the actual aggregate file bytes.
    let limits = multer::SizeLimit::new()
        .whole_stream(UPLOAD_BYTES_MAX + BODY_LIMIT as u64 + 65536)
        .per_field(UPLOAD_BYTES_MAX)
        .for_field("metadata", BODY_LIMIT as u64);
    let constraints = multer::Constraints::new()
        .size_limit(limits)
        .allowed_fields(vec!["metadata", "files"]);
    // Multer 3.1 can poll twice before rechecking the opening boundary.
    // Yield after each frame (including the last, before EOF) so it cannot
    // consume the opening delimiter and EOF together on that second poll.
    // This also keeps a continuously ready socket from filling its buffer.
    use futures_util::StreamExt;
    let body = request.into_body().into_data_stream();
    let stream = futures_util::stream::unfold((body, false), |(mut body, pause)| async move {
        if pause {
            tokio::task::yield_now().await;
        }
        let frame = body.next().await?;
        Some((frame, (body, true)))
    });
    let mut fields = multer::Multipart::with_constraints(stream, boundary, constraints);
    let mut document = None;
    let mut facts = Vec::new();
    let mut paths = Vec::new();
    let mut remaining = UPLOAD_BYTES_MAX;
    while let Some(mut field) = fields.next_field().await.map_err(malformed)? {
        match field.name() {
            Some("metadata") if document.is_none() => {
                document = Some(metadata(&field.bytes().await.map_err(malformed)?, create)?);
            }
            Some("files") => {
                if facts.len() >= FILES_MAX {
                    return Err(DocumentTooLarge);
                }
                let filename = field.file_name().ok_or(InvalidRequest)?.to_owned();
                if !setjoin_notes::canonical::valid_filename(&filename) {
                    return Err(InvalidRequest);
                }
                let content_type = field
                    .content_type()
                    .map(ToString::to_string)
                    .unwrap_or_else(|| "application/octet-stream".into());
                let (file, path) = tempfile::NamedTempFile::new()
                    .map_err(|_| BlobUnavailable)?
                    .into_parts();
                let mut file = tokio::fs::File::from_std(file);
                let mut digest = Sha256::new();
                let mut size_bytes = 0;
                while let Some(chunk) = field.chunk().await.map_err(malformed)? {
                    let len = chunk.len() as u64;
                    remaining = remaining.checked_sub(len).ok_or(DocumentTooLarge)?;
                    size_bytes += len;
                    digest.update(&chunk);
                    file.write_all(&chunk).await.map_err(|_| BlobUnavailable)?;
                }
                if size_bytes == 0 {
                    return Err(InvalidRequest);
                }
                file.flush().await.map_err(|_| BlobUnavailable)?;
                paths.push(path);
                facts.push(FileFacts {
                    filename,
                    content_type,
                    size_bytes,
                    sha256: format!("{:x}", digest.finalize()),
                });
            }
            _ => return Err(InvalidRequest),
        }
    }
    if facts.is_empty() {
        return Err(InvalidRequest);
    }
    Ok((document.ok_or(InvalidRequest)?, facts, paths))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn form(metadata: &str, count: usize) -> Request<Body> {
        let mut form = format!(
            "--x\r\nContent-Disposition: form-data; name=\"metadata\"\r\n\r\n{metadata}\r\n"
        );
        for _ in 0..count {
            form.push_str("--x\r\nContent-Disposition: form-data; name=\"files\"; filename=\"a.txt\"\r\nContent-Type: text/plain\r\n\r\nabc\r\n");
        }
        form.push_str("--x--\r\n");
        Request::builder()
            .header("content-type", "multipart/form-data; boundary=x")
            .body(
                http_body_util::Full::new(bytes::Bytes::from(form))
                    .map_err(|never| match never {})
                    .boxed(),
            )
            .expect("request")
    }

    #[tokio::test]
    async fn multipart_split_boundary_and_truncated_body() {
        let (parts, body) = form(r#"{"baseRevision":5}"#, 1).into_parts();
        let data = body.collect().await.expect("fixture").to_bytes();
        let chunks = [data.slice(..1), data.slice(1..)];
        let frames = chunks
            .into_iter()
            .map(|chunk| Ok(hyper::body::Frame::data(chunk)));
        let split = http_body_util::StreamBody::new(futures_util::stream::iter(frames)).boxed();
        let (_, files, _) = spool(Request::from_parts(parts.clone(), split), false)
            .await
            .expect("split opening boundary");
        assert_eq!(files[0].size_bytes, 3);

        let truncated = http_body_util::Full::new(data.slice(..data.len() - b"--x--\r\n".len()))
            .map_err(|never| match never {})
            .boxed();
        assert!(matches!(
            spool(Request::from_parts(parts, truncated), false).await,
            Err(NotesError::InvalidRequest)
        ));
    }

    #[tokio::test]
    async fn multipart_counts_bytes_hashes_files_and_forbids_supplied_digests() {
        let raw = r#"{"baseRevision":5}"#;
        let (target, files, paths) = spool(form(raw, 1), false).await.expect("spool");
        assert!(matches!(target, UploadTarget::Page { revision: 5 }));
        assert_eq!(files[0].size_bytes, 3);
        assert_eq!(
            files[0].sha256,
            "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"
        );
        let path = paths[0].to_path_buf();
        assert!(path.is_file());
        drop(paths);
        assert!(!path.exists());
        assert!(matches!(
            spool(form(raw, 9), false).await,
            Err(NotesError::DocumentTooLarge)
        ));
        assert!(spool(form(raw, 0), false).await.is_err());
        assert!(
            spool(form(r#"{"baseRevision":5,"sha256":"bad"}"#, 1), false)
                .await
                .is_err()
        );
        assert!(spool(form(raw, 1), true).await.is_err());
    }
}
