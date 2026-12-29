//! PdfSet Phase A HTTP boundary (#1533). The host supplies a fresh
//! Drive read grant and the isolated runner. Only Drive can publish a new copy.
#![forbid(unsafe_code)]

use std::future::Future;
use std::sync::Arc;
use std::time::Duration;

use bytes::Bytes;
use hyper::body::Body;
use hyper::header::{
    HeaderValue, ALLOW, CACHE_CONTROL, CONTENT_ENCODING, CONTENT_TYPE, X_CONTENT_TYPE_OPTIONS,
};
use hyper::{Method, Request, Response, StatusCode};
use serde::Deserialize;
use setjoin_authz::pdf_envelope_key::{SignedPdf, MAX_ENVELOPE_PAYLOAD_BYTES};
#[cfg(not(test))]
use setjoin_authz::principals::UserPrincipal;
use setjoin_contracts::ids::{ActorId, Digest, Generation};
use setjoin_contracts::json::{parse_json, Object};
use setjoin_drive::pdf_envelope::{Protection, VersionScope};
use setjoin_http_wire::input::read_body;
use setjoin_mime::pdf::{inspect_pdf_package, PdfAdmissionLimits, PdfAdmissionOutcome};
use setjoin_office::pdf_wasm_viewport::{CopyAudit, MAX_TIMEOUT_MS};
use setjoin_office::pdfset_envelope_redaction_guard::{Access, StructuralAudit, Target};
use sha2::{Digest as _, Sha256};
use tokio::time::Instant;
use tokio_util::sync::CancellationToken;

// Authz seals UserPrincipal and requires a live database to mint one.
#[cfg(test)]
use tests::TestPrincipal as UserPrincipal;

const MAX_COMMAND_BYTES: usize = 4096;
const MAX_TILE_EDGE: u32 = 4096;
const MAX_PAGES: u32 = 10_000;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Error {
    Disabled,
    Forbidden,
    MethodNotAllowed,
    InvalidRequest,
    TooLarge,
    Rejected,
    ReadOnly,
    AuditRequired,
    SidecarFailed,
    Cancelled,
    Timeout,
}

impl Error {
    pub fn status(self) -> StatusCode {
        match self {
            Self::Disabled => StatusCode::SERVICE_UNAVAILABLE,
            Self::Forbidden | Self::ReadOnly => StatusCode::FORBIDDEN,
            Self::MethodNotAllowed => StatusCode::METHOD_NOT_ALLOWED,
            Self::InvalidRequest => StatusCode::BAD_REQUEST,
            Self::TooLarge => StatusCode::PAYLOAD_TOO_LARGE,
            Self::Rejected | Self::AuditRequired => StatusCode::UNPROCESSABLE_ENTITY,
            Self::SidecarFailed => StatusCode::BAD_GATEWAY,
            Self::Cancelled => StatusCode::REQUEST_TIMEOUT,
            Self::Timeout => StatusCode::GATEWAY_TIMEOUT,
        }
    }

    pub fn into_response(self) -> Response<Bytes> {
        let mut response = Response::new(Bytes::new());
        *response.status_mut() = self.status();
        if self == Self::MethodNotAllowed {
            response
                .headers_mut()
                .insert(ALLOW, HeaderValue::from_static("POST"));
        }
        response
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Binding {
    pub scope: VersionScope,
    pub actor: ActorId,
    pub generation: Generation,
    pub sha256: Digest,
    pub protection: Protection,
}

/// Only classify a source as unsigned after a trusted signature check.
/// Open envelopes via Drive's EnvelopeSlot with current AuthorizedVersion.
/// The zeroizing plaintext stays borrowed and is always read-only.
#[derive(Clone)]
pub enum Source {
    Unsigned(Bytes),
    Signed(Bytes),
    Envelope(Arc<SignedPdf>),
}

impl Source {
    fn bytes(&self) -> &[u8] {
        match self {
            Self::Unsigned(bytes) | Self::Signed(bytes) => bytes,
            Self::Envelope(pdf) => pdf.as_ref().as_ref(),
        }
    }
}

/// Keep both fields private so neither the verified bytes nor their source
/// can be substituted between structural verification and the HTTP audit.
pub struct ProposedCopy {
    source: Binding,
    bytes: Bytes,
}

impl ProposedCopy {
    /// Stage on a blocking worker with fresh access, the trusted burn plan and
    /// complete server observations from reopening the unsigned candidate.
    pub fn verify(
        access: Access,
        document: &Document,
        targets: &[Target<'_>],
        bytes: Bytes,
        audit: &StructuralAudit<'_>,
    ) -> Result<Self, Error> {
        let source = document.binding;
        let drive = audit.binding.scope.drive;
        if !document.can_create_copy
            || audit.binding.actor != source.actor
            || audit.binding.user_generation != source.generation
            || drive.tenant_id != source.scope.tenant_id
            || drive.space_id != source.scope.space_id
            || drive.object_id != source.scope.file_id
            || drive.version_id != source.scope.version_id
            || audit.source_sha256 != source.sha256
        {
            return Err(Error::Forbidden);
        }
        let Source::Unsigned(original) = &document.source else {
            return Err(Error::ReadOnly);
        };
        // The guard also checks the mailbox/company grant, a single full
        // rewrite, exact burns and probe removal across all three channels.
        access
            .verify_redacted_copy(original, targets, &bytes, Some(audit))
            .map_err(|_| Error::AuditRequired)?;
        Ok(Self { source, bytes })
    }
}

/// A fresh server snapshot for this actor and version.
pub struct Document {
    pub binding: Binding,
    pub source: Source,
    pub page_count: u32,
    pub can_create_copy: bool,
    pub proposed_copy: Option<ProposedCopy>,
}

#[derive(Clone, Copy, Debug, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct Tile {
    pub page: u32,
    pub dpi: u32,
    pub width: u32,
    pub height: u32,
}

impl Tile {
    fn rgba_len(self, pages: u32) -> Result<usize, Error> {
        if !(1..=pages.min(MAX_PAGES)).contains(&self.page)
            || !(36..=600).contains(&self.dpi)
            || !(1..=MAX_TILE_EDGE).contains(&self.width)
            || !(1..=MAX_TILE_EDGE).contains(&self.height)
        {
            return Err(Error::InvalidRequest);
        }
        // Each edge is at most 4096, so RGBA8 fits the 64 MiB payload cap.
        Ok((self.width * self.height * 4) as usize)
    }
}

/// One network-free workspace per invocation. Stage input.pdf read-only.
/// Use only the operator-pinned pdfcraft-cli executable and these argv entries.
/// Enforce the tile budget during rendering and return canonical RGBA8 pixels.
pub struct Invocation<'a> {
    pub input: &'a [u8],
    pub argv: Vec<String>,
    pub deadline: Instant,
}

pub struct Raster {
    pub width: u32,
    pub height: u32,
    pub rgba: Bytes,
}

/// Dropping either future must terminate and reap its private worker.
/// Bound stdout to 64 KiB. Only a complete, successful audit may return Some.
/// The legacy faux-count-only response is insufficient.
pub trait Sidecar {
    fn render(
        &self,
        job: Invocation<'_>,
        tile: Tile,
    ) -> impl Future<Output = Option<Raster>> + Send;

    fn audit(&self, job: Invocation<'_>) -> impl Future<Output = Option<CopyAudit>> + Send;
}

/// No save has occurred. Recheck the binding and live copy grant at commit.
/// Never replace or delete the source, including when its protections clear.
pub struct AuditedCopy {
    binding: Binding,
    bytes: Bytes,
    sha256: Digest,
}

impl AuditedCopy {
    pub fn into_parts(self) -> (Binding, Bytes, Digest) {
        (self.binding, self.bytes, self.sha256)
    }
}

pub enum Output {
    Tile(Response<Bytes>),
    CreateCopy(AuditedCopy),
}

#[derive(Deserialize)]
#[serde(tag = "op", rename_all = "snake_case", deny_unknown_fields)]
enum Command {
    Render(Tile),
    SaveRedactedCopy { copy_sha256: String },
}

#[derive(Clone, Copy)]
struct Member {
    tenant: i64,
    actor: ActorId,
    generation: Generation,
}

#[derive(Default)]
pub struct PdfSetAdapter {
    pub enabled: bool,
    member: Option<Member>,
}

impl PdfSetAdapter {
    pub fn new(enabled: bool, user: &UserPrincipal) -> Self {
        let member = user
            .domain_id()
            .filter(|&id| {
                id > 0
                    && !user.is_guest()
                    && user.impersonator().is_none()
                    && user.agent_grant_id().is_none()
                    && user.has_entitlement("pdf")
            })
            .map(|tenant| Member {
                tenant,
                actor: user.user(),
                generation: user.generation(),
            });
        Self { enabled, member }
    }

    /// Check the direct, entitled member before requesting any Drive bytes.
    pub fn tenant_id(&self) -> Result<i64, Error> {
        if !self.enabled {
            return Err(Error::Disabled);
        }
        self.member
            .map(|member| member.tenant)
            .ok_or(Error::Forbidden)
    }

    /// POST /pdfset/{space}/{node}/{version}. Retire the request on revocation.
    /// A single deadline covers reading the body, admission and sidecar work.
    pub async fn handle(
        &self,
        request: Request<impl Body<Data = Bytes> + Unpin>,
        document: &Document,
        runner: &impl Sidecar,
        cancel: &CancellationToken,
    ) -> Result<Output, Error> {
        if !self.enabled {
            return Err(Error::Disabled);
        }
        let deadline = Instant::now() + Duration::from_millis(u64::from(MAX_TIMEOUT_MS));
        let result = tokio::select! {
            biased;
            _ = cancel.cancelled() => return Err(Error::Cancelled),
            _ = tokio::time::sleep_until(deadline) => return Err(Error::Timeout),
            result = self.dispatch(request, document, runner, deadline) => result,
        };
        // A synchronous final poll may itself have crossed the deadline.
        if cancel.is_cancelled() {
            return Err(Error::Cancelled);
        }
        if Instant::now() >= deadline {
            return Err(Error::Timeout);
        }
        result
    }

    async fn dispatch(
        &self,
        mut request: Request<impl Body<Data = Bytes> + Unpin>,
        doc: &Document,
        runner: &impl Sidecar,
        deadline: Instant,
    ) -> Result<Output, Error> {
        let member = self.member.ok_or(Error::Forbidden)?;
        let binding = doc.binding;
        let scope = binding.scope;
        let path = format!(
            "/pdfset/{}/{}/{}",
            scope.space_id.get(),
            scope.file_id.get(),
            scope.version_id.get()
        );
        if member.tenant != scope.tenant_id
            || member.actor != binding.actor
            || member.generation != binding.generation
            || request.uri().path() != path
        {
            return Err(Error::Forbidden);
        }
        if request.method() != Method::POST {
            return Err(Error::MethodNotAllowed);
        }
        let mut types = request.headers().get_all(CONTENT_TYPE).iter();
        if request.uri().query().is_some()
            || request.headers().contains_key(CONTENT_ENCODING)
            || !types
                .next()
                .is_some_and(|v| v.as_bytes().eq_ignore_ascii_case(b"application/json"))
            || types.next().is_some()
        {
            return Err(Error::InvalidRequest);
        }
        let body = read_body(&mut request, MAX_COMMAND_BYTES)
            .await
            .map_err(|code| {
                if code == 413 {
                    Error::TooLarge
                } else {
                    Error::InvalidRequest
                }
            })?;
        let Object(command) =
            parse_json::<Object<Command>>(&body).map_err(|_| Error::InvalidRequest)?;
        match command {
            Command::Render(tile) => {
                let size = tile.rgba_len(doc.page_count)?;
                preflight(doc.source.clone(), binding.sha256, false).await?;
                let job = Invocation {
                    input: doc.source.bytes(),
                    argv: vec![
                        "render".into(),
                        "input.pdf".into(),
                        "--page".into(),
                        tile.page.to_string(),
                        "--dpi".into(),
                        tile.dpi.to_string(),
                        "--out".into(),
                        "tile.png".into(),
                    ],
                    deadline,
                };
                let raster = runner
                    .render(job, tile)
                    .await
                    .filter(|image| {
                        image.width == tile.width
                            && image.height == tile.height
                            && image.rgba.len() == size
                    })
                    .ok_or(Error::SidecarFailed)?;
                let mut response = Response::new(raster.rgba);
                let headers = response.headers_mut();
                headers.insert(CACHE_CONTROL, HeaderValue::from_static("private, no-store"));
                headers.insert(
                    CONTENT_TYPE,
                    HeaderValue::from_static("application/octet-stream"),
                );
                headers.insert(X_CONTENT_TYPE_OPTIONS, HeaderValue::from_static("nosniff"));
                Ok(Output::Tile(response))
            }
            Command::SaveRedactedCopy { copy_sha256 } => {
                if !doc.can_create_copy {
                    return Err(Error::Forbidden);
                }
                let sha256 = Digest::from_hex(&copy_sha256).map_err(|_| Error::InvalidRequest)?;
                preflight(doc.source.clone(), binding.sha256, true).await?;
                let candidate = doc.proposed_copy.as_ref().ok_or(Error::AuditRequired)?;
                if candidate.source != binding {
                    return Err(Error::Forbidden);
                }
                let bytes = candidate.bytes.clone();
                preflight(Source::Unsigned(bytes.clone()), sha256, true).await?;
                if sha256 == binding.sha256 {
                    return Err(Error::AuditRequired);
                }
                let job = Invocation {
                    input: &bytes,
                    argv: vec!["audit".into(), "input.pdf".into()],
                    deadline,
                };
                let evidence = runner.audit(job).await.ok_or(Error::AuditRequired)?;
                if !evidence.true_burn
                    || evidence.copy_sha256 != sha256
                    || evidence.audit.faux_redaction_count != 0
                    || evidence.recoverable_text_count != 0
                {
                    return Err(Error::AuditRequired);
                }
                Ok(Output::CreateCopy(AuditedCopy {
                    binding,
                    bytes,
                    sha256,
                }))
            }
        }
    }
}

// MIME P01 covers active content and object streams. Also catch signature
// dictionaries in otherwise editable bytes, including escaped PDF names.
// A marker can only downgrade admission. Its absence cannot clear Signed.
fn signature_marker(bytes: &[u8]) -> bool {
    bytes.split(|&b| b == b'/').skip(1).any(|tail| {
        let mut raw = tail.iter().copied();
        let mut name = [0; 12];
        let mut len = 0;
        while let Some(b) = raw.next() {
            if matches!(b, 0 | b'\t' | b'\n' | 12 | b'\r' | b' ') || b"()<>[]{}%".contains(&b) {
                break;
            }
            let byte = if b == b'#' {
                let mut digit = || char::from(raw.next()?).to_digit(16);
                let (Some(hi), Some(lo)) = (digit(), digit()) else {
                    return false;
                };
                (hi * 16 + lo) as u8
            } else {
                b
            };
            if byte == 0 {
                break;
            }
            let Some(slot) = name.get_mut(len) else {
                return false;
            };
            *slot = byte;
            len += 1;
        }
        matches!(
            &name[..len],
            b"Sig" | b"ByteRange" | b"DocTimeStamp" | b"DocMDP"
        )
    })
}

async fn preflight(source: Source, expected: Digest, editing: bool) -> Result<(), Error> {
    if source.bytes().len() > MAX_ENVELOPE_PAYLOAD_BYTES {
        return Err(Error::TooLarge);
    }
    // Keep the bounded scans off the HTTP executor. This worker has no
    // authority to launch the CLI or publish anything after cancellation.
    tokio::task::spawn_blocking(move || {
        let bytes = source.bytes();
        let outcome = inspect_pdf_package(bytes, PdfAdmissionLimits::default()).outcome;
        if matches!(outcome, PdfAdmissionOutcome::Rejected(_)) {
            return Err(Error::Rejected);
        }
        if Digest(Sha256::digest(bytes).into()) != expected {
            return Err(Error::Forbidden);
        }
        if editing
            && (!matches!(outcome, PdfAdmissionOutcome::SafeEditable)
                || !matches!(source, Source::Unsigned(_))
                || signature_marker(bytes))
        {
            return Err(Error::ReadOnly);
        }
        Ok(())
    })
    .await
    .map_err(|_| Error::SidecarFailed)?
}

#[cfg(test)]
mod tests {
    use super::*;
    use http_body_util::Full;
    use setjoin_authz::pdf_envelope_key::PdfEnvelopeKey;
    use setjoin_conformance::harness::BoxError;
    use setjoin_contracts::ids::{NodeId, SpaceId, VersionId};
    use setjoin_office::pdf_sidecar::PdfAuditResponse;
    use std::sync::atomic::{AtomicUsize, Ordering};

    const PATH: &str = "/pdfset/2/3/4";
    const RENDER: &str = r#"{"op":"render","page":2,"dpi":96,"width":2,"height":1}"#;
    const PDF: &[u8] = b"%PDF-1.7\noriginal\n%%EOF";
    const COPY: &[u8] = b"%PDF-1.7\nburned\n%%EOF";

    fn digest(bytes: &[u8]) -> Digest {
        Digest(Sha256::digest(bytes).into())
    }

    #[derive(Clone, Copy, Debug)]
    pub struct TestPrincipal {
        actor: ActorId,
        guest: bool,
        pdf: bool,
        impersonator: Option<ActorId>,
        agent_grant_id: Option<&'static str>,
    }

    impl TestPrincipal {
        fn member() -> Result<Self, Error> {
            Ok(Self {
                actor: ActorId::new(5).map_err(|_| Error::Forbidden)?,
                guest: false,
                pdf: true,
                impersonator: None,
                agent_grant_id: None,
            })
        }

        pub fn domain_id(&self) -> Option<i64> {
            Some(1)
        }

        pub fn user(&self) -> ActorId {
            self.actor
        }

        pub fn generation(&self) -> Generation {
            Generation(6)
        }

        pub fn is_guest(&self) -> bool {
            self.guest
        }

        pub fn has_entitlement(&self, app: &str) -> bool {
            self.pdf && app == "pdf"
        }

        pub fn impersonator(&self) -> Option<ActorId> {
            self.impersonator
        }

        pub fn agent_grant_id(&self) -> Option<&str> {
            self.agent_grant_id
        }
    }

    fn fixture() -> Result<(PdfSetAdapter, Document), Error> {
        let adapter = PdfSetAdapter::new(true, &TestPrincipal::member()?);
        let binding = Binding {
            scope: VersionScope {
                tenant_id: 1,
                space_id: SpaceId::new(2).map_err(|_| Error::Forbidden)?,
                file_id: NodeId::new(3).map_err(|_| Error::Forbidden)?,
                version_id: VersionId::new(4).map_err(|_| Error::Forbidden)?,
            },
            actor: ActorId::new(5).map_err(|_| Error::Forbidden)?,
            generation: Generation(6),
            sha256: digest(PDF),
            protection: Protection {
                delete_protected: true,
                legal_hold: true,
                worm: true,
            },
        };
        let doc = Document {
            binding,
            source: Source::Unsigned(Bytes::from_static(PDF)),
            page_count: 2,
            can_create_copy: true,
            proposed_copy: Some(ProposedCopy {
                source: binding,
                bytes: Bytes::from_static(COPY),
            }),
        };
        Ok((adapter, doc))
    }

    fn post(body: impl Into<Bytes>) -> Request<Full<Bytes>> {
        let mut request = Request::new(Full::new(body.into()));
        *request.method_mut() = Method::POST;
        *request.uri_mut() = hyper::Uri::from_static(PATH);
        request
            .headers_mut()
            .insert(CONTENT_TYPE, HeaderValue::from_static("application/json"));
        request
    }

    fn save() -> Request<Full<Bytes>> {
        post(format!(
            r#"{{"op":"save_redacted_copy","copy_sha256":"{:x}"}}"#,
            Sha256::digest(COPY)
        ))
    }

    fn clean() -> CopyAudit {
        CopyAudit {
            copy_sha256: digest(COPY),
            true_burn: true,
            audit: PdfAuditResponse {
                faux_redaction_count: 0,
            },
            recoverable_text_count: 0,
        }
    }

    #[derive(Default)]
    struct Runner {
        calls: AtomicUsize,
        evidence: Option<fn() -> CopyAudit>,
        render_input: Option<&'static [u8]>,
        cancel: Option<CancellationToken>,
        hang: bool,
        truncated: bool,
    }

    impl Sidecar for Runner {
        async fn render(&self, job: Invocation<'_>, tile: Tile) -> Option<Raster> {
            self.calls.fetch_add(1, Ordering::Relaxed);
            if let Some(bytes) = self.render_input {
                assert_eq!(job.input, bytes);
            }
            assert_eq!(
                job.argv,
                [
                    "render",
                    "input.pdf",
                    "--page",
                    "2",
                    "--dpi",
                    "96",
                    "--out",
                    "tile.png"
                ]
            );
            assert!(job.deadline > Instant::now());
            if let Some(token) = &self.cancel {
                token.cancel();
                return std::future::pending().await;
            }
            if self.hang {
                return std::future::pending().await;
            }
            Some(Raster {
                width: tile.width,
                height: tile.height,
                rgba: Bytes::from(vec![0; if self.truncated { 7 } else { 8 }]),
            })
        }

        async fn audit(&self, job: Invocation<'_>) -> Option<CopyAudit> {
            self.calls.fetch_add(1, Ordering::Relaxed);
            assert_eq!(job.argv, ["audit", "input.pdf"]);
            assert_eq!(job.input, COPY);
            self.evidence.map(|make| make())
        }
    }

    #[tokio::test]
    async fn off_precedes_auth_and_all_input() -> Result<(), Error> {
        let (_, doc) = fixture()?;
        let runner = Runner::default();
        assert_eq!(PdfSetAdapter::default().tenant_id(), Err(Error::Disabled));
        let result = PdfSetAdapter::default()
            .handle(post("bad"), &doc, &runner, &CancellationToken::new())
            .await;
        assert_eq!(result.err(), Some(Error::Disabled));
        assert_eq!(Error::Disabled.status(), StatusCode::SERVICE_UNAVAILABLE);
        assert_eq!(runner.calls.load(Ordering::Relaxed), 0);
        Ok(())
    }

    #[tokio::test]
    async fn new_rejects_guests_unentitled_members_agents_and_impersonators() -> Result<(), Error> {
        let (_, doc) = fixture()?;
        let member = TestPrincipal::member()?;
        let runner = Runner::default();
        let token = CancellationToken::new();
        for user in [
            TestPrincipal {
                guest: true,
                ..member
            },
            TestPrincipal {
                pdf: false,
                ..member
            },
            TestPrincipal {
                agent_grant_id: Some("grant"),
                ..member
            },
            TestPrincipal {
                impersonator: Some(ActorId::new(7).map_err(|_| Error::Forbidden)?),
                ..member
            },
        ] {
            let adapter = PdfSetAdapter::new(true, &user);
            assert_eq!(adapter.tenant_id(), Err(Error::Forbidden));
            assert_eq!(
                adapter
                    .handle(post(RENDER), &doc, &runner, &token)
                    .await
                    .err(),
                Some(Error::Forbidden),
                "{user:?}"
            );
        }
        assert_eq!(runner.calls.load(Ordering::Relaxed), 0);
        Ok(())
    }

    #[tokio::test]
    async fn direct_pdf_member_receives_private_nosniff_tile() -> Result<(), Error> {
        let (adapter, doc) = fixture()?;
        assert_eq!(adapter.tenant_id(), Ok(doc.binding.scope.tenant_id));
        let runner = Runner::default();
        let token = CancellationToken::new();
        let output = adapter.handle(post(RENDER), &doc, &runner, &token).await?;
        let Output::Tile(response) = output else {
            return Err(Error::SidecarFailed);
        };
        assert_eq!(response.status(), StatusCode::OK);
        assert_eq!(response.headers()[CONTENT_TYPE], "application/octet-stream");
        assert_eq!(response.headers()[CACHE_CONTROL], "private, no-store");
        assert_eq!(response.headers()[X_CONTENT_TYPE_OPTIONS], "nosniff");
        assert_eq!(runner.calls.load(Ordering::Relaxed), 1);
        Ok(())
    }

    #[tokio::test]
    async fn odd_tile_retry_after_a_blank_page_and_shape_mismatch() -> Result<(), Error> {
        struct Pages {
            calls: AtomicUsize,
            marked: Bytes,
            blank: Bytes,
        }

        impl Sidecar for Pages {
            async fn render(&self, job: Invocation<'_>, tile: Tile) -> Option<Raster> {
                self.calls.fetch_add(1, Ordering::Relaxed);
                assert_eq!(job.input, PDF);
                assert_eq!(job.argv[3], tile.page.to_string());
                let rgba = match tile.page {
                    1 => self.marked.clone(),
                    2 => self.blank.clone(),
                    _ => return None,
                };
                Some(Raster {
                    width: 3,
                    height: 5,
                    rgba,
                })
            }

            async fn audit(&self, _: Invocation<'_>) -> Option<CopyAudit> {
                None
            }
        }

        const FIRST: &str = r#"{"op":"render","page":1,"dpi":96,"width":3,"height":5}"#;
        const BLANK: &str = r#"{"op":"render","page":2,"dpi":96,"width":3,"height":5}"#;
        const SWAPPED: &str = r#"{"op":"render","page":1,"dpi":96,"width":5,"height":3}"#;
        let (adapter, doc) = fixture()?;
        let token = CancellationToken::new();
        let mut marked = [255; 60];
        marked[56..].copy_from_slice(&[17, 34, 51, 128]);
        let runner = Pages {
            calls: AtomicUsize::new(0),
            marked: Bytes::copy_from_slice(&marked),
            blank: Bytes::from_static(&[255; 60]),
        };

        // Phase A (#1533) requires the exact shape even for equal byte counts.
        let requests = [
            (FIRST, Some(&runner.marked)),
            (BLANK, Some(&runner.blank)),
            (SWAPPED, None),
            (FIRST, Some(&runner.marked)),
        ];
        for (body, expected) in requests {
            let result = adapter.handle(post(body), &doc, &runner, &token).await;
            let Some(pixels) = expected else {
                assert_eq!(result.err(), Some(Error::SidecarFailed));
                continue;
            };
            let Output::Tile(response) = result? else {
                return Err(Error::SidecarFailed);
            };
            assert_eq!(response.headers()[CACHE_CONTROL], "private, no-store");
            assert_eq!(response.body(), pixels);
        }
        assert_eq!(runner.calls.load(Ordering::Relaxed), requests.len());
        Ok(())
    }

    #[tokio::test]
    async fn non_post_methods_advertise_post_before_body_validation() -> Result<(), Error> {
        let (adapter, doc) = fixture()?;
        let runner = Runner::default();
        let token = CancellationToken::new();
        for method in [Method::GET, Method::HEAD, Method::PUT, Method::OPTIONS] {
            let mut request = Request::new(Full::new(Bytes::new()));
            *request.method_mut() = method;
            *request.uri_mut() = hyper::Uri::from_static(PATH);
            let Err(error) = adapter.handle(request, &doc, &runner, &token).await else {
                return Err(Error::MethodNotAllowed);
            };
            let response = error.into_response();
            assert_eq!(response.status(), StatusCode::METHOD_NOT_ALLOWED);
            assert_eq!(response.headers()[ALLOW], "POST");
        }
        assert_eq!(runner.calls.load(Ordering::Relaxed), 0);
        Ok(())
    }

    #[tokio::test]
    async fn exact_tenant_actor_generation_resource_and_bytes_required() -> Result<(), Error> {
        let (adapter, mut doc) = fixture()?;
        let runner = Runner::default();
        let token = CancellationToken::new();
        let binding = doc.binding;
        for different in [
            Binding {
                scope: VersionScope {
                    tenant_id: 7,
                    ..binding.scope
                },
                ..binding
            },
            Binding {
                actor: ActorId::new(7).map_err(|_| Error::Forbidden)?,
                ..binding
            },
            Binding {
                generation: Generation(7),
                ..binding
            },
            Binding {
                sha256: digest(COPY),
                ..binding
            },
        ] {
            doc.binding = different;
            assert_eq!(
                adapter
                    .handle(post(RENDER), &doc, &runner, &token)
                    .await
                    .err(),
                Some(Error::Forbidden)
            );
        }
        doc.binding = binding;
        for path in [
            "/pdfset/7/3/4",
            "/pdfset/2/7/4",
            "/pdfset/2/3/7",
            "/pdfset/2/../4",
            "/pdfset/2/%2e%2e/4",
        ] {
            let mut request = post(RENDER);
            *request.uri_mut() = hyper::Uri::from_static(path);
            assert_eq!(
                adapter.handle(request, &doc, &runner, &token).await.err(),
                Some(Error::Forbidden)
            );
        }
        doc.can_create_copy = false;
        assert_eq!(
            adapter.handle(save(), &doc, &runner, &token).await.err(),
            Some(Error::Forbidden)
        );
        assert_eq!(runner.calls.load(Ordering::Relaxed), 0);
        Ok(())
    }

    #[tokio::test]
    async fn p01_downgrades_allow_only_render_and_rejections_block_both() -> Result<(), Error> {
        let (adapter, mut doc) = fixture()?;
        let runner = Runner::default();
        let token = CancellationToken::new();
        for name in [
            "Sig",
            "S#69g",
            "ByteRange",
            "Encrypt",
            "JS",
            "JavaScript",
            "XFA",
            "ObjStm",
            "Obj#53tm",
        ] {
            let bytes = Bytes::from(format!("%PDF-1.7\n<< /{name} >>\n%%EOF"));
            doc.binding.sha256 = digest(&bytes);
            doc.source = Source::Unsigned(bytes);
            assert_eq!(
                adapter.handle(save(), &doc, &runner, &token).await.err(),
                Some(Error::ReadOnly)
            );
            assert!(matches!(
                adapter.handle(post(RENDER), &doc, &runner, &token).await?,
                Output::Tile(_)
            ));
        }
        let calls = runner.calls.load(Ordering::Relaxed);
        doc.source = Source::Unsigned(Bytes::from_static(b"%PDF-1.7\n/Sig"));
        for request in [post(RENDER), save()] {
            assert_eq!(
                adapter.handle(request, &doc, &runner, &token).await.err(),
                Some(Error::Rejected)
            );
        }
        assert_eq!(runner.calls.load(Ordering::Relaxed), calls);
        Ok(())
    }

    #[tokio::test]
    async fn signed_and_opened_envelope_stay_exact_without_markers() -> Result<(), Error> {
        let (adapter, mut doc) = fixture()?;
        let signed = b"%PDF-1.7\r\n\xff\x00\x01\n%%EOF\r\n";
        doc.binding.sha256 = digest(signed);
        let key = [0x31; 32];
        let handle =
            PdfEnvelopeKey::load(1, "key", &key, digest(&key).0).map_err(|_| Error::Forbidden)?;
        let frame = handle
            .seal(1, "key", "doc".into(), signed)
            .map_err(|_| Error::Forbidden)?;
        let opened = handle
            .open(1, "key", "doc".into(), &frame)
            .map_err(|_| Error::Forbidden)?;
        let runner = Runner {
            render_input: Some(signed),
            ..Runner::default()
        };
        let token = CancellationToken::new();
        for source in [
            Source::Signed(Bytes::from_static(signed)),
            Source::Envelope(Arc::new(opened)),
        ] {
            doc.source = source;
            assert_eq!(
                adapter.handle(save(), &doc, &runner, &token).await.err(),
                Some(Error::ReadOnly)
            );
            adapter.handle(post(RENDER), &doc, &runner, &token).await?;
            assert_eq!(doc.source.bytes(), signed);
        }
        assert_eq!(runner.calls.load(Ordering::Relaxed), 2);
        Ok(())
    }

    #[tokio::test]
    async fn staging_requires_a_bound_full_rewrite() -> Result<(), BoxError> {
        use setjoin_conformance::{
            fixture as accounts,
            harness::{request_tx, Db},
        };
        use setjoin_office::{
            pdf_envelope_encryption::Scope as DriveScope,
            pdfset_envelope_redaction_guard::{Binding as AuditBinding, Grant, Scope, Signature},
        };

        let Some(db) = Db::for_case("pdfset.staging") else {
            return Ok(());
        };
        let factory = request_tx(db.app_dsn(), 2)?;
        let client = db.connect().await?;
        let account = accounts::account(&client, "pdfset").await?;
        let (user_id, tenant_id) = (account.user, account.domain);
        // Keep cleanup outside the task so failed assertions also release the fixture.
        let result = tokio::spawn(async move {
            let actor = ActorId::new(user_id).map_err(|_| "invalid test actor")?;
            let user = factory.mint_capability_user(actor, "", "").await?;
            let mailbox = factory
                .mint_capability_primary_mailbox(actor, "", "")
                .await?;
            let (_, mut doc) = fixture().map_err(|_| "invalid test document")?;
            doc.proposed_copy = None;
            doc.binding.scope.tenant_id = tenant_id;
            doc.binding.actor = actor;
            doc.binding.generation = user.generation();
            let scope = Scope {
                drive: DriveScope {
                    tenant_id,
                    space_id: doc.binding.scope.space_id,
                    object_id: doc.binding.scope.file_id,
                    version_id: doc.binding.scope.version_id,
                },
                mailbox_id: mailbox.mailbox(),
                company_id: 1,
            };
            let grant = Grant {
                binding: AuditBinding {
                    scope,
                    actor,
                    user_generation: user.generation(),
                    mailbox_generation: mailbox.generation(),
                },
                expires_at_secs: 101,
                source_sha256: digest(PDF),
                signature: Signature::Unsigned,
                can_wrap: false,
                can_create_copy: true,
            };
            let plan = [Target {
                object: 1,
                probe: b"original",
            }];
            let stage = |audit: &StructuralAudit<'_>| {
                let access = Access::authorize(&user, &mailbox, scope, Some(grant), 100)
                    .map_err(|_| Error::Forbidden)?;
                ProposedCopy::verify(access, &doc, &plan, Bytes::from_static(COPY), audit)
            };
            let mut audit = StructuralAudit {
                binding: grant.binding,
                source_sha256: grant.source_sha256,
                report: clean(),
                revision_count: 1,
                burned: &plan,
                extracted_text: "burned",
                decoded_objects: b"burned",
            };
            assert!(stage(&audit).is_ok());
            audit.revision_count = 2;
            assert_eq!(stage(&audit).err(), Some(Error::AuditRequired));
            audit.revision_count = 1;
            audit.burned = &[];
            assert_eq!(stage(&audit).err(), Some(Error::AuditRequired));
            audit.burned = &plan;
            audit.extracted_text = "original";
            assert_eq!(stage(&audit).err(), Some(Error::AuditRequired));
            audit.extracted_text = "burned";
            audit.decoded_objects = b"original";
            assert_eq!(stage(&audit).err(), Some(Error::AuditRequired));
            audit.decoded_objects = b"burned";
            audit.binding.user_generation.0 += 1;
            assert_eq!(stage(&audit).err(), Some(Error::Forbidden));
            Ok::<(), BoxError>(())
        })
        .await;
        accounts::remove(&client, &account).await?;
        result?
    }

    #[tokio::test]
    async fn clean_audit_cannot_release_the_unchanged_source() -> Result<(), Error> {
        let (adapter, mut doc) = fixture()?;
        doc.source = Source::Unsigned(Bytes::from_static(COPY));
        doc.binding.sha256 = digest(COPY);
        doc.proposed_copy
            .as_mut()
            .ok_or(Error::AuditRequired)?
            .source = doc.binding;
        let runner = Runner {
            evidence: Some(clean),
            ..Runner::default()
        };
        assert_eq!(
            adapter
                .handle(save(), &doc, &runner, &CancellationToken::new())
                .await
                .err(),
            Some(Error::AuditRequired)
        );
        assert_eq!(runner.calls.load(Ordering::Relaxed), 0);
        Ok(())
    }

    #[tokio::test]
    async fn only_a_complete_audit_of_the_exact_copy_can_release_it() -> Result<(), Error> {
        let (adapter, mut doc) = fixture()?;
        let token = CancellationToken::new();
        let mut runner = Runner::default();
        let failures: [Option<fn() -> CopyAudit>; 5] = [
            None,
            Some(|| CopyAudit {
                true_burn: false,
                ..clean()
            }),
            Some(|| CopyAudit {
                copy_sha256: digest(PDF),
                ..clean()
            }),
            Some(|| CopyAudit {
                audit: PdfAuditResponse {
                    faux_redaction_count: 1,
                },
                ..clean()
            }),
            Some(|| CopyAudit {
                recoverable_text_count: 1,
                ..clean()
            }),
        ];
        for evidence in failures {
            runner.evidence = evidence;
            assert_eq!(
                adapter.handle(save(), &doc, &runner, &token).await.err(),
                Some(Error::AuditRequired)
            );
        }
        runner.evidence = Some(clean);
        let Output::CreateCopy(copy) = adapter.handle(save(), &doc, &runner, &token).await? else {
            return Err(Error::AuditRequired);
        };
        assert_eq!(
            copy.into_parts(),
            (doc.binding, Bytes::from_static(COPY), digest(COPY))
        );
        assert_eq!(doc.source.bytes(), PDF);
        let candidate = doc.proposed_copy.as_mut().ok_or(Error::AuditRequired)?;
        candidate.source.scope.tenant_id = 7;
        assert_eq!(
            adapter.handle(save(), &doc, &runner, &token).await.err(),
            Some(Error::Forbidden)
        );
        doc.proposed_copy = Some(ProposedCopy {
            source: doc.binding,
            bytes: Bytes::from_static(PDF),
        });
        assert_eq!(
            adapter.handle(save(), &doc, &runner, &token).await.err(),
            Some(Error::Forbidden)
        );
        doc.proposed_copy = None;
        assert_eq!(
            adapter.handle(save(), &doc, &runner, &token).await.err(),
            Some(Error::AuditRequired)
        );
        assert_eq!(runner.calls.load(Ordering::Relaxed), 6);
        Ok(())
    }

    #[tokio::test]
    async fn oversized_or_read_only_candidates_never_reach_audit() -> Result<(), Error> {
        let (adapter, mut doc) = fixture()?;
        let runner = Runner::default();
        let token = CancellationToken::new();
        let risky = b"%PDF-1.7\n/ObjStm\n%%EOF";
        doc.proposed_copy = Some(ProposedCopy {
            source: doc.binding,
            bytes: Bytes::from_static(risky),
        });
        let request = post(format!(
            r#"{{"op":"save_redacted_copy","copy_sha256":"{:x}"}}"#,
            Sha256::digest(risky)
        ));
        assert_eq!(
            adapter.handle(request, &doc, &runner, &token).await.err(),
            Some(Error::ReadOnly)
        );
        doc.proposed_copy = Some(ProposedCopy {
            source: doc.binding,
            bytes: Bytes::from(vec![0; MAX_ENVELOPE_PAYLOAD_BYTES + 1]),
        });
        assert_eq!(
            adapter.handle(save(), &doc, &runner, &token).await.err(),
            Some(Error::TooLarge)
        );
        assert_eq!(runner.calls.load(Ordering::Relaxed), 0);
        Ok(())
    }

    #[tokio::test]
    async fn closed_command_schema_and_tile_limits() -> Result<(), Error> {
        let (adapter, doc) = fixture()?;
        let runner = Runner::default();
        let token = CancellationToken::new();
        for body in [
            RENDER.replace("96", "35"),
            RENDER.replace("96", "601"),
            RENDER.replace("96", r#""96;id""#),
            RENDER.replace("page\":2", "page\":0"),
            RENDER.replace("page\":2", "page\":3"),
            RENDER.replace("width\":2", "width\":4097"),
            RENDER.replace("height\":1", "height\":0"),
            RENDER.replace("96", r#"96,"dpi":96"#),
            RENDER.replace("96", r#"96,"file":"../../input.pdf""#),
            RENDER.replace("96", r#"96,"argv":["--out","/tmp/a"]"#),
            RENDER.replace("96", r#"96,"true_burn":true"#),
            RENDER.replace("96", r#"96,"tenant":1"#),
        ] {
            assert_eq!(
                adapter
                    .handle(post(body), &doc, &runner, &token)
                    .await
                    .err(),
                Some(Error::InvalidRequest)
            );
        }
        assert_eq!(
            adapter
                .handle(post(vec![0; MAX_COMMAND_BYTES + 1]), &doc, &runner, &token)
                .await
                .err(),
            Some(Error::TooLarge)
        );
        assert_eq!(runner.calls.load(Ordering::Relaxed), 0);
        let tile = Tile {
            page: MAX_PAGES,
            dpi: 600,
            width: MAX_TILE_EDGE,
            height: MAX_TILE_EDGE,
        };
        assert_eq!(tile.rgba_len(MAX_PAGES)?, MAX_ENVELOPE_PAYLOAD_BYTES);
        assert_eq!(
            Tile {
                page: MAX_PAGES + 1,
                ..tile
            }
            .rgba_len(u32::MAX),
            Err(Error::InvalidRequest)
        );
        let broken = Runner {
            truncated: true,
            ..Runner::default()
        };
        assert_eq!(
            adapter
                .handle(post(RENDER), &doc, &broken, &token)
                .await
                .err(),
            Some(Error::SidecarFailed)
        );
        Ok(())
    }

    #[tokio::test(start_paused = true)]
    async fn cancellation_and_timeout_retire_in_flight_work() -> Result<(), Error> {
        let (adapter, doc) = fixture()?;
        let token = CancellationToken::new();
        let runner = Runner {
            cancel: Some(token.clone()),
            ..Runner::default()
        };
        for _ in 0..2 {
            assert_eq!(
                adapter
                    .handle(post(RENDER), &doc, &runner, &token)
                    .await
                    .err(),
                Some(Error::Cancelled)
            );
        }
        assert_eq!(runner.calls.load(Ordering::Relaxed), 1);
        let stalled = Runner {
            hang: true,
            ..Runner::default()
        };
        assert_eq!(
            adapter
                .handle(post(RENDER), &doc, &stalled, &CancellationToken::new())
                .await
                .err(),
            Some(Error::Timeout)
        );
        assert_eq!(stalled.calls.load(Ordering::Relaxed), 1);
        Ok(())
    }
}
