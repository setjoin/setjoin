//! PdfSet's synchronous engine boundary. Run on a blocking worker, with a
//! private workspace whose inputs stay immutable until the engine returns.
#![forbid(unsafe_code)]

use std::fs::{self, File};
use std::io::{self, Read};
use std::num::NonZeroU32;
use std::path::{Component, Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::sync::mpsc;
use std::thread;
use std::time::{Duration, Instant};

use crate::pdfset_envelope_redaction_guard::Signature;
use serde_json::Value;
use setjoin_contracts::ids::Digest;
use setjoin_contracts::json::parse_json;
use setjoin_mime::pdf::{
    inspect_pdf_package, PdfAdmissionLimits, PdfAdmissionOutcome, PdfReadOnlyReason,
    PdfRejectionReason,
};
use sha2::{Digest as _, Sha256};

#[derive(Debug, PartialEq, Eq)]
pub enum PdfSidecarError {
    AdmissionRejected(PdfRejectionReason),
    AdmissionReadOnly(Vec<PdfReadOnlyReason>),
    UnsignedSourceRequired,
    PathOutsideRoot,
    Timeout,
    OutputLimitExceeded,
    NonZeroExit(Option<i32>),
    MalformedOutput,
    Disabled,
    Io(io::ErrorKind),
}

impl From<io::Error> for PdfSidecarError {
    fn from(error: io::Error) -> Self {
        Self::Io(error.kind())
    }
}

pub type PdfResult<T> = Result<T, PdfSidecarError>;

#[derive(Debug, PartialEq, Eq)]
pub struct PdfFileRequest {
    pub file: PathBuf,
}

#[derive(Debug, PartialEq, Eq)]
pub struct PdfInfoResponse {
    pub page_count: u32,
}

#[derive(Debug, PartialEq, Eq)]
pub struct PdfAuditResponse {
    pub faux_redaction_count: u64,
}

#[derive(Debug, PartialEq, Eq)]
pub struct PdfRenderRequest {
    pub file: PathBuf,
    pub page: NonZeroU32,
    pub dpi: NonZeroU32,
    pub out: PathBuf,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum PdfPageEdit {
    Delete(NonZeroU32),
    RotateClockwise(NonZeroU32),
}

#[derive(Debug, PartialEq, Eq)]
pub struct PdfEditRequest {
    pub file: PathBuf,
    pub out: PathBuf,
    pub edits: Vec<PdfPageEdit>,
}

#[derive(Debug, PartialEq, Eq)]
pub struct PdfCombineRequest {
    pub files: Vec<PathBuf>,
    pub out: PathBuf,
}

#[derive(Debug, PartialEq, Eq)]
pub struct PdfOutput {
    pub path: PathBuf,
}

/// Only the service constructs these. Engines receive the resolved paths,
/// and a read-only operation cannot be recast as an admitted write.
pub struct Admitted<T> {
    work_root: PathBuf,
    request: T,
}

impl<T> Admitted<T> {
    pub fn work_root(&self) -> &Path {
        &self.work_root
    }

    pub fn request(&self) -> &T {
        &self.request
    }
}

pub trait PdfEngineSidecar {
    fn info(&self, request: &Admitted<PdfFileRequest>) -> PdfResult<PdfInfoResponse>;
    fn render_page(&self, request: &Admitted<PdfRenderRequest>) -> PdfResult<PdfOutput>;
    fn edit_pages(&self, request: &Admitted<PdfEditRequest>) -> PdfResult<PdfOutput>;
    fn combine(&self, request: &Admitted<PdfCombineRequest>) -> PdfResult<PdfOutput>;
    fn audit_redactions(&self, request: &Admitted<PdfFileRequest>) -> PdfResult<PdfAuditResponse>;
}

type SignatureLookup = dyn Fn(&Path) -> Option<(Digest, Signature)> + Send + Sync;

pub struct PdfSidecarService<E: PdfEngineSidecar> {
    engine: E,
    work_root: PathBuf,
    limits: PdfAdmissionLimits,
    signature_lookup: Box<SignatureLookup>,
}

impl<E: PdfEngineSidecar> PdfSidecarService<E> {
    /// Inspection only until the host supplies trusted signature evidence.
    pub fn new(engine: E, work_root: &Path, limits: PdfAdmissionLimits) -> PdfResult<Self> {
        let work_root = work_root.canonicalize()?;
        if !work_root.is_dir() {
            return Err(PdfSidecarError::PathOutsideRoot);
        }
        Ok(Self {
            engine,
            work_root,
            limits,
            signature_lookup: Box::new(|_| None),
        })
    }

    /// Look up the trusted signature decision and SHA-256 for each canonical
    /// source path. Never use request fields or infer unsigned status from P01.
    /// Return None for missing, stale or inconclusive evidence.
    #[must_use]
    pub fn with_signature_lookup(
        mut self,
        lookup: impl Fn(&Path) -> Option<(Digest, Signature)> + Send + Sync + 'static,
    ) -> Self {
        self.signature_lookup = Box::new(lookup);
        self
    }

    fn confined(&self, path: &Path) -> PdfResult<PathBuf> {
        if path.components().any(|c| c == Component::ParentDir) {
            return Err(PdfSidecarError::PathOutsideRoot);
        }
        let joined = self.work_root.join(path);
        if !joined.starts_with(&self.work_root) {
            return Err(PdfSidecarError::PathOutsideRoot);
        }
        Ok(joined)
    }

    fn resolve(&self, path: &Path) -> PdfResult<PathBuf> {
        let resolved = self.confined(path)?.canonicalize()?;
        if !resolved.starts_with(&self.work_root) {
            return Err(PdfSidecarError::PathOutsideRoot);
        }
        Ok(resolved)
    }

    // Require a fresh leaf, including when the supplied path is a dangling
    // symlink. Existing inputs and hard links must never be overwritten.
    fn output(&self, path: &Path) -> PdfResult<PathBuf> {
        let leaf = path.file_name().ok_or(PdfSidecarError::PathOutsideRoot)?;
        let parent = path.parent().ok_or(PdfSidecarError::PathOutsideRoot)?;
        let parent = self.resolve(parent)?;
        if !parent.is_dir() {
            return Err(PdfSidecarError::PathOutsideRoot);
        }
        let out = parent.join(leaf);
        match out.symlink_metadata() {
            Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(out),
            Err(e) => Err(e.into()),
            Ok(_) => Err(PdfSidecarError::PathOutsideRoot),
        }
    }

    fn admit_pdf(&self, path: &Path, editing: bool) -> PdfResult<Vec<u8>> {
        let metadata = path.symlink_metadata()?;
        if !metadata.is_file() {
            return Err(PdfSidecarError::PathOutsideRoot);
        }
        let max = self.limits.max_bytes as u64;
        if metadata.len() > max {
            return Err(PdfSidecarError::AdmissionRejected(
                PdfRejectionReason::Oversized,
            ));
        }
        let mut bytes = Vec::new();
        File::open(path)?
            .take(max.saturating_add(1))
            .read_to_end(&mut bytes)?;
        match inspect_pdf_package(&bytes, self.limits).outcome {
            PdfAdmissionOutcome::Rejected(reason) => {
                Err(PdfSidecarError::AdmissionRejected(reason))
            }
            PdfAdmissionOutcome::ReadOnly(reasons) if editing => {
                Err(PdfSidecarError::AdmissionReadOnly(reasons))
            }
            PdfAdmissionOutcome::SafeEditable if editing && signature_marker(&bytes) => {
                Err(PdfSidecarError::UnsignedSourceRequired)
            }
            PdfAdmissionOutcome::SafeEditable | PdfAdmissionOutcome::ReadOnly(_) => Ok(bytes),
        }
    }

    fn read_only_input(&self, path: &Path) -> PdfResult<PathBuf> {
        let path = self.resolve(path)?;
        self.admit_pdf(&path, false)?;
        Ok(path)
    }

    fn write_paths(&self, files: &mut [PathBuf], out: &Path) -> PdfResult<PathBuf> {
        if files.is_empty() {
            return Err(PdfSidecarError::AdmissionRejected(
                PdfRejectionReason::Empty,
            ));
        }
        // Finish local admission for the entire batch before consulting the
        // host. Retain only digests of the exact bytes inspected by P01.
        let mut digests = Vec::with_capacity(files.len());
        for file in files.iter_mut() {
            *file = self.resolve(file)?;
            let bytes = self.admit_pdf(file, true)?;
            digests.push(source_digest(&bytes));
        }
        let out = self.output(out)?;
        for (file, digest) in files.iter().zip(digests) {
            if (self.signature_lookup)(file) != Some((digest, Signature::Unsigned)) {
                return Err(PdfSidecarError::UnsignedSourceRequired);
            }
        }
        Ok(out)
    }

    // Apply the same bounded admission to every engine's PDF, never to raster output.
    fn pdf_output(&self, expected: &Path, output: PdfOutput) -> PdfResult<PdfOutput> {
        if output.path.as_os_str() != expected.as_os_str() {
            return Err(PdfSidecarError::PathOutsideRoot);
        }
        let resolved = self.resolve(expected).map_err(|error| match error {
            PdfSidecarError::Io(io::ErrorKind::NotFound) => PdfSidecarError::MalformedOutput,
            other => other,
        })?;
        if resolved != expected {
            return Err(PdfSidecarError::PathOutsideRoot);
        }
        match self.admit_pdf(expected, true) {
            Ok(_) => Ok(output),
            Err(PdfSidecarError::AdmissionRejected(PdfRejectionReason::Oversized)) => {
                Err(PdfSidecarError::OutputLimitExceeded)
            }
            Err(PdfSidecarError::PathOutsideRoot) => Err(PdfSidecarError::PathOutsideRoot),
            _ => Err(PdfSidecarError::MalformedOutput),
        }
    }

    fn admitted<T>(&self, request: T) -> Admitted<T> {
        Admitted {
            work_root: self.work_root.clone(),
            request,
        }
    }

    pub fn info(&self, mut request: PdfFileRequest) -> PdfResult<PdfInfoResponse> {
        request.file = self.read_only_input(&request.file)?;
        let info = self.engine.info(&self.admitted(request))?;
        if info.page_count == 0 {
            return Err(PdfSidecarError::MalformedOutput);
        }
        Ok(info)
    }

    pub fn render_page(&self, mut request: PdfRenderRequest) -> PdfResult<PdfOutput> {
        request.file = self.read_only_input(&request.file)?;
        request.out = self.output(&request.out)?;
        let admitted = self.admitted(request);
        let output = self.engine.render_page(&admitted)?;
        let expected = &admitted.request.out;
        if output.path.as_os_str() != expected.as_os_str() {
            return Err(PdfSidecarError::PathOutsideRoot);
        }
        checked_output_file(expected, &self.work_root, self.limits.max_bytes)
    }

    pub fn edit_pages(&self, mut request: PdfEditRequest) -> PdfResult<PdfOutput> {
        request.out = self.write_paths(std::slice::from_mut(&mut request.file), &request.out)?;
        let admitted = self.admitted(request);
        let output = self.engine.edit_pages(&admitted)?;
        self.pdf_output(&admitted.request.out, output)
    }

    pub fn combine(&self, mut request: PdfCombineRequest) -> PdfResult<PdfOutput> {
        request.out = self.write_paths(&mut request.files, &request.out)?;
        let admitted = self.admitted(request);
        let output = self.engine.combine(&admitted)?;
        self.pdf_output(&admitted.request.out, output)
    }

    pub fn audit_redactions(&self, mut request: PdfFileRequest) -> PdfResult<PdfAuditResponse> {
        request.file = self.read_only_input(&request.file)?;
        self.engine.audit_redactions(&self.admitted(request))
    }
}

fn source_digest(bytes: &[u8]) -> Digest {
    Digest(Sha256::digest(bytes).into())
}

// Match the HTTP adapter's signature names, including PDF #xx escapes. This
// scan can veto a conflicting verdict, never establish unsigned status.
fn signature_marker(bytes: &[u8]) -> bool {
    bytes.split(|&b| b == b'/').skip(1).any(|tail| {
        let mut raw = tail.iter().copied();
        let mut name = [0; b"DocTimeStamp".len()];
        let mut len = 0;
        while let Some(b) = raw.next() {
            if b == 0 || b.is_ascii_whitespace() || b"()<>[]{}%".contains(&b) {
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

/// The operator supplies a trusted executable. No PATH discovery when disabled.
pub struct PdfcraftCliSidecar {
    pub binary_path: Option<PathBuf>,
    pub timeout: Duration,
    pub max_stdout_bytes: usize,
    pub max_output_file_bytes: usize,
}

impl Default for PdfcraftCliSidecar {
    fn default() -> Self {
        Self {
            binary_path: None,
            timeout: Duration::from_secs(5),
            max_stdout_bytes: 64 * 1024,
            max_output_file_bytes: 64 * 1024 * 1024,
        }
    }
}

impl PdfcraftCliSidecar {
    fn command<T>(&self, admitted: &Admitted<T>, verb: &str) -> PdfResult<Command> {
        let binary = self.binary_path.as_ref().ok_or(PdfSidecarError::Disabled)?;
        let mut command = Command::new(binary.canonicalize()?);
        command
            .env_clear()
            .current_dir(admitted.work_root())
            .arg(verb)
            .stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(Stdio::null());
        Ok(command)
    }

    fn run(&self, command: &mut Command) -> PdfResult<Vec<u8>> {
        let deadline = Instant::now()
            .checked_add(self.timeout)
            .ok_or(PdfSidecarError::Timeout)?;
        let mut child = command.spawn()?;
        let result = self.collect(&mut child, deadline);
        if result.is_err() {
            let _ = child.kill();
            let _ = child.wait();
        }
        result
    }

    fn collect(&self, child: &mut Child, deadline: Instant) -> PdfResult<Vec<u8>> {
        let stdout = child
            .stdout
            .take()
            .ok_or(PdfSidecarError::Io(io::ErrorKind::BrokenPipe))?;
        let limit = (self.max_stdout_bytes as u64).saturating_add(1);
        let (send, receive) = mpsc::channel();
        // A descendant may retain the pipe after the child exits. Never join
        // a blocked reader on the timeout path.
        thread::Builder::new().spawn(move || {
            let mut bytes = Vec::new();
            let result = stdout.take(limit).read_to_end(&mut bytes).map(|_| bytes);
            let _ = send.send(result);
        })?;
        let bytes = receive
            .recv_timeout(deadline.saturating_duration_since(Instant::now()))
            .map_err(|e| match e {
                mpsc::RecvTimeoutError::Timeout => PdfSidecarError::Timeout,
                mpsc::RecvTimeoutError::Disconnected => {
                    PdfSidecarError::Io(io::ErrorKind::BrokenPipe)
                }
            })??;
        if bytes.len() > self.max_stdout_bytes {
            return Err(PdfSidecarError::OutputLimitExceeded);
        }
        // EOF can precede exit. Keep the same deadline even for a child
        // that closes stdout and then hangs.
        loop {
            let remaining = deadline
                .checked_duration_since(Instant::now())
                .ok_or(PdfSidecarError::Timeout)?;
            if let Some(status) = child.try_wait()? {
                return if status.success() {
                    Ok(bytes)
                } else {
                    Err(PdfSidecarError::NonZeroExit(status.code()))
                };
            }
            thread::park_timeout(remaining.min(Duration::from_millis(2)));
        }
    }

    fn count(&self, command: &mut Command, field: &str) -> PdfResult<u64> {
        let json: Value =
            parse_json(&self.run(command)?).map_err(|_| PdfSidecarError::MalformedOutput)?;
        json.get(field)
            .and_then(Value::as_u64)
            .ok_or(PdfSidecarError::MalformedOutput)
    }

    fn produce(&self, command: &mut Command, out: &Path, work_root: &Path) -> PdfResult<PdfOutput> {
        self.run(command)?;
        checked_output_file(out, work_root, self.max_output_file_bytes)
    }
}

// Recheck the admitted destination after dispatch. Both CLI and service
// limits apply to a CLI render, without treating raster bytes as a PDF.
fn checked_output_file(out: &Path, work_root: &Path, max_bytes: usize) -> PdfResult<PdfOutput> {
    let metadata = fs::symlink_metadata(out).map_err(|_| PdfSidecarError::MalformedOutput)?;
    // symlink_metadata checks the leaf but follows intermediate symlinks.
    let canonical = out
        .canonicalize()
        .map_err(|_| PdfSidecarError::PathOutsideRoot)?;
    if canonical != out || !canonical.starts_with(work_root) {
        return Err(PdfSidecarError::PathOutsideRoot);
    }
    if !metadata.is_file() || metadata.len() == 0 {
        return Err(PdfSidecarError::MalformedOutput);
    }
    if metadata.len() > max_bytes as u64 {
        return Err(PdfSidecarError::OutputLimitExceeded);
    }
    Ok(PdfOutput { path: canonical })
}

impl PdfEngineSidecar for PdfcraftCliSidecar {
    fn info(&self, admitted: &Admitted<PdfFileRequest>) -> PdfResult<PdfInfoResponse> {
        let mut command = self.command(admitted, "info")?;
        let pages = self.count(command.arg(&admitted.request.file), "page_count")?;
        let page_count = u32::try_from(pages)
            .ok()
            .filter(|&n| n > 0)
            .ok_or(PdfSidecarError::MalformedOutput)?;
        Ok(PdfInfoResponse { page_count })
    }

    fn render_page(&self, admitted: &Admitted<PdfRenderRequest>) -> PdfResult<PdfOutput> {
        let mut command = self.command(admitted, "render")?;
        let request = admitted.request();
        command
            .arg(&request.file)
            .arg("--page")
            .arg(request.page.to_string())
            .arg("--dpi")
            .arg(request.dpi.to_string())
            .arg("--out")
            .arg(&request.out);
        self.produce(&mut command, &request.out, admitted.work_root())
    }

    fn edit_pages(&self, admitted: &Admitted<PdfEditRequest>) -> PdfResult<PdfOutput> {
        let mut command = self.command(admitted, "edit")?;
        let request = admitted.request();
        command.arg(&request.file).arg("--out").arg(&request.out);
        for edit in &request.edits {
            match edit {
                PdfPageEdit::Delete(page) => command.arg("--delete").arg(page.to_string()),
                PdfPageEdit::RotateClockwise(page) => {
                    command.arg("--rotate").arg(format!("{page}:90"))
                }
            };
        }
        self.produce(&mut command, &request.out, admitted.work_root())
    }

    fn combine(&self, admitted: &Admitted<PdfCombineRequest>) -> PdfResult<PdfOutput> {
        let mut command = self.command(admitted, "combine")?;
        let request = admitted.request();
        command.args(&request.files).arg("--out").arg(&request.out);
        self.produce(&mut command, &request.out, admitted.work_root())
    }

    fn audit_redactions(&self, admitted: &Admitted<PdfFileRequest>) -> PdfResult<PdfAuditResponse> {
        let mut command = self.command(admitted, "audit")?;
        let faux_redaction_count =
            self.count(command.arg(&admitted.request.file), "faux_redaction_count")?;
        Ok(PdfAuditResponse {
            faux_redaction_count,
        })
    }
}

#[cfg(test)]
mod pdf_sidecar_tests;

#[cfg(test)]
mod write_tests {
    use super::*;

    const PDF: &[u8] = b"%PDF-1.7\n%%EOF";
    const SIGNED: &[u8] = b"%PDF-1.7\r\n%\xe2\xe3\xcf\xd3\r\n\
        1 0 obj\n<< /Type /Sig /ByteRange [0 70 82 19] /Contents <00fFAAbb> >>\n\
        endobj\r\n%%EOF\r\n\x00";

    struct Workspace(PathBuf);

    impl Workspace {
        fn new(name: &str) -> io::Result<Self> {
            let dir =
                std::env::temp_dir().join(format!("setjoin-pdf-{name}-{}", std::process::id()));
            fs::create_dir(&dir)?;
            let workspace = Self(dir);
            fs::write(workspace.0.join("first.pdf"), PDF)?;
            fs::write(workspace.0.join("second.pdf"), PDF)?;
            Ok(workspace)
        }
    }

    impl Drop for Workspace {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.0);
        }
    }

    struct Writer(&'static [u8]);

    impl Writer {
        fn write(&self, out: &Path) -> PdfResult<PdfOutput> {
            fs::write(out, self.0)?;
            Ok(PdfOutput { path: out.into() })
        }
    }

    impl PdfEngineSidecar for Writer {
        fn info(&self, _: &Admitted<PdfFileRequest>) -> PdfResult<PdfInfoResponse> {
            Ok(PdfInfoResponse { page_count: 1 })
        }

        fn render_page(&self, _: &Admitted<PdfRenderRequest>) -> PdfResult<PdfOutput> {
            Err(PdfSidecarError::Disabled)
        }

        fn audit_redactions(&self, _: &Admitted<PdfFileRequest>) -> PdfResult<PdfAuditResponse> {
            Err(PdfSidecarError::Disabled)
        }

        fn edit_pages(&self, req: &Admitted<PdfEditRequest>) -> PdfResult<PdfOutput> {
            self.write(&req.request().out)
        }

        fn combine(&self, req: &Admitted<PdfCombineRequest>) -> PdfResult<PdfOutput> {
            self.write(&req.request().out)
        }
    }

    fn edit() -> PdfEditRequest {
        PdfEditRequest {
            file: "second.pdf".into(),
            out: "edit.pdf".into(),
            edits: vec![PdfPageEdit::RotateClockwise(NonZeroU32::MIN)],
        }
    }

    fn combine() -> PdfCombineRequest {
        PdfCombineRequest {
            files: vec!["first.pdf".into(), "second.pdf".into()],
            out: "combined.pdf".into(),
        }
    }

    #[test]
    fn every_source_requires_matching_unsigned_evidence_before_dispatch() -> PdfResult<()> {
        let workspace = Workspace::new("evidence")?;
        let service =
            PdfSidecarService::new(Writer(PDF), &workspace.0, PdfAdmissionLimits::default())?;
        assert_eq!(
            service.edit_pages(edit()),
            Err(PdfSidecarError::UnsignedSourceRequired)
        );
        for (bytes, evidence) in [
            (PDF, None),
            (PDF, Some((source_digest(PDF), Signature::VerifiedSigned))),
            (PDF, Some((source_digest(SIGNED), Signature::Unsigned))),
            (SIGNED, Some((source_digest(SIGNED), Signature::Unsigned))),
        ] {
            fs::write(workspace.0.join("second.pdf"), bytes)?;
            let service =
                PdfSidecarService::new(Writer(PDF), &workspace.0, PdfAdmissionLimits::default())?
                    .with_signature_lookup(move |path| {
                        if path.ends_with("first.pdf") {
                            Some((source_digest(PDF), Signature::Unsigned))
                        } else {
                            evidence
                        }
                    });
            assert_eq!(
                service.edit_pages(edit()),
                Err(PdfSidecarError::UnsignedSourceRequired)
            );
            assert_eq!(
                service.combine(combine()),
                Err(PdfSidecarError::UnsignedSourceRequired)
            );
            service.info(PdfFileRequest {
                file: "second.pdf".into(),
            })?;
            assert!(!workspace.0.join("edit.pdf").try_exists()?);
            assert!(!workspace.0.join("combined.pdf").try_exists()?);
        }
        Ok(())
    }

    #[test]
    fn escaped_signature_names_only_downgrade_whole_names() {
        for marker in ["S#69g", "Byte#52ange", "DocTimeStamp", "DocMDP#00suffix"] {
            assert!(signature_marker(format!("<</Type/{marker}>>").as_bytes()));
        }
        assert!(!signature_marker(b"/Signal /ByteRanges /DocTimeStamps"));
    }

    #[test]
    fn both_writes_reopen_and_admit_the_generated_file() -> PdfResult<()> {
        let workspace = Workspace::new("outputs")?;
        use PdfSidecarError::{MalformedOutput, OutputLimitExceeded};
        for (bytes, max_bytes, expected) in [
            (b"copy".as_slice(), PDF.len(), Err(MalformedOutput)),
            (b"combined", PDF.len(), Err(MalformedOutput)),
            (b"%PDF-1.7\n", PDF.len(), Err(MalformedOutput)),
            (b"%PDF-1.7\n/JS\n%%EOF", SIGNED.len(), Err(MalformedOutput)),
            (SIGNED, SIGNED.len(), Err(MalformedOutput)),
            (b"%PDF-1.7\n%%EOF\n", PDF.len(), Err(OutputLimitExceeded)),
            (PDF, PDF.len(), Ok(())),
        ] {
            let limits = PdfAdmissionLimits {
                max_bytes,
                ..PdfAdmissionLimits::default()
            };
            let service = PdfSidecarService::new(Writer(bytes), &workspace.0, limits)?
                .with_signature_lookup(|_| Some((source_digest(PDF), Signature::Unsigned)));
            assert_eq!(service.edit_pages(edit()).map(drop), expected);
            assert_eq!(service.combine(combine()).map(drop), expected);
            fs::remove_file(workspace.0.join("edit.pdf"))?;
            fs::remove_file(workspace.0.join("combined.pdf"))?;
        }
        Ok(())
    }
}
