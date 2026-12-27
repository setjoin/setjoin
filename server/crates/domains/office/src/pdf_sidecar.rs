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

use serde_json::Value;
use setjoin_contracts::json::parse_json;
use setjoin_mime::pdf::{
    inspect_pdf_package, PdfAdmissionLimits, PdfAdmissionOutcome, PdfReadOnlyReason,
    PdfRejectionReason,
};

#[derive(Debug, PartialEq, Eq)]
pub enum PdfSidecarError {
    AdmissionRejected(PdfRejectionReason),
    AdmissionReadOnly(Vec<PdfReadOnlyReason>),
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

pub struct PdfSidecarService<E: PdfEngineSidecar> {
    engine: E,
    work_root: PathBuf,
    limits: PdfAdmissionLimits,
}

impl<E: PdfEngineSidecar> PdfSidecarService<E> {
    pub fn new(engine: E, work_root: &Path, limits: PdfAdmissionLimits) -> PdfResult<Self> {
        let work_root = work_root.canonicalize()?;
        if !work_root.is_dir() {
            return Err(PdfSidecarError::PathOutsideRoot);
        }
        Ok(Self {
            engine,
            work_root,
            limits,
        })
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

    fn input(&self, path: &Path, editing: bool) -> PdfResult<PathBuf> {
        let path = self.resolve(path)?;
        let metadata = path.metadata()?;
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
        File::open(&path)?
            .take(max.saturating_add(1))
            .read_to_end(&mut bytes)?;
        match inspect_pdf_package(&bytes, self.limits).outcome {
            PdfAdmissionOutcome::Rejected(reason) => {
                Err(PdfSidecarError::AdmissionRejected(reason))
            }
            PdfAdmissionOutcome::SafeEditable => Ok(path),
            PdfAdmissionOutcome::ReadOnly(_) if !editing => Ok(path),
            PdfAdmissionOutcome::ReadOnly(reasons) => {
                Err(PdfSidecarError::AdmissionReadOnly(reasons))
            }
        }
    }

    fn admitted<T>(&self, request: T) -> Admitted<T> {
        Admitted {
            work_root: self.work_root.clone(),
            request,
        }
    }

    pub fn info(&self, mut request: PdfFileRequest) -> PdfResult<PdfInfoResponse> {
        request.file = self.input(&request.file, false)?;
        self.engine.info(&self.admitted(request))
    }

    pub fn render_page(&self, mut request: PdfRenderRequest) -> PdfResult<PdfOutput> {
        request.file = self.input(&request.file, false)?;
        request.out = self.output(&request.out)?;
        self.engine.render_page(&self.admitted(request))
    }

    pub fn edit_pages(&self, mut request: PdfEditRequest) -> PdfResult<PdfOutput> {
        request.file = self.input(&request.file, true)?;
        request.out = self.output(&request.out)?;
        self.engine.edit_pages(&self.admitted(request))
    }

    pub fn combine(&self, mut request: PdfCombineRequest) -> PdfResult<PdfOutput> {
        if request.files.is_empty() {
            return Err(PdfSidecarError::AdmissionRejected(
                PdfRejectionReason::Empty,
            ));
        }
        for file in &mut request.files {
            *file = self.input(file, true)?;
        }
        request.out = self.output(&request.out)?;
        self.engine.combine(&self.admitted(request))
    }

    pub fn audit_redactions(&self, mut request: PdfFileRequest) -> PdfResult<PdfAuditResponse> {
        request.file = self.input(&request.file, false)?;
        self.engine.audit_redactions(&self.admitted(request))
    }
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
        if metadata.len() > self.max_output_file_bytes as u64 {
            return Err(PdfSidecarError::OutputLimitExceeded);
        }
        Ok(PdfOutput { path: canonical })
    }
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
