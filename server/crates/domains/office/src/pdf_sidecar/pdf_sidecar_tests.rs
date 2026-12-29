use super::*;
use std::cell::Cell;
use std::sync::atomic::{AtomicUsize, Ordering};
use PdfSidecarError::*;

const SAFE: &str = "source file.pdf";
const OTHER: &str = "other.pdf";
const SAFE_PDF: &[u8] = b"%PDF-1.7\n%%EOF";
const RASTER: &[u8] = b"P6\n# one pixel\n1 1\n255\n\x01\x02\x03";
const RISKY: &str = "risky.pdf";
const INVALID: &str = "invalid.pdf";

struct Workspace(PathBuf);

impl Workspace {
    fn new() -> io::Result<Self> {
        static NEXT: AtomicUsize = AtomicUsize::new(0);
        let id = NEXT.fetch_add(1, Ordering::Relaxed);
        let dir = std::env::temp_dir().join(format!("setjoin-pdf-{}-{id}", std::process::id()));
        fs::create_dir(&dir)?;
        let workspace = Self(dir);
        fs::write(workspace.0.join(SAFE), SAFE_PDF)?;
        fs::write(workspace.0.join(RISKY), b"%PDF-2.0\n/JS\n%%EOF")?;
        fs::write(workspace.0.join(INVALID), b"broken")?;
        Ok(workspace)
    }

    fn service<E: PdfEngineSidecar>(&self, engine: E) -> PdfResult<PdfSidecarService<E>> {
        let service = PdfSidecarService::new(engine, &self.0, PdfAdmissionLimits::default())?;
        let safe = service.work_root.join(SAFE);
        let other = service.work_root.join(OTHER);
        let digest = source_digest(SAFE_PDF);
        Ok(service.with_signature_lookup(move |path| {
            (path == safe || path == other).then_some((digest, Signature::Unsigned))
        }))
    }
}

impl Drop for Workspace {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

fn file(name: &str) -> PdfFileRequest {
    PdfFileRequest { file: name.into() }
}

fn render(name: &str) -> PdfRenderRequest {
    PdfRenderRequest {
        file: name.into(),
        out: "page.png".into(),
        page: NonZeroU32::MIN,
        dpi: NonZeroU32::from(std::num::NonZeroU8::MAX),
    }
}

fn edit(name: &str, out: impl Into<PathBuf>) -> PdfEditRequest {
    PdfEditRequest {
        file: name.into(),
        out: out.into(),
        edits: vec![
            PdfPageEdit::RotateClockwise(NonZeroU32::MIN),
            PdfPageEdit::Delete(NonZeroU32::MIN),
        ],
    }
}

fn combine(names: &[&str]) -> PdfCombineRequest {
    PdfCombineRequest {
        files: names.iter().map(PathBuf::from).collect(),
        out: "joined.pdf".into(),
    }
}

struct Spy(
    Cell<usize>,
    fn(&PdfRenderRequest) -> PdfResult<PathBuf>,
    u32,
);

impl Default for Spy {
    fn default() -> Self {
        Self::rendering(|req| {
            fs::write(&req.out, RASTER)?;
            Ok(req.out.clone())
        })
    }
}

impl Spy {
    fn rendering(render: fn(&PdfRenderRequest) -> PdfResult<PathBuf>) -> Self {
        Self(Cell::new(0), render, 2)
    }

    fn record<T>(&self, response: T) -> PdfResult<T> {
        self.0.set(self.0.get() + 1);
        Ok(response)
    }
}

impl PdfEngineSidecar for Spy {
    fn info(&self, _: &Admitted<PdfFileRequest>) -> PdfResult<PdfInfoResponse> {
        self.record(PdfInfoResponse { page_count: self.2 })
    }

    fn render_page(&self, req: &Admitted<PdfRenderRequest>) -> PdfResult<PdfOutput> {
        self.record(PdfOutput {
            path: (self.1)(req.request())?,
        })
    }

    fn edit_pages(&self, req: &Admitted<PdfEditRequest>) -> PdfResult<PdfOutput> {
        fs::write(&req.request().out, SAFE_PDF)?;
        self.record(PdfOutput {
            path: req.request().out.clone(),
        })
    }

    fn combine(&self, req: &Admitted<PdfCombineRequest>) -> PdfResult<PdfOutput> {
        fs::write(&req.request().out, SAFE_PDF)?;
        self.record(PdfOutput {
            path: req.request().out.clone(),
        })
    }

    fn audit_redactions(&self, _: &Admitted<PdfFileRequest>) -> PdfResult<PdfAuditResponse> {
        self.record(PdfAuditResponse {
            faux_redaction_count: 3,
        })
    }
}

#[test]
fn rejected_inputs_never_reach_an_engine() -> PdfResult<()> {
    let workspace = Workspace::new()?;
    let service = workspace.service(Spy::default())?;
    let rejected = || AdmissionRejected(PdfRejectionReason::MissingHeader);
    assert_eq!(service.info(file(INVALID)), Err(rejected()));
    assert_eq!(service.render_page(render(INVALID)), Err(rejected()));
    assert_eq!(service.audit_redactions(file(INVALID)), Err(rejected()));
    assert_eq!(
        service.edit_pages(edit(INVALID, "copy.pdf")),
        Err(rejected())
    );
    assert_eq!(service.combine(combine(&[SAFE, INVALID])), Err(rejected()));
    assert_eq!(
        service.combine(combine(&[])),
        Err(AdmissionRejected(PdfRejectionReason::Empty))
    );
    assert_eq!(service.engine.0.get(), 0);
    Ok(())
}

#[test]
fn generic_info_rejects_zero_pages() -> PdfResult<()> {
    let workspace = Workspace::new()?;
    let mut service = workspace.service(Spy::default())?;
    service.engine.2 = 0;
    assert_eq!(service.info(file(SAFE)), Err(MalformedOutput));
    assert_eq!(service.engine.0.get(), 1);
    Ok(())
}

#[test]
fn read_only_allows_inspection_but_blocks_every_write() -> PdfResult<()> {
    let workspace = Workspace::new()?;
    let service = workspace.service(Spy::default())?;
    let read_only = || AdmissionReadOnly(vec![PdfReadOnlyReason::JavaScript]);
    assert_eq!(
        service.edit_pages(edit(RISKY, "copy.pdf")),
        Err(read_only())
    );
    for inputs in [[RISKY, SAFE], [SAFE, RISKY]] {
        assert_eq!(service.combine(combine(&inputs)), Err(read_only()));
    }
    assert_eq!(service.engine.0.get(), 0);
    for input in [SAFE, RISKY] {
        assert_eq!(service.info(file(input))?.page_count, 2);
        let image = service.render_page(render(input))?;
        assert_eq!(fs::read(&image.path)?, RASTER);
        fs::remove_file(image.path)?;
        assert_eq!(
            service.audit_redactions(file(input))?.faux_redaction_count,
            3
        );
    }
    service.edit_pages(edit(SAFE, "copy.pdf"))?;
    service.combine(combine(&[SAFE, SAFE]))?;
    assert_eq!(service.engine.0.get(), 8);
    Ok(())
}

#[test]
fn generic_render_requires_a_nonempty_regular_file_at_the_admitted_path() -> PdfResult<()> {
    for (engine, expected) in [
        (Spy::rendering(|req| Ok(req.out.clone())), MalformedOutput),
        (
            Spy::rendering(|req| {
                fs::write(&req.out, [])?;
                Ok(req.out.clone())
            }),
            MalformedOutput,
        ),
        (
            Spy::rendering(|req| {
                fs::create_dir(&req.out)?;
                Ok(req.out.clone())
            }),
            MalformedOutput,
        ),
        (
            Spy::rendering(|req| {
                fs::write(&req.out, RASTER)?;
                Ok(req.file.clone())
            }),
            PathOutsideRoot,
        ),
        (
            Spy::rendering(|req| {
                fs::write(&req.out, RASTER)?;
                Err(Timeout)
            }),
            Timeout,
        ),
    ] {
        let workspace = Workspace::new()?;
        let service = workspace.service(engine)?;
        assert_eq!(service.render_page(render(SAFE)), Err(expected));
        assert_eq!(fs::read(workspace.0.join(SAFE))?, SAFE_PDF);
    }
    Ok(())
}

#[test]
fn render_limit_is_inclusive_and_a_retry_cannot_reuse_a_stale_file() -> PdfResult<()> {
    let workspace = Workspace::new()?;
    let mut service = workspace.service(Spy::default())?;
    service.limits.max_bytes = RASTER.len() - 1;
    assert_eq!(service.render_page(render(SAFE)), Err(OutputLimitExceeded));
    service.limits.max_bytes = RASTER.len();
    assert_eq!(service.render_page(render(SAFE)), Err(PathOutsideRoot));
    assert_eq!(service.engine.0.get(), 1);
    let expected = service.work_root.join("page.png");
    fs::remove_file(&expected)?;
    let output = service.render_page(render(SAFE))?;
    assert_eq!(output.path, expected);
    assert_eq!(fs::read(output.path)?, RASTER);
    Ok(())
}

#[cfg(unix)]
#[test]
fn generic_render_rechecks_the_leaf_and_parent_after_dispatch() -> PdfResult<()> {
    use std::os::unix::fs::symlink;
    let workspace = Workspace::new()?;
    let service = workspace.service(Spy::rendering(|req| {
        symlink(&req.file, &req.out)?;
        Ok(req.out.clone())
    }))?;
    assert_eq!(service.render_page(render(SAFE)), Err(PathOutsideRoot));

    let outside = Workspace::new()?;
    fs::create_dir(workspace.0.join("pages"))?;
    symlink(&outside.0, workspace.0.join("redirect"))?;
    let service = workspace.service(Spy::rendering(|req| {
        let root = req.file.parent().ok_or(PathOutsideRoot)?;
        fs::rename(root.join("pages"), root.join("old-pages"))?;
        fs::rename(root.join("redirect"), root.join("pages"))?;
        Ok(req.out.clone())
    }))?;
    let mut request = render(SAFE);
    request.out = Path::new("pages").join(SAFE);
    assert_eq!(service.render_page(request), Err(PathOutsideRoot));
    assert_eq!(fs::read(outside.0.join(SAFE))?, SAFE_PDF);
    Ok(())
}

#[test]
fn object_streams_block_edits_and_combines_before_dispatch() -> PdfResult<()> {
    let workspace = Workspace::new()?;
    let service = workspace.service(Spy::default())?;
    let blocked = || AdmissionReadOnly(vec![PdfReadOnlyReason::CompressedObjectStream]);
    for (version, name) in [("1.5", "ObjStm"), ("2.0", "Obj#53tm")] {
        let pdf = format!("%PDF-{version}\n<</Type/{name}>>\n%%EOF");
        fs::write(workspace.0.join(RISKY), pdf)?;
        assert_eq!(service.edit_pages(edit(RISKY, "copy.pdf")), Err(blocked()));
        assert_eq!(service.combine(combine(&[SAFE, RISKY])), Err(blocked()));
    }
    assert_eq!(service.engine.0.get(), 0);
    Ok(())
}

#[test]
fn disabled_cli_still_requires_admission() -> PdfResult<()> {
    let workspace = Workspace::new()?;
    let mut service = workspace.service(PdfcraftCliSidecar::default())?;
    assert_eq!(service.engine.max_stdout_bytes, 64 * 1024);
    assert_eq!(service.engine.max_output_file_bytes, 64 * 1024 * 1024);
    assert_eq!(service.info(file(SAFE)), Err(Disabled));
    assert_eq!(
        service.info(file("absent.pdf")),
        Err(Io(io::ErrorKind::NotFound))
    );
    service.limits.max_bytes = 3;
    assert_eq!(
        service.info(file(SAFE)),
        Err(AdmissionRejected(PdfRejectionReason::Oversized))
    );
    Ok(())
}

#[test]
fn pdf_output_rejects_a_trailing_separator_on_a_regular_file() -> PdfResult<()> {
    let workspace = Workspace::new()?;
    let service = workspace.service(Spy::default())?;
    let expected = service.work_root.join("copy.pdf");
    fs::write(&expected, SAFE_PDF)?;
    let mut path = expected.clone();
    path.as_mut_os_string().push(std::path::MAIN_SEPARATOR_STR);
    assert_eq!(
        service.pdf_output(&expected, PdfOutput { path }),
        Err(PathOutsideRoot)
    );
    Ok(())
}

#[test]
fn missing_pdf_output_is_malformed() -> PdfResult<()> {
    let workspace = Workspace::new()?;
    let service = workspace.service(Spy::default())?;
    let path = service.work_root.join("missing.pdf");
    let output = PdfOutput { path: path.clone() };
    assert_eq!(service.pdf_output(&path, output), Err(MalformedOutput));
    Ok(())
}

#[test]
fn regular_file_cannot_be_an_output_parent() -> PdfResult<()> {
    let workspace = Workspace::new()?;
    let service = workspace.service(Spy::default())?;
    let out = Path::new(SAFE).join("copy.pdf");
    assert_eq!(service.edit_pages(edit(SAFE, out)), Err(PathOutsideRoot));
    assert_eq!(service.engine.0.get(), 0);
    Ok(())
}

#[test]
fn workspace_rejects_traversal_outside_paths_and_overwrites() -> PdfResult<()> {
    let workspace = Workspace::new()?;
    let outside = Workspace::new()?;
    let service = workspace.service(Spy::default())?;
    for path in [
        PathBuf::from("sub/../source file.pdf"),
        outside.0.join(SAFE),
    ] {
        assert_eq!(
            service.info(PdfFileRequest { file: path.clone() }),
            Err(PathOutsideRoot)
        );
        assert_eq!(service.edit_pages(edit(SAFE, path)), Err(PathOutsideRoot));
    }
    assert_eq!(service.edit_pages(edit(SAFE, SAFE)), Err(PathOutsideRoot));
    assert_eq!(service.engine.0.get(), 0);
    service.info(PdfFileRequest {
        file: service.work_root.join(SAFE),
    })?;
    Ok(())
}

#[cfg(unix)]
#[test]
fn rejects_escaping_symlinks_and_dangling_outputs() -> PdfResult<()> {
    use std::os::unix::fs::symlink;
    let workspace = Workspace::new()?;
    let outside = Workspace::new()?;
    let service = workspace.service(Spy::default())?;
    symlink(outside.0.join(SAFE), workspace.0.join("link"))?;
    symlink(&outside.0, workspace.0.join("dir"))?;
    symlink(outside.0.join("absent"), workspace.0.join("dangling"))?;
    assert_eq!(service.info(file("link")), Err(PathOutsideRoot));
    for out in ["link", "dir/new.pdf", "dangling"] {
        assert_eq!(service.edit_pages(edit(SAFE, out)), Err(PathOutsideRoot));
    }
    assert_eq!(service.engine.0.get(), 0);
    Ok(())
}

#[cfg(unix)]
mod cli {
    use super::*;
    use std::os::unix::fs::PermissionsExt;

    fn cli(workspace: &Workspace, body: &str) -> PdfResult<PdfSidecarService<PdfcraftCliSidecar>> {
        let binary = workspace.0.join("fake pdfcraft-cli");
        fs::write(&binary, format!("#!/bin/sh\nset -eu\n{body}\n"))?;
        fs::set_permissions(&binary, fs::Permissions::from_mode(0o700))?;
        workspace.service(PdfcraftCliSidecar {
            binary_path: Some(binary),
            ..PdfcraftCliSidecar::default()
        })
    }

    #[test]
    fn rejects_output_directory_swapped_for_a_symlink_even_within_root() -> PdfResult<()> {
        let outside = Workspace::new()?;
        for escape in [true, false] {
            let workspace = Workspace::new()?;
            let output = workspace.0.join("output");
            fs::create_dir(&output)?;
            let target = if escape { &outside } else { &workspace };
            let target = target.0.canonicalize()?;
            std::os::unix::fs::symlink(&target, workspace.0.join("redirect"))?;
            // Both targets contain a regular file that would pass a leaf-only check.
            let swap = "/bin/mv output original\n/bin/mv redirect output";
            let service = cli(&workspace, swap)?;
            let out = Path::new("output").join(SAFE);
            assert_eq!(service.edit_pages(edit(SAFE, out)), Err(PathOutsideRoot));
            assert_eq!(output.canonicalize()?, target);
        }
        Ok(())
    }

    #[test]
    fn exact_argv_and_typed_results_for_all_operations() -> PdfResult<()> {
        let workspace = Workspace::new()?;
        fs::copy(workspace.0.join(SAFE), workspace.0.join(OTHER))?;
        let service = cli(
            &workspace,
            r#"
            case "$1" in
            info)
                [ "$#" = 2 ] && [ "$2" = "$PWD/risky.pdf" ] || exit 11
                printf '{"page_count":7}' ;;
            render)
                [ "$#" = 8 ] && [ "$2" = "$PWD/risky.pdf" ] &&
                [ "$3 $4 $5 $6 $7" = "--page 1 --dpi 255 --out" ] &&
                [ "$8" = "$PWD/page.png" ] || exit 12
                printf png > "$8" ;;
            edit)
                [ "$#" = 8 ] && [ "$2" = "$PWD/source file.pdf" ] &&
                [ "$3" = --out ] && [ "$4" = "$PWD/copy.pdf" ] &&
                [ "$5 $6 $7 $8" = "--rotate 1:90 --delete 1" ] || exit 13
                printf '%s\n' '%PDF-1.7' 'copy' '%%EOF' > "$4" ;;
            combine)
                [ "$#" = 5 ] && [ "$2" = "$PWD/other.pdf" ] &&
                [ "$3" = "$PWD/source file.pdf" ] && [ "$4" = --out ] &&
                [ "$5" = "$PWD/joined.pdf" ] || exit 14
                printf '%s\n' '%PDF-1.7' 'combined' '%%EOF' > "$5" ;;
            audit)
                [ "$#" = 2 ] && [ "$2" = "$PWD/risky.pdf" ] || exit 15
                printf '{"faux_redaction_count":4}' ;;
            *) exit 16 ;;
            esac
        "#,
        )?;
        assert_eq!(service.info(file(RISKY))?.page_count, 7);
        assert_eq!(
            service.audit_redactions(file(RISKY))?.faux_redaction_count,
            4
        );
        let image = service.render_page(render(RISKY))?;
        let copy = service.edit_pages(edit(SAFE, "copy.pdf"))?;
        let joined = service.combine(combine(&[OTHER, SAFE]))?;
        assert_eq!(fs::read(image.path)?, b"png");
        assert_eq!(fs::read(copy.path)?, b"%PDF-1.7\ncopy\n%%EOF\n");
        assert_eq!(fs::read(joined.path)?, b"%PDF-1.7\ncombined\n%%EOF\n");
        Ok(())
    }

    #[test]
    fn json_must_be_one_object_with_a_valid_required_count() -> PdfResult<()> {
        let workspace = Workspace::new()?;
        let service = cli(&workspace, "/bin/cat reply")?;
        for bad in [
            "not JSON",
            "null",
            "[]",
            "{}",
            r#"{"unknown":0}"#,
            r#"{"page_count":1,"faux_redaction_count":0} trailing"#,
            r#"{"page_count":1,"page_count":2,"faux_redaction_count":0}"#,
            r#"{"page_count":"1","faux_redaction_count":"0"}"#,
            r#"{"page_count":0,"faux_redaction_count":-1}"#,
            r#"{"page_count":4294967296,"faux_redaction_count":0.5}"#,
        ] {
            fs::write(workspace.0.join("reply"), bad)?;
            assert_eq!(service.info(file(SAFE)), Err(MalformedOutput), "{bad}");
            assert_eq!(
                service.audit_redactions(file(SAFE)),
                Err(MalformedOutput),
                "{bad}"
            );
        }
        fs::write(workspace.0.join("reply"), r#"{"faux_redaction_count":0}"#)?;
        assert_eq!(
            service.audit_redactions(file(SAFE))?.faux_redaction_count,
            0
        );
        Ok(())
    }

    #[test]
    fn enforces_exit_and_output_limits() -> PdfResult<()> {
        let workspace = Workspace::new()?;
        let mut service = cli(&workspace, r#"printf '{"page_count":1}'"#)?;
        service.engine.max_stdout_bytes = br#"{"page_count":1}"#.len();
        assert_eq!(service.info(file(SAFE))?.page_count, 1);
        service.engine.max_stdout_bytes -= 1;
        assert_eq!(service.info(file(SAFE)), Err(OutputLimitExceeded));
        let service = cli(&workspace, "exit 23")?;
        assert_eq!(service.info(file(SAFE)), Err(NonZeroExit(Some(23))));
        let service = cli(&workspace, "exit 0")?;
        assert_eq!(service.render_page(render(SAFE)), Err(MalformedOutput));
        let mut service = cli(&workspace, r#"printf abcd > "$8""#)?;
        service.engine.max_output_file_bytes = 3;
        assert_eq!(service.render_page(render(SAFE)), Err(OutputLimitExceeded));
        Ok(())
    }

    #[test]
    fn stdout_and_output_file_limits_are_independent_and_inclusive() -> PdfResult<()> {
        let workspace = Workspace::new()?;
        let mut service = cli(&workspace, r#"/bin/cat "$2" > "$4"; printf abcd"#)?;
        service.engine.max_stdout_bytes = 4;
        service.engine.max_output_file_bytes = SAFE_PDF.len();
        let copy = service.edit_pages(edit(SAFE, "copy.pdf"))?;
        assert_eq!(fs::read(copy.path)?, SAFE_PDF);

        service.engine.max_stdout_bytes = 3;
        service.engine.max_output_file_bytes = SAFE_PDF.len() + 1;
        assert_eq!(
            service.edit_pages(edit(SAFE, "stdout.pdf")),
            Err(OutputLimitExceeded)
        );
        service.engine.max_stdout_bytes = 8;
        service.engine.max_output_file_bytes = SAFE_PDF.len() - 1;
        assert_eq!(
            service.edit_pages(edit(SAFE, "file.pdf")),
            Err(OutputLimitExceeded)
        );
        Ok(())
    }

    #[test]
    fn deadline_covers_both_blocked_reads_and_early_eof() -> PdfResult<()> {
        let workspace = Workspace::new()?;
        for script in ["while :; do :; done", "exec 1>&-; while :; do :; done"] {
            let mut service = cli(&workspace, script)?;
            service.engine.timeout = Duration::from_millis(100);
            assert_eq!(service.info(file(SAFE)), Err(Timeout));
        }
        Ok(())
    }
}
