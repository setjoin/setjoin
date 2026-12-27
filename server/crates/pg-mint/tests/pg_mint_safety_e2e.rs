//! pg-mint supplies a compile-time witness to pg's principal constructors.
//! Session validation belongs to the caller.
#![forbid(unsafe_code)]

use setjoin_pg_mint::{MintAuthority, AUTHORITY};
use std::io::{self, Write};
use std::path::PathBuf;
use std::process::{Command, Stdio};

#[test]
fn exported_authority_is_a_stateless_const_witness() {
    const WITNESS: MintAuthority = AUTHORITY;
    assert_eq!(std::mem::size_of_val(&WITNESS), 0);
    assert!(!std::mem::needs_drop::<MintAuthority>());
}

struct ProbeDir(PathBuf);

impl Drop for ProbeDir {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

fn compiler() -> Command {
    let mut cmd = Command::new(std::env::var_os("RUSTC").unwrap_or_else(|| "rustc".into()));
    cmd.args(["--edition=2021", "--crate-type=lib", "--emit=metadata"]);
    cmd
}

#[test]
fn external_callers_cannot_construct_authority_from_unit_or_default() -> io::Result<()> {
    // Compile as a separate crate so even pub(crate) visibility stays private.
    let path = std::env::temp_dir().join(format!("pg-mint-probe-{}", std::process::id()));
    std::fs::create_dir(&path)?;
    let dir = ProbeDir(path);
    let build = compiler()
        .current_dir(&dir.0)
        .args([
            "--crate-name=setjoin_pg_mint",
            "-o",
            "libsetjoin_pg_mint.rmeta",
        ])
        .arg(PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("src/lib.rs"))
        .output()?;
    assert!(
        build.status.success(),
        "{}",
        String::from_utf8_lossy(&build.stderr)
    );

    // A successful control rules out a broken compiler or missing dependency.
    for (expression, expected) in [
        ("setjoin_pg_mint::AUTHORITY", None),
        ("setjoin_pg_mint::MintAuthority(())", Some("E0603")),
        ("Default::default()", Some("E0277")),
        ("().into()", Some("E0277")),
    ] {
        let mut child = compiler()
            .current_dir(&dir.0)
            .args(["--extern", "setjoin_pg_mint=libsetjoin_pg_mint.rmeta", "-"])
            .stdin(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()?;
        writeln!(
            child.stdin.take().expect("piped compiler input"),
            "pub fn probe() -> setjoin_pg_mint::MintAuthority {{ {expression} }}"
        )?;
        let output = child.wait_with_output()?;
        let diagnostics = String::from_utf8_lossy(&output.stderr);
        assert_eq!(
            output.status.success(),
            expected.is_none(),
            "{expression}: {diagnostics}"
        );
        if let Some(code) = expected {
            assert!(
                diagnostics.contains(&format!("error[{code}]"))
                    && diagnostics.contains("MintAuthority"),
                "{expression}: {diagnostics}"
            );
        }
    }
    Ok(())
}
