//! Set SETJOIN_EXPORT_LTSC_DOCX to a file path to export the B13 Word fixture.

#![forbid(unsafe_code)]

use std::{env, fs, io, path::PathBuf};

use setjoin_office_docx::ltsc_2024_roundtrip::{relay_review_fixture, verify_roundtrip};

#[test]
fn relay_review_roundtrip_and_export() -> io::Result<()> {
    let bytes = relay_review_fixture().expect("build the B13 relay review DOCX");

    // The paragraph editor opens tracked changes read-only. The B13 verifier
    // compares every XML part and round-trips the anchored review thread.
    let proof = verify_roundtrip(&bytes).expect("preserve the complete relay review package");
    assert_eq!(proof.exported_pages, [1, 2]);

    if let Some(path) = env::var_os("SETJOIN_EXPORT_LTSC_DOCX") {
        let path = PathBuf::from(path);
        fs::write(&path, &bytes)?;
        assert_eq!(fs::read(path)?, bytes, "export changed the DOCX bytes");
    }
    Ok(())
}
