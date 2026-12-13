//! The OP loader chmods its private input and rewrites its public output.
//! Keep both in a private directory. The independent public fixture is read-only.
use setjoin_identity::oidc::SigningKey;
use tempfile::TempDir;

fn paths() -> (TempDir, String, String) {
    let dir = tempfile::tempdir().unwrap();
    let private = dir.path().join("private.pem");
    let public = dir.path().join("public.pem");
    let fixture = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../../tests/conformance/identity-oidc/op-private.pem");
    std::fs::copy(fixture, &private).unwrap();
    (
        dir,
        private.into_os_string().into_string().unwrap(),
        public.into_os_string().into_string().unwrap(),
    )
}

pub fn signing_key() -> Result<SigningKey, String> {
    let (_dir, private, public) = paths();
    SigningKey::load(&private, &public)
}

/// Keep the directory alive through AuthServer::load.
#[must_use]
pub fn configure(cfg: &mut setjoin_auth::Config) -> TempDir {
    let (dir, private, public) = paths();
    cfg.oidc_private_key = private;
    cfg.oidc_public_key = public;
    dir
}
