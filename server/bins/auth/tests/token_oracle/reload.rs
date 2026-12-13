//! Isolated operator settings for successful, failed and restored reloads.
//! Restore the original environment even if an assertion unwinds the case.
use super::*;

pub(super) const INITIAL: &str = "idlogin3-internal-test-key";
const ROTATED: &str = "idlogin3-rotated-test-key";

pub(super) struct ConfigFile {
    path: std::path::PathBuf,
    saved: Vec<(&'static str, Option<std::ffi::OsString>)>,
}

impl Drop for ConfigFile {
    fn drop(&mut self) {
        for (key, value) in &self.saved {
            if let Some(v) = value {
                std::env::set_var(key, v)
            } else {
                std::env::remove_var(key)
            }
        }
        if let Err(e) = std::fs::remove_file(&self.path) {
            if !std::thread::panicking() {
                panic!("remove temporary reload file: {e}")
            }
        }
    }
}

pub(super) fn result(invalid: bool) -> Expected {
    let (status, body) = if invalid {
        (
            500,
            json!({"error":"config reload failed: JWT_EXPIRY must be greater than zero and no more than 720h"}),
        )
    } else {
        (
            200,
            json!({"rearmed":["internal_api_key"],"restart_required":["threat_settings","jwt_secret_derived_material","sso_and_authn_boot_options"]}),
        )
    };
    (status, json!({"content-type":"application/json"}), body)
}

impl ConfigFile {
    pub(super) fn new(secret: &str) -> Result<Self, Err> {
        let path =
            std::env::temp_dir().join(format!("setjoin-auth-reload-{}.yaml", uuid::Uuid::new_v4()));
        let mut options = std::fs::OpenOptions::new();
        options.write(true).create_new(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            options.mode(0o600);
        }
        options.open(&path)?;
        let saved = [
            "SETJOIN_CONFIG",
            "JWT_SECRET",
            "INTERNAL_API_KEY",
            "JWT_EXPIRY",
        ]
        .into_iter()
        .map(|key| (key, std::env::var_os(key)))
        .collect();
        let file = Self { path, saved };
        file.write(INITIAL, false)?;
        std::env::set_var("SETJOIN_CONFIG", &file.path);
        std::env::set_var("JWT_SECRET", secret);
        std::env::remove_var("INTERNAL_API_KEY");
        std::env::remove_var("JWT_EXPIRY");
        Ok(file)
    }

    fn write(&self, value: &str, invalid: bool) -> Result<(), Err> {
        let expiry = if invalid { "jwt:\n  expiry: 0s\n" } else { "" };
        std::fs::write(
            &self.path,
            format!("internal:\n  api_key: {value}\n{expiry}"),
        )?;
        Ok(())
    }

    pub(super) fn prepare(&self, kind: &str) -> Result<(), Err> {
        if matches!(kind, "rotation" | "failed-config" | "failed-restore") {
            self.write(ROTATED, kind == "failed-config")?;
        }
        Ok(())
    }

    pub(super) async fn verify(
        &self,
        addr: std::net::SocketAddr,
        case: &Scenario<'_>,
    ) -> Result<(), Err> {
        if !matches!(case.kind, "rotation" | "failed-config" | "failed-restore") {
            return Ok(());
        }
        let invalid = case.kind == "failed-config";
        let active = if invalid { INITIAL } else { ROTATED };
        for (path, payload, media) in [
            (
                "/auth/introspect",
                r#"{"token":"idlogin3-token-a"}"#,
                "application/json",
            ),
            (
                "/auth/revoke",
                "token=unknown",
                "application/x-www-form-urlencoded",
            ),
            (
                "/auth/scim/disable",
                r#"{"external_id":"unknown"}"#,
                "application/json",
            ),
            ("/admin/reload", "", "application/json"),
        ] {
            for key in [INITIAL, ROTATED] {
                let reply = request(
                    addr,
                    "POST",
                    path,
                    payload.into(),
                    &[
                        ("authorization", &format!("Bearer {key}")),
                        ("content-type", media),
                    ],
                )
                .await?;
                let expected = match (path, key == active) {
                    ("/auth/introspect" | "/auth/revoke", false) => {
                        problem(401, path, "unauthorized")
                    }
                    (_, false) => problem(401, "", "unauthorized"),
                    ("/auth/introspect", true) => case.active_token(false),
                    ("/auth/revoke", true) => (200, json!({}), json!("")),
                    ("/auth/scim/disable", true) => {
                        outcome::wire(200, json!({"reason":"user not found","revoked":false}))
                    }
                    ("/admin/reload", true) => result(invalid),
                    _ => unreachable!(),
                };
                factors::verify(path, reply, expected)?;
            }
        }
        if case.kind == "failed-restore" {
            self.write(INITIAL, true)?;
            Self::reload(addr, active, true).await?;
        }
        self.write(INITIAL, false)?;
        Self::reload(addr, active, false).await?;
        Self::reload(addr, INITIAL, false).await
    }

    async fn reload(addr: std::net::SocketAddr, key: &str, invalid: bool) -> Result<(), Err> {
        let path = "/admin/reload";
        let reply = request(
            addr,
            "POST",
            path,
            String::new(),
            &[("authorization", &format!("Bearer {key}"))],
        )
        .await?;
        factors::verify(path, reply, result(invalid))
    }
}
