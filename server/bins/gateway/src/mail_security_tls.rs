//! Thin gateway adapter; logic lives in `setjoin_mail_security::http::tls`.
pub use setjoin_mail_security::http::tls::{import_dir_from_env, DEFAULT_CACHE_DIR};

pub fn import_dir_from_settings(settings: &crate::configuration::Settings) -> String {
    format!("{}/imported", settings.string("tls.autocert_cache_dir"))
}
