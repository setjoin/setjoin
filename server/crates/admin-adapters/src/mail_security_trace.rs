//! Thin gateway adapter; logic lives in `setjoin_mail_security::http::trace`.
pub use setjoin_mail_security::http::trace::{
    jmap_base_from_listen_addr, TraceConfig, DEFAULT_JMAP_BASE,
};

pub fn trace_config_from_settings(settings: &crate::configuration::Settings) -> TraceConfig {
    let host = settings.string("hostname");
    let host = if host.is_empty() {
        "localhost"
    } else {
        host.as_str()
    };
    let internal = settings.string("internal.domains");
    let internal = if internal.is_empty() {
        host
    } else {
        internal.as_str()
    };
    let listen = std::env::var("GATEWAY_LISTEN")
        .ok()
        .filter(|v| !v.trim().is_empty())
        .unwrap_or_else(|| settings.string("listen.addr"));
    TraceConfig::new(Some(
        setjoin_mail_security::received::Identity::from_config(host, internal),
    ))
    .with_jmap_base(&jmap_base_from_listen_addr(&listen))
}
