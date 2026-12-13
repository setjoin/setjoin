//! Serialize tests that initialize the shared upload fixtures.
pub static SERIAL: tokio::sync::Mutex<()> = tokio::sync::Mutex::const_new(());
