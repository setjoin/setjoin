//! User settings, profile and account behavior over live HTTP and PostgreSQL.

pub mod common;
mod settings_oracle;

#[path = "settings_a.rs"]
mod settings_a;
#[path = "settings_b.rs"]
mod settings_b;
#[path = "settings_c.rs"]
mod settings_c;
#[path = "settings_profile.rs"]
mod settings_profile;
