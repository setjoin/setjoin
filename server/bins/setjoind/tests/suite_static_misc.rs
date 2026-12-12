//! Consolidated integration test suite `suite_static_misc` (preserves exact submodule test coverage).

#[allow(dead_code)]
pub mod common;
use common::mux_oracle::reply;

#[path = "catchall_routes.rs"]
mod catchall_routes;
#[path = "gateway_config_runtime.rs"]
mod gateway_config_runtime;
mod public_auth;
#[path = "static2_health.rs"]
mod static2_health;
#[path = "static_assets.rs"]
mod static_assets;
