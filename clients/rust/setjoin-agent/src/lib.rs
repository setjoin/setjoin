//! Cross-platform Setjoin Agent Access CLI and `mcp-stdio` bridge (`#728`, ARCH-039).

#![forbid(unsafe_code)]

pub mod agent_bounds_guard;
pub mod auth;
pub mod cli;
pub mod client_recap_ocr_fence;
pub mod config;
pub mod domains;
pub mod error;
pub mod http;
pub mod mcp_stdio;
pub mod skill;
