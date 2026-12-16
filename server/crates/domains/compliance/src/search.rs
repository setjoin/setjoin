//! Request-owned search jobs: static SQL contract `sql::SEARCH_START`, while background
//! execution runs in `crates/http-adapters/src/compliance.rs`.
pub use super::sql::SEARCH_START;
