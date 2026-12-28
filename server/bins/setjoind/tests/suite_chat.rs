//! Chat and Compliance HTTP, PostgreSQL and object storage integration tests.

pub mod common;
#[path = "common/office_s3.rs"]
pub mod image_s3;

mod chat_admin;
mod chat_channels;
mod chat_compliance;
mod chat_contract; // precheck: helper
mod chat_messages;
mod compliance_routes;
mod dm_dlp_export_e2e;
mod ediscovery;
mod retention_audit;
