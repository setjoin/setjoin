//! Live HTTP, PostgreSQL and storage checks for blob and attachment transfers.

pub mod common;

mod f16_download;
mod f16_http;
mod f16_storage;

#[path = "attachment_transfer.rs"]
mod attachment_transfer;
#[path = "blob_download.rs"]
mod blob_download;
#[path = "blob_read_conditions.rs"]
mod blob_read_conditions;
#[path = "blob_upload.rs"]
mod blob_upload;
