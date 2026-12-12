//! Worker stores, protocol-independent delivery jobs and their lease supervisor.
//! The host supplies verified worker credentials and owns the lifecycle.

pub use setjoin_blobs::retention as blob_retention;
pub use setjoin_meet::livekit as meet_livekit;
pub mod admin_job_workers;
pub mod blob_cleanup;
pub mod blob_gc;
pub mod booking_worker;
pub mod chat_workers;
pub mod cron_catalog;
pub mod directory_sync_workers;
pub mod dmarc_report;
pub mod drive_workers;
pub mod guest_mail;
pub mod guest_worker;
pub mod health_alerts;
pub mod mail_workers;
pub mod mdm_notify;
pub mod meet_worker;
pub mod notify_drain;
pub mod push_drain;
pub mod recovery_worker;
pub mod secevents;
pub mod smtp_events;
pub mod smtp_outbound;
pub mod spam_trainer;
pub mod supervisor;
pub mod switch_observer;
pub mod tls_rpt;
pub mod user_risk_worker;
pub mod webhook;
pub mod workers;
