//! HTTP, JMAP, DAV and streaming adapters. Authentication, transport and
//! service bindings live here. Untrusted requests cannot construct principals.

pub use setjoin_blobs::retention as blob_retention;
pub use setjoin_calendar::http::{contacts_csv, contacts_vcard};
pub use setjoin_calendar_format as ics;
pub use setjoin_http_wire::problem;
pub use setjoin_mail_security::http::link_protect_pages;
pub use setjoin_mail_security::http::{
    dlp as mail_security_dlp, input as mail_security_input, smime as mail_security_smime,
    spam as mail_security_spam, threat as mail_security_threat,
};
pub use setjoin_meet::livekit as meet_livekit;
pub use setjoin_platform::{acme, discovery};

pub mod routes;
pub use forwarded::{ClientIdentity, TrustedProxies};
pub use proxy::Upstream;
pub use routes::{BoxFuture, Intercept, RequestContext};
pub type BoxError = Box<dyn std::error::Error + Send + Sync>;
/// Streaming body for adapters and the setjoind listener.
pub type Body = http_body_util::combinators::BoxBody<bytes::Bytes, BoxError>;
pub mod admin_identity_input;
pub mod assist;
pub mod attachment;
pub mod blobs;
pub mod booking_mail;
pub mod caldav;
pub mod calendar;
pub mod carddav;
pub mod catchall;
pub mod chat;
pub mod chat_b;
pub mod chat_channels;
pub mod chat_compliance;
mod chat_compliance_export;
pub mod chat_unfurl;
pub mod compliance;
mod compliance_export;
pub mod configuration;
pub mod contacts;
pub mod dav_auth;
pub mod deny;
pub mod drive;
pub mod drive_native;
pub mod exchange;
pub mod exchange_deletion;
pub mod f15;
pub mod f16;
pub mod federation_typing;
pub mod forwarded;
mod guest_allowlist;
pub mod guests_input;
pub mod http_gate;
pub mod jmap;
pub mod link_protect;
pub mod mailboxes;
pub mod meet;
pub mod metrics;
pub mod office;
pub mod office_provider;
pub mod proxy;
pub mod recovery;
pub mod recovery_begin;
pub mod recovery_finalize;
pub mod retention_audit;
pub mod rtc;
pub mod search_facade;
pub mod served_stats;
pub mod setup_control;
pub mod subscription_sync;
pub mod surface;
pub mod telemetry;
pub mod translate;

use setjoin_worker_adapters::{blob_gc, recovery_worker};
