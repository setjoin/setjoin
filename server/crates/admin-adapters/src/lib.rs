//! Account, directory, policy, migration and platform adapters for setjoind.
//! These receive authenticated request context and explicit worker services.
//! They own neither listener selection nor a route registry.
pub mod ad_lifecycle_e2e;
pub mod admin_access_reviews;
pub mod admin_agent;
pub mod admin_identity;
pub mod admin_identity_v2;
pub mod admin_identity_v2_upgrade;
pub mod admin_org_policies;
pub mod admin_request_scope;
pub mod admin_scope_sets;
pub mod admin_sod;
pub mod admin_users_lifecycle;
pub mod agent;
mod approval_pages;
pub mod approvals;
pub mod auth_admin;
pub mod conditional_access;
mod conditional_access_more;
pub mod devices;
pub mod directory_sync;
mod directory_sync_input;
pub mod exchange_protocols_admin;
pub mod exchange_sidecar_admin;
pub mod guests;
mod identity_migration;
pub mod identity_self_service;
mod identity_smime;
pub mod mail_security;
pub mod mail_security_tls;
pub mod mail_security_trace;
pub mod mailbox_io;
pub mod migration;
pub mod migration_cutover_verify;
pub mod migration_runner;
pub mod offline;
pub mod platform;
pub mod platform_jobs;
pub mod platform_storage;
pub mod platform_terms;
pub mod platform_updates;
pub mod platform_webhooks;
mod problems;
pub mod pst_import;
pub mod rules;
pub mod scim;
pub mod sidecar_admin;
pub mod smime_trust;
pub mod user_settings;

// #1536 P2-1. Keep the crate-root import for the shared Stage A source
// until the adapter can depend on setjoin-office directly (see DOX.md).
use sidecar_admin::craft_sidecar_catalog;

use setjoin_http_adapters::{
    admin_identity_input, blob_retention, catchall, compliance, configuration, contacts_vcard,
    deny, guests_input, ics, jmap, mail_security_smime, mailboxes, meet_livekit, problem, proxy,
    routes, Body, BoxError, BoxFuture, Intercept, RequestContext,
};

use setjoin_worker_adapters::{
    blob_gc, blob_store, directory_sync_workers, guest_mail, guest_worker, webhook,
};
