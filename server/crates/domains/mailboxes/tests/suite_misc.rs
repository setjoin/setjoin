//! Consolidated integration test suite `suite_misc` (preserves exact submodule test coverage).

#[path = "mimeutil_vectors.rs"]
mod mimeutil_vectors;
#[path = "ziparchive.rs"]
mod ziparchive;
#[path = "recoverable_quotas_e2e.rs"]
mod recoverable_quotas_e2e;
#[path = "mail_u03_sent_copy_policy_e2e.rs"]
mod mail_u03_sent_copy_policy_e2e;

#[path = "mail_u10_account_switch_iso_e2e.rs"]
mod mail_u10_account_switch_iso_e2e;

#[path = "mail_a10_classic_sync_e2e.rs"]
mod mail_a10_classic_sync_e2e;

#[path = "mail_a13_shared_offline_e2e.rs"]
mod mail_a13_shared_offline_e2e;

#[path = "mail_a08_task_followup_e2e.rs"]
mod mail_a08_task_followup_e2e;

#[path = "mail_a14_std_client_exchange_e2e.rs"]
mod mail_a14_std_client_exchange_e2e;

#[path = "exchange_t04_win_cache_continuity_e2e.rs"]
mod exchange_t04_win_cache_continuity_e2e;

#[path = "exchange_t05_mac_cache_continuity_e2e.rs"]
mod exchange_t05_mac_cache_continuity_e2e;

#[path = "exchange_t08_mailbox_reconcile_e2e.rs"]
mod exchange_t08_mailbox_reconcile_e2e;

#[path = "exchange_t09_post_cutover_recovery_e2e.rs"]
mod exchange_t09_post_cutover_recovery_e2e;

#[path = "ext_a12_legacy_profile_cache_e2e.rs"]
mod ext_a12_legacy_profile_cache_e2e;
