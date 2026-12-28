//! Consolidated integration test suite `suite_misc` (preserves exact submodule test coverage).

#[path = "ad_discovery.rs"]
mod ad_discovery;
#[path = "ldap_client.rs"]
mod ldap_client;
#[path = "abp_gal_oab_e2e.rs"]
mod abp_gal_oab_e2e;

#[path = "dir_h04_identity_mapping_e2e.rs"]
mod dir_h04_identity_mapping_e2e;

#[path = "exchange_t06_ad_revocation_e2e.rs"]
mod exchange_t06_ad_revocation_e2e;
