//! Consolidated integration test suite `suite_misc` (preserves exact submodule test coverage).

#[path = "bounds.rs"]
mod bounds;
#[path = "capability_tx.rs"]
mod capability_tx;
#[path = "db_scope.rs"]
mod db_scope;
#[path = "listen_hub.rs"]
mod listen_hub;
#[path = "rls_full_matrix.rs"]
mod rls_full_matrix;
#[path = "rls_preflight.rs"]
mod rls_preflight;
#[path = "workers.rs"]
mod workers;
#[path = "erp_v030_pg_e2e.rs"]
mod erp_v030_pg_e2e;
#[path = "erp_v031_pg_e2e.rs"]
mod erp_v031_pg_e2e;
#[path = "erp_v032_pg_e2e.rs"]
mod erp_v032_pg_e2e;
#[path = "erp_v033_pg_e2e.rs"]
mod erp_v033_pg_e2e;
#[path = "erp_v034_pg_e2e.rs"]
mod erp_v034_pg_e2e;
#[path = "ex13_delegate_proxy_pg_e2e.rs"]
mod ex13_delegate_proxy_pg_e2e;
#[path = "ex13_ics_eas_pg_e2e.rs"]
mod ex13_ics_eas_pg_e2e;
#[path = "ex13_routing_abp_journal_pg_e2e.rs"]
mod ex13_routing_abp_journal_pg_e2e;
#[path = "ex13_quotas_pst_pg_e2e.rs"]
mod ex13_quotas_pst_pg_e2e;
#[path = "drive_dpv_reducers_pg_e2e.rs"]
mod drive_dpv_reducers_pg_e2e;
