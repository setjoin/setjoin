//! Consolidated integration test suite `suite_misc` (preserves exact submodule test coverage).

#[path = "ex13_15_16_migration_fence_pg_e2e.rs"]
mod ex13_15_16_migration_fence_pg_e2e;
#[path = "exchange_migration_e2e.rs"]
mod exchange_migration_e2e;
#[path = "process.rs"]
mod process;
#[path = "search_cli_db.rs"]
mod search_cli_db;
#[path = "work_dlq.rs"]
mod work_dlq;
