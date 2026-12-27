//! Consolidated integration test suite `suite_calendar_mail` (preserves exact submodule test coverage).

mod calendar_mail_checks; // precheck: helper
pub mod calendar_oracle;
pub mod common;
pub mod contacts_oracle;
pub mod mailbox_io_oracle;
pub mod mailboxes_oracle;
pub mod migration_oracle;
pub mod offline_oracle;
mod rules_offline;
pub mod rules_oracle;

#[path = "calendar.rs"]
mod calendar;
#[path = "contacts.rs"]
mod contacts;
#[path = "mailbox_io.rs"]
mod mailbox_io;
#[path = "mailboxes.rs"]
mod mailboxes;
#[path = "migration.rs"]
mod migration;
#[path = "offline.rs"]
mod offline;
#[path = "rules.rs"]
mod rules;
