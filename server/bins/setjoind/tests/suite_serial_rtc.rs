//! Consolidated integration test suite `suite_serial_rtc` (preserves exact submodule test coverage).

pub mod common;
use common::BoxError;
#[path = "common/meet_fixture.rs"]
mod meet_fixture; // precheck: helper

#[path = "rtc_dispatch.rs"]
mod rtc_dispatch;
#[path = "rtc_recorded.rs"]
mod rtc_recorded;
