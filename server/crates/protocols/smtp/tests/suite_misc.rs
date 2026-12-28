//! Consolidated integration test suite `suite_misc` (preserves exact submodule test coverage).

#[allow(dead_code)]
#[path = "support/auth_blobs.rs"]
pub mod auth_blobs;
#[allow(dead_code)]
#[path = "support/auth_dns.rs"]
pub mod auth_dns;
#[allow(clippy::if_same_then_else, dead_code)]
#[path = "../../../../bins/setjoind/tests/common/commit.rs"]
pub mod commit;
#[path = "support/dkim.rs"]
mod dkim;
#[allow(dead_code)]
#[path = "support/pipeline.rs"]
pub mod pipeline;
#[path = "../../../../tests/conformance/spam-trainer/reference.rs"]
mod reference;
#[path = "support/smtp_peer.rs"]
mod smtp_peer;
#[allow(dead_code)]
#[path = "support/outbound.rs"]
pub mod support;

#[path = "faults.rs"]
mod faults;
#[path = "fixture_expiry.rs"]
mod fixture_expiry;
#[path = "mail_auth.rs"]
mod mail_auth;
#[path = "outbound.rs"]
mod outbound;
#[path = "outbound_lifecycle.rs"]
mod outbound_lifecycle;
#[path = "outbound_pqc.rs"]
mod outbound_pqc;
#[path = "pem_hot_reload.rs"]
mod pem_hot_reload;
#[path = "secfix_inbound.rs"]
mod secfix_inbound;
#[path = "secfix_wave6a.rs"]
mod secfix_wave6a;
#[path = "session.rs"]
mod session;
#[path = "submission.rs"]
mod submission;
#[path = "submission_fence.rs"]
mod submission_fence;
#[path = "transport.rs"]
mod transport;
#[path = "transport_dns.rs"]
mod transport_dns;

#[path = "coexistence_relay_e2e.rs"]
mod coexistence_relay_e2e;
#[path = "ex13_17_coexistence_pg_e2e.rs"]
mod ex13_17_coexistence_pg_e2e;

async fn smtp_receipts(owner: &tokio_postgres::Client, command: &str) -> i64 {
    owner
        .query_one(
            "SELECT count(*) FROM public.rust_operation_receipts WHERE family='smtp' AND command=$1",
            &[&command],
        )
        .await
        .unwrap()
        .get(0)
}

const SUPPRESS_RECEIPT: &str = "
    CREATE FUNCTION public.smtp_drop_receipt() RETURNS trigger LANGUAGE plpgsql AS $$
    BEGIN RETURN NULL; END $$;
    CREATE TRIGGER smtp_drop_receipt BEFORE INSERT ON public.rust_operation_receipts
        FOR EACH ROW WHEN (NEW.family='smtp') EXECUTE FUNCTION public.smtp_drop_receipt();";
const RESTORE_RECEIPT: &str = "
    DROP TRIGGER smtp_drop_receipt ON public.rust_operation_receipts;
    DROP FUNCTION public.smtp_drop_receipt();";
