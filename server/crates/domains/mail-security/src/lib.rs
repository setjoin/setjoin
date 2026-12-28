//! Mail security (F06): quarantine, queue, spam, TLS, DMARC, DLP, threat, message trace and
//! S/MIME routes. Foundation dependencies only (`authz`, `contracts`, `db`, `pg`, `mime`) and no
//! other family crate. See DOX.md for the nine-slice map and per-slice contracts.
//!
//! The actor and mailbox come from sealed principals (`UserPrincipal`, `MailboxPrincipal`,
//! `AdminPermissionProof`); path ids, query strings and bodies name targets but never grant
//! authority. Permissions and domain scope are resolved live per request via `TxFactory`.
//! The HTTP wire crate defines input validation and Problem Details.
#![forbid(unsafe_code)]
pub mod arc_chain_depth_guard;
pub mod arc_chain_order_pin_guard;
pub mod arc_chain_seal_continuity_guard;
pub mod arc_chain_seal_guard;
pub mod arc_chain_validator;
pub mod arc_instance_chain_cap_guard;
pub mod arc_seal_chain_guard;
pub mod arc_signer_policy;
pub mod attachment_receipt_guard;
pub mod bimi_cache_guard;
pub mod bimi_svg_policy_guard;
pub mod bimi_svg_tiny_ps_cap_guard;
pub mod bimi_svg_tiny_ps_guard;
pub mod bimi_vmc_chain_guard;
pub mod bimi_vmc_issuer_pin_guard;
pub mod bimi_vmc_logo_pin_guard;
pub mod bimi_vmc_policy;
pub mod bimi_vmc_verify_guard;
pub mod cert_pin_rotate;
pub mod certificate;
pub mod dane_tlsa_guard;
pub mod dane_tlsa_rollover_guard;
pub mod dane_tlsa_verify_guard;
pub mod dkim_body_hash_cap_guard;
pub mod dkim_canon_abuse_guard;
pub mod dkim_canon_length_cap_guard;
pub mod dkim_ed25519_key_pin_guard;
pub mod dkim_header_oversign_guard;
pub mod dkim_key_bits_floor_guard;
pub mod dkim_key_bits_rsa_floor_guard;
pub mod dkim_key_length_floor_guard;
pub mod dkim_key_rotation_plan;
pub mod dkim_multiple_sig_tie_guard;
pub mod dkim_rotation_ledger;
pub mod dkim_rsa_sha1_ban_guard;
pub mod dkim_selector_expiry_guard;
pub mod dkim_selector_guard;
pub mod dkim_selector_rot_cap_guard;
pub mod dlp;
pub mod dmarc;
pub mod dmarc_align_policy_guard;
pub mod dmarc_aspf_adkim_mode_guard;
pub mod dmarc_forensic_redact_guard;
pub mod dmarc_pct_enforcement_floor_guard;
pub mod dmarc_pct_enforcement_guard;
pub mod dmarc_report_quota;
pub mod dmarc_rua_parser;
pub mod dmarc_rua_size_cap_guard;
pub mod dmarc_rua_target_guard;
pub mod dmarc_rua_target_pin_guard;
pub mod exchange_smime_facade;
pub mod http;
pub mod mobile_shared_send_guard;
pub mod mta_sts_cache_pin_guard;
pub mod mta_sts_enforcement_guard;
pub mod mta_sts_policy_fetch_guard;
pub mod mtasts_cache_guard;
pub mod pdf_draft_guard;
pub mod phish_url_rewrite_guard;
pub mod protected_mail_guard;
pub mod protected_mail_verification_guard;
pub mod quarantine;
pub mod quarantine_ttl_guard;
pub mod queue;
pub mod received;
pub mod sensitivity_label_guard;
pub mod smime;
pub mod smime_algo_downgrade_guard;
pub mod smime_cert_chain_guard;
pub mod spam;
pub mod spam_model;
pub mod spam_verdict_floor;
pub mod spf_all_mechanism_strict_guard;
pub mod spf_eval_depth_guard;
pub mod spf_include_cycle_guard;
pub mod spf_lookup_budget_guard;
pub mod spf_macro_expansion_cap_guard;
pub mod spf_macro_guard;
pub mod spf_ptr_deprecated_ban_guard;
pub mod spf_ptr_lookup_ban_guard;
pub mod spf_redirect_loop_guard;
pub mod sql;
pub mod threat;
pub mod tls;
pub mod tls_rpt_aggregate_guard;
pub mod tls_rpt_endpoint_pin_guard;
pub mod tlsrpt_report_parser;
pub mod trace;
pub mod worker;

pub use setjoin_http_wire::{json_string as s, json_text_line as done};
pub use sql::SQL_CONTRACTS;

use serde_json::json;
use setjoin_authz::principals::{TxFactory, UserPrincipal};
use setjoin_contracts::{
    authority::{AuthorityKey, ResourceScope},
    command::CommandEnvelope,
    ids::{ActorId, Digest, Generation, MailboxId, OperationId},
};
use setjoin_pg::{CommandOutcome, Row, StatementFailure};
use sha2::{Digest as _, Sha256};

pub const FAMILY: &str = "F06";

/// Any of these permissions grants mail console access.
pub const MAIL_CONSOLE: [&str; 5] = [
    "domains.read",
    "queue.read",
    "reports.read",
    "mail.pipeline",
    "mail.security",
];
/// The logs console requires an organization-wide grant.
pub const LOGS_CONSOLE: [&str; 1] = ["audit.read"];
/// `requireMailSecurity` (`permissions.PermMailSecurity`).
pub const MAIL_SECURITY: [&str; 1] = ["mail.security"];
/// `requireSecurityWrite`.
pub const SECURITY_WRITE: [&str; 1] = ["security.write"];
/// `requireQueueWrite`.
pub const QUEUE_WRITE: [&str; 1] = ["queue.write"];
/// `requireMailExport`.
pub const MAIL_EXPORT: [&str; 1] = ["mail.export"];

pub(crate) fn invalid() -> StatementFailure {
    StatementFailure {
        sqlstate: None,
        hint: None,
        message: "invalid mail security result".into(),
    }
}

pub(crate) fn deadline() -> std::time::Instant {
    std::time::Instant::now() + std::time::Duration::from_secs(30)
}

pub(crate) fn envelope(
    actor: ActorId,
    generation: Generation,
    operation: [u8; 16],
    payload: &str,
) -> CommandEnvelope<()> {
    CommandEnvelope {
        operation: OperationId(operation),
        authority: AuthorityKey {
            actor,
            scope: ResourceScope::User(actor),
            generation,
        },
        binding: setjoin_db::lifecycle::accepted_contract(),
        payload_digest: Digest(Sha256::digest(payload.as_bytes()).into()),
        command: (),
    }
}

pub(crate) fn mailbox_envelope(
    actor: ActorId,
    mailbox: MailboxId,
    operation: [u8; 16],
    payload: &str,
) -> CommandEnvelope<()> {
    CommandEnvelope {
        operation: OperationId(operation),
        authority: AuthorityKey {
            actor,
            scope: ResourceScope::Mailbox(mailbox),
            generation: Generation(1),
        },
        binding: setjoin_db::lifecycle::accepted_contract(),
        payload_digest: Digest(Sha256::digest(payload.as_bytes()).into()),
        command: (),
    }
}

/// Record denied console access in the audit log.
pub async fn console_denied(
    factory: &TxFactory,
    user: &UserPrincipal,
    path: &str,
    permission: &str,
    operation: [u8; 16],
) -> CommandOutcome<(), StatementFailure> {
    let before = json!({
        "actor": user.audit_meta().email,
        "target": path,
        "missingPermission": permission
    })
    .to_string();
    let env = envelope(user.user(), user.generation(), operation, &before);
    factory
        .run_user_write_contract_pipelined(
            user,
            &env,
            deadline(),
            &sql::CONSOLE_DENIED,
            &[&before, &path],
            |rows| {
                if rows.len() == 1 {
                    Ok(())
                } else {
                    Err(invalid())
                }
            },
        )
        .await
}

/// A signed decimal with no surrounding whitespace. Trace and threat reject
/// overflow, unlike the saturating query parser used for queue pagination.
fn signed_decimal(text: &str) -> Option<i64> {
    text.parse().ok()
}

pub(crate) fn first_i64(rows: &[Row]) -> Result<i64, StatementFailure> {
    rows.first()
        .and_then(|r| r.try_get::<_, i64>(0).ok())
        .ok_or_else(invalid)
}

#[cfg(test)]
mod tests {
    use super::*;

    // Trace (#327) falls back outside 1..=200. Threat (#326) caps positive limits.
    // Both reject overflow before applying the different offset bounds.
    #[test]
    fn trace_and_threat_page_bounds_are_applied_after_signed_decimal_parsing() {
        for invalid in [
            "",
            " 2",
            "2 ",
            "2\n",
            "+",
            "-",
            "++2",
            "+-2",
            "-+2",
            "--2",
            "1_2",
            "1e3",
            "２",
            "9223372036854775808",
            "+9223372036854775808",
            "-9223372036854775809",
        ] {
            assert_eq!(signed_decimal(invalid), None, "{invalid:?}");
            assert_eq!(trace::page(invalid, invalid), (50, 0), "{invalid:?}");
            assert_eq!(threat::page(invalid, invalid), (100, 0), "{invalid:?}");
        }
        assert_eq!(signed_decimal("-9223372036854775808"), Some(i64::MIN));
        assert_eq!(signed_decimal("+9223372036854775807"), Some(i64::MAX));
        for (limit, offset, trace_page, threat_page) in [
            ("+001", "+07", (1, 7), (1, 7)),
            ("-1", "-8", (50, 0), (100, 0)),
            ("-0", "0", (50, 0), (100, 0)),
            ("200", "1000000", (200, 1_000_000), (200, 1_000_000)),
            ("201", "1000001", (50, 1_000_000), (201, 1_000_001)),
            ("500", "-9223372036854775808", (50, 0), (500, 0)),
            (
                "501",
                "9223372036854775807",
                (50, 1_000_000),
                (500, i64::MAX),
            ),
            ("+9223372036854775807", "1", (50, 1), (500, 1)),
        ] {
            assert_eq!(trace::page(limit, offset), trace_page, "{limit}/{offset}");
            assert_eq!(threat::page(limit, offset), threat_page, "{limit}/{offset}");
        }
    }

    #[test]
    fn json_line_uses_json_escapes_and_leaves_html_characters_literal() {
        assert_eq!(
            done(s("周\\\"\0\t\n\r<>&")),
            "\"周\\\\\\\"\\u0000\\t\\n\\r<>&\"\n"
        );
        assert_eq!(done("[]\n".to_owned()), "[]\n\n");
    }
}
