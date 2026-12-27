//! I01 Stage A (#1178). Admit one personal draft per approved monthly report PDF.
//! The caller supplies the trusted report record and current tenant allowlist,
//! and keeps the same guard across retries. No persistence or delivery hooks.
#![forbid(unsafe_code)]

use sha2::{Digest, Sha256};
use std::collections::BTreeSet;

/// Same raw attachment limit as the I01 spreadsheet exporter.
pub const MAX_PDF_BYTES: usize = 8 * 1024 * 1024;

#[derive(Clone, Copy)]
pub enum Approval {
    Unapproved,
    Approved { pdf_sha256: [u8; 32] },
}

#[derive(Clone, Copy)]
pub struct MonthlyReport {
    pub tenant_id: i64,
    pub report_id: i64,
    pub approval: Approval,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Delivery {
    DraftOnly,
    AutoSend,
}

#[derive(Clone, Copy)]
pub struct DraftRequest<'a> {
    pub recipient: &'a str,
    pub pdf: &'a [u8],
    pub delivery: Delivery,
}

#[derive(Clone, Copy, Debug, Eq, Ord, PartialEq, PartialOrd)]
pub struct IdempotencyKey {
    pub tenant_id: i64,
    pub report_id: i64,
    pub pdf_sha256: [u8; 32],
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Denial {
    AutoSendForbidden,
    InvalidReport,
    Unapproved,
    InvalidRecipient,
    DomainNotAllowed,
    PdfTooLarge,
    InvalidPdf,
    DigestMismatch,
    DuplicateDraft,
}

/// A single recipient and the exact immutable attachment that passed admission.
#[must_use]
pub struct DraftOnly<'a> {
    key: IdempotencyKey,
    recipient: &'a str,
    pdf: &'a [u8],
}

impl<'a> DraftOnly<'a> {
    pub const SUBJECT: &'static str = "Monthly report";
    pub const FILENAME: &'static str = "monthly-report.pdf";
    pub const CONTENT_TYPE: &'static str = "application/pdf";

    pub fn idempotency_key(&self) -> IdempotencyKey {
        self.key
    }

    pub fn recipient(&self) -> &'a str {
        self.recipient
    }

    pub fn pdf(&self) -> &'a [u8] {
        self.pdf
    }
}

#[derive(Default)]
pub struct DraftGuard {
    admitted: BTreeSet<IdempotencyKey>,
}

impl DraftGuard {
    pub fn prepare<'a>(
        &mut self,
        report: MonthlyReport,
        allowed_domains: &[&str],
        request: DraftRequest<'a>,
    ) -> Result<DraftOnly<'a>, Denial> {
        if request.delivery != Delivery::DraftOnly {
            return Err(Denial::AutoSendForbidden);
        }
        if report.tenant_id <= 0 || report.report_id <= 0 {
            return Err(Denial::InvalidReport);
        }
        let Approval::Approved { pdf_sha256 } = report.approval else {
            return Err(Denial::Unapproved);
        };
        let domain = recipient_domain(request.recipient).ok_or(Denial::InvalidRecipient)?;
        if !allowed_domains
            .iter()
            .any(|d| d.eq_ignore_ascii_case(domain))
        {
            return Err(Denial::DomainNotAllowed);
        }
        if request.pdf.len() > MAX_PDF_BYTES {
            return Err(Denial::PdfTooLarge);
        }
        if !request.pdf.starts_with(b"%PDF-") {
            return Err(Denial::InvalidPdf);
        }
        let actual: [u8; 32] = Sha256::digest(request.pdf).into();
        if actual != pdf_sha256 {
            return Err(Denial::DigestMismatch);
        }

        // Changing the recipient cannot mint another draft for the same export.
        let key = IdempotencyKey {
            tenant_id: report.tenant_id,
            report_id: report.report_id,
            pdf_sha256: actual,
        };
        if !self.admitted.insert(key) {
            return Err(Denial::DuplicateDraft);
        }
        Ok(DraftOnly {
            key,
            recipient: request.recipient,
            pdf: request.pdf,
        })
    }
}

// Match I01's single ASCII dot-atom mailbox syntax. Never parse a header list.
fn recipient_domain(address: &str) -> Option<&str> {
    if address.len() > 254 {
        return None;
    }
    let (local, domain) = address.split_once('@')?;
    let valid_local = local.len() <= 64
        && local.split('.').all(|atom| {
            !atom.is_empty()
                && atom
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || b"!#$%&'*+-/=?^_`{|}~".contains(&b))
        });
    let valid_domain = domain.contains('.')
        && domain.split('.').all(|label| {
            (1..=63).contains(&label.len())
                && !label.starts_with('-')
                && !label.ends_with('-')
                && label
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || b == b'-')
        });
    (valid_local && valid_domain).then_some(domain)
}

#[cfg(test)]
mod tests {
    use super::*;

    const PDF: &[u8] = b"%PDF-1.7\nMonthly report\n%%EOF";
    const ALLOWED: &[&str] = &["example.org"];
    const REQUEST: DraftRequest<'static> = DraftRequest {
        recipient: "finance+reports@Example.ORG",
        pdf: PDF,
        delivery: Delivery::DraftOnly,
    };

    fn approved(pdf: &[u8]) -> MonthlyReport {
        MonthlyReport {
            tenant_id: 7,
            report_id: 42,
            approval: Approval::Approved {
                pdf_sha256: Sha256::digest(pdf).into(),
            },
        }
    }

    #[test]
    fn requires_positive_tenant_and_report_ids() {
        let mut guard = DraftGuard::default();
        for (tenant_id, report_id) in [(0, 42), (7, -1)] {
            let report = MonthlyReport {
                tenant_id,
                report_id,
                ..approved(PDF)
            };
            assert_eq!(
                guard.prepare(report, ALLOWED, REQUEST).err(),
                Some(Denial::InvalidReport)
            );
        }
    }

    #[test]
    fn unapproved_report_does_not_consume_the_key() {
        let mut guard = DraftGuard::default();
        let pending = MonthlyReport {
            approval: Approval::Unapproved,
            ..approved(PDF)
        };
        assert_eq!(
            guard.prepare(pending, ALLOWED, REQUEST).err(),
            Some(Denial::Unapproved)
        );
        assert!(guard.prepare(approved(PDF), ALLOWED, REQUEST).is_ok());
    }

    #[test]
    fn changed_pdf_requires_new_approval() {
        let changed = DraftRequest {
            pdf: b"%PDF-1.7\nAltered\n%%EOF",
            ..REQUEST
        };
        let mut guard = DraftGuard::default();
        assert_eq!(
            guard.prepare(approved(PDF), ALLOWED, changed).err(),
            Some(Denial::DigestMismatch)
        );
        assert!(guard.prepare(approved(PDF), ALLOWED, REQUEST).is_ok());
    }

    #[test]
    fn matching_digest_cannot_replace_pdf_magic_at_byte_zero() {
        let mut guard = DraftGuard::default();
        for pdf in [b"".as_slice(), b"%PDF", b" %PDF-1.7", b"plain text"] {
            let request = DraftRequest { pdf, ..REQUEST };
            assert_eq!(
                guard.prepare(approved(pdf), ALLOWED, request).err(),
                Some(Denial::InvalidPdf)
            );
        }
    }

    #[test]
    fn size_cap_is_inclusive() {
        let mut guard = DraftGuard::default();
        let mut bytes = PDF.to_vec();
        bytes.resize(MAX_PDF_BYTES, 0);
        let report = approved(&bytes);
        let request = DraftRequest {
            pdf: &bytes,
            ..REQUEST
        };
        assert!(guard.prepare(report, ALLOWED, request).is_ok());
        bytes.push(0);
        let oversized = DraftRequest {
            pdf: &bytes,
            ..REQUEST
        };
        assert_eq!(
            guard.prepare(report, ALLOWED, oversized).err(),
            Some(Denial::PdfTooLarge)
        );
    }

    #[test]
    fn requires_one_mailbox_and_an_exact_allowed_domain() {
        let mut guard = DraftGuard::default();
        let report = approved(PDF);
        for recipient in [
            "a@example.org,b@example.org",
            "a@example.org\r\nBcc: b@example.org",
            "a@elsewhere.org@example.org",
            "a..b@example.org",
            "@example.org",
        ] {
            let request = DraftRequest {
                recipient,
                ..REQUEST
            };
            assert_eq!(
                guard.prepare(report, ALLOWED, request).err(),
                Some(Denial::InvalidRecipient)
            );
        }
        for recipient in [
            "a@sub.example.org",
            "a@example.org.evil",
            "a@badexample.org",
        ] {
            let request = DraftRequest {
                recipient,
                ..REQUEST
            };
            assert_eq!(
                guard.prepare(report, ALLOWED, request).err(),
                Some(Denial::DomainNotAllowed)
            );
        }
        assert_eq!(
            guard.prepare(report, &[], REQUEST).err(),
            Some(Denial::DomainNotAllowed)
        );
        assert!(guard.prepare(report, ALLOWED, REQUEST).is_ok());
    }

    #[test]
    fn auto_send_is_denied_and_success_stops_at_draft_only() -> Result<(), Denial> {
        let mut guard = DraftGuard::default();
        let report = approved(PDF);
        let send = DraftRequest {
            delivery: Delivery::AutoSend,
            ..REQUEST
        };
        assert_eq!(
            guard.prepare(report, ALLOWED, send).err(),
            Some(Denial::AutoSendForbidden)
        );
        let draft: DraftOnly<'_> = guard.prepare(report, ALLOWED, REQUEST)?;
        assert_eq!(draft.recipient(), REQUEST.recipient);
        assert_eq!(draft.pdf(), PDF);
        assert_eq!(DraftOnly::CONTENT_TYPE, "application/pdf");
        Ok(())
    }

    #[test]
    fn one_draft_per_tenant_report_and_pdf_even_if_recipient_changes() -> Result<(), Denial> {
        let mut guard = DraftGuard::default();
        let report = approved(PDF);
        let first = guard.prepare(report, ALLOWED, REQUEST)?;
        assert_eq!(
            first.idempotency_key(),
            IdempotencyKey {
                tenant_id: 7,
                report_id: 42,
                pdf_sha256: Sha256::digest(PDF).into(),
            }
        );
        for recipient in [REQUEST.recipient, "other@example.org"] {
            let retry = DraftRequest {
                recipient,
                ..REQUEST
            };
            assert_eq!(
                guard.prepare(report, ALLOWED, retry).err(),
                Some(Denial::DuplicateDraft)
            );
        }
        let other_tenant = MonthlyReport {
            tenant_id: 8,
            ..report
        };
        let other_report = MonthlyReport {
            report_id: 43,
            ..report
        };
        assert!(guard.prepare(other_tenant, ALLOWED, REQUEST).is_ok());
        assert!(guard.prepare(other_report, ALLOWED, REQUEST).is_ok());
        let revised = DraftRequest {
            pdf: b"%PDF-1.7\nRevised\n%%EOF",
            ..REQUEST
        };
        assert!(guard
            .prepare(approved(revised.pdf), ALLOWED, revised)
            .is_ok());
        Ok(())
    }
}
