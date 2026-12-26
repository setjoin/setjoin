//! I02. Interruptible monthly report generation in a caller-owned personal store.
//! Each operation rechecks current authority and the original approval. The
//! stored output, never a caller's last acknowledgement, determines what is next.

use crate::monthly_report::{
    MonthlyReportDraft, MonthlyReportError as Error, MonthlyReportRequest, MonthlyReportStore,
    ReportPdf, Stored,
};
use crate::print_pdf::CanonicalHasher;
use crate::{ExcelDate, Workbook};

/// The caller must check the credential and current permissions on every call.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Access {
    Current,
    StaleCredential,
    ExpiredToken,
    PermissionRevoked,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Approval {
    PersonalDraft,
    B11MailMerge,
    B12MailMerge,
}

/// Fresh caller evidence. No credential or batch grant is kept in the store.
#[derive(Clone, Copy, Debug)]
pub struct RunInputs<'a> {
    pub xlsx: &'a [u8],
    pub report: &'a MonthlyReportRequest,
    pub actor_id: &'a str,
    pub policy_revision: &'a str,
    pub access: Access,
    pub approval: Approval,
    /// The plan always requires one PDF with the approved pages and totals
    /// and one personal draft. Optionally pin the exact PDF bytes as well.
    pub expected_pdf_sha256: Option<&'a str>,
}

/// Latest committed output. Only a confirmed draft is visible in the mailbox.
#[derive(Debug, PartialEq)]
pub enum RunState<'a> {
    Bound,
    SourceAdmitted,
    PdfExported { sha256: &'a str },
    ArtifactAttached { sha256: &'a str },
    Confirmed(&'a MonthlyReportDraft),
}

pub(crate) enum Pending {
    Bound,
    Admitted(Box<Workbook>),
    Exported(Box<ReportPdf>),
    Attached(Box<MonthlyReportDraft>),
}

impl RunInputs<'_> {
    fn authorize(&self) -> Result<(), Error> {
        match self.access {
            Access::Current => (),
            Access::StaleCredential => return Err(Error::StaleCredential),
            Access::ExpiredToken => return Err(Error::ExpiredToken),
            Access::PermissionRevoked => return Err(Error::PermissionRevoked),
        }
        if self.approval != Approval::PersonalDraft {
            return Err(Error::BatchApprovalForbidden);
        }
        Ok(())
    }

    fn binding(&self) -> Result<(ExcelDate, String), Error> {
        if [self.actor_id, self.policy_revision]
            .iter()
            .any(|id| id.len() > 256 || id.trim().is_empty() || id.contains(char::is_control))
            || self.expected_pdf_sha256.is_some_and(|digest| {
                digest.len() != 64
                    || !digest
                        .bytes()
                        .all(|b| b.is_ascii_digit() || matches!(b, b'a'..=b'f'))
            })
        {
            return Err(Error::InvalidRunBinding);
        }
        let (date, report_key) = self.report.validate(self.xlsx)?;
        let mut hash = CanonicalHasher::with_domain(b"setjoin-monthly-report-one-pdf-one-draft-v1");
        hash.string(&report_key);
        hash.string(self.actor_id);
        hash.string(self.policy_revision);
        hash.opt_string(self.expected_pdf_sha256);
        Ok((date, hash.finish()))
    }

    fn verify(&self, run_id: &str) -> Result<ExcelDate, Error> {
        self.authorize()?;
        let (date, key) = self.binding().map_err(|_| Error::NewRunRequired)?;
        if key != run_id {
            return Err(Error::NewRunRequired);
        }
        Ok(date)
    }

    /// Explicit start is the only operation that can allocate a run. Repeating
    /// the same approval retains all existing outputs, edits and tombstones.
    pub fn start(&self, store: &mut MonthlyReportStore) -> Result<String, Error> {
        self.authorize()?;
        let (_, key) = self.binding()?;
        let record = store
            .records
            .entry(key.clone())
            .or_insert(Stored::Pending(Pending::Bound));
        read_output(record)?;
        Ok(key)
    }

    /// Inspect a possibly lost acknowledgement without performing any work.
    pub fn read_back<'a>(
        &self,
        store: &'a MonthlyReportStore,
        run_id: &str,
    ) -> Result<RunState<'a>, Error> {
        self.verify(run_id)?;
        read_output(store.records.get(run_id).ok_or(Error::UnknownRun)?)
    }

    /// Read the committed record and perform at most one missing step.
    /// An error leaves the last successful output available for inspection.
    pub fn resume<'a>(
        &self,
        store: &'a mut MonthlyReportStore,
        run_id: &str,
    ) -> Result<RunState<'a>, Error> {
        let date = self.verify(run_id)?;
        let record = store.records.get_mut(run_id).ok_or(Error::UnknownRun)?;
        let Stored::Pending(pending) = record else {
            return read_output(record);
        };
        // Finish fallible work before replacing the previous checkpoint.
        match pending {
            Pending::Bound => {
                let book = MonthlyReportRequest::admit(self.xlsx, date)?;
                *pending = Pending::Admitted(Box::new(book));
            }
            Pending::Admitted(book) => {
                let pdf = self.report.export(book)?;
                if self
                    .expected_pdf_sha256
                    .is_some_and(|expected| expected != pdf.sha256)
                {
                    return Err(Error::PdfMismatch);
                }
                *pending = Pending::Exported(Box::new(pdf));
            }
            // Move the verified bytes through both remaining steps without
            // copying them or reopening the workbook.
            Pending::Exported(_) | Pending::Attached(_) => {
                *record = match std::mem::replace(pending, Pending::Bound) {
                    Pending::Exported(pdf) => {
                        let draft = self.report.attach(run_id.to_owned(), *pdf);
                        Stored::Pending(Pending::Attached(Box::new(draft)))
                    }
                    Pending::Attached(draft) => Stored::Personal {
                        draft,
                        modified: false,
                    },
                    other => Stored::Pending(other),
                };
            }
        }
        read_output(record)
    }
}

fn read_output(record: &Stored) -> Result<RunState<'_>, Error> {
    Ok(match record {
        Stored::Pending(Pending::Bound) => RunState::Bound,
        Stored::Pending(Pending::Admitted(_)) => RunState::SourceAdmitted,
        Stored::Pending(Pending::Exported(pdf)) => RunState::PdfExported {
            sha256: &pdf.sha256,
        },
        Stored::Pending(Pending::Attached(draft)) => RunState::ArtifactAttached {
            sha256: &draft.pdf_sha256,
        },
        _ => RunState::Confirmed(record.confirmed()?),
    })
}
