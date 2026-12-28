//! I04 (#1048). Rehearse invoice export and notification without dispatching either effect.

use setjoin_contracts::ids::{ActorId, Digest};
use setjoin_office::native_macro_replay::{
    preflight, Action, Approver, EffectApproval, EffectScope, Error, Outcome, Rollback, Scope,
    Step, Target, Trace,
};
use setjoin_spreadsheet::{CellAddr, CellValue, Workbook};
use sha2::{Digest as _, Sha256};

const ARCHIVE: Action = Action::WriteDrive(Target {
    tenant_id: 7,
    id: 31,
});
const NOTIFY: Action = Action::SendMail(Target {
    tenant_id: 7,
    id: 32,
});
const CSV: &[u8] = b"invoice,total_cents\n42,3750\n";
const NOTICE: &[u8] = b"Invoice 42 is ready. Total due in cents: 3750.\n";

fn digest(bytes: &[u8]) -> Digest {
    Digest(Sha256::digest(bytes).into())
}

fn workflow() -> Scope {
    Scope {
        tenant_id: 7,
        actor: ActorId::new(11).expect("invoice owner"),
        workflow_id: 42,
        revision: 3,
    }
}

fn trace<A>(initial_state_sha256: Digest, steps: &[Step<A>]) -> Trace<'_, A> {
    Trace {
        scope: workflow(),
        initial_state_sha256,
        steps,
    }
}

fn step<A>(action: Action, input_sha256: Digest, outcome: Outcome<A>) -> Step<A> {
    Step {
        action,
        input_sha256,
        outcome,
    }
}

fn approvals() -> [EffectApproval<'static>; 2] {
    [(3, ARCHIVE, CSV, 21, "Lee"), (5, NOTIFY, NOTICE, 22, "Ari")].map(
        |(step, action, payload, actor, name)| EffectApproval {
            displayed: Some(EffectScope {
                workflow: workflow(),
                step,
                action,
                payload_sha256: digest(payload),
            }),
            approved_by: Some(Approver {
                tenant_id: 7,
                actor: ActorId::new(actor).expect("reviewer"),
                name,
            }),
        },
    )
}

// The approved amounts and artifact bytes are independent of the workbook calculation.
fn catalog() -> [Step; 5] {
    let total = digest(b"total_cents=3750");
    [
        step(
            Action::Calculate,
            digest(b"units=3,unit_cents=1250"),
            Outcome::Calculated(total),
        ),
        step(
            Action::RenderArtifact,
            total,
            Outcome::Artifact(digest(CSV)),
        ),
        step(ARCHIVE, digest(CSV), Outcome::Staged),
        step(
            Action::RenderArtifact,
            total,
            Outcome::Artifact(digest(NOTICE)),
        ),
        step(NOTIFY, digest(NOTICE), Outcome::Staged),
    ]
}

fn cell(address: &str) -> CellAddr {
    CellAddr::from_a1(address).expect("invoice cell")
}

fn workbook() -> Workbook {
    let mut book = Workbook::new();
    for (address, value) in [("A1", 3.0), ("B1", 1250.0)] {
        book.set_cell_value(0, cell(address), CellValue::Number(value))
            .expect("invoice input");
    }
    book
}

fn snapshot(book: &Workbook) -> Digest {
    digest(&book.to_bytes().expect("in-memory XLSX"))
}

struct Invoice {
    input: Digest,
    total: Digest,
    csv: String,
    notice: String,
}

impl Invoice {
    fn calculate(book: &mut Workbook) -> Self {
        book.set_formula(0, cell("C1"), "A1*B1")
            .expect("line total");
        assert_eq!(book.recalculate().expect("recalculate").recalculated, 1);
        let [units, price, cents] = ["A1", "B1", "C1"].map(|address| {
            let Some(CellValue::Number(value)) = book.effective_value(0, cell(address)) else {
                panic!("missing numeric invoice field {address}");
            };
            *value
        });
        Self {
            input: digest(format!("units={units},unit_cents={price}").as_bytes()),
            total: digest(format!("total_cents={cents}").as_bytes()),
            csv: format!("invoice,total_cents\n42,{cents}\n"),
            notice: format!("Invoice 42 is ready. Total due in cents: {cents}.\n"),
        }
    }

    fn capture(&self) -> [Step<&[u8]>; 5] {
        let csv = self.csv.as_bytes();
        let notice = self.notice.as_bytes();
        [
            step(
                Action::Calculate,
                self.input,
                Outcome::Calculated(self.total),
            ),
            step(Action::RenderArtifact, self.total, Outcome::Artifact(csv)),
            step(ARCHIVE, digest(csv), Outcome::Staged),
            step(
                Action::RenderArtifact,
                self.total,
                Outcome::Artifact(notice),
            ),
            step(NOTIFY, digest(notice), Outcome::Staged),
        ]
    }
}

#[test]
fn native_invoice_matches_the_approved_calculation_artifacts_and_effects() -> Result<(), Error> {
    let mut book = workbook();
    let initial = snapshot(&book);
    let expected = catalog();
    let decisions = approvals();
    let plan = preflight(workflow(), Some(trace(initial, &expected)), &decisions)?;
    let invoice = Invoice::calculate(&mut book);
    let receipt = plan.compare(trace(initial, &invoice.capture()))?;
    assert_eq!(receipt.scope(), workflow());
    assert_eq!(receipt.claim(), Some("native_action_equivalent"));
    assert_eq!(receipt.rollback(), None);
    assert_eq!(receipt.comparisons().len(), expected.len());
    for (index, row) in receipt.comparisons().iter().enumerate() {
        assert_eq!(row.step, index + 1);
        assert_eq!(row.expected, expected[index]);
        assert_eq!(row.native, expected[index]);
        let reviewer = match row.step {
            3 => decisions[0].approved_by,
            5 => decisions[1].approved_by,
            _ => None,
        };
        assert_eq!(row.approved_by, reviewer);
    }
    Ok(())
}

#[test]
fn each_effect_needs_current_consent_for_the_exact_displayed_payload() -> Result<(), Error> {
    let expected = catalog();
    let reference = Some(trace(snapshot(&workbook()), &expected));
    let [archive, mail] = approvals();
    let admit = |decision| preflight(workflow(), reference, &[archive, decision]);
    admit(mail)?;
    assert_eq!(admit(archive), Err(Error::DisplayMismatch(5)));
    assert_eq!(
        preflight(workflow(), None, &[archive, mail]),
        Err(Error::UnapprovedWorkflow)
    );
    assert_eq!(
        preflight(workflow(), reference, &[archive, mail, mail]),
        Err(Error::UnusedApproval)
    );
    let shown = mail.displayed.expect("mail display");
    for changed in [
        EffectScope {
            payload_sha256: digest(CSV),
            ..shown
        },
        EffectScope { step: 3, ..shown },
        EffectScope {
            workflow: Scope {
                revision: 2,
                ..workflow()
            },
            ..shown
        },
        EffectScope {
            action: Action::SendMail(Target {
                tenant_id: 7,
                id: 33,
            }),
            ..shown
        },
    ] {
        assert_eq!(
            admit(EffectApproval {
                displayed: Some(changed),
                ..mail
            }),
            Err(Error::DisplayMismatch(5))
        );
    }
    let mut revoked = mail;
    revoked.approved_by = None;
    assert_eq!(admit(revoked), Err(Error::MissingApproval(5)));
    let mut foreign = mail;
    foreign.approved_by.as_mut().expect("reviewer").tenant_id = 8;
    assert_eq!(admit(foreign), Err(Error::ScopeMismatch));
    Ok(())
}

#[test]
fn comparison_identifies_the_first_divergent_business_step() -> Result<(), Error> {
    let mut book = workbook();
    let initial = snapshot(&book);
    let plan = preflight(workflow(), Some(trace(initial, &catalog())), &approvals())?;
    let invoice = Invoice::calculate(&mut book);
    let native = invoice.capture();
    let compare = |steps: &[Step<&[u8]>]| plan.compare(trace(initial, steps));
    let mut stale = trace(initial, &native);
    stale.scope.revision -= 1;
    assert_eq!(plan.compare(stale), Err(Error::ScopeMismatch));
    assert_eq!(
        plan.compare(trace(snapshot(&book), &native)),
        Err(Error::InvalidSnapshot)
    );
    assert_eq!(compare(&native[..4]), Err(Error::StepCount));

    let mut changed = native;
    changed[0].input_sha256 = digest(b"units=5,unit_cents=750");
    assert_eq!(compare(&changed), Err(Error::InputMismatch(1)));
    changed = native;
    changed[0].outcome = Outcome::Calculated(digest(b"total_cents=3751"));
    assert_eq!(compare(&changed), Err(Error::OutcomeMismatch(1)));
    changed = native;
    changed[1].outcome = Outcome::Artifact(b"invoice,total_cents\n42,3750");
    assert_eq!(compare(&changed), Err(Error::OutcomeMismatch(2)));
    changed = native;
    changed.swap(2, 4);
    assert_eq!(compare(&changed), Err(Error::ActionMismatch(3)));
    changed = native;
    changed[3].outcome = Outcome::Artifact(CSV);
    assert_eq!(compare(&changed), Err(Error::OutcomeMismatch(4)));
    changed = native;
    changed[4].input_sha256 = digest(CSV);
    assert_eq!(compare(&changed), Err(Error::InputMismatch(5)));
    Ok(())
}

#[test]
fn failed_notification_requires_workbook_restoration_and_discarded_archive() -> Result<(), Error> {
    let mut book = workbook();
    let initial = snapshot(&book);
    let recovery = Rollback {
        error_code: 17,
        restored_state_sha256: initial,
        discarded_effects: 1,
    };
    let mut expected = catalog();
    expected[4].outcome = Outcome::RolledBack(recovery);
    let reference = Some(trace(initial, &expected));
    let decisions = approvals();
    assert_eq!(
        preflight(workflow(), reference, &decisions[..1]),
        Err(Error::MissingApproval(5))
    );
    let plan = preflight(workflow(), reference, &decisions)?;

    book.save_undo_point("invoice");
    let invoice = Invoice::calculate(&mut book);
    let mut native = invoice.capture();
    let edited = snapshot(&book);
    assert_ne!(edited, initial);
    for bad in [
        Rollback {
            restored_state_sha256: edited,
            ..recovery
        },
        Rollback {
            discarded_effects: 0,
            ..recovery
        },
        Rollback {
            error_code: 0,
            ..recovery
        },
    ] {
        expected[4].outcome = Outcome::RolledBack(bad);
        assert_eq!(
            preflight(workflow(), Some(trace(initial, &expected)), &decisions),
            Err(Error::InvalidRollback(5))
        );
        native[4].outcome = Outcome::RolledBack(bad);
        assert_eq!(
            plan.compare(trace(initial, &native)),
            Err(Error::OutcomeMismatch(5))
        );
    }

    assert_eq!(book.undo().as_deref(), Some("invoice"));
    let discarded_effects = native[..4]
        .iter()
        .filter(|s| s.outcome == Outcome::Staged)
        .count();
    native[4].outcome = Outcome::RolledBack(Rollback {
        error_code: 17,
        restored_state_sha256: snapshot(&book),
        discarded_effects,
    });
    let receipt = plan.compare(trace(initial, &native))?;
    assert_eq!(receipt.rollback(), Some(recovery));
    assert_eq!(receipt.claim(), None);
    assert_eq!(
        receipt.comparisons()[4].approved_by,
        decisions[1].approved_by
    );
    Ok(())
}
