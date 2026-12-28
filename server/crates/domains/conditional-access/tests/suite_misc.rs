//! Consolidated integration test suite `suite_misc` (preserves exact submodule test coverage).

#[path = "evaluation.rs"]
mod evaluation;
#[path = "evaluation_vectors.rs"]
mod evaluation_vectors;

#[path = "j01_candidate_audit_e2e.rs"]
mod j01_candidate_audit_e2e;

#[path = "j02_candidate_audit_e2e.rs"]
mod j02_candidate_audit_e2e;

#[path = "j03_candidate_audit_e2e.rs"]
mod j03_candidate_audit_e2e;
