//! Consolidated integration test suite `suite_misc` (preserves exact submodule test coverage).

#[path = "received_vectors.rs"]
mod received_vectors;
#[path = "spam_model.rs"]
mod spam_model;
#[path = "mobile_shared_send_e2e.rs"]
mod mobile_shared_send_e2e;
#[path = "mail_u14_protected_mail_e2e.rs"]
mod mail_u14_protected_mail_e2e;

#[path = "mail_a16_sigs_receipts_sec_e2e.rs"]
mod mail_a16_sigs_receipts_sec_e2e;

#[path = "mail_u01_sensitivity_label_e2e.rs"]
mod mail_u01_sensitivity_label_e2e;

#[path = "ext_u15_ome_purview_interop_e2e.rs"]
mod ext_u15_ome_purview_interop_e2e;
