//! Durable operation receipt metadata and operation ID formatting.
use setjoin_contracts::ids::OperationId;

/// The operation ID representation used in durable audit receipts.
pub fn operation_hex(operation: OperationId) -> String {
    operation
        .0
        .iter()
        .map(|byte| format!("{byte:02x}"))
        .collect()
}

/// Whether the operation's transactional receipt exists under current authority.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum OperationLookup {
    Committed,
    Absent,
}

/// Stable catalog names for a Rust-owned receipt. These are code constants,
/// never request fields. The receipt holds no tenant identity or result data.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ReceiptCommand {
    pub family: &'static str,
    pub command: &'static str,
}
