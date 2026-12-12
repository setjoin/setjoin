//! Calendar messages stay bound to the verified actor and request credential.
pub use crate::ports::Invitation as Imip;
/// The methods that may send iMIP (Go's four egress call sites).
pub const METHODS: &[&str] = &[
    "CalendarEvent/counter",
    "CalendarEvent/sendUpdate",
    "CalendarEvent/set",
    "CalendarEvent/setOccurrence",
];

/// Rust-only bounds (Go has none); a message over them is dropped and logged
/// (seam-security-fixes.json SEAM-3, SEAM-4).
pub const MAX_MESSAGES_PER_REQUEST: usize = 100;
#[cfg(test)]
thread_local! {
    /// The last drop reason on this thread (the observable boundary for tests).
    pub(crate) static LAST_DROP: std::cell::Cell<Option<&'static str>> =
        const { std::cell::Cell::new(None) };
}

/// Log a dropped message or recipient by method and uid (`{:?}` escapes controls).
pub(crate) fn dropped(method: &str, uid: &str, reason: &'static str) {
    #[cfg(test)]
    LAST_DROP.with(|last| last.set(Some(reason)));
    eprintln!("setjoin-gateway: imip {method} uid={uid:?}: dropped ({reason})");
}
