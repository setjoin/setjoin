//! Database bigint identities remain distinct and lossless. Wire adapters own JSON shape.
//!
//! ```compile_fail
//! use setjoin_contracts::ids::{ActorId, MailboxId};
//! let actor = ActorId::new(7).unwrap();
//! let mailbox: MailboxId = actor;
//! ```
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct InvalidId;
macro_rules! id {
    ($($name:ident),+ $(,)?) => {$(
        #[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
        pub struct $name(i64);
        impl $name {
            pub fn new(value: i64) -> Result<Self, InvalidId> {
                if value > 0 { Ok(Self(value)) } else { Err(InvalidId) }
            }
            pub const fn get(self) -> i64 { self.0 }
            pub fn decimal(self) -> String { self.0.to_string() }
        }
    )+};
}
id!(
    ActorId,
    TenantId,
    CompanyId,
    MailboxId,
    MessageId,
    MeetingId,
    SpaceId,
    NodeId,
    VersionId,
    RecordingId,
    ReferenceId
);

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub struct Generation(pub u64);
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Digest(pub [u8; 32]);
impl Digest {
    /// The legacy manifest accepts exactly 64 lower-case hex characters.
    pub fn from_hex(s: &str) -> Result<Self, InvalidId> {
        if s.len() != 64 {
            return Err(InvalidId);
        }
        let mut bytes = [0; 32];
        fn nibble(b: u8) -> Result<u8, InvalidId> {
            match b {
                b'0'..=b'9' => Ok(b - b'0'),
                b'a'..=b'f' => Ok(b - b'a' + 10),
                _ => Err(InvalidId),
            }
        }
        for (i, pair) in s.as_bytes().as_chunks::<2>().0.iter().enumerate() {
            bytes[i] = nibble(pair[0])? * 16 + nibble(pair[1])?;
        }
        Ok(Self(bytes))
    }
}
/// Server-assigned operation identity, not a retry permission or authorization.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct OperationId(pub [u8; 16]);

/// Parse a UUID in a supported Rust spelling and return lowercase hyphenated text.
/// This is syntax validation only. Ownership and nil handling belong to the caller.
pub fn parse_uuid(text: &str) -> Option<String> {
    uuid::Uuid::parse_str(text)
        .ok()
        .map(|id| id.hyphenated().to_string())
}

/// A resource identifier for routes which forbid the nil UUID.
pub fn parse_nonzero_uuid(text: &str) -> Option<String> {
    uuid::Uuid::parse_str(text)
        .ok()
        .filter(|id| !id.is_nil())
        .map(|id| id.hyphenated().to_string())
}
