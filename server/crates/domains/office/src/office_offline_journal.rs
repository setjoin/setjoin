//! P08 Stage A. The trusted host supplies the active, offline-authorized scope,
//! retains the pinned source, and atomically publishes complete journal images.
//! Checksums detect corruption. They cannot authenticate storage or prevent
//! rollback to an older complete image. Only P02 may accept a versioned save.
#![forbid(unsafe_code)]

use std::io::Write;
use std::time::SystemTime;

use setjoin_contracts::ids::{parse_nonzero_uuid, ActorId, Digest, NodeId, SpaceId, VersionId};
use sha2::{Digest as _, Sha256};

use crate::Launch;

const MAGIC: &[u8; 4] = b"P08\x01";
pub const MAX_EDITS: usize = 65_536;
pub const MAX_PAYLOAD_BYTES: usize = 64 * 1024 * 1024;

/// The session is a canonical, non-nil Office session UUID, never a bearer.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Scope {
    pub tenant_id: i64,
    pub user_id: ActorId,
    pub space_id: SpaceId,
    pub document_id: NodeId,
    pub session_id: String,
    pub base_revision: VersionId,
}

impl Scope {
    fn seed(&self) -> Result<Digest, Error> {
        if self.tenant_id <= 0
            || parse_nonzero_uuid(&self.session_id).as_deref() != Some(self.session_id.as_str())
        {
            return Err(Error::WrongScope);
        }
        let mut hash = Sha256::new();
        hash.update(MAGIC);
        hash.update(self.tenant_id.to_be_bytes());
        hash.update(self.user_id.get().to_be_bytes());
        hash.update(self.space_id.get().to_be_bytes());
        hash.update(self.document_id.get().to_be_bytes());
        hash.update(self.session_id.as_bytes());
        hash.update(self.base_revision.get().to_be_bytes());
        Ok(Digest(hash.finalize().into()))
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Error {
    WrongScope,
    InvalidHeader,
    EmptyEdit,
    Limit,
    Storage,
    Damaged,
    Branched,
    Denied,
    NoEdits,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum State {
    Ready,
    /// Keep the original image, including all bytes from this offset onward.
    Damaged {
        offset: usize,
    },
    /// The journal itself becomes a frozen local branch.
    Branched {
        server_revision: VersionId,
    },
}

// Document bytes deliberately have no Debug representation.
pub struct Edit {
    pub sequence: u64,
    pub base_revision: VersionId,
    pub payload: Vec<u8>,
    pub checksum: Digest,
}

/// A live write decision obtained by the trusted host for this reconnect.
/// Supply None for denied, revoked or unknown permission. Never persist grants.
pub struct WriteGrant<'a> {
    pub scope: &'a Scope,
    pub launch: &'a Launch,
    pub checked_at: SystemTime,
    pub expires_at: SystemTime,
}

impl WriteGrant<'_> {
    fn head(
        &self,
        active: &Scope,
        reconnected_at: SystemTime,
        now: SystemTime,
    ) -> Result<VersionId, Error> {
        let p = self.launch;
        if self.scope != active
            || self.checked_at < reconnected_at
            || self.checked_at > now
            || now >= self.expires_at
            || p.actor_user_id() != Some(active.user_id)
            || p["spaceId"] != active.space_id.get()
            || p["fileNodeId"] != active.document_id.get()
            || p["sessionId"].as_str() != Some(active.session_id.as_str())
            || p["canWrite"] != true
        {
            return Err(Error::Denied);
        }
        p["versionId"]
            .as_i64()
            .and_then(|id| VersionId::new(id).ok())
            .ok_or(Error::Denied)
    }
}

#[must_use]
pub enum Decision<'a> {
    /// The caller still needs a conditional save against this exact revision.
    Replay {
        expected_base: VersionId,
        edits: &'a [Edit],
    },
    /// Persist the branch and require explicit resolution. Never overwrite the head.
    Conflict {
        base: VersionId,
        server_revision: VersionId,
        local: &'a [Edit],
    },
}

#[must_use]
pub struct Journal {
    scope: Scope,
    seed: Digest,
    edits: Vec<Edit>,
    payload_bytes: usize,
    state: State,
}

enum Frame {
    Edit,
    Seal(State),
}

// Big-endian frames: length, sequence, revision, payload, chained SHA-256.
// A zero-length final frame seals the next sequence and the branch head
// (or base for an unbranched journal). EOF alone never implies success.
fn checksum(previous: Digest, sequence: u64, revision: VersionId, payload: &[u8]) -> Digest {
    let mut hash = Sha256::new();
    hash.update(previous.0);
    hash.update((payload.len() as u32).to_be_bytes());
    hash.update(sequence.to_be_bytes());
    hash.update(revision.get().to_be_bytes());
    hash.update(payload);
    Digest(hash.finalize().into())
}

fn take<const N: usize>(input: &mut &[u8]) -> Option<[u8; N]> {
    let (field, rest) = input.split_first_chunk::<N>()?;
    *input = rest;
    Some(*field)
}

impl Journal {
    pub fn new(scope: &Scope) -> Result<Self, Error> {
        Ok(Self {
            seed: scope.seed()?,
            scope: scope.clone(),
            edits: Vec::new(),
            payload_bytes: 0,
            state: State::Ready,
        })
    }

    fn check(&self, active: &Scope) -> Result<(), Error> {
        if active != &self.scope {
            return Err(Error::WrongScope);
        }
        Ok(())
    }

    fn ready(&self) -> Result<(), Error> {
        match self.state {
            State::Ready => Ok(()),
            State::Damaged { .. } => Err(Error::Damaged),
            State::Branched { .. } => Err(Error::Branched),
        }
    }

    /// Only the verified prefix is available, even for a damaged journal.
    pub fn local(&self, active: &Scope) -> Result<(State, &[Edit]), Error> {
        self.check(active)?;
        Ok((self.state, &self.edits))
    }

    fn tip(&self) -> Digest {
        self.edits.last().map_or(self.seed, |edit| edit.checksum)
    }

    // At most MAX_EDITS entries are admitted, including during recovery.
    fn next(&self) -> u64 {
        self.edits.len() as u64 + 1
    }

    fn push(&mut self, payload: &[u8], digest: Digest) -> Result<u64, Error> {
        let total = self
            .payload_bytes
            .checked_add(payload.len())
            .ok_or(Error::Limit)?;
        if self.edits.len() >= MAX_EDITS || total > MAX_PAYLOAD_BYTES {
            return Err(Error::Limit);
        }
        let sequence = self.next();
        self.edits.push(Edit {
            sequence,
            base_revision: self.scope.base_revision,
            payload: payload.to_vec(),
            checksum: digest,
        });
        self.payload_bytes = total;
        Ok(sequence)
    }

    /// Stage an edit in order. Acknowledge durability only after publication.
    pub fn append(&mut self, active: &Scope, payload: &[u8]) -> Result<u64, Error> {
        self.check(active)?;
        self.ready()?;
        if payload.is_empty() {
            return Err(Error::EmptyEdit);
        }
        if payload.len() > MAX_PAYLOAD_BYTES {
            return Err(Error::Limit);
        }
        let digest = checksum(self.tip(), self.next(), active.base_revision, payload);
        self.push(payload, digest)
    }

    /// Write a fresh temporary image. The host must sync and atomically replace
    /// the previous image only on success. A failed write is safe to retry.
    pub fn persist(&self, active: &Scope, mut temp: impl Write) -> Result<(), Error> {
        self.check(active)?;
        let head = match self.state {
            State::Ready => active.base_revision,
            State::Branched { server_revision } => server_revision,
            State::Damaged { .. } => return Err(Error::Damaged),
        };
        let mut write = |bytes: &[u8]| temp.write_all(bytes).map_err(|_| Error::Storage);
        write(MAGIC)?;
        write(&self.seed.0)?;
        for edit in &self.edits {
            write(&(edit.payload.len() as u32).to_be_bytes())?;
            write(&edit.sequence.to_be_bytes())?;
            write(&edit.base_revision.get().to_be_bytes())?;
            write(&edit.payload)?;
            write(&edit.checksum.0)?;
        }
        write(&0_u32.to_be_bytes())?;
        write(&self.next().to_be_bytes())?;
        write(&head.get().to_be_bytes())?;
        write(&checksum(self.tip(), self.next(), head, &[]).0)?;
        temp.flush().map_err(|_| Error::Storage)
    }

    /// Reject a foreign image before exposing any status or edit. Stop at the
    /// first invalid frame, never resynchronize across an unverified operation.
    pub fn recover(active: &Scope, image: &[u8]) -> Result<Self, Error> {
        let mut journal = Self::new(active)?;
        let mut input = image.strip_prefix(MAGIC).ok_or(Error::InvalidHeader)?;
        if take::<32>(&mut input).ok_or(Error::InvalidHeader)? != journal.seed.0 {
            return Err(Error::WrongScope);
        }
        loop {
            let offset = image.len() - input.len();
            match journal.read_frame(&mut input) {
                Some(Frame::Edit) => continue,
                Some(Frame::Seal(state)) => journal.state = state,
                None => journal.state = State::Damaged { offset },
            }
            return Ok(journal);
        }
    }

    fn read_frame(&mut self, input: &mut &[u8]) -> Option<Frame> {
        let len = u32::from_be_bytes(take(input)?) as usize;
        let sequence = u64::from_be_bytes(take(input)?);
        let revision = VersionId::new(i64::from_be_bytes(take(input)?)).ok()?;
        if sequence != self.next() || len > MAX_PAYLOAD_BYTES {
            return None;
        }
        let (payload, rest) = input.split_at_checked(len)?;
        *input = rest;
        let digest = Digest(take(input)?);
        if digest != checksum(self.tip(), sequence, revision, payload) {
            return None;
        }
        if len == 0 {
            if !input.is_empty() {
                return None;
            }
            return Some(Frame::Seal(if revision == self.scope.base_revision {
                State::Ready
            } else {
                State::Branched {
                    server_revision: revision,
                }
            }));
        }
        if revision != self.scope.base_revision {
            return None;
        }
        self.push(payload, digest).ok()?;
        Some(Frame::Edit)
    }

    /// Planning never acknowledges, removes or rebases an edit. Discard the
    /// borrowed plan on disconnect, session change or expiry.
    pub fn reconnect(
        &mut self,
        active: &Scope,
        reconnected_at: SystemTime,
        now: SystemTime,
        grant: Option<WriteGrant<'_>>,
    ) -> Result<Decision<'_>, Error> {
        self.check(active)?;
        let server_revision = grant
            .ok_or(Error::Denied)?
            .head(active, reconnected_at, now)?;
        self.ready()?;
        if self.edits.is_empty() {
            return Err(Error::NoEdits);
        }
        let base = active.base_revision;
        if server_revision != base {
            self.state = State::Branched { server_revision };
            return Ok(Decision::Conflict {
                base,
                server_revision,
                local: &self.edits,
            });
        }
        Ok(Decision::Replay {
            expected_base: base,
            edits: &self.edits,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;
    use std::time::{Duration, UNIX_EPOCH};

    const HEADER: usize = 4 + 32;
    const FRAME: usize = 4 + 8 + 8 + 3 + 32;

    fn scope() -> Scope {
        Scope {
            tenant_id: 1,
            user_id: ActorId::new(2).unwrap(),
            space_id: SpaceId::new(3).unwrap(),
            document_id: NodeId::new(4).unwrap(),
            session_id: "01020304-0506-4708-890a-0b0c0d0e0f10".into(),
            base_revision: VersionId::new(5).unwrap(),
        }
    }

    fn launch(version: i64) -> Launch {
        Launch(json!({
            "actorUserId": 2, "spaceId": 3, "fileNodeId": 4,
            "versionId": version, "sessionId": scope().session_id, "canWrite": true
        }))
    }

    fn at(seconds: u64) -> SystemTime {
        UNIX_EPOCH + Duration::from_secs(seconds)
    }

    fn grant<'a>(scope: &'a Scope, launch: &'a Launch) -> WriteGrant<'a> {
        WriteGrant {
            scope,
            launch,
            checked_at: at(11),
            expires_at: at(20),
        }
    }

    fn edited(s: &Scope) -> Journal {
        let mut j = Journal::new(s).unwrap();
        assert_eq!(j.append(s, b"abc"), Ok(1));
        assert_eq!(j.append(s, b"def"), Ok(2));
        assert_eq!(j.append(s, b"\0\xffg"), Ok(3));
        j
    }

    fn image(j: &Journal, s: &Scope) -> Vec<u8> {
        let mut bytes = Vec::new();
        j.persist(s, &mut bytes).unwrap();
        bytes
    }

    #[test]
    fn restart_preserves_order_base_binary_content_and_next_sequence() {
        let s = scope();
        let mut j = Journal::new(&s).unwrap();
        assert_eq!(j.append(&s, b""), Err(Error::EmptyEdit));
        assert_eq!(
            j.reconnect(&s, at(10), at(12), Some(grant(&s, &launch(5))))
                .err(),
            Some(Error::NoEdits)
        );
        let saved = image(&edited(&s), &s);
        let mut restored = Journal::recover(&s, &saved).unwrap();
        assert_eq!(image(&restored, &s), saved);
        let (state, entries) = restored.local(&s).unwrap();
        assert_eq!(state, State::Ready);
        assert_eq!(entries.len(), 3);
        let expected =
            Digest::from_hex("cd360d778dfc2fb8d6e08fa7cd13983053fd0aa69a387124b40cc4906d1e8827")
                .unwrap();
        assert_eq!(entries[0].checksum, expected);
        for (i, entry) in entries.iter().enumerate() {
            assert_eq!(entry.sequence, i as u64 + 1);
            assert_eq!(entry.base_revision, s.base_revision);
            assert_eq!(entry.payload, [b"abc", b"def", b"\0\xffg"][i].as_slice());
        }
        assert_eq!(restored.append(&s, b"more"), Ok(4));
    }

    #[test]
    fn damage_quarantines_the_entire_suffix_and_prevents_overwrite_or_replay() {
        let s = scope();
        let saved = image(&edited(&s), &s);
        let offset = HEADER + FRAME;
        for index in offset..offset + FRAME {
            let mut altered = saved.clone();
            altered[index] ^= 1;
            let mut j = Journal::recover(&s, &altered).unwrap();
            let (state, entries) = j.local(&s).unwrap();
            assert_eq!(state, State::Damaged { offset });
            assert_eq!(entries.len(), 1);
            assert_eq!(entries[0].payload, b"abc");
            assert_eq!(j.append(&s, b"new"), Err(Error::Damaged));
            assert_eq!(
                j.reconnect(&s, at(10), at(12), Some(grant(&s, &launch(5))))
                    .err(),
                Some(Error::Damaged)
            );
            let mut temp = Vec::new();
            assert_eq!(j.persist(&s, &mut temp), Err(Error::Damaged));
            assert!(temp.is_empty());
        }
    }

    #[test]
    fn oversized_lengths_and_broken_seals_fail_closed() {
        let s = scope();
        let mut saved = image(&edited(&s), &s);
        let seal = HEADER + 3 * FRAME;
        saved[seal + 19] ^= 1;
        let recovered = Journal::recover(&s, &saved).unwrap();
        let (state, edits) = recovered.local(&s).unwrap();
        assert_eq!(state, State::Damaged { offset: seal });
        assert_eq!(edits.len(), 3);

        saved[HEADER..HEADER + 4].copy_from_slice(&u32::MAX.to_be_bytes());
        let recovered = Journal::recover(&s, &saved).unwrap();
        let (state, edits) = recovered.local(&s).unwrap();
        assert_eq!(state, State::Damaged { offset: HEADER });
        assert!(edits.is_empty());
    }

    #[test]
    fn every_torn_write_preserves_exactly_the_complete_prefix() {
        let s = scope();
        let j = edited(&s);
        let mut saved = image(&j, &s);
        for end in 0..saved.len() {
            let result = Journal::recover(&s, &saved[..end]);
            if end < HEADER {
                assert_eq!(result.err(), Some(Error::InvalidHeader));
                continue;
            }
            let recovered = result.unwrap();
            let count = (end - HEADER) / FRAME;
            let (state, prefix) = recovered.local(&s).unwrap();
            assert_eq!(
                state,
                State::Damaged {
                    offset: HEADER + count * FRAME
                }
            );
            assert_eq!(prefix.len(), count);
        }
        saved.push(0);
        let recovered = Journal::recover(&s, &saved).unwrap();
        assert_eq!(
            recovered.local(&s).unwrap().0,
            State::Damaged {
                offset: HEADER + 3 * FRAME
            }
        );
        let mut short = [0_u8; HEADER + FRAME];
        assert_eq!(j.persist(&s, &mut short[..]), Err(Error::Storage));
        assert_eq!(image(&j, &s), saved[..saved.len() - 1]);
    }

    #[test]
    fn valid_hashes_cannot_excuse_sequence_gaps_wrong_bases_or_spliced_histories() {
        let s = scope();
        let j = edited(&s);
        let offset = HEADER + FRAME;
        for (seq, revision) in [(1_u64, 5), (3, 5), (2, 6)] {
            let mut bytes = image(&j, &s);
            let revision = VersionId::new(revision).unwrap();
            let digest = checksum(j.edits[0].checksum, seq, revision, b"def");
            bytes[offset + 4..offset + 12].copy_from_slice(&seq.to_be_bytes());
            bytes[offset + 12..offset + 20].copy_from_slice(&revision.get().to_be_bytes());
            bytes[offset + 23..offset + FRAME].copy_from_slice(&digest.0);
            let recovered = Journal::recover(&s, &bytes).unwrap();
            assert_eq!(recovered.local(&s).unwrap().0, State::Damaged { offset });
        }
        let mut other = Journal::new(&s).unwrap();
        other.append(&s, b"xyz").unwrap();
        let mut bytes = image(&j, &s);
        bytes[..offset].copy_from_slice(&image(&other, &s)[..offset]);
        let recovered = Journal::recover(&s, &bytes).unwrap();
        assert_eq!(recovered.local(&s).unwrap().0, State::Damaged { offset });
    }

    #[test]
    fn all_operations_require_the_pinned_scope() {
        let s = scope();
        let mut j = edited(&s);
        let saved = image(&j, &s);
        let head = launch(5);
        for foreign in [
            Scope {
                tenant_id: 2,
                ..s.clone()
            },
            Scope {
                user_id: ActorId::new(3).unwrap(),
                ..s.clone()
            },
            Scope {
                space_id: SpaceId::new(4).unwrap(),
                ..s.clone()
            },
            Scope {
                document_id: NodeId::new(5).unwrap(),
                ..s.clone()
            },
            Scope {
                session_id: "01020304-0506-4708-890a-0b0c0d0e0f11".into(),
                ..s.clone()
            },
            Scope {
                base_revision: VersionId::new(6).unwrap(),
                ..s.clone()
            },
        ] {
            assert_eq!(
                Journal::recover(&foreign, &saved).err(),
                Some(Error::WrongScope)
            );
            assert_eq!(j.local(&foreign).err(), Some(Error::WrongScope));
            assert_eq!(j.append(&foreign, b"x"), Err(Error::WrongScope));
            assert_eq!(j.persist(&foreign, Vec::new()), Err(Error::WrongScope));
            assert_eq!(
                j.reconnect(&foreign, at(10), at(12), None).err(),
                Some(Error::WrongScope)
            );
            assert_eq!(
                j.reconnect(&s, at(10), at(12), Some(grant(&foreign, &head)))
                    .err(),
                Some(Error::Denied)
            );
        }
        assert_eq!(image(&j, &s), saved);
        for invalid in [
            Scope {
                tenant_id: 0,
                ..s.clone()
            },
            Scope {
                session_id: "00000000-0000-0000-0000-000000000000".into(),
                ..s.clone()
            },
            Scope {
                session_id: String::new(),
                ..s
            },
        ] {
            assert_eq!(Journal::new(&invalid).err(), Some(Error::WrongScope));
        }
    }

    #[test]
    fn replay_needs_a_fresh_live_write_check_and_never_consumes_edits() {
        let s = scope();
        let head = launch(5);
        let saved = image(&edited(&s), &s);
        let mut j = Journal::recover(&s, &saved).unwrap();
        for decision in [
            None,
            Some(WriteGrant {
                checked_at: at(9),
                ..grant(&s, &head)
            }),
            Some(WriteGrant {
                checked_at: at(13),
                ..grant(&s, &head)
            }),
            Some(WriteGrant {
                expires_at: at(12),
                ..grant(&s, &head)
            }),
        ] {
            assert_eq!(
                j.reconnect(&s, at(10), at(12), decision).err(),
                Some(Error::Denied)
            );
        }
        for (field, value) in [
            ("actorUserId", json!(3)),
            ("spaceId", json!(4)),
            ("fileNodeId", json!(5)),
            ("sessionId", json!("01020304-0506-4708-890a-0b0c0d0e0f11")),
            ("canWrite", json!(false)),
            ("versionId", json!(0)),
        ] {
            let mut bad = launch(5);
            bad.0[field] = value;
            assert_eq!(
                j.reconnect(&s, at(10), at(12), Some(grant(&s, &bad))).err(),
                Some(Error::Denied)
            );
        }
        let decision = j
            .reconnect(&s, at(10), at(12), Some(grant(&s, &head)))
            .unwrap();
        let Decision::Replay {
            expected_base,
            edits,
        } = decision
        else {
            panic!("expected replay")
        };
        assert_eq!(expected_base, s.base_revision);
        assert_eq!(edits.len(), 3);
        assert_eq!(edits[2].payload, b"\0\xffg");
        assert_eq!(
            j.reconnect(&s, at(13), at(14), Some(grant(&s, &head)))
                .err(),
            Some(Error::Denied)
        );
        assert_eq!(image(&j, &s), saved);
    }

    #[test]
    fn changed_head_freezes_a_recoverable_branch_even_after_restart() {
        let s = scope();
        let mut j = edited(&s);
        let decision = j
            .reconnect(&s, at(10), at(12), Some(grant(&s, &launch(6))))
            .unwrap();
        let Decision::Conflict {
            base,
            server_revision,
            local,
        } = decision
        else {
            panic!("expected conflict")
        };
        assert_eq!(base, s.base_revision);
        assert_eq!(server_revision.get(), 6);
        assert_eq!(local.len(), 3);
        let saved = image(&j, &s);
        let mut restored = Journal::recover(&s, &saved).unwrap();
        assert_eq!(restored.append(&s, b"overwrite"), Err(Error::Branched));
        assert_eq!(
            restored
                .reconnect(&s, at(10), at(12), Some(grant(&s, &launch(5))))
                .err(),
            Some(Error::Branched)
        );
        let (state, edits) = restored.local(&s).unwrap();
        assert_eq!(state, State::Branched { server_revision });
        assert_eq!(edits.len(), 3);
        assert_eq!(edits[1].payload, b"def");
        assert_eq!(image(&restored, &s), saved);
    }
}
