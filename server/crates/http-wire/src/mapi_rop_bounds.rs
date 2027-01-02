//! Preflight one Execute chain in the mailbox handler's plain, final
//! RPC_HEADER_EXT profile. The shared decoder owns the byte, ROP and handle
//! limits, record boundaries and input slot lifetimes. Only its core ROPs
//! are admitted. Session ownership and store permissions remain with dispatch.
//!
//! RgbOut contains the *final* table. Check it against the request sequence
//! because a Release has no response and can clear an earlier successful output.
#![forbid(unsafe_code)]

use crate::mapi_http::MAX_ROP_BYTES;
use crate::mapi_rop::{
    decode_rgb_in, decode_rgb_out, RopBuffer, RopCode, RopError, RopRequest, RopResponse,
    EMPTY_HANDLE, MAX_HANDLES,
};
use crate::mapi_rop_codec::{MAX_GHOST_SERVERS, MAX_PROPERTY_TAGS, MAX_STRING_BYTES};

/// Local limit including the root of an MS-OXCDATA restriction.
pub const MAX_RESTRICTION_DEPTH: usize = 32;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Error {
    Wire(RopError),
    OutputLimit,
    DuplicateLogonId,
    DuplicateLogonSlot,
    RestrictionTooDeep,
    InvalidRestriction,
    ResponseMismatch,
    HandleMismatch,
}

/// A complete, validated request and its negotiated MaxRopOut.
#[derive(Debug)]
pub struct RopChain<'a> {
    input: RopBuffer<RopRequest<'a>>,
    max_out: usize,
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum Slot {
    Exact(u32),
    Assigned { logon: u8, root: bool, order: usize },
}

/// Session-owned metadata, never decoded from a peer's handle table. Entries
/// retain issuance order across Release, including objects omitted from RgbIn.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct RetainedHandle {
    pub handle: u32,
    pub logon: u8,
    pub root: bool,
}

fn slot<T>(table: &mut [T], index: u8) -> Result<&mut T, Error> {
    table
        .get_mut(usize::from(index))
        .ok_or(Error::Wire(RopError::InvalidHandleIndex))
}

/// Check the entire RgbIn before dispatching any operation. MaxRopOut is
/// the Execute field, including space for the response RPC_HEADER_EXT.
/// Reject budgets that cannot hold even a list of failure responses.
pub fn preflight_rgb_in(rgb_in: &[u8], max_rop_out: u32) -> Result<RopChain<'_>, Error> {
    let chain = decode_execute(rgb_in, max_rop_out)?;
    // The decoder caps both counts at 256. Release has no reply record.
    let records = chain
        .input
        .rops
        .iter()
        .filter(|r| r.opcode != RopCode::Release)
        .count();
    let minimum = 8 + 2 + chain.input.handles.len() * 4 + records * 6;
    if minimum > chain.max_out {
        return Err(Error::OutputLimit);
    }
    Ok(chain)
}

/// Retain the same validated chain and byte budget at the HTTP boundary.
/// A short budget can still yield a protocol failure with no RgbOut.
pub fn decode_execute(rgb_in: &[u8], max_rop_out: u32) -> Result<RopChain<'_>, Error> {
    let max_out = usize::try_from(max_rop_out).map_err(|_| Error::OutputLimit)?;
    if max_out > MAX_ROP_BYTES {
        return Err(Error::OutputLimit);
    }
    let input = decode_rgb_in(rgb_in).map_err(Error::Wire)?;
    if input.handles.contains(&0) {
        return Err(Error::HandleMismatch);
    }
    let mut logons = [false; 256];
    let mut slots = [false; MAX_HANDLES];
    for request in &input.rops {
        match request.opcode {
            RopCode::Logon => {
                let output = request.output_handle_index.ok_or(Error::HandleMismatch)?;
                if std::mem::replace(slot(&mut logons, request.logon_id)?, true) {
                    return Err(Error::DuplicateLogonId);
                }
                if std::mem::replace(slot(&mut slots, output)?, true) {
                    return Err(Error::DuplicateLogonSlot);
                }
                // Fixed fields, EssdnSize, then optional NUL-terminated ESSDN.
                if request.payload.len() > 11 + MAX_STRING_BYTES + 1 {
                    return Err(Error::Wire(RopError::InvalidPayload));
                }
            }
            RopCode::SyncConfigure => check_sync(request.payload)?,
            _ => {}
        }
    }
    Ok(RopChain { input, max_out })
}

impl<'a> RopChain<'a> {
    pub fn input(&self) -> &RopBuffer<RopRequest<'a>> {
        &self.input
    }

    /// Check a complete Execute result, including one matching response
    /// per non-Release request and no extra records or table entries.
    pub fn preflight_rgb_out<'b>(
        &self,
        rgb_out: &'b [u8],
    ) -> Result<RopBuffer<RopResponse<'b>>, Error> {
        self.check_output(rgb_out, None)
    }

    /// Compare the proposed full session table with the objects live under
    /// the same transport lock at the start of this Execute. Wire-only hosts
    /// must use preflight_rgb_out, which never infers incoming ownership.
    pub fn preflight_retained_rgb_out<'b>(
        &self,
        rgb_out: &'b [u8],
        before: &[RetainedHandle],
        after: &[RetainedHandle],
    ) -> Result<RopBuffer<RopResponse<'b>>, Error> {
        if before.len() > MAX_HANDLES || after.len() > MAX_HANDLES {
            return Err(Error::HandleMismatch);
        }
        for (i, &h) in self.input.handles.iter().enumerate() {
            if h != EMPTY_HANDLE
                && (self.input.handles[..i].contains(&h) || !before.iter().any(|o| o.handle == h))
            {
                return Err(Error::HandleMismatch);
            }
        }
        self.check_output(rgb_out, Some((before, after)))
    }

    fn check_output<'b>(
        &self,
        rgb_out: &'b [u8],
        retained: Option<(&[RetainedHandle], &[RetainedHandle])>,
    ) -> Result<RopBuffer<RopResponse<'b>>, Error> {
        if rgb_out.len() > self.max_out {
            return Err(Error::OutputLimit);
        }
        let output = decode_rgb_out(rgb_out).map_err(Error::Wire)?;
        if output.handles.len() != self.input.handles.len() {
            return Err(Error::HandleMismatch);
        }

        let mut slots: Vec<_> = self
            .input
            .handles
            .iter()
            .copied()
            .map(Slot::Exact)
            .collect();
        let mut live = retained.map(|(before, _)| before.to_vec());
        let mut replies = output.rops.iter();
        for (order, request) in self.input.rops.iter().enumerate() {
            let input = request
                .input_handle_index
                .map(|i| slot(&mut slots, i).copied())
                .transpose()?;
            if matches!(input, Some(Slot::Assigned { logon, .. }) if logon != request.logon_id) {
                return Err(Error::HandleMismatch);
            }
            let mut root = matches!(input, Some(Slot::Assigned { root: true, .. }));
            if let (Some(objects), Some(Slot::Exact(handle))) = (&live, input) {
                if handle != EMPTY_HANDLE {
                    root = objects
                        .iter()
                        .find(|o| o.handle == handle && o.logon == request.logon_id)
                        .ok_or(Error::HandleMismatch)?
                        .root;
                } else if request.opcode == RopCode::Release {
                    return Err(Error::HandleMismatch);
                }
            }
            if request.opcode == RopCode::Release {
                let index = request.input_handle_index.ok_or(Error::HandleMismatch)?;
                *slot(&mut slots, index)? = Slot::Exact(EMPTY_HANDLE);
                if let Some(objects) = &mut live {
                    objects.retain(|o| {
                        let removed = input == Some(Slot::Exact(o.handle))
                            || (root && o.logon == request.logon_id);
                        if removed {
                            for child in &mut slots {
                                if *child == Slot::Exact(o.handle) {
                                    *child = Slot::Exact(EMPTY_HANDLE);
                                }
                            }
                        }
                        !removed
                    });
                }
                if root {
                    for child in &mut slots {
                        if matches!(child, Slot::Assigned { logon, .. } if *logon == request.logon_id)
                        {
                            *child = Slot::Exact(EMPTY_HANDLE);
                        }
                    }
                }
                continue;
            }
            let reply = replies.next().ok_or(Error::ResponseMismatch)?;
            if request.opcode != reply.opcode
                || request.output_handle_index != Some(reply.handle_index)
            {
                return Err(Error::ResponseMismatch);
            }
            if reply.return_value == 0 {
                if request.opcode == RopCode::Logon
                    && live
                        .as_ref()
                        .is_some_and(|objects| objects.iter().any(|o| o.logon == request.logon_id))
                {
                    return Err(Error::DuplicateLogonId);
                }
                // A failed producer cannot supply a later successful input.
                if matches!(input, Some(Slot::Exact(EMPTY_HANDLE))) {
                    return Err(Error::HandleMismatch);
                }
                let target = slot(&mut slots, reply.handle_index)?;
                if matches!(target, Slot::Exact(h) if *h != EMPTY_HANDLE)
                    || (retained.is_some() && *target != Slot::Exact(EMPTY_HANDLE))
                {
                    return Err(Error::HandleMismatch);
                }
                if reply.opcode == RopCode::OpenFolder && open_folder_is_ghosted(reply.payload)? {
                    // IsGhosted indicates a referral, never a local object.
                    if *target != Slot::Exact(EMPTY_HANDLE) {
                        return Err(Error::HandleMismatch);
                    }
                } else {
                    *target = Slot::Assigned {
                        logon: request.logon_id,
                        root: request.opcode == RopCode::Logon,
                        order,
                    };
                }
            }
        }
        if replies.next().is_some() {
            return Err(Error::ResponseMismatch);
        }
        let mut additions = Vec::new();
        for (expected, &actual) in slots.into_iter().zip(&output.handles) {
            let valid = match expected {
                Slot::Exact(value) => actual == value,
                Slot::Assigned { logon, root, order } => {
                    if let Some((before, _)) = retained {
                        if before.iter().any(|o| o.handle == actual) {
                            return Err(Error::HandleMismatch);
                        }
                        additions.push((
                            order,
                            RetainedHandle {
                                handle: actual,
                                logon,
                                root,
                            },
                        ));
                    }
                    actual != 0
                        && actual != EMPTY_HANDLE
                        && !self.input.handles.contains(&actual)
                        && output.handles.iter().filter(|&&h| h == actual).count() == 1
                }
            };
            if !valid {
                return Err(Error::HandleMismatch);
            }
        }
        if let (Some(mut expected), Some((_, after))) = (live, retained) {
            additions.sort_unstable_by_key(|(order, _)| *order);
            expected.extend(additions.into_iter().map(|(_, handle)| handle));
            if expected != after {
                return Err(Error::HandleMismatch);
            }
        }
        Ok(output)
    }
}

fn open_folder_is_ghosted(payload: &[u8]) -> Result<bool, Error> {
    // Framing already consumed exactly ServerCount terminated names.
    match payload {
        [0..=1, 0] => Ok(false),
        [0..=1, 1, lo, hi, _, _, names @ ..]
            if usize::from(u16::from_le_bytes([*lo, *hi])) <= MAX_GHOST_SERVERS
                && names.is_ascii()
                && names
                    .split(|&b| b == 0)
                    .all(|s| s.len() <= MAX_STRING_BYTES) =>
        {
            Ok(true)
        }
        _ => Err(Error::Wire(RopError::InvalidPayload)),
    }
}

fn check_sync(payload: &[u8]) -> Result<(), Error> {
    // The decoder already checked both counted fields. RestrictionData
    // is an independent byte budget and cannot borrow from the tag list.
    let [_, _, _, _, lo, hi, rest @ ..] = payload else {
        return Err(Error::Wire(RopError::Truncated));
    };
    let size = usize::from(u16::from_le_bytes([*lo, *hi]));
    let (data, tail) = rest
        .split_at_checked(size)
        .ok_or(Error::InvalidRestriction)?;
    if !data.is_empty() && !restriction(data, MAX_RESTRICTION_DEPTH)?.is_empty() {
        return Err(Error::InvalidRestriction);
    }
    let [_, _, _, _, lo, hi, ..] = tail else {
        return Err(Error::Wire(RopError::Truncated));
    };
    if usize::from(u16::from_le_bytes([*lo, *hi])) > MAX_PROPERTY_TAGS {
        return Err(Error::Wire(RopError::InvalidPayload));
    }
    Ok(())
}

/// Consume exactly one restriction. Compound nodes cost one level regardless
/// of width. Every child consumes at least its type byte from the bounded
/// slice. Decline unknown layouts and variable tagged values until supported.
fn restriction(bytes: &[u8], depth: usize) -> Result<&[u8], Error> {
    let remaining = depth.checked_sub(1).ok_or(Error::RestrictionTooDeep)?;
    match bytes {
        [0x00 | 0x01, lo, hi, children @ ..] => {
            let mut rest = children;
            for _ in 0..u16::from_le_bytes([*lo, *hi]) {
                rest = restriction(rest, remaining)?;
            }
            Ok(rest)
        }
        [0x02, child @ ..] => restriction(child, remaining), // Not
        [0x09 | 0x0b, _, _, _, _, child @ ..] => restriction(child, remaining), // SubObject, Count
        // CompareProps, BitMask, Size
        [0x05..=0x07, rest @ ..] => rest.get(9..).ok_or(Error::InvalidRestriction),
        [0x08, _, _, _, _, rest @ ..] => Ok(rest), // Exist
        _ => Err(Error::InvalidRestriction),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::mapi_rop::{MAX_BUFFER_SIZE, MAX_ROPS};

    // GetContentsTable writes slot 1, then Release consumes it. The reply
    // has only one record and the released slot is empty again.
    const INPUT: &[u8] = &[
        0, 0, 4, 0, 18, 0, 18, 0, 10, 0, // RPC_HEADER_EXT and RopSize
        5, 7, 0, 1, 0x10, 1, 7, 1, // GetContentsTable, Release
        0x78, 0x56, 0x34, 0x12, 0xff, 0xff, 0xff, 0xff,
    ];
    const OUTPUT: &[u8] = &[
        0, 0, 4, 0, 20, 0, 20, 0, 12, 0, // RPC_HEADER_EXT and RopSize
        5, 1, 0, 0, 0, 0, 42, 0, 0, 0, // GetContentsTable, 42 rows
        0x78, 0x56, 0x34, 0x12, 0xff, 0xff, 0xff, 0xff,
    ];
    const LOGON: &[u8] = &[0xfe, 7, 0, 1, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0];
    const LIMIT: u32 = 65536;

    // Construct test frames independently of the production encoders.
    fn frame(list: &[u8], handles: &[u32]) -> Vec<u8> {
        let rop_size = u16::try_from(2 + list.len()).unwrap();
        let size = u16::try_from(usize::from(rop_size) + 4 * handles.len()).unwrap();
        let mut bytes = Vec::new();
        for field in [0, 4, size, size, rop_size] {
            bytes.extend(field.to_le_bytes());
        }
        bytes.extend(list);
        for handle in handles {
            bytes.extend(handle.to_le_bytes());
        }
        bytes
    }

    fn rejected(bytes: &[u8], error: Error) {
        assert_eq!(preflight_rgb_in(bytes, LIMIT).unwrap_err(), error);
    }

    #[test]
    fn golden_release_and_exact_output_budget() {
        let chain = preflight_rgb_in(INPUT, 28).unwrap();
        assert_eq!(chain.input().handles, [0x1234_5678, EMPTY_HANDLE]);
        assert_eq!(chain.input().rops.len(), 2);
        let reply = chain.preflight_rgb_out(OUTPUT).unwrap();
        assert_eq!(reply.rops.len(), 1);
        assert_eq!(reply.rops[0].payload, 42u32.to_le_bytes());
        assert_eq!(reply.handles, chain.input().handles);
        let short = preflight_rgb_in(INPUT, 27).unwrap();
        assert_eq!(short.preflight_rgb_out(OUTPUT), Err(Error::OutputLimit));
        assert_eq!(
            preflight_rgb_in(INPUT, u32::MAX).unwrap_err(),
            Error::OutputLimit
        );
    }

    #[test]
    fn retained_cascade_requires_the_exact_incoming_and_proposed_tables() {
        let e = EMPTY_HANDLE;
        let before = [
            RetainedHandle {
                handle: 42,
                logon: 7,
                root: true,
            },
            RetainedHandle {
                handle: 43,
                logon: 7,
                root: false,
            },
            RetainedHandle {
                handle: 44,
                logon: 7,
                root: false,
            },
            RetainedHandle {
                handle: 50,
                logon: 8,
                root: true,
            },
            RetainedHandle {
                handle: 51,
                logon: 8,
                root: false,
            },
        ];
        // Open a child, release the first store, then reuse both freed
        // output slots in reverse order under the other store.
        let list = [5, 7, 1, 4, 0, 1, 7, 0, 5, 8, 3, 4, 0, 5, 8, 3, 1, 0];
        let rgb = frame(&list, &[42, 43, 50, 51, e]);
        let chain = preflight_rgb_in(&rgb, LIMIT).unwrap();
        let records = [4, 4, 1]
            .map(|slot| [5, slot, 0, 0, 0, 0, 1, 0, 0, 0])
            .concat();
        let output = frame(&records, &[e, 54, 50, 51, 53]);
        let after = [
            before[3],
            before[4],
            RetainedHandle {
                handle: 53,
                ..before[4]
            },
            RetainedHandle {
                handle: 54,
                ..before[4]
            },
        ];
        assert!(chain
            .preflight_retained_rgb_out(&output, &before, &after)
            .is_ok());
        assert_eq!(chain.preflight_rgb_out(&output), Err(Error::HandleMismatch));
        for wrong in [
            [e, 54, e, 51, 53],  // unrelated root
            [e, 54, 50, e, 53],  // unrelated child
            [e, 53, 50, 51, 54], // swapped outputs
            [e, 44, 50, 51, 53], // omitted retired handle
            [e, 54, 50, 51, e],  // later assignment
        ] {
            assert_eq!(
                chain.preflight_retained_rgb_out(&frame(&records, &wrong), &before, &after),
                Err(Error::HandleMismatch)
            );
        }
        let mut stale = before;
        stale[0].root = false;
        let mut leaked = vec![before[2]];
        leaked.extend(after);
        for (old, next) in [
            (&stale[..], &after[..]),
            (&before[..], &leaked[..]),
            (&before[..], &after[1..]),
        ] {
            assert_eq!(
                chain.preflight_retained_rgb_out(&output, old, next),
                Err(Error::HandleMismatch)
            );
        }
    }

    #[test]
    fn minimum_output_budget_excludes_release_records() {
        assert_eq!(preflight_rgb_in(INPUT, 23).unwrap_err(), Error::OutputLimit);
        let chain = preflight_rgb_in(INPUT, 24).unwrap();
        let failed = frame(&[5, 1, 1, 0, 0, 0], &[0x1234_5678, EMPTY_HANDLE]);
        assert!(chain.preflight_rgb_out(&failed).is_ok());

        let release = frame(&[1, 7, 0], &[42]);
        assert_eq!(
            preflight_rgb_in(&release, 13).unwrap_err(),
            Error::OutputLimit
        );
        let chain = preflight_rgb_in(&release, 14).unwrap();
        assert!(chain
            .preflight_rgb_out(&frame(&[], &[EMPTY_HANDLE]))
            .is_ok());
    }

    #[test]
    fn golden_logon_failure_and_duplicate_slots() {
        let input = frame(LOGON, &[EMPTY_HANDLE]);
        let chain = preflight_rgb_in(&input, LIMIT).unwrap();
        let failure = [
            0, 0, 4, 0, 12, 0, 12, 0, 8, 0, 0xfe, 0, 0x0f, 1, 4, 0x80, 0xff, 0xff, 0xff, 0xff,
        ];
        let reply = chain.preflight_rgb_out(&failure).unwrap();
        assert_eq!(reply.rops[0].return_value, 0x8004_010f);

        let mut second = LOGON.to_vec();
        second[2] = 1;
        let pair = |other: &[u8]| frame(&[LOGON, other].concat(), &[EMPTY_HANDLE; 2]);
        rejected(&pair(&second), Error::DuplicateLogonId);
        second[1] = 8;
        assert!(preflight_rgb_in(&pair(&second), LIMIT).is_ok());
        second[2] = 0;
        rejected(&pair(&second), Error::DuplicateLogonSlot);
    }

    #[test]
    fn retained_logon_id_is_available_only_after_release() -> Result<(), Error> {
        let old = RetainedHandle {
            handle: 42,
            logon: 7,
            root: true,
        };
        let new = RetainedHandle { handle: 43, ..old };
        let mut success = [0; 166];
        success[0] = 0xfe;
        success[6] = 1;
        let output = frame(&success, &[new.handle]);
        let input = frame(LOGON, &[EMPTY_HANDLE]);
        let chain = preflight_rgb_in(&input, LIMIT)?;
        assert_eq!(
            chain.preflight_retained_rgb_out(&output, &[old], &[old, new]),
            Err(Error::DuplicateLogonId)
        );
        let failure = frame(&[0xfe, 0, 1, 0, 0, 0], &[EMPTY_HANDLE]);
        chain.preflight_retained_rgb_out(&failure, &[old], &[old])?;

        let released = frame(&[&[1, 7, 0][..], LOGON].concat(), &[old.handle]);
        preflight_rgb_in(&released, LIMIT)?.preflight_retained_rgb_out(&output, &[old], &[new])?;
        Ok(())
    }

    #[test]
    fn sentinel_is_only_available_after_a_writer_and_until_release() {
        let unset = Error::Wire(RopError::UnsetHandle);
        rejected(&frame(&[1, 7, 0], &[EMPTY_HANDLE]), unset);
        rejected(&frame(&[1, 7, 0, 1, 7, 0], &[42]), unset);
        rejected(&frame(&[5, 7, 1, 1, 0], &[42, EMPTY_HANDLE]), unset);

        let input = frame(&[5, 7, 0, 1, 0], &[0x1234_5678, EMPTY_HANDLE]);
        let chain = preflight_rgb_in(&input, LIMIT).unwrap();
        assert_eq!(chain.preflight_rgb_out(OUTPUT), Err(Error::HandleMismatch));
        let mut assigned = OUTPUT.to_vec();
        assigned[24..].copy_from_slice(&42u32.to_le_bytes());
        assert!(chain.preflight_rgb_out(&assigned).is_ok());
        let released = preflight_rgb_in(INPUT, LIMIT).unwrap();
        assert_eq!(
            released.preflight_rgb_out(&assigned),
            Err(Error::HandleMismatch)
        );

        let input = frame(
            &[5, 7, 0, 1, 0, 4, 7, 1, 2, 0],
            &[1, EMPTY_HANDLE, EMPTY_HANDLE],
        );
        let chain = preflight_rgb_in(&input, LIMIT).unwrap();
        let reply = frame(
            &[5, 1, 1, 0, 0, 0, 4, 2, 0, 0, 0, 0, 0, 0, 0, 0],
            &[1, EMPTY_HANDLE, 2],
        );
        assert_eq!(chain.preflight_rgb_out(&reply), Err(Error::HandleMismatch));
    }

    #[test]
    fn table_bounds_include_index_255() {
        let full = [42; MAX_HANDLES];
        let input = frame(&[1, 0, 255], &full);
        let chain = preflight_rgb_in(&input, LIMIT).unwrap();
        let mut handles = full;
        handles[255] = EMPTY_HANDLE;
        assert!(chain.preflight_rgb_out(&frame(&[], &handles)).is_ok());
        let bad_index = Error::Wire(RopError::InvalidHandleIndex);
        rejected(&frame(&[1, 0, 255], &full[..255]), bad_index);
        rejected(&frame(&[5, 0, 0, 1, 0], &[1]), bad_index);
        let too_many = frame(&[], &[0; MAX_HANDLES + 1]);
        rejected(&too_many, Error::Wire(RopError::InvalidHandleTable));
        assert_eq!(
            chain.preflight_rgb_out(&too_many),
            Err(Error::Wire(RopError::InvalidHandleTable))
        );
        let chain = preflight_rgb_in(INPUT, LIMIT).unwrap();
        let mut invalid = OUTPUT.to_vec();
        invalid[11] = 2;
        assert_eq!(chain.preflight_rgb_out(&invalid), Err(bad_index));
    }

    #[test]
    fn exact_record_count_then_one_more_in_each_direction() {
        let request = [5, 7, 0, 1, 0];
        let response = [5, 1, 0, 0, 0, 0, 42, 0, 0, 0];
        let input = frame(&request.repeat(MAX_ROPS), &[1, EMPTY_HANDLE]);
        let chain = preflight_rgb_in(&input, LIMIT).unwrap();
        let output = frame(&response.repeat(MAX_ROPS), &[1, 2]);
        assert_eq!(
            chain.preflight_rgb_out(&output).unwrap().rops.len(),
            MAX_ROPS
        );
        let excess = Error::Wire(RopError::TooManyRops);
        rejected(
            &frame(&request.repeat(MAX_ROPS + 1), &[1, EMPTY_HANDLE]),
            excess,
        );
        assert_eq!(
            chain.preflight_rgb_out(&frame(&response.repeat(MAX_ROPS + 1), &[1, 2])),
            Err(excess)
        );
    }

    #[test]
    fn frame_budget_counts_the_table_and_excludes_rpc_header() {
        // Eight distinct logons with bounded ESSDNs, filling the last byte.
        let mut list = Vec::new();
        for id in 0..8 {
            let mut record = LOGON.to_vec();
            record[1] = id;
            record[2] = id;
            let remaining = MAX_BUFFER_SIZE - 2 - 8 * 4 - list.len() - record.len();
            let size = u16::try_from(remaining.min(MAX_STRING_BYTES)).unwrap();
            record[12..].copy_from_slice(&size.to_le_bytes());
            list.extend(record);
            list.resize(list.len() + usize::from(size) - 1, b'a');
            list.push(0);
        }
        let mut input = frame(&list, &[EMPTY_HANDLE; 8]);
        assert_eq!(input.len(), MAX_BUFFER_SIZE + 8);
        assert!(preflight_rgb_in(&input, LIMIT).is_ok());
        input.push(0);
        rejected(&input, Error::Wire(RopError::BufferTooLarge));

        let open = frame(&[2, 7, 0, 1, 1, 2, 3, 4, 5, 6, 7, 8, 0], &[1, EMPTY_HANDLE]);
        let chain = preflight_rgb_in(&open, LIMIT).unwrap();
        let mut reply = vec![2, 1, 0, 0, 0, 0, 0, 1, 8, 0, 0, 0];
        for _ in 0..7 {
            reply.resize(reply.len() + 4095, b'a');
            reply.push(0);
        }
        reply.resize(MAX_BUFFER_SIZE - 2 - 8 - 1, b'b');
        reply.push(0);
        let mut output = frame(&reply, &[1, EMPTY_HANDLE]);
        assert_eq!(output.len(), MAX_BUFFER_SIZE + 8);
        assert!(chain.preflight_rgb_out(&output).is_ok());
        output.push(0);
        assert_eq!(
            chain.preflight_rgb_out(&output),
            Err(Error::Wire(RopError::BufferTooLarge))
        );
    }

    #[test]
    fn no_truncated_or_trailing_bytes_at_any_frame_boundary() {
        let chain = preflight_rgb_in(INPUT, LIMIT).unwrap();
        for end in 0..INPUT.len() {
            assert!(preflight_rgb_in(&INPUT[..end], LIMIT).is_err());
        }
        for end in 0..OUTPUT.len() {
            assert!(chain.preflight_rgb_out(&OUTPUT[..end]).is_err());
        }
        rejected(
            &[INPUT, &[0]].concat(),
            Error::Wire(RopError::InvalidRpcHeader),
        );
        assert_eq!(
            chain.preflight_rgb_out(&[OUTPUT, &[0]].concat()),
            Err(Error::Wire(RopError::InvalidRpcHeader))
        );
        let mut partial_table = INPUT.to_vec();
        partial_table[8] = 11;
        rejected(&partial_table, Error::Wire(RopError::InvalidHandleTable));
        rejected(
            &frame(&[1, 7, 0, 0xcc], &[1]),
            Error::Wire(RopError::UnknownOpcode(0xcc)),
        );
        for list in [
            &[][..],
            &[5, 1, 1, 0, 0, 0].repeat(2),
            &[4, 1, 1, 0, 0, 0],
            &[5, 0, 1, 0, 0, 0],
        ] {
            let output = frame(list, &[0x1234_5678, EMPTY_HANDLE]);
            assert_eq!(
                chain.preflight_rgb_out(&output),
                Err(Error::ResponseMismatch)
            );
        }
        let extra_slot = frame(&OUTPUT[10..20], &[0x1234_5678, EMPTY_HANDLE, 0]);
        assert_eq!(
            chain.preflight_rgb_out(&extra_slot),
            Err(Error::HandleMismatch)
        );
    }

    #[test]
    fn counted_fields_share_the_typed_codec_limits() {
        let mut logon = LOGON.to_vec();
        logon[12..].copy_from_slice(&u16::try_from(MAX_STRING_BYTES + 1).unwrap().to_le_bytes());
        logon.resize(LOGON.len() + MAX_STRING_BYTES, b'a');
        logon.push(0);
        assert!(preflight_rgb_in(&frame(&logon, &[EMPTY_HANDLE]), LIMIT).is_ok());
        logon[12..14].copy_from_slice(&u16::try_from(MAX_STRING_BYTES + 2).unwrap().to_le_bytes());
        logon.insert(LOGON.len(), b'a');
        rejected(
            &frame(&logon, &[EMPTY_HANDLE]),
            Error::Wire(RopError::InvalidPayload),
        );

        let sync = |count: usize| {
            let mut record = vec![0x70, 7, 0, 1, 1, 0, 0, 0, 0, 0, 0, 0, 0, 0];
            record.extend(u16::try_from(count).unwrap().to_le_bytes());
            record.extend([3, 0, 1, 0x30].repeat(count));
            frame(&record, &[1, EMPTY_HANDLE])
        };
        assert!(preflight_rgb_in(&sync(MAX_PROPERTY_TAGS), LIMIT).is_ok());
        rejected(
            &sync(MAX_PROPERTY_TAGS + 1),
            Error::Wire(RopError::InvalidPayload),
        );
    }

    #[test]
    fn restriction_has_its_own_depth_and_byte_budget() {
        fn sync(data: &[u8]) -> Vec<u8> {
            let mut list = vec![0x70, 7, 0, 1, 1, 0, 0, 0];
            list.extend(u16::try_from(data.len()).unwrap().to_le_bytes());
            list.extend(data);
            list.extend([0; 6]);
            frame(&list, &[1, EMPTY_HANDLE])
        }
        let mut tree = vec![2; MAX_RESTRICTION_DEPTH - 1];
        tree.extend([8, 3, 0, 1, 0x30]);
        assert!(preflight_rgb_in(&sync(&tree), LIMIT).is_ok());
        tree.insert(0, 2);
        rejected(&sync(&tree), Error::RestrictionTooDeep);
        let and = [0, 2, 0, 8, 3, 0, 1, 0x30, 2, 8, 3, 0, 2, 0x30];
        assert!(preflight_rgb_in(&sync(&and), LIMIT).is_ok());
        for data in [&and[..12], &[8, 3, 0, 1, 0x30, 0], &[1, 255, 255], &[0xff]] {
            rejected(&sync(data), Error::InvalidRestriction);
        }
    }
}
