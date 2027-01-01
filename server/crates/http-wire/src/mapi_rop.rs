//! MS-OXCROPS framing for the core mailbox ROPs. RgbIn/RgbOut contain one
//! plain, final MS-OXCRPC RPC_HEADER_EXT block. The inner RopSize includes
//! itself and excludes the handle table. Individual ROPs have no length prefix.
//! Payloads borrow the input. Property, restriction and session semantics
//! belong to the operation handler.
#![forbid(unsafe_code)]

/// Maximum uncompressed ROP buffer size including the table, excluding RPC_HEADER_EXT.
pub const MAX_BUFFER_SIZE: usize = 32 * 1024;
/// Local dispatch limit per buffer.
pub const MAX_ROPS: usize = 256;
/// Server object handle indices occupy one byte.
pub const MAX_HANDLES: usize = 256;
/// Unassigned handle slot, also used to reserve a future output.
pub const EMPTY_HANDLE: u32 = u32::MAX;

const LAST: u16 = 0x0004;
const RPC_HEADER_SIZE: usize = 8;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RopError {
    BufferTooLarge,
    InvalidRpcHeader,
    InvalidRopSize,
    InvalidHandleTable,
    InvalidHandleIndex,
    UnsetHandle,
    TooManyRops,
    UnknownOpcode(u8),
    Truncated,
    InvalidPayload,
    UnexpectedReleaseResponse,
}

/// RopId values from MS-OXCROPS. SyncConfigure is RopSynchronizationConfigure.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(u8)]
pub enum RopCode {
    Release = 0x01,
    OpenFolder = 0x02,
    OpenMessage = 0x03,
    GetHierarchyTable = 0x04,
    GetContentsTable = 0x05,
    SyncConfigure = 0x70,
    Logon = 0xfe,
}

impl TryFrom<u8> for RopCode {
    type Error = RopError;

    fn try_from(id: u8) -> Result<Self, RopError> {
        Ok(match id {
            0x01 => Self::Release,
            0x02 => Self::OpenFolder,
            0x03 => Self::OpenMessage,
            0x04 => Self::GetHierarchyTable,
            0x05 => Self::GetContentsTable,
            0x70 => Self::SyncConfigure,
            0xfe => Self::Logon,
            _ => return Err(RopError::UnknownOpcode(id)),
        })
    }
}

#[derive(Debug, PartialEq, Eq)]
pub struct RopBuffer<T> {
    pub rops: Vec<T>,
    pub handles: Vec<u32>,
}

#[derive(Debug, PartialEq, Eq)]
pub struct RopRequest<'a> {
    pub opcode: RopCode,
    pub logon_id: u8,
    pub input_handle_index: Option<u8>,
    pub output_handle_index: Option<u8>,
    /// Fields after the last handle index, in wire order.
    pub payload: &'a [u8],
}

#[derive(Debug, PartialEq, Eq)]
pub struct RopResponse<'a> {
    pub opcode: RopCode,
    pub handle_index: u8,
    pub return_value: u32,
    /// Fields after ReturnValue, in wire order.
    pub payload: &'a [u8],
}

struct Reader<'a>(&'a [u8]);

impl<'a> Reader<'a> {
    fn take(&mut self, len: usize) -> Result<&'a [u8], RopError> {
        let (bytes, rest) = self.0.split_at_checked(len).ok_or(RopError::Truncated)?;
        self.0 = rest;
        Ok(bytes)
    }

    fn bytes<const N: usize>(&mut self) -> Result<[u8; N], RopError> {
        self.take(N)?.try_into().map_err(|_| RopError::Truncated)
    }

    fn byte(&mut self) -> Result<u8, RopError> {
        let [value] = self.bytes()?;
        Ok(value)
    }

    fn consumed_from(&self, start: &'a [u8]) -> Result<&'a [u8], RopError> {
        let len = start
            .len()
            .checked_sub(self.0.len())
            .ok_or(RopError::Truncated)?;
        start.get(..len).ok_or(RopError::Truncated)
    }

    fn word(&mut self) -> Result<u16, RopError> {
        Ok(u16::from_le_bytes(self.bytes()?))
    }

    fn slot<'b>(&mut self, slots: &'b mut [bool]) -> Result<(u8, &'b mut bool), RopError> {
        let index = self.byte()?;
        let slot = slots
            .get_mut(usize::from(index))
            .ok_or(RopError::InvalidHandleIndex)?;
        Ok((index, slot))
    }

    fn sized(&mut self, width: usize) -> Result<&'a [u8], RopError> {
        let count = usize::from(self.word()?);
        self.take(count.checked_mul(width).ok_or(RopError::InvalidPayload)?)
    }

    fn terminated(&mut self, wide: bool) -> Result<(), RopError> {
        if wide {
            while self.word()? != 0 {}
        } else {
            while self.byte()? != 0 {}
        }
        Ok(())
    }

    fn typed_string(&mut self) -> Result<(), RopError> {
        match self.byte()? {
            0 | 1 => Ok(()),                 // absent or empty
            2 | 3 => self.terminated(false), // String8 or reduced Unicode
            4 => self.terminated(true),
            _ => Err(RopError::InvalidPayload),
        }
    }
}

fn rpc_payload(bytes: &[u8]) -> Result<&[u8], RopError> {
    if bytes.len() > RPC_HEADER_SIZE + MAX_BUFFER_SIZE {
        return Err(RopError::BufferTooLarge);
    }
    let mut reader = Reader(bytes);
    let version = reader.word()?;
    let flags = reader.word()?;
    let size = reader.word()?;
    let actual = reader.word()?;
    if version != 0 || flags != LAST || size != actual || usize::from(size) != reader.0.len() {
        return Err(RopError::InvalidRpcHeader);
    }
    Ok(reader.0)
}

fn split_buffer(bytes: &[u8]) -> Result<(Reader<'_>, Vec<u32>), RopError> {
    if bytes.len() > MAX_BUFFER_SIZE {
        return Err(RopError::BufferTooLarge);
    }
    let mut reader = Reader(bytes);
    let rop_size = usize::from(reader.word()?);
    let list_len = rop_size.checked_sub(2).ok_or(RopError::InvalidRopSize)?;
    let list = reader
        .take(list_len)
        .map_err(|_| RopError::InvalidRopSize)?;
    let (entries, remainder) = reader.0.as_chunks::<4>();
    if !remainder.is_empty() || entries.len() > MAX_HANDLES {
        return Err(RopError::InvalidHandleTable);
    }
    Ok((
        Reader(list),
        entries.iter().copied().map(u32::from_le_bytes).collect(),
    ))
}

/// Check the framing of one complete RgbIn or RgbOut. The caller must
/// decode the entire ROP list and validate the raw handles against the session.
pub fn split_rgb(bytes: &[u8]) -> Result<(&[u8], Vec<u32>), RopError> {
    let (Reader(list), handles) = split_buffer(rpc_payload(bytes)?)?;
    Ok((list, handles))
}

/// Decode a complete RgbIn, including RPC_HEADER_EXT.
pub fn decode_rgb_in(bytes: &[u8]) -> Result<RopBuffer<RopRequest<'_>>, RopError> {
    decode_request_buffer(rpc_payload(bytes)?)
}

/// Decode an already unwrapped ROP input buffer. A later operation may
/// reference an earlier output slot even if it was initially empty.
pub fn decode_request_buffer(bytes: &[u8]) -> Result<RopBuffer<RopRequest<'_>>, RopError> {
    let (mut list, handles) = split_buffer(bytes)?;
    let mut available: Vec<_> = handles.iter().map(|&h| h != EMPTY_HANDLE).collect();
    let mut rops = Vec::new();
    while !list.0.is_empty() {
        if rops.len() == MAX_ROPS {
            return Err(RopError::TooManyRops);
        }
        let opcode = RopCode::try_from(list.byte()?)?;
        let logon_id = list.byte()?;
        let input_handle_index = if opcode == RopCode::Logon {
            None
        } else {
            let (index, slot) = list.slot(&mut available)?;
            if !*slot {
                return Err(RopError::UnsetHandle);
            }
            if opcode == RopCode::Release {
                *slot = false;
            }
            Some(index)
        };
        let output_handle_index = if opcode == RopCode::Release {
            None
        } else {
            let (index, slot) = list.slot(&mut available)?;
            *slot = true;
            Some(index)
        };
        rops.push(RopRequest {
            opcode,
            logon_id,
            input_handle_index,
            output_handle_index,
            payload: request_payload(&mut list, opcode)?,
        });
    }
    Ok(RopBuffer { rops, handles })
}

fn validate_ascii_z(bytes: &[u8]) -> Result<(), RopError> {
    let name = bytes.strip_suffix(&[0]).ok_or(RopError::InvalidPayload)?;
    if !name.is_ascii() || name.contains(&0) {
        return Err(RopError::InvalidPayload);
    }
    Ok(())
}

fn request_payload<'a>(list: &mut Reader<'a>, opcode: RopCode) -> Result<&'a [u8], RopError> {
    let start = list.0;
    match opcode {
        RopCode::Release => {}
        RopCode::OpenFolder => {
            list.take(8 + 1)?; // FolderId, OpenModeFlags
        }
        RopCode::OpenMessage => {
            list.take(2 + 8 + 1 + 8)?; // CodePageId, FolderId, OpenModeFlags, MessageId
        }
        RopCode::GetHierarchyTable | RopCode::GetContentsTable => {
            list.byte()?; // TableFlags
        }
        RopCode::Logon => {
            list.take(1 + 4 + 4)?; // LogonFlags, OpenFlags, StoreState
            let essdn = list.sized(1)?;
            if !essdn.is_empty() {
                validate_ascii_z(essdn)?;
            }
        }
        RopCode::SyncConfigure => {
            if !matches!(list.byte()?, 1 | 2) {
                return Err(RopError::InvalidPayload);
            }
            list.take(1 + 2)?; // SendOptions, SynchronizationFlags
            list.sized(1)?; // RestrictionData
            list.take(4)?; // SynchronizationExtraFlags
            list.sized(4)?; // PropertyTags
        }
    }
    list.consumed_from(start)
}

/// Decode a complete RgbOut, including RPC_HEADER_EXT.
pub fn decode_rgb_out(bytes: &[u8]) -> Result<RopBuffer<RopResponse<'_>>, RopError> {
    decode_response_buffer(rpc_payload(bytes)?)
}

/// Decode an already unwrapped ROP output buffer. RopRelease has no response.
pub fn decode_response_buffer(bytes: &[u8]) -> Result<RopBuffer<RopResponse<'_>>, RopError> {
    let (mut list, handles) = split_buffer(bytes)?;
    let mut rops = Vec::new();
    while !list.0.is_empty() {
        if rops.len() == MAX_ROPS {
            return Err(RopError::TooManyRops);
        }
        let opcode = RopCode::try_from(list.byte()?)?;
        let handle_index = list.byte()?;
        if usize::from(handle_index) >= handles.len() {
            return Err(RopError::InvalidHandleIndex);
        }
        let return_value = u32::from_le_bytes(list.bytes()?);
        rops.push(RopResponse {
            opcode,
            handle_index,
            return_value,
            payload: response_payload(&mut list, opcode, return_value)?,
        });
    }
    Ok(RopBuffer { rops, handles })
}

fn response_payload<'a>(
    list: &mut Reader<'a>,
    opcode: RopCode,
    return_value: u32,
) -> Result<&'a [u8], RopError> {
    const WRONG_SERVER: u32 = 0x0000_0478;
    let start = list.0;
    match (opcode, return_value) {
        (RopCode::Release, _) => return Err(RopError::UnexpectedReleaseResponse),
        (RopCode::Logon, WRONG_SERVER) => {
            list.byte()?; // LogonFlags
            let size = usize::from(list.byte()?);
            validate_ascii_z(list.take(size)?)?;
        }
        (_, error) if error != 0 => {} // ordinary failures end at ReturnValue
        (RopCode::Logon, _) => {
            let private = list.byte()? & 1 != 0;
            list.take(13 * 8)?; // FolderIds
            if private {
                // ResponseFlags, MailboxGuid, ReplId, ReplGuid, times and StoreState
                list.take(1 + 16 + 2 + 16 + 8 + 8 + 4)?;
            } else {
                list.take(2 + 16 + 16)?; // ReplId, ReplGuid, PerUserGuid
            }
        }
        (RopCode::OpenFolder, _) => {
            list.byte()?; // HasRules
            let is_ghosted = list.byte()? != 0;
            if is_ghosted {
                let servers = list.word()?;
                if list.word()? > servers {
                    return Err(RopError::InvalidPayload);
                }
                for _ in 0..servers {
                    list.terminated(false)?;
                }
            }
        }
        (RopCode::GetHierarchyTable | RopCode::GetContentsTable, _) => {
            list.take(4)?; // RowCount
        }
        (RopCode::OpenMessage, _) => {
            list.byte()?; // HasNamedProperties
            list.typed_string()?; // SubjectPrefix
            list.typed_string()?; // NormalizedSubject
            let recipients = list.word()?;
            list.sized(4)?; // RecipientColumns
            let rows = list.byte()?;
            if u16::from(rows) > recipients {
                return Err(RopError::InvalidPayload);
            }
            for _ in 0..rows {
                list.take(1 + 2 + 2)?; // RecipientType, CodePageId, Reserved
                list.sized(1)?; // RecipientRow
            }
        }
        (RopCode::SyncConfigure, _) => {}
    }
    list.consumed_from(start)
}

/// Frame complete response records and the updated handle table in one RgbOut.
/// Validate individual payload boundaries before concatenating the records.
pub fn encode_rgb_out(rops: &[RopResponse<'_>], handles: &[u32]) -> Result<Vec<u8>, RopError> {
    if handles.len() > MAX_HANDLES {
        return Err(RopError::InvalidHandleTable);
    }
    if rops.len() > MAX_ROPS {
        return Err(RopError::TooManyRops);
    }
    let mut rop_size = 2usize;
    for rop in rops {
        if usize::from(rop.handle_index) >= handles.len() {
            return Err(RopError::InvalidHandleIndex);
        }
        rop_size = rop_size
            .checked_add(6 + rop.payload.len())
            .filter(|size| *size <= MAX_BUFFER_SIZE)
            .ok_or(RopError::BufferTooLarge)?;
        let mut payload = Reader(rop.payload);
        response_payload(&mut payload, rop.opcode, rop.return_value)?;
        if !payload.0.is_empty() {
            return Err(RopError::InvalidPayload);
        }
    }
    let size = rop_size + handles.len() * 4;
    if size > MAX_BUFFER_SIZE {
        return Err(RopError::BufferTooLarge);
    }
    let mut out = Vec::with_capacity(RPC_HEADER_SIZE + size);
    let size = u16::try_from(size).map_err(|_| RopError::BufferTooLarge)?;
    let rop_size = u16::try_from(rop_size).map_err(|_| RopError::BufferTooLarge)?;
    for field in [0, LAST, size, size, rop_size] {
        out.extend_from_slice(&field.to_le_bytes());
    }
    for rop in rops {
        out.extend_from_slice(&[rop.opcode as u8, rop.handle_index]);
        out.extend_from_slice(&rop.return_value.to_le_bytes());
        out.extend_from_slice(rop.payload);
    }
    for handle in handles {
        out.extend_from_slice(&handle.to_le_bytes());
    }
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn buffer(list: &[u8], handles: &[u32]) -> Vec<u8> {
        let mut bytes = u16::try_from(list.len() + 2)
            .unwrap()
            .to_le_bytes()
            .to_vec();
        bytes.extend_from_slice(list);
        for handle in handles {
            bytes.extend_from_slice(&handle.to_le_bytes());
        }
        bytes
    }

    const INPUT: &[u8] = &[
        0, 0, 4, 0, 18, 0, 18, 0, // RPC_HEADER_EXT
        10, 0, 5, 7, 0, 1, 0x10, 1, 7, 1, // GetContentsTable then Release
        0x78, 0x56, 0x34, 0x12, 0xff, 0xff, 0xff, 0xff,
    ];

    const OUTPUT: &[u8] = &[
        0, 0, 4, 0, 20, 0, 20, 0, // RPC_HEADER_EXT
        12, 0, 5, 1, 0, 0, 0, 0, 42, 0, 0, 0, // Release has no response
        0x78, 0x56, 0x34, 0x12, 0xff, 0xff, 0xff, 0xff,
    ];

    #[test]
    fn little_endian_wire_frames() {
        let input = decode_rgb_in(INPUT).unwrap();
        assert_eq!(input.handles, [0x1234_5678, EMPTY_HANDLE]);
        assert_eq!(input.rops.len(), 2);
        assert_eq!(
            input.rops[0],
            RopRequest {
                opcode: RopCode::GetContentsTable,
                logon_id: 7,
                input_handle_index: Some(0),
                output_handle_index: Some(1),
                payload: &[0x10],
            }
        );
        assert_eq!(input.rops[1].output_handle_index, None);
        let output = decode_rgb_out(OUTPUT).unwrap();
        assert_eq!(output.handles, input.handles);
        assert_eq!(
            output.rops,
            [RopResponse {
                opcode: RopCode::GetContentsTable,
                handle_index: 1,
                return_value: 0,
                payload: &[42, 0, 0, 0],
            }]
        );
        assert_eq!(
            encode_rgb_out(&output.rops, &output.handles).unwrap(),
            OUTPUT
        );
        assert_eq!(
            encode_rgb_out(&[], &[EMPTY_HANDLE]).unwrap(),
            [0, 0, 4, 0, 6, 0, 6, 0, 2, 0, 255, 255, 255, 255]
        );
    }

    #[test]
    fn all_request_boundaries_and_chained_handles() {
        use RopCode::*;
        let records: &[(RopCode, &[u8])] = &[
            (
                Logon,
                &[0xfe, 0, 0, 1, 0, 0, 0, 0, 0, 0, 0, 0, 3, 0, b'/', b'x', 0],
            ),
            (OpenFolder, &[2, 0, 0, 1, 1, 2, 3, 4, 5, 6, 7, 8, 0]),
            (GetHierarchyTable, &[4, 0, 1, 2, 0]),
            (GetContentsTable, &[5, 0, 1, 3, 0]),
            (
                OpenMessage,
                &[
                    3, 0, 1, 4, 0xe4, 4, 1, 2, 3, 4, 5, 6, 7, 8, 0, 8, 7, 6, 5, 4, 3, 2, 1,
                ],
            ),
            (
                SyncConfigure,
                &[
                    0x70, 0, 1, 5, 1, 0, 0, 0, 5, 0, 8, 1, 0, 2, 0, 0, 0, 0, 0, 1, 0, 3, 0, 1, 0,
                ],
            ),
            (Release, &[1, 0, 5]),
        ];
        let mut list = Vec::new();
        for &(opcode, record) in records {
            assert_eq!(RopCode::try_from(record[0]), Ok(opcode));
            for end in 1..record.len() {
                let short = buffer(&record[..end], &[1; 6]);
                assert_eq!(decode_request_buffer(&short), Err(RopError::Truncated));
            }
            list.extend_from_slice(record);
        }
        let bytes = buffer(&list, &[EMPTY_HANDLE; 6]);
        let parsed = decode_request_buffer(&bytes).unwrap();
        assert_eq!(parsed.rops.len(), records.len());
        assert_eq!(parsed.rops[0].input_handle_index, None);
        for (rop, &(opcode, record)) in parsed.rops.iter().zip(records) {
            assert_eq!(rop.opcode, opcode);
            let header = if matches!(opcode, Logon | Release) {
                3
            } else {
                4
            };
            assert_eq!(rop.payload, &record[header..]);
        }
    }

    #[test]
    fn split_rgb_preserves_the_list_and_raw_handles() {
        let bytes = [
            0, 0, 4, 0, 23, 0, 23, 0, 15, 0, // RPC_HEADER_EXT and RopSize
            7, 7, 1, 0, 0, 1, 0, 1, 0, 0x14, 0, 0x4a, 0x67, // GetPropertiesSpecific
            0xff, 0xff, 0xff, 0xff, 0x78, 0x56, 0x34, 0x92,
        ];
        let (list, handles) = split_rgb(&bytes).unwrap();
        assert_eq!(list, &bytes[10..23]);
        assert_eq!(handles, [EMPTY_HANDLE, 0x9234_5678]);
        assert_eq!(decode_rgb_in(&bytes), Err(RopError::UnknownOpcode(7)));

        let (list, handles) = split_rgb(&[0, 0, 4, 0, 2, 0, 2, 0, 2, 0]).unwrap();
        assert!(list.is_empty());
        assert!(handles.is_empty());
    }

    #[test]
    fn split_rgb_checks_rop_size_and_handle_table() {
        fn frame(handles: &[u32]) -> Vec<u8> {
            let payload = buffer(&[], handles);
            let size = u16::try_from(payload.len()).unwrap().to_le_bytes();
            [&[0, 0, 4, 0][..], &size, &size, &payload].concat()
        }

        let mut bytes = INPUT.to_vec();
        for size in [0, 1, 19] {
            bytes[8] = size;
            assert_eq!(split_rgb(&bytes), Err(RopError::InvalidRopSize));
        }
        bytes[8] = 11;
        assert_eq!(split_rgb(&bytes), Err(RopError::InvalidHandleTable));

        let handles = [1; MAX_HANDLES];
        assert_eq!(split_rgb(&frame(&handles)).unwrap().1, handles);
        assert_eq!(
            split_rgb(&frame(&[1; MAX_HANDLES + 1])),
            Err(RopError::InvalidHandleTable)
        );
    }

    #[test]
    fn rejects_corrupt_headers_and_tables() {
        for end in 0..INPUT.len() {
            assert!(decode_rgb_in(&INPUT[..end]).is_err());
            assert!(split_rgb(&INPUT[..end]).is_err());
        }
        for end in 0..OUTPUT.len() {
            assert!(decode_rgb_out(&OUTPUT[..end]).is_err());
        }
        for (offset, value) in [(0, 1), (2, 0), (2, 5), (2, 6), (4, 17), (6, 19)] {
            let mut bytes = INPUT.to_vec();
            bytes[offset] = value;
            assert_eq!(decode_rgb_in(&bytes), Err(RopError::InvalidRpcHeader));
            assert_eq!(split_rgb(&bytes), Err(RopError::InvalidRpcHeader));
        }
        for size in [0, 1, 3, u16::MAX] {
            assert_eq!(
                decode_request_buffer(&size.to_le_bytes()),
                Err(RopError::InvalidRopSize)
            );
        }
        for len in 1..4 {
            assert_eq!(
                decode_response_buffer(&[2, 0, 0, 0, 0][..2 + len]),
                Err(RopError::InvalidHandleTable)
            );
        }
        let max = buffer(&[1, 0, 255], &[1; MAX_HANDLES]);
        assert!(decode_request_buffer(&max).is_ok());
        let excess = [0; MAX_HANDLES + 1];
        assert_eq!(
            decode_request_buffer(&buffer(&[], &excess)),
            Err(RopError::InvalidHandleTable)
        );
        assert_eq!(
            encode_rgb_out(&[], &excess),
            Err(RopError::InvalidHandleTable)
        );
    }

    #[test]
    fn invalid_indices_and_stale_slots_fail_the_whole_batch() {
        for list in [&[1, 0, 1][..], &[4, 0, 0, 1, 0], &[0xfe, 0, 1]] {
            assert_eq!(
                decode_request_buffer(&buffer(list, &[1])),
                Err(RopError::InvalidHandleIndex)
            );
        }
        assert_eq!(
            decode_request_buffer(&buffer(&[1, 0, 0], &[EMPTY_HANDLE])),
            Err(RopError::UnsetHandle)
        );
        assert_eq!(
            decode_request_buffer(&buffer(&[1, 0, 0, 1, 0, 0], &[5])),
            Err(RopError::UnsetHandle)
        );
        assert_eq!(
            decode_response_buffer(&buffer(&[5, 1, 1, 0, 0, 0], &[1])),
            Err(RopError::InvalidHandleIndex)
        );
    }

    #[test]
    fn refuses_unknown_ids_and_invalid_variable_lengths() {
        for id in 0..=255 {
            if !matches!(id, 1..=5 | 0x70 | 0xfe) {
                assert_eq!(RopCode::try_from(id), Err(RopError::UnknownOpcode(id)));
                assert_eq!(
                    decode_request_buffer(&buffer(&[1, 0, 0, id], &[1])),
                    Err(RopError::UnknownOpcode(id))
                );
                assert_eq!(
                    decode_response_buffer(&buffer(&[id], &[])),
                    Err(RopError::UnknownOpcode(id))
                );
            }
        }
        let mut logon = [0; 16];
        logon[0] = 0xfe;
        logon[12] = 2;
        logon[15] = b'x';
        assert_eq!(
            decode_request_buffer(&buffer(&logon, &[0])),
            Err(RopError::InvalidPayload)
        );
        let mut sync = [0; 16];
        sync[0] = 0x70;
        assert_eq!(
            decode_request_buffer(&buffer(&sync, &[1])),
            Err(RopError::InvalidPayload)
        );
        sync[4] = 2;
        sync[14..].fill(255);
        assert_eq!(
            decode_request_buffer(&buffer(&sync, &[1])),
            Err(RopError::Truncated)
        );
    }

    #[test]
    fn response_payloads_end_at_the_next_opcode() {
        use RopCode::*;
        let mut private = [0; 160];
        private[0] = 1;
        let cases: &[(RopCode, u32, &[u8])] = &[
            (Logon, 0, &private),
            (Logon, 0, &[0; 139]),
            (Logon, 0x478, &[1, 2, b'x', 0]),
            (OpenFolder, 0, &[0, 1, 1, 0, 1, 0, b'x', 0]),
            (GetHierarchyTable, 0, &[4, 0, 0, 0]),
            (GetContentsTable, 0x8004_010f, &[]),
            (
                OpenMessage,
                0,
                &[
                    0, 2, b'x', 0, 4, b'y', 0, 0, 0, 1, 0, 0, 0, 1, 1, 0xe4, 4, 0, 0, 2, 0, 0, 0,
                ],
            ),
            (SyncConfigure, 0, &[]),
        ];
        let responses: Vec<_> = cases
            .iter()
            .map(|&(opcode, return_value, payload)| RopResponse {
                opcode,
                handle_index: 0,
                return_value,
                payload,
            })
            .collect();
        let bytes = encode_rgb_out(&responses, &[1]).unwrap();
        assert_eq!(decode_rgb_out(&bytes).unwrap().rops, responses);
        for response in &responses {
            let mut record = vec![response.opcode as u8, 0];
            record.extend_from_slice(&response.return_value.to_le_bytes());
            record.extend_from_slice(response.payload);
            for end in 1..record.len() {
                assert_eq!(
                    decode_response_buffer(&buffer(&record[..end], &[1])),
                    Err(RopError::Truncated)
                );
            }
        }
        let release = buffer(&[1, 0, 0, 0, 0, 0], &[1]);
        assert_eq!(
            decode_response_buffer(&release),
            Err(RopError::UnexpectedReleaseResponse)
        );
        let extra = RopResponse {
            opcode: SyncConfigure,
            handle_index: 0,
            return_value: 0,
            payload: &[0],
        };
        assert_eq!(
            encode_rgb_out(&[extra], &[1]),
            Err(RopError::InvalidPayload)
        );
    }

    #[test]
    fn invalid_response_fields_fail_decoding_and_encoding() {
        let cases: &[(RopCode, u32, &[u8])] = &[
            (RopCode::Logon, 0x478, &[1, 3, b'x', 0, 0]), // embedded NUL
            (RopCode::OpenFolder, 0, &[0, 1, 1, 0, 2, 0]), // cheap count exceeds total
            (RopCode::OpenMessage, 0, &[0, 5]),           // unknown TypedString type
            (RopCode::OpenMessage, 0, &[0, 0, 0, 0, 0, 0, 0, 1]), // excess rows
        ];
        for &(opcode, return_value, payload) in cases {
            let response = RopResponse {
                opcode,
                handle_index: 0,
                return_value,
                payload,
            };
            assert_eq!(
                encode_rgb_out(&[response], &[1]),
                Err(RopError::InvalidPayload)
            );
            let mut record = vec![opcode as u8, 0];
            record.extend_from_slice(&return_value.to_le_bytes());
            record.extend_from_slice(payload);
            assert_eq!(
                decode_response_buffer(&buffer(&record, &[1])),
                Err(RopError::InvalidPayload)
            );
        }
    }

    #[test]
    fn count_and_size_caps_are_inclusive() {
        let mut requests = [5, 0, 0, 0, 0].repeat(MAX_ROPS);
        assert!(decode_request_buffer(&buffer(&requests, &[1])).is_ok());
        requests.extend_from_slice(&[1, 0, 0]);
        assert_eq!(
            decode_request_buffer(&buffer(&requests, &[1])),
            Err(RopError::TooManyRops)
        );
        let mut replies = [0x70, 0, 0, 0, 0, 0].repeat(MAX_ROPS);
        let max = buffer(&replies, &[1]);
        let mut parsed = decode_response_buffer(&max).unwrap();
        assert!(encode_rgb_out(&parsed.rops, &[1]).is_ok());
        assert_eq!(
            encode_rgb_out(&parsed.rops, &[]),
            Err(RopError::InvalidHandleIndex)
        );
        parsed.rops.push(RopResponse {
            opcode: RopCode::SyncConfigure,
            handle_index: 0,
            return_value: 0,
            payload: &[],
        });
        assert_eq!(
            encode_rgb_out(&parsed.rops, &[1]),
            Err(RopError::TooManyRops)
        );
        replies.extend_from_slice(&[0x70, 0, 0, 0, 0, 0]);
        assert_eq!(
            decode_response_buffer(&buffer(&replies, &[1])),
            Err(RopError::TooManyRops)
        );

        let mut payload = vec![0, 1, 1, 0, 1, 0]; // one ghost server name
        payload.resize(MAX_BUFFER_SIZE - 2 - 6 - 4 - 1, b'a');
        payload.push(0);
        let response = RopResponse {
            opcode: RopCode::OpenFolder,
            handle_index: 0,
            return_value: 0,
            payload: &payload,
        };
        let responses = [response];
        let mut bytes = encode_rgb_out(&responses, &[1]).unwrap();
        assert_eq!(bytes.len(), MAX_BUFFER_SIZE + RPC_HEADER_SIZE);
        assert!(decode_rgb_out(&bytes).is_ok());
        assert!(split_rgb(&bytes).is_ok());
        assert_eq!(
            encode_rgb_out(&responses, &[1, 2]),
            Err(RopError::BufferTooLarge)
        );
        bytes.push(0);
        assert_eq!(decode_rgb_out(&bytes), Err(RopError::BufferTooLarge));
        assert_eq!(split_rgb(&bytes), Err(RopError::BufferTooLarge));
        assert_eq!(
            decode_request_buffer(&bytes[RPC_HEADER_SIZE..]),
            Err(RopError::BufferTooLarge)
        );
    }
}
