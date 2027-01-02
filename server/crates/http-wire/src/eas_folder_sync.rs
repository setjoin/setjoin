//! ActiveSync FolderHierarchy (MS-ASWBXML page 7). Decode one request, then
//! validate it against the authorized mailbox snapshot and device cursor.
//! The host stages a fresh key with the mailbox operation and commits both
//! only after response encoding succeeds. This module holds no device state.
//! Newly issued IDs must also be usable as Sync CollectionIds. Previously
//! published IDs remain addressable verbatim for updates and deletions.
//! Display names allow 256 Unicode scalar values. Sync keys are canonical
//! unsigned decimals.
#![forbid(unsafe_code)]

use crate::eas_meeting_response::MAX_ID_BYTES;
pub use crate::eas_sync::SyncKey;
use crate::wbxml::{self, Document, Element, Node};
use std::collections::{BTreeMap, BTreeSet};

/// The synthetic root does not count toward either limit. A complete
/// replacement fits the WBXML node budget (nine nodes per Add, three per Delete).
pub const MAX_FOLDERS: usize = 4096;
pub const MAX_DEPTH: usize = 64;
const ROOT: &str = "0";
const PAGE: u8 = 7;
const DISPLAY_NAME: u8 = 0x07;
const SERVER_ID: u8 = 0x08;
const PARENT_ID: u8 = 0x09;
const TYPE: u8 = 0x0a;
const STATUS: u8 = 0x0c;
const CHANGES: u8 = 0x0e;
const ADD: u8 = 0x0f;
const DELETE: u8 = 0x10;
const UPDATE: u8 = 0x11;
const SYNC_KEY: u8 = 0x12;
const FOLDER_CREATE: u8 = 0x13;
const FOLDER_DELETE: u8 = 0x14;
const FOLDER_UPDATE: u8 = 0x15;
const FOLDER_SYNC: u8 = 0x16;
const COUNT: u8 = 0x17;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Error {
    Wbxml(wbxml::Error),
    Malformed,
    InvalidId,
    InvalidDisplayName,
    InvalidType,
    InvalidSyncKey,
    InvalidNextKey,
    DuplicateId,
    FolderNotFound,
    ParentNotFound,
    ProtectedFolder,
    Cycle,
    TooDeep,
    TooManyFolders,
}

impl Error {
    /// FolderHierarchy Status codes differ from AirSync collection codes.
    pub fn status(self) -> u8 {
        match self {
            Self::ProtectedFolder => 3,
            Self::FolderNotFound => 4,
            Self::ParentNotFound => 5,
            Self::InvalidNextKey | Self::TooManyFolders | Self::DuplicateId => 6,
            Self::InvalidSyncKey => 9,
            _ => 10,
        }
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Folder<'a> {
    pub server_id: &'a str,
    pub parent_id: &'a str,
    pub display_name: &'a str,
    /// Authoritative MS-ASCMD Type, independent of the localized name.
    pub folder_type: u8,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Request<'a> {
    pub sync_key: SyncKey,
    pub command: Command<'a>,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Command<'a> {
    FolderSync,
    FolderCreate {
        parent_id: &'a str,
        display_name: &'a str,
        folder_type: u8,
    },
    FolderUpdate {
        server_id: &'a str,
        parent_id: &'a str,
        display_name: &'a str,
    },
    FolderDelete {
        server_id: &'a str,
    },
}

// Historical IDs can contain spaces. Never trim or normalize one to find
// a target, refer to a parent, or deliver an Update or Delete.
fn check_id(id: &str, parent: bool) -> Result<(), Error> {
    if (!parent && id == ROOT)
        || id.len() > MAX_ID_BYTES
        || id.trim().is_empty()
        || id.contains(char::is_control)
    {
        return Err(Error::InvalidId);
    }
    Ok(())
}

fn check_new_id(id: &str) -> Result<(), Error> {
    if !crate::eas_sync::valid_id(id) {
        return Err(Error::InvalidId);
    }
    Ok(())
}

fn check_name(name: &str) -> Result<(), Error> {
    if name.trim().is_empty() || name.contains(char::is_control) || name.chars().count() > 256 {
        return Err(Error::InvalidDisplayName);
    }
    Ok(())
}

// Borrow static decimal text when building a tree of WBXML nodes.
fn type_text(folder_type: u8) -> Result<&'static str, Error> {
    const TYPES: [&str; 19] = [
        "1", "2", "3", "4", "5", "6", "7", "8", "9", "10", "11", "12", "13", "14", "15", "16",
        "17", "18", "19",
    ];
    usize::from(folder_type)
        .checked_sub(1)
        .and_then(|i| TYPES.get(i))
        .copied()
        .ok_or(Error::InvalidType)
}

// Only generic and user-created types are mutable. Treat unknown type 18
// conservatively alongside the default folders and recipient cache (19).
fn is_protected_folder_type(folder_type: u8) -> bool {
    matches!(folder_type, 2..=11 | 18 | 19)
}

impl Command<'_> {
    fn tag(self) -> u8 {
        match self {
            Self::FolderSync => FOLDER_SYNC,
            Self::FolderCreate { .. } => FOLDER_CREATE,
            Self::FolderUpdate { .. } => FOLDER_UPDATE,
            Self::FolderDelete { .. } => FOLDER_DELETE,
        }
    }

    fn check_fields(self) -> Result<(), Error> {
        match self {
            Self::FolderSync => Ok(()),
            Self::FolderCreate {
                parent_id,
                display_name,
                folder_type,
            } => {
                // Generic and user-created folders only.
                if !matches!(folder_type, 1 | 12..=17) {
                    return Err(Error::InvalidType);
                }
                check_id(parent_id, true)?;
                check_name(display_name)
            }
            Self::FolderUpdate {
                server_id,
                parent_id,
                display_name,
            } => {
                check_id(server_id, false)?;
                check_id(parent_id, true)?;
                check_name(display_name)
            }
            Self::FolderDelete { server_id } => check_id(server_id, false),
        }
    }
}

fn decimal<T: std::str::FromStr>(value: &str) -> Result<T, Error> {
    if !value.bytes().all(|b| b.is_ascii_digit()) || (value.len() > 1 && value.starts_with('0')) {
        return Err(Error::Malformed);
    }
    value.parse().map_err(|_| Error::Malformed)
}

// Every field is required once. Accept either WBXML string representation,
// but reject mixed content, wrong code pages and unrecognized extensions.
fn fields<'a, const N: usize>(doc: &Document<'a>, tags: [u8; N]) -> Result<[&'a str; N], Error> {
    field_values(&doc.root, tags, Some(doc))
}

fn field_values<'a, const N: usize>(
    parent: &Element<'a>,
    tags: [u8; N],
    doc: Option<&Document<'a>>,
) -> Result<[&'a str; N], Error> {
    if parent.children.len() != N {
        return Err(Error::Malformed);
    }
    let mut values = [""; N];
    for child in &parent.children {
        let Node::Element(field) = child else {
            return Err(Error::Malformed);
        };
        let (_, slot) = tags
            .iter()
            .zip(&mut values)
            .find(|(tag, _)| field.page == PAGE && field.tag == **tag)
            .ok_or(Error::Malformed)?;
        if !slot.is_empty() {
            return Err(Error::Malformed);
        }
        *slot = match field.children.as_slice() {
            [Node::Text(s)] => *s,
            [Node::TableString(offset)] => doc
                .ok_or(Error::Malformed)?
                .table_string(*offset)
                .map_err(Error::Wbxml)?,
            _ => return Err(Error::Malformed),
        };
        if slot.is_empty() {
            return Err(Error::Malformed);
        }
    }
    Ok(values)
}

fn element(tag: u8, children: Vec<Node<'_>>) -> Element<'_> {
    Element {
        page: PAGE,
        tag,
        children,
    }
}

fn value(tag: u8, text: &str) -> Node<'_> {
    Node::Element(element(tag, vec![Node::Text(text)]))
}

fn encode(tag: u8, children: Vec<Node<'_>>) -> Result<Vec<u8>, Error> {
    wbxml::encode(&Document {
        string_table: "",
        root: element(tag, children),
    })
    .map_err(Error::Wbxml)
}

impl<'a> Request<'a> {
    pub fn decode(bytes: &'a [u8]) -> Result<Self, Error> {
        let doc = wbxml::decode(bytes).map_err(Error::Wbxml)?;
        if doc.root.page != PAGE {
            return Err(Error::Malformed);
        }
        let (key, command) = match doc.root.tag {
            FOLDER_SYNC => {
                let [key] = fields(&doc, [SYNC_KEY])?;
                (key, Command::FolderSync)
            }
            FOLDER_CREATE => {
                let [key, parent_id, display_name, kind] =
                    fields(&doc, [SYNC_KEY, PARENT_ID, DISPLAY_NAME, TYPE])?;
                (
                    key,
                    Command::FolderCreate {
                        parent_id,
                        display_name,
                        folder_type: decimal(kind)?,
                    },
                )
            }
            FOLDER_UPDATE => {
                let [key, server_id, parent_id, display_name] =
                    fields(&doc, [SYNC_KEY, SERVER_ID, PARENT_ID, DISPLAY_NAME])?;
                (
                    key,
                    Command::FolderUpdate {
                        server_id,
                        parent_id,
                        display_name,
                    },
                )
            }
            FOLDER_DELETE => {
                let [key, server_id] = fields(&doc, [SYNC_KEY, SERVER_ID])?;
                (key, Command::FolderDelete { server_id })
            }
            _ => return Err(Error::Malformed),
        };
        let sync_key = SyncKey(decimal(key)?);
        command.check_fields()?;
        Ok(Self { sync_key, command })
    }

    pub fn encode(&self) -> Result<Vec<u8>, Error> {
        self.command.check_fields()?;
        let key = self.sync_key.0.to_string();
        let mut fields = vec![value(SYNC_KEY, &key)];
        match self.command {
            Command::FolderSync => {}
            Command::FolderCreate {
                parent_id,
                display_name,
                folder_type,
            } => fields.extend([
                value(PARENT_ID, parent_id),
                value(DISPLAY_NAME, display_name),
                value(TYPE, type_text(folder_type)?),
            ]),
            Command::FolderUpdate {
                server_id,
                parent_id,
                display_name,
            } => fields.extend([
                value(SERVER_ID, server_id),
                value(PARENT_ID, parent_id),
                value(DISPLAY_NAME, display_name),
            ]),
            Command::FolderDelete { server_id } => fields.push(value(SERVER_ID, server_id)),
        }
        encode(self.command.tag(), fields)
    }
}

impl Folder<'_> {
    fn check_fields(self) -> Result<(), Error> {
        check_id(self.server_id, false)?;
        check_id(self.parent_id, true)?;
        check_name(self.display_name)?;
        type_text(self.folder_type)?;
        Ok(())
    }
}

type Hierarchy<'a> = BTreeMap<&'a str, Folder<'a>>;

// A bounded iterative walk also handles unordered snapshots and components
// disconnected from the root. Never recurse down a client-supplied chain.
fn path<'a>(folders: &Hierarchy<'a>, id: &'a str) -> Result<Vec<&'a str>, Error> {
    walk_path(id, |id| folders.get(id).map(|folder| folder.parent_id))
}

fn walk_path<'a>(
    mut id: &'a str,
    mut parent: impl FnMut(&'a str) -> Option<&'a str>,
) -> Result<Vec<&'a str>, Error> {
    let mut seen = Vec::new();
    while id != ROOT {
        if seen.contains(&id) {
            return Err(Error::Cycle);
        }
        if seen.len() >= MAX_DEPTH {
            return Err(Error::TooDeep);
        }
        seen.push(id);
        id = parent(id).ok_or(Error::ParentNotFound)?;
    }
    Ok(seen)
}

fn hierarchy<'a>(folders: &[Folder<'a>], command: Command<'_>) -> Result<Hierarchy<'a>, Error> {
    if folders.len() > MAX_FOLDERS {
        return Err(Error::TooManyFolders);
    }
    let mut index = Hierarchy::new();
    for &folder in folders {
        folder.check_fields()?;
        if index.insert(folder.server_id, folder).is_some() {
            return Err(Error::DuplicateId);
        }
    }
    // Check the original paths before editing the index. A move or cascading
    // delete of a user folder must not relocate or remove a system descendant.
    // Renaming an ordinary ancestor leaves the path of IDs unchanged.
    let displaced = match command {
        Command::FolderDelete { server_id } => Some(server_id),
        Command::FolderUpdate {
            server_id,
            parent_id,
            ..
        } => index
            .get(server_id)
            .filter(|folder| folder.parent_id != parent_id)
            .map(|folder| folder.server_id),
        _ => None,
    };
    for folder in folders {
        let ancestors = path(&index, folder.server_id)?;
        // The path includes the folder itself and every parent up to the root.
        if is_protected_folder_type(folder.folder_type)
            && displaced.is_some_and(|id| ancestors.contains(&id))
        {
            return Err(Error::ProtectedFolder);
        }
    }
    Ok(index)
}

/// Validate an entire server snapshot, including disconnected components.
pub fn validate_hierarchy(folders: &[Folder<'_>]) -> Result<(), Error> {
    hierarchy(folders, Command::FolderSync).map(|_| ())
}

/// Only a validated command can emit a successful response. FolderSync
/// resolves changes against the same snapshot that passed validation.
#[derive(Debug, Eq, PartialEq)]
pub struct Validated<'a> {
    request: Request<'a>,
    index: Hierarchy<'a>,
}

impl<'a> Request<'a> {
    /// Compare with the device's current hierarchy cursor, zero only at
    /// initialization or after explicit reset. Validation consumes no keys.
    pub fn validate(
        &self,
        expected: SyncKey,
        folders: &[Folder<'a>],
    ) -> Result<Validated<'a>, Error> {
        if self.sync_key != expected || (expected.0 == 0 && self.command != Command::FolderSync) {
            return Err(Error::InvalidSyncKey);
        }
        if expected.0 == u64::MAX {
            return Err(Error::InvalidNextKey);
        }
        self.command.check_fields()?;
        let mut index = hierarchy(folders, self.command)?;
        match self.command {
            Command::FolderSync => {}
            Command::FolderCreate { parent_id, .. } => {
                if index.len() >= MAX_FOLDERS {
                    return Err(Error::TooManyFolders);
                }
                if path(&index, parent_id)?.len() >= MAX_DEPTH {
                    return Err(Error::TooDeep);
                }
            }
            Command::FolderUpdate {
                server_id,
                parent_id,
                ..
            } => {
                let folder = index.get_mut(server_id).ok_or(Error::FolderNotFound)?;
                if is_protected_folder_type(folder.folder_type) {
                    return Err(Error::ProtectedFolder);
                }
                folder.parent_id = parent_id;
                // Moving an interior node can overflow the limit at a leaf.
                for folder in folders {
                    path(&index, folder.server_id)?;
                }
            }
            Command::FolderDelete { server_id } => {
                if !index.contains_key(server_id) {
                    return Err(Error::FolderNotFound);
                }
            }
        }
        Ok(Validated {
            request: *self,
            index,
        })
    }

    /// Status 9 advertises a reset without disclosing the current cursor.
    pub fn encode_error(&self, error: Error) -> Result<Vec<u8>, Error> {
        let status = error.status().to_string();
        let mut fields = vec![value(STATUS, &status)];
        if error == Error::InvalidSyncKey {
            fields.push(value(SYNC_KEY, "0"));
        }
        encode(self.command.tag(), fields)
    }
}

/// One net change per ServerId. Deleted IDs are absent from the snapshot.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Change<'a> {
    Add(&'a str),
    Update(&'a str),
    Delete(&'a str),
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Success<'a> {
    /// Full Add list for key zero, otherwise the authorized delta.
    Changes(&'a [Change<'a>]),
    Created(&'a str),
    /// FolderUpdate and FolderDelete return only Status and SyncKey.
    Done,
}

fn check_change_id(tag: u8, id: &str, full: bool) -> Result<(), Error> {
    match tag {
        ADD => check_new_id(id),
        UPDATE | DELETE if !full => check_id(id, false),
        _ => Err(Error::Malformed),
    }
}

/// Check the legacy handler's inline Changes subtree before publishing its
/// staged key. The host still owns the authorized snapshot and net delta.
pub fn validate_change_ids(previous: SyncKey, nodes: &[Node<'_>]) -> Result<(), Error> {
    let [Node::Element(changes)] = nodes else {
        return Err(Error::Malformed);
    };
    let [Node::Element(count), entries @ ..] = changes.children.as_slice() else {
        return Err(Error::Malformed);
    };
    let full = previous == SyncKey(0);
    let limit = if full { MAX_FOLDERS } else { 2 * MAX_FOLDERS };
    if entries.len() > limit {
        return Err(Error::TooManyFolders);
    }
    if (changes.page, changes.tag) != (PAGE, CHANGES)
        || (count.page, count.tag) != (PAGE, COUNT)
        || count.children != [Node::Text(&entries.len().to_string())]
    {
        return Err(Error::Malformed);
    }
    let mut parents = BTreeMap::new();
    let mut previous_count = 0;
    let mut current_count = 0;
    for entry in entries {
        let Node::Element(change) = entry else {
            return Err(Error::Malformed);
        };
        let (id, parent) = match (change.page, change.tag) {
            (PAGE, ADD | UPDATE) => {
                let [id, parent, name, kind] =
                    field_values(change, [SERVER_ID, PARENT_ID, DISPLAY_NAME, TYPE], None)?;
                check_id(parent, true)?;
                check_name(name)?;
                type_text(decimal(kind)?)?;
                (id, Some(parent))
            }
            (PAGE, DELETE) => (field_values(change, [SERVER_ID], None)?[0], None),
            _ => return Err(Error::Malformed),
        };
        check_change_id(change.tag, id, full)?;
        if parents.insert(id, parent).is_some() {
            return Err(Error::DuplicateId);
        }
        // Updates occupy a slot in both snapshots.
        previous_count += usize::from(change.tag != ADD);
        current_count += usize::from(change.tag != DELETE);
        if previous_count > MAX_FOLDERS || current_count > MAX_FOLDERS {
            return Err(Error::TooManyFolders);
        }
    }
    // Only a delta can omit an unchanged parent. It occupies a slot in
    // both snapshots and contributes at least one level to the path.
    let mut retained = BTreeSet::new();
    for (&id, parent) in &parents {
        if parent.is_some() {
            walk_path(id, |id| match parents.get(id) {
                Some(parent) => *parent,
                None if !full => {
                    retained.insert(id);
                    Some(ROOT)
                }
                None => None,
            })?;
        }
    }
    if previous_count.max(current_count) + retained.len() > MAX_FOLDERS {
        return Err(Error::TooManyFolders);
    }
    Ok(())
}

fn changes_node<'a>(
    index: &Hierarchy<'a>,
    changes: &[Change<'a>],
    count: &'a str,
    full: bool,
) -> Result<Node<'a>, Error> {
    // A delta can replace every folder in the previous snapshot.
    let max_changes = if full {
        MAX_FOLDERS
    } else {
        MAX_FOLDERS + index.len()
    };
    if changes.len() > max_changes {
        return Err(Error::TooManyFolders);
    }
    if full && changes.len() != index.len() {
        return Err(Error::Malformed);
    }
    let mut previous_len = index.len();
    let mut seen = BTreeSet::new();
    let mut children = vec![value(COUNT, count)];
    for &change in changes {
        let (tag, id) = match change {
            Change::Add(id) => (ADD, id),
            Change::Update(id) => (UPDATE, id),
            Change::Delete(id) => (DELETE, id),
        };
        check_change_id(tag, id, full)?;
        if !seen.insert(id) {
            return Err(Error::DuplicateId);
        }
        let entry = if tag == DELETE {
            if index.contains_key(id) {
                return Err(Error::Malformed);
            }
            previous_len += 1;
            element(DELETE, vec![value(SERVER_ID, id)])
        } else {
            let folder = index.get(id).ok_or(Error::FolderNotFound)?;
            if tag == ADD {
                // Each Add names a distinct folder in the current snapshot.
                previous_len -= 1;
            }
            element(
                tag,
                vec![
                    value(SERVER_ID, folder.server_id),
                    value(PARENT_ID, folder.parent_id),
                    value(DISPLAY_NAME, folder.display_name),
                    value(TYPE, type_text(folder.folder_type)?),
                ],
            )
        };
        children.push(Node::Element(entry));
    }
    // Check after all changes so Deletes may precede Adds.
    if previous_len > MAX_FOLDERS {
        return Err(Error::TooManyFolders);
    }
    Ok(Node::Element(element(CHANGES, children)))
}

impl Validated<'_> {
    /// Supply a staged key from the shared device issuer. Other collections
    /// may have consumed intervening keys. Validate before applying any write.
    pub fn encode_success(&self, next: SyncKey, result: Success<'_>) -> Result<Vec<u8>, Error> {
        if next.0 <= self.request.sync_key.0 {
            return Err(Error::InvalidNextKey);
        }
        let key = next.0.to_string();
        let mut fields = vec![value(STATUS, "1"), value(SYNC_KEY, &key)];
        let count;
        match (self.request.command, result) {
            (Command::FolderSync, Success::Changes(changes)) => {
                count = changes.len().to_string();
                fields.push(changes_node(
                    &self.index,
                    changes,
                    &count,
                    self.request.sync_key.0 == 0,
                )?);
            }
            (Command::FolderCreate { .. }, Success::Created(id)) => {
                check_new_id(id)?;
                if self.index.contains_key(id) {
                    return Err(Error::DuplicateId);
                }
                fields.push(value(SERVER_ID, id));
            }
            (Command::FolderUpdate { .. } | Command::FolderDelete { .. }, Success::Done) => {}
            _ => return Err(Error::Malformed),
        }
        encode(self.request.command.tag(), fields)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const KEY: SyncKey = SyncKey(7);
    const SYNC: Request<'static> = Request {
        sync_key: KEY,
        command: Command::FolderSync,
    };
    const INITIAL: Request<'static> = Request {
        sync_key: SyncKey(0),
        ..SYNC
    };

    fn folder<'a>(server_id: &'a str, parent_id: &'a str) -> Folder<'a> {
        Folder {
            server_id,
            parent_id,
            display_name: "Projects",
            folder_type: 12,
        }
    }

    fn create<'a>(parent_id: &'a str, display_name: &'a str) -> Request<'a> {
        Request {
            command: Command::FolderCreate {
                parent_id,
                display_name,
                folder_type: 12,
            },
            ..SYNC
        }
    }

    fn update<'a>(server_id: &'a str, parent_id: &'a str) -> Request<'a> {
        Request {
            command: Command::FolderUpdate {
                server_id,
                parent_id,
                display_name: "Renamed",
            },
            ..SYNC
        }
    }

    fn delete(server_id: &str) -> Request<'_> {
        Request {
            command: Command::FolderDelete { server_id },
            ..SYNC
        }
    }

    #[test]
    fn canonical_page_seven_requests_and_truncation() {
        let initial = b"\x03\x01\x6a\0\0\x07\x56\x52\x030\0\x01\x01";
        assert_eq!(INITIAL.encode().unwrap(), initial);
        let table_key = b"\x03\x01\x6a\x020\0\0\x07\x56\x52\x83\0\x01\x01";
        assert_eq!(Request::decode(table_key), Ok(INITIAL));
        for (request, token) in [
            (INITIAL, 0x56),
            (create("0", "旅行 & <x>"), 0x53),
            (update("a", "0"), 0x55),
            (delete("a"), 0x54),
        ] {
            let bytes = request.encode().unwrap();
            assert_eq!(bytes.get(6), Some(&token));
            assert_eq!(Request::decode(&bytes), Ok(request));
            for len in 0..bytes.len() {
                assert!(Request::decode(bytes.get(..len).unwrap()).is_err());
            }
        }
    }

    #[test]
    fn rejects_foreign_pages_duplicate_fields_bad_numbers_and_trailing_data() {
        for bytes in [
            &b"\x03\x01\x6a\0\0\x06\x56\x52\x037\0\x01\x01"[..],
            b"\x03\x01\x6a\0\0\x07\x56\0\0\x52\x037\0\x01\x01",
            b"\x03\x01\x6a\0\0\x07\x56\x52\xc3\x017\x01\x01",
            b"\x03\x01\x6a\0\0\x07\x56\x52\x037\0\x01\x01\x01",
        ] {
            assert!(Request::decode(bytes).is_err());
        }
        for key in ["", "00", "+7", "-1", " 7", "18446744073709551616"] {
            let bytes = encode(FOLDER_SYNC, vec![value(SYNC_KEY, key)]).unwrap();
            assert_eq!(Request::decode(&bytes), Err(Error::Malformed));
        }
        for extra in [SYNC_KEY, DISPLAY_NAME, TYPE] {
            let bytes =
                encode(FOLDER_DELETE, vec![value(SYNC_KEY, "7"), value(extra, "7")]).unwrap();
            assert_eq!(Request::decode(&bytes), Err(Error::Malformed));
        }
        let invalid = encode(
            FOLDER_CREATE,
            vec![
                value(SYNC_KEY, "7"),
                value(PARENT_ID, "0"),
                value(DISPLAY_NAME, "New"),
                value(TYPE, "2"),
            ],
        )
        .unwrap();
        assert_eq!(Request::decode(&invalid), Err(Error::InvalidType));
    }

    #[test]
    fn cursor_mismatch_never_returns_a_fresh_key() {
        assert!(INITIAL.validate(SyncKey(0), &[]).is_ok());
        assert_eq!(INITIAL.validate(KEY, &[]), Err(Error::InvalidSyncKey));
        for req in [SYNC, create("0", "New"), update("a", "0"), delete("a")] {
            for expected in [SyncKey(0), SyncKey(6), SyncKey(8)] {
                assert_eq!(req.validate(expected, &[]), Err(Error::InvalidSyncKey));
            }
            let valid = req.validate(KEY, &[folder("a", "0")]).unwrap();
            for next in [SyncKey(0), SyncKey(6), KEY] {
                assert_eq!(
                    valid.encode_success(next, Success::Done),
                    Err(Error::InvalidNextKey)
                );
            }
        }
        let zero_write = Request {
            sync_key: SyncKey(0),
            ..delete("a")
        };
        assert_eq!(
            zero_write.validate(SyncKey(0), &[folder("a", "0")]),
            Err(Error::InvalidSyncKey)
        );
        let last = Request {
            sync_key: SyncKey(u64::MAX),
            ..SYNC
        };
        assert_eq!(
            last.validate(last.sync_key, &[]),
            Err(Error::InvalidNextKey)
        );
        assert_eq!(
            SYNC.encode_error(Error::InvalidSyncKey).unwrap(),
            b"\x03\x01\x6a\0\0\x07\x56\x4c\x039\0\x01\x52\x030\0\x01\x01"
        );
    }

    #[test]
    fn moves_check_descendants_and_disconnected_components() {
        let folders = [folder("c", "b"), folder("b", "a"), folder("a", "0")];
        assert_eq!(validate_hierarchy(&folders), Ok(()));
        for parent in ["a", "b", "c"] {
            assert_eq!(
                update("a", parent).validate(KEY, &folders),
                Err(Error::Cycle)
            );
        }
        assert!(update("b", "0").validate(KEY, &folders).is_ok());
        assert_eq!(
            update("b", "d").validate(KEY, &folders),
            Err(Error::ParentNotFound)
        );
        assert_eq!(
            create("d", "New").validate(KEY, &folders),
            Err(Error::ParentNotFound)
        );
        for req in [update("d", "0"), delete("d")] {
            assert_eq!(req.validate(KEY, &folders), Err(Error::FolderNotFound));
        }
        assert_eq!(
            validate_hierarchy(&[folder("a", "0"), folder("b", "c"), folder("c", "b")]),
            Err(Error::Cycle)
        );
        assert_eq!(
            validate_hierarchy(&[folder("a", "0"); 2]),
            Err(Error::DuplicateId)
        );
        assert_eq!(
            validate_hierarchy(&[folder("a", "x")]),
            Err(Error::ParentNotFound)
        );
        assert_eq!(
            validate_hierarchy(&[folder("0", "0")]),
            Err(Error::InvalidId)
        );
    }

    #[test]
    fn full_and_incremental_sync_check_every_path_before_encoding() {
        let ids: Vec<_> = (0..=MAX_DEPTH + 1).map(|i| i.to_string()).collect();
        let mut chain: Vec<_> = ids
            .iter()
            .zip(ids.iter().skip(1))
            .map(|(parent, id)| folder(id, parent))
            .collect();
        chain.reverse();
        for request in [INITIAL, SYNC] {
            let key = request.sync_key;
            assert_eq!(request.validate(key, &chain), Err(Error::TooDeep));
            assert!(request.validate(key, &chain[1..]).is_ok());
            for (tail, error) in [
                (folder("a", "b"), Error::Cycle),
                (folder("a", "absent"), Error::ParentNotFound),
                (folder("b", "0"), Error::DuplicateId),
            ] {
                let folders = [folder("valid", "0"), folder("b", "a"), tail];
                assert_eq!(request.validate(key, &folders), Err(error));
            }
        }
    }

    #[test]
    fn caps_include_new_children_and_the_deepest_moved_leaf() {
        let ids: Vec<_> = (0..=MAX_FOLDERS).map(|i| i.to_string()).collect();
        let mut folders: Vec<_> = ids
            .iter()
            .zip(ids.iter().skip(1))
            .take(MAX_DEPTH)
            .map(|(parent, id)| folder(id, parent))
            .collect();
        assert_eq!(validate_hierarchy(&folders), Ok(()));
        let leaf = folders.last().unwrap().server_id;
        assert_eq!(
            create(leaf, "New").validate(KEY, &folders),
            Err(Error::TooDeep)
        );
        let parent = folders.last().unwrap().parent_id;
        assert!(create(parent, "New").validate(KEY, &folders).is_ok());
        folders.extend([folder("a", "0"), folder("b", "a")]);
        assert_eq!(
            update("a", parent).validate(KEY, &folders),
            Err(Error::TooDeep)
        );
        folders.push(folder("x", leaf));
        assert_eq!(validate_hierarchy(&folders), Err(Error::TooDeep));

        let mut flat: Vec<_> = ids.iter().skip(1).map(|id| folder(id, "0")).collect();
        let full = INITIAL.validate(SyncKey(0), &flat).unwrap();
        let changes: Vec<_> = flat.iter().map(|f| Change::Add(f.server_id)).collect();
        assert!(full.encode_success(KEY, Success::Changes(&changes)).is_ok());
        assert_eq!(
            create("0", "New").validate(KEY, &flat),
            Err(Error::TooManyFolders)
        );
        flat.push(folder("extra", "0"));
        assert_eq!(validate_hierarchy(&flat), Err(Error::TooManyFolders));
    }

    #[test]
    fn protected_folders_reject_deletion_rename_and_move_with_status_three() {
        for folder_type in (2..=11).chain([18, 19]) {
            let system = Folder {
                folder_type,
                display_name: "Localized",
                ..folder("f", "p")
            };
            let folders = [folder("p", "0"), system, folder("user", "f")];
            let reparent = Request {
                command: Command::FolderUpdate {
                    server_id: system.server_id,
                    parent_id: ROOT,
                    display_name: system.display_name,
                },
                ..SYNC
            };
            for req in [delete("f"), delete("p"), update("f", "p"), reparent] {
                assert_eq!(
                    req.validate(KEY, &folders),
                    Err(Error::ProtectedFolder),
                    "type {folder_type}: {req:?}"
                );
            }
            assert!(delete("user").validate(KEY, &folders).is_ok());
        }
        assert_eq!(Error::ProtectedFolder.status(), 3);
    }

    #[test]
    fn protected_paths_cannot_be_moved_through_user_ancestors() {
        let folders = [
            Folder {
                folder_type: 9,
                ..folder("calendar", "parent")
            },
            folder("parent", "top"),
            folder("top", "0"),
            folder("other", "0"),
        ];
        for id in ["top", "parent", "calendar"] {
            for request in [update(id, "other"), delete(id)] {
                let bytes = request.encode().unwrap();
                let decoded = Request::decode(&bytes).unwrap();
                assert_eq!(decoded.validate(KEY, &folders), Err(Error::ProtectedFolder));
            }
        }
        assert!(update("parent", "top").validate(KEY, &folders).is_ok());
        assert!(update("other", "parent").validate(KEY, &folders).is_ok());
    }

    #[test]
    fn user_folder_types_allow_updates_and_deletion_even_when_named_inbox() {
        for folder_type in [1, 12, 13, 14, 15, 16, 17] {
            let named = Folder {
                folder_type,
                display_name: "Inbox",
                ..folder("ordinary", "0")
            };
            let folders = [named, folder("p", "0")];
            for req in [
                update("ordinary", "0"),
                update("ordinary", "p"),
                delete("ordinary"),
            ] {
                assert!(
                    req.validate(KEY, &folders).is_ok(),
                    "type {folder_type}: {req:?}"
                );
            }
        }
    }

    #[test]
    fn rejects_controls_in_either_direction() {
        for name in [" ", "\r", "a\nb", "a\r\nb", "x\t", "a\u{7f}", "x\u{85}"] {
            assert_eq!(create("0", name).encode(), Err(Error::InvalidDisplayName));
            let bytes = encode(
                FOLDER_UPDATE,
                vec![
                    value(SYNC_KEY, "7"),
                    value(SERVER_ID, "id"),
                    value(PARENT_ID, "0"),
                    value(DISPLAY_NAME, name),
                ],
            )
            .unwrap();
            assert_eq!(Request::decode(&bytes), Err(Error::InvalidDisplayName));
            let invalid = Folder {
                display_name: name,
                ..folder("id", "0")
            };
            assert_eq!(
                SYNC.validate(KEY, &[invalid]),
                Err(Error::InvalidDisplayName)
            );
        }
        assert_eq!(create("0", "a\0b").encode(), Err(Error::InvalidDisplayName));
    }

    #[test]
    fn full_and_incremental_responses_use_count_and_distinct_change_tags() {
        let add = Change::Add("a");
        let update = Change::Update("b");
        let delete = Change::Delete("c");
        let initial = INITIAL.validate(SyncKey(0), &[folder("a", "0")]).unwrap();
        let full = initial
            .encode_success(KEY, Success::Changes(&[add]))
            .unwrap();
        assert_eq!(
            full,
            b"\x03\x01\x6a\0\0\x07\x56\x4c\x031\0\x01\x52\x037\0\x01\
            \x4e\x57\x031\0\x01\x4f\x48\x03a\0\x01\x49\x030\0\x01\
            \x47\x03Projects\0\x01\x4a\x0312\0\x01\x01\x01\x01"
        );
        assert_eq!(
            initial.encode_success(KEY, Success::Changes(&[delete])),
            Err(Error::Malformed)
        );
        let delta = SYNC
            .validate(KEY, &[folder("a", "0"), folder("b", "a")])
            .unwrap()
            .encode_success(SyncKey(12), Success::Changes(&[add, update, delete]))
            .unwrap();
        let doc = wbxml::decode(&delta).unwrap();
        let [_, _, Node::Element(changes)] = doc.root.children.as_slice() else {
            panic!("missing changes")
        };
        assert_eq!(changes.children.first(), Some(&value(COUNT, "3")));
        let tags: Vec<_> = changes
            .children
            .iter()
            .filter_map(|node| match node {
                Node::Element(e) => Some(e.tag),
                _ => None,
            })
            .collect();
        assert_eq!(tags, [0x17, 0x0f, 0x11, 0x10]);
    }

    #[test]
    fn incremental_sync_encodes_complete_hierarchy_replacements() {
        for size in [2049, MAX_FOLDERS] {
            let ids: Vec<_> = (1..=2 * size).map(|i| i.to_string()).collect();
            let (new, old) = ids.split_at(size);
            let folders: Vec<_> = new.iter().map(|id| folder(id, ROOT)).collect();
            let changes: Vec<_> = new
                .iter()
                .map(|id| Change::Add(id))
                .chain(old.iter().map(|id| Change::Delete(id)))
                .collect();
            let bytes = SYNC
                .validate(KEY, &folders)
                .unwrap()
                .encode_success(SyncKey(8), Success::Changes(&changes))
                .unwrap();
            let doc = wbxml::decode(&bytes).unwrap();
            let [_, key, Node::Element(delta)] = doc.root.children.as_slice() else {
                panic!("missing changes")
            };
            assert_eq!(key, &value(SYNC_KEY, "8"));
            assert_eq!(delta.tag, CHANGES);
            assert_eq!(validate_change_ids(KEY, &doc.root.children[2..]), Ok(()));
            assert_eq!(delta.children[0], value(COUNT, &(2 * size).to_string()));
            assert_eq!(delta.children.len(), 1 + 2 * size);
            for (i, node) in delta.children[1..].iter().enumerate() {
                let Node::Element(entry) = node else {
                    panic!("missing change element")
                };
                assert_eq!(entry.tag, if i < size { ADD } else { DELETE });
                assert_eq!(entry.children[0], value(SERVER_ID, &ids[i]));
            }
        }
    }

    #[test]
    fn incremental_sync_counts_retained_folders_against_previous_limit() {
        let ids: Vec<_> = (1..=MAX_FOLDERS).map(|i| i.to_string()).collect();
        let mut changes: Vec<_> = ids.iter().map(|id| Change::Delete(id)).collect();
        let sync = SYNC.validate(KEY, &[folder("current", ROOT)]).unwrap();
        assert_eq!(
            sync.encode_success(SyncKey(8), Success::Changes(&changes)),
            Err(Error::TooManyFolders)
        );
        changes.push(Change::Add("current"));
        assert!(sync
            .encode_success(SyncKey(8), Success::Changes(&changes))
            .is_ok());
    }

    #[test]
    fn changes_must_match_the_validated_snapshot() {
        let folders = [folder("a", "0"), folder("b", "a")];
        let initial = INITIAL.validate(SyncKey(0), &folders).unwrap();
        let add = Change::Add("a");
        assert_eq!(
            initial.encode_success(KEY, Success::Changes(&[add])),
            Err(Error::Malformed)
        );
        assert_eq!(
            initial.encode_success(KEY, Success::Changes(&[add, add])),
            Err(Error::DuplicateId)
        );
        let sync = SYNC.validate(KEY, &folders).unwrap();
        assert_eq!(
            sync.encode_success(SyncKey(8), Success::Changes(&[Change::Delete("a")])),
            Err(Error::Malformed)
        );
        assert_eq!(
            sync.encode_success(SyncKey(8), Success::Changes(&[Change::Update("x")])),
            Err(Error::FolderNotFound)
        );
        let new = create("0", "New").validate(KEY, &folders).unwrap();
        assert_eq!(
            new.encode_success(SyncKey(8), Success::Created("b")),
            Err(Error::DuplicateId)
        );
    }

    #[test]
    fn raw_folder_changes_validate_display_names_and_folder_types() {
        let limit = "é".repeat(256);
        for (key, tag) in [(SyncKey(0), ADD), (KEY, UPDATE)] {
            let check = |name: &str, kind: &str| {
                let fields = vec![
                    value(SERVER_ID, "a"),
                    value(PARENT_ID, ROOT),
                    value(DISPLAY_NAME, name),
                    value(TYPE, kind),
                ];
                let entry = Node::Element(element(tag, fields));
                let changes = element(CHANGES, vec![value(COUNT, "1"), entry]);
                validate_change_ids(key, &[Node::Element(changes)])
            };
            assert_eq!(check(&limit, "19"), Ok(()));
            for name in [" ", "a\nb", &format!("{limit}x")] {
                assert_eq!(check(name, "12"), Err(Error::InvalidDisplayName));
            }
            assert_eq!(check("a", "0"), Err(Error::InvalidType));
            assert_eq!(check("a", "20"), Err(Error::InvalidType));
            assert_eq!(check("a", "012"), Err(Error::Malformed));
        }
    }

    fn raw_changes(key: SyncKey, entries: &[(u8, &str, &str)]) -> Result<(), Error> {
        let count = entries.len().to_string();
        let mut children = vec![value(COUNT, &count)];
        for &(tag, id, parent) in entries {
            let mut fields = vec![value(SERVER_ID, id)];
            if tag != DELETE {
                fields.extend([
                    value(PARENT_ID, parent),
                    value(DISPLAY_NAME, "Projects"),
                    value(TYPE, "12"),
                ]);
            }
            children.push(Node::Element(element(tag, fields)));
        }
        validate_change_ids(key, &[Node::Element(element(CHANGES, children))])
    }

    #[test]
    fn raw_folder_changes_check_parent_paths_after_collecting_all_ids() {
        let child = (ADD, "child", "parent");
        for key in [SyncKey(0), KEY] {
            assert_eq!(raw_changes(key, &[child, (ADD, "parent", ROOT)]), Ok(()));
            assert_eq!(
                raw_changes(key, &[child, (ADD, "parent", "child")]),
                Err(Error::Cycle)
            );
        }
        assert_eq!(
            raw_changes(SyncKey(0), &[child]),
            Err(Error::ParentNotFound)
        );
        assert_eq!(raw_changes(KEY, &[child]), Ok(()));
        assert_eq!(
            raw_changes(KEY, &[(DELETE, "parent", ""), (UPDATE, "child", "parent")]),
            Err(Error::ParentNotFound)
        );
    }

    #[test]
    fn raw_folder_changes_count_omitted_parents_toward_depth_and_size() {
        let ids: Vec<_> = (1..=MAX_FOLDERS).map(|i| i.to_string()).collect();
        let chain: Vec<_> = ids
            .windows(2)
            .take(MAX_DEPTH)
            .map(|pair| (ADD, pair[1].as_str(), pair[0].as_str()))
            .collect();
        assert_eq!(raw_changes(KEY, &chain[..MAX_DEPTH - 1]), Ok(()));
        assert_eq!(raw_changes(KEY, &chain), Err(Error::TooDeep));

        let siblings: Vec<_> = ids.iter().map(|id| (ADD, id.as_str(), "parent")).collect();
        assert_eq!(raw_changes(KEY, &siblings[..MAX_FOLDERS - 1]), Ok(()));
        assert_eq!(raw_changes(KEY, &siblings), Err(Error::TooManyFolders));
    }

    #[test]
    fn raw_folder_changes_bound_both_snapshots_including_updates() {
        let ids: Vec<_> = (1..=MAX_FOLDERS).map(|i| i.to_string()).collect();
        let count = (MAX_FOLDERS + 1).to_string();
        for tag in [ADD, DELETE] {
            let mut children = vec![value(COUNT, &count)];
            for (id, kind) in ids
                .iter()
                .map(|id| (id.as_str(), tag))
                .chain([("retained", UPDATE)])
            {
                let mut fields = vec![value(SERVER_ID, id)];
                if kind != DELETE {
                    fields.extend([
                        value(PARENT_ID, ROOT),
                        value(DISPLAY_NAME, id),
                        value(TYPE, "12"),
                    ]);
                }
                children.push(Node::Element(element(kind, fields)));
            }
            let changes = Node::Element(element(CHANGES, children));
            assert_eq!(
                validate_change_ids(KEY, &[changes]),
                Err(Error::TooManyFolders)
            );
        }
    }

    #[test]
    fn raw_folder_changes_require_a_complete_bounded_list_of_unambiguous_ids() {
        let count = value(COUNT, "1");
        let tombstone = Node::Element(element(DELETE, vec![value(SERVER_ID, "A B")]));
        let reference = Node::Element(element(SERVER_ID, vec![Node::TableString(0)]));
        let unresolved = Node::Element(element(DELETE, vec![reference]));
        let changes = |children| Node::Element(element(CHANGES, children));
        for invalid in [
            vec![],
            vec![changes(vec![])],
            vec![changes(vec![count.clone()])],
            vec![changes(vec![count.clone(), Node::Text("A B")])],
            vec![changes(vec![count.clone(), tombstone.clone()]); 2],
            vec![changes(vec![count.clone(), unresolved])],
        ] {
            assert_eq!(validate_change_ids(KEY, &invalid), Err(Error::Malformed));
        }
        let mut oversized = vec![count];
        oversized.resize(2 * MAX_FOLDERS + 2, tombstone);
        assert_eq!(
            validate_change_ids(KEY, &[changes(oversized)]),
            Err(Error::TooManyFolders)
        );
    }

    #[test]
    fn new_ids_must_be_syncable_but_legacy_targets_remain_exact_and_bounded() {
        let next = SyncKey(KEY.0 + 1);
        let create = create(ROOT, "A B").validate(KEY, &[]).unwrap();
        let id255 = format!("x{}", "é".repeat(127));
        let id256 = format!("{id255}x");
        let id257 = format!("{id256}x");
        for id in ["x", "X", "x:+/?", &id255, &id256] {
            let bytes = create.encode_success(next, Success::Created(id)).unwrap();
            assert_eq!(
                wbxml::decode(&bytes).unwrap().root.children.last(),
                Some(&value(SERVER_ID, id))
            );
        }
        for id in ["", ROOT, " ", "x\t", "x\u{7f}", &id257] {
            assert_eq!(
                create.encode_success(next, Success::Created(id)),
                Err(Error::InvalidId)
            );
            assert_eq!(delete(id).encode(), Err(Error::InvalidId));
            assert_eq!(
                SYNC.validate(KEY, &[])
                    .unwrap()
                    .encode_success(next, Success::Changes(&[Change::Delete(id)])),
                Err(Error::InvalidId)
            );
        }
        for id in ["A B", " A", "A ", "A\u{2003}B"] {
            assert_eq!(
                create.encode_success(next, Success::Created(id)),
                Err(Error::InvalidId)
            );
            let folders = [folder(id, ROOT), folder("AB", ROOT)];
            let sync = SYNC.validate(KEY, &folders).unwrap();
            assert_eq!(
                sync.encode_success(next, Success::Changes(&[Change::Add(id)])),
                Err(Error::InvalidId)
            );
            for req in [update(id, ROOT), delete(id)] {
                let bytes = req.encode().unwrap();
                let decoded = Request::decode(&bytes).unwrap();
                assert_eq!(decoded, req);
                assert!(decoded.validate(KEY, &folders).is_ok());
                assert_eq!(
                    decoded.validate(KEY, &folders[1..]),
                    Err(Error::FolderNotFound)
                );
            }
        }
    }

    #[test]
    fn mutation_responses_include_server_id_only_for_create() {
        let next = SyncKey(9);
        let created = create("0", "New")
            .validate(KEY, &[])
            .unwrap()
            .encode_success(next, Success::Created("a"))
            .unwrap();
        assert_eq!(
            created,
            b"\x03\x01\x6a\0\0\x07\x53\x4c\x031\0\x01\x52\x039\0\x01\x48\x03a\0\x01\x01"
        );
        for req in [update("a", "0"), delete("a")] {
            let req = req.validate(KEY, &[folder("a", "0")]).unwrap();
            assert_eq!(
                req.encode_success(next, Success::Created("a")),
                Err(Error::Malformed)
            );
            let bytes = req.encode_success(next, Success::Done).unwrap();
            assert_eq!(
                wbxml::decode(&bytes).unwrap().root.children,
                [value(STATUS, "1"), value(SYNC_KEY, "9")]
            );
        }
    }
}
