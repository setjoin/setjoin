//! D01 admission and P02 version saves. No client-supplied version metadata.
#![forbid(unsafe_code)]

use std::collections::BTreeMap;
use std::io::{Cursor, Read};

use serde_json::{json, Value};
use setjoin_authz::principals::{TxFactory, UserPrincipal};
use setjoin_contracts::ids::ActorId;
use setjoin_pg::{CommandOutcome, ReadWrite, Rejection, StatementFailure, UserTx};
use setjoin_presentation_format::{
    self as pptx, OpenOutcome, PresentationDocument, PresentationSnapshot, ReadOnlyPresentation,
};
use sha2::{Digest, Sha256};

use crate::external_editor::valid_lock;
use crate::{deadline, invalid, sql, token_hash, token_hash_bytes, user_envelope, Launch};

pub const CONTENT_TYPE: &str =
    "application/vnd.openxmlformats-officedocument.presentationml.presentation";
const MAX_BYTES: usize = 32 * 1024 * 1024;
const CHUNK: usize = 4 * 1024 * 1024;
const MAX_SLIDES: usize = 1000;
const MAX_SECTIONS: usize = 1000;
const MAX_MANIFEST: usize = 256 * 1024;

#[derive(Debug, PartialEq, Eq)]
pub enum Error {
    InvalidPin,
    Limit,
    Integrity,
}

/// Only the editable variant has a save path. D01 retains the original in both cases.
pub enum Opened<'a> {
    Editable(Box<Editor<'a>>),
    ReadOnly(ReadOnlyPresentation),
}

pub struct Editor<'a> {
    launch: &'a Launch,
    actor: ActorId,
    base: i64,
    source_sha: &'a str,
    document: PresentationDocument,
    original_manifest: Value,
}

/// Bind the exact version the caller requested, even if a cohort has since moved.
/// The caller retains the downloaded bytes on a projection mismatch.
pub fn open<'a>(
    launch: &'a Launch,
    expected_base_version_id: i64,
    bytes: &[u8],
) -> Result<Opened<'a>, Error> {
    if bytes.len() > MAX_BYTES {
        return Err(Error::Limit);
    }
    let actor = launch.actor_user_id().ok_or(Error::InvalidPin)?;
    let source_sha = launch["contentSha256"].as_str().ok_or(Error::InvalidPin)?;
    if expected_base_version_id <= 0
        || launch["versionId"] != expected_base_version_id
        || launch["canWrite"] != true
        || launch.chunk_acl().is_none()
        || launch["contentType"] != CONTENT_TYPE
        || launch["size"] != bytes.len()
        || source_sha != token_hash_bytes(bytes)
        || ["spaceId", "fileNodeId", "fenceGeneration"]
            .iter()
            .any(|k| launch[*k].as_i64().is_none_or(|n| n <= 0))
        || ["launchId", "sessionId"]
            .iter()
            .any(|k| launch[*k].as_str().and_then(crate::uuid).is_none())
    {
        return Err(Error::InvalidPin);
    }
    match pptx::open(bytes.to_vec()) {
        OpenOutcome::ReadOnly(refused) => Ok(Opened::ReadOnly(refused)),
        OpenOutcome::Editable(document) => {
            let original_manifest = manifest(&document, &document.snapshot())?;
            Ok(Opened::Editable(Box::new(Editor {
                launch,
                actor,
                base: expected_base_version_id,
                source_sha,
                document,
                original_manifest,
            })))
        }
    }
}

// Only inspect packages already admitted by D01, which checks paths, compression
// ratios, duplicate names and CRCs. Stream preserved parts without extracting.
fn preserved_parts(bytes: &[u8]) -> Result<BTreeMap<String, String>, Error> {
    let mut archive = zip::ZipArchive::new(Cursor::new(bytes)).map_err(|_| Error::Integrity)?;
    if archive.len() > 1024 {
        return Err(Error::Limit);
    }
    let mut remaining = 64 * 1024 * 1024_u64;
    let mut parts = BTreeMap::new();
    for index in 0..archive.len() {
        let file = archive.by_index(index).map_err(|_| Error::Integrity)?;
        let name = file.name().map_err(|_| Error::Integrity)?.into_owned();
        if name.ends_with('/')
            || name.starts_with("ppt/slides/")
            || matches!(
                name.as_str(),
                "[Content_Types].xml" | "ppt/presentation.xml" | "ppt/_rels/presentation.xml.rels"
            )
        {
            continue;
        }
        let size = file.size();
        if size > remaining || size > 16 * 1024 * 1024 || name.len() > 256 {
            return Err(Error::Limit);
        }
        let mut digest = Sha256::new();
        let copied =
            std::io::copy(&mut file.take(size + 1), &mut digest).map_err(|_| Error::Integrity)?;
        if copied != size {
            return Err(Error::Integrity);
        }
        remaining -= copied;
        parts.insert(name, format!("{:x}", digest.finalize()));
    }
    Ok(parts)
}

fn topology(snapshot: &PresentationSnapshot) -> Result<Value, Error> {
    if snapshot.slides.len() > MAX_SLIDES || snapshot.sections.len() > MAX_SECTIONS {
        return Err(Error::Limit);
    }
    let slides: Vec<_> = snapshot
        .slides
        .iter()
        .map(|s| json!({"id":s.id.get(),"hidden":s.hidden}))
        .collect();
    let mut sections = Vec::new();
    for section in &snapshot.sections {
        if section.name.len() > 1024 || section.id.as_ref().is_some_and(|id| id.len() > 256) {
            return Err(Error::Limit);
        }
        let ids: Vec<_> = section.slide_ids.iter().map(|id| id.get()).collect();
        sections.push(json!({"id":section.id,"name":section.name,"slideIds":ids}));
    }
    Ok(
        json!({"slideCount":slides.len(),"slides":slides,"sections":sections,"themeSha256":snapshot.theme_sha256}),
    )
}

fn manifest(
    document: &PresentationDocument,
    snapshot: &PresentationSnapshot,
) -> Result<Value, Error> {
    let mut value = topology(snapshot)?;
    value["preservedParts"] = json!(preserved_parts(document.original_bytes())?);
    value["packageSha256"] = json!(document.original_sha256());
    if serde_json::to_vec(&value)
        .map_err(|_| Error::Integrity)?
        .len()
        > MAX_MANIFEST
    {
        return Err(Error::Limit);
    }
    Ok(value)
}

impl<'a> Editor<'a> {
    pub fn document(&mut self) -> &mut PresentationDocument {
        &mut self.document
    }

    pub fn source_manifest(&self) -> &Value {
        &self.original_manifest
    }

    pub fn source_content_sha256(&self) -> &str {
        self.source_sha
    }

    pub fn expected_base_version_id(&self) -> i64 {
        self.base
    }

    pub fn actor_user_id(&self) -> ActorId {
        self.actor
    }

    /// Freeze one revision for transport and retries. Reopening compares all
    /// shapes and paragraphs as well as slide identity. Undo history is local.
    pub fn prepare(&self) -> Result<PreparedSave<'a>, Error> {
        if self.source_content_sha256() != self.document.original_sha256() {
            return Err(Error::InvalidPin);
        }
        let bytes = self.document.to_bytes().map_err(|_| Error::Integrity)?;
        if bytes.len() > MAX_BYTES {
            return Err(Error::Limit);
        }
        let reopened = pptx::open(bytes.clone())
            .into_editable()
            .ok_or(Error::Integrity)?;
        let current = self.document.snapshot();
        let saved = reopened.snapshot();
        let presentation = manifest(&reopened, &saved)?;
        if current.slides != saved.slides
            || current.sections != saved.sections
            || current.theme_sha256 != saved.theme_sha256
            || presentation["preservedParts"] != self.original_manifest["preservedParts"]
        {
            return Err(Error::Integrity);
        }
        let chunks = Chunks::new(&bytes, &presentation)?;
        Ok(PreparedSave {
            launch: self.launch,
            actor: self.actor,
            base: self.base,
            sha: reopened.original_sha256().to_owned(),
            bytes,
            presentation,
            chunks,
        })
    }
}

struct Chunks {
    json: String,
    // Acquire GC locks in a stable order, including for repeated chunks.
    offsets: BTreeMap<String, usize>,
}

impl Chunks {
    fn new(bytes: &[u8], presentation: &Value) -> Result<Self, Error> {
        if bytes.is_empty() || bytes.len() > MAX_BYTES {
            return Err(Error::Limit);
        }
        let mut offsets = BTreeMap::new();
        let mut entries = Vec::new();
        for (i, chunk) in bytes.chunks(CHUNK).enumerate() {
            let sha = token_hash_bytes(chunk);
            let mut entry = json!({"sha256":sha,"size":chunk.len()});
            if i == 0 {
                // V013 consumes the chunk fields only. Keep the same JSON in
                // the returned receipt and reconstruct it on a verified open.
                entry["presentation"] = presentation.clone();
            }
            entries.push(entry);
            offsets.insert(sha, i * CHUNK);
        }
        let json = serde_json::to_string(&entries).map_err(|_| Error::Integrity)?;
        if json.len() > MAX_MANIFEST + 1024 {
            return Err(Error::Limit);
        }
        Ok(Self { json, offsets })
    }
}

/// Immutable, validated bytes and their original launch. No arbitrary upload constructor.
pub struct PreparedSave<'a> {
    launch: &'a Launch,
    actor: ActorId,
    base: i64,
    bytes: Vec<u8>,
    sha: String,
    presentation: Value,
    chunks: Chunks,
}

#[derive(Debug, PartialEq, Eq)]
pub struct Receipt {
    pub version_id: i64,
    pub branch_id: Option<i64>,
    pub conflict: bool,
    pub replayed: bool,
    pub author_user_id: ActorId,
    pub content_sha256: String,
    pub size: usize,
    pub content_type: &'static str,
    pub presentation: Value,
}

pub struct SaveRequest<'a> {
    pub token: &'a str,
    pub operation_key: &'a str,
    pub lock: Option<&'a str>,
    pub operation_id: [u8; 16],
}

impl PreparedSave<'_> {
    pub fn bytes(&self) -> &[u8] {
        &self.bytes
    }

    pub fn presentation(&self) -> &Value {
        &self.presentation
    }

    fn receipt(&self, result: Value) -> Result<Receipt, StatementFailure> {
        let version_id = result["versionId"]
            .as_i64()
            .filter(|v| *v > self.base)
            .ok_or_else(invalid)?;
        let replayed = result["replayed"].as_bool().ok_or_else(invalid)?;
        let conflict = result["conflict"].as_bool().ok_or_else(invalid)?;
        let branch_id = match result.get("branchId") {
            Some(Value::Null) if !conflict => None,
            Some(id) if conflict => Some(id.as_i64().filter(|v| *v > 0).ok_or_else(invalid)?),
            _ => return Err(invalid()),
        };
        let class = if conflict { "branched" } else { "accepted" };
        let check_class = !replayed || result.get("responseClass").is_some();
        if check_class && result["responseClass"] != class {
            return Err(invalid());
        }
        Ok(Receipt {
            version_id,
            branch_id,
            conflict,
            replayed,
            author_user_id: self.actor,
            content_sha256: self.sha.clone(),
            size: self.bytes.len(),
            content_type: CONTENT_TYPE,
            presentation: self.presentation.clone(),
        })
    }

    fn chunk(&self, offset: usize) -> &[u8] {
        &self.bytes[offset..self.bytes.len().min(offset + CHUNK)]
    }

    async fn register(&self, tx: &mut UserTx<ReadWrite>) -> Result<String, StatementFailure> {
        let actor = self.actor.get();
        let space = self.launch["spaceId"].as_i64().ok_or_else(invalid)?;
        let node = self.launch["fileNodeId"].as_i64().ok_or_else(invalid)?;
        let (acl, epoch) = self.launch.chunk_acl().ok_or_else(invalid)?;
        let rows = if acl {
            tx.query_contract(&sql::CHUNK_SCOPE_ACL, &[&actor, &space, &node, &epoch])
                .await?
        } else {
            tx.query_contract(&sql::CHUNK_UPLOAD_REQUIRE, &[&actor, &space])
                .await?
        };
        let scope: String = rows
            .first()
            .ok_or_else(invalid)?
            .try_get(0)
            .map_err(|_| invalid())?;
        for (sha, &offset) in &self.chunks.offsets {
            let size = self.chunk(offset).len() as i32;
            // Both reducers take the Drive GC advisory lock until transaction end.
            if acl {
                tx.query_contract(
                    &sql::CHUNK_REGISTER_BOUND,
                    &[&actor, &space, &node, &epoch, sha, &size],
                )
                .await?;
            } else {
                tx.query_contract(&sql::CHUNK_REGISTER, &[&actor, &space, sha, &size])
                    .await?;
            }
        }
        Ok(scope)
    }

    /// P02 scopes operation keys to the whole cohort. Namespace by authenticated
    /// actor so a peer cannot claim another author's receipt. Never include the
    /// digest of the deck in this key: changed bytes must reach BZ326.
    fn operation_key(&self, actor: ActorId, key: &str) -> Result<String, StatementFailure> {
        if actor != self.actor || key.is_empty() || key.len() > 200 || key.contains('\0') {
            return Err(invalid());
        }
        Ok(format!("pptx:{}:{}", actor.get(), token_hash(key)))
    }

    /// The trusted store must durably put or verify the exact content-addressed
    /// bytes before returning success. Never delete shared objects on Unknown.
    pub async fn save<F>(
        &self,
        factory: &TxFactory,
        user: &UserPrincipal,
        request: SaveRequest<'_>,
        mut put: F,
    ) -> CommandOutcome<Receipt, StatementFailure>
    where
        F: AsyncFnMut(String, &[u8]) -> Result<(), StatementFailure>,
    {
        let Ok(key) = self.operation_key(user.user(), request.operation_key) else {
            return CommandOutcome::RolledBack(Rejection::Body(invalid()));
        };
        if request.lock.is_some_and(|v| !valid_lock(v.as_bytes())) {
            return CommandOutcome::RolledBack(Rejection::Body(invalid()));
        }
        let env = user_envelope(user.user(), user.generation(), request.operation_id);
        let mut replay = None;
        let outcome = factory
            .run_user_effect_write(user, &env, deadline(), async |tx| {
                let launch = self.launch["launchId"].as_str().ok_or_else(invalid)?;
                let hash = token_hash(request.token);
                let lock = request.lock.map(token_hash);
                let size = self.bytes.len() as i64;
                let space = self.launch["spaceId"].as_i64().ok_or_else(invalid)?;
                tx.query_contract(&sql::HANDOFF_SPACE_LOCK, &[&space])
                    .await?;
                let rows = tx
                    .query_contract(
                        &sql::PPTX_UPLOAD_REQUIRED,
                        &[&launch, &hash, &self.actor.get(), &key],
                    )
                    .await?;
                let needed: bool = rows
                    .first()
                    .ok_or_else(invalid)?
                    .try_get(0)
                    .map_err(|_| invalid())?;
                let staged = if needed {
                    let scope = self.register(tx).await?;
                    let before = crate::change_seq(tx, self.actor, launch).await?;
                    Some((scope, before))
                } else {
                    None
                };
                let rows = tx
                    .query_contract(
                        &sql::WOPI_SAVE_ACCEPT,
                        &[
                            &launch,
                            &hash,
                            &key,
                            &self.base,
                            &self.sha,
                            &size,
                            &CONTENT_TYPE,
                            &self.chunks.json,
                            &lock,
                        ],
                    )
                    .await?;
                let raw: String = rows
                    .first()
                    .ok_or_else(invalid)?
                    .try_get(0)
                    .map_err(|_| invalid())?;
                if raw.len() > 4096 {
                    return Err(invalid());
                }
                let receipt = self.receipt(serde_json::from_str(&raw).map_err(|_| invalid())?)?;
                if receipt.replayed {
                    if staged.is_some() {
                        replay = Some(receipt);
                        return Err(invalid());
                    }
                    return Ok(receipt);
                }
                let (scope, before) = staged.ok_or_else(invalid)?;
                if crate::change_seq(tx, self.actor, launch).await? <= before {
                    return Err(invalid());
                }
                for (sha, &offset) in &self.chunks.offsets {
                    put(format!("drive/{scope}/{sha}"), self.chunk(offset)).await?;
                }
                Ok(receipt)
            })
            .await;
        crate::finish_save(outcome, replay)
    }
}

#[cfg(test)]
mod pptx_handoff_tests;
