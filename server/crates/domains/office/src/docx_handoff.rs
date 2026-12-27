//! Native B01 edits of an immutable, token-authorized P02 projection.
//! The caller supplies the bytes downloaded for that projection and the
//! content-addressed storage operation. Only V013 decides which ref advances.

use std::collections::BTreeMap;
use std::io::{Cursor, Read};

use super::{deadline, invalid, sql, token_hash, token_hash_bytes, user_envelope, Launch};
use serde_json::{json, Value};
use setjoin_authz::principals::{TxFactory, UserPrincipal};
use setjoin_contracts::ids::{ActorId, VersionId};
use setjoin_mime::office::{
    assess_office_open, AdmissionOutcome, AdmissionReason, OfficePreflightRequest, OriginalLocator,
    PermissionFacts, PermissionState,
};
use setjoin_office_docx::{Document, EditError, Limits, OpenError, ReadOnlyReason, SaveError};
use setjoin_pg::{CommandOutcome, ReadWrite, Rejection, StatementFailure, UserTx};

pub(super) const MIME: &str =
    "application/vnd.openxmlformats-officedocument.wordprocessingml.document";
const CHUNK: usize = 4 * 1024 * 1024;
const WML_NS: &str = "http://schemas.openxmlformats.org/wordprocessingml/2006/main";
const MAX_PREFIX_BYTES: usize = 64;
const LIMITS: Limits = Limits {
    max_package_bytes: 32 * 1024 * 1024,
    max_entries: 512,
    max_total_uncompressed_bytes: 64 * 1024 * 1024,
    max_document_xml_bytes: 8 * 1024 * 1024,
};

#[derive(Debug, PartialEq, Eq)]
pub enum DocxError {
    InvalidLaunch,
    SourceMismatch,
    Preflight(Vec<AdmissionReason>),
    ReadOnly(Vec<ReadOnlyReason>),
    Open(OpenError),
    Edit(EditError),
    EditLimit,
    Unmodified,
    InvalidKey,
    Save(SaveError),
    RoundTripMismatch,
}

pub struct DocxHandoff<'a> {
    launch: &'a Launch,
    actor: ActorId,
    base: VersionId,
    source_sha: String,
    document: Document,
    remaining: usize,
    run_cost: usize,
    break_cost: usize,
}

fn preflight(
    launch: &Launch,
    base: VersionId,
    bytes: &[u8],
    expected_sha: &str,
) -> Result<String, DocxError> {
    // The sealed writable launch authorizes this edit. It does not attest
    // to permission to export a copy outside this handoff.
    let report = assess_office_open(&OfficePreflightRequest {
        original: &OriginalLocator {
            space_id: launch["spaceId"].as_i64().ok_or(DocxError::InvalidLaunch)?,
            node_id: launch["fileNodeId"]
                .as_i64()
                .ok_or(DocxError::InvalidLaunch)?,
            version_id: base.get(),
            content_sha256: expected_sha.to_owned(),
        },
        display_name: launch["name"].as_str().ok_or(DocxError::InvalidLaunch)?,
        declared_mime: Some(MIME),
        declared_size: Some(bytes.len() as u64),
        bytes,
        permissions: PermissionFacts {
            read: PermissionState::Allowed,
            edit: PermissionState::Allowed,
            download: PermissionState::Unknown,
        },
    });
    if report.reasons.contains(&AdmissionReason::InputTooLarge) {
        return Err(DocxError::Preflight(report.reasons));
    }
    let actual_sha = report.actual_sha256.ok_or(DocxError::SourceMismatch)?;
    if expected_sha != actual_sha {
        return Err(DocxError::SourceMismatch);
    }
    if report.outcome != AdmissionOutcome::Editable {
        return Err(DocxError::Preflight(report.reasons));
    }
    Ok(actual_sha)
}

fn editable(bytes: &[u8]) -> Result<Document, DocxError> {
    let doc = Document::open_with_limits(bytes, &LIMITS).map_err(DocxError::Open)?;
    if !doc.is_editable() {
        return Err(DocxError::ReadOnly(doc.read_only_reasons().to_vec()));
    }
    Ok(doc)
}

// B01 has already validated the ZIP, UTF-8, XML syntax and namespace bindings.
// Measure the actual decompressed size, independent of the ZIP directory.
fn xml_budget(bytes: &[u8]) -> Result<(usize, usize), DocxError> {
    let mut archive = zip::ZipArchive::new(Cursor::new(bytes)).map_err(|_| DocxError::EditLimit)?;
    let mut xml = String::new();
    archive
        .by_name("word/document.xml")
        .map_err(|_| DocxError::EditLimit)?
        .take((LIMITS.max_document_xml_bytes as u64) + 1)
        .read_to_string(&mut xml)
        .map_err(|_| DocxError::EditLimit)?;
    let remaining = LIMITS
        .max_document_xml_bytes
        .checked_sub(xml.len())
        .ok_or(DocxError::EditLimit)?;
    let prefix = wml_prefix_bound(&xml).ok_or(DocxError::EditLimit)?;
    Ok((remaining, prefix))
}

// B01 may use any named WML binding on a default-namespace root. Include
// descendant aliases too, since expanding an empty paragraph or run emits
// its original qualified closing tag. Skip quoted values and non-element
// markup so a literal '>' cannot hide a later declaration.
fn wml_prefix_bound(mut xml: &str) -> Option<usize> {
    let mut longest = 0;
    while let Some((_, tag)) = xml.split_once('<') {
        let skip = match tag.as_bytes().first()? {
            b'!' if tag.starts_with("!--") => Some("-->"),
            b'!' if tag.starts_with("![CDATA[") => Some("]]>"),
            b'!' => return None,
            b'?' => Some("?>"),
            b'/' => Some(">"),
            _ => None,
        };
        if let Some(end) = skip {
            xml = tag.split_once(end)?.1;
            continue;
        }

        let name_end = tag.find([' ', '\t', '\r', '\n', '/', '>'])?;
        let mut attributes = tag.get(name_end..)?.trim_ascii_start();
        while !attributes.starts_with(['/', '>']) {
            let (name, raw) = attributes.split_once('=')?;
            let raw = raw.trim_ascii_start();
            let quote = raw.chars().next()?;
            let (value, rest) = raw.strip_prefix(quote)?.split_once(quote)?;
            attributes = rest.trim_ascii_start();
            // Character references can spell the WML URI. Treat those
            // bindings conservatively without decoding XML a second time.
            if value == WML_NS || value.contains('&') {
                if let Some(prefix) = name.trim_ascii_end().strip_prefix("xmlns:") {
                    longest = longest.max(prefix.len());
                    if longest > MAX_PREFIX_BYTES {
                        return None;
                    }
                }
            }
        }
        xml = attributes.split_once('>')?.1;
    }
    (longest != 0).then_some(longest)
}

impl<'a> DocxHandoff<'a> {
    /// Use the exact launch that supplied the download manifest. Never
    /// substitute a new projection after downloading, even on a retry.
    pub fn open(launch: &'a Launch, bytes: &[u8]) -> Result<Self, DocxError> {
        let actor = launch.actor_user_id().ok_or(DocxError::InvalidLaunch)?;
        let base = launch["versionId"]
            .as_i64()
            .and_then(|id| VersionId::new(id).ok())
            .ok_or(DocxError::InvalidLaunch)?;
        if launch["canWrite"] != true
            || launch["contentType"] != MIME
            || !launch["name"].as_str().is_some_and(|s| {
                s.rsplit_once('.')
                    .is_some_and(|(_, ext)| ext.eq_ignore_ascii_case("docx"))
            })
            || launch["launchId"].as_str().and_then(super::uuid).is_none()
            || launch["fileNodeId"].as_i64().unwrap_or_default() <= 0
            || launch["spaceId"].as_i64().unwrap_or_default() <= 0
            || launch["aclEpoch"].as_i64().unwrap_or(-1) < 0
            || !matches!(
                launch["aclMode"].as_str(),
                Some("legacy" | "shadow" | "acl")
            )
        {
            return Err(DocxError::InvalidLaunch);
        }
        if launch["size"] != bytes.len() {
            return Err(DocxError::SourceMismatch);
        }
        let source_sha = preflight(
            launch,
            base,
            bytes,
            launch["contentSha256"]
                .as_str()
                .ok_or(DocxError::SourceMismatch)?,
        )?;
        let document = editable(bytes)?;
        let (remaining, prefix) = xml_budget(bytes)?;
        // A self-closing paragraph can gain </p>, <r>...</r> and <t>...</t>.
        // Each break or tab may also close and reopen a preserved text span.
        let markup_cost = |count, overhead| {
            prefix
                .checked_mul(count)
                .and_then(|n| n.checked_add(overhead))
                .ok_or(DocxError::EditLimit)
        };
        Ok(Self {
            launch,
            actor,
            base,
            source_sha,
            document,
            remaining,
            run_cost: markup_cost(5, 48)?,
            break_cost: markup_cost(3, 40)?,
        })
    }

    pub fn actor_user_id(&self) -> ActorId {
        self.actor
    }
    pub fn expected_base_version_id(&self) -> VersionId {
        self.base
    }
    pub fn source_content_sha256(&self) -> &str {
        &self.source_sha
    }
    pub fn document(&self) -> &Document {
        &self.document
    }

    /// No mutable Document escape hatch. Replacing it with a different,
    /// otherwise editable DOCX would break the binding to the source.
    pub fn set_text(
        &mut self,
        paragraph: usize,
        run: Option<usize>,
        text: &str,
    ) -> Result<(), DocxError> {
        // Bound cumulative allocation before B01 expands escapes and breaks.
        let remaining = text
            .bytes()
            .try_fold(
                self.remaining
                    .checked_sub(self.run_cost)
                    .ok_or(DocxError::EditLimit)?,
                |budget, byte| {
                    budget.checked_sub(match byte {
                        b'\r' | b'\n' | b'\t' => self.break_cost,
                        _ => 6,
                    })
                },
            )
            .ok_or(DocxError::EditLimit)?;
        match run {
            Some(index) => self.document.set_run_text(paragraph, index, text),
            None => self.document.set_paragraph_text(paragraph, text),
        }
        .map_err(DocxError::Edit)?;
        self.remaining = remaining;
        Ok(())
    }

    /// Freeze a retryable save. Editing afterwards cannot modify this payload.
    pub fn prepare(&self, operation_key: &str) -> Result<DocxSave<'a>, DocxError> {
        if operation_key.is_empty() || operation_key.len() > 200 || operation_key.contains('\0') {
            return Err(DocxError::InvalidKey);
        }
        let (bytes, sha) = self.checked_bytes()?;
        // V013 keys are shared by a whole cohort. Include the authenticated
        // writer and a separator illegal in WOPI HTTP headers so a replay
        // can never attribute another writer's receipt to this actor.
        let key = format!(
            "docx\u{1f}{}:{}",
            self.actor.get(),
            token_hash(operation_key)
        );
        Ok(DocxSave {
            launch: self.launch,
            actor: self.actor,
            base: self.base,
            key,
            sha,
            bytes,
        })
    }

    // Shared with independent copies. Only prepare can mint a Drive save.
    pub(super) fn checked_bytes(&self) -> Result<(Vec<u8>, String), DocxError> {
        if !self.document.is_modified() {
            return Err(DocxError::Unmodified);
        }
        let bytes = self.document.save().map_err(DocxError::Save)?;
        let sha = preflight(self.launch, self.base, &bytes, &token_hash_bytes(&bytes))?;
        let check = editable(&bytes)?;
        let before = self
            .document
            .paragraphs()
            .ok_or(DocxError::RoundTripMismatch)?;
        let after = check.paragraphs().ok_or(DocxError::RoundTripMismatch)?;
        if before.len() != after.len()
            || before.iter().zip(after).any(|(a, b)| {
                a.style_id() != b.style_id()
                    || a.runs().len() != b.runs().len()
                    || a.runs()
                        .iter()
                        .zip(b.runs())
                        .any(|(x, y)| x.text() != y.text() || x.style() != y.style())
            })
        {
            return Err(DocxError::RoundTripMismatch);
        }
        Ok((bytes, sha))
    }
}

pub struct DocxSave<'a> {
    launch: &'a Launch,
    actor: ActorId,
    base: VersionId,
    key: String,
    sha: String,
    bytes: Vec<u8>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DocxReceipt {
    pub version_id: VersionId,
    pub author_user_id: ActorId,
    pub branch_id: Option<i64>,
    pub response_class: &'static str,
    pub replayed: bool,
}

impl DocxReceipt {
    fn decode(value: &Value, author_user_id: ActorId) -> Result<Self, StatementFailure> {
        let version_id = value["versionId"]
            .as_i64()
            .and_then(|id| VersionId::new(id).ok())
            .ok_or_else(invalid)?;
        let branch_id = match value.get("branchId") {
            Some(Value::Null) => None,
            Some(id) => Some(id.as_i64().filter(|n| *n > 0).ok_or_else(invalid)?),
            None => return Err(invalid()),
        };
        let replayed = value["replayed"].as_bool().ok_or_else(invalid)?;
        let conflict = value["conflict"].as_bool().ok_or_else(invalid)?;
        let response_class = if conflict { "branched" } else { "accepted" };
        // V013 omits responseClass on a replay, but always returns conflict.
        if (conflict && branch_id.is_none())
            || ((!replayed || value.get("responseClass").is_some())
                && value["responseClass"] != response_class)
        {
            return Err(invalid());
        }
        Ok(Self {
            version_id,
            author_user_id,
            branch_id,
            response_class,
            replayed,
        })
    }
}

impl DocxSave<'_> {
    pub fn bytes(&self) -> &[u8] {
        &self.bytes
    }
    pub fn content_sha256(&self) -> &str {
        &self.sha
    }

    /// The promotion callback must durably store and verify the exact slice
    /// at its canonical key, idempotently. Never delete canonical bytes on
    /// failure or Unknown. Retry this same frozen save after a lost reply.
    pub async fn submit<'s, Fut>(
        &'s self,
        factory: &TxFactory,
        user: &UserPrincipal,
        token: &str,
        id: [u8; 16],
        mut promote: impl FnMut(String, &'s [u8]) -> Fut + Send,
    ) -> CommandOutcome<DocxReceipt, StatementFailure>
    where
        Fut: std::future::Future<Output = Result<(), StatementFailure>> + Send,
    {
        if user.user() != self.actor {
            return CommandOutcome::RolledBack(Rejection::Body(invalid()));
        }
        let hash = token_hash(token);
        let env = user_envelope(self.actor, user.generation(), id);
        let (manifest, chunks) = manifest(&self.bytes);
        let mut replay = None;
        let outcome = factory
            .run_user_effect_write(user, &env, deadline(), async |tx| {
                let launch = self.launch["launchId"].as_str().ok_or_else(invalid)?;
                let rows = tx
                    .query_contract(&sql::DOCX_SPACE_LOCK, &[&self.actor.get(), &launch, &hash])
                    .await?;
                if rows.len() != 1 {
                    return Err(invalid());
                }
                // Both registration reducers take the canonical chunk xact
                // lock. Claims, versions and receipts are invisible until commit.
                let mut uploads = Vec::new();
                for (sha, bytes) in chunks {
                    let scope = self.register(tx, &sha, bytes.len() as i32).await?;
                    uploads.push((format!("drive/{scope}/{sha}"), bytes));
                }
                let before = change_seq(tx, self.actor, launch).await?;
                let rows = tx
                    .query_contract(
                        &sql::WOPI_SAVE_ACCEPT,
                        &[
                            &launch,
                            &hash,
                            &self.key,
                            &self.base.get(),
                            &self.sha,
                            &(self.bytes.len() as i64),
                            &MIME,
                            &manifest,
                            &None::<String>,
                        ],
                    )
                    .await?;
                let receipt = DocxReceipt::decode(&super::decode(&rows)?, self.actor)?;
                if receipt.replayed {
                    // V013 returns before consuming claims on replay. Force
                    // rollback even for ACL writers who cannot SELECT receipts.
                    replay = Some(receipt);
                    return Err(invalid());
                }
                // A different operation key can still hit Drive's own
                // (author, parent, content) deduplication. It neither consumes
                // claims nor bumps change_seq. Registration holds the space
                // row FOR SHARE, so no unrelated writer can advance it here.
                if change_seq(tx, self.actor, launch).await? <= before {
                    return Err(StatementFailure {
                        sqlstate: None,
                        hint: None,
                        message: "DOCX version already exists, retry the original operation key"
                            .into(),
                    });
                }
                for (key, bytes) in uploads {
                    promote(key, bytes).await?;
                }
                Ok(receipt)
            })
            .await;
        finish_save(outcome, replay)
    }

    async fn register(
        &self,
        tx: &mut UserTx<ReadWrite>,
        sha: &str,
        size: i32,
    ) -> Result<String, StatementFailure> {
        let actor = self.actor.get();
        let space = self.launch["spaceId"].as_i64().ok_or_else(invalid)?;
        let rows = if self.launch["aclMode"] == "acl" {
            let node = self.launch["fileNodeId"].as_i64().ok_or_else(invalid)?;
            let epoch = self.launch["aclEpoch"].as_i64().ok_or_else(invalid)?;
            tx.query_contract(
                &sql::CHUNK_REGISTER_BOUND,
                &[&actor, &space, &node, &epoch, &sha, &size],
            )
            .await?
        } else {
            let rows = tx
                .query_contract(&sql::CHUNK_UPLOAD_REQUIRE, &[&actor, &space])
                .await?;
            tx.query_contract(&sql::CHUNK_REGISTER, &[&actor, &space, &sha, &size])
                .await?;
            rows
        };
        rows.first()
            .ok_or_else(invalid)?
            .try_get(0)
            .map_err(|_| invalid())
    }
}

// Only an acknowledged, explicitly requested rollback can reveal the
// earlier commit. A lost connection while rolling back stays Unknown.
fn finish_save(
    outcome: CommandOutcome<DocxReceipt, StatementFailure>,
    replay: Option<DocxReceipt>,
) -> CommandOutcome<DocxReceipt, StatementFailure> {
    match (outcome, replay) {
        (CommandOutcome::RolledBack(Rejection::Body(_)), Some(receipt)) if receipt.replayed => {
            CommandOutcome::Committed(receipt)
        }
        (other, _) => other,
    }
}

async fn change_seq(
    tx: &mut UserTx<ReadWrite>,
    actor: ActorId,
    launch: &str,
) -> Result<i64, StatementFailure> {
    let rows = tx
        .query_contract(&sql::DOCX_CHANGE_SEQ, &[&actor.get(), &launch])
        .await?;
    rows.first()
        .ok_or_else(invalid)?
        .try_get(0)
        .map_err(|_| invalid())
}

// Preserve stream order and multiplicity in the manifest while registering
// and promoting each digest once in a stable lock order.
fn manifest(bytes: &[u8]) -> (String, BTreeMap<String, &[u8]>) {
    let mut unique = BTreeMap::new();
    let mut parts = Vec::new();
    for chunk in bytes.chunks(CHUNK) {
        let sha = token_hash_bytes(chunk);
        parts.push(json!({"sha256": sha, "size": chunk.len()}));
        unique.insert(sha, chunk);
    }
    (Value::Array(parts).to_string(), unique)
}

#[cfg(test)]
#[path = "docx_handoff/docx_handoff_tests.rs"]
mod tests;
