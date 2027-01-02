//! E04. Bind every selector, including DELETE preconditions, to the operation digest.
use super::*;
use serde_json::json;
use setjoin_sql_catalog::SqlContract;

pub struct Mutation<'a> {
    pub operation: [u8; 16],
    pub request_id: Option<&'a str>,
    pub ip: Option<&'a str>,
}

pub struct Grant<'a> {
    pub user_id: i64,
    pub role: &'a str,
    pub download: bool,
    pub acl: i64,
}

pub struct Share<'a> {
    pub section: &'a str,
    pub source_revision: i64,
    pub acl: i64,
    pub confirmed: bool,
    pub attachments: &'a [String],
}

type ResultJson = CommandOutcome<Value, StatementFailure>;

impl Mutation<'_> {
    async fn run(
        &self,
        factory: &TxFactory,
        user: &UserPrincipal,
        contract: &'static SqlContract,
        digest: &str,
        fields: &[&(dyn ToSql + Sync)],
    ) -> ResultJson {
        let actor = user.user().get();
        let env = envelope(user.user(), user.generation(), self.operation, digest);
        let op = uuid_text(self.operation);
        let mut args: Vec<&(dyn ToSql + Sync)> = vec![&actor];
        args.extend_from_slice(fields);
        args.extend_from_slice(&[&op, &digest, &self.request_id, &self.ip]);
        factory
            .run_user_write_contract_pipelined(
                user,
                &env,
                deadline(),
                contract,
                &args,
                decode_required,
            )
            .await
    }

    pub async fn shared_notebook(
        &self,
        factory: &TxFactory,
        user: &UserPrincipal,
        title: &str,
    ) -> ResultJson {
        let title = match normalize_required_title(title) {
            Ok(value) => value,
            Err(e) => return rejected(e),
        };
        let digest = request_digest("shared_notebook_create", &[("title", &title)]);
        self.run(
            factory,
            user,
            &sql::SHARED_NOTEBOOK_CREATE,
            &digest,
            &[&title],
        )
        .await
    }

    pub async fn member_set(
        &self,
        factory: &TxFactory,
        user: &UserPrincipal,
        notebook: &str,
        grant: Grant<'_>,
    ) -> ResultJson {
        let Ok(notebook) = parse_uuid(notebook) else {
            return rejected(NotesError::InvalidRequest);
        };
        if grant.user_id <= 0 || grant.acl < 0 || !canonical::member_role(grant.role) {
            return rejected(NotesError::InvalidRequest);
        }
        let digest = request_digest(
            "member_set",
            &[
                ("notebookId", &notebook),
                ("userId", &grant.user_id.to_string()),
                ("role", grant.role),
                ("canDownloadAttachments", &grant.download.to_string()),
                ("expectedAclVersion", &grant.acl.to_string()),
            ],
        );
        self.run(
            factory,
            user,
            &sql::MEMBER_SET,
            &digest,
            &[
                &notebook,
                &grant.user_id,
                &grant.role,
                &grant.download,
                &grant.acl,
            ],
        )
        .await
    }

    pub async fn member_revoke(
        &self,
        factory: &TxFactory,
        user: &UserPrincipal,
        notebook: &str,
        member: i64,
        acl: i64,
    ) -> ResultJson {
        let Ok(notebook) = parse_uuid(notebook) else {
            return rejected(NotesError::InvalidRequest);
        };
        if member <= 0 || acl < 0 {
            return rejected(NotesError::InvalidRequest);
        }
        let digest = request_digest(
            "member_revoke",
            &[
                ("notebookId", &notebook),
                ("userId", &member.to_string()),
                ("expectedAclVersion", &acl.to_string()),
            ],
        );
        self.run(
            factory,
            user,
            &sql::MEMBER_REVOKE,
            &digest,
            &[&notebook, &member, &acl],
        )
        .await
    }

    pub async fn share_copy(
        &self,
        factory: &TxFactory,
        user: &UserPrincipal,
        page: &str,
        share: Share<'_>,
    ) -> ResultJson {
        let (Ok(page), Ok(section)) = (parse_uuid(page), parse_uuid(share.section)) else {
            return rejected(NotesError::InvalidRequest);
        };
        if !share.confirmed
            || share.source_revision <= 0
            || share.acl < 0
            || share.attachments.len() > canonical::FILES_MAX
        {
            return rejected(NotesError::InvalidRequest);
        }
        let mut ids = Vec::new();
        for raw in share.attachments {
            let Ok(id) = parse_uuid(raw) else {
                return rejected(NotesError::InvalidRequest);
            };
            if ids.contains(&id) {
                return rejected(NotesError::InvalidRequest);
            }
            ids.push(id);
        }
        let digest = request_digest(
            "page_share_copy",
            &[
                ("pageId", &page),
                ("targetSectionId", &section),
                ("sourceRevision", &share.source_revision.to_string()),
                ("expectedAclVersion", &share.acl.to_string()),
                ("confirmed", "true"),
                ("attachmentIds", &ids.join(",")),
            ],
        );
        self.run(
            factory,
            user,
            &sql::PAGE_SHARE_COPY,
            &digest,
            &[
                &page,
                &section,
                &share.source_revision,
                &share.acl,
                &share.confirmed,
                &ids,
            ],
        )
        .await
    }

    pub async fn attachment_remove(
        &self,
        factory: &TxFactory,
        user: &UserPrincipal,
        page: &str,
        attachment: &str,
        revision: i64,
    ) -> ResultJson {
        let (Ok(page), Ok(attachment)) = (parse_uuid(page), parse_uuid(attachment)) else {
            return rejected(NotesError::InvalidRequest);
        };
        if revision <= 0 {
            return rejected(NotesError::InvalidRequest);
        }
        let digest = request_digest(
            "attachment_remove",
            &[
                ("pageId", &page),
                ("attachmentId", &attachment),
                ("baseRevision", &revision.to_string()),
            ],
        );
        self.run(
            factory,
            user,
            &sql::ATTACHMENT_REMOVE,
            &digest,
            &[&page, &attachment, &revision],
        )
        .await
    }
}

#[derive(Clone, Copy)]
pub enum Collection {
    Members,
    Attachments,
}

pub async fn list(
    factory: &TxFactory,
    user: &UserPrincipal,
    kind: Collection,
    id: &str,
) -> Result<Value, StatementFailure> {
    let id = parse_uuid(id).map_err(failed)?;
    let contract = match kind {
        Collection::Members => &sql::MEMBERS_LIST,
        Collection::Attachments => &sql::ATTACHMENTS_LIST,
    };
    let rows = factory
        .run_user_read_contract(user, contract, &[&user.user().get(), &id])
        .await?;
    decode_optional(rows)?.ok_or_else(|| failed(NotesError::NotFound))
}

/// Server-constructed file facts after spooling, never decoded from a client document.
pub struct FileFacts {
    pub filename: String,
    pub content_type: String,
    pub size_bytes: u64,
    pub sha256: String,
}

pub enum UploadTarget {
    Section { title: String, content: Value },
    Page { revision: i64 },
}

pub struct Upload {
    id: String,
    target: UploadTarget,
    files: String,
    digest: String,
}

pub async fn upload_allowed(
    factory: &TxFactory,
    user: &UserPrincipal,
    id: &str,
    create: bool,
) -> Result<(), StatementFailure> {
    let id = parse_uuid(id).map_err(failed)?;
    let rows = factory
        .run_user_read_contract(
            user,
            &sql::UPLOAD_ALLOWED,
            &[&user.user().get(), &id, &create],
        )
        .await?;
    if rows.first().and_then(|row| row.try_get::<_, bool>(0).ok()) != Some(true) {
        return Err(failed(NotesError::NotFound));
    }
    Ok(())
}

impl Upload {
    pub fn new(id: &str, target: UploadTarget, files: &[FileFacts]) -> Result<Self, NotesError> {
        let id = parse_uuid(id)?;
        if files.is_empty() || files.len() > canonical::FILES_MAX {
            return Err(NotesError::InvalidRequest);
        }
        let mut total = 0;
        let mut verified = vec![];
        for file in files {
            if !canonical::valid_filename(&file.filename)
                || file.size_bytes == 0
                || file.content_type.is_empty()
                || file.content_type.len() > 255
                || file.content_type.chars().any(char::is_control)
                || file.sha256.len() != 64
                || !file
                    .sha256
                    .bytes()
                    .all(|b| b.is_ascii_digit() || matches!(b, b'a'..=b'f'))
            {
                return Err(NotesError::InvalidRequest);
            }
            if file.size_bytes > canonical::UPLOAD_BYTES_MAX - total {
                return Err(NotesError::DocumentTooLarge);
            }
            total += file.size_bytes;
            verified.push(json!({"filename":file.filename,"contentType":file.content_type,"sizeBytes":file.size_bytes,"sha256":file.sha256}));
        }
        let files = Value::Array(verified).to_string();
        let (kind, metadata) = match &target {
            UploadTarget::Section { title, content } => {
                validate_content(content)?;
                derive_search_text(content)?;
                (
                    "page_create_attached",
                    json!({"title":normalize_title(title)?,"content":content}).to_string(),
                )
            }
            UploadTarget::Page { revision } if *revision > 0 => {
                ("attachment_add", revision.to_string())
            }
            _ => return Err(NotesError::InvalidRequest),
        };
        let digest = request_digest(
            kind,
            &[("target", &id), ("metadata", &metadata), ("files", &files)],
        );
        Ok(Self {
            id,
            target,
            files,
            digest,
        })
    }

    pub async fn replay(
        &self,
        factory: &TxFactory,
        user: &UserPrincipal,
        op: [u8; 16],
    ) -> Result<Option<Value>, StatementFailure> {
        let (kind, selector) = match self.target {
            UploadTarget::Section { .. } => ("page_create_attached", json!({"sectionId":self.id})),
            UploadTarget::Page { .. } => ("attachment_add", json!({"pageId":self.id})),
        };
        let rows = factory
            .run_user_read_contract(
                user,
                &sql::AUTHORIZED_REPLAY,
                &[
                    &user.user().get(),
                    &uuid_text(op),
                    &kind,
                    &self.digest,
                    &selector.to_string(),
                ],
            )
            .await?;
        decode_optional(rows)
    }

    pub async fn publish(
        &self,
        factory: &TxFactory,
        user: &UserPrincipal,
        mutation: &Mutation<'_>,
    ) -> ResultJson {
        match &self.target {
            UploadTarget::Section { title, content } => {
                let Ok(title) = normalize_title(title) else {
                    return rejected(NotesError::InvalidTitle);
                };
                let page = json!({"title":title,"content":content}).to_string();
                mutation
                    .run(
                        factory,
                        user,
                        &sql::PAGE_CREATE_ATTACHED,
                        &self.digest,
                        &[&self.id, &page, &self.files],
                    )
                    .await
            }
            UploadTarget::Page { revision } => {
                mutation
                    .run(
                        factory,
                        user,
                        &sql::ATTACHMENT_ADD,
                        &self.digest,
                        &[&self.id, revision, &self.files],
                    )
                    .await
            }
        }
    }
}

/// No Serialize implementation. This includes private storage fields.
#[derive(PartialEq, Eq)]
pub struct Download {
    pub scope: Option<i64>,
    pub acl: i64,
    pub sha256: String,
    pub size: u64,
    pub filename: String,
}

fn descriptor(rows: Vec<Row>) -> Result<Download, StatementFailure> {
    let v = decode_optional(rows)?.ok_or_else(|| failed(NotesError::NotFound))?;
    let scope = match v.get("memberScopeId") {
        Some(Value::Null) => None,
        Some(Value::String(s)) => Some(
            canonical::decimal(s)
                .filter(|v| *v > 0)
                .ok_or_else(invalid)?,
        ),
        _ => return Err(invalid()),
    };
    let acl = v["aclVersion"]
        .as_str()
        .and_then(canonical::decimal)
        .filter(|v| scope.is_none() || *v > 0)
        .ok_or_else(invalid)?;
    let sha256 = v["sha256"]
        .as_str()
        .filter(|s| s.len() == 64 && s.bytes().all(|b| b.is_ascii_hexdigit()))
        .ok_or_else(invalid)?
        .to_owned();
    let filename = v["filename"]
        .as_str()
        .filter(|s| canonical::valid_filename(s))
        .ok_or_else(invalid)?
        .to_owned();
    let size = v["sizeBytes"]
        .as_u64()
        .filter(|n| (1..=canonical::UPLOAD_BYTES_MAX).contains(n))
        .ok_or_else(invalid)?;
    Ok(Download {
        scope,
        acl,
        sha256,
        filename,
        size,
    })
}

pub async fn resolve(
    factory: &TxFactory,
    user: &UserPrincipal,
    page: &str,
    attachment: &str,
    generation: &str,
    final_check: bool,
    operation: [u8; 16],
) -> CommandOutcome<Download, StatementFailure> {
    let parsed = (
        parse_uuid(page),
        parse_uuid(attachment),
        if generation == "owner" {
            Ok(generation.to_owned())
        } else {
            parse_uuid(generation)
        },
    );
    let (Ok(page), Ok(attachment), Ok(generation)) = parsed else {
        return CommandOutcome::RolledBack(Rejection::Body(failed(NotesError::InvalidRequest)));
    };
    let digest = request_digest(
        "attachment_resolve",
        &[
            ("page", &page),
            ("attachment", &attachment),
            ("generation", &generation),
        ],
    );
    let env = envelope(user.user(), user.generation(), operation, &digest);
    factory
        .run_user_write_contract_pipelined(
            user,
            &env,
            deadline(),
            if final_check {
                &sql::ATTACHMENT_DOWNLOAD
            } else {
                &sql::ATTACHMENT_RESOLVE
            },
            &[&user.user().get(), &page, &attachment, &generation],
            descriptor,
        )
        .await
}
