//! EmailSubmission request translation (#317, #328), using the submission capability.
use super::envelope::single_call_with_capability;
use super::get::parse_id;
use super::submission_input::{self, Failure};
use serde_json::Value;

pub const CAPABILITY: &str = "urn:ietf:params:jmap:submission";
pub(crate) struct SubmissionRequest {
    pub raw_account_id: String,
    #[allow(dead_code)]
    pub client_id: String,
    pub args: Arguments,
}
pub(crate) enum Arguments {
    Rejected {
        method: &'static str,
        error: Failure,
        early: bool,
    },
    Get {
        ids: Option<Vec<i64>>,
        bad: Vec<String>,
        properties: Option<Vec<String>>,
    },
    Cancel(Result<i64, &'static str>),
    Set(Result<Option<String>, String>),
    Query {
        filter: Option<String>,
        position: i32,
        limit: i32,
    },
}
impl Arguments {
    pub fn method(&self) -> &'static str {
        match self {
            Self::Rejected { method, .. } => method,
            Self::Get { .. } => "EmailSubmission/get",
            Self::Cancel(_) => "EmailSubmission/cancel",
            Self::Set(_) => "EmailSubmission/set",
            Self::Query { .. } => "EmailSubmission/query",
        }
    }
}
impl SubmissionRequest {
    pub(super) fn early_error(&self) -> Option<&Failure> {
        match &self.args {
            Arguments::Rejected {
                error, early: true, ..
            } => Some(error),
            _ => None,
        }
    }
}
#[allow(dead_code)]
pub(crate) fn classify(body: &[u8]) -> Option<SubmissionRequest> {
    let (method, call) = [
        "EmailSubmission/set",
        "EmailSubmission/cancel",
        "EmailSubmission/get",
        "EmailSubmission/query",
    ]
    .into_iter()
    .find_map(|method| {
        single_call_with_capability(body, method, CAPABILITY).map(|call| (method, call))
    })?;
    classify_call(method, &call.raw_args, &call.client_id)
}

pub(super) fn uses_inline(raw: &str) -> bool {
    serde_json::from_str::<Value>(raw).ok().is_some_and(|args| {
        args.get("create")
            .and_then(Value::as_object)
            .is_some_and(|items| items.values().any(|item| item.get("inlineEmail").is_some()))
    })
}

pub(crate) fn classify_call(
    method: &str,
    raw_args: &str,
    client_id: &str,
) -> Option<SubmissionRequest> {
    let method: &'static str = match method {
        "EmailSubmission/set" => "EmailSubmission/set",
        "EmailSubmission/cancel" => "EmailSubmission/cancel",
        "EmailSubmission/get" => "EmailSubmission/get",
        "EmailSubmission/query" => "EmailSubmission/query",
        _ => return None,
    };
    let rejected = |error| SubmissionRequest {
        raw_account_id: String::new(),
        client_id: client_id.to_owned(),
        args: Arguments::Rejected {
            method,
            error,
            early: true,
        },
    };
    let input = match submission_input::decode(method, raw_args) {
        Ok(v) => v,
        Err(e) => return Some(rejected(e)),
    };
    let raw_account_id = input.account;
    let args = match method {
        "EmailSubmission/get" => {
            let mut bad = Vec::new();
            let ids = input.ids.map(|raw| {
                let mut valid = Vec::with_capacity(raw.len());
                let mut malformed = std::collections::HashSet::new();
                for id in raw {
                    match parse_id(&id) {
                        Some(id) => valid.push(id),
                        None if malformed.insert(id.clone()) => bad.push(id),
                        None => {}
                    }
                }
                valid
            });
            Arguments::Get {
                ids,
                bad,
                properties: input.properties,
            }
        }
        "EmailSubmission/query" => match i32::try_from(input.position) {
            Ok(position) => Arguments::Query {
                filter: input.filter,
                position,
                limit: if (1..=256).contains(&input.limit) {
                    input.limit as i32
                } else {
                    50
                },
            },
            Err(_) => Arguments::Rejected {
                method,
                error: Failure {
                    kind: "serverFail",
                    status: 500,
                    detail: "database error".into(),
                },
                early: false,
            },
        },
        "EmailSubmission/cancel" => Arguments::Cancel(if input.email.is_empty() {
            Err("emailId is required")
        } else {
            parse_id(&input.email).ok_or("invalid emailId")
        }),
        "EmailSubmission/set" => {
            let create = match input.create {
                None => Ok(None),
                Some(raw) if raw == "null" => Ok(Some("{}".into())),
                Some(raw) => match serde_json::from_str::<Value>(&raw).ok()? {
                    Value::Object(mut map) => {
                        // #259: RFC 8621 §7.5 top-level `onSuccessUpdateEmail` maps
                        // `#<creationId>` (or matching emailId) to an Email patch object.
                        // Forward each matching patch onto the per-submission object so
                        // `jmap_email_submission_set` applies it atomically on success.
                        if let Some(raw_update) = input.on_success_update_email {
                            match serde_json::from_str::<Value>(&raw_update) {
                                Ok(Value::Object(updates)) => {
                                    for (patch_key, patch_val) in updates {
                                        let target_cid = patch_key
                                            .strip_prefix('#')
                                            .filter(|cid| map.contains_key(*cid))
                                            .map(str::to_owned)
                                            .or_else(|| {
                                                map.contains_key(&patch_key)
                                                    .then(|| patch_key.clone())
                                            })
                                            .or_else(|| {
                                                map.iter()
                                                    .find(|(_, v)| {
                                                        v.get("emailId").and_then(Value::as_str)
                                                            == Some(patch_key.as_str())
                                                    })
                                                    .map(|(cid, _)| cid.clone())
                                            });
                                        if let Some(cid) = target_cid {
                                            if let Some(Value::Object(sub_obj)) = map.get_mut(&cid)
                                            {
                                                let entry = sub_obj
                                                    .entry("onSuccessUpdateEmail")
                                                    .or_insert_with(|| {
                                                        Value::Object(serde_json::Map::new())
                                                    });
                                                if let Value::Object(existing) = entry {
                                                    existing.entry(patch_key).or_insert(patch_val);
                                                }
                                            }
                                        }
                                    }
                                    serde_json::to_string(&Value::Object(map))
                                        .map(Some)
                                        .map_err(|_| "invalid create arguments".to_owned())
                                }
                                Ok(_) | Err(_) => {
                                    Err("onSuccessUpdateEmail must be a JSON object".to_owned())
                                }
                            }
                        } else {
                            Ok(Some(raw))
                        }
                    }
                    _ => Err("create must be a JSON object".to_owned()),
                },
            };
            Arguments::Set(create)
        }
        _ => unreachable!(),
    };
    Some(SubmissionRequest {
        raw_account_id,
        client_id: client_id.to_owned(),
        args,
    })
}

// RFC 8620 §5.1 requires id even when the client requests no other fields.
fn get_result(raw: &str, bad: &[String], properties: Option<&[String]>) -> Option<String> {
    let raw = super::get::add_not_found(raw, bad)?;
    let Some(properties) = properties else {
        return Some(raw);
    };
    let mut result: Value = setjoin_contracts::json::parse_json(raw.as_bytes()).ok()?;
    for item in result.get_mut("list")?.as_array_mut()? {
        let fields = item.as_object_mut()?;
        fields.get("id")?.as_str()?;
        fields.retain(|name, _| name == "id" || properties.contains(name));
    }
    Some(result.to_string())
}

/// Render a claimed call for batch/single dispatch (`(name, payload_json)`).
/// Once claimed, a database failure is a native JMAP error; an ambiguous
/// commit carries its operation ID and is never replayed.
#[allow(clippy::too_many_arguments)]
pub(crate) async fn response_call(
    tx_factory: &setjoin_authz::principals::TxFactory,
    owner: Option<&setjoin_authz::principals::OwnerCapability>,
    submit_cap: &setjoin_authz::principals::SubmitCapability,
    auth: &crate::ports::JmapScope,
    worker: &crate::ports::Worker,
    services: Option<&super::JmapServices>,
    request: SubmissionRequest,
    operation: [u8; 16],
    digest: [u8; 32],
    unknown_submissions: &mut Vec<setjoin_contracts::ids::OperationId>,
) -> (&'static str, String) {
    use super::reply;
    let method = request.args.method();
    let raw = match request.args {
        Arguments::Rejected { error, .. } => {
            return (
                "error",
                reply::jmap_error_json(error.kind, error.status, &error.detail),
            )
        }
        Arguments::Get {
            ids,
            bad,
            properties,
        } => crate::submission::get(tx_factory, &submit_cap.metadata_read(), ids.as_deref())
            .await
            .and_then(|raw| {
                get_result(&raw, &bad, properties.as_deref()).ok_or_else(|| {
                    setjoin_pg::StatementFailure {
                        hint: None,
                        sqlstate: None,
                        message: "invalid EmailSubmission/get JSON".into(),
                    }
                })
            }),
        Arguments::Query {
            filter,
            position,
            limit,
        } => {
            crate::submission::query(
                tx_factory,
                submit_cap,
                owner,
                filter.as_deref(),
                position,
                limit,
            )
            .await
        }
        Arguments::Set(Err(detail)) => {
            return (
                "error",
                reply::jmap_error_json("invalidArguments", 400, &detail),
            )
        }
        Arguments::Set(Ok(create)) => {
            let processed = match create.as_deref() {
                Some(raw_create) => {
                    let key_worker = services.map(|s| &s.worker).unwrap_or(worker);
                    let store = services.and_then(|s| s.store.as_deref());
                    let algorithm = services
                        .map_or_else(setjoin_smtp::smime::EncryptAlgorithm::from_env, |s| {
                            s.encrypt_algorithm
                        });
                    Some(
                        super::smime_outbound::process_submissions(
                            key_worker, store, algorithm, auth, raw_create,
                        )
                        .await,
                    )
                }
                None => None,
            };
            let modified_create = processed.as_ref().map(|p| p.modified_create_json.as_str());
            let processed_refs = processed
                .as_ref()
                .and_then(|p| p.processed_refs_json.as_deref());
            let is_encrypted = processed
                .as_ref()
                .and_then(|p| p.is_encrypted_json.as_deref());
            match worker_submission_create(
                worker,
                submit_cap,
                setjoin_contracts::ids::OperationId(operation),
                modified_create,
                processed_refs,
                is_encrypted,
            )
            .await
            {
                Ok(raw) => Ok(match &processed {
                    Some(p) if !p.not_created.is_empty() => {
                        super::smime_outbound::merge_not_created(&raw, &p.not_created)
                    }
                    _ => raw,
                }),
                Err(CreateFailure::Statement(failure)) => Err(failure),
                Err(CreateFailure::CommitRefused) => {
                    return (
                        "error",
                        reply::jmap_error_json("serverFail", 500, "database error"),
                    )
                }
                Err(CreateFailure::Unknown(operation)) => {
                    let detail = match operation {
                        Some(op) => {
                            unknown_submissions.push(op);
                            format!(
                                "commit outcome unknown; look up operation {}",
                                setjoin_pg::operation_hex(op)
                            )
                        }
                        None => "commit outcome unknown".to_owned(),
                    };
                    return ("error", reply::jmap_error_json("serverFail", 500, &detail));
                }
            }
        }
        Arguments::Cancel(Err(detail)) => {
            return (
                "error",
                reply::jmap_error_json("invalidArguments", 400, detail),
            )
        }
        Arguments::Cancel(Ok(email_id)) => {
            let envelope = setjoin_contracts::command::CommandEnvelope {
                operation: setjoin_contracts::ids::OperationId(operation),
                authority: auth.authority(),
                binding: setjoin_db::lifecycle::accepted_contract(),
                payload_digest: setjoin_contracts::ids::Digest(digest),
                command: crate::submission::Submission,
            };
            match crate::submission::cancel(
                tx_factory,
                submit_cap,
                &envelope,
                std::time::Instant::now() + super::COMMAND_DEADLINE,
                email_id,
            )
            .await
            {
                setjoin_pg::CommandOutcome::Committed(raw) => Ok(raw),
                setjoin_pg::CommandOutcome::RolledBack(setjoin_pg::Rejection::Statement(
                    failure,
                )) => Err(failure),
                setjoin_pg::CommandOutcome::RolledBack(_) => {
                    return (
                        "error",
                        reply::jmap_error_json("serverFail", 500, "database error"),
                    )
                }
                setjoin_pg::CommandOutcome::Unknown { .. } => {
                    return (
                        "error",
                        reply::jmap_error_json("serverFail", 500, "commit outcome unknown"),
                    )
                }
            }
        }
    };
    match raw {
        Ok(raw) => (method, raw),
        Err(failure) if failure.sqlstate.as_deref() == Some("BZ020") => {
            ("error", reply::jmap_error_json("notFound", 500, "notFound"))
        }
        Err(failure) => (
            "error",
            reply::failure_json(crate::classify_failure(&failure))
                .unwrap_or_else(|| reply::jmap_error_json("serverFail", 500, "database error")),
        ),
    }
}

enum CreateFailure {
    Statement(setjoin_pg::StatementFailure),
    CommitRefused,
    // An entirely rejected batch has no submission marker to resolve.
    Unknown(Option<setjoin_contracts::ids::OperationId>),
}

/// Cross-mailbox local-recipient fan-out in `jmap_email_submission_set` (`send` -> `deliver`)
/// executes `SqlScope::WorkerBypass` contracts on `Worker` strictly after the caller
/// proved [`setjoin_authz::principals::SubmitCapability`].
async fn worker_submission_create(
    worker: &crate::ports::Worker,
    submit_cap: &setjoin_authz::principals::SubmitCapability,
    operation: setjoin_contracts::ids::OperationId,
    create: Option<&str>,
    processed_refs: Option<&str>,
    is_encrypted: Option<&str>,
) -> Result<String, CreateFailure> {
    let mut tx = worker
        .begin_submission()
        .await
        .map_err(CreateFailure::Statement)?;
    let mailbox = submit_cap.mailbox().get();
    let actor = submit_cap.actor().get();
    let body: Result<_, setjoin_pg::StatementFailure> = async {
        tx.lock_submission(submit_cap, operation).await?;
        // The reducer locks actor, destination mailboxes, lease and exact source
        // before applying any processed size or wire reference.
        let rows = tx
            .query(crate::ports::BoundContract(
                &crate::sql::SUBMISSION_SET,
                &[&mailbox, &actor, &create, &processed_refs, &is_encrypted],
            ))
            .await?;
        let res_text = crate::submission::decode_submission_result(&rows)?;
        let has_creation = crate::submission::validate_creations(create, &res_text)?;
        if has_creation {
            tx.record_submission().await?;
        }
        Ok((res_text, has_creation))
    }
    .await;
    let (res_text, has_creation) = match body {
        Ok(result) => result,
        Err(e) => {
            let _ = tx.rollback().await;
            return Err(CreateFailure::Statement(e));
        }
    };
    match tx.commit().await {
        Ok(()) => Ok(res_text),
        Err(e)
            if setjoin_pg::commit_failure_observation(e.sqlstate.as_deref())
                == setjoin_contracts::command::CommitObservation::RolledBack =>
        {
            Err(CreateFailure::CommitRefused)
        }
        Err(_) => Err(CreateFailure::Unknown(has_creation.then_some(operation))),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parse_call_merges_top_level_on_success_update_email() {
        let req = classify_call(
            "EmailSubmission/set",
            r##"{
                "accountId": "10",
                "create": {
                    "s1": { "emailId": "42" }
                },
                "onSuccessUpdateEmail": {
                    "#s1": { "keywords/$draft": null, "keywords/$seen": true }
                }
            }"##,
            "c1",
        )
        .expect("EmailSubmission/set parsed");
        match req.args {
            Arguments::Set(Ok(Some(raw))) => {
                let parsed: Value = serde_json::from_str(&raw).unwrap();
                assert_eq!(
                    parsed["s1"]["onSuccessUpdateEmail"]["#s1"]["keywords/$draft"],
                    Value::Null
                );
                assert_eq!(
                    parsed["s1"]["onSuccessUpdateEmail"]["#s1"]["keywords/$seen"],
                    serde_json::json!(true)
                );
            }
            _ => panic!("expected Arguments::Set(Ok(Some(_))) with create map"),
        }

        let bad_req = classify_call(
            "EmailSubmission/set",
            r#"{
                "accountId": "10",
                "create": { "s1": { "emailId": "42" } },
                "onSuccessUpdateEmail": "not-an-object"
            }"#,
            "c2",
        )
        .expect("bad call returns Arguments::Set(Err(_))");
        assert!(matches!(
            bad_req.args,
            Arguments::Set(Err(_)) | Arguments::Rejected { .. }
        ));
    }

    #[test]
    fn success_patches_follow_creation_ids_and_email_ids_without_overwriting_local_patches() {
        let args = serde_json::json!({
            "accountId":"7",
            "create":{
                "a":{"emailId":"11","onSuccessUpdateEmail":{"a":{"flag":true}}},
                "b":{"emailId":"22"},"c":{"emailId":"33"}
            },
            "onSuccessUpdateEmail":{
                "a":{"flag":false}, "b":{"seen":true}, "33":{"draft":null},
                "#c":{"flag":true}, "unknown":{"ignored":true}
            }
        });
        let request = classify_call("EmailSubmission/set", &args.to_string(), "q8").unwrap();
        let Arguments::Set(Ok(Some(raw))) = request.args else {
            panic!("missing creation map")
        };
        assert_eq!(
            serde_json::from_str::<Value>(&raw).unwrap(),
            serde_json::json!({
                "a":{"emailId":"11","onSuccessUpdateEmail":{"a":{"flag":true}}},
                "b":{"emailId":"22","onSuccessUpdateEmail":{"b":{"seen":true}}},
                "c":{"emailId":"33","onSuccessUpdateEmail":{"33":{"draft":null},"#c":{"flag":true}}}
            })
        );
    }

    #[test]
    fn submission_projection_deduplicates_missing_ids_and_always_includes_id() {
        let call = |properties: Value| {
            let args = serde_json::json!({
                "accountId":"7", "ids":["31","bad","bad"], "properties":properties
            });
            classify_call("EmailSubmission/get", &args.to_string(), "c").unwrap()
        };
        let raw = r#"{"list":[{"id":"31","identityId":"a9","emailId":"31"}],"notFound":[]}"#;
        for (props, expected) in [
            (serde_json::json!([]), serde_json::json!({"id":"31"})),
            (
                serde_json::json!(["identityId"]),
                serde_json::json!({"id":"31","identityId":"a9"}),
            ),
            (
                Value::Null,
                serde_json::json!({"id":"31","identityId":"a9","emailId":"31"}),
            ),
        ] {
            let Arguments::Get {
                bad, properties, ..
            } = call(props).args
            else {
                panic!("expected get")
            };
            let body = get_result(raw, &bad, properties.as_deref()).unwrap();
            assert_eq!(
                serde_json::from_str::<Value>(&body).unwrap(),
                serde_json::json!({"list":[expected],"notFound":["bad"]})
            );
        }
        for props in [
            serde_json::json!(["IdentityId"]),
            serde_json::json!([null]),
            serde_json::json!("identityId"),
        ] {
            assert_eq!(call(props).early_error().unwrap().kind, "invalidArguments");
        }
        assert!(get_result(r#"{"list":[{}]}"#, &[], Some(&[])).is_none());
    }

    #[test]
    fn submission_envelope_claims_only_one_supported_submission_call() {
        let get = serde_json::json!(["EmailSubmission/get",{"accountId":"25","ids":["123","bad"]},"submission-read"]);
        let envelope = |using: &str, calls: Vec<Value>| {
            serde_json::to_vec(&serde_json::json!({
                "using":[using],"methodCalls":calls
            }))
            .unwrap()
        };
        let one = classify(&envelope(CAPABILITY, vec![get.clone()])).expect("one submission call");
        assert_eq!(one.raw_account_id, "25");
        assert_eq!(one.client_id, "submission-read");
        let Arguments::Get { ids, bad, .. } = one.args else {
            panic!("expected get")
        };
        assert_eq!(ids, Some(vec![123]));
        assert_eq!(bad, ["bad"]);
        assert!(classify(&envelope("urn:ietf:params:jmap:mail", vec![get.clone()])).is_none());
        assert!(classify(&envelope(CAPABILITY, vec![get.clone(), get])).is_none());
        assert!(classify_call("Email/get", "{}", "c").is_none());
        let update = classify_call("EmailSubmission/set", r#"{"accountId":"25"}"#, "s").unwrap();
        assert!(matches!(update.args, Arguments::Set(Ok(None))));
    }
}
