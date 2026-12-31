//! Live WOPI sessions across HTTPS discovery, storage, and committed Drive revisions.
use crate::common;
use crate::common::BoxError;
use crate::drive_checks::{self as checks, appended, patch, push, Window};
use crate::fixture as office_fixture;
use crate::office_provider;
use crate::office_s3;
use futures_util::FutureExt;
use hyper::{body::Bytes, Request, Response};
use serde_json::{json, Value};
use setjoin_conformance::check;
use setjoin_conformance::harness::Db;
use setjoin_http_adapters::TrustedProxies;
use setjoind::{Config, Gateway, RouteTable};
use sha2::{Digest, Sha256};
use std::collections::BTreeMap;
use std::sync::{Arc, Mutex};
macro_rules! case {
    ($name:ident,$route:literal,$case:literal) => {
        #[tokio::test]
        async fn $name() -> Result<(), common::BoxError> {
            run($route, $case).await
        }
    };
}
case!(
    wopi_rejects_encoded_id_separator,
    "info",
    "escaped-id-slash"
);
case!(check_file_info_success, "info", "success");
case!(check_file_info_cross_tenant, "info", "foreign");
case!(check_file_info_invalid_input, "info", "invalid");
case!(wopi_requires_provider_proof, "info", "proof-missing");
case!(wopi_unicode_simple_uppercase, "info", "proof-unicode");
case!(wopi_verifies_current_proof, "info", "proof-valid");
case!(wopi_accepts_rotated_key, "info", "proof-rotated");
case!(
    wopi_accepts_current_in_old_header,
    "info",
    "proof-old-header"
);
case!(wopi_rejects_old_in_old_header, "info", "proof-double-old");
case!(wopi_rejects_stale_proof, "info", "proof-stale");
case!(wopi_rejects_future_proof, "info", "proof-future");
case!(wopi_rejects_corrupt_proof, "info", "proof-corrupt");
case!(wopi_reuses_cached_proof_key, "info", "proof-cache");
case!(wopi_decodes_route_segments, "info", "escaped-path");
case!(get_file_head, "get", "head");
case!(wopi_feature_off_is_hidden, "info", "feature-off");
case!(
    wopi_query_fields_preserve_launch_credential,
    "info",
    "query-fields"
);
case!(get_file_success, "get", "success");
case!(get_file_tampered_chunk, "get", "tampered");
case!(wopi_preserves_request_id, "info", "request-id");
case!(get_file_cross_tenant, "get", "foreign");
case!(get_file_invalid_input, "get", "invalid");
case!(lock_unicode_conflict, "lock", "unicode-header");
case!(lock_relock_refresh_unlock, "lock", "lock-operations");
case!(lock_success, "lock", "success");
case!(lock_cross_tenant, "lock", "foreign");
case!(lock_invalid_input, "lock", "invalid");
case!(lock_repeat, "lock", "repeat");
case!(put_file_chunk_quota_rollback, "put", "chunk-quota");
case!(put_file_chunk_permission_rollback, "put", "chunk-forbidden");
case!(put_file_chunk_missing_rollback, "put", "chunk-missing");
case!(put_file_chunk_invalid_rollback, "put", "chunk-invalid");
case!(put_file_chunk_conflict_rollback, "put", "chunk-conflict");
case!(put_file_success, "put", "success");
case!(put_file_cross_tenant, "put", "foreign");
case!(put_file_invalid_input, "put", "invalid");
case!(put_file_repeat, "put", "repeat");
case!(put_file_acl_mode, "put", "acl");
case!(saved_document_streams_just_over_buffer, "put", "stream");
case!(two_chunk_save_replays_one_version, "put", "split");

#[tokio::test]
async fn provider_reseed_after_interrupted_cleanup() -> Result<(), BoxError> {
    let _serial = office_fixture::SERIAL.lock().await;
    let Some(db) = Db::for_case("office-wopi") else {
        return Ok(());
    };
    // Leave a complete provider, qualification and live launch for the next seed.
    let (c, stale) = office_fixture::seed(&db).await?;
    let observed = async {
        let (next, fresh) = office_fixture::seed(&db).await?;
        let prior = office_fixture::snapshot(&c, &stale).await;
        office_fixture::cleanup(&next, &fresh).await?;
        Ok::<_, BoxError>((prior?, fresh.qualification))
    }
    .await;
    office_fixture::cleanup(&c, &stale).await?;
    let (prior, qualification) = observed?;
    assert_eq!(prior["sessions"], json!([]));
    assert_eq!(prior["launches"], json!([]));
    assert_eq!(prior["versions"][0]["id"], stale.version);
    assert_eq!(prior["qualifications"][0]["id"], qualification);
    assert_ne!(qualification, stale.qualification);
    assert!(c
        .query_opt(
            "SELECT 1 FROM office_provider_policies WHERE provider_id='office1'",
            &[],
        )
        .await?
        .is_none());
    Ok(())
}

// Office saves use 4 MiB chunks. Use different bytes on each side of the
// boundary so a swapped or repeated chunk cannot pass the readback check.
const CHUNK: usize = 4 << 20;
const SHARED_CHUNK: &str = "84d89877f0d4041efb6bf91a16f0248f2fd573e6af05c19f96bedb9f882f7882";

fn document(case: &str) -> Bytes {
    match case {
        "stream" => Bytes::from(vec![b'a'; 2049]),
        "split" => {
            let mut data: Vec<u8> = (0..=255).cycle().take(CHUNK).collect();
            data.extend_from_slice(b"last seventeen!!!");
            data.into()
        }
        _ => Bytes::from_static(b"Office1 save"),
    }
}

async fn run(route: &str, case: &str) -> Result<(), common::BoxError> {
    let _serial = office_fixture::SERIAL.lock().await;
    let Some(db) = Db::for_case("office-wopi") else {
        return Ok(());
    };
    let (c, seed) = office_fixture::seed(&db).await?;
    let fault = if case.starts_with("chunk-") {
        let name = format!("office_chunk_fault_{}", seed.account.user);
        let code = match case {
            "chunk-quota" => "BZ148",
            "chunk-forbidden" => "BZ140",
            "chunk-missing" => "BZ139",
            "chunk-invalid" => "BZ141",
            _ => "BZ149",
        };
        c.batch_execute(&format!(
            "CREATE FUNCTION {name}() RETURNS trigger LANGUAGE plpgsql AS $$ BEGIN RAISE EXCEPTION 'Office1 planted reducer fault' USING ERRCODE='{code}'; END $$; CREATE TRIGGER {name} BEFORE INSERT OR UPDATE ON drive_upload_claims FOR EACH ROW WHEN (NEW.user_id={}) EXECUTE FUNCTION {name}();",
            seed.account.user
        ))
        .await?;
        Some(name)
    } else {
        None
    };
    let mut victim = None;
    let exercise = async {
        let mut target = seed.node.to_string();
        if case == "foreign" {
            let a = setjoin_conformance::fixture::account(&c, "office1-victim").await?;
            let space: i64 = c
                .query_one(
                    "SELECT drive_space_create($1,'Office victim','regular')",
                    &[&a.user],
                )
                .await?
                .get(0);
            let (a, _) = victim.insert((a, space));
            let node: i64 = c
                .query_one(
                    "SELECT drive_node_create($1,$2,NULL,'file','victim.docx')",
                    &[&a.user, &space],
                )
                .await?
                .get(0);
            c.query_one(
                "SELECT drive_chunk_register($1,$2,$3,10)",
                &[&a.user, &space, &SHARED_CHUNK],
            )
            .await?;
            let manifest = json!([{"sha256":SHARED_CHUNK,"size":10}]).to_string();
            let raw: String = c
                .query_one(
                    "SELECT drive_file_put_version($1,$2,repeat('a',64),10,'application/octet-stream',NULL,$3::text::jsonb,'victim','test')::text",
                    &[&a.user, &node, &manifest],
                )
                .await?
                .get(0);
            let version: Value = serde_json::from_str(&raw)?;
            let version = version["versionId"].as_i64().ok_or("victim version")?;
            let hash = setjoin_office::token_hash(&format!("office1-victim-token-{}", a.user));
            c.query_one(
                "SELECT office_launch_begin($1,$2,$3,'office1','victim-device','victim-cohort',$4,3600)",
                &[&a.user, &node, &version, &hash],
            )
            .await?;
            target = node.to_string();
        } else if case == "invalid" && route != "lock" {
            target = "invalid".into();
        }
        if case == "proof-missing" {
            c.batch_execute(
                "UPDATE office_provider_policies SET config=config||'{\"proofMode\":\"required\"}'::jsonb WHERE provider_id='office1'",
            )
            .await?;
        }
        if case == "feature-off" {
            c.batch_execute(
                "UPDATE feature_toggles SET enabled=false WHERE key='feature.office_editing'",
            )
            .await?;
        }
        let provider = if case.starts_with("proof-") && case != "proof-missing" {
            Some(
                office_provider::start_with_document(include_bytes!(
                    "../../../tests/conformance/office/provider/discovery-rotation.xml"
                ))
                .await?,
            )
        } else {
            None
        };
        if let Some(provider) = &provider {
            let config = json!({"proofMode":"required","proofDiscoveryUrl":format!("{}/hosting/discovery",provider.origin),"wopiPublicBaseUrl":if case=="proof-unicode"{"https://mail.test/ᾀß"}else{"https://mail.test"}})
                .to_string();
            c.execute(
                "UPDATE office_provider_policies SET config=config||$1::text::jsonb WHERE provider_id='office1'",
                &[&config],
            )
            .await?;
        }
        if case == "acl" {
            c.execute(
                "UPDATE drive_spaces SET acl_mode='acl' WHERE id=$1",
                &[&seed.space],
            )
            .await?;
        }
        let io = Arc::new(Mutex::new(Vec::<Value>::new()));
        let observed = io.clone();
        let original = Bytes::from_static(b"0123456789");
        let initial = format!("/mailblobs/drive/g/{}", digest(&original));
        let original = if case == "tampered" {
            Bytes::from_static(b"xxxxxxxxxx")
        } else {
            original
        };
        let objects = Arc::new(Mutex::new(BTreeMap::from([(initial, original)])));
        let store = objects.clone();
        let s3 = common::fake_upstream(move |r| {
            let observed = observed.clone();
            let store = store.clone();
            async move {
                if r.uri().query() == Some("location=") {
                    return Response::new(common::full("<LocationConstraint>us-east-1</LocationConstraint>"));
                }
                let method = r.method().clone();
                let copy = r.headers().contains_key("x-amz-copy-source");
                let copy_source = r.headers().get("x-amz-copy-source").and_then(|v| v.to_str().ok()).unwrap_or("").to_owned();
                let content_type = r.headers().get("content-type").and_then(|v| v.to_str().ok()).unwrap_or("").to_owned();
                let uri = r.uri().path().to_owned();
                let (parts, body) = r.into_parts();
                let bytes = http_body_util::BodyExt::collect(body).await.unwrap().to_bytes();
                let request = Request::from_parts(parts, ());
                {
                    let signed = office_s3::observe(&request, &bytes).expect("independently valid S3 signature and body");
                    observed
                        .lock()
                        .unwrap()
                        .push(json!({"method":method.as_str(),"key":uri,"copy_source":copy_source,"content_type":content_type,"body":signed["body"],"signature_valid":true}));
                }
                if method == hyper::Method::PUT {
                    let mut objects = store.lock().unwrap();
                    let object = if copy {
                        objects[&format!("/{copy_source}")].clone()
                    } else {
                        bytes
                    };
                    objects.insert(uri, object);
                    return Response::builder()
                        .header("etag", "\"office1\"")
                        .body(common::full(if copy {
                            "<CopyObjectResult><LastModified>2026-10-31T00:00:00.000Z</LastModified><ETag>\"office1\"</ETag></CopyObjectResult>"
                        } else {
                            ""
                        }))
                        .unwrap();
                }
                if method == hyper::Method::DELETE {
                    store.lock().unwrap().remove(&uri);
                    return Response::builder().status(204).body(common::full("")).unwrap();
                }
                let content = store.lock().unwrap()[&uri].clone();
                Response::builder()
                    .header("content-length", content.len())
                    .header("content-type", "application/octet-stream")
                    .header("last-modified", "Sat, 31 Oct 2026 00:00:00 GMT")
                    .header("etag", "\"office1\"")
                    .body(common::full(if method == hyper::Method::HEAD {
                        Bytes::new()
                    } else {
                        content
                    }))
                    .unwrap()
            }
        })
        .await;
        let command_dsn = db.app.as_deref().ok_or("Office app pool required")?;
        let adapter = setjoin_http_adapters::office::OfficeRoute::new(
            common::patient_exec(command_dsn, 4)?,
            Some(Arc::new(setjoin_worker_adapters::blob_store::S3Store::new(
                &format!("http://{s3}"),
                "mailblobs",
                "test-access",
                "test-secret",
            )?)),
        );
        let adapter = if let Some(provider) = &provider {
            adapter.with_proof(
                setjoin_http_adapters::office_provider::ProofVerifier::with_address(
                    office_provider::address(provider)?,
                ),
            )
        } else {
            adapter
        };
        let table = RouteTable::default().with(adapter);
        let gateway = Gateway::new(
            Config {
                trusted_proxies: TrustedProxies::parse("")?,
                upstream_header_timeout: setjoin_http_adapters::proxy::DEFAULT_HEADER_TIMEOUT,
                edge_limit: None,
            },
            table,
        )?;
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await?;
        let address = listener.local_addr()?;
        let task = tokio::spawn(gateway.serve(listener));
        let (mut method, pattern) = match route {
            "get" => ("GET", "/office/wopi/files/{id}/contents"),
            "lock" => ("POST", "/office/wopi/files/{id}"),
            "put" => ("POST", "/office/wopi/files/{id}/contents"),
            _ => ("GET", "/office/wopi/files/{id}"),
        };
        if case == "head" {
            method = "HEAD";
        }
        let external = if case == "escaped-id-slash" {
            format!(
                "/api/office/wopi/files/{target}%2Fcontents?access_token={}",
                seed.token
            )
        } else if case == "escaped-path" {
            format!(
                "/api/%6fffice/wopi/files/%3{}{}?access_token={}",
                &target[..1],
                &target[1..],
                seed.token
            )
        } else if case == "query-fields" {
            format!(
                "/api{}?foo=1&access_token=%6f{}&extra=2",
                pattern.replace("{id}", &target),
                &seed.token[1..]
            )
        } else {
            format!(
                "/api{}?access_token={}",
                pattern.replace("{id}", &target),
                seed.token
            )
        };
        let mut before = office_fixture::snapshot(&c, &seed).await?;
        let untouched = if let Some((a, space)) = &victim {
            Some(office_fixture::scoped(&c, a.user, *space).await?)
        } else {
            None
        };
        let mut provider_notices = db.listen("office_provider_changed").await?;
        let mut notifications = db.listen("drive").await?;
        let mut temps = std::collections::BTreeSet::new();
        let request_id = if case == "request-id" {
            "office1-other-request"
        } else {
            "office1-wopi"
        };
        let path = pattern.replace("{id}", &target);
        let data = document(case);
        let count = if case == "lock-operations" {
            4
        } else if matches!(case, "repeat" | "split" | "proof-cache" | "unicode-header") {
            2
        } else {
            1
        };
        for index in 0..count {
            if case == "proof-cache" && index == 1 {
                *provider.as_ref().unwrap().document.lock().unwrap() = b"<invalid/>".to_vec();
            }
            let lock_value = if matches!(case, "unicode-header" | "lock-operations") && index == 0 {
                "Office1-锁🔒"
            } else if case == "lock-operations" {
                "Office1-新锁🔑"
            } else if route == "lock" && case == "invalid" {
                ""
            } else {
                "office1-lock"
            };
            let override_value = if case == "lock-operations" {
                ["LOCK", "UNLOCK_AND_RELOCK", "REFRESH_LOCK", "UNLOCK"][index]
            } else {
                "LOCK"
            };
            let mut request = Request::builder()
                .method(method)
                .uri(&external)
                .header("host", "mail.test")
                .header("x-request-id", request_id)
                .header("x-wopi-override", override_value);
            if route == "lock" {
                request = request.header("x-wopi-lock", lock_value);
            }
            if case != "stream" {
                request = request.header("x-setjoin-operation-key", "office1-save");
            }
            if case == "lock-operations" && index == 1 {
                request = request.header("x-wopi-oldlock", "Office1-锁🔒");
            }
            if provider.is_some() {
                let (timestamp, proof) =
                    signed_proof(&seed.token, external.strip_prefix("/api").unwrap(), case)?;
                request = request.header("x-wopi-timestamp", timestamp).header(
                    if matches!(case, "proof-old-header" | "proof-double-old") {
                        "x-wopi-proofold"
                    } else {
                        "x-wopi-proof"
                    },
                    proof,
                );
            }
            let start = checks::clock(&c).await?;
            let response = common::send(
                address,
                request.body(common::full(if route == "put" {
                    data.clone()
                } else {
                    Bytes::new()
                }))?,
            )
            .await;
            let window = Window {
                start,
                end: checks::clock(&c).await?,
            };
            let after = office_fixture::snapshot(&c, &seed).await?;
            let mut wanted = before.clone();
            let mut notice = json!([]);
            let mut storage = vec![];
            let mut language = false;
            let mut problem = match case {
                "feature-off" => Some((404, check::problem(404, "", "not found"))),
                "invalid" if route == "lock" => {
                    Some((400, check::problem(400, "", "X-WOPI-Lock is required")))
                }
                "invalid" | "escaped-id-slash" => {
                    Some((400, check::problem(400, "", "invalid WOPI file id")))
                }
                "foreign" => {
                    let mut p = check::problem(404, &path, "notFound");
                    p["code"] = json!("BZ321");
                    p["type"] = json!("https://setjoin.com/problems/office/not-found");
                    language = true;
                    Some((404, p))
                }
                "proof-missing" | "proof-double-old" | "proof-stale" | "proof-future"
                | "proof-corrupt" => Some((404, check::problem(404, "", "file not found"))),
                _ => None,
            };
            let observed = std::mem::take(&mut *io.lock().unwrap());
            if problem.is_none() && route == "put" {
                for part in data.chunks(CHUNK) {
                    let sha = digest(part);
                    let key = observed
                        .get(storage.len())
                        .and_then(|event| event["key"].as_str())
                        .ok_or("missing staged upload")?;
                    let suffix = key
                        .strip_prefix("/mailblobs/tmp/upload/")
                        .ok_or("unexpected staging path")?;
                    assert!(
                        suffix.len() == 32
                            && suffix
                                .bytes()
                                .all(|b| b.is_ascii_hexdigit() && !b.is_ascii_uppercase())
                    );
                    assert!(temps.insert(key.to_string()), "stage keys must be unique");
                    let empty = json!({"sha256":digest(b""),"length":0});
                    storage.push(io_event(
                        "PUT",
                        key,
                        "",
                        "application/octet-stream",
                        json!({"sha256":sha,"length":part.len()}),
                    ));
                    storage.push(io_event(
                        "PUT",
                        &format!("/mailblobs/drive/g/{sha}"),
                        key.trim_start_matches('/'),
                        "",
                        empty,
                    ));
                    storage.push(io_event("DELETE", key, "", "", json!("")));
                }
                if case.starts_with("chunk-") {
                    let (status, detail) = match case {
                        "chunk-quota" => (507, "overQuota"),
                        "chunk-forbidden" => (403, "forbidden"),
                        "chunk-missing" => (404, "notFound"),
                        "chunk-invalid" => (422, "unprocessable"),
                        "chunk-conflict" => (409, "conflict"),
                        _ => return Err("unknown chunk failure".into()),
                    };
                    language = true;
                    problem = Some((status, check::problem(status, &path, detail)));
                }
            }
            if let Some((status, expected)) = problem {
                let extra = if language {
                    vec![("content-language", "en")]
                } else {
                    vec![]
                };
                checks::json_reply(response, request_id, status, &extra, &expected).await?;
            } else {
                match route {
                    "info" => {
                        let body = json!({"BaseFileName":"proposal.docx","OwnerId":seed.space.to_string(),"Size":10,"UserId":seed.account.user.to_string(),"UserFriendlyName":"Setjoin user","Version":seed.version.to_string(),"SupportsLocks":true,"SupportsUpdate":true,"UserCanWrite":true,"ReadOnly":false});
                        checks::json_reply(response, request_id, 200, &[], &body).await?;
                    }
                    "get" => {
                        storage.push(io_event(
                            "GET",
                            &format!("/mailblobs/drive/g/{}", digest(b"0123456789")),
                            "",
                            "",
                            json!(""),
                        ));
                        let status = response.status().as_u16();
                        let h = response.headers().clone();
                        let bytes = common::body_bytes(response).await;
                        if case == "tampered" {
                            check::reply(
                                status,
                                &h,
                                &bytes,
                                502,
                                Some("text/plain; charset=utf-8"),
                            )?;
                            assert_eq!(bytes.as_ref(), b"bad gateway\n");
                            httpdate::parse_http_date(h["date"].to_str()?)?;
                            assert_eq!(h.len(), 3, "gateway error headers");
                        } else {
                            assert_eq!(status, 200);
                            check::header(&h, "content-length", Some("10"))?;
                            check::header(&h, "content-type", Some("application/octet-stream"))?;
                            check::api_headers(
                                &h,
                                request_id,
                                &[("x-wopi-itemversion", &seed.version.to_string())],
                            )?;
                            if case == "head" {
                                assert!(bytes.is_empty());
                            } else {
                                assert_eq!(bytes.as_ref(), b"0123456789");
                            }
                        }
                    }
                    "lock" => {
                        let conflict = case == "unicode-header" && index == 1;
                        let status = response.status().as_u16();
                        let h = response.headers().clone();
                        let bytes = common::body_bytes(response).await;
                        check::reply(status, &h, &bytes, if conflict { 409 } else { 200 }, None)?;
                        assert!(bytes.is_empty());
                        if conflict {
                            check::api_headers(
                                &h,
                                request_id,
                                &[
                                    ("x-wopi-lock", "Office1-锁🔒"),
                                    (
                                        "x-wopi-lockfailurereason",
                                        "The file is locked by another editor session",
                                    ),
                                ],
                            )?;
                        } else {
                            check::api_headers(&h, request_id, &[])?;
                            lock(&mut wanted, &after, window, override_value, lock_value)?;
                        }
                    }
                    "put" => {
                        let (version, body) = if index == 0 {
                            let key = if case == "stream" {
                                let launch = seed.launch["launchId"].as_str().ok_or("launch ID")?;
                                digest(
                                    format!("{launch}:{}:{}", seed.version, digest(&data))
                                        .as_bytes(),
                                )
                            } else {
                                "office1-save".to_owned()
                            };
                            let (version, event) =
                                save(&mut wanted, &after, window, &seed, &data, &key)?;
                            notice = json!([event]);
                            (
                                version,
                                json!({"versionId":version,"conflict":false,"branchId":null,"headVersionId":version,"wormPending":false,"replayed":false,"responseClass":"accepted"}),
                            )
                        } else {
                            // Staging precedes idempotency lookup. A retry refreshes its claim,
                            // but the receipt must point at the single committed version.
                            let mut hashes: Vec<_> = data.chunks(CHUNK).map(digest).collect();
                            hashes.sort();
                            let claims = checks::rows(&after, "claims")?;
                            assert_eq!(
                                claims.len(),
                                hashes.len(),
                                "one upload claim per retried chunk"
                            );
                            for (claim, sha) in claims.iter().zip(hashes) {
                                let time = window.time(claim, "claimed_at")?;
                                push(
                                    &mut wanted,
                                    "claims",
                                    json!({"scope_key":"g","sha256":sha,"user_id":seed.account.user,"claimed_at":time}),
                                )?;
                            }
                            let version = before["receipts"][0]["result_version_id"]
                                .as_i64()
                                .ok_or("saved version")?;
                            (
                                version,
                                json!({"versionId":version,"branchId":null,"conflict":false,"replayed":true}),
                            )
                        };
                        checks::json_reply(
                            response,
                            request_id,
                            200,
                            &[("x-wopi-itemversion", &version.to_string())],
                            &body,
                        )
                        .await?;
                    }
                    _ => return Err("unknown WOPI request".into()),
                }
            }
            check::same("S3 operations", &json!(storage), &json!(observed))?;
            if let Some(peer) = &provider {
                let expected = if matches!(case, "proof-stale" | "proof-future") {
                    json!([])
                } else {
                    json!([{"method":"GET","path":"/hosting/discovery","accept":""}])
                };
                check::same(
                    "proof discovery",
                    &expected,
                    &json!(*peer.requests.lock().unwrap()),
                )?;
            }
            check::same("WOPI state", &wanted, &after)?;
            if let (Some((a, space)), Some(untouched)) = (&victim, &untouched) {
                check::same(
                    "other Office workspace",
                    untouched,
                    &office_fixture::scoped(&c, a.user, *space).await?,
                )?;
            }
            check::same(
                "WOPI change notifications",
                &notice,
                &checks::notices(&notifications.drain(&c).await?)?,
            )?;
            assert!(provider_notices.drain(&c).await?.is_empty());
            before = after;
        }
        if matches!(case, "stream" | "split") {
            let version = before["receipts"][0]["result_version_id"]
                .as_i64()
                .ok_or("saved version")?;
            let reads: Vec<_> = data
                .chunks(CHUNK)
                .map(|part| {
                    io_event(
                        "GET",
                        &format!("/mailblobs/drive/g/{}", digest(part)),
                        "",
                        "",
                        json!(""),
                    )
                })
                .collect();
            for verb in ["GET", "HEAD"] {
                let response = common::send(
                    address,
                    Request::builder()
                        .method(verb)
                        .uri(&external)
                        .header("host", "mail.test")
                        .header("x-request-id", request_id)
                        .body(common::full(""))?,
                )
                .await;
                assert_eq!(response.status(), 200);
                check::header(
                    response.headers(),
                    "content-length",
                    Some(&data.len().to_string()),
                )?;
                check::header(
                    response.headers(),
                    "content-type",
                    Some("application/octet-stream"),
                )?;
                check::api_headers(
                    response.headers(),
                    request_id,
                    &[("x-wopi-itemversion", &version.to_string())],
                )?;
                let body = common::body_bytes(response).await;
                if verb == "HEAD" {
                    assert!(body.is_empty());
                } else {
                    assert!(
                        body == data,
                        "saved document differs from the uploaded bytes"
                    );
                }
                let requests = std::mem::take(&mut *io.lock().unwrap());
                check::same("ordered readback", &json!(reads), &json!(requests))?;
                check::same(
                    "readback has no writes",
                    &before,
                    &office_fixture::snapshot(&c, &seed).await?,
                )?;
                assert!(notifications.drain(&c).await?.is_empty());
                assert!(provider_notices.drain(&c).await?.is_empty());
            }
            assert!(objects
                .lock()
                .unwrap()
                .keys()
                .all(|key| !key.starts_with("/mailblobs/tmp/")));
        }
        task.abort();
        let _ = task.await;
        Ok::<_, BoxError>(())
    };
    let result = std::panic::AssertUnwindSafe(exercise).catch_unwind().await;
    if let Some(name) = fault {
        c.batch_execute(&format!("DROP FUNCTION {name}() CASCADE"))
            .await?;
    }
    if case == "feature-off" {
        c.batch_execute(
            "UPDATE feature_toggles SET enabled=true WHERE key='feature.office_editing'",
        )
        .await?;
    }
    // Both regular spaces reference the same chunk. Release the victim's
    // version and any unfinished upload before the seed's only chunk sweep.
    let victim_cleanup = async {
        let Some((a, space)) = victim else {
            return Ok(());
        };
        office_fixture::cleanup_drive_nodes(&c, a.user, space).await?;
        c.batch_execute(&format!(
            "BEGIN; SET LOCAL session_replication_role=replica; DELETE FROM drive_audit_log WHERE space_id={space}; COMMIT;"
        ))
        .await?;
        c.execute(
            "DELETE FROM drive_spaces WHERE id=$1 AND owner_user_id=$2",
            &[&space, &a.user],
        )
        .await?;
        c.execute("DELETE FROM drive_upload_claims WHERE user_id=$1", &[&a.user])
            .await?;
        common::remove_blob_account(&c, &a).await
    }
    .await;
    office_fixture::cleanup(&c, &seed).await?;
    victim_cleanup?;
    if case == "foreign" {
        let orphan = c
            .query_opt(
                "SELECT 1 FROM drive_chunks ch
                  WHERE ch.scope_key='g' AND ch.sha256=$1 AND ch.ref_count=0
                    AND NOT EXISTS (SELECT 1 FROM drive_upload_claims u
                                     WHERE u.scope_key=ch.scope_key AND u.sha256=ch.sha256)",
                &[&SHARED_CHUNK],
            )
            .await?;
        assert!(orphan.is_none(), "unclaimed Office chunk survived teardown");
    }
    result.unwrap_or_else(|panic| std::panic::resume_unwind(panic))
}

fn digest(bytes: &[u8]) -> String {
    format!("{:x}", Sha256::digest(bytes))
}
fn io_event(method: &str, key: &str, copy: &str, mime: &str, body: Value) -> Value {
    json!({"method":method,"key":key,"copy_source":copy,"content_type":mime,"body":body,"signature_valid":true})
}

fn lock(
    wanted: &mut Value,
    after: &Value,
    window: Window,
    operation: &str,
    value: &str,
) -> Result<(), BoxError> {
    if operation == "UNLOCK" {
        wanted["locks"] = json!([]);
        return Ok(());
    }
    let new = &after["locks"][0];
    let time = window.time(new, "updated_at")?;
    let expires = window.expires(new, "expires_at", &time, 1800)?;
    let session = &mut wanted["sessions"][0];
    if operation == "UNLOCK_AND_RELOCK" {
        let epoch = session["lock_epoch"].as_i64().ok_or("session lock epoch")?;
        session["lock_epoch"] = json!(epoch + 1);
        session["updated_at"] = time.clone();
    }
    wanted["locks"] = json!([{"session_id":session["id"],"space_id":session["space_id"],"file_node_id":session["file_node_id"],"opaque_lock_hash":digest(value.as_bytes()),"opaque_lock_value":value,"fence_generation":session["fence_generation"],"lock_epoch":session["lock_epoch"],"expires_at":expires,"updated_at":time}]);
    Ok(())
}

fn save(
    wanted: &mut Value,
    after: &Value,
    window: Window,
    seed: &office_fixture::Seed,
    data: &[u8],
    operation_key: &str,
) -> Result<(i64, Value), BoxError> {
    let sha = digest(data);
    let size = data.len() as i64;
    let node = seed.node;
    let space = seed.space;
    let user = seed.account.user;
    let new = appended(wanted, after, "versions")?;
    let version = new["id"].as_i64().ok_or("missing saved version")?;
    let time = window.time(new, "created_at")?;
    let receipt = appended(wanted, after, "receipts")?;
    let session = wanted["sessions"][0]["id"].clone();
    patch(
        &mut wanted["sessions"][0],
        json!({"base_version_id":version,"updated_at":time}),
    )?;
    push(
        wanted,
        "receipts",
        json!({"id":receipt["id"],"session_id":session,"space_id":space,"file_node_id":node,"provider_id":"office1","operation_key":operation_key,"expected_base_id":seed.version,"content_sha256":sha,"result_version_id":version,"result_branch_id":null,"response_class":"accepted","rejection_facts":{},"created_at":time}),
    )?;
    push(
        wanted,
        "versions",
        json!({"id":version,"file_node_id":node,"space_id":space,"parent_version_id":seed.version,"conflict_of":null,"content_sha256":sha,"size_bytes":size,"chunk_size":4194304,"content_type":"application/octet-stream","author_user_id":user,"device_label":"office:office1","note":"Office save via office1","preview_sha256":null,"preview_status":"none","created_at":time,"merged_from_version_id":null,"branch_id":null,"delete_protected":false,"delete_protected_by":null,"delete_protected_at":null}),
    )?;
    for (ordinal, part) in data.chunks(CHUNK).enumerate() {
        let sha = digest(part);
        let size = part.len();
        push(
            wanted,
            "version_chunks",
            json!({"version_id":version,"stream":"content","ordinal":ordinal,"scope_key":"g","chunk_sha256":sha}),
        )?;
        let chunk = checks::rows(after, "chunks")?
            .iter()
            .find(|r| r["sha256"] == sha)
            .ok_or("new chunk")?;
        let staged = window.time(chunk, "created_at")?;
        assert!(
            staged.as_str().unwrap().parse::<jiff::Timestamp>()?
                <= time.as_str().unwrap().parse::<jiff::Timestamp>()?
        );
        push(
            wanted,
            "chunks",
            json!({"scope_key":"g","sha256":sha,"size_bytes":size,"ref_count":1,"storage_ref":format!("drive/g/{sha}"),"retain_until":null,"created_at":staged,"worm_applied_until":null,"worm_pending":false}),
        )?;
    }
    wanted["chunks"]
        .as_array_mut()
        .unwrap()
        .sort_by(|a, b| a["sha256"].as_str().cmp(&b["sha256"].as_str()));
    patch(
        &mut wanted["files"][0],
        json!({"head_version_id":version,"size_bytes":size}),
    )?;
    let seq = wanted["spaces"][0]["change_seq"]
        .as_i64()
        .ok_or("space sequence")?
        + 1;
    let used = wanted["spaces"][0]["used_bytes"]
        .as_i64()
        .ok_or("used bytes")?
        + size;
    patch(
        &mut wanted["spaces"][0],
        json!({"change_seq":seq,"used_bytes":used}),
    )?;
    push(
        wanted,
        "changes",
        json!({"space_id":space,"seq":seq,"node_id":node,"op":"update","at":time}),
    )?;
    for (action, kind, target, facts) in [
        (
            "version.create",
            "version",
            version,
            json!({"fileNodeId":node,"sha256":sha,"size":size,"conflict":false,"branchId":null}),
        ),
        (
            "office.save",
            "file",
            node,
            json!({"sessionId":session,"providerId":"office1","versionId":version.to_string(),"branchId":null,"responseClass":"accepted"}),
        ),
    ] {
        let id = checks::rows(wanted, "drive_audit")?
            .last()
            .and_then(|r| r["id"].as_i64())
            .ok_or("audit sequence")?
            + 1;
        push(
            wanted,
            "drive_audit",
            json!({"space_id":space,"id":id,"occurred_at":time,"user_id":user,"ip":null,"action":action,"target_type":kind,"target_id":target,"before_state":null,"after_state":facts,"notes":null}),
        )?;
    }
    Ok((version, json!({"spaceId":space,"seq":seq})))
}

fn signed_proof(token: &str, uri: &str, case: &str) -> Result<(String, String), common::BoxError> {
    use base64::{engine::general_purpose::STANDARD, Engine};
    let mut ticks = (std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)?
        .as_nanos()
        / 100) as u64
        + 621355968000000000;
    if case == "proof-stale" {
        ticks -= 21 * 60 * 10_000_000;
    }
    if case == "proof-future" {
        ticks += 21 * 60 * 10_000_000;
    }
    let mut payload = Vec::new();
    for part in [
        token.as_bytes(),
        if case == "proof-unicode" {
            format!("HTTPS://MAIL.TEST/ᾈß{}", uri.to_ascii_uppercase())
        } else {
            format!("https://mail.test{uri}").to_uppercase()
        }
        .as_bytes(),
    ] {
        payload.extend_from_slice(&(part.len() as u32).to_be_bytes());
        payload.extend_from_slice(part);
    }
    payload.extend_from_slice(&8u32.to_be_bytes());
    payload.extend_from_slice(&ticks.to_be_bytes());
    let pem = if matches!(case, "proof-rotated" | "proof-double-old") {
        include_str!("../../../tests/conformance/office/provider/old-key.pem")
    } else {
        include_str!("../../../tests/conformance/office/provider/key.pem")
    };
    let encoded = pem
        .lines()
        .filter(|l| !l.starts_with("-----"))
        .collect::<String>();
    let der = STANDARD.decode(encoded)?;
    let key = ring::signature::RsaKeyPair::from_pkcs8(&der).map_err(|_| "test RSA key")?;
    let mut signature = vec![0; key.public().modulus_len()];
    key.sign(
        &ring::signature::RSA_PKCS1_SHA256,
        &ring::rand::SystemRandom::new(),
        &payload,
        &mut signature,
    )
    .map_err(|_| "test proof signature")?;
    if case == "proof-corrupt" {
        signature[0] ^= 1;
    }
    Ok((ticks.to_string(), STANDARD.encode(signature)))
}

struct HandoffServer {
    address: std::net::SocketAddr,
    task: tokio::task::JoinHandle<()>,
    _objects: Arc<Mutex<BTreeMap<String, Bytes>>>,
}

async fn start_handoff_server(db: &Db, initial_bytes: Bytes) -> Result<HandoffServer, BoxError> {
    let initial = format!("/mailblobs/drive/g/{}", digest(&initial_bytes));
    let objects = Arc::new(Mutex::new(BTreeMap::from([(initial, initial_bytes)])));
    let store = objects.clone();
    let s3 = common::fake_upstream(move |r| {
        let store = store.clone();
        async move {
            if r.uri().query() == Some("location=") {
                return Response::new(common::full(
                    "<LocationConstraint>us-east-1</LocationConstraint>",
                ));
            }
            let method = r.method().clone();
            let copy = r.headers().contains_key("x-amz-copy-source");
            let copy_source = r
                .headers()
                .get("x-amz-copy-source")
                .and_then(|v| v.to_str().ok())
                .unwrap_or("")
                .to_owned();
            let uri = r.uri().path().to_owned();
            let (_parts, body) = r.into_parts();
            let bytes = http_body_util::BodyExt::collect(body)
                .await
                .unwrap()
                .to_bytes();
            if method == hyper::Method::PUT {
                let mut objects = store.lock().unwrap();
                let object = if copy {
                    objects[&format!("/{copy_source}")].clone()
                } else {
                    bytes
                };
                objects.insert(uri, object);
                return Response::builder()
                    .header("etag", "\"p02\"")
                    .body(common::full(if copy {
                        "<CopyObjectResult><LastModified>2026-10-31T00:00:00.000Z</LastModified><ETag>\"p02\"</ETag></CopyObjectResult>"
                    } else {
                        ""
                    }))
                    .unwrap();
            }
            if method == hyper::Method::DELETE {
                store.lock().unwrap().remove(&uri);
                return Response::builder()
                    .status(204)
                    .body(common::full(""))
                    .unwrap();
            }
            let content = store.lock().unwrap()[&uri].clone();
            Response::builder()
                .header("content-length", content.len())
                .header("content-type", "application/octet-stream")
                .header("last-modified", "Sat, 31 Oct 2026 00:00:00 GMT")
                .header("etag", "\"p02\"")
                .body(common::full(if method == hyper::Method::HEAD {
                    Bytes::new()
                } else {
                    content
                }))
                .unwrap()
        }
    })
    .await;
    let command_dsn = db.app.as_deref().ok_or("Office app pool required")?;
    let adapter = setjoin_http_adapters::office::OfficeRoute::new(
        common::patient_exec(command_dsn, 4)?,
        Some(Arc::new(setjoin_worker_adapters::blob_store::S3Store::new(
            &format!("http://{s3}"),
            "mailblobs",
            "test-access",
            "test-secret",
        )?)),
    );
    let table = RouteTable::default().with(adapter);
    let gateway = Gateway::new(
        Config {
            trusted_proxies: TrustedProxies::parse("")?,
            upstream_header_timeout: setjoin_http_adapters::proxy::DEFAULT_HEADER_TIMEOUT,
            edge_limit: None,
        },
        table,
    )?;
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await?;
    let address = listener.local_addr()?;
    let task = tokio::spawn(gateway.serve(listener));
    Ok(HandoffServer {
        address,
        task,
        _objects: objects,
    })
}

async fn json_body(response: Response<hyper::body::Incoming>) -> Result<(u16, Value), BoxError> {
    let status = response.status().as_u16();
    let bytes = common::body_bytes(response).await;
    let value = serde_json::from_slice(&bytes)?;
    Ok((status, value))
}

async fn cleanup_extra_member(
    c: &tokio_postgres::Client,
    space: i64,
    account: &setjoin_conformance::fixture::Account,
) -> Result<(), BoxError> {
    c.execute(
        "DELETE FROM office_editor_launches WHERE space_id=$1 AND actor_user_id=$2",
        &[&space, &account.user],
    )
    .await?;
    c.execute(
        "DELETE FROM drive_space_members WHERE space_id=$1 AND user_id=$2",
        &[&space, &account.user],
    )
    .await?;
    c.execute(
        "DELETE FROM drive_upload_claims WHERE user_id=$1",
        &[&account.user],
    )
    .await?;
    common::remove_blob_account(c, account).await?;
    Ok(())
}

#[tokio::test]
async fn put_file_two_user_reopen() -> Result<(), BoxError> {
    let _serial = office_fixture::SERIAL.lock().await;
    let Some(db) = Db::for_case("office-wopi") else {
        return Ok(());
    };
    let (c, seed) = office_fixture::seed(&db).await?;
    let mut editor = None;
    let exercise = async {
        let ed = setjoin_conformance::fixture::account(&c, "p02-http-editor").await?;
        c.query_one(
            "SELECT drive_member_grant($1,$2,$3,'editor')",
            &[&seed.account.user, &seed.space, &ed.user],
        )
        .await?;
        let ed_token = format!("p02-http-editor-token-{}", ed.user);
        let ed_hash = setjoin_office::token_hash(&ed_token);
        c.query_one(
            "SELECT office_launch_begin($1,$2,$3,'office1','ed-dev','cohort1',$4,3600)",
            &[&ed.user, &seed.node, &seed.version, &ed_hash],
        )
        .await?;
        editor = Some(ed);

        let srv = start_handoff_server(&db, Bytes::from_static(b"0123456789")).await?;
        let saved = Bytes::from_static(b"owner v2 save");
        let put_req = Request::builder()
            .method("POST")
            .uri(format!(
                "/api/office/wopi/files/{}/contents?access_token={}",
                seed.node, seed.token
            ))
            .header("host", "mail.test")
            .header("x-request-id", "p02-two-user-put")
            .header("x-setjoin-operation-key", "p02-two-user-op")
            .body(common::full(saved.clone()))?;
        let (status, body) = json_body(common::send(srv.address, put_req).await).await?;
        assert_eq!(status, 200, "put failed: {body}");
        assert_eq!(body["conflict"], false);
        let v2 = body["versionId"].as_i64().ok_or("v2 id")?;

        let info_req = Request::builder()
            .method("GET")
            .uri(format!(
                "/api/office/wopi/files/{}?access_token={ed_token}",
                seed.node
            ))
            .header("host", "mail.test")
            .header("x-request-id", "p02-two-user-info")
            .body(common::full(""))?;
        let (status, info) = json_body(common::send(srv.address, info_req).await).await?;
        assert_eq!(status, 200, "info failed: {info}");
        assert_eq!(info["Size"], saved.len() as i64);
        assert_eq!(info["Version"], v2.to_string());

        let get_req = Request::builder()
            .method("GET")
            .uri(format!(
                "/api/office/wopi/files/{}/contents?access_token={ed_token}",
                seed.node
            ))
            .header("host", "mail.test")
            .header("x-request-id", "p02-two-user-get")
            .body(common::full(""))?;
        let get_resp = common::send(srv.address, get_req).await;
        assert_eq!(get_resp.status(), 200);
        check::header(
            get_resp.headers(),
            "x-wopi-itemversion",
            Some(&v2.to_string()),
        )?;
        let bytes = common::body_bytes(get_resp).await;
        assert_eq!(bytes, saved);

        srv.task.abort();
        let _ = srv.task.await;
        Ok::<_, BoxError>(())
    };
    let result = std::panic::AssertUnwindSafe(exercise).catch_unwind().await;
    if let Some(ed) = &editor {
        cleanup_extra_member(&c, seed.space, ed).await?;
    }
    office_fixture::cleanup(&c, &seed).await?;
    result.unwrap_or_else(|panic| std::panic::resume_unwind(panic))
}

#[tokio::test]
async fn put_file_replay_mismatch_rejected() -> Result<(), BoxError> {
    let _serial = office_fixture::SERIAL.lock().await;
    let Some(db) = Db::for_case("office-wopi") else {
        return Ok(());
    };
    let (c, seed) = office_fixture::seed(&db).await?;
    let exercise = async {
        let srv = start_handoff_server(&db, Bytes::from_static(b"0123456789")).await?;
        let first = Bytes::from_static(b"first bytes");
        let put1 = Request::builder()
            .method("POST")
            .uri(format!(
                "/api/office/wopi/files/{}/contents?access_token={}",
                seed.node, seed.token
            ))
            .header("host", "mail.test")
            .header("x-request-id", "p02-replay-1")
            .header("x-setjoin-operation-key", "p02-op-1")
            .body(common::full(first.clone()))?;
        let (status, body) = json_body(common::send(srv.address, put1).await).await?;
        assert_eq!(status, 200, "first put failed: {body}");
        let v2 = body["versionId"].as_i64().ok_or("v2 id")?;

        // Replaying with the same operation key and different bytes fails BZ326.
        // Note: stage_chunk commits a drive_upload_claims row before office_save_accept rejects.
        let put2 = Request::builder()
            .method("POST")
            .uri(format!(
                "/api/office/wopi/files/{}/contents?access_token={}",
                seed.node, seed.token
            ))
            .header("host", "mail.test")
            .header("x-request-id", "p02-replay-2")
            .header("x-setjoin-operation-key", "p02-op-1")
            .body(common::full(Bytes::from_static(b"second bytes")))?;
        let (status, body) = json_body(common::send(srv.address, put2).await).await?;
        assert_eq!(status, 409, "mismatched replay must return 409: {body}");
        assert_eq!(body["code"], "BZ326");

        let receipts: i64 = c
            .query_one(
                "SELECT count(*) FROM office_save_receipts WHERE file_node_id=$1",
                &[&seed.node],
            )
            .await?
            .get(0);
        assert_eq!(receipts, 1);
        let head: i64 = c
            .query_one(
                "SELECT head_version_id FROM drive_files WHERE node_id=$1",
                &[&seed.node],
            )
            .await?
            .get(0);
        assert_eq!(head, v2);

        let get_req = Request::builder()
            .method("GET")
            .uri(format!(
                "/api/office/wopi/files/{}/contents?access_token={}",
                seed.node, seed.token
            ))
            .header("host", "mail.test")
            .header("x-request-id", "p02-replay-get")
            .body(common::full(""))?;
        let bytes = common::body_bytes(common::send(srv.address, get_req).await).await;
        assert_eq!(bytes, first);

        srv.task.abort();
        let _ = srv.task.await;
        Ok::<_, BoxError>(())
    };
    let result = std::panic::AssertUnwindSafe(exercise).catch_unwind().await;
    office_fixture::cleanup(&c, &seed).await?;
    result.unwrap_or_else(|panic| std::panic::resume_unwind(panic))
}

#[tokio::test]
async fn put_file_stale_base_branches() -> Result<(), BoxError> {
    let _serial = office_fixture::SERIAL.lock().await;
    let Some(db) = Db::for_case("office-wopi") else {
        return Ok(());
    };
    let (c, seed) = office_fixture::seed(&db).await?;
    let exercise = async {
        // Advance head_version_id directly ahead of the cohort session's base_version_id.
        let other_bytes = b"other-head-bytes";
        let other_sha = digest(other_bytes);
        c.query_one(
            "SELECT drive_chunk_register($1,$2,$3,$4)",
            &[
                &seed.account.user,
                &seed.space,
                &other_sha,
                &(other_bytes.len() as i32),
            ],
        )
        .await?;
        let manifest = json!([{"sha256":other_sha,"size":other_bytes.len()}]).to_string();
        let raw: String = c
            .query_one(
                "SELECT drive_file_put_version($1,$2,$3,$4,'application/octet-stream',$5,$6::text::jsonb,'advance','test')::text",
                &[
                    &seed.account.user,
                    &seed.node,
                    &other_sha,
                    &(other_bytes.len() as i64),
                    &seed.version,
                    &manifest,
                ],
            )
            .await?
            .get(0);
        let advanced: Value = serde_json::from_str(&raw)?;
        let advanced_v = advanced["versionId"].as_i64().ok_or("advanced version")?;

        let srv = start_handoff_server(&db, Bytes::from_static(b"0123456789")).await?;
        let put_req = Request::builder()
            .method("POST")
            .uri(format!(
                "/api/office/wopi/files/{}/contents?access_token={}",
                seed.node, seed.token
            ))
            .header("host", "mail.test")
            .header("x-request-id", "p02-stale-put")
            .header("x-setjoin-operation-key", "p02-stale-op")
            .body(common::full(Bytes::from_static(b"stale cohort save")))?;
        let put_resp = common::send(srv.address, put_req).await;
        assert!(!put_resp.headers().contains_key("x-wopi-itemversion"));
        let (status, body) = json_body(put_resp).await?;
        assert_eq!(status, 409, "stale put must return a conflict: {body}");
        assert_eq!(body["conflict"], true);
        assert_eq!(body["responseClass"], "branched");
        let branch_id = body["branchId"].as_i64().ok_or("conflict branchId")?;

        let head: i64 = c
            .query_one(
                "SELECT head_version_id FROM drive_files WHERE node_id=$1",
                &[&seed.node],
            )
            .await?
            .get(0);
        assert_eq!(head, advanced_v, "stale save must preserve main head");

        let sess = c
            .query_one(
                "SELECT base_version_id, branch_id FROM office_editor_sessions WHERE space_id=$1",
                &[&seed.space],
            )
            .await?;
        assert_eq!(sess.get::<_, i64>(0), seed.version, "cohort base unchanged");
        assert!(
            sess.get::<_, Option<i64>>(1).is_none(),
            "cohort stays on main"
        );

        let b_status: String = c
            .query_one(
                "SELECT status FROM drive_file_branches WHERE id=$1 AND file_node_id=$2",
                &[&branch_id, &seed.node],
            )
            .await?
            .get(0);
        assert_eq!(b_status, "open", "conflict branch is open and readable");

        srv.task.abort();
        let _ = srv.task.await;
        Ok::<_, BoxError>(())
    };
    let result = std::panic::AssertUnwindSafe(exercise).catch_unwind().await;
    office_fixture::cleanup(&c, &seed).await?;
    result.unwrap_or_else(|panic| std::panic::resume_unwind(panic))
}

#[tokio::test]
async fn put_file_lock_mismatch_expired_and_post_unlock() -> Result<(), BoxError> {
    let _serial = office_fixture::SERIAL.lock().await;
    let Some(db) = Db::for_case("office-wopi") else {
        return Ok(());
    };
    let (c, seed) = office_fixture::seed(&db).await?;
    let exercise = async {
        let srv = start_handoff_server(&db, Bytes::from_static(b"0123456789")).await?;
        let lock_req = Request::builder()
            .method("POST")
            .uri(format!(
                "/api/office/wopi/files/{}?access_token={}",
                seed.node, seed.token
            ))
            .header("host", "mail.test")
            .header("x-request-id", "p02-lock")
            .header("x-wopi-override", "LOCK")
            .header("x-wopi-lock", "p02-lock-1")
            .body(common::full(""))?;
        assert_eq!(common::send(srv.address, lock_req).await.status(), 200);

        // Wrong lock -> 409 BZ325.
        let wrong_req = Request::builder()
            .method("POST")
            .uri(format!(
                "/api/office/wopi/files/{}/contents?access_token={}",
                seed.node, seed.token
            ))
            .header("host", "mail.test")
            .header("x-request-id", "p02-wrong-lock")
            .header("x-wopi-lock", "wrong-lock")
            .header("x-setjoin-operation-key", "p02-lock-op-1")
            .body(common::full(Bytes::from_static(b"blocked")))?;
        let (status, body) = json_body(common::send(srv.address, wrong_req).await).await?;
        assert_eq!(status, 409, "wrong lock: {body}");
        assert_eq!(body["code"], "BZ325");

        // Expired lock -> 409 BZ325 even with matching header.
        c.execute(
            "UPDATE office_wopi_locks SET expires_at=now()-interval '1 second' WHERE file_node_id=$1",
            &[&seed.node],
        )
        .await?;
        let exp_req = Request::builder()
            .method("POST")
            .uri(format!(
                "/api/office/wopi/files/{}/contents?access_token={}",
                seed.node, seed.token
            ))
            .header("host", "mail.test")
            .header("x-request-id", "p02-expired-lock")
            .header("x-wopi-lock", "p02-lock-1")
            .header("x-setjoin-operation-key", "p02-lock-op-2")
            .body(common::full(Bytes::from_static(b"blocked")))?;
        let (status, body) = json_body(common::send(srv.address, exp_req).await).await?;
        assert_eq!(status, 409, "expired lock: {body}");
        assert_eq!(body["code"], "BZ325");

        // Restore expiry, verify positive locked PutFile succeeds (200), then UNLOCK.
        c.execute(
            "UPDATE office_wopi_locks SET expires_at=now()+interval '10 minutes' WHERE file_node_id=$1",
            &[&seed.node],
        )
        .await?;
        let locked_ok_req = Request::builder()
            .method("POST")
            .uri(format!(
                "/api/office/wopi/files/{}/contents?access_token={}",
                seed.node, seed.token
            ))
            .header("host", "mail.test")
            .header("x-request-id", "p02-locked-ok")
            .header("x-wopi-lock", "p02-lock-1")
            .header("x-setjoin-operation-key", "p02-lock-op-ok")
            .body(common::full(Bytes::from_static(b"locked valid save")))?;
        let (status, body) = json_body(common::send(srv.address, locked_ok_req).await).await?;
        assert_eq!(status, 200, "matching locked put must succeed: {body}");
        assert_eq!(body["conflict"], false);
        let locked_v = body["versionId"].as_i64().ok_or("locked version")?;
        let unlock_req = Request::builder()
            .method("POST")
            .uri(format!(
                "/api/office/wopi/files/{}?access_token={}",
                seed.node, seed.token
            ))
            .header("host", "mail.test")
            .header("x-request-id", "p02-unlock")
            .header("x-wopi-override", "UNLOCK")
            .header("x-wopi-lock", "p02-lock-1")
            .body(common::full(""))?;
        assert_eq!(common::send(srv.address, unlock_req).await.status(), 200);

        let stale_req = Request::builder()
            .method("POST")
            .uri(format!(
                "/api/office/wopi/files/{}/contents?access_token={}",
                seed.node, seed.token
            ))
            .header("host", "mail.test")
            .header("x-request-id", "p02-post-unlock")
            .header("x-wopi-lock", "p02-lock-1")
            .header("x-setjoin-operation-key", "p02-lock-op-3")
            .body(common::full(Bytes::from_static(b"blocked")))?;
        let (status, body) = json_body(common::send(srv.address, stale_req).await).await?;
        assert_eq!(status, 409, "post-unlock lock: {body}");
        assert_eq!(body["code"], "BZ325");

        let head: i64 = c
            .query_one(
                "SELECT head_version_id FROM drive_files WHERE node_id=$1",
                &[&seed.node],
            )
            .await?
            .get(0);
        assert_eq!(head, locked_v);

        srv.task.abort();
        let _ = srv.task.await;
        Ok::<_, BoxError>(())
    };
    let result = std::panic::AssertUnwindSafe(exercise).catch_unwind().await;
    office_fixture::cleanup(&c, &seed).await?;
    result.unwrap_or_else(|panic| std::panic::resume_unwind(panic))
}

#[tokio::test]
async fn put_file_cross_cohort_lock_blocked() -> Result<(), BoxError> {
    let _serial = office_fixture::SERIAL.lock().await;
    let Some(db) = Db::for_case("office-wopi") else {
        return Ok(());
    };
    let (c, seed) = office_fixture::seed(&db).await?;
    let mut cohort_b_editor = None;
    let exercise = async {
        let ed = setjoin_conformance::fixture::account(&c, "p02-cohort-b").await?;
        c.query_one(
            "SELECT drive_member_grant($1,$2,$3,'editor')",
            &[&seed.account.user, &seed.space, &ed.user],
        )
        .await?;
        let b_token = format!("p02-cohort-b-token-{}", ed.user);
        let b_hash = setjoin_office::token_hash(&b_token);
        c.query_one(
            "SELECT office_launch_begin($1,$2,$3,'office1','b-dev','cohort-b',$4,3600)",
            &[&ed.user, &seed.node, &seed.version, &b_hash],
        )
        .await?;
        cohort_b_editor = Some(ed);

        let srv = start_handoff_server(&db, Bytes::from_static(b"0123456789")).await?;
        let lock_request = |token: &str, id: &str, operation: &str, value: &str| {
            Request::builder()
                .method("POST")
                .uri(format!(
                    "/api/office/wopi/files/{}?access_token={token}",
                    seed.node
                ))
                .header("host", "mail.test")
                .header("x-request-id", id)
                .header("x-wopi-override", operation)
                .header("x-wopi-lock", value)
                .body(common::full(""))
        };
        let a_lock = "p02-cohort-a-lock";
        let b_lock = "p02-cohort-b-lock";
        let lock_req = lock_request(&seed.token, "p02-ca-lock", "LOCK", a_lock)?;
        assert_eq!(common::send(srv.address, lock_req).await.status(), 200);

        // A lock string identifies a lock within a cohort. It grants no access to a peer.
        for (id, value) in [("p02-cb-lock", b_lock), ("p02-cb-same", a_lock)] {
            let req = lock_request(&b_token, id, "LOCK", value)?;
            let reply = common::send(srv.address, req).await;
            assert_eq!(reply.status(), 409);
            check::api_headers(
                reply.headers(),
                id,
                &[
                    ("x-wopi-lock", ""),
                    (
                        "x-wopi-lockfailurereason",
                        "The file is locked by another editor session",
                    ),
                ],
            )?;
            assert!(common::body_bytes(reply).await.is_empty());
        }

        // Independent cohort B cannot save while cohort A holds an active WOPI lock.
        let blocked_req = Request::builder()
            .method("POST")
            .uri(format!(
                "/api/office/wopi/files/{}/contents?access_token={b_token}",
                seed.node
            ))
            .header("host", "mail.test")
            .header("x-request-id", "p02-cb-blocked")
            .header("x-setjoin-operation-key", "p02-cb-op-1")
            .body(common::full(Bytes::from_static(b"cohort-b unlocked save")))?;
        let (status, body) = json_body(common::send(srv.address, blocked_req).await).await?;
        assert_eq!(status, 409, "cross-cohort save must fail 409: {body}");
        assert_eq!(body["code"], "BZ325");
        assert!(
            !body.to_string().contains("p02-cohort-a-lock"),
            "error payload must not leak opaque lock value"
        );
        let head: i64 = c
            .query_one(
                "SELECT head_version_id FROM drive_files WHERE node_id=$1",
                &[&seed.node],
            )
            .await?
            .get(0);
        assert_eq!(head, seed.version);

        // Once cohort A unlocks, cohort B saves cleanly and advances Size/Version.
        let unlock_req = lock_request(&seed.token, "p02-ca-unlock", "UNLOCK", a_lock)?;
        assert_eq!(common::send(srv.address, unlock_req).await.status(), 200);

        let saved = Bytes::from_static(b"cohort-b unlocked save");
        let save_request = |id: &str, bytes: Bytes| {
            Request::builder()
                .method("POST")
                .uri(format!(
                    "/api/office/wopi/files/{}/contents?access_token={b_token}",
                    seed.node
                ))
                .header("host", "mail.test")
                .header("x-request-id", id)
                .header("x-setjoin-operation-key", "p02-cb-op-2")
                .body(common::full(bytes))
        };
        let ok_req = save_request("p02-cb-ok", saved.clone())?;
        let (status, body) = json_body(common::send(srv.address, ok_req).await).await?;
        assert_eq!(status, 200, "cohort B save after unlock failed: {body}");
        assert_eq!(body["conflict"], false);
        let v2 = body["versionId"].as_i64().ok_or("cohort B version")?;
        let req = lock_request(&b_token, "p02-cb-acquire", "LOCK", b_lock)?;
        assert_eq!(common::send(srv.address, req).await.status(), 200);
        let expired = c
            .execute(
                "UPDATE office_wopi_locks SET expires_at=clock_timestamp()
                 WHERE space_id=$1 AND file_node_id=$2 AND opaque_lock_value=$3",
                &[&seed.space, &seed.node, &b_lock],
            )
            .await?;
        assert_eq!(expired, 1);
        let req = lock_request(&seed.token, "p02-ca-reacquire", "LOCK", a_lock)?;
        assert_eq!(common::send(srv.address, req).await.status(), 200);

        let retry = save_request("p02-cb-retry", saved)?;
        let (status, body) = json_body(common::send(srv.address, retry).await).await?;
        assert_eq!(status, 200, "receipt replay after lock handoff: {body}");
        assert_eq!(body["replayed"], true);
        assert_eq!(body["versionId"], v2);
        let changed = save_request("p02-cb-changed", Bytes::from_static(b"changed bytes"))?;
        let (status, body) = json_body(common::send(srv.address, changed).await).await?;
        assert_eq!(status, 409);
        assert_eq!(body["code"], "BZ326");
        let receipts: i64 = c
            .query_one(
                "SELECT count(*) FROM office_save_receipts WHERE space_id=$1 AND file_node_id=$2",
                &[&seed.space, &seed.node],
            )
            .await?
            .get(0);
        assert_eq!(receipts, 1);
        let head: i64 = c
            .query_one(
                "SELECT head_version_id FROM drive_files WHERE node_id=$1",
                &[&seed.node],
            )
            .await?
            .get(0);
        assert_eq!(head, v2);

        srv.task.abort();
        let _ = srv.task.await;
        Ok::<_, BoxError>(())
    };
    let result = std::panic::AssertUnwindSafe(exercise).catch_unwind().await;
    office_fixture::cleanup(&c, &seed).await?;
    if let Some(ed) = &cohort_b_editor {
        cleanup_extra_member(&c, seed.space, ed).await?;
    }
    result.unwrap_or_else(|panic| std::panic::resume_unwind(panic))
}

#[tokio::test]
async fn put_file_fenced_and_auth_rejections() -> Result<(), BoxError> {
    let _serial = office_fixture::SERIAL.lock().await;
    let Some(db) = Db::for_case("office-wopi") else {
        return Ok(());
    };
    let (c, seed) = office_fixture::seed(&db).await?;
    let mut member = None;
    let exercise = async {
        let srv = start_handoff_server(&db, Bytes::from_static(b"0123456789")).await?;

        // 1. Pre-request expired lease -> 404 BZ321.
        c.execute(
            "UPDATE office_editor_sessions SET lease_expires_at=now()-interval '1 minute' WHERE space_id=$1",
            &[&seed.space],
        )
        .await?;
        let req = Request::builder()
            .method("POST")
            .uri(format!(
                "/api/office/wopi/files/{}/contents?access_token={}",
                seed.node, seed.token
            ))
            .header("host", "mail.test")
            .header("x-request-id", "p02-exp-lease")
            .body(common::full(Bytes::from_static(b"blocked")))?;
        let (status, body) = json_body(common::send(srv.address, req).await).await?;
        assert_eq!(status, 404, "expired lease: {body}");
        assert_eq!(body["code"], "BZ321");
        c.execute(
            "UPDATE office_editor_sessions SET lease_expires_at=now()+interval '1 hour' WHERE space_id=$1",
            &[&seed.space],
        )
        .await?;

        // 2. Revoked launch -> 404 BZ321.
        c.execute(
            "UPDATE office_editor_launches SET revoked_at=now() WHERE space_id=$1",
            &[&seed.space],
        )
        .await?;
        let req = Request::builder()
            .method("POST")
            .uri(format!(
                "/api/office/wopi/files/{}/contents?access_token={}",
                seed.node, seed.token
            ))
            .header("host", "mail.test")
            .header("x-request-id", "p02-rev-launch")
            .body(common::full(Bytes::from_static(b"blocked")))?;
        let (status, body) = json_body(common::send(srv.address, req).await).await?;
        assert_eq!(status, 404, "revoked launch: {body}");
        assert_eq!(body["code"], "BZ321");
        c.execute(
            "UPDATE office_editor_launches SET revoked_at=NULL WHERE space_id=$1",
            &[&seed.space],
        )
        .await?;

        // 3. Viewer downgrade -> 403 "file is read-only", then revoked member -> 404 BZ321.
        let m = setjoin_conformance::fixture::account(&c, "p02-http-member").await?;
        c.query_one(
            "SELECT drive_member_grant($1,$2,$3,'editor')",
            &[&seed.account.user, &seed.space, &m.user],
        )
        .await?;
        let m_token = format!("p02-http-member-token-{}", m.user);
        let m_hash = setjoin_office::token_hash(&m_token);
        c.query_one(
            "SELECT office_launch_begin($1,$2,$3,'office1','m-dev','cohort1',$4,3600)",
            &[&m.user, &seed.node, &seed.version, &m_hash],
        )
        .await?;
        c.query_one(
            "SELECT drive_member_grant($1,$2,$3,'viewer')",
            &[&seed.account.user, &seed.space, &m.user],
        )
        .await?;
        member = Some(m);
        let req = Request::builder()
            .method("POST")
            .uri(format!(
                "/api/office/wopi/files/{}/contents?access_token={m_token}",
                seed.node
            ))
            .header("host", "mail.test")
            .header("x-request-id", "p02-viewer-put")
            .body(common::full(Bytes::from_static(b"blocked")))?;
        let (status, body) = json_body(common::send(srv.address, req).await).await?;
        assert_eq!(status, 403, "viewer downgrade: {body}");
        assert_eq!(body["detail"], "file is read-only");

        let m_user = member.as_ref().unwrap().user;
        c.query_one(
            "SELECT drive_member_revoke($1,$2,$3)",
            &[&seed.account.user, &seed.space, &m_user],
        )
        .await?;
        let req = Request::builder()
            .method("POST")
            .uri(format!(
                "/api/office/wopi/files/{}/contents?access_token={m_token}",
                seed.node
            ))
            .header("host", "mail.test")
            .header("x-request-id", "p02-rev-member")
            .body(common::full(Bytes::from_static(b"blocked")))?;
        let (status, body) = json_body(common::send(srv.address, req).await).await?;
        assert_eq!(status, 404, "revoked member: {body}");
        assert_eq!(body["code"], "BZ321");

        let head: i64 = c
            .query_one(
                "SELECT head_version_id FROM drive_files WHERE node_id=$1",
                &[&seed.node],
            )
            .await?
            .get(0);
        assert_eq!(head, seed.version);

        srv.task.abort();
        let _ = srv.task.await;
        Ok::<_, BoxError>(())
    };
    let result = std::panic::AssertUnwindSafe(exercise).catch_unwind().await;
    if let Some(m) = &member {
        cleanup_extra_member(&c, seed.space, m).await?;
    }
    office_fixture::cleanup(&c, &seed).await?;
    result.unwrap_or_else(|panic| std::panic::resume_unwind(panic))
}

// ARCH-046, P02. A same-file lock and a save must see each other's committed
// result, including when the two launches belong to different editor cohorts.
mod lock_races {
    use super::{checks, digest, json, office_fixture, BoxError, Db, FutureExt, Value};
    use office_fixture::Seed;
    use std::{future::Future, panic::AssertUnwindSafe, time::Duration};
    use tokio::time::{sleep, timeout};
    use tokio_postgres::{Client, Error, IsolationLevel, Transaction};

    #[derive(Clone, Copy, Debug)]
    enum Write {
        Lock,
        Save,
    }

    struct Editor {
        launch: String,
        session: String,
        hash: String,
        base: i64,
    }

    impl Editor {
        fn new(launch: &Value, hash: String, base: i64) -> Result<Self, BoxError> {
            Ok(Self {
                launch: launch["launchId"].as_str().ok_or("launch")?.to_owned(),
                session: launch["sessionId"].as_str().ok_or("session")?.to_owned(),
                hash,
                base,
            })
        }

        async fn write(&self, tx: &Transaction<'_>, op: Write) -> Result<Value, Error> {
            let row = match op {
                Write::Lock => tx.query_one(
                    "SELECT office_wopi_lock_apply($1::text::uuid,$2,'LOCK','same-value')::text",
                    &[&self.launch, &self.hash],
                ).await?,
                Write::Save => tx.query_one(
                    "SELECT office_save_accept($1::text::uuid,$2,'race-save',$3,$4,0,
                        'application/octet-stream','[]'::jsonb,NULL)::text",
                    &[&self.launch, &self.hash, &self.base, &digest(b"")],
                ).await?,
            };
            Ok(serde_json::from_str(row.get(0)).expect("WOPI JSON response"))
        }
    }

    async fn with_editors(
        exercise: impl AsyncFnOnce(&Db, &Client, &Seed, Editor, Editor) -> Result<(), BoxError>,
    ) -> Result<(), BoxError> {
        let _serial = office_fixture::SERIAL.lock().await;
        let Some(db) = Db::for_case("office-wopi") else {
            return Ok(());
        };
        let (owner, seed) = office_fixture::seed(&db).await?;
        let run = async {
            let hash = digest(format!("office-peer-{}", seed.account.user).as_bytes());
            let peer: String = owner
                .query_one(
                    "SELECT office_launch_begin($1,$2,$3,'office1','peer','peer',$4,3600)::text",
                    &[&seed.account.user, &seed.node, &seed.version, &hash],
                )
                .await?
                .try_get(0)?;
            let a = Editor::new(&seed.launch, digest(seed.token.as_bytes()), seed.version)?;
            let b = Editor::new(&serde_json::from_str(&peer)?, hash, seed.version)?;
            assert_ne!(a.session, b.session);
            exercise(&db, &owner, &seed, a, b).await
        };
        let result = AssertUnwindSafe(run).catch_unwind().await;
        office_fixture::cleanup(&owner, &seed).await?;
        let cleaned = office_fixture::snapshot(&owner, &seed).await?;
        for table in [
            "spaces", "sessions", "launches", "locks", "receipts", "versions",
        ] {
            assert!(
                checks::rows(&cleaned, table)?.is_empty(),
                "leftover {table}"
            );
        }
        result.unwrap_or_else(|panic| std::panic::resume_unwind(panic))
    }

    async fn begin(client: &mut Client) -> Result<(Transaction<'_>, i32), BoxError> {
        let tx = client
            .build_transaction()
            .isolation_level(IsolationLevel::ReadCommitted)
            .start()
            .await?;
        tx.batch_execute("SET LOCAL statement_timeout='20s'")
            .await?;
        let pid = tx
            .query_one(
                "SELECT pg_backend_pid() WHERE current_user='setjoin_app'",
                &[],
            )
            .await?
            .try_get(0)?;
        Ok((tx, pid))
    }

    async fn blocked(
        observer: &Client,
        waiter: i32,
        blocker: i32,
        mut request: impl Future<Output = Result<Value, Error>> + Unpin,
    ) -> Result<(), BoxError> {
        assert_ne!(waiter, blocker);
        let wait = async {
            loop {
                let waiting: bool = observer
                    .query_one(
                        "SELECT $2=ANY(pg_catalog.pg_blocking_pids($1))",
                        &[&waiter, &blocker],
                    )
                    .await?
                    .try_get(0)?;
                if waiting {
                    return Ok::<_, BoxError>(());
                }
                sleep(Duration::from_millis(10)).await;
            }
        };
        tokio::select! {
            early = &mut request => Err(format!("WOPI {waiter} finished before waiting on {blocker}: {early:?}").into()),
            proof = timeout(Duration::from_secs(5), wait) => proof?,
        }
    }

    fn refused(reply: Result<Value, Error>, code: &str) {
        let err = reply.expect_err("WOPI write must fail");
        assert_eq!(err.code().map(|c| c.code()), Some(code), "{err:?}");
    }

    fn accepted(state: &Value, writer: &Editor, reply: &Value) -> Result<i64, BoxError> {
        let version = reply["versionId"].as_i64().ok_or("save version")?;
        assert_ne!(version, writer.base);
        assert_eq!(reply["conflict"], false);
        assert_eq!(reply["replayed"], false);
        assert_eq!(checks::rows(state, "versions")?.len(), 2);
        assert_eq!(state["files"][0]["head_version_id"], version);
        assert_eq!(checks::rows(state, "receipts")?.len(), 1);
        let receipt = &state["receipts"][0];
        assert_eq!(receipt["session_id"], writer.session);
        assert_eq!(receipt["operation_key"], "race-save");
        assert_eq!(receipt["result_version_id"], version);
        assert_eq!(receipt["created_at"], state["versions"][1]["created_at"]);
        Ok(version)
    }

    #[tokio::test]
    async fn lock_waits_for_drive_save_commit_or_rollback() -> Result<(), BoxError> {
        for commit in [false, true] {
            with_editors(async |db, owner, seed, writer, peer| {
                let before = office_fixture::snapshot(owner, seed).await?;
                let mut gate = db.connect().await?;
                let mut a = db.connect_command().await?;
                let mut b = db.connect_command().await?;
                let hold = gate.transaction().await?;
                let gate_pid = hold
                    .query_one(
                        "SELECT pg_backend_pid() FROM drive_files f
                         JOIN drive_spaces s ON s.id=f.space_id
                         WHERE f.node_id=$1 AND f.space_id=$2 AND s.owner_user_id=$3
                         FOR UPDATE OF f",
                        &[&seed.node, &seed.space, &seed.account.user],
                    )
                    .await?
                    .try_get(0)?;
                let (saving, save_pid) = begin(&mut a).await?;
                let (locking, lock_pid) = begin(&mut b).await?;
                let (saved, start) = {
                    let lock = peer.write(&locking, Write::Lock);
                    tokio::pin!(lock);
                    let saved = {
                        let save = writer.write(&saving, Write::Save);
                        tokio::pin!(save);
                        blocked(owner, save_pid, gate_pid, save.as_mut()).await?;
                        blocked(owner, lock_pid, save_pid, lock.as_mut()).await?;
                        hold.rollback().await?;
                        save.await?
                    };
                    blocked(owner, lock_pid, save_pid, lock.as_mut()).await?;
                    assert_eq!(office_fixture::snapshot(owner, seed).await?, before);
                    let start = checks::clock(owner).await?;
                    if commit {
                        saving.commit().await?;
                    } else {
                        saving.rollback().await?;
                    }
                    assert_eq!(lock.await?, json!({"ok":true,"sessionId":peer.session}));
                    (saved, start)
                };
                locking.commit().await?;
                let window = checks::Window {
                    start,
                    end: checks::clock(owner).await?,
                };
                let after = office_fixture::snapshot(owner, seed).await?;
                assert_eq!(checks::rows(&after, "locks")?.len(), 1);
                assert_eq!(after["locks"][0]["session_id"], peer.session);
                let lock = &after["locks"][0];
                let stamp = window.time(lock, "updated_at")?;
                window.expires(lock, "expires_at", &stamp, 1800)?;
                let (retry, _) = begin(&mut a).await?;
                let replay = writer.write(&retry, Write::Save).await;
                if commit {
                    let version = accepted(&after, &writer, &saved)?;
                    assert_eq!(
                        replay?,
                        json!({
                            "versionId": version,
                            "branchId": null,
                            "conflict": false,
                            "replayed": true,
                        })
                    );
                    retry.commit().await?;
                } else {
                    refused(replay, "BZ325");
                    retry.rollback().await?;
                    let mut expected = before;
                    expected["locks"] = after["locks"].clone();
                    assert_eq!(after, expected);
                }
                assert_eq!(office_fixture::snapshot(owner, seed).await?, after);
                Ok(())
            })
            .await?;
        }
        Ok(())
    }

    #[tokio::test]
    async fn peer_lock_or_save_sees_lock_commit_or_rollback() -> Result<(), BoxError> {
        for op in [Write::Lock, Write::Save] {
            for commit in [false, true] {
                with_editors(async |db, owner, seed, first, peer| {
                    let mut expected = office_fixture::snapshot(owner, seed).await?;
                    let mut a = db.connect_command().await?;
                    let mut b = db.connect_command().await?;
                    let (holding, holder_pid) = begin(&mut a).await?;
                    let (waiting, waiter_pid) = begin(&mut b).await?;
                    assert_eq!(
                        first.write(&holding, Write::Lock).await?,
                        json!({"ok":true,"sessionId":first.session})
                    );
                    let reply = {
                        let request = peer.write(&waiting, op);
                        tokio::pin!(request);
                        blocked(owner, waiter_pid, holder_pid, request.as_mut()).await?;
                        if commit {
                            holding.commit().await?;
                        } else {
                            holding.rollback().await?;
                        }
                        request.await
                    };
                    match (op, commit) {
                        (Write::Save, true) => {
                            refused(reply, "BZ325");
                            waiting.rollback().await?;
                        }
                        (Write::Lock, true) => {
                            assert_eq!(
                                reply?,
                                json!({"ok":false,"conflict":true,"currentLock":""})
                            );
                            waiting.commit().await?;
                        }
                        (Write::Lock, false) => {
                            assert_eq!(reply?, json!({"ok":true,"sessionId":peer.session}));
                            waiting.commit().await?;
                        }
                        (Write::Save, false) => {
                            let reply = reply?;
                            waiting.commit().await?;
                            let after = office_fixture::snapshot(owner, seed).await?;
                            accepted(&after, &peer, &reply)?;
                            assert_eq!(after["locks"], json!([]));
                            return Ok(());
                        }
                    }
                    let after = office_fixture::snapshot(owner, seed).await?;
                    let winner = if commit { first } else { peer };
                    assert_eq!(checks::rows(&after, "locks")?.len(), 1);
                    assert_eq!(after["locks"][0]["session_id"], winner.session);
                    expected["locks"] = after["locks"].clone();
                    assert_eq!(after, expected);
                    Ok(())
                })
                .await?;
            }
        }
        Ok(())
    }

    #[tokio::test]
    async fn launch_expires_while_waiting_for_tree() -> Result<(), BoxError> {
        with_editors(async |db, owner, seed, first, peer| {
            let mut gate = db.connect().await?;
            let mut app = db.connect_command().await?;
            for (editor, op) in [(first, Write::Lock), (peer, Write::Save)] {
                let hold = gate.transaction().await?;
                let holder_pid = hold
                    .query_one(
                        "SELECT pg_backend_pid(), drive_tree_lock(id) FROM drive_spaces
                         WHERE id=$1 AND owner_user_id=$2",
                        &[&seed.space, &seed.account.user],
                    )
                    .await?
                    .try_get(0)?;
                let (waiting, waiter_pid) = begin(&mut app).await?;
                {
                    let request = editor.write(&waiting, op);
                    tokio::pin!(request);
                    blocked(owner, waiter_pid, holder_pid, request.as_mut()).await?;
                    let changed = hold
                        .execute(
                            "UPDATE office_editor_launches SET expires_at=clock_timestamp()
                             WHERE id=$1::text::uuid AND actor_user_id=$2 AND space_id=$3
                               AND file_node_id=$4 AND expires_at>clock_timestamp()",
                            &[&editor.launch, &seed.account.user, &seed.space, &seed.node],
                        )
                        .await?;
                    assert_eq!(changed, 1);
                    hold.commit().await?;
                    refused(request.await, "BZ321");
                }
                waiting.rollback().await?;
            }
            let after = office_fixture::snapshot(owner, seed).await?;
            assert_eq!(after["locks"], json!([]));
            assert_eq!(after["receipts"], json!([]));
            assert_eq!(after["files"][0]["head_version_id"], seed.version);
            Ok(())
        })
        .await
    }

    #[tokio::test]
    async fn unsupported_isolation_refuses_both_writes() -> Result<(), BoxError> {
        with_editors(async |db, owner, seed, editor, _| {
            let before = office_fixture::snapshot(owner, seed).await?;
            let mut app = db.connect_command().await?;
            for level in [
                IsolationLevel::ReadUncommitted,
                IsolationLevel::RepeatableRead,
                IsolationLevel::Serializable,
            ] {
                for op in [Write::Lock, Write::Save] {
                    let tx = app
                        .build_transaction()
                        .isolation_level(level)
                        .start()
                        .await?;
                    refused(editor.write(&tx, op).await, "25001");
                    tx.rollback().await?;
                }
            }
            assert_eq!(office_fixture::snapshot(owner, seed).await?, before);
            Ok(())
        })
        .await
    }
}
