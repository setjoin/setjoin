use super::{
    deadline, first_json, invalid_result, json, sql, user_envelope, CommandOutcome,
    StatementFailure, ToSql, TxFactory, UserPrincipal, Value,
};
use sha2::{Digest as _, Sha256};
use std::{collections::BTreeSet, future::Future};

const CHUNK: u64 = 4 << 20;

fn digest(v: &Value) -> Result<&str, StatementFailure> {
    v.as_str()
        .filter(|s| s.len() == 64 && s.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f')))
        .ok_or_else(invalid_result)
}

struct Chunk<'a> {
    scope: &'a str,
    sha: &'a str,
    size: usize,
}

fn chunks<'a>(value: &'a Value, scope: &str) -> Result<Vec<Chunk<'a>>, StatementFailure> {
    let size = value["size"].as_u64().ok_or_else(invalid_result)?;
    let items = value["manifest"].as_array().ok_or_else(invalid_result)?;
    if size.div_ceil(CHUNK) != items.len() as u64 {
        return Err(invalid_result());
    }
    items
        .iter()
        .enumerate()
        .map(|(i, item)| {
            let len = CHUNK.min(size - i as u64 * CHUNK);
            if item["size"].as_u64() != Some(len) {
                return Err(invalid_result());
            }
            Ok(Chunk {
                scope: item["scope"]
                    .as_str()
                    .filter(|s| *s == "g" || *s == scope)
                    .ok_or_else(invalid_result)?,
                sha: digest(&item["sha256"])?,
                size: len as usize,
            })
        })
        .collect()
}

/// Only a successful, explicitly non-GXP lookup can bypass retention.
#[derive(Debug, PartialEq, Eq)]
pub enum WormConfig {
    Ordinary,
    Governed(BTreeSet<(String, String)>),
}

fn decode_worm(value: &Value, version: i64) -> Result<WormConfig, StatementFailure> {
    if value["versionId"].as_i64() != Some(version) || version <= 0 {
        return Err(invalid_result());
    }
    match value["classification"].as_str() {
        Some("regular" | "secure") => return Ok(WormConfig::Ordinary),
        Some("gxp") => (),
        _ => return Err(invalid_result()),
    }
    let space = value["spaceId"]
        .as_i64()
        .filter(|v| *v > 0)
        .ok_or_else(invalid_result)?;
    let active = value["active"].as_bool().ok_or_else(invalid_result)?;
    let mut pending = BTreeSet::new();
    for (i, chunk) in chunks(value, &format!("s{space}"))?.into_iter().enumerate() {
        let item = &value["manifest"][i];
        let retained = item["retained"].as_bool().ok_or_else(invalid_result)?;
        if item["ordinal"].as_u64() != Some(i as u64) || (active && !retained) {
            return Err(invalid_result());
        }
        if item["pending"].as_bool().ok_or_else(invalid_result)? {
            pending.insert((chunk.scope.to_owned(), chunk.sha.to_owned()));
        }
    }
    Ok(WormConfig::Governed(pending))
}

pub async fn worm_config(
    factory: &TxFactory,
    user: &UserPrincipal,
    node: i64,
    version: i64,
) -> Result<WormConfig, StatementFailure> {
    let actor = user.user().get();
    let rows = factory
        .run_user_read_contract(user, &sql::WORM_CONFIG, &[&actor, &node, &version])
        .await?;
    decode_worm(&first_json(&rows)?, version)
}

/// Storage keys are constructed exclusively from the locked source manifest.
/// A conditional write must never replace an already-retained destination.
pub trait RestoreStore: Sync {
    fn read(
        &self,
        key: &str,
        size: usize,
    ) -> impl Future<Output = Result<Option<Vec<u8>>, StatementFailure>> + Send;
    fn create(
        &self,
        key: &str,
        bytes: &[u8],
    ) -> impl Future<Output = Result<(), StatementFailure>> + Send;
}

fn verified(bytes: &[u8], chunk: &Chunk<'_>) -> bool {
    bytes.len() == chunk.size && format!("{:x}", Sha256::digest(bytes)) == chunk.sha
}

async fn read_chunk(
    store: &impl RestoreStore,
    chunk: &Chunk<'_>,
) -> Result<Vec<u8>, StatementFailure> {
    let key = format!("drive/{}/{}", chunk.scope, chunk.sha);
    store
        .read(&key, chunk.size)
        .await?
        .filter(|bytes| verified(bytes, chunk))
        .ok_or_else(invalid_result)
}

// Validate the entire ordered file before creating even the first object.
// Bound memory to a chunk at a time, including files with repeated ordinals.
async fn verify_source(
    store: &impl RestoreStore,
    items: &[Chunk<'_>],
    sha: &str,
) -> Result<(), StatementFailure> {
    let mut file = Sha256::new();
    for chunk in items {
        file.update(read_chunk(store, chunk).await?);
    }
    if format!("{:x}", file.finalize()) != sha {
        return Err(invalid_result());
    }
    Ok(())
}

async fn materialize(
    store: &impl RestoreStore,
    dest: &str,
    items: &[Chunk<'_>],
    protection: &WormConfig,
) -> Result<(), StatementFailure> {
    let mut copied = BTreeSet::new();
    for chunk in items {
        if chunk.scope == dest || !copied.insert(chunk.sha) {
            continue;
        }
        let key = format!("drive/{dest}/{}", chunk.sha);
        let bytes = match store.read(&key, chunk.size).await? {
            Some(existing) => existing,
            None => {
                // A replacement object cannot inherit an older object's
                // receipt. Require a durable pending lock before creating
                // any missing GXP destination.
                if let WormConfig::Governed(pending) = protection {
                    if !pending.contains(&(dest.to_owned(), chunk.sha.to_owned())) {
                        return Err(invalid_result());
                    }
                }
                let bytes = read_chunk(store, chunk).await?;
                store.create(&key, &bytes).await?;
                store
                    .read(&key, chunk.size)
                    .await?
                    .ok_or_else(invalid_result)?
            }
        };
        if !verified(&bytes, chunk) {
            return Err(invalid_result());
        }
    }
    Ok(())
}

pub async fn restore_version(
    factory: &TxFactory,
    user: &UserPrincipal,
    node: i64,
    body: &Value,
    operation: [u8; 16],
    store: &impl RestoreStore,
) -> CommandOutcome<Value, StatementFailure> {
    let actor = user.user().get();
    let payload = body.to_string();
    let env = user_envelope(
        user.user(),
        user.generation(),
        operation,
        payload.as_bytes(),
    );
    factory
        .run_user_effect_write(user, &env, deadline(), async move |tx| {
            restore_locked(tx, actor, node, body, &payload, store).await
        })
        .await
}

fn restore_parts(mut prepared: Value) -> Result<(Value, Option<Value>), StatementFailure> {
    let fields = prepared.as_object_mut().ok_or_else(invalid_result)?;
    let saved = fields.remove("saved").unwrap_or(Value::Null);
    let source = fields.remove("source");
    if (saved.is_null() && source.is_none())
        || (!saved.is_null() && !saved.is_object())
        || source.as_ref().is_some_and(|value| !value.is_object())
    {
        return Err(invalid_result());
    }
    Ok((saved, source))
}

async fn restore_locked(
    tx: &mut setjoin_pg::UserTx<setjoin_pg::ReadWrite>,
    actor: i64,
    node: i64,
    body: &Value,
    payload: &str,
    store: &impl RestoreStore,
) -> Result<Value, StatementFailure> {
    let args: &[&(dyn ToSql + Sync)] = &[&actor, &node, &payload];
    let prepared = first_json(&tx.query_contract(&sql::RESTORE_PREPARE, args).await?)?;
    let (mut saved, source) = restore_parts(prepared)?;
    if let Some(mut source) = source {
        let space = source["spaceId"]
            .as_i64()
            .filter(|s| *s > 0)
            .ok_or_else(invalid_result)?;
        let epoch = source["epoch"]
            .as_i64()
            .filter(|e| *e >= 0)
            .ok_or_else(invalid_result)?;
        let version = body["sourceVersionId"]
            .as_i64()
            .ok_or_else(invalid_result)?;
        let dest = format!("s{space}");
        if source["scope"] != dest
            || source["sourceVersionId"] != version
            || source["nodeId"] != node
            || !matches!(source["classification"].as_str(), Some("secure" | "gxp"))
        {
            return Err(invalid_result());
        }
        let items = chunks(&source, &dest)?;
        let registrations: BTreeSet<_> = items
            .iter()
            .filter(|c| c.scope == "g")
            .map(|c| (c.sha, c.size as i32))
            .collect();
        if registrations.is_empty() {
            return Err(invalid_result());
        }
        verify_source(store, &items, digest(&source["sha256"])?).await?;
        if saved.is_null() {
            // The failed proof subtransaction rolled back any untrash.
            // Restore within this effect transaction before ACL registration.
            if source["trashed"] == true {
                tx.query_contract(&sql::RESTORE_NODE, &[&actor, &node])
                    .await?;
            }
            for (sha, size) in registrations {
                match source["aclMode"].as_str() {
                    Some("acl") => {
                        let rows = tx
                            .query_contract(
                                &sql::CHUNK_REGISTER_BOUND,
                                &[&actor, &space, &node, &epoch, &sha, &size],
                            )
                            .await?;
                        if !matches!(rows.as_slice(),[row] if row.try_get::<_,&str>(0).ok()==Some(dest.as_str()))
                        {
                            return Err(invalid_result());
                        }
                    }
                    Some("legacy" | "shadow") => {
                        let rows = tx
                            .query_contract(&sql::CHUNK_UPLOAD_REQUIRE, &[&actor, &space])
                            .await?;
                        if !matches!(rows.as_slice(),[row] if row.try_get::<_,&str>(0).ok()==Some(dest.as_str()))
                        {
                            return Err(invalid_result());
                        }
                        tx.query_contract(&sql::CHUNK_REGISTER, &[&actor, &space, &sha, &size])
                            .await?;
                    }
                    _ => return Err(invalid_result()),
                }
            }
            saved = first_json(&tx.query_contract(&sql::RESTORE_VERSION, args).await?)?;
        }
        if saved["_result"]["replayed"] != false {
            return Err(invalid_result());
        }
        // SQL has accepted the save, but none of it is visible until the
        // destination and the final live authorization both check out.
        let protection = if source["classification"] == "gxp" {
            let accepted = saved["_result"]["versionId"]
                .as_i64()
                .ok_or_else(invalid_result)?;
            let rows = tx
                .query_contract(&sql::WORM_CONFIG, &[&actor, &node, &accepted])
                .await?;
            let state = decode_worm(&first_json(&rows)?, accepted)?;
            if matches!(state, WormConfig::Ordinary) {
                return Err(invalid_result());
            }
            state
        } else {
            WormConfig::Ordinary
        };
        materialize(store, &dest, &items, &protection).await?;
        source["trashed"] = json!(false);
        let current = first_json(
            &tx.query_contract(&sql::RESTORE_SOURCE, &[&actor, &node, &version])
                .await?,
        )?;
        if current != source {
            return Err(invalid_result());
        }
    }
    if saved["_result"]["versionId"]
        .as_i64()
        .is_none_or(|id| id <= 0)
    {
        return Err(invalid_result());
    }
    Ok(saved["_result"].take())
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::{collections::BTreeMap, sync::Mutex};

    #[derive(Default)]
    struct Objects {
        data: Mutex<BTreeMap<String, Vec<u8>>>,
        stall: bool,
        corrupt_put: bool,
    }

    impl RestoreStore for Objects {
        async fn read(&self, key: &str, _: usize) -> Result<Option<Vec<u8>>, StatementFailure> {
            if self.stall {
                std::future::pending::<()>().await;
            }
            Ok(self.data.lock().unwrap().get(key).cloned())
        }

        async fn create(&self, key: &str, bytes: &[u8]) -> Result<(), StatementFailure> {
            let value = if self.corrupt_put {
                vec![]
            } else {
                bytes.to_vec()
            };
            assert!(self
                .data
                .lock()
                .unwrap()
                .insert(key.to_owned(), value)
                .is_none());
            Ok(())
        }
    }

    #[test]
    fn restore_preparation_requires_an_object_with_a_receipt_or_source() {
        for invalid in [
            Value::Null,
            json!(false),
            json!(1),
            json!("error"),
            json!([]),
            json!({}),
            json!({"saved": null}),
            json!({"saved": false}),
            json!({"source": null}),
            json!({"source": []}),
        ] {
            assert!(restore_parts(invalid).is_err());
        }
        let saved = json!({"_result": {"versionId": 9}});
        let source = json!({"sourceVersionId": 7});
        assert_eq!(
            restore_parts(json!({"saved": saved})),
            Ok((saved.clone(), None))
        );
        for transfer in [
            json!({"source": source}),
            json!({"saved": null, "source": source}),
        ] {
            assert_eq!(
                restore_parts(transfer),
                Ok((Value::Null, Some(source.clone())))
            );
        }
        assert_eq!(
            restore_parts(json!({"saved": saved, "source": source})),
            Ok((saved, Some(source)))
        );
    }

    #[test]
    fn worm_lookup_must_identify_the_saved_version_and_every_chunk() {
        let sha = "a".repeat(64);
        let mut value = json!({"versionId":9,"classification":"regular"});
        assert_eq!(decode_worm(&value, 9).unwrap(), WormConfig::Ordinary);
        assert!(decode_worm(&value, 10).is_err());
        assert!(decode_worm(&Value::Null, 9).is_err());
        value["classification"] = json!("unknown");
        assert!(decode_worm(&value, 9).is_err());
        let chunk = json!({"scope":"g","sha256":sha,"size":CHUNK,"ordinal":0,"retained":true,"pending":true});
        let mut governed = json!({"versionId":9,"classification":"gxp","spaceId":1,
            "size":CHUNK*2,"active":true,"manifest":[chunk,chunk]});
        assert!(decode_worm(&governed, 9).is_err());
        governed["manifest"][1]["ordinal"] = json!(1);
        assert_eq!(
            decode_worm(&governed, 9).unwrap(),
            WormConfig::Governed(BTreeSet::from([("g".into(), sha.clone())]))
        );
        governed["manifest"][1]["scope"] = json!("s1");
        assert_eq!(
            decode_worm(&governed, 9).unwrap(),
            WormConfig::Governed(BTreeSet::from([
                ("g".into(), sha.clone()),
                ("s1".into(), sha)
            ]))
        );
        for (field, bad) in [
            ("scope", json!("s2")),
            ("sha256", json!("../outside")),
            ("size", json!(1)),
            ("pending", Value::Null),
            ("retained", json!(false)),
        ] {
            let mut broken = governed.clone();
            broken["manifest"][1][field] = bad;
            assert!(decode_worm(&broken, 9).is_err(), "{field}");
        }
    }

    #[tokio::test]
    async fn upgraded_content_is_verified_and_existing_destination_never_replaced() {
        let bytes = b"retained content";
        let sha = format!("{:x}", Sha256::digest(bytes));
        let source = format!("drive/g/{sha}");
        let dest = format!("drive/s8/{sha}");
        let plan =
            json!({"size":bytes.len(),"manifest":[{"scope":"g","sha256":sha,"size":bytes.len()}]});
        let items = chunks(&plan, "s8").unwrap();
        let mut store = Objects::default();
        assert!(verify_source(&store, &items, &sha).await.is_err());
        for bad in [
            b"short".to_vec(),
            vec![0; bytes.len()],
            vec![0; bytes.len() + 1],
        ] {
            store.data.lock().unwrap().insert(source.clone(), bad);
            assert!(verify_source(&store, &items, &sha).await.is_err());
        }
        store
            .data
            .lock()
            .unwrap()
            .insert(source.clone(), bytes.to_vec());
        assert!(verify_source(&store, &items, &"0".repeat(64))
            .await
            .is_err());
        assert_eq!(store.data.lock().unwrap().len(), 1);
        verify_source(&store, &items, &sha).await.unwrap();
        let settled = WormConfig::Governed(BTreeSet::new());
        assert!(materialize(&store, "s8", &items, &settled).await.is_err());
        assert!(!store.data.lock().unwrap().contains_key(&dest));
        let pending = WormConfig::Governed(BTreeSet::from([("s8".into(), sha.clone())]));
        materialize(&store, "s8", &items, &pending).await.unwrap();
        materialize(&store, "s8", &items, &settled).await.unwrap();
        assert_eq!(store.data.lock().unwrap()[&dest], bytes);
        store
            .data
            .lock()
            .unwrap()
            .insert(dest.clone(), b"foreign".to_vec());
        assert!(materialize(&store, "s8", &items, &pending).await.is_err());
        assert_eq!(store.data.lock().unwrap()[&dest], b"foreign");
        store.data.lock().unwrap().remove(&dest);
        store.corrupt_put = true;
        assert!(materialize(&store, "s8", &items, &WormConfig::Ordinary)
            .await
            .is_err());
        assert_eq!(store.data.lock().unwrap()[&source], bytes);
    }

    #[tokio::test]
    async fn cancelled_restore_does_not_write_or_reclassify_source() {
        let store = Objects {
            stall: true,
            ..Objects::default()
        };
        let sha = format!("{:x}", Sha256::digest(b"x"));
        let items = [Chunk {
            scope: "g",
            sha: &sha,
            size: 1,
        }];
        store
            .data
            .lock()
            .unwrap()
            .insert(format!("drive/g/{sha}"), b"x".to_vec());
        tokio::select! {
            biased;
            _ = verify_source(&store,&items,&sha) => panic!("blocked read completed"),
            _ = std::future::ready(()) => (),
        }
        assert_eq!(
            *store.data.lock().unwrap(),
            BTreeMap::from([(format!("drive/g/{sha}"), b"x".to_vec())])
        );
    }
}
