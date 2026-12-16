//! Independent consumer of the stored Go/Rust artifact wire format.
//! Opens AEADs with ring and checks the public binding, bytes and SQL metadata.
use super::{common, BoxError, Fx};
use base64::{engine::general_purpose::STANDARD_NO_PAD, Engine};
use ring::{aead, hkdf};
use serde_json::{json, Value};
use sha2::{Digest, Sha256};
fn hash(b: &[u8]) -> String {
    format!("{:x}", Sha256::digest(b))
}
fn hex(b: &[u8]) -> String {
    b.iter().map(|b| format!("{b:02x}")).collect()
}
struct Len(usize);
impl hkdf::KeyType for Len {
    fn len(&self) -> usize {
        self.0
    }
}
fn derive(secret: &[u8], salt: &[u8], len: usize) -> Result<Vec<u8>, BoxError> {
    let prk = hkdf::Salt::new(hkdf::HKDF_SHA256, salt).extract(secret);
    let okm = prk.expand(&[], Len(len)).map_err(|_| "HKDF")?;
    let mut out = vec![0; len];
    okm.fill(&mut out).map_err(|_| "HKDF")?;
    Ok(out)
}
fn open(frame: &[u8], key: &[u8], aad: &[u8]) -> Result<Vec<u8>, BoxError> {
    if frame.len() < 41
        || &frame[..4] != b"EK01"
        || frame[9..13] != [0, 0, 0, 12]
        || u32::from_be_bytes(frame[5..9].try_into()?) as usize != key.len()
    {
        return Err("bad EK01 header".into());
    }
    if frame[4] == 1 {
        use aes_gcm::aead::{Aead, KeyInit, Payload};
        type Sm4Gcm = aes_gcm::AesGcm<sm4::Sm4, aes_gcm::aead::consts::U12>;
        let cipher = Sm4Gcm::new_from_slice(key).map_err(|_| "SM4 key")?;
        return cipher
            .decrypt(
                (&frame[13..25]).into(),
                Payload {
                    msg: &frame[25..],
                    aad,
                },
            )
            .map_err(|_| "SM4 AEAD authentication".into());
    }
    if frame[4] != 0 {
        return Err("unknown AEAD algorithm".into());
    }
    let nonce: [u8; 12] = frame[13..25].try_into()?;
    let mut payload = frame[25..].to_vec();
    let key = aead::UnboundKey::new(&aead::AES_256_GCM, key).map_err(|_| "AES key")?;
    Ok(aead::LessSafeKey::new(key)
        .open_in_place(
            aead::Nonce::assume_unique_for_key(nonce),
            aead::Aad::from(aad),
            &mut payload,
        )
        .map_err(|_| "AEAD authentication")?
        .to_vec())
}
async fn inspect(fx: &Fx, row: &Value, put: &Value) -> Result<Vec<u8>, BoxError> {
    let key = row["object_key"].as_str().ok_or("object key")?.to_owned();
    let run = row["run_id"].as_i64().ok_or("artifact run")?;
    let (domain, project) = if run == fx.ra {
        (fx.a.domain, fx.pa)
    } else if run == fx.rb {
        (fx.b.domain, fx.pb)
    } else {
        return Err("foreign artifact run".into());
    };
    validate_key(fx, &key, row["kind"] == "receipt")?;
    let address = fx.storage.lock().unwrap().ok_or("fake storage missing")?;
    let response = common::send(
        address,
        hyper::Request::get(format!("/mailblobs/{key}")).body(common::full(""))?,
    )
    .await;
    if response.status() != 200 {
        return Err("committed artifact has no object".into());
    }
    let bytes = common::body_bytes(response).await;
    if put["body_sha256"] != hash(&bytes) || put["body_len"] != bytes.len() {
        return Err("stored artifact differs from PUT bytes".into());
    }
    let envelope: Value = serde_json::from_slice(&bytes)?;
    if envelope["schemaVersion"] != "setjoin.exchange.artifact-envelope/v1"
        || envelope["profile"] != fx.profile
    {
        return Err("wrong envelope schema/profile".into());
    }
    let binding = &envelope["binding"];
    let kind = if row["kind"] == "bundle" {
        "exchange-assessment-bundle"
    } else {
        "exchange-assessment-receipt"
    };
    let expected = json!({"installationId":fx.installation,"tenantId":domain,"projectId":project,"kind":kind,"plainSha256":row["sha256"]});
    if *binding != expected {
        return Err("artifact binding mismatch".into());
    }
    let aad = format!(
        "{{\"installationId\":{},\"tenantId\":{},\"projectId\":{},\"kind\":{},\"plainSha256\":{}}}",
        binding["installationId"], domain, project, binding["kind"], binding["plainSha256"]
    );
    let wrapped = STANDARD_NO_PAD.decode(envelope["wrappedDek"].as_str().ok_or("wrapped key")?)?;
    let ciphertext =
        STANDARD_NO_PAD.decode(envelope["ciphertext"].as_str().ok_or("ciphertext")?)?;
    let wrapping = derive(
        "22".repeat(32).as_bytes(),
        b"exchange-assessment-artifact-dek/v1",
        if fx.profile == "smx" { 16 } else { 32 },
    )?;
    let column = derive(
        &wrapping,
        b"mailserver-db-encryption-v1",
        if fx.profile == "smx" { 16 } else { 32 },
    )?;
    let dek = open(&wrapped, &column, aad.as_bytes())?;
    let plain = open(&ciphertext, &dek, aad.as_bytes())?;
    if hash(&plain) != row["sha256"]
        || hash(aad.as_bytes()) != row["aad_sha256"]
        || ciphertext.len() as i64 != row["ciphertext_size"]
        || row["nonce"] != format!("\\x{}", hex(&ciphertext[13..25]))
        || row["wrapped_dek"] != format!("\\x{}", hex(&wrapped))
    {
        return Err("artifact metadata does not describe object bytes".into());
    }
    if row["kind"] == "bundle" && plain != super::plan::BUNDLE.as_bytes() {
        return Err("wrong bundle plaintext".into());
    }
    if row["kind"] == "receipt" {
        let v: Value = serde_json::from_slice(&plain)?;
        verify_receipt(fx, &v)?;
        let canonical = format!(
            "{{\"claims\":{},\"algorithm\":\"ed25519\",\"signature\":{}}}",
            receipt_bytes(&v["claims"], false)?,
            v["signature"]
        );
        if plain != canonical.as_bytes() {
            return Err("noncanonical receipt bytes".into());
        }
    }
    Ok(plain)
}

fn validate_key(fx: &Fx, key: &str, receipt: bool) -> Result<(), BoxError> {
    let prefix = format!(
        "exchange-assessment/{}/{}/{}/{}",
        fx.a.domain,
        fx.pa,
        fx.ra,
        if receipt { "receipts/" } else { "" }
    );
    let uuid = key
        .strip_prefix(&prefix)
        .and_then(|s| s.strip_suffix(".sjae"))
        .ok_or("artifact namespace")?;
    if uuid.len() != 36
        || uuid.as_bytes()[14] != b'4'
        || !matches!(uuid.as_bytes()[19], b'8' | b'9' | b'a' | b'b')
        || uuid.bytes().enumerate().any(|(n, b)| {
            if matches!(n, 8 | 13 | 18 | 23) {
                b != b'-'
            } else {
                !(b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
            }
        })
    {
        return Err("object UUID is not v4".into());
    }
    Ok(())
}

// Canonicalize independently from the producer's struct serialization.
pub(super) fn receipt_bytes(c: &Value, blank: bool) -> Result<String, BoxError> {
    let mut fields = Vec::new();
    for k in [
        "schemaVersion",
        "receiptId",
        "kind",
        "subjectSha256",
        "installationId",
        "tenantId",
        "projectId",
        "keyId",
        "issuedAt",
        "disposition",
    ] {
        if c.get(k).is_none() {
            return Err("missing receipt claim".into());
        }
        fields.push(format!(
            "\"{k}\":{}",
            if k == "receiptId" && blank {
                "\"\"".into()
            } else {
                c[k].to_string()
            }
        ));
    }
    Ok(format!("{{{}}}", fields.join(",")))
}
fn verify_receipt(fx: &Fx, v: &Value) -> Result<Vec<u8>, BoxError> {
    use base64::engine::general_purpose::URL_SAFE_NO_PAD;
    use ring::signature::{Ed25519KeyPair, KeyPair, UnparsedPublicKey, ED25519};
    let c = &v["claims"];
    let key = Ed25519KeyPair::from_seed_unchecked(&[0x22; 32]).map_err(|_| "test Ed25519")?;
    let signature = URL_SAFE_NO_PAD.decode(v["signature"].as_str().ok_or("signature")?)?;
    UnparsedPublicKey::new(&ED25519, key.public_key())
        .verify(receipt_bytes(c, false)?.as_bytes(), &signature)
        .map_err(|_| "receipt signature mismatch")?;
    if c["receiptId"] != hash(receipt_bytes(c, true)?.as_bytes())
        || c["schemaVersion"] != "setjoin.exchange.receipt/v1"
        || c["kind"] != "publication"
        || c["subjectSha256"] != fx.pub_digest
        || c["installationId"] != fx.installation
        || c["tenantId"] != fx.a.domain
        || c["projectId"] != fx.pa
        || c["keyId"] != "blobs1-test-continuity"
        || c["disposition"] != "published_evidence_snapshot"
        || v["algorithm"] != "ed25519"
    {
        return Err("receipt claims mismatch".into());
    }
    let time = c["issuedAt"].as_str().ok_or("issuedAt")?;
    let parsed: jiff::Timestamp = time.parse()?;
    if parsed.as_second() == 0
        || (jiff::Timestamp::now().duration_since(parsed))
            .as_secs()
            .abs()
            > 120
    {
        return Err("receipt issuance time".into());
    }
    Ok(signature)
}
fn inspect_receipt_row(fx: &Fx, row: &Value) -> Result<(), BoxError> {
    let sig = verify_receipt(fx, &row["receipt"])?;
    if row["signature_algorithm"] != "ed25519"
        || row["signing_key_id"] != "blobs1-test-continuity"
        || row["signature"] != format!("\\x{}", hex(&sig))
        || row["subject_digest"] != fx.pub_digest
    {
        return Err("stored receipt signature metadata".into());
    }
    Ok(())
}

// Only committed uploads survive. A reducer rollback has to delete precisely
// the object just sent. A denied write must not cause a compensating deletion.
pub fn storage(
    fx: &Fx,
    store: &super::fake_s3::DriveS3,
    action: &str,
    kind: &str,
    e: &super::state::Effects,
) -> Result<Option<Value>, BoxError> {
    use setjoin_conformance::check;
    let log = store.take_log();
    let publication = action == "publish";
    let commits = matches!(kind, "success" | "smx" | "hybrid");
    let rollback = matches!(
        (action, kind),
        (
            "publish",
            "bad-state" | "missing-snapshot" | "stale-cell" | "unassessed"
        ) | ("bundle", "bad-state" | "stale-generation")
    );
    if !commits && !rollback && kind != "put-denied" {
        check::same("no storage calls", &json!([]), &json!(log))?;
        let keys = e.expected["artifacts"]
            .as_array()
            .ok_or("artifacts")?
            .iter()
            .map(|r| r["object_key"].clone())
            .collect::<Vec<_>>();
        check::same("unchanged storage", &json!(keys), &json!(store.keys()))?;
        return Ok(None);
    }
    let put = log.first().ok_or("missing artifact PUT")?;
    let path = put["path"].as_str().ok_or("artifact path")?;
    let key = path
        .strip_prefix("/mailblobs/")
        .ok_or("wrong artifact bucket")?;
    validate_key(fx, key, publication)?;
    if put["body_len"].as_u64().is_none_or(|n| n == 0)
        || put["body_sha256"]
            .as_str()
            .is_none_or(|s| s.len() != 64 || !s.bytes().all(|b| b.is_ascii_hexdigit()))
    {
        return Err("empty or missing artifact payload".into());
    }
    let mut calls = vec![
        json!({"method":"PUT","path":path,"content_type":"application/vnd.setjoin.exchange-artifact+json",
        "body_sha256":put["body_sha256"],"body_len":put["body_len"]}),
    ];
    if rollback {
        calls.push(json!({"method":"DELETE","path":path}));
    }
    check::same("Exchange object operations", &json!(calls), &json!(log))?;
    let keys = if commits { vec![key] } else { vec![] };
    check::same(
        "Exchange retained artifacts",
        &json!(keys),
        &json!(store.keys()),
    )?;
    Ok(Some(put.clone()))
}

pub async fn committed(
    fx: &Fx,
    e: &mut super::state::Effects,
    action: &str,
    kind: &str,
    put: Option<&Value>,
) -> Result<(u16, Value), BoxError> {
    use setjoin_conformance::check;
    if kind == "repeat" {
        let mut result = if action == "publish" {
            check::row_mut(&mut e.expected["publications"], "run_id", &json!(fx.ra))?.clone()
        } else {
            let mut row =
                check::row_mut(&mut e.expected["artifacts"], "run_id", &json!(fx.ra))?.clone();
            row["runGeneration"] = json!(2);
            row
        };
        result["replayed"] = json!(true);
        return Ok((200, result));
    }
    if !matches!(kind, "success" | "hybrid" | "smx") {
        return Err(format!("unexpected storage outcome {action}/{kind}").into());
    }
    let put = put.ok_or("missing object upload")?;
    let key = put["path"]
        .as_str()
        .and_then(|s| s.strip_prefix("/mailblobs/"))
        .ok_or("missing storage key")?;
    let (id, stored) = e.inserted("artifacts")?;
    let publication = action == "publish";
    if stored["kind"] != if publication { "receipt" } else { "bundle" }
        || stored["run_id"] != fx.ra
        || stored["object_key"] != key
    {
        return Err("artifact stored against the wrong resource".into());
    }
    // The independent envelope reader binds the random metadata to the
    // transmitted bytes and verifies the actual plaintext and receipt.
    let plaintext = inspect(fx, stored, put).await?;
    let sha = hash(&plaintext);
    let mut artifact = json!({"id":id,"run_id":fx.ra,"kind":if publication{"receipt"}else{"bundle"},
        "object_key":key,"sha256":sha,"crypto_profile":fx.profile,"key_id":"db-encryption-key:v1",
        "disposition":"active","created_at":e.time.check(&stored["created_at"])?,"deleted_at":null,
        "ciphertext_size":stored["ciphertext_size"],"nonce":stored["nonce"],"wrapped_dek":stored["wrapped_dek"],
        "aad_sha256":stored["aad_sha256"],"retention_until":null});
    e.add("artifacts", &artifact)?;
    if !publication {
        e.advance_run(fx, "validating")?;
        e.audit_write(fx.a.user,"artifact.commit","artifact",id,&json!({"sha256":sha,"cryptoProfile":fx.profile,"objectKeyDigest":hash(key.as_bytes())}),None);
        e.changed
            .push(json!({"runId":fx.ra,"artifactId":id,"state":"validating"}));
        artifact["runGeneration"] = json!(2);
        return Ok((201, artifact));
    }
    let receipt: Value = serde_json::from_slice(&plaintext)?;
    let (receipt_id, row) = e.inserted("receipts")?;
    inspect_receipt_row(fx, row)?;
    let receipt_row = json!({"id":receipt_id,"run_id":fx.ra,"kind":"publication","subject_digest":fx.pub_digest,
        "receipt":receipt,"signature_algorithm":"ed25519","signing_key_id":"blobs1-test-continuity",
        "signature":row["signature"],"created_by":fx.a.user,"created_at":artifact["created_at"]});
    e.add("receipts", &receipt_row)?;
    let (publication_id, _) = e.inserted("publications")?;
    let mut publication = json!({"id":publication_id,"run_id":fx.ra,"projection_digest":fx.pub_digest,
        "receipt_artifact_id":id,"published_by":fx.a.user,"published_at":artifact["created_at"],"revoked_at":null});
    e.add("publications", &publication)?;
    e.audit_write(
        fx.a.user,
        "publish",
        "run",
        fx.ra,
        &json!({"projectionDigest":fx.pub_digest,"receiptArtifactId":id}),
        None,
    );
    e.events
        .push(json!({"event":"publication.created","runId":fx.ra}));
    publication["receiptArtifactId"] = json!(id);
    Ok((201, publication))
}
