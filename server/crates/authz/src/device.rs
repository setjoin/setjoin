//! Frozen shared/device proof verification. HMAC, hashes and EK01 use the
//! maintained RustCrypto/ring-backed foundation; no primitive is implemented here.
use crate::runtime::Proof;
use hmac::{Hmac, Mac};
use setjoin_config_secret::{open_column, seal_column, CryptoProfile};
use setjoin_contracts::{
    command::CommandEnvelope,
    ids::{Digest, Generation, OperationId},
};
use setjoin_pg::{AdminWorkerPool, AppPool, Type};
use sha2::{Digest as _, Sha256};
use std::time::{Duration, Instant};
use zeroize::Zeroizing;

pub struct DeviceRequest<'a> {
    pub headers: &'a hyper::HeaderMap,
    pub method: &'a str,
    pub uri: &'a str,
    pub body: &'a [u8],
}
#[derive(Default, Debug, PartialEq, Eq)]
pub struct Binding {
    pub bound: bool,
    pub device_id: i64,
    pub enroll_state: String,
}
/// Device authority created only after HMAC, body binding, freshness and the
/// deployment-wide nonce claim have all succeeded. It carries no user/session grant.
pub struct VerifiedDevice(i64);
impl VerifiedDevice {
    pub fn id(&self) -> i64 {
        self.0
    }
}

pub struct DeviceResolver {
    pool: AppPool,
    worker: Option<AdminWorkerPool>,
    master: Zeroizing<Vec<u8>>,
    profile: CryptoProfile,
}
impl DeviceResolver {
    pub fn new(pool: AppPool, master: Vec<u8>, profile: CryptoProfile) -> Self {
        Self {
            pool,
            worker: None,
            master: Zeroizing::new(master),
            profile,
        }
    }
    /// Attach the private worker/pre-auth pool (`DB_WORKER_DSN` /
    /// `setjoin_worker`, `BYPASSRLS`) used strictly for unauthenticated
    /// device-signed routes (`verify_request` without a verified `user_id`,
    /// such as `/device/checkin`, `/device/wipe-ack`, and `/device/telemetry`).
    pub fn with_worker(mut self, worker: AdminWorkerPool) -> Self {
        self.worker = Some(worker);
        self
    }
    pub async fn resolve(&self, proof: &Proof, r: DeviceRequest<'_>) -> Binding {
        self.resolve_for_user(proof.user_id(), r).await
    }
    /// Resolve a device credential binding for an already-verified `user_id`
    /// without requiring a minted JWT `Proof` (login/MFA CA evaluation, #350).
    /// Preserves `#499`: `devices.user_id = $2` is checked before nonce consumption.
    pub async fn resolve_for_user(&self, user_id: i64, r: DeviceRequest<'_>) -> Binding {
        self.checked_user(user_id, r).await.unwrap_or_default()
    }

    /// Read `managed_devices.compliance_status` under RLS user scope for CA device claims.
    pub async fn managed_compliance_status(
        &self,
        user_id: i64,
        device_hash: &str,
    ) -> Option<String> {
        let actor = setjoin_contracts::ids::ActorId::new(user_id).ok()?;
        let verified = setjoin_pg::mint::user(actor, Generation(1));
        let rows = self
            .pool
            .run_user_read_pipelined(
                &verified,
                "SELECT compliance_status FROM managed_devices WHERE device_hash=$1 AND user_id=$2",
                &[(&device_hash, Type::TEXT), (&user_id, Type::INT8)],
            )
            .await
            .ok()?;
        rows.first()?.try_get::<_, String>(0).ok()
    }
    async fn checked_user(&self, user_id: i64, r: DeviceRequest<'_>) -> Option<Binding> {
        let actor = setjoin_contracts::ids::ActorId::new(user_id).ok()?;
        let verified = setjoin_pg::mint::user(actor, Generation(1));
        let id = r
            .headers
            .get("x-device-id")?
            .to_str()
            .ok()?
            .parse::<i64>()
            .ok()?;
        // Owner-approved security fix 2026-11-05 (#499): ownership is checked
        // BEFORE the proof consumes the device's single-use nonce, so a foreign
        // caller cannot burn another user's device nonce with a refused request.
        let rows = self
            .pool
            .run_user_read_pipelined(
                &verified,
                "SELECT enroll_state,revoked_at IS NOT NULL FROM devices WHERE id=$1 AND user_id=$2",
                &[(&id, Type::INT8), (&user_id, Type::INT8)],
            )
            .await
            .ok()?;
        let restored = setjoin_contracts::mutants::on("device-nonce-before-ownership");
        if !restored {
            rows.first()?;
        }
        let scope = (!restored).then_some(actor);
        self.verify_request_inner(id, scope, r).await?;
        let row = rows.first()?;
        Some(Binding {
            bound: !row.try_get::<_, bool>(1).ok()?,
            device_id: id,
            enroll_state: row.try_get(0).ok()?,
        })
    }

    /// Frozen VerifyDeviceRequest: telemetry's claimed ID is authenticated by
    /// this exact request's proof. Unlike session attribution, it needs no JWT
    /// or X-Device-ID header and grants authority only to the proved device.
    pub async fn verify_request(&self, id: i64, r: DeviceRequest<'_>) -> Option<VerifiedDevice> {
        self.verify_request_inner(id, None, r).await
    }

    async fn verify_request_inner(
        &self,
        id: i64,
        user_scope: Option<setjoin_contracts::ids::ActorId>,
        r: DeviceRequest<'_>,
    ) -> Option<VerifiedDevice> {
        if id <= 0 {
            return None;
        }
        let h = |key| {
            r.headers
                .get(key)
                .and_then(|v| v.to_str().ok())
                .unwrap_or("")
        };
        let provided = h("x-device-hmac");
        let nonce = h("x-device-nonce");
        let hash = h("x-device-body-sha256");
        let ts = h("x-device-timestamp");
        if self.master.is_empty()
            || nonce.is_empty()
            || nonce.len() > 128
            || provided.len() != 64
            || hash.len() != 64
            || r.body.len() > (1 << 20)
        {
            return None;
        }
        if ![provided, hash].iter().all(|s| {
            s.bytes()
                .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
        }) {
            return None;
        }
        let timestamp = timestamp(ts)?;
        let now = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .ok()?
            .as_secs_f64();
        if (now - timestamp).abs() > 300.0 || format!("{:x}", Sha256::digest(r.body)) != hash {
            return None;
        }
        // Authenticated callers (`checked_user`) read under `setjoin_app` with
        // transaction-local `app.current_user_id`; unauthenticated device-signed
        // callers (`checkin`/`wipe-ack`/`telemetry`) use the pre-auth worker pool.
        let rows = match user_scope {
            Some(actor) => {
                let verified = setjoin_pg::mint::user(actor, Generation(1));
                self.pool
                    .run_user_read_pipelined(
                        &verified,
                        "SELECT hmac_secret,hmac_secret_enc,hmac_secret_key_id FROM devices WHERE id=$1 AND revoked_at IS NULL AND enroll_state<>'revoked'",
                        &[(&id, Type::INT8)],
                    )
                    .await
                    .ok()?
            }
            None => {
                const SQL: &str = "SELECT hmac_secret,hmac_secret_enc,hmac_secret_key_id FROM devices WHERE id=$1 AND revoked_at IS NULL AND enroll_state<>'revoked'";
                let params: [setjoin_pg::Param<'_>; 1] = [(&id, Type::INT8)];
                match &self.worker {
                    Some(worker) => worker.run_pre_auth_read_pipelined(SQL, &params).await,
                    None => self.pool.run_public_read_pipelined(SQL, &params).await,
                }
                .ok()?
            }
        };
        let row = rows.first()?;
        let legacy: Option<String> = row.get(0);
        let envelope: Option<Vec<u8>> = row.get(1);
        let key_id: Option<String> = row.get(2);
        // Owner-approved security fix (#341): an empty device secret is refused; Go keys HMAC with it
        let secret = if let Some(envelope) = envelope {
            if key_id.as_deref() != Some("v1") {
                return None;
            }
            let secret = Zeroizing::new(open_column(&envelope, &self.master).ok()?);
            if secret.is_empty() {
                return None;
            }
            secret
        } else {
            let legacy = Zeroizing::new(legacy?);
            if legacy.is_empty() {
                return None;
            }
            // Go's compatibility migration is a separate best-effort autocommit,
            // before HMAC verification; retain those transaction boundaries.
            // Owner-approved security fix 2026-11-05 (#513 item 1): Go's UPDATE ran with no
            // user GUC, so under app RLS (devices_self) it matched nothing and the plaintext
            // secret outlived every successful proof. The re-seal is a credential-maintenance
            // reducer keyed on the id AND the exact plaintext just loaded (R3); it never
            // reads a secret back. The restored-bug mutant keeps Go's request-pool UPDATE.
            if let Ok(sealed) = seal_column(legacy.as_bytes(), &self.master, self.profile) {
                if setjoin_contracts::mutants::on("device-reseal-under-rls") {
                    let _=self.pool.run_autocommit_statement("UPDATE devices SET hmac_secret_enc=$2,hmac_secret_key_id='v1',hmac_secret=NULL WHERE id=$1 AND hmac_secret=$3 AND hmac_secret_enc IS NULL",&[(&id,Type::INT8),(&sealed,Type::BYTEA),(&legacy.as_str(),Type::TEXT)]).await;
                } else {
                    const RESEAL_SQL: &str = "SELECT rust_device_secret_reseal($1,$2,'v1',$3)";
                    let params: [setjoin_pg::Param<'_>; 3] = [
                        (&id, Type::INT8),
                        (&sealed, Type::BYTEA),
                        (&legacy.as_str(), Type::TEXT),
                    ];
                    let _ = match &self.worker {
                        Some(worker) => worker.run_autocommit_statement(RESEAL_SQL, &params).await,
                        None => {
                            self.pool
                                .run_autocommit_statement(RESEAL_SQL, &params)
                                .await
                        }
                    };
                }
            }
            Zeroizing::new(legacy.as_bytes().to_vec())
        };
        let challenge = format!("{id}:{ts}:{}:{}:{hash}:{nonce}", r.method, r.uri);
        let signature: Vec<u8> = (0..provided.len())
            .step_by(2)
            .map(|i| u8::from_str_radix(&provided[i..i + 2], 16))
            .collect::<Result<_, _>>()
            .ok()?;
        let mut mac = Hmac::<Sha256>::new_from_slice(&secret).ok()?;
        mac.update(challenge.as_bytes());
        mac.verify_slice(&signature).ok()?;
        // The deployment-wide single-use claim commits before attribution, as
        // in Go. Its reducer owns expiry cleanup plus the nonce INSERT atomically.
        match user_scope {
            Some(actor) => {
                let mut h = Sha256::new();
                h.update(id.to_be_bytes());
                h.update(b":");
                h.update(nonce.as_bytes());
                let digest = h.finalize();
                let mut op = [0u8; 16];
                op.copy_from_slice(&digest[..16]);
                let verified = setjoin_pg::mint::user(actor, Generation(1));
                let envelope = CommandEnvelope {
                    operation: OperationId(op),
                    authority: verified.authority(),
                    binding: setjoin_pg::accepted_contract(),
                    payload_digest: Digest(digest.into()),
                    command: (),
                };
                match self
                    .pool
                    .run_user_write_pipelined(
                        &envelope,
                        &verified,
                        Instant::now() + Duration::from_secs(10),
                        "SELECT device_nonce_claim($1,$2,660)",
                        &[(&id, Type::INT8), (&nonce, Type::TEXT)],
                        None,
                        |_| Ok(()),
                    )
                    .await
                {
                    setjoin_pg::CommandOutcome::Committed(()) => {}
                    _ => return None,
                }
            }
            None => {
                const CLAIM_SQL: &str = "SELECT device_nonce_claim($1,$2,660)";
                let params: [setjoin_pg::Param<'_>; 2] = [(&id, Type::INT8), (&nonce, Type::TEXT)];
                match &self.worker {
                    Some(worker) => worker.run_autocommit_statement(CLAIM_SQL, &params).await,
                    None => self.pool.run_autocommit_statement(CLAIM_SQL, &params).await,
                }
                .ok()?;
            }
        }
        Some(VerifiedDevice(id))
    }
}
fn timestamp(raw: &str) -> Option<f64> {
    if let Ok(t) = raw.parse::<jiff::Timestamp>() {
        return Some(t.as_second() as f64 + t.subsec_nanosecond() as f64 / 1e9);
    }
    // fmt.Sscanf("%d") accepts a signed decimal prefix and ignores trailing text.
    let s = raw.trim_start();
    let sign = usize::from(s.starts_with(['+', '-']));
    let end = sign + s[sign..].bytes().take_while(u8::is_ascii_digit).count();
    s.get(..end)?.parse::<i64>().ok().map(|n| n as f64)
}
