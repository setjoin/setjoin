//! Reducer-backed inbound storage after configured mail authentication and ARC.
//! Optional filters run before delivery. Group and quarantine decisions commit
//! with their mailbox mutations through the worker-only reducer.
use crate::write_fence::{
    Approver, CutoverCheckpoint, CutoverOwners, CutoverReceipt, FenceCheckpoint, FenceScope,
    FenceVersion, JournalHead, JournalRecord, MailboxFence, Protocol, Sha256Digest, SignedCutover,
    TargetWrite, WriteKind,
};
use futures_util::{future::BoxFuture, stream::FuturesUnordered, StreamExt};
use serde_json::{json, Value};
use setjoin_config_secret::artifact_signing::{
    deserialize_signing_algorithm, PublicKey, SigningAlgorithm,
};
use setjoin_contracts::ids::ActorId;
use setjoin_mime as mime;
use setjoin_pg::{Type, WorkerPool, WorkerSkipGuc, WorkerTx};
use sha2::{Digest, Sha256};
use std::collections::{BTreeMap, BTreeSet};
use std::sync::Arc;

/// Resolve the authorized customer and release signers, in role order,
/// from an independent local snapshot. Never fetch keys from the receipt.
pub trait EwsApproverKeys: Send + Sync {
    /// Legacy Ed25519 resolver. New resolvers can implement trusted_keys directly.
    fn approvers(
        &self,
        _tenant: i64,
        _mailbox: i64,
        _run: i64,
        _holder: i64,
    ) -> Option<[(ActorId, [u8; 32]); 2]> {
        None
    }

    fn trusted_keys(
        &self,
        tenant: i64,
        mailbox: i64,
        run: i64,
        holder: i64,
    ) -> Option<[(ActorId, PublicKey); 2]> {
        let [customer, release] = self.approvers(tenant, mailbox, run, holder)?;
        let pin = |(actor, bytes): (ActorId, [u8; 32])| {
            PublicKey::new(SigningAlgorithm::Ed25519, &bytes)
                .ok()
                .map(|key| (actor, key))
        };
        Some([pin(customer)?, pin(release)?])
    }
}

#[derive(serde::Deserialize, serde::Serialize)]
#[serde(deny_unknown_fields)]
struct StoredFence {
    checkpoint: FenceCheckpoint,
    version: FenceVersion,
    properties: Sha256Digest,
}

#[derive(serde::Deserialize)]
#[serde(deny_unknown_fields)]
struct Signature {
    actor: i64,
    key_sha256: Sha256Digest,
    signature: Vec<u8>,
}
impl Signature {
    fn verify_key(
        self,
        (actor, public_key): (ActorId, PublicKey),
    ) -> Result<(Approver, Vec<u8>), Failure> {
        let owner = Approver { actor, public_key };
        if self.actor != actor.get()
            || self.key_sha256 != owner.key_sha256()
            || self.signature.len() != owner.public_key.algorithm().signature_len()
        {
            return Err(Failure::Fence);
        }
        Ok((owner, self.signature))
    }
}
#[derive(serde::Deserialize)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
struct Policy {
    run_id: i64,
    authority_epoch: u64,
    evidence_sha256: Sha256Digest,
    cutover_at: u64,
    rollback_until: u64,
    reversible_writes: Vec<(Protocol, String)>,
    max_writes: u32,
}
#[derive(serde::Deserialize)]
#[serde(deny_unknown_fields)]
struct SignedEvidence {
    #[serde(default, deserialize_with = "deserialize_signing_algorithm")]
    signing_algorithm: Option<SigningAlgorithm>,
    checkpoint: Policy,
    customer: Signature,
    release: Signature,
    evidence_sha256: Sha256Digest,
}

pub(super) struct LockedFence {
    fence: MailboxFence,
    properties: Sha256Digest,
    rollback_until: u64,
}

fn writable_head(head: Option<JournalHead>) -> bool {
    head.is_some_and(|h| h.sequence < u32::MAX && h.sha256 != [0; 32])
}

impl LockedFence {
    pub(super) fn submission_version(&self) -> Result<FenceVersion, Failure> {
        self.fence.version().map_err(|_| Failure::Fence)
    }
}

fn restore(
    saved: StoredFence,
    expected: FenceVersion,
    evidence: &[u8],
    keys: &dyn EwsApproverKeys,
    records: &[JournalRecord],
    now: u64,
) -> Result<LockedFence, Failure> {
    let scope = expected.scope;
    if saved.version != expected
        || saved.properties == [0; 32]
        || expected.sha256 == [0; 32]
        || saved.checkpoint.frozen_at_unix.is_some()
        || saved.checkpoint.rolled_back_at_unix.is_some()
        || saved.checkpoint.cutover_at_unix.is_none_or(|at| at > now)
    {
        return Err(Failure::Fence);
    }
    // Two ML-DSA-65 signatures need at most four JSON bytes per octet.
    // The fixed-size digests, policy and all 15 protocol/write pairs fit in 4 KiB.
    if evidence.len() > 2 * 4 * SigningAlgorithm::MlDsa65.signature_len() + 4096 {
        return Err(Failure::Fence);
    }
    let [customer, release] = keys
        .trusted_keys(
            scope.tenant_id,
            scope.mailbox_id,
            scope.run_id,
            scope.holder_id,
        )
        .ok_or(Failure::Fence)?;
    let signed = setjoin_contracts::json::parse_json::<
        setjoin_contracts::json::Object<SignedEvidence>,
    >(evidence)
    .map_err(|_| Failure::Fence)?
    .0;
    let (customer_acceptance, customer_signature) = signed.customer.verify_key(customer)?;
    let (product_release, release_signature) = signed.release.verify_key(release)?;
    let owners = CutoverOwners {
        customer_acceptance,
        product_release,
    };
    let receipt = CutoverReceipt {
        signing_algorithm: signed.signing_algorithm,
        customer_signature,
        release_signature,
    };
    let policy = signed.checkpoint;
    let mut reversible_writes = BTreeSet::new();
    for (protocol, kind) in policy.reversible_writes {
        let kind = match kind.as_str() {
            "create" => WriteKind::Create,
            "update" => WriteKind::Update,
            "delete" => WriteKind::Delete,
            _ => return Err(Failure::Fence),
        };
        if !reversible_writes.insert((protocol, kind)) {
            return Err(Failure::Fence);
        }
    }
    // Expiry requires an operator decision. Do not silently stop journaling.
    if now >= policy.rollback_until
        || !reversible_writes.contains(&(Protocol::Smtp, WriteKind::Create))
        || records.len() >= policy.max_writes as usize
    {
        return Err(Failure::Fence);
    }
    let checkpoint = CutoverCheckpoint {
        run_id: policy.run_id,
        authority_epoch: policy.authority_epoch,
        evidence_sha256: policy.evidence_sha256,
        cutover_at: policy.cutover_at,
        rollback_until: policy.rollback_until,
        reversible_writes,
        max_writes: policy.max_writes,
    };
    let signed = SignedCutover {
        checkpoint: &checkpoint,
        owners: &owners,
        receipt: &receipt,
        evidence_sha256: signed.evidence_sha256,
    };
    if evidence != signed.envelope().map_err(|_| Failure::Fence)? {
        return Err(Failure::Fence);
    }
    let fence = MailboxFence::restore(saved.checkpoint, expected, Some(signed), records)
        .map_err(|_| Failure::Fence)?;
    Ok(LockedFence {
        fence,
        properties: saved.properties,
        rollback_until: policy.rollback_until,
    })
}

async fn load_journal(tx: &mut WorkerTx, scope: FenceScope) -> Result<Vec<JournalRecord>, Failure> {
    let rows = tx.query(
        "SELECT sequence,head_sha256,authority_epoch::text,protocol,pg_catalog.uuid_send(operation_id),
                pg_catalog.uuid_send(object_id),before_sha256,after_sha256,
                message_id,received_at IS NOT NULL AND pg_catalog.isfinite(received_at)
         FROM public.ews_target_write_journal
         WHERE run_id=$1 AND tenant_id=$2 AND mailbox_id=$3 AND holder_id=$4 ORDER BY sequence",
        &[(&scope.run_id, Type::INT8), (&scope.tenant_id, Type::INT8),
          (&scope.mailbox_id, Type::INT8), (&scope.holder_id, Type::INT8)]
    ).await.map_err(Failure::FenceDatabase)?;
    rows.iter()
        .map(|r| {
            let bytes = |i: usize| r.try_get::<_, &[u8]>(i).map_err(|_| Failure::Fence);
            let digest = |i: usize| {
                r.try_get::<_, Option<&[u8]>>(i)
                    .map_err(|_| Failure::Fence)?
                    .map(|v| v.try_into().map_err(|_| Failure::Fence))
                    .transpose()
            };
            let head = JournalHead {
                sequence: r
                    .try_get::<_, i64>(0)
                    .map_err(|_| Failure::Fence)?
                    .try_into()
                    .map_err(|_| Failure::Fence)?,
                sha256: bytes(1)?.try_into().map_err(|_| Failure::Fence)?,
            };
            let write = TargetWrite {
                authority_epoch: r
                    .try_get::<_, &str>(2)
                    .map_err(|_| Failure::Fence)?
                    .parse()
                    .map_err(|_| Failure::Fence)?,
                protocol: match r.try_get::<_, &str>(3).map_err(|_| Failure::Fence)? {
                    "smtp" => Protocol::Smtp,
                    "imap" => Protocol::Imap,
                    "jmap" => Protocol::Jmap,
                    "dav" => Protocol::Dav,
                    "ecf" => Protocol::Ecf,
                    _ => return Err(Failure::Fence),
                },
                operation_id: bytes(4)?.try_into().map_err(|_| Failure::Fence)?,
                object_id: bytes(5)?.try_into().map_err(|_| Failure::Fence)?,
                before: digest(6)?,
                after: digest(7)?,
                mailbox_id: scope.mailbox_id,
            };
            let id: Option<i64> = r.try_get(8).map_err(|_| Failure::Fence)?;
            let located: bool = r.try_get(9).map_err(|_| Failure::Fence)?;
            if head.sha256 == [0; 32]
                || id.is_some_and(|v| v <= 0)
                || id.is_some() != located
                || (write.protocol == Protocol::Smtp
                    && (!located || write.before.is_some() || write.after.is_none()))
            {
                return Err(Failure::Fence);
            }
            Ok(JournalRecord { head, write })
        })
        .collect()
}

/// Live bindings from the reserved routing plan, independent of the EWS evidence.
#[derive(serde::Deserialize)]
pub(super) struct EwsTarget {
    pub mailbox_id: i64,
    pub tenant_id: i64,
    // Shared mailboxes may have a null holder. An omitted binding is malformed.
    #[serde(deserialize_with = "serde::Deserialize::deserialize")]
    pub user_id: Option<i64>,
}

// Never filter out malformed jobs in the discovery query. Compare both
// histories before choosing the newest run, including heads missing progress.
pub(super) async fn lock_ews_targets(
    tx: &mut WorkerTx,
    targets: &BTreeMap<i64, EwsTarget>,
    keys: Option<&dyn EwsApproverKeys>,
) -> Result<BTreeMap<i64, LockedFence>, Failure> {
    let ids: Vec<_> = targets.keys().copied().collect();
    let jobs = tx.query(
        "SELECT j.id,j.target_mailbox_id,j.user_id,(j.progress->'ewsFenceV2')::text,
                j.source_type='ews' AND j.status='completed' AND pg_catalog.jsonb_typeof(j.progress)='object'
         FROM public.migration_jobs j WHERE j.target_mailbox_id=ANY($1) AND j.progress ? 'ewsFenceV2'
         ORDER BY j.id FOR UPDATE OF j", &[(&ids, Type::INT8_ARRAY)]
    ).await.map_err(Failure::FenceDatabase)?;
    let runs = jobs
        .iter()
        .map(|r| r.try_get::<_, i64>(0))
        .collect::<Result<Vec<_>, _>>()
        .map_err(|_| Failure::Fence)?;
    let sources = if runs.is_empty() {
        Vec::new()
    } else {
        tx.query("SELECT i.job_id FROM public.migration_source_instances i
                  WHERE i.job_id=ANY($1) AND i.source_type='ews' ORDER BY i.job_id,i.id FOR UPDATE OF i",
                 &[(&runs, Type::INT8_ARRAY)]).await.map_err(Failure::FenceDatabase)?
    };
    let heads = tx.query(
        "SELECT h.run_id,h.mailbox_id,h.tenant_id,h.holder_id,h.fence_epoch::text,h.authority_epoch::text,
                h.version_sha256,h.journal_sequence,h.journal_sha256,h.signed_evidence,
                m.enabled AND u.enabled AND public.mailbox_lifecycle_access_allowed(m.id)
         FROM public.ews_cutover_heads h
         LEFT JOIN public.mailboxes m ON m.id=h.mailbox_id AND m.domain_id=h.tenant_id AND m.user_id=h.holder_id
         LEFT JOIN public.users u ON u.id=h.holder_id AND u.domain_id=h.tenant_id
         WHERE h.mailbox_id=ANY($1) ORDER BY h.run_id FOR UPDATE OF h", &[(&ids, Type::INT8_ARRAY)]
    ).await.map_err(Failure::FenceDatabase)?;
    if jobs.len() != heads.len() || sources.len() != jobs.len() {
        return Err(Failure::Fence);
    }
    let mut latest = BTreeMap::new();
    for (((job, head), source), run) in jobs.iter().zip(&heads).zip(&sources).zip(runs) {
        let id = job.try_get::<_, i64>(1).map_err(|_| Failure::Fence)?;
        let target = targets.get(&id).ok_or(Failure::Fence)?;
        let holder = target.user_id.ok_or(Failure::Fence)?;
        let scope = FenceScope {
            run_id: run,
            mailbox_id: id,
            tenant_id: target.tenant_id,
            holder_id: holder,
        };
        if job.try_get::<_, i64>(2).ok() != Some(holder)
            || job.try_get::<_, bool>(4).ok() != Some(true)
            || source.try_get::<_, i64>(0).ok() != Some(run)
            || head.try_get::<_, i64>(0).ok() != Some(run)
            || head.try_get::<_, i64>(1).ok() != Some(id)
            || head.try_get::<_, i64>(2).ok() != Some(target.tenant_id)
            || head.try_get::<_, i64>(3).ok() != Some(holder)
            || head.try_get::<_, bool>(10).ok() != Some(true)
        {
            return Err(Failure::Fence);
        }
        let raw: &str = job.try_get(3).map_err(|_| Failure::Fence)?;
        let saved = setjoin_contracts::json::parse_json::<
            setjoin_contracts::json::Object<StoredFence>,
        >(raw.as_bytes())
        .map_err(|_| Failure::Fence)?
        .0;
        let expected = FenceVersion {
            scope,
            fence_epoch: head
                .try_get::<_, &str>(4)
                .map_err(|_| Failure::Fence)?
                .parse()
                .map_err(|_| Failure::Fence)?,
            sha256: head
                .try_get::<_, &[u8]>(6)
                .map_err(|_| Failure::Fence)?
                .try_into()
                .map_err(|_| Failure::Fence)?,
        };
        saved
            .checkpoint
            .verify(expected)
            .map_err(|_| Failure::Fence)?;
        let journal = saved.checkpoint.head;
        let evidence: Option<&[u8]> = head.try_get(9).map_err(|_| Failure::Fence)?;
        if saved.version != expected
            || saved.properties == [0; 32]
            || head.try_get::<_, String>(5).ok()
                != Some(saved.checkpoint.authority_epoch.to_string())
            || head.try_get::<_, i64>(7).ok() != Some(i64::from(journal.map_or(0, |h| h.sequence)))
            || head.try_get::<_, Option<Vec<u8>>>(8).ok()
                != Some(journal.map(|h| h.sha256.to_vec()))
            || saved.checkpoint.cutover_at_unix.is_some() != evidence.is_some()
            || evidence.is_some_and(<[u8]>::is_empty)
        {
            return Err(Failure::Fence);
        }
        if let Some((prior, _, _)) = latest.insert(id, (saved, expected, evidence)) {
            if prior.checkpoint.cutover_at_unix.is_some()
                && prior.checkpoint.rolled_back_at_unix.is_none()
            {
                return Err(Failure::Fence);
            }
        }
    }
    let mut fences = BTreeMap::new();
    for (id, (saved, expected, evidence)) in latest {
        let evidence = evidence.ok_or(Failure::Fence)?;
        let keys = keys.ok_or(Failure::Fence)?;
        // A signed cutover starts at zero with a real digest. Do not load
        // the journal when even one Create could not fit the sequence.
        if !writable_head(saved.checkpoint.head) {
            return Err(Failure::Fence);
        }
        let records = load_journal(tx, expected.scope).await?;
        let now = jiff::Timestamp::now()
            .as_second()
            .try_into()
            .map_err(|_| Failure::Fence)?;
        fences.insert(id, restore(saved, expected, evidence, keys, &records, now)?);
    }
    Ok(fences)
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct Target {
    mailbox: i64,
    tenant: i64,
    user: Option<i64>,
    email: String,
    group: Option<i64>,
}

#[cfg_attr(test, derive(Debug))]
#[derive(PartialEq, Eq, Default)]
struct Plan {
    targets: BTreeMap<i64, Target>,
    leaves: BTreeSet<(i64, i64)>,
    vacation_targets: BTreeSet<(i64, i64)>,
}

// Both plans check every address against the same live route and lifecycle
// policy. Include ownership and the match result in that statement snapshot.
macro_rules! checked_routes {
    () => {
        "m.id,m.domain_id,m.user_id,m.email,g.id,p.root,p.aux,
            m.id=coalesce(
             (SELECT a.mailbox_id FROM public.aliases a WHERE lower(a.email)=lower(p.addr)
                AND public.mailbox_lifecycle_delivery_mode(a.mailbox_id)<>'rejecting'),
             (SELECT b.id FROM public.mailboxes b WHERE lower(b.email)=lower(p.addr)
                AND public.mailbox_lifecycle_delivery_mode(b.id)<>'rejecting'),
             (SELECT d.catch_all_mailbox_id FROM public.domains d WHERE lower(d.name)=lower(split_part(p.addr,'@',2))
                AND public.mailbox_lifecycle_delivery_mode(d.catch_all_mailbox_id)<>'rejecting'
              ORDER BY d.id LIMIT 1))
         FROM paths p JOIN public.mailboxes m ON m.id=coalesce(p.member,p.root)
         LEFT JOIN public.distribution_groups g ON g.mailbox_id=m.id"
    };
}

// Ordinary recipients have no outgoing edges. Keep one row per RCPT even
// when several addresses resolve to the same mailbox. Compiling the recursive
// query for these roots can consume the post-rule statement budget in JIT.
const DIRECT_ROUTES: &str = concat!(
    "WITH paths(root,addr,sender,member,aux) AS (
       SELECT id,addr,sender,NULL::bigint,NULL::bigint FROM unnest($1::bigint[],$2::text[],$3::text[]) r(id,addr,sender)
     )
     SELECT ",
    checked_routes!(),
    " WHERE g.id IS NULL AND (NOT $4 OR NOT EXISTS (
        SELECT 1 FROM public.vacation_settings v WHERE v.mailbox_id=m.id AND v.enabled))"
);

// Follow the same recipient precedence on every edge, including recursive
// group delivery by primary address. UNION bounds cycles. Forwarding queues
// outbound mail, but a vacation send can create both Sent and local copies.
const EXPANDED_ROUTES: &str = concat!(
    "WITH RECURSIVE paths(root,addr,sender,member,aux) AS (
           SELECT id,addr,sender,NULL::bigint,NULL::bigint FROM unnest($1::bigint[],$2::text[],$3::text[]) r(id,addr,sender)
           UNION
           SELECT p.root, edge.addr, edge.sender, edge.id, edge.aux
           FROM paths p JOIN public.mailboxes m ON m.id=coalesce(p.member,p.root)
           LEFT JOIN public.distribution_groups g ON g.mailbox_id=m.id
           CROSS JOIN LATERAL (
             SELECT child.email AS addr,p.sender,child.id,p.aux
             FROM public.expand_group(g.id) x JOIN public.mailboxes child ON child.id=x.mailbox_id
             WHERE g.id IS NOT NULL
               AND public.mailbox_lifecycle_delivery_mode(child.id) <> 'rejecting'
             UNION ALL
             SELECT dest.addr,m.email,matched.id,m.id FROM public.vacation_settings v
             CROSS JOIN LATERAL (
               SELECT p.sender AS addr
               UNION SELECT a.bcc_send FROM public.aliases a WHERE a.mailbox_id=m.id AND lower(a.email)=lower(m.email)
               UNION SELECT action#>>'{params,address}' FROM public.rules r,
                   LATERAL pg_catalog.jsonb_array_elements(r.actions) action
                 WHERE (r.is_transport_rule OR r.mailbox_id=m.id) AND r.enabled
                   AND action->>'type' IN ('bcc','redirect')
             ) dest
             JOIN public.domains d ON lower(d.name)=lower(split_part(dest.addr,'@',2)) AND d.is_local
             JOIN public.mailboxes matched ON matched.id=coalesce(
                (SELECT a.mailbox_id FROM public.aliases a WHERE lower(a.email)=lower(dest.addr)
                   AND public.mailbox_lifecycle_delivery_mode(a.mailbox_id) <> 'rejecting'),
                (SELECT b.id FROM public.mailboxes b WHERE lower(b.email)=lower(dest.addr)
                   AND public.mailbox_lifecycle_delivery_mode(b.id) <> 'rejecting'),
                CASE WHEN public.mailbox_lifecycle_delivery_mode(d.catch_all_mailbox_id) <> 'rejecting'
                     THEN d.catch_all_mailbox_id END)
             WHERE $4 AND p.aux IS NULL AND p.sender<>'' AND g.id IS NULL
                AND v.mailbox_id=m.id AND v.enabled
                AND (v.start_date IS NULL OR v.start_date<=CURRENT_DATE)
                AND (v.end_date IS NULL OR v.end_date>=CURRENT_DATE)
           ) edge
         )
         SELECT DISTINCT ",
    checked_routes!()
);

async fn plan(tx: &mut WorkerTx, prepared: &[Prepared], vacation: bool) -> Result<Plan, Failure> {
    let roots: Vec<_> = prepared.iter().map(|p| p.mailbox_id).collect();
    let addresses: Vec<_> = prepared.iter().map(|p| p.to.as_str()).collect();
    let senders: Vec<_> = prepared
        .iter()
        .map(|p| {
            if p.suppress_vacation {
                ""
            } else {
                p.from.as_str()
            }
        })
        .collect();
    let params: &[setjoin_pg::Param<'_>] = &[
        (&roots, Type::INT8_ARRAY),
        (&addresses, Type::TEXT_ARRAY),
        (&senders, Type::TEXT_ARRAY),
        (&vacation, Type::BOOL),
    ];
    let direct = tx
        .query(DIRECT_ROUTES, params)
        .await
        .map_err(Failure::Database)?;
    // A root joins at most one mailbox and must have no group. If any
    // root is missing, re-read the whole envelope in one fresh snapshot.
    let rows = match direct.len().cmp(&prepared.len()) {
        std::cmp::Ordering::Equal => direct,
        std::cmp::Ordering::Less => {
            tx.disable_smtp_route_jit()
                .await
                .map_err(Failure::Database)?;
            tx.query(EXPANDED_ROUTES, params)
                .await
                .map_err(Failure::Database)?
        }
        std::cmp::Ordering::Greater => return Err(Failure::Changed),
    };
    let mut plan = Plan::default();
    for row in rows {
        let t = Target {
            mailbox: row.try_get(0).map_err(|_| Failure::Other)?,
            tenant: row.try_get(1).map_err(|_| Failure::Other)?,
            user: row.try_get(2).map_err(|_| Failure::Other)?,
            email: row.try_get(3).map_err(|_| Failure::Other)?,
            group: row.try_get(4).map_err(|_| Failure::Other)?,
        };
        let root: i64 = row.try_get(5).map_err(|_| Failure::Other)?;
        let responder: Option<i64> = row.try_get(6).map_err(|_| Failure::Other)?;
        if row.try_get::<_, bool>(7).ok() != Some(true)
            || t.mailbox <= 0
            || t.tenant <= 0
            || t.user.is_some_and(|u| u <= 0)
        {
            return Err(Failure::Changed);
        }
        if t.group.is_none() {
            if let Some(sender) = responder {
                plan.vacation_targets.insert((sender, t.mailbox));
            } else {
                plan.leaves.insert((root, t.mailbox));
            }
        }
        plan.targets.insert(t.mailbox, t);
    }
    for p in prepared {
        let t = plan.targets.get(&p.mailbox_id).ok_or(Failure::Changed)?;
        if t.user != p.user_id {
            return Err(Failure::Changed);
        }
    }
    Ok(plan)
}

async fn prelock(tx: &mut WorkerTx, prepared: &[Prepared], plan: &Plan) -> Result<(), Failure> {
    let blobs: Vec<_> = prepared.iter().map(|p| p.raw_ref.as_str()).collect();
    tx.query(
        "SELECT pg_catalog.pg_advisory_xact_lock_shared(k) FROM
         (SELECT DISTINCT public.blob_gc_lock_key(v) k FROM pg_catalog.unnest($1::text[]) v ORDER BY k) locks ORDER BY k",
        &[(&blobs, Type::TEXT_ARRAY)]).await.map_err(Failure::Database)?;
    let keys: Vec<_> = plan
        .targets
        .values()
        .map(|t| format!("ews-cutover:{}:{}", t.tenant, t.mailbox))
        .collect();
    tx.query(
        "SELECT pg_catalog.pg_advisory_xact_lock(k) FROM
         (SELECT DISTINCT pg_catalog.hashtextextended(v,0) k FROM pg_catalog.unnest($1::text[]) v ORDER BY k) locks ORDER BY k",
        &[(&keys, Type::TEXT_ARRAY)]).await.map_err(Failure::Database)?;
    let ids: Vec<_> = plan.targets.keys().copied().collect();
    let users: Vec<_> = plan
        .targets
        .values()
        .filter_map(|t| t.user)
        .collect::<BTreeSet<_>>()
        .into_iter()
        .collect();
    let rows = tx
        .query(
            "SELECT id FROM public.users WHERE id=ANY($1) ORDER BY id FOR UPDATE",
            &[(&users, Type::INT8_ARRAY)],
        )
        .await
        .map_err(Failure::Database)?;
    if rows.len() != users.len() {
        return Err(Failure::Changed);
    }
    let rows = tx
        .query(
            "SELECT id FROM public.mailboxes WHERE id=ANY($1) ORDER BY id FOR UPDATE",
            &[(&ids, Type::INT8_ARRAY)],
        )
        .await
        .map_err(Failure::Database)?;
    if rows.len() != ids.len() {
        return Err(Failure::Changed);
    }
    for sql in [
        "SELECT mailbox_id FROM public.mailbox_lifecycle WHERE mailbox_id=ANY($1) ORDER BY mailbox_id FOR SHARE",
        "SELECT id FROM public.aliases WHERE mailbox_id=ANY($1) ORDER BY id FOR SHARE",
        "SELECT id FROM public.domains WHERE catch_all_mailbox_id=ANY($1) ORDER BY id FOR SHARE",
        "SELECT id FROM public.distribution_groups WHERE mailbox_id=ANY($1) ORDER BY id FOR UPDATE",
        "SELECT gm.group_id FROM public.distribution_group_members gm JOIN public.distribution_groups g ON g.id=gm.group_id
         WHERE g.mailbox_id=ANY($1) ORDER BY gm.group_id,gm.mailbox_id FOR SHARE OF gm",
        "SELECT mailbox_id FROM public.vacation_settings WHERE mailbox_id=ANY($1) ORDER BY mailbox_id FOR SHARE",
    ] {
        tx.query(sql, &[(&ids, Type::INT8_ARRAY)]).await.map_err(Failure::Database)?;
    }
    Ok(())
}

#[derive(Clone, Copy, Debug, Eq, PartialEq, serde::Deserialize)]
#[serde(rename_all = "lowercase")]
enum Outcome {
    Delivered,
    Discarded,
    Expanded,
    Held,
}

#[derive(serde::Deserialize)]
#[serde(deny_unknown_fields)]
struct Discard {
    rule_id: i64,
    message_id: i64,
    received_at: String,
}
#[derive(serde::Deserialize)]
#[serde(deny_unknown_fields)]
struct VacationCopy {
    mailbox_id: i64,
    message_id: i64,
    received_at: String,
}
#[derive(serde::Deserialize)]
#[serde(deny_unknown_fields)]
struct Vacation {
    raw_sha256: String,
    creates: Vec<VacationCopy>,
}

type VacationCopies<'a> = BTreeMap<(i64, i64), (jiff::Timestamp, &'a str)>;

impl Vacation {
    fn collect<'a>(
        &'a self,
        plan: &Plan,
        responder: i64,
        pending: &mut VacationCopies<'a>,
    ) -> Result<(), Failure> {
        if self.raw_sha256.len() != 64 || !self.raw_sha256.bytes().all(|b| b.is_ascii_hexdigit()) {
            return Err(Failure::Other);
        }
        for (i, copy) in self.creates.iter().enumerate() {
            let key = (copy.mailbox_id, copy.message_id);
            let parts = setjoin_contracts::rfc3339::parse_strict(&copy.received_at)
                .ok_or(Failure::Other)?;
            let at = copy.received_at.parse().map_err(|_| Failure::Other)?;
            // The surviving Sent copy precedes every nested local delivery.
            // A discarded Sent copy emits no recipient handoff.
            if copy.message_id <= 0
                || parts.nanosecond % 1000 != 0
                || (i == 0 && responder != copy.mailbox_id)
                || (i != 0
                    && !plan
                        .vacation_targets
                        .contains(&(responder, copy.mailbox_id)))
                || pending.insert(key, (at, &self.raw_sha256)).is_some()
            {
                return Err(Failure::Changed);
            }
        }
        Ok(())
    }
}

#[derive(serde::Deserialize)]
#[serde(deny_unknown_fields)]
struct Leaf {
    outcome: Outcome,
    envelope_to: String,
    subject_user_id: Option<i64>,
    subject_mailbox_id: i64,
    message_id: Option<i64>,
    received_at: Option<String>,
    discard: Option<Discard>,
    vacation: Option<Vacation>,
}
#[derive(serde::Deserialize)]
#[serde(deny_unknown_fields)]
struct Evidence {
    outcome: Option<Outcome>,
    group_id: Option<i64>,
    envelope_to: String,
    leaves: Vec<Leaf>,
}

struct InboundResult {
    outcome: Outcome,
    message: Option<i64>,
    user: Option<i64>,
    mailbox: Option<i64>,
    enrolled: bool,
    received_at: Option<String>,
    evidence: Evidence,
}

impl Leaf {
    fn locator(&self) -> Option<(i64, &str)> {
        let (id, at) = match (
            self.outcome,
            self.message_id,
            self.received_at.as_deref(),
            &self.discard,
        ) {
            (Outcome::Delivered, Some(id), Some(at), None) => (id, at),
            (Outcome::Discarded, None, None, Some(d)) if d.rule_id > 0 => {
                (d.message_id, d.received_at.as_str())
            }
            _ => return None,
        };
        let parts = setjoin_contracts::rfc3339::parse_strict(at)?;
        (id > 0
            && self.subject_mailbox_id > 0
            && self.subject_user_id.is_none_or(|u| u > 0)
            && parts.nanosecond % 1000 == 0)
            .then_some((id, at))
    }
}

impl InboundResult {
    fn decode(row: &setjoin_pg::Row) -> Result<Self, Failure> {
        let outcome = match row.try_get::<_, &str>(4).map_err(|_| Failure::Other)? {
            "delivered" => Outcome::Delivered,
            "discarded" => Outcome::Discarded,
            "expanded" => Outcome::Expanded,
            "held" => Outcome::Held,
            "rejected" => return Err(Failure::GroupRejected),
            "deferred" => return Err(Failure::Other),
            _ => return Err(Failure::Other),
        };
        let raw: &str = row.try_get(6).map_err(|_| Failure::Other)?;
        let evidence = setjoin_contracts::json::parse_json::<
            setjoin_contracts::json::Object<Evidence>,
        >(raw.as_bytes())
        .map_err(|_| Failure::Other)?
        .0;
        Ok(Self {
            outcome,
            evidence,
            message: row.try_get(0).map_err(|_| Failure::Other)?,
            user: row.try_get(1).map_err(|_| Failure::Other)?,
            mailbox: row.try_get(2).map_err(|_| Failure::Other)?,
            enrolled: row.try_get(3).map_err(|_| Failure::Other)?,
            received_at: row.try_get(5).map_err(|_| Failure::Other)?,
        })
    }

    fn matches(&self, to: &str, root: &Target, proxy: bool, moderation: bool) -> bool {
        let e = &self.evidence;
        if e.envelope_to != to
            || e.group_id != root.group
            || (e.outcome != Some(self.outcome)
                && !(self.outcome == Outcome::Held && e.outcome.is_none()))
            || e.leaves.iter().any(|l| l.locator().is_none())
        {
            return false;
        }
        match self.outcome {
            Outcome::Delivered | Outcome::Discarded => {
                let [leaf] = e.leaves.as_slice() else {
                    return false;
                };
                root.group.is_none()
                    && self.mailbox == Some(root.mailbox)
                    && self.user == root.user
                    && leaf.envelope_to == to
                    && leaf.outcome == self.outcome
                    && leaf.subject_user_id == self.user
                    && Some(leaf.subject_mailbox_id) == self.mailbox
                    && leaf.message_id == self.message
                    && leaf.received_at == self.received_at
                    && (!proxy || self.user.is_some())
                    && self.enrolled == (self.outcome == Outcome::Delivered && self.user.is_some())
            }
            Outcome::Held | Outcome::Expanded => {
                !proxy
                    && root.group.is_some_and(|id| id > 0)
                    && self.message.is_none()
                    && self.mailbox.is_none()
                    && self.user.is_none()
                    && self.received_at.is_none()
                    && !self.enrolled
                    && (self.outcome == Outcome::Expanded || (moderation && e.leaves.is_empty()))
            }
        }
    }
}

async fn reduce(tx: &mut WorkerTx, p: &Prepared) -> Result<InboundResult, Failure> {
    let rows = if !p.condemned.is_empty() || p.moderation {
        tx.query(
            "SELECT message_id,subject_user_id,subject_mailbox_id,publication_enrolled,outcome,
                    pg_catalog.to_jsonb(received_at)#>>'{}',delivery_evidence::text
             FROM public.rust_smtp_inbound_security_v2($1::jsonb,$2,$3,$4,pg_catalog.convert_from($5::bytea,'UTF8'))",
            &[
                (&p.params, Type::TEXT),
                (&p.from, Type::TEXT),
                (&p.to, Type::TEXT),
                (&p.moderation, Type::BOOL),
                (&p.condemned, Type::BYTEA),
            ],
        ).await
    } else {
        tx.query(
            "SELECT message_id,subject_user_id,subject_mailbox_id,publication_enrolled,outcome,
                    pg_catalog.to_jsonb(received_at)#>>'{}',delivery_evidence::text
             FROM public.smtp_inbound_deliver_v2($1::jsonb,$2,$3)",
            &[(&p.params, Type::TEXT), (&p.from, Type::TEXT), (&p.to, Type::TEXT)]
        ).await
    }.map_err(Failure::Database)?;
    let [row] = rows.as_slice() else {
        return Err(Failure::Other);
    };
    InboundResult::decode(row)
}

#[path = "transaction_writer.rs"]
mod transaction_writer;
pub(super) use transaction_writer::current_writer;

#[derive(serde::Serialize)]
struct CopyProof<'a> {
    mailbox_id: i64,
    user_id: Option<i64>,
    message_id: i64,
    received_at: &'a str,
    rule_id: Option<i64>,
    publication_to: Option<&'a str>,
    raw_ref: &'a str,
}

async fn verify_copies(tx: &mut WorkerTx, proofs: &[CopyProof<'_>]) -> Result<(), Failure> {
    if proofs.is_empty() {
        return Ok(());
    }
    let data = serde_json::to_string(proofs).map_err(|_| Failure::Other)?;
    // A deleted row alone is never proof. Require the worker's exact rule
    // result and the corresponding destroyed delta from this transaction.
    let rows = tx.query(
        concat!("SELECT p.message_id
         FROM pg_catalog.jsonb_to_recordset($1::jsonb) p(mailbox_id bigint,user_id bigint,message_id bigint,
              received_at timestamptz,rule_id bigint,publication_to text,raw_ref text)
         LEFT JOIN public.messages m ON m.mailbox_id=p.mailbox_id AND m.id=p.message_id AND m.received_at=p.received_at
         WHERE p.received_at=pg_catalog.transaction_timestamp() AND
           CASE WHEN p.rule_id IS NOT NULL THEN
             m.id IS NULL AND EXISTS (
               SELECT 1 FROM public.jmap_changes_journal c
               WHERE c.mailbox_id=p.mailbox_id AND c.entity_id=p.message_id AND c.datatype='email'
                 AND c.op='destroyed' AND c.created_at=p.received_at
                 AND ", current_writer!("c.xmin"), ")
             AND EXISTS (
               SELECT 1 FROM public.rules r WHERE r.id=p.rule_id AND r.enabled AND r.run_on IN ('server','both')
                 AND (r.mailbox_id=p.mailbox_id OR r.is_transport_rule)
                 AND r.actions @> '[{\"type\":\"discard\"}]'::jsonb)
             AND NOT EXISTS (SELECT 1 FROM public.webhook_publications w
               WHERE w.subject_mailbox_id=p.mailbox_id AND w.event_id='mail-received-'||p.message_id::text)
           ELSE m.id IS NOT NULL AND m.raw_ref=p.raw_ref AND
             (p.publication_to IS NULL OR EXISTS (
               SELECT 1 FROM public.webhook_publications w
               WHERE w.event_id='mail-received-'||p.message_id::text AND w.subject_user_id=p.user_id
                 AND w.subject_mailbox_id=p.mailbox_id AND w.event_type='mail.received'
                 AND w.audience='mailbox' AND w.payload->>'to'=p.publication_to))
           END"),
        &[(&data, Type::TEXT)]).await.map_err(Failure::Database)?;
    if rows.len() != proofs.len() {
        return Err(Failure::Other);
    }
    Ok(())
}

// The stable object identity includes the complete partition key at PostgreSQL
// microsecond precision. The image covers the actual post-rule, post-quarantine
// row plus sorted tags and attachments. Binary record serialization avoids
// session timestamp formatting and JSON key-order differences.
pub(super) async fn append_ews_write_in_tx(
    tx: &mut WorkerTx,
    locked: &mut LockedFence,
    message_id: i64,
    at: &str,
) -> Result<(), Failure> {
    use ring::rand::SecureRandom;
    if message_id <= 0 || setjoin_contracts::rfc3339::parse_strict(at).is_none() {
        return Err(Failure::Fence);
    }
    let expected = locked.fence.version().map_err(|_| Failure::Fence)?;
    let mailbox = expected.scope.mailbox_id;
    let rows = tx.query(
        "SELECT pg_catalog.timestamptz_send(m.received_at),
                pg_catalog.sha256(pg_catalog.record_send(m)),
                ARRAY(SELECT pg_catalog.sha256(pg_catalog.record_send(t)) FROM public.message_tags t
                      JOIN public.tags g ON g.id=t.tag_id AND g.mailbox_id=m.mailbox_id
                      WHERE t.message_id=m.id AND t.received_at=m.received_at ORDER BY t.tag_id),
                ARRAY(SELECT pg_catalog.sha256(pg_catalog.record_send(a)) FROM public.message_attachments a
                      WHERE a.message_id=m.id AND a.received_at=m.received_at ORDER BY a.id)
         FROM public.messages m WHERE m.mailbox_id=$1 AND m.id=$2 AND m.received_at=$3::timestamptz",
        &[(&mailbox, Type::INT8), (&message_id, Type::INT8), (&at, Type::TEXT)]
    ).await.map_err(Failure::FenceDatabase)?;
    let [row] = rows.as_slice() else {
        return Err(Failure::Fence);
    };
    let mut identity = Sha256::new();
    identity.update(b"setjoin.smtp.locator/v1\0");
    identity.update(mailbox.to_be_bytes());
    identity.update(message_id.to_be_bytes());
    identity.update(row.try_get::<_, &[u8]>(0).map_err(|_| Failure::Fence)?);
    let mut object_id = [0; 16];
    object_id.copy_from_slice(&identity.finalize()[..16]);
    let mut image = Sha256::new();
    image.update(b"setjoin.smtp.message/v1\0");
    image.update(row.try_get::<_, &[u8]>(1).map_err(|_| Failure::Fence)?);
    for column in [2, 3] {
        let parts: Vec<Vec<u8>> = row.try_get(column).map_err(|_| Failure::Fence)?;
        image.update((parts.len() as u64).to_be_bytes());
        for part in parts {
            image.update(part);
        }
    }
    let mut operation_id = [0; 16];
    ring::rand::SystemRandom::new()
        .fill(&mut operation_id)
        .map_err(|_| Failure::Fence)?;
    let write = TargetWrite {
        protocol: Protocol::Smtp,
        authority_epoch: locked.fence.checkpoint().authority_epoch,
        mailbox_id: mailbox,
        operation_id,
        object_id,
        before: None,
        after: Some(image.finalize().into()),
    };
    let now = u64::try_from(jiff::Timestamp::now().as_second()).map_err(|_| Failure::Fence)?;
    if now >= locked.rollback_until
        || locked
            .fence
            .checkpoint()
            .cutover_at_unix
            .is_none_or(|at| at > now)
    {
        return Err(Failure::Fence);
    }
    let head = locked
        .fence
        .append(expected, write)
        .map_err(|_| Failure::Fence)?;
    let next = StoredFence {
        checkpoint: locked.fence.checkpoint(),
        version: locked.fence.version().map_err(|_| Failure::Fence)?,
        properties: locked.properties,
    };
    let scope = expected.scope;
    let record = serde_json::to_string(&serde_json::json!({
        "head":head,"write":write,
        "message_id":message_id, "received_at":at,
    }))
    .map_err(|_| Failure::Fence)?;
    let state = serde_json::to_string(&next).map_err(|_| Failure::Fence)?;
    let rows = tx
        .query(
            "SELECT public.ews_target_write_append($1,$2,$3,$4,$5,$6::jsonb,$7::jsonb)",
            &[
                (&scope.run_id, Type::INT8),
                (&scope.tenant_id, Type::INT8),
                (&scope.mailbox_id, Type::INT8),
                (&scope.holder_id, Type::INT8),
                (&expected.sha256.as_slice(), Type::BYTEA),
                (&record, Type::TEXT),
                (&state, Type::TEXT),
            ],
        )
        .await
        .map_err(Failure::FenceDatabase)?;
    if rows.len() != 1 {
        return Err(Failure::Fence);
    }
    Ok(())
}

/// Include nested vacation sends and all Sent copies. This independent read
/// must stay scoped to the mailboxes reserved before the first mutation.
pub(super) async fn surviving_messages(
    tx: &mut WorkerTx,
    ids: &[i64],
) -> Result<Vec<setjoin_pg::Row>, setjoin_pg::StatementFailure> {
    tx.query(
        concat!(
            "SELECT m.mailbox_id,m.id,pg_catalog.to_jsonb(m.received_at)#>>'{}',m.raw_ref
         FROM public.messages m WHERE m.mailbox_id=ANY($1)
           AND m.received_at=pg_catalog.transaction_timestamp()
           AND ",
            current_writer!("m.xmin"),
            "
         ORDER BY m.mailbox_id,m.id,m.received_at"
        ),
        &[(&ids, Type::INT8_ARRAY)],
    )
    .await
}

async fn journal_survivors(
    tx: &mut WorkerTx,
    plan: &Plan,
    fences: &mut BTreeMap<i64, LockedFence>,
    proofs: &[CopyProof<'_>],
    mut vacation: VacationCopies<'_>,
) -> Result<(), Failure> {
    let ids: Vec<_> = plan.targets.keys().copied().collect();
    let rows = surviving_messages(tx, &ids)
        .await
        .map_err(Failure::Database)?;
    let mut pending = proofs
        .iter()
        .filter(|p| p.rule_id.is_none())
        .map(|p| (p.mailbox_id, p.message_id))
        .collect::<BTreeSet<_>>();
    for row in rows {
        let mailbox = row.try_get::<_, i64>(0).map_err(|_| Failure::Other)?;
        let id = row.try_get::<_, i64>(1).map_err(|_| Failure::Other)?;
        let at = row.try_get::<_, &str>(2).map_err(|_| Failure::Other)?;
        if !pending.remove(&(mailbox, id)) {
            let (expected_at, expected_sha256) =
                vacation.remove(&(mailbox, id)).ok_or(Failure::Changed)?;
            let raw: &str = row.try_get(3).map_err(|_| Failure::Other)?;
            if at.parse::<jiff::Timestamp>().ok() != Some(expected_at)
                || hex(&Sha256::digest(raw.as_bytes())) != expected_sha256
            {
                return Err(Failure::Changed);
            }
        }
        if let Some(locked) = fences.get_mut(&mailbox) {
            append_ews_write_in_tx(tx, locked, id, at).await?;
        }
    }
    if !pending.is_empty() || !vacation.is_empty() {
        return Err(Failure::Other);
    }
    Ok(())
}

/// Resolve a recipient email to `(mailbox_id, user_id)` using the same 3-step
/// precedence as `deliver()`: alias -> direct mailbox -> domain catch-all
/// (#271 item 6, #325 item 3).
pub(crate) async fn resolve_recipient_mailbox(
    db: &WorkerPool,
    to: &str,
) -> Option<(i64, Option<i64>)> {
    for sql in [
        "SELECT m.id, m.user_id FROM mailboxes m JOIN aliases a ON a.mailbox_id=m.id \
         WHERE lower(a.email)=lower($1) \
         AND mailbox_lifecycle_delivery_mode(m.id)<>'rejecting' LIMIT 1",
        "SELECT m.id, m.user_id FROM mailboxes m \
         WHERE lower(m.email)=lower($1) \
         AND mailbox_lifecycle_delivery_mode(m.id)<>'rejecting' LIMIT 1",
        "SELECT m.id, m.user_id FROM mailboxes m JOIN domains d ON d.catch_all_mailbox_id=m.id \
         WHERE lower(d.name)=lower(split_part($1,'@',2)) \
         AND mailbox_lifecycle_delivery_mode(m.id)<>'rejecting' LIMIT 1",
    ] {
        if let Ok(rows) = crate::worker_query(db, sql, &[(&to, Type::TEXT)]).await {
            if let Some(row) = rows.first() {
                if let Ok(mb_id) = row.try_get::<_, i64>(0) {
                    let user_id = row.try_get::<_, Option<i64>>(1).ok().flatten();
                    return Some((mb_id, user_id));
                }
            }
        }
    }
    None
}

async fn sandbox_action(db: &WorkerPool, to: &str) -> Result<Option<String>, Failure> {
    let (_, domain) = to.rsplit_once('@').ok_or(Failure::Other)?;
    let rows = crate::worker_query(
        db,
        "SELECT sandbox_enabled,sandbox_action FROM domains WHERE lower(name)=lower($1)",
        &[(&domain, Type::TEXT)],
    )
    .await;
    decode_sandbox_action(rows)
}

fn decode_sandbox_action(
    rows: Result<Vec<setjoin_pg::Row>, String>,
) -> Result<Option<String>, Failure> {
    // Only an explicit disabled policy can skip analysis. Defer on a failed,
    // missing or ambiguous lookup, independently of the analyzer fail mode.
    let rows = rows?;
    let [row] = rows.as_slice() else {
        return Err(Failure::Other);
    };
    if !row.try_get::<_, bool>(0).map_err(|_| Failure::Other)? {
        return Ok(None);
    }
    row.try_get(1).map(Some).map_err(|_| Failure::Other)
}

#[derive(Clone, Default)]
pub struct DeliveryFeatures {
    pub rules: bool,
    pub vacation: bool,
    pub journaling: bool,
    pub retention: bool,
    pub full_text_search: bool,
    pub audit: bool,
    pub external_first_time: bool,
}

/// Transaction-local skip GUC updates for one delivery transaction.
///
/// Production flags keep `rules` and `vacation` enabled, so neither skip GUC is
/// written for them. Only a non-production `with_delivery_features` test override
/// can request those skip GUCs. Full-text search is always written explicitly
/// because the worker transaction skips the index update unless told otherwise.
pub(crate) fn skip_guc_updates(features: &DeliveryFeatures) -> Vec<(WorkerSkipGuc, bool)> {
    let mut updates = Vec::with_capacity(7);
    for (guc, enabled) in [
        (WorkerSkipGuc::Rules, features.rules),
        (WorkerSkipGuc::Vacation, features.vacation),
        (WorkerSkipGuc::Journaling, features.journaling),
        (WorkerSkipGuc::Retention, features.retention),
        (WorkerSkipGuc::Fts, features.full_text_search),
        (WorkerSkipGuc::Audit, features.audit),
        (
            WorkerSkipGuc::ExternalSenderFirstTime,
            features.external_first_time,
        ),
    ] {
        if !enabled || guc == WorkerSkipGuc::Fts {
            updates.push((guc, !enabled));
        }
    }
    updates
}

/// Shared gateway Dispatcher adapter. Only reducer-derived subjects may reach it.
pub trait DeliveryEvents: Send + Sync {
    fn received<'a>(
        &'a self,
        user: i64,
        mailbox: i64,
        from: &'a str,
        to: &'a str,
    ) -> BoxFuture<'a, ()>;
}
pub trait RawBlobs: Send + Sync {
    fn put<'a>(&'a self, key: &'a str, data: &'a [u8]) -> BoxFuture<'a, Result<(), String>>;
    /// Post-commit existence probe used by the lock-safe orphan publish protocol (#551).
    fn exists<'a>(&'a self, _key: &'a str) -> BoxFuture<'a, Result<bool, String>> {
        Box::pin(async { Ok(true) })
    }
}
#[derive(Clone)]
pub(crate) struct Delivery {
    pub ews_keys: Option<Arc<dyn EwsApproverKeys>>,
    pub proxy_routes: Option<Arc<crate::proxy_rcpt::InboundRoutes>>,
    pub auth: Option<crate::mail_auth::MailAuth>,
    pub flags: Option<Arc<dyn crate::submission::Flags>>,
    pub spam_batch: Option<Arc<tokio::sync::Mutex<setjoin_spam::Batch>>>,
    pub inbound: Arc<crate::inbound::Pipeline>,
    pub recipients: Vec<String>,
    pub spf: &'static str,
    pub db: Option<WorkerPool>,
    pub features: DeliveryFeatures,
    pub events: Option<Arc<dyn DeliveryEvents>>,
    pub blobs: Option<Arc<dyn RawBlobs>>,
}
struct Prepared {
    ordinal: usize,
    to: String,
    from: String,
    sender: String,
    suppress_vacation: bool,
    mailbox_id: i64,
    user_id: Option<i64>,
    dkim: crate::mail_auth::DkimVerification,
    raw_ref: String,
    data: Vec<u8>,
    body_message: Vec<u8>,
    params: String,
    moderation: bool,
    condemned: Vec<u8>,
}

enum PrepareOutcome {
    Ready(Box<Prepared>),
    PhishDrop,
}

/// Read the complete original header section before SMTP rewrites. Ambiguous
/// fields suppress this optional response without rejecting the message.
pub(super) fn suppress_vacation(data: &[u8]) -> bool {
    if mime::header_folding_abuse_guard::validate_headers(data).is_err() {
        return true;
    }
    let Some(end) = data.windows(4).position(|part| part == b"\r\n\r\n") else {
        return true;
    };
    let unfolded = mime::unfold_headers(&data[..end]);
    let Ok(headers) = std::str::from_utf8(&unfolded) else {
        return true;
    };
    let mut seen_auto = false;
    let mut suppress = crate::inbound::loop_breaker::Suppression::default();
    for line in headers.lines() {
        let Some((name, value)) = line.split_once(':') else {
            return true;
        };
        if name.eq_ignore_ascii_case("Auto-Submitted") && std::mem::replace(&mut seen_auto, true) {
            return true;
        }
        if name
            .get(..5)
            .is_some_and(|prefix| prefix.eq_ignore_ascii_case("List-"))
            || ["X-Loop", "X-Autoreply", "X-Autorespond"]
                .iter()
                .any(|field| name.eq_ignore_ascii_case(field))
        {
            return true;
        }
        suppress.observe(name, value);
    }
    suppress.auto_reply || suppress.oof
}

impl Delivery {
    /// Atomic multi-recipient delivery (#270 item 4):
    /// 1. Run all pre-commit authentication, security, scoring, AV/sandbox,
    ///    link-protection, and blob upload work (up to 8 in parallel).
    /// 2. If ANY recipient fails, return the failure before opening any DB
    ///    delivery transaction.
    /// 3. Commit all recipients in mailbox_id order with one receipt. A
    ///    pre-commit failure rolls back every recipient. A lost COMMIT reply
    ///    can leave a durable delivery even though the client receives 451.
    /// 4. After confirmation run the blob re-PUT fence, webhook events and iMIP.
    pub async fn deliver_all(
        &self,
        from: &str,
        helo: &str,
        ip: &str,
        data: &[u8],
        batch: crate::ProxyBatch,
    ) -> Result<(), Failure> {
        let headers = crate::message::Headers::parse(data).ok_or(Failure::InvalidHeaders)?;
        let suppress = from.is_empty() || from == "<>" || suppress_vacation(data);
        let mut rcpts = self.recipients.iter().map(String::as_str).enumerate();
        let mut tasks = FuturesUnordered::new();
        for recipient in rcpts.by_ref().take(8) {
            tasks.push(self.prepare(from, recipient, helo, ip, data, (&headers, suppress)));
        }
        let mut first_err: Option<Failure> = None;
        let mut phish_dropped = false;
        let mut prepared = Vec::with_capacity(self.recipients.len());
        while let Some(outcome) = tasks.next().await {
            let outcome = match outcome {
                Ok(PrepareOutcome::PhishDrop) => {
                    phish_dropped = true;
                    // #544 (owner-approved security fix 2026-11-05): an
                    // anti-phish rejection is a refusal, never a 250 that
                    // silently drops the mail.
                    Err(Failure::AntiPhishRejected)
                }
                Ok(PrepareOutcome::Ready(p)) => Ok(*p),
                Err(error) => Err(error),
            };
            match outcome {
                Ok(p) => prepared.push(p),
                Err(err) => {
                    if first_err.is_none()
                        || matches!(err, Failure::DmarcRejected)
                        || (matches!(err, Failure::GroupRejected)
                            && !matches!(first_err, Some(Failure::DmarcRejected)))
                    {
                        first_err = Some(err);
                    }
                }
            }
            if let Some(recipient) = rcpts.next() {
                tasks.push(self.prepare(from, recipient, helo, ip, data, (&headers, suppress)));
            }
        }
        if let Some(err) = first_err {
            return Err(if phish_dropped && matches!(err, Failure::DmarcRejected) {
                Failure::DmarcAntiPhishRejected
            } else {
                err
            });
        }
        if prepared.is_empty() {
            return if batch.claims.is_empty() {
                Ok(())
            } else {
                Err(Failure::Other)
            };
        }
        prepared.sort_by_key(|p| (p.mailbox_id, p.ordinal));
        let db = self.db.as_ref().ok_or(Failure::Other)?;
        let mut retried = false;
        let committed = loop {
            use std::time::Duration;
            let mut tx = db
                .begin_read_committed_write_bounded_with(
                    Duration::from_secs(30),
                    Some(Duration::from_secs(30)),
                    Some(Duration::from_secs(3)),
                )
                .await
                .map_err(|_| Failure::Other)?;
            match self.deliver_in_tx(&mut tx, &prepared, &batch).await {
                Ok(results) => {
                    // No retry beyond this boundary, including an unknown COMMIT.
                    crate::accept_data(tx, setjoin_pg::MailEffect::SmtpInbound)
                        .await
                        .map_err(|_| Failure::Other)?;
                    break results;
                }
                Err(error) => {
                    let rolled_back = tx.rollback().await.is_ok();
                    if rolled_back && !retried && error.retryable() {
                        retried = true;
                        continue;
                    }
                    if matches!(&error, Failure::Fence | Failure::FenceDatabase(_)) {
                        eprintln!("setjoin-smtp: EWS cutover verification failed, DATA deferred");
                    }
                    return Err(error);
                }
            }
        };
        for (p, item) in prepared.into_iter().zip(committed) {
            // Post-commit fence (#551): if an orphan cleaner raced between initial PUT and
            // acquiring the commit advisory lock, re-PUT from memory now that the live row is committed.
            if let Some(blobs) = &self.blobs {
                let needs_reput = match blobs.exists(&p.raw_ref).await {
                    Ok(true) => false,
                    Ok(false) | Err(_) => true,
                };
                if needs_reput {
                    // #303 item 2: the DB transaction already committed; log a re-PUT error
                    // instead of returning 451 and triggering duplicate retry delivery.
                    if let Err(err) = blobs.put(&p.raw_ref, &p.data).await {
                        eprintln!(
                            "setjoin-smtp: post-commit blob re-PUT failed for {} (tx already committed): {err}",
                            p.raw_ref
                        );
                    }
                }
            }
            if item.outcome == Outcome::Delivered && !item.enrolled {
                if let (Some(events), Some(user), Some(mailbox)) =
                    (&self.events, item.user, item.mailbox)
                {
                    events.received(user, mailbox, &p.from, &p.to).await;
                }
            }
            if item.outcome == Outcome::Delivered {
                crate::inbound::imip::process(
                    &self.inbound,
                    db,
                    &p.body_message,
                    crate::inbound::imip::Transport {
                        envelope: &p.from,
                        from: &p.sender,
                        spf: self.spf == "pass",
                        dkim: &p.dkim,
                        recipients: &self.recipients,
                        to: &p.to,
                    },
                )
                .await;
            }
        }
        Ok(())
    }

    async fn deliver_in_tx(
        &self,
        tx: &mut WorkerTx,
        prepared: &[Prepared],
        batch: &crate::ProxyBatch,
    ) -> Result<Vec<InboundResult>, Failure> {
        let initial = plan(tx, prepared, self.features.vacation).await?;
        // Bind claims to the original RCPT before any routing row is locked.
        let mut claims = BTreeSet::new();
        for p in prepared {
            if let Some(c) = batch.claim(p.ordinal) {
                let root = initial.targets.get(&p.mailbox_id).ok_or(Failure::Changed)?;
                if c.owner.tenant != root.tenant
                    || c.owner.mailbox != root.mailbox
                    || Some(c.owner.user) != root.user
                    || c.owner.primary != p.to
                    || !claims.insert(c.ordinal)
                {
                    return Err(Failure::Other);
                }
            }
        }
        if claims.len() != batch.claims.len() {
            return Err(Failure::Other);
        }
        prelock(tx, prepared, &initial).await?;
        batch.prelock(tx).await?;
        if initial != plan(tx, prepared, self.features.vacation).await? {
            return Err(Failure::Changed);
        }
        let targets = initial
            .targets
            .values()
            .map(|t| {
                let target = EwsTarget {
                    mailbox_id: t.mailbox,
                    tenant_id: t.tenant,
                    user_id: t.user,
                };
                (t.mailbox, target)
            })
            .collect();
        let mut fences = lock_ews_targets(tx, &targets, self.ews_keys.as_deref()).await?;
        for (guc, skip) in skip_guc_updates(&self.features) {
            tx.set_skip_guc(guc, skip)
                .await
                .map_err(|_| Failure::Other)?;
        }
        let mut results = Vec::with_capacity(prepared.len());
        for p in prepared {
            let root = initial.targets.get(&p.mailbox_id).ok_or(Failure::Changed)?;
            let claim = batch.claim(p.ordinal);
            if let Some(routes) = &self.proxy_routes {
                if !routes.current_binding()
                    || !root.email.eq_ignore_ascii_case(&p.to)
                    || !routes
                        .local(&p.to)
                        .is_ok_and(|(user, to)| Some(user) == root.user && to == p.to)
                {
                    return Err(Failure::Other);
                }
            }
            let result = reduce(tx, p).await?;
            if !result.matches(
                &p.to,
                root,
                claim.is_some() || self.proxy_routes.is_some(),
                p.moderation && p.condemned.is_empty(),
            ) {
                return Err(Failure::Other);
            }
            results.push(result);
        }
        let mut proofs = Vec::new();
        let mut seen = BTreeSet::new();
        let mut vacation = BTreeMap::new();
        for (p, result) in prepared.iter().zip(&results) {
            for leaf in &result.evidence.leaves {
                let (id, at) = leaf.locator().ok_or(Failure::Other)?;
                let target = initial
                    .targets
                    .get(&leaf.subject_mailbox_id)
                    .ok_or(Failure::Changed)?;
                if !initial.leaves.contains(&(p.mailbox_id, target.mailbox))
                    || target.user != leaf.subject_user_id
                    || (result.outcome == Outcome::Expanded && target.email != leaf.envelope_to)
                    || !seen.insert((target.mailbox, id))
                    || (leaf.discard.is_some() && !self.features.rules)
                {
                    return Err(Failure::Changed);
                }
                if let Some(reply) = &leaf.vacation {
                    if p.suppress_vacation || !self.features.vacation || leaf.discard.is_some() {
                        return Err(Failure::Changed);
                    }
                    reply.collect(&initial, target.mailbox, &mut vacation)?;
                }
                proofs.push(CopyProof {
                    mailbox_id: target.mailbox,
                    user_id: target.user,
                    message_id: id,
                    received_at: at,
                    rule_id: leaf.discard.as_ref().map(|d| d.rule_id),
                    publication_to: result.enrolled.then_some(p.to.as_str()),
                    raw_ref: &p.raw_ref,
                });
            }
        }
        if initial != plan(tx, prepared, self.features.vacation).await? {
            return Err(Failure::Changed);
        }
        journal_survivors(tx, &initial, &mut fences, &proofs, vacation).await?;
        verify_copies(tx, &proofs).await?;
        batch.revalidate(tx).await?;
        if self
            .proxy_routes
            .as_ref()
            .is_some_and(|routes| !routes.current_binding())
        {
            return Err(Failure::Other);
        }
        Ok(results)
    }

    async fn prepare(
        &self,
        from: &str,
        (ordinal, to): (usize, &str),
        helo: &str,
        ip: &str,
        data: &[u8],
        (headers, suppress): (&crate::message::Headers, bool),
    ) -> Result<PrepareOutcome, Failure> {
        let db = self
            .db
            .as_ref()
            .ok_or("SMTP worker database is not configured")?;
        let dkim = if let Some(auth) = &self.auth {
            auth.delivery_dkim(data).await
        } else {
            Default::default()
        };
        let sender = headers.from.clone();
        let sender_name = headers.from_name.as_str();
        let dmarc = if let Some(auth) = &self.auth {
            auth.delivery_dmarc(db, &sender, &headers.message_id, self.spf, from, &dkim)
                .await
        } else {
            Default::default()
        };
        if dmarc.reject {
            return Err(Failure::DmarcRejected);
        }
        let sealed = if let Some(auth) = &self.auth {
            auth.delivery_arc(
                db,
                data,
                &sender,
                from,
                self.spf,
                dmarc.result,
                helo,
                ip,
                to,
            )
            .await
        } else {
            None
        };
        let data = sealed.as_deref().unwrap_or(data);
        let now = jiff::Timestamp::now().to_zoned(jiff::tz::TimeZone::UTC);
        let trace = format!(
            "Received: from {helo} ({ip} [{ip}]) by mailserver\r\n\tvia SMTP; {}\r\n",
            now.strftime("%a, %d %b %Y %H:%M:%S %z")
        );
        let mut message = trace.into_bytes();
        if !from.is_empty() && from != "<>" {
            message.extend_from_slice(b"Return-Path: <");
            message.extend_from_slice(from.as_bytes());
            message.extend_from_slice(b">\r\n");
        }
        message.extend_from_slice(data);
        let trace_end = message.len() - data.len();
        let mut message_id = headers.message_id.clone();
        if message_id.is_empty() {
            use ring::rand::SecureRandom;
            let mut id = [0u8; 16];
            ring::rand::SystemRandom::new()
                .fill(&mut id)
                .map_err(|_| "randomness unavailable")?;
            message_id = format!("<{}@mailserver>", hex(&id))
        }
        let enabled = |key: &str| self.flags.as_ref().is_some_and(|f| f.enabled(key));
        let resolved_rcpt = if let Some(routes) = &self.proxy_routes {
            let (owner, primary) = routes.local(to).map_err(|_| Failure::Other)?;
            if primary != to {
                return Err(Failure::Other);
            }
            let mailbox = routes
                .mailbox(db, owner, primary)
                .await
                .map_err(|_| Failure::Other)?;
            Some((mailbox, Some(owner)))
        } else {
            resolve_recipient_mailbox(db, to).await
        };
        let resolved_mailbox_id = resolved_rcpt.map_or(0, |(mb, _)| mb);
        let resolved_user_id = resolved_rcpt.and_then(|(_, u)| u);
        let smime = if enabled("feature.smime_verify") {
            self.inbound.smime(db, to, &sender, &message, true).await
        } else {
            None
        };
        let mutate_body = smime.as_ref().is_none_or(|s| s.status != "valid");
        let (phish, evidence) = self
            .inbound
            .phish(
                db,
                self.flags.as_deref(),
                resolved_mailbox_id,
                sender_name,
                &sender,
            )
            .await;
        if phish == crate::inbound::Verdict::Reject {
            return Ok(PrepareOutcome::PhishDrop);
        }
        let warned = (mutate_body && phish == crate::inbound::Verdict::Warn)
            .then(|| crate::inbound::inject(data, &evidence));
        let data = warned.as_deref().unwrap_or(data);
        let list_id = &headers.list_id;
        let mut external = false;
        let mut spoof = false;
        if enabled("feature.external_sender_warn") {
            external = if let Some((_, domain)) =
                sender.rsplit_once('@').filter(|(_, d)| !d.is_empty())
            {
                crate::worker_query(db, "SELECT NOT EXISTS(SELECT 1 FROM domains WHERE is_local=TRUE AND lower(name)=lower($1))", &[(&domain, Type::TEXT)]).await
                    .ok().and_then(|r| r.first().map(|r| r.get::<_, bool>(0))).unwrap_or(false)
            } else {
                true
            };
            if external && !sender_name.is_empty() && enabled("feature.external_sender_name_spoof")
            {
                spoof = crate::worker_query(
                    db,
                    "SELECT EXISTS(SELECT 1 FROM users WHERE lower(display_name)=lower($1))",
                    &[(&sender_name, Type::TEXT)],
                )
                .await
                .ok()
                .and_then(|r| r.first().map(|r| r.get::<_, bool>(0)))
                .unwrap_or(false);
            }
        }
        let (mut spam_score, mut spam_symbols) = (0.0f64, Vec::<String>::new());
        let mut rbl = Vec::new();
        if enabled("feature.rbl") {
            if let (Some(auth), Ok(ip)) = (&self.auth, ip.parse::<std::net::IpAddr>()) {
                let reverse = match ip.to_canonical() {
                    std::net::IpAddr::V4(ip) => ip
                        .octets()
                        .iter()
                        .rev()
                        .map(u8::to_string)
                        .collect::<Vec<_>>()
                        .join("."),
                    std::net::IpAddr::V6(ip) => ip
                        .octets()
                        .iter()
                        .rev()
                        .flat_map(|b| [format!("{:x}", b & 15), format!("{:x}", b >> 4)])
                        .collect::<Vec<_>>()
                        .join("."),
                };
                for provider in [
                    "zen.spamhaus.org",
                    "bl.spamcop.net",
                    "b.barracudacentral.org",
                ] {
                    if auth
                        .dns
                        .lookup(
                            crate::mail_auth::DnsType::Ip,
                            &format!("{reverse}.{provider}"),
                        )
                        .await
                        .is_ok()
                    {
                        rbl.push(provider);
                    }
                }
            }
        }
        if enabled("feature.spam_scoring") {
            spam_score += rbl.len() as f64 * 2.0;
            spam_symbols.extend(rbl.into_iter().map(|p| format!("RBL_{p}")));
            if mime::extract_header(data, "Message-Id").is_empty() {
                spam_score += 1.0;
                spam_symbols.push("MISSING_MID".into());
            }
            if mime::extract_header(data, "Date").is_empty() {
                spam_score += 0.5;
                spam_symbols.push("MISSING_DATE".into());
            }
            if mime::extract_body_text(data).is_empty() && !mime::extract_body_html(data).is_empty()
            {
                spam_score += 1.0;
                spam_symbols.push("HTML_ONLY".into());
            }
            let raw_subject = &headers.subject;
            let subject = raw_subject.to_ascii_lowercase();
            if [
                "viagra",
                "cialis",
                "lottery",
                "winner",
                "million",
                "urgent",
                "click here",
                "act now",
            ]
            .iter()
            .any(|k| subject.contains(k))
            {
                spam_score += 1.5;
                spam_symbols.push("SUSPICIOUS_SUBJECT".into());
            }
            // #325: evaluate ALL_CAPS on the original (non-lowercased) subject.
            let caps = raw_subject
                .chars()
                .filter(|c| c.is_ascii_uppercase())
                .count();
            if !raw_subject.is_empty() && (caps as f64) / (raw_subject.len() as f64) > 0.7 {
                spam_score += 1.0;
                spam_symbols.push("ALL_CAPS".into());
            }
        }
        if enabled("feature.spam_ml_detectors") {
            let (score, symbols) = crate::inbound::scoring::detectors(
                data,
                from,
                &sender,
                &self.recipients,
                self.spf == "pass",
                dkim.result == "pass",
            );
            spam_score += score;
            spam_symbols.extend(symbols);
        }
        let mut condemned = if enabled("feature.clamav") {
            if let Some(clamd) = &self.inbound.clamav {
                clamd
                    .scan(data)
                    .await
                    .unwrap_or_else(|_| b"ClamAV:unavailable".to_vec())
            } else {
                Vec::new()
            }
        } else {
            Vec::new()
        };
        if let Some(cape) = self
            .inbound
            .sandbox
            .as_ref()
            .filter(|_| condemned.is_empty() && crate::inbound::risky(data))
        {
            if let Some(action) = sandbox_action(db, to).await? {
                if let Some((malicious, name)) = cape.analyze(data).await {
                    if malicious && action == "reject" {
                        return Err(Failure::SandboxRejected);
                    }
                    condemned = format!(
                        "Sandbox:{}{name}",
                        if malicious { "" } else { "Suspicious:" }
                    )
                    .into_bytes();
                }
            }
        }
        let mut linked = None;
        if mutate_body && enabled("feature.link_protect_rewrite") {
            if let Some(links) = self
                .inbound
                .config
                .links
                .as_ref()
                .filter(|k| !k.key.is_empty())
            {
                match links.rewrite(
                    data,
                    &self.inbound.config.internal_domains,
                    &message_id,
                    resolved_mailbox_id,
                ) {
                    Ok((bytes, count)) if count > 0 => linked = Some(bytes),
                    Err(_) if condemned.is_empty() => condemned = b"MIME:unparseable".to_vec(),
                    _ => {}
                }
            }
        }
        // Index rewritten body parts while retaining the authenticated headers.
        let rewritten_message = linked.as_ref().map(|bytes| {
            let mut rebuilt = message[..trace_end].to_vec();
            rebuilt.extend_from_slice(bytes);
            rebuilt
        });
        let body_message = rewritten_message.as_deref().unwrap_or(&message).to_vec();
        let data = linked.as_deref().unwrap_or(data).to_vec();
        let raw_ref = format!("inbound/{}", hex(&Sha256::digest(&data)));
        let (body_text, body_html) = crate::message::body(&body_message);
        let addresses =
            |raw: &str| serde_json::from_str::<Value>(raw).map_err(|_| Failure::InvalidHeaders);
        let suppress_vacation = suppress || !condemned.is_empty() || dmarc.quarantine;
        let mut params = json!({
         "p_raw_ref":raw_ref,"p_message_id":message_id,"p_from_addr":sender,"p_from_name":sender_name,"p_rcpt_addr":to,
         "p_to_addrs":addresses(&headers.to)?,"p_cc_addrs":addresses(&headers.cc)?,"p_bcc_addrs":addresses(&headers.bcc)?,
         "p_subject":headers.subject,"p_in_reply_to":headers.in_reply_to,"p_references_hdr":headers.references,
         "p_body_text":body_text,"p_body_html":body_html,
         "p_size_bytes":data.len(),"p_has_attachments":crate::message::has_attachments(&data),"p_sent_at":now.timestamp().to_string(),
         "p_spf_result":self.spf,"p_dkim_result":dkim.result,"p_dmarc_result":dmarc.result,"p_spam_score":spam_score,"p_spam_headers":if spam_symbols.is_empty(){Value::Null}else{json!(spam_symbols)},
         "p_vote_response":headers.vote,"p_crypto_type":crypto_type(&headers.content_type),
         "p_is_external":external,"p_sender_display_name":sender_name,"p_is_name_spoof":spoof,"p_depth":0,
         "p_suppress_vacation":suppress_vacation,
         "p_list_id":if list_id.is_empty(){Value::Null}else{json!(list_id)},
         "p_smime_status":null,"p_smime_signer_email":null,"p_smime_signer_cn":null,"p_smime_issuer_cn":null
        });
        if let Some(smime) = &smime {
            params["p_smime_status"] = json!(smime.status);
            for (key, value) in [
                ("p_smime_signer_email", &smime.email),
                ("p_smime_signer_cn", &smime.cn),
                ("p_smime_issuer_cn", &smime.issuer),
            ] {
                if !value.is_empty() {
                    params[key] = json!(value);
                }
            }
        }
        // #271 item 6, #325 item 3: apply per-user sender lists and FTRL across
        // alias, direct mailbox, and catch-all recipients.
        if let Some(user) = resolved_user_id {
            let mut listed = false;
            for (kind, symbol) in [("blocked", "USER_BLOCKED"), ("safe", "USER_SAFE")] {
                let entries = crate::worker_query(
                    db,
                    "SELECT EXISTS(SELECT 1 FROM user_sender_list WHERE user_id=$1 AND sender=$2 AND list_type=$3)",
                    &[(&user, Type::INT8), (&sender, Type::TEXT), (&kind, Type::TEXT)],
                )
                .await;
                if entries.ok().is_some_and(|rows| {
                    rows.first()
                        .is_some_and(|r| r.try_get::<_, bool>(0).unwrap_or(false))
                }) {
                    listed = true;
                    let score = params["p_spam_score"].as_f64().unwrap_or(0.0);
                    params["p_spam_score"] = json!(if kind == "blocked" {
                        score.max(10.0)
                    } else {
                        score.min(1.0)
                    });
                    append_symbol(&mut params, symbol);
                    break;
                }
            }
            if !listed && enabled("feature.ml_spam") {
                if let Some(batch) = &self.spam_batch {
                    if let Ok(score) = batch.lock().await.score(user, &data, true).await {
                        if score > 0.7 {
                            params["p_spam_score"] =
                                json!(params["p_spam_score"].as_f64().unwrap_or(0.0).max(7.0));
                            append_symbol(&mut params, "FTRL_SPAM");
                        }
                    }
                }
            }
        }
        if dmarc.quarantine {
            let score = params["p_spam_score"].as_f64().unwrap_or(0.0).max(10.0);
            params["p_spam_score"] = json!(score);
            params["p_dmarc_result"] = json!("fail");
        }
        if let Some(blobs) = &self.blobs {
            blobs.put(&raw_ref, &data).await?
        }
        let moderation = enabled("approval.group_moderation");
        Ok(PrepareOutcome::Ready(Box::new(Prepared {
            ordinal,
            to: to.to_owned(),
            from: from.to_owned(),
            sender,
            suppress_vacation,
            mailbox_id: resolved_mailbox_id,
            user_id: resolved_user_id,
            dkim,
            raw_ref,
            data,
            body_message,
            params: params.to_string(),
            moderation,
            condemned,
        })))
    }
}
fn append_symbol(params: &mut Value, symbol: &str) {
    let mut symbols = params["p_spam_headers"]
        .as_array()
        .cloned()
        .unwrap_or_default();
    symbols.push(json!(symbol));
    params["p_spam_headers"] = json!(symbols);
}
fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}
fn crypto_type(ct: &str) -> &'static str {
    let ct = ct.to_lowercase();
    if ct.contains("application/pkcs7-mime") || ct.contains("application/x-pkcs7-mime") {
        if ct.contains("smime-type=signed-data") {
            return "smime-signed";
        }
        return "smime-encrypted";
    }
    for (needle, kind) in [
        ("application/pkcs7-signature", "smime-signed"),
        ("application/x-pkcs7-signature", "smime-signed"),
        ("application/pgp-encrypted", "pgp-encrypted"),
        ("application/pgp-signature", "pgp-signed"),
    ] {
        if ct.contains(needle) {
            return kind;
        }
    }
    "none"
}
#[cfg_attr(test, derive(Debug))]
pub(crate) enum Failure {
    InvalidHeaders,
    GroupRejected,
    DmarcAntiPhishRejected,
    AntiPhishRejected,
    DmarcRejected,
    SandboxRejected,
    Database(setjoin_pg::StatementFailure),
    FenceDatabase(setjoin_pg::StatementFailure),
    Fence,
    Changed,
    Other,
}
impl Failure {
    fn retryable(&self) -> bool {
        match self {
            Self::Changed => true,
            Self::Database(error) | Self::FenceDatabase(error) => {
                matches!(error.sqlstate.as_deref(), Some("40P01" | "40001" | "55P03"))
            }
            _ => false,
        }
    }
}
impl From<String> for Failure {
    fn from(_: String) -> Self {
        Self::Other
    }
}
impl From<&str> for Failure {
    fn from(_: &str) -> Self {
        Self::Other
    }
}
pub(crate) fn failure(error: &Failure) -> &'static str {
    match error {
        Failure::InvalidHeaders => "554 5.6.0 Invalid message headers\r\n",
        Failure::GroupRejected => {
            "550 5.7.1 Message rejected: sender not permitted to post to this group\r\n"
        }
        Failure::DmarcAntiPhishRejected | Failure::AntiPhishRejected => {
            "550 Message rejected per anti-phishing policy\r\n"
        }
        Failure::DmarcRejected => "550 Message rejected per DMARC policy\r\n",
        Failure::SandboxRejected => "550 5.7.1 Message rejected by malware sandbox policy\r\n",
        Failure::Database(error) => crate::reducer_reply::project(error),
        Failure::Other | Failure::Changed | Failure::Fence | Failure::FenceDatabase(_) => {
            crate::reducer_reply::TEMPORARY
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const TO: &str = "ada@example.test";
    const AT: &str = "2026-12-28T12:34:56.123456+00:00";

    #[test]
    fn sandbox_lookup_failure_defers_delivery() {
        for result in [Err("lookup failed".to_owned()), Ok(Vec::new())] {
            let error = decode_sandbox_action(result).unwrap_err();
            assert!(failure(&error).starts_with("451 "));
        }
    }

    // The inbound DATA contract binds every RCPT to the live mailbox and
    // owner. Commit fixture changes on a different connection between reads.
    #[tokio::test]
    async fn routing_rechecks_each_address_and_expands_the_whole_envelope() {
        use futures_util::FutureExt;
        use setjoin_conformance::harness::Db;

        let Some(db) = Db::for_case("smtp-inbound-routing") else {
            return;
        };
        let worker = db.worker.as_deref().expect("DB_WORKER_DSN required");
        let pool = WorkerPool::from_dsn(worker, 1).unwrap();
        let owner = db.connect().await.unwrap();
        let lifecycle_flag = async || {
            owner
                .query_one(
                    "SELECT enabled FROM public.feature_toggles
                     WHERE key='feature.mailbox_lifecycle_retention'",
                    &[],
                )
                .await
                .unwrap()
                .get::<_, bool>(0)
        };
        let original_flag = lifecycle_flag().await;
        owner
            .batch_execute(concat!(
                include_str!("../oracle/seed.sql"),
                "UPDATE domains SET catch_all_mailbox_id=9348023,
                    sandbox_enabled=true,sandbox_action='reject' WHERE id=9348001;
                 INSERT INTO domains(id,name,is_local,catch_all_mailbox_id)
                 VALUES (9348004,'SMTP1-CATCH.TEST',true,9348022);"
            ))
            .await
            .unwrap();
        let result = std::panic::AssertUnwindSafe(async {
            let action = sandbox_action(&pool, "alias@SmTp1.Test").await.unwrap();
            assert_eq!(action.as_deref(), Some("reject"));
            let disabled = sandbox_action(&pool, "bob@SMTP1-OTHER.TEST").await.unwrap();
            assert_eq!(disabled, None);
            let ambiguous = sandbox_action(&pool, "other@smtp1-CATCH.test")
                .await
                .unwrap_err();
            assert!(failure(&ambiguous).starts_with("451 "));
            check_routing_snapshots(&pool, &owner).await;
        })
        .catch_unwind()
        .await;
        owner
            .batch_execute(
                "DELETE FROM distribution_groups WHERE mailbox_id IN (9348022,9348023);
                 DELETE FROM aliases WHERE mailbox_id=9348021;
                 UPDATE domains SET catch_all_mailbox_id=NULL WHERE id BETWEEN 9348001 AND 9348004;
                 DELETE FROM mailboxes WHERE id BETWEEN 9348021 AND 9348023;
                 DELETE FROM users WHERE id BETWEEN 9348011 AND 9348013;
                 DELETE FROM domains WHERE id BETWEEN 9348001 AND 9348004;",
            )
            .await
            .unwrap();
        assert_eq!(lifecycle_flag().await, original_flag);
        if let Err(panic) = result {
            std::panic::resume_unwind(panic);
        }
    }

    // Only the expanded plan reads public.rules for vacation destinations.
    // PostgreSQL holds that relation lock until the worker transaction ends.
    async fn holds_rules_read_lock(tx: &mut WorkerTx) -> bool {
        let rows = tx
            .query(
                "SELECT EXISTS (SELECT 1 FROM pg_catalog.pg_locks
                  WHERE pid=pg_catalog.pg_backend_pid() AND locktype='relation'
                    AND relation='public.rules'::regclass AND mode='AccessShareLock' AND granted)",
                &[],
            )
            .await
            .unwrap();
        rows[0].get(0)
    }

    async fn current_jit(tx: &mut WorkerTx) -> String {
        let rows = tx
            .query("SELECT pg_catalog.current_setting('jit')", &[])
            .await
            .unwrap();
        rows[0].get(0)
    }

    async fn check_routing_snapshots(pool: &WorkerPool, owner: &tokio_postgres::Client) {
        const A: i64 = 9348021;
        const B: i64 = 9348022;
        const C: i64 = 9348023;
        let target = |mailbox, tenant, user, email: &str| Target {
            mailbox,
            tenant,
            user: Some(user),
            email: email.to_owned(),
            group: None,
        };
        let alice = target(A, 9348001, 9348011, "alice@smtp1.test");
        let mut bob = target(B, 9348002, 9348012, "bob@smtp1-other.test");
        let mut closed = target(C, 9348001, 9348013, "closed@smtp1.test");
        let recipient = |ordinal, root: &Target, to: &str| Prepared {
            ordinal,
            to: to.to_owned(),
            from: closed.email.clone(),
            sender: String::new(),
            suppress_vacation: false,
            mailbox_id: root.mailbox,
            user_id: root.user,
            dkim: Default::default(),
            raw_ref: String::new(),
            data: Vec::new(),
            body_message: Vec::new(),
            params: String::new(),
            moderation: false,
            condemned: Vec::new(),
        };

        // Explicit routes beat the other catch-all. Both spellings of the
        // catch-all domain match, so the lower domain id must win.
        let mut roots = [
            recipient(0, &alice, "ALICE@SMTP1.TEST"),
            recipient(1, &bob, &bob.email),
            recipient(2, &alice, "ALIAS@smtp1.test"),
            recipient(3, &alice, "ALIAS@smtp1.test"),
            recipient(4, &alice, "other@smtp1-CATCH.test"),
        ];
        // A DISTINCT projection would force every duplicate or second
        // address for A through group expansion even in an ordinary batch.
        let ids: Vec<_> = roots.iter().map(|r| r.mailbox_id).collect();
        let addresses: Vec<_> = roots.iter().map(|r| r.to.as_str()).collect();
        let senders = vec![closed.email.as_str(); roots.len()];
        let timeout = std::time::Duration::from_secs(30);
        let mut first = pool
            .begin_read_committed_write_bounded(timeout)
            .await
            .unwrap();
        let tx = &mut first;
        let initial_jit = current_jit(tx).await;
        let direct = tx
            .query(
                DIRECT_ROUTES,
                &[
                    (&ids, Type::INT8_ARRAY),
                    (&addresses, Type::TEXT_ARRAY),
                    (&senders, Type::TEXT_ARRAY),
                    (&true, Type::BOOL),
                ],
            )
            .await
            .unwrap();
        assert_eq!(direct.len(), roots.len());
        let ordinary = Plan {
            targets: BTreeMap::from([(A, alice.clone()), (B, bob.clone())]),
            leaves: BTreeSet::from([(A, A), (B, B)]),
            vacation_targets: BTreeSet::new(),
        };
        assert_eq!(plan(tx, &roots, true).await.unwrap(), ordinary);
        assert!(!holds_rules_read_lock(tx).await);
        assert_eq!(current_jit(tx).await, initial_jit);
        roots[3].user_id = bob.user;
        assert!(matches!(
            plan(tx, &roots, true).await,
            Err(Failure::Changed)
        ));
        assert_eq!(current_jit(tx).await, initial_jit);
        roots[3].user_id = alice.user;
        roots[3].mailbox_id = 0;
        assert!(matches!(
            plan(tx, &roots, true).await,
            Err(Failure::Changed)
        ));
        assert!(holds_rules_read_lock(tx).await);
        assert_eq!(current_jit(tx).await, "off");
        roots[3].mailbox_id = A;

        // A stale alias now points to C, then to no mailbox. A valid
        // primary for A in the same envelope cannot mask either mismatch.
        owner
            .batch_execute("DELETE FROM aliases WHERE mailbox_id=9348021")
            .await
            .unwrap();
        assert!(matches!(
            plan(tx, &roots, true).await,
            Err(Failure::Changed)
        ));
        owner
            .batch_execute("UPDATE domains SET catch_all_mailbox_id=NULL WHERE id=9348001")
            .await
            .unwrap();
        assert!(matches!(
            plan(tx, &roots, true).await,
            Err(Failure::Changed)
        ));

        let roots = &mut roots[..2];
        owner
            .batch_execute("INSERT INTO vacation_settings(mailbox_id,enabled) VALUES(9348022,true)")
            .await
            .unwrap();
        roots[1].suppress_vacation = true;
        assert_eq!(plan(tx, roots, true).await.unwrap(), ordinary);
        roots[1].suppress_vacation = false;
        first.rollback().await.unwrap();

        let mut second = pool
            .begin_read_committed_write_bounded(timeout)
            .await
            .unwrap();
        let tx = &mut second;
        assert_eq!(current_jit(tx).await, initial_jit);
        assert_eq!(plan(tx, roots, false).await.unwrap(), ordinary);
        assert!(!holds_rules_read_lock(tx).await);
        assert_eq!(current_jit(tx).await, initial_jit);
        let mut expanded = ordinary;
        expanded.targets.insert(C, closed.clone());
        expanded.vacation_targets.insert((B, C));
        assert_eq!(plan(tx, roots, true).await.unwrap(), expanded);
        assert!(holds_rules_read_lock(tx).await);
        assert_eq!(current_jit(tx).await, "off");

        // The same B now expands through group C to A. A is both a
        // direct recipient and a member, with no vacation edge from B.
        owner
            .batch_execute(
                "INSERT INTO distribution_groups(id,mailbox_id)
                   VALUES (9348041,9348022),(9348042,9348023);
                 INSERT INTO distribution_group_members(group_id,mailbox_id)
                   VALUES (9348041,9348023),(9348042,9348021);",
            )
            .await
            .unwrap();
        bob.group = Some(9348041);
        closed.group = Some(9348042);
        expanded.targets.insert(B, bob);
        expanded.targets.insert(C, closed);
        expanded.vacation_targets.clear();
        expanded.leaves = BTreeSet::from([(A, A), (B, A)]);
        assert_eq!(plan(tx, roots, true).await.unwrap(), expanded);

        owner
            .batch_execute(
                "UPDATE mailboxes SET receive_enabled=false WHERE id=9348021 AND user_id=9348011;
                 UPDATE mailbox_lifecycle SET delivery_state='rejecting' WHERE mailbox_id=9348021;",
            )
            .await
            .unwrap();
        assert!(matches!(
            plan(tx, &roots[..1], true).await,
            Err(Failure::Changed)
        ));

        // The delivery-mode reducer switches between receive_enabled and
        // delivery_state. Make them disagree and change only the flag in
        // the rollback-only worker transaction.
        owner
            .batch_execute(
                "UPDATE mailboxes SET receive_enabled=true WHERE id=9348021 AND user_id=9348011;
                 UPDATE mailbox_lifecycle SET delivery_state='rejecting' WHERE mailbox_id=9348021;",
            )
            .await
            .unwrap();
        for enabled in [false, true] {
            let changed = tx
                .execute(
                    "UPDATE public.feature_toggles SET enabled=$1
                     WHERE key='feature.mailbox_lifecycle_retention'",
                    &[(&enabled, Type::BOOL)],
                )
                .await
                .unwrap();
            assert_eq!(changed, 1);
            let state = tx
                .query(
                    "SELECT public.mailbox_lifecycle_enabled(),m.receive_enabled,l.delivery_state
                     FROM public.mailboxes m JOIN public.mailbox_lifecycle l ON l.mailbox_id=m.id
                     WHERE m.id=9348021 AND m.user_id=9348011",
                    &[],
                )
                .await
                .unwrap();
            assert_eq!(state.len(), 1);
            assert_eq!(state[0].get::<_, bool>(0), enabled);
            assert!(state[0].get::<_, bool>(1));
            assert_eq!(state[0].get::<_, &str>(2), "rejecting");
            let result = plan(tx, &roots[..1], true).await;
            if enabled {
                assert!(matches!(result, Err(Failure::Changed)));
            } else {
                assert_eq!(
                    result.unwrap(),
                    Plan {
                        targets: BTreeMap::from([(A, alice.clone())]),
                        leaves: BTreeSet::from([(A, A)]),
                        vacation_targets: BTreeSet::new(),
                    }
                );
            }
        }
        second.rollback().await.unwrap();
    }

    #[test]
    fn vacation_uses_all_unfolded_top_level_fields_only() {
        for field in [
            "Auto-Submitted: auto-replied",
            "aUtO-sUbMiTtEd:\r\n\tauto-generated; owner=x",
            "Auto-Submitted: extension",
            "Auto-Submitted:",
            "Auto-Submitted: no\r\nAuto-Submitted: no",
            "Auto-Submitted: no\r\nAuto-Submitted: auto-replied",
            "Auto-Submitted : no",
            "X-Auto-Response-Suppress: DR,\r\n  ooF",
            "X-Auto-Response-Suppress: autoreply",
            "Precedence: BuLk",
            "List-Id:",
            "List-Post: <mailto:list@example.test>",
            "LiSt-Unsubscribe-Post: List-Unsubscribe=One-Click",
            "X-Loop: auto-responder",
            "X-Autoreply: yes",
            "Subject: hidden\r\n Auto-Submitted: auto-replied",
        ] {
            assert!(
                suppress_vacation(format!("{field}\r\n\r\nbody").as_bytes()),
                "{field}"
            );
        }
        for field in [
            "Subject: ordinary",
            "Auto-Submitted: NO ; x=auto-replied",
            "Auto-Submitted:\r\n no",
            "X-Auto-Response-Suppress: DR, NDR",
        ] {
            let mut wire = format!("{field}\r\n\r\nAuto-Submitted: auto-replied\r\nList-Id: list")
                .into_bytes();
            wire.extend_from_slice(b"\r\n\0\xff");
            assert!(!suppress_vacation(&wire), "{field}");
        }
        assert!(suppress_vacation(b"From: a@test\r\n"));
        assert!(suppress_vacation(
            format!("X: {}\r\n\r\n", "a".repeat(999)).as_bytes()
        ));
    }

    #[test]
    fn vacation_requires_exact_unique_planned_nested_creates() {
        let mut plan = Plan::default();
        plan.vacation_targets.insert((71, 72));
        let copy = |mailbox_id, message_id, at: &str| VacationCopy {
            mailbox_id,
            message_id,
            received_at: at.to_owned(),
        };
        let response = |creates| Vacation {
            creates,
            raw_sha256: "a".repeat(64),
        };
        let valid = response(vec![copy(71, 50, AT), copy(72, 51, AT)]);
        let mut pending = VacationCopies::new();
        valid.collect(&plan, 71, &mut pending).unwrap();
        assert_eq!(pending.len(), 2);
        assert!(valid.collect(&plan, 71, &mut pending).is_err());
        for invalid in [
            vec![copy(72, 50, AT)],
            vec![copy(71, 50, AT), copy(73, 51, AT)],
            vec![copy(71, 50, AT), copy(72, 51, AT), copy(72, 51, AT)],
            vec![copy(71, 0, AT)],
            vec![copy(71, 50, "2026-12-28T12:34:56.1234567Z")],
        ] {
            assert!(response(invalid)
                .collect(&plan, 71, &mut VacationCopies::new())
                .is_err());
        }
    }

    fn root() -> Target {
        Target {
            tenant: 1,
            mailbox: 71,
            user: Some(7),
            email: TO.into(),
            group: None,
        }
    }

    fn direct(discarded: bool) -> InboundResult {
        let (outcome, message, received_at, discard) = if discarded {
            (
                Outcome::Discarded,
                None,
                None,
                Some(Discard {
                    rule_id: 3,
                    message_id: 42,
                    received_at: AT.into(),
                }),
            )
        } else {
            (Outcome::Delivered, Some(43), Some(AT.to_owned()), None)
        };
        let leaf = Leaf {
            outcome,
            envelope_to: TO.into(),
            subject_user_id: Some(7),
            subject_mailbox_id: 71,
            message_id: message,
            received_at: received_at.clone(),
            discard,
            vacation: None,
        };
        InboundResult {
            outcome,
            message,
            user: Some(7),
            mailbox: Some(71),
            enrolled: !discarded,
            received_at,
            evidence: Evidence {
                outcome: Some(outcome),
                group_id: None,
                envelope_to: TO.into(),
                leaves: vec![leaf],
            },
        }
    }

    #[test]
    fn proxy_discard_and_survivor_need_distinct_consistent_evidence() {
        let root = root();
        let mut discard = direct(true);
        let mut delivered = direct(false);
        assert!(discard.matches(TO, &root, true, false));
        assert!(delivered.matches(TO, &root, true, false));
        assert!(!discard.matches("alias@example.test", &root, true, false));
        assert!(!discard.matches(
            TO,
            &Target {
                user: Some(8),
                ..root.clone()
            },
            true,
            false
        ));
        delivered.enrolled = false;
        assert!(!delivered.matches(TO, &root, true, false));
        delivered.enrolled = true;
        delivered.message = Some(42);
        assert!(!delivered.matches(TO, &root, true, false));
        discard.enrolled = true;
        assert!(!discard.matches(TO, &root, true, false));
        discard.enrolled = false;
        discard.evidence.leaves[0].discard.as_mut().unwrap().rule_id = 0;
        assert!(!discard.matches(TO, &root, true, false));
        discard.evidence.leaves[0].discard = None;
        assert!(!discard.matches(TO, &root, true, false));
    }

    #[test]
    fn group_leaves_and_holds_cannot_satisfy_a_direct_claim() {
        let group = Target {
            group: Some(5),
            ..root()
        };
        let mut expanded = InboundResult {
            outcome: Outcome::Expanded,
            message: None,
            user: None,
            mailbox: None,
            received_at: None,
            enrolled: false,
            evidence: Evidence {
                outcome: Some(Outcome::Expanded),
                group_id: Some(5),
                envelope_to: TO.into(),
                leaves: direct(false).evidence.leaves,
            },
        };
        assert!(expanded.matches(TO, &group, false, false));
        assert!(!expanded.matches(TO, &group, true, false));
        expanded.outcome = Outcome::Held;
        expanded.evidence.outcome = None;
        assert!(!expanded.matches(TO, &group, false, true));
        expanded.evidence.leaves.clear();
        assert!(expanded.matches(TO, &group, false, true));
        assert!(!expanded.matches(TO, &group, true, true));
        assert!(!expanded.matches(TO, &group, false, false));
    }

    #[test]
    fn smtp_create_requires_a_checkpoint_and_sequence_capacity() {
        let head = |sequence| JournalHead {
            sequence,
            sha256: [1; 32],
        };
        assert!(writable_head(Some(head(0))));
        assert!(writable_head(Some(head(u32::MAX - 1))));
        assert!(!writable_head(Some(head(u32::MAX))));
        assert!(!writable_head(None));
        assert!(!writable_head(Some(JournalHead {
            sequence: 0,
            sha256: [0; 32],
        })));
    }

    #[test]
    fn smtp_restores_only_original_tagged_evidence_with_live_role_pins() {
        use aws_lc_rs::signature::{PqdsaKeyPair, ML_DSA_65_SIGNING};
        use setjoin_config_secret::artifact_signing::SigningKey;
        struct Keys([(ActorId, PublicKey); 2]);
        impl EwsApproverKeys for Keys {
            fn trusted_keys(
                &self,
                tenant: i64,
                mailbox: i64,
                run: i64,
                holder: i64,
            ) -> Option<[(ActorId, PublicKey); 2]> {
                ((tenant, mailbox, run, holder) == (1, 71, 11, 7)).then(|| self.0.clone())
            }
        }
        for algorithm in [SigningAlgorithm::Ed25519, SigningAlgorithm::MlDsa65] {
            let signer = |id: u8| {
                let key = match algorithm {
                    SigningAlgorithm::Ed25519 => SigningKey::from_ed25519_seed(&[id; 32]).unwrap(),
                    SigningAlgorithm::MlDsa65 => {
                        let pair = PqdsaKeyPair::from_seed(&ML_DSA_65_SIGNING, &[id; 32]).unwrap();
                        SigningKey::from_pkcs8(algorithm, pair.to_pkcs8v1().unwrap().as_ref())
                            .unwrap()
                    }
                };
                let actor = ActorId::new(i64::from(id)).unwrap();
                (
                    Approver {
                        actor,
                        public_key: key.public_key(),
                    },
                    key,
                )
            };
            let (customer_acceptance, customer) = signer(1);
            let (product_release, release) = signer(2);
            let mut keys = Keys([
                (customer_acceptance.actor, customer.public_key()),
                (product_release.actor, release.public_key()),
            ]);
            let owners = CutoverOwners {
                customer_acceptance,
                product_release,
            };
            let scope = FenceScope {
                tenant_id: 1,
                mailbox_id: 71,
                run_id: 11,
                holder_id: 7,
            };
            let mut fence = MailboxFence::new(scope, 1, 7).unwrap();
            fence.freeze_source(fence.version().unwrap(), 100).unwrap();
            let checkpoint = CutoverCheckpoint {
                run_id: 11,
                authority_epoch: 8,
                evidence_sha256: fence.bind_evidence([9; 32]).unwrap(),
                cutover_at: 101,
                rollback_until: 200,
                max_writes: 3,
                reversible_writes: [(Protocol::Smtp, WriteKind::Create)].into(),
            };
            let receipt = CutoverReceipt {
                signing_algorithm: Some(algorithm),
                customer_signature: checkpoint.sign_approval(&owners, &customer).unwrap(),
                release_signature: checkpoint.sign_approval(&owners, &release).unwrap(),
            };
            let signed = SignedCutover {
                checkpoint: &checkpoint,
                owners: &owners,
                receipt: &receipt,
                evidence_sha256: [9; 32],
            };
            fence
                .cutover(fence.version().unwrap(), signed, 101)
                .unwrap();
            let envelope = signed.envelope().unwrap();
            let version = fence.version().unwrap();
            let saved = || StoredFence {
                checkpoint: fence.checkpoint(),
                version,
                properties: [3; 32],
            };
            let check =
                |bytes: &[u8], pins: &Keys| restore(saved(), version, bytes, pins, &[], 102);
            assert_eq!(
                check(&envelope, &keys)
                    .unwrap()
                    .submission_version()
                    .unwrap(),
                version
            );
            let parsed: Value = serde_json::from_slice(&envelope).unwrap();
            assert_eq!(parsed["signing_algorithm"], algorithm.as_str());
            let mut stripped = parsed.clone();
            stripped
                .as_object_mut()
                .unwrap()
                .remove("signing_algorithm");
            let mut truncated = parsed.clone();
            truncated["customer"]["signature"]
                .as_array_mut()
                .unwrap()
                .pop();
            let mut damaged = parsed.clone();
            damaged["release"]["signature"][0] = json!(receipt.release_signature[0] ^ 1);
            let mut reordered = parsed.clone();
            reordered["customer"] = parsed["release"].clone();
            reordered["release"] = parsed["customer"].clone();
            for bad in [stripped, truncated, damaged, reordered] {
                assert!(matches!(
                    check(&serde_json::to_vec(&bad).unwrap(), &keys),
                    Err(Failure::Fence)
                ));
            }
            for tag in [
                Value::Null,
                json!("unknown"),
                json!("ed25519"),
                json!("ml-dsa-65"),
            ] {
                if tag != parsed["signing_algorithm"] {
                    let mut bad = parsed.clone();
                    bad["signing_algorithm"] = tag;
                    assert!(matches!(
                        check(&serde_json::to_vec(&bad).unwrap(), &keys),
                        Err(Failure::Fence)
                    ));
                }
            }
            let mut duplicate = br#"{"signing_algorithm":"ed25519","#.to_vec();
            duplicate.extend_from_slice(&envelope[1..]);
            let mut rewritten = envelope.clone();
            rewritten.push(b' ');
            for bad in [duplicate, rewritten, vec![b' '; 32768]] {
                assert!(matches!(check(&bad, &keys), Err(Failure::Fence)));
            }
            keys.0[1].1 = signer(3).1.public_key();
            assert!(matches!(check(&envelope, &keys), Err(Failure::Fence)));
        }
    }

    #[test]
    fn signed_replay_requires_independent_keys_and_current_head() {
        use ring::signature::{Ed25519KeyPair, KeyPair};
        struct Keys([(ActorId, [u8; 32]); 2]);
        impl EwsApproverKeys for Keys {
            fn approvers(
                &self,
                tenant: i64,
                mailbox: i64,
                run: i64,
                holder: i64,
            ) -> Option<[(ActorId, [u8; 32]); 2]> {
                ((tenant, mailbox, run, holder) == (1, 71, 11, 7)).then_some(self.0)
            }
        }
        let signer = |n: u8| {
            let key = Ed25519KeyPair::from_seed_unchecked(&[n; 32]).unwrap();
            let actor = ActorId::new(i64::from(n)).unwrap();
            (
                Approver::ed25519(actor, key.public_key().as_ref()).unwrap(),
                key,
            )
        };
        let (customer_acceptance, a) = signer(1);
        let (product_release, b) = signer(2);
        let owners = CutoverOwners {
            customer_acceptance,
            product_release,
        };
        let mut keys = Keys(
            [&owners.customer_acceptance, &owners.product_release]
                .map(|owner| (owner.actor, owner.public_key.as_bytes().try_into().unwrap())),
        );
        let scope = FenceScope {
            tenant_id: 1,
            mailbox_id: 71,
            run_id: 11,
            holder_id: 7,
        };
        let mut fence = MailboxFence::new(scope, 1, 7).unwrap();
        fence.freeze_source(fence.version().unwrap(), 100).unwrap();
        let checkpoint = CutoverCheckpoint {
            run_id: 11,
            authority_epoch: 8,
            evidence_sha256: fence.bind_evidence([9; 32]).unwrap(),
            cutover_at: 101,
            rollback_until: 200,
            max_writes: 3,
            reversible_writes: BTreeSet::from([(Protocol::Smtp, WriteKind::Create)]),
        };
        let digest = checkpoint.signing_digest(&owners, None).unwrap();
        let receipt = CutoverReceipt {
            signing_algorithm: None,
            customer_signature: a.sign(&digest).as_ref().to_vec(),
            release_signature: b.sign(&digest).as_ref().to_vec(),
        };
        let signed = SignedCutover {
            checkpoint: &checkpoint,
            owners: &owners,
            receipt: &receipt,
            evidence_sha256: [9; 32],
        };
        fence
            .cutover(fence.version().unwrap(), signed, 101)
            .unwrap();
        let envelope = serde_json::to_vec(&json!({
            "checkpoint":checkpoint,"evidence_sha256":signed.evidence_sha256,
            "customer":{"actor":1,"key_sha256":Sha256::digest(owners.customer_acceptance.public_key.as_bytes()).to_vec(),
                        "signature":receipt.customer_signature.as_slice()},
            "release":{"actor":2,"key_sha256":Sha256::digest(owners.product_release.public_key.as_bytes()).to_vec(),
                       "signature":receipt.release_signature.as_slice()}
        })).unwrap();
        assert_eq!(signed.envelope().unwrap(), envelope);
        let old = fence.version().unwrap();
        let anchor = StoredFence {
            checkpoint: fence.checkpoint(),
            version: old,
            properties: [3; 32],
        };
        let head = anchor.checkpoint.head.unwrap();
        assert_eq!(head.sequence, 0);
        assert_ne!(head.sha256, [0; 32]);
        let first = restore(anchor, old, &envelope, &keys, &[], 102).unwrap();
        assert_eq!(first.submission_version().unwrap(), old);
        for n in [1, 2] {
            let write = TargetWrite {
                protocol: Protocol::Smtp,
                authority_epoch: 8,
                mailbox_id: 71,
                operation_id: [n; 16],
                object_id: [n; 16],
                before: None,
                after: Some([n; 32]),
            };
            assert_eq!(
                fence
                    .append(fence.version().unwrap(), write)
                    .unwrap()
                    .sequence,
                u32::from(n)
            );
        }
        let latest = fence.version().unwrap();
        let saved = || StoredFence {
            checkpoint: fence.checkpoint(),
            version: latest,
            properties: [3; 32],
        };
        let records = fence.records();
        let mut restored = restore(saved(), latest, &envelope, &keys, records, 102)
            .unwrap()
            .fence;
        // A nested copy must consume the same signed budget as the first
        // submission copy. An unsupported update must never advance the head.
        let create = TargetWrite {
            operation_id: [3; 16],
            object_id: [3; 16],
            ..records[0].write
        };
        let update = TargetWrite {
            before: Some([2; 32]),
            ..create
        };
        assert!(restored.append(latest, update).is_err());
        assert_eq!(restored.append(latest, create).unwrap().sequence, 3);
        let next = restored.version().unwrap();
        let extra = TargetWrite {
            operation_id: [4; 16],
            object_id: [4; 16],
            ..create
        };
        assert!(restored.append(next, extra).is_err());
        assert_eq!(restored.version().unwrap(), next);
        assert!(restore(saved(), old, &envelope, &keys, records, 102).is_err());
        assert!(restore(saved(), latest, &envelope, &keys, &records[1..], 102).is_err());
        assert!(restore(saved(), latest, &envelope, &keys, records, 200).is_err());
        keys.0.swap(0, 1);
        assert!(restore(saved(), latest, &envelope, &keys, records, 102).is_err());
    }
}
