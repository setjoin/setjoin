//! Signed SMTP cutover fixtures shared by the protocol and gateway listener tests.
use super::write_fence::{
    Approver, CutoverCheckpoint, CutoverOwners, CutoverReceipt, FenceScope, MailboxFence, Protocol,
    SignedCutover, WriteKind,
};
use ring::signature::{Ed25519KeyPair, KeyPair};
use serde_json::json;
use setjoin_contracts::ids::ActorId;
use sha2::{Digest, Sha256};
use tokio_postgres::Client;

pub(super) const A: i64 = 9501021;
pub(super) const B: i64 = 9501022;
pub(super) const ALICE: &str = "alice@smtp5.test";
pub(super) const BOB: &str = "bob@smtp5.test";

#[derive(Clone, Copy, Debug, PartialEq)]
pub(super) enum Proof {
    Valid,
    Frozen,
    Expired,
    BadSignature,
    MissingHead,
    StaleVersion,
    MissingDigest,
    SequenceOverflow,
    NoSmtp,
}

fn signer(seed: u8) -> (Approver, Ed25519KeyPair) {
    let key = Ed25519KeyPair::from_seed_unchecked(&[seed; 32]).unwrap();
    let actor = ActorId::new(i64::from(seed)).unwrap();
    let approver = Approver::ed25519(actor, key.public_key().as_ref()).unwrap();
    (approver, key)
}

pub(super) fn approvers() -> [(ActorId, [u8; 32]); 2] {
    [31, 57].map(|seed| {
        let (owner, _) = signer(seed);
        (owner.actor, owner.public_key.as_bytes().try_into().unwrap())
    })
}

// A signed cutover starts at sequence zero with a non-null anchor digest.
pub(super) async fn protect(db: &Client, mailbox: i64, proof: Proof, capacity: u32) -> FenceScope {
    let holder = match mailbox {
        A => 9501011_i64,
        B => 9501012_i64,
        _ => panic!("only the two fixture principals have protected mailboxes"),
    };
    let row = db
        .query_one(
            "INSERT INTO public.migration_jobs(user_id,target_mailbox_id,source_type,status)
         SELECT user_id,id,'ews','completed' FROM public.mailboxes
         WHERE id=$1 AND domain_id=9501001 AND user_id=$2 RETURNING id,user_id",
            &[&mailbox, &holder],
        )
        .await
        .unwrap();
    let scope = FenceScope {
        run_id: row.get(0),
        tenant_id: 9501001,
        mailbox_id: mailbox,
        holder_id: row.get(1),
    };
    db.execute(
        "INSERT INTO public.migration_source_instances(job_id,source_type,source_mailbox_key,selector_digest)
         SELECT id,'ews','smtp36:'||id::text,repeat('c',64) FROM public.migration_jobs
         WHERE id=$1 AND user_id=$2 AND target_mailbox_id=$3",
        &[&scope.run_id,&scope.holder_id,&mailbox],
    ).await.unwrap();
    let now = u64::try_from(jiff::Timestamp::now().as_second()).unwrap();
    let mut fence = MailboxFence::new(scope, 1, 7).unwrap();
    fence
        .freeze_source(fence.version().unwrap(), now - 120)
        .unwrap();
    let (customer_acceptance, a) = signer(31);
    let (product_release, b) = signer(57);
    let owners = CutoverOwners {
        customer_acceptance,
        product_release,
    };
    let evidence = [9; 32];
    let protocol = if proof == Proof::NoSmtp {
        Protocol::Imap
    } else {
        Protocol::Smtp
    };
    let checkpoint = CutoverCheckpoint {
        run_id: scope.run_id,
        authority_epoch: 8,
        evidence_sha256: fence.bind_evidence(evidence).unwrap(),
        cutover_at: now - 90,
        rollback_until: if proof == Proof::Expired {
            now - 30
        } else {
            now + 3600
        },
        max_writes: capacity,
        reversible_writes: [(protocol, WriteKind::Create)].into(),
    };
    let digest = checkpoint.signing_digest(&owners, None).unwrap();
    let mut receipt = CutoverReceipt {
        signing_algorithm: None,
        customer_signature: a.sign(&digest).as_ref().to_vec(),
        release_signature: b.sign(&digest).as_ref().to_vec(),
    };
    let signed = SignedCutover {
        checkpoint: &checkpoint,
        owners: &owners,
        receipt: &receipt,
        evidence_sha256: evidence,
    };
    let head = fence
        .cutover(fence.version().unwrap(), signed, checkpoint.cutover_at)
        .unwrap();
    assert_eq!(head.sequence, 0);
    assert_ne!(head.sha256, [0; 32]);
    if proof == Proof::Frozen {
        fence
            .freeze_target(fence.version().unwrap(), now - 10)
            .unwrap();
    }
    if proof == Proof::BadSignature {
        receipt.release_signature[0] ^= 1;
    }
    let signed_bytes = serde_json::to_vec(&json!({
        "checkpoint":checkpoint,"evidence_sha256":evidence,
        "customer":{"actor":31,"key_sha256":Sha256::digest(owners.customer_acceptance.public_key.as_bytes()).to_vec(),
                    "signature":receipt.customer_signature.as_slice()},
        "release":{"actor":57,"key_sha256":Sha256::digest(owners.product_release.public_key.as_bytes()).to_vec(),
                   "signature":receipt.release_signature.as_slice()}
    }))
    .unwrap();
    let version = fence.version().unwrap();
    let properties = [3u8; 32];
    let progress = json!({"copied":7,"ewsFenceV2":{
        "checkpoint":fence.checkpoint(),"version":version,"properties":properties
    }})
    .to_string();
    db.execute(
        "INSERT INTO public.ews_cutover_heads(run_id,tenant_id,mailbox_id,holder_id,
            fence_epoch,authority_epoch,version_sha256,signed_evidence,journal_sequence,journal_sha256)
         VALUES ($1,$2,$3,$4,$5::bigint,8,$6,$7,0,$8)",
        &[&scope.run_id,&scope.tenant_id,&mailbox,&scope.holder_id,
          &(version.fence_epoch as i64),&version.sha256.as_slice(),&signed_bytes,&head.sha256.as_slice()],
    ).await.unwrap();
    assert_eq!(
        db.execute(
            "UPDATE public.migration_jobs SET progress=$4::text::jsonb
         WHERE id=$1 AND user_id=$2 AND target_mailbox_id=$3",
            &[&scope.run_id, &scope.holder_id, &mailbox, &progress],
        )
        .await
        .unwrap(),
        1
    );
    let corrupt = match proof {
        Proof::MissingHead => Some("DELETE FROM public.ews_cutover_heads WHERE run_id=$1 AND mailbox_id=$2"),
        Proof::StaleVersion => Some("UPDATE public.ews_cutover_heads SET version_sha256=sha256('stale') WHERE run_id=$1 AND mailbox_id=$2"),
        Proof::MissingDigest => Some("UPDATE public.ews_cutover_heads SET journal_sha256=NULL WHERE run_id=$1 AND mailbox_id=$2"),
        Proof::SequenceOverflow => Some("UPDATE public.ews_cutover_heads SET journal_sequence=4294967295 WHERE run_id=$1 AND mailbox_id=$2"),
        _=>None,
    };
    if let Some(sql) = corrupt {
        assert_eq!(
            db.execute(sql, &[&scope.run_id, &mailbox]).await.unwrap(),
            1
        );
    }
    scope
}

pub(super) const CLEAN_FENCES: &str = "
    BEGIN;
    SET LOCAL session_replication_role='replica';
    DELETE FROM public.ews_target_write_journal WHERE tenant_id=9501001 AND mailbox_id BETWEEN 9501021 AND 9501023;
    DELETE FROM public.ews_cutover_heads WHERE tenant_id=9501001 AND mailbox_id BETWEEN 9501021 AND 9501023;
    DELETE FROM public.migration_source_instances s USING public.migration_jobs j
      WHERE j.id=s.job_id AND j.target_mailbox_id BETWEEN 9501021 AND 9501023
        AND j.user_id BETWEEN 9501011 AND 9501013 AND j.source_type='ews';
    DELETE FROM public.migration_jobs WHERE target_mailbox_id BETWEEN 9501021 AND 9501023
        AND user_id BETWEEN 9501011 AND 9501013 AND source_type='ews';
    COMMIT;";
