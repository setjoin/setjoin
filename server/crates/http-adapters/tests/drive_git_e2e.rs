//! Smart HTTP requests through DriveGitService and its repository adapter.
#![forbid(unsafe_code)]

use std::{cell::Cell, collections::BTreeMap};

use bytes::Bytes;
use http_body_util::{BodyExt, Full};
use hyper::header::{ALLOW, CACHE_CONTROL, CONTENT_TYPE};
use hyper::{Request, Response};
use serde_json::{json, Value};
use setjoin_contracts::{
    authority::{AuthorityKey, ResourceScope},
    ids::{ActorId, Generation, SpaceId},
};
use setjoin_drive::{
    git_pack_index::ObjectId,
    git_smart_http::ObjectFormat,
    git_version_graph::Oid,
    lfs_pointer::{BatchRequest, Operation, MAX_BATCH_OBJECTS},
};
use setjoin_http_adapters::{
    drive_git_handler::{RepositoryAccess, LFS_MEDIA_TYPE},
    drive_git_repo_adapter::{Grant, Repository},
    drive_git_service::DriveGitService,
};
use sha2::{Digest, Sha256};

const MOUNT: &str = "/git/team/project.git";
const OID: &str = "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad";

fn key() -> AuthorityKey {
    AuthorityKey {
        actor: ActorId::new(7).unwrap(),
        scope: ResourceScope::Drive(SpaceId::new(11).unwrap()),
        generation: Generation(1),
    }
}

fn service() -> DriveGitService {
    DriveGitService {
        enabled: true,
        authenticated: Some(key()),
    }
}

struct Project {
    format: ObjectFormat,
    heads: BTreeMap<String, ObjectId>,
    access: Cell<RepositoryAccess>,
    resolutions: Cell<usize>,
    after_resolution: fn(&Project),
}

impl Default for Project {
    fn default() -> Self {
        Self {
            format: ObjectFormat::Sha256,
            heads: BTreeMap::from([("refs/heads/main".into(), ObjectId::Sha256(Oid([0xab; 32])))]),
            access: Cell::new(RepositoryAccess {
                current: key(),
                can_write: true,
            }),
            resolutions: Cell::new(0),
            after_resolution: |_| {},
        }
    }
}

impl Project {
    fn revoke(&self) {
        let mut access = self.access.get();
        access.current.generation = Generation(2);
        self.access.set(access);
    }

    fn make_read_only(&self) {
        self.access.set(RepositoryAccess {
            can_write: false,
            ..self.access.get()
        });
    }
}

impl Repository for Project {
    fn mount(&self) -> &str {
        MOUNT
    }
    fn format(&self) -> ObjectFormat {
        self.format
    }
    fn heads(&self) -> &BTreeMap<String, ObjectId> {
        &self.heads
    }
    fn live_grant(&self) -> Option<Grant> {
        Some(Grant {
            access: self.access.get(),
            can_export_gc: false,
        })
    }

    fn lfs_batch(&self, authority: AuthorityKey, batch: &BatchRequest) -> Option<Vec<u8>> {
        self.resolutions.set(self.resolutions.get() + 1);
        let access = self.access.get();
        authority.check_current(access.current).ok()?;
        if batch.operation() == Operation::Upload && !access.can_write {
            return None;
        }
        // Resolve the project's one stored blob by digest. Report its actual
        // length independently of the size claimed in the batch request.
        let blob = b"abc";
        let digest = format!("{:x}", Sha256::digest(blob));
        let mut objects = Vec::new();
        for pointer in batch.objects() {
            if pointer.oid() != digest {
                return None;
            }
            let mut object = json!({"oid": digest, "size": blob.len()});
            if batch.operation() == Operation::Download {
                let href = format!("https://example.org/blobs/{digest}");
                object["actions"] = json!({"download": {"href": href}});
            }
            objects.push(object);
        }
        let bytes = serde_json::to_vec(&json!({"objects": objects})).unwrap();
        (self.after_resolution)(self);
        Some(bytes)
    }
}

fn refs(name: &str) -> Request<Full<Bytes>> {
    Request::get(format!("{MOUNT}/info/refs?service={name}"))
        .body(Full::default())
        .unwrap()
}

fn batch(operation: &str) -> Value {
    json!({"operation": operation, "hash_algo": "sha256", "objects": [{"oid": OID, "size": 3}]})
}

fn post(document: Value) -> Request<Full<Bytes>> {
    Request::post(format!("{MOUNT}/info/lfs/objects/batch"))
        .header(CONTENT_TYPE, LFS_MEDIA_TYPE)
        .body(Full::new(Bytes::from(document.to_string())))
        .unwrap()
}

fn refused(reply: Response<Vec<u8>>, status: u16) {
    assert_eq!(reply.status(), status);
    assert_eq!(reply.headers()[CACHE_CONTROL], "no-store");
    assert!(reply.body().is_empty());
}

fn unread(request: Request<Full<Bytes>>) -> Request<impl hyper::body::Body<Data = Bytes> + Unpin> {
    request.map(|body| {
        body.map_frame(|_| -> hyper::body::Frame<Bytes> { panic!("read rejected batch") })
    })
}

#[tokio::test]
async fn info_refs_advertises_v2_fetch_and_restricts_push_to_writers() {
    let repo = Project::default();
    let reply = service().handle(refs("git-receive-pack"), &repo).await;
    assert_eq!(reply.status(), 200);
    assert_eq!(
        reply.headers()[CONTENT_TYPE],
        "application/x-git-receive-pack-advertisement"
    );
    let expected = format!(
        "001f# service=git-receive-pack\n0000006a{} refs/heads/main\0object-format=sha256\n0000",
        "ab".repeat(32)
    );
    assert_eq!(reply.body(), expected.as_bytes());

    repo.make_read_only();
    refused(service().handle(refs("git-receive-pack"), &repo).await, 403);
    let reply = service().handle(refs("git-upload-pack"), &repo).await;
    assert_eq!(reply.status(), 200);
    assert_eq!(reply.headers()[CACHE_CONTROL], "no-store");
    assert_eq!(
        reply.headers()[CONTENT_TYPE],
        "application/x-git-upload-pack-advertisement"
    );
    assert_eq!(
        reply.body(),
        b"000eversion 2\n000cls-refs\n000afetch\n0019object-format=sha256\n0000"
    );
    refused(
        service()
            .handle(refs("git-upload-pack&extra=1"), &repo)
            .await,
        400,
    );
    let mut wrong_method = refs("git-upload-pack");
    *wrong_method.method_mut() = hyper::Method::POST;
    let reply = service().handle(wrong_method, &repo).await;
    assert_eq!(reply.headers()[ALLOW], "GET");
    refused(reply, 405);
}

#[tokio::test]
async fn sha1_repository_is_hidden_and_mixed_format_heads_fail_closed() {
    let mut repo = Project {
        format: ObjectFormat::Sha1,
        heads: BTreeMap::from([("refs/heads/main".into(), ObjectId::Sha1([1; 20]))]),
        ..Project::default()
    };
    for name in ["git-upload-pack", "git-receive-pack"] {
        refused(service().handle(refs(name), &repo).await, 404);
    }
    refused(
        service()
            .handle(unread(post(batch("download"))), &repo)
            .await,
        404,
    );
    repo.format = ObjectFormat::Sha256;
    repo.heads
        .insert("refs/heads/topic".into(), ObjectId::Sha256(Oid([2; 32])));
    refused(service().handle(refs("git-receive-pack"), &repo).await, 500);
}

#[tokio::test]
async fn lfs_rejects_invalid_batches_before_resolution() {
    let repo = Project::default();
    let mut wrong_media = post(batch("download"));
    wrong_media
        .headers_mut()
        .append(CONTENT_TYPE, LFS_MEDIA_TYPE.parse().unwrap());
    refused(service().handle(unread(wrong_media), &repo).await, 415);
    for (field, value, status) in [
        ("hash_algo", json!("sha1"), 400),
        ("objects", json!([{"oid": "a".repeat(40), "size": 3}]), 400),
        (
            "objects",
            json!([{"oid":OID,"size":3},{"oid":OID,"size":4}]),
            400,
        ),
        (
            "objects",
            Value::Array(vec![json!({"oid":OID,"size":3}); MAX_BATCH_OBJECTS + 1]),
            413,
        ),
    ] {
        let mut document = batch("download");
        document[field] = value;
        refused(service().handle(post(document), &repo).await, status);
    }
    repo.make_read_only();
    refused(service().handle(post(batch("upload")), &repo).await, 403);
    assert_eq!(repo.resolutions.get(), 0);
}

#[tokio::test]
async fn lfs_deduplicates_downloads_and_withholds_mismatched_actions() {
    let repo = Project::default();
    let mut document = batch("download");
    document["objects"]
        .as_array_mut()
        .unwrap()
        .push(json!({"oid":OID.to_ascii_uppercase(),"size":3}));
    let reply = service().handle(post(document), &repo).await;
    assert_eq!(reply.status(), 200);
    assert_eq!(reply.headers()[CONTENT_TYPE], LFS_MEDIA_TYPE);
    assert_eq!(reply.headers()[CACHE_CONTROL], "no-store");
    let href = format!("https://example.org/blobs/{OID}");
    assert_eq!(
        serde_json::from_slice::<Value>(reply.body()).unwrap(),
        json!({
            "objects":[{"oid":OID,"size":3,"actions":{"download":{"href":href}}}]
        })
    );
    let mut mismatch = batch("download");
    mismatch["objects"][0]["size"] = json!(4);
    refused(service().handle(post(mismatch), &repo).await, 500);
    assert_eq!(repo.resolutions.get(), 2);
}

#[tokio::test]
async fn revocation_during_body_read_precedes_even_batch_validation() {
    for document in [batch("download"), json!({})] {
        let repo = Project::default();
        let request = post(document).map(|body| {
            body.map_frame(|frame| {
                repo.revoke();
                frame
            })
        });
        refused(service().handle(request, &repo).await, 403);
        assert_eq!(repo.access.get().current.generation, Generation(2));
        assert_eq!(repo.resolutions.get(), 0);
    }
}

#[tokio::test]
async fn publication_rechecks_generation_and_operation_specific_write_access() {
    let repo = Project {
        after_resolution: Project::revoke,
        ..Project::default()
    };
    refused(service().handle(post(batch("download")), &repo).await, 403);
    assert_eq!(repo.resolutions.get(), 1);

    let mut repo = Project::default();
    let upload = || post(batch("upload"));
    assert_eq!(service().handle(upload(), &repo).await.status(), 200);
    repo.after_resolution = Project::make_read_only;
    refused(service().handle(upload(), &repo).await, 403);
    assert_eq!(repo.resolutions.get(), 2);
    assert_eq!(
        service()
            .handle(post(batch("download")), &repo)
            .await
            .status(),
        200
    );
}
