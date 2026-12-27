//! Unmounted SHA-256 Drive Git discovery and LFS batch service.
#![forbid(unsafe_code)]

use bytes::Bytes;
use hyper::body::Body;
use hyper::header::{HeaderValue, CACHE_CONTROL, CONTENT_TYPE, WWW_AUTHENTICATE};
use hyper::{Request, Response, StatusCode};
use setjoin_contracts::authority::{AuthorityKey, ResourceScope};
use setjoin_drive::git_smart_http::ObjectFormat;

use crate::drive_git_repo_adapter::{DriveGitRepoAdapter, Repository};

/// The host binds verified credentials and a request-scoped repository.
/// The repository must authorize each LFS object against the supplied key.
#[derive(Default)]
pub struct DriveGitService {
    pub enabled: bool,
    pub authenticated: Option<AuthorityKey>,
}

impl DriveGitService {
    /// Keep the body streaming through admission. The adapter checks the live
    /// grant and media type before reading, validates SHA-256 batch results,
    /// and checks the required permission again before publishing either reply.
    pub async fn handle(
        &self,
        request: Request<impl Body<Data = Bytes> + Unpin>,
        repo: &impl Repository,
    ) -> Response<Vec<u8>> {
        if !self.enabled {
            return reject(StatusCode::NOT_FOUND);
        }
        let Some(key) = self.authenticated else {
            return reject(StatusCode::UNAUTHORIZED);
        };
        if !matches!(key.scope, ResourceScope::Drive(_)) {
            return reject(StatusCode::FORBIDDEN);
        }
        // The underlying adapter also serves pack transfers and GC exports.
        if !matches!(
            request.uri().path().strip_prefix(repo.mount()),
            Some("/info/refs" | "/info/lfs/objects/batch" | "/objects/batch")
        ) || repo.format() != ObjectFormat::Sha256
        {
            return reject(StatusCode::NOT_FOUND);
        }
        DriveGitRepoAdapter {
            enabled: true,
            authenticated: Some(key),
        }
        .handle(request, repo)
        .await
    }
}

fn reject(status: StatusCode) -> Response<Vec<u8>> {
    let mut reply = Response::new(Vec::new());
    *reply.status_mut() = status;
    let headers = reply.headers_mut();
    headers.insert(CACHE_CONTROL, HeaderValue::from_static("no-store"));
    headers.insert(CONTENT_TYPE, HeaderValue::from_static("text/plain"));
    if status == StatusCode::UNAUTHORIZED {
        headers.insert(WWW_AUTHENTICATE, HeaderValue::from_static("Bearer"));
    }
    reply
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::drive_git_handler::{RepositoryAccess, LFS_MEDIA_TYPE, MAX_BODY_BYTES};
    use crate::drive_git_repo_adapter::Grant;
    use http_body_util::{BodyExt, Full};
    use serde_json::{json, Value};
    use setjoin_contracts::ids::{ActorId, Generation, SpaceId};
    use setjoin_drive::{git_pack_index::ObjectId, git_version_graph::Oid, lfs_pointer as lfs};
    use std::{cell::Cell, collections::BTreeMap};

    const REFS: &str = "/git/project/info/refs?service=git-upload-pack";
    const PUSH: &str = "/git/project/info/refs?service=git-receive-pack";
    const BATCH: &str = "/git/project/info/lfs/objects/batch";

    fn key() -> AuthorityKey {
        AuthorityKey {
            actor: ActorId::new(1).unwrap(),
            scope: ResourceScope::Drive(SpaceId::new(2).unwrap()),
            generation: Generation(3),
        }
    }

    fn service() -> DriveGitService {
        DriveGitService {
            enabled: true,
            authenticated: Some(key()),
        }
    }

    struct Repo {
        current: Cell<Option<AuthorityKey>>,
        write: bool,
        format: ObjectFormat,
        heads: BTreeMap<String, ObjectId>,
        calls: Cell<usize>,
        revoke_on_resolve: bool,
        result: Value,
    }

    impl Default for Repo {
        fn default() -> Self {
            Self {
                current: Cell::new(Some(key())),
                write: false,
                format: ObjectFormat::Sha256,
                heads: BTreeMap::from([("refs/heads/main".into(), ObjectId::Sha256(Oid([1; 32])))]),
                calls: Cell::new(0),
                revoke_on_resolve: false,
                result: json!({"oid":"ab".repeat(32),"size":3}),
            }
        }
    }

    impl Repo {
        fn revoke(&self) {
            self.current.set(Some(AuthorityKey {
                generation: Generation(4),
                ..key()
            }));
        }
    }

    impl Repository for Repo {
        fn mount(&self) -> &str {
            "/git/project"
        }
        fn format(&self) -> ObjectFormat {
            self.format
        }
        fn heads(&self) -> &BTreeMap<String, ObjectId> {
            &self.heads
        }
        fn live_grant(&self) -> Option<Grant> {
            Some(Grant {
                access: RepositoryAccess {
                    current: self.current.get()?,
                    can_write: self.write,
                },
                can_export_gc: true,
            })
        }
        fn lfs_batch(&self, authority: AuthorityKey, batch: &lfs::BatchRequest) -> Option<Vec<u8>> {
            assert_eq!(authority, key());
            assert_eq!(
                batch.objects(),
                &[lfs::LfsPointer::new(&"ab".repeat(32), 3).unwrap()]
            );
            self.calls.set(self.calls.get() + 1);
            if self.revoke_on_resolve {
                self.revoke();
            }
            let mut result = self.result.clone();
            if batch.operation() == lfs::Operation::Download {
                result["actions"] = json!({"download":{"href":"https://example.org/object"}});
            }
            Some(json!({"objects":[result]}).to_string().into_bytes())
        }
    }

    fn get(path: &str) -> Request<Full<Bytes>> {
        Request::get(path).body(Full::default()).unwrap()
    }

    fn post(data: impl Into<Bytes>) -> Request<Full<Bytes>> {
        Request::post(BATCH)
            .header(CONTENT_TYPE, LFS_MEDIA_TYPE)
            .body(Full::new(data.into()))
            .unwrap()
    }

    fn batch(operation: &str) -> Request<Full<Bytes>> {
        post(
            json!({"operation":operation,"hash_algo":"sha256",
            "objects":[{"oid":"ab".repeat(32),"size":3}]})
            .to_string(),
        )
    }

    fn unread(request: Request<Full<Bytes>>) -> Request<impl Body<Data = Bytes> + Unpin> {
        request.map(|body| {
            body.map_frame(|_| -> hyper::body::Frame<Bytes> { panic!("rejected body was polled") })
        })
    }

    fn denied(reply: Response<Vec<u8>>, code: u16) {
        assert_eq!(reply.status(), code);
        assert!(reply.body().is_empty());
        assert_eq!(reply.headers()[CACHE_CONTROL], "no-store");
    }

    #[tokio::test]
    async fn disabled_and_anonymous_requests_hide_the_repository() {
        let repo = Repo::default();
        denied(
            DriveGitService::default()
                .handle(unread(batch("download")), &repo)
                .await,
            404,
        );
        let anonymous = DriveGitService {
            authenticated: None,
            ..service()
        };
        let response = anonymous.handle(unread(batch("download")), &repo).await;
        assert_eq!(response.headers()[WWW_AUTHENTICATE], "Bearer");
        denied(response, 401);
        denied(anonymous.handle(get(REFS), &repo).await, 401);
    }

    #[tokio::test]
    async fn only_matching_live_drive_grants_can_read() {
        let repo = Repo::default();
        for current in [
            None,
            Some(AuthorityKey {
                actor: ActorId::new(7).unwrap(),
                ..key()
            }),
            Some(AuthorityKey {
                scope: ResourceScope::Drive(SpaceId::new(7).unwrap()),
                ..key()
            }),
            Some(AuthorityKey {
                generation: Generation(4),
                ..key()
            }),
        ] {
            repo.current.set(current);
            denied(
                service().handle(unread(batch("download")), &repo).await,
                403,
            );
            denied(service().handle(get(REFS), &repo).await, 403);
        }
        let user = Some(AuthorityKey {
            scope: ResourceScope::User(key().actor),
            ..key()
        });
        repo.current.set(user);
        let wrong = DriveGitService {
            authenticated: user,
            ..service()
        };
        denied(wrong.handle(unread(batch("download")), &repo).await, 403);
        assert_eq!(repo.calls.get(), 0);
    }

    #[tokio::test]
    async fn rejects_unsupported_routes_formats_and_media_before_reading() {
        let mut repo = Repo::default();
        for path in [
            "/git/project/gc/refs",
            "/git/project/git-upload-pack",
            "/git/other/info/refs",
        ] {
            denied(service().handle(get(path), &repo).await, 404);
        }
        repo.format = ObjectFormat::Sha1;
        denied(service().handle(get(REFS), &repo).await, 404);
        denied(
            service().handle(unread(batch("download")), &repo).await,
            404,
        );
        repo.format = ObjectFormat::Sha256;
        for media in [
            vec![],
            vec!["application/json"],
            vec![LFS_MEDIA_TYPE, LFS_MEDIA_TYPE],
            vec!["application/vnd.git-lfs+json; charset=latin1"],
        ] {
            let mut request = batch("download");
            request.headers_mut().remove(CONTENT_TYPE);
            for value in media {
                request
                    .headers_mut()
                    .append(CONTENT_TYPE, HeaderValue::from_static(value));
            }
            denied(service().handle(unread(request), &repo).await, 415);
        }
        assert_eq!(repo.calls.get(), 0);
    }

    #[tokio::test]
    async fn read_and_write_permissions_cover_discovery_and_resolution() {
        let mut repo = Repo::default();
        let reply = service().handle(get(REFS), &repo).await;
        assert_eq!(reply.status(), 200);
        assert_eq!(
            reply.body(),
            b"000eversion 2\n000cls-refs\n000afetch\n0019object-format=sha256\n0000"
        );
        denied(service().handle(get(PUSH), &repo).await, 403);
        denied(service().handle(batch("upload"), &repo).await, 403);
        assert_eq!(repo.calls.get(), 0);
        let reply = service().handle(batch("download"), &repo).await;
        assert_eq!(reply.status(), 200);
        assert_eq!(reply.headers()[CONTENT_TYPE], LFS_MEDIA_TYPE);
        repo.write = true;
        let reply = service().handle(get(PUSH), &repo).await;
        assert_eq!(reply.status(), 200);
        assert!(reply.body().ends_with(
            format!(
                "{} refs/heads/main\0object-format=sha256\n0000",
                "01".repeat(32)
            )
            .as_bytes()
        ));
        assert_eq!(service().handle(batch("upload"), &repo).await.status(), 200);
        assert_eq!(repo.calls.get(), 2);
    }

    #[tokio::test]
    async fn generation_changes_fence_resolution_and_publication() {
        let mut repo = Repo::default();
        let request = batch("download").map(|body| {
            body.map_frame(|frame| {
                repo.revoke();
                frame
            })
        });
        denied(service().handle(request, &repo).await, 403);
        assert_eq!(repo.calls.get(), 0);
        repo.current.set(Some(key()));
        repo.revoke_on_resolve = true;
        denied(service().handle(batch("download"), &repo).await, 403);
        assert_eq!(repo.calls.get(), 1);
    }

    #[tokio::test]
    async fn invalid_and_oversized_batches_never_reach_resolution() {
        let repo = Repo::default();
        denied(
            service()
                .handle(post(vec![0; MAX_BODY_BYTES + 1]), &repo)
                .await,
            413,
        );
        let objects = vec![repo.result.clone(); lfs::MAX_BATCH_OBJECTS + 1];
        denied(
            service()
                .handle(
                    post(json!({"operation":"download","objects":objects}).to_string()),
                    &repo,
                )
                .await,
            413,
        );
        denied(service().handle(post("{"), &repo).await, 400);
        for object in [
            json!({"oid":"a".repeat(40),"size":3}),
            json!({"oid":"z".repeat(64),"size":3}),
            json!({"oid":"ab".repeat(32),"size":-1}),
        ] {
            denied(
                service()
                    .handle(
                        post(json!({"operation":"download","objects":[object]}).to_string()),
                        &repo,
                    )
                    .await,
                400,
            );
        }
        let bad = json!({"operation":"download","hash_algo":"sha1","objects":[repo.result]});
        denied(service().handle(post(bad.to_string()), &repo).await, 400);
        assert_eq!(repo.calls.get(), 0);
    }

    #[tokio::test]
    async fn mismatched_action_digest_or_size_is_withheld() {
        let mut repo = Repo::default();
        for result in [
            json!({"oid":"cd".repeat(32),"size":3}),
            json!({"oid":"ab".repeat(32),"size":4}),
        ] {
            repo.result = result;
            denied(service().handle(batch("download"), &repo).await, 500);
        }
        assert_eq!(repo.calls.get(), 2);
    }
}
