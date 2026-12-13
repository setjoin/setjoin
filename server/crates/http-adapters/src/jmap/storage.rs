//! Bind JMAP object operations to the configured blob store.
use crate::blob_store::ObjectStore as _;
use setjoin_authz::principals::{TxFactory, UserPrincipal};
use setjoin_jmap::ports::{Body, BoxFuture, JmapObjectStore};
use std::{sync::Arc, time::Duration};

pub(super) struct GatewayJmapObjectStore(pub(super) Arc<crate::blob_store::S3Store>);

impl JmapObjectStore for GatewayJmapObjectStore {
    fn stat_size<'a>(&'a self, key: &'a str) -> BoxFuture<'a, Result<Option<u64>, String>> {
        Box::pin(async move { self.0.stat_size(key).await })
    }

    fn read<'a>(
        &'a self,
        key: &'a str,
        max_bytes: usize,
    ) -> BoxFuture<'a, Result<Vec<u8>, String>> {
        Box::pin(async move { self.0.as_ref().read(key, max_bytes).await })
    }

    fn stream_blob<'a>(
        &'a self,
        key: &'a str,
        len: u64,
        range: Option<(u64, u64)>,
    ) -> BoxFuture<'a, Result<Body, String>> {
        Box::pin(async move {
            self.0
                .stream_blob(key, len, range)
                .await
                .map_err(|_| "unavailable".to_owned())
        })
    }

    fn blob_object<'a>(&'a self, sha: &'a str) -> BoxFuture<'a, Result<reqwest::Response, String>> {
        Box::pin(self.0.blob_object(sha))
    }
    fn put<'a>(
        &'a self,
        key: &'a str,
        body: &'a [u8],
        content_type: &'a str,
    ) -> BoxFuture<'a, Result<(), String>> {
        Box::pin(async move { self.0.as_ref().put(key, body, content_type).await })
    }

    fn put_file<'a>(
        &'a self,
        key: &'a str,
        path: &'a std::path::Path,
        size: u64,
        content_type: &'a str,
    ) -> BoxFuture<'a, Result<(), String>> {
        Box::pin(async move {
            self.0
                .as_ref()
                .put_file(key, path, size, content_type)
                .await
        })
    }

    fn promote<'a>(
        &'a self,
        temp_key: &'a str,
        final_key: &'a str,
    ) -> BoxFuture<'a, Result<(), String>> {
        Box::pin(async move { self.0.promote(temp_key, final_key).await })
    }

    fn delete_blob_checked<'a>(
        &'a self,
        key: &'a str,
        timeout: Duration,
    ) -> BoxFuture<'a, Result<(), ()>> {
        Box::pin(async move {
            self.0
                .as_ref()
                .delete_blob_checked(key, timeout)
                .await
                .map(|_| ())
                .map_err(|_| ())
        })
    }

    fn blob_reference(&self, hash: &str) -> String {
        self.0.blob_reference(hash)
    }

    fn staging_prefix(&self) -> &'static str {
        setjoin_blobs::retention::BLOB_STAGING_PREFIX
    }

    fn default_http_timeout(&self) -> Duration {
        setjoin_blobs::store::DEFAULT_S3_HTTP_TIMEOUT
    }

    fn complete_promote_recover<'a>(
        &'a self,
        tx: &'a TxFactory,
        user: &'a UserPrincipal,
        work_item_id: i64,
        hash: &'a str,
        temp_key: &'a str,
        operation: [u8; 16],
    ) -> BoxFuture<'a, Result<bool, ()>> {
        Box::pin(async move {
            setjoin_blobs::complete_promote_recover(
                tx,
                user,
                work_item_id,
                hash,
                temp_key,
                operation,
            )
            .await
            .map_err(|_| ())
        })
    }
}
