//! OAB v4 GET responses for a single immutable address list. No route is mounted here.
#![forbid(unsafe_code)]

use crate::Body;
use bytes::Bytes;
use http_body_util::{BodyExt, Full};
use hyper::header::{HeaderValue, CACHE_CONTROL, CONTENT_TYPE, ETAG, X_CONTENT_TYPE_OPTIONS};
use hyper::{Response, StatusCode};
use setjoin_mailboxes::oab_v4::{self, AddressList, Download};
use sha2::{Digest, Sha256};

const MANIFEST: &str = "oab.xml";

/// Disabled by default. An invalid publication is indistinguishable from a disabled one.
#[derive(Default)]
pub struct OabHandler<'a> {
    book: Option<Book<'a>>,
}

struct Book<'a> {
    list: &'a AddressList<'a>,
    manifest: Bytes,
}

fn downloads<'a>(list: &'a AddressList<'a>) -> impl Iterator<Item = &'a Download<'a>> {
    std::iter::once(&list.full).chain(list.diffs)
}

impl<'a> OabHandler<'a> {
    /// Validate the trusted publication once, so fetching a diff does not rehash
    /// the full book. The publication's policy never grants access to a caller.
    pub fn new(enabled: bool, list: &'a AddressList<'a>) -> Self {
        if !enabled {
            return Self::default();
        }
        // This checks every file's policy, envelope, sequence and ASCII basename.
        let Ok(xml) = oab_v4::build_manifest(list.abp_id, list) else {
            return Self::default();
        };
        if downloads(list).any(|file| {
            file.filename.contains("..") || file.filename.eq_ignore_ascii_case(MANIFEST)
        }) {
            return Self::default();
        }
        Self {
            book: Some(Book {
                list,
                manifest: Bytes::from(xml),
            }),
        }
    }

    pub(crate) fn admits(&self, policy: i64) -> bool {
        policy > 0
            && self
                .book
                .as_ref()
                .is_some_and(|book| book.list.abp_id == policy)
    }

    /// Pass the current policy from the authenticated session (None if absent)
    /// and one raw filename segment. Never derive the policy from the URL.
    pub fn get(&self, authorized_abp: Option<i64>, filename: &str) -> Response<Body> {
        let Some(book) = &self.book else {
            return not_found();
        };
        if !authorized_abp.is_some_and(|id| self.admits(id)) {
            return not_found();
        }
        // Exact membership in the validated manifest is the filename allowlist.
        // Never decode, normalize, strip directories or open a filesystem path.
        let (bytes, content_type) = if filename == MANIFEST {
            (book.manifest.clone(), "application/xml; charset=utf-8")
        } else if let Some(file) = downloads(book.list).find(|file| file.filename == filename) {
            (
                Bytes::copy_from_slice(file.bytes),
                "application/octet-stream",
            )
        } else {
            return not_found();
        };
        let Ok(etag) = HeaderValue::from_str(&format!("\"{:x}\"", Sha256::digest(&bytes))) else {
            return not_found();
        };
        let mut response = response(StatusCode::OK, bytes);
        let headers = response.headers_mut();
        headers.insert(CONTENT_TYPE, HeaderValue::from_static(content_type));
        headers.insert(ETAG, etag);
        response
    }
}

fn not_found() -> Response<Body> {
    response(StatusCode::NOT_FOUND, Bytes::new())
}

fn response(status: StatusCode, bytes: Bytes) -> Response<Body> {
    let body = Full::new(bytes).map_err(|never| match never {}).boxed();
    let mut response = Response::new(body);
    *response.status_mut() = status;
    let headers = response.headers_mut();
    headers.insert(X_CONTENT_TYPE_OPTIONS, HeaderValue::from_static("nosniff"));
    headers.insert(CACHE_CONTROL, HeaderValue::from_static("private, no-store"));
    response
}

#[cfg(test)]
mod tests {
    use super::*;

    fn words(values: &[u32]) -> Vec<u8> {
        values.iter().flat_map(|v| v.to_le_bytes()).collect()
    }

    fn full() -> Vec<u8> {
        words(&[3, 1, 32, 16, 0, 16, 16, 0, 32, 7, 1, 4])
    }

    fn download<'a>(filename: &'a str, bytes: &'a [u8]) -> Download<'a> {
        Download {
            abp_id: 7,
            seq: 3,
            filename,
            bytes,
        }
    }

    fn list<'a>(bytes: &'a [u8], diffs: &'a [Download<'a>]) -> AddressList<'a> {
        AddressList {
            abp_id: 7,
            id: "team",
            dn: "/o=Team",
            name: "Team & Partners",
            full: download("full.lzx", bytes),
            diffs,
        }
    }

    fn assert_private(response: &Response<Body>) {
        assert_eq!(response.headers()[CACHE_CONTROL], "private, no-store");
        assert_eq!(response.headers()[X_CONTENT_TYPE_OPTIONS], "nosniff");
    }

    async fn assert_hidden(response: Response<Body>) {
        assert_eq!(response.status(), StatusCode::NOT_FOUND);
        assert_private(&response);
        assert_eq!(response.headers().len(), 2);
        assert!(response
            .into_body()
            .collect()
            .await
            .unwrap()
            .to_bytes()
            .is_empty());
    }

    #[tokio::test]
    async fn serves_manifest_full_and_diff_with_strong_wire_etags() {
        let bytes = full();
        let patch = words(&[3, 2, 32, 12, 16, 11, 22, 4, 16, 12, 0, 42]);
        let diffs = [download("3.binpatch", &patch)];
        let list = list(&bytes, &diffs);
        let xml = oab_v4::build_manifest(7, &list).unwrap();
        let handler = OabHandler::new(true, &list);
        for (name, expected, mime) in [
            ("oab.xml", xml.as_bytes(), "application/xml; charset=utf-8"),
            ("full.lzx", bytes.as_slice(), "application/octet-stream"),
            ("3.binpatch", patch.as_slice(), "application/octet-stream"),
        ] {
            let response = handler.get(Some(7), name);
            assert_eq!(response.status(), StatusCode::OK);
            assert_private(&response);
            assert_eq!(response.headers()[CONTENT_TYPE], mime);
            let tag = format!("\"{:x}\"", Sha256::digest(expected));
            assert_eq!(response.headers()[ETAG], tag);
            assert_eq!(
                response.into_body().collect().await.unwrap().to_bytes(),
                expected
            );
        }
    }

    #[tokio::test]
    async fn disabled_absent_nonpositive_and_foreign_policies_hide_every_resource() {
        let bytes = full();
        let list = list(&bytes, &[]);
        let handler = OabHandler::new(true, &list);
        for name in ["oab.xml", "full.lzx", "unknown"] {
            assert_hidden(OabHandler::default().get(Some(7), name)).await;
            assert_hidden(OabHandler::new(false, &list).get(Some(7), name)).await;
            for policy in [None, Some(0), Some(-1), Some(8)] {
                assert_hidden(handler.get(policy, name)).await;
            }
        }
    }

    #[tokio::test]
    async fn mixed_policies_or_invalid_envelopes_hide_the_entire_book() {
        let bytes = full();
        let patch = words(&[3, 2, 32, 12, 16, 11, 22, 4, 16, 12, 0, 42]);
        let diffs = [download("3.binpatch", &patch)];
        let foreign = [Download {
            abp_id: 8,
            ..diffs[0]
        }];
        let mut wrong_full = list(&bytes, &diffs);
        wrong_full.full.abp_id = 8;
        for book in [wrong_full, list(&bytes, &foreign), list(&[], &diffs)] {
            let handler = OabHandler::new(true, &book);
            for name in ["oab.xml", "full.lzx", "3.binpatch"] {
                assert_hidden(handler.get(Some(7), name)).await;
                assert_hidden(handler.get(Some(8), name)).await;
            }
        }
    }

    #[tokio::test]
    async fn only_exact_safe_basenames_are_addressable() {
        let bytes = full();
        let book = list(&bytes, &[]);
        let handler = OabHandler::new(true, &book);
        for name in [
            "",
            ".",
            "..",
            "../full.lzx",
            r"..\full.lzx",
            "/full.lzx",
            "a/../full.lzx",
            "%2e%2e%2ffull.lzx",
            "%252ffull.lzx",
            "full.lzx\0",
            "full.lzx?x",
            "a..b",
            "FULL.LZX",
            "OAB.XML",
        ] {
            assert_hidden(handler.get(Some(7), name)).await;
        }
        for name in ["../bad", "a..b", "oab.xml", "OAB.XML"] {
            let mut bad = list(&bytes, &[]);
            bad.full.filename = name;
            let handler = OabHandler::new(true, &bad);
            assert_hidden(handler.get(Some(7), "oab.xml")).await;
            assert_hidden(handler.get(Some(7), name)).await;
        }
    }
}
