//! OAB v4 GET responses for a single immutable address list. No route is mounted here.
#![forbid(unsafe_code)]

use crate::{oab_manifest_adapter::Publication, Body};
use bytes::Bytes;
use http_body_util::{BodyExt, Full};
use hyper::header::{HeaderValue, CACHE_CONTROL, CONTENT_TYPE, ETAG, X_CONTENT_TYPE_OPTIONS};
use hyper::{Response, StatusCode};
use setjoin_http_wire::{
    mapi_nspi::DirectoryPrincipal,
    oab_binpatch::{Digest as WireDigest, Scope},
    oab_manifest_verifier::{verify_manifest, CachedBook, MAX_MANIFEST_BYTES},
};
use setjoin_mailboxes::oab_v4::{self, AddressList, Download};
use sha2::{Digest, Sha256};
use std::time::SystemTime;

const MANIFEST: &str = "oab.xml";

/// Disabled by default. An invalid publication is indistinguishable from a disabled one.
#[derive(Default)]
pub struct OabHandler<'a> {
    book: Option<Book<'a>>,
}

struct Book<'a> {
    scope: Option<Scope>,
    full: Download<'a>,
    diffs: &'a [Download<'a>],
    manifest: Bytes,
    hashes: Vec<[u8; 32]>,
    expiry: Option<(SystemTime, Bytes)>,
}

pub(crate) fn basename(name: &str) -> bool {
    !name.is_empty()
        && name.len() <= 255
        && !name.starts_with('.')
        && !name.ends_with('.')
        && !name.contains("..")
        && name
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b"-_.&'".contains(&b))
}

// Only process the local publisher's escaped output. Its uppercase hex needs
// canonicalizing for the strict wire profile before the scoped XML is pinned.
// Never rewrite an incoming or already authenticated manifest.
fn prepare(mut xml: String, scope: Option<Scope>) -> Option<(Bytes, Vec<[u8; 32]>)> {
    if xml.len() > MAX_MANIFEST_BYTES {
        return None;
    }
    let mut hashes = Vec::new();
    let mut tail = xml.as_mut_str();
    const FIELD: &str = " SHA=\"";
    while let Some(offset) = tail.find(FIELD) {
        let (_, value) = tail.split_at_mut_checked(offset + FIELD.len())?;
        let (hex, rest) = value.split_at_mut_checked(64)?;
        let WireDigest::Sha256(digest) = WireDigest::from_hex(hex).ok()? else {
            return None;
        };
        hashes.push(digest);
        if scope.is_some() {
            hex.make_ascii_lowercase();
        }
        tail = rest;
    }
    if let Some(scope) = scope {
        verify_manifest(xml.as_bytes(), scope, DirectoryPrincipal::Active(scope)).ok()?;
    }
    Some((Bytes::from(xml), hashes))
}

impl<'a> Book<'a> {
    fn publish(
        list: &'a AddressList<'a>,
        scope: Option<Scope>,
        parent: Option<CachedBook<'_>>,
        expires: Option<SystemTime>,
    ) -> Option<Self> {
        if list.diffs.len() > oab_v4::MAX_DIFFS
            || std::iter::once(&list.full).chain(list.diffs).any(|file| {
                file.abp_id != list.abp_id
                    || file.bytes.len() > oab_v4::MAX_FILE_BYTES as usize
                    || !basename(file.filename)
                    || file.filename.eq_ignore_ascii_case(MANIFEST)
            })
        {
            return None;
        }
        let full_only = || {
            let full = AddressList {
                diffs: &[],
                ..*list
            };
            prepare(oab_v4::build_manifest(list.abp_id, &full).ok()?, scope)
        };
        // A Diff can pass the domain envelope checks but exceed the wire
        // expansion limit. Retry without deltas only if Full validates alone.
        let candidate = match parent {
            Some(base) => {
                oab_v4::build_manifest_from(DirectoryPrincipal::Active(scope?), list, base)
            }
            None => oab_v4::build_manifest(list.abp_id, list),
        };
        let prepared = match candidate {
            Ok(xml) => prepare(xml, scope),
            Err(
                oab_v4::Error::WrongPolicy
                | oab_v4::Error::InvalidFileName
                | oab_v4::Error::InvalidText
                | oab_v4::Error::LimitExceeded,
            ) => return None,
            Err(_) => None,
        };
        let (manifest, hashes, diffs) = match prepared {
            Some((manifest, hashes)) => (manifest, hashes, list.diffs),
            None if !list.diffs.is_empty() => {
                let (manifest, hashes) = full_only()?;
                (manifest, hashes, &[][..])
            }
            None => return None,
        };
        if hashes.len() != diffs.len() + 1 {
            return None;
        }
        let expiry = match expires {
            Some(deadline) if !diffs.is_empty() => Some((deadline, full_only()?.0)),
            _ => None,
        };
        Some(Self {
            scope,
            full: list.full,
            diffs,
            manifest,
            hashes,
            expiry,
        })
    }

    fn expired(&self) -> bool {
        self.expiry
            .as_ref()
            .is_some_and(|(deadline, _)| SystemTime::now() >= *deadline)
    }

    fn manifest(&self, expired: bool) -> &Bytes {
        match &self.expiry {
            Some((_, xml)) if expired => xml,
            _ => &self.manifest,
        }
    }

    fn serve(&self, filename: &str, expired: bool) -> Response<Body> {
        let (bytes, content_type, hash) = if filename == MANIFEST {
            let xml = self.manifest(expired);
            (
                xml.clone(),
                "application/xml; charset=utf-8",
                Sha256::digest(xml),
            )
        } else {
            let Some((file, digest)) = std::iter::once(&self.full)
                .chain(self.diffs)
                .zip(&self.hashes)
                .find(|(file, _)| file.filename == filename)
            else {
                return not_found();
            };
            if expired && filename != self.full.filename {
                return not_found();
            }
            // Validate the exact payload against the published SHA before
            // allocating a response. Never put full bytes under a Diff URL.
            let actual = Sha256::digest(file.bytes);
            if actual[..] != digest[..] {
                return not_found();
            }
            (
                Bytes::copy_from_slice(file.bytes),
                "application/octet-stream",
                actual,
            )
        };
        let Ok(etag) = HeaderValue::from_str(&format!("\"{hash:x}\"")) else {
            return not_found();
        };
        let mut reply = response(StatusCode::OK, bytes);
        let headers = reply.headers_mut();
        headers.insert(CONTENT_TYPE, HeaderValue::from_static(content_type));
        headers.insert(ETAG, etag);
        reply
    }
}

impl<'a> OabHandler<'a> {
    /// Legacy single-tenant router. The host selects the tenant's publication
    /// and supplies a fresh policy on every call.
    pub fn new(enabled: bool, list: &'a AddressList<'a>) -> Self {
        if !enabled {
            return Self::default();
        }
        Self {
            book: Book::publish(list, None, None, None),
        }
    }

    pub(crate) fn scoped(
        scope: Scope,
        list: &'a AddressList<'a>,
        parent: Option<CachedBook<'_>>,
        expires: Option<SystemTime>,
    ) -> Self {
        // Reject a foreign cache even if a broken sequence would otherwise
        // trigger Full fallback before the domain replay checks its parent.
        if scope.tenant_id <= 0
            || scope.abp_id != list.abp_id
            || parent.is_some_and(|base| base.scope != scope || base.oal_id != list.id)
        {
            return Self::default();
        }
        Self {
            book: Book::publish(list, Some(scope), parent, expires),
        }
    }

    pub(crate) fn admits(&self, policy: i64) -> bool {
        policy > 0
            && self
                .book
                .as_ref()
                .is_some_and(|book| book.scope.is_none() && book.full.abp_id == policy)
    }

    fn authorized_view(
        &self,
        principal: DirectoryPrincipal,
        pin: Option<&Publication>,
    ) -> Option<(&Book<'a>, bool)> {
        let scope = principal.scope()?;
        let book = self
            .book
            .as_ref()
            .filter(|book| book.scope == Some(scope))?;
        let expired = book.expired();
        if let Some(pin) = pin {
            pin.authenticate(book.manifest(expired), principal).ok()?;
        }
        Some((book, expired))
    }

    pub(crate) fn admits_scope(
        &self,
        principal: DirectoryPrincipal,
        pin: Option<&Publication>,
    ) -> bool {
        self.authorized_view(principal, pin).is_some()
    }

    pub(crate) fn get_live(
        &self,
        live: impl Fn() -> DirectoryPrincipal,
        pin: Option<&Publication>,
        filename: &str,
    ) -> Response<Body> {
        let principal = live();
        let Some((book, expired)) = self.authorized_view(principal, pin) else {
            return not_found();
        };
        let reply = book.serve(filename, expired);
        if live() != principal || book.expired() != expired {
            return not_found();
        }
        reply
    }

    /// Exact membership only. Never decode, normalize or open a filesystem path.
    pub fn get(&self, authorized_abp: Option<i64>, filename: &str) -> Response<Body> {
        let Some(book) = &self.book else {
            return not_found();
        };
        if !authorized_abp.is_some_and(|id| self.admits(id)) {
            return not_found();
        }
        book.serve(filename, false)
    }
}

pub(crate) fn not_found() -> Response<Body> {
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
pub(crate) mod fixture {
    use super::*;

    pub(crate) const SCOPE: Scope = Scope {
        tenant_id: 2,
        abp_id: 7,
    };

    pub(super) fn words(values: &[u32]) -> Vec<u8> {
        values.iter().flat_map(|v| v.to_le_bytes()).collect()
    }

    pub(crate) fn files() -> (Vec<u8>, Vec<u8>) {
        revision(3, &words(&[32, 6, 0]), &words(&[32, 7, 1, 4]))
    }

    pub(super) fn revision(seq: u32, source: &[u8], target: &[u8]) -> (Vec<u8>, Vec<u8>) {
        let active = DirectoryPrincipal::Active(SCOPE);
        let parent = oab_v4::generate_revision(active, "team", seq - 1, source, None).unwrap();
        let base = CachedBook {
            scope: SCOPE,
            oal_id: "team",
            revision: parent.revision,
            bytes: source,
        };
        let next = oab_v4::generate_revision(active, "team", seq, target, Some(base)).unwrap();
        (next.full, next.diff.unwrap())
    }
}

#[cfg(test)]
mod tests {
    use super::fixture::{files, revision, words, SCOPE};
    use super::*;
    use crate::BoxError;

    fn full() -> Vec<u8> {
        words(&[3, 1, 32, 16, 0, 16, 16, 0x332b_b191, 32, 7, 1, 4])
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
            .is_ok_and(|body| body.to_bytes().is_empty()));
    }

    #[tokio::test]
    async fn serves_manifest_full_and_diff_with_strong_wire_etags() -> Result<(), BoxError> {
        let (bytes, patch) = files();
        let diffs = [download("3.binpatch", &patch)];
        let list = list(&bytes, &diffs);
        let xml = oab_v4::build_manifest(7, &list).map_err(|_| "invalid fixture")?;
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
            assert_eq!(response.into_body().collect().await?.to_bytes(), expected);
        }
        Ok(())
    }

    #[tokio::test]
    async fn scoped_book_rejects_policy_only_and_corrupt_bytes() -> Result<(), &'static str> {
        let bytes = full();
        let changed = words(&[3, 1, 32, 16, 0, 16, 16, 0x41bf_2ee0, 32, 8, 1, 4]);
        let list = list(&bytes, &[]);
        let scope = Scope {
            tenant_id: 2,
            abp_id: 7,
        };
        let mut handler = OabHandler::scoped(scope, &list, None, None);
        assert_hidden(handler.get(Some(7), "full.lzx")).await;
        handler.book.as_mut().ok_or("missing book")?.full.bytes = &changed;
        assert_hidden(handler.get_live(|| DirectoryPrincipal::Active(scope), None, "full.lzx"))
            .await;
        Ok(())
    }

    #[tokio::test]
    async fn oversized_publications_stay_hidden() {
        let bytes = full();
        let diffs = [download("3.binpatch", &[]); oab_v4::MAX_DIFFS + 1];
        // A valid 3.1 envelope with an excessive expansion ratio.
        let expanded = words(&[3, 1, 8192, 8192, 1, 16, 8192, 0, 32, 7, 1, 4]);
        let scope = Scope {
            tenant_id: 2,
            abp_id: 7,
        };
        for list in [list(&bytes, &diffs), list(&expanded, &[])] {
            let handler = OabHandler::scoped(scope, &list, None, None);
            assert_hidden(handler.get_live(|| DirectoryPrincipal::Active(scope), None, MANIFEST))
                .await;
        }
    }

    #[tokio::test]
    async fn overexpanding_diff_retires_the_chain_but_keeps_full() -> Result<(), BoxError> {
        let mut intermediate = words(&[32, 6, 0]);
        intermediate.resize(8192, 0);
        let (_, first) = revision(2, &words(&[32, 5, 0]), &intermediate);
        let (bytes, last) = revision(3, &intermediate, &words(&[32, 7, 1, 4]));
        let mut diffs = [
            Download {
                seq: 2,
                ..download("2.binpatch", &first)
            },
            download("3.binpatch", &last),
        ];
        let book = list(&bytes, &diffs);
        let scope = SCOPE;
        let xml = oab_v4::build_manifest(7, &book).map_err(|_| "invalid fixture")?;
        assert!(prepare(xml.clone(), Some(scope)).is_some());
        // Check the wire ratio independently. Replay already rejects a 48-byte
        // patch claiming an 8192-byte target before it can produce such XML.
        let excessive = xml.replace(&format!("size=\"{}\"", first.len()), "size=\"48\"");
        assert!(prepare(excessive, Some(scope)).is_none());
        let mut short = first[..48].to_vec();
        short[28..32].copy_from_slice(&4_u32.to_le_bytes());
        assert!(oab_v4::parse_diff_header(&short).is_ok());
        diffs[0].bytes = &short;
        let book = list(&bytes, &diffs);
        assert_eq!(
            oab_v4::build_manifest(7, &book),
            Err(oab_v4::Error::BrokenChain)
        );

        let handler = OabHandler::scoped(scope, &book, None, None);
        let active = || DirectoryPrincipal::Active(scope);
        let reply = handler.get_live(active, None, MANIFEST);
        assert_eq!(reply.status(), StatusCode::OK);
        let xml = reply.into_body().collect().await?.to_bytes();
        assert!(verify_manifest(&xml, scope, active()).is_ok());
        assert!(!std::str::from_utf8(&xml)?.contains("<Diff"));
        let reply = handler.get_live(active, None, "full.lzx");
        assert_eq!(reply.status(), StatusCode::OK);
        let served = reply.into_body().collect().await?.to_bytes();
        assert_eq!(served, bytes.as_slice());
        for diff in diffs {
            assert_hidden(handler.get_live(active, None, diff.filename)).await;
        }
        Ok(())
    }

    #[tokio::test]
    async fn broken_or_expired_chains_publish_only_full() -> Result<(), BoxError> {
        let (bytes, patch) = files();
        let diff = download("3.binpatch", &patch);
        let valid = [diff];
        let gap = [Download { seq: 2, ..diff }];
        let broken = [Download { bytes: &[], ..diff }];
        let wrong_parent = [
            Download {
                seq: 2,
                filename: "2.binpatch",
                ..diff
            },
            diff,
        ];
        let scope = Scope {
            tenant_id: 2,
            abp_id: 7,
        };
        let active = || DirectoryPrincipal::Active(scope);
        for (diffs, expiry) in [
            (&valid[..], Some(SystemTime::UNIX_EPOCH)),
            (&gap[..], None),
            (&broken[..], None),
            (&wrong_parent[..], None),
            (&[][..], None),
        ] {
            let list = list(&bytes, diffs);
            let handler = OabHandler::scoped(scope, &list, None, expiry);
            let reply = handler.get_live(active, None, MANIFEST);
            assert_eq!(reply.status(), StatusCode::OK);
            let xml = reply.into_body().collect().await?.to_bytes();
            let text = std::str::from_utf8(&xml)?;
            assert!(text.contains(">full.lzx</Full>"));
            assert!(!text.contains("<Diff"));
            assert!(verify_manifest(&xml, scope, active()).is_ok());
            let full = handler.get_live(active, None, "full.lzx");
            assert_eq!(full.status(), StatusCode::OK);
            assert_eq!(
                full.into_body().collect().await?.to_bytes(),
                bytes.as_slice()
            );
            assert_hidden(handler.get_live(active, None, "3.binpatch")).await;
        }
        Ok(())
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
        let (bytes, patch) = files();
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
    async fn bad_stored_crc_or_invalid_diff_filename_cannot_publish_full() {
        let (bytes, patch) = files();
        let mut corrupt = bytes.clone();
        corrupt[28] ^= 1; // Stored block CRC. The payload and framing are intact.
        let diff = download("3.binpatch", &patch);
        let valid = [diff];
        let reserved = [Download {
            filename: "Com9.binpatch",
            ..diff
        }];
        let duplicate = [Download {
            filename: "FULL.LZX",
            ..diff
        }];
        for book in [
            list(&corrupt, &[]),
            list(&corrupt, &valid),
            list(&bytes, &reserved),
            list(&bytes, &duplicate),
        ] {
            let handler = OabHandler::scoped(SCOPE, &book, None, None);
            let legacy = OabHandler::new(true, &book);
            for file in [
                "oab.xml",
                "full.lzx",
                "3.binpatch",
                "Com9.binpatch",
                "FULL.LZX",
            ] {
                assert_hidden(handler.get_live(|| DirectoryPrincipal::Active(SCOPE), None, file))
                    .await;
                assert_hidden(legacy.get(Some(7), file)).await;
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
