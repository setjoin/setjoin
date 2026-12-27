//! Unmounted OAB v4 manifest verification. A successful POST validates only
//! the manifest. Verify staged downloads separately before publication.
#![forbid(unsafe_code)]

use bytes::Bytes;
use http_body_util::{BodyExt, Empty};
use hyper::header::{
    HeaderValue, ALLOW, CACHE_CONTROL, CONTENT_ENCODING, CONTENT_TYPE, WWW_AUTHENTICATE,
};
use hyper::{HeaderMap, Method, Request, Response, StatusCode};
use setjoin_http_wire::{
    input::read_body,
    mapi_nspi::DirectoryPrincipal,
    oab_binpatch::{DigestProvider, Error as ManifestError, Revision, Scope},
    oab_manifest_verifier::{verify_manifest, BinPatch, CachedBook, Error, MAX_MANIFEST_BYTES},
    response::Body,
};
use sha2::{Digest, Sha256};

#[derive(Default)]
pub struct OabManifestAdapter {
    pub enabled: bool,
}

/// The host supplies both values from the same trusted publication. The
/// digest covers the exact oab.xml bytes, independently of file SHAs in XML.
pub struct Publication {
    pub scope: Scope,
    pub sha256: [u8; 32],
}

struct Hashes;

impl DigestProvider for Hashes {
    fn sha1(&self, _: &[u8]) -> Option<[u8; 20]> {
        None
    }

    fn sha256(&self, bytes: &[u8]) -> Option<[u8; 32]> {
        Some(Sha256::digest(bytes).into())
    }
}

impl Publication {
    fn authenticate(&self, xml: &[u8], principal: DirectoryPrincipal) -> Result<(), Error> {
        if principal.scope() != Some(self.scope) {
            return Err(ManifestError::WrongScope.into());
        }
        if xml.len() > MAX_MANIFEST_BYTES {
            return Err(ManifestError::LimitExceeded.into());
        }
        if Hashes.sha256(xml) != Some(self.sha256) {
            return Err(ManifestError::DigestMismatch.into());
        }
        Ok(())
    }

    /// Stage the complete authenticated suffix. Recheck the live grant after
    /// decoding, before releasing any bytes or a fallback decision to the host.
    pub fn verify_incremental(
        &self,
        xml: &[u8],
        live: impl Fn() -> DirectoryPrincipal,
        cache: CachedBook<'_>,
        patches: &[BinPatch<'_>],
        decode: impl FnMut(&[u8], &[u8], &mut [u8]) -> Option<(usize, u32)>,
    ) -> Result<(Revision, Vec<u8>), Error> {
        let principal = live();
        self.authenticate(xml, principal)?;
        if cache.scope != self.scope {
            return Err(ManifestError::WrongScope.into());
        }
        // Even a pinned document can contain a broken Diff. Require a fresh
        // Full rather than extracting a URL from a rejected manifest.
        let result = verify_manifest(xml, self.scope, principal)
            .map_err(|error| match error {
                Error::InvalidManifest(ManifestError::WrongScope) => error,
                _ => Error::FallbackToFullOab,
            })
            .and_then(|book| book.verify_incremental(principal, cache, patches, &Hashes, decode));
        if live().scope() != Some(self.scope) {
            return Err(ManifestError::WrongScope.into());
        }
        result
    }
}

impl OabManifestAdapter {
    /// Resolve the caller's live tenant and address book policy from verified
    /// credentials. Never infer either scope or the digest from the request.
    pub async fn handle(
        &self,
        request: Request<impl hyper::body::Body<Data = Bytes> + Unpin>,
        authorized: Option<Scope>,
        publication: &Publication,
    ) -> Response<Body> {
        self.handle_live(
            request,
            || authorized.map(DirectoryPrincipal::Active),
            publication,
        )
        .await
    }

    /// Resolve credentials before inspecting the request and again after
    /// streaming, so a revoked grant cannot authorize the completed upload.
    pub async fn handle_live(
        &self,
        mut request: Request<impl hyper::body::Body<Data = Bytes> + Unpin>,
        live: impl Fn() -> Option<DirectoryPrincipal>,
        publication: &Publication,
    ) -> Response<Body> {
        if !self.enabled {
            return response(StatusCode::NOT_FOUND);
        }
        let Some(principal) = live() else {
            return response(StatusCode::UNAUTHORIZED);
        };
        // Host middleware may further restrict a read grant, never supply it.
        if principal.scope() != Some(publication.scope)
            || request
                .extensions()
                .get::<DirectoryPrincipal>()
                .is_some_and(|p| *p != principal)
        {
            return response(StatusCode::FORBIDDEN);
        }
        if request.method() != Method::POST {
            return response(StatusCode::METHOD_NOT_ALLOWED);
        }
        if !xml_content_type(request.headers()) {
            return response(StatusCode::UNSUPPORTED_MEDIA_TYPE);
        }
        let xml = match read_body(&mut request, MAX_MANIFEST_BYTES).await {
            Ok(xml) => xml,
            Err(413) => return response(StatusCode::PAYLOAD_TOO_LARGE),
            Err(_) => return response(StatusCode::BAD_REQUEST),
        };
        let Some(current) = live() else {
            return response(StatusCode::UNAUTHORIZED);
        };
        let result = publication
            .authenticate(&xml, current)
            .and_then(|()| verify_manifest(&xml, publication.scope, current));
        response(match result {
            Ok(_) => StatusCode::NO_CONTENT,
            Err(Error::InvalidManifest(ManifestError::WrongScope)) => StatusCode::FORBIDDEN,
            Err(Error::InvalidManifest(
                ManifestError::LimitExceeded | ManifestError::ExpansionLimit,
            )) => StatusCode::PAYLOAD_TOO_LARGE,
            Err(_) => StatusCode::BAD_REQUEST,
        })
    }
}

fn xml_content_type(headers: &HeaderMap) -> bool {
    if headers.contains_key(CONTENT_ENCODING) {
        return false;
    }
    let mut values = headers.get_all(CONTENT_TYPE).iter();
    let Some(value) = values.next().filter(|v| v.len() <= 64) else {
        return false;
    };
    let Ok(value) = value.to_str() else {
        return false;
    };
    let mut parts = value.split(';').map(str::trim_ascii);
    values.next().is_none()
        && parts.next().is_some_and(|media| {
            media.eq_ignore_ascii_case("application/xml") || media.eq_ignore_ascii_case("text/xml")
        })
        && parts.next().is_none_or(|param| {
            param.eq_ignore_ascii_case("charset=utf-8")
                || param.eq_ignore_ascii_case("charset=\"utf-8\"")
        })
        && parts.next().is_none()
}

fn response(status: StatusCode) -> Response<Body> {
    let mut reply = Response::new(Empty::new().map_err(|never| match never {}).boxed());
    *reply.status_mut() = status;
    let headers = reply.headers_mut();
    headers.insert(CACHE_CONTROL, HeaderValue::from_static("private, no-store"));
    if status == StatusCode::UNAUTHORIZED {
        headers.insert(
            WWW_AUTHENTICATE,
            HeaderValue::from_static("Negotiate, Bearer realm=\"mailserver\""),
        );
    } else if status == StatusCode::METHOD_NOT_ALLOWED {
        headers.insert(ALLOW, HeaderValue::from_static("POST"));
    }
    reply
}

#[cfg(test)]
mod tests {
    use super::*;
    use http_body_util::{Full, StreamBody};
    use hyper::body::{Body as _, Frame};
    use std::cell::Cell;

    const ON: OabManifestAdapter = OabManifestAdapter { enabled: true };
    const SCOPE: Scope = Scope {
        tenant_id: 12,
        abp_id: 7,
    };
    const ACTIVE: DirectoryPrincipal = DirectoryPrincipal::Active(SCOPE);
    const XML: &str = r#"<OAB><OAL id="team" dn="/o=Team" name="Team">
        <Full seq="3" ver="32" size="100" uncompressedsize="16"
            SHA="a54cbcfe9efb7832aa9bf78378951e1d6feae890ba1f14cf7502bcfd691b1545">full.lzx</Full>
        <Diff seq="3" ver="32" size="48" uncompressedsize="16"
            SHA="a54cbcfe9efb7832aa9bf78378951e1d6feae890ba1f14cf7502bcfd691b1545">3.binpatch</Diff>
        </OAL></OAB>"#;

    fn publication(xml: &[u8]) -> Publication {
        Publication {
            scope: SCOPE,
            sha256: Sha256::digest(xml).into(),
        }
    }

    fn post<B>(body: B) -> Request<B> {
        Request::post("/")
            .header(CONTENT_TYPE, "application/xml; charset=utf-8")
            .body(body)
            .unwrap()
    }

    fn check(reply: Response<Body>, status: StatusCode) {
        assert_eq!(reply.status(), status);
        assert!(reply.body().is_end_stream());
        let headers = reply.headers();
        assert_eq!(headers[CACHE_CONTROL], "private, no-store");
        assert_eq!(
            headers.contains_key(WWW_AUTHENTICATE),
            status == StatusCode::UNAUTHORIZED
        );
        assert_eq!(
            headers.contains_key(ALLOW),
            status == StatusCode::METHOD_NOT_ALLOWED
        );
    }

    #[tokio::test]
    async fn inactive_principals_are_denied_before_read_and_on_completion() {
        let published = publication(XML.as_bytes());
        for denied in [
            DirectoryPrincipal::Revoked,
            DirectoryPrincipal::Disabled,
            DirectoryPrincipal::Active(Scope { abp_id: 8, ..SCOPE }),
            DirectoryPrincipal::Active(Scope {
                tenant_id: 13,
                ..SCOPE
            }),
        ] {
            let live = Cell::new(ACTIVE);
            let request = || {
                post(
                    Full::new(Bytes::from_static(XML.as_bytes())).map_frame(|frame| {
                        live.set(denied);
                        frame
                    }),
                )
            };
            let mut req = request();
            req.extensions_mut().insert(denied);
            check(
                ON.handle(req, Some(SCOPE), &published).await,
                StatusCode::FORBIDDEN,
            );
            assert_eq!(live.get(), ACTIVE);
            check(
                ON.handle_live(request(), || Some(live.get()), &published)
                    .await,
                StatusCode::FORBIDDEN,
            );
            assert_eq!(live.get(), denied);
        }
    }

    const BASE: CachedBook<'static> = CachedBook {
        scope: SCOPE,
        oal_id: "team",
        revision: Revision {
            seq: 2,
            size: 12,
            crc: 11,
        },
        bytes: &[1; 12],
    };

    fn words(words: [u32; 12]) -> Vec<u8> {
        words.into_iter().flat_map(u32::to_le_bytes).collect()
    }

    fn first_delta() -> Vec<u8> {
        words([3, 2, 32, 12, 16, 11, 22, 4, 16, 12, 0, 42])
    }

    fn patch(bytes: &[u8]) -> BinPatch<'_> {
        BinPatch {
            base_seq: 2,
            target_seq: 3,
            parent_sha256: Sha256::digest(BASE.bytes).into(),
            patched_sha256: Sha256::digest([2; 16]).into(),
            url: "/OAB/12/7/3.binpatch",
            bytes,
        }
    }

    fn decode(parent: &[u8], _: &[u8], output: &mut [u8]) -> Option<(usize, u32)> {
        if parent == [1; 12] {
            output.fill(2);
            Some((output.len(), 22))
        } else if parent == [2; 16] {
            output.fill(3);
            Some((output.len(), 33))
        } else {
            None
        }
    }

    #[test]
    fn bad_sequences_hashes_downloads_or_decoder_results_require_full() {
        let xml = XML.as_bytes();
        let published = publication(xml);
        let bytes = first_delta();
        let good = patch(&bytes);
        let fallback = Err(Error::FallbackToFullOab);
        let check = |patches: &[BinPatch<'_>]| {
            published.verify_incremental(xml, || ACTIVE, BASE, patches, decode)
        };
        assert_eq!(check(&[]), fallback);
        assert_eq!(check(&[good, good]), fallback);
        let mut corrupt = bytes.clone();
        corrupt[47] ^= 1;
        for bad in [
            BinPatch {
                base_seq: 1,
                ..good
            },
            BinPatch {
                base_seq: u32::MAX,
                ..good
            },
            BinPatch {
                target_seq: 4,
                ..good
            },
            BinPatch {
                parent_sha256: [0; 32],
                ..good
            },
            BinPatch {
                patched_sha256: [0; 32],
                ..good
            },
            BinPatch {
                bytes: &corrupt,
                ..good
            },
            BinPatch {
                bytes: &bytes[..47],
                ..good
            },
            BinPatch {
                bytes: &[0; 49],
                ..good
            },
            BinPatch {
                url: "/OAB/12/7/4.binpatch",
                ..good
            },
        ] {
            assert_eq!(check(&[bad]), fallback);
        }
        for cached in [
            CachedBook {
                bytes: &[0; 12],
                ..BASE
            },
            CachedBook {
                revision: Revision {
                    crc: 12,
                    ..BASE.revision
                },
                ..BASE
            },
        ] {
            assert_eq!(
                published.verify_incremental(xml, || ACTIVE, cached, &[good], decode),
                fallback
            );
        }
        for seq in [0, 1, 3, u32::MAX] {
            let cached = CachedBook {
                revision: Revision {
                    seq,
                    ..BASE.revision
                },
                ..BASE
            };
            assert_eq!(
                published.verify_incremental(xml, || ACTIVE, cached, &[good], decode),
                fallback
            );
        }
        for result in [None, Some((15, 22)), Some((16, 23))] {
            assert_eq!(
                published.verify_incremental(
                    xml,
                    || ACTIVE,
                    BASE,
                    &[good],
                    |_, _, out| {
                        out.fill(2);
                        result
                    }
                ),
                fallback
            );
        }
        assert_eq!(
            check(&[good]),
            Ok((
                Revision {
                    seq: 3,
                    size: 16,
                    crc: 22
                },
                vec![2; 16]
            ))
        );
        for url in ["/OAB/13/7/3.binpatch", "/OAB/12/8/3.binpatch"] {
            assert_eq!(
                check(&[BinPatch { url, ..good }]),
                Err(ManifestError::WrongScope.into())
            );
        }
    }

    #[test]
    fn corrupt_diff_metadata_requires_a_fresh_full_only_after_authentication() {
        let bytes = first_delta();
        for xml in [
            XML.replace("Diff seq=\"3\"", "Diff seq=\"2\""),
            XML.replace("size=\"48\"", "size=\"4294967295\""),
            XML.replace("3.binpatch", "../3.binpatch"),
        ] {
            let verify = |book: Publication| {
                book.verify_incremental(xml.as_bytes(), || ACTIVE, BASE, &[patch(&bytes)], decode)
            };
            assert_eq!(
                verify(publication(xml.as_bytes())),
                Err(Error::FallbackToFullOab)
            );
            assert_eq!(
                verify(publication(XML.as_bytes())),
                Err(ManifestError::DigestMismatch.into())
            );
        }
    }

    #[test]
    fn only_a_complete_chain_can_be_released_and_revocation_wins() {
        let xml = XML.replace("Full seq=\"3\"", "Full seq=\"4\"").replace(
            "</OAL>",
            r#"<Diff seq="4" ver="32" size="48" uncompressedsize="16"
            SHA="292fad62081ebea981ac471118f5c3f042596d275b923833cb60078d9e9cd89c">4.binpatch</Diff></OAL>"#,
        );
        let xml = xml.as_bytes();
        let published = publication(xml);
        let first = first_delta();
        let second = words([3, 2, 32, 16, 16, 22, 33, 4, 16, 16, 0, 43]);
        let last = BinPatch {
            base_seq: 3,
            target_seq: 4,
            parent_sha256: Sha256::digest([2; 16]).into(),
            patched_sha256: Sha256::digest([3; 16]).into(),
            url: "/OAB/12/7/4.binpatch",
            bytes: &second,
        };
        let chain = [patch(&first), last];
        assert_eq!(
            published.verify_incremental(xml, || ACTIVE, BASE, &chain, decode),
            Ok((
                Revision {
                    seq: 4,
                    size: 16,
                    crc: 33
                },
                vec![3; 16]
            ))
        );
        for bad in [
            BinPatch {
                parent_sha256: [0; 32],
                ..last
            },
            BinPatch {
                patched_sha256: [0; 32],
                ..last
            },
        ] {
            assert_eq!(
                published.verify_incremental(xml, || ACTIVE, BASE, &[patch(&first), bad], decode),
                Err(Error::FallbackToFullOab)
            );
        }
        let status = Cell::new(ACTIVE);
        assert_eq!(
            published.verify_incremental(
                xml,
                || status.get(),
                BASE,
                &chain,
                |parent, delta, out| {
                    status.set(DirectoryPrincipal::Revoked);
                    decode(parent, delta, out)
                }
            ),
            Err(ManifestError::WrongScope.into())
        );
    }

    #[tokio::test]
    async fn admission_precedes_body_and_never_trusts_request_scope() {
        let published = publication(XML.as_bytes());
        let polled = Cell::new(false);
        let request = || {
            let body = Full::new(Bytes::from_static(XML.as_bytes())).map_frame(|frame| {
                polled.set(true);
                frame
            });
            Request::post("/OAB/12/7/oab.xml?tenant_id=12&abp_id=7")
                .header("x-tenant-id", "12")
                .header("x-abp-id", "7")
                .body(body)
                .unwrap()
        };
        check(
            OabManifestAdapter::default()
                .handle(request(), None, &published)
                .await,
            StatusCode::NOT_FOUND,
        );
        check(
            ON.handle(request(), None, &published).await,
            StatusCode::UNAUTHORIZED,
        );
        let foreign = Scope { abp_id: 8, ..SCOPE };
        check(
            ON.handle(request(), Some(foreign), &published).await,
            StatusCode::FORBIDDEN,
        );
        let xml_request = || {
            let mut req = request();
            req.headers_mut()
                .insert(CONTENT_TYPE, HeaderValue::from_static("application/xml"));
            req
        };
        check(
            OabManifestAdapter::default()
                .handle(xml_request(), Some(SCOPE), &published)
                .await,
            StatusCode::NOT_FOUND,
        );
        for mut get in [request(), xml_request()] {
            *get.method_mut() = Method::GET;
            let reply = ON.handle(get, Some(SCOPE), &published).await;
            assert_eq!(reply.headers()[ALLOW], "POST");
            check(reply, StatusCode::METHOD_NOT_ALLOWED);
        }
        let no_policy = Scope { abp_id: 0, ..SCOPE };
        let invalid_tenant = Scope {
            tenant_id: -1,
            ..SCOPE
        };
        let other_tenant = Scope {
            tenant_id: 13,
            ..SCOPE
        };
        for (caller, owner) in [
            (foreign, SCOPE),
            (SCOPE, other_tenant),
            (no_policy, no_policy),
            (invalid_tenant, invalid_tenant),
        ] {
            let book = Publication {
                scope: owner,
                ..published
            };
            check(
                ON.handle(xml_request(), Some(caller), &book).await,
                StatusCode::FORBIDDEN,
            );
        }
        assert!(!polled.get());
    }

    #[tokio::test]
    async fn rejects_ambiguous_or_encoded_xml() {
        let published = publication(XML.as_bytes());
        for value in [
            "application/json",
            "application/xmlx",
            "text/xml, application/xml",
            "application/xml; charset=utf-16",
            "text/xml; charset=utf-8; charset=utf-8",
        ] {
            let req = Request::post("/")
                .header(CONTENT_TYPE, value)
                .body(Empty::<Bytes>::new())
                .unwrap();
            check(
                ON.handle(req, Some(SCOPE), &published).await,
                StatusCode::UNSUPPORTED_MEDIA_TYPE,
            );
        }
        for (name, value) in [
            (CONTENT_TYPE, "application/xml"),
            (CONTENT_ENCODING, "gzip"),
        ] {
            let mut req = post(Empty::<Bytes>::new());
            req.headers_mut()
                .append(name, HeaderValue::from_static(value));
            check(
                ON.handle(req, Some(SCOPE), &published).await,
                StatusCode::UNSUPPORTED_MEDIA_TYPE,
            );
        }
    }

    #[tokio::test]
    async fn requires_both_exact_publication_and_valid_manifest() {
        let published = publication(XML.as_bytes());
        let req = Request::post("/")
            .header(CONTENT_TYPE, "Text/XML; Charset=\"UTF-8\"")
            .body(Full::new(Bytes::from_static(XML.as_bytes())))
            .unwrap();
        check(
            ON.handle(req, Some(SCOPE), &published).await,
            StatusCode::NO_CONTENT,
        );
        let other = post(Full::new(Bytes::from(XML.replace("Team", "Other"))));
        check(
            ON.handle(other, Some(SCOPE), &published).await,
            StatusCode::BAD_REQUEST,
        );
        for xml in [
            String::new(),
            format!("<!DOCTYPE OAB>{XML}"),
            format!("{XML}<extra/>"),
            XML.replace("full.lzx", "../full.lzx"),
            XML.replace("Diff seq=\"3\"", "Diff seq=\"2\""),
        ] {
            let book = publication(xml.as_bytes());
            let req = post(Full::new(Bytes::from(xml)));
            check(
                ON.handle(req, Some(SCOPE), &book).await,
                StatusCode::BAD_REQUEST,
            );
        }
    }

    #[tokio::test]
    async fn maps_declared_expansion_and_file_limits_to_413() {
        for xml in [
            XML.replace("uncompressedsize=\"16\"", "uncompressedsize=\"10001\""),
            XML.replace("size=\"100\"", "size=\"4294967295\""),
        ] {
            let book = publication(xml.as_bytes());
            let req = post(Full::new(Bytes::from(xml)));
            check(
                ON.handle(req, Some(SCOPE), &book).await,
                StatusCode::PAYLOAD_TOO_LARGE,
            );
        }
    }

    #[tokio::test]
    async fn enforces_the_limit_across_frames_and_requires_a_complete_read() {
        let mut exact = XML.as_bytes().to_vec();
        exact.resize(MAX_MANIFEST_BYTES, b' ');
        let published = publication(&exact);
        let bytes = Bytes::from(exact);
        let req = post(Full::new(bytes.clone()));
        check(
            ON.handle(req, Some(SCOPE), &published).await,
            StatusCode::NO_CONTENT,
        );
        for (last, status) in [
            (
                Ok(Frame::data(Bytes::from_static(b" "))),
                StatusCode::PAYLOAD_TOO_LARGE,
            ),
            (Err("transport failure"), StatusCode::BAD_REQUEST),
        ] {
            let frames = futures_util::stream::iter([Ok(Frame::data(bytes.clone())), last]);
            let req = post(StreamBody::new(frames));
            check(ON.handle(req, Some(SCOPE), &published).await, status);
        }
    }
}
