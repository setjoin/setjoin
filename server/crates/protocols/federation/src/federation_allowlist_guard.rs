//! Stage B cross-organization peer admission (#1189), before any application I/O.
//!
//! Each side applies its own trusted approvals. Serialize updates, admission and
//! dispatch through one live allowlist. Recheck before dispatch, including after
//! a blocked read. Drop on disable or loss of authority. Restore generation floors
//! from durable state before reconnecting. Reducers still enforce operation scope.
#![forbid(unsafe_code)]

use crate::stream::PeerStream;
use rustls_pki_types::DnsName;
use setjoin_contracts::ids::Generation;
use setjoin_tls::tls_sig_alg_floor_guard::scheme_bit;
use std::{collections::BTreeMap, fmt, sync::Arc};
use tokio_rustls::rustls::{HandshakeKind, ProtocolVersion};

/// Internal diagnostics only. Give peers a uniform refusal.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Denial {
    InvalidPair,
    InvalidGeneration,
    NotAllowed,
    WrongPeer,
    TlsRejected,
    SignatureRejected,
    InactiveStream,
}

/// Directional tenant binding from the local directory. Never infer it from a hello.
#[derive(Clone, Eq, Ord, PartialEq, PartialOrd)]
pub struct DomainPair {
    tenant_id: i64,
    local_org: i64,
    local_domain: String,
    peer_org: i64,
    peer_domain: String,
}

impl fmt::Debug for DomainPair {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("DomainPair([redacted])")
    }
}

pub(super) fn canonical_domain(name: &str) -> bool {
    // DnsName checks label lengths, hyphens and numeric final labels, but
    // permits underscores, uppercase and a trailing dot.
    if DnsName::try_from(name).is_err()
        || name.contains('_')
        || name.bytes().any(|b| b.is_ascii_uppercase())
    {
        return false;
    }
    let Some((_, last)) = name.rsplit_once('.') else {
        return false;
    };
    // Exclude alternate numeric hosts with a hexadecimal final component.
    !last.is_empty()
        && !last
            .strip_prefix("0x")
            .is_some_and(|s| s.bytes().all(|b| b.is_ascii_hexdigit()))
}

impl DomainPair {
    pub fn new(
        tenant_id: i64,
        local_org: i64,
        local_domain: &str,
        peer_org: i64,
        peer_domain: &str,
    ) -> Result<Self, Denial> {
        if tenant_id <= 0
            || local_org <= 0
            || peer_org <= 0
            || local_org == peer_org
            || !canonical_domain(local_domain)
            || !canonical_domain(peer_domain)
            || local_domain == peer_domain
        {
            return Err(Denial::InvalidPair);
        }
        Ok(Self {
            tenant_id,
            local_org,
            local_domain: local_domain.into(),
            peer_org,
            peer_domain: peer_domain.into(),
        })
    }
}

/// Project from the same completed handshake as the stream. Supply the pair only
/// after mutual authentication, exact SAN and pinned anchor verification for this
/// generation. Supply the actual IANA CertificateVerify scheme only on success.
#[derive(Clone, Copy)]
pub struct Handshake<'a> {
    pub verified_pair: Option<&'a DomainPair>,
    pub generation: Generation,
    pub version: Option<ProtocolVersion>,
    pub kind: Option<HandshakeKind>,
    pub verified_signature: Option<u16>,
}

impl fmt::Debug for Handshake<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("Handshake([redacted])")
    }
}

struct Entry {
    generation: Generation,
    scheme: Option<u16>,
    stream: Option<Arc<PeerStream>>,
}

impl Entry {
    fn revoke(&mut self) {
        self.scheme = None;
        if let Some(stream) = self.stream.take() {
            stream.close();
        }
    }
}

impl Drop for Entry {
    fn drop(&mut self) {
        self.revoke();
    }
}

/// Starts empty. Only authority events create entries, including withdrawal floors.
#[derive(Default)]
pub struct Allowlist {
    entries: BTreeMap<DomainPair, Entry>,
}

impl fmt::Debug for Allowlist {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("Allowlist([redacted])")
    }
}

impl Allowlist {
    /// Pin one TLS 1.3 signature scheme. Advance the generation on every change
    /// to identity, trust material or policy. Conflicting approvals fail closed.
    pub fn approve(
        &mut self,
        pair: &DomainPair,
        generation: Generation,
        scheme: u16,
    ) -> Result<(), Denial> {
        if scheme_bit(scheme).is_none() {
            self.revoke(pair, generation)?;
            return Err(Denial::SignatureRejected);
        }
        self.update(pair, generation, Some(scheme))
    }

    /// Removal or disable wins over approval at the same generation, in either order.
    pub fn revoke(&mut self, pair: &DomainPair, generation: Generation) -> Result<(), Denial> {
        self.update(pair, generation, None)
    }

    fn update(
        &mut self,
        pair: &DomainPair,
        generation: Generation,
        scheme: Option<u16>,
    ) -> Result<(), Denial> {
        if generation.0 == 0 {
            if let Some(entry) = self.entries.get_mut(pair) {
                entry.revoke();
            }
            return Err(Denial::InvalidGeneration);
        }
        if let Some(entry) = self.entries.get_mut(pair) {
            if generation < entry.generation {
                return Err(Denial::InvalidGeneration);
            }
            if generation == entry.generation {
                if scheme == entry.scheme {
                    return Ok(());
                }
                entry.revoke();
                if scheme.is_some() {
                    return Err(Denial::NotAllowed);
                }
                return Ok(());
            }
        }
        // Dropping a replaced entry closes its stream even if other handles survive.
        self.entries.insert(
            pair.clone(),
            Entry {
                generation,
                scheme,
                stream: None,
            },
        );
        Ok(())
    }

    /// Take ownership before sharing a stream. Only a successful handshake may
    /// supersede the current stream for this exact pair.
    pub fn admit(
        &mut self,
        pair: &DomainPair,
        handshake: Handshake<'_>,
        stream: PeerStream,
    ) -> Result<Arc<PeerStream>, Denial> {
        let entry = match self.verify(pair, handshake, &stream) {
            Ok(entry) => entry,
            Err(reason) => {
                stream.close();
                return Err(reason);
            }
        };
        let stream = Arc::new(stream);
        if let Some(old) = entry.stream.replace(Arc::clone(&stream)) {
            old.close();
        }
        Ok(stream)
    }

    fn verify(
        &mut self,
        pair: &DomainPair,
        handshake: Handshake<'_>,
        stream: &PeerStream,
    ) -> Result<&mut Entry, Denial> {
        let entry = self.entries.get_mut(pair).ok_or(Denial::NotAllowed)?;
        let scheme = entry.scheme.ok_or(Denial::NotAllowed)?;
        if handshake.generation != entry.generation {
            return Err(Denial::InvalidGeneration);
        }
        if handshake.verified_pair != Some(pair)
            || stream.domain != pair.peer_domain
            || stream.hello.from_domain != pair.peer_domain
        {
            return Err(Denial::WrongPeer);
        }
        if handshake.version != Some(ProtocolVersion::TLSv1_3)
            || !matches!(
                handshake.kind,
                Some(HandshakeKind::Full | HandshakeKind::FullWithHelloRetryRequest)
            )
        {
            return Err(Denial::TlsRejected);
        }
        if handshake.verified_signature != Some(scheme) {
            return Err(Denial::SignatureRejected);
        }
        if stream.is_closed() {
            return Err(Denial::InactiveStream);
        }
        Ok(entry)
    }

    /// Serialize this check and the dispatch decision with policy updates.
    pub fn authorize(&self, pair: &DomainPair, stream: &Arc<PeerStream>) -> Result<(), Denial> {
        let live = self
            .entries
            .get(pair)
            .and_then(|entry| entry.stream.as_ref());
        if stream.is_closed() || !live.is_some_and(|current| Arc::ptr_eq(current, stream)) {
            return Err(Denial::InactiveStream);
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::wire::Hello;
    use std::future::Future;
    use std::task::{Context, Poll, Waker};
    use tokio::io::{duplex, empty, sink};

    const LOCAL: &str = "alpha.test";
    const PEER: &str = "bravo.test";
    const ED25519: u16 = 0x0807;
    const P256: u16 = 0x0403;
    const FIRST: Generation = Generation(1);

    fn binding(tenant: i64) -> DomainPair {
        DomainPair::new(tenant, 11, LOCAL, 22, PEER).unwrap()
    }

    fn proof(pair: &DomainPair) -> Handshake<'_> {
        Handshake {
            verified_pair: Some(pair),
            generation: FIRST,
            version: Some(ProtocolVersion::TLSv1_3),
            kind: Some(HandshakeKind::Full),
            verified_signature: Some(ED25519),
        }
    }

    fn stream() -> PeerStream {
        PeerStream::new(PEER, Hello::new(PEER), empty(), sink())
    }

    fn approved(pair: &DomainPair) -> Allowlist {
        let mut list = Allowlist::default();
        list.approve(pair, FIRST, ED25519).unwrap();
        list
    }

    #[test]
    fn requires_positive_ids_and_distinct_organizations_and_domains() {
        for bad in [i64::MIN, -1, 0] {
            for (tenant, local, peer) in [(bad, 1, 2), (1, bad, 2), (1, 2, bad)] {
                assert_eq!(
                    DomainPair::new(tenant, local, LOCAL, peer, PEER),
                    Err(Denial::InvalidPair)
                );
            }
        }
        assert!(DomainPair::new(1, 1, LOCAL, 1, PEER).is_err());
        assert!(DomainPair::new(1, 1, LOCAL, 2, LOCAL).is_err());
        assert!(DomainPair::new(i64::MAX, 1, LOCAL, i64::MAX, PEER).is_ok());
    }

    #[test]
    fn both_domains_must_be_canonical_dns_names() {
        for bad in [
            "",
            ".",
            "test",
            ".test",
            "a..test",
            "a.test.",
            "*.test",
            "a_b.test",
            "-a.test",
            "a-.test",
            "A.test",
            " a.test",
            "a.test ",
            "a.test\0",
            "a.test\n",
            "a.test:443",
            "a.test/b",
            "a@b.test",
            "é.test",
            "a.123",
            "192.0.2.1",
            "192.0.2.0x1",
            "[2001:db8::1]",
        ] {
            assert!(DomainPair::new(1, 1, bad, 2, PEER).is_err());
            assert!(DomainPair::new(1, 1, LOCAL, 2, bad).is_err());
        }
        let label = "a".repeat(63);
        let max = format!("{label}.{label}.{label}.{}", "b".repeat(61));
        assert_eq!(max.len(), 253);
        assert!(DomainPair::new(1, 1, "a.b", 2, &max).is_ok());
        assert!(!canonical_domain(&format!("{max}b")));
        assert!(!canonical_domain(&format!("{label}a.test")));
    }

    #[test]
    fn approval_and_authentication_bind_every_field_independently() {
        let pair = binding(1);
        let mut list = Allowlist::default();
        assert_eq!(
            list.admit(&pair, proof(&pair), stream()).err(),
            Some(Denial::NotAllowed)
        );
        list.approve(&pair, FIRST, ED25519).unwrap();
        for other in [
            binding(2),
            DomainPair::new(1, 33, LOCAL, 22, PEER).unwrap(),
            DomainPair::new(1, 11, "other.test", 22, PEER).unwrap(),
            DomainPair::new(1, 11, LOCAL, 33, PEER).unwrap(),
            DomainPair::new(1, 11, LOCAL, 22, "sub.bravo.test").unwrap(),
            DomainPair::new(1, 22, PEER, 11, LOCAL).unwrap(),
        ] {
            assert_eq!(
                list.admit(&other, proof(&other), stream()).err(),
                Some(Denial::NotAllowed)
            );
            assert_eq!(
                list.admit(&pair, proof(&other), stream()).err(),
                Some(Denial::WrongPeer)
            );
        }
    }

    #[test]
    fn require_verified_binding_and_exact_stream_and_hello_names() {
        let pair = binding(1);
        let mut list = approved(&pair);
        let mut missing = proof(&pair);
        missing.verified_pair = None;
        assert_eq!(
            list.admit(&pair, missing, stream()).err(),
            Some(Denial::WrongPeer)
        );
        for name in [
            "",
            LOCAL,
            "Bravo.test",
            "bravo.test.",
            "bravo.test.evil.test",
        ] {
            for (domain, hello) in [(PEER, name), (name, PEER), (name, name)] {
                let candidate = PeerStream::new(domain, Hello::new(hello), empty(), sink());
                assert_eq!(
                    list.admit(&pair, proof(&pair), candidate).err(),
                    Some(Denial::WrongPeer)
                );
            }
        }
    }

    #[test]
    fn require_full_tls13_and_exact_verified_signature_even_on_reconnect() {
        let pair = binding(1);
        let mut list = approved(&pair);
        let mut retry = proof(&pair);
        retry.kind = Some(HandshakeKind::FullWithHelloRetryRequest);
        let live = list.admit(&pair, retry, stream()).unwrap();
        for version in [
            None,
            Some(ProtocolVersion::TLSv1_2),
            Some(ProtocolVersion::Unknown(0)),
        ] {
            let h = Handshake {
                version,
                ..proof(&pair)
            };
            assert_eq!(
                list.admit(&pair, h, stream()).err(),
                Some(Denial::TlsRejected)
            );
        }
        for kind in [None, Some(HandshakeKind::Resumed)] {
            let h = Handshake {
                kind,
                ..proof(&pair)
            };
            assert_eq!(
                list.admit(&pair, h, stream()).err(),
                Some(Denial::TlsRejected)
            );
        }
        // Missing, SHA-1, PKCS#1 v1.5, unknown and a valid but unpinned scheme.
        for verified_signature in [None, Some(0x0201), Some(0x0401), Some(0xffff), Some(P256)] {
            let h = Handshake {
                verified_signature,
                ..proof(&pair)
            };
            assert_eq!(
                list.admit(&pair, h, stream()).err(),
                Some(Denial::SignatureRejected)
            );
        }
        assert_eq!(list.authorize(&pair, &live), Ok(()));
    }

    #[test]
    fn revoke_cancels_pending_reads_and_blocks_writes_only_for_this_pair() {
        let pair = binding(1);
        let other = binding(2);
        let mut list = approved(&pair);
        list.approve(&other, FIRST, ED25519).unwrap();
        let unaffected = list.admit(&other, proof(&other), stream()).unwrap();
        let (reader, _writer) = duplex(64);
        let candidate = PeerStream::new(PEER, Hello::new(PEER), reader, sink());
        let live = list.admit(&pair, proof(&pair), candidate).unwrap();
        assert_eq!(list.authorize(&other, &live), Err(Denial::InactiveStream));
        let mut cx = Context::from_waker(Waker::noop());
        let mut read = std::pin::pin!(live.read_frame());
        assert!(read.as_mut().poll(&mut cx).is_pending());
        list.revoke(&pair, FIRST).unwrap();
        assert!(live.is_closed());
        assert!(matches!(read.as_mut().poll(&mut cx), Poll::Ready(Err(_))));
        let frame = Hello::new(LOCAL).frame();
        let mut write = std::pin::pin!(live.write_frame(&frame));
        assert!(matches!(write.as_mut().poll(&mut cx), Poll::Ready(Err(_))));
        assert_eq!(list.authorize(&pair, &live), Err(Denial::InactiveStream));
        assert_eq!(list.authorize(&other, &unaffected), Ok(()));
        assert_eq!(
            list.admit(&pair, proof(&pair), stream()).err(),
            Some(Denial::NotAllowed)
        );
    }

    #[test]
    fn zero_generation_withdrawal_stops_traffic_without_erasing_the_floor() {
        let pair = binding(1);
        let mut list = approved(&pair);
        let live = list.admit(&pair, proof(&pair), stream()).unwrap();
        assert_eq!(
            list.revoke(&pair, Generation(0)),
            Err(Denial::InvalidGeneration)
        );
        assert!(live.is_closed());
        assert_eq!(list.approve(&pair, FIRST, ED25519), Err(Denial::NotAllowed));
    }

    #[test]
    fn withdrawals_survive_reordering_and_require_fresh_verification() {
        let pair = binding(1);
        let mut list = Allowlist::default();
        let second = Generation(2);
        list.revoke(&pair, second).unwrap();
        list.revoke(&pair, second).unwrap();
        assert_eq!(
            list.approve(&pair, FIRST, ED25519),
            Err(Denial::InvalidGeneration)
        );
        assert_eq!(
            list.approve(&pair, second, ED25519),
            Err(Denial::NotAllowed)
        );
        let last = Generation(u64::MAX);
        list.approve(&pair, last, ED25519).unwrap();
        for generation in [Generation(0), FIRST, second] {
            let h = Handshake {
                generation,
                ..proof(&pair)
            };
            assert_eq!(
                list.admit(&pair, h, stream()).err(),
                Some(Denial::InvalidGeneration)
            );
        }
        let h = Handshake {
            generation: last,
            ..proof(&pair)
        };
        let live = list.admit(&pair, h, stream()).unwrap();
        assert_eq!(list.revoke(&pair, second), Err(Denial::InvalidGeneration));
        assert!(!live.is_closed());
        list.revoke(&pair, last).unwrap();
        assert!(live.is_closed());
        assert_eq!(list.approve(&pair, last, ED25519), Err(Denial::NotAllowed));
    }

    #[test]
    fn invalid_and_conflicting_policy_cannot_preserve_access() {
        let pair = binding(1);
        for bad in [0, 0x0201, 0x0401, 0xffff] {
            let mut list = approved(&pair);
            let old = list.admit(&pair, proof(&pair), stream()).unwrap();
            assert_eq!(
                list.approve(&pair, Generation(2), bad),
                Err(Denial::SignatureRejected)
            );
            assert!(old.is_closed());
            assert_eq!(
                list.approve(&pair, Generation(2), ED25519),
                Err(Denial::NotAllowed)
            );
        }
        let mut list = approved(&pair);
        let live = list.admit(&pair, proof(&pair), stream()).unwrap();
        list.approve(&pair, FIRST, ED25519).unwrap();
        assert!(!live.is_closed());
        assert_eq!(list.approve(&pair, FIRST, P256), Err(Denial::NotAllowed));
        assert!(live.is_closed());
        assert_eq!(
            list.approve(&pair, Generation(0), ED25519),
            Err(Denial::InvalidGeneration)
        );
    }

    #[test]
    fn supersession_rotation_and_shutdown_close_all_surviving_handles() {
        let pair = binding(1);
        let mut list = approved(&pair);
        let closed = stream();
        closed.close();
        assert_eq!(
            list.admit(&pair, proof(&pair), closed).err(),
            Some(Denial::InactiveStream)
        );
        let first = list.admit(&pair, proof(&pair), stream()).unwrap();
        let next = list.admit(&pair, proof(&pair), stream()).unwrap();
        assert!(first.is_closed());
        assert_eq!(list.authorize(&pair, &first), Err(Denial::InactiveStream));
        assert_eq!(list.authorize(&pair, &next), Ok(()));
        list.approve(&pair, Generation(2), P256).unwrap();
        assert!(next.is_closed());
        let rotated = Handshake {
            generation: Generation(2),
            verified_signature: Some(P256),
            ..proof(&pair)
        };
        let live = list.admit(&pair, rotated, stream()).unwrap();
        assert_eq!(format!("{pair:?}"), "DomainPair([redacted])");
        assert_eq!(format!("{rotated:?}"), "Handshake([redacted])");
        assert_eq!(format!("{list:?}"), "Allowlist([redacted])");
        drop(list);
        assert!(live.is_closed());
    }
}
