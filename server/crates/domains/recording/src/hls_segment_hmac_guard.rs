//! Single-use HLS/DASH segment signatures. Serialize requests through one
//! guard per configured tenant. Use a dedicated random key and rotate it on
//! replay-state loss. Multiple servers need shared atomic consumption.
//!
//! Supply server UTC seconds on every call. The URL carries the manifest
//! basename, exclusive Unix expiry and lowercase hex signature. Reject
//! duplicate parameters and pass the raw basename.
//! Resolve scope, playback rights and rendition independently under the same
//! fence as the segment ACL. Keep that fence through delivery and stop at
//! expiry or revocation. A signature alone grants no access to media.
#![forbid(unsafe_code)]

use crate::hls_segment_manifest::SegmentManifest;
use crate::playback_token_guard::{PlaybackPolicy, MAX_TTL};
use crate::transcript_retention_plan::LegalHold;
use crate::watermark_burn_policy::Scope;
use setjoin_contracts::ids::Digest;
use std::collections::HashSet;
use std::fmt::{self, Write};

pub const MAX_TENANT_REPLAYS: usize = 4096;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Denied;

/// Expected route and authenticated viewer, plus the raw URL fields.
#[derive(Clone, Copy)]
pub struct SegmentRequest<'a> {
    pub scope: Scope,
    pub segment_idx: u64,
    pub name: &'a str,
    pub exp_s: i64,
}

/// Fresh, trusted facts for this exact recording, viewer and rendition.
/// Advance the revocation epoch on hold changes and loss of access, even
/// when access is subsequently restored.
#[derive(Clone, Copy)]
pub struct SegmentAccess<'a> {
    pub policy: PlaybackPolicy,
    pub hold: LegalHold,
    pub grant_expires_at_secs: i64,
    pub playlist: &'a SegmentManifest,
}

pub struct Signature([u8; 32]);

impl Signature {
    /// Sensitive URL parameter. Never include this value in diagnostics.
    pub fn expose_hex(&self) -> Result<String, Denied> {
        let mut hex = String::new();
        hex.try_reserve_exact(64).map_err(|_| Denied)?;
        for byte in self.0 {
            write!(hex, "{byte:02x}").map_err(|_| Denied)?;
        }
        Ok(hex)
    }
}

impl fmt::Debug for Signature {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("Signature([redacted])")
    }
}

/// Canonical input and replay identity. No stored key, tag or URL.
#[derive(PartialEq, Eq, Hash)]
pub struct MacInput {
    tenant_id: i64,
    recording_id: i64,
    viewer_id: i64,
    segment_idx: u64,
    exp_s: i64,
    revocation_epoch: u64,
    consent_epoch: u64,
    watermark_epoch: u64,
    revoked_through: i64,
    sha256: [u8; 32],
}

impl MacInput {
    /// Domain-separated fixed-width fields. The basename is uniquely
    /// determined by the sequence. The digest also binds the rendition.
    pub fn feed(&self, mut update: impl FnMut(&[u8])) {
        update(b"setjoin/recording/segment/v1\0");
        update(&self.tenant_id.to_be_bytes());
        update(&self.recording_id.to_be_bytes());
        update(&self.viewer_id.to_be_bytes());
        update(&self.segment_idx.to_be_bytes());
        update(&self.exp_s.to_be_bytes());
        update(&self.revocation_epoch.to_be_bytes());
        update(&self.consent_epoch.to_be_bytes());
        update(&self.watermark_epoch.to_be_bytes());
        update(&self.revoked_through.to_be_bytes());
        update(&self.sha256);
    }
}

/// Trusted HMAC-SHA256 implementation supplied by the host. Reject all-zero
/// keys and verify the full tag in constant time. The
/// `recording_segment_hmac_sha256!` adapter implements both using RustCrypto.
pub trait SegmentMac: Sized {
    fn from_key(key: &[u8; 32]) -> Result<Self, Denied>;
    fn sign(&self, input: &MacInput) -> [u8; 32];
    fn verify_slice(&self, input: &MacInput, tag: &[u8; 32]) -> Result<(), Denied>;
}

/// Define a keyed provider in a host with hmac 0.12 and sha2 0.10.
/// The recording crate itself has only contracts and db dependencies.
/// Invoke as `setjoin_recording::recording_segment_hmac_sha256!(SegmentKey);`
/// and construct `HlsSegmentHmacGuard::<SegmentKey>::new(tenant_id, key)`.
#[macro_export]
macro_rules! recording_segment_hmac_sha256 {
    ($vis:vis $name:ident) => {
        $vis struct $name(::hmac::Hmac<::sha2::Sha256>);

        impl $crate::hls_segment_hmac_guard::SegmentMac for $name {
            fn from_key(key: &[u8; 32]) -> Result<Self, $crate::hls_segment_hmac_guard::Denied> {
                use $crate::hls_segment_hmac_guard::Denied;
                use ::hmac::Mac;
                use ::sha2::{digest::CtOutput, Sha256};

                if CtOutput::<Sha256>::new((*key).into()) == CtOutput::new([0; 32].into()) {
                    return Err(Denied);
                }
                ::hmac::Hmac::<Sha256>::new_from_slice(key)
                    .map(Self)
                    .map_err(|_| Denied)
            }

            fn sign(&self, input: &$crate::hls_segment_hmac_guard::MacInput) -> [u8; 32] {
                use ::hmac::Mac;
                let mut mac = self.0.clone();
                input.feed(|part| mac.update(part));
                mac.finalize().into_bytes().into()
            }

            fn verify_slice(
                &self,
                input: &$crate::hls_segment_hmac_guard::MacInput,
                tag: &[u8; 32],
            ) -> Result<(), $crate::hls_segment_hmac_guard::Denied> {
                use ::hmac::Mac;
                let mut mac = self.0.clone();
                input.feed(|part| mac.update(part));
                mac.verify_slice(tag)
                    .map_err(|_| $crate::hls_segment_hmac_guard::Denied)
            }
        }
    };
}

pub struct HlsSegmentHmacGuard<M> {
    tenant_id: i64,
    mac: M,
    last_now_secs: i64,
    used: HashSet<MacInput>,
}

impl<M: SegmentMac> HlsSegmentHmacGuard<M> {
    pub fn new(tenant_id: i64, key: &[u8]) -> Result<Self, Denied> {
        if tenant_id <= 0 {
            return Err(Denied);
        }
        Ok(Self {
            tenant_id,
            mac: M::from_key(key.try_into().map_err(|_| Denied)?)?,
            last_now_secs: 0,
            used: HashSet::new(),
        })
    }

    fn checked_input(
        &mut self,
        request: SegmentRequest<'_>,
        current: SegmentAccess<'_>,
        now_secs: i64,
    ) -> Result<MacInput, Denied> {
        let scope = request.scope;
        let binding = current.policy.binding;
        if now_secs < self.last_now_secs
            || scope.tenant_id != self.tenant_id
            || scope != binding.scope
            || current.playlist.recording() != scope.recording
            || current.hold != LegalHold::Clear
            || current.grant_expires_at_secs <= 0
        {
            return Err(Denied);
        }
        // Check consent, epochs, cutoff and clock overflow before any lookup.
        current.policy.check(now_secs).map_err(|_| Denied)?;
        if current.playlist.legal_hold_pinned() {
            return Err(Denied);
        }
        // A trusted clock observation survives expiry denials and pruning.
        // Otherwise a clock rollback could resurrect an expired signature.
        self.last_now_secs = now_secs;
        let horizon = now_secs.checked_add(MAX_TTL).ok_or(Denied)?;
        if now_secs >= current.grant_expires_at_secs
            || request.exp_s > current.grant_expires_at_secs
            || request.exp_s <= now_secs
            || request.exp_s > horizon
            || request.name.len() != "seg-00000000000000000000.m4s".len()
        {
            return Err(Denied);
        }

        // A validated manifest is contiguous and may start above zero.
        let entries = current.playlist.entries();
        let first = entries.first().ok_or(Denied)?.segment.sequence;
        let offset = request.segment_idx.checked_sub(first).ok_or(Denied)?;
        let index = usize::try_from(offset).map_err(|_| Denied)?;
        let entry = entries.get(index).ok_or(Denied)?;
        if entry.segment.sequence != request.segment_idx || entry.filename != request.name {
            return Err(Denied);
        }
        Ok(MacInput {
            tenant_id: scope.tenant_id,
            recording_id: scope.recording.get(),
            viewer_id: scope.viewer.get(),
            segment_idx: request.segment_idx,
            exp_s: request.exp_s,
            revocation_epoch: binding.revocation_epoch,
            consent_epoch: binding.consent_epoch,
            watermark_epoch: binding.watermark_epoch,
            revoked_through: current.policy.revoked_through_secs.unwrap_or(-1),
            sha256: Digest::from_hex(&entry.segment.sha256)
                .map_err(|_| Denied)?
                .0,
        })
    }

    pub fn sign(
        &mut self,
        request: SegmentRequest<'_>,
        current: SegmentAccess<'_>,
        now_secs: i64,
    ) -> Result<Signature, Denied> {
        let input = self.checked_input(request, current, now_secs)?;
        if self.used.contains(&input) {
            return Err(Denied);
        }
        Ok(Signature(self.mac.sign(&input)))
    }

    /// Consume a valid signature once, including when subsequent delivery fails.
    /// Never evict a live entry to admit a new request.
    pub fn verify(
        &mut self,
        request: SegmentRequest<'_>,
        current: SegmentAccess<'_>,
        now_secs: i64,
        signature_hex: &str,
    ) -> Result<(), Denied> {
        let input = self.checked_input(request, current, now_secs)?;
        let tag = Digest::from_hex(signature_hex).map_err(|_| Denied)?;
        self.mac.verify_slice(&input, &tag.0)?;
        if self.used.contains(&input) {
            return Err(Denied);
        }
        if self.used.len() >= MAX_TENANT_REPLAYS {
            self.used.retain(|entry| entry.exp_s > now_secs);
            if self.used.len() >= MAX_TENANT_REPLAYS {
                return Err(Denied);
            }
        }
        self.used.try_reserve(1).map_err(|_| Denied)?;
        if !self.used.insert(input) {
            return Err(Denied);
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::hls_segment_manifest::{build_segment_manifest, ManifestFence, Segment};
    use crate::playback_token_guard::PlaybackBinding;
    use crate::transcript_retention_plan::Consent;
    use setjoin_contracts::{
        authority::{AuthorityKey, ResourceScope},
        ids::{ActorId, Generation, MeetingId, RecordingId},
    };

    const NAME: &str = "seg-00000000000000000007.m4s";
    const TAG: &str = "e7402d33b8702573b10ec95538cb1525d7af41763a21ce36d59bd3edd710f050";
    const KEY: [u8; 32] = [
        1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16, 17, 18, 19, 20, 21, 22, 23, 24, 25,
        26, 27, 28, 29, 30, 31, 32,
    ];

    // One independently computed HMAC-SHA256 fixture. The recording crate
    // can test the protocol without linking the host's crypto dependencies.
    struct Vector;

    impl Vector {
        fn matches(input: &MacInput) -> bool {
            let mut expected = b"setjoin/recording/segment/v1\0".to_vec();
            for value in [1_i64, 2, 3, 7, 200, 4, 5, 6, -1] {
                expected.extend(value.to_be_bytes());
            }
            expected.extend([0xab; 32]);
            let mut actual = Vec::new();
            input.feed(|part| actual.extend_from_slice(part));
            actual == expected
        }
    }

    impl SegmentMac for Vector {
        fn from_key(key: &[u8; 32]) -> Result<Self, Denied> {
            (*key == KEY).then_some(Self).ok_or(Denied)
        }

        fn sign(&self, input: &MacInput) -> [u8; 32] {
            assert!(Self::matches(input));
            Digest::from_hex(TAG).unwrap().0
        }

        fn verify_slice(&self, input: &MacInput, tag: &[u8; 32]) -> Result<(), Denied> {
            (Self::matches(input) && tag == &Digest::from_hex(TAG).unwrap().0)
                .then_some(())
                .ok_or(Denied)
        }
    }

    type Guard = HlsSegmentHmacGuard<Vector>;

    fn request() -> SegmentRequest<'static> {
        SegmentRequest {
            scope: Scope {
                tenant_id: 1,
                recording: RecordingId::new(2).unwrap(),
                viewer: ActorId::new(3).unwrap(),
            },
            segment_idx: 7,
            name: NAME,
            exp_s: 200,
        }
    }

    fn manifest(hold: LegalHold, byte: u8) -> SegmentManifest {
        manifest_for(request().scope.recording, hold, byte)
    }

    fn manifest_for(recording: RecordingId, hold: LegalHold, byte: u8) -> SegmentManifest {
        let authority = AuthorityKey {
            actor: request().scope.viewer,
            scope: ResourceScope::Meeting(MeetingId::new(9).unwrap()),
            generation: Generation(1),
        };
        let segments = [7, 8].map(|sequence| Segment {
            sequence,
            pts_us: (sequence - 7) * 10,
            duration_us: 10,
            sha256: format!("{byte:02x}").repeat(32),
        });
        build_segment_manifest(recording, authority, &segments, |recording| {
            Some(ManifestFence {
                recording,
                authority,
                hold,
            })
        })
        .unwrap()
    }

    fn access(playlist: &SegmentManifest) -> SegmentAccess<'_> {
        SegmentAccess {
            policy: PlaybackPolicy {
                binding: PlaybackBinding {
                    scope: request().scope,
                    revocation_epoch: 4,
                    consent_epoch: 5,
                    watermark_epoch: 6,
                },
                may_play: true,
                consent: Consent::Granted,
                revoked_through_secs: None,
            },
            hold: LegalHold::Clear,
            grant_expires_at_secs: 500,
            playlist,
        }
    }

    #[test]
    fn rejects_bad_configuration_and_redacts_diagnostics() {
        for key in [&[][..], &[1; 31], &[0; 32], &[1; 33]] {
            assert!(Guard::new(1, key).is_err());
        }
        assert!(Guard::new(0, &KEY).is_err());
        let mut guard = Guard::new(1, &KEY).unwrap();
        let playlist = manifest(LegalHold::Clear, 0xab);
        let current = access(&playlist);
        let signature = guard.sign(request(), current, 100).unwrap();
        assert_eq!(signature.expose_hex().unwrap(), TAG);
        assert_eq!(format!("{signature:?}"), "Signature([redacted])");
        let bad = SegmentRequest {
            name: "https://invalid.example/?secret",
            ..request()
        };
        assert_eq!(
            format!("{:?}", guard.sign(bad, current, 100)),
            "Err(Denied)"
        );
    }

    #[test]
    fn malformed_and_forged_tags_cannot_burn_a_valid_url() {
        let mut guard = Guard::new(1, &KEY).unwrap();
        let playlist = manifest(LegalHold::Clear, 0xab);
        let current = access(&playlist);
        for bad in [
            "".into(),
            TAG.to_uppercase(),
            "0".repeat(64),
            "x".repeat(64),
            TAG.replacen('e', "f", 1),
            format!("{TAG}0"),
            "1".repeat(63),
        ] {
            assert_eq!(guard.verify(request(), current, 100, &bad), Err(Denied));
        }
        assert!(guard.used.is_empty());
        assert_eq!(guard.verify(request(), current, 100, TAG), Ok(()));
        assert_eq!(guard.verify(request(), current, 101, TAG), Err(Denied));
        assert!(guard.sign(request(), current, 101).is_err());
    }

    #[test]
    fn matching_fragment_bytes_from_another_recording_are_refused() {
        let other = manifest_for(RecordingId::new(9).unwrap(), LegalHold::Clear, 0xab);
        let mut guard = Guard::new(1, &KEY).unwrap();
        assert!(guard.sign(request(), access(&other), 100).is_err());
        assert_eq!(
            guard.verify(request(), access(&other), 100, TAG),
            Err(Denied)
        );
        let playlist = manifest(LegalHold::Clear, 0xab);
        assert_eq!(guard.verify(request(), access(&playlist), 100, TAG), Ok(()));
    }

    #[test]
    fn binds_every_field_even_when_the_changed_scope_is_authorized() {
        let playlist = manifest(LegalHold::Clear, 0xab);
        let other_recording = manifest_for(RecordingId::new(9).unwrap(), LegalHold::Clear, 0xab);
        for field in 0..10 {
            let mut req = request();
            let mut live = access(&playlist);
            match field {
                0 => req.scope.tenant_id = 2,
                1 => {
                    req.scope.recording = other_recording.recording();
                    live.playlist = &other_recording;
                }
                2 => req.scope.viewer = ActorId::new(9).unwrap(),
                3 => {
                    req.segment_idx = 8;
                    req.name = "seg-00000000000000000008.m4s";
                }
                4 => req.exp_s = 201,
                5 => live.policy.binding.revocation_epoch = 9,
                6 => live.policy.binding.consent_epoch = 9,
                7 => live.policy.binding.watermark_epoch = 9,
                8 => live.policy.revoked_through_secs = Some(99),
                _ => live.policy.binding.scope.tenant_id = 2,
            }
            if field != 9 {
                live.policy.binding.scope = req.scope;
            }
            let mut guard = Guard::new(req.scope.tenant_id, &KEY).unwrap();
            assert_eq!(guard.verify(req, live, 100, TAG), Err(Denied));
            assert!(guard.used.is_empty());
        }
        let mut guard = Guard::new(1, &KEY).unwrap();
        let other = manifest(LegalHold::Clear, 0xcd);
        assert_eq!(
            guard.verify(request(), access(&other), 100, TAG),
            Err(Denied)
        );
    }

    #[test]
    fn checks_deadlines_and_never_reopens_on_clock_rollback() {
        let playlist = manifest(LegalHold::Clear, 0xab);
        let live = access(&playlist);
        for (now, exp) in [
            (-1, 200),
            (0, -1),
            (100, 100),
            (100, 401),
            (i64::MAX - 1, i64::MAX),
            (i64::MAX, i64::MIN),
        ] {
            let mut guard = Guard::new(1, &KEY).unwrap();
            let req = SegmentRequest {
                exp_s: exp,
                ..request()
            };
            let current = SegmentAccess {
                grant_expires_at_secs: i64::MAX,
                ..live
            };
            assert!(guard.sign(req, current, now).is_err());
            assert_eq!(guard.verify(req, current, now, TAG), Err(Denied));
        }
        let mut guard = Guard::new(1, &KEY).unwrap();
        let max = SegmentRequest {
            exp_s: MAX_TTL,
            ..request()
        };
        assert!(guard.checked_input(max, live, 0).is_ok());
        assert_eq!(guard.verify(request(), live, 200, TAG), Err(Denied));
        assert_eq!(guard.verify(request(), live, 199, TAG), Err(Denied));
        let mut fresh = Guard::new(1, &KEY).unwrap();
        assert_eq!(fresh.verify(request(), live, 199, TAG), Ok(()));
    }

    #[test]
    fn ttl_overflow_cannot_reopen_an_expired_url_on_clock_rollback() -> Result<(), Denied> {
        let playlist = manifest(LegalHold::Clear, 0xab);
        let live = SegmentAccess {
            grant_expires_at_secs: i64::MAX,
            ..access(&playlist)
        };
        let overflow = i64::MAX - MAX_TTL + 1;
        for signing in [false, true] {
            let mut guard = Guard::new(1, &KEY)?;
            let tag = guard.sign(request(), live, 199)?.expose_hex()?;
            if signing {
                assert!(guard.sign(request(), live, overflow).is_err());
            } else {
                assert_eq!(guard.verify(request(), live, overflow, &tag), Err(Denied));
            }
            assert_eq!(guard.verify(request(), live, 199, &tag), Err(Denied));
            assert!(guard.used.is_empty());
        }
        Ok(())
    }

    #[test]
    fn malformed_segment_fields_at_expiry_cannot_reopen_a_url_on_clock_rollback() {
        let playlist = manifest(LegalHold::Clear, 0xab);
        let live = access(&playlist);
        for (name, tag) in [(NAME, ""), ("", TAG)] {
            let mut guard = Guard::new(1, &KEY).unwrap();
            let malformed = SegmentRequest { name, ..request() };
            assert!(guard.sign(request(), live, 199).is_ok());
            assert_eq!(guard.verify(malformed, live, 200, tag), Err(Denied));
            assert_eq!(guard.verify(request(), live, 199, TAG), Err(Denied));
            assert!(guard.used.is_empty());
        }
    }

    #[test]
    fn overlong_ttl_at_expiry_cannot_reopen_a_url_on_clock_rollback() {
        let playlist = manifest(LegalHold::Clear, 0xab);
        let live = SegmentAccess {
            grant_expires_at_secs: 1_000,
            ..access(&playlist)
        };
        let mut guard = Guard::new(1, &KEY).unwrap();
        let overlong = SegmentRequest {
            exp_s: 200 + MAX_TTL + 1,
            ..request()
        };
        assert!(guard.sign(request(), live, 199).is_ok());
        assert_eq!(guard.verify(overlong, live, 200, TAG), Err(Denied));
        assert_eq!(guard.verify(request(), live, 199, TAG), Err(Denied));
        assert!(guard.used.is_empty());
    }

    #[test]
    fn expiry_beyond_grant_cannot_reopen_a_url_on_clock_rollback() {
        let playlist = manifest(LegalHold::Clear, 0xab);
        let live = SegmentAccess {
            grant_expires_at_secs: 250,
            ..access(&playlist)
        };
        let mut guard = Guard::new(1, &KEY).unwrap();
        let beyond_grant = SegmentRequest {
            exp_s: live.grant_expires_at_secs + 1,
            ..request()
        };
        assert!(guard.sign(request(), live, 199).is_ok());
        assert_eq!(guard.verify(beyond_grant, live, 200, TAG), Err(Denied));
        assert_eq!(guard.verify(request(), live, 199, TAG), Err(Denied));
        assert!(guard.used.is_empty());
    }

    #[test]
    fn simultaneous_grant_and_url_expiry_survives_clock_rollback() {
        let playlist = manifest(LegalHold::Clear, 0xab);
        let live = SegmentAccess {
            grant_expires_at_secs: request().exp_s,
            ..access(&playlist)
        };
        let mut guard = Guard::new(1, &KEY).unwrap();
        assert!(guard.sign(request(), live, 199).is_ok());
        assert_eq!(guard.verify(request(), live, 200, TAG), Err(Denied));
        assert_eq!(guard.verify(request(), live, 199, TAG), Err(Denied));
        assert!(guard.used.is_empty());
    }

    #[test]
    fn checks_live_viewer_and_hold_before_signing_and_consuming() {
        let playlist = manifest(LegalHold::Clear, 0xab);
        let pinned = manifest(LegalHold::Active, 0xab);
        for case in 0..10 {
            let mut guard = Guard::new(1, &KEY).unwrap();
            let tag = guard.sign(request(), access(&playlist), 100).unwrap();
            let mut live = access(&playlist);
            match case {
                0 => live.hold = LegalHold::Active,
                1 => live.hold = LegalHold::Unknown,
                2 => live.playlist = &pinned,
                3 => live.policy.may_play = false,
                4 => live.policy.consent = Consent::Withdrawn,
                5 => live.policy.revoked_through_secs = Some(101),
                6 => live.policy.binding.revocation_epoch = 0,
                7 => live.grant_expires_at_secs = 199,
                8 => live.policy.binding.scope.viewer = ActorId::new(4).unwrap(),
                _ => live.policy.binding.scope.tenant_id = 2,
            }
            assert!(guard.sign(request(), live, 101).is_err());
            assert_eq!(
                guard.verify(request(), live, 101, &tag.expose_hex().unwrap()),
                Err(Denied)
            );
            assert!(guard.used.is_empty());
            assert_eq!(guard.last_now_secs, if case == 7 { 101 } else { 100 });
        }
    }

    #[test]
    fn rejects_aliases_traversal_and_out_of_window_sequences() {
        let mut guard = Guard::new(1, &KEY).unwrap();
        let playlist = manifest(LegalHold::Clear, 0xab);
        let live = access(&playlist);
        for name in [
            "../segment",
            "..\\segment",
            "%2fsegment",
            "seg-7.m4s",
            "seg-00000000000000000008.m4s",
            "seg-00000000000000000../.m4s",
            "seg-00000000000000000%2f.m4s",
            "seg-00000000000000000007.m4s?",
        ] {
            let req = SegmentRequest { name, ..request() };
            assert!(guard.sign(req, live, 100).is_err());
            assert_eq!(guard.verify(req, live, 100, TAG), Err(Denied));
        }
        for segment_idx in [0, 6, 8, 9, u64::MAX] {
            let req = SegmentRequest {
                segment_idx,
                ..request()
            };
            assert!(guard.sign(req, live, 100).is_err());
            assert_eq!(guard.verify(req, live, 100, TAG), Err(Denied));
        }
    }

    #[test]
    fn capacity_preserves_live_receipts_and_reclaims_only_expired_ones() {
        let playlist = manifest(LegalHold::Clear, 0xab);
        let live = access(&playlist);
        let mut guard = Guard::new(1, &KEY).unwrap();
        for i in 0..MAX_TENANT_REPLAYS {
            let mut receipt = guard.checked_input(request(), live, 100).unwrap();
            receipt.viewer_id = i64::try_from(i).unwrap() + 10;
            receipt.exp_s = if i == 0 { 101 } else { 200 };
            assert!(guard.used.insert(receipt));
        }
        assert_eq!(guard.verify(request(), live, 100, TAG), Err(Denied));
        assert_eq!(guard.used.len(), MAX_TENANT_REPLAYS);
        assert_eq!(guard.verify(request(), live, 101, TAG), Ok(()));
        assert_eq!(guard.used.len(), MAX_TENANT_REPLAYS);
        assert_eq!(guard.verify(request(), live, 101, TAG), Err(Denied));
    }
}
