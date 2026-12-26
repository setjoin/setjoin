//! ItemOperations attachment admission for one authenticated enrollment.
//! Share the guard across connections, mailboxes and references. Serialize
//! admission and the exact planned read with policy changes and wipes. The
//! host owns durable accounting and must restore fences before serving reads.
//! Never cache a plan or refund a reservation after a failed delivery.
//!
//! FileReference is a case-sensitive ASCII token (letters, digits, '-' and
//! '_'). Require a single filename of at most 255 UTF-8 bytes with a suffix
//! matching the inspected PDF, plain text, PNG, JPEG or GIF content.
#![forbid(unsafe_code)]

use crate::eas_attach_policy::{self, Classification, Device, Policy};
use crate::exchange_mobile_policy::State;
use crate::remote_wipe_ledger::Binding;
use setjoin_http_wire::eas_attachment_fetch::{
    self as wire, Attachment, FetchPlan, FetchRequest, MAX_ATTACHMENT_BYTES, MAX_TRANSFER_BYTES,
};
use setjoin_http_wire::eas_sync::{DeviceState, PolicyKey, RemoteWipe, MIN_HEARTBEAT_SECONDS};

const WINDOW_SECONDS: i64 = 60;
const MAX_FILENAME_BYTES: usize = 255;

/// Refresh the authenticated mailbox, device and effective policy on each
/// attempt. Only the presented policy key comes from the client.
#[derive(Clone, Copy)]
pub struct Access<'a> {
    pub device: Device,
    pub sync: &'a DeviceState,
    pub policy_key: PolicyKey,
    pub mailbox_id: i64,
    pub policy: Policy<'a>,
    /// Inclusive limit on this response, at most the wire transfer ceiling.
    pub max_transfer_bytes: u64,
    /// Inclusive byte budget over the last 60 seconds, including this read.
    pub max_bytes_per_minute: u64,
}

/// Server evidence for one authorized reference and immutable blob. The
/// binding comes from the stored grant, never from the reference itself.
pub struct Resolved<'a> {
    pub binding: Binding,
    pub attachment: Attachment<'a>,
    pub filename: &'a str,
    pub classification: Classification,
}

/// Fixed audit codes. Never include the file reference, name or policy key.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Denial {
    BindingMismatch,
    WipeFenced,
    Revoked,
    DeviceNotAllowed,
    InvalidPolicy,
    InvalidClock,
    InvalidReference,
    InvalidRange,
    InvalidSize,
    TransferTooLarge,
    ContentBlocked,
    AttachmentPolicy(eas_attach_policy::Denial),
    BandwidthExceeded,
}

#[derive(Clone, Copy, Default)]
struct Bucket {
    expires_at: i64,
    bytes: u64,
}

pub struct FetchGuard {
    binding: Binding,
    closed: Option<Denial>,
    last_seen: i64,
    buckets: [Bucket; WINDOW_SECONDS as usize],
}

impl FetchGuard {
    pub fn new(binding: Binding) -> Result<Self, Denial> {
        if binding.tenant_id <= 0 {
            return Err(Denial::BindingMismatch);
        }
        Ok(Self {
            binding,
            closed: None,
            last_seen: 0,
            buckets: [Bucket::default(); WINDOW_SECONDS as usize],
        })
    }

    /// Supply nondecreasing Unix seconds and the decoded wire request. Resolve
    /// only within the supplied binding and mailbox. A missing or mismatched
    /// grant is indistinguishable from an unknown reference.
    pub fn admit<'a>(
        &mut self,
        access: Access<'_>,
        request: FetchRequest<'_>,
        now: i64,
        resolve: impl FnOnce(Binding, i64, &str) -> Option<Resolved<'a>>,
    ) -> Result<FetchPlan, Denial> {
        self.check_device(&access)?;
        if !(1..=MAX_ATTACHMENT_BYTES).contains(&access.policy.max_attachment_bytes)
            || !(1..=MAX_TRANSFER_BYTES).contains(&access.max_transfer_bytes)
            || access.max_bytes_per_minute == 0
        {
            return Err(Denial::InvalidPolicy);
        }
        if now < 0 || now < self.last_seen {
            return Err(Denial::InvalidClock);
        }
        let expires_at = now
            .checked_add(WINDOW_SECONDS)
            .ok_or(Denial::InvalidClock)?;
        // Match the adapter's read-only provisioning preflight before lookup.
        access
            .sync
            .ping(access.policy_key, MIN_HEARTBEAT_SECONDS)
            .map_err(|_| Denial::DeviceNotAllowed)?;
        let reference = request.file_reference();
        // Issued opaque tokens use a single ASCII segment. Never decode,
        // trim, case-fold or otherwise normalize a lookup key.
        if reference.is_empty()
            || reference.len() > wire::MAX_REFERENCE_BYTES
            || !reference
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_'))
        {
            return Err(Denial::InvalidReference);
        }
        let file =
            resolve(self.binding, access.mailbox_id, reference).ok_or(Denial::InvalidReference)?;
        if file.binding != self.binding {
            return Err(Denial::InvalidReference);
        }
        // The wire planner rechecks the key, exact mailbox/reference, inclusive
        // range, transfer ceiling and original prefix even for late ranges.
        let plan = request
            .plan(
                access.sync,
                access.policy_key,
                access.mailbox_id,
                &file.attachment,
                access.max_transfer_bytes,
            )
            .map_err(|error| match error {
                wire::Error::AccessDenied => Denial::InvalidReference,
                wire::Error::InvalidRange => Denial::InvalidRange,
                wire::Error::InvalidSize => Denial::InvalidSize,
                wire::Error::TransferTooLarge => Denial::TransferTooLarge,
                _ => Denial::ContentBlocked,
            })?;
        access
            .policy
            .evaluate(self.binding, access.device, file.classification, &plan)
            .map_err(Denial::AttachmentPolicy)?;
        if !safe_filename(file.filename, plan.content_type) {
            return Err(Denial::ContentBlocked);
        }
        self.reserve(now, expires_at, plan.length, access.max_bytes_per_minute)?;
        Ok(plan)
    }

    fn check_device(&mut self, access: &Access<'_>) -> Result<(), Denial> {
        // Foreign evidence must never latch a fence on this enrollment.
        if access.device.binding != self.binding
            || access.policy.tenant_id != self.binding.tenant_id
            || access.mailbox_id <= 0
        {
            return Err(Denial::BindingMismatch);
        }
        if access.sync.remote_wipe() != RemoteWipe::None
            || matches!(
                access.device.state,
                Some(State::WipeRequested(_) | State::WipeAcknowledged(_) | State::WipeExecuted(_))
            )
        {
            self.closed = Some(Denial::WipeFenced);
        } else if access.device.state == Some(State::Revoked) && self.closed.is_none() {
            self.closed = Some(Denial::Revoked);
        }
        if let Some(reason) = self.closed {
            return Err(reason);
        }
        if access.device.state != Some(State::Allowed) {
            return Err(Denial::DeviceNotAllowed);
        }
        Ok(())
    }

    // One slot per second in (now - 60, now]. Ignore expired entries in
    // place. Check the entire reservation before replacing even a stale slot.
    fn reserve(&mut self, now: i64, expires_at: i64, length: u64, cap: u64) -> Result<(), Denial> {
        let total = self
            .buckets
            .iter()
            .filter(|b| b.expires_at > now)
            .try_fold(length, |sum, b| sum.checked_add(b.bytes))
            .ok_or(Denial::BandwidthExceeded)?;
        if total > cap {
            return Err(Denial::BandwidthExceeded);
        }
        let index = usize::try_from(now % WINDOW_SECONDS).map_err(|_| Denial::InvalidClock)?;
        let slot = self.buckets.get_mut(index).ok_or(Denial::InvalidClock)?;
        let bytes = if slot.expires_at == expires_at {
            slot.bytes
                .checked_add(length)
                .ok_or(Denial::BandwidthExceeded)?
        } else {
            length
        };
        *slot = Bucket { expires_at, bytes };
        self.last_seen = now;
        Ok(())
    }
}

fn safe_filename(name: &str, mime: &str) -> bool {
    if name.is_empty() || name.len() > MAX_FILENAME_BYTES {
        return false;
    }
    // A positive character set excludes paths, alternate data streams,
    // encoded separators, controls, invisible formatting and bidi overrides.
    if !name
        .chars()
        .all(|c| c.is_alphanumeric() || matches!(c, ' ' | '_' | '-' | '.' | '(' | ')'))
    {
        return false;
    }
    let Some((stem, extension)) = name.rsplit_once('.') else {
        return false;
    };
    // Require the suffix to agree with the inspected mobile type. Also
    // reject executable or script suffixes hidden under an innocent one.
    let allowed: &[&str] = match mime {
        "application/pdf" => &["pdf"],
        "text/plain" => &["txt"],
        "image/png" => &["png"],
        "image/jpeg" => &["jpg", "jpeg"],
        "image/gif" => &["gif"],
        _ => return false,
    };
    if !allowed
        .iter()
        .any(|ext| extension.eq_ignore_ascii_case(ext))
    {
        return false;
    }
    const BLOCKED: &[&str] = &[
        "exe", "dll", "com", "scr", "pif", "cpl", "msi", "msp", "mst", "bat", "cmd", "ps1", "psm1",
        "psd1", "vbs", "vbe", "js", "jse", "mjs", "wsf", "wsh", "hta", "lnk", "url", "reg", "inf",
        "jar", "jnlp", "sh", "bash", "zsh", "csh", "ksh", "py", "pl", "rb", "php", "app", "dmg",
        "pkg", "apk", "ipa", "elf", "bin", "run", "so", "wasm", "html", "svg", "docm", "xlsm",
        "pptm", "cjs", "sct", "scf", "ws", "wsc", "ps1xml", "ps2", "pyw", "vb", "vba", "deb",
        "rpm", "dylib", "sys", "drv", "iso", "img", "cab", "vhd", "vhdx",
    ];
    stem.split('.').enumerate().all(|(i, part)| {
        !part.is_empty()
            && part == part.trim()
            && (i == 0 || !BLOCKED.iter().any(|ext| part.eq_ignore_ascii_case(ext)))
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::exchange_mobile_policy::{Enrollment, WipeLevel};
    use setjoin_contracts::ids::ActorId;
    use setjoin_http_wire::eas_sync::Provision;

    const TOKEN: &str = "Part_7-ref";

    fn binding(tenant_id: i64, owner: i64, device: i64, generation: u64) -> Binding {
        Binding {
            tenant_id,
            enrollment: Enrollment::new(ActorId::new(owner).unwrap(), device, generation).unwrap(),
        }
    }

    fn fixture() -> (FetchGuard, DeviceState) {
        let mut sync = DeviceState::default();
        sync.provision(Provision::RequestPolicy).unwrap();
        sync.provision(Provision::AckPolicy(PolicyKey(1))).unwrap();
        (FetchGuard::new(binding(3, 7, 11, 1)).unwrap(), sync)
    }

    fn access(sync: &DeviceState) -> Access<'_> {
        Access {
            device: Device {
                binding: binding(3, 7, 11, 1),
                state: Some(State::Allowed),
                encryption_enabled: Some(true),
            },
            sync,
            policy_key: PolicyKey(2),
            mailbox_id: 17,
            policy: Policy {
                tenant_id: 3,
                max_attachment_bytes: 5,
                require_device_encryption: true,
                allowed_mime_types: &["text/plain", "application/pdf"],
            },
            max_transfer_bytes: 5,
            max_bytes_per_minute: 5,
        }
    }

    fn file() -> Resolved<'static> {
        Resolved {
            binding: binding(3, 7, 11, 1),
            filename: "notes.v2.TXT",
            classification: Classification::MobileAllowed,
            attachment: Attachment {
                mailbox_id: 17,
                file_reference: TOKEN,
                size_bytes: 5,
                mime_type: "Text/Plain",
                prefix: b"a\tb\r\n",
                zip: None,
            },
        }
    }

    fn request(range: Option<&str>) -> FetchRequest<'static> {
        FetchRequest::item_operations(TOKEN, range).unwrap()
    }

    fn fetch(
        guard: &mut FetchGuard,
        access: Access<'_>,
        range: Option<&str>,
        now: i64,
    ) -> Result<FetchPlan, Denial> {
        guard.admit(access, request(range), now, |_, _, _| Some(file()))
    }

    #[test]
    fn terminal_states_preempt_lookup_and_stale_allowed_evidence() {
        for (state, denial) in [
            (State::Revoked, Denial::Revoked),
            (State::WipeRequested(None), Denial::WipeFenced),
            (
                State::WipeRequested(Some(WipeLevel::Device)),
                Denial::WipeFenced,
            ),
            (
                State::WipeAcknowledged(WipeLevel::Account),
                Denial::WipeFenced,
            ),
            (State::WipeExecuted(WipeLevel::Device), Denial::WipeFenced),
        ] {
            let (mut guard, sync) = fixture();
            let mut live = access(&sync);
            live.device.state = Some(state);
            live.max_bytes_per_minute = 0;
            let bad = FetchRequest::item_operations("../path", None).unwrap();
            assert_eq!(
                guard.admit(live, bad, -1, |_, _, _| unreachable!()),
                Err(denial)
            );
            assert_eq!(fetch(&mut guard, access(&sync), None, 10), Err(denial));
        }
    }

    #[test]
    fn each_wire_wipe_stage_fences_an_otherwise_allowed_enrollment() {
        let (_, mut sync) = fixture();
        let clean = sync.clone();
        sync.request_wipe().unwrap();
        for stage in [RemoteWipe::Pending, RemoteWipe::Acked, RemoteWipe::Wiped] {
            let (mut guard, _) = fixture();
            assert_eq!(sync.remote_wipe(), stage);
            for state in [&sync, &clean] {
                assert_eq!(
                    fetch(&mut guard, access(state), None, 0),
                    Err(Denial::WipeFenced)
                );
            }
            if stage == RemoteWipe::Pending {
                sync.provision(Provision::AckRemoteWipe).unwrap();
            } else if stage == RemoteWipe::Acked {
                sync.complete_wipe().unwrap();
            }
        }
    }

    #[test]
    fn temporary_denials_and_stale_keys_preempt_resolution() {
        let (mut guard, sync) = fixture();
        for state in [
            None,
            Some(State::Blocked),
            Some(State::Quarantined),
            Some(State::Allowed),
        ] {
            let mut live = access(&sync);
            live.device.state = state;
            if state == Some(State::Allowed) {
                live.policy_key = PolicyKey(1);
            }
            assert_eq!(
                guard.admit(live, request(None), 1, |_, _, _| unreachable!()),
                Err(Denial::DeviceNotAllowed)
            );
        }
        assert!(fetch(&mut guard, access(&sync), None, 1).is_ok());
    }

    #[test]
    fn foreign_evidence_cannot_fence_or_spend_the_devices_budget() {
        assert!(FetchGuard::new(binding(0, 7, 11, 1)).is_err());
        let (mut guard, sync) = fixture();
        let live = access(&sync);
        for foreign in [
            binding(4, 7, 11, 1),
            binding(3, 8, 11, 1),
            binding(3, 7, 12, 1),
            binding(3, 7, 11, 2),
        ] {
            let mut wrong = live;
            wrong.device.binding = foreign;
            wrong.device.state = Some(State::Revoked);
            assert_eq!(
                fetch(&mut guard, wrong, None, 0),
                Err(Denial::BindingMismatch)
            );
            let mut resolved = file();
            resolved.binding = foreign;
            assert_eq!(
                guard.admit(live, request(None), 0, |_, _, _| Some(resolved)),
                Err(Denial::InvalidReference)
            );
        }
        let mut wrong = live;
        wrong.policy.tenant_id = 4;
        wrong.device.state = Some(State::WipeRequested(None));
        assert_eq!(
            fetch(&mut guard, wrong, None, 0),
            Err(Denial::BindingMismatch)
        );
        wrong.policy.tenant_id = 3;
        wrong.mailbox_id = 0;
        assert_eq!(
            fetch(&mut guard, wrong, None, 0),
            Err(Denial::BindingMismatch)
        );
        assert!(fetch(&mut guard, live, None, 0).is_ok());
    }

    #[test]
    fn only_exact_opaque_references_in_the_authenticated_mailbox_resolve() {
        let (mut guard, sync) = fixture();
        let live = access(&sync);
        for reference in [
            ".",
            "..",
            "a/b",
            "a\\b",
            "a.b",
            "a:b",
            "a?b",
            "%2e%2e%2f",
            "%252f",
            "part\u{202e}",
            "part\u{2066}",
            "part\u{200b}",
            "pärt",
        ] {
            let bad = FetchRequest::item_operations(reference, None).unwrap();
            assert_eq!(
                guard.admit(live, bad, 0, |_, _, _| unreachable!()),
                Err(Denial::InvalidReference)
            );
        }
        for reference in [
            "",
            "a\t",
            "a\r\n",
            "a\u{2028}",
            &"x".repeat(wire::MAX_REFERENCE_BYTES + 1),
        ] {
            assert!(FetchRequest::item_operations(reference, None).is_err());
        }
        for (mailbox, reference) in [(18, TOKEN), (17, "part_7-ref")] {
            let mut wrong = file();
            wrong.attachment.mailbox_id = mailbox;
            wrong.attachment.file_reference = reference;
            assert_eq!(
                guard.admit(live, request(None), 0, |_, _, _| Some(wrong)),
                Err(Denial::InvalidReference)
            );
        }
        assert_eq!(
            guard.admit(live, request(None), 0, |_, _, _| None),
            Err(Denial::InvalidReference)
        );
        let plan = guard
            .admit(live, request(None), 0, |scope, mailbox, reference| {
                assert!(scope == live.device.binding);
                assert_eq!((mailbox, reference), (17, TOKEN));
                Some(file())
            })
            .unwrap();
        assert_eq!(
            (plan.offset, plan.length, plan.total, plan.ranged),
            (0, 5, 5, false)
        );
        assert_eq!(plan.content_disposition, "attachment");
        assert_eq!(plan.x_content_type_options, "nosniff");
    }

    #[test]
    fn whole_object_and_transfer_caps_are_independent_of_inclusive_ranges() {
        let (mut guard, sync) = fixture();
        let mut live = access(&sync);
        for bad in [
            "",
            "0-",
            "-2",
            "1-0",
            "00-1",
            "0-1,2-3",
            "0-18446744073709551615",
        ] {
            assert!(FetchRequest::item_operations(TOKEN, Some(bad)).is_err());
        }
        assert_eq!(
            fetch(&mut guard, live, Some("0-5"), 0),
            Err(Denial::InvalidRange)
        );
        live.policy.max_attachment_bytes = 4;
        assert_eq!(
            fetch(&mut guard, live, Some("4-4"), 0),
            Err(Denial::AttachmentPolicy(
                eas_attach_policy::Denial::TooLarge
            ))
        );
        live.policy.max_attachment_bytes = 5;
        live.max_transfer_bytes = 3;
        for range in [None, Some("1-4")] {
            assert_eq!(
                fetch(&mut guard, live, range, 0),
                Err(Denial::TransferTooLarge)
            );
        }
        let middle = fetch(&mut guard, live, Some("1-3"), 0).unwrap();
        assert_eq!((middle.offset, middle.length, middle.ranged), (1, 3, true));
        let last = fetch(&mut guard, live, Some("4-4"), 0).unwrap();
        assert_eq!((last.offset, last.length), (4, 1));
    }

    #[test]
    fn filename_and_mime_checks_are_independent_and_errors_are_redacted() {
        let (mut guard, sync) = fixture();
        let live = access(&sync);
        for filename in [
            "private.ExE",
            "private.Ps1.txt",
            "private.cmd.TXT",
            "private.Js.txt",
            "private.VBS",
            "private.sh",
            "private.txt.apk",
            "private.pdf",
            "../private.txt",
            "private.txt:stream",
            "private.txt ",
            "private..txt",
            "private\u{061c}.txt",
            "private\u{202e}.txt",
            "private\u{2069}.txt",
            "private\u{2028}.txt",
            "private\u{2029}.txt",
            "private\r\n.txt",
            "private\t.txt",
            &format!("{}.txt", "x".repeat(MAX_FILENAME_BYTES)),
        ] {
            let mut resolved = file();
            resolved.filename = filename;
            let denial = guard
                .admit(live, request(None), 0, |_, _, _| Some(resolved))
                .unwrap_err();
            assert_eq!(format!("{denial:?}"), "ContentBlocked");
        }
        for mime in [
            "application/x-msdownload",
            "text/javascript",
            "text/plain\r\n",
            "application/octet-stream",
        ] {
            let mut resolved = file();
            resolved.attachment.mime_type = mime;
            assert!(guard
                .admit(live, request(None), 0, |_, _, _| Some(resolved))
                .is_err());
        }
        let mut disguised = file();
        disguised.attachment.prefix = b"MZ...";
        assert_eq!(
            guard.admit(live, request(Some("4-4")), 0, |_, _, _| Some(disguised)),
            Err(Denial::ContentBlocked)
        );
        let mut pdf = file();
        pdf.attachment.prefix = b"%PDF-";
        pdf.attachment.mime_type = "application/pdf";
        pdf.filename = "报告 1.pdf";
        assert!(guard
            .admit(live, request(None), 0, |_, _, _| Some(pdf))
            .is_ok());
    }

    #[test]
    fn invalid_limits_and_missing_policy_evidence_do_not_charge() {
        let (mut guard, sync) = fixture();
        for (size, transfer, cap) in [
            (0, 5, 5),
            (MAX_ATTACHMENT_BYTES + 1, 5, 5),
            (5, 0, 5),
            (5, MAX_TRANSFER_BYTES + 1, 5),
            (5, 5, 0),
        ] {
            let mut live = access(&sync);
            live.policy.max_attachment_bytes = size;
            live.max_transfer_bytes = transfer;
            live.max_bytes_per_minute = cap;
            assert_eq!(fetch(&mut guard, live, None, 0), Err(Denial::InvalidPolicy));
        }
        let mut live = access(&sync);
        live.device.encryption_enabled = None;
        assert_eq!(
            fetch(&mut guard, live, None, 0),
            Err(Denial::AttachmentPolicy(
                eas_attach_policy::Denial::EncryptionRequired
            ))
        );
        let live = access(&sync);
        let mut unknown = file();
        unknown.classification = Classification::Unknown;
        assert_eq!(
            guard.admit(live, request(None), 0, |_, _, _| Some(unknown)),
            Err(Denial::AttachmentPolicy(
                eas_attach_policy::Denial::ClassificationUnknown
            ))
        );
        assert!(fetch(&mut guard, live, None, 0).is_ok());
    }

    #[test]
    fn rolling_window_charges_replays_and_shares_quota_across_mailboxes() {
        let (mut guard, sync) = fixture();
        let live = access(&sync);
        for _ in 0..2 {
            assert!(fetch(&mut guard, live, Some("0-1"), 0).is_ok());
        }
        assert!(fetch(&mut guard, live, Some("4-4"), 59).is_ok());
        let mut other = live;
        other.mailbox_id = 18;
        let mut resolved = file();
        resolved.attachment.mailbox_id = 18;
        resolved.attachment.file_reference = "other";
        let req = FetchRequest::item_operations("other", Some("0-0")).unwrap();
        assert_eq!(
            guard.admit(other, req, 59, |_, _, _| Some(resolved)),
            Err(Denial::BandwidthExceeded)
        );
        assert_eq!(
            fetch(&mut guard, live, None, 60),
            Err(Denial::BandwidthExceeded)
        );
        assert!(fetch(&mut guard, live, Some("0-3"), 60).is_ok());
        assert_eq!(
            fetch(&mut guard, live, Some("0-0"), 118),
            Err(Denial::BandwidthExceeded)
        );
        assert!(fetch(&mut guard, live, Some("0-0"), 119).is_ok());
    }

    #[test]
    fn a_tighter_live_cap_keeps_existing_charges_and_other_devices_are_independent() {
        let (mut guard, sync) = fixture();
        let mut live = access(&sync);
        assert!(fetch(&mut guard, live, Some("0-2"), 1).is_ok());
        live.max_bytes_per_minute = 3;
        assert_eq!(
            fetch(&mut guard, live, Some("0-0"), 2),
            Err(Denial::BandwidthExceeded)
        );
        live.device.binding = binding(3, 7, 12, 1);
        let mut other = FetchGuard::new(live.device.binding).unwrap();
        let mut resolved = file();
        resolved.binding = live.device.binding;
        assert!(other
            .admit(live, request(Some("0-2")), 2, |_, _, _| Some(resolved))
            .is_ok());
    }

    #[test]
    fn clock_and_counter_failures_leave_prior_reservations_intact() {
        let (mut guard, sync) = fixture();
        let live = access(&sync);
        assert!(fetch(&mut guard, live, None, 10).is_ok());
        for now in [-1, 9, i64::MAX] {
            assert_eq!(
                fetch(&mut guard, live, None, now),
                Err(Denial::InvalidClock)
            );
        }
        assert_eq!(
            fetch(&mut guard, live, None, 69),
            Err(Denial::BandwidthExceeded)
        );
        assert!(fetch(&mut guard, live, None, 70).is_ok());

        let mut unlimited = live;
        unlimited.max_bytes_per_minute = u64::MAX;
        guard.buckets[10].bytes = u64::MAX;
        assert_eq!(
            fetch(&mut guard, unlimited, None, 71),
            Err(Denial::BandwidthExceeded)
        );
        assert_eq!(guard.last_seen, 70);
        assert_eq!(guard.buckets[10].bytes, u64::MAX);
        assert!(fetch(&mut guard, live, None, 130).is_ok());
    }
}
