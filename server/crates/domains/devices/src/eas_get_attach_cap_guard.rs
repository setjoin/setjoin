//! Legacy ActiveSync GetAttachment admission. Keep one guard per binding,
//! replay committed fences on recovery and serialize each exact read with
//! changes to grants, policy and device state. Never cache a successful plan.
//! Resolve the original name, inspected prefix, DLP verdict and export mode
//! for the same immutable object, including for a range near the end.
#![forbid(unsafe_code)]

pub use crate::eas_attach_policy::Classification;
pub use crate::eas_folder_sync_cap_guard::{Binding, Device};
pub use crate::eas_item_ops_cap_guard::Export;
use crate::exchange_mobile_policy::State;
use setjoin_authz::principals::{MailboxPrincipal, UserPrincipal};
use setjoin_contracts::ids::{ActorId, Generation, MailboxId};
use setjoin_http_wire::eas_attachment_fetch::{
    self as wire, Attachment, FetchPlan, FetchRequest, MAX_ATTACHMENT_BYTES, MAX_REFERENCE_BYTES,
    MAX_TRANSFER_BYTES,
};
use setjoin_http_wire::eas_sync::{DeviceState, PolicyKey, RemoteWipe, MIN_HEARTBEAT_SECONDS};

const MAX_UNIX_SECONDS: i64 = 253_402_300_799;
const MAX_FILENAME_BYTES: usize = 255;

/// Fresh sealed evidence for one request. Delegation never authorizes a read.
pub struct Access {
    domain_id: Option<i64>,
    actor: ActorId,
    generation: Generation,
    mailbox_id: MailboxId,
    direct_owner: bool,
}

impl Access {
    pub fn for_user(user: &UserPrincipal, mailbox: &MailboxPrincipal) -> Self {
        Self {
            domain_id: user.domain_id(),
            actor: user.user(),
            generation: user.generation(),
            mailbox_id: mailbox.mailbox(),
            direct_owner: !user.is_guest()
                && user.impersonator().is_none()
                && user.agent_grant_id().is_none()
                && mailbox.impersonator().is_none()
                && mailbox.agent_grant_id().is_none()
                && mailbox.authority().is_owner()
                && mailbox.actor() == user.user()
                && mailbox.generation() == user.generation(),
        }
    }

    fn require_direct_user(&self, binding: Binding) -> Result<(), Denial> {
        if !self.direct_owner
            || self.domain_id != Some(binding.tenant_id)
            || self.actor != binding.enrollment.owner
            || self.mailbox_id != binding.mailbox_id
            || self.generation == Generation(0)
            || self.generation != binding.generation
        {
            return Err(Denial::Forbidden);
        }
        Ok(())
    }
}

#[derive(Clone, Copy)]
pub struct Policy {
    pub tenant_id: i64,
    /// Inclusive ceiling on the entire attachment, even for a one-byte read.
    pub max_attachment_bytes: u64,
    /// Inclusive ceiling on each response, including a whole-file request.
    pub max_range_bytes: u64,
    pub allow_unencrypted_protected_export: bool,
}

/// Authoritative device and provisioning snapshots for the same binding.
#[derive(Clone, Copy)]
pub struct Live<'a> {
    pub device: Device,
    pub sync: &'a DeviceState,
    pub policy: Policy,
}

/// Supply one decoded AttachmentName and at most one HTTP Range header.
/// Reject duplicate fields at the transport boundary.
#[derive(Clone, Copy)]
pub struct Request<'a> {
    pub reference: &'a str,
    pub range: Option<&'a str>,
    pub policy_key: PolicyKey,
}

pub struct Resolved<'a> {
    pub binding: Binding,
    pub attachment: Attachment<'a>,
    pub filename: &'a str,
    /// Stripped attachments are MobileRestricted, even if a reference survives.
    pub classification: Classification,
    /// Classify against the original IRM protection, before any decryption.
    pub export: Export,
}

/// Fixed diagnostic codes never include names, references or identities.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Denial {
    BindingMismatch,
    WipeFenced,
    Revoked,
    Quarantined,
    DeviceNotAllowed,
    Forbidden,
    InvalidClock,
    InvalidPolicy,
    InvalidReference,
    InvalidSize,
    InvalidRange,
    TooLarge,
    ContentBlocked,
    ExportForbidden,
}

impl Denial {
    fn from_wire(error: wire::Error) -> Self {
        match error {
            wire::Error::InvalidReference => Self::InvalidReference,
            wire::Error::InvalidRange => Self::InvalidRange,
            wire::Error::TransferTooLarge => Self::TooLarge,
            _ => Self::ContentBlocked,
        }
    }
}

pub struct Guard {
    binding: Binding,
    closed: Option<Denial>,
    last_now: i64,
}

impl Guard {
    pub fn new(binding: Binding) -> Result<Self, Denial> {
        if binding.tenant_id <= 0 || binding.generation == Generation(0) {
            return Err(Denial::BindingMismatch);
        }
        Ok(Self {
            binding,
            closed: None,
            last_now: 0,
        })
    }

    fn observe_terminal(&mut self, device: Device) -> Result<(), Denial> {
        if device.binding != self.binding {
            return Err(Denial::BindingMismatch);
        }
        if device.remote_wipe != RemoteWipe::None
            || matches!(
                device.state,
                Some(State::WipeRequested(_) | State::WipeAcknowledged(_) | State::WipeExecuted(_))
            )
        {
            self.closed = Some(Denial::WipeFenced);
        } else if device.state == Some(State::Revoked) && self.closed.is_none() {
            self.closed = Some(Denial::Revoked);
        }
        if let Some(reason) = self.closed {
            return Err(reason);
        }
        Ok(())
    }

    /// Feed committed evidence even without a request, principal or clock.
    /// Wipe supersedes revocation and neither can be cleared by a stale event.
    pub fn observe(&mut self, device: Device) -> Result<(), Denial> {
        self.observe_terminal(device)?;
        match device.state {
            Some(State::Allowed) => Ok(()),
            Some(State::Quarantined) => Err(Denial::Quarantined),
            _ => Err(Denial::DeviceNotAllowed),
        }
    }

    /// The resolver must authorize the exact reference within the supplied
    /// binding. Missing and foreign results have the same denial.
    pub fn admit<'a>(
        &mut self,
        live: Live<'_>,
        access: Access,
        request: Request<'_>,
        now: i64,
        resolve: impl FnOnce(Binding, &str) -> Option<Resolved<'a>>,
    ) -> Result<FetchPlan, Denial> {
        let mut device = live.device;
        if device.remote_wipe == RemoteWipe::None {
            device.remote_wipe = live.sync.remote_wipe();
        }
        self.observe_terminal(device)?;
        access.require_direct_user(self.binding)?;
        match device.state {
            Some(State::Allowed) => {}
            Some(State::Quarantined) => return Err(Denial::Quarantined),
            _ => return Err(Denial::DeviceNotAllowed),
        }
        if !(self.last_now..=MAX_UNIX_SECONDS).contains(&now) {
            return Err(Denial::InvalidClock);
        }
        let policy = live.policy;
        if policy.tenant_id != self.binding.tenant_id
            || !(1..=MAX_ATTACHMENT_BYTES).contains(&policy.max_attachment_bytes)
            || !(1..=MAX_TRANSFER_BYTES).contains(&policy.max_range_bytes)
        {
            return Err(Denial::InvalidPolicy);
        }
        live.sync
            .ping(request.policy_key, MIN_HEARTBEAT_SECONDS)
            .map_err(|_| Denial::DeviceNotAllowed)?;
        // Only issued opaque tokens. Never normalize, decode again or log them.
        let reference = request.reference;
        if !(1..=MAX_REFERENCE_BYTES).contains(&reference.len())
            || !reference
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_'))
        {
            return Err(Denial::InvalidReference);
        }
        // The wire parser bounds both inclusive endpoints before lookup.
        let fetch =
            FetchRequest::get_attachment(reference, request.range).map_err(Denial::from_wire)?;
        let file = resolve(self.binding, reference).ok_or(Denial::InvalidReference)?;
        let plan = file.plan(live, request.policy_key, fetch)?;
        self.last_now = now;
        Ok(plan)
    }
}

impl Resolved<'_> {
    fn plan(
        self,
        live: Live<'_>,
        key: PolicyKey,
        fetch: FetchRequest<'_>,
    ) -> Result<FetchPlan, Denial> {
        let policy = live.policy;
        if self.binding != live.device.binding
            || self.attachment.mailbox_id != self.binding.mailbox_id.get()
            || self.attachment.file_reference != fetch.file_reference()
        {
            return Err(Denial::InvalidReference);
        }
        if self.classification != Classification::MobileAllowed {
            return Err(Denial::ExportForbidden);
        }
        match self.export {
            Export::Unprotected | Export::ProtectedEncrypted => {}
            Export::ProtectedPlaintext if policy.allow_unencrypted_protected_export => {}
            _ => return Err(Denial::ExportForbidden),
        }
        let total = self.attachment.size_bytes;
        if !(1..=MAX_ATTACHMENT_BYTES).contains(&total) {
            return Err(Denial::InvalidSize);
        }
        if total > policy.max_attachment_bytes {
            return Err(Denial::TooLarge);
        }
        let plan = fetch
            .plan(
                live.sync,
                key,
                self.binding.mailbox_id.get(),
                &self.attachment,
                policy.max_range_bytes,
            )
            .map_err(Denial::from_wire)?;
        if plan.length == 0
            || plan
                .offset
                .checked_add(plan.length)
                .is_none_or(|end| end > total)
        {
            return Err(Denial::InvalidRange);
        }
        if !safe_filename(self.filename, plan.content_type) {
            return Err(Denial::ContentBlocked);
        }
        Ok(plan)
    }
}

fn safe_filename(name: &str, mime: &str) -> bool {
    // Require a single decoded basename and agreement with the inspected type.
    // Hangul fillers are alphabetic and need an explicit exclusion.
    if !(1..=MAX_FILENAME_BYTES).contains(&name.len())
        || !name.chars().all(|c| {
            !matches!(c,
                '\u{034f}' | '\u{115f}' | '\u{1160}' | '\u{17b4}' | '\u{17b5}'
                | '\u{180b}'..='\u{180f}' | '\u{3164}' | '\u{fe00}'..='\u{fe0f}'
                | '\u{ffa0}' | '\u{e0100}'..='\u{e01ef}'
            ) && (c.is_alphanumeric() || matches!(c, ' ' | '_' | '-' | '.' | '(' | ')'))
        })
    {
        return false;
    }
    let Some((stem, suffix)) = name.rsplit_once('.') else {
        return false;
    };
    let allowed: &[&str] = match mime {
        "application/pdf" => &["pdf"],
        "text/plain" => &["txt"],
        "image/png" => &["png"],
        "image/jpeg" => &["jpg", "jpeg"],
        "image/gif" => &["gif"],
        _ => return false,
    };
    if !allowed.iter().any(|ext| suffix.eq_ignore_ascii_case(ext)) {
        return false;
    }
    // Also reject executable suffixes hidden under a safe final extension.
    const BLOCKED: &[&str] = &[
        "exe", "dll", "com", "scr", "pif", "cpl", "msi", "msp", "mst", "bat", "cmd", "ps1", "psm1",
        "psd1", "vbs", "vbe", "js", "jse", "mjs", "wsf", "wsh", "hta", "lnk", "url", "reg", "inf",
        "jar", "jnlp", "sh", "bash", "zsh", "csh", "ksh", "py", "pl", "rb", "php", "app", "dmg",
        "pkg", "apk", "ipa", "elf", "bin", "run", "so", "wasm", "html", "svg", "docm", "xlsm",
        "pptm", "cjs", "sct", "scf", "ws", "wsc", "ps1xml", "ps2", "pyw", "vb", "vba", "deb",
        "rpm", "dylib", "sys", "drv", "iso", "img", "cab", "vhd", "vhdx",
    ];
    stem.split('.').enumerate().all(|(index, part)| {
        !part.is_empty()
            && part == part.trim()
            && (index == 0 || !BLOCKED.iter().any(|ext| part.eq_ignore_ascii_case(ext)))
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::exchange_mobile_policy::{Enrollment, WipeLevel};
    use setjoin_http_wire::eas_sync::Provision;
    use Denial::*;

    const REQUEST: Request<'static> = Request {
        reference: "Part_7-r",
        range: None,
        policy_key: PolicyKey(2),
    };

    fn binding() -> Binding {
        Binding {
            tenant_id: 1,
            mailbox_id: MailboxId::new(2).unwrap(),
            enrollment: Enrollment::new(ActorId::new(3).unwrap(), 4, 5).unwrap(),
            generation: Generation(6),
        }
    }

    fn guard() -> Guard {
        Guard::new(binding()).unwrap()
    }

    fn access() -> Access {
        let b = binding();
        Access {
            domain_id: Some(b.tenant_id),
            actor: b.enrollment.owner,
            generation: b.generation,
            mailbox_id: b.mailbox_id,
            direct_owner: true,
        }
    }

    fn provisioned() -> DeviceState {
        let mut sync = DeviceState::default();
        sync.provision(Provision::RequestPolicy).unwrap();
        sync.provision(Provision::AckPolicy(PolicyKey(1))).unwrap();
        sync
    }

    fn live(sync: &DeviceState) -> Live<'_> {
        Live {
            device: Device {
                binding: binding(),
                state: Some(State::Allowed),
                remote_wipe: RemoteWipe::None,
            },
            sync,
            policy: Policy {
                tenant_id: 1,
                max_attachment_bytes: 5,
                max_range_bytes: 5,
                allow_unencrypted_protected_export: false,
            },
        }
    }

    fn file() -> Resolved<'static> {
        Resolved {
            binding: binding(),
            attachment: Attachment {
                mailbox_id: 2,
                file_reference: REQUEST.reference,
                size_bytes: 5,
                mime_type: "Text/Plain",
                prefix: b"hello",
                zip: None,
            },
            filename: "notes.v2.TXT",
            classification: Classification::MobileAllowed,
            export: Export::Unprotected,
        }
    }

    fn read(guard: &mut Guard, live: Live<'_>, now: i64) -> Result<FetchPlan, Denial> {
        guard.admit(live, access(), REQUEST, now, |b, reference| {
            assert!(b == binding() && reference == REQUEST.reference);
            Some(file())
        })
    }

    #[test]
    fn binding_and_sealed_owner_must_match_before_resolution() {
        for tenant_id in [-1, 0] {
            assert!(matches!(
                Guard::new(Binding {
                    tenant_id,
                    ..binding()
                }),
                Err(BindingMismatch)
            ));
        }
        assert!(matches!(
            Guard::new(Binding {
                generation: Generation(0),
                ..binding()
            }),
            Err(BindingMismatch)
        ));
        let sync = provisioned();
        let mut guard = guard();
        for wrong in [
            Access {
                domain_id: None,
                ..access()
            },
            Access {
                domain_id: Some(9),
                ..access()
            },
            Access {
                actor: ActorId::new(9).unwrap(),
                ..access()
            },
            Access {
                generation: Generation(0),
                ..access()
            },
            Access {
                generation: Generation(9),
                ..access()
            },
            Access {
                mailbox_id: MailboxId::new(9).unwrap(),
                ..access()
            },
            Access {
                direct_owner: false,
                ..access()
            },
        ] {
            assert_eq!(
                guard.admit(live(&sync), wrong, REQUEST, 9, |_, _| unreachable!()),
                Err(Forbidden)
            );
        }
        assert!(read(&mut guard, live(&sync), 0).is_ok());
    }

    #[test]
    fn foreign_events_can_neither_install_nor_probe_a_fence() {
        let sync = provisioned();
        let mut guard = guard();
        let mut device = live(&sync).device;
        device.state = Some(State::Revoked);
        let owner = binding().enrollment.owner;
        let foreign = [
            Binding {
                tenant_id: 9,
                ..binding()
            },
            Binding {
                mailbox_id: MailboxId::new(9).unwrap(),
                ..binding()
            },
            Binding {
                generation: Generation(9),
                ..binding()
            },
            Binding {
                enrollment: Enrollment::new(ActorId::new(9).unwrap(), 4, 5).unwrap(),
                ..binding()
            },
            Binding {
                enrollment: Enrollment::new(owner, 9, 5).unwrap(),
                ..binding()
            },
            Binding {
                enrollment: Enrollment::new(owner, 4, 9).unwrap(),
                ..binding()
            },
        ];
        for b in foreign {
            assert_eq!(
                guard.observe(Device {
                    binding: b,
                    ..device
                }),
                Err(BindingMismatch)
            );
            let mut wrong = file();
            wrong.binding = b;
            assert_eq!(
                guard.admit(live(&sync), access(), REQUEST, 1, |_, _| Some(wrong)),
                Err(InvalidReference)
            );
        }
        assert!(read(&mut guard, live(&sync), 0).is_ok());
        assert_eq!(guard.observe(device), Err(Revoked));
        for b in foreign {
            assert_eq!(
                guard.observe(Device {
                    binding: b,
                    remote_wipe: RemoteWipe::Wiped,
                    ..device
                }),
                Err(BindingMismatch)
            );
        }
        assert_eq!(guard.observe(device), Err(Revoked));
    }

    #[test]
    fn terminal_events_preempt_bad_auth_clock_policy_and_transient_state() {
        let sync = provisioned();
        for (state, expected) in [
            (State::Revoked, Revoked),
            (State::WipeRequested(None), WipeFenced),
            (State::WipeRequested(Some(WipeLevel::Device)), WipeFenced),
            (State::WipeAcknowledged(WipeLevel::Account), WipeFenced),
            (State::WipeExecuted(WipeLevel::Device), WipeFenced),
        ] {
            let mut guard = guard();
            let mut bad = live(&sync);
            bad.device.state = Some(state);
            bad.policy.tenant_id = 0;
            let denied = Access {
                direct_owner: false,
                ..access()
            };
            assert_eq!(
                guard.admit(bad, denied, REQUEST, -1, |_, _| unreachable!()),
                Err(expected)
            );
            bad.device.state = Some(State::Quarantined);
            assert_eq!(read(&mut guard, bad, i64::MAX), Err(expected));
            assert_eq!(read(&mut guard, live(&sync), 0), Err(expected));
        }
    }

    #[test]
    fn wipe_supersedes_revocation_including_at_the_wire_boundary() {
        let mut sync = provisioned();
        let mut revoked = live(&sync).device;
        revoked.state = Some(State::Revoked);
        for remote_wipe in [RemoteWipe::Pending, RemoteWipe::Acked, RemoteWipe::Wiped] {
            let mut guard = guard();
            assert_eq!(guard.observe(revoked), Err(Revoked));
            assert_eq!(
                guard.observe(Device {
                    remote_wipe,
                    ..revoked
                }),
                Err(WipeFenced)
            );
            assert_eq!(guard.observe(revoked), Err(WipeFenced));
        }
        sync.request_wipe().unwrap();
        let mut guard = guard();
        let mut bad = live(&sync);
        bad.device = revoked;
        assert_eq!(read(&mut guard, bad, -1), Err(WipeFenced));
        assert_eq!(read(&mut guard, live(&provisioned()), 0), Err(WipeFenced));
    }

    #[test]
    fn quarantine_and_missing_or_stale_evidence_are_transient() {
        let sync = provisioned();
        let mut guard = guard();
        for (state, expected) in [
            (None, DeviceNotAllowed),
            (Some(State::Blocked), DeviceNotAllowed),
            (Some(State::Quarantined), Quarantined),
        ] {
            let mut bad = live(&sync);
            bad.device.state = state;
            assert_eq!(
                guard.admit(bad, access(), REQUEST, 10, |_, _| unreachable!()),
                Err(expected)
            );
        }
        let stale = Request {
            policy_key: PolicyKey(1),
            ..REQUEST
        };
        assert_eq!(
            guard.admit(live(&sync), access(), stale, 10, |_, _| unreachable!()),
            Err(DeviceNotAllowed)
        );
        assert!(read(&mut guard, live(&sync), 0).is_ok());
    }

    #[test]
    fn bad_policy_and_clock_never_advance_the_floor_or_reach_lookup() {
        let sync = provisioned();
        let mut guard = guard();
        let good = live(&sync);
        assert!(read(&mut guard, good, 2).is_ok());
        for now in [-1, 1, i64::MAX] {
            assert_eq!(
                guard.admit(good, access(), REQUEST, now, |_, _| unreachable!()),
                Err(InvalidClock)
            );
        }
        let p = good.policy;
        for policy in [
            Policy { tenant_id: 9, ..p },
            Policy {
                max_attachment_bytes: 0,
                ..p
            },
            Policy {
                max_attachment_bytes: MAX_ATTACHMENT_BYTES + 1,
                ..p
            },
            Policy {
                max_range_bytes: 0,
                ..p
            },
            Policy {
                max_range_bytes: MAX_TRANSFER_BYTES + 1,
                ..p
            },
        ] {
            let bad = Live { policy, ..good };
            assert_eq!(
                guard.admit(bad, access(), REQUEST, 10, |_, _| unreachable!()),
                Err(InvalidPolicy)
            );
        }
        assert!(read(&mut guard, good, 2).is_ok());
    }

    #[test]
    fn ranges_are_exact_and_cannot_evade_the_whole_object_limit() {
        let sync = provisioned();
        let mut live = live(&sync);
        let mut guard = guard();
        let whole = read(&mut guard, live, 0).unwrap();
        assert_eq!(
            (whole.offset, whole.length, whole.total, whole.ranged),
            (0, 5, 5, false)
        );
        live.policy.max_range_bytes = 2;
        let mut fetch = |live, range| {
            guard.admit(live, access(), Request { range, ..REQUEST }, 1, |_, _| {
                Some(file())
            })
        };
        let tail = fetch(live, Some("bytes=3-4")).unwrap();
        assert_eq!(
            (tail.offset, tail.length, tail.total, tail.ranged),
            (3, 2, 5, true)
        );
        assert_eq!(fetch(live, None), Err(TooLarge));
        assert_eq!(fetch(live, Some("bytes=1-3")), Err(TooLarge));
        assert_eq!(fetch(live, Some("bytes=4-5")), Err(InvalidRange));
        live.policy.max_attachment_bytes = 4;
        assert_eq!(fetch(live, Some("bytes=0-0")), Err(TooLarge));
    }

    #[test]
    fn invalid_or_overflowing_endpoints_are_refused_before_resolution() {
        let sync = provisioned();
        let oversized = format!("bytes=0-{MAX_TRANSFER_BYTES}");
        let request = Request {
            range: Some(&oversized),
            ..REQUEST
        };
        assert_eq!(
            guard().admit(live(&sync), access(), request, 0, |_, _| unreachable!()),
            Err(TooLarge)
        );
        for range in [
            "bytes=1-0",
            "bytes=0-",
            "bytes=-1",
            "bytes=0-1,2-3",
            "bytes=0-18446744073709551615",
            "bytes=18446744073709551615-18446744073709551616",
            "bytes=0-1\u{c}",
        ] {
            let request = Request {
                range: Some(range),
                ..REQUEST
            };
            assert_eq!(
                guard().admit(live(&sync), access(), request, 0, |_, _| unreachable!()),
                Err(InvalidRange)
            );
        }
        for size_bytes in [0, MAX_ATTACHMENT_BYTES + 1, u64::MAX] {
            let mut bad = file();
            bad.attachment.size_bytes = size_bytes;
            assert_eq!(
                guard().admit(live(&sync), access(), REQUEST, 0, |_, _| Some(bad)),
                Err(InvalidSize)
            );
        }
    }

    #[test]
    fn dlp_and_irm_are_independent_even_for_one_byte() {
        let sync = provisioned();
        let mut live = live(&sync);
        let request = Request {
            range: Some("bytes=4-4"),
            ..REQUEST
        };
        let fetch = |live, classification, export| {
            guard().admit(live, access(), request, 0, |_, _| {
                Some(Resolved {
                    classification,
                    export,
                    ..file()
                })
            })
        };
        let allowed = Classification::MobileAllowed;
        assert_eq!(
            fetch(live, allowed, Export::ProtectedPlaintext),
            Err(ExportForbidden)
        );
        assert!(fetch(live, allowed, Export::ProtectedEncrypted).is_ok());
        live.policy.allow_unencrypted_protected_export = true;
        assert!(fetch(live, allowed, Export::ProtectedPlaintext).is_ok());
        assert_eq!(fetch(live, allowed, Export::Unknown), Err(ExportForbidden));
        for classification in [Classification::Unknown, Classification::MobileRestricted] {
            assert_eq!(
                fetch(live, classification, Export::Unprotected),
                Err(ExportForbidden)
            );
        }
    }

    #[test]
    fn dangerous_names_mime_and_original_prefix_are_checked_independently() {
        let sync = provisioned();
        let request = Request {
            range: Some("bytes=4-4"),
            ..REQUEST
        };
        let fetch = |resolved: Resolved<'_>| {
            guard().admit(live(&sync), access(), request, 0, |_, _| Some(resolved))
        };
        for ext in ["EXE", "Ps1", "lnK", "iSo", "HTA", "cmd"] {
            for name in [format!("private.{ext}"), format!("private.{ext}.txt")] {
                let bad = Resolved {
                    filename: &name,
                    ..file()
                };
                assert_eq!(fetch(bad), Err(ContentBlocked));
            }
        }
        for mime in [
            "application/x-msdownload",
            "application/x-powershell",
            "application/x-ms-shortcut",
            "application/x-iso9660-image",
            "application/hta",
            "application/octet-stream",
            "text/plain;name=x.exe",
            "text/plain\r\n",
            "text/plain\u{fe0f}",
        ] {
            let mut bad = file();
            bad.attachment.mime_type = mime;
            assert_eq!(fetch(bad), Err(ContentBlocked));
        }
        let mut disguised = file();
        disguised.attachment.prefix = b"MZ...";
        assert_eq!(fetch(disguised), Err(ContentBlocked));
        let mut pdf = file();
        pdf.filename = "\u{62a5}\u{544a} 1.PDF";
        pdf.attachment.mime_type = "APPLICATION/PDF";
        pdf.attachment.prefix = b"%PDF-";
        assert_eq!(fetch(pdf).unwrap().content_type, "application/pdf");
    }

    #[test]
    fn hostile_fields_and_foreign_references_never_appear_in_diagnostics() {
        let sync = provisioned();
        let live = live(&sync);
        for c in [
            '\0',
            '\t',
            '\u{c}',
            '\u{7f}',
            '\u{85}',
            '\u{9f}',
            '\u{a0}',
            '\u{34f}',
            '\u{61c}',
            '\u{115f}',
            '\u{1160}',
            '\u{200b}',
            '\u{202e}',
            '\u{2066}',
            '\u{3164}',
            '\u{fe00}',
            '\u{fe0f}',
            '\u{ffa0}',
            '\u{e0100}',
            '\u{e01ef}',
        ] {
            let name = format!("private{c}name");
            let request = Request {
                reference: &name,
                ..REQUEST
            };
            assert_eq!(
                guard().admit(live, access(), request, 0, |_, _| unreachable!()),
                Err(InvalidReference)
            );
            assert!(!safe_filename(&format!("{name}.txt"), "text/plain"));
        }
        for name in [
            "private@example.invalid.txt",
            "../private.txt",
            "file.txt ",
            "file.txt:stream",
            "x..txt",
            "x.pdf",
            &"x".repeat(256),
        ] {
            let bad = Resolved {
                filename: name,
                ..file()
            };
            let err = guard()
                .admit(live, access(), REQUEST, 0, |_, _| Some(bad))
                .unwrap_err();
            assert_eq!(format!("{err:?}"), "ContentBlocked");
        }
        let mut wrong_mailbox = file();
        wrong_mailbox.attachment.mailbox_id = 9;
        let mut wrong_reference = file();
        wrong_reference.attachment.file_reference = "part_7-r";
        for result in [None, Some(wrong_mailbox), Some(wrong_reference)] {
            assert_eq!(
                guard().admit(live, access(), REQUEST, 0, |_, _| result),
                Err(InvalidReference)
            );
        }
    }

    #[test]
    fn unauthorized_caller_gets_forbidden_before_transient_device_state() {
        let sync = provisioned();
        for state in [None, Some(State::Quarantined), Some(State::Blocked)] {
            let mut g = guard();
            let mut snap = live(&sync);
            snap.device.state = state;
            let bad_access = Access {
                direct_owner: false,
                ..access()
            };
            assert_eq!(
                g.admit(snap, bad_access, REQUEST, 0, |_, _| unreachable!()),
                Err(Forbidden)
            );
        }
    }
}
