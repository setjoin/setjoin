#![forbid(unsafe_code)]

use bytes::Bytes;
use http_body_util::{BodyExt, Full};
use hyper::{Request, Response, StatusCode};
use setjoin_contracts::ids::Generation;
use setjoin_http_adapters::{
    eas_air_filter_adapter::Snapshot,
    eas_command_adapter as command,
    eas_dispatch::{
        Binding, Credentials, Device, EasDispatchService, Mailbox, Reader, Session, VersionFloor,
    },
    eas_handler::MailboxCommand,
    eas_oof_settings_adapter as settings,
};
use setjoin_http_wire::{
    eas_activesync_air_filter::{Cursor, SyncOptions},
    eas_attachment_fetch::Attachment,
    eas_meeting_response::Source,
    eas_oof_and_settings::Operation,
    eas_policy::{
        DevicePolicy, DeviceState, Disposition, PinEvidence, ProvisionDoc, Reason, Software,
        SoftwareKind, Version, VersionRule,
    },
    eas_provision::{PolicyKey, PolicyStatus, Request as Provision, Response as Reply, State},
    eas_smart_reply_mime::{ComposedMail, Owner, SourceMessage},
    eas_sync::SyncKey,
    eas_wbxml_vectors::ProtocolVersion,
    response::Body,
    wbxml::Node,
};

const GRANT: Binding<'static> = Binding {
    owner: Owner {
        tenant_id: 1,
        user_id: 2,
        mailbox_id: 3,
    },
    device_id: "Phone7",
    enrollment_generation: Generation(1),
    revocation_generation: Generation(1),
};
const POLICY: DevicePolicy<'static> = DevicePolicy {
    provision: ProvisionDoc {
        min_pin_length: 6,
        allow_simple_pin: false,
        alphanumeric_min_groups: None,
        pin_expiration_days: 90,
        max_failed_attempts: 5,
        require_device_encryption: true,
        max_inactivity_seconds: 300,
    },
    operating_systems: &[VersionRule {
        id: "mobile",
        minimum: Version([14, 2, 0, 0]),
        allowed_versions: None,
    }],
    applications: &[VersionRule {
        id: "mail",
        minimum: Version([1, 0, 0, 0]),
        allowed_versions: None,
    }],
};
const PIN: PinEvidence = PinEvidence {
    length: 6,
    simple: false,
    alphanumeric: false,
    character_groups: 1,
    age_days: 1,
};
const COMPLIANT: DeviceState<'static> = DeviceState {
    pin: Some(PIN),
    failed_attempts: Some(0),
    encrypted: Some(true),
    inactivity_lock_seconds: Some(60),
    os: Software {
        id: "mobile",
        version: "14.2",
    },
    app: Software {
        id: "mail",
        version: "1",
    },
};
const PATH: &str = "/Microsoft-Server-ActiveSync";
const WBXML: &str = "application/vnd.ms-sync.wbxml";
const PING: &[u8] = b"\x03\x01\x6a\0\0\x0d\x45\x48\x0360\0\x01\x01";
const SYNC: &[u8] = b"\x03\x01\x6a\0\x45\x5c\x4f\x4b\x030\0\x01\x52\x03in\0\x01\x01\x01\x01";

// Provisioning and policy failures must complete before any mailbox access.
struct NoAccess;

impl Mailbox for NoAccess {
    fn command(&self, _: command::Command<'_>) -> Option<command::Reply<'_>> {
        panic!("unexpected mailbox command")
    }
    fn read(&self, _: MailboxCommand<'_>) -> Option<Vec<Node<'_>>> {
        panic!("unexpected mailbox read")
    }
    fn snapshot(&self, _: SyncOptions) -> Option<Snapshot<'_>> {
        panic!("unexpected Sync snapshot")
    }
    fn publish(&self, _: SyncKey, _: Option<Cursor<'_>>) -> bool {
        panic!("unexpected Sync publication")
    }
    fn attachment(&self, _: i64, _: &str) -> Option<(Attachment<'_>, Reader<'_>)> {
        panic!("unexpected attachment")
    }
    fn settings(
        &self,
        _: Operation<'_>,
        _: &mut settings::Session<'_, '_>,
    ) -> Option<settings::Reply<'_>> {
        panic!("unexpected settings")
    }
    fn source(&self, _: Owner, _: Source<'_>) -> Option<SourceMessage<'_>> {
        panic!("unexpected source lookup")
    }
    fn submit(&self, _: Owner, _: ComposedMail<'_>) -> bool {
        panic!("unexpected submission")
    }
}

struct Phone {
    device: Device<'static>,
    evidence: DeviceState<'static>,
    floor: VersionFloor,
    key: PolicyKey,
}

impl Phone {
    fn new() -> Self {
        Self {
            device: Device::new(GRANT, POLICY).expect("valid device policy"),
            evidence: COMPLIANT,
            floor: VersionFloor::Modern(ProtocolVersion::V16_0),
            key: PolicyKey(0),
        }
    }

    async fn dispatch(&mut self, request: Request<Full<Bytes>>) -> Response<Body> {
        let session = Session {
            device: &mut self.device,
            live_binding: Some(GRANT),
            evidence: self.evidence,
            minimum_version: self.floor,
            sender: "user@example.org",
            send_grant: None,
            folder_key: SyncKey(0),
            folders: &[],
            gal_scope: None,
            collections: &["in"],
            sync_collection: "in",
            sync_key: SyncKey(0),
            max_transfer_bytes: 1024,
            mailbox: &NoAccess,
        };
        EasDispatchService { enabled: true }
            .handle(
                request,
                |credentials| {
                    matches!(credentials, Credentials::Bearer("enrollment")).then_some(GRANT)
                },
                Some(session),
            )
            .await
    }

    async fn post(
        &mut self,
        command: &str,
        version: &str,
        body: impl Into<Bytes>,
    ) -> Response<Body> {
        let request = Request::post(format!("{PATH}?DeviceId={}&Cmd={command}", GRANT.device_id))
            .header("authorization", "Bearer enrollment")
            .header("ms-asprotocolversion", version)
            .header("x-ms-policykey", self.key.0)
            .header("content-type", WBXML)
            .body(Full::new(body.into()))
            .expect("POST");
        self.dispatch(request).await
    }

    async fn provision(&mut self, action: Provision) -> Reply {
        let response = self
            .post(
                "Provision",
                "16.1",
                action.encode().expect("Provision body"),
            )
            .await;
        decode(response).await
    }

    async fn activate(&mut self) {
        let Reply::PolicyOffer(offer, doc) = self.provision(Provision::RequestPolicy).await else {
            panic!("expected policy offer")
        };
        assert_eq!(doc, POLICY.provision);
        assert_eq!(self.device.provisioner.state(), State::TempPolicyKey);
        let Reply::Provisioned(key) = self
            .provision(Provision::AckPolicy(offer, PolicyStatus::Applied))
            .await
        else {
            panic!("expected permanent policy key")
        };
        assert_ne!(key, offer);
        assert_ne!(key, PolicyKey(0));
        self.key = key;
        assert_eq!(self.device.provisioner.state(), State::Active);
    }
}

async fn decode(response: Response<Body>) -> Reply {
    assert_eq!(response.status(), StatusCode::OK);
    assert_eq!(response.headers()["content-type"], WBXML);
    let body = response
        .into_body()
        .collect()
        .await
        .expect("response body")
        .to_bytes();
    Reply::decode(&body).expect("Provision response")
}

#[tokio::test]
async fn only_successful_wipe_ack_ends_pending_state_and_access_stays_revoked() {
    let mut phone = Phone::new();
    phone.activate().await;
    phone.device.provisioner.request_wipe();
    assert_eq!(
        phone.provision(Provision::RequestPolicy).await,
        Reply::RemoteWipe
    );
    assert_eq!(
        phone
            .provision(Provision::AckRemoteWipe { success: false })
            .await,
        Reply::RemoteWipe
    );
    assert_eq!(phone.device.provisioner.state(), State::WipePending);
    assert_eq!(
        phone
            .provision(Provision::AckRemoteWipe { success: true })
            .await,
        Reply::WipeAcked
    );
    assert_eq!(phone.device.provisioner.state(), State::WipeAcked);
    let request = Provision::RequestPolicy.encode().expect("policy request");
    for (cmd, body) in [
        ("Provision", request.as_slice()),
        ("Ping", PING),
        ("Sync", SYNC),
    ] {
        assert_eq!(
            phone.post(cmd, "16.1", body.to_vec()).await.status(),
            StatusCode::FORBIDDEN,
            "{cmd}"
        );
    }
    assert_eq!(phone.device.provisioner.state(), State::WipeAcked);
}

#[tokio::test]
async fn failed_attempt_limit_blocks_ping_and_replaces_sync_with_wipe() {
    let mut phone = Phone::new();
    phone.activate().await;
    phone.evidence.failed_attempts = Some(POLICY.provision.max_failed_attempts);
    assert_eq!(
        phone.post("Ping", "16.1", PING).await.status(),
        StatusCode::FORBIDDEN
    );
    assert_eq!(phone.device.provisioner.state(), State::WipePending);
    phone.evidence = COMPLIANT;
    assert_eq!(
        phone.post("Ping", "16.1", PING).await.status(),
        StatusCode::FORBIDDEN
    );
    assert_eq!(
        phone.post("Sync", "16.1", SYNC).await.status(),
        StatusCode::FORBIDDEN
    );
    assert_eq!(
        phone.provision(Provision::RequestPolicy).await,
        Reply::RemoteWipe
    );
    assert_eq!(phone.device.provisioner.state(), State::WipePending);
}

#[tokio::test]
async fn discovery_and_provision_enforce_the_modern_floor_except_for_legacy_attachments() {
    for (floor, versions, below, minimum) in [
        (
            VersionFloor::Modern(ProtocolVersion::V16_0),
            "16.0,16.1",
            "14.1",
            "16.0",
        ),
        (
            VersionFloor::Modern(ProtocolVersion::V16_1),
            "16.1",
            "16.0",
            "16.1",
        ),
        (
            VersionFloor::LegacyAttachment,
            "2.5,14.0,14.1,16.0,16.1",
            "2.5",
            "14.0",
        ),
    ] {
        let mut phone = Phone::new();
        phone.floor = floor;
        let options = Request::builder()
            .method("OPTIONS")
            .uri(PATH)
            .header("authorization", "Bearer enrollment")
            .body(Full::new(Bytes::new()))
            .expect("OPTIONS");
        let response = phone.dispatch(options).await;
        assert_eq!(response.status(), StatusCode::OK);
        assert_eq!(response.headers()["ms-asprotocolversions"], versions);
        let commands = response.headers()["ms-asprotocolcommands"]
            .to_str()
            .expect("commands");
        assert_eq!(
            commands.split(',').any(|cmd| cmd == "GetAttachment"),
            floor == VersionFloor::LegacyAttachment
        );
        let body = Provision::RequestPolicy.encode().expect("policy request");
        assert_eq!(
            phone.post("Provision", below, body.clone()).await.status(),
            StatusCode::BAD_REQUEST
        );
        assert_eq!(phone.device.provisioner.state(), State::Initial);
        assert!(matches!(
            decode(phone.post("Provision", minimum, body).await).await,
            Reply::PolicyOffer(_, _)
        ));
    }
}

#[tokio::test]
async fn active_key_cannot_override_pin_encryption_or_os_policy() {
    assert_eq!(POLICY.evaluate(&COMPLIANT).disposition, Disposition::Allow);
    for (evidence, disposition, reason) in [
        (
            DeviceState {
                pin: Some(PinEvidence { length: 5, ..PIN }),
                ..COMPLIANT
            },
            Disposition::Quarantine,
            Reason::PinTooShort,
        ),
        (
            DeviceState {
                pin: Some(PinEvidence {
                    simple: true,
                    ..PIN
                }),
                ..COMPLIANT
            },
            Disposition::Quarantine,
            Reason::SimplePin,
        ),
        (
            DeviceState {
                encrypted: Some(false),
                ..COMPLIANT
            },
            Disposition::Block,
            Reason::EncryptionRequired,
        ),
        (
            DeviceState {
                encrypted: None,
                ..COMPLIANT
            },
            Disposition::Block,
            Reason::EncryptionUnknown,
        ),
        (
            DeviceState {
                os: Software {
                    version: "14.1.99",
                    ..COMPLIANT.os
                },
                ..COMPLIANT
            },
            Disposition::Block,
            Reason::BelowVersionFloor(SoftwareKind::Os),
        ),
    ] {
        let decision = POLICY.evaluate(&evidence);
        assert_eq!(decision.disposition, disposition);
        assert_eq!(decision.reasons, [reason]);
        let mut phone = Phone::new();
        phone.activate().await;
        phone.evidence = evidence;
        assert_eq!(
            phone.post("Ping", "16.1", PING).await.status(),
            StatusCode::FORBIDDEN,
            "{reason:?}"
        );
        assert_eq!(
            phone.device.provisioner.state(),
            State::Denied,
            "{reason:?}"
        );
        phone.evidence = COMPLIANT;
        assert_eq!(
            phone.post("Sync", "16.1", SYNC).await.status(),
            StatusCode::FORBIDDEN
        );
    }
}
