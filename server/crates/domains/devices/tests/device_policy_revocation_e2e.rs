//! One enrollment across MDM policy changes, ActiveSync Provision and revocation.

use setjoin_contracts::ids::ActorId;
use setjoin_devices::{
    eas_policykey_guard::{Denial, Invalidation, PolicyKeyGuard},
    exchange_mobile_policy::{Enrollment, WipeLevel},
    mdm_compliance_eval::{
        AuditSnapshot, EnrollmentState, Policy, Posture, QuarantineReason, Revocation, Violations,
    },
    remote_wipe_ledger::Binding,
};
use setjoin_http_wire::{
    eas_policy::{
        DevicePolicy, DeviceState, PinEvidence, ProvisionDoc, Software, Version, VersionRule,
    },
    eas_provision::{
        Error, PartnershipState, PolicyKey, PolicyStatus, Provisioner, Request, Response,
    },
};

const ORIGINAL: Policy<'static> = Policy {
    min_os_version: "17",
    require_device_encryption: true,
    min_passcode_length: 6,
    require_biometric: false,
    grace_period_mins: 0,
    wipe_on_revocation: None,
};
const UPDATED: Policy<'static> = Policy {
    min_passcode_length: 8,
    wipe_on_revocation: Some(WipeLevel::Device),
    ..ORIGINAL
};
const RULE: VersionRule<'static> = VersionRule {
    id: "mobile",
    minimum: Version([17, 0, 0, 0]),
    allowed_versions: None,
};
const SOFTWARE: Software<'static> = Software {
    id: RULE.id,
    version: "17.1",
};

fn binding(generation: u64) -> Binding {
    Binding {
        tenant_id: 7,
        enrollment: Enrollment::new(ActorId::new(11).unwrap(), 23, generation).unwrap(),
    }
}

fn wire_policy(policy: Policy<'_>) -> DevicePolicy<'static> {
    DevicePolicy {
        provision: ProvisionDoc {
            min_pin_length: policy.min_passcode_length.into(),
            allow_simple_pin: false,
            alphanumeric_min_groups: None,
            pin_expiration_days: 90,
            max_failed_attempts: 5,
            require_device_encryption: policy.require_device_encryption,
            max_inactivity_seconds: 300,
        },
        operating_systems: &[RULE],
        applications: &[RULE],
    }
}

fn evidence(length: u8) -> (Posture<'static>, DeviceState<'static>) {
    let posture = Posture {
        os_version: Some(SOFTWARE.version),
        passcode_length: Some(length),
        encryption_enabled: Some(true),
        jailbroken_or_rooted: Some(false),
        biometric_enabled: None,
    };
    let device = DeviceState {
        pin: Some(PinEvidence {
            length: length.into(),
            simple: false,
            alphanumeric: false,
            character_groups: 1,
            age_days: 1,
        }),
        encrypted: posture.encryption_enabled,
        failed_attempts: Some(0),
        inactivity_lock_seconds: Some(60),
        os: SOFTWARE,
        app: SOFTWARE,
    };
    (posture, device)
}

fn exchange(
    wire: &mut Provisioner<'_>,
    request: Request,
    device: &DeviceState<'_>,
) -> Result<Response, Error> {
    let decoded = Request::decode(&request.encode().unwrap()).unwrap();
    assert_eq!(decoded, request);
    let response = wire.handle(decoded, device)?;
    Response::decode(&response.encode().unwrap())
}

fn offer(wire: &mut Provisioner<'_>, device: &DeviceState<'_>, min_pin: u32) -> PolicyKey {
    let Response::PolicyOffer(offer, doc) = exchange(wire, Request::RequestPolicy, device).unwrap()
    else {
        panic!("expected a policy offer");
    };
    assert_eq!(doc.min_pin_length, min_pin);
    assert_eq!(wire.verify(offer, device), Err(Error::InvalidPolicyKey));
    offer
}

fn provision(wire: &mut Provisioner<'_>, device: &DeviceState<'_>, min_pin: u32) -> PolicyKey {
    let offer = offer(wire, device, min_pin);
    let applied = Request::AckPolicy(offer, PolicyStatus::Applied);
    let Response::Provisioned(key) = exchange(wire, applied, device).unwrap() else {
        panic!("expected a final PolicyKey");
    };
    assert_ne!(key, offer);
    assert_eq!(wire.verify(key, device), Ok(()));
    key
}

#[test]
fn tightening_retires_the_old_key_and_in_flight_work_even_during_grace() {
    let live = binding(1);
    let active = EnrollmentState {
        enrollment: live.enrollment,
        revocation: Revocation::Active,
        noncompliant_since: None,
    };
    let (before, phone) = evidence(6);
    assert_eq!(
        ORIGINAL.evaluate(live.enrollment, active, before, 100),
        AuditSnapshot::Compliant
    );
    let mut wire = Provisioner::new(wire_policy(ORIGINAL)).unwrap();
    let mut keys = PolicyKeyGuard::new(live, None).unwrap();
    let old = provision(&mut wire, &phone, 6);
    keys.rotate(live, Response::Provisioned(old), 100, 0)
        .unwrap();
    let work = keys.begin(live, old, 101).unwrap();

    wire.replace_policy(wire_policy(UPDATED)).unwrap();
    keys.invalidate(live, Invalidation::PolicyTightened)
        .unwrap();
    assert_eq!(
        UPDATED.evaluate(live.enrollment, active, before, 102),
        AuditSnapshot::Quarantined(QuarantineReason::Noncompliant(Violations {
            short_passcode: true,
            ..Violations::default()
        }))
    );
    assert_eq!(
        keys.begin(live, old, 102).err(),
        Some(Denial::ProvisionRequired)
    );
    assert_eq!(
        keys.rotate(live, Response::Provisioned(old), 102, 30),
        Err(Denial::StaleKey)
    );

    // Isolate key rejection from the posture failure by fixing the PIN first.
    let (after, compliant) = evidence(8);
    assert_eq!(
        UPDATED.evaluate(live.enrollment, active, after, 103),
        AuditSnapshot::Compliant
    );
    assert_eq!(wire.verify(old, &compliant), Err(Error::InvalidPolicyKey));
    let current = provision(&mut wire, &compliant, 8);
    assert_ne!(current, old);
    keys.rotate(live, Response::Provisioned(current), 103, 30)
        .unwrap();
    assert_eq!(wire.verify(old, &compliant), Err(Error::InvalidPolicyKey));
    assert_eq!(keys.begin(live, old, 104).err(), Some(Denial::StaleKey));
    assert_eq!(keys.finish(live, work, 104), Err(Denial::StaleKey));
    let fresh = keys.begin(live, current, 104).unwrap();
    assert_eq!(keys.finish(live, fresh, 105), Ok(()));
}

#[test]
fn replacement_rejects_an_outstanding_offer_and_checks_posture_on_the_new_ack() {
    let (_, phone) = evidence(6);
    let mut wire = Provisioner::new(wire_policy(ORIGINAL)).unwrap();
    let old = offer(&mut wire, &phone, 6);
    wire.replace_policy(wire_policy(UPDATED)).unwrap();
    let new = offer(&mut wire, &phone, 8);
    assert_ne!(new, old);
    let ack = |key| Request::AckPolicy(key, PolicyStatus::Applied);
    assert_eq!(
        exchange(&mut wire, ack(old), &phone),
        Err(Error::InvalidPolicyKey)
    );
    assert_eq!(wire.partnership_state(), PartnershipState::ProvisionPending);
    assert_eq!(exchange(&mut wire, ack(new), &phone), Err(Error::Denied));
    assert_eq!(wire.partnership_state(), PartnershipState::Quarantined);
}

#[test]
fn revocation_closes_admission_and_only_the_matching_enrollment_gets_a_device_wipe() {
    let live = binding(2);
    let (posture, phone) = evidence(8);
    let mut wire = Provisioner::new(wire_policy(UPDATED)).unwrap();
    let key = provision(&mut wire, &phone, 8);
    let mut keys = PolicyKeyGuard::new(live, None).unwrap();
    keys.rotate(live, Response::Provisioned(key), 200, 0)
        .unwrap();
    let work = keys.begin(live, key, 201).unwrap();
    let revoked = EnrollmentState {
        enrollment: live.enrollment,
        revocation: Revocation::Revoked,
        noncompliant_since: None,
    };
    assert_eq!(
        UPDATED.evaluate(binding(1).enrollment, revoked, posture, 202),
        AuditSnapshot::Quarantined(QuarantineReason::EnrollmentMismatch)
    );
    assert_eq!(
        ORIGINAL.evaluate(live.enrollment, revoked, posture, 202),
        AuditSnapshot::Revoked { wipe: None }
    );
    assert_eq!(
        UPDATED.evaluate(live.enrollment, revoked, posture, 202),
        AuditSnapshot::Revoked {
            wipe: Some(WipeLevel::Device)
        }
    );
    keys.invalidate(live, Invalidation::Revoked).unwrap();
    assert_eq!(keys.finish(live, work, 202), Err(Denial::Closed));
    assert_eq!(keys.begin(live, key, 202).err(), Some(Denial::Closed));

    wire.request_wipe();
    assert_eq!(wire.verify(key, &phone), Err(Error::WipePending));
    assert_eq!(
        wire.replace_policy(wire_policy(ORIGINAL)),
        Err(Error::WipePending)
    );
    assert_eq!(
        exchange(&mut wire, Request::RequestPolicy, &phone),
        Ok(Response::RemoteWipe)
    );
    assert_eq!(wire.complete_wipe(), Err(Error::InvalidTransition));
    let ack = Request::AckRemoteWipe { success: true };
    assert_eq!(exchange(&mut wire, ack, &phone), Ok(Response::WipeAcked));
    assert_eq!(wire.partnership_state(), PartnershipState::WipeAcknowledged);
    assert_eq!(wire.verify(key, &phone), Err(Error::WipeAcked));
    wire.complete_wipe().unwrap();
    assert_eq!(wire.partnership_state(), PartnershipState::Wiped);
    assert_eq!(wire.verify(key, &phone), Err(Error::WipeAcked));
    assert_eq!(
        wire.replace_policy(wire_policy(UPDATED)),
        Err(Error::WipeAcked)
    );
    assert_eq!(
        keys.rotate(live, Response::Provisioned(key), 203, 0),
        Err(Denial::Closed)
    );
}
