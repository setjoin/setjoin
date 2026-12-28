//! Exercise WBXML Provision exchanges and command admission on the same partnership.

use setjoin_http_wire::eas_folder_sync::{Error as FolderError, Folder, MAX_FOLDERS};
use setjoin_http_wire::eas_meeting_response::{MailCommand, MailEnvelope};
use setjoin_http_wire::eas_policy::{
    DevicePolicy, DeviceState, Partnership, PinEvidence, ProvisionDoc, Software, Version,
    VersionRule,
};
use setjoin_http_wire::eas_provision::{
    parse_policy_key, Error as ProvisionError, PartnershipState, PolicyKey, PolicyStatus, Request,
    Response, MAX_PROVISION_BYTES,
};
use setjoin_http_wire::eas_search::GalScope;
use setjoin_http_wire::eas_session_engine::{Access, Error, Phase, Session};
use setjoin_http_wire::eas_sync::{
    Error as SyncError, ItemOperation, SyncKey, MAX_ITEM_OPERATIONS, MAX_WINDOW_SIZE,
};
use setjoin_http_wire::wbxml;

const PHONE: Partnership<'static> = Partnership {
    tenant_id: 1,
    mailbox_id: 2,
    device_id: "phone",
};
const OS: VersionRule<'static> = VersionRule {
    id: "mobile",
    minimum: Version([1, 0, 0, 0]),
    allowed_versions: None,
};
const POLICY: DevicePolicy<'static> = DevicePolicy {
    provision: ProvisionDoc {
        min_pin_length: 6,
        allow_simple_pin: false,
        alphanumeric_min_groups: Some(2),
        pin_expiration_days: 90,
        max_failed_attempts: 8,
        require_device_encryption: true,
        max_inactivity_seconds: 300,
    },
    operating_systems: &[OS],
    applications: &[VersionRule { id: "mail", ..OS }],
};
const DEVICE: DeviceState<'static> = DeviceState {
    pin: Some(PinEvidence {
        length: 8,
        simple: false,
        alphanumeric: true,
        character_groups: 3,
        age_days: 1,
    }),
    failed_attempts: Some(POLICY.provision.max_failed_attempts - 1),
    encrypted: Some(true),
    inactivity_lock_seconds: Some(60),
    os: Software {
        id: "mobile",
        version: "1",
    },
    app: Software {
        id: "mail",
        version: "2",
    },
};
const ACCESS: Access<'static> = Access {
    partnership: PHONE,
    policy_version: 1,
    evidence: &DEVICE,
    key: None,
};
const INBOX: Folder<'static> = Folder {
    server_id: "inbox",
    parent_id: "0",
    display_name: "Inbox",
    folder_type: 2,
};
const FETCH: ItemOperation<'static> = ItemOperation::Fetch {
    collection_id: INBOX.server_id,
    server_id: "item",
};
const MAIL: MailEnvelope<'static> = MailEnvelope {
    command: MailCommand::SendMail,
    client_id: "send-1",
    save_in_sent_items: true,
    replace_mime: false,
    source: None,
    mime: b"To: user@example.org\r\n\r\nHello",
};
const ZERO: SyncKey = SyncKey(0);
const BAD_ACK: Error = Error::Provision(ProvisionError::InvalidPolicyKey);
const WIPE_ACK: Request = Request::AckRemoteWipe { success: true };

fn exchange(
    session: &mut Session<'_>,
    access: Access<'_>,
    request: Request,
) -> Result<Response, Error> {
    let decoded = Request::decode(&request.encode().unwrap()).unwrap();
    assert_eq!(decoded, request);
    let response = session.provision(decoded, access)?;
    let reply = Response::decode(&response.encode().unwrap()).unwrap();
    assert_eq!(reply, response);
    Ok(reply)
}

fn offer(session: &mut Session<'_>, access: Access<'_>) -> PolicyKey {
    let Response::PolicyOffer(key, doc) =
        exchange(session, access, Request::RequestPolicy).unwrap()
    else {
        panic!("expected a policy offer");
    };
    assert_eq!(doc, POLICY.provision);
    assert_ne!(key, PolicyKey(0));
    assert_eq!(session.state(), PartnershipState::ProvisionPending);
    assert_eq!(session.phase(), Phase::AwaitingPolicyAck);
    key
}

fn applied(key: PolicyKey) -> Request {
    Request::AckPolicy(key, PolicyStatus::Applied)
}

fn activate<'a>(session: &mut Session<'_>, access: Access<'a>, temporary: PolicyKey) -> Access<'a> {
    let Response::Provisioned(key) = exchange(session, access, applied(temporary)).unwrap() else {
        panic!("expected a final policy key");
    };
    assert_ne!(key, temporary);
    assert_eq!(session.state(), PartnershipState::Active);
    assert_eq!(session.phase(), Phase::FolderSyncRequired);
    let header = parse_policy_key(&key.0.to_string()).unwrap();
    assert_eq!(header, key);
    Access {
        key: Some(header),
        ..access
    }
}

fn ready() -> (Session<'static>, Access<'static>, SyncKey) {
    let mut session = Session::new(PHONE, 1, POLICY).unwrap();
    let temporary = offer(&mut session, ACCESS);
    let active = activate(&mut session, ACCESS, temporary);
    let (hierarchy, _) = session.folder_sync(active, ZERO, &[INBOX]).unwrap();
    assert_eq!(session.phase(), Phase::Ready);
    (session, active, hierarchy)
}

#[test]
fn policy_ack_uses_the_body_and_final_keys_are_mailbox_specific() {
    let other = Access {
        partnership: Partnership {
            mailbox_id: 3,
            ..PHONE
        },
        ..ACCESS
    };
    let mut a = Session::new(PHONE, 1, POLICY).unwrap();
    let mut b = Session::new(other.partnership, 1, POLICY).unwrap();
    assert_eq!(a.phase(), Phase::Initial);
    let missing = a.folder_sync(ACCESS, ZERO, &[INBOX]).unwrap_err();
    assert_eq!(missing, Error::NeedsProvision);
    assert_eq!(missing.http_status(), Some(449));

    let first = offer(&mut a, ACCESS);
    let second = offer(&mut b, other);
    assert_ne!(first, second);
    let pending = Access {
        key: Some(first),
        ..ACCESS
    };
    assert_eq!(a.send_mail(pending, MAIL), Err(missing));
    assert_eq!(exchange(&mut a, pending, applied(second)), Err(BAD_ACK));
    assert_eq!(offer(&mut a, ACCESS), first);
    let active = activate(&mut a, ACCESS, first);
    let peer = activate(&mut b, other, second);
    assert_ne!(active.key, peer.key);
    assert_eq!(exchange(&mut a, ACCESS, applied(first)), Err(BAD_ACK));

    for key in [None, Some(PolicyKey(0)), Some(first), peer.key] {
        assert_eq!(
            a.folder_sync(Access { key, ..active }, ZERO, &[INBOX]),
            Err(missing)
        );
    }
    assert_eq!(
        a.sync(active, "inbox", ZERO, 1),
        Err(Error::FolderSyncRequired)
    );
    a.folder_sync(active, ZERO, &[INBOX]).unwrap();
    assert_eq!(a.item_operations(active, &[FETCH]), Ok(()));
    assert_eq!(b.send_mail(peer, MAIL).unwrap().as_str(), MAIL.client_id);
}

#[test]
fn replacement_revokes_both_active_keys_and_unfinished_offers() {
    let (mut session, active, hierarchy) = ready();
    let cursor = session.sync(active, "inbox", ZERO, 1).unwrap().sync_key;
    session.replace_policy(2, POLICY).unwrap();
    let second = Access {
        policy_version: 2,
        ..ACCESS
    };
    let revoked = offer(&mut session, second);
    assert_eq!(
        session.replace_policy(2, POLICY),
        Err(Error::InvalidPolicyVersion)
    );
    assert_eq!(offer(&mut session, second), revoked);
    session.replace_policy(3, POLICY).unwrap();
    assert_eq!(session.state(), PartnershipState::Unprovisioned);
    let third = Access {
        policy_version: 3,
        ..ACCESS
    };
    let fresh = offer(&mut session, third);
    assert_ne!(fresh, revoked);
    assert_eq!(
        exchange(&mut session, third, applied(revoked)),
        Err(BAD_ACK)
    );
    assert_eq!(
        exchange(&mut session, second, applied(fresh)),
        Err(Error::NeedsProvision)
    );
    let renewed = activate(&mut session, third, fresh);
    for key in [active.key, Some(revoked), Some(fresh)] {
        assert_eq!(
            session.send_mail(Access { key, ..renewed }, MAIL),
            Err(Error::NeedsProvision)
        );
    }
    assert_eq!(
        session.folder_sync(renewed, hierarchy, &[INBOX]),
        Err(Error::Folder(FolderError::InvalidSyncKey))
    );
    let (next, _) = session.folder_sync(renewed, ZERO, &[INBOX]).unwrap();
    assert!(next.0 > cursor.0);
    assert_eq!(
        session.sync(renewed, "inbox", cursor, 1),
        Err(Error::Sync(SyncError::InvalidSyncKey))
    );
    session.sync(renewed, "inbox", ZERO, 1).unwrap();
}

#[test]
fn rejected_policy_ack_cannot_be_retried_until_trusted_replacement() {
    let missing_pin = DeviceState {
        pin: None,
        ..DEVICE
    };
    for (status, evidence, state) in [
        (
            PolicyStatus::Applied,
            &missing_pin,
            PartnershipState::Quarantined,
        ),
        (
            PolicyStatus::PartiallyApplied,
            &DEVICE,
            PartnershipState::Blocked,
        ),
        (PolicyStatus::NotApplied, &DEVICE, PartnershipState::Blocked),
        (
            PolicyStatus::ExternallyManaged,
            &DEVICE,
            PartnershipState::Blocked,
        ),
    ] {
        let mut session = Session::new(PHONE, 1, POLICY).unwrap();
        let key = offer(&mut session, ACCESS);
        let denied = Error::Provision(ProvisionError::Denied);
        let ack = Request::AckPolicy(key, status);
        assert_eq!(
            exchange(&mut session, Access { evidence, ..ACCESS }, ack),
            Err(denied)
        );
        assert_eq!(session.state(), state);
        assert_eq!(session.phase(), Phase::Denied);
        assert_eq!(exchange(&mut session, ACCESS, applied(key)), Err(denied));
        session.replace_policy(2, POLICY).unwrap();
        let current = Access {
            policy_version: 2,
            ..ACCESS
        };
        let fresh = offer(&mut session, current);
        assert_ne!(fresh, key);
        let active = activate(&mut session, current, fresh);
        assert_eq!(
            session.send_mail(active, MAIL).unwrap().as_str(),
            MAIL.client_id
        );
    }
}

fn assert_wipe_enforced(session: &mut Session<'_>, active: Access<'_>, reason: ProvisionError) {
    let error = Error::Provision(reason);
    assert_eq!(session.folder_sync(active, ZERO, &[INBOX]), Err(error));
    assert_eq!(session.sync(active, "inbox", ZERO, 1), Err(error));
    assert_eq!(session.item_operations(active, &[FETCH]), Err(error));
    assert_eq!(session.send_mail(active, MAIL), Err(error));
    let scope = GalScope {
        tenant_id: PHONE.tenant_id,
        abp_id: 1,
    };
    assert_eq!(
        session.search_gal(active, scope, &[], |_, _| panic!("lookup during wipe")),
        Err(error)
    );
    assert_eq!(session.replace_policy(3, POLICY), Err(error));
}

#[test]
fn administrative_wipe_interrupts_renewal_and_requires_a_bound_receipt_then_confirmation() {
    let (mut session, active, _) = ready();
    session.replace_policy(2, POLICY).unwrap();
    let current = Access {
        policy_version: 2,
        ..ACCESS
    };
    let temporary = offer(&mut session, current);
    session.request_wipe().unwrap();
    assert_eq!(session.phase(), Phase::WipePending);
    assert_wipe_enforced(&mut session, active, ProvisionError::WipePending);

    // The first success arrives before the device has received the directive.
    for request in [
        WIPE_ACK,
        Request::AckRemoteWipe { success: false },
        applied(temporary),
    ] {
        assert_eq!(
            exchange(&mut session, current, request),
            Ok(Response::RemoteWipe)
        );
        assert_eq!(session.state(), PartnershipState::WipePending);
    }
    let foreign = Access {
        partnership: Partnership {
            device_id: "tablet",
            ..PHONE
        },
        ..current
    };
    assert_eq!(
        exchange(&mut session, foreign, WIPE_ACK),
        Err(Error::NeedsProvision)
    );
    assert_eq!(
        session.complete_wipe(),
        Err(Error::Sync(SyncError::InvalidWipeTransition))
    );

    // Version drift cannot suppress a keyless receipt from the original device.
    assert_eq!(
        exchange(&mut session, ACCESS, WIPE_ACK),
        Ok(Response::WipeAcked)
    );
    assert_eq!(session.state(), PartnershipState::WipeAcknowledged);
    assert_eq!(session.phase(), Phase::WipeAcked);
    assert_wipe_enforced(&mut session, active, ProvisionError::WipeAcked);
    session.complete_wipe().unwrap();
    assert_eq!(session.state(), PartnershipState::Wiped);
    assert_eq!(session.phase(), Phase::Wiped);
    assert_wipe_enforced(&mut session, active, ProvisionError::WipeAcked);
    assert_eq!(
        exchange(&mut session, current, Request::RequestPolicy),
        Err(Error::Provision(ProvisionError::WipeAcked))
    );
    assert_eq!(
        session.request_wipe(),
        Err(Error::Provision(ProvisionError::InvalidTransition))
    );
}

#[test]
fn only_bound_retry_evidence_can_trigger_a_wipe_without_a_header() {
    let (mut session, active, _) = ready();
    let locked = DeviceState {
        failed_attempts: Some(POLICY.provision.max_failed_attempts),
        encrypted: Some(false),
        ..DEVICE
    };
    let local = Access {
        evidence: &locked,
        ..ACCESS
    };
    let foreign = Access {
        partnership: Partnership {
            tenant_id: 9,
            ..PHONE
        },
        ..local
    };
    assert_eq!(
        session.sync(foreign, "inbox", ZERO, 1),
        Err(Error::NeedsProvision)
    );
    assert_eq!(session.phase(), Phase::Ready);
    let cursor = session.sync(active, "inbox", ZERO, 1).unwrap().sync_key;
    assert_eq!(
        session.sync(local, "inbox", cursor, 1),
        Err(Error::Provision(ProvisionError::WipePending))
    );
    assert_eq!(session.state(), PartnershipState::WipePending);
    assert_wipe_enforced(&mut session, active, ProvisionError::WipePending);
    assert_eq!(
        exchange(&mut session, ACCESS, Request::RequestPolicy),
        Ok(Response::RemoteWipe)
    );
}

#[test]
fn provision_size_limit_includes_the_wbxml_string_table() {
    let mut session = Session::new(PHONE, 1, POLICY).unwrap();
    let key = offer(&mut session, ACCESS);
    let ack = applied(key).encode().unwrap();
    let mut doc = wbxml::decode(&ack).unwrap();
    // The padded table needs one more length byte than the empty table.
    let table = "\0".repeat(MAX_PROVISION_BYTES - ack.len());
    doc.string_table = &table;
    let oversized = wbxml::encode(&doc).unwrap();
    assert_eq!(oversized.len(), MAX_PROVISION_BYTES + 1);
    assert_eq!(Request::decode(&oversized), Err(ProvisionError::TooLarge));
    doc.string_table = &table[1..];
    let exact = wbxml::encode(&doc).unwrap();
    assert_eq!(exact.len(), MAX_PROVISION_BYTES);
    let request = Request::decode(&exact).unwrap();
    assert_eq!(request, applied(key));
    assert!(matches!(
        session.provision(request, ACCESS),
        Ok(Response::Provisioned(_))
    ));
    assert_eq!(session.phase(), Phase::FolderSyncRequired);
}

#[test]
fn enrollment_accepts_the_longest_device_id_and_never_wraps_the_policy_version() {
    let id = "a".repeat(128);
    let oversized = format!("{id}b");
    let invalid = Partnership {
        device_id: &oversized,
        ..PHONE
    };
    assert!(matches!(
        Session::new(invalid, 1, POLICY),
        Err(Error::InvalidPartnership)
    ));
    let phone = Partnership {
        device_id: &id,
        ..PHONE
    };
    assert!(matches!(
        Session::new(phone, 0, POLICY),
        Err(Error::InvalidPolicyVersion)
    ));
    let mut session = Session::new(phone, u64::MAX, POLICY).unwrap();
    let access = Access {
        partnership: phone,
        policy_version: u64::MAX,
        ..ACCESS
    };
    let temporary = offer(&mut session, access);
    for version in [0, 1, u64::MAX] {
        assert_eq!(
            session.replace_policy(version, POLICY),
            Err(Error::InvalidPolicyVersion)
        );
    }
    let active = activate(&mut session, access, temporary);
    session.folder_sync(active, ZERO, &[INBOX]).unwrap();
    assert_eq!(session.phase(), Phase::Ready);
}

#[test]
fn session_bounds_preserve_cursors_and_cap_positive_windows() {
    let (mut session, active, hierarchy) = ready();
    let first = session.sync(active, "inbox", ZERO, 1).unwrap();
    assert_eq!(first.window_size, 1);
    let oversized = vec![INBOX; MAX_FOLDERS + 1];
    assert_eq!(
        session.folder_sync(active, hierarchy, &oversized),
        Err(Error::Folder(FolderError::TooManyFolders))
    );
    assert_eq!(
        session.sync(active, "inbox", first.sync_key, 0),
        Err(Error::Sync(SyncError::InvalidWindowSize))
    );
    let invalid = Error::Sync(SyncError::InvalidItemOperations);
    assert_eq!(session.item_operations(active, &[]), Err(invalid));
    assert_eq!(
        session.item_operations(active, &[FETCH; MAX_ITEM_OPERATIONS + 1]),
        Err(invalid)
    );
    assert_eq!(
        session.item_operations(active, &[FETCH; MAX_ITEM_OPERATIONS]),
        Ok(())
    );

    let mut cursor = first.sync_key;
    for size in [MAX_WINDOW_SIZE, MAX_WINDOW_SIZE + 1, u32::MAX] {
        let next = session.sync(active, "inbox", cursor, size).unwrap();
        assert_eq!(next.window_size, MAX_WINDOW_SIZE);
        assert_eq!(next.sync_key.0, cursor.0 + 1);
        cursor = next.sync_key;
    }
    let (next, _) = session.folder_sync(active, hierarchy, &[INBOX]).unwrap();
    assert_eq!(next.0, cursor.0 + 1);
}
