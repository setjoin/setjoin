//! T05 (#14) Outlook for Mac preflight with synthetic EWS and shared cache inputs.
//! A hierarchy checkpoint proves neither local cache reuse nor a Mac client result.

#[path = "exchange_t05_mac_evidence.rs"]
mod mac_evidence;

use setjoin_contracts::ids::{ActorId, MailboxId, MessageId};
use setjoin_http_wire::ews_dispatch::{dispatch, Error, Operation, Request, Response};
use setjoin_http_wire::ews_soap::validate_response;
use setjoin_http_wire::ews_sync_hierarchy::{self as hierarchy, Change, Folder, FolderShape};
use setjoin_mailboxes::exchange_claim::{
    Assessment, Claim, Decision, Evidence, InvalidClaim, Mapping,
};
use setjoin_mailboxes::shared_offline::{
    Denial, Event, Guard, OfflineGrant, Part, PendingActions, Scope, Snapshot,
};
use std::{num::NonZeroU64, time::UNIX_EPOCH};

const MAILBOX: i64 = 14;
const INBOX: Folder<'static> = Folder {
    id: "inbox",
    change_key: Some("v1"),
    parent_id: None,
    folder_class: "IPF.Note",
    display_name: "Inbox",
    total_count: 1,
    child_folder_count: 0,
    unread_count: 1,
};

fn sync_request(state: Option<&str>) -> String {
    let field = state
        .map(|value| format!("<m:SyncState>{value}</m:SyncState>"))
        .unwrap_or_default();
    format!(
        "<s:Envelope xmlns:s='http://schemas.xmlsoap.org/soap/envelope/' \
         xmlns:m='http://schemas.microsoft.com/exchange/services/2006/messages' \
         xmlns:t='http://schemas.microsoft.com/exchange/services/2006/types'>\
         <s:Body><m:SyncFolderHierarchy>\
         <m:FolderShape><t:BaseShape>IdOnly</t:BaseShape></m:FolderShape>\
         {field}</m:SyncFolderHierarchy></s:Body></s:Envelope>"
    )
}

fn checkpoint(page: &str) -> &str {
    validate_response(page.as_bytes(), Operation::SyncFolderHierarchy).unwrap();
    assert!(page.contains("<m:ResponseCode>NoError</m:ResponseCode>"));
    assert!(page.contains("<m:IncludesLastFolderInRange>true</m:IncludesLastFolderInRange>"));
    let (_, tail) = page.split_once("<m:SyncState>").unwrap();
    tail.split_once("</m:SyncState>").unwrap().0
}

fn expected_sync(sync_state: Option<u64>) -> Request<'static> {
    Request::Hierarchy(hierarchy::Request::SyncFolderHierarchy {
        shape: FolderShape::default(),
        sync_folder_id: None,
        sync_state,
    })
}

#[test]
fn reopen_resumes_the_saved_hierarchy_and_an_idle_poll_keeps_the_new_checkpoint() {
    let initial = sync_request(None);
    let first = dispatch(initial.as_bytes(), MAILBOX, &[0; 32]).unwrap();
    assert_eq!(first.request(), &expected_sync(None));
    let baseline = first
        .encode_response(Response::SyncFolderHierarchy {
            changes: &[Change::Create(INBOX)],
            cursor: 41,
            includes_last: true,
        })
        .unwrap();
    assert!(baseline.contains(r#"<t:Create><t:Folder><t:FolderId Id="inbox" ChangeKey="v1"/>"#));

    let resume = sync_request(Some(checkpoint(&baseline)));
    let reopened = dispatch(resume.as_bytes(), MAILBOX, &[0; 32]).unwrap();
    assert_eq!(reopened.request(), &expected_sync(Some(41)));
    let updated = Folder {
        change_key: Some("v2"),
        unread_count: 0,
        ..INBOX
    };
    let delta = reopened
        .encode_response(Response::SyncFolderHierarchy {
            changes: &[Change::Update(updated)],
            cursor: 42,
            includes_last: true,
        })
        .unwrap();
    assert!(delta.contains(r#"<t:Update><t:Folder><t:FolderId Id="inbox" ChangeKey="v2"/>"#));
    assert!(!delta.contains("<t:Create>"));

    let poll = sync_request(Some(checkpoint(&delta)));
    let idle = dispatch(poll.as_bytes(), MAILBOX, &[0; 32]).unwrap();
    assert_eq!(idle.request(), &expected_sync(Some(42)));
    let unchanged = idle
        .encode_response(Response::SyncFolderHierarchy {
            changes: &[],
            cursor: 42,
            includes_last: true,
        })
        .unwrap();
    assert!(unchanged.contains("<m:Changes></m:Changes>"));
    assert_eq!(checkpoint(&unchanged), checkpoint(&delta));
}

#[test]
fn only_omitting_sync_state_requests_a_fresh_baseline() {
    let codec = hierarchy::HierarchyCodec::new(MAILBOX, &[0; 32]).unwrap();
    let zero = codec.encode_sync_state(0).unwrap();
    let saved = sync_request(Some(&zero));
    let resumed = dispatch(saved.as_bytes(), MAILBOX, &[0; 32]).unwrap();
    assert_eq!(resumed.request(), &expected_sync(Some(0)));

    for (mailbox, key, state) in [
        (MAILBOX + 1, [0; 32], zero.as_str()),
        (MAILBOX, [1; 32], zero.as_str()),
        (MAILBOX, [0; 32], &zero[..zero.len() - 1]),
        (MAILBOX, [0; 32], ""),
    ] {
        let request = sync_request(Some(state));
        assert_eq!(
            dispatch(request.as_bytes(), mailbox, &key).err(),
            Some(Error::Hierarchy(hierarchy::Error::InvalidSyncState))
        );
        let reset = sync_request(None);
        let fresh = dispatch(reset.as_bytes(), mailbox, &key).unwrap();
        assert_eq!(fresh.request(), &expected_sync(None));
    }
}

fn online(scope: Scope, checked_at: i64) -> Event {
    Event::Online(Some(Snapshot {
        scope,
        checked_at,
        read_until: 200,
        offline: Some(OfflineGrant {
            scope,
            valid_from: 100,
            expires_at: 200,
            max_offline_seconds: 30,
        }),
    }))
}

fn shared_body() -> Scope {
    Scope {
        tenant_id: 1,
        actor_id: ActorId::new(2).unwrap(),
        mailbox_id: MailboxId::new(MAILBOX).unwrap(),
        device_id: NonZeroU64::MIN,
        message_id: MessageId::new(3).unwrap(),
        part: Part::Body,
        generation: NonZeroU64::MIN,
    }
}

#[test]
fn live_revalidation_before_the_cutoff_preserves_the_cached_body() {
    let scope = shared_body();
    let mut cache = Guard::new(scope);
    assert!(cache.plan(scope, 100, 1, online(scope, 100)).can_display());
    let last = cache.plan(scope, 129, 1, Event::Offline);
    assert!(last.can_display());
    assert_eq!(last.pending, PendingActions::HoldOffline);
    assert_eq!(last.access.unwrap().remaining_seconds, 1);

    let renewed = cache.plan(scope, 129, 1, online(scope, 129));
    assert_eq!(renewed.pending, PendingActions::Reauthorize);
    assert_eq!(renewed.access.unwrap().reconnect_by, 159);
    let reopened = cache.plan(scope, 130, 1, Event::Offline);
    assert!(reopened.can_display());
    assert!(!reopened.purge_required());
    assert_eq!(reopened.access.unwrap().remaining_seconds, 29);
}

#[test]
fn a_resumable_mailbox_cannot_reactivate_a_closed_shared_cache_entry() {
    let scope = shared_body();
    let codec = hierarchy::HierarchyCodec::new(scope.mailbox_id.get(), &[0; 32]).unwrap();
    let saved = codec.encode_sync_state(42).unwrap();
    let reissued = Scope {
        generation: NonZeroU64::new(2).unwrap(),
        ..scope
    };
    for (active, at, event, reason) in [
        (scope, 129, Event::Online(None), Denial::Unverified),
        (scope, 129, Event::Revoked, Denial::Revoked),
        (reissued, 129, online(reissued, 129), Denial::ScopeMismatch),
        (scope, 130, online(scope, 130), Denial::ReconnectRequired),
    ] {
        let mut cache = Guard::new(scope);
        assert!(cache.plan(scope, 100, 1, online(scope, 100)).can_display());
        let resume = sync_request(Some(&saved));
        let call = dispatch(resume.as_bytes(), active.mailbox_id.get(), &[0; 32]).unwrap();
        assert_eq!(call.request(), &expected_sync(Some(42)));
        let closed = cache.plan(active, at, 1, event);
        assert_eq!(closed.access, Err(reason));
        assert!(!closed.can_display());
        assert!(closed.purge_required());
        assert_eq!(closed.pending, PendingActions::Block);

        let retry = cache.plan(scope, 131, 1, online(scope, 131));
        assert_eq!(retry.access, Err(reason));
        assert!(retry.purge_required());
        let purged = cache.plan(scope, 132, 0, Event::Offline);
        assert_eq!(purged.access, Err(reason));
        assert!(!purged.purge_required());
        assert_eq!(purged.pending, PendingActions::Block);
        let mut fresh = Guard::new(reissued);
        let empty = fresh.plan(reissued, 133, 0, online(reissued, 133));
        assert_eq!(empty.pending, PendingActions::Reauthorize);
        assert!(!empty.can_display());
        assert!(fresh.plan(reissued, 134, 1, Event::Offline).can_display());
    }
}

#[test]
fn a_mac_build_cannot_inherit_a_windows_ost_continuity_result() {
    use setjoin_http_wire::outlook_ltsc_interop::{
        verify_continuity, Auth, AuthEvidence, CacheContinuity, Error as TrialError,
        ProfileContinuity, Reopen, Scope as Store, EXCHANGE_SE_CU, OUTLOOK_BUILD,
    };

    let windows = Store {
        outlook_build: OUTLOOK_BUILD,
        exchange_cu: EXCHANGE_SE_CU,
        auth: Some(AuthEvidence {
            autodiscover: Auth::Basic,
            emsmdb: Auth::Ntlm,
            nspi: Auth::Ntlm,
        }),
        account: [1; 16],
        store: [2; 16],
    };
    let trial = Reopen {
        same_profile: Some(true),
        same_ost: true,
        delta_sync_completed: true,
        ..Reopen::default()
    };
    let control = verify_continuity(windows, windows, trial).unwrap();
    assert_eq!(control.profile_continuity, ProfileContinuity::Preserved);
    assert_eq!(control.cache_continuity, CacheContinuity::Incremental);
    let reset = Reopen {
        full_redownload: true,
        ..trial
    };
    let rebuilt = verify_continuity(windows, windows, reset).unwrap();
    assert_eq!(rebuilt.profile_continuity, control.profile_continuity);
    assert_eq!(rebuilt.cache_continuity, CacheContinuity::FullRedownload);

    // Change only the synthetic build to isolate the Windows verifier's scope.
    let mac = Store {
        outlook_build: "16.90",
        ..windows
    };
    for (before, after) in [(windows, mac), (mac, windows), (mac, mac)] {
        assert_eq!(
            verify_continuity(before, after, trial),
            Err(TrialError::UnsupportedBuild)
        );
    }
}

#[test]
fn automated_preflight_cannot_establish_mac_client_support() {
    let assessment = Assessment {
        mapping: Mapping::Native,
        decision: Decision::Accepted,
        waiver_expires_at: None,
    };
    let resolve =
        |evidence| assessment.resolve(Mapping::Native, Claim::Supported, evidence, UNIX_EPOCH);
    assert_eq!(resolve(Evidence::Missing), Ok(Claim::Unassessed));
    assert_eq!(resolve(Evidence::Stale), Err(InvalidClaim::StaleEvidence));
    assert_eq!(resolve(Evidence::T0), Ok(Claim::Experimental));
    let pending = Assessment {
        decision: Decision::Pending,
        ..assessment
    };
    assert_eq!(
        pending.resolve(Mapping::Native, Claim::Supported, Evidence::T0, UNIX_EPOCH),
        Ok(Claim::Unassessed)
    );
}
