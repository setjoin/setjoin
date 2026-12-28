#![forbid(unsafe_code)]

use ring::digest::{digest, SHA256};
use setjoin_contracts::ids::{ActorId, MailboxId};
use setjoin_http_wire::{
    mapi_nspi::DirectoryPrincipal, oab_binpatch::Scope, oab_manifest_verifier::CachedBook,
};
use setjoin_mailboxes::{
    delegate_inbox_guard as inbox, delegate_send_policy as send, folder_acl_inherit_guard as acl,
    folder_permission_cap_guard as cap,
    oab_v4::{self as oab, build_manifest, AddressList, Download, Error},
};

fn wire(words: &[u32]) -> Vec<u8> {
    words.iter().flat_map(|word| word.to_le_bytes()).collect()
}

// Two stored blocks split the decoded header. Serial 91 is independent of revision 8.
fn full() -> Vec<u8> {
    let mut bytes = wire(&[3, 1, 12, 20]);
    bytes.extend(wire(&[0, 8, 8, 0x7fa7_ca63, 32, 91]));
    bytes.extend(wire(&[0, 12, 12, 0x6339_3ea2, 2, 4, 4]));
    bytes
}

const PREVIOUS: &[u32] = &[32, 90, 1, 4];
const CURRENT: &[u32] = &[32, 91, 2, 4, 4];

fn patch(seq: u32, source: &[u32], target: &[u32]) -> Vec<u8> {
    let scope = Scope {
        tenant_id: 5,
        abp_id: 17,
    };
    let active = DirectoryPrincipal::Active(scope);
    let bytes = wire(source);
    let parent = oab::generate_revision(active, "team", seq - 1, &bytes, None).unwrap();
    let base = CachedBook {
        scope,
        oal_id: "team",
        revision: parent.revision,
        bytes: &bytes,
    };
    oab::generate_revision(active, "team", seq, &wire(target), Some(base))
        .unwrap()
        .diff
        .unwrap()
}

fn download<'a>(seq: u32, filename: &'a str, bytes: &'a [u8]) -> Download<'a> {
    Download {
        abp_id: 17,
        seq,
        filename,
        bytes,
    }
}

fn list<'a>(bytes: &'a [u8], diffs: &'a [Download<'a>]) -> AddressList<'a> {
    AddressList {
        abp_id: 17,
        id: "team",
        dn: "/o=R&D",
        name: "Team <West>",
        full: download(8, "team.lzx", bytes),
        diffs,
    }
}

fn sha(bytes: &[u8]) -> String {
    digest(&SHA256, bytes)
        .as_ref()
        .iter()
        .map(|b| format!("{b:02X}"))
        .collect()
}

#[test]
fn manifest_binds_each_revision_to_its_wire_bytes_and_expanded_size() {
    let full = full();
    let first = patch(7, &[32, 89, 0], PREVIOUS);
    let last = patch(8, PREVIOUS, CURRENT);
    let diffs = [
        download(7, "a&b.binpatch", &first),
        download(8, "c.binpatch", &last),
    ];
    let decoded = [&full[32..40], &full[56..]].concat();
    assert_eq!(
        oab::parse_full_header(&decoded),
        Ok(oab::FullHeader {
            serial: 91,
            record_count: 2
        })
    );
    assert_eq!(
        oab::parse_lzx_header(&full).unwrap().target_size as usize,
        decoded.len()
    );
    let xml = build_manifest(17, &list(&full, &diffs)).unwrap();
    let expected = format!(
        r#"<?xml version="1.0" encoding="utf-8"?>
<OAB>
  <OAL id="team" dn="/o=R&amp;D" name="Team &lt;West&gt;">
    <Full seq="8" ver="32" size="68" uncompressedsize="20" SHA="{}">team.lzx</Full>
    <Diff seq="7" ver="32" size="78" uncompressedsize="16" SHA="{}">a&amp;b.binpatch</Diff>
    <Diff seq="8" ver="32" size="82" uncompressedsize="20" SHA="{}">c.binpatch</Diff>
  </OAL>
</OAB>
"#,
        sha(&full),
        sha(&first),
        sha(&last)
    );
    assert_eq!(xml, expected);
}

#[test]
fn manifest_rejects_discontinuous_or_malformed_binpatches() {
    let full = full();
    let first = patch(7, &[32, 89, 0], PREVIOUS);
    let build = |seq, bytes: &[u8]| {
        let diffs = [
            download(7, "one.binpatch", &first),
            download(seq, "two.binpatch", bytes),
        ];
        build_manifest(17, &list(&full, &diffs))
    };
    let mut last = patch(8, PREVIOUS, CURRENT);
    assert!(build(8, &last).is_ok());
    assert_eq!(build(9, &last), Err(Error::InvalidSequence));
    let mut wrong_size = last.clone();
    wrong_size[12] += 1;
    for broken in [
        wrong_size,
        patch(8, &[32, 89, 1, 4], CURRENT),
        patch(8, PREVIOUS, &[32, 91, 1, 4]),
    ] {
        assert!(oab::parse_diff_header(&broken).is_ok());
        assert_eq!(build(8, &broken), Err(Error::BrokenChain));
    }
    assert_eq!(build(8, &last[..last.len() - 1]), Err(Error::Truncated));
    // Two complete literal blocks together consume 17 of 16 source bytes.
    let mut overrun = last.clone();
    overrun[16..20].copy_from_slice(&40_u32.to_le_bytes());
    overrun[36..40].copy_from_slice(&1_u32.to_le_bytes());
    overrun.extend_from_slice(&last[28..]);
    assert_eq!(build(8, &overrun), Err(Error::InvalidSize));
    last.push(0);
    assert_eq!(build(8, &last), Err(Error::InvalidSize));
}

#[test]
fn policy_must_match_the_list_full_and_every_patch_before_parsing() {
    let full = full();
    let first = patch(7, &[32, 89, 0], PREVIOUS);
    let last = patch(8, PREVIOUS, CURRENT);
    let diffs = [
        download(7, "one.binpatch", &first),
        download(8, "two.binpatch", &last),
    ];
    let mut book = list(&full, &diffs);
    assert!(build_manifest(17, &book).is_ok());
    assert_eq!(build_manifest(18, &book), Err(Error::WrongPolicy));
    book.abp_id = 18;
    assert_eq!(build_manifest(17, &book), Err(Error::WrongPolicy));
    book.abp_id = 17;
    book.full.abp_id = 18;
    assert_eq!(build_manifest(17, &book), Err(Error::WrongPolicy));
    for index in 0..diffs.len() {
        let mut mixed = diffs;
        mixed[index].abp_id = 18;
        assert_eq!(
            build_manifest(17, &list(&[], &mixed)),
            Err(Error::WrongPolicy)
        );
    }
}

const TEAM: inbox::Folder = inbox::Folder {
    tenant_id: 5,
    mailbox_id: 20,
    folder_id: 30,
};
const DELEGATE: inbox::Principal = inbox::Principal {
    tenant_id: 5,
    actor_id: 11,
};

#[test]
fn folder_acl_admission_bounds_guest_rights_and_preserves_owner_control() {
    use cap::{Ace, Denial, Effect, Right};
    let owner = cap::Principal {
        tenant_id: 5,
        actor_id: 10,
    };
    let actor = cap::Actor {
        principal: owner,
        active: true,
        is_guest: false,
        impersonated: false,
        agent: false,
        expires_at: None,
    };
    let admin = Ace {
        principal: owner,
        effect: Effect::Allow,
        right: Right::Admin,
        inheritable: false,
    };
    let read = Ace {
        principal: DELEGATE,
        right: Right::ReadItems,
        ..admin
    };
    let path = [cap::FolderAcl {
        folder: TEAM,
        parent_id: None,
        system: true,
        entries: &[admin],
    }];
    let mut live = cap::Snapshot {
        scope: cap::Scope {
            target: TEAM,
            owner,
        },
        path: &path,
        policy: cap::Policy {
            tenant_id: 5,
            max_depth: 1,
            max_aces_per_folder: 2,
            max_delegates_per_tenant: 1,
            max_guests_per_folder: 1,
        },
        trustees: &[
            cap::Trustee {
                principal: owner,
                external_guest: false,
                delegate_elsewhere: false,
            },
            cap::Trustee {
                principal: DELEGATE,
                external_guest: true,
                delegate_elsewhere: false,
            },
        ],
    };
    let check = |snapshot: &cap::Snapshot<'_>, entries: &[Ace]| {
        cap::validate_replacement(actor, TEAM, Some(snapshot), entries, 100)
    };
    let proposed = [admin, read];
    assert_eq!(check(&live, &proposed), Ok(()));
    let updated = [cap::FolderAcl {
        entries: &proposed,
        ..path[0]
    }];
    assert_eq!(
        acl::evaluate(live.scope, &updated, DELEGATE, Right::ReadItems),
        Ok(())
    );
    assert_eq!(
        acl::evaluate(live.scope, &updated, DELEGATE, Right::Admin),
        Err(acl::AclError::NoGrant)
    );
    assert_eq!(check(&live, &[read]), Err(Denial::OwnerLockout));
    for right in [Right::Admin, Right::DeleteItems] {
        assert_eq!(
            check(&live, &[admin, Ace { right, ..read }]),
            Err(Denial::GuestRight)
        );
    }
    let foreign = cap::Principal {
        tenant_id: 6,
        ..DELEGATE
    };
    assert_eq!(
        check(
            &live,
            &[
                admin,
                Ace {
                    principal: foreign,
                    ..read
                }
            ]
        ),
        Err(Denial::Forbidden)
    );
    live.policy.max_guests_per_folder = 0;
    assert_eq!(check(&live, &proposed), Err(Denial::GuestLimit));
    live.policy.max_guests_per_folder = 1;
    live.policy.max_delegates_per_tenant = 0;
    assert_eq!(check(&live, &proposed), Err(Denial::DelegateLimit));
}

#[test]
fn inbox_author_rights_are_bound_to_creator_folder_privacy_and_live_grant() {
    use inbox::{GrantState, Operation::*, Outcome::*};
    let scope = inbox::Scope {
        delegate: DELEGATE,
        folder: TEAM,
        generation: 1,
    };
    let mut live = inbox::LiveGrant {
        scope,
        state: GrantState::Active,
        role: "Author".into(),
        can_see_private_items: false,
    };
    let own = inbox::Item {
        folder: TEAM,
        created_by: Some(DELEGATE),
        private: false,
    };
    let foreign = inbox::Principal {
        tenant_id: 6,
        ..DELEGATE
    };
    let other = inbox::Item {
        created_by: Some(foreign),
        ..own
    };
    for op in [EditItem, DeleteItem] {
        assert_eq!(
            inbox::evaluate(scope, Some(&live), op(Some(own))).outcome,
            Allowed
        );
        assert_eq!(
            inbox::evaluate(scope, Some(&live), op(Some(other))).outcome,
            Denied
        );
    }
    for hidden in [
        inbox::Item {
            private: true,
            ..own
        },
        inbox::Item {
            folder: inbox::Folder {
                tenant_id: 6,
                ..TEAM
            },
            ..own
        },
        inbox::Item {
            folder: inbox::Folder {
                folder_id: 31,
                ..TEAM
            },
            ..own
        },
    ] {
        let decision = inbox::evaluate(scope, Some(&live), ReadItem(Some(hidden)));
        assert_eq!(decision.outcome, Hidden);
        assert_eq!(
            decision,
            inbox::evaluate(scope, Some(&live), ReadItem(None))
        );
    }
    live.state = GrantState::Revoked;
    assert_eq!(
        inbox::evaluate(scope, Some(&live), ViewFolder).outcome,
        Revoked
    );
    live.state = GrantState::Active;
    live.scope.generation += 1;
    assert_eq!(
        inbox::evaluate(scope, Some(&live), ViewFolder).outcome,
        Denied
    );
}

#[test]
fn mailbox_access_and_send_modes_cannot_substitute_for_the_pinned_grant() {
    use send::{resolve_effective_sender, DelegateSendError::*, SendMode::*};
    let as_id = "12345678-1234-4123-8123-123456789abc";
    let behalf_id = "22345678-1234-4123-8123-123456789abc";
    let mut live = send::LiveDelegation {
        actor_id: ActorId::new(DELEGATE.actor_id).unwrap(),
        mailbox_id: MailboxId::new(TEAM.mailbox_id).unwrap(),
        actor_address: "delegate@example.org",
        mailbox_address: "team@example.org",
        send_as: None,
        send_on_behalf: None,
        full_access: true,
    };
    let as_team = send::DelegateSend {
        actor_id: live.actor_id,
        mailbox_id: live.mailbox_id,
        mode: SendAs,
        grant_instance: as_id,
    };
    let behalf = send::DelegateSend {
        mode: SendOnBehalf,
        grant_instance: behalf_id,
        ..as_team
    };
    for request in [as_team, behalf] {
        assert_eq!(
            resolve_effective_sender(request, Some(live)).err(),
            Some(MissingGrant)
        );
    }
    live.send_on_behalf = Some(behalf_id);
    assert_eq!(
        resolve_effective_sender(as_team, Some(live)).err(),
        Some(MissingGrant)
    );
    live.send_as = Some(as_id);
    for (request, sender) in [(as_team, None), (behalf, Some(live.actor_address))] {
        let effective = resolve_effective_sender(request, Some(live)).unwrap();
        assert_eq!(effective.from(), live.mailbox_address);
        assert_eq!(effective.sender(), sender);
    }
    let swapped = send::DelegateSend {
        mode: SendAs,
        ..behalf
    };
    assert_eq!(
        resolve_effective_sender(swapped, Some(live)).err(),
        Some(ReplacedGrant)
    );
    live.mailbox_id = MailboxId::new(21).unwrap();
    assert_eq!(
        resolve_effective_sender(as_team, Some(live)).err(),
        Some(ScopeMismatch)
    );
}
