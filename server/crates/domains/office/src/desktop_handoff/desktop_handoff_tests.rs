#![forbid(unsafe_code)]

use super::return_plan::{ConfirmationError, ReturnPlan, SavedVersion};
use super::*;
use serde_json::json;
use setjoin_spreadsheet::Workbook;
use sha2::{Digest as _, Sha256};
use std::time::{Duration, UNIX_EPOCH};

#[allow(clippy::duplicate_mod)]
#[path = "../../tests/support/deck.rs"]
mod slides;
#[allow(clippy::duplicate_mod)]
#[path = "../../tests/support/mod.rs"]
mod word;

fn now() -> SystemTime {
    UNIX_EPOCH + Duration::from_secs(1_718_409_600) // 2024-06-15 UTC
}

struct Fixture {
    launch: Launch,
    binding: Binding,
    name: &'static str,
    bytes: Vec<u8>,
    sha: String,
}

impl Fixture {
    fn new(family: OfficeFamily) -> Self {
        let (name, mime, bytes) = match family {
            OfficeFamily::Word => ("June.DOCX", word::MIME, word::package(word::BODY, None)),
            OfficeFamily::Sheet => (
                "June.xlsx",
                xlsx_handoff::CONTENT_TYPE,
                Workbook::with_sheet_name("2024-06-15")
                    .unwrap()
                    .to_bytes()
                    .unwrap(),
            ),
            OfficeFamily::Presentation => {
                ("June.pptx", pptx_handoff::CONTENT_TYPE, slides::deck(None))
            }
        };
        let sha = format!("{:x}", Sha256::digest(&bytes));
        let launch = Launch(json!({
            "actorUserId": 7, "spaceId": 8, "fileNodeId": 9, "versionId": 10,
            "launchId": "60000000-0000-4000-8000-000000000001",
            "sessionId": "60000000-0000-4000-8000-000000000002",
            "fenceGeneration": 1, "canWrite": true, "aclMode": "acl", "aclEpoch": 3,
            "name": name, "contentType": mime, "contentSha256": sha, "size": bytes.len()
        }));
        let binding = Binding {
            tenant_id: 6,
            actor: ActorId::new(7).unwrap(),
            space: SpaceId::new(8).unwrap(),
            node: NodeId::new(9).unwrap(),
            base: VersionId::new(10).unwrap(),
            app: App::MicrosoftOffice,
            family,
            lock_sha256: Digest([1; 32]),
        };
        Self {
            launch,
            binding,
            name,
            bytes,
            sha,
        }
    }

    fn live(&self) -> Live<'_> {
        Live {
            tenant_id: self.binding.tenant_id,
            launch: &self.launch,
            grant: Some(self.binding),
            lock_expires_at: now() + Duration::from_secs(60),
            head: self.binding.scope(),
            online_edits: false,
            classification: Classification::Unrestricted,
        }
    }

    fn file(&self) -> LocalFile<'_> {
        LocalFile {
            binding: self.binding,
            name: self.name,
            destination: Destination::Controlled,
            sha256: &self.sha,
            bytes: &self.bytes,
        }
    }
}

#[test]
fn all_three_real_package_families_verify_unchanged() {
    for family in [
        OfficeFamily::Word,
        OfficeFamily::Sheet,
        OfficeFamily::Presentation,
    ] {
        let f = Fixture::new(family);
        let pin = admit(&f.live(), &f.file(), now()).unwrap();
        assert_eq!(
            pin.open_evidence(),
            OpenEvidence {
                version: f.live().head,
                app: App::MicrosoftOffice,
                family,
                source_sha256: &f.sha,
                local_sha256: &f.sha,
            }
        );
        assert!(matches!(
            pin.plan_return(&f.live(), &f.file(), now()),
            ReturnPlan::Unchanged(_)
        ));
        assert_eq!(
            pin.verify_return(&f.live(), &f.file(), now()),
            RoundTrip::Verified(Receipt {
                binding: f.binding,
                head: f.binding.scope(),
                source_sha256: f.sha.clone(),
                local_sha256: f.sha.clone(),
                returned_sha256: Some(f.sha.clone()),
            })
        );
    }
}

#[test]
fn changed_bytes_are_independently_hashed_and_must_still_be_the_same_family() {
    let f = Fixture::new(OfficeFamily::Word);
    let pin = admit(&f.live(), &f.file(), now()).unwrap();
    let edited = word::package(&word::BODY.replace("original", "2024-06-15"), None);
    let sha = format!("{:x}", Sha256::digest(&edited));
    assert_ne!(sha, f.sha);
    let returned = LocalFile {
        bytes: &edited,
        sha256: &sha,
        ..f.file()
    };
    let receipt = Receipt {
        binding: f.binding,
        head: f.binding.scope(),
        source_sha256: f.sha.clone(),
        local_sha256: f.sha.clone(),
        returned_sha256: Some(sha.clone()),
    };
    assert_eq!(
        pin.verify_return(&f.live(), &returned, now()),
        RoundTrip::Verified(receipt.clone())
    );
    let forged = LocalFile {
        bytes: &edited,
        ..f.file()
    };
    assert_eq!(
        pin.verify_return(&f.live(), &forged, now()),
        RoundTrip::Refused(Refusal::ContentMismatch, receipt)
    );
    let sheet = Fixture::new(OfficeFamily::Sheet);
    let disguised = LocalFile {
        bytes: &sheet.bytes,
        sha256: &sheet.sha,
        ..f.file()
    };
    assert!(matches!(
        pin.verify_return(&f.live(), &disguised, now()),
        RoundTrip::Refused(Refusal::UnsafePackage, _)
    ));
}

#[test]
fn same_name_does_not_prove_version_or_content() {
    let f = Fixture::new(OfficeFamily::Word);
    let mut stale = f.file();
    stale.binding.base = VersionId::new(9).unwrap();
    assert_eq!(
        admit(&f.live(), &stale, now()).err(),
        Some(Refusal::StaleVersion)
    );
    let mut tampered = f.bytes.clone();
    tampered[0] ^= 1;
    let forged = LocalFile {
        bytes: &tampered,
        ..f.file()
    };
    assert_eq!(
        admit(&f.live(), &forged, now()).err(),
        Some(Refusal::ContentMismatch)
    );
    for (field, value) in [("size", json!(0)), ("contentSha256", json!("invalid"))] {
        let mut bad = f.live();
        let mut p = Launch(f.launch.0.clone());
        p.0[field] = value;
        bad.launch = &p;
        assert_eq!(
            admit(&bad, &f.file(), now()).err(),
            Some(Refusal::ContentMismatch)
        );
    }
}

#[test]
fn rejects_wrong_suite_family_extension_mime_and_disguised_package() {
    let f = Fixture::new(OfficeFamily::Word);
    let mut file = f.file();
    file.binding.app = App::LibreOffice;
    assert_eq!(
        admit(&f.live(), &file, now()).err(),
        Some(Refusal::WrongApp)
    );
    file.binding = f.binding;
    file.binding.family = OfficeFamily::Sheet;
    assert_eq!(
        admit(&f.live(), &file, now()).err(),
        Some(Refusal::WrongFamily)
    );
    for name in ["June.docm", "June.xlsx", "June.docx.exe", "../June.docx"] {
        let mut bad = Fixture::new(OfficeFamily::Word);
        bad.name = name;
        bad.launch.0["name"] = json!(name);
        assert_eq!(
            admit(&bad.live(), &bad.file(), now()).err(),
            Some(Refusal::WrongFamily)
        );
    }
    let mut bad = Fixture::new(OfficeFamily::Sheet);
    bad.name = f.name;
    bad.launch.0["name"] = json!(f.name);
    bad.binding.family = OfficeFamily::Word;
    assert_eq!(
        admit(&bad.live(), &bad.file(), now()).err(),
        Some(Refusal::WrongFamily)
    );
    bad.launch.0["contentType"] = json!(word::MIME);
    assert_eq!(
        admit(&bad.live(), &bad.file(), now()).err(),
        Some(Refusal::UnsafePackage)
    );
}

#[test]
fn live_grant_and_held_lock_are_required_on_both_legs() {
    let f = Fixture::new(OfficeFamily::Word);
    let pin = admit(&f.live(), &f.file(), now()).unwrap();
    let mut live = f.live();
    let check = |live: &Live<'_>, time, expected| {
        assert_eq!(admit(live, &f.file(), time).err(), Some(expected));
        assert!(matches!(pin.verify_return(live, &f.file(), time),
            RoundTrip::Refused(reason, _) if reason == expected));
    };
    check(&live, live.lock_expires_at, Refusal::ExpiredLock);
    check(
        &live,
        live.lock_expires_at + Duration::from_secs(1),
        Refusal::ExpiredLock,
    );
    live.grant = None;
    check(&live, now(), Refusal::GrantDenied);
    for grant in [
        Binding {
            actor: ActorId::new(77).unwrap(),
            ..f.binding
        },
        Binding {
            space: SpaceId::new(88).unwrap(),
            ..f.binding
        },
        Binding {
            node: NodeId::new(99).unwrap(),
            ..f.binding
        },
    ] {
        live.grant = Some(grant);
        check(&live, now(), Refusal::GrantDenied);
    }
    live.grant = Some(Binding {
        lock_sha256: Digest([2; 32]),
        ..f.binding
    });
    check(&live, now(), Refusal::LockMismatch);
    live.grant = Some(Binding {
        app: App::WpsOffice,
        ..f.binding
    });
    check(&live, now(), Refusal::WrongApp);
}

#[test]
fn replacement_grant_and_matching_copy_cannot_replace_the_pin() {
    let f = Fixture::new(OfficeFamily::Word);
    let pin = admit(&f.live(), &f.file(), now()).unwrap();
    let mut replacement = Fixture::new(OfficeFamily::Word);
    replacement.binding.app = App::CollaboraOffice;
    assert!(matches!(
        pin.verify_return(&replacement.live(), &replacement.file(), now()),
        RoundTrip::Refused(Refusal::WrongApp, _)
    ));
    replacement.binding = f.binding;
    replacement.binding.lock_sha256 = Digest([3; 32]);
    assert!(matches!(
        pin.verify_return(&replacement.live(), &replacement.file(), now()),
        RoundTrip::Refused(Refusal::LockMismatch, _)
    ));
    replacement.binding.lock_sha256 = Digest([0; 32]);
    assert_eq!(
        admit(&replacement.live(), &replacement.file(), now()).err(),
        Some(Refusal::LockMismatch)
    );
    replacement.binding = f.binding;
    replacement.launch.0["contentSha256"] = json!("a".repeat(64));
    assert!(matches!(
        pin.verify_return(&replacement.live(), &f.file(), now()),
        RoundTrip::Refused(Refusal::ContentMismatch, _)
    ));
    let redirected = LocalFile {
        destination: Destination::External,
        ..f.file()
    };
    assert!(matches!(
        pin.verify_return(&f.live(), &redirected, now()),
        RoundTrip::Refused(Refusal::GrantDenied, _)
    ));
}

#[test]
fn projection_must_stay_writable_and_bound_to_original_authority() {
    let f = Fixture::new(OfficeFamily::Word);
    let pin = admit(&f.live(), &f.file(), now()).unwrap();
    let mut oversized = Launch(f.launch.0.clone());
    for i in 0..MAX_FIELDS {
        oversized.0[format!("extra{i}")] = json!(null);
    }
    let live = Live {
        launch: &oversized,
        ..f.live()
    };
    assert_eq!(
        admit(&live, &f.file(), now()).err(),
        Some(Refusal::GrantDenied)
    );
    for (field, value) in [
        ("actorUserId", json!(17)),
        ("spaceId", json!(18)),
        ("fileNodeId", json!(19)),
        ("canWrite", json!(false)),
        ("launchId", json!(null)),
        ("sessionId", json!("bad")),
        ("fenceGeneration", json!(0)),
        ("aclEpoch", json!(-1)),
        ("aclMode", json!("unknown")),
    ] {
        let mut p = Launch(f.launch.0.clone());
        p.0[field] = value;
        let live = Live {
            launch: &p,
            ..f.live()
        };
        assert_eq!(
            admit(&live, &f.file(), now()).err(),
            Some(Refusal::GrantDenied),
            "{field}"
        );
        assert!(matches!(
            pin.verify_return(&live, &f.file(), now()),
            RoundTrip::Refused(Refusal::GrantDenied, _)
        ));
    }
    for (field, value) in [
        ("launchId", json!("60000000-0000-4000-8000-000000000003")),
        ("sessionId", json!("60000000-0000-4000-8000-000000000004")),
        ("fenceGeneration", json!(2)),
        ("aclEpoch", json!(4)),
        ("aclMode", json!("legacy")),
    ] {
        let mut p = Launch(f.launch.0.clone());
        p.0[field] = value;
        let live = Live {
            launch: &p,
            ..f.live()
        };
        assert!(
            matches!(
                pin.verify_return(&live, &f.file(), now()),
                RoundTrip::Refused(Refusal::GrantDenied, _)
            ),
            "{field}"
        );
    }
}

#[test]
fn restricted_paths_refuse_before_inspection_even_after_reclassification() {
    let f = Fixture::new(OfficeFamily::Word);
    for destination in [Destination::External, Destination::Uncontrolled] {
        let file = LocalFile {
            destination,
            ..f.file()
        };
        let pin = admit(&f.live(), &file, now()).unwrap();
        for classification in [
            Classification::Restricted,
            Classification::Sensitive,
            Classification::UnclassifiedRestricted,
        ] {
            let live = Live {
                classification,
                ..f.live()
            };
            let unreadable = LocalFile {
                bytes: &[],
                destination,
                ..f.file()
            };
            assert_eq!(
                admit(&live, &unreadable, now()).err(),
                Some(Refusal::RestrictedPath)
            );
            assert!(matches!(
                pin.verify_return(&live, &file, now()),
                RoundTrip::Refused(Refusal::RestrictedPath, _)
            ));
            assert!(admit(&live, &f.file(), now()).is_ok());
        }
    }
}

#[test]
fn online_edits_or_new_head_never_rebase_the_return() {
    let f = Fixture::new(OfficeFamily::Word);
    let pin = admit(&f.live(), &f.file(), now()).unwrap();
    let mut live = f.live();
    live.online_edits = true;
    assert_eq!(
        admit(&live, &f.file(), now()).err(),
        Some(Refusal::ConcurrentEdit)
    );
    assert!(matches!(
        pin.verify_return(&live, &f.file(), now()),
        RoundTrip::Refused(Refusal::ConcurrentEdit, _)
    ));
    live.online_edits = false;
    live.head.version_id = VersionId::new(11).unwrap();
    assert_eq!(
        admit(&live, &f.file(), now()).err(),
        Some(Refusal::StaleVersion)
    );
    let stale = RoundTrip::Refused(
        Refusal::StaleVersion,
        Receipt {
            binding: f.binding,
            head: live.head,
            source_sha256: f.sha.clone(),
            local_sha256: f.sha.clone(),
            returned_sha256: Some(f.sha.clone()),
        },
    );
    assert_eq!(pin.verify_return(&live, &f.file(), now()), stale);
    // Even consistent replacement facts cannot refresh the original pin.
    let mut newer = Fixture::new(OfficeFamily::Word);
    newer.binding.base = live.head.version_id;
    newer.launch.0["versionId"] = json!(11);
    assert_eq!(
        pin.verify_return(&newer.live(), &newer.file(), now()),
        stale
    );
}

#[test]
fn same_version_in_another_scope_cannot_authorize_either_leg() {
    let f = Fixture::new(OfficeFamily::Word);
    let pin = admit(&f.live(), &f.file(), now()).unwrap();
    let head = f.live().head;
    for live in [
        Live {
            tenant_id: 60,
            ..f.live()
        },
        Live {
            grant: Some(Binding {
                tenant_id: 60,
                ..f.binding
            }),
            ..f.live()
        },
        Live {
            head: VersionScope {
                tenant_id: 60,
                ..head
            },
            ..f.live()
        },
        Live {
            head: VersionScope {
                space_id: SpaceId::new(80).unwrap(),
                ..head
            },
            ..f.live()
        },
        Live {
            head: VersionScope {
                file_id: NodeId::new(90).unwrap(),
                ..head
            },
            ..f.live()
        },
    ] {
        assert_eq!(
            admit(&live, &f.file(), now()).err(),
            Some(Refusal::GrantDenied)
        );
        assert!(matches!(
            pin.plan_return(&live, &f.file(), now()),
            ReturnPlan::Preserve(Refusal::GrantDenied, _)
        ));
    }
    let mut other = Fixture::new(OfficeFamily::Word);
    other.binding.tenant_id = 60;
    assert!(matches!(
        pin.plan_return(&other.live(), &other.file(), now()),
        ReturnPlan::Preserve(Refusal::GrantDenied, _)
    ));
    other.binding.tenant_id = 0;
    assert_eq!(
        admit(&other.live(), &other.file(), now()).err(),
        Some(Refusal::GrantDenied)
    );
}

#[test]
fn return_cannot_extend_the_original_lease_or_predate_open() {
    let f = Fixture::new(OfficeFamily::Word);
    let pin = admit(&f.live(), &f.file(), now()).unwrap();
    let mut live = f.live();
    let expires = live.lock_expires_at;
    assert!(matches!(
        pin.plan_return(&live, &f.file(), now() - Duration::from_secs(1)),
        ReturnPlan::Preserve(Refusal::ClockRollback, _)
    ));
    live.lock_expires_at = expires + Duration::from_secs(60);
    assert!(matches!(
        pin.plan_return(&live, &f.file(), now()),
        ReturnPlan::Preserve(Refusal::LockMismatch, _)
    ));
    assert!(matches!(
        pin.plan_return(&live, &f.file(), expires),
        ReturnPlan::Preserve(Refusal::ExpiredLock, _)
    ));
}

#[test]
fn oversized_returns_never_hash_or_echo_the_claimed_digest() {
    let f = Fixture::new(OfficeFamily::Word);
    let pin = admit(&f.live(), &f.file(), now()).unwrap();
    let bytes = vec![0; MAX_PREFLIGHT_INPUT_BYTES + 1];
    let file = LocalFile {
        bytes: &bytes,
        ..f.file()
    };
    assert_eq!(
        admit(&f.live(), &file, now()).err(),
        Some(Refusal::TooLarge)
    );
    for (grant, expected) in [
        (Some(f.binding), Refusal::TooLarge),
        (None, Refusal::GrantDenied),
    ] {
        let live = Live { grant, ..f.live() };
        let ReturnPlan::Preserve(reason, receipt) = pin.plan_return(&live, &file, now()) else {
            panic!("oversized return was allowed");
        };
        assert_eq!(reason, expected);
        assert_eq!(receipt.returned_sha256, None);
        assert_eq!(receipt.source_sha256, f.sha);
    }
}

#[test]
fn windows_component_limits_apply_to_matching_projection_and_mirror_names() {
    let f = Fixture::new(OfficeFamily::Word);
    for (stem, valid) in [
        ("a".repeat(250), true),
        ("a".repeat(251), false),
        ("\u{1f4c4}".repeat(125), true),
        ("\u{1f4c4}".repeat(126), false),
        ("June\r".to_owned(), false),
        ("June?".to_owned(), false),
        ("NuL.backup".to_owned(), false),
        ("com1".to_owned(), false),
        ("LPT\u{b2}".to_owned(), false),
        ("Company".to_owned(), true),
    ] {
        let name = format!("{stem}.docx");
        let mut launch = Launch(f.launch.0.clone());
        launch.0["name"] = json!(name);
        let live = Live {
            launch: &launch,
            ..f.live()
        };
        let file = LocalFile {
            name: &name,
            ..f.file()
        };
        let expected = (!valid).then_some(Refusal::WrongFamily);
        assert_eq!(admit(&live, &file, now()).err(), expected);
    }
}

#[test]
fn changed_copy_requires_a_matching_committed_child_before_confirmation() {
    let f = Fixture::new(OfficeFamily::Word);
    let pin = admit(&f.live(), &f.file(), now()).unwrap();
    let edit = word::package(&word::BODY.replace("original", "changed"), None);
    let sha = format!("{:x}", Sha256::digest(&edit));
    let file = LocalFile {
        bytes: &edit,
        sha256: &sha,
        ..f.file()
    };
    let ReturnPlan::Append(candidate) = pin.plan_return(&f.live(), &file, now()) else {
        panic!("valid edit did not produce an append candidate");
    };
    assert_eq!(candidate.bytes(), edit.as_slice());
    assert_eq!(candidate.receipt().binding, f.binding);
    let saved = SavedVersion {
        actor: f.binding.actor,
        parent: f.binding.base,
        version: VersionScope {
            version_id: VersionId::new(15).unwrap(),
            ..f.live().head
        },
        size: edit.len() as u64,
        sha256: &sha,
    };
    let check = |evidence, error| assert_eq!(candidate.confirm(Some(evidence)), Err(error));
    assert_eq!(
        candidate.confirm(None),
        Err(ConfirmationError::UnknownOutcome)
    );
    let mut bad = saved;
    bad.actor = ActorId::new(17).unwrap();
    check(bad, ConfirmationError::WrongScope);
    bad = saved;
    bad.version.tenant_id = 16;
    check(bad, ConfirmationError::WrongScope);
    bad = saved;
    bad.version.space_id = SpaceId::new(18).unwrap();
    check(bad, ConfirmationError::WrongScope);
    bad = saved;
    bad.version.file_id = NodeId::new(19).unwrap();
    check(bad, ConfirmationError::WrongScope);
    bad = saved;
    bad.parent = VersionId::new(11).unwrap();
    check(bad, ConfirmationError::WrongVersion);
    bad = saved;
    bad.version.version_id = f.binding.base;
    check(bad, ConfirmationError::WrongVersion);
    bad = saved;
    bad.size = u64::MAX;
    check(bad, ConfirmationError::ContentMismatch);
    bad = saved;
    bad.sha256 = &f.sha;
    check(bad, ConfirmationError::ContentMismatch);
    assert_eq!(candidate.confirm(Some(saved)), Ok(saved.version));
}

#[test]
fn conflicts_preserve_the_actual_edit_digest_without_an_append_candidate() {
    let f = Fixture::new(OfficeFamily::Word);
    let pin = admit(&f.live(), &f.file(), now()).unwrap();
    let edit = word::package(&word::BODY.replace("original", "changed"), None);
    let sha = format!("{:x}", Sha256::digest(&edit));
    let file = LocalFile {
        bytes: &edit,
        ..f.file()
    };
    let mut live = f.live();
    for reason in [Refusal::ConcurrentEdit, Refusal::StaleVersion] {
        live.online_edits = reason == Refusal::ConcurrentEdit;
        if !live.online_edits {
            live.head.version_id = VersionId::new(11).unwrap();
        }
        let ReturnPlan::Preserve(actual, receipt) = pin.plan_return(&live, &file, now()) else {
            panic!("conflicting edit was allowed");
        };
        assert_eq!(actual, reason);
        assert_eq!(receipt.binding, f.binding);
        assert_eq!(receipt.head, live.head);
        assert_eq!(receipt.returned_sha256.as_deref(), Some(sha.as_str()));
    }
}
