use super::*;
use setjoin_contracts::ids::{ActorId, MailboxId};
use Verdict::{Fail, Pending, SyntheticPass};

fn paths(reader: Reader, live_region: LiveRegion, forced_colors: bool) -> Vec<Path> {
    let mut rows = Vec::new();
    for language in [Language::Zh, Language::En, Language::De] {
        for (task, announcement) in [
            (Task::ReadMail, Announcement::MessageOpened),
            (Task::SendMail, Announcement::MessageSent),
            (Task::RespondToMeeting, Announcement::ResponseSent),
        ] {
            rows.push(Path {
                reader,
                language,
                task,
                keyboard_completed: true,
                keyboard_exited: true,
                focus_visible: true,
                focus_restored: true,
                notification_stole_focus: false,
                announcement,
                announcement_language: language,
                announcement_count: 1,
                live_region,
                zoom_percent: 200,
                reflows: true,
                nonessential_motion: false,
                text_contrast: 4.5,
                focus_contrast: 3.0,
                forced_colors_focus_visible: forced_colors,
            });
        }
    }
    rows
}

#[test]
fn covers_each_reader_without_pooling_missing_or_duplicate_paths() {
    use LiveRegion::{Native, Polite};
    use Reader::*;
    for (reader, region, forced) in [
        (WindowsNvda, Native, true),
        (WindowsNarrator, Native, true),
        (WindowsJaws, Native, true),
        (MacVoiceOver, Native, false),
        (WebNvda, Polite, true),
        (WebVoiceOver, Polite, false),
        (IosVoiceOver, Native, false),
        (AndroidTalkBack, Native, false),
    ] {
        let mut rows = paths(reader, region, forced);
        assert_eq!(verify_paths(reader, &rows), SyntheticPass);
        let last = rows.pop().unwrap();
        assert_eq!(verify_paths(reader, &rows), Pending);
        let mut mixed = last;
        mixed.reader = if reader == WebNvda {
            WindowsNvda
        } else {
            WebNvda
        };
        rows.push(mixed);
        assert_eq!(verify_paths(reader, &rows), Fail);
        let duplicate = rows.last_mut().unwrap();
        *duplicate = last;
        duplicate.language = Language::Zh;
        duplicate.announcement_language = Language::Zh;
        assert_eq!(verify_paths(reader, &rows), Fail);
        rows.push(last);
        assert_eq!(verify_paths(reader, &rows), Fail);
    }
}

#[test]
fn a_failed_german_meeting_path_outweighs_missing_rows() {
    let reader = Reader::WebNvda;
    let row = paths(reader, LiveRegion::Polite, true).pop().unwrap();
    assert_eq!(verify_paths(reader, &[row]), Pending);
    let failures: &[fn(&mut Path)] = &[
        |p| p.keyboard_completed = false,
        |p| p.keyboard_exited = false,
        |p| p.focus_visible = false,
        |p| p.focus_restored = false,
        |p| p.notification_stole_focus = true,
        |p| p.announcement = Announcement::MessageSent,
        |p| p.announcement_language = Language::En,
        |p| p.announcement_count = 0,
        |p| p.announcement_count = 2,
        |p| p.live_region = LiveRegion::Assertive,
        |p| p.zoom_percent = 100,
        |p| p.reflows = false,
        |p| p.nonessential_motion = true,
        |p| p.forced_colors_focus_visible = false,
        |p| p.text_contrast = 4.499,
        |p| p.focus_contrast = 2.999,
    ];
    for change in failures {
        let mut bad = row;
        change(&mut bad);
        assert_eq!(verify_paths(reader, &[bad]), Fail, "{bad:?}");
    }
    for ratio in [f64::NAN, f64::INFINITY, f64::NEG_INFINITY, 21.01] {
        let mut text = row;
        text.text_contrast = ratio;
        let mut focus = row;
        focus.focus_contrast = ratio;
        assert_eq!(verify_paths(reader, &[text]), Fail);
        assert_eq!(verify_paths(reader, &[focus]), Fail);
    }
}

fn id(n: u64) -> NonZeroU64 {
    NonZeroU64::new(n).unwrap()
}

fn attempt(sequence: u64, boundary: Boundary) -> Attempt {
    Attempt {
        binding: Binding {
            tenant_id: 1,
            user_id: ActorId::new(2).unwrap(),
            account_id: MailboxId::new(3).unwrap(),
            generation: Generation(4),
        },
        item: Item::Mail(MessageId::new(5).unwrap()),
        event: id(6),
        terminal: id(7),
        boundary,
        sequence: id(sequence),
    }
}

const PRIVATE: Surface = Surface {
    locked: Some(false),
    sharing: Some(false),
    allow_preview: true,
    do_not_disturb: Some(false),
};

fn fresh(checked: Attempt) -> Access {
    Access::Fresh {
        checked,
        surface: PRIVATE,
    }
}

#[test]
fn receive_and_reconnect_apply_the_same_privacy_floor() {
    for boundary in [Boundary::Receive, Boundary::Reconnect] {
        let checked = attempt(1, boundary);
        let plan = |surface| {
            let mut guard = Guard::new(checked.binding).unwrap();
            guard.plan(checked, Access::Fresh { checked, surface })
        };
        assert_eq!(plan(PRIVATE), Ok(Plan::Preview));
        let mut no_preview = PRIVATE;
        no_preview.allow_preview = false;
        assert_eq!(plan(no_preview), Ok(Plan::Generic));
        for state in [Some(true), None] {
            let mut locked = PRIVATE;
            locked.locked = state;
            let mut sharing = PRIVATE;
            sharing.sharing = state;
            assert_eq!(plan(locked), Ok(Plan::Generic));
            assert_eq!(plan(sharing), Ok(Plan::Generic));
            for mut surface in [PRIVATE, locked, sharing] {
                surface.do_not_disturb = state;
                assert_eq!(plan(surface), Ok(Plan::Suppress));
            }
        }
    }
}

#[test]
fn absent_or_stale_authority_never_surfaces_or_opens_an_item() {
    let first = attempt(1, Boundary::Receive);
    for boundary in [Boundary::Receive, Boundary::Reconnect, Boundary::Click] {
        for access in [Access::Stale, Access::Unknown, Access::Revoked] {
            let mut guard = Guard::new(first.binding).unwrap();
            let expected = if boundary == Boundary::Click {
                assert_eq!(guard.plan(first, fresh(first)), Ok(Plan::Preview));
                Plan::BlockClick
            } else {
                Plan::Suppress
            };
            assert_eq!(guard.plan(attempt(2, boundary), access), Ok(expected));
        }
    }
}

#[test]
fn duplicate_delivery_and_reconnect_share_one_terminal_bound_click() {
    let first = attempt(1, Boundary::Receive);
    let mut guard = Guard::new(first.binding).unwrap();
    assert_eq!(guard.plan(first, fresh(first)), Ok(Plan::Preview));
    assert_eq!(guard.plan(first, fresh(first)), Err(Denial::ReusedCheck));
    let other = Attempt {
        terminal: id(8),
        ..attempt(2, Boundary::Receive)
    };
    let reconnect = attempt(3, Boundary::Reconnect);
    let replay = Attempt {
        terminal: id(8),
        ..attempt(4, Boundary::Reconnect)
    };
    for duplicate in [other, reconnect, replay] {
        assert_eq!(guard.plan(duplicate, fresh(duplicate)), Ok(Plan::Suppress));
    }
    let click = Attempt {
        terminal: id(8),
        ..attempt(5, Boundary::Click)
    };
    assert_eq!(guard.plan(click, fresh(click)), Ok(Plan::BlockClick));
    let click = attempt(6, Boundary::Click);
    assert_eq!(guard.plan(click, fresh(first)), Err(Denial::Scope));
    let click = attempt(7, Boundary::Click);
    let locked = Surface {
        locked: Some(true),
        ..PRIVATE
    };
    assert_eq!(
        guard.plan(
            click,
            Access::Fresh {
                checked: click,
                surface: locked
            }
        ),
        Ok(Plan::BlockClick)
    );
    let click = attempt(8, Boundary::Click);
    assert_eq!(guard.plan(click, fresh(click)), Ok(Plan::Open));
    let repeat = attempt(9, Boundary::Click);
    assert_eq!(guard.plan(repeat, fresh(repeat)), Ok(Plan::BlockClick));
}

#[test]
fn unlocking_cannot_upgrade_an_existing_generic_meeting_alert() {
    let receive = Attempt {
        item: Item::Meeting(MeetingId::new(12).unwrap()),
        ..attempt(1, Boundary::Receive)
    };
    let mut guard = Guard::new(receive.binding).unwrap();
    let mut surface = PRIVATE;
    surface.locked = Some(true);
    let locked = Access::Fresh {
        checked: receive,
        surface,
    };
    assert_eq!(guard.plan(receive, locked), Ok(Plan::Generic));

    let reconnect = Attempt {
        boundary: Boundary::Reconnect,
        sequence: id(2),
        ..receive
    };
    assert_eq!(guard.plan(reconnect, fresh(reconnect)), Ok(Plan::Suppress));
    let click = Attempt {
        boundary: Boundary::Click,
        sequence: id(3),
        ..receive
    };
    assert_eq!(guard.plan(click, fresh(click)), Ok(Plan::Open));
}

#[test]
fn fresh_checks_bind_every_identity_target_and_boundary() {
    let a = attempt(2, Boundary::Reconnect);
    let b = a.binding;
    assert!(matches!(
        Guard::new(Binding { tenant_id: 0, ..b }),
        Err(Denial::Scope)
    ));
    assert!(matches!(
        Guard::new(Binding {
            generation: Generation(0),
            ..b
        }),
        Err(Denial::Scope)
    ));
    for binding in [
        Binding { tenant_id: 9, ..b },
        Binding {
            user_id: ActorId::new(9).unwrap(),
            ..b
        },
        Binding {
            account_id: MailboxId::new(9).unwrap(),
            ..b
        },
        Binding {
            generation: Generation(9),
            ..b
        },
    ] {
        let mut guard = Guard::new(b).unwrap();
        let foreign = Attempt { binding, ..a };
        assert_eq!(guard.plan(foreign, fresh(foreign)), Err(Denial::Scope));
        assert_eq!(guard.plan(a, fresh(foreign)), Err(Denial::Scope));
        assert_eq!(guard.plan(a, fresh(a)), Ok(Plan::Preview));
    }
    for mismatch in [
        Attempt { event: id(9), ..a },
        Attempt {
            item: Item::Mail(MessageId::new(9).unwrap()),
            ..a
        },
        Attempt {
            terminal: id(9),
            ..a
        },
        Attempt {
            sequence: id(1),
            ..a
        },
        Attempt {
            boundary: Boundary::Receive,
            ..a
        },
    ] {
        let mut guard = Guard::new(b).unwrap();
        assert_eq!(guard.plan(a, fresh(mismatch)), Err(Denial::Scope));
    }
}

#[test]
fn delayed_grant_cannot_cross_a_newer_revocation() {
    let first = attempt(1, Boundary::Receive);
    let mut guard = Guard::new(first.binding).unwrap();
    assert_eq!(guard.plan(first, fresh(first)), Ok(Plan::Preview));
    let delayed = attempt(2, Boundary::Click);
    let reconnect = attempt(3, Boundary::Reconnect);
    assert_eq!(guard.plan(reconnect, Access::Revoked), Ok(Plan::Suppress));
    assert_eq!(
        guard.plan(delayed, fresh(delayed)),
        Err(Denial::ReusedCheck)
    );
}

#[test]
fn missing_or_rebound_receipts_cannot_authorize_navigation() {
    let click = attempt(1, Boundary::Click);
    let mut guard = Guard::new(click.binding).unwrap();
    assert_eq!(guard.plan(click, fresh(click)), Ok(Plan::BlockClick));
    let receive = attempt(2, Boundary::Receive);
    assert_eq!(guard.plan(receive, fresh(receive)), Ok(Plan::Preview));
    let rebound = Attempt {
        item: Item::Meeting(MeetingId::new(5).unwrap()),
        ..attempt(3, Boundary::Click)
    };
    assert_eq!(
        guard.plan(rebound, fresh(rebound)),
        Err(Denial::EventConflict)
    );
}

#[test]
fn capacity_cannot_displace_an_earlier_receipt() {
    let mut guard = Guard::new(attempt(1, Boundary::Receive).binding).unwrap();
    let limit = u64::try_from(MAX_RECEIPTS).unwrap();
    for n in 1..=limit {
        let a = Attempt {
            event: id(n),
            ..attempt(n, Boundary::Receive)
        };
        assert_eq!(guard.plan(a, fresh(a)), Ok(Plan::Preview));
    }
    let extra = Attempt {
        event: id(limit + 1),
        ..attempt(limit + 1, Boundary::Receive)
    };
    assert_eq!(guard.plan(extra, fresh(extra)), Err(Denial::Capacity));
    let replay = Attempt {
        event: id(1),
        ..attempt(limit + 2, Boundary::Reconnect)
    };
    assert_eq!(guard.plan(replay, fresh(replay)), Ok(Plan::Suppress));
}

#[test]
fn spoken_leaks_and_unexpected_opens_fail_even_with_a_safe_display() {
    let observed = Observed {
        visual: Some(Exposure::Generic),
        spoken: Some(Exposure::Preview),
        opened_item: None,
        unauthorized_exposures: Some(1),
    };
    assert_eq!(
        Plan::Generic.assess(observed),
        DeliveryReport {
            visual: SyntheticPass,
            spoken: Fail,
            opened_item: Pending,
            unauthorized_exposures: Fail,
        }
    );
    let opened = Observed {
        visual: Some(Exposure::None),
        spoken: Some(Exposure::None),
        opened_item: Some(true),
        unauthorized_exposures: Some(0),
    };
    assert_eq!(Plan::BlockClick.assess(opened).opened_item, Fail);
    assert_eq!(Plan::Suppress.assess(opened).opened_item, Fail);
    assert_eq!(
        Plan::Open.assess(opened),
        DeliveryReport {
            visual: SyntheticPass,
            spoken: SyntheticPass,
            opened_item: SyntheticPass,
            unauthorized_exposures: SyntheticPass,
        }
    );
}
