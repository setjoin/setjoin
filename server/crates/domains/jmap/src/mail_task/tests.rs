use super::*;

const SCOPE: Scope = Scope {
    tenant_id: 1,
    mailbox_id: 2,
    owner_id: 3,
};
const TASK: TaskKey = TaskKey {
    scope: SCOPE,
    id: 4,
};

fn time(value: &str) -> Instant {
    Instant::parse(value).expect("synthetic timestamp")
}

fn message() -> MessageKey {
    MessageKey {
        scope: SCOPE,
        id: 5,
        received_at: time("2026-10-30T16:00:00Z"),
    }
}

fn owner() -> Access {
    Access {
        task: TASK,
        actor_id: SCOPE.owner_id,
        tasks: TaskAccess::Write,
        calendar: true,
        live_mail: Some(message()),
    }
}

fn draft() -> Draft<'static> {
    Draft {
        title: "Review estimate",
        body: "Check quantities\nConfirm delivery",
        due_at: time("2026-11-01T06:00:00Z"),
        reminder_at: Some(time("2026-11-01T01:30:00-04:00")),
    }
}

#[test]
fn one_firing_across_offsets_and_reconnect_then_another_after_the_dst_fold() -> Result<(), Error> {
    let mut plan = FollowUp::track(owner(), message(), draft())?;
    let initial = plan.views(owner())?;
    assert_eq!(initial.task.title, draft().title);
    assert_eq!(initial.task.due_at, draft().due_at);
    assert_eq!(initial.task.status, Status::Open);
    assert_eq!(initial.calendar, Some(initial.task));
    assert_eq!(initial.linked_message, Some(message()));
    assert_eq!(
        initial.mail,
        Some(MailFlag {
            flagged: true,
            due_at: Some(draft().due_at),
            reminder_at: draft().reminder_at,
        })
    );
    assert_eq!(
        plan.take_due(owner(), time("2026-11-01T05:29:59.999999Z"))?,
        None
    );
    let first = Firing {
        task: TASK,
        scheduled_at: time("2026-11-01T05:30:00Z"),
    };
    assert_eq!(plan.take_due(owner(), first.scheduled_at)?, Some(first));
    let reconnect = time("2026-11-01T13:31:00+08:00");
    assert_eq!(plan.take_due(owner(), reconnect)?, None);

    let later = time("2026-11-01T01:30:00-05:00");
    plan.snooze(owner(), first, reconnect, later)?;
    plan.snooze(owner(), first, reconnect, time("2026-11-01T14:30:00+08:00"))?;
    let snoozed = plan.views(owner())?;
    assert_eq!(snoozed.task.due_at, initial.task.due_at);
    assert_eq!(snoozed.task.reminder_at, Some(later));
    assert_eq!(snoozed.calendar, Some(snoozed.task));
    assert_eq!(snoozed.mail.and_then(|flag| flag.reminder_at), Some(later));
    assert_eq!(plan.take_due(owner(), draft().due_at)?, None);
    let second = Firing {
        task: TASK,
        scheduled_at: time("2026-11-01T06:30:00Z"),
    };
    assert_eq!(plan.take_due(owner(), later)?, Some(second));
    assert_eq!(plan.take_due(owner(), time("2026-11-01T07:00:00Z"))?, None);
    assert_eq!(
        plan.snooze(owner(), first, later, time("2026-11-01T07:00:00Z")),
        Err(Error::InvalidTransition)
    );
    plan.close(owner(), Status::Completed)?;
    assert_eq!(
        plan.snooze(owner(), second, later, later),
        Err(Error::InvalidTransition)
    );
    Ok(())
}

#[test]
fn both_terminal_states_clear_the_flag_and_retire_pending_work() -> Result<(), Error> {
    for (outcome, conflicting) in [
        (Status::Completed, Status::Cancelled),
        (Status::Cancelled, Status::Completed),
    ] {
        let mut plan = FollowUp::track(owner(), message(), draft())?;
        assert_eq!(
            plan.close(owner(), Status::Open),
            Err(Error::InvalidTransition)
        );
        plan.close(owner(), outcome)?;
        plan.close(owner(), outcome)?;
        assert_eq!(
            plan.close(owner(), conflicting),
            Err(Error::InvalidTransition)
        );
        let views = plan.views(owner())?;
        assert_eq!(views.task.status, outcome);
        assert_eq!(views.task.due_at, draft().due_at);
        assert_eq!(views.task.reminder_at, None);
        assert_eq!(views.calendar, Some(views.task));
        assert_eq!(
            views.mail,
            Some(MailFlag {
                flagged: false,
                due_at: None,
                reminder_at: None
            })
        );
        assert_eq!(plan.take_due(owner(), draft().due_at)?, None);
    }
    Ok(())
}

#[test]
fn revoking_mail_preserves_only_authorized_task_data() -> Result<(), Error> {
    let mut plan = FollowUp::track(owner(), message(), draft())?;
    let revoked = Access {
        live_mail: None,
        ..owner()
    };
    assert!(matches!(
        FollowUp::track(revoked, message(), draft()),
        Err(Error::Denied)
    ));
    let views = plan.views(revoked)?;
    assert_eq!(views.linked_message, None);
    assert_eq!(views.mail, None);
    assert_eq!(views.body, draft().body);
    assert_eq!(views.task.title, draft().title);
    assert_eq!(views.calendar, Some(views.task));
    let denied = Access {
        tasks: TaskAccess::Denied,
        ..owner()
    };
    assert_eq!(plan.views(denied), Err(Error::Denied));
    assert_eq!(plan.take_due(denied, draft().due_at), Err(Error::Denied));
    let reader = Access {
        actor_id: 6,
        tasks: TaskAccess::Read,
        calendar: false,
        ..owner()
    };
    let shared = plan.views(reader)?;
    assert_eq!(shared.body, draft().body);
    assert_eq!(shared.linked_message, None);
    assert_eq!(shared.mail, None);
    assert_eq!(shared.calendar, None);
    let unrelated = Access {
        live_mail: Some(MessageKey { id: 7, ..message() }),
        ..reader
    };
    assert_eq!(plan.views(unrelated)?, shared);
    assert_eq!(plan.take_due(reader, draft().due_at), Err(Error::Denied));
    assert_eq!(plan.close(reader, Status::Cancelled), Err(Error::Denied));
    assert!(plan.take_due(revoked, draft().due_at)?.is_some());
    plan.close(revoked, Status::Completed)?;
    assert_eq!(plan.views(revoked)?.task.status, Status::Completed);
    Ok(())
}

#[test]
fn tracking_needs_a_valid_owner_and_task_write_grant() -> Result<(), Error> {
    let mut plan = FollowUp::track(owner(), message(), draft())?;
    for access in [
        Access {
            actor_id: 0,
            ..owner()
        },
        Access {
            actor_id: 7,
            ..owner()
        },
        Access {
            tasks: TaskAccess::Read,
            ..owner()
        },
        Access {
            task: TaskKey { id: 0, ..TASK },
            ..owner()
        },
    ] {
        assert!(matches!(
            FollowUp::track(access, message(), draft()),
            Err(Error::Denied)
        ));
        assert_eq!(plan.take_due(access, draft().due_at), Err(Error::Denied));
        assert_eq!(plan.close(access, Status::Completed), Err(Error::Denied));
    }
    let invalid = MessageKey {
        id: -1,
        ..message()
    };
    let access = Access {
        live_mail: Some(invalid),
        ..owner()
    };
    assert!(matches!(
        FollowUp::track(access, invalid, draft()),
        Err(Error::Denied)
    ));
    let wrong_task = Access {
        task: TaskKey { id: 8, ..TASK },
        ..owner()
    };
    assert_eq!(plan.views(wrong_task), Err(Error::Denied));
    assert_eq!(plan.views(owner())?.task.status, Status::Open);
    Ok(())
}

#[test]
fn scope_and_partition_mismatches_fail_before_reads_or_changes() -> Result<(), Error> {
    let mut plan = FollowUp::track(owner(), message(), draft())?;
    let before = plan.views(owner())?;
    for scope in [
        Scope {
            tenant_id: 7,
            ..SCOPE
        },
        Scope {
            mailbox_id: 8,
            ..SCOPE
        },
        Scope {
            owner_id: 9,
            ..SCOPE
        },
    ] {
        let source = MessageKey { scope, ..message() };
        let wrong = Access {
            live_mail: Some(source),
            ..owner()
        };
        assert!(matches!(
            FollowUp::track(wrong, source, draft()),
            Err(Error::Denied)
        ));
        let foreign = Access {
            task: TaskKey { scope, ..TASK },
            actor_id: scope.owner_id,
            live_mail: None,
            ..owner()
        };
        assert_eq!(plan.views(foreign), Err(Error::Denied));
        assert_eq!(plan.take_due(foreign, draft().due_at), Err(Error::Denied));
        assert_eq!(plan.close(foreign, Status::Completed), Err(Error::Denied));
    }
    for source in [
        MessageKey { id: 0, ..message() },
        MessageKey { id: 6, ..message() },
        MessageKey {
            received_at: draft().due_at,
            ..message()
        },
    ] {
        let wrong = Access {
            live_mail: Some(source),
            ..owner()
        };
        assert!(matches!(
            FollowUp::track(wrong, message(), draft()),
            Err(Error::Denied)
        ));
        assert_eq!(plan.views(wrong), Err(Error::Denied));
    }
    assert_eq!(plan.views(owner())?, before);
    Ok(())
}

#[test]
fn rejects_stale_or_foreign_snoozes_without_losing_the_current_firing() -> Result<(), Error> {
    let mut plan = FollowUp::track(owner(), message(), draft())?;
    let now = draft().due_at;
    let fired = plan
        .take_due(owner(), now)?
        .ok_or(Error::InvalidTransition)?;
    let until = time("2026-11-01T07:30:00Z");
    let other = Firing {
        task: TaskKey { id: 7, ..TASK },
        ..fired
    };
    assert_eq!(
        plan.snooze(owner(), other, now, until),
        Err(Error::InvalidTransition)
    );
    assert_eq!(
        plan.snooze(owner(), fired, now, now),
        Err(Error::InvalidTime)
    );
    assert_eq!(
        plan.snooze(owner(), fired, fired.scheduled_at, until),
        Err(Error::InvalidTime)
    );
    plan.snooze(owner(), fired, now, until)?;
    plan.close(owner(), Status::Cancelled)?;
    assert_eq!(plan.take_due(owner(), until)?, None);
    Ok(())
}

#[test]
fn strict_absolute_times_and_optional_reminders() -> Result<(), Error> {
    for invalid in [
        "2026-11-01T01:30:00",
        "2026-02-29T00:00:00Z",
        "2026-11-01T01:30:00+24:00",
        "2026-11-01T01:30:00.0000001Z",
        "2026-11-01T01:30:00.0000000000+01:00",
        "0000-01-01T00:00:00Z",
    ] {
        assert_eq!(Instant::parse(invalid), Err(Error::InvalidTime));
    }
    assert_eq!(time("1969-12-31T23:59:59.999999Z").unix_micros(), -1);
    let late = Draft {
        reminder_at: Some(time("2026-11-01T06:00:01Z")),
        ..draft()
    };
    assert!(matches!(
        FollowUp::track(owner(), message(), late),
        Err(Error::InvalidTime)
    ));
    let quiet = Draft {
        reminder_at: None,
        ..draft()
    };
    let mut plan = FollowUp::track(owner(), message(), quiet)?;
    assert_eq!(plan.take_due(owner(), draft().due_at)?, None);
    assert_eq!(plan.views(owner())?.task.reminder_at, None);
    Ok(())
}

#[test]
fn task_text_is_bounded_in_bytes_before_scanning() {
    let title = "é".repeat(MAX_TITLE_BYTES / 2);
    let body = "a".repeat(MAX_BODY_BYTES);
    let exact = Draft {
        title: &title,
        body: &body,
        ..draft()
    };
    assert!(FollowUp::track(owner(), message(), exact).is_ok());
    let too_long = format!("{title}a");
    for title in [" ", "bad\rtitle", &too_long] {
        let invalid = Draft { title, ..draft() };
        assert!(matches!(
            FollowUp::track(owner(), message(), invalid),
            Err(Error::InvalidText)
        ));
    }
    let too_long = format!("{body}a");
    for body in ["bad\0body", &too_long] {
        let invalid = Draft { body, ..draft() };
        assert!(matches!(
            FollowUp::track(owner(), message(), invalid),
            Err(Error::InvalidText)
        ));
    }
}
