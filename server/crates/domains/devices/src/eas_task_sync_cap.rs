//! Admission for one authorized Tasks collection on one enrollment. Serialize
//! with the shared device SyncKey issuer and wipe events. The caller owns
//! provisioning, the shared SyncBudget, WBXML framing and durable storage.
//! Commit the cursor and issuer together with the successfully encoded batch.
//! Retain terminal fences even on failure and restore them before serving syncs.
#![forbid(unsafe_code)]

pub use crate::eas_folder_sync_cap::Device;
use crate::exchange_mobile_policy::State;
use crate::remote_wipe_ledger::Binding;
use setjoin_http_wire::eas_sync::{RemoteWipe, SyncKey, MAX_WINDOW_SIZE};
use setjoin_http_wire::wbxml;

pub const MAX_SUBJECT_BYTES: usize = 1024;
pub const MAX_SUBTASKS: usize = 4096;
pub const MAX_OCCURRENCES: usize = 4096;
pub const MAX_REMINDER_MINUTES: u32 = 30 * 24 * 60;

/// Positive, inclusive tenant limits for the whole batch. Count a one-off
/// task as one occurrence and charge a recurring reminder once per occurrence.
#[derive(Clone, Copy)]
pub struct Policy {
    pub tenant_id: i64,
    pub max_tasks: usize,
    /// Sum of task subjects, subtask subjects and notes, before wire encoding.
    pub max_utf8_bytes: usize,
    pub max_subtasks: usize,
    pub max_occurrences: usize,
    pub max_reminders: usize,
    pub max_reminder_minutes: u32,
}

/// Decoded task content. Pass all subtask subjects before deduplication.
#[derive(Clone, Copy)]
pub struct Task<'a> {
    pub subject: &'a str,
    pub notes: &'a str,
    pub subtasks: &'a [&'a str],
    /// Total including the first occurrence. None means non-recurring.
    /// The decoder must reject unbounded series. A zero count is invalid.
    pub recurrence_count: Option<usize>,
    /// Lead time before the due time. Zero means at the due time.
    pub reminder_minutes: Option<u32>,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Denial {
    BindingMismatch,
    WipeFenced,
    Revoked,
    DeviceNotAllowed,
    InvalidPolicy,
    InvalidSyncKey,
    KeyExhausted,
    TooManyTasks,
    TooManyBytes,
    TooManySubtasks,
    InvalidRecurrence,
    TooManyOccurrences,
    InvalidReminder,
    TooManyReminders,
    InvalidSubject,
    InvalidNotes,
}

pub struct Guard {
    binding: Binding,
    current: SyncKey,
    closed: Option<Denial>,
}

impl Guard {
    /// Supply the committed collection key, zero only for initialization.
    pub fn new(binding: Binding, current: SyncKey) -> Result<Self, Denial> {
        if binding.tenant_id <= 0 {
            return Err(Denial::BindingMismatch);
        }
        Ok(Self {
            binding,
            current,
            closed: None,
        })
    }

    /// Refresh trusted device evidence on every attempt. Only the presented
    /// key comes from the client. Other collections may have advanced the
    /// server's last issued key since this collection was last synchronized.
    pub fn admit(
        &mut self,
        device: Device,
        policy: Policy,
        presented: SyncKey,
        last_issued: SyncKey,
        tasks: &[Task<'_>],
    ) -> Result<SyncKey, Denial> {
        // Foreign evidence cannot latch or inspect a terminal fence.
        if device.binding != self.binding || policy.tenant_id != self.binding.tenant_id {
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
        if device.state != Some(State::Allowed) {
            return Err(Denial::DeviceNotAllowed);
        }
        policy.validate()?;
        if presented != self.current || last_issued.0 < self.current.0 {
            return Err(Denial::InvalidSyncKey);
        }
        let next = SyncKey(last_issued.0.checked_add(1).ok_or(Denial::KeyExhausted)?);
        policy.check_batch(tasks)?;
        self.current = next;
        Ok(next)
    }
}

impl Policy {
    fn validate(self) -> Result<(), Denial> {
        if !(1..=MAX_WINDOW_SIZE as usize).contains(&self.max_tasks)
            || !(1..=wbxml::MAX_BODY_BYTES).contains(&self.max_utf8_bytes)
            || !(1..=MAX_SUBTASKS).contains(&self.max_subtasks)
            || !(1..=MAX_OCCURRENCES).contains(&self.max_occurrences)
            || !(1..=MAX_OCCURRENCES).contains(&self.max_reminders)
            || !(1..=MAX_REMINDER_MINUTES).contains(&self.max_reminder_minutes)
        {
            return Err(Denial::InvalidPolicy);
        }
        Ok(())
    }

    fn check_batch(self, tasks: &[Task<'_>]) -> Result<(), Denial> {
        if tasks.len() > self.max_tasks {
            return Err(Denial::TooManyTasks);
        }
        let mut bytes = self.max_utf8_bytes;
        let mut subtasks = self.max_subtasks;
        let mut occurrences = self.max_occurrences;
        let mut reminders = self.max_reminders;
        for task in tasks {
            let count = task.recurrence_count.unwrap_or(1);
            if count == 0 {
                return Err(Denial::InvalidRecurrence);
            }
            occurrences = occurrences
                .checked_sub(count)
                .ok_or(Denial::TooManyOccurrences)?;
            if let Some(minutes) = task.reminder_minutes {
                if minutes > self.max_reminder_minutes {
                    return Err(Denial::InvalidReminder);
                }
                reminders = reminders
                    .checked_sub(count)
                    .ok_or(Denial::TooManyReminders)?;
            }
            subtasks = subtasks
                .checked_sub(task.subtasks.len())
                .ok_or(Denial::TooManySubtasks)?;
            // Charge borrowed strings on every use, before scanning them.
            for subject in std::iter::once(task.subject).chain(task.subtasks.iter().copied()) {
                bytes = bytes
                    .checked_sub(subject.len())
                    .ok_or(Denial::TooManyBytes)?;
                if subject.len() > MAX_SUBJECT_BYTES
                    || subject.trim().is_empty()
                    || subject.chars().any(forbidden)
                {
                    return Err(Denial::InvalidSubject);
                }
            }
            bytes = bytes
                .checked_sub(task.notes.len())
                .ok_or(Denial::TooManyBytes)?;
            if task
                .notes
                .chars()
                .any(|c| !matches!(c, '\t' | '\r' | '\n') && forbidden(c))
            {
                return Err(Denial::InvalidNotes);
            }
        }
        Ok(())
    }
}

fn forbidden(c: char) -> bool {
    // is_control covers C0/C1 and DEL, but excludes Unicode format controls.
    c.is_control()
        || matches!(
            c,
            '\u{00ad}' | '\u{034f}' | '\u{0600}'..='\u{0605}' | '\u{061c}' | '\u{06dd}'
                | '\u{070f}' | '\u{0890}'..='\u{0891}' | '\u{08e2}' | '\u{180e}'
                | '\u{200b}'..='\u{200f}' | '\u{2028}'..='\u{202e}' | '\u{2060}'..='\u{206f}'
                | '\u{feff}' | '\u{fff9}'..='\u{fffb}' | '\u{110bd}' | '\u{110cd}'
                | '\u{13430}'..='\u{1343f}' | '\u{1bca0}'..='\u{1bca3}'
                | '\u{1d173}'..='\u{1d17a}' | '\u{e0000}'..='\u{e007f}'
        )
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::exchange_mobile_policy::{Enrollment, WipeLevel};
    use setjoin_contracts::ids::ActorId;

    const ZERO: SyncKey = SyncKey(0);
    const LAST: SyncKey = SyncKey(u64::MAX);
    const POLICY: Policy = Policy {
        tenant_id: 1,
        max_tasks: 2,
        max_utf8_bytes: 64,
        max_subtasks: 2,
        max_occurrences: 5,
        max_reminders: 4,
        max_reminder_minutes: 60,
    };
    const TASK: Task<'static> = Task {
        subject: "Review",
        notes: "",
        subtasks: &[],
        recurrence_count: None,
        reminder_minutes: None,
    };

    fn binding(tenant_id: i64, owner: i64, device: i64, generation: u64) -> Binding {
        Binding {
            tenant_id,
            enrollment: Enrollment::new(ActorId::new(owner).unwrap(), device, generation).unwrap(),
        }
    }

    fn fixture() -> (Guard, Device) {
        let device = Device {
            binding: binding(1, 2, 3, 4),
            state: Some(State::Allowed),
            remote_wipe: RemoteWipe::None,
        };
        (Guard::new(device.binding, ZERO).unwrap(), device)
    }

    #[test]
    fn terminal_states_preempt_bad_policy_keys_and_content_and_stay_closed() {
        for (state, remote_wipe, reason) in [
            (State::Revoked, RemoteWipe::None, Denial::Revoked),
            (
                State::WipeRequested(None),
                RemoteWipe::None,
                Denial::WipeFenced,
            ),
            (
                State::WipeAcknowledged(WipeLevel::Account),
                RemoteWipe::None,
                Denial::WipeFenced,
            ),
            (
                State::WipeExecuted(WipeLevel::Device),
                RemoteWipe::None,
                Denial::WipeFenced,
            ),
            (State::Revoked, RemoteWipe::Pending, Denial::WipeFenced),
            (State::Allowed, RemoteWipe::Acked, Denial::WipeFenced),
            (State::Allowed, RemoteWipe::Wiped, Denial::WipeFenced),
        ] {
            let (mut guard, live) = fixture();
            let stopped = Device {
                state: Some(state),
                remote_wipe,
                ..live
            };
            let bad = Policy {
                max_tasks: 0,
                ..POLICY
            };
            assert_eq!(
                guard.admit(stopped, bad, LAST, LAST, &[TASK; 3]),
                Err(reason)
            );
            assert_eq!(guard.admit(live, POLICY, ZERO, ZERO, &[]), Err(reason));
            assert_eq!(guard.current, ZERO);
        }
    }

    #[test]
    fn foreign_evidence_neither_closes_the_guard_nor_uses_the_key() {
        let (mut guard, live) = fixture();
        for tenant in [0, -1] {
            assert!(matches!(
                Guard::new(binding(tenant, 2, 3, 4), ZERO),
                Err(Denial::BindingMismatch)
            ));
        }
        for other in [
            binding(5, 2, 3, 4),
            binding(1, 5, 3, 4),
            binding(1, 2, 5, 4),
            binding(1, 2, 3, 5),
        ] {
            for remote_wipe in [RemoteWipe::None, RemoteWipe::Pending] {
                let device = Device {
                    binding: other,
                    remote_wipe,
                    ..live
                };
                assert_eq!(
                    guard.admit(device, POLICY, ZERO, ZERO, &[TASK]),
                    Err(Denial::BindingMismatch)
                );
            }
        }
        let foreign = Policy {
            tenant_id: 2,
            ..POLICY
        };
        assert_eq!(
            guard.admit(live, foreign, ZERO, ZERO, &[]),
            Err(Denial::BindingMismatch)
        );
        assert_eq!(
            guard.admit(live, POLICY, ZERO, ZERO, &[TASK]),
            Ok(SyncKey(1))
        );
    }

    #[test]
    fn empty_batches_require_live_access_and_valid_limits() {
        let (mut guard, live) = fixture();
        for state in [None, Some(State::Quarantined), Some(State::Blocked)] {
            let device = Device { state, ..live };
            assert_eq!(
                guard.admit(device, POLICY, ZERO, ZERO, &[]),
                Err(Denial::DeviceNotAllowed)
            );
        }
        for policy in [
            Policy {
                max_tasks: 0,
                ..POLICY
            },
            Policy {
                max_tasks: MAX_WINDOW_SIZE as usize + 1,
                ..POLICY
            },
            Policy {
                max_utf8_bytes: wbxml::MAX_BODY_BYTES + 1,
                ..POLICY
            },
            Policy {
                max_subtasks: MAX_SUBTASKS + 1,
                ..POLICY
            },
            Policy {
                max_occurrences: MAX_OCCURRENCES + 1,
                ..POLICY
            },
            Policy {
                max_reminders: usize::MAX,
                ..POLICY
            },
            Policy {
                max_reminder_minutes: MAX_REMINDER_MINUTES + 1,
                ..POLICY
            },
        ] {
            assert_eq!(
                guard.admit(live, policy, ZERO, ZERO, &[]),
                Err(Denial::InvalidPolicy)
            );
        }
        assert_eq!(guard.admit(live, POLICY, ZERO, ZERO, &[]), Ok(SyncKey(1)));
    }

    #[test]
    fn only_the_current_key_works_and_the_shared_issuer_cannot_wrap() {
        let (mut guard, live) = fixture();
        let first = guard
            .admit(live, POLICY, ZERO, SyncKey(6), &[TASK])
            .unwrap();
        assert_eq!(first, SyncKey(7));
        for (presented, issued) in [(ZERO, first), (SyncKey(8), SyncKey(8)), (first, ZERO)] {
            assert_eq!(
                guard.admit(live, POLICY, presented, issued, &[]),
                Err(Denial::InvalidSyncKey)
            );
        }
        assert_eq!(
            guard.admit(live, POLICY, first, LAST, &[]),
            Err(Denial::KeyExhausted)
        );
        assert_eq!(
            guard.admit(live, POLICY, first, SyncKey(u64::MAX - 1), &[]),
            Ok(LAST)
        );
        assert_eq!(
            guard.admit(live, POLICY, first, LAST, &[]),
            Err(Denial::InvalidSyncKey)
        );
        assert_eq!(
            guard.admit(live, POLICY, LAST, LAST, &[]),
            Err(Denial::KeyExhausted)
        );
        assert_eq!(guard.current, LAST);
    }

    #[test]
    fn charges_every_utf8_byte_and_subtask_even_for_repeated_strings() {
        let (mut guard, live) = fixture();
        let task = Task {
            subject: "é",
            notes: "📌\t\r\n",
            subtasks: &["中"],
            ..TASK
        };
        let exact = Policy {
            max_utf8_bytes: 24,
            ..POLICY
        };
        let short = Policy {
            max_utf8_bytes: 23,
            ..POLICY
        };
        let extra = Task {
            subtasks: &["a", "b"],
            ..task
        };
        assert_eq!(
            guard.admit(live, POLICY, ZERO, ZERO, &[task; 3]),
            Err(Denial::TooManyTasks)
        );
        assert_eq!(
            guard.admit(live, POLICY, ZERO, ZERO, &[task, extra]),
            Err(Denial::TooManySubtasks)
        );
        assert_eq!(
            guard.admit(live, short, ZERO, ZERO, &[task; 2]),
            Err(Denial::TooManyBytes)
        );
        assert_eq!(
            guard.admit(live, exact, ZERO, ZERO, &[task; 2]),
            Ok(SyncKey(1))
        );
    }

    #[test]
    fn recurrence_and_reminder_limits_apply_before_expansion() {
        let (mut guard, live) = fixture();
        let series = Task {
            recurrence_count: Some(4),
            reminder_minutes: Some(60),
            ..TASK
        };
        for (count, minutes, reason) in [
            (Some(0), None, Denial::InvalidRecurrence),
            (Some(usize::MAX), None, Denial::TooManyOccurrences),
            (Some(2), None, Denial::TooManyOccurrences),
            (None, Some(61), Denial::InvalidReminder),
            (None, Some(0), Denial::TooManyReminders),
        ] {
            let last = Task {
                recurrence_count: count,
                reminder_minutes: minutes,
                ..TASK
            };
            assert_eq!(
                guard.admit(live, POLICY, ZERO, ZERO, &[series, last]),
                Err(reason)
            );
        }
        assert_eq!(
            guard.admit(live, POLICY, ZERO, ZERO, &[series, TASK]),
            Ok(SyncKey(1))
        );
    }

    #[test]
    fn only_notes_allow_tab_and_line_breaks() {
        let oversized = "a".repeat(MAX_SUBJECT_BYTES + 1);
        let policy = Policy {
            max_utf8_bytes: 4096,
            ..POLICY
        };
        for text in ["", "  ", "a\tb", "a\rb", "a\nb", &oversized] {
            for task in [
                Task {
                    subject: text,
                    ..TASK
                },
                Task {
                    subtasks: &[text],
                    ..TASK
                },
            ] {
                assert_eq!(policy.check_batch(&[task]), Err(Denial::InvalidSubject));
            }
        }
        let exact = "a".repeat(MAX_SUBJECT_BYTES);
        assert_eq!(
            policy.check_batch(&[Task {
                subject: &exact,
                notes: "\t\r\n",
                ..TASK
            }]),
            Ok(())
        );
    }

    #[test]
    fn hidden_controls_are_rejected_without_echoing_content() {
        let hidden = "\0\u{7f}\u{85}\u{ad}\u{34f}\u{61c}\u{180e}\u{feff}\u{fff9}\u{1d173}";
        for ch in hidden
            .chars()
            .chain('\u{200b}'..='\u{200f}')
            .chain('\u{2028}'..='\u{202e}')
            .chain('\u{2060}'..='\u{206f}')
            .chain('\u{e0000}'..='\u{e007f}')
        {
            let text = format!("private{ch}text");
            let subject = Task {
                subject: &text,
                ..TASK
            };
            let subtask = Task {
                subtasks: &[&text],
                ..TASK
            };
            let notes = Task {
                notes: &text,
                ..TASK
            };
            for task in [subject, subtask] {
                assert_eq!(POLICY.check_batch(&[task]), Err(Denial::InvalidSubject));
            }
            assert_eq!(POLICY.check_batch(&[notes]), Err(Denial::InvalidNotes));
        }
    }
}
