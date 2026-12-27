use super::*;

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Action {
    CreateSpace(Text),
    CreateFolder(Text),
    Upload(Text),
    Trash(Item),
    Restore(Item),
    PermanentDelete(Item),
    RestoreVersion(i64),
    Access { epoch: i64, edit: Edit },
    BreakLock(Lock),
    RemoveDefault(Fallback),
}

impl Action {
    pub fn irreversible(&self) -> bool {
        matches!(self, Self::PermanentDelete(_))
    }

    pub fn includes_descendants(&self) -> bool {
        matches!(self, Self::PermanentDelete(item) | Self::Trash(item) | Self::Restore(item) if item.folder)
    }

    fn needs_preview(&self) -> bool {
        matches!(self, Self::BreakLock(_) | Self::RemoveDefault(_))
            || matches!(self, Self::Access { edit, .. } if !matches!(edit, Edit::Revoke(_)))
    }

    fn validate(&self, page: &Page, candidates: &[Subject]) -> Result<(), Error> {
        let allowed = match (self, page) {
            (Self::CreateSpace(_), Page::Spaces(_)) => true,
            (Self::CreateFolder(_) | Self::Upload(_), Page::Folder { writable, .. }) => *writable,
            (Self::Trash(item), Page::Folder { rows, .. }) => {
                rows.iter().any(|row| &row.item == item)
            }
            (Self::Restore(item) | Self::PermanentDelete(item), Page::Trash(rows)) => {
                rows.contains(item)
            }
            (Self::RestoreVersion(id), Page::Versions(ids)) => ids.contains(id),
            (Self::Access { epoch, edit }, Page::Access(access)) if *epoch == access.epoch => {
                return access.check(edit, candidates)
            }
            (Self::BreakLock(lock), Page::Locks(rows)) => rows.contains(lock),
            (Self::RemoveDefault(next), Page::Default(current)) => next == current,
            _ => false,
        };
        if allowed {
            Ok(())
        } else {
            Err(Error::Denied)
        }
    }
}

/// Retain the exact draft with the preview, confirmation and receipt callbacks.
/// Editing, even back to the same value, must start a new draft.
#[derive(Clone, Debug)]
pub struct Draft {
    read: Read,
    action: Arc<Action>,
}

impl Draft {
    pub fn selection(&self) -> &Selection {
        self.read.selection()
    }

    pub fn action(&self) -> &Action {
        &self.action
    }

    pub fn download(&self) -> Option<DownloadRequest<'_>> {
        let (
            Target::Access(file),
            Action::Access {
                edit: Edit::Download(reason),
                ..
            },
        ) = (&self.selection().target, self.action())
        else {
            return None;
        };
        Some(DownloadRequest {
            file: *file,
            subject: SubjectId::User(self.selection().scope.actor),
            capability: Capability::Download,
            subtree: false,
            duration_minutes: 60,
            reason: reason.as_str().trim(),
        })
    }
}

#[derive(Debug)]
pub enum Preview {
    Subjects(Vec<Subject>),
    Grant {
        subject: SubjectId,
        preset: Preset,
        subtree: bool,
        has_validity_limits: bool,
    },
    Inheritance(Impact),
    Requestable(bool),
    /// Fresh scoped read, with space membership rechecked.
    Locks {
        verified_space: i64,
        rows: Vec<Lock>,
    },
    Default(Fallback),
}

#[derive(Debug)]
pub enum Step {
    Checking,
    Candidates(Vec<Subject>),
    Review(Option<Impact>),
    Pending,
    Failed(Error),
    Unknown,
    Confirmed,
    Requested(i64),
    NeedsReread,
    FallbackChanged(Fallback),
}

#[derive(Debug)]
pub struct Dialog {
    pub draft: Draft,
    pub step: Step,
}

#[derive(Debug)]
pub enum Receipt {
    Failed(Error),
    Unknown,
    Committed,
    RequestPending(i64),
}

impl Panel {
    pub fn dialog(&self) -> Option<&Dialog> {
        self.dialog.as_ref()
    }

    fn active(&self, draft: &Draft) -> Result<&Step, Error> {
        self.check_read(&draft.read)?;
        self.dialog()
            .filter(|dialog| Arc::ptr_eq(&dialog.draft.action, &draft.action))
            .map(|dialog| &dialog.step)
            .ok_or(Error::Stale)
    }

    fn set_step(&mut self, step: Step) -> Result<(), Error> {
        self.dialog.as_mut().ok_or(Error::Stale)?.step = step;
        Ok(())
    }

    fn fail(&mut self, error: Error) -> Result<(), Error> {
        if error == Error::Revoked {
            self.revoke();
        } else {
            self.set_step(Step::Failed(error))?;
        }
        Err(error)
    }

    fn editable(&self) -> Result<(), Error> {
        match self.dialog().map(|dialog| &dialog.step) {
            None
            | Some(Step::Checking | Step::Review(_) | Step::Candidates(_) | Step::Failed(_)) => {
                Ok(())
            }
            _ => Err(Error::Busy),
        }
    }

    pub fn cancel(&mut self, draft: &Draft) -> Result<(), Error> {
        self.active(draft)?;
        self.editable()?;
        self.dialog = None;
        Ok(())
    }

    pub fn prepare(
        &mut self,
        read: &Read,
        action: Action,
        permitted: bool,
    ) -> Result<Draft, Error> {
        self.check_read(read)?;
        self.editable()?;
        let previous = self.dialog.take();
        let State::Ready(page) = &self.state else {
            return Err(Error::Stale);
        };
        if !permitted {
            return Err(Error::Denied);
        }
        let candidates = match previous.as_ref().map(|dialog| &dialog.step) {
            Some(Step::Candidates(rows)) => rows.as_slice(),
            _ => &[],
        };
        action.validate(page, candidates)?;
        let step = if action.needs_preview() {
            Step::Checking
        } else {
            Step::Review(None)
        };
        let draft = Draft {
            read: read.clone(),
            action: Arc::new(action),
        };
        self.dialog = Some(Dialog {
            draft: draft.clone(),
            step,
        });
        Ok(draft)
    }

    pub fn preview(
        &mut self,
        draft: &Draft,
        observed: &Selection,
        result: Result<Preview, Error>,
    ) -> Result<(), Error> {
        if !matches!(self.active(draft)?, Step::Checking) {
            return Err(Error::Stale);
        }
        if draft.selection() != observed {
            return self.fail(Error::Changed);
        }
        let preview = match result {
            Ok(preview) => preview,
            Err(error) => return self.fail(error),
        };
        let mut impact = None;
        match (draft.action(), preview) {
            (
                Action::Access {
                    edit: Edit::FindSubjects(_),
                    ..
                },
                Preview::Subjects(rows),
            ) if matches!(&self.state, State::Ready(Page::Access(access)) if access.candidates(&rows)) => {
                return self.set_step(Step::Candidates(rows))
            }
            (
                Action::Access {
                    edit: Edit::Grant(choice),
                    ..
                },
                Preview::Grant {
                    subject,
                    preset,
                    subtree,
                    has_validity_limits: false,
                },
            ) if choice.subject.id == subject
                && choice.preset == preset
                && choice.subtree == subtree => {}
            (
                Action::Access {
                    edit: Edit::Download(_),
                    ..
                },
                Preview::Requestable(true),
            ) => {}
            (
                Action::Access {
                    epoch,
                    edit: Edit::Inheritance { break_inheritance },
                },
                Preview::Inheritance(info),
            ) if info.epoch == *epoch
                && info.changed
                && info.requested_break == *break_inheritance
                && info.current_break != *break_inheritance =>
            {
                impact = Some(info)
            }
            (
                Action::BreakLock(lock),
                Preview::Locks {
                    verified_space,
                    rows,
                },
            ) if verified_space == lock.node.space
                && valid_locks(verified_space, &rows)
                && rows.contains(lock) => {}
            (Action::RemoveDefault(expected), Preview::Default(next)) if expected == &next => {}
            _ => return self.fail(Error::Changed),
        }
        self.set_step(Step::Review(impact))
    }

    /// Positive confirmation only. Recheck the live action gate at dispatch.
    pub fn confirm(&mut self, draft: &Draft, permitted: bool, now_ms: i64) -> Result<(), Error> {
        if !matches!(self.active(draft)?, Step::Review(_)) {
            return Err(Error::Stale);
        }
        if !permitted {
            return self.fail(Error::Denied);
        }
        if matches!(draft.action(), Action::BreakLock(lock) if !lock.active(now_ms)) {
            return self.fail(Error::Changed);
        }
        self.set_step(Step::Pending)
    }

    pub fn receive(
        &mut self,
        draft: &Draft,
        observed: &Selection,
        receipt: Receipt,
    ) -> Result<(), Error> {
        if !matches!(self.active(draft)?, Step::Pending) || observed != draft.selection() {
            return Err(Error::Stale);
        }
        let step = match (draft.action(), receipt) {
            (_, Receipt::Failed(error)) => return self.fail(error),
            (
                Action::Access {
                    edit: Edit::Download(_),
                    ..
                },
                Receipt::RequestPending(id),
            ) if id > 0 => Step::Requested(id),
            (
                Action::Access {
                    edit: Edit::Download(_),
                    ..
                },
                _,
            ) => Step::Unknown,
            (Action::RemoveDefault(_), Receipt::Committed) => Step::NeedsReread,
            (_, Receipt::Committed) => Step::Confirmed,
            _ => Step::Unknown,
        };
        self.set_step(step)
    }

    pub fn verify_removal(
        &mut self,
        draft: &Draft,
        observed: &Selection,
        removed: bool,
        effective: &Fallback,
    ) -> Result<(), Error> {
        let (Step::NeedsReread, Target::Default(rule), Action::RemoveDefault(expected)) =
            (self.active(draft)?, &observed.target, draft.action())
        else {
            return Err(Error::Stale);
        };
        if observed != draft.selection() || !removed || !effective.valid(rule) {
            return Err(Error::Changed);
        }
        self.set_step(if effective == expected {
            Step::Confirmed
        } else {
            Step::FallbackChanged(effective.clone())
        })
    }
}
