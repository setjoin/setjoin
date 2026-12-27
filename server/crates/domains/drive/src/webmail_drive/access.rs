use super::{unique, Error, Item, Node, Text};

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub enum Capability {
    Traverse,
    ListChildren,
    ReadMetadata,
    Preview,
    Download,
    CreateChild,
    ModifyContent,
    Rename,
    Move,
    Delete,
    ManageAcl,
    ViewAudit,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub enum Preset {
    Viewer,
    Contributor,
    Editor,
    FolderManager,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub enum SubjectId {
    User(i64),
    Group(i64),
}

impl SubjectId {
    fn valid(self) -> bool {
        matches!(self, Self::User(id) | Self::Group(id) if id > 0)
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Subject {
    pub id: SubjectId,
    pub label: Text,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Grant {
    pub id: i64,
    pub subject: Subject,
    /// None denotes a custom grant.
    pub preset: Option<Preset>,
    pub anchor: Item,
    pub inherited: bool,
}

#[derive(Debug)]
pub struct Access {
    pub item: Item,
    pub epoch: i64,
    pub traverse_only: bool,
    pub can_manage: bool,
    pub writes_enabled: bool,
    pub governance_enabled: bool,
    pub inheritance_broken: bool,
    /// Only the actor's effective capabilities from the access response.
    pub effective: Vec<Capability>,
    pub grants: Vec<Grant>,
    pub presets: Vec<Preset>,
}

impl Access {
    pub(super) fn valid(&self, node: Node) -> bool {
        self.item.node == node
            && self.epoch >= 0
            && !self.traverse_only
            && unique(&self.effective, |cap| *cap)
            && unique(&self.presets, |preset| *preset)
            && unique(&self.grants, |grant| grant.id)
            && self.grants.iter().all(|grant| {
                grant.id > 0
                    && grant.subject.id.valid()
                    && if grant.inherited {
                        grant.anchor.folder
                            && grant.anchor.node.valid()
                            && grant.anchor.node.space == node.space
                            && grant.anchor.node != node
                    } else {
                        grant.anchor == self.item
                    }
            })
    }

    fn manages_acl(&self) -> bool {
        self.can_manage
            && self.writes_enabled
            && self.effective.len() <= super::MAX_ROWS
            && self.effective.contains(&Capability::ManageAcl)
    }

    pub(super) fn candidates(&self, rows: &[Subject]) -> bool {
        unique(rows, |subject| subject.id)
            && rows.iter().all(|subject| {
                subject.id.valid()
                    && (self.governance_enabled || matches!(subject.id, SubjectId::User(_)))
            })
    }

    pub(super) fn check(&self, edit: &Edit, candidates: &[Subject]) -> Result<(), Error> {
        if let Edit::Download(reason) = edit {
            if self.item.folder || !self.governance_enabled {
                return Err(Error::Denied);
            }
            return check_text(reason, 8, super::MAX_TEXT_BYTES);
        }
        if !self.manages_acl() {
            return Err(Error::Denied);
        }
        let allowed = match edit {
            Edit::FindSubjects(term) => return check_text(term, 2, 128),
            Edit::Grant(choice) => {
                candidates.contains(&choice.subject)
                    && self.presets.contains(&choice.preset)
                    && (!choice.subtree || self.item.folder)
            }
            Edit::Revoke(grant) => !grant.inherited && self.grants.contains(grant),
            Edit::Inheritance { break_inheritance } => {
                *break_inheritance != self.inheritance_broken
            }
            Edit::Download(_) => false,
        };
        if allowed {
            Ok(())
        } else {
            Err(Error::Denied)
        }
    }
}

fn check_text(value: &Text, min_chars: usize, max_bytes: usize) -> Result<(), Error> {
    let trimmed = value.as_str().trim();
    if trimmed.len() > max_bytes {
        Err(Error::Invalid)
    } else if trimmed.chars().count() < min_chars {
        Err(Error::TooShort)
    } else {
        Ok(())
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Choice {
    pub subject: Subject,
    pub preset: Preset,
    pub subtree: bool,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Edit {
    FindSubjects(Text),
    Grant(Choice),
    Revoke(Grant),
    Inheritance { break_inheritance: bool },
    Download(Text),
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Impact {
    pub epoch: i64,
    pub current_break: bool,
    pub requested_break: bool,
    pub changed: bool,
    pub nodes: u32,
    pub principals: u32,
    pub may_remove_offline_content: bool,
}

#[derive(Debug, PartialEq, Eq)]
pub struct DownloadRequest<'a> {
    pub file: Node,
    pub subject: SubjectId,
    pub capability: Capability,
    pub subtree: bool,
    pub duration_minutes: u16,
    pub reason: &'a str,
}
