//! T66. Keep one console per authenticated view. Carry the opaque request
//! alongside each response, including failures and empty delivery lists.
use super::{endpoint, Access, Error, Read, Scope, SystemAccess};
use crate::webhooks::{create_refusal, is_known_event_type, CATALOG};
use std::collections::BTreeSet;

const MAX_SUBSCRIPTIONS: usize = 512;
const MAX_DELIVERIES: usize = 200;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Audience {
    Personal,
    Organization,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct Target {
    pub url: String,
    pub audience: Audience,
    pub events: Vec<String>,
}

impl Target {
    fn validate(&self) -> Result<(), Error> {
        endpoint(&self.url)?;
        if !crate::http::webhooks::valid_webhook_url(&self.url)
            || self.events.len() > CATALOG.len()
            || self.events.iter().any(|e| e.len() > 128)
        {
            return Err(Error::Invalid);
        }
        let scope = match self.audience {
            Audience::Personal => "self",
            Audience::Organization => "organization",
        };
        create_refusal(&self.url, &self.events, scope).map_err(|_| Error::Invalid)
    }
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct Subscription {
    pub tenant: i64,
    pub id: i64,
    pub owner: i64,
    pub target: Target,
    pub active: bool,
}

#[derive(Debug, Eq, PartialEq)]
pub struct Delivery {
    pub id: i64,
    pub event: String,
    pub status: DeliveryStatus,
    pub created_at: i64,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum DeliveryStatus {
    Success,
    Failed,
    Exhausted,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Request {
    scope: Scope,
    sequence: u64,
}

struct Log {
    request: Request,
    subscription: i64,
    rows: Read<Vec<Delivery>>,
}

pub enum Action {
    Create(Target),
    Rotate(i64),
    Delete(i64),
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Effect {
    Create,
    /// On success, replace the receiver's verification secret before the next delivery.
    RotateOnSuccess,
    StopDelivery,
}

#[derive(Clone)]
pub struct Review {
    scope: Scope,
    sequence: u64,
    effect: Effect,
    id: Option<i64>,
    target: Target,
}

impl Review {
    pub fn details(&self) -> (Effect, Option<i64>, &Target) {
        (self.effect, self.id, &self.target)
    }
}

/// Response metadata includes the addressed subscription for rotate/delete.
pub enum Receipt {
    Failed,
    Created {
        id: i64,
        url: String,
        audience: Audience,
        secret: String,
    },
    Rotated {
        id: i64,
        secret: String,
    },
    Deleted {
        id: i64,
    },
}

/// Deliberately neither Clone nor Debug. The console never retains a secret.
pub struct ShowOnce(String);

impl ShowOnce {
    fn new(secret: String) -> Result<Self, Error> {
        if secret.len() != 64 || !secret.bytes().all(|b| b.is_ascii_hexdigit()) {
            return Err(Error::Unconfirmed);
        }
        Ok(Self(secret))
    }

    pub fn reveal(self) -> String {
        self.0
    }
}

pub enum Outcome {
    Created {
        subscription: Created,
        secret: ShowOnce,
    },
    Rotated(ShowOnce),
    Deleted,
}

pub struct Created {
    scope: Scope,
    id: i64,
    target: Target,
}

impl Created {
    pub fn id(&self) -> i64 {
        self.id
    }

    pub fn active(&self, access: Access, console: &Console) -> Result<bool, Error> {
        access.check(self.scope, access.system != SystemAccess::None)?;
        let row = console.find(access, self.id)?;
        if row.owner != self.scope.actor || row.target != self.target {
            return Err(Error::Unconfirmed);
        }
        Ok(row.active)
    }
}

pub struct Console {
    scope: Scope,
    sequence: u64,
    list: Read<Vec<Subscription>>,
    listing: Option<Request>,
    log: Option<Log>,
    pending: Option<(Request, Review)>,
}

impl Console {
    pub fn new(access: Access) -> Result<Self, Error> {
        access.check(access.scope, access.system != SystemAccess::None)?;
        Ok(Self {
            scope: access.scope,
            sequence: 0,
            list: Read::Loading,
            listing: None,
            log: None,
            pending: None,
        })
    }

    fn request(&mut self) -> Result<Request, Error> {
        self.sequence = self.sequence.checked_add(1).ok_or(Error::Invalid)?;
        Ok(Request {
            scope: self.scope,
            sequence: self.sequence,
        })
    }

    pub fn subscriptions(&self, access: Access) -> Result<&[Subscription], Error> {
        access.check(self.scope, access.system != SystemAccess::None)?;
        Ok(self.list.ready()?.as_slice())
    }

    pub fn load(&mut self, access: Access) -> Result<Request, Error> {
        access.check(self.scope, access.system != SystemAccess::None)?;
        if self.pending.is_some() {
            return Err(Error::Busy);
        }
        let request = self.request()?;
        self.listing = Some(request);
        self.log = None;
        self.list = Read::Loading;
        Ok(request)
    }

    pub fn loaded(
        &mut self,
        access: Access,
        request: Request,
        result: Option<Vec<Subscription>>,
    ) -> Result<(), Error> {
        access.check(self.scope, access.system != SystemAccess::None)?;
        if self.listing != Some(request) {
            return Err(Error::Stale);
        }
        self.listing = None;
        self.list = Read::Failed;
        let rows = result.ok_or(Error::Failed)?;
        if rows.len() > MAX_SUBSCRIPTIONS {
            return Err(Error::Invalid);
        }
        let mut ids = BTreeSet::new();
        for row in &rows {
            if row.tenant != self.scope.tenant
                || (row.target.audience == Audience::Personal && row.owner != self.scope.actor)
            {
                return Err(Error::Denied);
            }
            if row.id <= 0 || row.owner <= 0 || !ids.insert(row.id) {
                return Err(Error::Invalid);
            }
            row.target.validate()?;
        }
        self.list = Read::Ready(rows);
        Ok(())
    }

    fn find(&self, access: Access, id: i64) -> Result<&Subscription, Error> {
        self.subscriptions(access)?
            .iter()
            .find(|row| row.id == id)
            .ok_or(Error::Stale)
    }

    pub fn select(&mut self, access: Access, id: i64) -> Result<Request, Error> {
        self.find(access, id)?;
        let request = self.request()?;
        self.log = Some(Log {
            request,
            subscription: id,
            rows: Read::Loading,
        });
        Ok(request)
    }

    pub fn log(&self, access: Access) -> Result<(&Subscription, &Read<Vec<Delivery>>), Error> {
        let log = self.log.as_ref().ok_or(Error::Stale)?;
        Ok((self.find(access, log.subscription)?, &log.rows))
    }

    pub fn delivered(
        &mut self,
        access: Access,
        request: Request,
        id: i64,
        result: Option<Vec<Delivery>>,
    ) -> Result<(), Error> {
        access.check(self.scope, access.system != SystemAccess::None)?;
        let log = self.log.as_mut().ok_or(Error::Stale)?;
        if log.request != request || log.subscription != id || !matches!(log.rows, Read::Loading) {
            return Err(Error::Stale);
        }
        log.rows = Read::Failed;
        let rows = result.ok_or(Error::Failed)?;
        let mut ids = BTreeSet::new();
        if rows.len() > MAX_DELIVERIES
            || rows.iter().any(|row| {
                row.id <= 0
                    || !ids.insert(row.id)
                    || row.created_at <= 0
                    || row.event.len() > 128
                    || !is_known_event_type(&row.event)
            })
        {
            return Err(Error::Invalid);
        }
        log.rows = Read::Ready(rows);
        Ok(())
    }

    pub fn review(&self, access: Access, action: Action) -> Result<Review, Error> {
        access.check(self.scope, access.can_configure())?;
        self.list.ready()?;
        if self.pending.is_some() {
            return Err(Error::Busy);
        }
        let (effect, id, target) = match action {
            Action::Create(target) => {
                target.validate()?;
                (Effect::Create, None, target)
            }
            Action::Rotate(id) | Action::Delete(id) => {
                let row = self.find(access, id)?;
                if row.owner != self.scope.actor {
                    return Err(Error::Denied);
                }
                let effect = if matches!(action, Action::Rotate(_)) {
                    Effect::RotateOnSuccess
                } else {
                    Effect::StopDelivery
                };
                (effect, Some(id), row.target.clone())
            }
        };
        Ok(Review {
            scope: self.scope,
            sequence: self.sequence,
            effect,
            id,
            target,
        })
    }

    pub fn submit(&mut self, access: Access, review: &Review) -> Result<Request, Error> {
        access.check(self.scope, access.can_configure())?;
        if self.pending.is_some() {
            return Err(Error::Busy);
        }
        if review.scope != self.scope || review.sequence != self.sequence {
            return Err(Error::Stale);
        }
        self.list.ready()?;
        if let Some(id) = review.id {
            let row = self.find(access, id)?;
            if row.owner != self.scope.actor || row.target != review.target {
                return Err(Error::Stale);
            }
        }
        let request = self.request()?;
        self.pending = Some((request, review.clone()));
        Ok(request)
    }

    pub fn settle(
        &mut self,
        access: Access,
        request: Request,
        receipt: Receipt,
    ) -> Result<Outcome, Error> {
        access.check(self.scope, access.can_configure())?;
        if self.pending.as_ref().map(|(token, _)| *token) != Some(request) {
            return Err(Error::Stale);
        }
        let (_, review) = self.pending.take().ok_or(Error::Stale)?;
        match (review.effect, receipt) {
            (_, Receipt::Failed) => Err(Error::Failed),
            (
                Effect::Create,
                Receipt::Created {
                    id,
                    url,
                    audience,
                    secret,
                },
            ) if id > 0
                && url.len() <= 2048
                && url == review.target.url
                && audience == review.target.audience
                && !self.list.ready()?.iter().any(|row| row.id == id) =>
            {
                let secret = ShowOnce::new(secret)?;
                // Creation has no isActive field. Require a new list for status.
                self.list = Read::Loading;
                self.log = None;
                let subscription = Created {
                    scope: self.scope,
                    id,
                    target: review.target,
                };
                Ok(Outcome::Created {
                    subscription,
                    secret,
                })
            }
            (Effect::RotateOnSuccess, Receipt::Rotated { id, secret }) if Some(id) == review.id => {
                Ok(Outcome::Rotated(ShowOnce::new(secret)?))
            }
            (Effect::StopDelivery, Receipt::Deleted { id }) if Some(id) == review.id => {
                let Read::Ready(rows) = &mut self.list else {
                    return Err(Error::Stale);
                };
                rows.retain(|row| row.id != id);
                if self.log.as_ref().is_some_and(|log| log.subscription == id) {
                    self.log = None;
                }
                Ok(Outcome::Deleted)
            }
            _ => Err(Error::Unconfirmed),
        }
    }
}
