//! T63. Saving a provider creates an inactive revision. Routing requires a
//! separate, current qualification, confirmation and matching readback.
use super::{endpoint, text, Access, Error, Scope};
use std::net::IpAddr;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Draft<'a> {
    pub scope: Scope,
    pub provider: &'a str,
    /// Zero for a new provider.
    pub expected_generation: i64,
    pub discovery: &'a str,
    pub wopi_base: &'a str,
    pub editor: &'a str,
    pub build: Option<&'a str>,
    pub private_hosts: &'a [&'a str],
    pub private_cidrs: &'a [&'a str],
    pub reason: &'a str,
}

fn private_network(value: &str) -> bool {
    let Some((address, prefix)) = value.split_once('/') else {
        return false;
    };
    let (Ok(ip), Ok(bits)) = (address.parse::<IpAddr>(), prefix.parse::<u8>()) else {
        return false;
    };
    match ip {
        IpAddr::V4(v) if v.is_private() => {
            let min = match v.octets().first() {
                Some(10) => 8,
                Some(172) => 12,
                _ => 16,
            };
            (min..=32).contains(&bits)
        }
        IpAddr::V6(v) => v.is_unique_local() && (7..=128).contains(&bits),
        _ => false,
    }
}

fn valid_list(values: &[&str], valid: fn(&str) -> bool) -> bool {
    if values.len() > 32 {
        return false;
    }
    let mut seen = std::collections::BTreeSet::new();
    values
        .iter()
        .all(|value| text(value, 253) && valid(value) && seen.insert(value.to_ascii_lowercase()))
}

pub struct SaveReview<'a>(Draft<'a>);
pub struct SaveRequest<'a>(Draft<'a>);

impl<'a> Draft<'a> {
    pub fn review(self, access: Access) -> Result<SaveReview<'a>, Error> {
        access.check(self.scope, access.office_manage)?;
        if self.provider != "collabora"
            || !(0..i64::MAX).contains(&self.expected_generation)
            || !text(self.reason, 512)
            || self.build.is_some_and(|v| !text(v, 128))
            || self.private_hosts.is_empty() != self.private_cidrs.is_empty()
            || !valid_list(self.private_hosts, |h| {
                matches!(url::Host::parse(h), Ok(url::Host::Domain(_)))
                    && h.split('.').all(|label| {
                        !label.is_empty()
                            && label.len() <= 63
                            && !label.starts_with('-')
                            && !label.ends_with('-')
                            && label
                                .bytes()
                                .all(|b| b.is_ascii_alphanumeric() || b == b'-')
                    })
            })
            || !valid_list(self.private_cidrs, private_network)
        {
            return Err(Error::Invalid);
        }
        for address in [self.discovery, self.wopi_base, self.editor] {
            let parsed = endpoint(address)?;
            let host = parsed.host_str().ok_or(Error::Invalid)?;
            if parsed.scheme() != "https"
                || !crate::http::webhooks::valid_webhook_url(address)
                || (host.ends_with(".local")
                    && !self
                        .private_hosts
                        .iter()
                        .any(|h| h.eq_ignore_ascii_case(host)))
            {
                return Err(Error::Invalid);
            }
        }
        Ok(SaveReview(self))
    }
}

impl<'a> SaveReview<'a> {
    pub fn draft(&self) -> &Draft<'a> {
        &self.0
    }

    pub fn back(self) -> Draft<'a> {
        self.0
    }

    pub fn confirm(self, access: Access) -> Result<SaveRequest<'a>, Error> {
        access.check(self.0.scope, access.office_manage)?;
        Ok(SaveRequest(self.0))
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Revision<'a> {
    pub scope: Scope,
    pub provider: &'a str,
    pub generation: i64,
    pub config_sha256: [u8; 32],
}

#[derive(Clone, Copy)]
pub struct Saved<'a> {
    draft: Draft<'a>,
    revision: Revision<'a>,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Route {
    ConnectedInactive,
    ActiveForScope,
    Unavailable,
}

#[derive(Clone, Copy, Debug)]
pub struct SaveReceipt<'a> {
    pub revision: Revision<'a>,
    pub route: Route,
    pub qualified: bool,
}

impl<'a> SaveRequest<'a> {
    pub fn payload(&self) -> &Draft<'a> {
        &self.0
    }

    pub fn saved(self, receipt: SaveReceipt<'a>) -> Result<Saved<'a>, Error> {
        let revision = receipt.revision;
        if receipt.route != Route::ConnectedInactive
            || receipt.qualified
            || revision.scope != self.0.scope
            || revision.provider != self.0.provider
            || self.0.expected_generation.checked_add(1) != Some(revision.generation)
            || revision.config_sha256 == [0; 32]
        {
            return Err(Error::Unconfirmed);
        }
        Ok(Saved {
            draft: self.0,
            revision,
        })
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Status {
    Pending,
    Failed,
    Passed,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Qualification<'a> {
    pub revision: Revision<'a>,
    pub id: [u8; 16],
    pub status: Status,
    pub expires_at: i64,
}

/// Current provider projection, including the provider's own qualification pointer.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Provider<'a> {
    pub revision: Revision<'a>,
    pub active_qualification: Option<[u8; 16]>,
    pub route: Route,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum SessionScope {
    All,
    Restricted,
}

pub struct ActivationReview<'a> {
    saved: Saved<'a>,
    qualification: Qualification<'a>,
}

impl<'a> Saved<'a> {
    pub fn edit(&self) -> Draft<'a> {
        Draft {
            expected_generation: self.revision.generation,
            reason: "",
            ..self.draft
        }
    }

    fn eligible(
        &self,
        access: Access,
        current: Provider<'a>,
        check: Qualification<'a>,
        now: i64,
    ) -> Result<(), Error> {
        access.check(self.revision.scope, access.office_manage)?;
        if current.revision != self.revision
            || check.revision != self.revision
            || current.route != Route::ConnectedInactive
            || current.active_qualification != Some(check.id)
            || check.id == [0; 16]
            || check.status != Status::Passed
            || now <= 0
            || check.expires_at <= now
            || self.revision.generation == i64::MAX
        {
            return Err(Error::Unqualified);
        }
        Ok(())
    }

    pub fn review_activation(
        &self,
        access: Access,
        current: Provider<'a>,
        check: Qualification<'a>,
        now: i64,
    ) -> Result<ActivationReview<'a>, Error> {
        self.eligible(access, current, check, now)?;
        Ok(ActivationReview {
            saved: *self,
            qualification: check,
        })
    }
}

pub struct ActivationRequest<'a> {
    review: ActivationReview<'a>,
    reason: &'a str,
}

impl<'a> ActivationReview<'a> {
    pub fn target(&self) -> (&Draft<'a>, Qualification<'a>, SessionScope) {
        (&self.saved.draft, self.qualification, SessionScope::All)
    }

    pub fn confirm(
        self,
        access: Access,
        current: Provider<'a>,
        check: Qualification<'a>,
        now: i64,
        reason: &'a str,
    ) -> Result<ActivationRequest<'a>, Error> {
        if !text(reason, 512) {
            return Err(Error::Invalid);
        }
        if self.qualification != check {
            return Err(Error::Stale);
        }
        self.saved.eligible(access, current, check, now)?;
        Ok(ActivationRequest {
            review: self,
            reason,
        })
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct ActivationReceipt<'a> {
    pub scope: Scope,
    pub provider: &'a str,
    pub generation: i64,
    pub qualification_id: [u8; 16],
    pub sessions: SessionScope,
    pub route: Route,
}

impl<'a> ActivationRequest<'a> {
    pub fn payload(&self) -> (Qualification<'a>, SessionScope, &str) {
        (self.review.qualification, SessionScope::All, self.reason)
    }

    /// The decoded active_for_scope receipt and the subsequent read must agree.
    pub fn verify(
        self,
        receipt: ActivationReceipt<'_>,
        refreshed: Provider<'_>,
    ) -> Result<(), Error> {
        let check = self.review.qualification;
        let generation = check
            .revision
            .generation
            .checked_add(1)
            .ok_or(Error::Invalid)?;
        let expected = Provider {
            revision: Revision {
                generation,
                ..check.revision
            },
            active_qualification: Some(check.id),
            route: Route::ActiveForScope,
        };
        if receipt.sessions != SessionScope::All
            || receipt.scope != check.revision.scope
            || receipt.provider != check.revision.provider
            || receipt.qualification_id != check.id
            || receipt.generation != generation
            || receipt.route != Route::ActiveForScope
            || refreshed != expected
        {
            return Err(Error::Unconfirmed);
        }
        Ok(())
    }
}
