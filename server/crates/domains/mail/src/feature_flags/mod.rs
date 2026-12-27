//! W23 (#913). Pure review and receipt checks on decoded admin projections.
//! Supply fresh, trusted grants and an auth generation unique to this session.
//! Dropping a review cancels it. No action here writes or grants authority.
#![forbid(unsafe_code)]

pub mod office;
pub mod switches;
pub mod webhooks;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Error {
    Invalid,
    Denied,
    Loading,
    Failed,
    Stale,
    Busy,
    Unqualified,
    Unconfirmed,
}

#[derive(Debug, Eq, PartialEq)]
pub enum Read<T> {
    Loading,
    Failed,
    Ready(T),
}

impl<T> Read<T> {
    pub fn ready(&self) -> Result<&T, Error> {
        match self {
            Self::Loading => Err(Error::Loading),
            Self::Failed => Err(Error::Failed),
            Self::Ready(value) => Ok(value),
        }
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Scope {
    pub tenant: i64,
    pub actor: i64,
    pub auth_generation: u64,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum SystemAccess {
    None,
    Read,
    Configure,
    ConfigureOrganization,
}

#[derive(Clone, Copy, Debug)]
pub struct Access {
    pub scope: Scope,
    pub system: SystemAccess,
    pub office_manage: bool,
}

impl Access {
    fn check(self, scope: Scope, granted: bool) -> Result<(), Error> {
        if scope.tenant <= 0 || scope.actor <= 0 || scope.auth_generation == 0 {
            return Err(Error::Invalid);
        }
        if scope != self.scope || !granted {
            return Err(Error::Denied);
        }
        Ok(())
    }

    fn can_configure(self) -> bool {
        matches!(
            self.system,
            SystemAccess::Configure | SystemAccess::ConfigureOrganization
        )
    }
}

fn text(value: &str, limit: usize) -> bool {
    !value.is_empty()
        && value.len() <= limit
        && value.trim() == value
        && !value.chars().any(char::is_control)
}

fn endpoint(raw: &str) -> Result<url::Url, Error> {
    if !text(raw, 2048) || raw.contains(char::is_whitespace) || raw.contains('\\') {
        return Err(Error::Invalid);
    }
    let authority = raw
        .strip_prefix("https://")
        .or_else(|| raw.strip_prefix("http://"))
        .and_then(|rest| rest.split(['/', '?', '#']).next())
        .ok_or(Error::Invalid)?;
    if authority.is_empty() || authority.contains('@') || authority.ends_with(':') {
        return Err(Error::Invalid);
    }
    let parsed = url::Url::parse(raw).map_err(|_| Error::Invalid)?;
    if !parsed.has_host()
        || !parsed.username().is_empty()
        || parsed.password().is_some()
        || parsed.fragment().is_some()
        || parsed.port() == Some(0)
    {
        return Err(Error::Invalid);
    }
    Ok(parsed)
}

#[cfg(test)]
mod tests;
