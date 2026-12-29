//! Opt-in, in-memory Stage B guard for textual configuration secrets.
//! Share one guard per secret. The host owns durable generation state, live
//! authorization and a trusted nondecreasing clock in Unix seconds.
#![forbid(unsafe_code)]

use ring::digest::{digest, SHA256};
use std::fmt;
use zeroize::Zeroizing;

pub const MIN_KEY_TOKEN_BYTES: usize = 16;
pub const MAX_SECRET_BYTES: usize = 4096;
pub const MAX_OVERLAP_SECS: i64 = 86_400;

#[derive(Clone, Copy, Eq, PartialEq)]
pub enum SecretKind {
    Key,
    Token,
    Dsn,
}

#[derive(Clone, Copy, Eq, PartialEq)]
pub struct SecretScope {
    pub tenant_id: i64,
    pub owner_id: i64,
    pub secret_id: i64,
    pub kind: SecretKind,
}

#[derive(Clone, Copy, Eq, PartialEq)]
pub enum Permission {
    Denied,
    Read,
    Rotate,
}

/// Supply independently verified, current evidence on every call. Use
/// `Denied` for absent or revoked grants. Never populate from request claims.
#[derive(Clone, Copy)]
pub struct Grant {
    pub actor_id: i64,
    pub scope: SecretScope,
    pub active_generation: i64,
    pub permission: Permission,
}

/// No input, parser diagnostics or error sources cross this boundary.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Denial {
    InvalidBinding,
    InvalidMaterial,
    Forbidden,
    InvalidGeneration,
    InvalidOverlap,
    InvalidTime,
}

impl fmt::Display for Denial {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "secret operation denied ({self:?})")
    }
}

impl std::error::Error for Denial {}

/// One validated generation. No implicit dereference, serialization or raw getter.
pub struct SecretMaterial {
    scope: SecretScope,
    generation: i64,
    bytes: Zeroizing<Vec<u8>>,
}

impl fmt::Debug for SecretMaterial {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("[REDACTED]")
    }
}

impl fmt::Display for SecretMaterial {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        fmt::Debug::fmt(self, f)
    }
}

impl SecretMaterial {
    /// Check the byte budget before copying. The caller owns the source buffer.
    pub fn new(scope: SecretScope, generation: i64, raw: &[u8]) -> Result<Self, Denial> {
        if scope.tenant_id <= 0 || scope.owner_id <= 0 || scope.secret_id <= 0 {
            return Err(Denial::InvalidBinding);
        }
        if generation <= 0 {
            return Err(Denial::InvalidGeneration);
        }
        if raw.is_empty() || raw.len() > MAX_SECRET_BYTES || !raw.iter().all(u8::is_ascii_graphic) {
            return Err(Denial::InvalidMaterial);
        }
        let text = std::str::from_utf8(raw).map_err(|_| Denial::InvalidMaterial)?;
        let valid = match scope.kind {
            SecretKind::Key => raw.len() >= MIN_KEY_TOKEN_BYTES,
            SecretKind::Token => {
                let body = text.trim_end_matches('=');
                body.len() >= MIN_KEY_TOKEN_BYTES
                    && text.len() - body.len() <= 2
                    && body
                        .bytes()
                        .all(|b| unreserved(b) || matches!(b, b'+' | b'/'))
            }
            SecretKind::Dsn => valid_postgres_uri(text),
        };
        if !valid {
            return Err(Denial::InvalidMaterial);
        }
        Ok(Self {
            scope,
            generation,
            bytes: Zeroizing::new(raw.to_vec()),
        })
    }

    fn same_value(&self, other: &Self) -> bool {
        digest(&SHA256, &self.bytes).as_ref() == digest(&SHA256, &other.bytes).as_ref()
    }
}

fn unreserved(b: u8) -> bool {
    b.is_ascii_alphanumeric() || matches!(b, b'-' | b'.' | b'_' | b'~')
}

// Restricted URI components. Reject incomplete escapes and encoded control bytes.
fn scan_component(value: &str, mut emit: impl FnMut(char)) -> bool {
    let mut bytes = value.bytes();
    while let Some(b) = bytes.next() {
        if b == b'%' {
            let mut digit = || bytes.next().and_then(|b| char::from(b).to_digit(16));
            let (Some(high), Some(low)) = (digit(), digit()) else {
                return false;
            };
            let decoded = high * 16 + low;
            if !(0x20..=0x7e).contains(&decoded) {
                return false;
            }
            emit(char::from(decoded as u8));
        } else if unreserved(b) {
            emit(char::from(b));
        } else {
            return false;
        }
    }
    !value.is_empty()
}

fn component(value: &str) -> bool {
    scan_component(value, |_| {})
}

fn valid_port(port: &str) -> bool {
    port.bytes().all(|b| b.is_ascii_digit()) && matches!(port.parse::<u16>(), Ok(1..))
}

fn valid_host(host: &str) -> bool {
    if host.bytes().all(|b| b.is_ascii_digit() || b == b'.') {
        return host.parse::<std::net::Ipv4Addr>().is_ok();
    }
    host.len() <= 253
        && host.split('.').all(|label| {
            (1..=63).contains(&label.len())
                && !label.starts_with('-')
                && !label.ends_with('-')
                && label
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || b == b'-')
        })
}

// Single-host PostgreSQL URI profile. The driver still owns connection semantics.
fn valid_postgres_uri(text: &str) -> bool {
    let Some(rest) = text
        .strip_prefix("postgresql://")
        .or_else(|| text.strip_prefix("postgres://"))
    else {
        return false;
    };
    let Some((authority, path)) = rest.split_once('/') else {
        return false;
    };
    let endpoint = if let Some((user_info, endpoint)) = authority.split_once('@') {
        if !user_info.split_once(':').map_or_else(
            || component(user_info),
            |(user, password)| component(user) && component(password),
        ) {
            return false;
        }
        endpoint
    } else {
        authority
    };
    let (host, mut has_port) = if let Some((host, port)) = endpoint.split_once(':') {
        if !valid_port(port) {
            return false;
        }
        (host, true)
    } else {
        (endpoint, false)
    };
    if !valid_host(host) {
        return false;
    }
    let Some((database, query)) = path.split_once('?') else {
        return component(path);
    };
    if !component(database) {
        return false;
    }
    let mut decoded = Zeroizing::new(String::with_capacity(query.len()));
    for pair in query.split('&') {
        let Some((name, value)) = pair.split_once('=') else {
            return false;
        };
        decoded.clear();
        if !scan_component(name, |ch| decoded.push(ch.to_ascii_lowercase())) {
            return false;
        }
        match decoded.as_str() {
            "host" | "hostaddr" => return false,
            "port" if has_port => return false,
            "port" => {
                decoded.clear();
                if !scan_component(value, |ch| decoded.push(ch)) || !valid_port(&decoded) {
                    return false;
                }
                has_port = true;
            }
            _ if !component(value) => return false,
            _ => {}
        }
    }
    true
}

/// Only the current generation and at most one retiring generation are retained.
pub struct RotationGuard {
    current: SecretMaterial,
    previous: Option<(SecretMaterial, i64)>,
    last_now: i64,
}

impl fmt::Debug for RotationGuard {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("RotationGuard([REDACTED])")
    }
}

impl fmt::Display for RotationGuard {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        fmt::Debug::fmt(self, f)
    }
}

impl RotationGuard {
    /// Bootstrap from the authoritative active generation, with no overlap.
    pub fn new(current: SecretMaterial, now: i64) -> Result<Self, Denial> {
        if now < 0 {
            return Err(Denial::InvalidTime);
        }
        Ok(Self {
            current,
            previous: None,
            last_now: now,
        })
    }

    fn authorize(&mut self, grant: Grant, required: Permission, now: i64) -> Result<(), Denial> {
        if now < self.last_now {
            return Err(Denial::InvalidTime);
        }
        // Even a denied attempt at the deadline must prevent resurrection.
        self.last_now = now;
        if self
            .previous
            .as_ref()
            .is_some_and(|(_, until)| now >= *until)
        {
            self.previous = None;
        }
        if grant.permission != required
            || grant.actor_id != self.current.scope.owner_id
            || grant.scope != self.current.scope
            || grant.active_generation != self.current.generation
        {
            return Err(Denial::Forbidden);
        }
        Ok(())
    }

    /// Deliver precisely the requested generation to a trusted consumer.
    /// Never log, return or retain the borrowed plaintext in the callback.
    pub fn with_secret(
        &mut self,
        grant: Grant,
        generation: i64,
        now: i64,
        consume: impl FnOnce(&[u8]),
    ) -> Result<(), Denial> {
        self.authorize(grant, Permission::Read, now)?;
        let material = if generation == self.current.generation {
            &self.current
        } else {
            self.previous
                .as_ref()
                .map(|(old, _)| old)
                .filter(|old| old.generation == generation)
                .ok_or(Denial::Forbidden)?
        };
        consume(&material.bytes);
        Ok(())
    }

    /// Require the exact successor. Zero overlap immediately retires all older
    /// material. A positive overlap cannot stack or extend an existing window.
    pub fn rotate(
        &mut self,
        grant: Grant,
        next: SecretMaterial,
        overlap_secs: i64,
        now: i64,
    ) -> Result<(), Denial> {
        self.authorize(grant, Permission::Rotate, now)?;
        if next.scope != self.current.scope {
            return Err(Denial::Forbidden);
        }
        if self.current.generation.checked_add(1) != Some(next.generation) {
            return Err(Denial::InvalidGeneration);
        }
        if !(0..=MAX_OVERLAP_SECS).contains(&overlap_secs)
            || (overlap_secs > 0 && self.previous.is_some())
        {
            return Err(Denial::InvalidOverlap);
        }
        let until = now.checked_add(overlap_secs).ok_or(Denial::InvalidTime)?;
        if next.same_value(&self.current)
            || self
                .previous
                .as_ref()
                .is_some_and(|(old, _)| next.same_value(old))
        {
            return Err(Denial::InvalidMaterial);
        }
        let old = std::mem::replace(&mut self.current, next);
        self.previous = (overlap_secs > 0).then_some((old, until));
        Ok(())
    }
}

#[cfg(test)]
mod tests;
