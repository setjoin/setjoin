//! Stage B fixture admission and deterministic, tenant-separated PostgreSQL IDs.
//! This module neither connects to PostgreSQL nor issues principals.

use std::collections::BTreeMap;
use std::env;
use std::fmt;
use std::net::Ipv4Addr;

/// Errors deliberately carry no connection details.
#[derive(Debug, PartialEq, Eq)]
pub enum FixtureError {
    UnsafeDsn,
    UtcRequired,
    DatabaseMismatch,
    TenantExhausted,
}

impl fmt::Display for FixtureError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::UnsafeDsn => "TEST_DB_DSN must name an allowed local test database",
            Self::UtcRequired => "TZ, PGTZ and the PostgreSQL session must all use UTC",
            Self::DatabaseMismatch => "the fixture session database differs from TEST_DB_DSN",
            Self::TenantExhausted => "the tenant has exhausted its fixture ID range",
        })
    }
}

impl std::error::Error for FixtureError {}

/// A preflighted connection string. Keep it out of diagnostics, including Debug.
pub struct FixtureTarget {
    dsn: String,
    database: String,
}

impl FixtureTarget {
    /// Require explicit TEST_DB_DSN, TZ and PGTZ. Never fall back to a runtime DSN.
    pub fn from_env() -> Result<Self, FixtureError> {
        Self::from_settings(
            env::var("TEST_DB_DSN").ok(),
            env::var("TZ").as_deref().ok(),
            env::var("PGTZ").as_deref().ok(),
        )
    }

    fn from_settings(
        dsn: Option<String>,
        tz: Option<&str>,
        pgtz: Option<&str>,
    ) -> Result<Self, FixtureError> {
        if tz != Some("UTC") || pgtz != Some("UTC") {
            return Err(FixtureError::UtcRequired);
        }
        let dsn = dsn.ok_or(FixtureError::UnsafeDsn)?;
        let database = test_database(&dsn)
            .ok_or(FixtureError::UnsafeDsn)?
            .to_owned();
        Ok(Self { dsn, database })
    }

    /// Connect with this exact value and no overrides.
    pub fn dsn(&self) -> &str {
        &self.dsn
    }

    /// Supply current_database() and current_setting('TimeZone') from the fixture session.
    pub fn into_allocator(
        self,
        current_database: &str,
        session_timezone: &str,
    ) -> Result<FixtureAllocator, FixtureError> {
        if current_database != self.database {
            return Err(FixtureError::DatabaseMismatch);
        }
        if session_timezone != "UTC" {
            return Err(FixtureError::UtcRequired);
        }
        Ok(FixtureAllocator {
            next: BTreeMap::new(),
        })
    }
}

// Accept a narrow subset of PostgreSQL URLs. Reject ambiguous authorities, encoded
// delimiters and option overrides instead of guessing how the driver will parse them.
fn test_database(dsn: &str) -> Option<&str> {
    let url = dsn
        .strip_prefix("postgres://")
        .or_else(|| dsn.strip_prefix("postgresql://"))?;
    let (authority, path) = url.split_once('/')?;
    let database = path.strip_suffix("?sslmode=disable").unwrap_or(path);
    if !matches!(database, "mailserver_test" | "setjoin_test") {
        return None;
    }

    let endpoint = if let Some((userinfo, endpoint)) = authority.split_once('@') {
        let unreserved = |s: &str| {
            !s.is_empty()
                && s.bytes()
                    .all(|b| b.is_ascii_alphanumeric() || b"-._~".contains(&b))
        };
        let valid = match userinfo.split_once(':') {
            Some((user, password)) => unreserved(user) && unreserved(password),
            None => unreserved(userinfo),
        };
        if !valid {
            return None;
        }
        endpoint
    } else {
        authority
    };
    let host = if let Some((host, port)) = endpoint.split_once(':') {
        if !port.bytes().all(|b| b.is_ascii_digit()) || port.parse::<u16>().ok()? == 0 {
            return None;
        }
        host
    } else {
        endpoint
    };
    (host == "localhost" || host.parse::<Ipv4Addr>() == Ok(Ipv4Addr::LOCALHOST)).then_some(database)
}

/// One allocator per isolated fixture run. Each tenant gets two adjacent half-open ranges.
pub struct FixtureAllocator {
    next: BTreeMap<u32, i64>,
}

const PAIRS_PER_TENANT: i64 = 1_000;
const FIRST_ID: i64 = 1_000_000;
const TENANT_WIDTH: i64 = 2 * PAIRS_PER_TENANT;

// Keep the last ID in PostgreSQL BIGINT even if the range constants change.
const _: () = assert!(FIRST_ID > 0 && PAIRS_PER_TENANT > 0);
const _: () = assert!((i64::MAX - FIRST_ID) / TENANT_WIDTH > u32::MAX as i64);

impl FixtureAllocator {
    /// Allocate a fresh pair or refuse before either ID can cross its range boundary.
    pub fn allocate(&mut self, tenant: u32) -> Result<FixtureIds, FixtureError> {
        let offset = self.next.entry(tenant).or_default();
        if *offset >= PAIRS_PER_TENANT {
            return Err(FixtureError::TenantExhausted);
        }
        let start = FIRST_ID + i64::from(tenant) * TENANT_WIDTH;
        let user_id = start + *offset;
        *offset += 1;
        Ok(FixtureIds {
            user_id,
            mailbox_id: user_id + PAIRS_PER_TENANT,
        })
    }
}

/// A pair with user_id != mailbox_id, constructible only through the allocator.
#[derive(Debug, PartialEq, Eq)]
pub struct FixtureIds {
    user_id: i64,
    mailbox_id: i64,
}

impl FixtureIds {
    pub fn user_id(&self) -> i64 {
        self.user_id
    }

    pub fn mailbox_id(&self) -> i64 {
        self.mailbox_id
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::BTreeSet;

    const DSN: &str = "postgres://localhost/mailserver_test";
    const UTC: Option<&str> = Some("UTC");

    fn target() -> Result<FixtureTarget, FixtureError> {
        FixtureTarget::from_settings(Some(DSN.into()), UTC, UTC)
    }

    #[test]
    fn accepts_local_test_urls_and_preserves_the_connection_string() -> Result<(), FixtureError> {
        let dsn = format!(
            "postgresql://{}:5432/setjoin_test?sslmode=disable",
            Ipv4Addr::LOCALHOST
        );
        let target = FixtureTarget::from_settings(Some(dsn.clone()), UTC, UTC)?;
        assert_eq!(target.dsn(), dsn);
        target.into_allocator("setjoin_test", "UTC")?;
        Ok(())
    }

    #[test]
    fn refuses_missing_ambiguous_or_non_test_targets() {
        assert!(matches!(
            FixtureTarget::from_settings(None, UTC, UTC),
            Err(FixtureError::UnsafeDsn)
        ));
        for dsn in [
            "",
            " ",
            "dbname=mailserver_test",
            "https://localhost/mailserver_test",
            "postgres:///mailserver_test",
            "postgres://localhost/",
            "postgres://localhost/setjoin",
            "postgres://localhost/mailserver_test_prod",
            "postgres://localhost/production?name=mailserver_test",
            "postgres://remote.invalid/mailserver_test",
            "postgres://localhost.remote.invalid/mailserver_test",
            "postgres://localhost,remote.invalid/mailserver_test",
            "postgres://@localhost/mailserver_test",
            "postgres://localhost@@localhost/mailserver_test",
            "postgres://localhost%2F@localhost/mailserver_test",
            "postgres://localhost:/mailserver_test",
            "postgres://localhost:0/mailserver_test",
            "postgres://localhost:65536/mailserver_test",
            "postgres://localhost:bad/mailserver_test",
            "postgres://localhost/mailserver_test?host=remote.invalid",
            "postgres://localhost/mailserver_test?sslmode=disable&dbname=production",
            "postgres://localhost/mailserver_test%2Fproduction",
            "postgres://localhost/mailserver_test/production",
            "postgres://localhost/mailserver_test#fragment",
            "postgres://localhost/mailserver_test\n",
        ] {
            assert!(matches!(
                FixtureTarget::from_settings(Some(dsn.into()), UTC, UTC),
                Err(FixtureError::UnsafeDsn)
            ));
        }
    }

    #[test]
    fn requires_both_utc_settings_and_session_utc() -> Result<(), FixtureError> {
        for tz in [
            None,
            Some(""),
            Some("utc"),
            Some("UTC "),
            Some("Europe/Paris"),
        ] {
            for (process, postgres) in [(tz, UTC), (UTC, tz)] {
                assert!(matches!(
                    FixtureTarget::from_settings(Some(DSN.into()), process, postgres),
                    Err(FixtureError::UtcRequired)
                ));
            }
            if let Some(zone) = tz {
                assert!(matches!(
                    target()?.into_allocator("mailserver_test", zone),
                    Err(FixtureError::UtcRequired)
                ));
            }
        }
        Ok(())
    }

    #[test]
    fn session_must_match_the_exact_preflighted_database() -> Result<(), FixtureError> {
        for database in ["", "production", "setjoin_test"] {
            assert!(matches!(
                target()?.into_allocator(database, "UTC"),
                Err(FixtureError::DatabaseMismatch)
            ));
        }
        Ok(())
    }

    #[test]
    fn interleaved_tenants_have_disjoint_ranges_even_at_capacity() -> Result<(), FixtureError> {
        let mut allocator = target()?.into_allocator("mailserver_test", "UTC")?;
        let mut seen = BTreeSet::new();
        for _ in 0..PAIRS_PER_TENANT {
            for tenant in [0, 1, u32::MAX] {
                let ids = allocator.allocate(tenant)?;
                assert_ne!(ids.user_id(), ids.mailbox_id());
                if tenant == 0 {
                    assert!((1_000_000..1_001_000).contains(&ids.user_id()));
                    assert!((1_001_000..1_002_000).contains(&ids.mailbox_id()));
                } else {
                    assert!(ids.user_id() >= 1_002_000);
                    assert!(ids.mailbox_id() >= 1_002_000);
                }
                assert!(seen.insert(ids.user_id()));
                assert!(seen.insert(ids.mailbox_id()));
            }
        }
        for _ in 0..2 {
            assert_eq!(allocator.allocate(0), Err(FixtureError::TenantExhausted));
        }
        let fresh = allocator.allocate(2)?;
        assert!(seen.insert(fresh.user_id()));
        assert!(seen.insert(fresh.mailbox_id()));
        Ok(())
    }
}
