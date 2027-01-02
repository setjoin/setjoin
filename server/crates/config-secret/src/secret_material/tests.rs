use super::*;
use std::error::Error;

const SCOPE: SecretScope = SecretScope {
    tenant_id: 1,
    owner_id: 2,
    secret_id: 3,
    kind: SecretKind::Key,
};

fn grant(active_generation: i64, permission: Permission) -> Grant {
    Grant {
        actor_id: SCOPE.owner_id,
        scope: SCOPE,
        active_generation,
        permission,
    }
}

fn key(generation: i64, fill: u8) -> Result<SecretMaterial, Denial> {
    SecretMaterial::new(SCOPE, generation, &[fill; MIN_KEY_TOKEN_BYTES])
}

fn assert_redacted(value: &(impl fmt::Debug + fmt::Display), expected: &str) {
    for rendered in [
        format!("{value}"),
        format!("{value:#}"),
        format!("{value:?}"),
        format!("{value:#?}"),
        format!("{value:x?}"),
        format!("{value:.4}"),
    ] {
        assert!(rendered == expected);
    }
}

#[test]
fn formatting_never_depends_on_material_or_metadata() -> Result<(), Denial> {
    for (kind, first, second) in [
        (
            SecretKind::Key,
            "synthetic-key-marker",
            "another-synthetic-key",
        ),
        (
            SecretKind::Token,
            "synthetic/token+1=",
            "another.token-marker",
        ),
        (
            SecretKind::Dsn,
            "postgres://example.invalid/marker",
            "postgresql://example.invalid/db",
        ),
    ] {
        let scope = SecretScope { kind, ..SCOPE };
        let original = SecretMaterial::new(scope, 1, first.as_bytes())?;
        assert_redacted(&original, "[REDACTED]");
        let mut guard = RotationGuard::new(original, 0)?;
        assert_redacted(&guard, "RotationGuard([REDACTED])");
        let next = SecretMaterial::new(scope, 2, second.as_bytes())?;
        let rotate = Grant {
            scope,
            ..grant(1, Permission::Rotate)
        };
        guard.rotate(rotate, next, 1, 0)?;
        assert_redacted(&guard, "RotationGuard([REDACTED])");
        let read = Grant {
            scope,
            ..grant(2, Permission::Read)
        };
        for (generation, expected) in [(1, first), (2, second)] {
            let mut matched = false;
            guard.with_secret(read, generation, 0, |bytes| {
                matched = bytes == expected.as_bytes()
            })?;
            assert!(matched);
        }

        let bad = format!("{first}\n{second}");
        let result = SecretMaterial::new(scope, 3, bad.as_bytes());
        assert!(format!("{result:?}") == "Err(InvalidMaterial)");
        let error = result.unwrap_err();
        assert_eq!(
            error.to_string(),
            "secret operation denied (InvalidMaterial)"
        );
        assert_eq!(format!("{error:#?}"), "InvalidMaterial");
        assert!(error.source().is_none());
    }
    Ok(())
}

#[test]
fn material_limits_are_inclusive_and_checked_before_copying() -> Result<(), Denial> {
    for kind in [SecretKind::Key, SecretKind::Token, SecretKind::Dsn] {
        let scope = SecretScope { kind, ..SCOPE };
        let prefix = if kind == SecretKind::Dsn {
            "postgres://example.invalid/"
        } else {
            ""
        };
        let mut raw = prefix.as_bytes().to_vec();
        raw.resize(MAX_SECRET_BYTES, b'x');
        SecretMaterial::new(scope, 1, &raw)?;
        raw.push(b'x');
        assert_eq!(
            SecretMaterial::new(scope, 1, &raw).unwrap_err(),
            Denial::InvalidMaterial
        );
        assert!(SecretMaterial::new(scope, 1, b"").is_err());
        for bad in [0, b'\r', b'\n', b'\t', b' ', 0x7f, 0xff] {
            let mut invalid = raw[..MAX_SECRET_BYTES].to_vec();
            invalid[MAX_SECRET_BYTES - 2] = bad;
            assert!(SecretMaterial::new(scope, 1, &invalid).is_err());
        }
    }
    for kind in [SecretKind::Key, SecretKind::Token] {
        let scope = SecretScope { kind, ..SCOPE };
        SecretMaterial::new(scope, 1, &[b'x'; MIN_KEY_TOKEN_BYTES])?;
        assert!(SecretMaterial::new(scope, 1, &[b'x'; MIN_KEY_TOKEN_BYTES - 1]).is_err());
        assert!(SecretMaterial::new(scope, 1, &[b' '; MIN_KEY_TOKEN_BYTES]).is_err());
    }
    Ok(())
}

#[test]
fn malformed_tokens_and_dsns_fail_closed() {
    let token = SecretScope {
        kind: SecretKind::Token,
        ..SCOPE
    };
    for value in [
        "=".repeat(20),
        "x".repeat(15) + "==",
        "x".repeat(16) + "===",
        "x".repeat(16) + "=x",
        "x".repeat(16) + "@",
    ] {
        assert!(SecretMaterial::new(token, 1, value.as_bytes()).is_err());
    }
    let dsn = SecretScope {
        kind: SecretKind::Dsn,
        ..SCOPE
    };
    assert!(SecretMaterial::new(dsn, 1, b"not-a-database-uri").is_err());
    for tail in [
        "",
        "/db",
        "host",
        "host/",
        "host/db/extra",
        "host/db#part",
        "host:/db",
        "host:0/db",
        "host:+1/db",
        "host:65536/db",
        "host:port/db",
        "123/db",
        "a..b/db",
        "-host/db",
        "host-/db",
        "@host/db",
        "a@@host/db",
        "a:@host/db",
        "host/db?",
        "host/db?option",
        "host/db?=value",
        "host/db?name=",
        "host/db?name=value&",
        "host/db%",
        "host/db%a",
        "host/db%xx",
        "host/db%00",
        "host/db?name=%0a",
    ] {
        let raw = format!("postgresql://{tail}");
        assert_eq!(
            SecretMaterial::new(dsn, 1, raw.as_bytes()).unwrap_err(),
            Denial::InvalidMaterial
        );
    }
    let valid = b"postgresql://example.invalid:65535/db%2Dname?sslmode=require&application_name=a";
    assert!(SecretMaterial::new(dsn, 1, valid).is_ok());
    let label = "h".repeat(63);
    let host = format!("{label}.{label}.{label}.{}", "h".repeat(61));
    assert!(valid_host(&host));
    assert!(!valid_host(&format!("{host}h")));
    assert!(!valid_host(&format!("{label}h.invalid")));
    let uri = format!("postgres://{}@example.invalid:1/db", "x".repeat(16));
    assert!(SecretMaterial::new(dsn, 1, uri.as_bytes()).is_ok());
}

#[test]
fn dsn_query_preserves_one_host_and_one_valid_port() {
    let scope = SecretScope {
        kind: SecretKind::Dsn,
        ..SCOPE
    };
    let parse = |tail: &str| {
        let uri = format!("postgresql://example.invalid{tail}");
        SecretMaterial::new(scope, 1, uri.as_bytes())
    };
    for tail in [
        "/db?host=other.invalid",
        "/db?sslmode=require&%68ost=other.invalid",
        "/db?host%61ddr=other.invalid",
        "/db?port=0",
        "/db?p%6Frt=65536",
        "/db?port=1%2C2",
        "/db?port=1&port=2",
        ":1/db?port=2",
    ] {
        assert_eq!(parse(tail).err(), Some(Denial::InvalidMaterial));
    }
    for tail in [
        "/db?port=1",
        "/db?%70ort=6553%35&sslmode=require",
        ":1/db?application_name=host%3Dother.invalid",
    ] {
        assert!(parse(tail).is_ok());
    }
}

#[test]
fn every_identity_and_generation_must_be_positive() {
    for bad in [i64::MIN, -1, 0] {
        for scope in [
            SecretScope {
                tenant_id: bad,
                ..SCOPE
            },
            SecretScope {
                owner_id: bad,
                ..SCOPE
            },
            SecretScope {
                secret_id: bad,
                ..SCOPE
            },
        ] {
            let result = SecretMaterial::new(scope, 1, &[b'x'; MIN_KEY_TOKEN_BYTES]);
            assert_eq!(result.unwrap_err(), Denial::InvalidBinding);
        }
        assert_eq!(key(bad, b'x').unwrap_err(), Denial::InvalidGeneration);
    }
}

fn denied_read(guard: &mut RotationGuard, read: Grant, generation: i64, now: i64, error: Denial) {
    let mut called = false;
    let result = guard.with_secret(read, generation, now, |_| called = true);
    assert!(!called);
    assert_eq!(result, Err(error));
}

#[test]
fn live_scope_and_exact_permission_are_required_on_both_paths() -> Result<(), Denial> {
    let mut guard = RotationGuard::new(key(2, b'a')?, 0)?;
    let read = grant(2, Permission::Read);
    let rotate = grant(2, Permission::Rotate);
    for scope in [
        SecretScope {
            tenant_id: 4,
            ..SCOPE
        },
        SecretScope {
            owner_id: 4,
            ..SCOPE
        },
        SecretScope {
            secret_id: 4,
            ..SCOPE
        },
        SecretScope {
            kind: SecretKind::Token,
            ..SCOPE
        },
    ] {
        let foreign = Grant {
            scope,
            actor_id: scope.owner_id,
            ..read
        };
        denied_read(&mut guard, foreign, 2, 0, Denial::Forbidden);
        let writer = Grant {
            permission: Permission::Rotate,
            ..foreign
        };
        assert_eq!(
            guard.rotate(writer, key(3, b'b')?, 1, 0),
            Err(Denial::Forbidden)
        );
        let next = SecretMaterial::new(scope, 3, &[b'b'; MIN_KEY_TOKEN_BYTES])?;
        assert_eq!(guard.rotate(rotate, next, 1, 0), Err(Denial::Forbidden));
    }
    for bad in [-1, 0, 1, 3, i64::MAX] {
        denied_read(&mut guard, read, bad, 0, Denial::Forbidden);
        for stale in [
            grant(bad, Permission::Read),
            Grant {
                actor_id: bad,
                ..read
            },
        ] {
            denied_read(&mut guard, stale, 2, 0, Denial::Forbidden);
            let writer = Grant {
                permission: Permission::Rotate,
                ..stale
            };
            assert_eq!(
                guard.rotate(writer, key(3, b'b')?, 1, 0),
                Err(Denial::Forbidden)
            );
        }
    }
    let denied = grant(2, Permission::Denied);
    for wrong in [denied, rotate] {
        denied_read(&mut guard, wrong, 2, 0, Denial::Forbidden);
    }
    for wrong in [denied, read] {
        assert_eq!(
            guard.rotate(wrong, key(3, b'b')?, 1, 0),
            Err(Denial::Forbidden)
        );
    }
    guard.with_secret(read, 2, 0, |_| {})
}

#[test]
fn invalid_transitions_do_not_consume_generation_or_replace_material() -> Result<(), Denial> {
    let mut guard = RotationGuard::new(key(2, b'a')?, 0)?;
    let rotate = grant(2, Permission::Rotate);
    for bad in [1, 2, 4, i64::MAX] {
        assert_eq!(
            guard.rotate(rotate, key(bad, b'b')?, 0, 0),
            Err(Denial::InvalidGeneration)
        );
    }
    for bad in [-1, MAX_OVERLAP_SECS + 1, i64::MAX] {
        assert_eq!(
            guard.rotate(rotate, key(3, b'b')?, bad, 0),
            Err(Denial::InvalidOverlap)
        );
    }
    assert_eq!(
        guard.rotate(rotate, key(3, b'a')?, 0, 0),
        Err(Denial::InvalidMaterial)
    );
    guard.with_secret(grant(2, Permission::Read), 2, 0, |bytes| {
        assert!(bytes == [b'a'; MIN_KEY_TOKEN_BYTES])
    })?;
    guard.rotate(rotate, key(3, b'b')?, 0, 0)?;
    let read = grant(3, Permission::Read);
    denied_read(&mut guard, read, 2, 0, Denial::Forbidden);
    guard.with_secret(read, 3, 0, |bytes| {
        assert!(bytes == [b'b'; MIN_KEY_TOKEN_BYTES])
    })
}

#[test]
fn overlap_is_exclusive_and_never_extends_or_reopens() -> Result<(), Denial> {
    let mut guard = RotationGuard::new(key(1, b'a')?, 10)?;
    let deadline = 10 + MAX_OVERLAP_SECS;
    guard.rotate(
        grant(1, Permission::Rotate),
        key(2, b'b')?,
        MAX_OVERLAP_SECS,
        10,
    )?;
    let read = grant(2, Permission::Read);
    let rotate = grant(2, Permission::Rotate);
    denied_read(
        &mut guard,
        grant(1, Permission::Read),
        1,
        10,
        Denial::Forbidden,
    );
    assert_eq!(
        guard.rotate(grant(1, Permission::Rotate), key(3, b'c')?, 0, 10),
        Err(Denial::Forbidden)
    );
    assert_eq!(
        guard.rotate(rotate, key(3, b'c')?, 1, 11),
        Err(Denial::InvalidOverlap)
    );
    guard.with_secret(read, 1, deadline - 1, |_| {})?;
    denied_read(
        &mut guard,
        grant(2, Permission::Denied),
        1,
        deadline,
        Denial::Forbidden,
    );
    assert!(guard.previous.is_none());
    denied_read(&mut guard, read, 1, deadline, Denial::Forbidden);
    denied_read(&mut guard, read, 1, deadline - 1, Denial::InvalidTime);
    guard.with_secret(read, 2, deadline, |_| {})?;
    guard.rotate(rotate, key(3, b'c')?, 1, deadline)?;
    let read = grant(3, Permission::Read);
    denied_read(&mut guard, read, 1, deadline, Denial::Forbidden);
    guard.with_secret(read, 2, deadline, |_| {})?;
    denied_read(&mut guard, read, 2, deadline + 1, Denial::Forbidden);
    Ok(())
}

#[test]
fn immediate_cutover_drops_both_older_generations() -> Result<(), Denial> {
    let mut guard = RotationGuard::new(key(1, b'a')?, 0)?;
    guard.rotate(grant(1, Permission::Rotate), key(2, b'b')?, 2, 0)?;
    let rotate = grant(2, Permission::Rotate);
    assert_eq!(
        guard.rotate(rotate, key(3, b'a')?, 0, 1),
        Err(Denial::InvalidMaterial)
    );
    guard.rotate(rotate, key(3, b'c')?, 0, 1)?;
    let read = grant(3, Permission::Read);
    for old in [1, 2] {
        denied_read(&mut guard, read, old, 1, Denial::Forbidden);
    }
    guard.with_secret(read, 3, 1, |_| {})
}

#[test]
fn clock_and_generation_arithmetic_cannot_wrap() -> Result<(), Denial> {
    assert_eq!(
        RotationGuard::new(key(1, b'a')?, -1).unwrap_err(),
        Denial::InvalidTime
    );
    let mut guard = RotationGuard::new(key(i64::MAX - 1, b'a')?, 1)?;
    let rotate = grant(i64::MAX - 1, Permission::Rotate);
    for now in [0, i64::MAX] {
        assert_eq!(
            guard.rotate(rotate, key(i64::MAX, b'b')?, 1, now),
            Err(Denial::InvalidTime)
        );
    }
    guard.rotate(rotate, key(i64::MAX, b'b')?, 0, i64::MAX)?;
    let rotate = grant(i64::MAX, Permission::Rotate);
    assert_eq!(
        guard.rotate(rotate, key(1, b'c')?, 0, i64::MAX),
        Err(Denial::InvalidGeneration)
    );
    guard.with_secret(
        grant(i64::MAX, Permission::Read),
        i64::MAX,
        i64::MAX,
        |_| {},
    )
}
