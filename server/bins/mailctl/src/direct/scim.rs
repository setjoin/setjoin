use super::*;
use setjoin_pg::Type;

pub async fn execute(action: &str, args: &[String]) -> Result<(), String> {
    if action == "list-tokens" {
        return list().await;
    }
    if action != "create-token" {
        return Err(format!(
            "unknown scim action: {action}. Try: create-token, list-tokens"
        ));
    }
    let (fs, positional) =
        parse_silent(args, &["name", "source", "expiry", "deletion-policy"], &[])?;
    if !positional.is_empty() {
        return Err("unexpected positional arguments".into());
    }
    let raw = fs.get("expiry").map_or("0", String::as_str);
    let duration = parse_duration(raw)
        .map_err(|_| format!("invalid value {raw:?} for flag -expiry: parse error"))?;
    let name = value(&fs, "name");
    let source = value(&fs, "source");
    let policy = fs
        .get("deletion-policy")
        .map(String::as_str)
        .unwrap_or("soft");
    if name.is_empty() {
        return Err("--name is required".into());
    }
    if name.trim() != name || name.len() > 128 {
        return Err("--name must be trimmed and at most 128 bytes".into());
    }
    if source.is_empty() {
        return Err("--source is required".into());
    }
    if source.trim() != source || source.len() > 64 {
        return Err("--source must be a trimmed identity source key of at most 64 bytes".into());
    }
    if duration < 0 {
        return Err("--expiry must not be negative".into());
    }
    if !matches!(policy, "soft" | "hard") {
        return Err("--deletion-policy must be 'soft' or 'hard'".into());
    }
    let db = database(false).await?;
    let plaintext = random_hex()?;
    let hash = bcrypt::hash_with_result(&plaintext, 10)
        .map_err(|e| format!("bcrypt hashing failed: {e}"))?
        .format_for_version(bcrypt::Version::TwoA);
    let lookup: String = ring::digest::digest(&ring::digest::SHA256, plaintext.as_bytes())
        .as_ref()
        .iter()
        .map(|b| format!("{b:02x}"))
        .collect();
    let now = jiff::Timestamp::now();
    let exp = now + jiff::SignedDuration::from_nanos(duration);
    let expiry: Option<String> = if duration > 0 {
        Some(format!(
            "{}.{:09}Z",
            exp.to_zoned(jiff::tz::TimeZone::UTC)
                .strftime("%Y-%m-%dT%H:%M:%S"),
            exp.subsec_nanosecond()
        ))
    } else {
        None
    };
    db.query(
        "SELECT scim_token_create($1,$2,$3,$4::timestamptz,$5,'mailctl',$6)::text",
        &[
            (&source, Type::TEXT),
            (&name, Type::TEXT),
            (&hash, Type::TEXT),
            (&expiry, Type::TEXT),
            (&policy, Type::TEXT),
            (&lookup, Type::TEXT),
        ],
    )
    .await
    .map_err(|e| format!("token creation failed: {e}"))?;
    let expires = if duration > 0 {
        exp.to_zoned(jiff::tz::TimeZone::UTC)
            .strftime("%Y-%m-%dT%H:%M:%SZ")
            .to_string()
    } else {
        "never".into()
    };
    println!("SCIM token created successfully.\n\n  Name:            {name}\n  Source:          {source}\n  Deletion policy: {policy}\n  Expires:         {expires}\n\n  Token (save now — cannot be recovered):\n  {plaintext}\n\n  Authorization header:\n  Authorization: Bearer {plaintext}\n\nCopy this header into your IdP provisioning configuration:\n  - Entra ID: Enterprise Applications → Provisioning → Admin Credentials\n  - Okta: Applications → Provisioning → API Integration");
    Ok(())
}

// Operator duration grammar: signed sequences of decimal values with unit suffixes.
fn parse_duration(raw: &str) -> Result<i64, ()> {
    if matches!(raw, "0" | "+0" | "-0") {
        return Ok(0);
    }
    let (negative, mut rest) = if let Some(v) = raw.strip_prefix('-') {
        (true, v)
    } else {
        (false, raw.strip_prefix('+').unwrap_or(raw))
    };
    if rest.is_empty() {
        return Err(());
    }
    let mut total = 0_i128;
    while !rest.is_empty() {
        let n = rest
            .find(|c: char| !c.is_ascii_digit() && c != '.')
            .unwrap_or(rest.len());
        if n == 0 {
            return Err(());
        }
        let amount = &rest[..n];
        let (whole, fraction) = amount.split_once('.').unwrap_or((amount, ""));
        if (whole.is_empty() && fraction.is_empty()) || fraction.contains('.') {
            return Err(());
        }
        rest = &rest[n..];
        let (unit, scale) = [
            ("ns", 1_i128),
            ("us", 1_000),
            ("µs", 1_000),
            ("μs", 1_000),
            ("ms", 1_000_000),
            ("s", 1_000_000_000),
            ("m", 60_000_000_000),
            ("h", 3_600_000_000_000),
        ]
        .into_iter()
        .find(|(u, _)| rest.starts_with(u))
        .ok_or(())?;
        let units = if whole.is_empty() {
            0
        } else {
            whole.parse::<u64>().map_err(|_| ())?
        };
        // Truncate each component to nanoseconds without rounding at the i64 limit.
        let nanos = fraction.bytes().rev().fold(0, |acc, digit| {
            (acc + i128::from(digit - b'0') * scale) / 10
        });
        total += i128::from(units) * scale + nanos;
        if total > i128::from(i64::MAX) + 1 {
            return Err(());
        }
        rest = &rest[unit.len()..];
    }
    // Only an actual zero may select a non-expiring token.
    if total == 0 && raw.bytes().any(|b| matches!(b, b'1'..=b'9')) {
        return Err(());
    }
    i64::try_from(if negative { -total } else { total }).map_err(|_| ())
}

async fn list() -> Result<(), String> {
    let db = database(false).await?;
    let rows = db.query(r#"SELECT token_id,name,source_key,
      to_char(created_at AT TIME ZONE 'UTC','YYYY-MM-DD"T"HH24:MI:SS"Z"'),
      COALESCE(to_char(last_used_at AT TIME ZONE 'UTC','YYYY-MM-DD"T"HH24:MI:SS"Z"'),'-'),
      COALESCE(to_char(expires_at AT TIME ZONE 'UTC','YYYY-MM-DD"T"HH24:MI:SS"Z"'),'never'),
      CASE WHEN revoked_at IS NOT NULL THEN 'revoked' WHEN expires_at < now() THEN 'expired' WHEN source_state <> 'active' THEN source_state ELSE 'active' END,
      deletion_policy,token_hash_prefix FROM scim_token_list()"#, &[]).await.map_err(|e|format!("token query failed: {e}"))?;
    println!(
        "{:<4} {:<24} {:<24} {:<20} {:<20} {:<20} {:<12} {:<6} HASH",
        "ID", "NAME", "SOURCE", "CREATED", "LAST USED", "EXPIRES", "STATUS", "POLICY"
    );
    println!("──── ─────────────────────── ─────────────────────── ──────────────────── ──────────────────── ──────────────────── ──────────── ────── ────────");
    let mut count = 0;
    for row in &rows {
        let id: i64 = row.get(0);
        let strings = (1..9)
            .map(|i| row.try_get::<_, String>(i))
            .collect::<Result<Vec<_>, _>>();
        let Ok(v) = strings else {
            continue;
        };
        let truncate = |s: &str| {
            if s.len() > 23 {
                format!("{}…", String::from_utf8_lossy(&s.as_bytes()[..22]))
            } else {
                s.to_owned()
            }
        };
        println!(
            "{:<4} {:<24} {:<24} {:<20} {:<20} {:<20} {:<12} {:<6} {}...",
            id,
            truncate(&v[0]),
            truncate(&v[1]),
            v[2],
            v[3],
            v[4],
            v[5],
            v[6],
            v[7]
        );
        count += 1;
    }
    if count == 0 {
        println!("(no SCIM tokens configured)");
    } else {
        println!("\n{count} token(s)");
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::parse_duration;

    #[test]
    fn token_expiry_requires_a_duration_and_preserves_nanosecond_bounds() {
        for raw in ["", "+", "-", ".s", "1..2h", "0.1ns", "-0.9ns"] {
            assert_eq!(parse_duration(raw), Err(()), "{raw}");
        }
        assert_eq!(parse_duration("0"), Ok(0));
        assert_eq!(parse_duration("0.0s"), Ok(0));
        assert_eq!(parse_duration("1h30m"), Ok(5_400_000_000_000));
        assert_eq!(parse_duration("-.5s"), Ok(-500_000_000));
        assert_eq!(parse_duration("9223372036.854775807s"), Ok(i64::MAX));
        assert_eq!(parse_duration("9223372036.854775807s1ns"), Err(()));
        assert_eq!(parse_duration("9223372036854775808ns"), Err(()));
        assert_eq!(parse_duration("-9223372036854775808ns"), Ok(i64::MIN));
    }
}
