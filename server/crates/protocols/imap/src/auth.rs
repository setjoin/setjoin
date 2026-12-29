//! Password and bearer credentials share threat checks and IMAP admission.
use crate::{
    conn::{LineError, MAX_LINE},
    hooks::{ConnectionMeta, ThreatAction, ThreatPolicy, WebhookPolicy},
    oauth::{self, Mechanism},
    session::{split_args, Session},
};
use base64::{engine::general_purpose::STANDARD, Engine};
use setjoin_authz::{
    basic::{Policy, Verdict},
    policy_gate::{self, GateDenial, ProtocolSurface},
    principals::{PrincipalError, UserPrincipal},
};
use setjoin_contracts::ids::ActorId;
use setjoin_pg::Type;
use std::time::SystemTime;

/// IMAP's unified credential policy (#355-0, #542): app-then-account order,
/// guest app passwords refused (`GuestAppPasswords::Refuse`), and TOTP users'
/// account passwords refused (`TotpAccountPassword::Refuse`).
const POLICY: Policy = match ProtocolSurface::Imap.basic_policy() {
    Some(p) => p,
    None => unreachable!(),
};

enum Credential<'a> {
    Password(&'a str),
    Bearer(&'a str),
}

pub(crate) async fn login(s: &mut Session, tag: &str, args: &str) {
    if s.authed {
        s.reply(tag, "NO Already authenticated");
        return;
    }
    if s.reject_plaintext_auth(tag) {
        return;
    }
    let parts = split_args(args);
    if parts.len() < 2 {
        s.reply(tag, "BAD Missing arguments");
        return;
    }
    // Exactly two atoms or quoted strings. This listener does not advertise
    // non-synchronizing literals, and does not consume literal LOGIN bodies.
    let argument = |part: &str| {
        if part.starts_with('"') {
            part.len() >= 2 && part.ends_with('"')
        } else {
            !part.contains(['{', '"'])
        }
    };
    if parts.len() != 2 || !parts.iter().all(|part| argument(part)) {
        s.reply(tag, "BAD Invalid arguments");
        return;
    }
    let email = parts[0].trim_matches('"');
    let password = parts[1].trim_matches('"');
    let reply = match credentials(s, email, Credential::Password(password)).await {
        Ok(()) => format!("OK [CAPABILITY {}] LOGIN completed", s.capabilities()),
        Err(reason) => reason,
    };
    s.reply(tag, &reply);
}

/// Returns `false` when the connection must close (e.g. EOF or oversized
/// continuation line so trailing bytes are never parsed as new commands, #224).
pub(crate) async fn authenticate(s: &mut Session, tag: &str, args: &str) -> bool {
    if s.authed {
        s.reply(tag, "BAD Already authenticated");
        return true;
    }
    if s.reject_plaintext_auth(tag) {
        return true;
    }
    let mut fields = args.split_whitespace();
    let Some(mechanism) = fields.next() else {
        s.reply(tag, "BAD mechanism required");
        return true;
    };
    if let Some(kind) = Mechanism::parse(mechanism) {
        // Even a certificate-free development listener must refuse bearer tokens.
        if !s.secure {
            s.reply(tag, "NO [PRIVACYREQUIRED] Must issue STARTTLS first");
            return true;
        }
        let initial = fields.next();
        if fields.next().is_some() || !args.is_ascii() || args.bytes().any(|b| b.is_ascii_control())
        {
            s.reply(tag, "BAD Invalid SASL arguments");
            return true;
        }
        return bearer(s, tag, kind, initial).await;
    }
    if !mechanism.eq_ignore_ascii_case("PLAIN") {
        s.reply(tag, "NO Unsupported authentication mechanism");
        return true;
    }
    // RFC 3501 / RFC 9051 §7.5: empty base64 challenge (`+ \r\n`) so stock
    // SASL clients (including CPython imaplib) decode it cleanly (#224).
    s.reply("+", "");
    let line = match sasl_line(s, tag, MAX_LINE).await {
        Ok(line) => line,
        Err(keep_open) => return keep_open,
    };
    let Some(decoded) = line
        .strip_suffix(b"\r\n")
        .and_then(|bytes| STANDARD.decode(bytes).ok())
    else {
        s.reply(tag, "BAD Invalid base64");
        return true;
    };
    let Ok(decoded) = std::str::from_utf8(&decoded) else {
        s.reply(tag, "BAD Invalid PLAIN credentials");
        return true;
    };
    let parts: Vec<&str> = decoded.split('\0').collect();
    if parts.len() != 3 {
        s.reply(tag, "BAD Invalid PLAIN credentials");
        return true;
    }
    match credentials(s, parts[1], Credential::Password(parts[2])).await {
        Ok(()) => s.reply(tag, "OK AUTHENTICATE completed"),
        Err(reason) => s.reply(tag, &reason),
    }
    true
}

async fn bearer(s: &mut Session, tag: &str, kind: Mechanism, initial: Option<&str>) -> bool {
    let continuation;
    let encoded = if let Some(initial) = initial {
        initial.as_bytes()
    } else {
        s.reply("+", "");
        continuation = match sasl_line(s, tag, oauth::MAX_ENCODED + 2).await {
            Ok(line) => line,
            Err(keep_open) => return keep_open,
        };
        let Some(bytes) = continuation.strip_suffix(b"\r\n") else {
            s.reply(tag, "BAD Invalid base64");
            return true;
        };
        bytes
    };
    let Some(decoded) = oauth::decode(encoded) else {
        s.reply(tag, "BAD Invalid base64");
        return true;
    };
    let Some(request) = kind.request(&decoded) else {
        s.reply(tag, "BAD Invalid bearer credentials");
        return true;
    };
    let email = request.authzid.as_deref().unwrap_or_default();
    if credentials(s, email, Credential::Bearer(request.token))
        .await
        .is_ok()
    {
        s.reply(tag, "OK AUTHENTICATE completed");
        return true;
    }
    // Complete the SASL failure exchange before returning to command framing.
    s.reply("+", &STANDARD.encode(kind.error_json()));
    match sasl_line(s, tag, b"AQ==\r\n".len()).await {
        Ok(line) if line == kind.ack() => {
            s.reply(tag, "NO [AUTHENTICATIONFAILED] Authentication failed")
        }
        Ok(_) => s.reply(tag, "BAD Invalid SASL acknowledgement"),
        Err(keep_open) => return keep_open,
    }
    true
}

/// On error, return whether the command loop can safely read another tag.
async fn sasl_line(s: &mut Session, tag: &str, limit: usize) -> Result<Vec<u8>, bool> {
    match s.continuation_limited(limit).await {
        Ok(line) if line == b"*\r\n" => {
            s.reply(tag, "BAD Authentication cancelled");
            Err(true)
        }
        Ok(line) => Ok(line),
        Err(LineError::TooLong) => {
            s.reply(tag, "BAD Continuation line too long");
            s.flush().await;
            Err(false)
        }
        Err(LineError::Closed) => Err(false),
    }
}

async fn log_event(
    s: &Session,
    user: Option<i64>,
    event: &str,
    provider: &str,
    email: &str,
    ip: Option<&str>,
) {
    // Best effort, errors swallowed: logging never breaks authentication.
    setjoin_authz::basic::record_event(
        s.server.tx_factory.app_pool(),
        user,
        event,
        provider,
        email,
        ip,
    )
    .await;
}

async fn webhook(s: &Session, success: bool, email: &str, provider: &str, ip: &str) {
    if let WebhookPolicy::Wired(sink) = &s.server.webhooks {
        if success {
            sink.login(email, provider, ip).await;
        } else {
            sink.login_failed(email, provider, ip).await;
        }
    }
}

async fn credentials(
    s: &mut Session,
    email: &str,
    credential: Credential<'_>,
) -> Result<(), String> {
    let authenticated_at = SystemTime::now();
    // Bare canonical IP for PostgreSQL INET column in auth_event_log (#224);
    // never pass `host:port` (which fails `::inet` cast and silently drops rows).
    let audit_ip = s.peer.map(|p| p.ip().to_canonical().to_string());
    let client_ip = audit_ip.clone().unwrap_or_else(|| "unknown".into());
    let mut meta = ConnectionMeta {
        source_ip: client_ip.clone(),
        username: email.to_string(),
        ..ConnectionMeta::default()
    };
    let gate = match &s.server.threat {
        ThreatPolicy::Enforced(gate) => Some(gate.clone()),
        ThreatPolicy::Unwired => None,
    };
    if let Some(gate) = &gate {
        let (action, delay) = gate.intercept(&meta).await;
        match action {
            ThreatAction::Reject | ThreatAction::Tarpitted => {
                if action == ThreatAction::Tarpitted && !delay.is_zero() {
                    tokio::time::sleep(delay).await;
                }
                log_event(
                    s,
                    None,
                    "login_failed",
                    "threat",
                    email,
                    audit_ip.as_deref(),
                )
                .await;
                return Err("NO Authentication temporarily unavailable".into());
            }
            ThreatAction::RateLimited => {
                log_event(
                    s,
                    None,
                    "login_failed",
                    "rate_limit",
                    email,
                    audit_ip.as_deref(),
                )
                .await;
                return Err("NO Too many authentication attempts \u{2014} try again later".into());
            }
            ThreatAction::Allow => {}
        }
    }
    let (verified, provider) = match credential {
        Credential::Password(password) => {
            match setjoin_authz::basic::verify(
                &s.server.tx_factory,
                &s.server.passwords,
                email,
                password,
                POLICY,
            )
            .await
            {
                Verdict::AppPassword(user) => {
                    meta.app_password = true;
                    (Some(user), "app_password")
                }
                Verdict::AccountPassword(user) => (Some(user), "bcrypt"),
                Verdict::Refused => (None, "bcrypt"),
            }
        }
        Credential::Bearer(token) => {
            let identity = oauth::verify(s.server.auth_hooks.as_deref(), email, token).await;
            // Bearer authentication uses the existing token audit provider.
            (identity, "jwt")
        }
    };
    let Some(user) = verified else {
        if let Some(gate) = &gate {
            if matches!(credential, Credential::Bearer(_)) && meta.username.is_empty() {
                gate.record_ip_failure(&meta).await;
            } else {
                gate.record_result(&meta, false, 0).await;
            }
        }
        log_event(
            s,
            None,
            "login_failed",
            provider,
            email,
            audit_ip.as_deref(),
        )
        .await;
        webhook(s, false, email, provider, &client_ip).await;
        return Err("NO Authentication failed".into());
    };
    // The client may omit the GS2 authorization identity. Only the verifier
    // supplies the account used for authorization and principal minting.
    let email = if matches!(credential, Credential::Bearer(_)) {
        meta.username.clone_from(&user.email);
        // With no authzid, intercept could only check the IP. Check the
        // resolved account before any success event or lockout reset.
        if let Some(gate) = &gate {
            if email.is_empty() && gate.check_account_lockout(&meta).await.0 != ThreatAction::Allow
            {
                log_event(
                    s,
                    Some(user.user_id),
                    "login_failed",
                    "threat",
                    &user.email,
                    audit_ip.as_deref(),
                )
                .await;
                return Err("NO Authentication temporarily unavailable".into());
            }
        }
        user.email.as_str()
    } else {
        email
    };
    let user = user.user_id;
    if !meta.app_password {
        log_event(s, Some(user), "login", provider, email, audit_ip.as_deref()).await;
        webhook(s, true, email, provider, &client_ip).await;
    }
    if let Some(gate) = gate {
        gate.record_result(&meta, true, user).await;
        meta.user_id = user;
        let (action, reason) = gate.evaluate_post_auth(&mut meta).await;
        if action != ThreatAction::Allow {
            log_event(
                s,
                Some(user),
                "login_failed",
                "conditional_access",
                email,
                audit_ip.as_deref(),
            )
            .await;
            return Err(format!("NO [{reason}] Access blocked by policy"));
        }
    }
    if meta.app_password {
        webhook(s, true, email, provider, &client_ip).await;
    }
    admit(s, user, email, &client_ip, authenticated_at).await
}

/// Install the session identity only after every authorization check succeeds.
async fn admit(
    s: &mut Session,
    user: i64,
    email: &str,
    client_ip: &str,
    authenticated_at: SystemTime,
) -> Result<(), String> {
    let tx_factory = &s.server.tx_factory;
    let actor = ActorId::new(user).map_err(|_| "NO internal error")?;
    let user_principal = tx_factory
        .mint_capability_user(actor, email, client_ip)
        .await
        .map_err(|_| "NO internal error")?;
    check_imap_enabled(tx_factory, &user_principal, user).await?;
    check_policy_gate(s, user).await?;
    let principal = tx_factory
        .mint_capability_primary_mailbox(actor, email, client_ip)
        .await
        .map_err(|err| match err {
            PrincipalError::MailboxBlocked => "NO Mailbox access suspended",
            PrincipalError::Forbidden(_) => "NO Mailbox access unavailable",
            _ => "NO internal error",
        })?;
    principal
        .require_read()
        .map_err(|_| "NO Mailbox access unavailable")?;
    let slot = s
        .server
        .users
        .try_acquire(user)
        .map_err(|()| "NO Too many connections from this account")?;
    s.primary_principal = Some(principal);
    s.reset_selected();
    s.release = Some(slot);
    s.authed = true;
    s.user_id = user;
    s.user_principal = Some(user_principal);
    s.user_email = email.to_owned();
    s.client_ip = client_ip.to_owned();
    s.session_release = s
        .server
        .registry
        .as_ref()
        .map(|registry| registry.register(user, authenticated_at, s.close_tx.clone()));
    Ok(())
}

async fn check_imap_enabled(
    tx_factory: &setjoin_authz::principals::TxFactory,
    user_principal: &UserPrincipal,
    user: i64,
) -> Result<(), &'static str> {
    let rows = tx_factory
        .run_user_read_pipelined(
            user_principal,
            "SELECT COALESCE(imap_enabled, TRUE) FROM user_imap_settings WHERE user_id = $1",
            &[(&user, Type::INT8)],
        )
        .await;
    match rows.map_err(|_| "NO internal error")?.first() {
        None => Ok(()),
        Some(row) => match row.try_get::<_, bool>(0) {
            Ok(true) => Ok(()),
            Ok(false) => Err("NO IMAP access disabled for this account by policy"),
            Err(_) => Err("NO internal error"),
        },
    }
}

async fn check_policy_gate(s: &Session, user: i64) -> Result<(), &'static str> {
    policy_gate::check_protocol_post_auth(
        s.server.tx_factory.app_pool(),
        ProtocolSurface::Imap,
        user,
    )
    .await
    .map_err(|reason| match reason {
        GateDenial::SessionRevoked => "NO Session revoked",
        GateDenial::ProtocolDisabled(_) => "NO IMAP disabled by administrator",
        GateDenial::DeviceLockdown => "NO Device not enrolled — contact your administrator",
        GateDenial::EntitlementDenied(_) => "NO Mail access disabled for this account by policy",
        GateDenial::NoPrimaryMailbox => "NO Mailbox access unavailable",
        GateDenial::MailboxBlocked => "NO Mailbox access suspended",
        _ => "NO internal error",
    })
}
