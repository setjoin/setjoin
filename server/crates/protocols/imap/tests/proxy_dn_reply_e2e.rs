//! EX13-06 (#1554) exercises directory snapshots through visible reply envelopes.

use setjoin_imap::proxy_reply_dn_resolver::{
    Binding, Envelope, NormalizedEnvelope, Recipient, ReplyResolver, ResolveError,
    ResolveError::{Denied, InvalidAddress, InvalidSnapshot, LimitExceeded, Unresolved},
    MAX_ENVELOPE_ADDRESSES, MAX_PROXIES_PER_RECIPIENT, MAX_RECIPIENTS, MAX_TOTAL_PROXIES,
};

const LIVE: Binding = Binding {
    tenant_id: 1,
    company_id: 2,
    mailbox_id: 3,
    user_id: 4,
    generation: 7,
    revoked: false,
};
const DOMAIN: &str = "mail.example.test";
const TEAM: &str = "Support@Example.test";
const AGENT: &str = "Lee@example.test";
const ALIAS: &str = "help@example.test";
const HISTORY: &str = "IMCEAEX-_O=Old_CN=Help+20Desk+5FWest@mail.example.test";
const SUPPORT: Recipient<'static> = Recipient {
    binding: LIVE,
    recipient_id: 10,
    legacy_exchange_dn: Some("/o=New/cn=Support"),
    proxy_addresses: &[
        "smtp:help@example.test",
        "X500:/o=Old/cn=Help Desk_West",
        "SMTP:Support@Example.test",
        "SIP:voice@example.test",
    ],
};
const LEE: Recipient<'static> = Recipient {
    binding: LIVE,
    recipient_id: 11,
    legacy_exchange_dn: None,
    proxy_addresses: &[
        "SMTP:Lee@example.test",
        "smtp:IMCEAEX-_o=Old_cn=Lee@mail.example.test",
    ],
};
const MESSAGE: Envelope<'static> = Envelope {
    binding: LIVE,
    from: HISTORY,
    sender: None,
    reply_to: None,
    to: &[],
    cc: &[],
};

fn directory() -> Result<ReplyResolver<'static>, ResolveError> {
    ReplyResolver::build(LIVE, DOMAIN, &[SUPPORT, LEE])
}

#[test]
fn migrated_replies_preserve_spelling_and_order_across_rebuilds() -> Result<(), ResolveError> {
    let forwarded = Envelope {
        sender: Some("EX:/O=OLD/CN=LEE"),
        reply_to: Some(&["SMTP:HELP@EXAMPLE.TEST", AGENT, HISTORY]),
        to: &["lee@example.test", "/o=new/cn=support", AGENT],
        cc: &["x500:/O=OLD/CN=Help Desk_West"],
        ..MESSAGE
    };
    let expected = NormalizedEnvelope {
        from: TEAM,
        sender: AGENT,
        reply_to: vec![TEAM, AGENT, TEAM],
        to: vec![AGENT, TEAM, AGENT],
        cc: vec![TEAM],
    };

    for rows in [[SUPPORT, LEE], [LEE, SUPPORT]] {
        let resolver = ReplyResolver::build(LIVE, DOMAIN, &rows)?;
        assert_eq!(resolver.resolve(LIVE, HISTORY), Ok(TEAM));
        assert_eq!(resolver.normalize_envelope(LIVE, &forwarded)?, expected);
        let reply = resolver.normalize_envelope(LIVE, &MESSAGE)?;
        assert_eq!(reply.from, TEAM);
        assert_eq!(reply.sender, TEAM);
        assert_eq!(reply.reply_to, [TEAM]);
        assert_eq!(resolver.normalize_envelope(LIVE, &forwarded)?, expected);
    }
    Ok(())
}

#[test]
fn encoded_history_cannot_claim_another_recipients_dn_in_either_order() {
    let conflict = Recipient {
        proxy_addresses: &[
            "SMTP:Lee@example.test",
            "smtp:IMCEAEX-_o=old_cn=Help+20Desk+5fWest@mail.example.test",
        ],
        ..LEE
    };
    for rows in [[SUPPORT, conflict], [conflict, SUPPORT]] {
        assert_eq!(
            ReplyResolver::build(LIVE, DOMAIN, &rows).err(),
            Some(InvalidSnapshot)
        );
    }
}

#[test]
fn scope_must_match_for_every_row_lookup_and_envelope() -> Result<(), ResolveError> {
    let resolver = directory()?;
    assert_eq!(resolver.resolve(LIVE, ALIAS), Ok(TEAM));
    for binding in [
        Binding {
            tenant_id: 8,
            ..LIVE
        },
        Binding {
            company_id: 8,
            ..LIVE
        },
        Binding {
            mailbox_id: 8,
            ..LIVE
        },
        Binding { user_id: 8, ..LIVE },
    ] {
        let rows = [SUPPORT, Recipient { binding, ..LEE }];
        assert_eq!(
            ReplyResolver::build(LIVE, DOMAIN, &rows).err(),
            Some(Denied)
        );
        assert_eq!(resolver.resolve(binding, ALIAS), Err(Denied));
        let foreign = Envelope { binding, ..MESSAGE };
        assert_eq!(resolver.normalize_envelope(LIVE, &foreign), Err(Denied));
        assert_eq!(resolver.normalize_envelope(binding, &foreign), Err(Denied));
    }
    Ok(())
}

#[test]
fn revocation_and_generation_expiry_precede_parsing_and_limits() -> Result<(), ResolveError> {
    let resolver = directory()?;
    assert_eq!(resolver.normalize_envelope(LIVE, &MESSAGE)?.from, TEAM);

    // The host advances the generation when the previous grant expires.
    let renewed = Binding {
        generation: LIVE.generation + 1,
        ..LIVE
    };
    let revoked = Binding {
        revoked: true,
        ..LIVE
    };
    assert_eq!(ReplyResolver::build(revoked, "", &[]).err(), Some(Denied));
    let oversized = Envelope {
        to: &[AGENT; MAX_ENVELOPE_ADDRESSES],
        ..MESSAGE
    };
    let long_target = format!("X500:/cn={}", "x".repeat(1024));
    assert_eq!(
        resolver.normalize_envelope(LIVE, &oversized),
        Err(LimitExceeded)
    );
    assert_eq!(resolver.resolve(LIVE, &long_target), Err(LimitExceeded));
    for binding in [revoked, renewed] {
        let stale = Recipient { binding, ..SUPPORT };
        assert_eq!(
            ReplyResolver::build(LIVE, DOMAIN, &[LEE, stale]).err(),
            Some(Denied)
        );
        assert_eq!(resolver.resolve(binding, HISTORY), Err(Denied));
        assert_eq!(resolver.resolve(binding, ""), Err(Denied));
        assert_eq!(resolver.resolve(binding, &long_target), Err(Denied));
        assert_eq!(resolver.normalize_envelope(binding, &MESSAGE), Err(Denied));
        let rebound = Envelope {
            binding,
            ..oversized
        };
        assert_eq!(resolver.normalize_envelope(binding, &rebound), Err(Denied));
        assert_eq!(resolver.normalize_envelope(LIVE, &rebound), Err(Denied));
    }

    let row = Recipient {
        binding: renewed,
        proxy_addresses: &["SMTP:Service@example.test", "smtp:help@example.test"],
        ..SUPPORT
    };
    let rebuilt = ReplyResolver::build(renewed, DOMAIN, &[row])?;
    let message = Envelope {
        from: ALIAS,
        ..MESSAGE
    };
    assert_eq!(rebuilt.normalize_envelope(renewed, &message), Err(Denied));
    let fresh = Envelope {
        binding: renewed,
        ..message
    };
    assert_eq!(
        rebuilt.normalize_envelope(renewed, &fresh)?.reply_to,
        ["Service@example.test"]
    );
    assert_eq!(rebuilt.resolve(renewed, HISTORY), Err(Unresolved));
    Ok(())
}

#[test]
fn full_envelope_keeps_duplicates_and_rejects_tail_failures() -> Result<(), ResolveError> {
    let resolver = directory()?;
    let full = Envelope {
        sender: Some(AGENT),
        reply_to: Some(&[ALIAS, HISTORY]),
        to: &[ALIAS; MAX_ENVELOPE_ADDRESSES - 6],
        cc: &[AGENT, HISTORY],
        ..MESSAGE
    };
    let result = resolver.normalize_envelope(LIVE, &full)?;
    assert_eq!(result.reply_to, [TEAM, TEAM]);
    assert_eq!(result.to, vec![TEAM; MAX_ENVELOPE_ADDRESSES - 6]);
    assert_eq!(result.cc, [AGENT, TEAM]);

    let extra = Envelope {
        cc: &[AGENT, HISTORY, ALIAS],
        ..full
    };
    assert_eq!(
        resolver.normalize_envelope(LIVE, &extra),
        Err(LimitExceeded)
    );
    for (last, error) in [
        ("voice@example.test", Unresolved),
        ("unknown@example.test", Unresolved),
        ("IMCEAEX-_o=Old_cn=Lee@other.example.test", InvalidAddress),
        ("IMCEAEX-_o=Old+2Fcn=Lee@mail.example.test", InvalidAddress),
    ] {
        let failed = Envelope {
            cc: &[AGENT, last],
            ..full
        };
        assert_eq!(
            resolver.normalize_envelope(LIVE, &failed),
            Err(error),
            "{last}"
        );
    }
    let empty = Envelope {
        reply_to: Some(&[]),
        ..MESSAGE
    };
    assert_eq!(
        resolver.normalize_envelope(LIVE, &empty),
        Err(InvalidAddress)
    );
    assert_eq!(resolver.normalize_envelope(LIVE, &full)?, result);
    Ok(())
}

#[test]
fn maximum_smtp_primary_survives_a_reply_but_one_more_byte_fails() -> Result<(), ResolveError> {
    let local = "a".repeat(64);
    let label = "b".repeat(63);
    let address = format!("{local}@{label}.{label}.{}", "c".repeat(61));
    assert_eq!(address.len(), 254);
    let primary = format!("SMTP:{address}");
    let row = Recipient {
        proxy_addresses: &[&primary, "smtp:help@example.test"],
        ..SUPPORT
    };
    let resolver = ReplyResolver::build(LIVE, DOMAIN, &[row])?;
    let message = Envelope {
        from: ALIAS,
        to: &[&address],
        ..MESSAGE
    };
    let reply = resolver.normalize_envelope(LIVE, &message)?;
    assert_eq!(reply.reply_to, [address.as_str()]);
    assert_eq!(reply.to, [address.as_str()]);

    let longer = format!("{address}c");
    let failed = Envelope {
        to: &[&address, &longer],
        ..message
    };
    assert_eq!(
        resolver.normalize_envelope(LIVE, &failed),
        Err(InvalidAddress)
    );
    let invalid = Recipient {
        proxy_addresses: &[&format!("SMTP:{longer}")],
        ..SUPPORT
    };
    assert_eq!(
        ReplyResolver::build(LIVE, DOMAIN, &[invalid]).err(),
        Some(InvalidSnapshot)
    );
    Ok(())
}

#[test]
fn last_proxy_at_the_dn_limit_is_resolvable_without_truncation() -> Result<(), ResolveError> {
    let dn = format!("/cn={}", "a".repeat(1024 - "/cn=".len()));
    let history = format!("X500:{dn}");
    let mut proxies = vec!["Custom:unused"; MAX_PROXIES_PER_RECIPIENT - 1];
    proxies[0] = "SMTP:Support@Example.test";
    proxies.push(&history);
    let row = Recipient {
        proxy_addresses: &proxies,
        ..SUPPORT
    };
    let resolver = ReplyResolver::build(LIVE, DOMAIN, &[row])?;
    assert_eq!(resolver.resolve(LIVE, &history), Ok(TEAM));
    assert_eq!(
        resolver.resolve(LIVE, &format!("{dn}z")),
        Err(InvalidAddress)
    );
    assert_eq!(
        resolver.resolve(LIVE, &format!("{history}z")),
        Err(LimitExceeded)
    );

    proxies.push("smtp:extra@example.test");
    let over = Recipient {
        proxy_addresses: &proxies,
        ..SUPPORT
    };
    assert_eq!(
        ReplyResolver::build(LIVE, DOMAIN, &[over]).err(),
        Some(LimitExceeded)
    );
    Ok(())
}

#[test]
fn directory_enforces_recipient_and_proxy_budgets_independently() -> Result<(), ResolveError> {
    // One primary and three non-mail proxies per row fill both budgets.
    let primaries: Vec<_> = (1..=MAX_RECIPIENTS)
        .map(|id| format!("SMTP:user{id}@example.test"))
        .collect();
    let proxies: Vec<_> = primaries
        .iter()
        .map(|primary| {
            [
                primary.as_str(),
                "Custom:office",
                "Custom:desk",
                "Custom:team",
                "Custom:extra",
            ]
        })
        .collect();
    let mut rows: Vec<_> = (1_i64..)
        .zip(&proxies)
        .map(|(recipient_id, addresses)| Recipient {
            binding: LIVE,
            recipient_id,
            legacy_exchange_dn: None,
            proxy_addresses: &addresses[..4],
        })
        .collect();

    let total: usize = rows.iter().map(|row| row.proxy_addresses.len()).sum();
    assert_eq!(total, MAX_TOTAL_PROXIES);
    let resolver = ReplyResolver::build(LIVE, DOMAIN, &rows)?;
    let last = format!("user{MAX_RECIPIENTS}@example.test");
    let message = Envelope {
        from: "user1@example.test",
        to: &[last.as_str()],
        ..MESSAGE
    };
    assert_eq!(
        resolver.normalize_envelope(LIVE, &message)?.to,
        [last.as_str()]
    );

    rows[0].proxy_addresses = &proxies[0];
    assert_eq!(
        ReplyResolver::build(LIVE, DOMAIN, &rows).err(),
        Some(LimitExceeded)
    );

    // Leave room in the proxy budget to isolate the recipient limit.
    rows[0].proxy_addresses = &proxies[0][..1];
    rows.push(Recipient {
        recipient_id: i64::MAX,
        proxy_addresses: &["SMTP:extra@example.test"],
        ..LEE
    });
    assert_eq!(
        ReplyResolver::build(LIVE, DOMAIN, &rows).err(),
        Some(LimitExceeded)
    );
    Ok(())
}
