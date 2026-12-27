use super::*;

const FILE: Target = Target {
    tenant_id: 1,
    space_id: 2,
    node_id: 3,
    kind: Kind::File,
};
const LINK: LinkRef = LinkRef {
    target: FILE,
    link_id: 4,
    generation: 5,
};
const OWNER: Principal = member(10);
const READER: Principal = member(11);
const INHERITED: Principal = member(12);
const GUEST: Principal = Principal {
    tenant_id: 1,
    identity: Identity::External(11),
};
const FULL: Terms = Terms {
    expires_at: None,
    download: true,
};
const INITIAL: Terms = Terms {
    expires_at: Some(100),
    download: true,
};
const VIEW: Terms = Terms {
    expires_at: Some(60),
    download: false,
};
const ORIGINAL: Offer<'static> = Offer {
    recipients: &[READER, GUEST],
    terms: INITIAL,
};

const fn member(id: i64) -> Principal {
    Principal {
        tenant_id: 1,
        identity: Identity::Member(id),
    }
}

fn grant(principal: Principal, source: Source, terms: Terms) -> Grant {
    Grant {
        principal,
        source,
        terms,
    }
}

fn live(link: LinkRef, grants: &[Grant]) -> Live<'_> {
    Live {
        link,
        owner: OWNER,
        now: 20,
        grants,
    }
}

fn existing() -> Result<ShareLink, Denied> {
    ShareLink::from_existing(LINK, OWNER, 10, ORIGINAL, false)
}

#[test]
fn owner_sees_separate_paths_and_readers_cannot_borrow_rights() -> Result<(), Denied> {
    let link = existing()?;
    let direct = Source::Direct(FILE);
    let inherited = Source::Inherited(FILE);
    let url = Source::Link(LINK);
    let grants = [
        grant(READER, direct, FULL),
        grant(READER, url, VIEW),
        grant(INHERITED, inherited, FULL),
        grant(GUEST, url, FULL),
        grant(INHERITED, url, FULL),
    ];
    let snapshot = live(LINK, &grants);
    assert_eq!(
        link.audience(snapshot, OWNER)?,
        Audience::from([
            ((READER, direct), FULL),
            ((READER, url), VIEW),
            ((INHERITED, inherited), FULL),
            ((GUEST, url), INITIAL),
        ])
    );
    assert_eq!(
        link.check(snapshot, Some(READER), direct, Action::Download),
        Ok(FULL)
    );
    assert_eq!(
        link.check(snapshot, Some(INHERITED), inherited, Action::Download),
        Ok(FULL)
    );
    assert_eq!(
        link.check(snapshot, Some(READER), url, Action::View),
        Ok(VIEW)
    );
    assert_eq!(
        link.check(snapshot, Some(READER), url, Action::Download),
        Err(Denied)
    );
    assert_eq!(
        link.check(snapshot, Some(GUEST), url, Action::Download),
        Ok(INITIAL)
    );
    // Named member and guest share a numeric ID but have independent grants.
    assert_eq!(
        link.check(snapshot, Some(GUEST), direct, Action::View),
        Err(Denied)
    );
    for visitor in [None, Some(INHERITED), Some(member(99)), Some(OWNER)] {
        assert_eq!(
            link.check(snapshot, visitor, url, Action::View),
            Err(Denied)
        );
    }
    Ok(())
}

#[test]
fn live_removal_and_exact_deadlines_block_access_and_resend() -> Result<(), Denied> {
    let mut link = existing()?;
    let url = Source::Link(LINK);
    let grants = [
        grant(READER, url, VIEW),
        grant(GUEST, url, FULL),
        grant(READER, Source::Direct(FILE), FULL),
        grant(INHERITED, Source::Inherited(FILE), VIEW),
    ];
    let before = Live {
        now: 59,
        ..live(LINK, &grants)
    };
    assert_eq!(
        link.check(before, Some(READER), url, Action::View),
        Ok(VIEW)
    );
    let independent = [grant(READER, Source::Direct(FILE), FULL)];
    let removed = Live {
        grants: &independent,
        ..before
    };
    assert_eq!(
        link.check(removed, Some(READER), url, Action::View),
        Err(Denied)
    );
    let reader_only = Offer {
        recipients: &[READER],
        terms: VIEW,
    };
    assert_eq!(link.resend(removed, OWNER, LINK, reader_only), Err(Denied));
    let boundary = Live { now: 60, ..before };
    assert_eq!(
        link.check(boundary, Some(READER), url, Action::View),
        Err(Denied)
    );
    assert_eq!(
        link.audience(boundary, OWNER)?,
        Audience::from([
            ((READER, Source::Direct(FILE)), FULL),
            ((GUEST, url), INITIAL),
        ])
    );
    let expired = Live { now: 100, ..before };
    assert_eq!(
        link.check(expired, Some(GUEST), url, Action::Download),
        Err(Denied)
    );
    let extension = Offer {
        recipients: &[GUEST],
        terms: Terms {
            expires_at: Some(101),
            download: false,
        },
    };
    assert_eq!(link.resend(expired, OWNER, LINK, extension), Err(Denied));
    Ok(())
}

#[test]
fn only_owner_can_inspect_resend_or_revoke() -> Result<(), Denied> {
    let mut link = existing()?;
    let grants = [grant(READER, Source::Link(LINK), FULL)];
    let snapshot = live(LINK, &grants);
    let offer = Offer {
        recipients: &[READER],
        terms: VIEW,
    };
    for actor in [
        READER,
        GUEST,
        Principal {
            identity: Identity::External(10),
            ..OWNER
        },
    ] {
        assert_eq!(link.audience(snapshot, actor), Err(Denied));
        assert_eq!(link.resend(snapshot, actor, LINK, offer), Err(Denied));
        assert_eq!(link.revoke(snapshot, actor, LINK), Err(Denied));
    }
    let changed_owner = Live {
        owner: READER,
        ..snapshot
    };
    assert_eq!(link.audience(changed_owner, OWNER), Err(Denied));
    assert_eq!(link.resend(changed_owner, OWNER, LINK, offer), Err(Denied));
    assert_eq!(link.revoke(changed_owner, OWNER, LINK), Err(Denied));
    assert_eq!(link.resend(snapshot, OWNER, LINK, offer)?.generation, 6);
    Ok(())
}

#[test]
fn resend_is_atomic_and_cannot_restore_previously_removed_rights() -> Result<(), Denied> {
    let mut link = existing()?;
    let grants = [
        grant(READER, Source::Link(LINK), FULL),
        grant(GUEST, Source::Link(LINK), VIEW),
    ];
    let snapshot = live(LINK, &grants);
    let reduced = Offer {
        terms: VIEW,
        ..ORIGINAL
    };
    let only_reader = Offer {
        recipients: &[READER],
        terms: VIEW,
    };
    let longer = Terms {
        expires_at: Some(61),
        ..VIEW
    };
    let download = Terms {
        download: true,
        ..VIEW
    };
    let before = link.audience(snapshot, OWNER)?;
    for terms in [longer, download] {
        // The second recipient alone blocks the entire replacement.
        assert_eq!(
            link.resend(snapshot, OWNER, LINK, Offer { terms, ..reduced }),
            Err(Denied)
        );
        assert_eq!(link.audience(snapshot, OWNER)?, before);
    }
    let next = link.resend(snapshot, OWNER, LINK, only_reader)?;
    assert_eq!(
        next,
        LinkRef {
            generation: 6,
            ..LINK
        }
    );
    let fresh = [
        grant(READER, Source::Link(next), FULL),
        grant(GUEST, Source::Link(next), FULL),
    ];
    let current = live(next, &fresh);
    assert_eq!(
        link.check(current, Some(READER), Source::Link(LINK), Action::View),
        Err(Denied)
    );
    assert_eq!(
        link.check(snapshot, Some(READER), Source::Link(LINK), Action::View),
        Err(Denied)
    );
    assert_eq!(link.resend(current, OWNER, LINK, reduced), Err(Denied));
    assert_eq!(link.revoke(current, OWNER, LINK), Err(Denied));
    for offer in [
        reduced,
        Offer {
            terms: longer,
            ..only_reader
        },
        Offer {
            terms: download,
            ..only_reader
        },
        Offer {
            recipients: &[INHERITED],
            terms: VIEW,
        },
    ] {
        assert_eq!(link.resend(current, OWNER, next, offer), Err(Denied));
    }
    assert_eq!(
        link.audience(current, OWNER)?,
        Audience::from([((READER, Source::Link(next)), VIEW)])
    );
    let last = link.resend(current, OWNER, next, only_reader)?;
    assert_eq!(
        last,
        LinkRef {
            generation: 7,
            ..LINK
        }
    );
    Ok(())
}

#[test]
fn folder_revocation_is_terminal_and_keeps_independent_grants() -> Result<(), Denied> {
    let folder = Target {
        kind: Kind::Folder,
        ..FILE
    };
    let key = LinkRef {
        target: folder,
        ..LINK
    };
    let mut link = ShareLink::from_existing(key, OWNER, 10, ORIGINAL, false)?;
    let direct = Source::Direct(folder);
    let inherited = Source::Inherited(folder);
    let initial = [
        grant(READER, Source::Link(key), FULL),
        grant(GUEST, Source::Link(key), FULL),
    ];
    let next = link.resend(live(key, &initial), OWNER, key, ORIGINAL)?;
    let grants = [
        grant(READER, Source::Link(next), FULL),
        grant(GUEST, Source::Link(next), FULL),
        grant(READER, direct, FULL),
        grant(GUEST, inherited, FULL),
    ];
    let snapshot = live(next, &grants);
    assert_eq!(
        link.check(snapshot, Some(GUEST), Source::Link(next), Action::Download),
        Ok(INITIAL)
    );
    for _ in 0..2 {
        link.revoke(snapshot, OWNER, next)?;
        for principal in [READER, GUEST] {
            for reference in [key, next] {
                for action in [Action::View, Action::Download] {
                    assert_eq!(
                        link.check(snapshot, Some(principal), Source::Link(reference), action),
                        Err(Denied)
                    );
                }
            }
        }
        assert_eq!(link.resend(snapshot, OWNER, next, ORIGINAL), Err(Denied));
        assert_eq!(
            link.audience(snapshot, OWNER)?,
            Audience::from([((READER, direct), FULL), ((GUEST, inherited), FULL),])
        );
    }
    Ok(())
}

#[test]
fn foreign_targets_and_stale_generations_fail_closed() -> Result<(), Denied> {
    let mut link = existing()?;
    let valid = grant(READER, Source::Link(LINK), FULL);
    let grants = [valid];
    let snapshot = live(LINK, &grants);
    for target in [
        Target {
            tenant_id: 9,
            ..FILE
        },
        Target {
            space_id: 9,
            ..FILE
        },
        Target { node_id: 9, ..FILE },
        Target {
            kind: Kind::Folder,
            ..FILE
        },
    ] {
        let foreign = LinkRef { target, ..LINK };
        assert_eq!(link.audience(live(foreign, &grants), OWNER), Err(Denied));
        for source in [
            Source::Direct(target),
            Source::Inherited(target),
            Source::Link(foreign),
        ] {
            let mixed = [valid, grant(GUEST, source, FULL)];
            assert_eq!(link.audience(live(LINK, &mixed), OWNER), Err(Denied));
        }
    }
    for foreign in [
        LinkRef { link_id: 9, ..LINK },
        LinkRef {
            generation: 4,
            ..LINK
        },
    ] {
        assert_eq!(
            link.check(snapshot, Some(READER), Source::Link(foreign), Action::View),
            Err(Denied)
        );
        assert_eq!(link.resend(snapshot, OWNER, foreign, ORIGINAL), Err(Denied));
        assert_eq!(link.revoke(snapshot, OWNER, foreign), Err(Denied));
        let mixed = [valid, grant(GUEST, Source::Link(foreign), FULL)];
        assert_eq!(link.audience(live(LINK, &mixed), OWNER), Err(Denied));
    }
    let foreign_reader = Principal {
        tenant_id: 9,
        ..READER
    };
    assert_eq!(
        link.check(snapshot, Some(foreign_reader), valid.source, Action::View),
        Err(Denied)
    );
    for invalid in [
        valid,
        Grant {
            principal: foreign_reader,
            ..valid
        },
        Grant {
            terms: Terms {
                expires_at: Some(0),
                ..FULL
            },
            ..valid
        },
    ] {
        let mixed = [valid, invalid];
        assert_eq!(
            link.check(live(LINK, &mixed), Some(READER), valid.source, Action::View),
            Err(Denied)
        );
    }
    Ok(())
}

#[test]
fn invalid_state_and_deadlines_are_rejected() -> Result<(), Denied> {
    for target in [
        Target {
            tenant_id: 0,
            ..FILE
        },
        Target {
            space_id: -1,
            ..FILE
        },
        Target { node_id: 0, ..FILE },
    ] {
        assert!(
            ShareLink::from_existing(LinkRef { target, ..LINK }, OWNER, 10, ORIGINAL, false)
                .is_err()
        );
    }
    for key in [
        LinkRef { link_id: 0, ..LINK },
        LinkRef {
            generation: 0,
            ..LINK
        },
    ] {
        assert!(ShareLink::from_existing(key, OWNER, 10, ORIGINAL, false).is_err());
    }
    for owner in [
        GUEST,
        member(0),
        Principal {
            tenant_id: 9,
            ..OWNER
        },
    ] {
        assert!(ShareLink::from_existing(LINK, owner, 10, ORIGINAL, false).is_err());
    }
    for issued_at in [-1, 100, 101] {
        assert!(ShareLink::from_existing(LINK, OWNER, issued_at, ORIGINAL, false).is_err());
    }
    let mut link = existing()?;
    let grants = [
        grant(READER, Source::Link(LINK), FULL),
        grant(GUEST, Source::Link(LINK), FULL),
    ];
    let snapshot = live(LINK, &grants);
    assert_eq!(
        link.audience(Live { now: 9, ..snapshot }, OWNER),
        Err(Denied)
    );
    for end in [None, Some(20), Some(101)] {
        let offer = Offer {
            terms: Terms {
                expires_at: end,
                ..FULL
            },
            ..ORIGINAL
        };
        assert_eq!(link.resend(snapshot, OWNER, LINK, offer), Err(Denied));
    }
    let foreign = Principal {
        tenant_id: 9,
        ..GUEST
    };
    let invalid: [&[Principal]; 4] = [&[], &[READER, READER], &[member(-1)], &[foreign]];
    for recipients in invalid {
        let offer = Offer {
            recipients,
            ..ORIGINAL
        };
        assert_eq!(link.resend(snapshot, OWNER, LINK, offer), Err(Denied));
    }
    assert_eq!(link.resend(snapshot, OWNER, LINK, ORIGINAL)?.generation, 6);
    Ok(())
}

#[test]
fn exact_collection_limits_work_and_excess_is_rejected() -> Result<(), Denied> {
    let recipients: Vec<_> = (1..=257).map(member).collect();
    let allowed = recipients.get(..MAX_RECIPIENTS).ok_or(Denied)?;
    let offer = Offer {
        recipients: allowed,
        terms: INITIAL,
    };
    let mut link = ShareLink::from_existing(LINK, OWNER, 10, offer, false)?;
    let grants: Vec<_> = (1..=1025)
        .map(|id| grant(member(id), Source::Link(LINK), FULL))
        .collect();
    let snapshot = live(LINK, grants.get(..MAX_GRANTS).ok_or(Denied)?);
    assert_eq!(link.audience(snapshot, OWNER)?.len(), 256);
    assert_eq!(link.audience(live(LINK, &grants), OWNER), Err(Denied));
    let oversized = Offer {
        recipients: &recipients,
        ..offer
    };
    assert!(ShareLink::from_existing(LINK, OWNER, 10, oversized, false).is_err());
    assert_eq!(link.resend(snapshot, OWNER, LINK, oversized), Err(Denied));
    assert_eq!(link.resend(snapshot, OWNER, LINK, offer)?.generation, 6);
    Ok(())
}

#[test]
fn exhausted_generation_cannot_wrap_or_prevent_revocation() -> Result<(), Denied> {
    let key = LinkRef {
        generation: u64::MAX,
        ..LINK
    };
    let mut link = ShareLink::from_existing(key, OWNER, 10, ORIGINAL, false)?;
    let grants = [
        grant(READER, Source::Link(key), FULL),
        grant(GUEST, Source::Link(key), FULL),
    ];
    let snapshot = live(key, &grants);
    assert_eq!(link.resend(snapshot, OWNER, key, ORIGINAL), Err(Denied));
    assert_eq!(link.audience(snapshot, OWNER)?.len(), 2);
    link.revoke(snapshot, OWNER, key)?;
    assert!(link.audience(snapshot, OWNER)?.is_empty());
    let restored = ShareLink::from_existing(key, OWNER, 10, ORIGINAL, true)?;
    assert_eq!(
        restored.check(snapshot, Some(READER), Source::Link(key), Action::Download),
        Err(Denied)
    );
    Ok(())
}
