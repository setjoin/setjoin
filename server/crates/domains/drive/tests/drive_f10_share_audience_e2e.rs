//! F10 (#1001) named link reissue and effective access in memory.

use setjoin_drive::share_link_audience::{
    Action, Audience, Denied, Grant, Identity, Kind, LinkRef, Live, Offer, Principal, ShareLink,
    Source, Target, Terms,
};

const FILE: Target = Target {
    tenant_id: 7,
    space_id: 11,
    node_id: 23,
    kind: Kind::File,
};
const ORIGINAL: LinkRef = LinkRef {
    target: FILE,
    link_id: 29,
    generation: 4,
};
const OWNER: Principal = Principal {
    tenant_id: FILE.tenant_id,
    identity: Identity::Member(1),
};
const MEMBER: Principal = Principal {
    identity: Identity::Member(2),
    ..OWNER
};
const GUEST: Principal = Principal {
    identity: Identity::External(2),
    ..OWNER
};
const FULL: Terms = Terms {
    expires_at: None,
    download: true,
};
const INITIAL: Offer<'static> = Offer {
    recipients: &[MEMBER, GUEST],
    terms: Terms {
        expires_at: Some(100),
        download: true,
    },
};
const VIEW_ONLY: Terms = Terms {
    expires_at: Some(80),
    download: false,
};
const DIRECT: Source = Source::Direct(FILE);
const INHERITED: Source = Source::Inherited(FILE);

fn grants(link: LinkRef, guest_limit: Terms) -> [Grant; 4] {
    let grant = |principal, source, terms| Grant {
        principal,
        source,
        terms,
    };
    [
        grant(MEMBER, DIRECT, FULL),
        grant(GUEST, INHERITED, FULL),
        grant(MEMBER, Source::Link(link), FULL),
        grant(GUEST, Source::Link(link), guest_limit),
    ]
}

fn live(link: LinkRef, now: i64, grants: &[Grant]) -> Live<'_> {
    Live {
        link,
        owner: OWNER,
        now,
        grants,
    }
}

#[test]
fn reissue_removes_the_guest_and_limits_downloads_only_on_the_link() -> Result<(), Denied> {
    let mut link = ShareLink::from_existing(ORIGINAL, OWNER, 10, INITIAL, false)?;
    let old = Source::Link(ORIGINAL);
    let original_grants = grants(ORIGINAL, FULL);
    let before = live(ORIGINAL, 20, &original_grants);
    assert_eq!(
        link.audience(before, OWNER)?,
        Audience::from([
            ((MEMBER, DIRECT), FULL),
            ((GUEST, INHERITED), FULL),
            ((MEMBER, old), INITIAL.terms),
            ((GUEST, old), INITIAL.terms),
        ])
    );
    assert_eq!(
        link.check(before, Some(GUEST), old, Action::Download),
        Ok(INITIAL.terms)
    );

    let reduced = Offer {
        recipients: &[MEMBER],
        terms: VIEW_ONLY,
    };
    assert_eq!(link.resend(before, MEMBER, ORIGINAL, reduced), Err(Denied));
    let next = link.resend(before, OWNER, ORIGINAL, reduced)?;
    assert_eq!(
        next,
        LinkRef {
            generation: 5,
            ..ORIGINAL
        }
    );
    assert_eq!(link.audience(before, OWNER), Err(Denied));

    // Both identities still qualify under the live grants, even with the same numeric ID.
    let fresh = grants(next, FULL);
    let after = live(next, 21, &fresh);
    let current = Source::Link(next);
    let expected = Audience::from([
        ((MEMBER, DIRECT), FULL),
        ((GUEST, INHERITED), FULL),
        ((MEMBER, current), VIEW_ONLY),
    ]);
    assert_eq!(link.audience(after, OWNER)?, expected);
    assert_eq!(link.audience(after, MEMBER), Err(Denied));
    assert_eq!(
        link.check(after, Some(MEMBER), old, Action::View),
        Err(Denied)
    );
    assert_eq!(
        link.check(after, Some(MEMBER), current, Action::View),
        Ok(VIEW_ONLY)
    );
    assert_eq!(
        link.check(after, Some(MEMBER), current, Action::Download),
        Err(Denied)
    );
    for visitor in [Some(GUEST), None] {
        assert_eq!(
            link.check(after, visitor, current, Action::View),
            Err(Denied)
        );
    }
    for (actor, source) in [(MEMBER, DIRECT), (GUEST, INHERITED)] {
        assert_eq!(
            link.check(after, Some(actor), source, Action::Download),
            Ok(FULL)
        );
    }

    let restore_guest = Offer {
        terms: VIEW_ONLY,
        ..INITIAL
    };
    assert_eq!(link.resend(after, OWNER, ORIGINAL, reduced), Err(Denied));
    assert_eq!(link.resend(after, OWNER, next, restore_guest), Err(Denied));
    assert_eq!(link.audience(after, OWNER)?, expected);

    link.revoke(after, OWNER, next)?;
    assert_eq!(
        link.audience(after, OWNER)?,
        Audience::from([((MEMBER, DIRECT), FULL), ((GUEST, INHERITED), FULL)])
    );
    assert_eq!(link.resend(after, OWNER, next, reduced), Err(Denied));
    Ok(())
}

#[test]
fn reissue_respects_each_live_ceiling_and_rechecks_expiry_per_recipient() -> Result<(), Denied> {
    let mut link = ShareLink::from_existing(ORIGINAL, OWNER, 10, INITIAL, false)?;
    let original_grants = grants(ORIGINAL, VIEW_ONLY);
    let before = live(ORIGINAL, 20, &original_grants);
    let original_audience = link.audience(before, OWNER)?;
    let reduced = Offer {
        terms: VIEW_ONLY,
        ..INITIAL
    };
    for terms in [
        Terms {
            download: true,
            ..VIEW_ONLY
        },
        Terms {
            expires_at: Some(81),
            ..VIEW_ONLY
        },
    ] {
        let excessive = Offer { terms, ..reduced };
        assert_eq!(link.resend(before, OWNER, ORIGINAL, excessive), Err(Denied));
        assert_eq!(link.audience(before, OWNER)?, original_audience);
    }

    let next = link.resend(before, OWNER, ORIGINAL, reduced)?;
    let current = Source::Link(next);
    let guest_limit = Terms {
        expires_at: Some(50),
        ..FULL
    };
    let fresh = grants(next, guest_limit);
    let guest_view = Terms {
        expires_at: Some(50),
        download: false,
    };
    let active = live(next, 49, &fresh);
    assert_eq!(
        link.audience(active, OWNER)?,
        Audience::from([
            ((MEMBER, DIRECT), FULL),
            ((GUEST, INHERITED), FULL),
            ((MEMBER, current), VIEW_ONLY),
            ((GUEST, current), guest_view),
        ])
    );
    assert_eq!(
        link.check(active, Some(GUEST), current, Action::View),
        Ok(guest_view)
    );
    let boundary = live(next, 50, &fresh);
    assert_eq!(
        link.check(boundary, Some(GUEST), current, Action::View),
        Err(Denied)
    );
    assert_eq!(
        link.check(boundary, Some(MEMBER), current, Action::View),
        Ok(VIEW_ONLY)
    );
    let expired = live(next, 80, &fresh);
    assert_eq!(
        link.audience(expired, OWNER)?,
        Audience::from([((MEMBER, DIRECT), FULL), ((GUEST, INHERITED), FULL)])
    );
    Ok(())
}
