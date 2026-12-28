//! H07 (#1190) in memory, from a migration inventory to a named Drive link.

use setjoin_drive::share_link_audience::{
    Action, Denied, Grant, Identity, Kind, LinkRef, Live, Offer, Principal, ShareLink, Source,
    Target, Terms,
};

// Drive has no Notes dependency. Compile the H07 verifier unchanged and mirror
// its two inputs from notes/src/{canonical,notebook_share_link_guard}.rs.
mod canonical {
    pub const LINK_MAX: usize = 2_048;
}

mod notebook_share_link_guard {
    #[derive(Clone, Copy, Debug, Eq, PartialEq)]
    pub enum Audience {
        Internal,
        External,
    }
}

#[path = "../../notes/src/cross_ref_relink.rs"]
mod cross_ref_relink;

use cross_ref_relink::{
    verify, Action as Migration, Audience, Context, Error, Mapping, Reference, Report, Revocation,
    Source as Occurrence, SourceKind,
};

const CONTEXT: Context<'static> = Context {
    tenant_id: 7,
    source_origin: "https://archive.example",
    target_origin: "https://drive.example",
};

fn reference(url: &str) -> Reference<'_> {
    Reference {
        tenant_id: CONTEXT.tenant_id,
        url,
    }
}

fn occurrence(url: &str, kind: SourceKind) -> Occurrence<'_> {
    Occurrence {
        reference: reference(url),
        kind,
    }
}

#[test]
fn mixed_inventory_preserves_occurrences_and_revokes_each_replaced_link_once() {
    let file = occurrence("https://archive.example/files/20", SourceKind::Resource);
    let share = SourceKind::Share(Audience::Internal);
    let first = occurrence("https://archive.example/shares/3", share);
    let alias = occurrence("/shares/3", share);
    let retired = occurrence("/shares/2", SourceKind::Revoked { revoked_at: 81 });
    let missing = occurrence("/shares/30", share);
    let absolute = occurrence("https://archive.example/shares/30", share);
    let relink = Mapping {
        source: reference("/files/20"),
        target: reference("https://drive.example/nodes/42"),
        action: Migration::Relink,
    };
    let reissue = Mapping {
        source: alias.reference,
        target: reference("/shares/9"),
        action: Migration::Reissue(Audience::Internal),
    };
    let inventory = [
        first, missing, retired, file, alias, absolute, retired, missing,
    ];
    assert_eq!(
        verify(CONTEXT, &inventory, &[relink, reissue]),
        Ok(Report {
            mapped: vec![reissue, relink],
            unmapped: vec![missing, absolute, missing],
            revocations: vec![
                Revocation::RevokeOnReissue(first.reference),
                Revocation::Preserve {
                    source: retired.reference,
                    revoked_at: 81,
                },
            ],
        })
    );
}

#[test]
fn invalid_share_rejects_the_whole_batch_even_after_a_valid_file_relink() {
    let file = occurrence("/files/20", SourceKind::Resource);
    let share = occurrence("/shares/3", SourceKind::Share(Audience::Internal));
    let retired = occurrence("/shares/2", SourceKind::Revoked { revoked_at: 81 });
    let inventory = [file, share, retired];
    let relink = Mapping {
        source: file.reference,
        target: reference("/nodes/42"),
        action: Migration::Relink,
    };
    let valid = Mapping {
        source: share.reference,
        target: reference("https://drive.example/shares/9"),
        action: Migration::Reissue(Audience::Internal),
    };
    let check = |proposal| verify(CONTEXT, &inventory, &[relink, proposal]);
    assert_eq!(check(valid).expect("valid batch").mapped, [relink, valid]);

    let change_action = |action| check(Mapping { action, ..valid });
    assert_eq!(
        change_action(Migration::Relink),
        Err(Error::ReissueRequired)
    );
    assert_eq!(
        change_action(Migration::Reissue(Audience::External)),
        Err(Error::ScopeWidening)
    );
    assert_eq!(
        check(Mapping {
            source: retired.reference,
            ..valid
        }),
        Err(Error::RevokedLink)
    );

    // A fresh origin alone cannot make a retired path reusable. Nor can
    // a share use the same destination as the ordinary file in this batch.
    let redirect = |target| check(Mapping { target, ..valid });
    for url in [
        "https://drive.example/shares/2",
        "https://drive.example/nodes/42",
    ] {
        assert_eq!(redirect(reference(url)), Err(Error::ReusedLink), "{url}");
    }
    assert_eq!(
        redirect(reference("https://archive.example/shares/9")),
        Err(Error::InvalidReference)
    );
    assert_eq!(
        redirect(Reference {
            tenant_id: 8,
            ..valid.target
        }),
        Err(Error::InvalidTenant)
    );
}

#[test]
fn reissue_requires_live_grants_and_invalidates_the_old_generation() -> Result<(), Denied> {
    let old = LinkRef {
        target: Target {
            tenant_id: CONTEXT.tenant_id,
            space_id: 12,
            node_id: 42,
            kind: Kind::File,
        },
        link_id: 19,
        generation: 3,
    };
    let owner = Principal {
        tenant_id: CONTEXT.tenant_id,
        identity: Identity::Member(1),
    };
    let member = Principal {
        identity: Identity::Member(2),
        ..owner
    };
    let guest = Principal {
        identity: Identity::External(2),
        ..owner
    };
    let terms = Terms {
        expires_at: Some(200),
        download: true,
    };
    let original = Offer {
        recipients: &[member, guest],
        terms,
    };
    let mut link = ShareLink::from_existing(old, owner, 10, original, false)?;
    let grants = |key| {
        [member, guest].map(|principal| Grant {
            principal,
            source: Source::Link(key),
            terms,
        })
    };
    let before = Live {
        link: old,
        owner,
        now: 20,
        grants: &grants(old),
    };
    assert_eq!(
        link.check(before, Some(guest), Source::Link(old), Action::Download),
        Ok(terms)
    );

    // This inventory uses opaque link ID and generation pairs as paths.
    let path = |key: LinkRef| format!("/shares/{}/{}", key.link_id, key.generation);
    let old_path = path(old);
    let share = occurrence(&old_path, SourceKind::Share(Audience::External));
    let proposal = Mapping {
        source: share.reference,
        target: reference("/shares/19/4"),
        action: Migration::Reissue(Audience::Internal),
    };
    let report = verify(CONTEXT, &[share], &[proposal]).expect("fresh internal replacement");
    assert_eq!(report.mapped, [proposal]);
    assert_eq!(
        report.revocations,
        [Revocation::RevokeOnReissue(share.reference)]
    );
    assert!(report.unmapped.is_empty());

    let replacement = Offer {
        recipients: &[member],
        terms: Terms {
            expires_at: Some(100),
            download: false,
        },
    };
    // A verified mapping alone cannot replace a missing live member grant.
    let guest_only = Live {
        grants: &before.grants[1..],
        ..before
    };
    assert_eq!(
        link.resend(guest_only, owner, old, replacement),
        Err(Denied)
    );
    let next = link.resend(before, owner, old, replacement)?;
    assert_eq!(next.target, old.target);
    assert_eq!(path(next), report.mapped[0].target.url);
    assert_eq!(
        link.check(before, Some(member), Source::Link(old), Action::View),
        Err(Denied)
    );

    // Both principals still have live ceilings. Only the retained member may
    // view the replacement, even though their numeric IDs coincide.
    let current = Live {
        link: next,
        grants: &grants(next),
        ..before
    };
    let source = Source::Link(next);
    assert_eq!(
        link.check(current, Some(member), source, Action::View),
        Ok(replacement.terms)
    );
    assert_eq!(
        link.check(current, Some(member), source, Action::Download),
        Err(Denied)
    );
    assert_eq!(
        link.check(current, Some(guest), source, Action::View),
        Err(Denied)
    );
    let add_guest = Offer {
        terms: replacement.terms,
        ..original
    };
    assert_eq!(link.resend(current, owner, next, add_guest), Err(Denied));
    assert_eq!(
        link.check(current, Some(member), source, Action::View),
        Ok(replacement.terms)
    );
    link.revoke(current, owner, next)?;
    assert_eq!(
        link.check(current, Some(member), source, Action::View),
        Err(Denied)
    );
    assert_eq!(link.resend(current, owner, next, replacement), Err(Denied));
    Ok(())
}
