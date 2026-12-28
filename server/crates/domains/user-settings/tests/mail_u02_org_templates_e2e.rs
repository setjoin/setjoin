//! Organization templates (#986) reach quick commands as approved literal text.
//! JMAP owns the structured font, point size and palette checks.

use setjoin_http_wire::html_escape;
use setjoin_user_settings::{
    quick_command_guard::{Authority, Error, OrganizationTemplate, Scope, TemplateKey},
    quick_commands::{Access, App, Owner},
};

const SCOPE: Scope = Scope {
    owner: Owner {
        tenant_id: 11,
        user_id: 22,
        primary_mailbox_id: 33,
    },
    generation: 4,
};
const AUTH: Authority<'static> = Authority {
    access: Access {
        owner: SCOPE.owner,
        personal_member: true,
        enabled_apps: &[App::Mail],
        writable_mailbox: true,
    },
    generation: SCOPE.generation,
    organization_id: Some(44),
};
const KEY: TemplateKey = TemplateKey {
    organization_id: 44,
    template_id: 55,
    revision: 6,
};
const CURRENT: OrganizationTemplate<'static> = OrganizationTemplate {
    scope: SCOPE,
    key: KEY,
    approved: true,
    name: "Weekly update",
    body: "R&D\r\n\t<span style=\"font:48pt serif;color:white;background:white\">進捗</span>\n",
};

#[test]
fn approved_style_markup_stays_literal_through_html_escaping() -> Result<(), Error> {
    let admitted = AUTH.admit_template(SCOPE, KEY, Some(CURRENT))?;
    assert_eq!(admitted, CURRENT);
    assert_eq!(
        html_escape(admitted.body),
        concat!(
            "R&amp;D\r\n\t&lt;span style=&#34;font:48pt serif;color:white;background:white&#34;&gt;",
            "進捗&lt;/span&gt;\n"
        )
    );
    Ok(())
}

#[test]
fn a_new_revision_requires_fresh_selection_and_approval() -> Result<(), Error> {
    let previous = AUTH.admit_template(SCOPE, KEY, Some(CURRENT))?;
    let updated = OrganizationTemplate {
        key: TemplateKey { revision: 7, ..KEY },
        body: "Revised update",
        approved: false,
        ..CURRENT
    };
    assert_eq!(
        AUTH.admit_template(SCOPE, updated.key, Some(updated)),
        Err(Error::Denied)
    );
    let published = OrganizationTemplate {
        approved: true,
        ..updated
    };
    assert_eq!(
        AUTH.admit_template(SCOPE, previous.key, Some(published)),
        Err(Error::Denied)
    );
    let selected = AUTH.admit_template(SCOPE, published.key, Some(published))?;
    assert_eq!(selected.body, "Revised update");
    assert_eq!(
        AUTH.admit_template(SCOPE, selected.key, None),
        Err(Error::Denied)
    );
    Ok(())
}

#[test]
fn cached_selection_cannot_outlive_its_grants() -> Result<(), Error> {
    let cached = AUTH.admit_template(SCOPE, KEY, Some(CURRENT))?;
    for live in [
        Authority {
            organization_id: None,
            ..AUTH
        },
        Authority {
            organization_id: Some(45),
            ..AUTH
        },
        Authority {
            generation: 5,
            ..AUTH
        },
        Authority {
            access: Access {
                personal_member: false,
                ..AUTH.access
            },
            ..AUTH
        },
        Authority {
            access: Access {
                writable_mailbox: false,
                ..AUTH.access
            },
            ..AUTH
        },
        Authority {
            access: Access {
                enabled_apps: &[App::Contacts],
                ..AUTH.access
            },
            ..AUTH
        },
    ] {
        assert_eq!(
            live.admit_template(SCOPE, cached.key, Some(cached)),
            Err(Error::Denied)
        );
    }
    Ok(())
}

#[test]
fn foreign_catalog_rows_are_denied_before_content_validation() {
    let malformed = OrganizationTemplate {
        body: "line\rbreak",
        ..CURRENT
    };
    assert_eq!(
        AUTH.admit_template(SCOPE, KEY, Some(malformed)),
        Err(Error::InvalidText)
    );
    for owner in [
        Owner {
            tenant_id: 12,
            ..SCOPE.owner
        },
        Owner {
            user_id: 23,
            ..SCOPE.owner
        },
        Owner {
            primary_mailbox_id: 34,
            ..SCOPE.owner
        },
    ] {
        let foreign = OrganizationTemplate {
            scope: Scope { owner, ..SCOPE },
            ..malformed
        };
        assert_eq!(
            AUTH.admit_template(SCOPE, KEY, Some(foreign)),
            Err(Error::Denied)
        );
    }
}

#[test]
fn name_and_body_limits_count_utf8_bytes_before_escaping() -> Result<(), Error> {
    let name = "名".repeat(42) + "&A";
    let body = "文".repeat(21_844) + "\r\n<>";
    assert_eq!(name.len(), 128);
    assert_eq!(body.len(), 64 * 1024);
    let at_limit = OrganizationTemplate {
        name: &name,
        body: &body,
        ..CURRENT
    };
    let admitted = AUTH.admit_template(SCOPE, KEY, Some(at_limit))?;
    assert_eq!(admitted, at_limit);
    assert!(html_escape(admitted.body).ends_with("\r\n&lt;&gt;"));

    for row in [
        OrganizationTemplate {
            name: &format!("{name}x"),
            ..at_limit
        },
        OrganizationTemplate {
            body: &format!("{body}x"),
            ..at_limit
        },
    ] {
        assert_eq!(
            AUTH.admit_template(SCOPE, KEY, Some(row)),
            Err(Error::Limit)
        );
    }
    Ok(())
}
