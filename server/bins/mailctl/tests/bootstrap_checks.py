"""First administrator provisioning across roles, mailbox, authority, and IMAP."""

import datetime

from cli_contract import flag
from direct_result import Report, failure


def positive(value):
    assert type(value) is int and value > 0
    return value


def check(row, *, clocks="", disabled="", zero="", empty="", **values):
    for key in clocks.split():
        assert datetime.datetime.fromisoformat(row[key]).tzinfo is not None, key
    for key in disabled.split():
        assert row[key] is False, key
    for key in zero.split():
        assert type(row[key]) is int and row[key] == 0, key
    for key in empty.split():
        assert row[key] is None, key
    for key, value in values.items():
        assert type(row[key]) is type(value) and row[key] == value, key
    known = (
        set((clocks + " " + disabled + " " + zero + " " + empty).split())
        | values.keys()
    )
    assert known == row.keys(), f"unchecked fields {row.keys() - known}"


def generated(rows):
    ids = {positive(r["id"]) for r in rows}
    by_name = {r["name"]: r for r in rows}
    assert len(rows) == len(ids) == len(by_name)
    return by_name


def mail_defaults(mailbox, folders, tags):
    def fields(row, order):
        return {
            "id": positive(row["id"]),
            "mailbox_id": mailbox,
            "name": row["name"],
            "sort_order": order * 10,
            "imap_uid_validity": positive(row["imap_uid_validity"]),
            "imap_uid_next": 1,
            "imap_modseq": 1,
            "clocks": "created_at updated_at",
            "empty": "parent_id",
        }

    folders = generated(folders)
    for index, name in enumerate(
        ("Inbox", "Sent", "Drafts", "Trash", "Spam", "Archive", "Templates")
    ):
        folder = folders.pop(name)
        check(
            folder,
            **fields(folder, index),
            role=name.lower(),
            subscribed=True,
            path="INBOX" if index == 0 else "INBOX/" + name,
        )
    assert not folders

    # Location and snooze are separate exclusive groups. Focus/Other
    # replaces Focused without moving Inbox or exporting a new IMAP label.
    definitions = [
        ("Inbox", "location", "inbox", "#7C8DB5"),
        ("Sent", "location", "send", "#5CB85C"),
        ("Drafts", "location", "edit", "#F0AD4E"),
        ("Trash", "location", "delete", "#D9534F"),
        ("Spam", "location", "warning", "#D9534F"),
        ("Starred", None, "star", "#F5A623"),
        ("Snoozed", "snooze", "clock", "#9B59B6"),
        ("Scheduled", "snooze", "calendar", "#3498DB"),
        ("Important", None, "priority", "#E74C3C"),
        ("Muted", None, "volume_off", "#888888"),
        ("Other", None, "inbox", "#888888"),
    ]
    tags = generated(tags)
    for index, (name, group, icon, color) in enumerate(definitions):
        tag = tags.pop(name)
        alias = "[Gmail]/" + name if name in {"Spam", "Trash", "Scheduled"} else None
        check(
            tag,
            **fields(tag, index),
            zero="jmap_state size_bytes total_count unread_count",
            tag_type="system",
            exclusive_group=group,
            icon=icon,
            color=color,
            is_default=name == "Inbox",
            imap_name=alias,
            imap_expose=name not in {"Muted", "Other", "Snoozed", "Important"},
        )
    assert not tags


def created(requested, tables, effects):
    additions = {}
    for key, delta in tables.items():
        assert not delta["removed"], f"existing row changed in {key}"
        additions[key] = delta["added"]

    def only(table):
        (row,) = additions.pop(table)
        return row

    email = requested.lower()
    local, domain = email.split("@")
    host = only("domains")
    tenant = positive(host["id"])
    check(
        host,
        id=tenant,
        name=domain,
        is_primary=True,
        is_local=True,
        dmarc_pct=100,
        dmarc_policy="none",
        mta_sts_policy="none",
        max_message_bytes=50 * 1024**2,
        sandbox_action="quarantine",
        sandbox_file_types="*",
        disabled="sandbox_enabled",
        clocks="created_at updated_at",
        empty="catch_all_mailbox_id dkim_key_expires_at dkim_private_key_enc dkim_selector dmarc_rua dmarc_ruf quota_bytes spf_record",
    )

    operator = only("users")
    user = positive(operator["id"])
    # Password verification already ran against the saved row in the fixture.
    if not operator.pop("password_hash"):
        raise AssertionError("administrator password hash missing")
    principal = {
        "email": email,
        "enabled": True,
        "display_name": "Administrator",
        "domain_id": tenant,
    }
    check(
        operator,
        **principal,
        id=user,
        username=local,
        sync_source="local",
        is_local_admin=True,
        address_policy_enabled=True,
        external_sender_warning=True,
        local_overrides={},
        clocks="created_at updated_at",
        zero="approval_delegation_revision factor_generation possession_password_failed_attempts possession_webauthn_failed_attempts totp_failed_attempts",
        disabled="is_admin mfa_exempt must_change_password push_mfa_enabled totp_enabled",
        empty="""ad_object_guid ad_sam_account ad_upn ad_usn_changed avatar_sha256 department_id first_name
          job_title krb5_principal last_login_at last_login_country last_login_ip last_name last_synced_at
          last_totp_used_at manager_id oidc_issuer oidc_provider oidc_subject phone possession_password_locked_until
          possession_webauthn_locked_until saml_idp_entity_id saml_name_id saml_session_index scim_external_id
          totp_backup_codes_enc totp_enabled_at totp_locked_until totp_secret_enc view_prefs webauthn_user_handle""",
    )
    grant = only("admin_role_assignments")
    check(
        grant,
        id=positive(grant["id"]),
        granted_by=user,
        user_id=user,
        role_group_id=effects.pop("super_admin_role"),
        clocks="granted_at",
        disabled="eligible",
        empty="activated_until domain_override expires_at scope_id scope_type",
    )
    check(
        only("user_lifecycle_authorities"),
        user_id=user,
        authority_kind="local",
        generation=1,
        clocks="established_at updated_at",
        empty="established_by link_id",
    )
    check(only("sender_control_state"), user_id=user, generation=1, clocks="updated_at")

    box = only("mailboxes")
    mailbox = positive(box["id"])
    check(
        box,
        **principal,
        id=mailbox,
        user_id=user,
        type="personal",
        is_primary=True,
        quota_bytes=50 * 1024**3,
        booking_window_days=365,
        delegated_sent_policy="both",
        message_copy_for_send_on_behalf_enabled=False,
        message_copy_for_sent_as_enabled=False,
        quarantine_self_service=True,
        receive_enabled=True,
        sending_quota_day=500,
        sending_quota_reset_at=effects.pop("quota_date"),
        spam_folder_enabled=True,
        spam_sensitivity="medium",
        clocks="created_at updated_at",
        disabled="auto_accept_meetings hidden_from_gal litigation_hold",
        zero="jmap_email_state jmap_mailbox_state jmap_mailwork_state jmap_reminder_state jmap_tag_state jmap_thread_state sending_sent_today used_bytes",
        empty="deleted_purge_days hold_reason hold_set_by hold_since max_meeting_hours resource_capacity resource_type spam_purge_days",
    )
    check(
        only("mailbox_address_claims"),
        mailbox_id=mailbox,
        address_kind="primary",
        claim_state="active",
        generation=1,
        normalized_address=email,
        clocks="claimed_at",
        empty="released_at",
    )
    check(
        only("mailbox_lifecycle"),
        mailbox_id=mailbox,
        access_state="active",
        binding_state="bound",
        bound_user_id=user,
        delivery_state="accepting",
        generation=1,
        policy_generation=1,
        was_primary=True,
        clocks="updated_at",
        empty="last_operation_id reason redirect_address retained_at retention_until updated_by",
    )
    mail_defaults(mailbox, additions.pop("folders"), additions.pop("tags"))
    assert not additions, f"unexpected inserts in {sorted(additions)}"
    return Report(out=f"First administrator created: {email} (user {user})\n")


def bootstrap(case, tables, effects):
    name = case["name"]
    if name in {"bootstrap-create", "bootstrap-smx"}:
        return created(flag(case["args"], "email"), tables, effects)
    assert not tables, f"partial bootstrap {sorted(tables)}"
    if name == "bootstrap-repeat":
        return failure("bootstrap refused: setup already completed")
    if name == "bootstrap-rollback":
        return failure(
            "bootstrap administrator: ERROR: ensure_admin: built-in Super Admin role is missing (SQLSTATE P0001)"
        )
    if name.startswith("bootstrap-invalid-"):
        errors = ("--email must be one valid mailbox address",) * 4 + (
            "--email must not use a reserved local-part (RFC 2142)",
            'unexpected argument "extra"',
            "choose only one of --password-file or --password-stdin",
            "flag provided but not defined: -unknown",
            "flag needs an argument: -email",
            "inspect password file: lstat /gofree-mctl3-missing-password: no such file or directory",
        )
        return failure(errors[int(name.removeprefix("bootstrap-invalid-"))])
    errors = (
        "must not be empty",
        "too short",
        "exceeds 72 UTF-8 bytes",
        "must contain an uppercase letter",
        "must contain a lowercase letter",
        "must contain a digit",
        "must contain a special character",
        "must not contain your email address",
        "must contain a special character",
    )
    index = (
        2
        if name == "bootstrap-utf8-limit"
        else int(name.removeprefix("bootstrap-password-"))
    )
    return failure("validation failed for password: password " + errors[index])
