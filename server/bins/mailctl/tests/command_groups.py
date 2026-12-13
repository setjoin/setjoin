"""Behavioral checks of admin commands, including local validation."""

from cli_contract import failed
from operator_help import missing, unknown, verify_flags


def verify_group(case, got):
    name = case["name"]
    args = case["args"]
    if name.startswith("b-flag-"):
        return verify_flags(case, got)
    if name.startswith("b-unknown-"):
        return unknown(*args, got)
    command = " ".join(
        args[:2] if name == "b-role-apply-requires-reason-before-file" else args
    )
    if (
        name.startswith("b-missing-")
        or name == "b-role-apply-requires-reason-before-file"
    ) and (error := missing(command)):
        return failed(got, error)
    if name in ("b-office-install", "b-office-recover"):
        op = args[1]
        return failed(
            got,
            f"managed Office {op} is retired under ARCH-042; configure an external provider with `mailctl office configure`, `qualify`, and `activate`",
        )
    import access
    import group_contract as group
    import identity
    import roles_office

    handlers = {
        "identity": identity.verify,
        "role": roles_office.role,
        "office": roles_office.office,
        "eap": access.eap,
        "ca": access.ca,
        "approval": access.approval,
        "feature": group.feature,
        "device": group.device,
        "policy": group.policy,
        "quarantine": group.quarantine,
        "audit": group.audit,
        "mailbox": group.mailbox,
    }
    group.Contract(case).verify(got, handlers[args[0]])
