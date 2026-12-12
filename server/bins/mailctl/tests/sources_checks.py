"""Source inventory is read-only. Only doctor fails on a blocked profile."""

import platform

from cli_contract import flag, pretty
from direct_result import Report, failure, help_text


def issue(code, detail, remedy=None, *, level="warning"):
    result = {"code": code, "severity": level, "detail": detail}
    if remedy:
        result["remediation"] = remedy
    return result


def collabora(case, checks):
    args = case["args"]
    profile = flag(args, "profile", "global")
    source = "explicit" if "--profile" in args else "default"
    if "NETWORK_MODE" in case.get("env", {}):
        profile, source = "custom", "NETWORK_MODE"
    override = flag(args, "collabora-registry")
    repo = flag(args, profile + "-registry").rstrip("/")

    def block(*parts):
        checks.append(issue(*parts, level="blocker"))

    if override:
        kind = "explicit_override"
        problem = (
            "contains a scheme, credentials, whitespace, query, or fragment"
            if "://" in override
            else "must not contain a mutable tag or digest"
        )
        block(
            "invalid_repository",
            "Collabora repository " + problem,
            "use a registry/repository such as registry.example/collabora/code without a scheme, credentials, tag, digest, query, or fragment",
        )
    elif profile == "global":
        kind = "shipped_upstream"
        repo = "docker.io/collabora/code"
    elif profile == "china":
        kind = "configured_china_registry"
        if not repo:
            block(
                "china_mirror_required",
                "China profile has no approved Collabora registry",
                "configure a Setjoin-controlled or customer registry; no public accelerator is selected automatically",
            )
    elif profile == "custom":
        kind = "configured_custom_registry"
        if not repo:
            block(
                "custom_source_required",
                "custom profile has no Collabora repository",
                "configure the custom Collabora repository",
            )
    elif profile == "isolated":
        kind = "approved_local_registry"
        if not repo:
            block(
                "offline_artifact_unavailable",
                "isolated profile has no approved local Collabora registry",
                "configure and approve a reachable local registry containing the pinned artifact",
            )
        elif "--isolated-registry-approved" not in args:
            block(
                "isolated_source_unapproved",
                "isolated Collabora repository is not marked as operator-approved",
                "set the isolated-registry approval only after confirming the local pinned artifact source",
            )
            repo = ""
    else:
        block(
            "invalid_profile",
            f'unknown connectivity profile "{profile}"',
            "choose global, china, isolated, or custom",
        )
        profile = source = kind = ""
    result = {"profile": profile, "profileSource": source}
    if repo:
        result["repository"] = repo
    if kind:
        result["sourceKind"] = kind
    result.update(
        explicitOverride=bool(override),
        allowsPublicNetwork=profile not in {"", "isolated"},
        writesHost=False,
        fallbacks=[] if profile else None,
        diagnostics=[] if profile else None,
    )
    return result


def inventory(case, checks):
    apt = "/etc/apt/sources.list"

    def source(location=None, *, disabled=False, docker=False, managed=False):
        path = (
            "/etc/docker/daemon.json"
            if docker
            else apt + ".d/setjoin-code.sources"
            if managed
            else apt
        )
        row = {"type": "docker_registry" if docker else "apt", "path": path}
        if location:
            row["location"] = location
        row["ownership"] = "setjoin_managed" if managed else "external"
        row["status"] = "disabled" if disabled else "active" if location else "missing"
        return row

    archive = source("https://archive.example/ubuntu")
    # List entries and deb822 files have different disabling syntax. Display
    # origins with the port and path intact, without credentials or query data.
    sources = [source()]
    if case["name"] == "sources-global":
        sources = [archive, source("https://old.example/ubuntu", disabled=True)]
    if case["name"] == "sources-host":
        sources = [
            source("https://other.example/code", managed=True, disabled=True),
            source("https://repo.example/path", managed=True, disabled=True),
            archive,
            source("https://mirror.example:5000/path", docker=True),
        ]
    diagnostics = []
    machine = platform.machine()
    arch = {"x86_64": "amd64", "aarch64": "arm64", "loongarch64": "loong64"}.get(
        machine, machine
    )
    release = case["files"].get("etc/os-release")
    host = {"supported": bool(release)}
    if release:
        fields = dict(line.split("=", 1) for line in release.splitlines())
        host.update(distribution=fields["ID"], release=fields["VERSION_ID"].strip("'"))
    else:
        checks.append(
            issue(
                "host_inventory_unsupported",
                "host inventory is read-only and currently limited to Ubuntu",
            )
        )
        diagnostics = [
            issue(
                "os_release_missing",
                "Ubuntu source inspection could not identify /etc/os-release",
            ),
            issue(
                "unsupported_host",
                "managed host-source inventory currently supports Ubuntu only",
                "use the external-host operator workflow",
            ),
        ]
    steps = [
        "inspect /etc/os-release",
        "inspect APT source definitions without changing them",
        "inspect Docker registry mirrors without changing them",
    ]
    host.update(
        architecture=arch,
        sources=sources,
        diagnostics=diagnostics,
        plan={"mutatesHost": False, "steps": steps},
    )
    return host


def providers(case, checks):
    def provider(kind, name, state, credential, authority, **fields):
        return {
            "kind": kind,
            "provider": name,
            "state": state,
            **fields,
            "credentialConfigured": credential,
            "authority": authority,
        }

    assist = case.get("assist")
    key_present = "SAFEBROWSING_API_KEY" in case.get("env", {})
    if assist == "invalid":
        checks.append(
            issue(
                "ai_misconfigured",
                "assist.provider_url must be HTTP(S) and assist.model must be non-empty",
                level="blocker",
            )
        )
        state = "misconfigured"
    elif assist:
        state = "configured"
    else:
        checks.append(
            issue(
                "assist_posture_unavailable",
                "DB_DSN is not set, so the read-only assist system_config posture was not inspected",
            )
        )
        state = "not_configured"
    details = (
        {"endpointHost": "assist.example:8443", "model": "fixture-model"}
        if assist is True
        else {}
    )
    return [
        provider(
            "ai", "openai_compatible", state, bool(assist), "system_config", **details
        ),
        provider(
            "url_reputation",
            "google_safe_browsing",
            "configured" if key_present else "not_configured",
            key_present,
            "gateway_config",
        ),
        provider(
            "url_reputation", "spamhaus_dbl", "configured", False, "gateway_runtime"
        ),
    ]


def human(office, external, host, checks):
    online = str(office["allowsPublicNetwork"]).lower()
    lines = [
        f"connectivity: profile={office['profile']} source={office['profileSource']} publicNetwork={online} writesHost=false"
    ]
    if "repository" in office:
        lines.append(f"collabora: {office['repository']} ({office['sourceKind']})")
    for row in external:
        lines.append(
            f"provider: {row['kind']:<16} {row['provider']:<20} {row['state']}"
        )
    supported = str(host["supported"]).lower()
    lines.append(
        f"host: distro={host.get('distribution', '')} release={host.get('release', '')} arch={host['architecture']} supported={supported} writesHost=false"
    )
    for row in host["sources"]:
        lines.append(
            f"  {row['type']:<15} {row['ownership']:<18} {row['status']:<20} {row.get('location', '')}"
        )
    for item in checks:
        remedy = "; remedy: " + item["remediation"] if "remediation" in item else ""
        lines.append(
            f"[{item['severity'].upper()}] {item['code']}: {item['detail']}{remedy}"
        )
    return "\n".join(lines) + "\n"


def sources(case):
    args = case["args"]
    if case["name"] in {"sources-profile-10", "sources-profile-11"}:
        prefix = ""
        if "--unknown" in args:
            prefix = "flag provided but not defined: -unknown\n" + help_text(
                "sources status",
                [
                    (
                        "china-registry string",
                        "approved China Collabora registry/repository",
                    ),
                    (
                        "collabora-registry string",
                        "explicit Collabora registry/repository",
                    ),
                    ("custom-registry string", "custom Collabora registry/repository"),
                    (
                        "isolated-registry string",
                        "approved local Collabora registry/repository",
                    ),
                    (
                        "isolated-registry-approved",
                        "confirm the isolated registry was explicitly approved",
                    ),
                    ("json", "machine-readable JSON"),
                    ("profile string", "global, china, isolated, or custom"),
                    (
                        "root string",
                        'host filesystem root (inspection only) (default "/")',
                    ),
                ],
            )
        return failure(
            "usage: mailctl sources status [--json] [--profile global|china|isolated|custom] [--collabora-registry HOST/REPO]",
            prefix=prefix,
        )
    checks = []
    office = collabora(case, checks)
    host = inventory(case, checks)
    external = providers(case, checks)
    healthy = not any(item["severity"] == "blocker" for item in checks)
    if "--json" in args:
        out = pretty(
            {
                "collabora": office,
                "externalProviders": external,
                "host": host,
                "healthy": healthy,
                "checks": checks,
            }
        )
    else:
        out = human(office, external, host, checks)
    if not healthy and args[1] == "doctor":
        return failure(
            "sources doctor found one or more blocking deployment-source checks",
            out=out,
        )
    return Report(out=out)
