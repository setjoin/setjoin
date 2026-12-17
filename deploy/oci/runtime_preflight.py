"""Fail-closed preflight verification for the Setjoin OCI resident runtime."""

import hashlib
import hmac
import json
import os
import re
import shutil
import stat
import subprocess
import sys
from pathlib import Path
from typing import Any

PINNED_PROFILE = "setjoin-runtime-v1-18d492ac58ac"
POLICY_SHA256 = "e0c4221ca91f5c6fe8a18340704e49e5e85ebb921153eca5546801ae1392a076"
COMPOSE_SHA256 = "014cee6cf90c6503c567517a59c3c3cb776d6fd7f5fa5402caecefbb505d2902"
POLICY_FILENAME = "setjoin-runtime.apparmor"
COMPOSE_FILENAME = "compose.yml"
HOST_UNITS = (
    "setjoind.service",
    "setjoind.socket",
    "setjoin-https.socket",
    "setjoin-imap.socket",
    "setjoin-imaps.socket",
    "setjoin-smtp.socket",
    "setjoin-smtps.socket",
    "setjoin-submission.socket",
    "setjoin-federation.socket",
)

_HEX64_RE = re.compile(r"^[0-9a-f]{64}$")
_PROFILE_RE = re.compile(r"^setjoin-runtime-v1-[0-9a-f]{12}$")
_CGROUP_NS_RE = re.compile(r"^cgroup:\[\d+\]$")
_MAX_BYTES = 1_048_576
_MIN_PATH = "/usr/sbin:/usr/bin:/sbin:/bin"
_DOCKER_HOST = "unix:///var/run/docker.sock"
_RUNTIME_TMPFS = frozenset({"/run", "/run/lock", "/tmp"})
_RUNTIME_MOUNTS = frozenset(
    {
        ("/opt/setjoin", "/opt/setjoin", True),
        ("/run/setjoin", "/run/setjoin", False),
        ("/etc/setjoin/oci/units", "/etc/systemd/system", True),
        ("/etc/setjoin/oci/projections", "/etc/setjoin", True),
        ("/var/lib/setjoin", "/var/lib/setjoin", True),
        ("/var/lib/setjoin/search", "/var/lib/setjoin/search", False),
    }
)
_SERVICE_IMAGES = {
    "runtime": ("ghcr.io/setjoin/runtime", "runtime"),
    "migrate": ("ghcr.io/setjoin/candidate", "candidate"),
    "backup": ("ghcr.io/setjoin/runtime", "runtime"),
    "legacy-backup": ("ghcr.io/setjoin/candidate", "candidate"),
}
_SERVICE_IMAGE_TEMPLATES = {
    "runtime": "ghcr.io/setjoin/runtime@sha256:${RUNTIME_SHA256:?verified runtime digest required}",
    "migrate": "ghcr.io/setjoin/candidate@sha256:${CANDIDATE_SHA256:?verified candidate digest required}",
    "backup": "ghcr.io/setjoin/runtime@sha256:${RUNTIME_SHA256:?verified runtime digest required}",
    "legacy-backup": "ghcr.io/setjoin/candidate@sha256:${CANDIDATE_SHA256:?verified candidate digest required}",
}
_MASKED_PATHS = frozenset(
    {
        "/proc/acpi",
        "/proc/asound",
        "/proc/interrupts",
        "/proc/kcore",
        "/proc/keys",
        "/proc/latency_stats",
        "/proc/sched_debug",
        "/proc/scsi",
        "/proc/timer_list",
        "/proc/timer_stats",
        "/sys/devices/virtual/powercap",
        "/sys/firmware",
    }
)
_READONLY_PATHS = frozenset(
    {
        "/proc/bus",
        "/proc/fs",
        "/proc/irq",
        "/proc/sys",
        "/proc/sysrq-trigger",
    }
)
_INSPECT_FMT = (
    '{"id":{{json .Id}},"image_id":{{json .Image}},"config_image":{{json .Config.Image}},'
    '"entrypoint":{{json .Config.Entrypoint}},"path":{{json .Path}},"args":{{json .Args}},'
    '"cmd":{{json (index .Config "Cmd")}},"env":{{json (index .Config "Env")}},'
    '"running":{{json .State.Running}},"status":{{json .State.Status}},'
    '"pid":{{json .State.Pid}},"started_at":{{json .State.StartedAt}},'
    '"apparmor":{{json .AppArmorProfile}},"privileged":{{json .HostConfig.Privileged}},'
    '"network_mode":{{json .HostConfig.NetworkMode}},"cgroupns_mode":{{json .HostConfig.CgroupnsMode}},'
    '"pid_mode":{{json .HostConfig.PidMode}},"ipc_mode":{{json .HostConfig.IpcMode}},'
    '"uts_mode":{{json .HostConfig.UTSMode}},"userns_mode":{{json .HostConfig.UsernsMode}},'
    '"cgroup_parent":{{json .HostConfig.CgroupParent}},"cap_add":{{json .HostConfig.CapAdd}},'
    '"cap_drop":{{json .HostConfig.CapDrop}},"security_opt":{{json .HostConfig.SecurityOpt}},'
    '"devices":{{json .HostConfig.Devices}},"device_cgroup_rules":{{json .HostConfig.DeviceCgroupRules}},'
    '"sysctls":{{json (index .HostConfig "Sysctls")}},"masked_paths":{{json .HostConfig.MaskedPaths}},'
    '"readonly_paths":{{json .HostConfig.ReadonlyPaths}},"tmpfs":{{json .HostConfig.Tmpfs}},'
    '"mounts":{{json .Mounts}}}'
)
_IMAGE_FMT = (
    '{"id":{{json .Id}},"repo_digests":{{json .RepoDigests}},'
    '"cmd":{{json (index .Config "Cmd")}},"env":{{json (index .Config "Env")}}}'
)
_STATE_FMT = (
    '{"id":{{json .Id}},"running":{{json .State.Running}},'
    '"pid":{{json .State.Pid}},"started_at":{{json .State.StartedAt}}}'
)


def _require(ok: bool, message: str) -> None:
    if not ok:
        raise RuntimeError(message)


def _hex64(value: Any, label: str) -> str:
    _require(
        isinstance(value, str) and bool(_HEX64_RE.fullmatch(value)),
        f"invalid {label} digest",
    )
    return value


def _image_id(value: Any) -> str:
    _require(
        isinstance(value, str)
        and value.startswith("sha256:")
        and bool(_HEX64_RE.fullmatch(value[7:])),
        "invalid runtime image identifier",
    )
    return value


def _abs_path(value: Any, label: str) -> str:
    _require(
        isinstance(value, str)
        and value.startswith("/")
        and not any(ord(c) < 32 or ord(c) == 127 for c in value)
        and ".." not in Path(value).parts,
        f"invalid {label} path",
    )
    return value


def _decode_utf8(data: bytes, label: str) -> str:
    try:
        return data.decode("utf-8")
    except UnicodeDecodeError:
        raise RuntimeError(f"invalid UTF-8 in {label}") from None


def _base_env(extra: dict[str, str] | None = None) -> dict[str, str]:
    env = {
        "PATH": _MIN_PATH,
        "LC_ALL": "C",
        "DOCKER_HOST": _DOCKER_HOST,
        "COMPOSE_DISABLE_ENV_FILE": "1",
    }
    if extra:
        env.update(extra)
    return env


def _read_file(path: Path, *, release: bool = False) -> bytes:
    flags = os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK
    try:
        with os.fdopen(os.open(path, flags), "rb") as fh:
            if release:
                st = os.fstat(fh.fileno())
                _require(
                    stat.S_ISREG(st.st_mode), f"expected regular file ({path.name})"
                )
                _require(
                    st.st_uid == 0 and (st.st_mode & 0o022) == 0,
                    f"release file must be root-controlled ({path.name})",
                )
            data = fh.read(_MAX_BYTES + 1)
    except OSError:
        raise RuntimeError(f"cannot read required file ({path.name})") from None
    _require(len(data) <= _MAX_BYTES, f"file exceeds size limit ({path.name})")
    return data


def _run(
    argv: list[str], env: dict[str, str], label: str, *, as_json: bool = False
) -> Any:
    try:
        res = subprocess.run(
            argv,
            stdin=subprocess.DEVNULL,
            stdout=subprocess.PIPE,
            stderr=subprocess.DEVNULL,
            text=True,
            check=False,
            shell=False,
            env=env,
            timeout=15,
        )
    except (OSError, UnicodeError, subprocess.TimeoutExpired):
        raise RuntimeError(f"{label} execution failed") from None
    _require(len(res.stdout) <= _MAX_BYTES, f"{label} output exceeds size limit")
    _require(res.returncode == 0, f"{label} failed")
    if not as_json:
        return res.stdout
    try:
        return json.loads(res.stdout)
    except json.JSONDecodeError:
        raise RuntimeError(f"{label} returned invalid JSON") from None


def validate_profile_name(profile: str = PINNED_PROFILE) -> str:
    _require(
        isinstance(profile, str)
        and bool(_PROFILE_RE.fullmatch(profile))
        and profile == PINNED_PROFILE,
        "invalid pinned AppArmor profile name",
    )
    return profile


def validate_policy_bytes(data: bytes) -> None:
    expected, prof = _hex64(POLICY_SHA256, "policy"), validate_profile_name()
    _require(
        isinstance(data, bytes) and 0 < len(data) <= _MAX_BYTES,
        "invalid AppArmor policy file",
    )
    text = _decode_utf8(data, "AppArmor policy")
    _require(
        hmac.compare_digest(hashlib.sha256(data).hexdigest(), expected),
        "AppArmor policy digest mismatch",
    )
    _require(
        bool(re.search(rf"(?m)^\s*profile\s+{re.escape(prof)}(?:\s|\{{)", text)),
        "AppArmor policy profile mismatch",
    )


def validate_loaded_profiles(profiles_text: str) -> None:
    prof = validate_profile_name()
    _require(isinstance(profiles_text, str), "invalid AppArmor profiles listing")
    lines = [ln.rstrip("\r\n") for ln in profiles_text.splitlines()]
    _require(
        f"{prof} (enforce)" in lines,
        "pinned AppArmor profile is not loaded in enforce mode",
    )
    _require(
        not any(
            ln.startswith(f"{prof} (") and ln != f"{prof} (enforce)" for ln in lines
        ),
        "AppArmor profile is not exclusively in enforce mode",
    )


def parse_mountinfo(text: str) -> list[dict[str, Any]]:
    _require(isinstance(text, str) and bool(text.strip()), "empty mountinfo")
    mounts: list[dict[str, Any]] = []
    for raw in text.splitlines():
        if not raw.strip():
            continue
        parts = raw.split(" ")
        sep = parts.index("-") if "-" in parts else -1
        _require(sep >= 6 and len(parts) >= sep + 4, "malformed mountinfo entry")
        mounts.append(
            {
                "root": parts[3],
                "target": parts[4],
                "opts": frozenset(parts[5].split(",")),
                "fstype": parts[sep + 1],
                "super_opts": frozenset(parts[sep + 3].split(",")),
            }
        )
    return mounts


def validate_host_cgroup2(mountinfo_text: str, *, controllers_present: bool) -> None:
    _require(controllers_present, "host cgroup2 controllers unavailable")
    cg = [m for m in parse_mountinfo(mountinfo_text) if m["target"] == "/sys/fs/cgroup"]
    _require(
        len(cg) == 1 and cg[0]["fstype"] == "cgroup2",
        "host /sys/fs/cgroup is not single cgroup2",
    )


def _parse_systemctl_show(output: str) -> list[dict[str, str]]:
    _require(isinstance(output, str), "invalid systemctl show output")
    blocks: list[dict[str, str]] = []
    for raw in re.split(r"\r?\n\r?\n", output.strip()):
        if not raw.strip():
            continue
        props: dict[str, str] = {}
        for ln in raw.splitlines():
            if not ln.strip():
                continue
            key, sep, val = ln.partition("=")
            _require(bool(sep) and bool(key), "malformed systemctl show output")
            props[key] = val
        blocks.append(props)
    return blocks


def validate_host_units(show_output: str) -> None:
    blocks = _parse_systemctl_show(show_output)
    seen: set[str] = set()
    for props in blocks:
        uid = props.get("Id", "")
        _require(
            bool(uid) and "LoadState" in props and "ActiveState" in props,
            "incomplete systemctl show output",
        )
        _require(
            props["LoadState"] in {"not-found", "loaded", "masked", "stub"},
            f"indeterminate host unit load state ({uid})",
        )
        _require(
            props["ActiveState"] == "inactive",
            f"host native systemd unit not inactive ({uid})",
        )
        seen.add(uid)
    _require(
        len(blocks) == len(HOST_UNITS) and seen == set(HOST_UNITS),
        "host systemd unit state check mismatch",
    )


def _check_compose_volumes(volumes: Any, name: str) -> set[tuple[str, str, bool]]:
    _require(isinstance(volumes, list), f"invalid volumes on {name}")
    seen: set[tuple[str, str, bool]] = set()
    for vol in volumes:
        _require(isinstance(vol, dict), f"invalid volume entry on {name}")
        _require(
            set(vol) <= {"type", "source", "target", "read_only", "bind"}
            and vol.get("type") == "bind",
            f"unsafe volume on {name}",
        )
        bind, src, dst, ro = (
            vol.get("bind"),
            vol.get("source"),
            vol.get("target"),
            vol.get("read_only", False),
        )
        _require(
            bind is None
            or (
                isinstance(bind, dict)
                and set(bind) <= {"create_host_path"}
                and isinstance(bind.get("create_host_path", True), bool)
            ),
            f"unsafe bind option on {name}",
        )
        _require(
            isinstance(src, str) and isinstance(dst, str) and isinstance(ro, bool),
            f"invalid bind mount on {name}",
        )
        _require(
            "docker.sock" not in src and "docker.sock" not in dst,
            f"docker socket mount forbidden on {name}",
        )
        _require(
            not src.startswith("/sys/fs/cgroup")
            and not dst.startswith("/sys/fs/cgroup"),
            f"cgroup bind mount forbidden on {name}",
        )
        seen.add((src, dst, ro))
    _require(len(seen) == len(volumes), f"duplicate volume mount on {name}")
    return seen


_RECOVERY_ENV = {
    "BACKUP_ACCESS_KEY_FILE": "/run/recovery/access",
    "BACKUP_SECRET_KEY_FILE": "/run/recovery/secret",
    "RECOVERY_SET_HMAC_KEY_FILE": "/run/recovery/hmac",
    "DB_ENCRYPTION_KEY_FILE": "/run/recovery/encryption",
}
_BACKUP_ENV = {**_RECOVERY_ENV, "SETJOIN_CONTROL_SOCKET": "/run/setjoin/control.sock"}
_RECOVERY_STORE_ENV = "/etc/setjoin/oci/recovery-store.env"
_LEGACY_BACKUP_ENV = "/etc/setjoin/oci/legacy-backup.env"
_BACKUP_SECRET_ENV = "/etc/setjoin/oci/backup/backup.env"
_BACKUP_ENV_FILES = (_RECOVERY_STORE_ENV, _BACKUP_SECRET_ENV)
_MAX_ENV_FILE_BYTES = 64 * 1024
_ENV_KEY_RE = re.compile(r"^[A-Z][A-Z0-9_]*$")
_UNSAFE_VAL_CHARS = frozenset({'"', "'", "$", "`", "\\"})
_RECOVERY_STORE_MODES = frozenset({0o644, 0o640, 0o600, 0o444, 0o440, 0o400})
_PRIVATE_ENV_MODES = frozenset({0o600})
_OPTIONAL_ENV_SPECS: dict[str, dict[str, Any]] = {
    _RECOVERY_STORE_ENV: {
        "label": "recovery-store.env",
        "allowed_keys": frozenset(
            {
                "BACKUP_ENDPOINT",
                "BACKUP_REGION",
                "BACKUP_BUCKET",
                "RECOVERY_PROTECTED_KEY_ID",
            }
        ),
        "allowed_modes": _RECOVERY_STORE_MODES,
        "require_root_gid": False,
    },
    _LEGACY_BACKUP_ENV: {
        "label": "legacy-backup.env",
        "allowed_keys": frozenset({"DB_BACKUP_DSN"}),
        "allowed_modes": _PRIVATE_ENV_MODES,
        "require_root_gid": True,
    },
    _BACKUP_SECRET_ENV: {
        "label": "backup/backup.env",
        "allowed_keys": frozenset(
            {
                "DB_BACKUP_DSN",
                "MAILCTL_SERVER",
                "MAILCTL_TOKEN",
                "MAILCTL_API_KEY",
            }
        ),
        "allowed_modes": _PRIVATE_ENV_MODES,
        "require_root_gid": True,
    },
}
_OPT_MOUNT = ("/opt/setjoin", "/opt/setjoin", True)
_ROOTS_MOUNT = (
    "/etc/setjoin/release-roots.json",
    "/etc/setjoin/release-roots.json",
    True,
)
_BACKUP_MOUNTS = frozenset(
    {
        _OPT_MOUNT,
        ("/run/setjoin", "/run/setjoin", False),
        ("/etc/setjoin/oci/backup/mailctl", "/var/lib/setjoin/.mailctl", True),
        ("/etc/setjoin/oci/backup/recovery", "/run/recovery", True),
        ("/etc/setjoin/oci/backup/proofs", "/run/proofs", True),
    }
)
_COMMON_SVC_KEYS = frozenset(
    {
        "image",
        "entrypoint",
        "network_mode",
        "networks",
        "security_opt",
        "cap_add",
        "cap_drop",
        "tmpfs",
        "volumes",
        "privileged",
        "cgroup",
        "ipc",
        "pid",
        "uts",
        "userns_mode",
        "cgroup_parent",
        "devices",
        "device_cgroup_rules",
        "sysctls",
    }
)
_RUNTIME_KEYS = _COMMON_SVC_KEYS | {"stop_signal", "stop_grace_period", "command"}
_ONESHOT_KEYS = _COMMON_SVC_KEYS | {
    "profiles",
    "user",
    "command",
    "restart",
    "stdin_open",
    "tty",
    "read_only",
    "env_file",
    "environment",
}
_ONESHOT_SPECS: dict[str, dict[str, Any]] = {
    "migrate": {
        "profile": "upgrade",
        "user": None,
        "entrypoint": ["/candidate/mailctl"],
        "command": ["schema", "apply", "--yes", "--handoff", "--package", "/candidate"],
        "stdin_open": True,
        "env_file": (_RECOVERY_STORE_ENV, _LEGACY_BACKUP_ENV),
        "environment": _RECOVERY_ENV,
        "mounts": frozenset(
            {
                _OPT_MOUNT,
                ("/var/lib/setjoin", "/var/lib/setjoin", False),
                _ROOTS_MOUNT,
                ("/etc/setjoin/oci/owner", "/etc/setjoin/db-credentials.d", True),
                ("/etc/setjoin/oci/recovery", "/run/recovery", True),
            }
        ),
    },
    "backup": {
        "profile": "backup",
        "user": "setjoin:setjoin",
        "entrypoint": ["/opt/setjoin/current/mailctl"],
        "command": None,
        "stdin_open": False,
        "env_file": _BACKUP_ENV_FILES,
        "environment": _BACKUP_ENV,
        "mounts": _BACKUP_MOUNTS,
    },
    "legacy-backup": {
        "profile": "legacy-backup",
        "user": "setjoin:setjoin",
        "entrypoint": ["/candidate/mailctl"],
        "command": None,
        "stdin_open": False,
        "env_file": _BACKUP_ENV_FILES,
        "environment": _BACKUP_ENV,
        "mounts": _BACKUP_MOUNTS | {_ROOTS_MOUNT},
    },
}


def _bind_service_image(name: str, raw_image: Any, digests: dict[str, str]) -> str:
    """Bind an exact literal Compose image template to its verified digest."""
    repo, dkey = _SERVICE_IMAGES[name]
    _require(
        raw_image == _SERVICE_IMAGE_TEMPLATES[name],
        f"image digest template mismatch on {name}",
    )
    return f"{repo}@sha256:{_hex64(digests[dkey], dkey)}"


def validate_compose_config(
    config: Any, runtime_digest: str, candidate_digest: str
) -> None:
    digests, prof = (
        {
            "runtime": _hex64(runtime_digest, "runtime"),
            "candidate": _hex64(candidate_digest, "candidate"),
        },
        validate_profile_name(),
    )
    _require(isinstance(config, dict), "compose config must be a JSON object")
    _require(
        set(config)
        <= {"name", "services", "networks", "volumes", "configs", "secrets"},
        "unexpected top-level compose section",
    )
    _require(
        not any(config.get(s) for s in ("volumes", "configs", "secrets")),
        "unexpected top-level compose resource",
    )
    nets, services = config.get("networks"), config.get("services")
    _require(
        not nets or (isinstance(nets, dict) and set(nets) <= {"default"}),
        "unexpected top-level compose networks",
    )
    _require(
        isinstance(services, dict) and set(services) == set(_SERVICE_IMAGES),
        "unexpected compose services",
    )
    for name, (repo, dkey) in _SERVICE_IMAGES.items():
        svc = services[name]
        _require(isinstance(svc, dict), f"invalid service object on {name}")
        bound_image = _bind_service_image(name, svc.get("image"), digests)
        _require(
            bound_image == f"{repo}@sha256:{digests[dkey]}",
            f"image digest mismatch on {name}",
        )
        _require(
            svc.get("privileged", False) is False
            and svc.get("network_mode") == "host"
            and not svc.get("networks"),
            f"unsafe privilege or network on {name}",
        )
        _require(
            not svc.get("devices")
            and not svc.get("device_cgroup_rules")
            and not svc.get("sysctls"),
            f"unsafe devices or sysctls on {name}",
        )
        _require(
            all(
                svc.get(k) in (None, "")
                for k in ("pid", "uts", "userns_mode", "cgroup_parent")
            ),
            f"unsafe namespace on {name}",
        )
        _require(
            svc.get("ipc") in (None, "", "private", "shareable", "none"),
            f"unsafe IPC namespace on {name}",
        )
        mounts, sec_opt, tmpfs = (
            _check_compose_volumes(svc.get("volumes"), name),
            svc.get("security_opt"),
            svc.get("tmpfs"),
        )
        if name == "runtime":
            _require(
                set(svc) <= _RUNTIME_KEYS and svc.get("command") is None,
                "unexpected runtime compose setting",
            )
            _require(
                svc.get("entrypoint") == ["/sbin/init"]
                and svc.get("cgroup") == "private",
                "runtime entrypoint or cgroup mismatch",
            )
            _require(
                (svc.get("cap_add") or []) == ["SYS_ADMIN"] and not svc.get("cap_drop"),
                "runtime capability mismatch",
            )
            _require(
                isinstance(sec_opt, list)
                and len(sec_opt) == 2
                and set(sec_opt) == {"writable-cgroups=true", f"apparmor={prof}"},
                "runtime security_opt mismatch",
            )
            _require(
                isinstance(tmpfs, list)
                and len(tmpfs) == len(_RUNTIME_TMPFS)
                and set(tmpfs) == _RUNTIME_TMPFS,
                "runtime tmpfs mismatch",
            )
            _require(
                svc.get("stop_signal") == "SIGRTMIN+3"
                and svc.get("stop_grace_period") in (60_000_000_000, "60s", "1m0s"),
                "runtime stop policy mismatch",
            )
            _require(mounts == _RUNTIME_MOUNTS, "runtime bind mounts mismatch")
        else:
            spec = _ONESHOT_SPECS[name]
            _require(
                set(svc) <= _ONESHOT_KEYS,
                f"unexpected one-shot compose setting on {name}",
            )
            _require(
                svc.get("read_only") is True
                and svc.get("tty", False) is False
                and svc.get("stdin_open", False) is spec["stdin_open"]
                and svc.get("restart") == "no",
                f"unsafe one-shot lifecycle on {name}",
            )
            _require(
                (svc.get("cap_drop") or []) == ["ALL"]
                and not svc.get("cap_add")
                and svc.get("cgroup") in (None, ""),
                f"unsafe one-shot isolation on {name}",
            )
            _require(
                sec_opt == ["no-new-privileges:true"]
                and svc.get("profiles") == [spec["profile"]],
                f"unsafe one-shot profile or privileges on {name}",
            )
            user_ok = (
                svc.get("user") in (None, "")
                if spec["user"] is None
                else svc.get("user") == spec["user"]
            )
            cmd_ok = (
                svc.get("command") is None
                if spec["command"] is None
                else svc.get("command") == spec["command"]
            )
            _require(
                user_ok and cmd_ok and svc.get("entrypoint") == spec["entrypoint"],
                f"unsafe one-shot identity or command on {name}",
            )
            # --no-env-resolution --no-interpolate emits ordered optional env_file
            # entries without ingesting host credentials into static environment.
            env_files = svc.get("env_file")
            _require(
                isinstance(env_files, list)
                and len(env_files) == len(spec["env_file"])
                and all(
                    isinstance(entry, dict)
                    and set(entry) == {"path", "required"}
                    and entry["path"] == exp_path
                    and entry["required"] is False
                    for entry, exp_path in zip(env_files, spec["env_file"], strict=True)
                ),
                f"unsafe one-shot env_file on {name}",
            )
            env_map = svc.get("environment")
            _require(
                isinstance(env_map, dict) and env_map == spec["environment"],
                f"unsafe one-shot environment on {name}",
            )
            _require(
                mounts == spec["mounts"] and tmpfs == ["/tmp"],
                f"unsafe one-shot mounts or tmpfs on {name}",
            )


def _has_forbidden_ctrl(
    text: str, *, allow_nl: bool = False, allow_tab: bool = False
) -> bool:
    for ch in text:
        code = ord(ch)
        if ch == "\n" and allow_nl:
            continue
        if ch == "\t" and allow_tab:
            continue
        if code < 32 or 0x7F <= code <= 0x9F or ch in ("\u2028", "\u2029"):
            return True
    return False


def _parse_optional_env_bytes(
    data: bytes,
    *,
    label: str,
    allowed_keys: frozenset[str],
    fixed_keys: frozenset[str],
) -> frozenset[str]:
    """Validate narrow KEY=VALUE env grammar without leaking keys or values."""
    _require(len(data) <= _MAX_ENV_FILE_BYTES, f"optional env file too large: {label}")
    text = _decode_utf8(data, f"optional env file {label}")
    _require(
        not _has_forbidden_ctrl(text, allow_nl=True, allow_tab=True),
        f"forbidden control character in optional env file {label}",
    )
    seen: set[str] = set()
    for line in text.split("\n"):
        stripped = line.strip(" \t")
        if not stripped or stripped.startswith("#"):
            continue
        _require(
            "\t" not in line,
            f"forbidden control character in optional env file {label}",
        )
        key, sep, raw_val = line.partition("=")
        _require(
            sep == "=" and bool(_ENV_KEY_RE.fullmatch(key)),
            f"invalid entry in optional env file {label}",
        )
        _require(key not in seen, f"duplicate key in optional env file {label}")
        _require(
            key not in fixed_keys,
            f"fixed environment collision in optional env file {label}",
        )
        _require(
            key in allowed_keys,
            f"unsupported key in optional env file {label}",
        )
        if raw_val and raw_val[0] in ('"', "'"):
            quote = raw_val[0]
            _require(
                len(raw_val) >= 2 and raw_val[-1] == quote,
                f"ambiguous quoting in optional env file {label}",
            )
            inner = raw_val[1:-1]
            _require(
                not any(ch in _UNSAFE_VAL_CHARS for ch in inner),
                f"ambiguous quoting or interpolation in optional env file {label}",
            )
        else:
            _require(
                not any(
                    ch in _UNSAFE_VAL_CHARS or ch == "#" or ch.isspace()
                    for ch in raw_val
                ),
                f"ambiguous value in optional env file {label}",
            )
        seen.add(key)
    return frozenset(seen)


def _read_optional_env_file(
    path: Path,
    *,
    label: str,
    allowed_modes: frozenset[int],
    require_root_gid: bool,
) -> bytes | None:
    """Read an optional env file with nofollow dir_fd traversal; None if absent."""
    raw_path = _abs_path(
        path.as_posix() if isinstance(path, Path) else path,
        f"optional env file {label}",
    )
    parts = [part for part in raw_path.split("/") if part]
    _require(
        bool(parts) and "//" not in raw_path and "." not in parts,
        f"invalid optional env file path {label}",
    )
    o_nofollow = getattr(os, "O_NOFOLLOW", None)
    o_directory = getattr(os, "O_DIRECTORY", None)
    _require(
        o_nofollow is not None and o_directory is not None,
        "safe nofollow open unavailable",
    )
    dir_flags = os.O_RDONLY | o_nofollow | o_directory | getattr(os, "O_CLOEXEC", 0)
    file_flags = (
        os.O_RDONLY
        | o_nofollow
        | getattr(os, "O_CLOEXEC", 0)
        | getattr(os, "O_NONBLOCK", 0)
    )
    cur_fd: int | None = None
    file_fd: int | None = None
    try:
        try:
            cur_fd = os.open("/", dir_flags)
            st = os.fstat(cur_fd)
        except OSError:
            raise RuntimeError(
                f"cannot inspect root directory for optional env file {label}"
            ) from None
        _require(
            stat.S_ISDIR(st.st_mode)
            and st.st_uid == 0
            and (stat.S_IMODE(st.st_mode) & 0o022) == 0,
            f"unsafe ancestor directory for optional env file {label}",
        )
        for part in parts[:-1]:
            try:
                lst = os.lstat(part, dir_fd=cur_fd)
            except FileNotFoundError:
                return None
            except OSError:
                raise RuntimeError(
                    f"unsafe ancestor directory for optional env file {label}"
                ) from None
            _require(
                stat.S_ISDIR(lst.st_mode),
                f"unsafe ancestor directory for optional env file {label}",
            )
            try:
                next_fd = os.open(part, dir_flags, dir_fd=cur_fd)
            except FileNotFoundError:
                return None
            except OSError:
                raise RuntimeError(
                    f"unsafe ancestor directory for optional env file {label}"
                ) from None
            old_fd, cur_fd = cur_fd, next_fd
            os.close(old_fd)
            try:
                st = os.fstat(cur_fd)
            except OSError:
                raise RuntimeError(
                    f"unsafe ancestor directory for optional env file {label}"
                ) from None
            _require(
                stat.S_ISDIR(st.st_mode)
                and st.st_ino == lst.st_ino
                and st.st_dev == lst.st_dev
                and st.st_uid == 0
                and (stat.S_IMODE(st.st_mode) & 0o022) == 0,
                f"unsafe ancestor directory for optional env file {label}",
            )
        leaf = parts[-1]
        try:
            lst = os.lstat(leaf, dir_fd=cur_fd)
        except FileNotFoundError:
            return None
        except OSError:
            raise RuntimeError(f"unsafe optional env file {label}") from None
        _require(
            stat.S_ISREG(lst.st_mode),
            f"optional env file must be a regular file: {label}",
        )
        try:
            file_fd = os.open(leaf, file_flags, dir_fd=cur_fd)
        except FileNotFoundError:
            return None
        except OSError:
            raise RuntimeError(f"unsafe optional env file {label}") from None
        try:
            st = os.fstat(file_fd)
        except OSError:
            raise RuntimeError(f"unsafe optional env file {label}") from None
        _require(
            stat.S_ISREG(st.st_mode)
            and st.st_ino == lst.st_ino
            and st.st_dev == lst.st_dev
            and st.st_nlink == 1
            and st.st_uid == 0
            and (not require_root_gid or st.st_gid == 0)
            and stat.S_IMODE(st.st_mode) in allowed_modes,
            f"unsafe ownership or permissions on optional env file {label}",
        )
        _require(
            0 <= st.st_size <= _MAX_ENV_FILE_BYTES,
            f"optional env file too large: {label}",
        )
        chunks: list[bytes] = []
        total = 0
        while True:
            try:
                chunk = os.read(file_fd, min(8192, _MAX_ENV_FILE_BYTES + 1 - total))
            except OSError:
                raise RuntimeError(f"cannot read optional env file {label}") from None
            if not chunk:
                break
            total += len(chunk)
            _require(
                total <= _MAX_ENV_FILE_BYTES,
                f"optional env file too large: {label}",
            )
            chunks.append(chunk)
        return b"".join(chunks)
    finally:
        if file_fd is not None:
            os.close(file_fd)
        if cur_fd is not None:
            os.close(cur_fd)


def validate_optional_env_files() -> None:
    """Validate provenance and keys of each existing optional Compose env file."""
    fixed_keys = frozenset(_BACKUP_ENV)
    for raw_path, spec in _OPTIONAL_ENV_SPECS.items():
        data = _read_optional_env_file(
            Path(raw_path),
            label=spec["label"],
            allowed_modes=spec["allowed_modes"],
            require_root_gid=spec["require_root_gid"],
        )
        if data is None:
            continue
        _parse_optional_env_bytes(
            data,
            label=spec["label"],
            allowed_keys=spec["allowed_keys"],
            fixed_keys=fixed_keys,
        )


def _started_at(value: Any) -> str:
    _require(
        isinstance(value, str)
        and bool(value.strip())
        and value != "0001-01-01T00:00:00Z",
        "invalid runtime start time",
    )
    return value


def _str_list(value: Any, label: str, *, allow_none: bool = False) -> list[str]:
    if value is None and allow_none:
        return []
    _require(
        isinstance(value, list) and all(isinstance(v, str) for v in value),
        f"invalid {label}",
    )
    return value


def _parse_env(value: Any, label: str) -> dict[str, str]:
    entries = _str_list(value, label, allow_none=True)
    parsed: dict[str, str] = {}
    for item in entries:
        key, sep, val = item.partition("=")
        _require(bool(sep) and bool(key), f"invalid {label}")
        _require(key not in parsed, f"duplicate {label} key")
        parsed[key] = val
    return parsed


def _parse_numeric_id(value: Any, label: str) -> int:
    _require(isinstance(value, str), f"invalid {label}")
    raw = value.strip()
    _require(raw.isascii() and raw.isdigit(), f"invalid {label}")
    num = int(raw)
    _require(num > 0, f"invalid {label}")
    return num


def _admitted(value: Any) -> tuple[str, int, str]:
    _require(
        isinstance(value, tuple) and len(value) == 3,
        "missing or invalid runtime binding",
    )
    cid, pid, started_at = value
    _require(
        isinstance(pid, int) and not isinstance(pid, bool) and pid > 0,
        "invalid runtime pid",
    )
    return _hex64(cid, "container"), pid, _started_at(started_at)


def validate_live_container(
    container: Any, image: Any, container_id: str, runtime_digest: str
) -> int:
    cid, rt_hex, prof = (
        _hex64(container_id, "container"),
        _hex64(runtime_digest, "runtime"),
        validate_profile_name(),
    )
    exp_ref = f"ghcr.io/setjoin/runtime@sha256:{rt_hex}"
    _require(
        isinstance(container, dict) and isinstance(image, dict),
        "invalid docker inspect payload",
    )
    _require(
        container.get("id") == cid
        and container.get("running") is True
        and container.get("status") == "running",
        "runtime container is not running",
    )
    _started_at(container.get("started_at"))
    _require(
        container.get("config_image") == exp_ref
        and container.get("entrypoint") == ["/sbin/init"],
        "runtime image or entrypoint mismatch",
    )
    _require(
        container.get("path") == "/sbin/init"
        and _str_list(container.get("args"), "runtime args", allow_none=True) == [],
        "runtime process path or args mismatch",
    )
    img_id, repo_digests = (
        _image_id(container.get("image_id")),
        image.get("repo_digests"),
    )
    _require(image.get("id") == img_id, "runtime image identity mismatch")
    _require(
        (isinstance(repo_digests, list) and exp_ref in repo_digests)
        or img_id == f"sha256:{rt_hex}",
        "runtime image digest not verified in local store",
    )
    _require(
        _str_list(container.get("cmd"), "runtime cmd", allow_none=True)
        == _str_list(image.get("cmd"), "image cmd", allow_none=True),
        "runtime command mismatch",
    )
    _require(
        _parse_env(container.get("env"), "runtime environment")
        == _parse_env(image.get("env"), "image environment"),
        "runtime environment mismatch",
    )
    _require(
        _MASKED_PATHS.issubset(
            _str_list(container.get("masked_paths"), "runtime masked paths")
        ),
        "runtime masked paths check failed",
    )
    _require(
        _READONLY_PATHS.issubset(
            _str_list(container.get("readonly_paths"), "runtime readonly paths")
        ),
        "runtime readonly paths check failed",
    )
    _require(
        container.get("apparmor") == prof and container.get("privileged") is False,
        "runtime AppArmor or privilege check failed",
    )
    _require(
        container.get("network_mode") == "host"
        and container.get("cgroupns_mode") == "private",
        "runtime network or cgroup namespace mismatch",
    )
    _require(
        all(
            container.get(k, "") == ""
            for k in ("pid_mode", "uts_mode", "userns_mode", "cgroup_parent")
        ),
        "unexpected runtime namespace or cgroup parent",
    )
    _require(
        container.get("ipc_mode", "") in ("", "private", "shareable", "none"),
        "unsafe runtime IPC namespace",
    )
    _require(
        container.get("cap_add") in (["SYS_ADMIN"], ["CAP_SYS_ADMIN"])
        and not container.get("cap_drop"),
        "runtime capability mismatch",
    )
    sec, tmpfs_map, mounts = (
        container.get("security_opt"),
        container.get("tmpfs") or {},
        container.get("mounts"),
    )
    _require(
        isinstance(sec, list)
        and len(sec) == 2
        and set(sec) == {"writable-cgroups=true", f"apparmor={prof}"},
        "runtime live security_opt mismatch",
    )
    _require(
        not container.get("devices")
        and not container.get("device_cgroup_rules")
        and not container.get("sysctls"),
        "unexpected runtime devices or sysctls",
    )
    _require(
        isinstance(tmpfs_map, dict)
        and all(v == "" for v in tmpfs_map.values())
        and isinstance(mounts, list),
        "invalid runtime mounts payload",
    )
    binds, tmpfs_targets = [], set(tmpfs_map)
    for m in mounts:
        _require(isinstance(m, dict), "invalid runtime mount entry")
        if m.get("Type") == "tmpfs":
            _require(
                isinstance(m.get("Destination"), str), "invalid runtime tmpfs mount"
            )
            tmpfs_targets.add(m["Destination"])
            continue
        src, dst, rw = m.get("Source"), m.get("Destination"), m.get("RW")
        _require(
            m.get("Type") == "bind"
            and isinstance(src, str)
            and isinstance(dst, str)
            and isinstance(rw, bool),
            "invalid runtime bind mount",
        )
        _require(
            m.get("Propagation", "") in ("", "rprivate", "private"),
            "unsafe mount propagation on runtime",
        )
        _require(
            "docker.sock" not in src
            and "docker.sock" not in dst
            and not src.startswith("/sys/fs/cgroup")
            and not dst.startswith("/sys/fs/cgroup"),
            "forbidden bind mount on runtime",
        )
        binds.append((src, dst, not rw))
    pid = container.get("pid")
    _require(
        len(binds) == len(_RUNTIME_MOUNTS) and set(binds) == _RUNTIME_MOUNTS,
        "live runtime bind mounts mismatch",
    )
    _require(tmpfs_targets == _RUNTIME_TMPFS, "live runtime tmpfs mounts mismatch")
    _require(
        isinstance(pid, int) and not isinstance(pid, bool) and pid > 1,
        "invalid runtime PID",
    )
    return pid


def validate_live_proc(
    pid: int,
    container_id: str,
    *,
    cmdline: bytes,
    status_text: str,
    exe_target: str,
    apparmor_current: str,
    host_cgroup_ns: str,
    container_cgroup_ns: str,
    proc_cgroup: str,
    mountinfo_text: str,
) -> None:
    cid, prof = _hex64(container_id, "container"), validate_profile_name()
    scope = f"/system.slice/docker-{cid}.scope"
    _require(
        isinstance(pid, int)
        and not isinstance(pid, bool)
        and pid > 1
        and isinstance(cmdline, bytes),
        "invalid container PID or cmdline",
    )
    argv0 = (
        _decode_utf8(cmdline.split(b"\x00", 1)[0], "container init cmdline")
        if cmdline
        else ""
    )
    _require(
        argv0 in {"/sbin/init", "/lib/systemd/systemd", "/usr/lib/systemd/systemd"},
        "container PID 1 is not init",
    )
    _require(
        exe_target
        in {"/usr/lib/systemd/systemd", "/lib/systemd/systemd", "/sbin/init"},
        "container PID 1 binary is not systemd",
    )
    nspids = next(
        (ln.split()[1:] for ln in status_text.splitlines() if ln.startswith("NSpid:")),
        [],
    )
    _require(
        len(nspids) >= 2 and nspids[0] == str(pid) and nspids[-1] == "1",
        "container process is not isolated PID 1",
    )
    _require(
        apparmor_current.strip() == f"{prof} (enforce)",
        "container PID 1 AppArmor confinement mismatch",
    )
    _require(
        bool(_CGROUP_NS_RE.fullmatch(host_cgroup_ns))
        and bool(_CGROUP_NS_RE.fullmatch(container_cgroup_ns))
        and host_cgroup_ns != container_cgroup_ns,
        "container does not have private cgroup namespace",
    )
    cg_lines = [ln.strip() for ln in proc_cgroup.splitlines() if ln.strip()]
    _require(
        cg_lines == [f"0::{scope}/init.scope"],
        "container PID 1 cgroup outside delegated init.scope",
    )
    cg_mounts = [
        m
        for m in parse_mountinfo(mountinfo_text)
        if m["fstype"] in {"cgroup", "cgroup2"} or m["target"] == "/sys/fs/cgroup"
    ]
    _require(len(cg_mounts) == 1, "expected exactly one cgroup mount in container")
    cg_m = cg_mounts[0]
    _require(
        cg_m["target"] == "/sys/fs/cgroup"
        and cg_m["fstype"] == "cgroup2"
        and cg_m["root"] == scope,
        "container /sys/fs/cgroup mount not confined to delegated subtree",
    )
    _require(
        "rw" in cg_m["opts"]
        and "ro" not in cg_m["opts"]
        and "rw" in cg_m["super_opts"]
        and "ro" not in cg_m["super_opts"],
        "container cgroup2 mount is not read-write",
    )


def _running_runtime_id(docker: str, compose_file: str, env: dict[str, str]) -> str:
    out = _run(
        [
            docker,
            "compose",
            "-f",
            compose_file,
            "ps",
            "--status",
            "running",
            "--no-trunc",
            "-q",
            "runtime",
        ],
        env,
        "docker compose ps",
    )
    ids = [ln.strip() for ln in out.splitlines() if ln.strip()]
    _require(len(ids) == 1, "expected exactly one running runtime container")
    return _hex64(ids[0], "container")


def validate_projection_access(projections: Path) -> tuple[int, int]:
    """PID 1 reads the private env. The unprivileged service needs search access for stat."""
    try:
        directory = projections.lstat()
        auth = (projections / "setjoind-auth.env").lstat()
        key = (projections / "backup-signing-key").lstat()
    except OSError:
        raise RuntimeError("required runtime projection missing") from None
    _require(
        stat.S_ISDIR(directory.st_mode)
        and directory.st_uid == 0
        and directory.st_gid != 0
        and stat.S_IMODE(directory.st_mode) in (0o710, 0o750),
        "runtime projections need root ownership and service-group traversal",
    )
    _require(
        stat.S_ISREG(auth.st_mode)
        and auth.st_uid == 0
        and auth.st_nlink == 1
        and stat.S_IMODE(auth.st_mode) == 0o600
        and auth.st_size > 0,
        "setjoind-auth.env must be a private non-empty root file",
    )
    _require(
        stat.S_ISREG(key.st_mode)
        and key.st_nlink == 1
        and key.st_uid != 0
        and key.st_gid == directory.st_gid
        and stat.S_IMODE(key.st_mode) == 0o600,
        "backup signing key must be private and use the runtime service identity",
    )
    return key.st_uid, key.st_gid


def _runtime_service_ids(
    docker_path: str,
    env: dict[str, str],
    *,
    image_ref: str | None = None,
    cid: str | None = None,
) -> tuple[int, int]:
    if cid is not None:
        base = [docker_path, "exec", "--user", "setjoin", cid, "/usr/bin/id"]
        uid_label, gid_label = "docker exec runtime uid", "docker exec runtime gid"
    else:
        _require(image_ref is not None, "missing runtime image reference")
        base = [
            docker_path,
            "run",
            "--rm",
            "--pull",
            "never",
            "--network",
            "none",
            "--read-only",
            "--pids-limit",
            "8",
            "--cap-drop",
            "ALL",
            "--security-opt",
            "no-new-privileges:true",
            "--user",
            "setjoin",
            "--entrypoint",
            "/usr/bin/id",
            image_ref,
        ]
        uid_label, gid_label = "docker run runtime uid", "docker run runtime gid"
    rt_uid = _parse_numeric_id(_run([*base, "-u"], env, uid_label), "runtime uid")
    rt_gid = _parse_numeric_id(_run([*base, "-g"], env, gid_label), "runtime gid")
    return rt_uid, rt_gid


def recheck(
    docker: str,
    compose_file: str,
    runtime_digest: str,
    candidate_digest: str,
    admitted: tuple[str, int, str],
) -> None:
    _require(sys.platform == "linux", "preflight requires a local Linux host")
    docker_path, compose_path = (
        _abs_path(docker, "docker"),
        _abs_path(compose_file, "compose"),
    )
    rt_hex, cand_hex = (
        _hex64(runtime_digest, "runtime"),
        _hex64(candidate_digest, "candidate"),
    )
    cid, pid, started_at = _admitted(admitted)
    _require(
        os.path.isfile(docker_path) and os.access(docker_path, os.X_OK),
        "docker executable unavailable",
    )
    base_env = _base_env()
    compose_env = _base_env({"RUNTIME_SHA256": rt_hex, "CANDIDATE_SHA256": cand_hex})
    _require(
        _running_runtime_id(docker_path, compose_path, compose_env) == cid,
        "runtime container changed during preflight",
    )
    end_state = _run(
        [docker_path, "inspect", "--format", _STATE_FMT, cid],
        base_env,
        "docker inspect state",
        as_json=True,
    )
    _require(
        isinstance(end_state, dict)
        and end_state.get("id") == cid
        and end_state.get("running") is True
        and end_state.get("pid") == pid
        and end_state.get("started_at") == started_at,
        "runtime container restarted during preflight",
    )


def verify(
    docker: str,
    compose_file: str,
    runtime_digest: str,
    candidate_digest: str,
    *,
    live: bool = True,
) -> tuple[str, int, str] | None:
    _require(
        sys.platform == "linux" and isinstance(live, bool),
        "preflight requires a local Linux host",
    )
    docker_path, compose_path = (
        _abs_path(docker, "docker"),
        _abs_path(compose_file, "compose"),
    )
    rt_hex, cand_hex = (
        _hex64(runtime_digest, "runtime"),
        _hex64(candidate_digest, "candidate"),
    )
    validate_profile_name()
    exp_compose = _hex64(COMPOSE_SHA256, "compose")
    proj_uid, proj_gid = validate_projection_access(
        Path("/etc/setjoin/oci/projections")
    )
    _require(
        os.path.isfile(docker_path) and os.access(docker_path, os.X_OK),
        "docker executable unavailable",
    )
    validate_policy_bytes(
        _read_file(Path(__file__).parent / POLICY_FILENAME, release=True)
    )
    validate_loaded_profiles(
        _decode_utf8(
            _read_file(Path("/sys/kernel/security/apparmor/profiles")),
            "AppArmor profiles",
        )
    )
    validate_host_cgroup2(
        _decode_utf8(_read_file(Path("/proc/self/mountinfo")), "host mountinfo"),
        controllers_present=os.path.isfile("/sys/fs/cgroup/cgroup.controllers"),
    )
    sctl = shutil.which("systemctl", path=_MIN_PATH)
    _require(
        os.path.isdir("/run/systemd/system") and bool(sctl),
        "host systemd or systemctl unavailable",
    )
    base_env = _base_env()
    validate_host_units(
        _run(
            [
                sctl,
                "show",
                "--no-pager",
                "--property=Id,LoadState,ActiveState",
                "--",
                *HOST_UNITS,
            ],
            base_env,
            "systemctl show",
        )
    )
    compose_bytes = _read_file(Path(compose_path), release=True)
    _require(
        hmac.compare_digest(hashlib.sha256(compose_bytes).hexdigest(), exp_compose),
        "compose file digest mismatch",
    )
    compose_env = _base_env({"RUNTIME_SHA256": rt_hex, "CANDIDATE_SHA256": cand_hex})
    cfg = _run(
        [
            docker_path,
            "compose",
            "-f",
            compose_path,
            "--profile",
            "*",
            "config",
            "--no-env-resolution",
            "--no-interpolate",
            "--format",
            "json",
        ],
        base_env,
        "docker compose config",
        as_json=True,
    )
    validate_compose_config(cfg, rt_hex, cand_hex)
    validate_optional_env_files()
    rt_ref = f"ghcr.io/setjoin/runtime@sha256:{rt_hex}"
    if not live:
        _require(
            _runtime_service_ids(docker_path, base_env, image_ref=rt_ref)
            == (proj_uid, proj_gid),
            "runtime projection ownership does not match runtime service identity",
        )
        return None
    cid = _running_runtime_id(docker_path, compose_path, compose_env)
    ctr = _run(
        [docker_path, "inspect", "--format", _INSPECT_FMT, cid],
        base_env,
        "docker inspect",
        as_json=True,
    )
    img = _run(
        [
            docker_path,
            "image",
            "inspect",
            "--format",
            _IMAGE_FMT,
            f"ghcr.io/setjoin/runtime@sha256:{rt_hex}",
        ],
        base_env,
        "docker image inspect",
        as_json=True,
    )
    pid = validate_live_container(ctr, img, cid, rt_hex)
    started_at = _started_at(ctr.get("started_at"))
    scope_blocks = _parse_systemctl_show(
        _run(
            [
                sctl,
                "show",
                "--no-pager",
                "--property=Id,ActiveState,Delegate",
                "--",
                f"docker-{cid}.scope",
            ],
            base_env,
            "systemctl show scope",
        )
    )
    _require(
        len(scope_blocks) == 1
        and scope_blocks[0].get("Id") == f"docker-{cid}.scope"
        and scope_blocks[0].get("ActiveState") == "active"
        and scope_blocks[0].get("Delegate") == "yes",
        "host docker scope delegation check failed",
    )
    proc = Path(f"/proc/{pid}")
    try:
        aa_cur = _read_file(proc / "attr" / "apparmor" / "current")
    except RuntimeError:
        aa_cur = _read_file(proc / "attr" / "current")
    try:
        exe_t, h_ns, c_ns = (
            os.readlink(proc / "exe"),
            os.readlink("/proc/self/ns/cgroup"),
            os.readlink(proc / "ns" / "cgroup"),
        )
    except OSError:
        raise RuntimeError("cannot read container proc namespaces") from None
    validate_live_proc(
        pid,
        cid,
        cmdline=_read_file(proc / "cmdline"),
        status_text=_decode_utf8(_read_file(proc / "status"), "proc status"),
        exe_target=exe_t,
        apparmor_current=_decode_utf8(aa_cur, "proc apparmor"),
        host_cgroup_ns=h_ns,
        container_cgroup_ns=c_ns,
        proc_cgroup=_decode_utf8(_read_file(proc / "cgroup"), "proc cgroup"),
        mountinfo_text=_decode_utf8(_read_file(proc / "mountinfo"), "proc mountinfo"),
    )
    _require(
        _runtime_service_ids(docker_path, base_env, cid=cid) == (proj_uid, proj_gid),
        "runtime projection ownership does not match runtime service identity",
    )
    admitted = (cid, pid, started_at)
    recheck(docker_path, compose_path, rt_hex, cand_hex, admitted)
    return admitted


def main(argv: list[str] | None = None) -> int:
    args = sys.argv[1:] if argv is None else argv
    if args not in ([], ["--before-start"]):
        print("preflight failed: unsupported arguments", file=sys.stderr)
        return 2
    compose_path = os.path.abspath(str(Path(__file__).parent / COMPOSE_FILENAME))
    try:
        verify(
            "/usr/bin/docker",
            compose_path,
            os.environ.get("RUNTIME_SHA256", ""),
            os.environ.get("CANDIDATE_SHA256", ""),
            live=not args,
        )
    except RuntimeError as exc:
        print(f"preflight failed: {exc}", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
