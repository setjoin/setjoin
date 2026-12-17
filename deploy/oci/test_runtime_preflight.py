"""Regression tests for deploy/oci/runtime_preflight.py."""

import copy
import functools
import hashlib
import importlib.util
import io
import json
import os
import subprocess
import sys
import unittest
from contextlib import ExitStack, redirect_stderr
from pathlib import Path
from unittest import mock

_MOD_PATH = Path(__file__).resolve().with_name("runtime_preflight.py")
_SPEC = importlib.util.spec_from_file_location("runtime_preflight", _MOD_PATH)
assert _SPEC is not None and _SPEC.loader is not None
mod = importlib.util.module_from_spec(_SPEC)
sys.modules["runtime_preflight"] = mod
_SPEC.loader.exec_module(mod)

RT_HEX = "a" * 64
CAND_HEX = "b" * 64
CID = "c" * 64
IMG_ID = "sha256:" + ("1" * 64)
PID = 4242
STARTED_AT = "2026-12-17T17:20:00.123456789Z"
BASE_ENV = (
    "PATH=/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin",
    "container=docker",
)
SCOPE = f"/system.slice/docker-{CID}.scope"
EXPECTED_UNITS = (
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
HOST_MOUNTINFO = (
    "29 1 0:26 / /sys/fs/cgroup rw,nosuid,nodev,noexec - cgroup2 cgroup2 rw\n"
)
CTR_MOUNTINFO = (
    f"30 20 0:27 {SCOPE} /sys/fs/cgroup rw,nosuid,nodev,noexec - cgroup2 cgroup2 rw\n"
)


def _host_units_show(
    overrides: dict[str, tuple[str, str]] | None = None,
    *,
    drop: str | None = None,
    extra: tuple[str, str, str] | None = None,
) -> str:
    ov = overrides or {}
    blocks = []
    for unit in mod.HOST_UNITS:
        if unit == drop:
            continue
        load, active = ov.get(unit, ("loaded", "inactive"))
        blocks.append(f"Id={unit}\nLoadState={load}\nActiveState={active}")
    if extra:
        blocks.append(f"Id={extra[0]}\nLoadState={extra[1]}\nActiveState={extra[2]}")
    return "\n\n".join(blocks) + "\n"


@functools.lru_cache(maxsize=1)
def _render_compose() -> dict:
    env = {
        "PATH": os.environ.get("PATH", mod._MIN_PATH),
        "COMPOSE_DISABLE_ENV_FILE": "1",
        "RUNTIME_SHA256": RT_HEX,
        "CANDIDATE_SHA256": CAND_HEX,
    }
    result = subprocess.run(
        [
            "docker",
            "compose",
            "-f",
            "compose.yml",
            "--profile",
            "*",
            "config",
            "--no-env-resolution",
            "--format",
            "json",
        ],
        cwd=_MOD_PATH.parent,
        env=env,
        stdin=subprocess.DEVNULL,
        stdout=subprocess.PIPE,
        stderr=subprocess.DEVNULL,
        text=True,
        check=True,
        timeout=25,
    )
    return json.loads(result.stdout)


def _compose_fixture(prof: str) -> dict:
    cfg = copy.deepcopy(_render_compose())
    if prof != mod.PINNED_PROFILE:
        sec = cfg["services"]["runtime"]["security_opt"]
        cfg["services"]["runtime"]["security_opt"] = [
            f"apparmor={prof}" if s.startswith("apparmor=") else s for s in sec
        ]
    return cfg


def _live_container_fixture(prof: str) -> tuple[dict, dict]:
    exp_ref = f"ghcr.io/setjoin/runtime@sha256:{RT_HEX}"
    mounts = [
        {
            "Type": "bind",
            "Source": s,
            "Destination": d,
            "RW": not ro,
            "Propagation": "rprivate",
        }
        for s, d, ro in sorted(mod._RUNTIME_MOUNTS)
    ]
    ctr = {
        "id": CID,
        "image_id": IMG_ID,
        "config_image": exp_ref,
        "entrypoint": ["/sbin/init"],
        "path": "/sbin/init",
        "args": [],
        "cmd": None,
        "env": list(BASE_ENV),
        "running": True,
        "status": "running",
        "pid": PID,
        "started_at": STARTED_AT,
        "apparmor": prof,
        "privileged": False,
        "network_mode": "host",
        "cgroupns_mode": "private",
        "pid_mode": "",
        "ipc_mode": "private",
        "uts_mode": "",
        "userns_mode": "",
        "cgroup_parent": "",
        "cap_add": ["SYS_ADMIN"],
        "cap_drop": [],
        "security_opt": ["writable-cgroups=true", f"apparmor={prof}"],
        "devices": [],
        "device_cgroup_rules": [],
        "sysctls": {},
        "masked_paths": sorted(mod._MASKED_PATHS),
        "readonly_paths": sorted(mod._READONLY_PATHS),
        "tmpfs": {t: "" for t in mod._RUNTIME_TMPFS},
        "mounts": mounts,
    }
    return ctr, {
        "id": IMG_ID,
        "repo_digests": [exp_ref],
        "cmd": None,
        "env": list(BASE_ENV),
    }


def _live_proc_kwargs(prof: str) -> dict:
    return {
        "cmdline": b"/sbin/init\x00",
        "status_text": f"Name:\tsystemd\nNSpid:\t{PID}\t1\n",
        "exe_target": "/usr/lib/systemd/systemd",
        "apparmor_current": f"{prof} (enforce)\n",
        "host_cgroup_ns": "cgroup:[4026531835]",
        "container_cgroup_ns": "cgroup:[4026532200]",
        "proc_cgroup": f"0::{SCOPE}/init.scope\n",
        "mountinfo_text": CTR_MOUNTINFO,
    }


class RuntimePreflightTest(unittest.TestCase):
    def test_pinned_constants(self) -> None:
        self.assertRegex(mod.PINNED_PROFILE, r"^setjoin-runtime-v1-[0-9a-f]{12}$")
        self.assertRegex(mod.POLICY_SHA256, r"^[0-9a-f]{64}$")
        self.assertRegex(mod.COMPOSE_SHA256, r"^[0-9a-f]{64}$")
        self.assertEqual(mod.COMPOSE_FILENAME, "compose.yml")
        self.assertEqual(len(mod.HOST_UNITS), len(EXPECTED_UNITS))
        self.assertEqual(set(mod.HOST_UNITS), set(EXPECTED_UNITS))

    def test_shipped_profile_and_compose_are_bound(self) -> None:
        directory = _MOD_PATH.parent
        policy = (directory / mod.POLICY_FILENAME).read_bytes()
        compose = (directory / mod.COMPOSE_FILENAME).read_bytes()
        mod.validate_policy_bytes(policy)
        self.assertIn(b"deny @{SJ_PROC}/kcore rwklx,", policy)
        self.assertIn(b"deny @{SJ_SYS}/kernel/security/** rwklx,", policy)
        self.assertIn(
            b"@{SJ_PROC} = @{PROC} /run/systemd/namespace-?????? /run/systemd/mount-rootfs/proc",
            policy,
        )
        name = mod.PINNED_PROFILE.encode()
        neutral = policy.replace(name, b"__NAME__")
        revision = hashlib.sha256(neutral).hexdigest()[:12]
        self.assertEqual(mod.PINNED_PROFILE, f"setjoin-runtime-v1-{revision}")
        self.assertEqual(hashlib.sha256(compose).hexdigest(), mod.COMPOSE_SHA256)
        self.assertEqual(compose.count(b"apparmor=" + name + b"\n"), 1)
        self.assertEqual(compose.count(b"writable-cgroups=true"), 1)
        self.assertNotIn(b"unconfined", compose)
        self.assertNotIn(b"/var/run/docker.sock", compose)
        self.assertNotIn(b"/sys/fs/cgroup:", compose)
        self.assertNotIn(b"privileged:", compose)
        for rule in policy.decode().splitlines():
            if rule.strip().startswith("mount "):
                with self.subTest(rule=rule):
                    self.assertIn("options=(", rule)
                    self.assertIn(" -> /", rule)
                    self.assertNotIn("**", rule)
        self.assertNotIn(b"\n  mount,", policy)

    def test_profile_policy_and_loaded_profiles(self) -> None:
        prof = mod.PINNED_PROFILE
        stale = "setjoin-runtime-v1-" + (
            "0" * 12 if not prof.endswith("0" * 12) else "f" * 12
        )
        self.assertEqual(mod.validate_profile_name(prof), prof)
        for bad in ("setjoin-runtime", stale, f"{prof}-extra"):
            with self.assertRaises(RuntimeError):
                mod.validate_profile_name(bad)
        policy = f"profile {prof} flags=(attach_disconnected) {{}}\n".encode()
        wrong_policy = f"profile {stale} {{}}\n".encode()
        with mock.patch.object(
            mod, "POLICY_SHA256", hashlib.sha256(policy).hexdigest()
        ):
            mod.validate_policy_bytes(policy)
            with self.assertRaises(RuntimeError):
                mod.validate_policy_bytes(policy + b" ")
        with (
            mock.patch.object(
                mod, "POLICY_SHA256", hashlib.sha256(wrong_policy).hexdigest()
            ),
            self.assertRaises(RuntimeError),
        ):
            mod.validate_policy_bytes(wrong_policy)
        mod.validate_loaded_profiles(f"{prof} (enforce)\n")
        for bad_list in (
            "other (enforce)\n",
            f"{prof} (complain)\n",
            f"{prof} (enforce)\n{prof} (complain)\n",
            f"{stale} (enforce)\n",
        ):
            with self.assertRaises(RuntimeError):
                mod.validate_loaded_profiles(bad_list)

    def test_host_cgroup2_and_units(self) -> None:
        mod.validate_host_cgroup2(HOST_MOUNTINFO, controllers_present=True)
        with self.assertRaises(RuntimeError):
            mod.validate_host_cgroup2(HOST_MOUNTINFO, controllers_present=False)
        with self.assertRaises(RuntimeError):
            mod.validate_host_cgroup2(
                HOST_MOUNTINFO.replace("cgroup2", "cgroup"), controllers_present=True
            )
        mod.validate_host_units(_host_units_show())
        bad_cases = (
            _host_units_show({"setjoind.service": ("loaded", "active")}),
            _host_units_show({"setjoin-smtp.socket": ("loaded", "active")}),
            _host_units_show({"setjoind.socket": ("error", "inactive")}),
            _host_units_show(drop="setjoind.service"),
            _host_units_show(extra=("setjoind-extra.socket", "loaded", "inactive")),
        )
        for output in bad_cases:
            with self.assertRaises(RuntimeError):
                mod.validate_host_units(output)

    def test_compose_config_positive_and_mutations(self) -> None:
        base = _compose_fixture(mod.PINNED_PROFILE)
        self.assertEqual(
            set(base["services"]),
            {"runtime", "migrate", "backup", "legacy-backup"},
        )
        for svc_name, (repo, dkey) in mod._SERVICE_IMAGES.items():
            hx = RT_HEX if dkey == "runtime" else CAND_HEX
            self.assertEqual(
                base["services"][svc_name]["image"],
                f"{repo}@sha256:{hx}",
            )
        mod.validate_compose_config(base, RT_HEX, CAND_HEX)
        mutators = (
            (
                "bad_runtime_img",
                lambda c: c["services"]["runtime"].update(
                    image=f"ghcr.io/setjoin/runtime@sha256:{CAND_HEX}"
                ),
            ),
            (
                "bad_migrate_img",
                lambda c: c["services"]["migrate"].update(
                    image=f"ghcr.io/setjoin/runtime@sha256:{RT_HEX}"
                ),
            ),
            ("privileged", lambda c: c["services"]["runtime"].update(privileged=True)),
            (
                "extra_cap",
                lambda c: c["services"]["runtime"]["cap_add"].append("NET_ADMIN"),
            ),
            (
                "cred_mount",
                lambda c: c["services"]["runtime"]["volumes"].append(
                    {
                        "type": "bind",
                        "source": "/etc/shadow",
                        "target": "/etc/shadow",
                        "read_only": True,
                    }
                ),
            ),
            (
                "docker_sock",
                lambda c: c["services"]["migrate"]["volumes"].append(
                    {
                        "type": "bind",
                        "source": "/var/run/docker.sock",
                        "target": "/var/run/docker.sock",
                        "read_only": False,
                    }
                ),
            ),
            (
                "cgroup_bind",
                lambda c: c["services"]["runtime"]["volumes"].append(
                    {
                        "type": "bind",
                        "source": "/sys/fs/cgroup",
                        "target": "/sys/fs/cgroup",
                        "read_only": False,
                    }
                ),
            ),
            ("runtime_cmd", lambda c: c["services"]["runtime"].update(command=["sh"])),
            ("top_secrets", lambda c: c.update(secrets={"cred": {}})),
            ("oneshot_rw", lambda c: c["services"]["migrate"].update(read_only=False)),
            ("oneshot_caps", lambda c: c["services"]["backup"].update(cap_drop=[])),
            ("oneshot_nnp", lambda c: c["services"]["migrate"].update(security_opt=[])),
            (
                "oneshot_restart",
                lambda c: c["services"]["legacy-backup"].update(restart="always"),
            ),
            (
                "wrong_backup_user",
                lambda c: c["services"]["backup"].update(user="root"),
            ),
            (
                "wrong_profile",
                lambda c: c["services"]["backup"].update(profiles=["upgrade"]),
            ),
            (
                "owner_mount_in_backup",
                lambda c: c["services"]["backup"]["volumes"].append(
                    {
                        "type": "bind",
                        "source": "/etc/setjoin/oci/owner",
                        "target": "/etc/setjoin/db-credentials.d",
                        "read_only": True,
                    }
                ),
            ),
            (
                "legacy_env_in_backup",
                lambda c: (
                    c["services"]["backup"]
                    .setdefault("env_file", [])
                    .append(
                        {
                            "path": "/etc/setjoin/oci/legacy-backup.env",
                            "required": False,
                        }
                    )
                ),
            ),
            (
                "db_owner_dsn_in_backup",
                lambda c: c["services"]["backup"]["environment"].update(
                    DB_OWNER_DSN="postgres://x"
                ),
            ),
            (
                "env_in_runtime",
                lambda c: c["services"]["runtime"].update(
                    environment={"DB_OWNER_DSN": "postgres://x"}
                ),
            ),
            (
                "legacy_env_in_runtime",
                lambda c: c["services"]["runtime"].update(
                    env_file=[
                        {
                            "path": "/etc/setjoin/oci/legacy-backup.env",
                            "required": False,
                        }
                    ]
                ),
            ),
            (
                "proofs_rw_privilege",
                lambda c: [
                    v.update(read_only=False)
                    for v in c["services"]["backup"]["volumes"]
                    if v["target"] == "/run/proofs"
                ],
            ),
            (
                "bad_migrate_cmd",
                lambda c: c["services"]["migrate"].update(command=["sh", "-c", "id"]),
            ),
            (
                "injected_backup_cmd",
                lambda c: c["services"]["backup"].update(command=["schema", "apply"]),
            ),
        )
        for name, mutate in mutators:
            with self.subTest(name=name), self.assertRaises(RuntimeError):
                cfg = copy.deepcopy(base)
                mutate(cfg)
                mod.validate_compose_config(cfg, RT_HEX, CAND_HEX)

    def test_private_runtime_projections(self):
        directory = {"st_mode": 0o040710, "st_uid": 0, "st_gid": 997}
        auth = {
            "st_mode": 0o100600,
            "st_uid": 0,
            "st_gid": 0,
            "st_size": 100,
            "st_nlink": 1,
        }
        signing = {"st_mode": 0o100600, "st_uid": 997, "st_gid": 997, "st_nlink": 1}
        fixtures = [directory, auth, signing]

        def check(rows):
            with mock.patch.object(
                Path, "lstat", side_effect=[mock.Mock(**r) for r in rows]
            ):
                return mod.validate_projection_access(Path("/not-read"))

        self.assertEqual(check(fixtures), (997, 997))
        for index, change in (
            (0, {"st_gid": 0}),
            (0, {"st_mode": 0o040700}),
            (0, {"st_mode": 0o040777}),
            (1, {"st_mode": 0o100640}),
            (1, {"st_size": 0}),
            (1, {"st_uid": 997}),
            (2, {"st_gid": 991}),
            (2, {"st_mode": 0o120600}),
            (2, {"st_nlink": 2}),
        ):
            rows = copy.deepcopy(fixtures)
            rows[index].update(change)
            with (
                self.subTest(index=index, change=change),
                self.assertRaises(RuntimeError),
            ):
                check(rows)

    def test_live_container_positive_and_mutations(self) -> None:
        base_ctr, base_img = _live_container_fixture(mod.PINNED_PROFILE)
        self.assertEqual(
            mod.validate_live_container(base_ctr, base_img, CID, RT_HEX), PID
        )
        engine = {**base_ctr, "cap_add": ["CAP_SYS_ADMIN"], "sysctls": None}
        self.assertEqual(
            mod.validate_live_container(engine, base_img, CID, RT_HEX), PID
        )
        with self.assertRaises(RuntimeError):
            mod.validate_live_container(
                {**engine, "sysctls": {"unsafe": "1"}}, base_img, CID, RT_HEX
            )
        mutators = (
            (
                "sub_digest",
                lambda c, i: i.update(
                    repo_digests=[f"ghcr.io/setjoin/runtime@sha256:{CAND_HEX}"]
                ),
            ),
            ("privileged", lambda c, i: c.update(privileged=True)),
            ("host_cgroupns", lambda c, i: c.update(cgroupns_mode="host")),
            ("bad_apparmor", lambda c, i: c.update(apparmor="unconfined")),
            ("extra_cap", lambda c, i: c["cap_add"].append("NET_ADMIN")),
            (
                "extra_sock",
                lambda c, i: c["mounts"].append(
                    {
                        "Type": "bind",
                        "Source": "/var/run/docker.sock",
                        "Destination": "/var/run/docker.sock",
                        "RW": False,
                        "Propagation": "rprivate",
                    }
                ),
            ),
            (
                "ro_made_rw",
                lambda c, i: next(
                    m for m in c["mounts"] if m["Destination"] == "/opt/setjoin"
                ).update(RW=True),
            ),
            ("shared_prop", lambda c, i: c["mounts"][0].update(Propagation="rshared")),
            ("bad_pid", lambda c, i: c.update(pid=1)),
            ("empty_started_at", lambda c, i: c.update(started_at="")),
            ("bad_path", lambda c, i: c.update(path="/bin/sh")),
            ("extra_args", lambda c, i: c.update(args=["--unit=emergency.target"])),
            ("cmd_override", lambda c, i: c.update(cmd=["/bin/sh"])),
            ("extra_env", lambda c, i: c["env"].append("SECRET_LEAK=top-secret-env")),
            ("dup_env", lambda c, i: c["env"].append("container=docker")),
            ("changed_env", lambda c, i: c["env"].__setitem__(1, "container=override")),
            ("priv_env", lambda c, i: c["env"].append("LD_PRELOAD=/tmp/evil.so")),
            ("missing_masked", lambda c, i: c["masked_paths"].remove("/proc/kcore")),
            (
                "missing_readonly",
                lambda c, i: c["readonly_paths"].remove("/proc/sysrq-trigger"),
            ),
        )
        for name, mutate in mutators:
            with self.subTest(name=name), self.assertRaises(RuntimeError) as ctx:
                ctr, img = copy.deepcopy(base_ctr), copy.deepcopy(base_img)
                mutate(ctr, img)
                mod.validate_live_container(ctr, img, CID, RT_HEX)
            msg = str(ctx.exception)
            self.assertNotIn("top-secret-env", msg)
            self.assertNotIn("/tmp/evil.so", msg)
            self.assertNotIn("LD_PRELOAD", msg)

    def test_live_proc_positive_and_mutations(self) -> None:
        base = _live_proc_kwargs(mod.PINNED_PROFILE)
        mod.validate_live_proc(PID, CID, **base)
        cases = (
            ("shared_ns", {"container_cgroup_ns": base["host_cgroup_ns"]}),
            (
                "ro_cgroup",
                {"mountinfo_text": CTR_MOUNTINFO.replace("rw,nosuid", "ro,nosuid")},
            ),
            ("wrong_root", {"mountinfo_text": CTR_MOUNTINFO.replace(SCOPE, "/")}),
            ("not_pid1", {"status_text": f"NSpid:\t{PID}\t99\n"}),
            ("wrong_exe", {"exe_target": "/bin/sh"}),
            ("complain_aa", {"apparmor_current": f"{mod.PINNED_PROFILE} (complain)\n"}),
            (
                "wrong_scope",
                {"proc_cgroup": "0::/system.slice/other.scope/init.scope\n"},
            ),
        )
        for name, patch in cases:
            with self.subTest(name=name), self.assertRaises(RuntimeError):
                mod.validate_live_proc(PID, CID, **{**base, **patch})

    def _run_verify(
        self,
        *,
        live: bool,
        end_cid: str = CID,
        end_pid: int = PID,
        end_started_at: str = STARTED_AT,
        delegate: str = "yes",
        proj_ids: tuple[int, int] = (997, 997),
        probe_ids: tuple[str, str] = ("997\n", "997\n"),
    ) -> list[str]:
        prof = mod.PINNED_PROFILE
        policy = f"profile {prof} {{}}\n".encode()
        compose_raw = b"services: {}\n"
        ctr, img = _live_container_fixture(prof)
        calls: list[str] = []
        argvs: dict[str, list[str]] = {}
        ps_calls = 0
        files = {
            "/sys/kernel/security/apparmor/profiles": f"{prof} (enforce)\n".encode(),
            "/proc/self/mountinfo": HOST_MOUNTINFO.encode(),
            "/etc/setjoin/oci/compose.yml": compose_raw,
            f"/proc/{PID}/attr/apparmor/current": f"{prof} (enforce)\n".encode(),
            f"/proc/{PID}/cmdline": b"/sbin/init\x00",
            f"/proc/{PID}/status": f"NSpid:\t{PID}\t1\n".encode(),
            f"/proc/{PID}/cgroup": f"0::{SCOPE}/init.scope\n".encode(),
            f"/proc/{PID}/mountinfo": CTR_MOUNTINFO.encode(),
        }
        links = {
            f"/proc/{PID}/exe": "/usr/lib/systemd/systemd",
            "/proc/self/ns/cgroup": "cgroup:[4026531835]",
            f"/proc/{PID}/ns/cgroup": "cgroup:[4026532200]",
        }

        def fake_read(path: Path, *, release: bool = False) -> bytes:
            p = Path(path).as_posix()
            return policy if p.endswith(f"/{mod.POLICY_FILENAME}") else files[p]

        def fake_run(
            argv: list[str], env: dict[str, str], label: str, *, as_json: bool = False
        ):
            nonlocal ps_calls
            self.assertEqual(env.get("COMPOSE_DISABLE_ENV_FILE"), "1")
            calls.append(label)
            argvs[label] = list(argv)
            if label == "docker compose ps":
                ps_calls += 1
                return f"{CID if ps_calls == 1 else end_cid}\n"
            return {
                "systemctl show": _host_units_show(),
                "docker compose config": _compose_fixture(prof),
                "docker run runtime uid": probe_ids[0],
                "docker run runtime gid": probe_ids[1],
                "docker inspect": ctr,
                "docker image inspect": img,
                "systemctl show scope": f"Id=docker-{CID}.scope\nActiveState=active\nDelegate={delegate}\n",
                "docker exec runtime uid": probe_ids[0],
                "docker exec runtime gid": probe_ids[1],
                "docker inspect state": {
                    "id": CID,
                    "running": True,
                    "pid": end_pid,
                    "started_at": end_started_at,
                },
            }[label]

        with ExitStack() as st:
            st.enter_context(mock.patch.object(mod.sys, "platform", "linux"))
            st.enter_context(
                mock.patch.object(
                    mod, "validate_projection_access", return_value=proj_ids
                )
            )
            st.enter_context(
                mock.patch.object(
                    mod, "POLICY_SHA256", hashlib.sha256(policy).hexdigest()
                )
            )
            st.enter_context(
                mock.patch.object(
                    mod, "COMPOSE_SHA256", hashlib.sha256(compose_raw).hexdigest()
                )
            )
            st.enter_context(
                mock.patch.object(mod.os.path, "isfile", return_value=True)
            )
            st.enter_context(mock.patch.object(mod.os, "access", return_value=True))
            st.enter_context(mock.patch.object(mod.os.path, "isdir", return_value=True))
            st.enter_context(
                mock.patch.object(
                    mod.shutil, "which", return_value="/usr/bin/systemctl"
                )
            )
            st.enter_context(
                mock.patch.object(
                    mod.os, "readlink", side_effect=lambda p: links[Path(p).as_posix()]
                )
            )
            st.enter_context(
                mock.patch.object(mod, "_read_file", side_effect=fake_read)
            )
            st.enter_context(mock.patch.object(mod, "_run", side_effect=fake_run))
            self._last_admitted = mod.verify(
                "/usr/bin/docker",
                "/etc/setjoin/oci/compose.yml",
                RT_HEX,
                CAND_HEX,
                live=live,
            )
        self._last_argvs = argvs
        return calls

    def test_verify_before_start_live_and_stale_pid(self) -> None:
        pre_calls = self._run_verify(live=False)
        self.assertIsNone(self._last_admitted)
        self.assertEqual(
            pre_calls,
            [
                "systemctl show",
                "docker compose config",
                "docker run runtime uid",
                "docker run runtime gid",
            ],
        )
        self.assertEqual(
            self._last_argvs["docker run runtime uid"],
            [
                "/usr/bin/docker",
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
                f"ghcr.io/setjoin/runtime@sha256:{RT_HEX}",
                "-u",
            ],
        )
        self.assertEqual(self._last_argvs["docker run runtime gid"][-1], "-g")
        live_calls = self._run_verify(live=True)
        self.assertEqual(self._last_admitted, (CID, PID, STARTED_AT))
        self.assertIn("docker exec runtime uid", live_calls)
        self.assertIn("docker exec runtime gid", live_calls)
        self.assertEqual(
            self._last_argvs["docker exec runtime uid"],
            ["/usr/bin/docker", "exec", "--user", "setjoin", CID, "/usr/bin/id", "-u"],
        )
        self.assertEqual(
            self._last_argvs["docker exec runtime gid"],
            ["/usr/bin/docker", "exec", "--user", "setjoin", CID, "/usr/bin/id", "-g"],
        )
        self.assertIn("docker inspect state", live_calls)
        with self.assertRaisesRegex(RuntimeError, "scope delegation"):
            self._run_verify(live=True, delegate="no")
        with self.assertRaisesRegex(RuntimeError, "service identity"):
            self._run_verify(live=False, proj_ids=(998, 998))
        with self.assertRaisesRegex(RuntimeError, "service identity"):
            self._run_verify(live=True, proj_ids=(998, 998))
        with self.assertRaisesRegex(RuntimeError, "changed"):
            self._run_verify(live=True, end_cid="d" * 64)
        with self.assertRaisesRegex(RuntimeError, "restarted") as ctx:
            self._run_verify(live=True, end_pid=PID + 1)
        self.assertNotIn(RT_HEX, str(ctx.exception))
        self.assertNotIn(CAND_HEX, str(ctx.exception))
        with self.assertRaisesRegex(RuntimeError, "restarted"):
            self._run_verify(live=True, end_started_at="2026-12-17T17:21:00.000000000Z")
        with (
            mock.patch.object(mod.sys, "platform", "linux"),
            mock.patch.object(
                mod, "validate_projection_access", side_effect=RuntimeError("bad proj")
            ),
            mock.patch.object(mod, "_run") as run_mock,
        ):
            with self.assertRaisesRegex(RuntimeError, "bad proj"):
                mod.verify(
                    "/usr/bin/docker",
                    "/etc/setjoin/oci/compose.yml",
                    RT_HEX,
                    CAND_HEX,
                    live=False,
                )
            run_mock.assert_not_called()

    def test_recheck_binding(self) -> None:
        def call_recheck(
            admitted,
            *,
            ps_cid: str = CID,
            state_pid: int = PID,
            state_started_at: str = STARTED_AT,
        ) -> list[list[str]]:
            seen: list[list[str]] = []

            def fake_run(
                argv: list[str],
                env: dict[str, str],
                label: str,
                *,
                as_json: bool = False,
            ):
                seen.append(list(argv))
                if label == "docker compose ps":
                    return f"{ps_cid}\n"
                return {
                    "id": CID,
                    "running": True,
                    "pid": state_pid,
                    "started_at": state_started_at,
                }

            with (
                mock.patch.object(mod.sys, "platform", "linux"),
                mock.patch.object(mod.os.path, "isfile", return_value=True),
                mock.patch.object(mod.os, "access", return_value=True),
                mock.patch.object(mod, "_run", side_effect=fake_run),
            ):
                mod.recheck(
                    "/usr/bin/docker",
                    "/etc/setjoin/oci/compose.yml",
                    RT_HEX,
                    CAND_HEX,
                    admitted,
                )
            return seen

        argvs = call_recheck((CID, PID, STARTED_AT))
        self.assertEqual(argvs[1][-1], CID)
        for kwargs in (
            {"admitted": None},
            {"admitted": (CID, PID, STARTED_AT), "ps_cid": "d" * 64},
            {"admitted": (CID, PID, STARTED_AT), "state_pid": PID + 1},
            {
                "admitted": (CID, PID, STARTED_AT),
                "state_started_at": "2026-12-17T17:21:00.000000000Z",
            },
        ):
            with self.subTest(kwargs=kwargs), self.assertRaises(RuntimeError):
                call_recheck(**kwargs)

    def test_main_cli_restrictions_and_sanitized_errors(self) -> None:
        buf = io.StringIO()
        with mock.patch.object(mod, "verify") as vmock, redirect_stderr(buf):
            self.assertEqual(mod.main(["--skip-live"]), 2)
        vmock.assert_not_called()
        buf = io.StringIO()
        with (
            mock.patch.dict(
                os.environ,
                {"RUNTIME_SHA256": RT_HEX, "SECRET_TOKEN": "top-secret-value"},
                clear=True,
            ),
            mock.patch.object(
                mod, "verify", side_effect=RuntimeError("compose file digest mismatch")
            ),
            redirect_stderr(buf),
        ):
            self.assertEqual(mod.main(["--before-start"]), 1)
        err = buf.getvalue()
        self.assertIn("preflight failed: compose file digest mismatch", err)
        self.assertNotIn("top-secret-value", err)
        self.assertNotIn(RT_HEX, err)


if __name__ == "__main__":
    unittest.main()
