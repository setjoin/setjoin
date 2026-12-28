#!/usr/bin/env python3
"""Enforce ARCH-049's native ERP and suite naming rules (#1969, ERP-35).

Scan the checkout offline, including untracked files. Exit 0 for a clean scan,
1 for policy violations and 2 for incomplete scans or invalid invocation.
Run with --self-test to check isolated fixtures instead of the checkout.
"""

import json
import re
import stat
import sys
import tempfile
from pathlib import Path

GUARD = "scripts/guards/check-erp-zero-lgpl.py"
SKIP = {
    ".git",
    ".svelte-kit",
    ".venv",
    "__pycache__",
    "build",
    "dist",
    "node_modules",
    "target",
}
SOURCE = frozenset(
    ".cjs .js .jsx .mjs .mts .pg .ps1 .py .rs .sh .sql .svelte .ts .tsx".split()
)
DATA = frozenset(
    ".csv .dockerfile .json .json5 .lock .toml .tsv .txt .xml .yaml .yml".split()
)
DOCS = {".md", ".mdx"}
SCANNED = SOURCE | DATA | DOCS
SPECIAL = ("license", "copying", "dockerfile", "pipfile", "requirements")
ERP = re.compile(r"(?:^|[/_.-])erp(?:[/_.-]|$)", re.I)
NAME = re.compile(r"(?<![a-zA-Z0-9])(?:Calendar|Chat)Set(?![a-z])")
LGPL = re.compile(r"(?<![a-z])lgpl|gnu\s+(?:lesser|library)\s+general\s+public", re.I)
ODOO = re.compile(r"(?<![a-z0-9])(?:odoo(?:rpc|js|lib)?|openerp)(?![a-z])", re.I)
ADDON = re.compile(
    r"__manifest__\.py|__openerp__\.py|ir\.model\.access\.csv|(?<![a-z0-9])l10n_\w+",
    re.I,
)
ADDON_MARKERS = ("l10n_", "__manifest__", "__openerp__", "ir.model.access")

# Source may mention offline comparisons and display clean-room assurances.
# Look for licensing declarations and runtime uses there, including JS imports.
LICENSE = re.compile(
    r"gnu\s+(?:lesser|library)\s+general\s+public|"
    r"(?:licen[cs]e|spdx|//|#|/\*|--)[^\n]*?\blgpl|^\s*\*?\s*lgpl\b",
    re.I | re.M,
)
RUNTIME = re.compile(
    r"\bfrom\s+(?:odoo|openerp)[.\w]*\s+import\b"
    r"|\b(?:from|import|require)\s*\(?\s*['\"](?:@|[\w./-]+/)?(?:odoo|openerp)"
    r"|\b(?:import|use|extern\s+crate|pip3?\s+install)\s+(?:odoo|openerp)"
    r"|(?:github\.com/|docker\.io/|@)(?:odoo|openerp)/"
    r"|(?:odoo|openerp)(?:::|-bin\b|\.(?:addons|models|api|com|define|tools)\b)"
    r"|<\s*(?:odoo|openerp)\b",
    re.I,
)


def inspect_file(path: Path, relative: str) -> list[str]:
    """Report locations only, keeping file contents out of diagnostics."""
    text = path.read_text(encoding="utf-8")
    if "\0" in text:
        raise ValueError("binary input")
    # Avoid expensive regular expressions on unrelated files in the checkout.
    rules: dict[str, re.Pattern[str]] = {}
    if "Set" in text:
        rules["forbidden-name"] = NAME
    suffix = path.suffix.lower()
    if suffix not in DOCS or path.name.lower().startswith(SPECIAL):
        lower = text.lower()
        if any(key in lower for key in ADDON_MARKERS):
            rules["odoo-addon"] = ADDON
        if "lgpl" in lower or "gnu" in lower:
            # Shared policy tests contain sample SPDX identifiers outside ERP.
            versioned = ERP.search(relative) and re.search(r"\blgpl[- ]?v?\d", lower)
            rules["lgpl"] = LGPL if suffix not in SOURCE or versioned else LICENSE
        if "odoo" in lower or "openerp" in lower:
            rules["odoo-dependency"] = RUNTIME if suffix in SOURCE else ODOO
    findings: list[str] = []
    for rule, pattern in rules.items():
        for match in pattern.finditer(text):
            line = text.count("\n", 0, match.start()) + 1
            column = match.start() - text.rfind("\n", 0, match.start())
            findings.append(f"{relative}:{line}:{column}:{rule}")
    return findings


def verify(root: Path) -> tuple[int, list[str]]:
    """Check ERP assets and shared source and dependency files without Git."""
    findings: list[str] = []
    pending = [root]
    scanned = 0
    relative = "."
    try:
        while pending:
            directory = pending.pop()
            relative = directory.relative_to(root).as_posix()
            for path in sorted(directory.iterdir()):
                relative = path.relative_to(root).as_posix()
                if relative == GUARD or path.name in SKIP:
                    continue
                mode = path.lstat().st_mode
                if stat.S_ISDIR(mode):
                    pending.append(path)
                    continue
                suffix = path.suffix.lower()
                special = path.name.lower().startswith(SPECIAL)
                if NAME.search(relative):
                    findings.append(f"{relative}:forbidden-name")
                if ADDON.search(relative) or ODOO.search(relative):
                    findings.append(f"{relative}:odoo-asset")
                if LGPL.search(relative):
                    findings.append(f"{relative}:lgpl")
                if stat.S_ISLNK(mode) and suffix in DOCS and not special:
                    continue
                if not stat.S_ISREG(mode):
                    return 2, [f"{relative}:non-regular input"]
                if not (ERP.search(relative) or suffix in SCANNED or special):
                    continue
                findings.extend(inspect_file(path, relative))
                if suffix not in DOCS or special:
                    scanned += 1
    except (OSError, ValueError):
        return 2, [f"{relative}:unreadable or invalid input"]
    if not scanned:
        return 2, ["no input files"]
    return (1 if findings else 0), sorted(findings)


def self_test() -> tuple[int, list[str]]:
    """Check each rejection independently, including the expected diagnostic."""
    cases = [
        ("erp/apps.ts", "export const apps = ['Calendar', 'Chat', 'MailSet']", ""),
        ("erp/oracle.ts", "const source = 'odoo-20.0-offline'", ""),
        ("erp/settings.ts", "const calendarSettings = {}", ""),
        ("server/Cargo.toml", 'license = "MIT OR Apache-2.0"', ""),
        ("erp/copy.ts", "const note = 'No LGPL code or assets from Odoo'", ""),
        ("erp/app.svelte", "<p>Calendar" + "Set</p>", "forbidden-name"),
        ("sql/reducers/erp_chat.sql", "SELECT 'Chat" + "Set'", "forbidden-name"),
        ("server/Cargo.toml", 'odoo-api = "1"', "odoo-dependency"),
        ("webmail/package.json", '{"dependencies":{"odoo":"1"}}', "odoo-dependency"),
        ("requirements.txt", "OdooRPC==0.10", "odoo-dependency"),
        ("erp/main.py", "from odoo import models", "odoo-dependency"),
        ("erp/app.ts", "import { App } from '@odoo/owl'", "odoo-dependency"),
        ("erp/core.rs", "// SPDX-License-Identifier: LGPL-3.0-only", "lgpl"),
        ("erp/module.py", "metadata = {'terms': 'LGPL-3'}", "lgpl"),
        ("erp/COPYING", "GNU LESSER GENERAL PUBLIC LICENSE", "lgpl"),
        ("webmail/package-lock.json", '{"license":"LGPL-2.1-or-later"}', "lgpl"),
        ("erp/l10n_cn/accounts.csv", "id,name", "odoo-asset"),
        ("erp/accounts.csv", "id,name\nl10n_us.cash,Cash", "odoo-addon"),
        ("erp/data.xml", "<odoo><data/></odoo>", "odoo-dependency"),
        ("erp/addons/demo/__manifest__.py", "{}", "odoo-asset"),
    ]
    failures: list[str] = []
    with tempfile.TemporaryDirectory() as temporary:
        root = Path(temporary)
        if verify(root)[0] != 2:
            failures.append("empty scan")
        for index, (name, content, rule) in enumerate(cases):
            tree = root / str(index)
            path = tree / name
            path.parent.mkdir(parents=True)
            path.write_text(content, encoding="utf-8")
            code, findings = verify(tree)
            expected = 1 if rule else 0
            matched = any(item.endswith(f":{rule}") for item in findings)
            if code != expected or (rule and not matched):
                failures.append(f"case {index}: {name}")
        invalid = root / "invalid"
        invalid.mkdir()
        (invalid / "erp.sql").write_bytes(b"\xff")
        if verify(invalid)[0] != 2:
            failures.append("invalid encoding")
    return (1 if failures else 0), failures


def main() -> int:
    """Emit one deterministic JSON result for the requested mode."""
    args = sys.argv[1:]
    try:
        if args == ["--self-test"]:
            code, findings = self_test()
        elif not args:
            code, findings = verify(Path(__file__).resolve().parents[2])
        else:
            code, findings = 2, ["usage: check-erp-zero-lgpl.py [--self-test]"]
    except OSError:
        code, findings = 2, ["filesystem error"]
    print(json.dumps({"ok": code == 0, "findings": findings}, sort_keys=True))
    return code


if __name__ == "__main__":
    sys.exit(main())
