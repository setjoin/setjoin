#!/usr/bin/env bash
# Export a bounded branch diff dossier for read-only reviewers (including Windows-host
# review agents inspecting WSL2 worktrees) and verify any touched conformance divergences.json.
#
# Usage: bash scripts/dev/export-review-diff.sh [--base <ref>] <out-dir>
set -euo pipefail

BASE="origin/main"
OUT=""
while [ $# -gt 0 ]; do
  case "$1" in
    --base)
      shift
      BASE="${1:?--base requires a git ref}"
      ;;
    -h | --help)
      echo "usage: export-review-diff.sh [--base <ref>] <out-dir>"
      exit 0
      ;;
    *)
      if [ -n "$OUT" ]; then
        echo "unexpected argument: $1" >&2
        exit 2
      fi
      OUT="$1"
      ;;
  esac
  shift
done

[ -n "$OUT" ] || {
  echo "usage: export-review-diff.sh [--base <ref>] <out-dir>" >&2
  exit 2
}

ROOT="$(cd "$(dirname "$0")/../.." && pwd)"
cd "$ROOT"
mkdir -p "$OUT"

{
  echo "# Branch: $(git branch --show-current)"
  echo "# HEAD:   $(git rev-parse HEAD)"
  echo "# Base:   $BASE ($(git rev-parse "$BASE"))"
  echo
  echo "## git status --short"
  git status --short
  echo
  echo "## git log --oneline ${BASE}..HEAD"
  git log --oneline "${BASE}..HEAD"
  echo
  echo "## git diff --stat ${BASE}"
  git diff --stat "${BASE}"
} >"$OUT/summary.txt"

{
  git diff --name-only "${BASE}"
  git ls-files --others --exclude-standard
} | sort -u >"$OUT/changed-files.txt"
git diff "${BASE}" >"$OUT/diff.patch"
while IFS= read -r uf; do
  [ -n "$uf" ] || continue
  git diff --no-index -- /dev/null "$uf" >>"$OUT/diff.patch" || true
done < <(git ls-files --others --exclude-standard)

if grep -q '^server/tests/conformance/' "$OUT/changed-files.txt"; then
  python3 - "$ROOT" >"$OUT/divergences-check.txt" <<'PY'
import hashlib
import json
import pathlib
import sys

root = pathlib.Path(sys.argv[1])
conf = root / "server" / "tests" / "conformance"
checked = 0
failures = []

def walk_entries(obj):
    if isinstance(obj, list):
        for item in obj:
            yield from walk_entries(item)
    elif isinstance(obj, dict):
        if "baseline" in obj or "sha256" in obj:
            yield obj
        else:
            for val in obj.values():
                yield from walk_entries(val)


for div in sorted(conf.glob("*/divergences.json")):
    raw = json.loads(div.read_text(encoding="utf-8"))
    for idx, entry in enumerate(walk_entries(raw)):
        baseline = entry.get("baseline")
        expected = entry.get("sha256")
        if baseline is None:
            continue
        if not baseline:
            failures.append(f"{div.relative_to(root)}[{idx}]: empty 'baseline' key")
            continue
        checked += 1
        target = root / baseline
        if not target.is_file():
            target = div.parent / baseline
        if not target.is_file():
            failures.append(f"{div.relative_to(root)}[{idx}]: missing baseline {baseline}")
            continue
        actual = hashlib.sha256(target.read_bytes()).hexdigest()
        if expected and actual != expected:
            failures.append(
                f"{div.relative_to(root)}[{idx}]: sha256 mismatch for {baseline}: {actual} != {expected}"
            )

print(f"checked={checked} failures={len(failures)}")
for f in failures:
    print(f)
if checked == 0 or failures:
    sys.exit(1)
PY
fi

echo "exported review dossier to $OUT ($(wc -l <"$OUT/changed-files.txt" | tr -d ' ') changed files)"
