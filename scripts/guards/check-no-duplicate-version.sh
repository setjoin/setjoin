#!/usr/bin/env bash
# Migration version identity is numeric in the embedded catalog.
# MIGRATION_DIRS may be overridden by the self-test.
source "$(dirname "$0")/../_base.sh"

MIGRATION_DIRS="${MIGRATION_DIRS:-$ROOT/sql/dbschema}"

fail=0
for dir in $MIGRATION_DIRS; do
  [ -d "$dir" ] || { echo "Missing migration directory: $dir" >&2; exit 1; }
  duplicates="$(
    for path in "$dir"/V*.sql; do
      filename="${path##*/}"
      [[ "$filename" =~ ^V([0-9]+)__.+\.sql$ ]] || continue
      version="${BASH_REMATCH[1]}"
      while [[ "$version" == 0?* ]]; do
        version="${version#0}"
      done
      printf '%s\t%s\n' "$version" "$filename"
    done | awk -F '\t' '
      {
        if ($1 in files) {
          if (!reported[$1]++) print files[$1]
          print $2
        } else files[$1] = $2
      }'
  )"
  if [ -n "$duplicates" ]; then
    fail=1
    echo "DUPLICATE migration versions in $dir:" >&2
    printf '  %s\n' "$duplicates" >&2
  fi
done

if [ "$fail" -ne 0 ]; then
  exit 1
fi
echo "No duplicate migration versions."
