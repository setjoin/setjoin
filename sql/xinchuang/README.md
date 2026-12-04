# Xinchuang Reducer Compatibility

This directory tracks PL/pgSQL reducer compatibility work for Xinchuang (信创)
domestic-database targets. Hand-written prose in this file deliberately makes no
engine compatibility or coverage claim — attested verdicts live only in the CSV
files with repo-contained evidence pointers.

## Sources

| Artifact | Role |
|---|---|
| `engine_capabilities.csv` | Engine capability grid across seven domestic-database engines and ten dimensions (`engine,dimension,status,evidence`). |
| `compatibility_matrix.csv` | Attested per-function, per-engine functional verdicts (`untested`, or `pass@ref` / `partial@ref` / `fail@ref` where `ref` is a repo-relative `path[:line]` evidence pointer). Live unattested functions omit rows and are derived dynamically from reducer sources. |

## On-demand generation and guard

- `bash scripts/dev/gen-xinchuang-doc.sh --check <dir>` renders the live reducer
  universe from `sql/reducers/*.sql` (and `sql/auth/reducers/*.sql` when present),
  recomputing `uses_digest`, the critical-path status table, and the exact
  unattested complement (`<dir>/unattested_functions.csv`) on demand.
- `bash scripts/guards/check-xinchuang-matrix.sh` fails closed on CSV header/shape
  drift, duplicate or dead rows (`csv_names` not in the live reducer universe),
  invalid status/evidence grammar, unresolved or escaping evidence paths,
  on-demand generation failure, and verdict-bearing prose or numeric literals.
