# Task execution and cleanup

Root policy: [AGENTS.md](../../AGENTS.md#execution-environment-and-task-cleanup).
This guide applies to builds, tests, diagnostic services and delegated runs on every host.

Choose the smallest relevant validation lane. Documentation-only moves need preservation,
links and context-budget checks, not product builds/E2E. For authorized implementation,
run checks with verified disposable fixtures, fix task-caused failures and rerun affected
checks without repeated approval. Do not assume every local test is disposable: inspect
the selected lane's inputs and isolation before mutation. Record unrelated failures;
mandatory CI and fresh-run gates are unchanged. Command catalog: `VERIFICATION_COMMANDS.md`.

## Choose the execution environment

Start on the local Mac, including Docker, if the required tools, architecture/kernel,
dependencies and available memory/disk support valid verification without harming desktop
responsiveness. Reduce concurrency when that preserves the test's meaning. A working
Docker daemon is not by itself proof of platform fidelity: Linux containers on the Mac
run in a VM; x64 emulation is not native x64 performance or kernel evidence.

Use the task's existing preflight/doctor command, then lightweight probes as needed:

```bash
uname -sm
df -h .
memory_pressure
docker context show
docker info --format '{{.Name}} {{.OSType}} {{.Architecture}}'
bash scripts/verify-all.sh list
```

Verify the Docker context endpoint before creating resources; a local CLI can target a
remote daemon. Record that daemon in the resource ledger. Monitor memory pressure and
desktop responsiveness during larger runs; stop the owned workload and move its remaining
verification when local capacity proves insufficient.

| Target | Permitted reason / evidence |
| --- | --- |
| Local Mac | Default build/test/Docker host when its evidence is valid |
| Local Linux / WSL2 | Native `server/` Rust builds/tests (`ubuntu` + PG17); run via `bootstrap-local-pg17.sh` |
| Required CI | Always run the workflow-required jobs, regardless of local success |

[PowerShell quality](../../scripts/ci/quality-powershell.ps1) is the Windows quality entry
point. It reports how many scripts it parsed under `scripts/` and fails on
an empty tree. Run `pwsh -NoProfile -File scripts/ci/quality-powershell.test.ps1`
to verify discovery and rejection of a malformed nested script.

### Windows & WSL2 hosts

- **WSL2 ext4 and Rust:** Find `<distro>` with `wsl -l -q`. Keep the Rust checkout on WSL2 ext4 (`~/setjoin`) and use the [non-login launcher](#local-wsl-checks) with explicit tool paths. Export `CARGO_INCREMENTAL=0` and a shared `CARGO_TARGET_DIR`. Use `CARGO_BUILD_JOBS=6`–`12` on a 20-core / 24 GiB VM and `2`–`4` if `lld` runs out of memory. Check `df -h / /dev/shm` before Cargo or Docker; when `/` is tight, place disposable PG17 data on `--tmpfs /var/lib/postgresql/data:rw,size=2g` and set `CARGO_TARGET_DIR=/dev/shm/<task>-target`.
- **Worktrees & VHDX disk reclamation:** Use one persistent worktree for sequential work or one isolated worktree per concurrent worker (e.g., `~/setjoin-wt/issue-<N>` plus an integration worktree) sharing `CARGO_TARGET_DIR`, and serialize shared `~/setjoin` builds with `flock /tmp/setjoin-wsl-build.lock`. Enable sparse VHDX (`wsl --manage <distro> --set-sparse true`), remove temporary worktrees/`server/target/` at closeout, and run `sudo fstrim -av` in WSL2 after large cleanups.
- **WSL2 PG17 & disposable DBs:** Match CI PG17 defaults with `bash scripts/dev/bootstrap-local-pg17.sh` and ensure PG17 is up (`sudo -n service postgresql start >/dev/null 2>&1 || true`). `scripts/load-test-schema.sh` and `scripts/reload-reducers.sh` pass `-w` (`--no-password`) and `PGCONNECT_TIMEOUT=15` by default so misconfigured runs fail fast instead of stalling on stdin; always export `PGPASSWORD=setjoin_local_dev DB_USER=postgres` (and redirect `< /dev/null`), pass `psql -w`, seed `mailserver_test` once via `scripts/load-test-schema.sh`, and clone/drop per-run DBs with `eval "$(bash scripts/dev/clone-test-db.sh create <db_name> mailserver_test)"` (exports the test DSN alongside `DB_DIRECT_DSN`, `DB_APP_DSN`, `DB_WORKER_DSN`) and `bash scripts/dev/clone-test-db.sh drop <db_name>`. Restore `ALTER SYSTEM RESET ALL` and restart PG17 at closeout if durability settings were tuned.
  If native `postgresql.service` is unavailable, start a disposable PG17 container from `setjoin-lane-pg:17-local` on `127.0.0.1:15432`.
  Export `DB_HOST=127.0.0.1 DB_PORT=15432 PGPORT=15432`. After provisioning, set `LOGIN PASSWORD 'setjoin_local_dev'`
  on both `setjoin_app` and `setjoin_worker` in that container before running `verify-sql-contracts`.
- **Local Rust test gotchas:** the `bins/setjoind` Cargo package name is `setjoind` (not `setjoin-setjoind`); crates with `autotests = false` run integration filters via `--test <suite> -- --test-threads=1 <filter>`; `split_remote_auth` requires clean `auth_lockouts`/`auth_attempts`/`login_events` tables; direct shim binaries require `st_nlink == 1` staging when invoked outside `common::setjoin_server_cmd()`.
- **PowerShell 5.1:** Check native commands with `if ($LASTEXITCODE -ne 0)`. Use `git grep` or scoped filesystem searches. For sandbox probes, use `[System.IO.DriveInfo]::GetDrives()` and `Get-Process -Id <pid> | Select-Object Id, ProcessName`.
- **Windows worktrees and transfers:** Use `scripts/dev/wt.ps1 -Action add|remove|list` to avoid Windows line-ending conversion and clean up `node_modules` junctions. Never run `git worktree prune` from WSL against a Windows-backed repository (Windows worktree `.git` admin paths look stale in WSL and get pruned). Archive committed files for WSL2 with `git -c core.autocrlf=false archive --format=tar -o setjoin.tar HEAD`, then extract on ext4. Transfer pending diffs and untracked inputs separately. Note that Linux `mailctl` `account_home()` resolves the config home directory from `/etc/passwd` rather than `$HOME` (use `unshare -r -m` + bind mount if isolating `/etc/passwd` in tests). Run Node coverage on NTFS with `npm run test:coverage -- --maxWorkers=4` and shell guards with Git Bash (`C:\Program Files\Git\bin\bash.exe`). Windows `git` worktrees write Windows paths into `.git` that WSL2 `git` cannot follow; run git-dependent guards in Git Bash (with a `python3`→`python` shim if Windows App Execution Aliases intercept `python3`), and pass `--edition 2021` when calling `rustfmt` directly on `server/` files.
- For a [review brief](#prepare-a-review-brief), verify the checkout and scope, then inspect the private output. Keep other repositories’ hosts, accounts and credentials separate.

For an approved queue entry, use the GraphQL mutation because `gh pr merge --auto` is disabled. PowerShell 5.1 can pass the query and variable through separate `-f` arguments.

```powershell
$prId = gh pr view --json id --jq '.id'
if ($LASTEXITCODE -ne 0) { throw 'Could not resolve the pull request ID.' }
gh api graphql -f 'query=mutation($prId: ID!) { enqueuePullRequest(input: {pullRequestId: $prId}) { mergeQueueEntry { id } } }' -f "prId=$prId"
```

Before pushing follow-up commits to a queued branch, dequeue the pull request first with `mutation($prId: ID!) { dequeuePullRequest(input: {id: $prId}) { mergeQueueEntry { id } } }`.

For a manual watch of one CI run, use `gh run watch <id> --compact --interval 60 --exit-status`. Agents follow the [shared API rate limits](../agents/subagent-workflow.md#merge-queue--github-api).

### Local WSL checks

Use the [non-login launcher](../../scripts/dev/run-wsl-check.ps1) from PowerShell
when running a check in an existing Linux checkout. It normalizes CRLF, uses
UTF-8 and enables Bash `errexit`, `nounset` and `pipefail`. A login shell's
logout hook can replace even a successful command's status. Supply tool
directories in the script and read `$LASTEXITCODE` immediately.

```powershell
$check = @'
export PATH="$HOME/.local/bin:$HOME/.cargo/bin:$PATH"
cd webmail
npm run test:e2e:tools
'@
& .\scripts\dev\run-wsl-check.ps1 -Distribution $distro -Directory $linuxCheckout -Command $check
if ($LASTEXITCODE -ne 0) { exit $LASTEXITCODE }
```

The launcher uses stdin for the script. Redirect interactive programs from
`/dev/null` or a fixture file. Use the [exit controls](../../scripts/dev/run-wsl-check.test.ps1)
after changing the launcher.

## Prepare a review brief

Keep the [raw diff export](../../scripts/dev/export-review-diff.sh) private.
For a committed change, run the [local preflight](../../scripts/dev/prepare-review-brief.py)
from a clean checkout. Supply a UTF-8 JSON object with exactly seven string fields.
Bind `scope`, `base` and `head` to the intended review and full commit IDs.
In `requirements`, `standards`, `callers` and `checks`, include only relevant
excerpts, failed attempts, selectors, counts and remaining gaps. For a
correction use the last reviewed head as the base and include the prior
findings. Use a private directory outside the checkout.

```bash
python3 scripts/dev/prepare-review-brief.py --scope "$scope" --base "$base" --head "$head" \
  --context "$private/context.json" --output "$private/brief.txt"
```

The command rebuilds the local diff, removes hunk labels and redacts
credential-like context lines and simple DSN references. It refuses
suspect changed lines, ambiguous paths, incomplete input, binary changes,
revision drift or an existing output. It never sends anything. Inspect the complete
result for private data and missing context. Pattern checks cannot prove
a packet safe. Record the output SHA-256 with the primary review.

When the owner has authorized `codex-orch`, the lead checks the current
mode and prior receipts, then uses the configured launcher for one
independent opinion per required scope. Compare the returned base, head,
packet and answer digests, tool use and separate Standards and Spec
verdicts. A test rerun alone does not require a new review. Keep unavailable
evidence on hold. A release or promotion still requires its designated owner.

## Bind and reuse evidence

Record the commit, tracked-diff fingerprint, relevant untracked-input hashes, test selector,
fixtures, generated inputs, lockfiles/tool versions, image digests, configuration fingerprint
and platform. Do not put secret configuration values in the receipt. Remote runs verify
these same inputs after transfer and before execution; an equal commit alone is insufficient
for a dirty worktree. Reuse the lane's existing source/evidence checker where available.

Reuse passing evidence only when those inputs and required environment still match, no
relevant dependency changed, and the lane's freshness/retention contract permits reuse.
Required CI, fresh-run, physical-device, native-platform and independent-operator gates
cannot be replaced with a local surrogate. Report a short result with evidence path;
open the relevant failing log section when a failure needs diagnosis. Avoid dumping full
passing logs or repeating unchanged suites to obtain the same result.

## Register resources before execution

Choose a unique task ID and use the harness's `RUN_PREFIX` or equivalent namespace.
Record the following in a task evidence directory before launch, then append actual IDs
immediately after creation. Store the ledger outside directories scheduled for deletion.

| Entry | Required fields |
| --- | --- |
| Task/run | Task ID, host and Docker context, source receipt, start time, owner |
| Temporary path/build output | Exact path, pre-existing status, purpose, removal plan |
| Process | PID, start time, executable/arguments or process group, owning host |
| Container/network | Exact ID, task label/name, mounts, dependencies |
| Image | Created image ID/digest and task tag; distinguish pre-existing shared images |
| Volume | Exact name, task label, temporary/persistent status, users |
| Service | Before state/configuration and whether this task started or changed it |
| Retention | Evidence/cache paths, reason, owner and expiry or recheck trigger |

Example namespace setup (use the returned exact paths, never a broad cleanup glob):

```bash
TASK_ID="sj-verify-$(date -u +%Y%m%dT%H%M%SZ)-$$"
TASK_TMP=$(mktemp -d "/tmp/${TASK_ID}.XXXXXX")
docker ps -a --filter "label=org.setjoin.task=$TASK_ID" --format '{{.ID}} {{.Names}}'
```

Use `--label "org.setjoin.task=$TASK_ID"` and task-specific names when creating containers,
volumes or build images; use an explicit Compose project name when applicable. When a
harness has fixed names, preflight them for existing users, record exact ownership and
serialize/isolate that lane. A fixed name or label alone is not permission to delete.
Do not clear a conflicting port or name by killing its unknown owner.

## Terminal cleanup on every outcome

The root owns cleanup after success, failure or cancellation, including delegated and
remote resources. Harness exit traps help but do not discharge this responsibility.
On abrupt termination where cleanup cannot run, the retained ledger is the next task
resume input. If a remote host is unreachable, record exact outstanding targets and
report cleanup incomplete; reconcile when access returns before starting another run.

1. Preserve required sanitized evidence, exit codes and cleanup ledger. A failed run may
   retain resources during an active diagnosis/resume with a documented reason and next
   checkpoint; terminal failure or cancellation must clean resources no longer needed.
2. Re-read exact IDs, task ownership, mounts and all current users. Protect shared services,
   persistent data, pre-existing files, other worktrees/tasks and uncertain ownership.
3. Stop only owned processes after checking PID/start-time identity. Use graceful termination
   first. Restore service/configuration state only if no other task now depends on it.
4. Run the harness's scoped cleanup after checking its targets. Inspect remaining containers,
   temporary volumes, networks and task-built images individually; remove exact verified IDs
   or names without force. Remove downloaded task-only images when no longer needed; retain
   shared/pinned reusable images as caches with reasons. Never run global Docker prune.
5. Remove only verified task-created temporary paths and unneeded build outputs. Do not use
   `git clean`, workspace-root deletion, or recursive deletion of an unresolved variable.
   Shared `build/`, `target/` and package caches need an ownership check, not a blanket wipe.
6. Probe each target again, record removed/absent/retained/blocked, and compare service state
   with the pre-run snapshot. Summarize retained evidence/caches and any cleanup failures.

Inspection command shapes, with placeholders replaced by exact ledger values:

```text
docker container inspect <container-id>
docker volume inspect <volume-name>
docker ps -a --filter volume=<volume-name>
docker image inspect <image-id>
docker ps -a --filter ancestor=<image-id>
ps -p <pid> -o pid,lstart,command
```

After checking ownership, use exact-target `docker stop`, `docker rm`,
`docker volume rm` and `docker image rm`; never prune or force removal to bypass a
dependency refusal. Labels aid discovery, but inspect references and the ledger too.
On Windows, use the equivalent exact process ID/start time and literal path checks.
For the specialized Ubuntu rehearsal, use the ordered cleanup in
[Unified deployment readiness](UNIFIED_DEPLOYMENT_READINESS.md#status-and-cleanup).

Required CI evidence retains its existing retention policy (currently 14 days for
Xinchuang merge evidence). This guide changes execution preference and root cleanup
responsibility; it does not claim every existing harness already implements this ledger.
