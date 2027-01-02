#!/usr/bin/env bash
set -euo pipefail

# Render/posture check for the install.sh provisioning legs added by the
# deploy-lane r2 integration (med-deploy-s3-credentials-b1r2-001,
# med-deploy-ssh-host-identity-b1r2-002):
#   1. install.sh + upgrade.sh stay bash-syntax-clean (shellcheck -S warning
#      when available, loud explicit skip when not);
#   2. S3 admin identity — INSTALL-TIME GENERATION: the installer renders the
#      server-side S3 identity config to a 0600 path from the generated
#      S3_ACCESS_KEY/S3_SECRET_KEY, refuses empty material, and rejects
#      well-known default credentials LOUD before the file a deployment loads
#      can exist (deployment-time rejection);
#   3. Pgpool-II failover leg — the reviewed failover.sh is installed 0700
#      root-owned, and /etc/pgpool2/known_hosts is built ONLY from
#      operator-verified input: the strict validator function is exercised
#      FUNCTIONALLY below (real keys, and every rejected shape), a scanned-key
#      install is impossible without interactive verification (NONINTERACTIVE
#      refuses), and no known_hosts is written from unverified input.
#   4. Privileged-DB-credential split (DEPLOY-004, L2-C8 packet r1+r2+r3 +
#      Astra impl-HOLD fixes):
#      DB_WORKER_DSN/DB_OWNER_DSN/DB_DIRECT_OWNER_DSN live ONLY in
#      $CONFIG_DIR/db-credentials.d/db-credentials.env (0600 root:root below
#      the root:root 0755 config dir — the r3 root-controlled ANCESTOR), both
#      units receive it as a second order-documented EnvironmentFile=, the
#      one-way exactly-once migration and the whole-directory-replacement
#      namespace guard are EXECUTED over sandboxed fixture trees (hermetic —
#      no live PostgreSQL), upgrade.sh's schema-apply selection is executed
#      against the split layout, and every secret-write/redaction posture pin
#      is proven load-bearing by planted-regression mutants the lane must
#      FIRE on. The Astra HOLD fixes are pinned here as behavior, not
#      comments:
#        - the REAL legacy ordering: entry validation accepts the
#          setjoin-owned pre-split ancestor (that state IS the migration
#          input), the privileged-dir conversion runs FIRST, and the
#          migration re-renders the units through the REAL render_runtime_units
#          (real renderers, real templates, sandboxed destinations) with
#          SETJOIND_AUTH_ENV assigned — no success stub;
#        - the credential file is UNCONDITIONAL across postures: a fresh
#          --permissive-dsn install renders it too (content differs: owner
#          tiers only, never a worker key);
#        - a recovered owner DSN is never echoed through ask's default-value
#          prompt (the asks carry the redact marker).
# See D-MAILSERVER-DEPLOY-001 / D-MAILSERVER-DEPLOY-002 / D-MAILSERVER-DEPLOY-004.

ROOT="$(cd "$(dirname "$0")/../.." && pwd)"
INSTALL="$ROOT/deploy/scripts/install.sh"
S3_LIB="$ROOT/deploy/scripts/lib-s3-identity.sh"
UPGRADE="$ROOT/deploy/scripts/upgrade.sh"

tmp="$(mktemp -d)"
trap 'rm -rf "$tmp"' EXIT

# 1. Syntax gate (manifest lane: bash -n install.sh upgrade.sh).
bash -n "$INSTALL"
bash -n "$UPGRADE"

# Exercise the installer's file and provenance arguments without opening a DB.
(
  ROOT="$tmp/bootstrap-source"
  INSTALL_DIR="$tmp/bootstrap-destination"
  mkdir -p "$ROOT/sql/"{dbschema,reducers} "$INSTALL_DIR"
  cd "$tmp"
  baseline="$ROOT/sql/dbschema/V001__baseline.sql"
  forward="$ROOT/sql/dbschema/V002__patch.sql"
  reducer="$ROOT/sql/reducers/example.sql"
  printf '%s\n' '\ir ../reducers/example.sql' >"$baseline"
  printf '%s\n' 'SELECT 1;' >"$reducer"
  printf '%s\n' 'SELECT 2;' >"$forward"
  digest=$(printf '%064d' 0)
  PACKAGE_RELEASE="$tmp/2027.8.1-$digest"
  package_locked() {
    [[ $# = 2 && $1 = verify-files && $2 = "$PACKAGE_RELEASE" ]]
  }
  die() {
    printf '%s\n' "$*" >&2
    exit 1
  }

  sed -n '/^bootstrap_expected=()/,/^  admin=(psql/{ /^  admin=(psql/!p; }' "$INSTALL" >"$tmp/bootstrap-args"
  printf 'fi\n' >>"$tmp/bootstrap-args"
  bootstrap_args=()
  source "$tmp/bootstrap-args"
  baseline_hash=$(sha256sum "$baseline")
  forward_hash=$(sha256sum "$forward")
  [ "${#bootstrap_args[@]}" = 20 ]
  [ "${bootstrap_args[0]}:${bootstrap_args[1]}" = "-f:$baseline" ]
  [[ ${bootstrap_args[5]} == *"setjoin.schema.v1.771"* ]]
  [[ ${bootstrap_args[7]} == *"VALUES (1, '2027.8.1', '$digest', 'V001__baseline.sql', '${baseline_hash%% *}')"* ]]
  [ "${bootstrap_args[9]}:${bootstrap_args[11]}:${bootstrap_args[13]}" = "COMMIT;:BEGIN;:$forward" ]
  [[ ${bootstrap_args[17]} == *"VALUES (2, '2027.8.1', '$digest', 'V002__patch.sql', '${forward_hash%% *}')"* ]]
  [ "${bootstrap_args[19]}" = 'COMMIT;' ]

  sed -n "/^if \[\[ -v 'bootstrap_expected\[0\]' \]\]; then$/,/^fi$/p" "$INSTALL" >"$tmp/bootstrap-readback"
  [ -s "$tmp/bootstrap-readback" ]
  DB_NAME=fixture DB_HOST=unused DB_PORT=1 DB_USER=fixture
  psql() {
    [[ $5:$7:$9:${11} == "$DB_HOST:$DB_PORT:$DB_USER:$DB_NAME" ]] || return 1
    [[ ${*: -1} == *"FROM public.schema_migration_evidence ORDER BY schema_version" ]] || return 1
    printf '%s\n' "$observed"
  }
  printf -v expected '%s\t%s\t%s\t%s\t%s\n' \
    1 2027.8.1 "$digest" V001__baseline.sql "${baseline_hash%% *}" \
    2 2027.8.1 "$digest" V002__patch.sql "${forward_hash%% *}"
  observed="$expected"
  source "$tmp/bootstrap-readback"
  for observed in "" "${expected%%$'\n'*}" "${expected}extra" "${expected/$digest/changed}"; do
    rc=0
    (source "$tmp/bootstrap-readback") >/dev/null 2>&1 || rc=$?
    [ "$rc" = 1 ]
  done

  PACKAGE_RELEASE=""
  source "$tmp/bootstrap-args"
  [ "${#bootstrap_args[@]}" = 16 ]
  [[ ! -v 'bootstrap_expected[0]' ]]
  for invalid in '\i ../reducers/example.sql' '\ir ../reducers/missing.sql' '\ir ../../example.sql'; do
    printf '%s\n' "$invalid" >"$baseline"
    set +e
    (
      set -e
      source "$tmp/bootstrap-args"
    ) >/dev/null 2>&1
    rc=$?
    set -e
    [ "$rc" = 1 ]
  done
  printf '%s\n' '\ir ../reducers/example.sql' >"$baseline"
  ln "$reducer" "$tmp/reducer-link"
  set +e
  (
    set -e
    source "$tmp/bootstrap-args"
  ) >/dev/null 2>&1
  rc=$?
  set -e
  [ "$rc" = 1 ]
  printf 'install provision render: bootstrap arguments and evidence readback PASS\n'
)

# Run the actual installer validation against equivalent key representations.
(
  source "$ROOT/deploy/scripts/lib-livekit.sh"
  CONFIG_ENV="$tmp/approval-config.env"
  # shellcheck source=/dev/null
  source <(sed -n '/^get_env_from() {/,/^get_env() /p; /^gen_or_keep() {/,/^}$/p' "$INSTALL")
  (
    FORCE=true
    NONINTERACTIVE=0
    info() { :; }
    die() { exit 1; }
    failed_generator() {
      touch "$tmp/generated"
      printf partial
      return 17
    }
    for prior in '' 'JWT_SECRET=fixture'; do
      rm -f "$tmp/generated"
      printf '%s\n' "$prior" >"$CONFIG_ENV"
      if (gen_or_keep JWT_SECRET failed_generator <<<yes); then
        echo 'install provision render: accepted partial generator output' >&2
        exit 1
      fi
      test -f "$tmp/generated"
    done
  )
  sed -n '/^jwt_for_validation=/,/^validate_approval_link_secret /p' "$INSTALL" >"$tmp/approval-validation"
  die() { return 1; }
  check_key() {
    # shellcheck disable=SC2034 # The extracted installer validation reads both values.
    local APPROVAL_LINK_SECRET="$1" JWT_SECRET="$2"
    source "$tmp/approval-validation"
  }
  key=$(printf 'ab%.0s' {1..32})
  check_key "$key" 'independent-jwt'
  # On re-install the raw value retained by gen_or_keep can be quoted.
  for jwt in "${key^^}" "$(printf 'A%.0s' {1..32})"; do
    printf 'JWT_SECRET="%s"\n' "$jwt" >"$CONFIG_ENV"
    check_key "$(printf 'cd%.0s' {1..32})" "$(get_env JWT_SECRET)"
    equivalent="$key"
    if [ "${#jwt}" = 32 ]; then equivalent=$(printf '41%.0s' {1..32}); fi
    if check_key "$equivalent" "$(get_env JWT_SECRET)"; then
      echo 'install provision render: quoted equivalent JWT accepted' >&2
      exit 1
    fi
  done
  if check_key "$(printf '%064d' 0)" 'independent-jwt' ||
    check_key "$key" "${key^^}" ||
    check_key "$(printf '41%.0s' {1..32})" "$(printf 'A%.0s' {1..32})" ||
    check_key "${key^^}" 'independent-jwt'; then
    echo 'install provision render: invalid approval key accepted' >&2
    exit 1
  fi
)

# A failed reinstall must leave the last usable owner credentials intact.
(
  DB_CRED_DIR="$tmp/credential store"
  DB_CRED_FILE="$DB_CRED_DIR/db-credentials.env"
  mkdir "$DB_CRED_DIR"
  printf 'prior\n' >"$DB_CRED_FILE"
  cp "$DB_CRED_FILE" "$tmp/prior"
  RUNTIME_WORKER_DSN=worker DB_DSN=owner DB_DIRECT_DSN=direct
  install() { test "${!#}" = "$DB_CRED_DIR"; }
  info() { :; }
  die() { exit 1; }
  # shellcheck source=/dev/null
  source <(sed -n '/^persist_db_credentials() {/,/^}$/p' "$INSTALL")
  if (
    cat() {
      printf partial
      return 17
    }
    persist_db_credentials
  ); then
    echo 'install provision render: failed credential write accepted' >&2
    exit 1
  fi
  cmp "$tmp/prior" "$DB_CRED_FILE"
  test -z "$(find "$DB_CRED_DIR" -name 'db-credentials.env.*')"
  persist_db_credentials
  grep -Fxq 'DB_DIRECT_OWNER_DSN=direct' "$DB_CRED_FILE"
  test "$(stat -c '%a' "$DB_CRED_FILE" 2>/dev/null || stat -f '%Lp' "$DB_CRED_FILE")" = 600
)

# Fresh Meet-off installs do not stage a sidecar under the installation
# root. Generating the backup key must leave the caller's umask intact.
(
  BACKUP_SIGNING_KEY_FILE="$tmp/backup-key"
  INSTALL_DIR="$tmp/fresh-install"
  info() { :; }
  die() { exit 1; }
  sed -n '/^if \[ ! -f "\$BACKUP_SIGNING_KEY_FILE" \]; then$/,/^chmod 600 "\$BACKUP_SIGNING_KEY_FILE"$/p' "$INSTALL" >"$tmp/backup-step"
  if (
    openssl() {
      printf partial
      return 17
    }
    source "$tmp/backup-step"
  ); then
    echo 'install provision render: failed backup key generation accepted' >&2
    exit 1
  fi
  test ! -e "$BACKUP_SIGNING_KEY_FILE"
  test -z "$(find "$tmp" -name 'backup-key.*')"
  : >"$BACKUP_SIGNING_KEY_FILE"
  if (source "$tmp/backup-step"); then
    echo 'install provision render: empty backup key reused' >&2
    exit 1
  fi
  for mask in 022 077; do
    umask "$mask"
    before="$(umask)"
    rm -f "$BACKUP_SIGNING_KEY_FILE"
    # shellcheck source=/dev/null
    source "$tmp/backup-step"
    if [ ! -s "$BACKUP_SIGNING_KEY_FILE" ] || [ "$(umask)" != "$before" ]; then
      echo 'install provision render: backup key missing or private umask leaked' >&2
      exit 1
    fi
    test "$(stat -c '%a' "$BACKUP_SIGNING_KEY_FILE" 2>/dev/null || stat -f '%Lp' "$BACKUP_SIGNING_KEY_FILE")" = 600
    # Substitute only the owner and group for the unprivileged runner.
    grep -Fx 'install -d -o root -g root -m 0755 "$INSTALL_DIR"' "$INSTALL" |
      sed 's/ -o root -g root//' >"$tmp/root-step"
    # shellcheck source=/dev/null
    source "$tmp/root-step"
    test "$(stat -c '%a' "$INSTALL_DIR" 2>/dev/null || stat -f '%Lp' "$INSTALL_DIR")" = 755
    chmod 0700 "$INSTALL_DIR"
  done
)

# shellcheck source=lib-s3-identity.sh
source "$S3_LIB"

require() {
  local desc="$1" pattern="$2" file="${3:-$INSTALL}"
  if ! grep -Fq -- "$pattern" "$file"; then
    echo "install provision render: missing required pattern ($desc): $pattern" >&2
    exit 1
  fi
}

forbid() {
  local desc="$1" pattern="$2"
  if grep -Fq -- "$pattern" "$INSTALL"; then
    echo "install provision render: forbidden pattern present ($desc): $pattern" >&2
    grep -n -- "$pattern" "$INSTALL" >&2 || true
    exit 1
  fi
}

# 2. S3 admin identity: install-time generation into a 0600 secrets path,
#    rendered from the same generated keys config.env carries (law 3), with
#    loud deployment-time rejection of well-known/empty material.
# shellcheck disable=SC2016  # literal $-pattern grep
require 'S3 identity file target' 'S3_IAM_FILE="$CONFIG_DIR/seaweedfs-s3.json"'
require 'S3 identity written under private umask' '( umask 077'
# shellcheck disable=SC2016  # literal $-pattern grep
require 'S3 identity heredoc target' 'cat > "$S3_IAM_FILE" <<JSON'
# shellcheck disable=SC2016  # literal $-pattern grep
require 'S3 identity mode pinned 0600' 'chmod 600 "$S3_IAM_FILE"'
# shellcheck disable=SC2016  # literal $-pattern grep
require 'S3 identity rendered from generated access key' '{"accessKey": "$S3_ACCESS_KEY", "secretKey": "$S3_SECRET_KEY"}'
require 'S3 identity carries the admin action set' '"actions": ["Admin", "Read", "Write", "List", "Tagging"]'
require 'empty credential material refused' 'S3_ACCESS_KEY/S3_SECRET_KEY missing — refusing to render the S3 identity config.' "$S3_LIB"
# The install.sh wiring must delegate to the shared predicate, and the
# substring-wildcard regression must stay absent from both files.
# shellcheck disable=SC2016  # literal $-pattern grep
require 'S3 admission delegated to the shared predicate' 's3_identity_admit "$S3_ACCESS_KEY" "$S3_SECRET_KEY"'
require 'S3 predicate library sourced' 'source "$ROOT/deploy/scripts/lib-s3-identity.sh"'
for f in "$INSTALL" "$S3_LIB"; do
  if grep -Eq '\*minioadmin\*|\*changeme\*|\*change-me\*|\*replace_me\*|\*replace-me\*' "$f"; then
    echo "install provision render: S3 known-weak rejection regressed to substring matching in $f" >&2
    exit 1
  fi
done

# Behavioural arm: exercise the REAL predicate, not its source text. Covers
# vendor defaults, placeholders, mixed case, repeated-pattern values (which
# clear both the whole-value lists and any length floor), the length
# boundaries, and a strong random secret that merely CONTAINS a marker
# substring (which must be admitted — a substring guard would refuse it).
admit_case() { # label user pass expect
  if (s3_identity_admit "$2" "$3") >/dev/null 2>&1; then got=ADMIT; else got=REFUSE; fi
  if [ "$got" = "$4" ]; then
    printf '  ok: s3 admit %s\n' "$1"
  else
    printf '  FAIL: s3 admit %s (want %s, got %s)\n' "$1" "$4" "$got" >&2
    exit 1
  fi
}
admit_case 'vendor default pair' minioadmin minioadmin12345 REFUSE
admit_case 'vendor default, short secret' minioadmin minioadmin REFUSE
admit_case 'changeme placeholder' changeme changeme REFUSE
admit_case 'mixed-case placeholder' CHANGE-ME Change-Me REFUSE
admit_case 'replace_me placeholder' replace_me replace_me REFUSE
admit_case 'admin/admin12345 pair' admin admin12345 REFUSE
admit_case 'root/rootroot pair' root rootroot REFUSE
admit_case 'placeholder-prefixed user' replace_me_Xk9pQm2RtLwZ Lp4ZsRa8Nd3fGh7YwVb2CxMq REFUSE
admit_case 'placeholder-prefixed secret' svc-account-01 changeme-the-real-one-9fK2 REFUSE
admit_case 'decorated replace_me placeholder' replace_me_with_your_key aaaaaaaaaaaaaaaaaaaaaaaa REFUSE
admit_case 'decorated changeme placeholder' changeme_with_a_real_secret_x b7Qw2Rt9Lp4Zs REFUSE
admit_case 'marker-wrapped both fields' prefix-changeme-suffix suffix-changeme-value REFUSE
admit_case 'vendor default secret as USER' minioadmin12345 aXb7changemeQ2wErTyUiOp9aSdF REFUSE
admit_case 'long random base62 pair' Ab3xY9zQ1mK7pL2nR8tV Nq4wE8rT2yU6iO9pA1sD5fG3hJ7kL0zXcVb ADMIT
admit_case 'single-char repetition (period 1)' aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa someSecretValueLongEnough123 REFUSE
admit_case 'two-char repetition (period 2)' ababababababababababababababab someSecretValueLongEnough123 REFUSE
admit_case 'repeated placeholder' changemechangemechangemechangeme aXb7changemeQ2wErTyUiOp9aSdF REFUSE
admit_case 'repeated vendor default' minioadminminioadmin aXb7changemeQ2wErTyUiOp9aSdF REFUSE
admit_case 'repeated arbitrary token' abcdefabcdefabcdef aXb7changemeQ2wErTyUiOp9aSdF REFUSE
# The installer's own generators produce `openssl rand -hex 16` (32 chars) and
# `openssl rand -hex 24` (48 chars); mirror those lengths with real hex material
# so the case cannot pass or fail merely on repetition.
admit_case 'installer-generated pair' "$(openssl rand -hex 16)" "$(openssl rand -hex 24)" ADMIT
admit_case 'strong secret containing marker' svc-account-01 aXb7changemeQ2wErTyUiOp9aSdF ADMIT
admit_case 'secret below length floor' validlengthuser tooshortsecret REFUSE
admit_case 'user below length floor' shortusr adequatelylongsecretvalue123 REFUSE
admit_case 'just over both floors' userboundary12 boundarysecretvalue12345 ADMIT
admit_case 'empty access identity' '' adequatelylongsecretvalue123 REFUSE
admit_case 'empty secret identity' validlengthuser '' REFUSE
# The vendor-default marker may appear ONLY in the rejection pattern/comment —
# never as a rendered credential value.
if grep -Eq 'accessKey.*minioadmin|minioadmin.*[Ss]ecretKey": "minioadmin' "$INSTALL"; then
  echo "install provision render: a vendor-default credential literal is rendered as a credential value" >&2
  exit 1
fi

# 3. Pgpool-II failover leg: reviewed script installation + verified-input
#    trust anchor, fail closed.
# shellcheck disable=SC2016  # literal $-pattern grep
require 'failover leg is opt-in' 'HA_FAILOVER_ENABLED="$(get_env HA_FAILOVER_ENABLED)"'
# shellcheck disable=SC2016  # literal $-pattern grep
require 'failover script installed from reviewed template' 'install -o root -g root -m 0700 "$FAILOVER_TEMPLATE" "$PGPOOL_DIR/failover.sh"'
require 'template refused if not bash-clean' 'is not bash-clean — refusing to install it.'
# shellcheck disable=SC2016  # literal $-pattern grep
require 'known_hosts installed from verified input' 'install -o root -g root -m 0644 "$PGPOOL_KNOWN_HOSTS_INPUT" "$PGPOOL_DIR/known_hosts"'
require 'unverified scan input refused (noninteractive)' 'NONINTERACTIVE runs cannot verify scanned host keys'
require 'unconfirmed fingerprints refused' 'host keys not verified — refusing to write'
require 'absent anchor fails closed with notice' 'known_hosts NOT written'
require 'candidate validation gate enforced' 'failed strict validation — refusing to write'

# 4. FUNCTIONAL check of validate_known_hosts_file: extract the function from
#    install.sh and drive it against real key material and every rejected
#    shape. This is what keeps "refuse to write known_hosts from unverified
#    input" a behavior rather than a comment.
sed -n '/^validate_known_hosts_file() {/,/^}$/p' "$INSTALL" >"$tmp/vkh.sh"
grep -q '^validate_known_hosts_file() {' "$tmp/vkh.sh" ||
  {
    echo "install provision render: could not extract validate_known_hosts_file" >&2
    exit 1
  }
cat >"$tmp/harness.sh" <<'HB'
set -euo pipefail
HB
cat "$tmp/vkh.sh" >>"$tmp/harness.sh"
cat >>"$tmp/harness.sh" <<'HB'
"$1" "$2"
HB
bash "$tmp/harness.sh" true /dev/null >/dev/null 2>&1 ||
  {
    echo "install provision render: extracted validator does not execute" >&2
    exit 1
  }

# Real key material (freshly generated in the sandbox).
ssh-keygen -q -t ed25519 -N '' -f "$tmp/peer_ed" 2>/dev/null
ssh-keygen -q -t rsa -b 2048 -N '' -f "$tmp/peer_rsa" 2>/dev/null
PUB_ED="$(awk '{print $1, $2}' "$tmp/peer_ed.pub")"
PUB_RSA="$(awk '{print $1, $2}' "$tmp/peer_rsa.pub")"

accept() { # the candidate must PASS strict validation
  local name="$1" file="$2"
  if ! bash "$tmp/harness.sh" validate_known_hosts_file "$file" >/dev/null 2>&1; then
    echo "install provision render: validator rejected an acceptable known_hosts candidate ($name)" >&2
    exit 1
  fi
}
reject() { # the candidate must FAIL strict validation
  local name="$1" file="$2"
  if bash "$tmp/harness.sh" validate_known_hosts_file "$file" >/dev/null 2>&1; then
    echo "install provision render: validator accepted an UNVERIFIED-input shape ($name)" >&2
    exit 1
  fi
}

printf 'node1.example.com %s\nnode2.example.com %s\nnode1.example.com,10.0.0.11 %s\n' \
  "$PUB_ED" "$PUB_RSA" "$PUB_ED" >"$tmp/valid"
accept 'multi-host real keys + comma host list' "$tmp/valid"

printf '# a comment line\nnode1.example.com %s\n' "$PUB_ED" >"$tmp/comments"
accept 'comment lines tolerated' "$tmp/comments"

printf 'node1.example.com %s\n' "$PUB_ED" | awk '{ $1 = "*"; print }' >"$tmp/wildcard"
reject 'wildcard host pattern' "$tmp/wildcard"

printf 'node1.example.com %s\n' "$PUB_ED" | awk '{ $1 = "!node1.example.com"; print }' >"$tmp/negated"
reject 'negated host pattern' "$tmp/negated"

printf '@cert-authority *.example.com %s\n' "$PUB_ED" >"$tmp/marker"
reject '@cert-authority marker line' "$tmp/marker"

printf 'node1.example.com ssh-dss %s\n' "$(cut -d' ' -f2 "$tmp/peer_ed.pub")" >"$tmp/dss"
reject 'unsupported key type' "$tmp/dss"

printf 'node1.example.com ssh-ed25519 not@base64!!\n' >"$tmp/badblob"
reject 'malformed key blob' "$tmp/badblob"

printf 'node1.example.com\n' >"$tmp/shortline"
reject 'missing key fields' "$tmp/shortline"

: >"$tmp/empty"
reject 'empty candidate' "$tmp/empty"

# Valid-shape base64 that decodes to a non-key: only the whole-file
# ssh-keygen parse catches this (the line-shape checks above all pass).
printf 'node1.example.com ssh-ed25519 AAAA\n' >"$tmp/fakekey"
reject 'decodable-but-not-a-key blob fails ssh-keygen parse' "$tmp/fakekey"

# ── 5. shellcheck (loud explicit skip when absent — matches script lanes) ────
if command -v shellcheck >/dev/null 2>&1; then
  shellcheck -S warning "$INSTALL" "$UPGRADE" "$ROOT/deploy/scripts/lib-livekit.sh" ||
    {
      echo "install provision render: shellcheck reported findings" >&2
      exit 1
    }
  echo "install provision render: shellcheck -S warning clean (install.sh, upgrade.sh, lib-livekit.sh)"
else
  echo "install provision render: SKIP shellcheck — shellcheck not available on PATH (explicit skip, not a pass)" >&2
fi

# ── 6. Privileged-DB-credential split (DEPLOY-004) — posture pins ────────────
# require_in/forbid_in target an arbitrary file so the same arms that check
# install.sh can be re-run against planted-regression mutants in section 9
# (non-vacuity: every pin below is proven able to FIRE).
require_in() {
  local file="$1" desc="$2" pattern="$3"
  if ! grep -Fq -- "$pattern" "$file"; then
    echo "install provision render: missing required pattern ($desc): $pattern" >&2
    exit 1
  fi
}
forbid_in() {
  local file="$1" desc="$2" pattern="$3"
  if grep -Fq -- "$pattern" "$file"; then
    echo "install provision render: forbidden pattern present ($desc): $pattern" >&2
    grep -n -- "$pattern" "$file" >&2 || true
    exit 1
  fi
}

config_env_heredoc() { # the runtime-account-readable config.env render body
  sed -n '/^cat > "\$CONFIG_ENV" <<ENV$/,/^ENV$/p' "$1"
}
cred_file_heredoc() { # the root-owned privileged-credential render body
  sed -n '/cat > "\$cred_tmp" <<ENV/,/^ENV$/p' "$1"
}
summary_heredoc() { # the end-of-install summary (paths/modes only, no values)
  sed -n '/^cat <<DONE$/,/^DONE$/p' "$1"
}

# arm_dsn_split_posture <install-sh> — WP-1 placement/ownership pins (r2-1/r3-1).
arm_dsn_split_posture() {
  local target="$1"
  require_in "$target" 'credential directory constant' 'DB_CRED_DIR="$CONFIG_DIR/db-credentials.d"'
  require_in "$target" 'credential file constant' 'DB_CRED_FILE="$DB_CRED_DIR/db-credentials.env"'
  require_in "$target" 'credential render under private umask' '( umask 077'
  require_in "$target" 'credential file heredoc target' 'cat > "$cred_tmp" <<ENV || exit 1'
  require_in "$target" 'credential file mode pinned 0600' 'chmod 600 "$cred_tmp" || exit 1'
  require_in "$target" 'credential file publication' 'mv -fT "$cred_tmp" "$DB_CRED_FILE" || exit 1'
  require_in "$target" 'credential directory mode pinned 0750' 'chmod 0750 "$DB_CRED_DIR"'
  require_in "$target" 'config dir owned root (r3 ancestor — the old setjoin chown is REPLACED)' 'chown root:root "$CONFIG_DIR"'
  require_in "$target" 'config dir mode pinned 0755' 'chmod 0755 "$CONFIG_DIR"'
  require_in "$target" 'credential chain chowned root' 'chown root:root "$DB_CRED_DIR" "$DB_CRED_FILE"'
  require_in "$target" 'credential dir group setjoin' 'chgrp setjoin "$DB_CRED_DIR"'
  require_in "$target" 'entry migration through the real ordering (production root literals)' 'prepare_credential_migration "$CONFIG_DIR" "$DB_CRED_DIR" "$DB_CRED_FILE" "$CONFIG_ENV" render_runtime_units root root setjoin'
  require_in "$target" 'final live-tree namespace assertion' 'verify_db_credentials_namespace "$CONFIG_DIR" "$DB_CRED_DIR" "$DB_CRED_FILE" root root setjoin'
  require_in "$target" 'one-way migration invoked with the rerender hook' 'migrate_privileged_dsn_split "$config_env" "$cred_dir" "$cred_file" "$rerender"'
  require_in "$target" 'entry privileged-dir conversion pins the root-controlled ancestor' 'chown "$root_owner:$root_group" "$ancestor"'
  require_in "$target" 'entry privileged-dir conversion pins 0755' 'chmod 0755 "$ancestor"'
  forbid_in "$target" 'r2-1 withdrawn 0640 form rejected' 'chmod 0640 "$DB_CRED_FILE"'
  forbid_in "$target" 'config dir must never be chowned to the runtime account (whole-directory replacement vector)' 'chown setjoin:setjoin "$CONFIG_DIR"'
  forbid_in "$target" 'credential file must never join the runtime-account chown cohort' 'chown setjoin:setjoin "$CONFIG_DIR" "$CONFIG_ENV"'
  forbid_in "$target" 'privileged keys never rotated via gen_or_keep (rotation stays prompt-gated)' 'gen_or_keep DB_WORKER_DSN'
  forbid_in "$target" 'privileged keys never rotated via gen_or_keep' 'gen_or_keep DB_OWNER_DSN'
  forbid_in "$target" 'privileged keys never rotated via gen_or_keep' 'gen_or_keep DB_DIRECT_OWNER_DSN'
  # The runtime-account-readable config.env heredoc must not carry the keys…
  if config_env_heredoc "$target" | grep -Eq '^DB_WORKER_DSN=|^DB_OWNER_DSN=|^DB_DIRECT_OWNER_DSN='; then
    echo "install provision render: a privileged DSN key is rendered into the runtime-account-readable config.env heredoc — it must live only in \$DB_CRED_FILE" >&2
    exit 1
  fi
  # …and the credential heredoc must carry all three (non-vacuous split).
  local key missing=0
  for key in DB_WORKER_DSN DB_OWNER_DSN DB_DIRECT_OWNER_DSN; do
    cred_file_heredoc "$target" | grep -Eq "^$key=" || missing=1
  done
  if [ "$missing" = "1" ]; then
    echo "install provision render: the privileged credential heredoc does not carry all three of DB_WORKER_DSN/DB_OWNER_DSN/DB_DIRECT_OWNER_DSN" >&2
    exit 1
  fi
  # Consumer sync: templates + upgrade.sh + get_env re-run reads address the
  # new path (r3-2: ALL consumers follow the relocation).
  if grep -Eq '^EnvironmentFile=.*(DB_CREDENTIALS_FILE|CONFIG_ENV)' "$ROOT/deploy/setjoind.service.template"; then
    echo "runtime must never source config.env or the privileged credential file" >&2
    exit 1
  fi
  require_in "$UPGRADE" 'upgrade.sh consumes the relocated credential file' 'DB_CRED_FILE="${SETJOIN_CONFIG_DIR:-/etc/setjoin}/db-credentials.d/db-credentials.env"'
  require_in "$UPGRADE" 'upgrade.sh selection consults the credential file' 'resolve_schema_dsn "$CONFIG_ENV" "$DB_CRED_FILE"'
  require_in "$UPGRADE" 'selection posture defaults pinned to production root literals' 'want_owner="${3:-root}"'
  require_in "$UPGRADE" 'selection runtime group default pinned to setjoin' 'runtime_group="${5:-setjoin}"'
  require_in "$target" 're-run owner-DSN recovery reads the credential file' 'get_cred_env DB_OWNER_DSN'
  require_in "$target" 're-run worker-DSN recovery reads the credential file' 'get_cred_env DB_WORKER_DSN'
  require_in "$ROOT/deploy/setjoind.service.template" 'private auth projection' 'EnvironmentFile={{SETJOIND_AUTH_ENV}}'
  line_of() { grep -nF -- "$1" "$target" | head -1 | cut -d: -f1; }
  local auth_env_line container_line prepare_line
  auth_env_line="$(line_of 'SETJOIND_AUTH_ENV="$CONFIG_DIR/setjoind-auth.env"')"
  container_line="$(line_of 'CONTAINER_BIN="$(detect_container_runtime)"')"
  prepare_line="$(line_of 'prepare_credential_migration "$CONFIG_DIR"')"
  if [ -z "$auth_env_line" ] || [ -z "$container_line" ] || [ -z "$prepare_line" ] ||
    [ "$auth_env_line" -ge "$prepare_line" ] || [ "$container_line" -ge "$prepare_line" ]; then
    echo "install provision render: the entry migration must run AFTER its renderer inputs are assigned (SETJOIND_AUTH_ENV, CONTAINER_BIN) — the real unit renderer refuses a migration-time re-render without them" >&2
    exit 1
  fi
  # Release N+1 (#547): single-DSN permissive mode is retired — install.sh must
  # refuse --permissive-dsn / PERMISSIVE_DSN=1, carry no permissive credential
  # heredoc, and refuse preflight exit code 2.
  forbid_in "$target" 'retired permissive credential heredoc must not exist' \
    'permissive-dsn posture: no constrained roles'
  forbid_in "$target" 'preflight exit 2 advisory branch must not exist' \
    '_preflight_rc" -eq 2'
  require_in "$target" '--permissive-dsn refused with die' \
    'die "--permissive-dsn was retired in Release N+1'
  require_in "$target" 'PERMISSIVE_DSN refused with die' \
    'die "PERMISSIVE_DSN was retired in Release N+1'
}

# arm_wp2_write_posture <install-sh> — WP-2 write-hygiene pins.
arm_wp2_write_posture() {
  local target="$1"
  forbid_in "$target" 'retired credentials' 'UPDATER_'
  require_in "$target" 'umask-077 for backup key' '( umask 077; key_tmp=$(mktemp'
  require_in "$target" 'backup key generated privately' 'openssl rand -hex 32 > "$key_tmp" || exit 1'
  require_in "$target" 'dedicated administrator handoff' 'DB_USER=setjoin_owner'
  require_in "$target" 'pristine bootstrap' 'pg_try_advisory_lock(21322,21840)'
  # ALTER ROLE passwords are stdin-fed only: no argv form anywhere (the
  # /proc/<pid>/cmdline leak class), and the stdin heredoc form exists for
  # all three roles with ON_ERROR_STOP preserved.
  forbid_in "$target" 'ALTER ROLE must never travel in psql -c argv' '-c "ALTER ROLE'
  forbid_in "$target" 'ALTER ROLE must never travel in psql --set argv' '--set" "ALTER ROLE'
  require_in "$target" 'stdin-fed role SQL present' 'admin=(psql -Xw -v ON_ERROR_STOP=1'
  for role in setjoin_app setjoin_worker setjoin_owner; do
    require_in "$target" "$role password set via stdin SQL" "ALTER ROLE $role WITH LOGIN PASSWORD"
  done
}

# arm_redaction <install-sh> <upgrade-sh> — no secret value may reach
# stdout/stderr/argv from either script (regression-pin: already true at
# HEAD; this keeps it true).
arm_redaction() {
  local target="$1" upgrade_target="$2"
  local forbid_re='\$(\{)?(APPROVAL_LINK_SECRET|JWT_SECRET|DB_ENCRYPTION_KEY|AUDIT_HMAC_KEY|INTERNAL_API_KEY|S3_SECRET_KEY|LIVEKIT_API_SECRET|VALKEY_PASSWORD|ASR_TOKEN|APP_PW|WORKER_PW|OWNER_PW|DB_WORKER_DSN|DB_OWNER_DSN|DB_DIRECT_OWNER_DSN|RUNTIME_WORKER_DSN|RUNTIME_DB_DSN|RUNTIME_DIRECT_DSN|DEF_DBDSN|DEF_DIRECT)(\})?\b'
  local script out
  for script in "$target" "$upgrade_target"; do
    {
      sed -n -E '/^[[:space:]]*(info|say|die|echo)[[:space:]]/p' "$script"
      summary_heredoc "$script"
    } >"$tmp/redact-surface.txt"
    out="$(grep -E "$forbid_re" "$tmp/redact-surface.txt" || true)"
    if [ -n "$out" ]; then
      echo "install provision render: a secret variable is expanded into a stdout/stderr-writing context:" >&2
      printf '%s\n' "$out" >&2
      exit 1
    fi
  done
  # The summary block names paths/modes only — pin its shape.
  require_in "$target" 'summary names the credential file path' 'DB_CRED_FILE (mode 0600 root:root'
  # Astra L2-C8 redaction fix: a RECOVERED owner DSN must never be echoed
  # through ask's default-value prompt on an interactive re-run — the two
  # owner-DSN asks pass the recovered-secret marker so the prompt shows only
  # "(configured — Enter to keep)".
  require_in "$target" 'owner DSN prompt default redacted' 'ask DB_DSN        "Owner/admin DB DSN (schema owner; loads + migrates the schema)" "$DEF_DBDSN" "$DEF_DBDSN_RECOVERED"'
  require_in "$target" 'direct owner DSN prompt default redacted' 'ask DB_DIRECT_DSN "Direct owner DB DSN (non-pooled; LISTEN/NOTIFY host)" "$DEF_DIRECT" "$DEF_DIRECT_RECOVERED"'
}

arm_dsn_split_posture "$INSTALL"
arm_wp2_write_posture "$INSTALL"
arm_redaction "$INSTALL" "$UPGRADE"

# ── 7. FUNCTIONAL: namespace guard + one-way migration + upgrade selection ───
# The r2-3/r3-3 contract: the migration and the namespace guard are EXECUTED,
# not inspected (no live PostgreSQL — the migration is pure file surgery).
# The extracted functions run with the LANE'S OWN identity as the expected
# owner/group so the whole guard/migration logic executes unprivileged; the
# production literals (root/root/setjoin) are pinned at the call sites by
# arm_dsn_split_posture above.
fn_harness="$tmp/l2c8-functions.sh"
FX="$tmp/fx"
MG="$FX/mig"
# Sandboxed unit catalog: the REAL compiled catalog with its destinations
# pointed into the sandbox, so the REAL render_runtime_units (real renderers,
# real templates) can execute unprivileged in the lane — no success stub.
sed "s#/etc/systemd/system#$FX/units#g" "$ROOT/deploy/generated/unit-catalog.sh" \
  >"$tmp/catalog-sandbox.sh"
grep -q 'SETJOIN_ALL_UNITS' "$tmp/catalog-sandbox.sh" ||
  {
    echo "install provision render: sandboxed unit catalog is empty" >&2
    exit 1
  }
{
  echo 'set -euo pipefail'
  echo 'OWNER="$(id -un)"'
  echo 'GROUP="$(id -gn)"'
  echo "ROOT='$ROOT'"
  cat <<'HELPERS'
# install.sh's die/info are not extracted; the lane provides the same shapes
# (lib-livekit.sh's own fallbacks yield to these via their command -v guard).
die() { printf 'ERROR: %s\n' "$1" >&2; exit 1; }
info() { printf '    %s\n' "$1"; }
port_stat() { # FILE -> "owner group mode" (GNU first, BSD fallback)
  stat -c '%U %G %a' "$1" 2>/dev/null || stat -f '%Su %Sg %Lp' "$1" 2>/dev/null
}
fn_assert() { # fn_assert <desc> <cmd…> — the command must succeed
  local desc="$1"; shift
  if ! "$@"; then echo "assert failed: $desc" >&2; exit 1; fi
}
fn_assert_not() { # fn_assert_not <desc> <cmd…> — the command must fail
  local desc="$1"; shift
  if "$@"; then echo "assert failed (unexpectedly true): $desc" >&2; exit 1; fi
}
build_ok_chain() { # a well-postured fixture chain for the current identity
  mkdir -p "$1/anc/db-credentials.d"
  : > "$1/anc/db-credentials.d/db-credentials.env"
  # chgrp to the login group explicitly: default group inheritance differs
  # between /tmp (wheel) and /var/folders (staff) on macOS.
  chgrp "$GROUP" "$1/anc" "$1/anc/db-credentials.d" "$1/anc/db-credentials.d/db-credentials.env"
  chmod 755 "$1/anc"
  chmod 750 "$1/anc/db-credentials.d"
  chmod 600 "$1/anc/db-credentials.d/db-credentials.env"
}
HELPERS
  echo 'source "$ROOT/deploy/scripts/lib-livekit.sh"'
  echo "source '$tmp/catalog-sandbox.sh'"
  for fn in verify_db_credentials_namespace restore_db_credentials_namespace \
    ensure_db_credentials_namespace migrate_privileged_dsn_split \
    prepare_credential_migration render_runtime_units; do
    sed -n "/^$fn() {/,/^}$/p" "$INSTALL"
  done
  sed -n '/^resolve_schema_dsn() {/,/^}$/p' "$UPGRADE"
} >"$fn_harness"
for fn in verify_db_credentials_namespace restore_db_credentials_namespace \
  ensure_db_credentials_namespace migrate_privileged_dsn_split \
  prepare_credential_migration render_runtime_units; do
  grep -q "^$fn() {" "$fn_harness" ||
    {
      echo "install provision render: could not extract $fn" >&2
      exit 1
    }
done
grep -q '^resolve_schema_dsn() {' "$fn_harness" ||
  {
    echo "install provision render: could not extract resolve_schema_dsn" >&2
    exit 1
  }
# Each extracted function must be complete (balanced): the harness must parse.
bash -n "$fn_harness" || {
  echo "install provision render: extracted function harness is not bash-clean" >&2
  exit 1
}

fn_case() { # fn_case <name> <body-file> — run a scenario with the harness
  local name="$1" body="$2"
  {
    echo "source '$fn_harness'"
    cat "$body"
  } >"$tmp/fn-case.sh"
  if ! FX="$FX" MG="$MG" bash "$tmp/fn-case.sh" >"$tmp/fn-out.txt" 2>"$tmp/fn-err.txt"; then
    echo "install provision render: functional case FAILED: $name" >&2
    sed 's/^/    /' "$tmp/fn-err.txt" >&2
    exit 1
  fi
}

# Case A — the namespace guard (r3-3): full-chain validation, rename-and-plant,
# restore, refusal without a restorable .old, writable ancestor, widened file,
# symlink plant.
: >"$tmp/case.sh"
cat >>"$tmp/case.sh" <<CASE
guard_accepts_well_postured_chain() {
  build_ok_chain "\$FX/g-ok"
  verify_db_credentials_namespace "\$FX/g-ok/anc" "\$FX/g-ok/anc/db-credentials.d" "\$FX/g-ok/anc/db-credentials.d/db-credentials.env" "\$OWNER" "\$GROUP" "\$GROUP"
}
guard_rejects_rename_and_plant() {
  # r3-3 rename-and-plant: the real directory renamed aside, a substitute
  # planted at the live pathname carrying foreign credentials.
  build_ok_chain "\$FX/g-plant"
  mv "\$FX/g-plant/anc/db-credentials.d" "\$FX/g-plant/anc/db-credentials.d.old"
  mkdir -p "\$FX/g-plant/anc/db-credentials.d"
  chmod 755 "\$FX/g-plant/anc/db-credentials.d"
  printf 'DB_OWNER_DSN=postgres://attacker@evil\n' > "\$FX/g-plant/anc/db-credentials.d/db-credentials.env"
  chmod 644 "\$FX/g-plant/anc/db-credentials.d/db-credentials.env"
  local out
  out="\$(verify_db_credentials_namespace "\$FX/g-plant/anc" "\$FX/g-plant/anc/db-credentials.d" "\$FX/g-plant/anc/db-credentials.d/db-credentials.env" "\$OWNER" "\$GROUP" "\$GROUP" 2>&1)" && return 1
  case "\$out" in *whole-directory*) return 0 ;; *) printf '%s\n' "\$out" >&2; return 1 ;; esac
}
restore_recovers_real_directory() {
  # .old carries the real store; the live pathname carries the plant. The
  # ancestor starts EMPTY apart from them (no pre-built live directory — mv
  # into an existing directory would nest the plant inside it).
  mkdir -p "\$FX/g-restore/anc"
  chgrp "\$GROUP" "\$FX/g-restore/anc"
  chmod 755 "\$FX/g-restore/anc"
  mv "\$FX/g-plant/anc/db-credentials.d.old" "\$FX/g-restore/anc/db-credentials.d.old"
  mv "\$FX/g-plant/anc/db-credentials.d" "\$FX/g-restore/anc/db-credentials.d"
  ensure_db_credentials_namespace "\$FX/g-restore/anc" "\$FX/g-restore/anc/db-credentials.d" "\$FX/g-restore/anc/db-credentials.d/db-credentials.env" "\$OWNER" "\$GROUP" "\$GROUP" || return 1
  verify_db_credentials_namespace "\$FX/g-restore/anc" "\$FX/g-restore/anc/db-credentials.d" "\$FX/g-restore/anc/db-credentials.d/db-credentials.env" "\$OWNER" "\$GROUP" "\$GROUP" || return 1
  fn_assert "restored credential file present" test -f "\$FX/g-restore/anc/db-credentials.d/db-credentials.env"
  fn_assert "planted substitute quarantined, not deleted" \
    test "\$(ls "\$FX/g-restore/anc" | grep -c '^db-credentials.d.planted\.')" -ge 1
}
restore_refuses_without_old() {
  build_ok_chain "\$FX/g-noold"
  mv "\$FX/g-noold/anc/db-credentials.d" "\$FX/g-noold/anc/elsewhere"
  mkdir -p "\$FX/g-noold/anc/db-credentials.d"
  chmod 700 "\$FX/g-noold/anc/db-credentials.d"
  ensure_db_credentials_namespace "\$FX/g-noold/anc" "\$FX/g-noold/anc/db-credentials.d" "\$FX/g-noold/anc/db-credentials.d/db-credentials.env" "\$OWNER" "\$GROUP" "\$GROUP" && return 1
  return 0
}
guard_rejects_writable_ancestor() {
  # r3-3 ancestor arm: a privileged-credential directory beneath a
  # runtime-account-WRITABLE ancestor is rejected at the DIRECTORY level —
  # perfect file posture cannot save it.
  build_ok_chain "\$FX/g-wanc"
  chmod 775 "\$FX/g-wanc/anc"
  local out
  out="\$(verify_db_credentials_namespace "\$FX/g-wanc/anc" "\$FX/g-wanc/anc/db-credentials.d" "\$FX/g-wanc/anc/db-credentials.d/db-credentials.env" "\$OWNER" "\$GROUP" "\$GROUP" 2>&1)" && return 1
  case "\$out" in *whole-directory*) return 0 ;; *) printf '%s\n' "\$out" >&2; return 1 ;; esac
}
guard_rejects_widened_file() {
  build_ok_chain "\$FX/g-wide"
  chmod 644 "\$FX/g-wide/anc/db-credentials.d/db-credentials.env"
  verify_db_credentials_namespace "\$FX/g-wide/anc" "\$FX/g-wide/anc/db-credentials.d" "\$FX/g-wide/anc/db-credentials.d/db-credentials.env" "\$OWNER" "\$GROUP" "\$GROUP" && return 1
  return 0
}
guard_rejects_symlink_file() {
  build_ok_chain "\$FX/g-slink"
  mv "\$FX/g-slink/anc/db-credentials.d/db-credentials.env" "\$FX/g-slink/anc/real.env"
  ln -s "\$FX/g-slink/anc/real.env" "\$FX/g-slink/anc/db-credentials.d/db-credentials.env"
  verify_db_credentials_namespace "\$FX/g-slink/anc" "\$FX/g-slink/anc/db-credentials.d" "\$FX/g-slink/anc/db-credentials.d/db-credentials.env" "\$OWNER" "\$GROUP" "\$GROUP" && return 1
  return 0
}
guard_accepts_well_postured_chain
guard_rejects_rename_and_plant
restore_recovers_real_directory
restore_refuses_without_old
guard_rejects_writable_ancestor
guard_rejects_widened_file
guard_rejects_symlink_file
CASE
fn_case "namespace guard: accept / rename-and-plant / restore / no-.old / writable-ancestor / widened-file / symlink" "$tmp/case.sh"

echo "install provision render: namespace guard functional arms PASS"

# Exercise the conditional call used by install.sh, where errexit is suppressed.
cat >"$tmp/case.sh" <<'CASE'
for fault in scan extract strip backup publish; do
  (
    base="$FX/split failure $fault"
    INSTALL_DIR="$base/install"
    mkdir -p "$INSTALL_DIR/releases/a"
    ln -s releases/a "$INSTALL_DIR/current"
    printf 'KEEP_ME=unchanged\nDB_OWNER_DSN=fixture\n' > "$base/config.env"
    cp "$base/config.env" "$base/original"
    fail_io() { touch "$base/injected"; return 2; }
    scans=0
    grep() {
      if [ "$fault" = scan ]; then fail_io; return; fi
      scans=$((scans + 1))
      if [ "$fault" = extract ] && [ "$scans" = 2 ]; then
        printf 'partial\n'
        fail_io
        return
      fi
      command grep "$@"
    }
    sed() {
      if [ "$fault" = strip ]; then printf 'partial\n'; fail_io; return; fi
      command sed "$@"
    }
    cat() {
      if [ "$fault" = backup ]; then printf 'partial\n'; fail_io; return; fi
      command cat "$@"
    }
    mv() {
      if [ "$fault" = publish ]; then fail_io; return; fi
      command mv "$@"
    }
    rerender() { touch "$base/rendered"; }
    fn_assert_not "split must reject $fault failure" prepare_credential_migration \
      "$base" "$base/cred.d" "$base/cred.d/db-credentials.env" "$base/config.env" rerender "$OWNER" "$GROUP" "$GROUP"
    test -f "$base/injected"
    cmp "$base/original" "$base/config.env"
    test ! -e "$base/rendered"
    if [ "$fault" = publish ]; then
      cmp "$base/original" "$base/cred.d"/config.env.pre-dsn-split.*
    else
      test -z "$(find "$base" -name 'config.env.pre-dsn-split.*')"
    fi
    test -z "$(find "$base" -name 'config.env.??????' -o -name 'db-credentials.env*')"
  )
done
CASE
fn_case "split I/O failures preserve the sole source and publish nothing" "$tmp/case.sh"

# Case B — the REAL legacy-migration ordering (r2-3 + Astra impl-HOLD): the
# migration runs through prepare_credential_migration — entry validation,
# privileged-dir conversion FIRST, then the exactly-once split — and its unit
# re-render is the REAL render_runtime_units over the REAL templates (only
# the catalog destinations are sandboxed): no success stub. The renderer
# inputs the installer assigns before the entry migration call are assigned
# here FIRST; the no-SETJOIND_AUTH_ENV arm proves the real renderer refuses the state
# the old ordering produced.
: >"$tmp/case.sh"
cat >>"$tmp/case.sh" <<CASE
# Renderer inputs — assigned BEFORE any migrate call, exactly as the
# installer's entry block does (SETJOIND_AUTH_ENV and CONTAINER_BIN included).
INSTALL_DIR="\$MG/opt"
DATA_DIR="\$MG/var"
CONFIG_ENV="\$MG/config.env"
SETJOIND_AUTH_ENV="\$MG/setjoind-auth.env"
SETJOIND_ENV="\$MG/setjoind.env"
DB_CREDENTIALS_FILE="\$MG/cred.d/db-credentials.env"
MEET_ENABLED=true
CONTAINER_BIN="/bin/echo"
mkdir -p "\$FX/units"

build_old_layout() {
  rm -rf "\$MG"
  mkdir -p "\$MG"
  # A LEGACY pre-split install has NO credential chain yet — the migration
  # creates it inside the converted (root-controlled) ancestor. The old
  # fixture pre-created the directory and used a success rerender stub,
  # masking both entry-ordering bugs this case now executes.
  cat > "\$MG/config.env" <<CFG
# setjoin single-node config — pre-split layout fixture
HOSTNAME=mail.example.com
DB_DSN=postgres://setjoin_app:apppw@10.0.0.5:5432/mailserver?sslmode=disable
DB_DIRECT_DSN=postgres://setjoin_app:apppw@10.0.0.9:5432/mailserver
DB_WORKER_DSN=postgres://setjoin_worker:workerpw@10.0.0.5:5432/mailserver?sslmode=disable
DB_OWNER_DSN=postgres://mail:ownerpw@10.0.0.5:5432/mailserver?sslmode=disable
DB_DIRECT_OWNER_DSN=postgres://mail:ownerpw@10.0.0.9:5432/mailserver
JWT_SECRET=jwtvalue
KEEP_ME=untouched
CFG
}
build_old_layout
# A fresh preseed must survive interruption after migration and before
# adoption, without publishing units tied to a nonexistent release.
prepare_credential_migration "\$MG" "\$MG/cred.d" "\$DB_CREDENTIALS_FILE" "\$CONFIG_ENV" render_runtime_units "\$OWNER" "\$GROUP" "\$GROUP"
fn_assert_not "preseed migration did not publish a unit" test -e "\$FX/units/setjoind.service"
fn_assert "preseed leaves retryable layout" check_setjoind_layout "\$FX/units" "\$INSTALL_DIR"
fn_assert "migration pins credentials at creation" verify_db_credentials_namespace "\$MG" "\$MG/cred.d" "\$DB_CREDENTIALS_FILE" "\$OWNER" "\$GROUP" "\$GROUP"
prepare_credential_migration "\$MG" "\$MG/cred.d" "\$DB_CREDENTIALS_FILE" "\$CONFIG_ENV" render_runtime_units "\$OWNER" "\$GROUP" "\$GROUP"
fn_assert_not "retry did not publish a unit" test -e "\$FX/units/setjoind.service"
build_old_layout
mkdir -p "\$INSTALL_DIR/releases/a"
ln -s releases/a "\$INSTALL_DIR/current"
cp "\$MG/config.env" "\$MG/config.env.original"
prepare_credential_migration "\$MG" "\$MG/cred.d" "\$DB_CREDENTIALS_FILE" "\$CONFIG_ENV" render_runtime_units "\$OWNER" "\$GROUP" "\$GROUP" \\
  || { echo "migration returned non-zero on the old-layout fixture" >&2; exit 1; }
cred="\$MG/cred.d/db-credentials.env"
# The REAL renderer ran: every base unit exists at the sandboxed destination.
for u in setjoin-valkey setjoin-sfu setjoin-egress setjoind; do
  fn_assert "real render_runtime_units produced \$u.service" test -f "\$FX/units/\$u.service"
done
# The rendered server unit never loads broad config.env or db-credentials.env.
gw="\$FX/units/setjoind.service"
fn_assert "rendered server unit carries no privileged credential file" test -z "\$(grep -F "\$DB_CREDENTIALS_FILE" "\$gw" || true)"
fn_assert "rendered server unit carries no broad config.env" test -z "\$(grep -F "\$CONFIG_ENV" "\$gw" || true)"
fn_assert "rendered server unit uses a dedicated auth projection" grep -Fxq "EnvironmentFile=\$SETJOIND_AUTH_ENV" "\$gw"
fn_assert "rendered server unit uses a dedicated public projection" grep -Fxq "EnvironmentFile=\$SETJOIND_ENV" "\$gw"
# The privileged-dir conversion ran FIRST: the ancestor is at the
# root-controlled posture, and only then was the credential file born in it.
fn_assert "entry conversion pinned the ancestor 0755" test "\$(port_stat "\$MG" | awk '{print \$3}')" = "755"
fn_assert "entry conversion pinned the ancestor to the root identity" test "\$(port_stat "\$MG" | awk '{print \$1}')" = "\$OWNER"
fn_assert "exactly one timestamped backup inside the root-controlled dir" \\
  test "\$(find "\$MG/cred.d" -maxdepth 1 -name 'config.env.pre-dsn-split.*' | wc -l | tr -d ' ')" = "1"
backup="\$(find "\$MG/cred.d" -maxdepth 1 -name 'config.env.pre-dsn-split.*')"
fn_assert "backup is a byte-identical copy of the pre-split config.env" cmp -s "\$MG/config.env.original" "\$backup"
fn_assert "backup mode 0600" test "\$(port_stat "\$backup" | awk '{print \$3}')" = "600"
fn_assert "credential file mode 0600" test "\$(port_stat "\$cred" | awk '{print \$3}')" = "600"
for kv in \\
  'DB_WORKER_DSN=postgres://setjoin_worker:workerpw@10.0.0.5:5432/mailserver?sslmode=disable' \\
  'DB_OWNER_DSN=postgres://mail:ownerpw@10.0.0.5:5432/mailserver?sslmode=disable' \\
  'DB_DIRECT_OWNER_DSN=postgres://mail:ownerpw@10.0.0.9:5432/mailserver'; do
  fn_assert "credential file carries the migrated value byte-identical: \${kv%%=*}" grep -Fqx -- "\$kv" "\$cred"
done
fn_assert_not "config.env no longer carries DB_WORKER_DSN" grep -q '^DB_WORKER_DSN=' "\$MG/config.env"
fn_assert_not "config.env no longer carries DB_OWNER_DSN" grep -q '^DB_OWNER_DSN=' "\$MG/config.env"
fn_assert_not "config.env no longer carries DB_DIRECT_OWNER_DSN" grep -q '^DB_DIRECT_OWNER_DSN=' "\$MG/config.env"
fn_assert "config.env keeps the app-role DSN" grep -Fq 'DB_DSN=postgres://setjoin_app:apppw@10.0.0.5' "\$MG/config.env"
fn_assert "config.env keeps unrelated lines byte-intact" grep -Fqx 'KEEP_ME=untouched' "\$MG/config.env"
fn_assert "config.env keeps its comment lines" grep -Fq 'pre-split layout fixture' "\$MG/config.env"
fn_assert "app-tier secret stays in config.env" grep -Fqx 'JWT_SECRET=jwtvalue' "\$MG/config.env"

# Second run through the FULL entry ordering — exactly-once: the chain now
# exists and strict validation must accept it. (Production pins the final
# ownership root:root / root:setjoin at the posture block; the lane fixture
# pins its own identity equivalently before the strict re-check.)
chgrp "\$GROUP" "\$MG" "\$MG/cred.d" "\$cred" "\$backup" 2>/dev/null
before_md5="\$(md5 -q "\$cred" 2>/dev/null || md5sum "\$cred" | awk '{print \$1}')"
prepare_credential_migration "\$MG" "\$MG/cred.d" "\$cred" "\$CONFIG_ENV" render_runtime_units "\$OWNER" "\$GROUP" "\$GROUP" \\
  || { echo "second migration run returned non-zero" >&2; exit 1; }
fn_assert "still exactly one backup after the second run" \\
  test "\$(find "\$MG/cred.d" -maxdepth 1 -name 'config.env.pre-dsn-split.*' | wc -l | tr -d ' ')" = "1"
after_md5="\$(md5 -q "\$cred" 2>/dev/null || md5sum "\$cred" | awk '{print \$1}')"
fn_assert "credential values byte-identical after the second run" test "\$before_md5" = "\$after_md5"

# Partial state — credential file exists AND keys still in config.env: dies
# loud with the named repair command (never silently reconciles).
printf 'DB_OWNER_DSN=postgres://mail:different@10.9.9.9/db\n' > "\$cred"
printf 'DB_OWNER_DSN=postgres://mail:ownerpw@10.0.0.5:5432/mailserver\n' >> "\$MG/config.env"
out="\$(prepare_credential_migration "\$MG" "\$MG/cred.d" "\$cred" "\$CONFIG_ENV" render_runtime_units "\$OWNER" "\$GROUP" "\$GROUP" 2>&1)" && {
  echo "partial-state migration did NOT refuse" >&2
  exit 1
}
case "\$out" in
  *pre-dsn-split*repair*|*repair*pre-dsn-split*) : ;;
  *) printf '%s\n' "\$out" >&2; echo "partial-state refusal does not name the repair" >&2; exit 1 ;;
esac

# The regression the old success stub masked: a migration-time re-render
# WITHOUT SETJOIND_AUTH_ENV assigned must fail loud in the REAL renderer — which is
# why the installer assigns SETJOIND_AUTH_ENV (and CONTAINER_BIN) before it invokes
# the migration.
renderer_rejects_unassigned_auth_env() {
  local mg2="\$FX/noauth"
  rm -rf "\$mg2"; mkdir -p "\$mg2"
  INSTALL_DIR="\$mg2/opt"
  mkdir -p "\$INSTALL_DIR/releases/b"
  ln -s releases/b "\$INSTALL_DIR/current"
  DATA_DIR="\$mg2/var"
  CONFIG_ENV="\$mg2/config.env"
  SETJOIND_AUTH_ENV=""
  DB_CREDENTIALS_FILE="\$mg2/cred.d/db-credentials.env"
  MEET_ENABLED=true
CONTAINER_BIN="/bin/echo"
  printf 'DB_OWNER_DSN=postgres://mail:ownerpw@h/db\n' > "\$CONFIG_ENV"
  local out
  out="\$(prepare_credential_migration "\$mg2" "\$mg2/cred.d" "\$DB_CREDENTIALS_FILE" "\$CONFIG_ENV" render_runtime_units "\$OWNER" "\$GROUP" "\$GROUP" 2>&1)" && return 1
  case "\$out" in
    *SETJOIND_AUTH_ENV*) : ;;
    *) printf '%s\n' "\$out" >&2; return 1 ;;
  esac
}
renderer_rejects_unassigned_auth_env

# Entry validation accepts the setjoin-owned pre-split ancestor (that state
# IS the migration input), converts it FIRST, and fabricates no chain.
entry_accepts_legacy_pre_split_state() {
  local anc="\$FX/legacy-anc"
  rm -rf "\$anc"; mkdir -p "\$anc"
  chgrp "\$GROUP" "\$anc"; chmod 700 "\$anc"
  printf 'DB_DSN=postgres://setjoin_app:app@h/db\n' > "\$anc/config.env"
  CONFIG_ENV="\$anc/config.env"
  DB_CREDENTIALS_FILE="\$anc/db-credentials.d/db-credentials.env"
  prepare_credential_migration "\$anc" "\$anc/db-credentials.d" "\$DB_CREDENTIALS_FILE" "\$CONFIG_ENV" render_runtime_units "\$OWNER" "\$GROUP" "\$GROUP" || return 1
  fn_assert "entry converted the legacy ancestor to 0755" test "\$(port_stat "\$anc" | awk '{print \$3}')" = "755"
  fn_assert "entry converted the legacy ancestor to the root identity" test "\$(port_stat "\$anc" | awk '{print \$1}')" = "\$OWNER"
  fn_assert "no credential chain was fabricated for a key-less legacy config" test ! -e "\$anc/db-credentials.d"
}
entry_accepts_legacy_pre_split_state

# …but legacy tolerance does NOT extend to a credential chain that already
# exists under a non-root-controlled ancestor: that is the
# whole-directory-replacement shape, and the strict validation must refuse.
entry_refuses_chain_under_unconverted_ancestor() {
  build_ok_chain "\$FX/lc"
  chmod 775 "\$FX/lc/anc"
  local out
  out="\$(prepare_credential_migration "\$FX/lc/anc" "\$FX/lc/anc/db-credentials.d" "\$FX/lc/anc/db-credentials.d/db-credentials.env" "\$FX/lc/anc/config.env" render_runtime_units "\$OWNER" "\$GROUP" "\$GROUP" 2>&1)" && return 1
  case "\$out" in
    *whole-directory*) : ;;
    *) printf '%s\n' "\$out" >&2; return 1 ;;
  esac
}
entry_refuses_chain_under_unconverted_ancestor

# r2-3.5: upgrade credential selection EXECUTED against the split layout —
# the credential file's owner tier wins over the stale config.env copy.
resolve_schema_dsn "\$MG/config.env" "\$cred" "\$OWNER" "\$GROUP" "\$GROUP" > "\$FX/schema-dsn.txt" \\
  || { echo "resolve_schema_dsn refused a valid split layout" >&2; exit 1; }
fn_assert "schema DSN resolves to the owner credential from the new file (cred preferred over config)" \\
  grep -Fx 'postgres://mail:different@10.9.9.9/db' "\$FX/schema-dsn.txt"

# Consumer-refuse arm: a widened credential file and a planted substitute
# directory are refused, never used (whole-directory replacement named).
build_ok_chain "\$FX/split-ok"
printf 'DB_WORKER_DSN=w\nDB_OWNER_DSN=postgres://mail:ownerpw@10.0.0.5:5432/mailserver\n' > "\$FX/split-ok/anc/db-credentials.d/db-credentials.env"
resolve_schema_dsn /nonexistent/config.env "\$FX/split-ok/anc/db-credentials.d/db-credentials.env" "\$OWNER" "\$GROUP" "\$GROUP" > "\$FX/schema-dsn2.txt" \\
  || { echo "resolve_schema_dsn refused a valid split layout (preference probe)" >&2; exit 1; }
fn_assert "owner tier preferred from the credential file" \\
  grep -Fx 'postgres://mail:ownerpw@10.0.0.5:5432/mailserver' "\$FX/schema-dsn2.txt"
chmod 644 "\$FX/split-ok/anc/db-credentials.d/db-credentials.env"
resolve_schema_dsn /nonexistent/config.env "\$FX/split-ok/anc/db-credentials.d/db-credentials.env" "\$OWNER" "\$GROUP" "\$GROUP" >/dev/null 2>&1 && {
  echo "resolve_schema_dsn trusted a widened (0644) credential file" >&2
  exit 1
}
chmod 600 "\$FX/split-ok/anc/db-credentials.d/db-credentials.env"
chmod 770 "\$FX/split-ok/anc/db-credentials.d"
out="\$(resolve_schema_dsn /nonexistent/config.env "\$FX/split-ok/anc/db-credentials.d/db-credentials.env" "\$OWNER" "\$GROUP" "\$GROUP" 2>&1 >/dev/null)" && {
  echo "resolve_schema_dsn trusted a substituted credential directory" >&2
  exit 1
}
case "\$out" in *whole-directory*) : ;; *) printf '%s\n' "\$out" >&2; echo "substitute refusal does not name whole-directory replacement" >&2; exit 1 ;; esac

# The runtime app tier can never stand in for the missing owner credential.
mkdir -p "\$FX/legacy"
printf 'DB_DSN=postgres://mail:owner@h/db\n' > "\$FX/legacy/config.env"
if resolve_schema_dsn "\$FX/legacy/config.env" "\$FX/legacy/absent-cred" "\$OWNER" "\$GROUP" "\$GROUP" > "\$FX/schema-dsn3.txt" 2>/dev/null; then
  echo 'resolve_schema_dsn trusted an app credential for schema operations' >&2
  exit 1
fi
[ ! -s "\$FX/schema-dsn3.txt" ] || exit 1
CASE
fn_case "real-ordering migration: convert-first + real render / second run / partial state / no-SETJOIND_AUTH_ENV refuse / upgrade selection / reject missing owner" "$tmp/case.sh"

echo "install provision render: migration + selection functional arms PASS"

# ── 8. Non-vacuity (r1 WP-3 / r3-3): planted regressions must FIRE ───────────
# expect_fire DESC ARM MUST-NAME AWK-PROG — apply a planted regression to a
# copy of install.sh and require the named arm to FIRE (non-zero exit) with a
# message containing MUST-NAME. A planted regression the lane does not flag is
# a lane failure.
expect_fire() {
  local desc="$1" arm="$2" must_name="$3" prog="$4" out
  awk "$prog" "$INSTALL" >"$tmp/mutant.sh"
  out="$("$arm" "$tmp/mutant.sh" "$tmp/mutant.sh" 2>&1)" && {
    echo "install provision render: NON-VACUITY FAILURE — arm $arm did NOT fire on the planted regression: $desc" >&2
    exit 1
  }
  case "$out" in
    *"$must_name"*) : ;;
    *)
      echo "install provision render: arm $arm fired on '$desc' but did not name it (wanted: $must_name); got: $out" >&2
      exit 1
      ;;
  esac
  echo "install provision render: mutant fired as required ($desc)"
}

# Plant 1 (WP-2): every creation-time umask removed → the write-posture arm
# fires naming the umask pattern. (sub+print explicit: default printing is
# not portable across awks when rules carry actions.)
expect_fire 'secret writes outside the umask-077 pattern' arm_wp2_write_posture 'umask-077' \
  '{ sub(/\( umask 077/, "            :"); print }'

# Plant 2 (WP-2): an ALTER ROLE password moved back into psql argv → the arm
# fires naming the argv form.
expect_fire 'ALTER ROLE password in psql -c argv' arm_wp2_write_posture 'argv' \
  '{ print } /^ALTER ROLE setjoin_app/ { print "psql -c \"ALTER ROLE x\" >/dev/null" }'

# Plant 3 (WP-1): a privileged key rendered back into the config.env heredoc →
# the posture arm fires naming the heredoc.
expect_fire 'privileged DSN key rendered back into config.env' arm_dsn_split_posture 'config.env heredoc' \
  '{ print } /^DB_MAX_CONNS=10$/ { print "DB_OWNER_DSN=$DB_DSN" }'

# Plant 4 (WP-1/r3): the ancestor chown reverted to the runtime account → the
# posture arm fires naming the whole-directory-replacement vector.
expect_fire 'config dir chown reverted to setjoin:setjoin' arm_dsn_split_posture 'whole-directory' \
  '{ print } /chown root:root "\$CONFIG_DIR"$/ { print "chown setjoin:setjoin \"$CONFIG_DIR\"" }'

# Plant 5 (WP-1): the credential file mode pin removed → the arm fires naming
# the missing pattern.
expect_fire 'credential file mode pin removed' arm_dsn_split_posture 'missing required pattern' \
  '/^[[:space:]]*chmod 600 "\$cred_tmp"/ { next } { print }'

# Plant 6 (redaction): a secret value echoed to the operator → the redaction
# arm fires naming the variable.
expect_fire 'secret value expanded into an info line' arm_redaction 'JWT_SECRET' \
  '/^say "Secrets"$/ { print "info \"your jwt secret is $JWT_SECRET\"" }'

# Plant 7 (Astra L2-C8 redaction): the recovered-secret marker dropped from
# the owner-DSN ask → the recovered DSN would echo through ask's
# default-value prompt again.
expect_fire 'recovered-DSN prompt default un-redacted' arm_redaction 'prompt default redacted' \
  '/^ask DB_DSN/ { sub(/ "\$DEF_DBDSN_RECOVERED"$/, ""); print; next } { print }'

# Plant 8 (Release N+1 #547): re-introducing an exit-2 advisory branch for
# mailctl schema preflight → the arm fires — Release N+1 refuses any non-zero
# preflight exit.
expect_fire 'preflight exit 2 advisory branch planted' arm_dsn_split_posture 'preflight exit 2 advisory branch must not exist' \
  '/if \[ "\$_preflight_rc" -ne 0 \]; then/ { print "if [ \"$_preflight_rc\" -eq 2 ]; then info warn; fi" } { print }'

# Live refusal check (Release N+1 #547): real install.sh refuses both
# --permissive-dsn and PERMISSIVE_DSN=1 immediately before touching host state.
_perm_out=""
if _perm_out="$(bash "$INSTALL" --permissive-dsn 2>&1)"; then
  echo "install provision render: install.sh --permissive-dsn succeeded instead of refusing" >&2
  exit 1
fi
printf '%s\n' "$_perm_out" | grep -Fq -- '--permissive-dsn was retired' || {
  echo "install provision render: unexpected --permissive-dsn output: $_perm_out" >&2
  exit 1
}
if _perm_out="$(PERMISSIVE_DSN=1 bash "$INSTALL" 2>&1)"; then
  echo "install provision render: PERMISSIVE_DSN=1 install.sh succeeded instead of refusing" >&2
  exit 1
fi
printf '%s\n' "$_perm_out" | grep -Fq -- 'PERMISSIVE_DSN was retired' || {
  echo "install provision render: unexpected PERMISSIVE_DSN=1 output: $_perm_out" >&2
  exit 1
}

# R2-P1 + R2-P3: verify authserver.public_url runs before unset PGPASSWORD and
# development bootstrap installs write bootstrap.json before hashing.
(
  pub_block="$(sed -n '/^if \[ -L "\$INSTALL_DIR\/current" \]; then persist_db_credentials; fi$/,/^info "Database ready\."$/p' "$INSTALL")"
  printf '%s\n' "$pub_block" | grep -Fq "authserver.public_url" || {
    echo "install provision render: missing authserver.public_url block" >&2
    exit 1
  }
  unset_line="$(printf '%s\n' "$pub_block" | grep -n '^unset PGPASSWORD$' | tail -n 1 | cut -d: -f1)"
  sql_end_line="$(printf '%s\n' "$pub_block" | grep -n '^SQL$' | head -n 1 | cut -d: -f1)"
  [ -n "$unset_line" ] && [ -n "$sql_end_line" ] && [ "$unset_line" -gt "$sql_end_line" ] || {
    echo "install provision render: unset PGPASSWORD ran before authserver.public_url SQL completed" >&2
    exit 1
  }
  [ "$(printf '%s\n' "$pub_block" | grep -c '^unset PGPASSWORD$')" -eq 1 ] || {
    echo "install provision render: unexpected duplicate unset PGPASSWORD" >&2
    exit 1
  }
  mkdir -p "$tmp/pg-bin"
  cat >"$tmp/pg-bin/psql" <<'SH'
#!/usr/bin/env bash
set -euo pipefail
[ -n "${PGPASSWORD:-}" ] || { echo "missing PGPASSWORD for authserver.public_url" >&2; exit 1; }
cat >/dev/null
SH
  chmod 0755 "$tmp/pg-bin/psql"
  printf '%s\n' "$pub_block" | sed -n '/^psql -h "\$DB_HOST"/,/^unset PGPASSWORD$/p' >"$tmp/pub-sql.sh"
  grep -Fq "authserver.public_url" "$tmp/pub-sql.sh" || {
    echo "install provision render: failed to isolate authserver.public_url SQL" >&2
    exit 1
  }
  PATH="$tmp/pg-bin:$PATH" PGPASSWORD="scram-test-pw" DB_HOST="127.0.0.1" DB_PORT="5432" \
    DB_USER="setjoin_owner" DB_NAME="setjoin" HOSTNAME="mail.example.com" \
    bash -c '
      set -euo pipefail
      source "$1"
      [ -z "${PGPASSWORD+x}" ] || { echo "PGPASSWORD still set after SQL" >&2; exit 1; }
    ' _ "$tmp/pub-sql.sh"
  boot_block="$(sed -n '/if \[ -z "\$PACKAGE_RELEASE" \]; then/,/mv -T "\$generation" "\$dest"/p' "$INSTALL")"
  printf '%s\n' "$boot_block" | grep -Fq 'setjoin.bootstrap.v2' || {
    echo "install provision render: missing bootstrap.json metadata" >&2
    exit 1
  }
  boot_line="$(printf '%s\n' "$boot_block" | grep -n 'bootstrap\.json' | head -n 1 | cut -d: -f1)"
  hash_line="$(printf '%s\n' "$boot_block" | grep -n 'sha256sum' | head -n 1 | cut -d: -f1)"
  [ -n "$boot_line" ] && [ -n "$hash_line" ] && [ "$boot_line" -lt "$hash_line" ] || {
    echo "install provision render: bootstrap.json must be written before hashing" >&2
    exit 1
  }
)

# R3-P1: verify fresh default rendering sets SETJOIN_CONTROL_SOCKET and setup-control
# in config.env and setjoind.env while federation.env filters setup-control out.
(
  workers_block="$(sed -n '/^RUST_WORKERS_ON="\${RUST_WORKERS_ON:-/,/^# Preserve configured loopback/p' "$INSTALL" | sed '$d')"
  printf '%s\n' "$workers_block" >"$tmp/r3-workers.sh"
  grep -Fq 'setup-control' "$tmp/r3-workers.sh" || {
    echo "install provision render: RUST_WORKERS_ON block missing setup-control" >&2
    exit 1
  }
  config_body="$(sed -n '/^cat > "\$CONFIG_ENV" <<ENV$/,/^ENV$/p' "$INSTALL")"
  printf '%s\n' "$config_body" | grep -Fq 'SETJOIN_CONTROL_SOCKET=/run/setjoin/control.sock' || {
    echo "install provision render: config.env heredoc missing SETJOIN_CONTROL_SOCKET=/run/setjoin/control.sock" >&2
    exit 1
  }

  source "$ROOT/deploy/scripts/lib-livekit.sh"
  # shellcheck source=/dev/null
  source <(sed -n '/^get_env_from() {/,/^get_env() /p' "$INSTALL")
  r3_dir="$tmp/r3-p1"
  mkdir -p "$r3_dir"

  # Fresh default rendering (no prior config.env, no RUST_WORKERS_ON override).
  CONFIG_ENV="$r3_dir/config.env"
  RUST_WORKERS_ON=""
  source "$tmp/r3-workers.sh"
  cat >"$CONFIG_ENV" <<ENV
SETJOIN_CONTROL_SOCKET=/run/setjoin/control.sock
RUST_WORKERS_ON=$RUST_WORKERS_ON
ENV
  grep -Fxq 'SETJOIN_CONTROL_SOCKET=/run/setjoin/control.sock' "$CONFIG_ENV"
  grep -Fxq 'RUST_WORKERS_ON=federation-residue-reap,setup-control' "$CONFIG_ENV"

  SETJOIND_ENV="$r3_dir/setjoind.env"
  FEDERATION_ENV="$r3_dir/federation.env"
  GATEWAY_LISTEN="127.0.0.1:8090"
  GATEWAY_TRUSTED_PROXIES="127.0.0.1"
  render_setjoind_env "$SETJOIND_ENV"
  render_federation_env "$FEDERATION_ENV" "$CONFIG_ENV" "$r3_dir/missing-cred.env"

  grep -Fxq 'SETJOIN_CONTROL_SOCKET=/run/setjoin/control.sock' "$SETJOIND_ENV"
  grep -Fxq 'RUST_WORKERS_ON="federation-residue-reap,setup-control"' "$SETJOIND_ENV"
  grep -Fxq 'RUST_WORKERS_ON=federation-residue-reap' "$FEDERATION_ENV"
  if grep -Fq 'setup-control' "$FEDERATION_ENV" || grep -Fq 'SETJOIN_CONTROL_SOCKET' "$FEDERATION_ENV"; then
    echo "install provision render: federation.env leaked setup-control or SETJOIN_CONTROL_SOCKET" >&2
    exit 1
  fi

  # Re-run preserving operator-configured workers without duplicating setup-control.
  printf 'RUST_WORKERS_ON=custom-worker,setup-control\n' >"$CONFIG_ENV"
  RUST_WORKERS_ON=""
  source "$tmp/r3-workers.sh"
  [ "$RUST_WORKERS_ON" = "custom-worker,setup-control,federation-residue-reap" ] || {
    echo "install provision render: unexpected preserved RUST_WORKERS_ON='$RUST_WORKERS_ON'" >&2
    exit 1
  }

  # Quoting in an EnvironmentFile must not become part of a worker or address.
  cat >"$CONFIG_ENV" <<'ENV'
RUST_WORKERS_ON="custom-worker,setup-control"
GATEWAY_LISTEN="127.0.0.1:18090"
GATEWAY_HTTPS_LISTEN=':18443'
ENV
  unset RUST_WORKERS_ON GATEWAY_LISTEN GATEWAY_HTTPS_LISTEN
  source "$tmp/r3-workers.sh"
  source <(sed -n -E '/^GATEWAY_(HTTPS_)?LISTEN="/p' "$INSTALL")
  [ "$RUST_WORKERS_ON" = "custom-worker,setup-control,federation-residue-reap" ]
  [ "$GATEWAY_LISTEN" = '127.0.0.1:18090' ]
  [ "$GATEWAY_HTTPS_LISTEN" = ':18443' ]
)

echo "install provision render: PASS"
