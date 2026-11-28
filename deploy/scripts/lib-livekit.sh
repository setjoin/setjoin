#!/usr/bin/env bash
# lib-livekit.sh — Meet B1 Task 14: provisions the setjoin-sfu (LiveKit)
# sidecar. Sourced by install.sh; also sourced standalone by
# test-livekit-render.sh so the render logic gets a real test without
# invoking the whole (root-only) installer.
#
# Two functions:
#   install_livekit_binary DEST  — download+checksum-verify+chmod the pinned
#     livekit-server v1.13.5 release binary (spike §6.1/§6.2). Re-run safe.
#   render_livekit_yaml TEMPLATE OUTFILE — substitute the {{NAME}}/
#     {{NAME|default}} tokens in livekit.yaml.template, gating turn.enabled
#     on the TURN cert pair's presence on disk (eng BLOCKER #1: LiveKit
#     refuses to start TURN/TLS without both PEMs — a missing pair must
#     degrade to no-TURN, never no-SFU).
#
# Callers set HOSTNAME / LIVEKIT_API_SECRET / VALKEY_PASSWORD (required) and
# may set RTC_PORT_START / RTC_PORT_END / USE_EXTERNAL_IP / TURN_CERT /
# TURN_KEY (all optional, template-defaulted) as plain shell variables
# before calling render_livekit_yaml.
#
# Meet B2 adds three more functions (Task 9, D7/§3.3):
#   detect_container_runtime — podman first, docker fallback; called ONCE at
#     install time and baked into the setjoin-egress unit — no runtime
#     autodetect at service start.
#   render_egress_yaml TEMPLATE OUTFILE — same {{NAME}} substitution genre
#     for egress.yaml.template.
#   render_egress_unit TEMPLATE OUTFILE — same genre for
#     setjoin-egress.service.template (a rendered unit, not sed-rewritten
#     like the Go units — the container binary path + image ref are
#     install-time facts).
#   provision_valkey_conf OUTFILE — writes the loopback-only, no-persistence
#     Valkey config (law 3: same password as livekit.yaml/egress.yaml).
#
# Meet B3 (Task 16) adds four more functions for the OPTIONAL captions
# sidecar pair (setjoin-asr-bot + setjoin-funasr — unlike the SFU/Valkey/
# Egress trio above, gated behind install.sh's MEET_CAPTIONS_ENABLED
# prompt, not installed unconditionally):
#   render_asrbot_unit / render_funasr_unit — the render_egress_unit genre
#     for the two new units.
#   render_asrbot_env TEMPLATE OUTFILE — the render_egress_yaml genre for
#     asrbot.env.template; requires ASR_TOKEN (the control-API bearer
#     secret, B3 Task 18 pipeline-review finding 1) and additionally refuses
#     a non-loopback ASR_LISTEN.
#   install_funasr_models DEST — download+sha256-verify the pinned FunASR
#     streaming-model weight files, the install_livekit_binary discipline.
# See each function's own comment for the honesty-ledger scope note (only
# ONE model is pinned by this task — the plan's own naming).
#
# Arch review #A11 (2026-07-16): converges the remaining 4 native/static
# units (mailserver, authserver, setjoin-sfu, setjoin-valkey) onto this SAME
# tested {{TOKEN}} seam, replacing install.sh's bespoke `sed` rewrites (0
# tests, fail-OPEN on a stale pattern — a sed that stops matching silently
# installs a wrong-user/wrong-path unit) — plus the asr-bot two-pass hybrid
# (render, THEN a separate User/Group sed pass), now a single render call
# like every other unit:
#   render_mailserver_unit / render_authserver_unit / render_sfu_unit /
#     render_valkey_unit — the render_egress_unit genre for
#     mailserver.service.template / authserver.service.template /
#     setjoin-sfu.service.template / setjoin-valkey.service.template.
# This file is no longer LiveKit-specific — it is the general deploy-unit
# render library (kept as lib-livekit.sh; renaming would be a large-blast-
# radius change for a comment-only motivation).

_LIB_LIVEKIT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
LIVEKIT_VERSION="1.13.5"
# Hard-coded SHA-256 digests published for the official v1.13.5 GitHub release
# assets (verified through the release API on 2026-08-04). Never trust a
# runtime-fetched checksums
# file for this — that would just move the trust root to whatever served it.
LIVEKIT_SHA256_AMD64="c020fac437b7cc9b776eef1ad5ea8af77be9acfa07602eca20a3a44930dfbc70"
LIVEKIT_SHA256_ARM64="332015305518765fe05bad74fc3a9d9583e635e7dd130de3c4fc563d69c550f3"

# _lk_say — falls back to plain echo if the caller (install.sh) hasn't
# defined its own `info`/`die` helpers (e.g. when this file is sourced
# standalone by the test script).
if ! declare -F info >/dev/null 2>&1; then info() { printf '    %s\n' "$1"; }; fi
if ! command -v die  >/dev/null 2>&1; then die()  { printf 'ERROR: %s\n' "$1" >&2; exit 1; }; fi

# _validate_port PORT — validates a decimal TCP port in 1..=65535.
_validate_port() {
  local p="${1:-}"
  [[ "$p" =~ ^[0-9]{1,5}$ ]] || return 1
  local n=$((10#$p))
  [ "$n" -ge 1 ] && [ "$n" -le 65535 ]
}

# rewrite_pinned_image_registry IMAGE_REF [REGISTRY_PREFIX] — rewrites only the
# registry prefix of an immutable digest-pinned OCI image reference while
# preserving its `@sha256:<64-hex>` pin verbatim (#147). Refuses unpinned images,
# sentinel values, or URL-rewriting proxy / scheme-bearing registry prefixes.
rewrite_pinned_image_registry() {
  local image_ref="${1:-}" prefix="${2:-}"
  case "$image_ref" in
    ""|*CHANGEME*)
      echo "rewrite_pinned_image_registry: image reference is empty or unpinned ($image_ref)" >&2
      return 1
      ;;
  esac
  if [[ "$image_ref" != *@sha256:* ]]; then
    echo "rewrite_pinned_image_registry: refusing unpinned image '$image_ref' (missing @sha256:<64-hex> digest)" >&2
    return 1
  fi
  local name_part="${image_ref%@*}"
  local digest="${image_ref##*@}"
  if [[ ! "$digest" =~ ^sha256:[0-9a-f]{64}$ ]]; then
    echo "rewrite_pinned_image_registry: invalid digest '$digest' in '$image_ref' (expected sha256:<64-hex>)" >&2
    return 1
  fi
  if [ -z "$name_part" ] || [[ "$name_part" == *"://"* ]] || [[ "$name_part" == *@* ]] || [[ "$name_part" =~ [[:space:][:cntrl:]] ]]; then
    echo "rewrite_pinned_image_registry: invalid image name '$name_part'" >&2
    return 1
  fi
  case "$name_part" in
    *\?*|*\#*|*\\*)
      echo "rewrite_pinned_image_registry: invalid image name '$name_part'" >&2
      return 1
      ;;
  esac
  if [ -z "$prefix" ]; then
    printf '%s\n' "$image_ref"
    return 0
  fi
  while [[ "$prefix" == */ ]]; do
    prefix="${prefix%/}"
  done
  if [ -z "$prefix" ] || [ "${#prefix}" -gt 256 ]; then
    echo "rewrite_pinned_image_registry: registry prefix must be 1..=256 characters" >&2
    return 1
  fi
  if [[ "$prefix" == *"://"* ]] || [[ "$prefix" == *".."* ]] || [[ "$prefix" == *"//"* ]] || [[ "$prefix" =~ [[:space:][:cntrl:]] ]]; then
    echo "rewrite_pinned_image_registry: invalid registry prefix '$prefix' (expected host[:port][/path], never a URL-rewriting proxy or scheme)" >&2
    return 1
  fi
  case "$prefix" in
    *@*|*\?*|*\#*|*\\*)
      echo "rewrite_pinned_image_registry: invalid registry prefix '$prefix' (expected host[:port][/path], never a URL-rewriting proxy or scheme)" >&2
      return 1
      ;;
  esac
  if [[ ! "$prefix" =~ ^[a-zA-Z0-9]([a-zA-Z0-9.-]*[a-zA-Z0-9])?(:[0-9]{1,5})?(/[a-z0-9]+([._-][a-z0-9]+)*)*$ ]]; then
    echo "rewrite_pinned_image_registry: malformed registry prefix '$prefix'" >&2
    return 1
  fi
  local prefix_host="${prefix%%/*}"
  if [[ "$prefix_host" == *:* ]]; then
    if ! _validate_port "${prefix_host##*:}"; then
      echo "rewrite_pinned_image_registry: invalid registry port in '$prefix' (expected 1..=65535)" >&2
      return 1
    fi
  fi
  local repo_and_tag="$name_part"
  if [[ "$name_part" == */* ]]; then
    local first="${name_part%%/*}"
    local rest="${name_part#*/}"
    if [[ "$first" == *.* ]] || [[ "$first" == *:* ]] || [ "$first" = "localhost" ]; then
      if [[ "$first" == *:* ]] && ! _validate_port "${first##*:}"; then
        echo "rewrite_pinned_image_registry: invalid image registry port in '$image_ref'" >&2
        return 1
      fi
      repo_and_tag="$rest"
    fi
  else
    repo_and_tag="library/$name_part"
  fi
  printf '%s/%s@%s\n' "$prefix" "$repo_and_tag" "$digest"
}

# validate_release_mirror_url URL — validates an optional mirror base URL for
# SETJOIN_RELEASE_MIRRORS (#147). Requires https:// (or http:// on loopback only),
# rejects embedded credentials, queries, fragments, backslashes, and URL-rewriting proxy paths.
validate_release_mirror_url() {
  local raw="${1:-}"
  if [ -z "$raw" ] || [ "${#raw}" -gt 2048 ] || [[ "$raw" =~ [[:space:][:cntrl:]] ]]; then
    echo "validate_release_mirror_url: invalid mirror URL '$raw'" >&2
    return 1
  fi
  local scheme="" rest="" authority="" path=""
  case "$raw" in
    https://*) scheme="https"; rest="${raw#https://}" ;;
    http://*)  scheme="http";  rest="${raw#http://}" ;;
    *)
      echo "validate_release_mirror_url: mirror URL must use https:// (or http:// on loopback): '$raw'" >&2
      return 1
      ;;
  esac
  case "$rest" in
    *\?*|*\#*|*\\*)
      echo "validate_release_mirror_url: mirror URL must not contain query, fragment, or backslash: '$raw'" >&2
      return 1
      ;;
  esac
  if [[ "$rest" == */* ]]; then
    authority="${rest%%/*}"
    path="/${rest#*/}"
  else
    authority="$rest"
    path=""
  fi
  if [ -z "$authority" ] || [[ "$authority" == *@* ]]; then
    echo "validate_release_mirror_url: mirror URL must not contain embedded credentials or empty host: '$raw'" >&2
    return 1
  fi
  local host="" port=""
  case "$authority" in
    \[*\]:*)
      host="${authority%%]:*}]"
      port="${authority##*]:}"
      if ! _validate_port "$port"; then
        echo "validate_release_mirror_url: invalid port in mirror URL '$raw'" >&2
        return 1
      fi
      ;;
    \[*\])
      host="$authority"
      ;;
    *:*)
      host="${authority%%:*}"
      port="${authority#*:}"
      if ! _validate_port "$port"; then
        echo "validate_release_mirror_url: invalid port in mirror URL '$raw'" >&2
        return 1
      fi
      ;;
    *)
      host="$authority"
      ;;
  esac
  if [ -z "$host" ]; then
    echo "validate_release_mirror_url: empty host in mirror URL '$raw'" >&2
    return 1
  fi
  if [ "$scheme" = "http" ]; then
    case "$host" in
      127.0.0.1|"[::1]"|localhost) ;;
      *)
        echo "validate_release_mirror_url: cleartext http:// mirror is allowed only on loopback: '$raw'" >&2
        return 1
        ;;
    esac
  fi
  local lower_path
  lower_path="$(printf '%s' "$path" | tr '[:upper:]' '[:lower:]')"
  case "$lower_path" in
    *http://* | *https://* | *http:/* | *https:/* | *%3a%2f* | *:%2f* | *%2f%2f* | *//* | */../* | */.. | */./* | */.)
      echo "validate_release_mirror_url: mirror URL path contains traversal or URL-rewriting proxy pattern: '$raw'" >&2
      return 1
      ;;
  esac
  printf '%s\n' "${raw%/}"
}

# _sha256_file PATH — portable lowercase SHA-256 hex digest.
_sha256_file() {
  if command -v sha256sum >/dev/null 2>&1; then
    sha256sum "$1" | cut -d' ' -f1
  else
    shasum -a 256 "$1" | cut -d' ' -f1
  fi
}

# download_pinned_asset DEST_FILE REL_PATH ORIGIN_URL EXPECTED_SHA256 — tries
# ordered mirrors from SETJOIN_RELEASE_MIRRORS (if configured) and falls back
# to ORIGIN_URL, verifying the exact SHA-256 locally regardless of source (#147).
# Splits mirrors without pathname globbing, fails closed on empty entries, applies
# explicit connect/transfer timeouts, and disables redirects on mirrors (--max-redirs 0).
download_pinned_asset() {
  local dest="$1" rel_path="$2" origin_url="$3" expected_sha256="$4"
  if [[ ! "$expected_sha256" =~ ^[0-9a-f]{64}$ ]]; then
    echo "download_pinned_asset: invalid expected SHA-256 '$expected_sha256'" >&2
    return 1
  fi
  local tmp_file="${dest}.download.$$"
  local got=""
  local raw_mirrors="${SETJOIN_RELEASE_MIRRORS:-}"
  local trimmed_mirrors="${raw_mirrors#"${raw_mirrors%%[![:space:]]*}"}"
  trimmed_mirrors="${trimmed_mirrors%"${trimmed_mirrors##*[![:space:]]}"}"
  if [ -n "$trimmed_mirrors" ]; then
    case "$raw_mirrors" in
      *,)
        echo "download_pinned_asset: SETJOIN_RELEASE_MIRRORS contains a trailing empty entry" >&2
        return 1
        ;;
    esac
    local -a _mirrors=()
    IFS=',' read -r -a _mirrors <<< "$raw_mirrors"
    local entry mirror_base mirror_url
    for entry in "${_mirrors[@]}"; do
      entry="${entry#"${entry%%[![:space:]]*}"}"
      entry="${entry%"${entry##*[![:space:]]}"}"
      if [ -z "$entry" ]; then
        echo "download_pinned_asset: SETJOIN_RELEASE_MIRRORS contains an empty entry" >&2
        return 1
      fi
      mirror_base="$(validate_release_mirror_url "$entry")" || return 1
      mirror_url="${mirror_base}/${rel_path#/}"
      info "Trying release mirror ${mirror_url}..."
      rm -f "$tmp_file"
      if curl -fsS --connect-timeout 15 --max-time 300 --max-redirs 0 -o "$tmp_file" "$mirror_url"; then
        got="$(_sha256_file "$tmp_file")"
        if [ "$got" = "$expected_sha256" ]; then
          mv -f "$tmp_file" "$dest"
          return 0
        fi
        rm -f "$tmp_file"
        echo "WARN: mirror $mirror_url checksum mismatch (expected $expected_sha256, got $got) — rejecting and trying next source" >&2
      else
        rm -f "$tmp_file"
        echo "WARN: mirror $mirror_url failed — trying next source" >&2
      fi
    done
  fi
  rm -f "$tmp_file"
  if ! curl -fsSL --connect-timeout 15 --max-time 300 -o "$tmp_file" "$origin_url"; then
    rm -f "$tmp_file"
    return 1
  fi
  got="$(_sha256_file "$tmp_file")"
  if [ "$got" != "$expected_sha256" ]; then
    rm -f "$tmp_file"
    echo "download_pinned_asset: checksum mismatch from $origin_url: expected $expected_sha256, got $got" >&2
    return 2
  fi
  mv -f "$tmp_file" "$dest"
  return 0
}

# install_livekit_binary DEST — download the pinned linux amd64/arm64
# livekit-server release binary to DEST, sha256-verifying the archive before
# extraction, chmod 0755. Skips the download entirely on a re-run once a
# version stamp file (DEST's dir + .livekit-server-version) already matches
# — the published checksum covers the release TARBALL, not the extracted
# binary, so re-hashing the installed binary against it would never match;
# the stamp is the correct (and simpler) idempotency check.
install_livekit_binary() {
  local dest="$1" stamp
  stamp="$(dirname "$dest")/.livekit-server-version"
  if [ -x "$dest" ] && [ "$(cat "$stamp" 2>/dev/null)" = "$LIVEKIT_VERSION" ]; then
    info "livekit-server $LIVEKIT_VERSION already installed at $dest — skipping download."
    return 0
  fi

  local arch sha256
  case "$(uname -m)" in
    x86_64|amd64)   arch="amd64"; sha256="$LIVEKIT_SHA256_AMD64" ;;
    aarch64|arm64)  arch="arm64"; sha256="$LIVEKIT_SHA256_ARM64" ;;
    *) die "unsupported CPU architecture for the LiveKit SFU binary: $(uname -m) (supported: x86_64/amd64, aarch64/arm64)" ;;
  esac

  local tarball="livekit_${LIVEKIT_VERSION}_linux_${arch}.tar.gz"
  local url="https://github.com/livekit/livekit/releases/download/v${LIVEKIT_VERSION}/${tarball}"
  local tmp; tmp="$(mktemp -d)"
  info "Downloading livekit-server $LIVEKIT_VERSION ($arch)…"
  local rc=0
  download_pinned_asset "$tmp/$tarball" "livekit/v${LIVEKIT_VERSION}/${tarball}" "$url" "$sha256" || rc=$?
  if [ "$rc" -eq 2 ]; then
    rm -rf "$tmp"
    die "livekit-server checksum mismatch — refusing to install a tampered or corrupt binary. Re-download and retry."
  elif [ "$rc" -ne 0 ]; then
    rm -rf "$tmp"
    die "failed to download $url — check network access, or pre-place the binary at $dest and its version at $stamp."
  fi

  tar -xzf "$tmp/$tarball" -C "$tmp" livekit-server
  mkdir -p "$(dirname "$dest")"
  install -m 0755 "$tmp/livekit-server" "$dest"
  echo "$LIVEKIT_VERSION" > "$stamp"
  rm -rf "$tmp"
  info "Installed livekit-server $LIVEKIT_VERSION to $dest (sha256 verified)."
}

# render_livekit_yaml TEMPLATE OUTFILE — substitute placeholders and write
# OUTFILE. Reads HOSTNAME / LIVEKIT_API_SECRET (required — fails loud if
# either is unset) and RTC_PORT_START / RTC_PORT_END / USE_EXTERNAL_IP /
# TURN_CERT / TURN_KEY (optional) from the environment.
render_livekit_yaml() {
  local template="$1" outfile="$2"
  [ -n "${HOSTNAME:-}" ] || { echo "render_livekit_yaml: HOSTNAME is required" >&2; return 1; }
  [ -n "${LIVEKIT_API_SECRET:-}" ] || { echo "render_livekit_yaml: LIVEKIT_API_SECRET is required" >&2; return 1; }
  # Meet B2 (Task 9): the SFU joins the Valkey bus unconditionally (the redis:
  # block ships in the template from birth — D7/§3.3) so VALKEY_PASSWORD is a
  # required var here too, same fail-loud posture as LIVEKIT_API_SECRET.
  [ -n "${VALKEY_PASSWORD:-}" ] || { echo "render_livekit_yaml: VALKEY_PASSWORD is required" >&2; return 1; }

  local rtc_start="${RTC_PORT_START:-50000}"
  local rtc_end="${RTC_PORT_END:-60000}"
  local ext_ip="${USE_EXTERNAL_IP:-true}"
  local turn_cert="${TURN_CERT:-/etc/setjoin/certs/fullchain.pem}"
  local turn_key="${TURN_KEY:-/etc/setjoin/certs/privkey.pem}"

  # TURN is enabled ONLY when both PEMs already exist on disk — never
  # hand-set. LiveKit hard-crashes on turn.enabled:true with a missing/bad
  # cert (eng BLOCKER #1); this degrades to no-TURN instead of no-SFU.
  local turn_enabled="false"
  if [ -f "$turn_cert" ] && [ -f "$turn_key" ]; then
    turn_enabled="true"
  else
    info "TURN disabled — no cert at $turn_cert (or key at $turn_key). NAT'd remote guests lose the TURN fallback rung; direct UDP and ICE/TCP still work. Provision a cert for turn.$HOSTNAME to enable it (docs/guides/SINGLE_NODE_SETUP.md)."
  fi

  sed \
    -e "s#{{RTC_PORT_START|50000}}#${rtc_start}#" \
    -e "s#{{RTC_PORT_END|60000}}#${rtc_end}#" \
    -e "s#{{USE_EXTERNAL_IP|true}}#${ext_ip}#" \
    -e "s#{{LIVEKIT_API_SECRET}}#${LIVEKIT_API_SECRET}#" \
    -e "s#{{VALKEY_PASSWORD}}#${VALKEY_PASSWORD}#" \
    -e "s#{{HOSTNAME}}#${HOSTNAME}#g" \
    -e "s#{{TURN_ENABLED}}#${turn_enabled}#" \
    -e "s#{{TURN_CERT|/etc/setjoin/certs/fullchain.pem}}#${turn_cert}#" \
    -e "s#{{TURN_KEY|/etc/setjoin/certs/privkey.pem}}#${turn_key}#" \
    "$template" > "$outfile"

  # A stale/renamed placeholder must fail the install loudly, not ship a
  # broken config with a literal "{{...}}" baked in (sed silently no-ops on
  # a non-matching pattern — this is the backstop).
  if grep -q '{{' "$outfile"; then
    rm -f "$outfile"
    echo "render_livekit_yaml: unresolved {{...}} placeholder(s) remain in $outfile — template/render drift, refusing to write a broken config" >&2
    return 1
  fi
}

# Meet B2: the pinned egress container (pairs with server v1.13.5). The
# manifest-list digest was fetched from Docker Hub 2026-07-15 and is the
# trust root — the tag alone is mutable, the digest is not (the SFU-binary
# checksum posture, container edition).
EGRESS_IMAGE="docker.io/livekit/egress:v1.13.0@sha256:980ff439431df2c773573721ab6da19e15bdc1f049ab7cb80e87470bf174c12f"

# detect_container_runtime — podman first (packaged in every 信创/EL distro we
# target, daemonless), docker fallback; echoes the binary path or fails loud.
# Detected ONCE at install time and baked into the unit — no runtime
# autodetect at service start (spec §3.3).
detect_container_runtime() {
  if command -v podman >/dev/null 2>&1; then command -v podman; return 0; fi
  if command -v docker >/dev/null 2>&1; then command -v docker; return 0; fi
  die "no container runtime found (podman or docker) — required for the Meet Egress recording sidecar. Install podman, or re-run after 'dnf/apt install podman'."
}

# render_egress_yaml TEMPLATE OUTFILE — substitute placeholders in
# egress.yaml.template. Reads LIVEKIT_API_SECRET / VALKEY_PASSWORD (required
# — fails loud if either is unset) and EGRESS_ROOM_COMPOSITE_CPU_COST
# (optional) from the environment.
render_egress_yaml() {
  local template="$1" outfile="$2"
  [ -n "${LIVEKIT_API_SECRET:-}" ] || { echo "render_egress_yaml: LIVEKIT_API_SECRET is required" >&2; return 1; }
  [ -n "${VALKEY_PASSWORD:-}" ] || { echo "render_egress_yaml: VALKEY_PASSWORD is required" >&2; return 1; }

  local cpu_cost="${EGRESS_ROOM_COMPOSITE_CPU_COST:-3}"

  sed \
    -e "s#{{VALKEY_PASSWORD}}#${VALKEY_PASSWORD}#" \
    -e "s#{{LIVEKIT_API_SECRET}}#${LIVEKIT_API_SECRET}#" \
    -e "s#{{EGRESS_ROOM_COMPOSITE_CPU_COST|3}}#${cpu_cost}#" \
    "$template" > "$outfile"

  if grep -q '{{' "$outfile"; then
    rm -f "$outfile"
    echo "render_egress_yaml: unresolved {{...}} placeholder(s) remain in $outfile — template/render drift, refusing to write a broken config" >&2
    return 1
  fi
}

# render_egress_unit TEMPLATE OUTFILE — substitute placeholders in
# setjoin-egress.service.template. Reads CONTAINER_BIN (required),
# EGRESS_CPUQUOTA (optional), and optional SETJOIN_IMAGE_REGISTRY (registry
# prefix override only; the immutable @sha256:... digest pin of EGRESS_IMAGE
# is always enforced and preserved).
render_egress_unit() {
  local template="$1" outfile="$2"
  [ -n "${CONTAINER_BIN:-}" ] || { echo "render_egress_unit: CONTAINER_BIN is required" >&2; return 1; }

  local cpuquota="${EGRESS_CPUQUOTA:-400%}"
  local egress_registry="${EGRESS_IMAGE_REGISTRY-${SETJOIN_IMAGE_REGISTRY:-}}"
  local egress_img
  egress_img="$(rewrite_pinned_image_registry "$EGRESS_IMAGE" "$egress_registry")" || return 1

  sed \
    -e "s#{{CONTAINER_BIN}}#${CONTAINER_BIN}#g" \
    -e "s#{{EGRESS_IMAGE}}#${egress_img}#" \
    -e "s#{{EGRESS_CPUQUOTA|400%}}#${cpuquota}#" \
    "$template" > "$outfile"

  if grep -q '{{' "$outfile"; then
    rm -f "$outfile"
    echo "render_egress_unit: unresolved {{...}} placeholder(s) remain in $outfile — template/render drift, refusing to write a broken config" >&2
    return 1
  fi
}

# Arch review #A11: the four remaining native/static units, converged onto
# this same render seam. All four run as the fixed "setjoin" runtime
# account — no install-time knob has ever existed to change it (the old sed
# blocks hardcoded `User=setjoin`/`Group=setjoin` too) — so USER/GROUP are
# NOT read from the environment here (a bare `${USER:-setjoin}` would
# silently pick up the ambient shell USER var, e.g. "root" under sudo — a
# real footgun avoided by never reading it). The {{USER|setjoin}}/
# {{GROUP|setjoin}} tokens exist in the templates so a future override is a
# one-line sed change, not a template rewrite.

strip_env_quotes() {
  local v="${1:-}"
  case "$v" in
    \"*\") v="${v#\"}"; v="${v%\"}" ;;
    \'*\') v="${v#\'}"; v="${v%\'}" ;;
  esac
  printf '%s' "$v"
}

validate_tls_cache_dir() {
  case "$1" in /*) ;; *) echo 'ACME cache must be absolute' >&2; return 1;; esac
  [ -n "${1//\//}" ] || { echo 'ACME cache must not be filesystem root' >&2; return 1; }
  case "/$1/" in */./*|*/../*) echo 'ACME cache must not contain . or .. segments' >&2; return 1;; esac
  case "$1" in *[[:space:][:cntrl:]#\&%\"\'\\]*) echo 'invalid ACME cache path' >&2; return 1;; esac
}

validate_tls_cache_target() {
  local trimmed="$1" resolved="" cur="" seg rest
  validate_tls_cache_dir "$trimmed" || return 1
  while [ "${#trimmed}" -gt 1 ] && [ "${trimmed%/}" != "$trimmed" ]; do
    trimmed="${trimmed%/}"
  done
  rest="${trimmed#/}"
  while [ -n "$rest" ]; do
    if [ "${rest#*/}" != "$rest" ]; then
      seg="${rest%%/*}"
      rest="${rest#*/}"
    else
      seg="$rest"
      rest=""
    fi
    cur="$cur/$seg"
    if [ -L "$cur" ]; then
      # OS-managed symlinks like /tmp or /var/run are allowed strictly as ancestors.
      if [ -n "$rest" ] && { [ "$cur" = /tmp ] || [ "$cur" = /var/run ]; }; then
        continue
      fi
      echo "ACME cache path component must not be a symlink: $cur" >&2
      return 1
    fi
  done
  if [ -e "$trimmed" ] && [ ! -d "$trimmed" ]; then
    echo "ACME cache path exists and is not a directory: $trimmed" >&2
    return 1
  fi
  if command -v readlink >/dev/null 2>&1; then
    resolved=$(readlink -f "$trimmed" 2>/dev/null || true)
  fi
  if [ -z "$resolved" ] && command -v python3 >/dev/null 2>&1; then
    resolved=$(python3 -c 'import os,sys; print(os.path.realpath(sys.argv[1]))' "$trimmed") || return 1
  fi
  if [ -n "$resolved" ]; then
    validate_tls_cache_dir "$resolved" || return 1
    case "${resolved#/}" in
      */?*) ;;
      *) echo "ACME cache resolved target must not be filesystem root or a top-level directory ($resolved)" >&2; return 1 ;;
    esac
    case "$resolved" in
      /var/lib/setjoin/*|/var/lib/mailserver/*|/var/cache/setjoin/*|/var/cache/mailserver/*|/etc/setjoin/*|/etc/mailserver/*) ;;
      /tmp/*/autocert|/var/tmp/*/autocert)
        if [ "$(id -u)" = 0 ]; then
          echo "ACME cache resolved target must be a dedicated setjoin/mailserver directory ($resolved)" >&2
          return 1
        fi
        ;;
      *)
        if [ "$(id -u)" != 0 ] && [ -n "${TMPDIR:-}" ] && [ "${TMPDIR#/}" != "$TMPDIR" ] && [ "${TMPDIR%/}" != "" ]; then
          case "$resolved" in
            "${TMPDIR%/}"/*/autocert) ;;
            *)
              echo "ACME cache resolved target must be a dedicated setjoin/mailserver directory ($resolved)" >&2
              return 1
              ;;
          esac
        else
          echo "ACME cache resolved target must be a dedicated setjoin/mailserver directory ($resolved)" >&2
          return 1
        fi
        ;;
    esac
  fi
  if [ -d "$trimmed" ] && [ "$(id -u)" = 0 ]; then
    local cur_owner=""
    cur_owner=$(stat -c '%U' "$trimmed" 2>/dev/null || true)
    if [ "$cur_owner" != setjoin ] && [ -n "$(ls -A "$trimmed" 2>/dev/null || true)" ]; then
      echo "ACME cache target $trimmed already exists with non-empty data owned by $cur_owner" >&2
      return 1
    fi
  fi
}

systemd_env_line() {
  python3 "$_LIB_LIVEKIT_DIR/yaml-config.py" env-line "$1" "${2:-}"
}

env_file_try() {
  local __var="$1" __file="${2:-}" __key="$3" __val="" __rc=0
  [ -n "$__file" ] && [ -f "$__file" ] || return 1
  __val=$(python3 "$_LIB_LIVEKIT_DIR/yaml-config.py" env-get "$__file" "$__key") || __rc=$?
  case "$__rc" in
    0) printf -v "$__var" '%s' "$__val"; return 0 ;;
    1) return 1 ;;
    *) return "$__rc" ;;
  esac
}

env_file_try_any() {
  local __var="$1" __file="${2:-}" __val="" __rc=0
  shift 2
  [ -n "$__file" ] && [ -f "$__file" ] || return 1
  __val=$(python3 "$_LIB_LIVEKIT_DIR/yaml-config.py" env-get-any "$__file" "$@") || __rc=$?
  case "$__rc" in
    0) printf -v "$__var" '%s' "$__val"; return 0 ;;
    1) return 1 ;;
    *) return "$__rc" ;;
  esac
}

env_file_try_any_ci() {
  local __var="$1" __file="${2:-}" __val="" __rc=0
  shift 2
  [ -n "$__file" ] && [ -f "$__file" ] || return 1
  __val=$(python3 "$_LIB_LIVEKIT_DIR/yaml-config.py" env-get-any -i "$__file" "$@") || __rc=$?
  case "$__rc" in
    0) printf -v "$__var" '%s' "$__val"; return 0 ;;
    1) return 1 ;;
    *) return "$__rc" ;;
  esac
}

resolve_setting_yaml_path() {
  local config="${1:-}" cfg=""
  cfg=$(strip_env_quotes "${SETJOIN_CONFIG:-}")
  [ -n "$cfg" ] || env_file_try cfg "$config" SETJOIN_CONFIG || true
  [ -n "$cfg" ] || env_file_try cfg "${GATEWAY_ENV:-}" SETJOIN_CONFIG || true
  printf '%s' "$cfg"
}

# yaml_section_value FILE SECTION KEY — print a direct scalar child of top-level
# SECTION (or root key when SECTION is empty) using pure-stdlib yaml-config.py.
# Exit 0 iff present scalar (even empty), 1 when absent/None/non-scalar, 2 on error.
yaml_section_value() {
  python3 "$_LIB_LIVEKIT_DIR/yaml-config.py" get "$1" "$2" "$3"
}

yaml_section_try() {
  local __var="$1" __file="$2" __sec="$3" __key="$4" __val="" __rc=0
  __val=$(yaml_section_value "$__file" "$__sec" "$__key") || __rc=$?
  case "$__rc" in
    0) printf -v "$__var" '%s' "$__val"; return 0 ;;
    1) return 1 ;;
    *) return "$__rc" ;;
  esac
}

# tls_import_cache_dir CONFIG_ENV — resolve Go's tls.autocert_cache_dir for
# ProtectSystem=strict ReadWritePaths in setjoin-gateway.service.
tls_import_cache_dir() {
  local config="${1:-}" cache="" cfg=""
  if env_file_try cache "$config" TLS_AUTOCERT_CACHE_DIR; then
    printf '%s' "${cache:-/var/cache/mailserver/autocert}"
    return 0
  fi
  if [ "${TLS_AUTOCERT_CACHE_DIR+x}" = x ]; then
    cache=$(strip_env_quotes "$TLS_AUTOCERT_CACHE_DIR")
    printf '%s' "${cache:-/var/cache/mailserver/autocert}"
    return 0
  fi
  cfg=$(resolve_setting_yaml_path "$config")
  if [ -n "$cfg" ]; then
    yaml_section_try cache "$cfg" tls autocert_cache_dir || { [ $? -eq 1 ] || return 1; }
  fi
  if [ -z "$cache" ]; then
    env_file_try cache "${GATEWAY_ENV:-}" TLS_AUTOCERT_CACHE_DIR || true
  fi
  printf '%s' "${cache:-/var/cache/mailserver/autocert}"
}

# render_gateway_unit TEMPLATE OUTFILE — the Rust front door (#264, ARCH-027).
# Renders setjoin-gateway.service.template to OUTFILE and its sibling
# setjoin-gateway.socket.template beside it (same directory, .socket), so the
# compiled catalog keeps one row per service. Reads INSTALL_DIR and
# GATEWAY_ENV (required); GATEWAY_LISTEN defaults to 127.0.0.1:8090 and must
# be loopback: the gateway is plaintext and sits behind the TLS terminator.
render_gateway_unit() {
  local template="$1" outfile="$2"
  [ -n "${INSTALL_DIR:-}" ] || { echo "render_gateway_unit: INSTALL_DIR is required" >&2; return 1; }
  [ -n "${GATEWAY_ENV:-}" ] || { echo "render_gateway_unit: GATEWAY_ENV is required" >&2; return 1; }
  local runtime_dir="${RUNTIME_DIR:-${INSTALL_DIR}/current}"
  local listen="${GATEWAY_LISTEN:-127.0.0.1:8090}"
  case "$listen" in
    127.*:[0-9]*|\[::1\]:[0-9]*) ;;
    *) echo "render_gateway_unit: GATEWAY_LISTEN must be a loopback host:port (got '$listen') — the plaintext front door sits behind the TLS terminator" >&2; return 1 ;;
  esac
  local socket_template="${template%.service.template}.socket.template"
  local socket_outfile="${outfile%.service}.socket"
  [ -f "$socket_template" ] || { echo "render_gateway_unit: missing $socket_template" >&2; return 1; }
  local pair
  for pair in "$template:$outfile" "$socket_template:$socket_outfile"; do
    sed \
      -e "s#{{RUNTIME_DIR}}#${runtime_dir}#g" \
      -e "s#{{GATEWAY_ENV}}#${GATEWAY_ENV}#g" \
      -e "s#{{TLS_ENV}}#${TLS_ENV:-${GATEWAY_ENV%/*}/tls.env}#g" \
      -e "s#{{FEDERATION_ENV}}#${FEDERATION_ENV:-${GATEWAY_ENV%/*}/federation.env}#g" \
      -e "s#{{STORAGE_ENV}}#${STORAGE_ENV:-${GATEWAY_ENV%/*}/storage.env}#g" \
      -e "s#{{SMTP_ENV}}#${SMTP_ENV:-${GATEWAY_ENV%/*}/smtp.env}#g" \
      -e "s#{{GATEWAY_LISTEN}}#${listen}#g" \
      -e "s#{{USER|setjoin}}#setjoin#" \
      -e "s#{{GROUP|setjoin}}#setjoin#" \
      "${pair%%:*}" > "${pair#*:}"
    if grep -q '{{' "${pair#*:}"; then
      rm -f "$outfile" "$socket_outfile"
      echo "render_gateway_unit: unresolved {{...}} placeholder(s) remain in ${pair#*:} — template/render drift, refusing to write a broken config" >&2
      return 1
    fi
  done
  local cache
  cache=$(tls_import_cache_dir "${CONFIG_ENV:-}")
  validate_tls_cache_dir "$cache" || return 1
  printf '\n[Service]\nReadWritePaths=-%s\n' "$cache" >> "$outfile"
  if tls_front_enabled "${CONFIG_ENV:-}" && [[ ",$(tls_front_value "$CONFIG_ENV" RUST_WORKERS_ON)," == *,http-tls,* ]]; then
    local https_listen="${GATEWAY_HTTPS_LISTEN:-$(tls_front_value "$CONFIG_ENV" GATEWAY_HTTPS_LISTEN)}"
    https_listen="${https_listen:-443}"
    https_listen="${https_listen#:}"
    case "$https_listen" in *[!a-zA-Z0-9.:\[\]-]*|'') echo 'invalid HTTPS listen address' >&2; return 1;; esac
    sed -e "s#{{HTTPS_LISTEN}}#${https_listen}#g" "${template%/*}/setjoin-https.socket.template" > "${outfile%/*}/setjoin-https.socket"
    cat >> "$outfile" <<'TLS'

[Unit]
Wants=setjoin-https.socket
After=setjoin-https.socket

[Install]
Also=setjoin-https.socket
TLS
  fi
  # The shared threat gate qualifies the complete IMAP listener (#420).
  if imap_front_enabled "${CONFIG_ENV:-}"; then
    local imap_kind imap_key imap_default imap_listen
    for imap_kind in imap imaps; do
      imap_key=IMAP_ADDR; imap_default=:143
      if [ "$imap_kind" = imaps ]; then imap_key=IMAP_TLS_ADDR; imap_default=:993; fi
      imap_listen=$(imap_front_listen "$CONFIG_ENV" "$imap_key" "$imap_default")
      [ -n "$imap_listen" ] || continue
      imap_listen="${imap_listen#:}"
      case "$imap_listen" in *[!a-zA-Z0-9.:\[\]-]*|'') echo 'invalid IMAP listen address' >&2; return 1;; esac
      sed -e "s#{{IMAP_LISTEN}}#${imap_listen}#g" "${template%/*}/setjoin-$imap_kind.socket.template" > "${outfile%/*}/setjoin-$imap_kind.socket"
      printf '\n[Unit]\nWants=setjoin-%s.socket\nAfter=setjoin-%s.socket\n\n[Install]\nAlso=setjoin-%s.socket\n' "$imap_kind" "$imap_kind" "$imap_kind" >> "$outfile"
    done
  fi
  # SMTP moves whole (#501): inbound :25, the implicit-TLS variant and
  # submission, each a named systemd socket. The gateway only Wants= them, so an
  # SMTP socket problem can never take the HTTPS front door down.
  if smtp_front_enabled "${CONFIG_ENV:-}"; then
    local smtp_kind smtp_key smtp_default smtp_listen
    for smtp_kind in smtp smtps submission; do
      case "$smtp_kind" in
        smtp) smtp_key=SMTP_INBOUND_ADDR; smtp_default=:25 ;;
        smtps) smtp_key=SMTP_INBOUND_TLS_ADDR; smtp_default= ;;
        submission) smtp_key=SMTP_SUBMISSION_ADDR; smtp_default=:587 ;;
      esac
      smtp_listen=$(smtp_front_listen "$CONFIG_ENV" "$smtp_key" "$smtp_default")
      [ -n "$smtp_listen" ] || continue
      smtp_listen="${smtp_listen#:}"
      case "$smtp_listen" in *[!a-zA-Z0-9.:\[\]-]*|'') echo 'invalid SMTP listen address' >&2; return 1;; esac
      sed -e "s#{{RUNTIME_DIR}}#${runtime_dir}#g" -e "s#{{SMTP_LISTEN}}#${smtp_listen}#g" "${template%/*}/setjoin-$smtp_kind.socket.template" > "${outfile%/*}/setjoin-$smtp_kind.socket"
      printf '\n[Unit]\nWants=setjoin-%s.socket\nAfter=setjoin-%s.socket\n\n[Install]\nAlso=setjoin-%s.socket\n' "$smtp_kind" "$smtp_kind" "$smtp_kind" >> "$outfile"
    done
  fi
  # A configured federation leg moves whole, using an additional named socket.
  if [ "${FEDERATION_ENABLED:-false}" = true ]; then
    local fed_template="${template%/*}/setjoin-federation.socket.template"
    local fed_out="${outfile%/*}/setjoin-federation.socket"
    local fed_listen="${FEDERATION_LISTEN_ADDR:-:7443}"
    fed_listen="${fed_listen#:}"
    case "$fed_listen" in *$'\n'*|*'#'*|*'&'*) echo 'invalid federation listen address' >&2; return 1;; esac
    sed -e "s#{{RUNTIME_DIR}}#${runtime_dir}#g" -e "s#{{FEDERATION_LISTEN}}#${fed_listen}#g" "$fed_template" > "$fed_out"
    cat >> "$outfile" <<'FED'

[Unit]
Wants=setjoin-federation.socket
After=setjoin-federation.socket

[Install]
Also=setjoin-federation.socket
FED
  fi
}

# render_federation_env OUTFILE CONFIG_ENV DB_CRED_FILE — a strict allowlist.
# Copy literal EnvironmentFile assignments, never source the broad secret files.
# Owner DSNs and unrelated worker switches must never reach the front door.
# Also projects LIVEKIT_* sidecar credentials when present in config.env so
# setjoin-gateway serves /rtc, /api/rtc, and /api/meet/* without loading config.env.
render_federation_env() {
  local outfile="$1" config="$2" credentials="$3" tmp key names allowed rc raw_val split_val trimmed_val matched_val
  tmp="$(mktemp "${outfile}.XXXXXX")" || return 1
  (
    umask 027
    if [ -e "$config" ]; then
      [ -r "$config" ] || exit 1
      rc=0
      grep -E '^(DB_DSN|DB_DIRECT_DSN|FEDERATION_LOCAL_DOMAIN|FEDERATION_CERT|FEDERATION_KEY|FEDERATION_LISTEN_ADDR)=' "$config" || rc=$?
      [ "$rc" -eq 0 ] || [ "$rc" -eq 1 ] || exit 1
      python3 "$_LIB_LIVEKIT_DIR/yaml-config.py" env-copy "$config" LIVEKIT_API_KEY LIVEKIT_API_SECRET LIVEKIT_URL || exit 1
    fi
    if [ -e "$credentials" ]; then
      [ -r "$credentials" ] || exit 1
      rc=0
      grep -E '^DB_WORKER_DSN=' "$credentials" || rc=$?
      [ "$rc" -eq 0 ] || [ "$rc" -eq 1 ] || exit 1
    elif [ -e "$config" ]; then
      # Pre-split installations still carry the worker tier in config.env.
      rc=0
      grep -E '^DB_WORKER_DSN=' "$config" || rc=$?
      [ "$rc" -eq 0 ] || [ "$rc" -eq 1 ] || exit 1
    fi
    for key in GO_WORKERS_OFF RUST_WORKERS_ON; do
      allowed='^(federation-residue-reap|cert-monitor|http-tls|http-h2c)$'
      if [ "$key" = GO_WORKERS_OFF ]; then allowed='^(federation-(service|residue-reap)|cert-monitor|http-tls|http-h2c)$'; fi
      names=""
      if [ -e "$config" ]; then
        raw_val="$(sed -n "s/^$key=//p" "$config")" || exit 1
        raw_val="$(printf '%s\n' "$raw_val" | tail -1)" || exit 1
        split_val="$(printf '%s\n' "$raw_val" | tr ',' '\n')" || exit 1
        trimmed_val="$(printf '%s\n' "$split_val" | sed 's/^[[:space:]]*//;s/[[:space:]]*$//')" || exit 1
        matched_val=""
        rc=0
        matched_val="$(printf '%s\n' "$trimmed_val" | grep -E "$allowed")" || rc=$?
        [ "$rc" -eq 0 ] || [ "$rc" -eq 1 ] || exit 1
        if [ -n "$matched_val" ]; then
          names="$(printf '%s\n' "$matched_val" | paste -sd, -)" || exit 1
        fi
      fi
      printf '%s=%s\n' "$key" "$names" || exit 1
    done
  ) > "$tmp" || { rm -f "$tmp"; return 1; }
  chmod 0640 "$tmp" || { rm -f "$tmp"; return 1; }
  mv -f "$tmp" "$outfile" || { rm -f "$tmp"; return 1; }
}

# config_env_value FILE KEY — the last KEY=value line, unquoted like systemd's
# EnvironmentFile (one pair of matching quotes, trailing blanks of an unquoted value).
config_env_value() {
  [ -f "$1" ] || return 0
  grep -E "^$2=" "$1" | tail -1 | sed -e "s/^$2=//" -e 's/[[:space:]]*$//' \
    -e 's/^"\(.*\)"$/\1/' -e "s/^'\(.*\)'\$/\1/"
}

# link_protect_key SECRET VERSION — Go linkprotect.tokenKeyN, byte for byte:
# hex(HMAC-SHA256(secret, "link-protect-v<VERSION>: link-protect token hmac key")).
link_protect_key() {
  printf '%s' "link-protect-v$2: link-protect token hmac key" \
    | openssl dgst -sha256 -hmac "$1" -r | sed 's/ .*//'
}

# smtp_link_protect_keys CONFIG_ENV — print the SMTP link-protect settings: the
# ALREADY-DERIVED current key (Config.LinkProtectTokenKeys) and, only while the
# rotation overlap is open (previous secret set, version > 1), the retiring key at
# version-1. The master JWT_SECRET itself never reaches smtp.env.
smtp_link_protect_keys() {
  local secret previous version key
  secret="$(config_env_value "$1" JWT_SECRET)"
  [ -n "$secret" ] || return 0
  version="$(config_env_value "$1" JWT_LINK_PROTECT_TOKEN_VERSION)"
  case "${version:-1}" in ''|*[!0-9]*) echo "smtp.env: JWT_LINK_PROTECT_TOKEN_VERSION must be a positive integer" >&2; return 1;; esac
  version="${version:-1}"
  [ "$version" -ge 1 ] || { echo "smtp.env: JWT_LINK_PROTECT_TOKEN_VERSION must be >= 1" >&2; return 1; }
  key="$(link_protect_key "$secret" "$version")"
  [[ "$key" =~ ^[0-9a-f]{64}$ ]] || { echo "smtp.env: could not derive the link-protect key (openssl)" >&2; return 1; }
  printf 'SMTP_LINK_PROTECT_KEY=%s\nSMTP_LINK_PROTECT_VERSION=%s\n' "$key" "$version"
  previous="$(config_env_value "$1" JWT_LINK_PROTECT_TOKEN_PREVIOUS_SECRET)"
  if [ -n "$previous" ] && [ "$version" -gt 1 ]; then
    key="$(link_protect_key "$previous" "$((version - 1))")"
    [[ "$key" =~ ^[0-9a-f]{64}$ ]] || { echo "smtp.env: could not derive the previous link-protect key" >&2; return 1; }
    printf 'SMTP_LINK_PROTECT_KEY_PREVIOUS=%s\n' "$key"
  fi
}

# render_storage_env OUTFILE CONFIG_ENV — S3/MinIO endpoint and credentials only,
# resolved with Go config.go precedence (defaults -> YAML s3.* -> S3_* ->
# MINIO_*) and serialized with systemd EnvironmentFile quoting, independent of
# SMTP enablement (#289 legal holds, blobs, attachments).
render_storage_env() {
  local outfile="$1" config="$2" tmp cfg=""
  tmp="$(mktemp "${outfile}.XXXXXX")" || return 1
  cfg=$(resolve_setting_yaml_path "$config")
  (
    umask 027
    python3 "$_LIB_LIVEKIT_DIR/yaml-config.py" render-storage "$config" "$cfg"
  ) > "$tmp" || { rm -f "$tmp"; return 1; }
  chmod 0640 "$tmp"
  mv -f "$tmp" "$outfile"
}

# render_smtp_env OUTFILE CONFIG_ENV DB_CRED_FILE — SMTP's own allow-listed
# environment (#501), loaded by the gateway unit beside federation.env. Literal
# assignments only, never sourced: no owner/direct-owner DSN, no updater or
# unrelated credential ever reaches the internet-facing SMTP listeners. The
# worker DSN comes from the split credential file (or a pre-split config.env).
render_smtp_env() {
  local outfile="$1" config="$2" credentials="$3" tmp cfg=""
  tmp="$(mktemp "${outfile}.XXXXXX")" || return 1
  # With SMTP off the file is EMPTY: the internet-facing gateway never receives the
  # encryption/audit/S3 secrets or the worker tier on behalf of a listener that
  # is not served.
  if ! smtp_front_enabled "$config"; then
    : > "$tmp"
    chmod 0640 "$tmp"
    mv -f "$tmp" "$outfile"
    return 0
  fi
  cfg=$(resolve_setting_yaml_path "$config")
  (
    umask 027
    if [ -f "$config" ]; then
      grep -E '^(CLAMAV_ADDR|SANDBOX_(ENABLED|CAPE_URL|CAPE_API_KEY|TIMEOUT|FAIL_MODE)|INTERNAL_DOMAINS|PROTECTED_DOMAINS|ANTIPHISH_(NAME_THRESHOLD|USER_CACHE_TTL)|CRYPTO_ALGORITHM_PROFILE|DB_DSN|DB_DIRECT_DSN|DB_ENCRYPTION_KEY|AUDIT_HMAC_KEY|TLS_CERT|TLS_KEY|SMTP_(INBOUND_(ADDR|TLS_ADDR|TLS_ENFORCE|MAX_CONNS)|SUBMISSION_(ADDR|MAX_CONNS)|PER_USER_MAX_CONNS|TLS_CERT_FILE|TLS_KEY_FILE)|THREAT_(FEED_ENABLED|SPRAY_WINDOW_SECS|SPRAY_MAX_USERS|SPRAY_LOCKOUT_MINS|CAPTCHA_WINDOW_MINS|CAPTCHA_THRESHOLD|TARPIT_WINDOW_MINS|TARPIT_THRESHOLD|RATE_LIMIT_PER_MIN)|GEO_BLOCK_(ENABLED|COUNTRIES)|GEOIP_DB_(PATH|SHA256)|SPRAY_DETECT_ENABLED|CAPTCHA_ENABLED|TARPIT_ENABLED)=' "$config" || true
    fi
    python3 "$_LIB_LIVEKIT_DIR/yaml-config.py" render-storage "$config" "$cfg" || exit 1
    smtp_link_protect_keys "$config" || exit 1
    if [ -f "$credentials" ]; then
      grep -E '^DB_WORKER_DSN=' "$credentials" || true
    elif [ -f "$config" ]; then
      grep -E '^DB_WORKER_DSN=' "$config" || true
    fi
  ) > "$tmp" || { rm -f "$tmp"; return 1; }
  chmod 0640 "$tmp"
  mv -f "$tmp" "$outfile"
}

# _append_gateway_common_env OUTFILE — shared gateway/setjoind env tail
# (TLS cache dir, HOSTNAME, INTERNAL_DOMAINS, WORM_*, GO_LISTENERS_OFF, and
# protocol-only threat/IMAP settings).
_append_gateway_common_env() {
  local outfile="$1"
  local cache cfg="" host_name="" host_set=0 host_from_env=0 host_from_yaml=0
  local internal_domains="" internal_set=0 internal_from_yaml=0
  local worm_mode="" worm_days="" worm_days_set=0 worm_legal_hold="" legal_hold_set=0
  cache=$(tls_import_cache_dir "${CONFIG_ENV:-}")
  validate_tls_cache_dir "$cache" || return 1
  systemd_env_line TLS_AUTOCERT_CACHE_DIR "$cache" >> "$outfile" || return 1
  cfg=$(resolve_setting_yaml_path "${CONFIG_ENV:-}")

  # Trace server-identity hostnames (Go order: config.env -> exported env -> YAML).
  if env_file_try host_name "${CONFIG_ENV:-}" HOSTNAME; then
    host_set=1
    host_from_env=1
  elif printenv HOSTNAME >/dev/null 2>&1; then
    host_name=$(strip_env_quotes "$(printenv HOSTNAME 2>/dev/null || true)")
    host_set=1
    host_from_env=1
  elif [ -n "$cfg" ]; then
    yaml_section_try host_name "$cfg" "" hostname && { host_set=1; host_from_yaml=1; } || { [ $? -eq 1 ] || return 1; }
  fi
  if [ "$host_set" = 1 ]; then
    systemd_env_line HOSTNAME "$host_name" >> "$outfile" || return 1
  fi

  if env_file_try internal_domains "${CONFIG_ENV:-}" INTERNAL_DOMAINS; then
    internal_set=1
  elif [ "${INTERNAL_DOMAINS+x}" = x ]; then
    internal_domains=$(strip_env_quotes "$INTERNAL_DOMAINS")
    internal_set=1
  elif [ -n "$cfg" ]; then
    yaml_section_try internal_domains "$cfg" internal domains && { internal_set=1; internal_from_yaml=1; } || { [ $? -eq 1 ] || return 1; }
  fi
  if [ "$host_from_yaml" = 1 ] && [ -n "$host_name" ]; then
    # Promoting YAML hostname into gateway.env must not overwrite Go's default internal.domains=localhost.
    if [ "$internal_set" = 0 ] || { [ "$internal_from_yaml" = 1 ] && [ "$internal_domains" = localhost ]; }; then
      internal_domains=localhost
      internal_set=1
    fi
  elif [ "$host_from_env" = 1 ] && [ -n "$host_name" ] && [ "$internal_from_yaml" = 1 ] && [ "$internal_domains" = localhost ]; then
    internal_set=0
  fi
  if [ "$internal_set" = 1 ]; then
    systemd_env_line INTERNAL_DOMAINS "$internal_domains" >> "$outfile" || return 1
  fi

  # WORM retention & legal-hold switches (always emit WORM_MODE so systemd-activated gateway verifies render).
  if env_file_try_any_ci worm_mode "${CONFIG_ENV:-}" WORM_MODE WORM__MODE; then
    :
  elif [ "${WORM__MODE+x}" = x ]; then
    worm_mode=$(strip_env_quotes "$WORM__MODE")
  elif [ "${WORM_MODE+x}" = x ]; then
    worm_mode=$(strip_env_quotes "$WORM_MODE")
  elif [ -n "$cfg" ]; then
    yaml_section_try worm_mode "$cfg" worm mode || { [ $? -eq 1 ] || return 1; }
  fi
  systemd_env_line WORM_MODE "$worm_mode" >> "$outfile" || return 1

  if env_file_try_any_ci worm_days "${CONFIG_ENV:-}" WORM_RETENTION_DAYS; then
    worm_days_set=1
  elif [ "${WORM_RETENTION_DAYS+x}" = x ]; then
    worm_days=$(strip_env_quotes "$WORM_RETENTION_DAYS")
    worm_days_set=1
  elif [ -n "$cfg" ]; then
    yaml_section_try worm_days "$cfg" worm retention_days && worm_days_set=1 || { [ $? -eq 1 ] || return 1; }
  fi
  if [ "$worm_days_set" = 1 ]; then
    if [ -z "$worm_days" ]; then
      if [ -n "$worm_mode" ]; then
        echo "render_gateway_env: WORM_RETENTION_DAYS must not be empty when WORM_MODE is set" >&2
        return 1
      fi
    else
      if [ -n "$worm_mode" ]; then
        worm_days=$(python3 "$_LIB_LIVEKIT_DIR/yaml-config.py" normalize-retention "$worm_days") || return 1
      elif norm_days=$(python3 "$_LIB_LIVEKIT_DIR/yaml-config.py" normalize-retention "$worm_days" 2>/dev/null); then
        worm_days="$norm_days"
      fi
      systemd_env_line WORM_RETENTION_DAYS "$worm_days" >> "$outfile" || return 1
    fi
  fi

  if env_file_try worm_legal_hold "${CONFIG_ENV:-}" WORM_LEGAL_HOLD_ENABLED; then
    legal_hold_set=1
  elif [ "${WORM_LEGAL_HOLD_ENABLED+x}" = x ]; then
    worm_legal_hold=$(strip_env_quotes "$WORM_LEGAL_HOLD_ENABLED")
    legal_hold_set=1
  fi
  if [ "$legal_hold_set" = 1 ]; then
    systemd_env_line WORM_LEGAL_HOLD_ENABLED "$worm_legal_hold" >> "$outfile" || return 1
  fi
  local off_names=""
  if imap_front_enabled "${CONFIG_ENV:-}"; then off_names=imap; fi
  if smtp_front_enabled "${CONFIG_ENV:-}"; then
    if [ -n "$(smtp_front_listen "$CONFIG_ENV" SMTP_INBOUND_ADDR :25)$(smtp_front_listen "$CONFIG_ENV" SMTP_INBOUND_TLS_ADDR '')" ]; then off_names="${off_names:+$off_names,}smtp"; fi
    if [ -n "$(smtp_front_listen "$CONFIG_ENV" SMTP_SUBMISSION_ADDR :587)" ]; then off_names="${off_names:+$off_names,}submission"; fi
  fi
  if [ -n "$off_names" ]; then
    printf 'GO_LISTENERS_OFF=%s\n' "$off_names" >> "$outfile"
    # Protocol-only settings; no broad config.env or owner credential exposure.
    grep -E '^(THREAT_(FEED_ENABLED|SPRAY_WINDOW_SECS|SPRAY_MAX_USERS|SPRAY_LOCKOUT_MINS|CAPTCHA_WINDOW_MINS|CAPTCHA_THRESHOLD|TARPIT_WINDOW_MINS|TARPIT_THRESHOLD|RATE_LIMIT_PER_MIN)|GEO_BLOCK_(ENABLED|COUNTRIES)|GEOIP_DB_PATH|GEOIP_DB_SHA256|SPRAY_DETECT_ENABLED|CAPTCHA_ENABLED|TARPIT_ENABLED|IMAP_(MAX_CONNS|PER_USER_MAX_CONNS|TLS_CERT_FILE|TLS_KEY_FILE))=' "$CONFIG_ENV" >> "$outfile" || true
  fi
}

# render_gateway_env OUTFILE — the front door's own environment (no secrets).
# GATEWAY_RUST_AUTH_UPSTREAM is AUTHSERVER_URL (setjoin-auth, required) and
# must be the literal http://127.0.0.1:<port>: setjoin-auth trusts its peer
# only as exactly 127.0.0.1 (TRUSTED_PROXY_IP). GATEWAY_TRUSTED_PROXIES is
# the local TLS terminator's address (default 127.0.0.1).
render_gateway_env() {
  local outfile="$1"
  [ -n "${AUTHSERVER_URL:-}" ] || { echo "render_gateway_env: AUTHSERVER_URL is required" >&2; return 1; }
  [[ "$AUTHSERVER_URL" =~ ^http://127\.0\.0\.1:[0-9]{1,5}$ ]] || { echo "render_gateway_env: AUTHSERVER_URL must be http://127.0.0.1:<port> (got '$AUTHSERVER_URL')" >&2; return 1; }
  local trusted="${GATEWAY_TRUSTED_PROXIES:-127.0.0.1}"
  local cache
  cache=$(tls_import_cache_dir "${CONFIG_ENV:-}")
  validate_tls_cache_dir "$cache" || return 1
  ( umask 022; cat > "$outfile" <<ENV
# setjoin Rust front door (setjoin-gateway) — generated by deploy/scripts/install.sh.
# ARCH-027 / #359: the TLS terminator forwards client traffic to the gateway socket
# (setjoin-gateway.socket, ${GATEWAY_LISTEN:-127.0.0.1:8090}); the gateway serves all
# routes natively and proxies /auth/* to setjoin-auth (GATEWAY_RUST_AUTH_UPSTREAM).
# Rollback reinstalls the previous release with its matching units, sockets and configuration.
GATEWAY_ENABLED=true
GATEWAY_LISTEN=${GATEWAY_LISTEN:-127.0.0.1:8090}
GATEWAY_RUST_AUTH_UPSTREAM=$AUTHSERVER_URL
GATEWAY_TRUSTED_PROXIES=$trusted
ENV
  )
  _append_gateway_common_env "$outfile"
}

# render_setjoind_env OUTFILE — unified single-box setjoind environment (#544).
# Emits the full gateway env set (WORM/TLS/protocol/LISTEN_ADDR=127.0.0.1:0)
# without GATEWAY_RUST_AUTH_UPSTREAM so InProcessAuthAuthority owns /auth/*.
render_setjoind_env() {
  local outfile="$1"
  local trusted="${GATEWAY_TRUSTED_PROXIES:-127.0.0.1}"
  local cache
  cache=$(tls_import_cache_dir "${CONFIG_ENV:-}")
  validate_tls_cache_dir "$cache" || return 1
  ( umask 022; cat > "$outfile" <<ENV
# setjoin unified daemon (setjoind) — generated by deploy/scripts/upgrade.sh (#544).
# In-process auth is active (--subsystems=all); no GATEWAY_RUST_AUTH_UPSTREAM hop.
# LISTEN_ADDR=127.0.0.1:0 keeps auth config loopback-safe even under ACME with empty TLS_CERT.
GATEWAY_ENABLED=true
GATEWAY_LISTEN=${GATEWAY_LISTEN:-127.0.0.1:8090}
GATEWAY_TRUSTED_PROXIES=$trusted
LISTEN_ADDR=127.0.0.1:0
ENV
  )
  _append_gateway_common_env "$outfile"
}

# render_setjoind_auth_env OUTFILE [CONFIG_ENV] [DB_CRED_FILE] — root-only 0600
# DB_WORKER_DSN-only env file for setjoind.service (#544). Never emits TLS_CERT=,
# TLS_KEY=, LISTEN_ADDR=, or owner DSNs.
render_setjoind_auth_env() {
  local outfile="$1" config="${2:-}" credentials="${3:-}"
  local worker_dsn="" tmp=""
  if [ -n "$credentials" ] && { [ -L "$credentials" ] || [ -e "$credentials" ]; }; then
    if [ -L "$credentials" ] || [ ! -f "$credentials" ] || [ ! -r "$credentials" ]; then
      echo "render_setjoind_auth_env: credential file $credentials is a symlink, not a regular file, or unreadable" >&2
      return 1
    fi
    worker_dsn="$(grep -E '^DB_WORKER_DSN=' "$credentials" 2>/dev/null | tail -1 | cut -d= -f2- || true)"
  elif [ -n "$config" ] && [ -f "$config" ]; then
    worker_dsn="$(grep -E '^DB_WORKER_DSN=' "$config" 2>/dev/null | tail -1 | cut -d= -f2- || true)"
  fi
  tmp="$( ( umask 077; mktemp "${outfile}.XXXXXX" ) )" || return 1
  if [ "$(id -u)" = 0 ]; then
    chown root:root "$tmp" || { rm -f "$tmp"; return 1; }
  fi
  chmod 0600 "$tmp" || { rm -f "$tmp"; return 1; }
  cat > "$tmp" <<'ENV' || { rm -f "$tmp"; return 1; }
# setjoind worker DB tier — generated by deploy/scripts/upgrade.sh (#544).
# Root-only 0600 (read by systemd manager-side): carries DB_WORKER_DSN only.
# Never sets TLS_CERT/TLS_KEY or exposes owner DSNs.
ENV
  if [ -n "$worker_dsn" ]; then
    printf 'DB_WORKER_DSN=%s\n' "$worker_dsn" >> "$tmp" || { rm -f "$tmp"; return 1; }
  fi
  mv -f "$tmp" "$outfile" || { rm -f "$tmp"; return 1; }
}

# _repoint_socket_for_setjoind SRC DST RUNTIME_DIR [EXTRA_SED_ARGS...]
# Renders a protocol socket template for setjoind.service, preserving its exact
# FileDescriptorName=, setting Service=setjoind.service, and enforcing
# ConditionPathExists=<RUNTIME_DIR>/setjoind.
_repoint_socket_for_setjoind() {
  local src="$1" dst="$2" runtime_dir="$3"
  shift 3
  sed "$@" \
    -e "s#{{RUNTIME_DIR}}/setjoin-server#${runtime_dir}/setjoind#g" \
    -e "s#{{RUNTIME_DIR}}#${runtime_dir}#g" \
    -e "s#^Service=setjoin-gateway\.service\$#Service=setjoind.service#" \
    "$src" > "$dst"
  if ! grep -q '^ConditionPathExists=' "$dst"; then
    local tmp="${dst}.tmp.$$"
    awk -v cond="ConditionPathExists=${runtime_dir}/setjoind" '
      /^\[Unit\]$/ { print; print cond; next }
      { print }
    ' "$dst" > "$tmp" && mv -f "$tmp" "$dst"
  fi
  if ! grep -q '^Service=' "$dst"; then
    local tmp="${dst}.tmp.$$"
    awk '
      /^\[Socket\]$/ { print; print "Service=setjoind.service"; next }
      { print }
    ' "$dst" > "$tmp" && mv -f "$tmp" "$dst"
  fi
  if grep -q '{{' "$dst"; then
    rm -f "$dst"
    echo "_repoint_socket_for_setjoind: unresolved {{...}} placeholder(s) remain in $dst" >&2
    return 1
  fi
}

# render_setjoind_unit TEMPLATE OUTFILE — renders setjoind.service and all
# enabled sockets re-pointed to Service=setjoind.service (#544).
render_setjoind_unit() {
  local template="$1" outfile="$2"
  [ -n "${INSTALL_DIR:-}" ] || { echo "render_setjoind_unit: INSTALL_DIR is required" >&2; return 1; }
  [ -n "${CONFIG_ENV:-}" ] || { echo "render_setjoind_unit: CONFIG_ENV is required" >&2; return 1; }
  [ -n "${SETJOIND_ENV:-}" ] || { echo "render_setjoind_unit: SETJOIND_ENV is required" >&2; return 1; }
  [ -n "${SETJOIND_AUTH_ENV:-}" ] || { echo "render_setjoind_unit: SETJOIND_AUTH_ENV is required" >&2; return 1; }
  local runtime_dir="${RUNTIME_DIR:-${INSTALL_DIR}/current}"
  local listen="${GATEWAY_LISTEN:-127.0.0.1:8090}"
  case "$listen" in
    127.*:[0-9]*|\[::1\]:[0-9]*) ;;
    *) echo "render_setjoind_unit: GATEWAY_LISTEN must be a loopback host:port (got '$listen')" >&2; return 1 ;;
  esac
  local tmpl_dir="${template%/*}"
  local out_dir="${outfile%/*}"
  local gw_socket_tmpl="$tmpl_dir/setjoin-gateway.socket.template"
  [ -f "$gw_socket_tmpl" ] || { echo "render_setjoind_unit: missing $gw_socket_tmpl" >&2; return 1; }

  sed \
    -e "s#{{RUNTIME_DIR}}#${runtime_dir}#g" \
    -e "s#{{CONFIG_ENV}}#${CONFIG_ENV}#g" \
    -e "s#{{SETJOIND_ENV}}#${SETJOIND_ENV}#g" \
    -e "s#{{SETJOIND_AUTH_ENV}}#${SETJOIND_AUTH_ENV}#g" \
    -e "s#{{TLS_ENV}}#${TLS_ENV:-${SETJOIND_ENV%/*}/tls.env}#g" \
    -e "s#{{FEDERATION_ENV}}#${FEDERATION_ENV:-${SETJOIND_ENV%/*}/federation.env}#g" \
    -e "s#{{STORAGE_ENV}}#${STORAGE_ENV:-${SETJOIND_ENV%/*}/storage.env}#g" \
    -e "s#{{SMTP_ENV}}#${SMTP_ENV:-${SETJOIND_ENV%/*}/smtp.env}#g" \
    -e "s#{{USER|setjoin}}#setjoin#" \
    -e "s#{{GROUP|setjoin}}#setjoin#" \
    "$template" > "$outfile"
  if grep -q '{{' "$outfile"; then
    rm -f "$outfile"
    echo "render_setjoind_unit: unresolved {{...}} placeholder(s) remain in $outfile" >&2
    return 1
  fi

  _repoint_socket_for_setjoind \
    "$gw_socket_tmpl" "$out_dir/setjoin-gateway.socket" "$runtime_dir" \
    -e "s#{{GATEWAY_LISTEN}}#${listen}#g" || return 1

  local cache
  cache=$(tls_import_cache_dir "${CONFIG_ENV:-}")
  validate_tls_cache_dir "$cache" || return 1
  printf '\n[Service]\nReadWritePaths=-%s\n' "$cache" >> "$outfile"

  if tls_front_enabled "${CONFIG_ENV:-}" && [[ ",$(tls_front_value "$CONFIG_ENV" RUST_WORKERS_ON)," == *,http-tls,* ]]; then
    local https_listen="${GATEWAY_HTTPS_LISTEN:-$(tls_front_value "$CONFIG_ENV" GATEWAY_HTTPS_LISTEN)}"
    https_listen="${https_listen:-443}"
    https_listen="${https_listen#:}"
    case "$https_listen" in *[!a-zA-Z0-9.:\[\]-]*|'') echo 'invalid HTTPS listen address' >&2; return 1;; esac
    _repoint_socket_for_setjoind \
      "$tmpl_dir/setjoin-https.socket.template" "$out_dir/setjoin-https.socket" "$runtime_dir" \
      -e "s#{{HTTPS_LISTEN}}#${https_listen}#g" || return 1
    cat >> "$outfile" <<'TLS'

[Unit]
Wants=setjoin-https.socket
After=setjoin-https.socket

[Install]
Also=setjoin-https.socket
TLS
  fi

  if imap_front_enabled "${CONFIG_ENV:-}"; then
    local imap_kind imap_key imap_default imap_listen
    for imap_kind in imap imaps; do
      imap_key=IMAP_ADDR; imap_default=:143
      if [ "$imap_kind" = imaps ]; then imap_key=IMAP_TLS_ADDR; imap_default=:993; fi
      imap_listen=$(imap_front_listen "$CONFIG_ENV" "$imap_key" "$imap_default")
      [ -n "$imap_listen" ] || continue
      imap_listen="${imap_listen#:}"
      case "$imap_listen" in *[!a-zA-Z0-9.:\[\]-]*|'') echo 'invalid IMAP listen address' >&2; return 1;; esac
      _repoint_socket_for_setjoind \
        "$tmpl_dir/setjoin-$imap_kind.socket.template" "$out_dir/setjoin-$imap_kind.socket" "$runtime_dir" \
        -e "s#{{IMAP_LISTEN}}#${imap_listen}#g" || return 1
      printf '\n[Unit]\nWants=setjoin-%s.socket\nAfter=setjoin-%s.socket\n\n[Install]\nAlso=setjoin-%s.socket\n' "$imap_kind" "$imap_kind" "$imap_kind" >> "$outfile"
    done
  fi

  if smtp_front_enabled "${CONFIG_ENV:-}"; then
    local smtp_kind smtp_key smtp_default smtp_listen
    for smtp_kind in smtp smtps submission; do
      case "$smtp_kind" in
        smtp) smtp_key=SMTP_INBOUND_ADDR; smtp_default=:25 ;;
        smtps) smtp_key=SMTP_INBOUND_TLS_ADDR; smtp_default= ;;
        submission) smtp_key=SMTP_SUBMISSION_ADDR; smtp_default=:587 ;;
      esac
      smtp_listen=$(smtp_front_listen "$CONFIG_ENV" "$smtp_key" "$smtp_default")
      [ -n "$smtp_listen" ] || continue
      smtp_listen="${smtp_listen#:}"
      case "$smtp_listen" in *[!a-zA-Z0-9.:\[\]-]*|'') echo 'invalid SMTP listen address' >&2; return 1;; esac
      _repoint_socket_for_setjoind \
        "$tmpl_dir/setjoin-$smtp_kind.socket.template" "$out_dir/setjoin-$smtp_kind.socket" "$runtime_dir" \
        -e "s#{{SMTP_LISTEN}}#${smtp_listen}#g" || return 1
      printf '\n[Unit]\nWants=setjoin-%s.socket\nAfter=setjoin-%s.socket\n\n[Install]\nAlso=setjoin-%s.socket\n' "$smtp_kind" "$smtp_kind" "$smtp_kind" >> "$outfile"
    done
  fi

  if [ "${FEDERATION_ENABLED:-false}" = true ]; then
    local fed_listen="${FEDERATION_LISTEN_ADDR:-:7443}"
    fed_listen="${fed_listen#:}"
    case "$fed_listen" in *$'\n'*|*'#'*|*'&'*) echo 'invalid federation listen address' >&2; return 1;; esac
    _repoint_socket_for_setjoind \
      "$tmpl_dir/setjoin-federation.socket.template" "$out_dir/setjoin-federation.socket" "$runtime_dir" \
      -e "s#{{FEDERATION_LISTEN}}#${fed_listen}#g" || return 1
    cat >> "$outfile" <<'FED'

[Unit]
Wants=setjoin-federation.socket
After=setjoin-federation.socket

[Install]
Also=setjoin-federation.socket
FED
  fi
}

# render_updater_unit TEMPLATE OUTFILE — renders the root-owned transactional
# updater. execution.json defaults disabled, preserving observer-only startup.
# Credential values remain in root-owned 0600 files below a 0700 directory;
# argv contains only their fixed paths, never secret material. Direct paths
# work on both a normal host and systemd inside the supported deployment
# rehearsal container, where LoadCredential can be silently unavailable.
render_updater_unit() {
  local template="$1" outfile="$2"
  [ -n "${UPDATER_DATA_DIR:-}" ] || { echo "render_updater_unit: UPDATER_DATA_DIR is required" >&2; return 1; }
  [ -n "${UPDATER_DSN_FILE:-}" ] || { echo "render_updater_unit: UPDATER_DSN_FILE is required" >&2; return 1; }
	[ -n "${INSTALL_DIR:-}" ] || { echo "render_updater_unit: INSTALL_DIR is required" >&2; return 1; }
	[ -n "${UPDATER_EXECUTION_CONFIG:-}" ] || { echo "render_updater_unit: UPDATER_EXECUTION_CONFIG is required" >&2; return 1; }
	[ -n "${UPDATER_OWNER_DSN_FILE:-}" ] || { echo "render_updater_unit: UPDATER_OWNER_DSN_FILE is required" >&2; return 1; }
	[ -n "${UPDATER_RECOVERY_ACCESS_FILE:-}" ] || { echo "render_updater_unit: UPDATER_RECOVERY_ACCESS_FILE is required" >&2; return 1; }
	[ -n "${UPDATER_RECOVERY_SECRET_FILE:-}" ] || { echo "render_updater_unit: UPDATER_RECOVERY_SECRET_FILE is required" >&2; return 1; }
	[ -n "${UPDATER_RECOVERY_HMAC_FILE:-}" ] || { echo "render_updater_unit: UPDATER_RECOVERY_HMAC_FILE is required" >&2; return 1; }
	[ -n "${UPDATER_PROBE_CREDENTIAL_FILE:-}" ] || { echo "render_updater_unit: UPDATER_PROBE_CREDENTIAL_FILE is required" >&2; return 1; }
	[ -n "${UPDATER_APP_WORKER_DSN_FILE:-}" ] || { echo "render_updater_unit: UPDATER_APP_WORKER_DSN_FILE is required" >&2; return 1; }
	[ -n "${OFFICE_APP_MANIFEST:-}" ] || { echo "render_updater_unit: OFFICE_APP_MANIFEST is required" >&2; return 1; }
	[ -n "${OFFICE_APP_STATE_DIR:-}" ] || { echo "render_updater_unit: OFFICE_APP_STATE_DIR is required" >&2; return 1; }

  sed \
    -e "s#{{UPDATER_DATA_DIR}}#${UPDATER_DATA_DIR}#g" \
    -e "s#{{UPDATER_DSN_FILE}}#${UPDATER_DSN_FILE}#g" \
		-e "s#{{INSTALL_DIR}}#${INSTALL_DIR}#g" \
		-e "s#{{UPDATER_EXECUTION_CONFIG}}#${UPDATER_EXECUTION_CONFIG}#g" \
		-e "s#{{UPDATER_OWNER_DSN_FILE}}#${UPDATER_OWNER_DSN_FILE}#g" \
		-e "s#{{UPDATER_RECOVERY_ACCESS_FILE}}#${UPDATER_RECOVERY_ACCESS_FILE}#g" \
		-e "s#{{UPDATER_RECOVERY_SECRET_FILE}}#${UPDATER_RECOVERY_SECRET_FILE}#g" \
		-e "s#{{UPDATER_RECOVERY_HMAC_FILE}}#${UPDATER_RECOVERY_HMAC_FILE}#g" \
		-e "s#{{UPDATER_PROBE_CREDENTIAL_FILE}}#${UPDATER_PROBE_CREDENTIAL_FILE}#g" \
		-e "s#{{UPDATER_APP_WORKER_DSN_FILE}}#${UPDATER_APP_WORKER_DSN_FILE}#g" \
		-e "s#{{OFFICE_APP_MANIFEST}}#${OFFICE_APP_MANIFEST}#g" \
		-e "s#{{OFFICE_APP_STATE_DIR}}#${OFFICE_APP_STATE_DIR}#g" \
    "$template" > "$outfile"

  if grep -q '{{' "$outfile"; then
    rm -f "$outfile"
    echo "render_updater_unit: unresolved {{...}} placeholder(s) remain in $outfile — template/render drift, refusing to write a broken config" >&2
    return 1
  fi
}

# render_authserver_unit TEMPLATE OUTFILE — substitute placeholders in
# authserver.service.template (Rust setjoin-auth, #359b). Reads INSTALL_DIR /
# CONFIG_ENV / AUTH_ENV; the privileged credential file is deliberately not an
# input (least privilege: auth.env carries only DB_WORKER_DSN);
# RUNTIME_DIR defaults to INSTALL_DIR/current.
# (all required). The two EnvironmentFile lines are order-sensitive in the
# TEMPLATE itself (config.env's token appears first, auth.env's second) —
# this function substitutes each token in place and never reorders lines,
# so the precedence (later EnvironmentFile wins) is preserved by
# construction, not by a fragile line-anchored sed pattern.
render_authserver_unit() {
  local template="$1" outfile="$2"
  [ -n "${INSTALL_DIR:-}" ] || { echo "render_authserver_unit: INSTALL_DIR is required" >&2; return 1; }
  [ -n "${CONFIG_ENV:-}" ] || { echo "render_authserver_unit: CONFIG_ENV is required" >&2; return 1; }
  [ -n "${AUTH_ENV:-}" ] || { echo "render_authserver_unit: AUTH_ENV is required" >&2; return 1; }

  local runtime_dir="${RUNTIME_DIR:-${INSTALL_DIR}/current}"

  sed \
    -e "s#{{RUNTIME_DIR}}#${runtime_dir}#g" \
    -e "s#{{CONFIG_ENV}}#${CONFIG_ENV}#g" \
    -e "s#{{AUTH_ENV}}#${AUTH_ENV}#g" \
    -e "s#{{USER|setjoin}}#setjoin#" \
    -e "s#{{GROUP|setjoin}}#setjoin#" \
    "$template" > "$outfile"

  if grep -q '{{' "$outfile"; then
    rm -f "$outfile"
    echo "render_authserver_unit: unresolved {{...}} placeholder(s) remain in $outfile — template/render drift, refusing to write a broken config" >&2
    return 1
  fi
}

# render_auth_env OUTFILE [CONFIG_ENV] [DB_CRED_FILE] — writes root-only 0600
# auth.env via a fresh 0600 temp file and atomic rename (#359b least privilege).
# Carries LISTEN_ADDR, empty TLS_CERT/TLS_KEY, TRUSTED_PROXY_IP=127.0.0.1, and
# DB_WORKER_DSN (extracted from DB_CRED_FILE when split, else CONFIG_ENV), never
# owner tiers or AUTHSERVER_GO_UPSTREAM.
render_auth_env() {
  local outfile="$1" config="${2:-}" credentials="${3:-}"
  local listen="${AUTH_LISTEN:-}" url="${AUTHSERVER_URL:-}" worker_dsn="" tmp=""
  if [ -z "$listen" ]; then
    if [ -z "$url" ] && [ -n "$config" ] && [ -f "$config" ]; then
      url="$(sed -n 's/^AUTHSERVER_URL=//p' "$config" 2>/dev/null | tail -1 || true)"
    fi
    if [ -n "$url" ]; then
      listen="${url#http://}"
      listen="${listen#https://}"
      listen="${listen%%/*}"
    elif [ -f "$outfile" ]; then
      listen="$(sed -n 's/^LISTEN_ADDR=//p' "$outfile" 2>/dev/null | tail -1 || true)"
    fi
    listen="${listen:-127.0.0.1:8443}"
  fi
  [[ "$listen" =~ ^127\.0\.0\.1:[0-9]{1,5}$ ]] || {
    echo "render_auth_env: AUTH_LISTEN must be 127.0.0.1:<port> (got '$listen')" >&2
    return 1
  }
  if [ -n "$credentials" ] && { [ -L "$credentials" ] || [ -e "$credentials" ]; }; then
    if [ -L "$credentials" ] || [ ! -f "$credentials" ] || [ ! -r "$credentials" ]; then
      echo "render_auth_env: credential file $credentials is a symlink, not a regular file, or unreadable" >&2
      return 1
    fi
    worker_dsn="$(grep -E '^DB_WORKER_DSN=' "$credentials" 2>/dev/null | tail -1 | cut -d= -f2- || true)"
  elif [ -n "$config" ] && [ -f "$config" ]; then
    worker_dsn="$(grep -E '^DB_WORKER_DSN=' "$config" 2>/dev/null | tail -1 | cut -d= -f2- || true)"
  fi
  tmp="$( ( umask 077; mktemp "${outfile}.XXXXXX" ) )" || return 1
  if [ "$(id -u)" = 0 ]; then
    chown root:root "$tmp" || { rm -f "$tmp"; return 1; }
  fi
  chmod 0600 "$tmp" || { rm -f "$tmp"; return 1; }
  cat > "$tmp" <<ENV || { rm -f "$tmp"; return 1; }
# setjoin-auth overrides — generated by deploy/scripts/install.sh.
# Read by setjoin-auth.service after config.env (later file wins).
# Root-only 0600 (read by systemd manager-side): carries DB_WORKER_DSN
# without exposing owner tiers (#359b).
LISTEN_ADDR=$listen
# Plain HTTP on loopback: the gateway terminates TLS and proxies
# AUTHSERVER_URL over http — auth must NOT inherit the gateway's cert.
TLS_CERT=
TLS_KEY=
TRUSTED_PROXY_IP=127.0.0.1
ENV
  if [ -n "$worker_dsn" ]; then
    printf 'DB_WORKER_DSN=%s\n' "$worker_dsn" >> "$tmp" || { rm -f "$tmp"; return 1; }
  fi
  mv -f "$tmp" "$outfile" || { rm -f "$tmp"; return 1; }
}

# render_sfu_unit TEMPLATE OUTFILE — substitute placeholders in
# setjoin-sfu.service.template. Reads INSTALL_DIR (required) and
# LIVEKIT_YAML (optional, defaults to /etc/setjoin/livekit.yaml — the
# render_livekit_yaml default) from the environment.
render_sfu_unit() {
  local template="$1" outfile="$2"
  [ -n "${INSTALL_DIR:-}" ] || { echo "render_sfu_unit: INSTALL_DIR is required" >&2; return 1; }

  local livekit_yaml="${LIVEKIT_YAML:-/etc/setjoin/livekit.yaml}"

  sed \
    -e "s#{{INSTALL_DIR}}#${INSTALL_DIR}#g" \
    -e "s#{{LIVEKIT_YAML|/etc/setjoin/livekit.yaml}}#${livekit_yaml}#" \
    -e "s#{{USER|setjoin}}#setjoin#" \
    -e "s#{{GROUP|setjoin}}#setjoin#" \
    "$template" > "$outfile"

  if grep -q '{{' "$outfile"; then
    rm -f "$outfile"
    echo "render_sfu_unit: unresolved {{...}} placeholder(s) remain in $outfile — template/render drift, refusing to write a broken config" >&2
    return 1
  fi
}

# render_valkey_unit TEMPLATE OUTFILE — substitute placeholders in
# setjoin-valkey.service.template. No required vars: this unit deliberately
# carries no path token at all (ExecStart hardcodes /etc/setjoin/valkey.conf
# — the "valkey no-path-rewrite" fact preserved verbatim from the pre-render
# sed era; unlike the SFU/egress genre, this unit's config path has never
# been install-time-configurable and this refactor does not add that).
render_valkey_unit() {
  local template="$1" outfile="$2"

  sed \
    -e "s#{{USER|setjoin}}#setjoin#" \
    -e "s#{{GROUP|setjoin}}#setjoin#" \
    "$template" > "$outfile"

  if grep -q '{{' "$outfile"; then
    rm -f "$outfile"
    echo "render_valkey_unit: unresolved {{...}} placeholder(s) remain in $outfile — template/render drift, refusing to write a broken config" >&2
    return 1
  fi
}

# Meet B3 (Task 16) adds four more functions for the optional captions
# sidecar pair (setjoin-asr-bot + setjoin-funasr, both gated behind
# install.sh's MEET_CAPTIONS_ENABLED prompt — unlike the SFU/Valkey/Egress
# trio, which install unconditionally):
#   render_asrbot_unit / render_funasr_unit — the render_egress_unit genre
#     for the two new units.
#   render_asrbot_env — the render_egress_yaml genre for asrbot.env.template.
#   install_funasr_models — download+sha256-verify the pinned FunASR model
#     weight files, the install_livekit_binary discipline, model edition.

# Meet B3 (Task 16): the pinned FunASR streaming ASR runtime container —
# the upstream `funasr-runtime-sdk-online-cpu` C++ WebSocket server (NOT the
# Python toolkit; D3's zero-Python-in-product decision, asrbot/AGENTS.md).
# The manifest-list digest was fetched from the Aliyun registry 2026-07-16
# (`curl` against the registry v2 API — a real docker-distribution
# manifest-list digest, re-derivable via
# `crane digest registry.cn-hangzhou.aliyuncs.com/funasr_repo/funasr:funasr-runtime-sdk-online-cpu-0.1.13`)
# and is the trust root (the tag alone is mutable) — the EGRESS_IMAGE
# pinning discipline, container edition.
FUNASR_IMAGE="registry.cn-hangzhou.aliyuncs.com/funasr_repo/funasr:funasr-runtime-sdk-online-cpu-0.1.13@sha256:2a54c20f6b9e2fd253b24abd5c083545751485bcc26e038ed12eab3380c86d51"

# render_asrbot_unit TEMPLATE OUTFILE — substitute placeholders in
# setjoin-asr-bot.service.template. Reads INSTALL_DIR (optional, defaults
# to /opt/mailserver — the setjoin-sfu.service convention) from the
# environment. Arch review #A11: the {{USER|setjoin}}/{{GROUP|setjoin}}
# tokens are substituted HERE now, in the same single render call — this
# used to be a two-pass hybrid (render, THEN a separate install.sh sed pass
# for User/Group), the exact seam #A11 called out as where the next deploy
# bug would hide (the render seam not owning the runtime-account fact).
render_asrbot_unit() {
  local template="$1" outfile="$2"
  local install_dir="${INSTALL_DIR:-/opt/mailserver}"

  sed \
    -e "s#{{INSTALL_DIR|/opt/mailserver}}#${install_dir}#g" \
    -e "s#{{USER|setjoin}}#setjoin#" \
    -e "s#{{GROUP|setjoin}}#setjoin#" \
    "$template" > "$outfile"

  if grep -q '{{' "$outfile"; then
    rm -f "$outfile"
    echo "render_asrbot_unit: unresolved {{...}} placeholder(s) remain in $outfile — template/render drift, refusing to write a broken config" >&2
    return 1
  fi
}

# render_funasr_unit TEMPLATE OUTFILE — substitute placeholders in
# setjoin-funasr.service.template. Reads CONTAINER_BIN (required) and
# FUNASR_GPU_ARGS (optional — e.g. "--device nvidia.com/gpu=all" for the
# CUDA runtime-image variant, spec §2 GPU sizing) from the environment.
# FUNASR_IMAGE is this file's own pinned constant, never overridable from
# the environment (the EGRESS_IMAGE posture) — but IS guarded here: a
# CHANGEME-pin-at-deploy sentinel (the honesty-ledger fallback Task 16's own
# plan allows when a real digest can't be fetched) must never be rendered
# into a unit that would then pull an unpinned image.
render_funasr_unit() {
  local template="$1" outfile="$2"
  [ -n "${CONTAINER_BIN:-}" ] || { echo "render_funasr_unit: CONTAINER_BIN is required" >&2; return 1; }
  local funasr_registry="${FUNASR_IMAGE_REGISTRY-${SETJOIN_IMAGE_REGISTRY:-}}"
  local funasr_img
  funasr_img="$(rewrite_pinned_image_registry "$FUNASR_IMAGE" "$funasr_registry")" || {
    echo "render_funasr_unit: FUNASR_IMAGE is unpinned or registry prefix is invalid — refusing to render a unit that would pull an unpinned image." >&2
    return 1
  }

  local gpu_args="${FUNASR_GPU_ARGS:-}"

  sed \
    -e "s#{{CONTAINER_BIN}}#${CONTAINER_BIN}#g" \
    -e "s#{{FUNASR_IMAGE}}#${funasr_img}#g" \
    -e "s#{{FUNASR_GPU_ARGS|}}#${gpu_args}#" \
    "$template" > "$outfile"

  if grep -q '{{' "$outfile"; then
    rm -f "$outfile"
    echo "render_funasr_unit: unresolved {{...}} placeholder(s) remain in $outfile — template/render drift, refusing to write a broken config" >&2
    return 1
  fi
}

# render_asrbot_env TEMPLATE OUTFILE — substitute placeholders in
# asrbot.env.template. Reads LIVEKIT_URL and ASR_TOKEN (both required —
# fail loud if unset, the render_livekit_yaml posture) and FUNASR_URL /
# ASR_LISTEN / ASR_MAX_MEETINGS / ASR_MAX_ACTIVE_TRACKS (all optional,
# template-defaulted — asrbot/AGENTS.md's own defaults) from the
# environment. ASR_LISTEN is ADDITIONALLY refused here if it is not
# loopback — the SAME check asrbot's own bot.ValidateLoopback runs at
# startup (asrbot/internal/bot/server.go), caught a layer earlier so a
# misconfigured install fails at `install.sh` time, not at the first
# `systemctl start` (the eng BLOCKER #1 "fail loud before the service, not
# after" posture). ASR_TOKEN (B3 Task 18 pipeline-review finding 1) is the
# control-API bearer secret asrbot's own bot.ValidateToken also refuses to
# start without — install.sh generates it ONCE and passes the SAME value
# here and into config.env's ASR_TOKEN (law 3).
render_asrbot_env() {
  local template="$1" outfile="$2"
  [ -n "${LIVEKIT_URL:-}" ] || { echo "render_asrbot_env: LIVEKIT_URL is required" >&2; return 1; }
  [ -n "${ASR_TOKEN:-}" ] || { echo "render_asrbot_env: ASR_TOKEN is required (the control-API bearer secret — asrbot's own bot.ValidateToken refuses to start without it)" >&2; return 1; }

  local listen="${ASR_LISTEN:-127.0.0.1:7890}"
  local host="${listen%:*}"
  case "$host" in
    127.*|::1|localhost) : ;;
    *)
      echo "render_asrbot_env: ASR_LISTEN host '$host' is not loopback (127.0.0.0/8, ::1, localhost) — refusing. The asrbot control API requires the ASR_TOKEN bearer secret (asrbot/AGENTS.md), but a non-loopback bind would still let any host-network peer reach it and brute-force / relay that secret." >&2
      return 1
      ;;
  esac

  local funasr_url="${FUNASR_URL:-ws://127.0.0.1:10096}"
  local max_meetings="${ASR_MAX_MEETINGS:-2}"
  local max_tracks="${ASR_MAX_ACTIVE_TRACKS:-4}"

  sed \
    -e "s#{{LIVEKIT_URL}}#${LIVEKIT_URL}#" \
    -e "s#{{FUNASR_URL|ws://127.0.0.1:10096}}#${funasr_url}#" \
    -e "s#{{ASR_LISTEN|127.0.0.1:7890}}#${listen}#" \
    -e "s#{{ASR_TOKEN}}#${ASR_TOKEN}#" \
    -e "s#{{ASR_MAX_MEETINGS|2}}#${max_meetings}#" \
    -e "s#{{ASR_MAX_ACTIVE_TRACKS|4}}#${max_tracks}#" \
    "$template" > "$outfile"

  if grep -q '{{' "$outfile"; then
    rm -f "$outfile"
    echo "render_asrbot_env: unresolved {{...}} placeholder(s) remain in $outfile — template/render drift, refusing to write a broken config" >&2
    return 1
  fi
}

# Meet B3 (Task 16, completed by the 2026-07-16 live gate): ALL FIVE models
# the pinned image's own run_server_2pass.sh defaults to — read out of the
# real container at gate time, not asserted from docs — are pinned here and
# named explicitly in setjoin-funasr.service.template's ExecStart, so an
# upstream default bump inside a future image can never silently change
# which models transcribe. License: Apache License 2.0 for the damo/*
# models (re-verified against the ModelScope model cards at pin time —
# permissive/commercial-ok, spec §2); thuduj12/fst_itn_zh carries the same
# posture per its card. Every SHA-256 below was fetched from ModelScope's
# own repo/files API (`GET .../repo/files?Revision=master`, the `Sha256`
# field per file — a canonical, first-party source) and independently
# re-verified by downloading each file and re-hashing it — the
# install_livekit_binary discipline, model-weight edition. The
# `/workspace/models` mount is deliberately `:ro` (never a runtime
# auto-download target: the container must not silently fetch its own
# trust root) — the gate proved the server loads every model from the
# pre-placed :ro dir and serves the full 2pass round-trip (partials +
# punctuated finals) with zero writable model state.
#
# The wrapper's sixth default, --lm-dir
# (damo/speech_ngram_lm_zh-cn-ai-wesp-fst, a ~960MB WFST rescoring FST), is
# deliberately DISABLED (--lm-dir '' in the unit) rather than pinned: it
# would crowd the unit's 4G MemoryMax and the live gate proved
# recognizably-correct transcription without it. Pin it HERE and enable it
# in the unit together if a real deploy demands LM rescoring.
FUNASR_ONLINE_MODEL_ID="damo/speech_paraformer-large_asr_nat-zh-cn-16k-common-vocab8404-online-onnx"
# "<relative path>:<sha256>" — one entry per line (ModelScope repo/files'
# Sha256 field, fetched 2026-07-16). Deliberately excludes each repo's
# non-runtime files (.gitattributes, quickstart.md, README.md).
FUNASR_ONLINE_MODEL_FILES="am.mvn:29b3c740a2c0cfc6b308126d31d7f265fa2be74f3bb095cd2f143ea970896ae5
config.yaml:35e6bf41f8c7eaf9a0f787af7fdc8fc5ed75fa8009ade7d3c2f3ef5bce20c648
configuration.json:cbf1c4e973cbb914d5c3aa24dcb30468bccc3abef60c1b9f9bb28b1f75c81255
decoder_quant.onnx:873d21ee80c7345bfc27944b843699fe16bba021fd020747d38aef2dfc103681
model_quant.onnx:dd4121cf45102018c26f9256f0b862df416edfcd06b0863ef4ce378a63c7d5e2
tokens.json:2b20c2b12572d682afff84ce1c8d560f67b8b32a4c1f21567411d141ed352127"

# The four companion models (the ledgered Task 16 gap, closed by the
# 2026-07-16 live gate): server-side VAD, the offline/2pass rescoring AM,
# streaming punctuation, and inverse text normalization.
FUNASR_VAD_MODEL_ID="damo/speech_fsmn_vad_zh-cn-16k-common-onnx"
FUNASR_VAD_MODEL_FILES="am.mvn:6820fef9687708c4fc3fab2530179c8fcea6262daa25514380056cd8f6eb1754
config.yaml:2ef334f2d7776edd86ed696296774f87550206c256bfabc597872ad861831589
configuration.json:f62fcbcebbaade798714b34c521cad87d869ee6a327ceed948e01ff2336bbfc0
model_quant.onnx:5289eb2aa3c9af2d7a4284bcfa7c3ceb81d360814ed4203239b6c5d0569da8a1"

FUNASR_OFFLINE_MODEL_ID="damo/speech_paraformer-large-vad-punc_asr_nat-zh-cn-16k-common-vocab8404-onnx"
FUNASR_OFFLINE_MODEL_FILES="am.mvn:29b3c740a2c0cfc6b308126d31d7f265fa2be74f3bb095cd2f143ea970896ae5
config.yaml:4f35265cc3c6dd906a2668b62847183e441310d82df6438bace9b8f6dab3bf7d
configuration.json:6e4e5234d4f657eb5530fbda198915b9f219aedbaa13a7b59b62819f43022af3
model_quant.onnx:80fa5c8a87f5ae77ea2dc233ad220b9415343c8681d538e59f019f2acc837694
tokens.json:2b20c2b12572d682afff84ce1c8d560f67b8b32a4c1f21567411d141ed352127"

FUNASR_PUNC_MODEL_ID="damo/punc_ct-transformer_zh-cn-common-vad_realtime-vocab272727-onnx"
FUNASR_PUNC_MODEL_FILES="config.yaml:4b57cf5d7a3310937ac2d73aa0ea89770e022d62c99dcf3e247f7dbeb0b0260d
configuration.json:7c7884ea9e28c103034672afc1f8d37e8758af6d1eeeaf3a40396ef89975b9cd
model_quant.onnx:a167b716ac5ade229b45c0e5c8fafc935cf65abda8b37597c781332ec2970a89
tokens.json:c960ab87bccea4aa15cf49a59f71973c2c330b46668048cd8da253749ec71ee3"

FUNASR_ITN_MODEL_ID="thuduj12/fst_itn_zh"
FUNASR_ITN_MODEL_FILES="configuration.json:52f2864a0245fd59162431fb54fcda8a083729183c86532037d6bcaa6df9d7e6
zh_itn_tagger.fst:b6e7f892c1fd1b313ea94215d529160c237b2d575b2b98969ed5ca0c10ff7300
zh_itn_verbalizer.fst:de9d39002de8d73e97e3740d98d037c4aa8f421881a62baa3f0e022add994a34"

# install_one_funasr_model DEST MODEL_ID FILES — download+sha256-verify each
# pinned weight file for MODEL_ID into DEST/MODEL_ID/ — the exact
# relative-path convention the server's --download-model-dir/--*-dir flag
# pairs resolve LOCALLY, without touching the network, when a model ID is
# already present under download-model-dir (the reason the model-ID string
# doubles as a directory path here; proven against the real pinned image by
# the 2026-07-16 live gate, :ro mount included). Re-run safe: each file is
# independently content-addressed by its own pinned sha256, so re-verifying
# an existing file on every call is cheap and self-heals a partial prior
# download — unlike install_livekit_binary's single version-stamp file, no
# separate stamp is needed.
install_one_funasr_model() {
  local dest="$1" model_id="$2" files="$3"
  local model_dir="$dest/$model_id"
  mkdir -p "$model_dir"

  local line name want got dst url
  while IFS= read -r line; do
    [ -n "$line" ] || continue
    name="${line%%:*}"; want="${line#*:}"
    dst="$model_dir/$name"
    if [ -f "$dst" ]; then
      if command -v sha256sum >/dev/null 2>&1; then got="$(sha256sum "$dst" | cut -d' ' -f1)"
      else got="$(shasum -a 256 "$dst" | cut -d' ' -f1)"; fi
      if [ "$got" = "$want" ]; then
        info "FunASR model file $model_id/$name already present + verified — skipping."
        continue
      fi
      info "FunASR model file $model_id/$name present but checksum mismatch — re-downloading."
    fi
    url="https://modelscope.cn/api/v1/models/${model_id}/repo?Revision=master&FilePath=${name}"
    info "Downloading FunASR model file $model_id/$name…"
    if ! curl -fsSL -o "$dst.tmp" "$url"; then
      rm -f "$dst.tmp"
      die "failed to download $url — check network access, or pre-place the pinned FunASR model files under $model_dir."
    fi
    if command -v sha256sum >/dev/null 2>&1; then got="$(sha256sum "$dst.tmp" | cut -d' ' -f1)"
    else got="$(shasum -a 256 "$dst.tmp" | cut -d' ' -f1)"; fi
    if [ "$got" != "$want" ]; then
      rm -f "$dst.tmp"
      die "FunASR model file $model_id/$name checksum mismatch: expected $want, got $got — refusing to install a tampered or corrupt model weight. Re-download and retry."
    fi
    mv "$dst.tmp" "$dst"
    chmod 0644 "$dst"
  done <<EOF
$files
EOF
  info "FunASR model $model_id installed to $model_dir (sha256 verified)."
}

# install_funasr_models DEST — all five models setjoin-funasr.service's
# ExecStart names explicitly (online + the four companions the 2026-07-16
# live gate pinned; ~750MB total on first run, re-verify-only afterwards).
install_funasr_models() {
  local dest="$1"
  install_one_funasr_model "$dest" "$FUNASR_ONLINE_MODEL_ID"  "$FUNASR_ONLINE_MODEL_FILES"
  install_one_funasr_model "$dest" "$FUNASR_VAD_MODEL_ID"     "$FUNASR_VAD_MODEL_FILES"
  install_one_funasr_model "$dest" "$FUNASR_OFFLINE_MODEL_ID" "$FUNASR_OFFLINE_MODEL_FILES"
  install_one_funasr_model "$dest" "$FUNASR_PUNC_MODEL_ID"    "$FUNASR_PUNC_MODEL_FILES"
  install_one_funasr_model "$dest" "$FUNASR_ITN_MODEL_ID"     "$FUNASR_ITN_MODEL_FILES"
}

# provision_valkey_conf OUTFILE — writes the loopback-only, no-persistence
# Valkey config (bus-only — the setjoin-valkey.service unit needs no
# writable state dir). Reads VALKEY_PASSWORD (required) from the
# environment; law 3: this is the SAME value rendered into livekit.yaml and
# egress.yaml in the same install run.
provision_valkey_conf() {
  local outfile="$1"
  [ -n "${VALKEY_PASSWORD:-}" ] || { echo "provision_valkey_conf: VALKEY_PASSWORD is required" >&2; return 1; }

  cat > "$outfile" <<CONF
# setjoin Valkey config — generated by deploy/scripts/install.sh
# (provision_valkey_conf). Bus only for the SFU<->Egress message plane
# (D7/§3.3) — no persistence, so a lost Valkey never loses durable state.
bind 127.0.0.1
port 6390
requirepass ${VALKEY_PASSWORD}
save ""
appendonly no
protected-mode yes
CONF
  chmod 600 "$outfile"
}

# Native TLS front door (#413). Read literal EnvironmentFile assignments; never source secrets.
tls_front_value() { sed -n "s/^$2=//p" "$1" 2>/dev/null | tail -1 || true; }
tls_front_edge_proxy() {
  [ -f "$1" ] || return 1
  local val
  val="$(config_env_value "$1" TLS_EDGE_PROXY | tr '[:upper:]' '[:lower:]')"
  case "$val" in
    true|1|yes) return 0 ;;
    *) return 1 ;;
  esac
}
tls_front_enabled() {
  [ -f "$1" ] && [ -n "$(config_env_value "$1" TLS_CERT)" ] && ! tls_front_edge_proxy "$1"
}
# Release N+1 (#560) fail-closed preflight for retired built-in ACME configuration.
# Parses systemd EnvironmentFile quoting (so "" / '' empty assignments are ignored)
# and inspects both CONFIG_ENV and the caller's environment without leaking values.
check_no_retired_acme_config() {
  local config="${1:-}"
  python3 - "$_LIB_LIVEKIT_DIR/yaml-config.py" "$config" <<'PY'
import importlib.util, os, sys

yc_path, config_path = sys.argv[1], sys.argv[2]
parsed = {}
if config_path and os.path.isfile(config_path):
    spec = importlib.util.spec_from_file_location("yc", yc_path)
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    parsed = mod.parse_systemd_env_file(config_path)

truthy = {"1", "t", "T", "TRUE", "true", "True"}
triggers = set()

def inspect(items):
    for key, val in items:
        if key == "TLS_AUTOCERT_CACHE_DIR":
            continue
        if key == "TLS_AUTOCERT_ROLLOUT":
            if val.strip() in truthy:
                triggers.add("TLS_AUTOCERT_ROLLOUT")
            continue
        if key == "RUST_WORKERS_ON":
            if any(part.strip() == "acme-renewal" for part in val.split(",")):
                triggers.add("RUST_WORKERS_ON=acme-renewal")
            continue
        if key.startswith(("ACME_", "TLS_DNS_", "TLS_AUTOCERT_")):
            if val.strip():
                triggers.add(key)

inspect(parsed.items())
inspect(os.environ.items())

if triggers:
    names = ",".join(sorted(triggers))
    sys.stderr.write(
        f"   ✗ Built-in ACME (triggers=[{names}]) was retired in Release N+1 (#560); "
        f"remove ACME_*/TLS_AUTOCERT_*/TLS_DNS_* and `acme-renewal` from {config_path or 'environment'} "
        "and migrate to an edge TLS/ACME proxy + deploy/scripts/export-edge-pem.sh "
        "(see docs/guides/EDGE_TLS_ACME_MIGRATION.md).\n"
    )
    sys.exit(1)
PY
}
tls_front_set() {
  local config="$1" key="$2" value="$3" tmp
  tmp=$(mktemp "${config}.XXXXXX") || return 1
  grep -v "^$key=" "$config" > "$tmp" || true
  printf '%s=%s\n' "$key" "$value" >> "$tmp"
  cat "$tmp" > "$config"
  rm -f "$tmp"
}
configure_tls_front() {
  local config="$1" key names filtered worker additions is_edge_proxy=0
  [ -f "$config" ] || return 0
  if tls_front_edge_proxy "$config"; then
    is_edge_proxy=1
  fi
  # Always strip retired Release N workers (#560) from existing config.env,
  # and strip http-tls/cert-monitor when TLS_EDGE_PROXY=true so a same-host
  # edge proxy (Caddy/Angie) owns :443 while Setjoin keeps TLS_CERT for mail/LDAP.
  for key in GO_WORKERS_OFF RUST_WORKERS_ON; do
    if grep -q "^$key=" "$config" 2>/dev/null; then
      names=$(config_env_value "$config" "$key")
      filtered=""
      local _old_ifs="$IFS"
      IFS=','
      for worker in $names; do
        worker="${worker#"${worker%%[![:space:]]*}"}"
        worker="${worker%"${worker##*[![:space:]]}"}"
        [ -n "$worker" ] || continue
        case "$worker" in
          tls-ticket-keys|http-port80) continue ;;
          http-tls|cert-monitor)
            if [ "$is_edge_proxy" = 1 ]; then continue; fi
            ;;
        esac
        filtered="${filtered:+$filtered,}$worker"
      done
      IFS="$_old_ifs"
      tls_front_set "$config" "$key" "$filtered" || return 1
    fi
  done
  tls_front_enabled "$config" || return 0
  # Reserve only an unused loopback socket; systemd owns the public TLS descriptor.
  tls_front_set "$config" LISTEN_ADDR 127.0.0.1:0 || return 1
  for key in GO_WORKERS_OFF RUST_WORKERS_ON; do
    names=$(config_env_value "$config" "$key")
    additions='cert-monitor http-tls http-h2c'
    for worker in $additions; do
      case ",$names," in *,$worker,*) ;; *) names="${names:+$names,}$worker" ;; esac
    done
    tls_front_set "$config" "$key" "$names" || return 1
  done
}
render_tls_front_env() {
  local outfile="$1" config="$2" tmp
  tmp=$(mktemp "${outfile}.XXXXXX") || return 1
  # Static PEM paths only; DB tiers/worker ownership live in federation.env.
  grep -E '^(HOSTNAME|TLS_CERT|TLS_KEY)=' "$config" > "$tmp" || true
  chmod 0640 "$tmp"
  mv -f "$tmp" "$outfile"
}

# Local TLS readiness accepts the installation's self-signed leaf, while still
# requiring a TLS handshake and the native front-door health response.
tls_front_probe_url() {
  local address
  address=$(tls_front_value "$1" GATEWAY_HTTPS_LISTEN)
  address="${address:-443}"
  case "$address" in
    :*) address="127.0.0.1$address" ;;
    *:*) address="${address/#0.0.0.0:/127.0.0.1:}"; address="${address/#\[::\]:/[::1]:}" ;;
    *) address="127.0.0.1:$address" ;;
  esac
  printf 'https://%s/_gateway/healthz\n' "$address"
}

# Descriptor-relative TLS cache directory creation shared by install.sh and upgrade.sh.
# Creates missing parents (0755) and leaf (0700) without following untrusted symlinks,
# optionally recording created_devino into a rollback metadata file.
ensure_tls_cache_dir() {
  local target="$1" meta_path="${2:-}"
  if [ "$(id -u)" != 0 ] && [ "$target" = /var/cache/mailserver/autocert ]; then
    return 0
  fi
  python3 - "$target" "$meta_path" <<'PY' || return 1
import os, stat, sys
target = sys.argv[1].rstrip("/")
meta_path = sys.argv[2] if len(sys.argv) > 2 else ""
if not target or target == "/":
    sys.exit(1)
is_root = hasattr(os, "geteuid") and os.geteuid() == 0
setjoin_uid = setjoin_gid = None
if is_root:
    import grp, pwd
    setjoin_uid = pwd.getpwnam("setjoin").pw_uid
    setjoin_gid = grp.getgrnam("setjoin").gr_gid
if hasattr(os, "O_DIRECTORY") and hasattr(os, "O_NOFOLLOW") and target.startswith("/"):
    parts = [p for p in target.split("/") if p]
    dir_flags = os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW
    cur_fd = os.open("/", dir_flags)
    created_devino = None
    try:
        for idx, part in enumerate(parts):
            is_last = idx == len(parts) - 1
            if is_root:
                pst = os.fstat(cur_fd)
                allowed_owners = {0}
                if setjoin_uid is not None:
                    allowed_owners.add(setjoin_uid)
                if pst.st_uid not in allowed_owners or (pst.st_mode & 0o002) != 0:
                    raise PermissionError(f"untrusted parent directory before {part!r}")
            existed = True
            try:
                nxt = os.open(part, dir_flags, dir_fd=cur_fd)
            except FileNotFoundError:
                existed = False
                os.mkdir(part, 0o700 if is_last else 0o755, dir_fd=cur_fd)
                nxt = os.open(part, dir_flags, dir_fd=cur_fd)
                if not is_last:
                    os.fchmod(nxt, 0o755)
            os.close(cur_fd)
            cur_fd = nxt
            if is_last:
                st = os.fstat(cur_fd)
                if not stat.S_ISDIR(st.st_mode):
                    raise NotADirectoryError(target)
                if is_root and existed and st.st_uid != setjoin_uid and os.listdir(cur_fd):
                    raise PermissionError(f"non-empty directory {target} not owned by setjoin")
                os.fchmod(cur_fd, 0o700)
                if is_root:
                    os.fchown(cur_fd, setjoin_uid, setjoin_gid)
                if not existed:
                    created_devino = f"{st.st_dev}:{st.st_ino}"
    finally:
        os.close(cur_fd)
else:
    existed = os.path.isdir(target)
    parent = os.path.dirname(target)
    if parent:
        os.makedirs(parent, mode=0o755, exist_ok=True)
    os.makedirs(target, mode=0o700, exist_ok=True)
    os.chmod(target, 0o700)
    st = os.lstat(target)
    created_devino = None if existed else f"{st.st_dev}:{st.st_ino}"
if created_devino and meta_path and os.path.isfile(meta_path):
    with open(meta_path, "r", encoding="utf-8") as fh:
        lines = fh.read().splitlines()
    if "exists=0" in lines and not any(line.startswith("created_devino=") for line in lines):
        with open(meta_path, "a", encoding="utf-8", newline="\n") as fh:
            fh.write(f"created_devino={created_devino}\n")
PY
}

_is_empty_preserved_key() {
  case "$1" in
    IMAP_ADDR|IMAP_TLS_ADDR|SMTP_INBOUND_ADDR|SMTP_INBOUND_TLS_ADDR|SMTP_SUBMISSION_ADDR|WORM_LEGAL_HOLD_ENABLED|INTERNAL_DOMAINS) return 0 ;;
    *)
      case "$(printf '%s' "$1" | tr '[:upper:]' '[:lower:]')" in
        worm_mode|worm__mode|worm_retention_days) return 0 ;;
        *) return 1 ;;
      esac
      ;;
  esac
}

# Preserve the managed TLS settings across install's config.env regeneration,
# honoring explicit environment assignments without evaluating any value.
tls_front_preserve_settings() {
  local config="$1" key value rc=0 line="" ordered="" extra_key="" seen=0 existing=""
  local keys=(SETJOIN_CONFIG INTERNAL_DOMAINS SMTP_FRONT_ENABLED SMTP_INBOUND_ADDR SMTP_INBOUND_TLS_ADDR SMTP_SUBMISSION_ADDR SMTP_INBOUND_TLS_ENFORCE SMTP_INBOUND_MAX_CONNS SMTP_SUBMISSION_MAX_CONNS SMTP_PER_USER_MAX_CONNS SMTP_TLS_CERT_FILE SMTP_TLS_KEY_FILE IMAP_ADDR IMAP_TLS_ADDR IMAP_MAX_CONNS IMAP_PER_USER_MAX_CONNS IMAP_TLS_CERT_FILE IMAP_TLS_KEY_FILE TLS_AUTOCERT_CACHE_DIR TLS_EDGE_PROXY GATEWAY_HTTPS_LISTEN WORM_MODE WORM__MODE WORM_RETENTION_DAYS WORM_LEGAL_HOLD_ENABLED)
  if [ -f "$config" ]; then
    ordered=$(python3 "$_LIB_LIVEKIT_DIR/yaml-config.py" env-order --ci-keys WORM_MODE,WORM__MODE,WORM_RETENTION_DAYS "$config" "${keys[@]}") || return 1
    while IFS= read -r key; do
      [ -n "$key" ] || continue
      if [ "${!key+x}" = x ]; then
        continue
      fi
      rc=0
      line=$(python3 "$_LIB_LIVEKIT_DIR/yaml-config.py" env-preserve "$config" "$key") || rc=$?
      case "$rc" in
        0) printf '%s\n' "$line" ;;
        1) ;;
        3)
          if _is_empty_preserved_key "$key"; then
            printf '%s=\n' "$key"
          fi
          ;;
        *) return 1 ;;
      esac
    done <<< "$ordered"
  fi
  local shell_keys=("${keys[@]}")
  while IFS= read -r extra_key; do
    [ -n "$extra_key" ] || continue
    case "$(printf '%s' "$extra_key" | tr '[:upper:]' '[:lower:]')" in
      worm_mode|worm__mode|worm_retention_days)
        seen=0
        for existing in "${shell_keys[@]}"; do
          if [ "$existing" = "$extra_key" ]; then
            seen=1
            break
          fi
        done
        if [ "$seen" = 0 ]; then
          shell_keys+=("$extra_key")
        fi
        ;;
    esac
  done < <(compgen -v)
  for key in "${shell_keys[@]}"; do
    if [ "${!key+x}" = x ]; then
      value="${!key}"
      case "$value" in *$'\n'*|*$'\r'*) echo "TLS setting $key must be one EnvironmentFile line (use a config file for JSON)" >&2; return 1;; esac
      if [ -n "$value" ]; then
        printf '%s=%s\n' "$key" "$value"
      elif _is_empty_preserved_key "$key"; then
        printf '%s=\n' "$key"
      fi
    fi
  done
}

# IMAP's listener transfer is whole, with systemd owning both configured sockets.
imap_front_listen() {
  local config="$1" key="$2" fallback="$3"
  if [ "${!key+x}" = x ]; then printf '%s' "${!key}"
  elif [ -f "$config" ] && grep -q "^$key=" "$config"; then sed -n "s/^$key=//p" "$config" | tail -1
  else printf '%s' "$fallback"; fi
}
imap_front_enabled() {
  local config="$1"
  [ -n "$config" ] && [ -f "$config" ] || return 1
  [ -n "$(tls_front_value "$config" TLS_CERT)" ] && [ -n "$(tls_front_value "$config" TLS_KEY)" ] || return 1
  [ -n "$(imap_front_listen "$config" IMAP_ADDR :143)$(imap_front_listen "$config" IMAP_TLS_ADDR :993)" ]
}
configure_imap_front() {
  local config="$1" names
  imap_front_enabled "$config" || return 0
  names=$(tls_front_value "$config" GO_LISTENERS_OFF)
  case ",$names," in *,imap,*) ;; *) names="${names:+$names,}imap";; esac
  tls_front_set "$config" GO_LISTENERS_OFF "$names"
}

# SMTP's whole-listener transfer (#501). Rust owns inbound :25, the implicit-TLS
# variant and submission by default (#526); Go's
# listeners are then off. There is no runtime switch back: rollback reinstalls
# the previous release with its matching units, sockets and configuration.
smtp_front_listen() {
  local config="$1" key="$2" fallback="$3"
  if [ "${!key+x}" = x ]; then printf '%s' "${!key}"
  elif [ -f "$config" ] && grep -q "^$key=" "$config"; then sed -n "s/^$key=//p" "$config" | tail -1
  else printf '%s' "$fallback"; fi
}
smtp_front_enabled() {
  local config="$1"
  [ -n "$config" ] && [ -f "$config" ] || return 1
  # The old opt-in marker is retired. Explicit empty addresses disable a
  # listener; an old false marker must not strand upgrades on Go.
  [ -n "$(smtp_front_listen "$config" SMTP_INBOUND_ADDR :25)$(smtp_front_listen "$config" SMTP_INBOUND_TLS_ADDR '')$(smtp_front_listen "$config" SMTP_SUBMISSION_ADDR :587)" ]
}
configure_smtp_front() {
  local config="$1" names
  tls_front_set "$config" SMTP_FRONT_ENABLED true
  smtp_front_enabled "$config" || return 0
  names=$(tls_front_value "$config" GO_LISTENERS_OFF)
  if [ -n "$(smtp_front_listen "$config" SMTP_INBOUND_ADDR :25)$(smtp_front_listen "$config" SMTP_INBOUND_TLS_ADDR '')" ]; then
    case ",$names," in *,smtp,*) ;; *) names="${names:+$names,}smtp";; esac
  fi
  if [ -n "$(smtp_front_listen "$config" SMTP_SUBMISSION_ADDR :587)" ]; then
    case ",$names," in *,submission,*) ;; *) names="${names:+$names,}submission";; esac
  fi
  tls_front_set "$config" GO_LISTENERS_OFF "$names"
}
