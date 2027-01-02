#!/usr/bin/env bash
# test-livekit-render.sh — the one runnable check for lib-livekit.sh's
# render logic (ponytail: no framework, an assert-based script). Covers the
# livekit.yaml properties Task 14 must prove at render time, not just narrate:
#   (a) the SAME LIVEKIT_API_SECRET value lands in both the rendered yaml and
#       a config.env-shaped snippet (the drift-killer, spike §2 finding 3).
#   (b) with the TURN cert pair ABSENT, the rendered yaml carries
#       `enabled: false` (no-TURN, never no-SFU — eng BLOCKER #1); with the
#       pair PRESENT, `enabled: true`.
#   (c) no {{...}} placeholder ever survives into the rendered file.
# Plus the Meet B2 (Task 9) properties for the Valkey/Egress render legs:
#   (d) livekit.yaml's redis: block carries the SAME VALKEY_PASSWORD as
#       egress.yaml and valkey.conf (law 3, container edition).
#   (e) egress.yaml's cpu_cost defaults to 3 and honors an override.
#   (f) setjoin-egress.service renders CONTAINER_BIN + the pinned
#       EGRESS_IMAGE, and both new units carry StartLimit* in [Unit] (the
#       25bef473 lesson, structurally checked, not narrated).
#   (g) a missing required var (VALKEY_PASSWORD / LIVEKIT_API_SECRET /
#       CONTAINER_BIN) fails loud on every affected render function.
# Plus the Meet B3 (Task 16) properties for the OPTIONAL captions sidecar
# pair (setjoin-asr-bot + setjoin-funasr):
#   (h) both new units render with no surviving {{...}}, and both carry
#       StartLimit* in [Unit] (the 25bef473 lesson, extended).
#   (i) render_asrbot_env substitutes LIVEKIT_URL/FUNASR_URL/ASR_LISTEN/
#       ASR_MAX_MEETINGS/ASR_MAX_ACTIVE_TRACKS, defaults them correctly, and
#       REFUSES a non-loopback ASR_LISTEN (the bot.ValidateLoopback check,
#       caught a layer earlier).
#   (j) render_funasr_unit refuses both a missing CONTAINER_BIN and an
#       unpinned (CHANGEME/empty) FUNASR_IMAGE — the fail-loud-never-a-
#       silent-unpinned-pull posture the plan requires.
# Plus the B3 Task 18 pipeline-review properties:
#   (k) render_asrbot_env requires ASR_TOKEN (finding 1) and renders it.
#   (l) setjoin-funasr.service.template never binds --network=host, always
#       loopback-publishes -p 127.0.0.1:10096:10095, and never persists
#       stdout to journald (findings 2 + 3).
#
# Usage: bash deploy/scripts/test-livekit-render.sh
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "$0")" && pwd)"
# shellcheck source=lib-livekit.sh
source "$SCRIPT_DIR/lib-livekit.sh"

TMPL="$SCRIPT_DIR/../livekit.yaml.template"
EGRESS_TMPL="$SCRIPT_DIR/../egress.yaml.template"
EGRESS_UNIT_TMPL="$SCRIPT_DIR/../setjoin-egress.service.template"
ASRBOT_UNIT_TMPL="$SCRIPT_DIR/../setjoin-asr-bot.service.template"
FUNASR_UNIT_TMPL="$SCRIPT_DIR/../setjoin-funasr.service.template"
ASRBOT_ENV_TMPL="$SCRIPT_DIR/../asrbot.env.template"
# Arch review #A11: the 4 units that used to be bespoke-sed-rewritten by
# install.sh, now on the same render seam as everything else above.
SERVER_UNIT_TMPL="$SCRIPT_DIR/../setjoind.service.template"
SFU_UNIT_TMPL="$SCRIPT_DIR/../setjoin-sfu.service.template"
VALKEY_UNIT_TMPL="$SCRIPT_DIR/../setjoin-valkey.service.template"
INSTALL_SCRIPT="$SCRIPT_DIR/install.sh"
WORK="$(mktemp -d)"
trap 'rm -rf "$WORK"' EXIT

fail=0
assert_contains() { # assert_contains <file> <needle> <label>
  if grep -qF -- "$2" "$1"; then
    printf 'ok   - %s\n' "$3"
  else
    printf 'FAIL - %s (expected to find %q in %s)\n' "$3" "$2" "$1"
    fail=1
  fi
}
assert_not_contains() { # assert_not_contains <file> <needle> <label>
  if grep -qF -- "$2" "$1"; then
    printf 'FAIL - %s (did NOT expect %q in %s)\n' "$3" "$2" "$1"
    fail=1
  else
    printf 'ok   - %s\n' "$3"
  fi
}

# ── Case 1: no TURN cert pair on disk → TURN disabled, secret carried through ──
export HOSTNAME="test.example.com"
export LIVEKIT_API_SECRET="deadbeefcafef00d0123456789abcdef0123456789abcdef0123456789abcd"
export VALKEY_PASSWORD="valkeypw0123456789abcdef0123456789abcdef0123456789abcdef012345"
unset RTC_PORT_START RTC_PORT_END USE_EXTERNAL_IP TURN_CERT TURN_KEY 2>/dev/null || true
export TURN_CERT="$WORK/no-such-cert.pem"
export TURN_KEY="$WORK/no-such-key.pem"

render_livekit_yaml "$TMPL" "$WORK/no-turn.yaml"
assert_directive() { # assert_directive <file> <anchored-regex> <label>
  if grep -q -- "$2" "$1"; then
    printf 'ok   - %s\n' "$3"
  else
    printf 'FAIL - %s (expected to find /%s/ in %s)\n' "$3" "$2" "$1"
    fail=1
  fi
}
# Anchored to the `  enabled: false` DIRECTIVE (^  enabled: false), not a loose
# substring match — the template's own comment at livekit.yaml.template:44
# ("Missing cert => enabled: false") contains that substring unconditionally,
# so an unanchored assert_contains here passes even if the renderer always
# emits `enabled: true` (verified false-positive: forcing turn_enabled="true"
# unconditionally in lib-livekit.sh keeps this test green without this fix).
# Mirrors the already-anchored form at install.sh:582.
assert_directive "$WORK/no-turn.yaml" '^  enabled: false' "no cert pair -> turn.enabled: false"
assert_contains "$WORK/no-turn.yaml" "$LIVEKIT_API_SECRET" "secret substituted into livekit.yaml"
assert_not_contains "$WORK/no-turn.yaml" "{{" "no leftover {{...}} placeholders (no-turn case)"

# The drift-killer proof: a config.env-shaped snippet built from the SAME
# shell variable must carry the identical secret string.
printf 'LIVEKIT_API_KEY=setjoin\nLIVEKIT_API_SECRET=%s\nLIVEKIT_URL=ws://127.0.0.1:7880\n' \
  "$LIVEKIT_API_SECRET" > "$WORK/config.env.snippet"
YAML_SECRET="$(grep -A0 '^  setjoin:' "$WORK/no-turn.yaml" | awk '{print $2}')"
ENV_SECRET="$(grep '^LIVEKIT_API_SECRET=' "$WORK/config.env.snippet" | cut -d= -f2)"
if [ "$YAML_SECRET" = "$ENV_SECRET" ] && [ -n "$YAML_SECRET" ]; then
  printf 'ok   - %s\n' "same secret in livekit.yaml and config.env"
else
  printf 'FAIL - %s (yaml=%q env=%q)\n' "same secret in livekit.yaml and config.env" "$YAML_SECRET" "$ENV_SECRET"
  fail=1
fi

# ── Case 2: TURN cert pair PRESENT on disk → TURN enabled ──────────────────────
printf 'dummy-cert' > "$WORK/fullchain.pem"
printf 'dummy-key'  > "$WORK/privkey.pem"
export TURN_CERT="$WORK/fullchain.pem"
export TURN_KEY="$WORK/privkey.pem"
render_livekit_yaml "$TMPL" "$WORK/with-turn.yaml"
assert_directive "$WORK/with-turn.yaml" '^  enabled: true' "cert pair present -> turn.enabled: true"
assert_contains "$WORK/with-turn.yaml" "cert_file: $WORK/fullchain.pem" "cert_file path rendered"
assert_not_contains "$WORK/with-turn.yaml" "{{" "no leftover {{...}} placeholders (with-turn case)"

# ── Case 3: a required placeholder left unset must fail loud, not render garbage ──
unset LIVEKIT_API_SECRET
if render_livekit_yaml "$TMPL" "$WORK/should-not-exist.yaml" 2>"$WORK/err.txt"; then
  printf 'FAIL - %s\n' "render_livekit_yaml must fail when LIVEKIT_API_SECRET is unset"
  fail=1
else
  printf 'ok   - %s\n' "render_livekit_yaml fails loud on missing required var"
fi
export LIVEKIT_API_SECRET="deadbeefcafef00d0123456789abcdef0123456789abcdef0123456789abcd"

# Case 3b: same, but VALKEY_PASSWORD unset (Meet B2 — livekit.yaml's redis:
# block is required from birth, not optional).
unset VALKEY_PASSWORD
if render_livekit_yaml "$TMPL" "$WORK/should-not-exist-2.yaml" 2>"$WORK/err2.txt"; then
  printf 'FAIL - %s\n' "render_livekit_yaml must fail when VALKEY_PASSWORD is unset"
  fail=1
else
  printf 'ok   - %s\n' "render_livekit_yaml fails loud on missing VALKEY_PASSWORD"
fi
export VALKEY_PASSWORD="valkeypw0123456789abcdef0123456789abcdef0123456789abcdef012345"

# ── Case 4: livekit.yaml's redis: block carries VALKEY_PASSWORD (law 3) ────────
assert_contains "$WORK/no-turn.yaml" "$VALKEY_PASSWORD" "VALKEY_PASSWORD substituted into livekit.yaml's redis: block"
assert_directive "$WORK/no-turn.yaml" '^  address: 127.0.0.1:6390' "livekit.yaml redis.address is the loopback Valkey"

# ── Case 5: egress.yaml renders the bus block + cpu_cost (plan delta 4) ────────
render_egress_yaml "$EGRESS_TMPL" "$WORK/egress.yaml"
assert_contains "$WORK/egress.yaml" "address: 127.0.0.1:6390" "egress.yaml redis.address is the loopback Valkey"
assert_contains "$WORK/egress.yaml" "password: $VALKEY_PASSWORD" "egress.yaml carries the SAME VALKEY_PASSWORD as livekit.yaml"
assert_contains "$WORK/egress.yaml" "api_secret: $LIVEKIT_API_SECRET" "egress.yaml carries the SAME LIVEKIT_API_SECRET"
assert_directive "$WORK/egress.yaml" '^  room_composite_cpu_cost: 3' "egress.yaml cpu_cost defaults to 3"
assert_not_contains "$WORK/egress.yaml" "{{" "no leftover {{...}} placeholders (egress.yaml)"

EGRESS_ROOM_COMPOSITE_CPU_COST=6 render_egress_yaml "$EGRESS_TMPL" "$WORK/egress-override.yaml"
assert_directive "$WORK/egress-override.yaml" '^  room_composite_cpu_cost: 6' "egress.yaml cpu_cost honors an override"

# missing required var (VALKEY_PASSWORD) fails loud, not a broken render
unset VALKEY_PASSWORD
if render_egress_yaml "$EGRESS_TMPL" "$WORK/should-not-exist-3.yaml" 2>"$WORK/err3.txt"; then
  printf 'FAIL - %s\n' "render_egress_yaml must fail when VALKEY_PASSWORD is unset"
  fail=1
else
  printf 'ok   - %s\n' "render_egress_yaml fails loud on missing VALKEY_PASSWORD"
fi
export VALKEY_PASSWORD="valkeypw0123456789abcdef0123456789abcdef0123456789abcdef012345"

# ── Case 6: setjoin-egress.service.template renders CONTAINER_BIN + the
#    pinned EGRESS_IMAGE, honors an EGRESS_CPUQUOTA override, and never
#    lets a caller override the pinned image (no such placeholder exists) ──
export CONTAINER_BIN="/usr/bin/podman"
render_egress_unit "$EGRESS_UNIT_TMPL" "$WORK/setjoin-egress.service"
assert_contains "$WORK/setjoin-egress.service" "ExecStart=/usr/bin/podman run" "egress unit substitutes CONTAINER_BIN"
assert_contains "$WORK/setjoin-egress.service" "$EGRESS_IMAGE" "egress unit carries the pinned EGRESS_IMAGE digest"
assert_directive "$WORK/setjoin-egress.service" '^CPUQuota=400%' "egress unit CPUQuota defaults to 400%"
assert_not_contains "$WORK/setjoin-egress.service" "{{" "no leftover {{...}} placeholders (setjoin-egress.service)"

EGRESS_CPUQUOTA=800% render_egress_unit "$EGRESS_UNIT_TMPL" "$WORK/setjoin-egress-override.service"
assert_directive "$WORK/setjoin-egress-override.service" '^CPUQuota=800%' "egress unit CPUQuota honors an override"

unset CONTAINER_BIN
if render_egress_unit "$EGRESS_UNIT_TMPL" "$WORK/should-not-exist-4.service" 2>"$WORK/err4.txt"; then
  printf 'FAIL - %s\n' "render_egress_unit must fail when CONTAINER_BIN is unset"
  fail=1
else
  printf 'ok   - %s\n' "render_egress_unit fails loud on missing CONTAINER_BIN"
fi

# ── Case 7: provision_valkey_conf writes a loopback-only, no-persistence,
#    password-protected config (law 3: same password as the yaml renders) ──
provision_valkey_conf "$WORK/valkey.conf"
assert_contains "$WORK/valkey.conf" "bind 127.0.0.1" "valkey.conf binds loopback-only"
assert_contains "$WORK/valkey.conf" "port 6390" "valkey.conf listens on 6390 (never the default 6379)"
assert_contains "$WORK/valkey.conf" "requirepass $VALKEY_PASSWORD" "valkey.conf carries the SAME VALKEY_PASSWORD"
assert_contains "$WORK/valkey.conf" 'save ""' "valkey.conf disables RDB persistence (bus only)"
assert_contains "$WORK/valkey.conf" "appendonly no" "valkey.conf disables AOF persistence (bus only)"
mode="$(stat -c '%a' "$WORK/valkey.conf" 2>/dev/null || stat -f '%Lp' "$WORK/valkey.conf" 2>/dev/null)"
if [ "$mode" = "600" ]; then
  printf 'ok   - %s\n' "valkey.conf written mode 0600"
else
  printf 'FAIL - %s (mode=%s)\n' "valkey.conf written mode 0600" "$mode"
  fail=1
fi

unset VALKEY_PASSWORD
if provision_valkey_conf "$WORK/should-not-exist-5.conf" 2>"$WORK/err5.txt"; then
  printf 'FAIL - %s\n' "provision_valkey_conf must fail when VALKEY_PASSWORD is unset"
  fail=1
else
  printf 'ok   - %s\n' "provision_valkey_conf fails loud on missing VALKEY_PASSWORD"
fi
export VALKEY_PASSWORD="valkeypw0123456789abcdef0123456789abcdef0123456789abcdef012345"

# ── Case 8: the 25bef473 lesson, structurally checked on BOTH new units —
#    StartLimit* must live in [Unit] (systemd silently ignores them under
#    [Service]), not just asserted in prose ──
# unit_section FILE HEADER — prints from HEADER (e.g. '[Unit]') up to (and
# including) the next '[...]' section marker. A fixed grep -A<N> window
# (the original form of this helper) silently under-covers a unit whose
# [Unit] block has a long comment preamble before StartLimitBurst — found
# by extending this script to mailserver.service.template/
# setjoind.service.template/setjoin-sfu.service.template (arch review
# #A11), which all have longer [Unit] comment blocks than the -A10 window
# covered; this section-bounded form is correct for any block length.
unit_section() { # <file> <header>
  sed -n "/^\\${2}/,/^\\[/p" "$1"
}
assert_unit_section_has_startlimit() { # <file> <label>
  if unit_section "$1" '[Unit]' | grep -q '^StartLimitBurst='; then
    printf 'ok   - %s\n' "$2"
  else
    printf 'FAIL - %s ([Unit] section missing StartLimitBurst in %s)\n' "$2" "$1"
    fail=1
  fi
}
assert_unit_section_has_startlimit "$VALKEY_UNIT_TMPL" "setjoin-valkey.service.template: StartLimit* lives in [Unit]"
assert_unit_section_has_startlimit "$WORK/setjoin-egress.service" "setjoin-egress.service: StartLimit* lives in [Unit] (rendered)"
# The [Service] section of each unit must NOT also carry it (systemd ignores
# it there — a duplicate would be dead config, not a second safety net).
if unit_section "$VALKEY_UNIT_TMPL" '[Service]' | grep -q '^StartLimitBurst='; then
  printf 'FAIL - %s\n' "setjoin-valkey.service: StartLimitBurst must not also appear under [Service]"
  fail=1
else
  printf 'ok   - %s\n' "setjoin-valkey.service: no dead StartLimitBurst under [Service]"
fi

# ── Case 9: setjoin-asr-bot.service.template renders INSTALL_DIR (default +
#    override), no leftover {{...}}, and carries StartLimit* in [Unit] ──────
# Arch review #A11: User/Group now render in this SAME call (the two-pass
# render-then-sed hybrid #A11 called out as the next-bug seam is gone) —
# asserted here, not just in install.sh's own removed second pass.
render_asrbot_unit "$ASRBOT_UNIT_TMPL" "$WORK/setjoin-asr-bot.service"
assert_contains "$WORK/setjoin-asr-bot.service" "ExecStart=/opt/mailserver/bin/asrbotd" "asrbot unit defaults INSTALL_DIR to /opt/mailserver"
assert_contains "$WORK/setjoin-asr-bot.service" "EnvironmentFile=/etc/setjoin/asrbot.env" "asrbot unit reads asrbot.env (never config.env — D4, no DB/S3 credential)"
assert_contains "$WORK/setjoin-asr-bot.service" "User=setjoin" "asrbot unit renders User=setjoin in the SAME call (no more two-pass hybrid)"
assert_contains "$WORK/setjoin-asr-bot.service" "Group=setjoin" "asrbot unit renders Group=setjoin in the SAME call (no more two-pass hybrid)"
assert_not_contains "$WORK/setjoin-asr-bot.service" "{{" "no leftover {{...}} placeholders (setjoin-asr-bot.service)"

INSTALL_DIR=/srv/setjoin render_asrbot_unit "$ASRBOT_UNIT_TMPL" "$WORK/setjoin-asr-bot-override.service"
assert_contains "$WORK/setjoin-asr-bot-override.service" "ExecStart=/srv/setjoin/bin/asrbotd" "asrbot unit INSTALL_DIR honors an override"

# ── Case 10: setjoin-funasr.service.template renders CONTAINER_BIN + the
#    pinned FUNASR_IMAGE, honors an optional FUNASR_GPU_ARGS, and refuses
#    both a missing CONTAINER_BIN and an unpinned FUNASR_IMAGE ───────────────
export CONTAINER_BIN="/usr/bin/podman"
render_funasr_unit "$FUNASR_UNIT_TMPL" "$WORK/setjoin-funasr.service"
assert_contains "$WORK/setjoin-funasr.service" "ExecStart=/usr/bin/podman run" "funasr unit substitutes CONTAINER_BIN"
assert_contains "$WORK/setjoin-funasr.service" "$FUNASR_IMAGE" "funasr unit carries the pinned FUNASR_IMAGE digest"
assert_contains "$WORK/setjoin-funasr.service" "/workspace/models:ro" "funasr unit mounts the model volume read-only"
assert_not_contains "$WORK/setjoin-funasr.service" "{{" "no leftover {{...}} placeholders (setjoin-funasr.service)"

# Findings 2 + 3 (B3 Task 18 pipeline review): no host-networking (network-
# wide exposure of an unauthenticated plaintext-WS server), an explicit
# loopback-only port publish matching FUNASR_URL's default, and stdout
# never journald-persisted (spoken transcript retention, D4).
assert_not_contains "$WORK/setjoin-funasr.service" "--network=host" "funasr unit does not use --network=host (finding 2: network-wide exposure)"
assert_contains "$WORK/setjoin-funasr.service" "-p 127.0.0.1:10096:10095" "funasr unit loopback-publishes 10096->10095 (finding 2: matches FUNASR_URL's default)"
assert_contains "$WORK/setjoin-funasr.service" "--port 10095" "funasr unit pins the container's own listen port explicitly (finding 2)"
assert_contains "$WORK/setjoin-funasr.service" "StandardOutput=null" "funasr unit does not journald-persist stdout (finding 3: spoken-transcript retention)"
assert_contains "$WORK/setjoin-funasr.service" "StandardError=journal" "funasr unit still journals stderr (crash diagnostics)"

FUNASR_GPU_ARGS="--device nvidia.com/gpu=all" render_funasr_unit "$FUNASR_UNIT_TMPL" "$WORK/setjoin-funasr-gpu.service"
assert_contains "$WORK/setjoin-funasr-gpu.service" "--device nvidia.com/gpu=all" "funasr unit FUNASR_GPU_ARGS honors an override"

unset CONTAINER_BIN
if render_funasr_unit "$FUNASR_UNIT_TMPL" "$WORK/should-not-exist-6.service" 2>"$WORK/err6.txt"; then
  printf 'FAIL - %s\n' "render_funasr_unit must fail when CONTAINER_BIN is unset"
  fail=1
else
  printf 'ok   - %s\n' "render_funasr_unit fails loud on missing CONTAINER_BIN"
fi
export CONTAINER_BIN="/usr/bin/podman"

# A CHANGEME-pin-at-deploy sentinel (the honest fallback the plan allows
# when a real digest can't be fetched) must never be rendered into a unit
# that would pull an unpinned image — the never-a-silent-unpinned-pull
# posture, machine-checked, not just asserted in the honesty ledger prose.
_FUNASR_IMAGE_REAL="$FUNASR_IMAGE"
FUNASR_IMAGE="CHANGEME-pin-at-deploy"
if render_funasr_unit "$FUNASR_UNIT_TMPL" "$WORK/should-not-exist-7.service" 2>"$WORK/err7.txt"; then
  printf 'FAIL - %s\n' "render_funasr_unit must fail when FUNASR_IMAGE is a CHANGEME sentinel"
  fail=1
else
  printf 'ok   - %s\n' "render_funasr_unit fails loud on an unpinned (CHANGEME) FUNASR_IMAGE"
fi
FUNASR_IMAGE="$_FUNASR_IMAGE_REAL"

# ── Case 11: asrbot.env.template renders LIVEKIT_URL/FUNASR_URL/ASR_LISTEN/
#    ASR_TOKEN/ASR_MAX_MEETINGS/ASR_MAX_ACTIVE_TRACKS, defaults correctly,
#    honors an override, and REFUSES a non-loopback ASR_LISTEN (asrbot's own
#    bot.ValidateLoopback check, caught a layer earlier at install time) and
#    a missing ASR_TOKEN (finding 1, asrbot's own bot.ValidateToken check,
#    caught a layer earlier too) ─────────────────────────────────────────
export LIVEKIT_URL="ws://127.0.0.1:7880"
export ASR_TOKEN="test-asr-token"
unset FUNASR_URL ASR_LISTEN ASR_MAX_MEETINGS ASR_MAX_ACTIVE_TRACKS 2>/dev/null || true
render_asrbot_env "$ASRBOT_ENV_TMPL" "$WORK/asrbot.env"
assert_contains "$WORK/asrbot.env" "LIVEKIT_URL=ws://127.0.0.1:7880" "asrbot.env substitutes LIVEKIT_URL"
assert_contains "$WORK/asrbot.env" "FUNASR_URL=ws://127.0.0.1:10096" "asrbot.env defaults FUNASR_URL"
assert_contains "$WORK/asrbot.env" "ASR_LISTEN=127.0.0.1:7890" "asrbot.env defaults ASR_LISTEN to loopback"
assert_contains "$WORK/asrbot.env" "ASR_TOKEN=test-asr-token" "asrbot.env substitutes ASR_TOKEN (finding 1)"
assert_contains "$WORK/asrbot.env" "ASR_MAX_MEETINGS=2" "asrbot.env defaults ASR_MAX_MEETINGS"
assert_contains "$WORK/asrbot.env" "ASR_MAX_ACTIVE_TRACKS=4" "asrbot.env defaults ASR_MAX_ACTIVE_TRACKS"
assert_not_contains "$WORK/asrbot.env" "{{" "no leftover {{...}} placeholders (asrbot.env)"

ASR_MAX_MEETINGS=5 ASR_MAX_ACTIVE_TRACKS=8 LIVEKIT_URL="ws://127.0.0.1:7880" ASR_TOKEN="test-asr-token" \
  render_asrbot_env "$ASRBOT_ENV_TMPL" "$WORK/asrbot-override.env"
assert_contains "$WORK/asrbot-override.env" "ASR_MAX_MEETINGS=5" "asrbot.env ASR_MAX_MEETINGS honors an override"
assert_contains "$WORK/asrbot-override.env" "ASR_MAX_ACTIVE_TRACKS=8" "asrbot.env ASR_MAX_ACTIVE_TRACKS honors an override"

unset LIVEKIT_URL
if render_asrbot_env "$ASRBOT_ENV_TMPL" "$WORK/should-not-exist-8.env" 2>"$WORK/err8.txt"; then
  printf 'FAIL - %s\n' "render_asrbot_env must fail when LIVEKIT_URL is unset"
  fail=1
else
  printf 'ok   - %s\n' "render_asrbot_env fails loud on missing LIVEKIT_URL"
fi
export LIVEKIT_URL="ws://127.0.0.1:7880"

if ASR_LISTEN="0.0.0.0:7890" render_asrbot_env "$ASRBOT_ENV_TMPL" "$WORK/should-not-exist-9.env" 2>"$WORK/err9.txt"; then
  printf 'FAIL - %s\n' "render_asrbot_env must refuse a non-loopback ASR_LISTEN"
  fail=1
else
  printf 'ok   - %s\n' "render_asrbot_env refuses a non-loopback ASR_LISTEN (0.0.0.0)"
fi

unset ASR_TOKEN
if render_asrbot_env "$ASRBOT_ENV_TMPL" "$WORK/should-not-exist-10.env" 2>"$WORK/err10.txt"; then
  printf 'FAIL - %s\n' "render_asrbot_env must fail when ASR_TOKEN is unset (finding 1)"
  fail=1
else
  printf 'ok   - %s\n' "render_asrbot_env fails loud on missing ASR_TOKEN (finding 1)"
fi
export ASR_TOKEN="test-asr-token"

# ── Case 12: the 25bef473 lesson, extended to the two Task 16 units ────────
assert_unit_section_has_startlimit "$WORK/setjoin-asr-bot.service" "setjoin-asr-bot.service: StartLimit* lives in [Unit] (rendered)"
assert_unit_section_has_startlimit "$WORK/setjoin-funasr.service" "setjoin-funasr.service: StartLimit* lives in [Unit] (rendered)"
if unit_section "$WORK/setjoin-asr-bot.service" '[Service]' | grep -q '^StartLimitBurst='; then
  printf 'FAIL - %s\n' "setjoin-asr-bot.service: StartLimitBurst must not also appear under [Service]"
  fail=1
else
  printf 'ok   - %s\n' "setjoin-asr-bot.service: no dead StartLimitBurst under [Service]"
fi

# ── Case 13: render_setjoind_unit (Rust setjoind, unit setjoind.service) ──
export INSTALL_DIR="/opt/setjoin"
export DATA_DIR="/var/lib/setjoin"
export CONFIG_ENV="/etc/setjoin/config.env"
export SETJOIND_AUTH_ENV=/etc/setjoin/setjoind-auth.env
export SETJOIND_ENV="/etc/setjoin/setjoind.env"
render_setjoind_unit "$SERVER_UNIT_TMPL" "$WORK/setjoind.service"
assert_contains "$WORK/setjoind.service" "ExecStart=/opt/setjoin/current/setjoind --subsystems=all" "gateway unit runs Rust setjoind from immutable current"
assert_contains "$WORK/setjoind.service" "ConditionPathExists=/opt/setjoin/current/setjoind" "gateway unit guards on setjoind"
assert_contains "$WORK/setjoind.socket" "ConditionPathExists=/opt/setjoin/current/setjoind" "gateway socket guards on setjoind"
assert_contains "$WORK/setjoind.service" "EnvironmentFile=/etc/setjoin/setjoind.env" "gateway unit substitutes SETJOIND_ENV"
if grep -Eq '^EnvironmentFile=.*(config\.env|db-credentials\.env)$' "$WORK/setjoind.service"; then
  printf 'FAIL - %s\n' "gateway unit must never load broad config.env or db-credentials.env"
  fail=1
else
  printf 'ok   - %s\n' "gateway unit never loads broad config.env or db-credentials.env"
fi
assert_not_contains "$WORK/setjoind.service" "setjoin.service" "gateway unit does not depend on retired Go setjoin.service"
assert_contains "$WORK/setjoind.service" "User=setjoin" "gateway unit defaults USER to setjoin"
assert_contains "$WORK/setjoind.service" "Group=setjoin" "gateway unit defaults GROUP to setjoin"
assert_not_contains "$WORK/setjoind.service" "{{" "no leftover {{...}} placeholders (setjoind.service)"
assert_unit_section_has_startlimit "$WORK/setjoind.service" "setjoind.service: StartLimit* lives in [Unit] (rendered)"

for _var in INSTALL_DIR SETJOIND_ENV SETJOIND_AUTH_ENV CONFIG_ENV; do
  _saved="$(eval "echo \${$_var}")"
  unset "$_var"
  if render_setjoind_unit "$SERVER_UNIT_TMPL" "$WORK/should-not-exist-11-$_var.service" 2>"$WORK/err11-$_var.txt"; then
    printf 'FAIL - %s\n' "render_setjoind_unit must fail when $_var is unset"
    fail=1
  else
    printf 'ok   - %s\n' "render_setjoind_unit fails loud on missing $_var"
  fi
  export "$_var=$_saved"
done

# Case 14: Private projection and inherited auth configuration
assert_contains "$WORK/setjoind.service" "WorkingDirectory=/opt/setjoin/current" "immutable working directory"
assert_contains "$WORK/setjoind.service" "EnvironmentFile=/etc/setjoin/setjoind-auth.env" "private settings"
assert_contains "$WORK/setjoind.service" "Environment=CONFIG_PATH=/etc/setjoin/setjoind-auth.env" "private bootstrap path"
assert_not_contains "$WORK/setjoind.service" "db-credentials" "schema credentials excluded"
assert_not_contains "$WORK/setjoind.service" "auth/login" "readiness sends no credential request"
mkdir -p "$WORK/auth-env-test"
auth_dir="$WORK/auth-env-test"
ed_pin='11qYAYKxCrfVS/7TyWQHOg7hcvPapiMlrwIaaPcHURo'
ml_pin=$(python3 -c 'import base64; print(base64.b64encode(b"\xfb\xff" * 976).decode().rstrip("="))')
cat > "$WORK/auth-env-test/config.env" <<'ENV'
JWT_SECRET=fixture-auth-secret
DB_DSN=postgres://setjoin_app:apppw@127.0.0.1:5432/mailserver
BACKUP_SIGNING_KEY_FILE=/etc/setjoin/backup-signing-key
BACKUP_SIGNING_KEY=inline-key-must-stay-out
BACKUP_ALLOW_UNSIGNED_LEGACY=true
ENV
printf 'BACKUP_TRUSTED_PUBLIC_KEY=%s\nBACKUP_PREVIOUS_TRUSTED_PUBLIC_KEY="%s"\n' "$ed_pin" "$ml_pin" >>"$auth_dir/config.env"
cat > "$WORK/auth-env-test/db-credentials.env" <<'ENV'
DB_WORKER_DSN=postgres://setjoin_worker:workerpw@127.0.0.1:5432/mailserver
DB_OWNER_DSN=postgres://mail:ownerpw@127.0.0.1:5432/mailserver
DB_DIRECT_OWNER_DSN=postgres://mail:ownerpw@127.0.0.1:5432/mailserver
BACKUP_TRUSTED_PUBLIC_KEY=wrong-namespace
ENV
chmod 0600 "$WORK/auth-env-test/db-credentials.env"
render_setjoind_auth_env "$WORK/auth-env-test/auth.env" "$WORK/auth-env-test/config.env" "$WORK/auth-env-test/db-credentials.env"
assert_not_contains "$WORK/auth-env-test/auth.env" "LISTEN_ADDR=" "no standalone auth listener"
assert_contains "$WORK/auth-env-test/auth.env" "JWT_SECRET=fixture-auth-secret" "private signing settings"
assert_contains "$WORK/auth-env-test/auth.env" "DB_WORKER_DSN=postgres://setjoin_worker:workerpw@127.0.0.1:5432/mailserver" "auth.env extracts DB_WORKER_DSN from split credential file"
assert_not_contains "$WORK/auth-env-test/auth.env" "DB_OWNER_DSN" "auth.env never exposes DB_OWNER_DSN"
assert_not_contains "$WORK/auth-env-test/auth.env" "DB_DIRECT_OWNER_DSN" "auth.env never exposes DB_DIRECT_OWNER_DSN"
assert_not_contains "$WORK/auth-env-test/auth.env" "AUTHSERVER_GO_UPSTREAM" "auth.env never emits AUTHSERVER_GO_UPSTREAM"
assert_contains "$auth_dir/auth.env" "BACKUP_SIGNING_KEY_FILE=/etc/setjoin/backup-signing-key" "private backup signer path"
assert_not_contains "$auth_dir/auth.env" "inline-key-must-stay-out" "no inline signing key"
assert_not_contains "$auth_dir/auth.env" "BACKUP_ALLOW_UNSIGNED_LEGACY" "no unsigned backup override"
assert_not_contains "$auth_dir/auth.env" "wrong-namespace" "database credentials cannot set backup pins"
if [ "$(config_env_value "$auth_dir/auth.env" BACKUP_TRUSTED_PUBLIC_KEY)" != "$ed_pin" ] ||
   [ "$(config_env_value "$auth_dir/auth.env" BACKUP_PREVIOUS_TRUSTED_PUBLIC_KEY)" != "$ml_pin" ]; then
  printf 'FAIL - backup public pins changed during private projection\n'
  fail=1
fi
_auth_mode="$(stat -c %a "$WORK/auth-env-test/auth.env")"
if [ "$_auth_mode" = "600" ]; then
  printf 'ok   - %s\n' "auth.env mode is 0600"
else
  printf 'FAIL - %s (got %s)\n' "auth.env mode is 0600" "$_auth_mode"
  fail=1
fi
for _bad_listen in "localhost:8443" "[::]:8443" "0.0.0.0:8443" "127.0.0.1:65536" "127.0.0.1"; do
  if GATEWAY_LISTEN="$_bad_listen" render_setjoind_unit "$SERVER_UNIT_TMPL" "$WORK/bad.service" 2>/dev/null; then
    printf 'FAIL - %s\n' "render_setjoind_unit must refuse invalid listen $_bad_listen"
    fail=1
  else
    printf 'ok   - %s\n' "render_setjoind_unit refuses $_bad_listen"
  fi
done
ln -s "$WORK/auth-env-test/db-credentials.env" "$WORK/auth-env-test/cred.link"
if render_setjoind_auth_env "$WORK/auth-env-test/bad-link.env" "$WORK/auth-env-test/config.env" "$WORK/auth-env-test/cred.link" 2>/dev/null; then
  printf 'FAIL - %s\n' "render_setjoind_auth_env must refuse symlinked credential file"
  fail=1
else
  printf 'ok   - %s\n' "render_setjoind_auth_env refuses symlinked credential file"
fi
cp "$auth_dir/auth.env" "$auth_dir/prior.env"
ln -s "$auth_dir/config.env" "$auth_dir/config.link"
if render_setjoind_auth_env "$auth_dir/auth.env" "$auth_dir/config.link" "$auth_dir/db-credentials.env" 2>/dev/null; then
  printf 'FAIL - accepted symlinked backup config\n'
  fail=1
fi
cmp "$auth_dir/auth.env" "$auth_dir/prior.env"
# Both formats use canonical standard base64. Reject truncation, padding,
# zero keys, nonzero unused bits and bad characters without publishing either pin.
zero_ed=$(python3 -c 'print("A" * 43)')
zero_ml=$(python3 -c 'print("A" * 2603)')
for bad_pin in "" "$zero_ed" "$zero_ml" "$ed_pin=" "${ed_pin%?}" "${ed_pin%?}p" "${ml_pin%?}!" "${ml_pin%?}x"; do
  printf 'BACKUP_TRUSTED_PUBLIC_KEY=%s\nBACKUP_PREVIOUS_TRUSTED_PUBLIC_KEY=%s\n' "$ed_pin" "$bad_pin" >"$auth_dir/bad.env"
  if render_setjoind_auth_env "$auth_dir/auth.env" "$auth_dir/bad.env" "$auth_dir/db-credentials.env" 2>"$auth_dir/error"; then
    printf 'FAIL - accepted malformed backup pin\n'
    fail=1
  fi
  cmp "$auth_dir/auth.env" "$auth_dir/prior.env"
  if [ -n "$bad_pin" ] && grep -Fq -- "$bad_pin" "$auth_dir/error"; then
    printf 'FAIL - invalid backup setting echoed in diagnostic\n'
    fail=1
  fi
done
grep -v '^BACKUP_PREVIOUS_TRUSTED_PUBLIC_KEY=' "$auth_dir/config.env" >"$auth_dir/rotated.env"
render_setjoind_auth_env "$auth_dir/auth.env" "$auth_dir/rotated.env" "$auth_dir/db-credentials.env"
assert_not_contains "$auth_dir/auth.env" 'BACKUP_PREVIOUS_TRUSTED_PUBLIC_KEY' "retired pin removed on refresh"
assert_contains "$auth_dir/auth.env" "$ed_pin" "restore pin survives previous pin retirement"

# ── Case 15: render_sfu_unit — INSTALL_DIR + LIVEKIT_YAML (default + override) ──
render_sfu_unit "$SFU_UNIT_TMPL" "$WORK/setjoin-sfu.service"
assert_contains "$WORK/setjoin-sfu.service" "WorkingDirectory=/opt/setjoin" "sfu unit substitutes INSTALL_DIR (WorkingDirectory)"
assert_contains "$WORK/setjoin-sfu.service" "ExecStart=/opt/setjoin/bin/livekit-server --config /etc/setjoin/livekit.yaml" "sfu unit substitutes INSTALL_DIR + defaults LIVEKIT_YAML"
assert_contains "$WORK/setjoin-sfu.service" "User=setjoin" "sfu unit defaults USER to setjoin"
assert_contains "$WORK/setjoin-sfu.service" "Group=setjoin" "sfu unit defaults GROUP to setjoin"
assert_contains "$WORK/setjoin-sfu.service" "AF_NETLINK" "sfu unit preserves the AF_NETLINK fix (netlink RIB, 2026-07-16 fresh-VM gate)"
assert_not_contains "$WORK/setjoin-sfu.service" "{{" "no leftover {{...}} placeholders (setjoin-sfu.service)"
assert_unit_section_has_startlimit "$WORK/setjoin-sfu.service" "setjoin-sfu.service: StartLimit* lives in [Unit] (rendered)"

LIVEKIT_YAML="/custom/path/livekit.yaml" render_sfu_unit "$SFU_UNIT_TMPL" "$WORK/setjoin-sfu-override.service"
assert_contains "$WORK/setjoin-sfu-override.service" "--config /custom/path/livekit.yaml" "sfu unit LIVEKIT_YAML honors an override"

_saved="$INSTALL_DIR"; unset INSTALL_DIR
if render_sfu_unit "$SFU_UNIT_TMPL" "$WORK/should-not-exist-13.service" 2>"$WORK/err13.txt"; then
  printf 'FAIL - %s\n' "render_sfu_unit must fail when INSTALL_DIR is unset"
  fail=1
else
  printf 'ok   - %s\n' "render_sfu_unit fails loud on missing INSTALL_DIR"
fi
export INSTALL_DIR="$_saved"

# ── Case 16: render_valkey_unit — User/Group only; the config path is
#    DELIBERATELY never a token (the "valkey no-path-rewrite" fact) ────────
render_valkey_unit "$VALKEY_UNIT_TMPL" "$WORK/setjoin-valkey.service"
assert_contains "$WORK/setjoin-valkey.service" "User=setjoin" "valkey unit defaults USER to setjoin"
assert_contains "$WORK/setjoin-valkey.service" "Group=setjoin" "valkey unit defaults GROUP to setjoin"
assert_contains "$WORK/setjoin-valkey.service" "ExecStart=/usr/bin/valkey-server /etc/setjoin/valkey.conf" "valkey unit's config path stays hardcoded (no-path-rewrite fact preserved)"
assert_not_contains "$WORK/setjoin-valkey.service" "{{" "no leftover {{...}} placeholders (setjoin-valkey.service)"
assert_unit_section_has_startlimit "$WORK/setjoin-valkey.service" "setjoin-valkey.service: StartLimit* lives in [Unit] (rendered)"

# Installer ownership boundary: operator-managed files may coexist under
# /etc/setjoin. Recursively chowning CONFIG_DIR broke SeaweedFS credentials on
# the real Ubuntu deployment only after the container restarted.
if grep -qF 'chown -R setjoin:setjoin "$INSTALL_DIR" "$DATA_DIR" "$CONFIG_DIR"' "$INSTALL_SCRIPT"; then
  printf 'FAIL - %s\n' "installer must not recursively chown CONFIG_DIR"
  fail=1
else
  printf 'ok   - %s\n' "installer preserves operator-managed CONFIG_DIR file ownership"
fi

# ── Case 17: digest-pinned image registry prefix override (#147) ──────────────
_egress_digest="${EGRESS_IMAGE##*@}"
_funasr_digest="${FUNASR_IMAGE##*@}"
_rewritten_egress="$(rewrite_pinned_image_registry "$EGRESS_IMAGE" "harbor.corp.internal:8443/mirror/")"
if [ "$_rewritten_egress" = "harbor.corp.internal:8443/mirror/livekit/egress:v1.13.0@${_egress_digest}" ]; then
  printf 'ok   - %s\n' "rewrite_pinned_image_registry preserves repo, tag, and immutable @sha256 digest"
else
  printf 'FAIL - %s (got %q)\n' "rewrite_pinned_image_registry output" "$_rewritten_egress"
  fail=1
fi
_rewritten_lib="$(rewrite_pinned_image_registry "alpine:3.20@${_egress_digest}" "reg.internal")"
if [ "$_rewritten_lib" = "reg.internal/library/alpine:3.20@${_egress_digest}" ]; then
  printf 'ok   - %s\n' "rewrite_pinned_image_registry expands implicit library/ image"
else
  printf 'FAIL - %s (got %q)\n' "rewrite_pinned_image_registry implicit library" "$_rewritten_lib"
  fail=1
fi
for _bad_img in "docker.io/livekit/egress:v1.13.0" "docker.io/livekit/egress" "docker.io/livekit/egress@sha256:short" "CHANGEME-pin-at-deploy"; do
  if rewrite_pinned_image_registry "$_bad_img" "harbor.corp.internal" >/dev/null 2>&1; then
    printf 'FAIL - %s\n' "rewrite_pinned_image_registry must refuse unpinned image $_bad_img"
    fail=1
  else
    printf 'ok   - %s\n' "rewrite_pinned_image_registry refuses unpinned image $_bad_img"
  fi
done
for _bad_reg in "https://harbor.corp.internal" "http://proxy.example/https://docker.io" "user:pass@harbor.corp.internal" "harbor.corp.internal/../escape" "harbor.corp.internal?url=x" "harbor.corp.internal:0" "harbor.corp.internal:65536"; do
  if rewrite_pinned_image_registry "$EGRESS_IMAGE" "$_bad_reg" >/dev/null 2>&1; then
    printf 'FAIL - %s\n' "rewrite_pinned_image_registry must refuse bad prefix $_bad_reg"
    fail=1
  else
    printf 'ok   - %s\n' "rewrite_pinned_image_registry refuses bad prefix $_bad_reg"
  fi
done
if rewrite_pinned_image_registry "$EGRESS_IMAGE" "harbor.corp.internal:65535/cache" >/dev/null 2>&1; then
  printf 'ok   - %s\n' "rewrite_pinned_image_registry accepts max valid port 65535"
else
  printf 'FAIL - %s\n' "rewrite_pinned_image_registry rejected valid port 65535"
  fail=1
fi

export CONTAINER_BIN="/usr/bin/podman"
SETJOIN_IMAGE_REGISTRY="harbor.corp.internal/cache" render_egress_unit "$EGRESS_UNIT_TMPL" "$WORK/setjoin-egress-mirror.service"
assert_contains "$WORK/setjoin-egress-mirror.service" "harbor.corp.internal/cache/livekit/egress:v1.13.0@${_egress_digest}" "egress unit rewrites registry prefix while preserving digest pin"
SETJOIN_IMAGE_REGISTRY="harbor.corp.internal/cache" render_funasr_unit "$FUNASR_UNIT_TMPL" "$WORK/setjoin-funasr-mirror.service"
assert_contains "$WORK/setjoin-funasr-mirror.service" "harbor.corp.internal/cache/funasr_repo/funasr:funasr-runtime-sdk-online-cpu-0.1.13@${_funasr_digest}" "funasr unit rewrites registry prefix while preserving digest pin"

# ── Case 18: release mirror URL validation & fallback with SHA-256 verification (#147) ──
if validate_release_mirror_url "https://mirror.corp.internal/setjoin/" >/dev/null 2>&1 \
  && validate_release_mirror_url "http://127.0.0.1:18080/releases" >/dev/null 2>&1 \
  && validate_release_mirror_url "http://[::1]:18080/releases" >/dev/null 2>&1; then
  printf 'ok   - %s\n' "validate_release_mirror_url accepts https, IPv4 loopback, and IPv6 loopback http"
else
  printf 'FAIL - %s\n' "validate_release_mirror_url rejected valid mirror URL"
  fail=1
fi
for _bad_mirror in \
  "http://mirror.example.com/releases" \
  "https://user:pw@mirror.example.com/r" \
  "https://mirror.example.com/r?url=x" \
  "https://proxy.example/https://github.com/livekit" \
  "https://proxy.example/a%3a%2fb" \
  "https://proxy.example/http:%2fexample" \
  'https://mirror.example.com/a\b' \
  "http://[::1]:0/releases" \
  "http://[::1]:70000/releases" \
  "http://[::1]:notaport/releases"; do
  if validate_release_mirror_url "$_bad_mirror" >/dev/null 2>&1; then
    printf 'FAIL - %s\n' "validate_release_mirror_url must refuse $_bad_mirror"
    fail=1
  else
    printf 'ok   - %s\n' "validate_release_mirror_url refuses $_bad_mirror"
  fi
done

python3 - "$WORK" <<'PY' > "$WORK/mirror-ports.env" &
import http.server, socketserver, sys, threading

work = sys.argv[1]
good = b"genuine-pinned-livekit-tarball-bytes"
bad  = b"tampered-mirror-tarball-bytes-000000"

class M1(http.server.BaseHTTPRequestHandler):
    def log_message(self, *a): pass
    def do_GET(self):
        self.send_response(500); self.send_header("Content-Length", "4"); self.end_headers(); self.wfile.write(b"down")

class M2(http.server.BaseHTTPRequestHandler):
    def log_message(self, *a): pass
    def do_GET(self):
        self.send_response(200); self.send_header("Content-Length", str(len(bad))); self.end_headers(); self.wfile.write(bad)

class Origin(http.server.BaseHTTPRequestHandler):
    def log_message(self, *a): pass
    def do_GET(self):
        self.send_response(200); self.send_header("Content-Length", str(len(good))); self.end_headers(); self.wfile.write(good)

servers = []
ports = []
for cls in (M1, M2, Origin):
    s = socketserver.TCPServer(("127.0.0.1", 0), cls)
    ports.append(s.server_address[1])
    t = threading.Thread(target=s.serve_forever, daemon=True)
    t.start()
    servers.append(s)

print(f"M1_PORT={ports[0]}\nM2_PORT={ports[1]}\nORIGIN_PORT={ports[2]}", flush=True)
import time
time.sleep(15)
PY
_mirror_py_pid=$!
for _ in $(seq 1 40); do
  grep -q '^ORIGIN_PORT=' "$WORK/mirror-ports.env" 2>/dev/null && break
  sleep 0.05
done
# shellcheck disable=SC1091
source "$WORK/mirror-ports.env"
printf 'genuine-pinned-livekit-tarball-bytes' > "$WORK/expected-asset"
_expected_sha="$(_sha256_file "$WORK/expected-asset")"
if SETJOIN_RELEASE_MIRRORS="http://127.0.0.1:${M1_PORT},http://127.0.0.1:${M2_PORT}" \
  download_pinned_asset "$WORK/downloaded-asset" "livekit/v1.13.5/test.tar.gz" "http://127.0.0.1:${ORIGIN_PORT}/test.tar.gz" "$_expected_sha" 2>"$WORK/mirror.log"; then
  if cmp -s "$WORK/expected-asset" "$WORK/downloaded-asset"; then
    printf 'ok   - %s\n' "download_pinned_asset rejects 500 + tampered mirror and succeeds from origin"
  else
    printf 'FAIL - %s\n' "download_pinned_asset downloaded bytes differ"
    fail=1
  fi
else
  printf 'FAIL - %s\n' "download_pinned_asset failed to fall back to origin"
  cat "$WORK/mirror.log" >&2
  fail=1
fi
# Empty comma-separated entries fail closed; IPv6 brackets do not pathname-glob.
for _bad_csv in "http://127.0.0.1:${M1_PORT},,http://127.0.0.1:${M2_PORT}" "http://127.0.0.1:${M1_PORT},"; do
  if SETJOIN_RELEASE_MIRRORS="$_bad_csv" \
    download_pinned_asset "$WORK/should-fail-empty" "livekit/v1.13.5/test.tar.gz" "http://127.0.0.1:${ORIGIN_PORT}/test.tar.gz" "$_expected_sha" 2>/dev/null; then
    printf 'FAIL - %s\n' "download_pinned_asset must reject empty mirror list entry ($_bad_csv)"
    fail=1
  else
    printf 'ok   - %s\n' "download_pinned_asset rejects empty mirror list entry ($_bad_csv)"
  fi
done
# Create a decoy file matching glob pattern `http://1:*` wouldn't exist, and verify IPv6 [::1] passes without globbing and falls back cleanly to origin.
if SETJOIN_RELEASE_MIRRORS="http://[::1]:1" \
  download_pinned_asset "$WORK/downloaded-ipv6-fallback" "livekit/v1.13.5/test.tar.gz" "http://127.0.0.1:${ORIGIN_PORT}/test.tar.gz" "$_expected_sha" 2>/dev/null \
  && cmp -s "$WORK/expected-asset" "$WORK/downloaded-ipv6-fallback"; then
  printf 'ok   - %s\n' "download_pinned_asset handles IPv6 bracket mirror without globbing and falls back to origin"
else
  printf 'FAIL - %s\n' "download_pinned_asset failed with IPv6 bracket mirror"
  fail=1
fi
kill "$_mirror_py_pid" 2>/dev/null || true
wait "$_mirror_py_pid" 2>/dev/null || true

if [ "$fail" = "0" ]; then
  echo "PASS: test-livekit-render.sh"
else
  echo "FAIL: test-livekit-render.sh (see above)" >&2
  exit 1
fi
