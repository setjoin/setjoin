#!/usr/bin/env bash
# ──────────────────────────────────────────────────────────────────────────
# check-deploy-doc-currency-selftest.sh — proves check-deploy-doc-currency.sh
# actually FIRES (red-first proof, GA-readiness G1).
#
# Plants defects in synthetic operator guides, deploy scripts and the OCI
# README (a dangling env var, a dangling script path, a dead
# systemd unit name) and asserts the guard fails each, naming the offending
# line. Then asserts the guard passes clean against the REAL repo (no false
# positives on the doc set it just protected). Never mutates real files.
# ──────────────────────────────────────────────────────────────────────────
set -uo pipefail
ROOT="$(cd "$(dirname "$0")/../.." && pwd)"
GUARD="$ROOT/scripts/guards/check-deploy-doc-currency.sh"

TMP="$(mktemp -d)" || exit 1
trap 'rm -rf "$TMP"' EXIT

pass=0; fail=0
ok()  { echo "  ok: $1"; pass=$((pass+1)); }
bad() { echo "  FAIL: $1"; fail=$((fail+1)); }

# ── Case A: dangling env var must FIRE ──────────────────────────────────────
DOCS_A="$TMP/docs_a"; mkdir -p "$DOCS_A"
cat > "$DOCS_A/fake.md" <<'EOF'
# Fake guide
Set `TOTALLY_MADE_UP_ENV_VAR_XYZ` before starting the gateway.
EOF
out_a="$(DOCS_DIR="$DOCS_A" DEPLOY_SCRIPTS_DIR="$TMP/empty_scripts" bash "$GUARD" 2>&1)"; rc_a=$?
mkdir -p "$TMP/empty_scripts"
out_a="$(DOCS_DIR="$DOCS_A" DEPLOY_SCRIPTS_DIR="$TMP/empty_scripts" bash "$GUARD" 2>&1)"; rc_a=$?
if [ "$rc_a" -eq 0 ]; then bad "(A) dangling env var did NOT fire (rc=0)"; else ok "(A) dangling env var fails the guard (rc=$rc_a)"; fi
if printf '%s' "$out_a" | grep -q 'TOTALLY_MADE_UP_ENV_VAR_XYZ'; then ok "(A) names the offending token"; else bad "(A) did not name the token:"$'\n'"$out_a"; fi

# ── Case B: dangling script path must FIRE ──────────────────────────────────
DOCS_B="$TMP/docs_b"; mkdir -p "$DOCS_B"
cat > "$DOCS_B/fake.md" <<'EOF'
# Fake guide
Run `deploy/scripts/this-script-does-not-exist.sh` on the server.
EOF
out_b="$(DOCS_DIR="$DOCS_B" DEPLOY_SCRIPTS_DIR="$TMP/empty_scripts" bash "$GUARD" 2>&1)"; rc_b=$?
if [ "$rc_b" -eq 0 ]; then bad "(B) dangling script path did NOT fire (rc=0)"; else ok "(B) dangling script path fails the guard (rc=$rc_b)"; fi
if printf '%s' "$out_b" | grep -q 'this-script-does-not-exist.sh'; then ok "(B) names the offending path"; else bad "(B) did not name the path:"$'\n'"$out_b"; fi

# ── Case C: dead systemd unit name must FIRE (the exact G0-001 bug class) ──
SCRIPTS_C="$TMP/scripts_c"; mkdir -p "$SCRIPTS_C"
cat > "$SCRIPTS_C/upgrade-fake.sh" <<'EOF'
#!/usr/bin/env bash
systemctl stop mailserver
EOF
DOCS_EMPTY="$TMP/docs_empty"; mkdir -p "$DOCS_EMPTY"
cat > "$DOCS_EMPTY/fake.md" <<'EOF'
# placeholder (no candidate tokens)
EOF
out_c="$(DOCS_DIR="$DOCS_EMPTY" DEPLOY_SCRIPTS_DIR="$SCRIPTS_C" bash "$GUARD" 2>&1)"; rc_c=$?
if [ "$rc_c" -eq 0 ]; then bad "(C) dead systemd unit did NOT fire (rc=0)"; else ok "(C) dead systemd unit fails the guard (rc=$rc_c)"; fi
if printf '%s' "$out_c" | grep -q "names unit 'mailserver'"; then ok "(C) names the offending unit"; else bad "(C) did not name the unit:"$'\n'"$out_c"; fi

# ── Case D: flags between the verb and unit (or without a literal unit) must not become the unit
SCRIPTS_D="$TMP/scripts_d"; mkdir -p "$SCRIPTS_D"
cat > "$SCRIPTS_D/upgrade-valid.sh" <<'EOF'
#!/usr/bin/env bash
systemctl is-active --quiet setjoind
systemctl is-active --quiet setjoind.socket
systemctl show --property=Version --value >/dev/null 2>&1
systemctl is-active --quiet "$file"
systemctl enable setjoin-federation.socket
EOF
out_d="$(DOCS_DIR="$DOCS_EMPTY" DEPLOY_SCRIPTS_DIR="$SCRIPTS_D" bash "$GUARD" 2>&1)"; rc_d=$?
if [ "$rc_d" -eq 0 ]; then
  ok "(D) systemctl flags and template-backed socket unit pass without false positives"
else
  bad "(D) systemctl flags or socket unit triggered a false positive:"$'\n'"$out_d"
fi

# ── Case D2: unknown socket unit must still FIRE ─────────────────────────────
SCRIPTS_D2="$TMP/scripts_d2"; mkdir -p "$SCRIPTS_D2"
cat > "$SCRIPTS_D2/upgrade-bad-socket.sh" <<'EOF'
#!/usr/bin/env bash
systemctl enable setjoin-bogus.socket
EOF
out_d2="$(DOCS_DIR="$DOCS_EMPTY" DEPLOY_SCRIPTS_DIR="$SCRIPTS_D2" bash "$GUARD" 2>&1)"; rc_d2=$?
if [ "$rc_d2" -eq 0 ]; then bad "(D2) unknown socket unit did NOT fire (rc=0)"; else ok "(D2) unknown socket unit fails the guard (rc=$rc_d2)"; fi
if printf '%s' "$out_d2" | grep -q "names unit 'setjoin-bogus.socket'"; then ok "(D2) names the offending socket unit"; else bad "(D2) did not name the socket unit:"$'\n'"$out_d2"; fi

for retired in setjoin setjoin-auth setjoin-gateway setjoin-gateway.socket; do
  printf 'systemctl start %s\n' "$retired" > "$SCRIPTS_D2/upgrade-bad-socket.sh"
  if out_retired=$(DOCS_DIR="$DOCS_EMPTY" DEPLOY_SCRIPTS_DIR="$SCRIPTS_D2" bash "$GUARD" 2>&1); then
    bad "retired unit $retired was accepted"
  elif grep -Fq "names unit '$retired'" <<<"$out_retired"; then
    ok "refused retired unit $retired"
  else
    bad "wrong refusal for $retired"
  fi
done

# ── Case E: prose mentioning systemctl must not become a unit reference ────
SCRIPTS_E="$TMP/scripts_e"; mkdir -p "$SCRIPTS_E"
cat > "$SCRIPTS_E/prose-valid.sh" <<'EOF'
#!/usr/bin/env bash
command -v systemctl >/dev/null 2>&1 || echo "systemctl is unavailable"
EOF
out_e="$(DOCS_DIR="$DOCS_EMPTY" DEPLOY_SCRIPTS_DIR="$SCRIPTS_E" bash "$GUARD" 2>&1)"; rc_e=$?
if [ "$rc_e" -eq 0 ]; then
  ok "(E) quoted systemctl prose is not parsed as a command"
else
  bad "(E) quoted systemctl prose was treated as a unit:"$'\n'"$out_e"
fi

# HL-16 (#756). Run the real guard in a small copy of the default layout.
# No new environment override may be needed to examine the OCI README.
fixture="$TMP/operator tree"
mkdir -p "$fixture"/{scripts/guards,deploy/{generated,oci,scripts/hooks},docs/guides/office/deeper} || exit 1
cp "$ROOT/scripts/_base.sh" "$fixture/scripts/" || exit 1
cp "$GUARD" "$fixture/scripts/guards/" || exit 1
cp "$ROOT/deploy/generated/unit-catalog.sh" "$fixture/deploy/generated/" || exit 1
cp "$ROOT"/deploy/*.socket.template "$fixture/deploy/" || exit 1
touch "$fixture/deploy/setjoind.service.template" "$fixture/deploy/config.env.sample" || exit 1
printf '# Guide\n' >"$fixture/docs/guides/README.md"
guide="$fixture/docs/guides/office/deeper/live guide.md"
hook="$fixture/deploy/scripts/hooks/upgrade.sh"
oci="$fixture/deploy/oci/README.md"
guard_copy="$fixture/scripts/guards/check-deploy-doc-currency.sh"
printf 'Run `deploy/scripts/hooks/missing.sh`\n' >"$guide"
printf 'systemctl stop setjoin-no-such-service\n' >"$hook"
printf '# Operator setup\nSet `FAKE_OCI_OPTION`\n' >"$oci"
# An isolated guide fixture must not accidentally consume the default OCI
# guide. Neither its valid nor its invalid symbols describe the fixture.
if out=$(DOCS_DIR="$DOCS_EMPTY" DEPLOY_SCRIPTS_DIR="$SCRIPTS_E" bash "$guard_copy" 2>&1); then
  ok "HL-16 custom guides do not import the default OCI README"
else
  bad "HL-16 default OCI README leaked into the custom guide scan: $out"
fi

if out=$(bash "$guard_copy" 2>&1); then
  bad "HL-16 missed nested guides, nested scripts and OCI README"
else
  for defect in "$guide:1: path 'deploy/scripts/hooks/missing.sh'" \
    "$hook:1: systemd reference names unit 'setjoin-no-such-service'" \
    "$oci:2: \`FAKE_OCI_OPTION\`"; do
    if grep -Fq "$defect" <<<"$out"; then
      ok "HL-16 names $defect"
    else
      bad "HL-16 missing diagnostic for $defect"
    fi
  done
fi

printf 'Run `deploy/scripts/hooks/upgrade.sh`\n' >"$guide"
printf 'systemctl stop setjoind\n' >"$hook"
printf 'Use `SYS_ADMIN`\n' >"$oci"
printf 'cap_add: [SYS_ADMIN]\n' >"$fixture/deploy/oci/compose.yml"
mkdir -p "$TMP/outside" || exit 1
printf 'Set `OUTSIDE_GUARD_INPUT`\n' >"$TMP/outside/ignored.md"
ln -s "$TMP/outside" "$fixture/docs/guides/linked" || exit 1
if out=$(bash "$guard_copy" 2>&1); then
  ok "HL-16 nested references and a declared OCI capability pass without following linked directories"
else
  bad "HL-16 rejected valid references"$'\n'"$out"
fi
printf 'cap_add: []\n' >"$fixture/deploy/oci/compose.yml"
if out=$(bash "$guard_copy" 2>&1); then
  bad "HL-16 accepted the capability after its declaration disappeared"
elif grep -Fq "$oci:1: \`SYS_ADMIN\`" <<<"$out"; then
  ok "HL-16 verifies the documented capability against its source"
else
  bad "HL-16 wrong refusal for a missing capability"
fi

# ── Case F: the REAL repo doc set must PASS (no false positives) ──────────
out_f="$(bash "$GUARD" 2>&1)"; rc_f=$?
if [ "$rc_f" -eq 0 ]; then
  ok "(F) the real repo docs/deploy scripts pass the guard clean"
else
  bad "(F) the REAL repo fails the guard right now:"$'\n'"$out_f"
fi

echo ""
if [ "$fail" -ne 0 ]; then
  echo "check-deploy-doc-currency selftest FAILED ($fail/$((pass+fail)) checks failed)."
  exit 1
fi
echo "check-deploy-doc-currency selftest: all $pass checks passed (guard fires + is precise)."
