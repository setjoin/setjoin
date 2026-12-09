#!/usr/bin/env bash
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
cd "$ROOT"

mode="${1:-quick}"
case "$mode" in
  list)
    printf '%s\n' \
      'quick    Rust + web + database deterministic gate; verifies retired micro-UX flags absent' \
      'db       fresh-schema reducer/pgTAP and OFF-flag gate' \
      'web      focused browser-unit/component/type/localization gate' \
      'security authorization, egress, registry/error, and namespace contract gate' \
      'full     quick + complete Rust suite + EdgeContract route/drift/ratchet'
    exit 0
    ;;
  quick|db|web|security|full) ;;
  *) echo "usage: $0 [list|quick|db|web|security|full]" >&2; exit 2 ;;
esac

run_rust() {
  (cd "$ROOT/server" && cargo test --locked -p setjoin-jmap -p setjoin-platform --lib)
}

run_web() {
  (cd webmail && npm test -- --run \
    src/lib/stores/searchQuery.test.ts \
    src/lib/search/searchIntent.test.ts \
    src/lib/components/mail/SearchIntentRail.test.ts \
    src/lib/mail/mailWork.test.ts \
    src/lib/components/mail/MailRow.test.ts \
    src/lib/components/mail/MessageList.test.ts \
    src/lib/components/mail/MailWorkRail.test.ts \
    src/lib/stores/composeStore.svelte.test.ts \
    src/lib/components/ComposeScreen.test.ts \
    'src/routes/admin/(system)/webhooks/webhooks.test.ts')
  (cd webmail && npm run check)
}

run_db() {
  bash scripts/load-test-schema.sh
  pg_prove -h "${PGHOST:-127.0.0.1}" -p "${PGPORT:-5432}" \
    -U "${PGUSER:-mail}" -d "${PGDATABASE:-mailserver_test}" \
    sql/tests/sender_control_center.pg \
    sql/tests/mail_work.pg \
    sql/tests/mail_comments.pg \
    sql/tests/mail_work_notifications.pg \
    sql/tests/mail_work_business_time.pg \
    sql/tests/mail_work_digest_delivery.pg \
    sql/tests/mail_work_internal_actions.pg \
    sql/tests/mail_drafts.pg

  for key in feature.mail_search_builder feature.sender_control_center feature.shared_mail_work \
    feature.shared_mail_comments feature.shared_mail_notifications feature.shared_mail_analytics \
    feature.shared_mail_integrations feature.shared_mail_drafts; do
    count="$(psql -h "${PGHOST:-127.0.0.1}" -p "${PGPORT:-5432}" -U "${PGUSER:-mail}" \
      -d "${PGDATABASE:-mailserver_test}" -Atqc "SELECT count(*) FROM feature_toggles WHERE key='$key'")"
    [[ "$count" == 0 ]] || { echo "retired micro-UX flag $key must not exist in feature_toggles" >&2; exit 1; }
  done
}

run_security() {
  (cd "$ROOT/server" && cargo test --locked -p setjoin-platform -p setjoin-jmap)
  bash scripts/guards/check-api-namespace.sh
  rg -q "message bodies, comments, recipients, subjects" docs/guides/SHARED_MAIL_PRODUCTIVITY.md
  rg -q "unknown event type" server/crates/domains/platform/src/webhooks.rs
}

case "$mode" in
  db) run_db ;;
  web) run_web ;;
  security) run_security ;;
  quick) run_rust; run_web; run_db ;;
  full)
    run_rust
    run_web
    run_db
    run_security
    (cd "$ROOT/server" && cargo test --locked -p setjoin-jmap -p setjoin-platform)
    bash scripts/ci/verify-architecture-r2.sh route
    ;;
esac

echo "webmail productivity $mode verification passed"
