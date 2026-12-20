#!/usr/bin/env bash
# Shared by browser-complete and onboarding. Only the stack started here can
# publish its PID on descriptor 3 after it owns the listeners.
STACK_PID=""
STACK_STATE=""

prepare_stack() {
  STACK_STATE=$(mktemp -d "${TMPDIR:-/tmp}/setjoin-stack.XXXXXX")
}

launch_stack() {
  local script=$1 log=$2
  if [[ -z "$STACK_STATE" ]]; then prepare_stack; fi
  E2E_STACK_NOTIFY=1 bash "$script" >"$log" 2>&1 3>"$STACK_STATE/ready" &
  STACK_PID=$!
}

stack_ready() {
  local ready
  [[ -r "$STACK_STATE/ready" ]] &&
    IFS= read -r ready <"$STACK_STATE/ready" &&
    [[ "$ready" = "$STACK_PID" ]] && kill -0 "$STACK_PID" 2>/dev/null
}

stop_stack() {
  local status=0
  if [[ -n "$STACK_PID" ]]; then
    # A clean supervised TERM exits 0 after cleanup. A crash, a signal
    # without that handler, or failed cleanup must fail the lane.
    if ! jobs -pr | grep -Fxq "$STACK_PID" || ! kill -TERM "$STACK_PID" 2>/dev/null; then
      status=1
    fi
    for _ in {1..100}; do
      kill -0 "$STACK_PID" 2>/dev/null || break
      sleep 0.25
    done
    if kill -0 "$STACK_PID" 2>/dev/null; then
      echo "E2E stack $STACK_PID still stopping. Inspect $STACK_STATE before retrying." >&2
      # Leave the supervisor and readiness record intact. Avoid a second
      # termination attempt from the controller's EXIT trap.
      STACK_PID=""
      STACK_STATE=""
      return 1
    fi
    wait "$STACK_PID" || status=$?
    STACK_PID=""
  fi
  if [[ -n "$STACK_STATE" ]]; then
    if [[ -S "$STACK_STATE/control.sock" ]]; then rm -f -- "$STACK_STATE/control.sock" || status=1; fi
    rm -f -- "$STACK_STATE/ready" && rmdir -- "$STACK_STATE" || status=1
    STACK_STATE=""
  fi
  if ((status)); then
    echo "E2E stack stopped unexpectedly or cleanup failed (status $status)." >&2
    return "$status"
  fi
}

finish_stack() {
  local status=$?
  trap - EXIT
  trap '' INT TERM
  local cleanup_status=0
  stop_stack || cleanup_status=$?
  if ((status == 0)); then status=$cleanup_status; fi
  exit "$status"
}
trap finish_stack EXIT
trap 'exit 130' INT
trap 'exit 143' TERM
