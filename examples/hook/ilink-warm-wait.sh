#!/usr/bin/env bash
# msg-relay warm-wait helper: keeps an external consumer warm across follow-up
# text messages while maintaining $STATE_DIR/ilink-warm.json (0600).
#
# Prints one line on exit:
#   NEW_MESSAGES  new batch landed in pending queue
#   IDLE_TIMEOUT  quiet for ILINK_WARM_IDLE seconds (default 180)
#   TOTAL_CAP     warm session hit ILINK_WARM_TOTAL seconds (default 1800)
set -uo pipefail
umask 077

STATE_DIR=${ILINK_HOOK_STATE_DIR:-${ILINK_HOOK_STATE:-$HOME/hooks/state}}
mkdir -p "$STATE_DIR"
chmod 700 "$STATE_DIR" 2>/dev/null || true

WARM=$STATE_DIR/ilink-warm.json
PENDING=$STATE_DIR/ilink-pending.json
IDLE=${ILINK_WARM_IDLE:-180}
TOTAL=${ILINK_WARM_TOTAL:-1800}
POLL=${ILINK_WARM_POLL:-5}

now_s=$(date +%s)
since=$now_s
if [ -f "$WARM" ]; then
  prev=$(jq -r '.since // empty' "$WARM" 2>/dev/null || true)
  [ -n "$prev" ] && since=$prev
fi
activity=$now_s
cap=$((since + TOTAL))
deadline=$((activity + IDLE))
[ "$deadline" -gt "$cap" ] && deadline=$cap

write_marker() {
  local tmp="$WARM.tmp.$$"
  jq -n --argjson s "$since" --argjson a "$activity" \
        --argjson h "$(date +%s)" --argjson u "$cap" \
        '{since: $s, activity: $a, heartbeat: $h, until: $u}' \
        > "$tmp" 2>/dev/null && mv "$tmp" "$WARM" 2>/dev/null || true
}
write_marker

while :; do
  n=$(date +%s)
  if [ -s "$PENDING" ]; then
    cnt=$(jq '[.msgs[]?] | length' "$PENDING" 2>/dev/null || echo 0)
    if [ "${cnt:-0}" -gt 0 ] 2>/dev/null; then
      echo NEW_MESSAGES
      exit 0
    fi
  fi
  if [ "$n" -ge "$deadline" ]; then
    rm -f "$WARM"
    if [ "$n" -ge "$cap" ]; then echo TOTAL_CAP; else echo IDLE_TIMEOUT; fi
    exit 0
  fi
  write_marker
  sleep "$POLL"
done
