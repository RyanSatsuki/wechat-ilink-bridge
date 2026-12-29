#!/usr/bin/env bash
# msg-relay: hook 长轮询收发脚本（纯转发精简版）
#
# 职责：
#   - 单实例锁（ilink-watch.lock）与驱动锁（ilink-driver.lock，避免与 bind 并发）
#   - 两段式长轮询：ilink.py poll -> 原子落盘 pending -> owner 点亮 typing -> ilink.py commit -> wake
#   - 告警闭环（alert-state.json）：仅上报状态类别与时长，不包含任何消息正文
#   - 绝不执行版本检查、订阅更新、自更新、记忆合并或 systemd/keeper 守护
#   - 日志不记录消息正文，仅记录时间戳与事件类别，并定时调用 prune-logs 轮转与清理（<=7天）
set -euo pipefail
umask 077

if [ -z "${HATCH_HOOK_RUNTIME:-}" ]; then
  echo "msg-relay-watch: HATCH_HOOK_RUNTIME is not set; refusing to run without hook runtime" >&2
  exit 1
fi
if [ ! -r "$HATCH_HOOK_RUNTIME" ]; then
  echo "msg-relay-watch: HATCH_HOOK_RUNTIME=$HATCH_HOOK_RUNTIME is not readable" >&2
  exit 1
fi
_runtime_owner=$(stat -c %U "$HATCH_HOOK_RUNTIME" 2>/dev/null || echo "")
_runtime_mode=$(stat -c %a "$HATCH_HOOK_RUNTIME" 2>/dev/null || echo "")
if [ -n "$_runtime_owner" ] && [ "$_runtime_owner" != "$(id -un 2>/dev/null || echo "")" ] && [ "$_runtime_owner" != "root" ]; then
  echo "msg-relay-watch: WARNING: HATCH_HOOK_RUNTIME is owned by $_runtime_owner" >&2
fi
if [ -n "$_runtime_mode" ] && [ $((8#$_runtime_mode & 8#022)) -ne 0 ]; then
  echo "msg-relay-watch: WARNING: HATCH_HOOK_RUNTIME is group/world-writable (mode $_runtime_mode)" >&2
fi
source "$HATCH_HOOK_RUNTIME"

DATA_DIR=${ILINK_DATA_DIR:-$HOME/msg-relay-data}
STATE_DIR=${ILINK_HOOK_STATE_DIR:-${ILINK_HOOK_STATE:-$HOME/hooks/state}}
mkdir -p "$DATA_DIR" "$STATE_DIR"
chmod 700 "$DATA_DIR" "$STATE_DIR" 2>/dev/null || true

ILINK_PY=${ILINK_CLIENT:-$DATA_DIR/ilink.py}
NOW=$(date +%s)

# 单实例锁：防 hook 脚本自身重叠
exec 9>"$STATE_DIR/ilink-watch.lock"
if ! flock -n 9; then
  exit 0
fi

# 共享驱动锁（与 ilink.py bind 互斥）：拿不到锁安静退出，不碰心跳、不 poll
exec 8>>"$STATE_DIR/ilink-driver.lock"
if ! flock -n 8; then
  exit 0
fi

# 存活心跳
touch "$STATE_DIR/ilink-heartbeat"

PENDING=$STATE_DIR/ilink-pending.json
PROC=$STATE_DIR/ilink-processing.json
WARM=$STATE_DIR/ilink-warm.json
COMMIT_PENDING=$STATE_DIR/ilink-commit-pending.json
RESCAN=$DATA_DIR/rescan_notified
POLLLOG=$DATA_DIR/poll.log
ALERT=$DATA_DIR/alert-state.json
DRY=${HATCH_HOOK_DRY_RUN:-0}

now_str() { date '+%Y-%m-%d %H:%M:%S'; }

# 仅记录时间与固定事件码，绝不记录消息正文或原始响应体
log_event_line() {
  [ "$DRY" = "1" ] && return 0
  echo "[$(now_str)] $1" >> "$POLLLOG"
  chmod 600 "$POLLLOG" 2>/dev/null || true
  trim_poll_log
}

trim_poll_log() {
  [ "$DRY" = "1" ] && return 0
  [ -f "$POLLLOG" ] || return 0
  local n
  n=$(wc -l < "$POLLLOG" 2>/dev/null || echo 0)
  if [ "$n" -gt 500 ] 2>/dev/null; then
    tail -n 500 "$POLLLOG" > "$POLLLOG.trim.$$" && mv "$POLLLOG.trim.$$" "$POLLLOG"
  fi
}

# 告警状态读写（jq，原子替换，0600）
astate() { jq -r ".$1 // 0" "$ALERT" 2>/dev/null || echo 0; }
aset() {
  [ "$DRY" = "1" ] && return 0
  local tmp="$ALERT.tmp.$$"
  if [ -f "$ALERT" ]; then
    jq --argjson v "$2" ".$1 = \$v" "$ALERT" > "$tmp" 2>/dev/null || echo '{}' > "$tmp"
  else
    jq -n --argjson v "$2" "{\"$1\": \$v}" > "$tmp" 2>/dev/null || echo '{}' > "$tmp"
  fi
  mv "$tmp" "$ALERT" 2>/dev/null || true
}

# 每小时触发一次本地日志轮转与过期清理（<=7天），无需外部 cron
prune_last=$(astate prune_last)
case "$prune_last" in ''|*[!0-9]*) prune_last=0 ;; esac
if [ "$DRY" != "1" ] && { [ "$prune_last" -eq 0 ] || [ $((NOW - prune_last)) -ge 3600 ]; }; then
  aset prune_last "$NOW"
  python3 "$ILINK_PY" prune-logs >/dev/null 2>&1 || true
fi

# 队列文件三态计数；损坏时隔离改名并仅记录事件码
queue_count() {
  local path=$1 n iso
  [ -s "$path" ] || { echo 0; return; }
  if ! jq -e 'type == "object" and (.msgs | type == "array")' "$path" >/dev/null 2>&1; then
    iso="$path.corrupt-$(date +%s)-$$"
    if mv "$path" "$iso" 2>/dev/null; then
      log_event_line "PENDING_CORRUPT: quarantined"
      log "PENDING_CORRUPT: quarantined"
      if [ "$(astate pending_corrupt_since)" -eq 0 ]; then
        aset pending_corrupt_since "$NOW"
      fi
    fi
    echo 0
    return
  fi
  n=$(jq '[.msgs[]?] | length' "$path" 2>/dev/null || echo 0)
  echo "${n:-0}"
}

# commit 待提交账本补交
flush_commit_pending() {
  [ -f "$COMMIT_PENDING" ] || return 0
  [ "$DRY" = "1" ] && return 0
  local payload iso
  if ! jq -e 'type == "object"' "$COMMIT_PENDING" >/dev/null 2>&1; then
    iso="$COMMIT_PENDING.corrupt-$(date +%s)"
    mv "$COMMIT_PENDING" "$iso" 2>/dev/null || rm -f "$COMMIT_PENDING"
    log_event_line "COMMIT_PENDING_CORRUPT: quarantined"
    log "COMMIT_PENDING_CORRUPT: quarantined"
    return 0
  fi
  payload=$(jq -c '.' "$COMMIT_PENDING")
  if printf '%s' "$payload" | python3 "$ILINK_PY" commit >/dev/null 2>&1; then
    rm -f "$COMMIT_PENDING"
    log "retried pending commit OK"
    return 0
  fi
  log_event_line "COMMIT_RETRY_FAILED: poll_skipped"
  log "commit retry failed, poll skipped"
  return 1
}

# 热态守候检测（ilink-warm-wait.sh）
warm_alive() {
  [ -f "$WARM" ] || return 1
  local hb until_n now2
  now2=$(date +%s)
  hb=$(jq -r '.heartbeat // 0' "$WARM" 2>/dev/null || echo 0)
  until_n=$(jq -r '.until // 0' "$WARM" 2>/dev/null || echo 0)
  case "$hb" in ''|*[!0-9]*) return 1 ;; esac
  case "$until_n" in ''|*[!0-9]*) return 1 ;; esac
  [ $((now2 - hb)) -le 45 ] && [ "$until_n" -gt "$now2" ]
}

# 仅当队列中确实存在 pending 媒体项时（说明本地配置显式开启了媒体下载）才调用 fetch-media
maybe_fetch_media() {
  [ "$DRY" = "1" ] && return 0
  [ -s "$PENDING" ] || return 0
  if jq -e '[.msgs[]? | select(.media_status == "pending" or .media_status == "retry_wait")] | length > 0' "$PENDING" >/dev/null 2>&1; then
    python3 "$ILINK_PY" fetch-media >/dev/null 2>&1 || log_event_line "FETCH_MEDIA_SKIPPED_OR_FAILED: status"
  fi
}

# 崩溃恢复：processing 超 10 分钟且未续租时退回 pending（仅在 pending 为空时）
NOW=$(date +%s)
pending_msgs=$(queue_count "$PENDING")
if [ -f "$PROC" ] && [ "${pending_msgs:-0}" -eq 0 ] && [ -n "$(find "$PROC" -cmin +10 2>/dev/null || true)" ]; then
  proc_mtime=$(stat -c %Y "$PROC" 2>/dev/null || echo 0)
  if [ $((NOW - proc_mtime)) -ge 60 ]; then
    mv "$PROC" "$PENDING"
    log "recovered stale processing file to pending"
    if [ "$(astate stuck_since)" -eq 0 ]; then
      aset stuck_since $((NOW - 600))
    fi
  else
    silent "stale processing file touched recently"
  fi
fi

# 损坏隔离队列告警（仅类别，无正文）
if ls "$STATE_DIR"/ilink-pending.json.corrupt-* >/dev/null 2>&1; then
  pc_since=$(astate pending_corrupt_since)
  pc_last=$(astate pending_corrupt_last)
  if [ "$pc_since" -eq 0 ]; then
    aset pending_corrupt_since "$NOW"
  elif { [ "$pc_last" -eq 0 ] || [ $((NOW - pc_last)) -ge 3600 ]; } \
       && [ $((NOW - pc_since)) -ge 60 ]; then
    aset pending_corrupt_last "$NOW"
    if [ "$DRY" != "1" ]; then
      wake "pending_corrupt" "{}"
    else
      silent "dry-run: would wake pending_corrupt"
    fi
  fi
elif [ "$(astate pending_corrupt_since)" -gt 0 ]; then
  aset pending_corrupt_since 0
  aset pending_corrupt_last 0
fi

# 有未处理队列：直接唤醒外部消费方，不再拉新消息
if [ -s "$PENDING" ]; then
  cnt=$(queue_count "$PENDING")
  if [ "$cnt" -gt 0 ] 2>/dev/null; then
    log "pending $cnt messages waiting"
    owner=$(jq -r '.owner_id // empty' "$DATA_DIR/owner.json" 2>/dev/null || true)
    sender=$(jq -r '.msgs[0].from_user_id // empty' "$PENDING" 2>/dev/null || true)
    if [ -n "$owner" ] && [ "$sender" = "$owner" ]; then
      python3 "$ILINK_PY" typing "$sender" start >/dev/null 2>&1 || true
    fi
    extra=""
    stuck_since=$(astate stuck_since)
    stuck_last=$(astate stuck_last)
    if [ "$stuck_since" -gt 0 ] && [ $((NOW - stuck_since)) -ge 600 ] \
       && [ $((NOW - stuck_last)) -ge 3600 ]; then
      aset stuck_last "$NOW"
      extra=",\"stuck_alert\":true,\"stuck_minutes\":$(( (NOW - stuck_since) / 60 ))"
    fi
    maybe_fetch_media
    if warm_alive; then
      log "warm consumer on duty, $cnt pending left to it"
      silent "warm consumer on duty"
    else
      wake "pending_wechat_messages" "{\"count\":$cnt,\"pending_file\":\"$PENDING\"$extra}"
    fi
  else
    silent "pending file empty"
  fi
elif ! flush_commit_pending; then
  silent "commit retry pending, poll skipped"
else
  # 长轮询一轮（服务端 hold 最多 35s，脚本侧 120s 封顶）
  out=$(timeout 120 python3 "$ILINK_PY" poll 2>/dev/null || true)
  NOW=$(date +%s)

  if [[ "$out" == TOKEN_STALE* ]]; then
    silent "token stale, backoff in progress"
  elif [[ "$out" == NO_TOKEN* ]] || [[ "$out" == TOKEN_EXPIRED* ]]; then
    log_event_line "TOKEN_EXPIRED: auth_required"
    exp_since=$(astate exp_since)
    exp_last=$(astate exp_last)
    if [ "$exp_since" -eq 0 ]; then
      aset exp_since "$NOW"
      aset exp_last "$NOW"
      if [ "$DRY" != "1" ]; then
        touch "$RESCAN"
        wake "token_expired" "{}"
      else
        silent "dry-run: would wake token_expired"
      fi
    elif [ $((NOW - exp_last)) -ge 3600 ]; then
      aset exp_last "$NOW"
      if [ "$DRY" != "1" ]; then
        wake "token_expired" "{\"repeat\":true,\"hours\":$(( (NOW - exp_since) / 3600 ))}"
      else
        silent "dry-run: would repeat token_expired"
      fi
    else
      silent "token expired, repeat alert throttled"
    fi
  elif [[ "$out" == OWNER_CONFIG_ERROR* ]]; then
    log_event_line "OWNER_CONFIG_ERROR: allowlist_unreadable"
    owner_since=$(astate owner_since)
    owner_last=$(astate owner_last)
    if [ "$owner_since" -eq 0 ]; then
      aset owner_since "$NOW"
      aset owner_last "$NOW"
      if [ "$DRY" != "1" ]; then
        wake "owner_config_failing" "{\"minutes\":0}"
      else
        silent "dry-run: would wake owner_config_failing"
      fi
    elif [ $((NOW - owner_last)) -ge 3600 ]; then
      aset owner_last "$NOW"
      if [ "$DRY" != "1" ]; then
        wake "owner_config_failing" "{\"minutes\":$(( (NOW - owner_since) / 60 ))}"
      else
        silent "dry-run: would repeat owner_config_failing"
      fi
    else
      silent "owner config error, repeat alert throttled"
    fi
  elif [[ "$out" == SEEN_CORRUPT* ]]; then
    log_event_line "SEEN_CORRUPT: dedupe_unreadable"
    err_since=$(astate err_since)
    if [ "$err_since" -eq 0 ]; then
      aset err_since "$NOW"
      err_since=$NOW
    fi
    err_last=$(astate err_last)
    if [ "$err_last" -eq 0 ] || [ $((NOW - err_last)) -ge 3600 ]; then
      aset err_last "$NOW"
      if [ "$DRY" != "1" ]; then
        wake "seen_corrupt" "{\"minutes\":$(( (NOW - err_since) / 60 ))}"
      else
        silent "dry-run: would wake seen_corrupt"
      fi
    else
      silent "seen corrupt, alert throttled"
    fi
  elif [[ "$out" == POLL_ERROR* ]] || ! printf '%s' "$out" | jq -e 'type == "object" and has("msgs")' >/dev/null 2>&1; then
    # 绝不将原始 $out 写入日志（防止异常截断输出泄漏正文），仅记录固定错误码
    if [[ "$out" == POLL_ERROR* ]]; then
      log_event_line "POLL_ERROR: transport_or_api_error"
    else
      log_event_line "POLL_CRASH: empty_or_invalid_output"
    fi
    err_since=$(astate err_since)
    if [ "$err_since" -eq 0 ]; then
      aset err_since "$NOW"
      err_since=$NOW
    fi
    err_last=$(astate err_last)
    err_dur=$((NOW - err_since))
    if [ "$err_dur" -ge 600 ] && { [ "$err_last" -eq 0 ] || [ $((NOW - err_last)) -ge 3600 ]; }; then
      aset err_last "$NOW"
      if [ "$DRY" != "1" ]; then
        wake "poll_failing" "{\"minutes\":$((err_dur / 60))}"
      else
        silent "dry-run: would wake poll_failing"
      fi
    else
      silent "poll error"
    fi
  else
    recovered=""
    exp_since=$(astate exp_since)
    err_since=$(astate err_since)
    if [ ! -f "$PROC" ] && [ "$(astate stuck_since)" -gt 0 ]; then
      aset stuck_since 0
      aset stuck_last 0
    fi
    if [ "$exp_since" -gt 0 ]; then
      recovered="{\"kind\":\"token\",\"minutes\":$(( (NOW - exp_since) / 60 ))}"
      aset exp_since 0
      aset exp_last 0
      if [ "$DRY" != "1" ]; then rm -f "$RESCAN"; fi
    elif [ "$err_since" -gt 0 ]; then
      if [ "$(astate err_last)" -gt 0 ]; then
        recovered="{\"kind\":\"poll_error\",\"minutes\":$(( (NOW - err_since) / 60 ))}"
      fi
      aset err_since 0
      aset err_last 0
    elif [ "$(astate owner_since)" -gt 0 ]; then
      if [ "$(astate owner_last)" -gt 0 ]; then
        recovered="{\"kind\":\"owner_config_error\",\"minutes\":$(( (NOW - $(astate owner_since)) / 60 ))}"
      fi
      aset owner_since 0
      aset owner_last 0
    fi

    cnt=$(printf '%s' "$out" | jq '[.msgs[]?] | length' 2>/dev/null || echo 0)
    commit_json=$(printf '%s' "$out" | jq -c '.commit // empty' 2>/dev/null || true)

    do_commit() {
      if [ "$DRY" != "1" ] && [ -n "$commit_json" ]; then
        local ctmp="$COMMIT_PENDING.tmp.$$"
        printf '%s' "$commit_json" > "$ctmp" && sync "$ctmp" 2>/dev/null || true
        mv "$ctmp" "$COMMIT_PENDING" && sync "$STATE_DIR" 2>/dev/null || true
        if printf '%s' "$commit_json" | python3 "$ILINK_PY" commit >/dev/null 2>&1; then
          rm -f "$COMMIT_PENDING"
        else
          log_event_line "COMMIT_FAILED: staged_for_retry"
        fi
      fi
    }

    if [ "${cnt:-0}" -gt 0 ] 2>/dev/null; then
      if [ "$DRY" = "1" ]; then
        silent "dry-run: $cnt messages fetched, left uncommitted for live poll"
      else
        tmp="$PENDING.tmp.$$"
        printf '%s' "$out" | jq -c '{msgs}' > "$tmp"
        mv "$tmp" "$PENDING"
        log "received $cnt messages"
        owner=$(jq -r '.owner_id // empty' "$DATA_DIR/owner.json" 2>/dev/null || true)
        sender=$(printf '%s' "$out" | jq -r '.msgs[0].from_user_id // empty' 2>/dev/null || true)
        if [ -n "$owner" ] && [ "$sender" = "$owner" ]; then
          python3 "$ILINK_PY" typing "$sender" start >/dev/null 2>&1 || true
        fi
        do_commit
        maybe_fetch_media
        rec_extra=""
        if [ -n "$recovered" ]; then rec_extra=",\"recovered\":$recovered"; fi
        if [ -z "$recovered" ] && warm_alive; then
          log "warm consumer on duty, batch left to it"
          silent "warm consumer on duty"
        else
          wake "new_wechat_messages" "{\"count\":$cnt,\"pending_file\":\"$PENDING\"$rec_extra}"
        fi
      fi
    elif [ -n "$recovered" ]; then
      do_commit
      if [ "$DRY" != "1" ]; then
        wake "recovered" "$recovered"
      else
        silent "dry-run: would wake recovered"
      fi
    else
      do_commit
      silent "no new messages"
    fi
  fi
fi
