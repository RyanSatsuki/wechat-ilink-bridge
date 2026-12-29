#!/usr/bin/env bash
# msg-relay 卸载与回滚脚本
#
# 功能：
#   1. 停止运行中的 hook 轮询与 warm-wait 进程；
#   2. 移除残留的定时任务（crontab 中匹配 ilink-* / msg-relay 的条目）；
#   3. 清理残留的 systemd 服务（如有）；
#   4. 删除 session.json、数据目录（ILINK_DATA_DIR）及 hook 状态目录（ILINK_HOOK_STATE_DIR）。
#
# 用法：
#   bash scripts/uninstall.sh [--dry-run] [--yes] \
#        [--data-dir DIR] [--state-dir DIR] [--skip-cron]
set -euo pipefail

DRY_RUN=0
ASSUME_YES=0
SKIP_CRON=0
SCRIPT_DIR=$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)
REPO_DIR=$(cd "$SCRIPT_DIR/.." && pwd)
DATA_DIR=${ILINK_DATA_DIR:-$REPO_DIR/data}
STATE_DIR=${ILINK_HOOK_STATE_DIR:-${ILINK_HOOK_STATE:-$HOME/hooks/state}}

while [ "$#" -gt 0 ]; do
  case "$1" in
    --dry-run) DRY_RUN=1; shift ;;
    --yes|-y) ASSUME_YES=1; shift ;;
    --skip-cron) SKIP_CRON=1; shift ;;
    --data-dir) DATA_DIR=${2:?--data-dir requires a path}; shift 2 ;;
    --state-dir) STATE_DIR=${2:?--state-dir requires a path}; shift 2 ;;
    -h|--help)
      sed -n '2,15p' "$0"
      exit 0
      ;;
    *)
      echo "uninstall.sh: unknown argument: $1" >&2
      exit 2
      ;;
  esac
done

safe_dir() {
  local target=$1 resolved home_res
  [ -n "$target" ] || return 1
  resolved=$(realpath -m "$target" 2>/dev/null || printf '%s' "$target")
  home_res=$(realpath -m "$HOME" 2>/dev/null || printf '%s' "$HOME")
  case "$resolved" in
    "/"|"/tmp"|"/var"|"/etc"|"/usr"|"/home"|"$home_res")
      return 1
      ;;
  esac
  return 0
}

run_or_echo() {
  if [ "$DRY_RUN" = "1" ]; then
    echo "[DRY-RUN] $*"
  else
    "$@"
  fi
}

echo "msg-relay rollback / uninstall plan:"
echo "  - Stop running hook / warm-wait processes"
echo "  - Remove residual crontab entries (if any)"
echo "  - Remove residual ilink-daemon systemd unit (if any)"
echo "  - Delete data dir (including session.json): $DATA_DIR"
echo "  - Delete hook state dir: $STATE_DIR"

if [ "$DRY_RUN" != "1" ] && [ "$ASSUME_YES" != "1" ]; then
  printf "Continue? [y/N] "
  read -r ans
  case "$ans" in
    y|Y|yes|YES) ;;
    *) echo "Aborted."; exit 0 ;;
  esac
fi

# 1. Stop running hook / warm-wait processes
if command -v pkill >/dev/null 2>&1; then
  for pat in "ilink-watch.sh" "ilink-warm-wait.sh"; do
    if pgrep -f "$pat" >/dev/null 2>&1; then
      run_or_echo pkill -f "$pat" || true
    fi
  done
fi

# 2. Remove residual crontab entries (best-effort)
if [ "$SKIP_CRON" != "1" ] && command -v crontab >/dev/null 2>&1; then
  if existing=$(crontab -l 2>/dev/null); then
    filtered=$(printf '%s\n' "$existing" | grep -Ev 'ilink-(watch|dispatch|keeper|pending-watchdog|warm-wait)|ilink\.py' || true)
    if [ "$filtered" != "$existing" ]; then
      if [ "$DRY_RUN" = "1" ]; then
        echo "[DRY-RUN] would remove matching entries from user crontab"
      else
        if [ -z "$filtered" ]; then
          crontab -r 2>/dev/null || true
        else
          printf '%s\n' "$filtered" | crontab -
        fi
        echo "Removed residual crontab entries."
      fi
    fi
  fi
fi

# 3. Stop/remove residual systemd unit if present (never installs one)
if command -v systemctl >/dev/null 2>&1; then
  if systemctl list-unit-files ilink-daemon.service >/dev/null 2>&1; then
    run_or_echo systemctl disable --now ilink-daemon.service || true
  fi
fi
for unit_path in "/etc/systemd/system/ilink-daemon.service" "$HOME/.config/systemd/user/ilink-daemon.service"; do
  if [ -f "$unit_path" ]; then
    run_or_echo rm -f "$unit_path" || true
  fi
done

# 4. Delete session.json and data directory
if ! safe_dir "$DATA_DIR"; then
  echo "Refusing to remove unsafe data directory path: $DATA_DIR" >&2
  exit 1
fi
if [ -e "$DATA_DIR" ]; then
  if [ -f "$DATA_DIR/session.json" ]; then
    run_or_echo rm -f "$DATA_DIR/session.json"
  fi
  run_or_echo rm -rf "$DATA_DIR"
  echo "Removed data directory: $DATA_DIR"
fi

# 5. Delete hook state directory
if ! safe_dir "$STATE_DIR"; then
  echo "Refusing to remove unsafe state directory path: $STATE_DIR" >&2
  exit 1
fi
if [ -e "$STATE_DIR" ]; then
  run_or_echo rm -rf "$STATE_DIR"
  echo "Removed hook state directory: $STATE_DIR"
fi

echo "UNINSTALL_OK"
