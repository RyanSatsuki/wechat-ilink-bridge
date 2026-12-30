#!/usr/bin/env python3
"""Atomic, low-latency WeChat reply CLI for single-turn Agent execution.

Executes the full reply lifecycle inside one Python process:
  1. Millisecond pre-send pending queue re-check (exits 2 with new messages on
     stdout if newer unprocessed messages arrived; skippable with --no-recheck).
  2. Mandatory outbound sanitization via outbound_guard.sanitize_outbound_text().
  3. Sequential multi-bubble send over ONE persistent HTTP/HTTPS Keep-Alive
     connection (stdlib http.client, honoring HTTPS_PROXY / HTTP_PROXY /
     ALL_PROXY / NO_PROXY, refusing 3xx redirects, configurable inter-bubble
     interval default 250ms).
  4. Send-first, log-immediately: appends actual sanitized reply text (and
     optional user turn summary) to chatlog.md under ilink's shared lock and
     marks corresponding pending/processing entries as processed.
  5. Strict no-retry timeout boundary: NEVER auto-retries on send timeout or
     unconfirmed transport errors; logs [SEND_TIMEOUT_UNCONFIRMED] to chatlog,
     marks pending/processing as processed, emits a clear stderr warning, and
     exits 3.

Also provides a bounded read-only chatlog context view (--read-chatlog) driven
by CHATLOG_MAX_TURNS (default 8) and CHATLOG_MAX_CHARS (default 800) without
modifying chatlog.md or monthly archives on disk.

Exit codes:
  0  Sent (or --read-chatlog completed) successfully
  1  Validation, configuration, auth, or application-level send failure
  2  Newer unprocessed messages found in pending queue (send aborted)
  3  Send timeout / unconfirmed receipt (no retry performed; logged & marked done)
"""
from __future__ import annotations

import argparse
import base64
import contextlib
import http.client
import io
import json
import os
import re
import secrets
import socket
import ssl
import sys
import time
import urllib.parse
import urllib.request
from typing import Any

import ilink
import outbound_guard

EXIT_OK = 0
EXIT_ERROR = 1
EXIT_NEW_PENDING = 2
EXIT_TIMEOUT_UNCONFIRMED = 3

DEFAULT_BUBBLE_INTERVAL_MS = 250
DEFAULT_SEND_TIMEOUT_SECS = 40.0
DEFAULT_CHATLOG_MAX_TURNS = 8
DEFAULT_CHATLOG_MAX_CHARS = 800
DEFAULT_BUBBLE_SPLIT_RE = re.compile(r"(?m)^[ \t]*\|\|\|[ \t]*$")


class SendHttpStatusError(Exception):
    """Non-2xx HTTP response from the iLink send endpoint."""

    def __init__(self, status: int, detail: str = "") -> None:
        self.status = status
        self.detail = detail
        super().__init__(f"HTTP {status}: {detail}" if detail else f"HTTP {status}")


def _env_int(name: str, default: int) -> int:
    raw = os.environ.get(name)
    if raw is None or not raw.strip():
        return default
    try:
        return int(raw.strip())
    except ValueError:
        return default


def _env_float(name: str, default: float) -> float:
    raw = os.environ.get(name)
    if raw is None or not raw.strip():
        return default
    try:
        return float(raw.strip())
    except ValueError:
        return default


def _default_state_dir() -> str:
    return (
        os.environ.get("ILINK_HOOK_STATE_DIR")
        or os.environ.get("ILINK_HOOK_STATE")
        or os.path.expanduser("~/hooks/state")
    )


def _default_chatlog_path() -> str:
    return os.path.join(ilink.BRIDGE, "chatlog.md")


# ---------------------------------------------------------------------------
# Bounded read-only chatlog context view (Task 3)
# ---------------------------------------------------------------------------

def _truncate_line(line: str, max_chars: int) -> str:
    if max_chars <= 0 or len(line) <= max_chars:
        return line
    if max_chars <= 3:
        return line[:max_chars]
    return line[: max_chars - 3] + "..."


def read_chatlog_window(
    chatlog_path: str | None = None,
    max_turns: int | None = None,
    max_chars: int | None = None,
) -> list[str]:
    """Return a bounded, read-only slice of recent chatlog lines.

    Never modifies chatlog.md or archive files on disk.
    """
    path = chatlog_path or _default_chatlog_path()
    turns = (
        max_turns
        if max_turns is not None
        else _env_int("CHATLOG_MAX_TURNS", DEFAULT_CHATLOG_MAX_TURNS)
    )
    chars = (
        max_chars
        if max_chars is not None
        else _env_int("CHATLOG_MAX_CHARS", DEFAULT_CHATLOG_MAX_CHARS)
    )
    if turns <= 0 or not os.path.isfile(path):
        return []
    try:
        with open(path, "r", encoding="utf-8", errors="replace") as fh:
            lines = [ln.rstrip("\r\n") for ln in fh if ln.strip()]
    except OSError:
        return []
    recent = lines[-turns:]
    return [_truncate_line(ln, chars) for ln in recent]


# ---------------------------------------------------------------------------
# Queue inspection & completion helpers
# ---------------------------------------------------------------------------

def _read_queue_msgs(path: str) -> tuple[dict[str, Any] | None, list[dict[str, Any]]]:
    """Load messages from a queue JSON file ({"msgs": [...]}) or directory of JSON files."""
    if not path or not os.path.exists(path):
        return None, []
    if os.path.isdir(path):
        all_msgs: list[dict[str, Any]] = []
        for name in sorted(os.listdir(path)):
            if not name.endswith(".json") or ".corrupt-" in name:
                continue
            fpath = os.path.join(path, name)
            if not os.path.isfile(fpath):
                continue
            _, msgs = _read_queue_msgs(fpath)
            all_msgs.extend(msgs)
        return {"msgs": all_msgs}, all_msgs
    try:
        if os.path.getsize(path) == 0:
            return None, []
        with open(path, "r", encoding="utf-8") as fh:
            data = json.load(fh)
    except Exception:
        return None, []
    if isinstance(data, dict) and isinstance(data.get("msgs"), list):
        return data, [m for m in data["msgs"] if isinstance(m, dict)]
    if isinstance(data, list):
        return {"msgs": data}, [m for m in data if isinstance(m, dict)]
    return None, []


def _parse_int_id(val: Any) -> int | None:
    if val is None or isinstance(val, bool):
        return None
    try:
        return int(str(val).strip())
    except (TypeError, ValueError):
        return None


def find_newer_pending_messages(
    pending_path: str,
    since_id: str | None = None,
    claimed_ids: set[str] | None = None,
) -> list[dict[str, Any]]:
    """Return unprocessed messages in pending_path newer than since_id / claimed_ids."""
    _, msgs = _read_queue_msgs(pending_path)
    if not msgs:
        return []
    known = set(claimed_ids or ())
    if since_id is None or not str(since_id).strip():
        if not known:
            return msgs
        return [
            m for m in msgs
            if m.get("message_id") is None or str(m.get("message_id")) not in known
        ]

    since_str = str(since_id).strip()
    known.add(since_str)

    # 1. Exact position match in queue order: everything strictly after since_str is newer.
    for idx, msg in enumerate(msgs):
        mid = msg.get("message_id")
        if mid is not None and str(mid).strip() == since_str:
            return msgs[idx + 1 :]

    # 2. Numeric comparison when message_ids are monotonically ordered integers.
    since_num = _parse_int_id(since_str)
    if since_num is not None:
        newer: list[dict[str, Any]] = []
        for msg in msgs:
            mid = msg.get("message_id")
            if mid is None:
                newer.append(msg)
                continue
            mid_str = str(mid).strip()
            if mid_str in known:
                continue
            mid_num = _parse_int_id(mid_str)
            if mid_num is None or mid_num > since_num:
                newer.append(msg)
        return newer

    # 3. Opaque string IDs: any message not matching since_str / claimed_ids is newer.
    return [
        m for m in msgs
        if m.get("message_id") is None or str(m.get("message_id")).strip() not in known
    ]


def format_pending_messages(msgs: list[dict[str, Any]]) -> str:
    """Format newer pending messages concisely for Agent context merging."""
    lines = [f"NEW_PENDING_MESSAGES:{len(msgs)}"]
    for msg in msgs:
        mid = msg.get("message_id", "")
        sender = msg.get("from_user_id", "")
        kind = msg.get("kind", "text")
        text = msg.get("text")
        if not text:
            text = f"[{kind}]"
            if msg.get("file_name"):
                text = f"[{kind}:{msg['file_name']}]"
        single = " ".join(str(text).splitlines()).strip()
        lines.append(f"- id={mid} from={sender} kind={kind}: {single}")
    lines.append("NEW_PENDING_JSON:" + json.dumps(msgs, ensure_ascii=False))
    return "\n".join(lines)


def _atomic_write_json(path: str, data: dict[str, Any]) -> None:
    tmp = f"{path}.tmp-{os.getpid()}"
    fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as fh:
            json.dump(data, fh, ensure_ascii=False)
            fh.flush()
            os.fsync(fh.fileno())
        os.chmod(tmp, 0o600)
        os.replace(tmp, path)
    except Exception:
        try:
            os.unlink(tmp)
        except OSError:
            pass
        raise


def merge_pending_into_processing(
    pending_path: str | None,
    processing_path: str | None,
) -> list[dict[str, Any]]:
    """Atomically claim pending_path, merge its messages into processing_path,
    clear pending_path so daemon immediately resumes polling, and refresh
    processing_path's timestamp.
    """
    if not pending_path or not processing_path or not os.path.exists(pending_path):
        return []

    snapshots: list[tuple[str, str]] = []
    if os.path.isdir(pending_path):
        for name in sorted(os.listdir(pending_path)):
            if not name.endswith(".json") or ".corrupt-" in name:
                continue
            fpath = os.path.join(pending_path, name)
            if not os.path.isfile(fpath):
                continue
            snap = f"{fpath}.merging.{os.getpid()}"
            try:
                os.replace(fpath, snap)
                snapshots.append((fpath, snap))
            except OSError:
                continue
    elif os.path.isfile(pending_path):
        snap = f"{pending_path}.merging.{os.getpid()}"
        try:
            os.replace(pending_path, snap)
            snapshots.append((pending_path, snap))
        except OSError:
            return []

    if not snapshots:
        return []

    snap_msgs: list[dict[str, Any]] = []
    for _orig, snap in snapshots:
        _, msgs = _read_queue_msgs(snap)
        snap_msgs.extend(msgs)

    proc_data, proc_msgs = _read_queue_msgs(processing_path)
    merged: list[dict[str, Any]] = []
    seen_ids: set[str] = set()
    for msg in proc_msgs + snap_msgs:
        mid = msg.get("message_id")
        if mid is not None:
            key = str(mid).strip()
            if key in seen_ids:
                continue
            seen_ids.add(key)
        merged.append(msg)

    out_data = dict(proc_data) if isinstance(proc_data, dict) else {}
    out_data["msgs"] = merged
    try:
        os.makedirs(os.path.dirname(os.path.abspath(processing_path)), exist_ok=True)
        _atomic_write_json(processing_path, out_data)
        try:
            os.utime(processing_path, None)
        except OSError:
            pass
    except Exception:
        # Restore snapshots if merge write fails so no message is lost.
        for orig, snap in snapshots:
            if not os.path.exists(orig):
                try:
                    os.replace(snap, orig)
                except OSError:
                    pass
        raise

    for _orig, snap in snapshots:
        try:
            os.unlink(snap)
        except OSError:
            pass
    return merged


def mark_pending_processed(
    processing_path: str | None,
    pending_path: str | None,
    since_id: str | None = None,
    processed_ids: set[str] | None = None,
) -> None:
    """Remove claimed processing batch and prune handled items from pending queue.

    Any newer message that arrived in pending_path after since_id/processed_ids
    is preserved atomically so no inbound message is ever dropped.
    """
    if processing_path and os.path.isfile(processing_path):
        try:
            os.unlink(processing_path)
        except OSError:
            pass

    if not pending_path or not os.path.exists(pending_path):
        return

    if os.path.isdir(pending_path):
        for name in sorted(os.listdir(pending_path)):
            if not name.endswith(".json") or ".corrupt-" in name:
                continue
            fpath = os.path.join(pending_path, name)
            if os.path.isfile(fpath):
                mark_pending_processed(None, fpath, since_id=since_id, processed_ids=processed_ids)
        return

    data, msgs = _read_queue_msgs(pending_path)
    if data is None:
        return
    if not msgs:
        try:
            os.unlink(pending_path)
        except OSError:
            pass
        return

    # Keep only messages strictly newer than since_id / not in processed_ids.
    handled = set(processed_ids or ())
    if since_id is not None and str(since_id).strip():
        handled.add(str(since_id).strip())
        remaining = find_newer_pending_messages(pending_path, since_id=since_id, claimed_ids=handled)
    elif handled:
        remaining = [
            m for m in msgs
            if m.get("message_id") is not None and str(m.get("message_id")).strip() not in handled
        ]
    else:
        # Async callback / proactive push without --since or claimed batch:
        # silently skip pending cleanup so any newly arrived message is preserved.
        return

    if not remaining:
        try:
            os.unlink(pending_path)
        except OSError:
            pass
    else:
        updated = dict(data)
        updated["msgs"] = remaining
        _atomic_write_json(pending_path, updated)


# ---------------------------------------------------------------------------
# Bubble parsing
# ---------------------------------------------------------------------------

def parse_reply_bubbles(
    raw_input: str,
    *,
    as_json: bool = False,
    delimiter: str | None = None,
) -> list[str]:
    """Parse raw text or JSON input into an ordered list of non-empty reply bubbles."""
    if as_json:
        parsed = json.loads(raw_input)
        if isinstance(parsed, dict) and isinstance(parsed.get("bubbles"), list):
            items = parsed["bubbles"]
        elif isinstance(parsed, list):
            items = parsed
        else:
            raise ValueError("--json input must be a JSON array of strings or {\"bubbles\": [...]}")
        bubbles: list[str] = []
        for idx, item in enumerate(items):
            if not isinstance(item, str):
                raise ValueError(f"bubble at index {idx} must be a string")
            cleaned = item.strip()
            if cleaned:
                bubbles.append(cleaned)
        return bubbles

    if delimiter:
        parts = raw_input.split(delimiter)
    else:
        parts = DEFAULT_BUBBLE_SPLIT_RE.split(raw_input)
    return [p.strip() for p in parts if p.strip()]


# ---------------------------------------------------------------------------
# Persistent HTTP/HTTPS Keep-Alive client (stdlib only, proxy-aware, no retry)
# ---------------------------------------------------------------------------

def _parse_proxy_url(proxy_url: str) -> tuple[str, str, int, str | None]:
    normalized = proxy_url if "://" in proxy_url else f"http://{proxy_url}"
    parsed = urllib.parse.urlparse(normalized)
    scheme = (parsed.scheme or "http").lower()
    host = parsed.hostname or ""
    if not host:
        raise ValueError(f"invalid proxy URL: {proxy_url!r}")
    port = parsed.port or (443 if scheme == "https" else 80)
    auth_header = None
    if parsed.username is not None:
        user = urllib.parse.unquote(parsed.username)
        pwd = urllib.parse.unquote(parsed.password or "")
        token = base64.b64encode(f"{user}:{pwd}".encode("utf-8")).decode("ascii")
        auth_header = f"Basic {token}"
    return scheme, host, port, auth_header


class PersistentIlinkClient:
    """Single-connection HTTP/1.1 Keep-Alive client for sequential iLink requests.

    - Reuses one TCP/TLS socket across multiple bubbles in the same invocation.
    - Supports HTTPS_PROXY / HTTP_PROXY / ALL_PROXY and NO_PROXY dynamically.
    - Refuses HTTP 3xx redirects (never leaks bot_token across hosts).
    - NEVER performs automatic retries on timeout or ambiguous socket errors.
    """

    def __init__(self, base_url: str | None = None, timeout: float = DEFAULT_SEND_TIMEOUT_SECS) -> None:
        self.base_url = (base_url or ilink.BASE_URL).rstrip("/")
        self.timeout = float(timeout)
        parsed = urllib.parse.urlparse(self.base_url)
        self.scheme = (parsed.scheme or "https").lower()
        self.host = parsed.hostname or ""
        self.port = parsed.port or (443 if self.scheme == "https" else 80)
        self._conn: http.client.HTTPConnection | None = None
        self._proxy_auth: str | None = None
        self._http_proxy_mode: bool = False
        self.connect_count: int = 0

    def _ensure_connection(self) -> http.client.HTTPConnection:
        if self._conn is not None:
            return self._conn

        bypass = bool(self.host and urllib.request.proxy_bypass(self.host))
        proxy_url = None if bypass else outbound_guard.get_env_proxies().get(self.scheme)
        self._proxy_auth = None
        self._http_proxy_mode = False

        if proxy_url:
            p_scheme, p_host, p_port, p_auth = _parse_proxy_url(proxy_url)
            self._proxy_auth = p_auth
            if self.scheme == "https":
                ctx = ssl.create_default_context()
                conn: http.client.HTTPConnection = http.client.HTTPSConnection(
                    p_host, p_port, timeout=self.timeout, context=ctx
                )
                tunnel_headers = {"Proxy-Authorization": p_auth} if p_auth else None
                conn.set_tunnel(self.host, self.port, headers=tunnel_headers)
            else:
                conn = http.client.HTTPConnection(p_host, p_port, timeout=self.timeout)
                self._http_proxy_mode = True
        else:
            if self.scheme == "https":
                ctx = ssl.create_default_context()
                conn = http.client.HTTPSConnection(
                    self.host, self.port, timeout=self.timeout, context=ctx
                )
            else:
                conn = http.client.HTTPConnection(self.host, self.port, timeout=self.timeout)

        self._conn = conn
        self.connect_count += 1
        return conn

    def close(self) -> None:
        if self._conn is not None:
            try:
                self._conn.close()
            except Exception:
                pass
            self._conn = None

    def __enter__(self) -> "PersistentIlinkClient":
        return self

    def __exit__(self, *args: Any) -> bool:
        self.close()
        return False

    def post_json(self, path: str, body: dict[str, Any], token: str | None = None) -> dict[str, Any]:
        """Issue one POST JSON request over the persistent connection (NO retry)."""
        conn = self._ensure_connection()
        clean_path = "/" + path.lstrip("/")
        target = f"{self.base_url}{clean_path}" if self._http_proxy_mode else clean_path
        payload = json.dumps(body).encode("utf-8")
        req_headers = ilink.headers(token)
        req_headers["Connection"] = "keep-alive"
        req_headers["Content-Length"] = str(len(payload))
        if self._http_proxy_mode and self._proxy_auth:
            req_headers["Proxy-Authorization"] = self._proxy_auth

        try:
            conn.request("POST", target, body=payload, headers=req_headers)
            resp = conn.getresponse()
            raw = resp.read()
        except Exception:
            # Socket state is now ambiguous; close without retrying.
            self.close()
            raise

        status = resp.status
        if resp.will_close:
            self.close()

        if 300 <= status < 400:
            raise SendHttpStatusError(status, "redirect refused")
        if status >= 400:
            detail = raw.decode("utf-8", errors="replace")[:200]
            raise SendHttpStatusError(status, detail)
        return json.loads(raw.decode("utf-8"))


# ---------------------------------------------------------------------------
# Chatlog formatting & appending
# ---------------------------------------------------------------------------

def _to_single_line(text: str) -> str:
    return " ".join(ln.strip() for ln in text.splitlines() if ln.strip())


def _extract_user_summary(msgs: list[dict[str, Any]]) -> str:
    parts: list[str] = []
    for msg in msgs:
        tx = msg.get("text")
        if tx:
            parts.append(_to_single_line(str(tx)))
        else:
            kind = msg.get("kind") or "media"
            fname = msg.get("file_name")
            parts.append(f"[{kind}:{fname}]" if fname else f"[{kind}]")
    return " / ".join(p for p in parts if p)


def append_reply_to_chatlog(
    bot_lines: list[str],
    user_text: str | None = None,
    *,
    timestamp: str | None = None,
) -> int:
    """Append user/bot exchange lines to chatlog.md using ilink's locked appender."""
    ts = timestamp or time.strftime("%Y-%m-%d %H:%M", time.localtime())
    out_lines: list[str] = []
    if user_text and user_text.strip():
        out_lines.append(f"[{ts}] 用户：{_to_single_line(user_text)}")
    for line in bot_lines:
        single = _to_single_line(line)
        if single:
            out_lines.append(f"[{ts}] 我：{single}")
    if not out_lines:
        return 0
    payload = "\n".join(out_lines) + "\n"
    with contextlib.redirect_stdout(io.StringIO()):
        return ilink.cmd_append_chatlog(payload)


# ---------------------------------------------------------------------------
# Core atomic reply orchestration
# ---------------------------------------------------------------------------

def _resolve_target_and_ctx(
    to_user_id: str | None,
    context_token: str | None,
    batch_msgs: list[dict[str, Any]],
) -> tuple[str | None, str | None]:
    resolved_to = to_user_id
    resolved_ctx = context_token

    if not resolved_to and batch_msgs:
        resolved_to = batch_msgs[-1].get("from_user_id")
    if not resolved_to:
        owner_path = os.path.join(ilink.BRIDGE, "owner.json")
        try:
            with open(owner_path, "r", encoding="utf-8") as fh:
                owner_data = json.load(fh)
            if isinstance(owner_data, dict):
                resolved_to = owner_data.get("owner_id")
                if not resolved_to:
                    owner_ids = owner_data.get("owner_ids")
                    if isinstance(owner_ids, list):
                        for oid in owner_ids:
                            if isinstance(oid, str) and oid.strip():
                                resolved_to = oid.strip()
                                break
        except Exception:
            pass

    if not resolved_ctx and batch_msgs:
        for msg in reversed(batch_msgs):
            if (not resolved_to or msg.get("from_user_id") == resolved_to) and msg.get("context_token"):
                resolved_ctx = msg["context_token"]
                break
    if not resolved_ctx and resolved_to:
        contacts = ilink.load_contacts()
        resolved_ctx = (contacts.get(resolved_to) or {}).get("context_token")

    return resolved_to, resolved_ctx


def run_fast_reply(
    bubbles: list[str],
    *,
    to_user_id: str | None = None,
    context_token: str | None = None,
    key_base: str | None = None,
    use_key: bool = True,
    since_id: str | None = None,
    no_recheck: bool = False,
    pending_path: str | None = None,
    processing_path: str | None = None,
    interval_ms: int = DEFAULT_BUBBLE_INTERVAL_MS,
    timeout: float = DEFAULT_SEND_TIMEOUT_SECS,
    user_text: str | None = None,
    no_user_log: bool = False,
    stop_typing: bool = False,
    base_url: str | None = None,
    client_factory: Any = None,
) -> int:
    """Execute the atomic reply pipeline in one process."""
    if not bubbles:
        print("SEND_TEXT_EMPTY: refusing to send empty reply", file=sys.stderr, flush=True)
        return EXIT_ERROR

    for raw in bubbles:
        err = ilink._validate_send_text(raw)
        if err:
            print(f"{err}: refusing to send empty or flag-like text", file=sys.stderr, flush=True)
            return EXIT_ERROR

    state_dir = _default_state_dir()
    pend_file = pending_path if pending_path is not None else os.path.join(state_dir, "ilink-pending.json")
    proc_file = processing_path if processing_path is not None else os.path.join(state_dir, "ilink-processing.json")

    _, proc_msgs = _read_queue_msgs(proc_file)
    claimed_ids = {
        str(m["message_id"]).strip()
        for m in proc_msgs
        if m.get("message_id") is not None
    }

    # 1. Millisecond pre-send pending queue re-check (unless --no-recheck).
    if not no_recheck:
        effective_since = since_id
        if effective_since is None and proc_msgs:
            last_mid = proc_msgs[-1].get("message_id")
            if last_mid is not None:
                effective_since = str(last_mid).strip()
        newer = find_newer_pending_messages(pend_file, since_id=effective_since, claimed_ids=claimed_ids)
        if newer:
            merge_pending_into_processing(pend_file, proc_file)
            print(format_pending_messages(newer), flush=True)
            return EXIT_NEW_PENDING

    # Resolve context from processing batch (or pending batch up to --since if worker did not mv).
    # For async callback / proactive pushes (no processing file and no --since), leave batch_msgs
    # empty so unread messages in pending are never accidentally adopted or deleted.
    batch_msgs = proc_msgs
    if not batch_msgs and since_id is not None and str(since_id).strip():
        _, pend_msgs = _read_queue_msgs(pend_file)
        newer_set = {
            str(m.get("message_id")).strip()
            for m in find_newer_pending_messages(pend_file, since_id=since_id)
            if m.get("message_id") is not None
        }
        batch_msgs = [
            m for m in pend_msgs
            if m.get("message_id") is None or str(m.get("message_id")).strip() not in newer_set
        ]

    resolved_to, resolved_ctx = _resolve_target_and_ctx(to_user_id, context_token, batch_msgs)
    if not resolved_to:
        print("NO_RECIPIENT: pass --to <user_id> or ensure processing/owner exists", file=sys.stderr, flush=True)
        return EXIT_ERROR

    session = ilink.load_session()
    token = session.get("bot_token")
    if not token:
        print("NO_TOKEN", file=sys.stderr, flush=True)
        return EXIT_ERROR

    # 2. Mandatory outbound guard sanitization BEFORE sending or logging.
    sanitized_bubbles: list[str] = []
    for raw in bubbles:
        sanitized = outbound_guard.sanitize_outbound_text(raw)
        err = ilink._validate_send_text(sanitized)
        if err:
            print(f"{err}: sanitized text invalid", file=sys.stderr, flush=True)
            return EXIT_ERROR
        sanitized_bubbles.append(sanitized)

    resolved_key_base = key_base
    if use_key and not resolved_key_base and batch_msgs:
        first_mid = batch_msgs[0].get("message_id")
        if first_mid is not None:
            resolved_key_base = str(first_mid).strip()

    effective_user_text = None
    if not no_user_log:
        if user_text is not None:
            effective_user_text = user_text
        elif batch_msgs:
            effective_user_text = _extract_user_summary(batch_msgs)

    processed_ids = set(claimed_ids)
    for m in batch_msgs:
        if m.get("message_id") is not None:
            processed_ids.add(str(m["message_id"]).strip())

    # 3. Persistent Keep-Alive multi-bubble send (NO timeout retry).
    sent_texts: list[str] = []
    make_client = client_factory or (lambda: PersistentIlinkClient(base_url=base_url, timeout=timeout))

    with make_client() as client:
        for idx, text in enumerate(sanitized_bubbles, 1):
            if idx > 1 and interval_ms > 0:
                time.sleep(interval_ms / 1000.0)

            bkey = None
            if use_key and resolved_key_base:
                bkey = (
                    resolved_key_base
                    if len(sanitized_bubbles) == 1
                    else f"{resolved_key_base}-{idx}"
                )

            if bkey:
                try:
                    client_id, already_sent = ilink._resolve_send_intent(
                        bkey,
                        to=resolved_to,
                        kind="text",
                        text_hash=ilink._send_text_hash(text),
                    )
                except ilink.LedgerCorrupt as exc:
                    ilink._audit_send("send", resolved_to, None, "ledger_error", error=type(exc).__name__)
                    ilink._note_ledger_corrupt()
                    print(f"LEDGER_CORRUPT:{exc}", file=sys.stderr, flush=True)
                    return EXIT_ERROR
                except ilink.SendKeyBindingMismatch as exc:
                    ilink._audit_send("send", resolved_to, None, "refused", error="key_binding_mismatch")
                    print(f"KEY_BINDING_MISMATCH:{exc}", file=sys.stderr, flush=True)
                    return EXIT_ERROR
                except Exception as exc:
                    ilink._audit_send("send", resolved_to, None, "ledger_error", error=type(exc).__name__)
                    print(f"LEDGER_ERROR:{exc}", file=sys.stderr, flush=True)
                    return EXIT_ERROR
                if already_sent:
                    sent_texts.append(text)
                    continue
            else:
                client_id = f"fast-reply-{secrets.token_hex(16)}"

            body: dict[str, Any] = {
                "msg": {
                    "from_user_id": "",
                    "to_user_id": resolved_to,
                    "client_id": client_id,
                    "message_type": 2,
                    "message_state": 2,
                    "item_list": [{"type": 1, "text_item": {"text": text}}],
                },
                "base_info": {"channel_version": ilink.CHANNEL_VERSION},
            }
            if resolved_ctx:
                body["msg"]["context_token"] = resolved_ctx

            t0 = time.time()
            try:
                data = client.post_json("ilink/bot/sendmessage", body, token=token)
            except (TimeoutError, socket.timeout, http.client.HTTPException, OSError) as exc:
                # Strict no-retry boundary: server may have delivered without ACK.
                ilink._audit_send(
                    "send",
                    resolved_to,
                    client_id,
                    "timeout_unconfirmed",
                    error=type(exc).__name__,
                    elapsed_ms=int((time.time() - t0) * 1000),
                    attempt=1,
                )
                timeout_lines = list(sent_texts) + [f"[SEND_TIMEOUT_UNCONFIRMED] {text}"]
                append_reply_to_chatlog(timeout_lines, user_text=effective_user_text)
                mark_pending_processed(
                    proc_file, pend_file, since_id=since_id, processed_ids=processed_ids
                )
                print(
                    f"SEND_TIMEOUT_UNCONFIRMED: bubble {idx}/{len(sanitized_bubbles)} "
                    f"timed out or received no receipt ({type(exc).__name__}: {exc}); "
                    "not retrying to prevent duplicate messages. "
                    "Logged [SEND_TIMEOUT_UNCONFIRMED] to chatlog and marked pending processed.",
                    file=sys.stderr,
                    flush=True,
                )
                return EXIT_TIMEOUT_UNCONFIRMED
            except Exception as exc:
                ilink._audit_send(
                    "send",
                    resolved_to,
                    client_id,
                    "exception",
                    error=type(exc).__name__,
                    elapsed_ms=int((time.time() - t0) * 1000),
                    attempt=1,
                )
                if sent_texts:
                    append_reply_to_chatlog(sent_texts, user_text=effective_user_text)
                print(f"SEND_ERROR:{type(exc).__name__}: {exc}", file=sys.stderr, flush=True)
                return EXIT_ERROR

            outcome = ilink._classify_send_response(data, require_message_id=True)
            ilink._audit_send(
                "send",
                resolved_to,
                client_id,
                outcome,
                elapsed_ms=int((time.time() - t0) * 1000),
                attempt=1,
            )
            if outcome == "token_expired":
                if sent_texts:
                    append_reply_to_chatlog(sent_texts, user_text=effective_user_text)
                ilink._report_token_status()
                return EXIT_ERROR
            if outcome != "ok":
                if sent_texts:
                    append_reply_to_chatlog(sent_texts, user_text=effective_user_text)
                print(f"SEND_FAILED:{str(data)[:200]}", file=sys.stderr, flush=True)
                return EXIT_ERROR

            ilink._clear_token_stale()
            if bkey:
                try:
                    ilink._mark_send_ledger_sent(bkey, client_id)
                except Exception as exc:
                    if isinstance(exc, ilink.LedgerCorrupt):
                        ilink._note_ledger_corrupt()
                    ilink._audit_send("send", resolved_to, client_id, "ledger_error", error=type(exc).__name__)
                    print(f"LEDGER_WRITE_FAILED:{exc}", file=sys.stderr, flush=True)
            if isinstance(data, dict) and data.get("message_id"):
                ilink._quote_cache_upsert(
                    {
                        str(data["message_id"]): {
                            "text": text,
                            "kind": "text",
                            "from": "bot",
                            "at": int(time.time()),
                        }
                    }
                )
                ilink._record_delivery_pending(str(data["message_id"]), resolved_to, client_id, "text")
            sent_texts.append(text)

        if stop_typing:
            _best_effort_stop_typing(client, resolved_to, token)

    # 4. Send-first, log-immediately + mark pending/processing processed in-process.
    append_reply_to_chatlog(sent_texts, user_text=effective_user_text)
    mark_pending_processed(proc_file, pend_file, since_id=since_id, processed_ids=processed_ids)
    print(f"FAST_REPLY_OK:{len(sent_texts)}", flush=True)
    return EXIT_OK


def _best_effort_stop_typing(client: PersistentIlinkClient, to_user_id: str, token: str) -> None:
    try:
        contacts = ilink.load_contacts()
        ticket = (contacts.get(to_user_id) or {}).get("typing_ticket")
        if not ticket:
            return
        client.post_json(
            "ilink/bot/sendtyping",
            {
                "ilink_user_id": to_user_id,
                "typing_ticket": ticket,
                "status": 2,
                "base_info": {"channel_version": ilink.CHANNEL_VERSION},
            },
            token=token,
        )
    except Exception:
        pass


# ---------------------------------------------------------------------------
# CLI entrypoint
# ---------------------------------------------------------------------------

def build_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(
        description="Atomic fast WeChat reply CLI (recheck + guard + persistent send + chatlog + queue cleanup)."
    )
    p.add_argument("--to", dest="to_user_id", default=None, help="Target WeChat user ID (auto-detected if omitted)")
    p.add_argument("--ctx", "--context-token", dest="context_token", default=None, help="Context token (auto-detected if omitted)")
    p.add_argument("--key", dest="key_base", default=None, help="Idempotency key base (auto-detected from batch if omitted)")
    p.add_argument("--no-key", action="store_true", help="Disable idempotency ledger keying")
    p.add_argument("--since", dest="since_id", default=None, help="Baseline message_id for pre-send pending re-check")
    p.add_argument("--no-recheck", action="store_true", help="Skip pre-send pending re-check and send immediately")
    p.add_argument("--json", dest="as_json", action="store_true", help="Parse input as JSON array of bubble strings")
    p.add_argument("--delimiter", default=None, help="Custom bubble delimiter for plain-text input (default: standalone '|||' line)")
    p.add_argument("--text", default=None, help="Reply text (reads stdin if omitted)")
    p.add_argument(
        "--interval-ms",
        type=int,
        default=_env_int("FAST_REPLY_INTERVAL_MS", DEFAULT_BUBBLE_INTERVAL_MS),
        help="Inter-bubble delay in milliseconds (default: 250)",
    )
    p.add_argument(
        "--timeout",
        type=float,
        default=_env_float("FAST_REPLY_TIMEOUT", DEFAULT_SEND_TIMEOUT_SECS),
        help="HTTP request timeout in seconds (default: 40)",
    )
    p.add_argument("--pending-file", default=None, help="Override pending queue file/dir path")
    p.add_argument("--processing-file", default=None, help="Override claimed processing file path")
    p.add_argument("--user-text", default=None, help="Optional user message summary to record in chatlog before reply")
    p.add_argument("--no-user-log", action="store_true", help="Do not append a user line to chatlog")
    p.add_argument("--stop-typing", action="store_true", help="Best-effort typing stop over the same connection")

    # Read-only bounded chatlog context view
    p.add_argument("--read-chatlog", action="store_true", help="Print bounded recent chatlog context window and exit")
    p.add_argument("--chatlog-file", default=None, help="Override chatlog.md path for --read-chatlog")
    p.add_argument("--max-turns", type=int, default=None, help="Override CHATLOG_MAX_TURNS (default: 8)")
    p.add_argument("--max-chars", type=int, default=None, help="Override CHATLOG_MAX_CHARS (default: 800)")
    return p


def main(argv: list[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)

    if args.read_chatlog:
        lines = read_chatlog_window(
            chatlog_path=args.chatlog_file,
            max_turns=args.max_turns,
            max_chars=args.max_chars,
        )
        if lines:
            print("\n".join(lines), flush=True)
        return EXIT_OK

    raw_input = args.text if args.text is not None else sys.stdin.read()
    try:
        bubbles = parse_reply_bubbles(raw_input, as_json=args.as_json, delimiter=args.delimiter)
    except Exception as exc:
        print(f"INVALID_INPUT:{exc}", file=sys.stderr, flush=True)
        return EXIT_ERROR

    return run_fast_reply(
        bubbles,
        to_user_id=args.to_user_id,
        context_token=args.context_token,
        key_base=args.key_base,
        use_key=not args.no_key,
        since_id=args.since_id,
        no_recheck=args.no_recheck,
        pending_path=args.pending_file,
        processing_path=args.processing_file,
        interval_ms=args.interval_ms,
        timeout=args.timeout,
        user_text=args.user_text,
        no_user_log=args.no_user_log,
        stop_typing=args.stop_typing,
    )


if __name__ == "__main__":
    raise SystemExit(main())
