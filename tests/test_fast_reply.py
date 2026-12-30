#!/usr/bin/env python3
"""Unit tests for fast_reply.py, Hybrid ilink-watch.sh fast path, and chatlog trimming.

Run from the repo root:

    python3 -m unittest tests/test_fast_reply.py -v
"""
import contextlib
import fcntl
import io
import json
import os
import shutil
import subprocess
import sys
import tempfile
import threading
import time
import unittest
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from unittest import mock

ROOT = os.path.join(os.path.dirname(os.path.abspath(__file__)), "..")
sys.path.insert(0, ROOT)
DATA_DIR = tempfile.mkdtemp(prefix="ilink-test-fastreply-")
STATE_DIR = tempfile.mkdtemp(prefix="ilink-test-fastreply-state-")
os.environ["ILINK_DATA_DIR"] = DATA_DIR
os.environ["ILINK_HOOK_STATE_DIR"] = STATE_DIR

import fast_reply  # noqa: E402
import ilink  # noqa: E402
import outbound_guard  # noqa: E402

WATCH_SRC = os.path.join(ROOT, "examples", "muse-hook", "ilink-watch.sh")


def _reset_guard_cache():
    with outbound_guard._STATE_LOCK:
        outbound_guard._CONFIG_CACHE["key"] = None
        outbound_guard._CONFIG_CACHE["config"] = None
        outbound_guard._CONFIG_CACHE["compiled"] = None
        outbound_guard._WARNED_MISSING_PATHS.clear()


class _KeepAliveServer:
    """Real HTTP/1.1 Keep-Alive test server tracking TCP connections and requests."""

    def __init__(self, *, delay_secs=0.0, response_fn=None):
        self.delay_secs = delay_secs
        self.response_fn = response_fn
        self.connections_accepted = 0
        self.requests = []
        self._lock = threading.Lock()
        outer = self

        class Handler(BaseHTTPRequestHandler):
            protocol_version = "HTTP/1.1"

            def setup(self):
                super().setup()
                with outer._lock:
                    outer.connections_accepted += 1

            def do_POST(self):
                length = int(self.headers.get("Content-Length") or 0)
                raw = self.rfile.read(length) if length else b""
                body = json.loads(raw.decode("utf-8")) if raw else {}
                with outer._lock:
                    idx = len(outer.requests)
                    outer.requests.append((self.path, dict(self.headers.items()), body))

                if outer.delay_secs > 0:
                    time.sleep(outer.delay_secs)

                if outer.response_fn is not None:
                    status, payload = outer.response_fn(idx, self.path, body)
                else:
                    status, payload = 200, {"code": 0, "message_id": f"srv-msg-{idx + 1}"}

                encoded = json.dumps(payload).encode("utf-8")
                self.send_response(status)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(encoded)))
                self.send_header("Connection", "keep-alive")
                self.end_headers()
                try:
                    self.wfile.write(encoded)
                except BrokenPipeError:
                    pass

            def log_message(self, *args):
                pass

        self.srv = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
        self.port = self.srv.server_address[1]
        self.base_url = f"http://127.0.0.1:{self.port}"
        self._thread = threading.Thread(target=self.srv.serve_forever, daemon=True)
        self._thread.start()

    def close(self):
        self.srv.shutdown()
        self.srv.server_close()


class FastReplyTest(unittest.TestCase):
    def setUp(self):
        self.data_dir = tempfile.mkdtemp(prefix="ilink-fr-data-")
        self.state_dir = tempfile.mkdtemp(prefix="ilink-fr-state-")
        self.cfg_path = os.path.join(self.data_dir, "guard_config.json")
        self.pending_path = os.path.join(self.state_dir, "ilink-pending.json")
        self.processing_path = os.path.join(self.state_dir, "ilink-processing.json")
        self.chatlog_path = os.path.join(self.data_dir, "chatlog.md")

        self._orig_guard_env = os.environ.get("GUARD_CONFIG_PATH")
        self._orig_data_env = os.environ.get("ILINK_DATA_DIR")
        self._orig_state_env = os.environ.get("ILINK_HOOK_STATE_DIR")
        os.environ["GUARD_CONFIG_PATH"] = self.cfg_path
        os.environ["ILINK_DATA_DIR"] = self.data_dir
        os.environ["ILINK_HOOK_STATE_DIR"] = self.state_dir
        _reset_guard_cache()

        ilink.BRIDGE = self.data_dir
        ilink.SESSION_FILE = os.path.join(self.data_dir, "session.json")
        ilink.CONTACTS_FILE = os.path.join(self.data_dir, "contacts.json")
        ilink.SEND_AUDIT_FILE = os.path.join(self.data_dir, "send_audit.jsonl")
        ilink.SEND_LEDGER_FILE = os.path.join(self.data_dir, "send_ledger.json")
        ilink.SEND_LEDGER_LOCK_FILE = os.path.join(self.data_dir, "send_ledger.lock")
        ilink.QUOTE_CACHE_FILE = os.path.join(self.data_dir, "quote_cache.json")
        ilink.QUOTE_CACHE_LOCK_FILE = os.path.join(self.data_dir, "quote_cache.lock")
        ilink.DELIVERY_PENDING_FILE = os.path.join(self.data_dir, "delivery_pending.json")
        ilink.TOKEN_STALE_FILE = os.path.join(self.data_dir, "token_stale.json")

        with open(ilink.SESSION_FILE, "w", encoding="utf-8") as fh:
            json.dump({"bot_token": "tok-fast", "cursor": ""}, fh)
        with open(ilink.CONTACTS_FILE, "w", encoding="utf-8") as fh:
            json.dump({"owner-1": {"context_token": "ctx-1", "updated_at": int(time.time())}}, fh)
        with open(os.path.join(self.data_dir, "owner.json"), "w", encoding="utf-8") as fh:
            json.dump({"owner_id": "owner-1", "owner_ids": ["owner-1"]}, fh)

        self.addCleanup(shutil.rmtree, self.data_dir, ignore_errors=True)
        self.addCleanup(shutil.rmtree, self.state_dir, ignore_errors=True)

    def tearDown(self):
        for k, orig in (
            ("GUARD_CONFIG_PATH", self._orig_guard_env),
            ("ILINK_DATA_DIR", self._orig_data_env),
            ("ILINK_HOOK_STATE_DIR", self._orig_state_env),
        ):
            if orig is None:
                os.environ.pop(k, None)
            else:
                os.environ[k] = orig
        _reset_guard_cache()

    def _write_json(self, path, data):
        with open(path, "w", encoding="utf-8") as fh:
            json.dump(data, fh, ensure_ascii=False)

    def _read_chatlog(self):
        if not os.path.isfile(self.chatlog_path):
            return ""
        with open(self.chatlog_path, "r", encoding="utf-8") as fh:
            return fh.read()

    def test_newer_pending_blocks_send_and_exits_2(self):
        srv = _KeepAliveServer()
        self.addCleanup(srv.close)

        self._write_json(self.processing_path, {
            "msgs": [{
                "message_id": 100,
                "from_user_id": "owner-1",
                "context_token": "ctx-100",
                "kind": "text",
                "text": "第一句",
            }]
        })
        self._write_json(self.pending_path, {
            "msgs": [{
                "message_id": 101,
                "from_user_id": "owner-1",
                "context_token": "ctx-101",
                "kind": "text",
                "text": "补充一下刚才那件事",
            }]
        })

        out_buf = io.StringIO()
        with contextlib.redirect_stdout(out_buf):
            rc = fast_reply.run_fast_reply(
                ["收到啦"],
                since_id="100",
                pending_path=self.pending_path,
                processing_path=self.processing_path,
                base_url=srv.base_url,
            )

        self.assertEqual(rc, fast_reply.EXIT_NEW_PENDING)
        self.assertEqual(len(srv.requests), 0)
        stdout = out_buf.getvalue()
        self.assertIn("NEW_PENDING_MESSAGES:1", stdout)
        self.assertIn("补充一下刚才那件事", stdout)
        self.assertIn("101", stdout)
        # Processing and pending files remain intact for re-composition.
        self.assertTrue(os.path.isfile(self.pending_path))
        self.assertTrue(os.path.isfile(self.processing_path))
        self.assertEqual(self._read_chatlog(), "")

    def test_no_recheck_skips_pending_and_sends_immediately(self):
        srv = _KeepAliveServer()
        self.addCleanup(srv.close)

        self._write_json(self.processing_path, {
            "msgs": [{
                "message_id": 200,
                "from_user_id": "owner-1",
                "context_token": "ctx-200",
                "kind": "text",
                "text": "在吗",
            }]
        })
        self._write_json(self.pending_path, {
            "msgs": [{
                "message_id": 201,
                "from_user_id": "owner-1",
                "context_token": "ctx-201",
                "kind": "text",
                "text": "顺便问下天气",
            }]
        })

        out_buf = io.StringIO()
        with contextlib.redirect_stdout(out_buf):
            rc = fast_reply.run_fast_reply(
                ["在的"],
                since_id="200",
                no_recheck=True,
                pending_path=self.pending_path,
                processing_path=self.processing_path,
                base_url=srv.base_url,
            )

        self.assertEqual(rc, fast_reply.EXIT_OK)
        self.assertEqual(len(srv.requests), 1)
        sent_text = srv.requests[0][2]["msg"]["item_list"][0]["text_item"]["text"]
        self.assertEqual(sent_text, "在的")
        # Claimed processing is removed, while the newer pending msg 201 is preserved!
        self.assertFalse(os.path.isfile(self.processing_path))
        self.assertTrue(os.path.isfile(self.pending_path))
        with open(self.pending_path, "r", encoding="utf-8") as fh:
            rem = json.load(fh)["msgs"]
        self.assertEqual([m["message_id"] for m in rem], [201])
        self.assertIn("] 我：在的", self._read_chatlog())

    def test_outbound_guard_intercept_sends_and_logs_only_fallback_text(self):
        srv = _KeepAliveServer()
        self.addCleanup(srv.close)

        fallback_msg = "抱歉，该内容暂不适合通过当前渠道发送。"
        self._write_json(self.cfg_path, {
            "enabled": True,
            "mode": "fallback",
            "fallback_message": fallback_msg,
            "blocked_keywords": ["CONFIDENTIAL_CODENAME"],
            "blocked_regex": [r"[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}"],
        })
        self._write_json(self.processing_path, {
            "msgs": [{
                "message_id": 300,
                "from_user_id": "owner-1",
                "context_token": "ctx-300",
                "kind": "text",
                "text": "帮我查一下配置",
            }]
        })

        secret_reply = "内部项目 CONFIDENTIAL_CODENAME 联系 admin@example.org"
        out_buf = io.StringIO()
        with self.assertLogs("outbound_guard", level="WARNING"), contextlib.redirect_stdout(out_buf):
            rc = fast_reply.run_fast_reply(
                [secret_reply],
                since_id="300",
                pending_path=self.pending_path,
                processing_path=self.processing_path,
                base_url=srv.base_url,
            )

        self.assertEqual(rc, fast_reply.EXIT_OK)
        self.assertEqual(len(srv.requests), 1)
        sent_text = srv.requests[0][2]["msg"]["item_list"][0]["text_item"]["text"]
        self.assertEqual(sent_text, fallback_msg)

        chatlog = self._read_chatlog()
        self.assertIn(f"] 我：{fallback_msg}", chatlog)
        self.assertNotIn("CONFIDENTIAL_CODENAME", chatlog)
        self.assertNotIn("admin@example.org", chatlog)

        # Quote cache also stores only the sanitized fallback text.
        with open(ilink.QUOTE_CACHE_FILE, "r", encoding="utf-8") as fh:
            qcache = json.load(fh)
        entries = qcache.get("by_id", {})
        cached_texts = [v.get("text", "") for v in entries.values() if isinstance(v, dict)]
        self.assertIn(fallback_msg, cached_texts)
        self.assertFalse(any("CONFIDENTIAL_CODENAME" in t for t in cached_texts))

    def test_multi_bubble_reuses_single_keepalive_connection_in_order(self):
        srv = _KeepAliveServer()
        self.addCleanup(srv.close)

        self._write_json(self.processing_path, {
            "msgs": [{
                "message_id": 400,
                "from_user_id": "owner-1",
                "context_token": "ctx-400",
                "kind": "text",
                "text": "给我拆三条回",
            }]
        })

        # Also test parsing both JSON and delimiter formats.
        self.assertEqual(
            fast_reply.parse_reply_bubbles('["第一条", "第二条", "第三条"]', as_json=True),
            ["第一条", "第二条", "第三条"],
        )
        self.assertEqual(
            fast_reply.parse_reply_bubbles("第一条\n|||\n第二条\n|||\n第三条"),
            ["第一条", "第二条", "第三条"],
        )

        out_buf = io.StringIO()
        with contextlib.redirect_stdout(out_buf):
            rc = fast_reply.run_fast_reply(
                ["第一条", "第二条", "第三条"],
                since_id="400",
                interval_ms=20,
                pending_path=self.pending_path,
                processing_path=self.processing_path,
                base_url=srv.base_url,
            )

        self.assertEqual(rc, fast_reply.EXIT_OK)
        self.assertIn("FAST_REPLY_OK:3", out_buf.getvalue())
        self.assertEqual(len(srv.requests), 3)
        # All 3 bubbles must reuse ONE persistent TCP Keep-Alive connection!
        self.assertEqual(srv.connections_accepted, 1)
        sent_texts = [
            req[2]["msg"]["item_list"][0]["text_item"]["text"]
            for req in srv.requests
        ]
        self.assertEqual(sent_texts, ["第一条", "第二条", "第三条"])
        # Processing file cleaned up and all 3 bubbles recorded in chatlog.
        self.assertFalse(os.path.isfile(self.processing_path))
        chatlog = self._read_chatlog()
        for t in ("第一条", "第二条", "第三条"):
            self.assertIn(f"] 我：{t}", chatlog)

    def test_send_timeout_does_not_retry_logs_marker_and_marks_pending_done(self):
        # Server sleeps longer than client timeout -> triggers socket timeout.
        srv = _KeepAliveServer(delay_secs=0.6)
        self.addCleanup(srv.close)

        self._write_json(self.pending_path, {
            "msgs": [{
                "message_id": 500,
                "from_user_id": "owner-1",
                "context_token": "ctx-500",
                "kind": "text",
                "text": "超时测试消息",
            }]
        })

        err_buf = io.StringIO()
        out_buf = io.StringIO()
        with contextlib.redirect_stdout(out_buf), contextlib.redirect_stderr(err_buf):
            rc = fast_reply.run_fast_reply(
                ["这是一条超时测试回复"],
                since_id="500",
                timeout=0.15,
                pending_path=self.pending_path,
                processing_path=self.processing_path,
                base_url=srv.base_url,
            )

        self.assertEqual(rc, fast_reply.EXIT_TIMEOUT_UNCONFIRMED)
        # Strict redline: NEVER retry on timeout -> exactly 1 HTTP attempt!
        self.assertEqual(len(srv.requests), 1)
        # Clear stderr warning emitted.
        self.assertIn("SEND_TIMEOUT_UNCONFIRMED", err_buf.getvalue())
        self.assertIn("not retrying", err_buf.getvalue())
        # Chatlog records [SEND_TIMEOUT_UNCONFIRMED] marker.
        chatlog = self._read_chatlog()
        self.assertIn("[SEND_TIMEOUT_UNCONFIRMED] 这是一条超时测试回复", chatlog)
        # Pending batch is marked processed so daemon/hook never re-wakes and duplicates.
        self.assertFalse(os.path.isfile(self.pending_path))
        self.assertFalse(os.path.isfile(self.processing_path))

    def test_chatlog_window_trimming_respects_env_and_preserves_disk(self):
        raw_lines = [
            f"[2026-12-29 10:{i:02d}] 用户：第{i}条消息 " + ("很长内容" * 40)
            for i in range(1, 16)
        ]
        full_content = "\n".join(raw_lines) + "\n"
        with open(self.chatlog_path, "w", encoding="utf-8") as fh:
            fh.write(full_content)

        # Default: CHATLOG_MAX_TURNS=8, CHATLOG_MAX_CHARS=800
        with mock.patch.dict(os.environ, {}, clear=False):
            os.environ.pop("CHATLOG_MAX_TURNS", None)
            os.environ.pop("CHATLOG_MAX_CHARS", None)
            default_view = fast_reply.read_chatlog_window(self.chatlog_path)
        self.assertEqual(len(default_view), 8)
        self.assertIn("第8条消息", default_view[0])
        self.assertIn("第15条消息", default_view[-1])

        # Custom env override: CHATLOG_MAX_TURNS=3, CHATLOG_MAX_CHARS=40
        with mock.patch.dict(os.environ, {"CHATLOG_MAX_TURNS": "3", "CHATLOG_MAX_CHARS": "40"}):
            trimmed = fast_reply.read_chatlog_window(self.chatlog_path)
        self.assertEqual(len(trimmed), 3)
        self.assertIn("第13条消息", trimmed[0])
        self.assertIn("第15条消息", trimmed[-1])
        for line in trimmed:
            self.assertLessEqual(len(line), 40)
            self.assertTrue(line.endswith("..."))

        # CLI --read-chatlog path works identically.
        out_buf = io.StringIO()
        with mock.patch.dict(os.environ, {"CHATLOG_MAX_TURNS": "2", "CHATLOG_MAX_CHARS": "30"}):
            with contextlib.redirect_stdout(out_buf):
                rc = fast_reply.main(["--read-chatlog", "--chatlog-file", self.chatlog_path])
        self.assertEqual(rc, 0)
        cli_lines = out_buf.getvalue().strip().splitlines()
        self.assertEqual(len(cli_lines), 2)
        self.assertTrue(all(len(ln) <= 30 for ln in cli_lines))

        # Original disk file must remain completely unmodified!
        self.assertEqual(self._read_chatlog(), full_content)

    def test_default_chatlog_max_chars_is_800(self):
        self.assertEqual(fast_reply.DEFAULT_CHATLOG_MAX_CHARS, 800)
        prefix_500 = "[2026-12-29 11:00] 我："
        line_500 = prefix_500 + ("中" * (500 - len(prefix_500)))
        self.assertEqual(len(line_500), 500)
        prefix_950 = "[2026-12-29 11:01] 我："
        line_950 = prefix_950 + ("文" * (950 - len(prefix_950)))
        self.assertEqual(len(line_950), 950)

        with open(self.chatlog_path, "w", encoding="utf-8") as fh:
            fh.write(line_500 + "\n" + line_950 + "\n")

        with mock.patch.dict(os.environ, {}, clear=False):
            os.environ.pop("CHATLOG_MAX_TURNS", None)
            os.environ.pop("CHATLOG_MAX_CHARS", None)
            view = fast_reply.read_chatlog_window(self.chatlog_path)

        self.assertEqual(len(view), 2)
        # 500-char line must NOT be truncated.
        self.assertEqual(view[0], line_500)
        # 950-char line must be truncated to exactly 800 chars ending with "...".
        self.assertEqual(len(view[1]), 800)
        self.assertTrue(view[1].endswith("..."))
        self.assertEqual(view[1], line_950[:797] + "...")

    def test_async_send_with_empty_pending_and_no_since_runs_guard_and_chatlog(self):
        srv = _KeepAliveServer()
        self.addCleanup(srv.close)

        # Simulate owner.json having only owner_ids (no owner_id key),
        # no processing file, and an empty pending directory.
        self._write_json(os.path.join(self.data_dir, "owner.json"), {"owner_ids": ["owner-1"]})
        self._write_json(self.cfg_path, {
            "enabled": True,
            "mode": "redact",
            "redact_placeholder": "[已脱敏]",
            "blocked_keywords": ["PRIVATE_TOKEN"],
            "blocked_regex": [],
        })
        empty_pending_dir = os.path.join(self.state_dir, "empty-pending-dir")
        os.makedirs(empty_pending_dir, exist_ok=True)
        self.assertFalse(os.path.exists(self.processing_path))

        out_buf = io.StringIO()
        with self.assertLogs("outbound_guard", level="WARNING"), contextlib.redirect_stdout(out_buf):
            rc = fast_reply.run_fast_reply(
                ["异步任务完成，凭证 PRIVATE_TOKEN", "结果已整理完毕"],
                interval_ms=10,
                pending_path=empty_pending_dir,
                processing_path=self.processing_path,
                base_url=srv.base_url,
            )

        self.assertEqual(rc, fast_reply.EXIT_OK)
        self.assertIn("FAST_REPLY_OK:2", out_buf.getvalue())
        self.assertEqual(len(srv.requests), 2)
        # Multi-bubble async push still reuses one persistent Keep-Alive connection.
        self.assertEqual(srv.connections_accepted, 1)
        sent_texts = [
            req[2]["msg"]["item_list"][0]["text_item"]["text"]
            for req in srv.requests
        ]
        self.assertEqual(sent_texts, ["异步任务完成，凭证 [已脱敏]", "结果已整理完毕"])
        # Target & cached context_token auto-resolved from owner.json + contacts.json.
        self.assertEqual(srv.requests[0][2]["msg"]["to_user_id"], "owner-1")
        self.assertEqual(srv.requests[0][2]["msg"]["context_token"], "ctx-1")
        # Chatlog records only the sanitized output, never the raw keyword.
        chatlog = self._read_chatlog()
        self.assertIn("] 我：异步任务完成，凭证 [已脱敏]", chatlog)
        self.assertIn("] 我：结果已整理完毕", chatlog)
        self.assertNotIn("PRIVATE_TOKEN", chatlog)
        # Empty pending directory remains untouched.
        self.assertTrue(os.path.isdir(empty_pending_dir))

    def test_async_send_without_since_blocks_when_pending_gets_new_message(self):
        srv = _KeepAliveServer()
        self.addCleanup(srv.close)

        # No processing file and no --since, but a new unread message arrived in pending.
        self.assertFalse(os.path.exists(self.processing_path))
        self._write_json(self.pending_path, {
            "msgs": [{
                "message_id": 601,
                "from_user_id": "owner-1",
                "context_token": "ctx-601",
                "kind": "text",
                "text": "等等，先别发刚才那个，我改主意了",
            }]
        })

        out_buf = io.StringIO()
        with contextlib.redirect_stdout(out_buf):
            rc = fast_reply.run_fast_reply(
                ["异步任务结果已出炉"],
                pending_path=self.pending_path,
                processing_path=self.processing_path,
                base_url=srv.base_url,
            )

        self.assertEqual(rc, fast_reply.EXIT_NEW_PENDING)
        self.assertEqual(len(srv.requests), 0)
        self.assertIn("NEW_PENDING_MESSAGES:1", out_buf.getvalue())
        self.assertIn("我改主意了", out_buf.getvalue())
        self.assertEqual(self._read_chatlog(), "")

        # With --no-recheck, async push sends immediately WITHOUT deleting the unread pending msg.
        out_buf2 = io.StringIO()
        with contextlib.redirect_stdout(out_buf2):
            rc2 = fast_reply.run_fast_reply(
                ["紧急通知"],
                no_recheck=True,
                pending_path=self.pending_path,
                processing_path=self.processing_path,
                base_url=srv.base_url,
            )
        self.assertEqual(rc2, fast_reply.EXIT_OK)
        self.assertEqual(len(srv.requests), 1)
        self.assertTrue(os.path.isfile(self.pending_path))
        with open(self.pending_path, "r", encoding="utf-8") as fh:
            rem = json.load(fh)["msgs"]
        self.assertEqual([m["message_id"] for m in rem], [601])



@unittest.skipUnless(shutil.which("jq") and shutil.which("bash"), "needs bash + jq")
class WatchFastPathAndChatlogInjectionTest(unittest.TestCase):
    def setUp(self):
        self.dir = tempfile.mkdtemp(prefix="ilink-watch-fast-")
        self.bridge = os.path.join(self.dir, "bridge")
        self.state = os.path.join(self.dir, "state")
        self.trap_bin = os.path.join(self.dir, "trap-bin")
        os.makedirs(self.bridge)
        os.makedirs(self.state)
        os.makedirs(self.trap_bin)
        self.calls = os.path.join(self.dir, "calls.log")
        open(self.calls, "w").close()
        self.runtime = os.path.join(self.dir, "runtime.sh")
        with open(self.runtime, "w") as fh:
            fh.write(
                'log() { echo "LOG $*" >> "$TRACE_CALLS"; }\n'
                'silent() { echo "SILENT $*" >> "$TRACE_CALLS"; }\n'
                'wake() { echo "WAKE $1 $2" >> "$TRACE_CALLS"; }\n'
            )
        with open(os.path.join(self.bridge, "owner.json"), "w") as fh:
            json.dump({"owner_id": "owner1"}, fh)
        with open(os.path.join(self.bridge, "alert-state.json"), "w") as fh:
            json.dump({"vc_last": int(time.time())}, fh)
        self.addCleanup(shutil.rmtree, self.dir, ignore_errors=True)

    def test_hybrid_idle_fast_path_runs_zero_python_and_zero_jq(self):
        # Trap python3 and jq on PATH: if the fast path spawns either, the test fails!
        for tool in ("python3", "jq"):
            trap = os.path.join(self.trap_bin, tool)
            with open(trap, "w") as fh:
                fh.write(f"#!/usr/bin/env bash\necho 'TRAP:{tool} should not be called' >&2\nexit 99\n")
            os.chmod(trap, 0o755)

        hb = os.path.join(self.state, "ilink-daemon-heartbeat")
        open(hb, "w").close()
        with open(os.path.join(self.state, "ilink-daemon-status.json"), "w") as fh:
            json.dump({"ts": int(time.time()), "poll": "ok", "msgs": 0, "error": ""}, fh)

        lock_f = open(os.path.join(self.state, "ilink-driver.lock"), "w")
        fcntl.flock(lock_f, fcntl.LOCK_EX | fcntl.LOCK_NB)
        try:
            env = dict(os.environ)
            env.update({
                "PATH": self.trap_bin + ":" + env.get("PATH", ""),
                "ILINK_DATA_DIR": self.bridge,
                "ILINK_HOOK_STATE_DIR": self.state,
                "HATCH_HOOK_RUNTIME": self.runtime,
                "HATCH_HOOK_DRY_RUN": "0",
                "TRACE_CALLS": self.calls,
            })
            r = subprocess.run(["bash", WATCH_SRC], env=env, capture_output=True, text=True, timeout=10)
            self.assertEqual(r.returncode, 0, f"stderr={r.stderr}")
            self.assertNotIn("TRAP:", r.stderr)
        finally:
            lock_f.close()

        with open(self.calls) as fh:
            calls = fh.read()
        self.assertIn("SILENT daemon ok", calls)
        self.assertTrue(os.path.exists(os.path.join(self.state, "ilink-heartbeat")))

    def test_watch_wake_injects_trimmed_recent_chatlog_window(self):
        # Provide a fake ilink.py so typing / fetch-media succeed cleanly.
        with open(os.path.join(self.bridge, "ilink.py"), "w") as fh:
            fh.write("#!/usr/bin/env python3\nprint('OK')\n")

        chatlog_path = os.path.join(self.bridge, "chatlog.md")
        raw_lines = [
            f"[2026-12-29 12:{i:02d}] 用户：历史消息{i}-" + ("A" * 80)
            for i in range(1, 13)
        ]
        full_disk = "\n".join(raw_lines) + "\n"
        with open(chatlog_path, "w", encoding="utf-8") as fh:
            fh.write(full_disk)

        with open(os.path.join(self.state, "ilink-pending.json"), "w", encoding="utf-8") as fh:
            json.dump({"msgs": [{"from_user_id": "owner1", "kind": "text", "message_id": 99, "text": "hi"}]}, fh)

        env = dict(os.environ)
        env.update({
            "ILINK_DATA_DIR": self.bridge,
            "ILINK_HOOK_STATE_DIR": self.state,
            "HATCH_HOOK_RUNTIME": self.runtime,
            "HATCH_HOOK_DRY_RUN": "0",
            "TRACE_CALLS": self.calls,
            "CHATLOG_MAX_TURNS": "3",
            "CHATLOG_MAX_CHARS": "35",
        })
        r = subprocess.run(["bash", WATCH_SRC], env=env, capture_output=True, text=True, timeout=20)
        self.assertEqual(r.returncode, 0, r.stderr)

        with open(self.calls, encoding="utf-8") as fh:
            lines = [ln for ln in fh.read().splitlines() if ln.startswith("WAKE pending_wechat_messages ")]
        self.assertEqual(len(lines), 1)
        payload = json.loads(lines[0].split(" ", 2)[2])
        recent = payload.get("recent_chatlog")
        self.assertIsInstance(recent, list)
        self.assertEqual(len(recent), 3)
        self.assertIn("历史消息10", recent[0])
        self.assertIn("历史消息12", recent[-1])
        for entry in recent:
            self.assertLessEqual(len(entry), 35)
            self.assertTrue(entry.endswith("..."))

        # Disk chatlog.md must remain completely untouched.
        with open(chatlog_path, encoding="utf-8") as fh:
            self.assertEqual(fh.read(), full_disk)


if __name__ == "__main__":
    unittest.main()
