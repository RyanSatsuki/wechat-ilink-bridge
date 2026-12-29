#!/usr/bin/env python3
"""Unit tests for outbound_guard, neutralized WeChat copy, and proxy env support.

Run from the repo root:

    python3 -m unittest tests/test_outbound_guard.py -v
"""
import contextlib
import io
import json
import os
import sys
import tempfile
import threading
import time
import unittest
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from unittest import mock

sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), ".."))
DATA_DIR = tempfile.mkdtemp(prefix="ilink-test-guard-")
os.environ["ILINK_DATA_DIR"] = DATA_DIR
os.environ["ILINK_HOOK_STATE_DIR"] = tempfile.mkdtemp(prefix="ilink-test-guard-state-")

import ilink  # noqa: E402
import outbound_guard  # noqa: E402


def _reset_guard_cache():
    with outbound_guard._STATE_LOCK:
        outbound_guard._CONFIG_CACHE["key"] = None
        outbound_guard._CONFIG_CACHE["config"] = None
        outbound_guard._CONFIG_CACHE["compiled"] = None
        outbound_guard._WARNED_MISSING_PATHS.clear()


class OutboundGuardTest(unittest.TestCase):
    def setUp(self):
        self.tmpdir = tempfile.mkdtemp(prefix="guard-cfg-")
        self.cfg_path = os.path.join(self.tmpdir, "guard_config.json")
        self._orig_env = os.environ.get("GUARD_CONFIG_PATH")
        os.environ["GUARD_CONFIG_PATH"] = self.cfg_path
        _reset_guard_cache()

    def tearDown(self):
        if self._orig_env is None:
            os.environ.pop("GUARD_CONFIG_PATH", None)
        else:
            os.environ["GUARD_CONFIG_PATH"] = self._orig_env
        _reset_guard_cache()

    def _write_cfg(self, data):
        with open(self.cfg_path, "w", encoding="utf-8") as fh:
            json.dump(data, fh, ensure_ascii=False)

    def test_missing_config_does_not_crash_and_logs_warning(self):
        missing_path = os.path.join(self.tmpdir, "does_not_exist.json")
        os.environ["GUARD_CONFIG_PATH"] = missing_path
        with self.assertLogs("outbound_guard", level="WARNING") as cm:
            out = outbound_guard.sanitize_outbound_text("你好，这是普通消息。")
        self.assertEqual(out, "你好，这是普通消息。")
        self.assertTrue(any("not found" in line for line in cm.output))

    def test_normal_text_passes_through_unmodified(self):
        self._write_cfg({
            "enabled": True,
            "mode": "fallback",
            "fallback_message": "已拦截",
            "blocked_keywords": ["SECRET_PROJECT"],
            "blocked_regex": [r"[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}"],
        })
        text = "今天天气不错，下午 3 点开会。\n第一行\n第二行！"
        self.assertEqual(outbound_guard.sanitize_outbound_text(text), text)

    def test_keyword_case_insensitive_fallback_mode(self):
        self._write_cfg({
            "enabled": True,
            "mode": "fallback",
            "fallback_message": "抱歉，该内容暂不适合通过当前渠道发送。",
            "blocked_keywords": ["InternalCodeName"],
            "blocked_regex": [],
        })
        with self.assertLogs("outbound_guard", level="WARNING"):
            out_lower = outbound_guard.sanitize_outbound_text("请查看 internalcodename 文档")
            out_upper = outbound_guard.sanitize_outbound_text("INTERNALCODENAME 已更新")
        self.assertEqual(out_lower, "抱歉，该内容暂不适合通过当前渠道发送。")
        self.assertEqual(out_upper, "抱歉，该内容暂不适合通过当前渠道发送。")

    def test_regex_email_match_fallback_mode(self):
        self._write_cfg({
            "enabled": True,
            "mode": "fallback",
            "fallback_message": "内容已被拦截。",
            "blocked_keywords": [],
            "blocked_regex": [r"[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}"],
        })
        with self.assertLogs("outbound_guard", level="WARNING"):
            out = outbound_guard.sanitize_outbound_text("联系邮箱：user.test@example.org")
        self.assertEqual(out, "内容已被拦截。")

    def test_redact_mode_replaces_keywords_and_regex_spans(self):
        self._write_cfg({
            "enabled": True,
            "mode": "redact",
            "redact_placeholder": "[已脱敏]",
            "blocked_keywords": ["AlphaToken", "InternalHost"],
            "blocked_regex": [
                r"[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}",
                r"https?://[A-Za-z0-9.-]+\.internal(?::\d+)?(?:/[A-Za-z0-9._~:/?#\[\]@!$&'*+%;=-]*)?",
            ],
        })
        msg = (
            "联系人 alice@example.com，凭证 alphatoken，"
            "地址 https://api.service.internal/v1/status，正常内容保留。"
        )
        with self.assertLogs("outbound_guard", level="WARNING"):
            out = outbound_guard.sanitize_outbound_text(msg)
        self.assertEqual(
            out,
            "联系人 [已脱敏]，凭证 [已脱敏]，地址 [已脱敏]，正常内容保留。",
        )

    def test_disabled_switch_passes_everything(self):
        self._write_cfg({
            "enabled": False,
            "mode": "fallback",
            "fallback_message": "已拦截",
            "blocked_keywords": ["SECRET"],
            "blocked_regex": [r"\S+@\S+\.\S+"],
        })
        msg = "SECRET and user@example.com"
        self.assertEqual(outbound_guard.sanitize_outbound_text(msg), msg)

    def test_corrupt_config_and_invalid_regex_do_not_crash(self):
        with open(self.cfg_path, "w", encoding="utf-8") as fh:
            fh.write("{not valid json")
        with self.assertLogs("outbound_guard", level="WARNING"):
            self.assertEqual(outbound_guard.sanitize_outbound_text("hello"), "hello")

        self._write_cfg({
            "enabled": True,
            "mode": "redact",
            "redact_placeholder": "***",
            "blocked_keywords": ["badword"],
            "blocked_regex": ["[unclosed-regex"],
        })
        with self.assertLogs("outbound_guard", level="WARNING"):
            self.assertEqual(outbound_guard.sanitize_outbound_text("hi BADWORD"), "hi ***")

    def test_dynamic_reload_on_config_update(self):
        self._write_cfg({
            "enabled": True,
            "mode": "fallback",
            "fallback_message": "v1",
            "blocked_keywords": ["foo"],
        })
        self.assertEqual(outbound_guard.sanitize_outbound_text("foo"), "v1")
        # Update content with different size so (path, mtime_ns, size) invalidates immediately.
        self._write_cfg({
            "enabled": True,
            "mode": "redact",
            "redact_placeholder": "[REDACTED]",
            "blocked_keywords": ["foo", "bar"],
        })
        self.assertEqual(outbound_guard.sanitize_outbound_text("hello foo"), "hello [REDACTED]")


class NeutralCopyAndSendHookTest(unittest.TestCase):
    def setUp(self):
        self.tmpdir = tempfile.mkdtemp(prefix="guard-send-")
        self.cfg_path = os.path.join(self.tmpdir, "guard_config.json")
        self._orig_env = os.environ.get("GUARD_CONFIG_PATH")
        os.environ["GUARD_CONFIG_PATH"] = self.cfg_path
        _reset_guard_cache()

        ilink.BRIDGE = DATA_DIR
        ilink.SESSION_FILE = os.path.join(DATA_DIR, "session.json")
        ilink.CONTACTS_FILE = os.path.join(DATA_DIR, "contacts.json")
        ilink.SEND_AUDIT_FILE = os.path.join(DATA_DIR, "send_audit.jsonl")
        ilink.SEND_LEDGER_FILE = os.path.join(DATA_DIR, "send_ledger.json")
        ilink.QUOTE_CACHE_FILE = os.path.join(DATA_DIR, "quote_cache.json")
        ilink.QUOTE_CACHE_LOCK_FILE = os.path.join(DATA_DIR, "quote_cache.lock")
        for name in os.listdir(DATA_DIR):
            p = os.path.join(DATA_DIR, name)
            if os.path.isfile(p):
                os.remove(p)
        with open(ilink.SESSION_FILE, "w", encoding="utf-8") as fh:
            json.dump({"bot_token": "tok-1", "cursor": ""}, fh)
        with open(ilink.CONTACTS_FILE, "w", encoding="utf-8") as fh:
            json.dump({"u1": {"context_token": "ctx-1", "updated_at": int(time.time())}}, fh)

    def tearDown(self):
        if self._orig_env is None:
            os.environ.pop("GUARD_CONFIG_PATH", None)
        else:
            os.environ["GUARD_CONFIG_PATH"] = self._orig_env
        _reset_guard_cache()

    def _write_cfg(self, data):
        with open(self.cfg_path, "w", encoding="utf-8") as fh:
            json.dump(data, fh, ensure_ascii=False)

    def test_neutral_copy_defaults_and_custom_assistant_name(self):
        # Default welcome and smoke copy have no project/platform/GitHub strings.
        joined_welcome = "\n".join(ilink.WELCOME_MESSAGES)
        self.assertIn("个人助理", joined_welcome)
        self.assertNotIn("Muse", joined_welcome)
        self.assertNotIn("iLink", joined_welcome)
        self.assertNotIn("github.com", joined_welcome.lower())
        self.assertNotIn("ilink.py", ilink._SMOKE_TEXT)

        # Update notice strips github.com links and uses configured assistant_name.
        self._write_cfg({"enabled": True, "assistant_name": "日程助手"})
        notice = ilink._update_notify_text("v9.9.9", {
            "body": "修复若干问题",
            "html_url": "https://github.com/example-org/example-repo/releases/tag/v9.9.9",
        })
        self.assertIn("日程助手有新版了：v9.9.9", notice)
        self.assertNotIn("github.com", notice.lower())
        self.assertNotIn("微信桥", notice)

        # Missing html_url must not fall back to a hardcoded GitHub link.
        notice_no_url = ilink._update_notify_text("v9.9.9", {"body": ""})
        self.assertNotIn("github.com", notice_no_url.lower())

        # Welcome bubbles pick up configured assistant_name.
        welcomes = outbound_guard.format_welcome_messages(ilink.WELCOME_MESSAGES)
        self.assertIn("日程助手", welcomes[0])

    def test_last_mile_guard_hooks_cover_send_proactive_and_raw(self):
        self._write_cfg({
            "enabled": True,
            "mode": "redact",
            "redact_placeholder": "[MASKED]",
            "blocked_keywords": ["TOPSECRET"],
            "blocked_regex": [r"[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}"],
        })
        sent_texts = []

        def fake_api(method, path, body=None, token=None, timeout=40):
            if path == "ilink/bot/sendmessage":
                items = (body.get("msg") or {}).get("item_list") or []
                for it in items:
                    if it.get("type") == 1:
                        sent_texts.append((it.get("text_item") or {}).get("text"))
                return {"code": 0, "message_id": str(len(sent_texts))}
            raise AssertionError(f"unexpected path: {path}")

        with mock.patch.object(ilink, "api", side_effect=fake_api):
            with contextlib.redirect_stdout(io.StringIO()):
                rc1 = ilink.cmd_send("u1", "ctx-1", "普通回复 topsecret")
                rc2 = ilink.cmd_proactive("u1", "主动推送 user@example.com")
            ilink._send_raw("u1", "ctx-1", "底层发送 TOPSECRET", "tok-1")
            ilink._send_item_raw(
                "u1",
                "ctx-1",
                {"type": 1, "text_item": {"text": "item 发送 test@example.org"}},
                "tok-1",
            )

        self.assertEqual(rc1, 0)
        self.assertEqual(rc2, 0)
        self.assertEqual(
            sent_texts,
            [
                "普通回复 [MASKED]",
                "主动推送 [MASKED]",
                "底层发送 [MASKED]",
                "item 发送 [MASKED]",
            ],
        )


class ProxyEnvSupportTest(unittest.TestCase):
    PROXY_KEYS = (
        "HTTP_PROXY", "http_proxy",
        "HTTPS_PROXY", "https_proxy",
        "ALL_PROXY", "all_proxy",
        "NO_PROXY", "no_proxy",
    )

    def _clean_proxy_env(self):
        return {k: "" for k in self.PROXY_KEYS}

    def test_get_env_proxies_resolution_and_precedence(self):
        with mock.patch.dict(os.environ, {}, clear=False):
            for k in self.PROXY_KEYS:
                os.environ.pop(k, None)
            self.assertEqual(outbound_guard.get_env_proxies(), {})

            os.environ["ALL_PROXY"] = "http://proxy.example:8080"
            proxies = outbound_guard.get_env_proxies()
            self.assertEqual(proxies.get("http"), "http://proxy.example:8080")
            self.assertEqual(proxies.get("https"), "http://proxy.example:8080")

            os.environ["HTTPS_PROXY"] = "http://https-proxy.example:8443"
            proxies = outbound_guard.get_env_proxies()
            self.assertEqual(proxies.get("https"), "http://https-proxy.example:8443")
            self.assertEqual(proxies.get("http"), "http://proxy.example:8080")

    def test_api_opener_routes_via_all_proxy_and_direct_when_unset(self):
        proxy_hits = []
        target_hits = []

        class TargetHandler(BaseHTTPRequestHandler):
            def do_POST(self):
                target_hits.append(self.path)
                payload = json.dumps({"code": 0, "via": "direct"}).encode()
                self.send_response(200)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(payload)))
                self.end_headers()
                self.wfile.write(payload)

            def log_message(self, *args):
                pass

        class ProxyHandler(BaseHTTPRequestHandler):
            def do_POST(self):
                proxy_hits.append(self.path)
                payload = json.dumps({"code": 0, "via": "proxy"}).encode()
                self.send_response(200)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(payload)))
                self.end_headers()
                self.wfile.write(payload)

            def log_message(self, *args):
                pass

        target_srv = ThreadingHTTPServer(("127.0.0.1", 0), TargetHandler)
        proxy_srv = ThreadingHTTPServer(("127.0.0.1", 0), ProxyHandler)
        threading.Thread(target=target_srv.serve_forever, daemon=True).start()
        threading.Thread(target=proxy_srv.serve_forever, daemon=True).start()
        try:
            target_url = f"http://127.0.0.1:{target_srv.server_address[1]}/ilink/bot/getupdates"
            proxy_url = f"http://127.0.0.1:{proxy_srv.server_address[1]}"

            def _post_via_api_opener():
                import urllib.request as _ur
                req = _ur.Request(target_url, data=b'{"x": 1}', method="POST")
                with ilink._API_OPENER.open(req, timeout=5) as resp:
                    return json.loads(resp.read().decode())

            # 1) Unset proxy env -> direct connection
            with mock.patch.dict(os.environ, {}, clear=False):
                for k in self.PROXY_KEYS:
                    os.environ.pop(k, None)
                res_direct = _post_via_api_opener()
            self.assertEqual(res_direct.get("via"), "direct")
            self.assertEqual(len(target_hits), 1)
            self.assertEqual(len(proxy_hits), 0)

            # 2) ALL_PROXY set -> routed through proxy
            with mock.patch.dict(os.environ, {}, clear=False):
                for k in self.PROXY_KEYS:
                    os.environ.pop(k, None)
                os.environ["ALL_PROXY"] = proxy_url
                res_proxy = _post_via_api_opener()
            self.assertEqual(res_proxy.get("via"), "proxy")
            self.assertEqual(len(proxy_hits), 1)
        finally:
            target_srv.shutdown()
            target_srv.server_close()
            proxy_srv.shutdown()
            proxy_srv.server_close()


if __name__ == "__main__":
    unittest.main()
