#!/usr/bin/env python3
"""Unit tests for the slim-forwarder (msg-relay) security defaults and behavior.

All WeChat iLink API calls are mocked; NO real network requests are ever made.
"""
import contextlib
import io
import json
import os
import shutil
import stat
import subprocess
import sys
import tempfile
import time
import unittest
from unittest import mock

REPO_ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, REPO_ROOT)

DATA_DIR = tempfile.mkdtemp(prefix="ilink-test-slim-")
STATE_DIR = tempfile.mkdtemp(prefix="ilink-test-slim-state-")
os.environ["ILINK_DATA_DIR"] = DATA_DIR
os.environ["ILINK_HOOK_STATE_DIR"] = STATE_DIR

import ilink  # noqa: E402
import relay_config  # noqa: E402


def _make_text_msg(mid, sender, text, ctx="ctx-1"):
    return {
        "message_id": mid,
        "message_type": 1,
        "from_user_id": sender,
        "context_token": ctx,
        "item_list": [{"type": 1, "text_item": {"text": text}}],
    }


def _make_media_msg(mid, sender, item_type, item_key, extra=None):
    payload = {
        "media": {
            "full_url": "https://novac2c.cdn.weixin.qq.com/c2c/download?x=1",
            "aes_key": "MDEyMzQ1Njc4OWFiY2RlZg==",
        }
    }
    if extra:
        payload.update(extra)
    return {
        "message_id": mid,
        "message_type": 1,
        "from_user_id": sender,
        "context_token": "ctx-media",
        "item_list": [{"type": item_type, item_key: payload}],
    }


class SlimForwarderTest(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.mkdtemp(prefix="slim-case-")
        self.data_dir = os.path.join(self.tmp, "data")
        self.state_dir = os.path.join(self.tmp, "state")
        os.makedirs(self.data_dir, mode=0o700)
        os.makedirs(self.state_dir, mode=0o700)
        os.environ["ILINK_DATA_DIR"] = self.data_dir
        os.environ["ILINK_HOOK_STATE_DIR"] = self.state_dir
        os.environ.pop("ILINK_CONFIG", None)

        ilink.BRIDGE = self.data_dir
        ilink.MEDIA_DIR = os.path.join(self.data_dir, "media")
        ilink.SESSION_FILE = os.path.join(self.data_dir, "session.json")
        ilink.CONTACTS_FILE = os.path.join(self.data_dir, "contacts.json")
        ilink.CONTACTS_LOCK_FILE = os.path.join(self.data_dir, "contacts.lock")
        ilink.SEEN_FILE = os.path.join(self.data_dir, "seen_ids.json")
        ilink.EVENT_LOG_FILE = os.path.join(self.data_dir, "relay.log")
        ilink.SEND_AUDIT_FILE = os.path.join(self.data_dir, "send_audit.jsonl")
        ilink.SEND_LEDGER_FILE = os.path.join(self.data_dir, "send_ledger.json")
        ilink.SEND_LEDGER_LOCK_FILE = os.path.join(self.data_dir, "send_ledger.lock")
        ilink.LEDGER_CORRUPT_STATE_FILE = os.path.join(self.data_dir, "ledger_corrupt.json")
        ilink.DELIVERY_PENDING_FILE = os.path.join(self.data_dir, "delivery_pending.json")
        ilink.DELIVERY_PENDING_LOCK_FILE = os.path.join(self.data_dir, "delivery_pending.lock")
        ilink.QUOTE_CACHE_FILE = os.path.join(self.data_dir, "quote_cache.json")
        ilink.QUOTE_CACHE_LOCK_FILE = os.path.join(self.data_dir, "quote_cache.lock")
        ilink.TOKEN_STALE_FILE = os.path.join(self.data_dir, "token_stale.json")
        ilink.reload_config(config_path=None)

        ilink.save_session({"bot_token": "mock-token", "cursor": "C1", "login_at": int(time.time())})
        self.addCleanup(shutil.rmtree, self.tmp, ignore_errors=True)
        self.addCleanup(ilink.reload_config, None)

    def _set_owner(self, owner_id="owner-1", owner_ids=None):
        data = {"owner_id": owner_id, "owner_ids": owner_ids or [owner_id]}
        ilink._save_json_atomic(os.path.join(self.data_dir, "owner.json"), data)

    def _run_cmd(self, fn, *args, **kwargs):
        out = io.StringIO()
        err = io.StringIO()
        with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
            rc = fn(*args, **kwargs)
        return rc, out.getvalue(), err.getvalue()

    # --- 1. Config defaults & example validation ---

    def test_default_config_values_are_secure(self):
        cfg = relay_config.load_config(base_dir=self.tmp)
        self.assertEqual(cfg["app_name"], "msg-relay")
        self.assertEqual(cfg["client_id_prefix"], "msg-relay")
        self.assertNotIn("muse", cfg["client_id_prefix"].lower())
        self.assertNotIn("bridge", cfg["client_id_prefix"].lower())
        for msg in cfg["welcome_messages"]:
            self.assertNotIn("muse", msg.lower())
            self.assertNotIn("bridge", msg.lower())
            self.assertNotIn("订阅", msg)
        self.assertEqual(cfg["bind_window_seconds"], 600)
        self.assertTrue(cfg["reject_strangers"])
        self.assertTrue(cfg["enforce_outbound_allowlist"])
        self.assertEqual(cfg["extra_allowed_user_ids"], [])
        self.assertEqual(cfg["file_mode"], 0o600)
        self.assertEqual(cfg["dir_mode"], 0o700)
        self.assertTrue(cfg["text_only"])
        self.assertFalse(cfg["quote_cache_enabled"])
        self.assertFalse(cfg["media_download_enabled"])
        self.assertEqual(cfg["media_retention_hours"], 24)
        self.assertFalse(cfg["log_message_body"])
        self.assertEqual(cfg["log_retention_days"], 7)
        self.assertFalse(cfg["enable_self_update"])
        self.assertFalse(cfg["enable_release_reminders"])
        self.assertFalse(cfg["enable_memory_merge"])

    def test_example_config_parses_and_matches_defaults(self):
        example = os.path.join(REPO_ROOT, "relay.conf.example")
        cfg = relay_config.load_config(config_path=example)
        defaults = relay_config.default_config()
        for key in (
            "app_name", "client_id_prefix", "bind_window_seconds",
            "reject_strangers", "enforce_outbound_allowlist", "text_only",
            "quote_cache_enabled", "media_download_enabled",
            "media_retention_hours", "log_message_body", "log_retention_days",
            "enable_self_update", "enable_release_reminders", "enable_memory_merge",
        ):
            self.assertEqual(cfg[key], defaults[key], f"mismatch on {key}")

    def test_config_caps_retention_and_blocks_disabled_features(self):
        conf_path = os.path.join(self.tmp, "custom.conf")
        with open(conf_path, "w", encoding="utf-8") as f:
            f.write(
                "[logging]\nretention_days = 30\n"
                "[media]\nretention_hours = 72\n"
                "[features]\nenable_self_update = true\n"
                "enable_release_reminders = true\n"
                "enable_memory_merge = true\n"
            )
        err = io.StringIO()
        with contextlib.redirect_stderr(err):
            cfg = relay_config.load_config(config_path=conf_path)
        self.assertEqual(cfg["log_retention_days"], 7)
        self.assertEqual(cfg["media_retention_hours"], 24)
        self.assertFalse(cfg["enable_self_update"])
        self.assertFalse(cfg["enable_release_reminders"])
        self.assertFalse(cfg["enable_memory_merge"])

    # --- 2. Stranger rejection & allowlist enforcement ---

    def test_stranger_rejected_not_queued_no_media_no_reply(self):
        self._set_owner("owner-1")
        stranger_secret = "STRANGER-SECRET-BODY-999"
        stranger_msgs = [
            _make_text_msg(101, "stranger-1", stranger_secret),
            _make_media_msg(102, "stranger-1", 2, "image_item"),
        ]
        with mock.patch.object(
            ilink, "api", return_value={"msgs": stranger_msgs, "get_updates_buf": "C2"}
        ), mock.patch.object(ilink, "_http_get_range", side_effect=AssertionError("must not download")):
            status, payload = ilink._poll_round()

        self.assertEqual(status, "ok")
        self.assertEqual(payload["msgs"], [])
        self.assertEqual(payload["filtered"]["dropped"], 2)
        self.assertEqual(payload["filtered"]["senders"], ["stranger-1"])
        # Commit still advances past stranger messages
        self.assertEqual(set(payload["commit"]["ids"]), {"101", "102"})
        # Stranger is never added to contacts
        self.assertNotIn("stranger-1", ilink.load_contacts())
        # Outbound reply to stranger is refused before any API call
        with mock.patch.object(ilink, "api", side_effect=AssertionError("must not call api")):
            rc, out, _ = self._run_cmd(ilink.cmd_send, "stranger-1", "ctx-1", "reply")
        self.assertEqual(rc, 1)
        self.assertIn("SEND_REFUSED:recipient_not_in_allowlist", out)
        # Logs must not contain stranger message body
        with open(ilink.EVENT_LOG_FILE, encoding="utf-8") as f:
            log_text = f.read()
        self.assertNotIn(stranger_secret, log_text)
        self.assertIn("inbound_stranger", log_text)

    def test_allowlist_fail_closed_unbound_and_corrupt_and_local_extra(self):
        # Unbound (no owner.json): deny everyone on inbound and outbound
        with mock.patch.object(
            ilink, "api",
            return_value={"msgs": [_make_text_msg(1, "anyone", "hello")], "get_updates_buf": "C2"},
        ):
            status, payload = ilink._poll_round()
        self.assertEqual(status, "ok")
        self.assertEqual(payload["msgs"], [])
        with mock.patch.object(ilink, "api", side_effect=AssertionError("must not call api")):
            rc, out, _ = self._run_cmd(ilink.cmd_send, "anyone", "ctx", "hi")
        self.assertEqual(rc, 1)
        self.assertIn("SEND_REFUSED", out)

        # Corrupt owner.json: fail closed without returning commit
        with open(os.path.join(self.data_dir, "owner.json"), "w") as f:
            f.write("{corrupt-json")
        with mock.patch.object(
            ilink, "api",
            return_value={"msgs": [_make_text_msg(2, "owner-1", "hi")], "get_updates_buf": "C3"},
        ):
            status, payload = ilink._poll_round()
        self.assertEqual(status, "owner_config_error")
        self.assertNotIn("commit", payload or {})

        # Local config extra_allowed_user_ids works (only via local config)
        self._set_owner("owner-1")
        conf_path = os.path.join(self.tmp, "extra.conf")
        with open(conf_path, "w", encoding="utf-8") as f:
            f.write("[security]\nextra_allowed_user_ids = owner-2\n")
        ilink.reload_config(config_path=conf_path)
        self.assertEqual(ilink.load_owner_ids(), {"owner-1", "owner-2"})

        # WeChat messages like "订阅" or "安装更新" cannot alter allowlist or enable features
        with mock.patch.object(
            ilink, "api",
            return_value={
                "msgs": [
                    _make_text_msg(3, "owner-1", "订阅"),
                    _make_text_msg(4, "owner-1", "安装更新"),
                ],
                "get_updates_buf": "C4",
            },
        ):
            status, payload = ilink._poll_round()
        self.assertEqual(status, "ok")
        self.assertEqual(len(payload["msgs"]), 2)
        self.assertEqual(ilink.load_owner_ids(), {"owner-1", "owner-2"})
        self.assertFalse(os.path.exists(os.path.join(self.data_dir, "version_notify.json")))
        self.assertFalse(os.path.exists(os.path.join(self.data_dir, "update_offer.json")))

    # --- 3. Bind window expiration, single owner, neutral welcome & client_id ---

    def test_bind_window_timeout_and_configurable_default(self):
        conf_path = os.path.join(self.tmp, "bind.conf")
        with open(conf_path, "w", encoding="utf-8") as f:
            f.write("[security]\nbind_window_seconds = 0\n")
        ilink.reload_config(config_path=conf_path)
        with mock.patch.object(ilink, "api", return_value={"msgs": [], "get_updates_buf": "C1"}):
            rc, out, _ = self._run_cmd(ilink.cmd_bind)
        self.assertEqual(rc, 3)
        self.assertIn("BIND_WAITING:0", out)
        self.assertIn("BIND_TIMEOUT", out)
        self.assertFalse(os.path.exists(os.path.join(self.data_dir, "owner.json")))

    def test_bind_single_owner_neutral_welcome_and_client_id(self):
        sent_bodies = []

        def fake_api(method, path, body=None, token=None, timeout=40):
            if "getupdates" in path:
                return {
                    "msgs": [
                        _make_text_msg(10, "first-owner", "knock"),
                        _make_text_msg(11, "second-stranger", "me too"),
                    ],
                    "get_updates_buf": "C2",
                }
            if "sendmessage" in path:
                sent_bodies.append(body)
                return {"code": 0, "message_id": 500 + len(sent_bodies)}
            raise AssertionError(f"unexpected path {path}")

        with mock.patch.object(ilink, "api", side_effect=fake_api):
            rc, out, _ = self._run_cmd(ilink.cmd_bind, 5)
        self.assertEqual(rc, 0, out)
        self.assertIn("BIND_OK:first-owner", out)

        with open(os.path.join(self.data_dir, "owner.json")) as f:
            owner_doc = json.load(f)
        self.assertEqual(owner_doc, {"owner_id": "first-owner", "owner_ids": ["first-owner"]})
        self.assertEqual(len(sent_bodies), len(relay_config.DEFAULT_WELCOME_MESSAGES))
        for body in sent_bodies:
            cid = body["msg"]["client_id"]
            text = body["msg"]["item_list"][0]["text_item"]["text"]
            self.assertTrue(cid.startswith("msg-relay-bind-"), cid)
            self.assertNotIn("muse", cid.lower())
            self.assertNotIn("muse", text.lower())
            self.assertNotIn("bridge", text.lower())
            self.assertNotIn("订阅", text)
        self.assertFalse(os.path.exists(os.path.join(self.data_dir, "subscribe_ask.json")))

    # --- 4. Logs contain no message body & rotate/prune <= 7 days ---

    def test_logs_never_contain_message_body_and_rotate_prune(self):
        self._set_owner("owner-1")
        inbound_secret = "INBOUND-TOP-SECRET-XYZ-123"
        outbound_secret = "OUTBOUND-TOP-SECRET-ABC-456"

        with mock.patch.object(
            ilink, "api",
            return_value={
                "msgs": [_make_text_msg(20, "owner-1", inbound_secret)],
                "get_updates_buf": "C2",
            },
        ):
            status, payload = ilink._poll_round()
        self.assertEqual(status, "ok")
        self.assertEqual(payload["msgs"][0]["text"], inbound_secret)
        # Quote cache disabled by default: no plaintext persisted there
        self.assertFalse(os.path.exists(ilink.QUOTE_CACHE_FILE))

        sent = []

        def fake_send_api(method, path, body=None, token=None, timeout=40):
            sent.append(body)
            return {"code": 0, "message_id": 777}

        with mock.patch.object(ilink, "api", side_effect=fake_send_api):
            rc, out, _ = self._run_cmd(ilink.cmd_send, "owner-1", "ctx-1", outbound_secret, "key-20")
        self.assertEqual(rc, 0, out)
        # Verbatim forwarding check + neutral client_id
        self.assertEqual(sent[0]["msg"]["item_list"][0]["text_item"]["text"], outbound_secret)
        self.assertTrue(sent[0]["msg"]["client_id"].startswith("msg-relay-"))

        for log_path in (ilink.EVENT_LOG_FILE, ilink.SEND_AUDIT_FILE):
            with open(log_path, encoding="utf-8") as f:
                raw = f.read()
            self.assertNotIn(inbound_secret, raw)
            self.assertNotIn(outbound_secret, raw)
            self.assertEqual(stat.S_IMODE(os.stat(log_path).st_mode), 0o600)

        # Log retention & rotation test: records older than 7 days and old backups are pruned
        now = int(time.time())
        old_ts = now - 9 * 86400
        with open(ilink.EVENT_LOG_FILE, "w", encoding="utf-8") as f:
            f.write(json.dumps({"ts": "old", "epoch": old_ts, "event": "old_ev", "status": "ok"}) + "\n")
            f.write(json.dumps({"ts": "new", "epoch": now, "event": "new_ev", "status": "ok"}) + "\n")
        stale_backup = ilink.EVENT_LOG_FILE + ".20200101-000000"
        with open(stale_backup, "w", encoding="utf-8") as f:
            f.write("old\n")
        os.utime(stale_backup, (old_ts, old_ts))

        ilink._rotate_and_prune_log(ilink.EVENT_LOG_FILE, max_bytes=1048576, retention_days=7, now=now)
        self.assertFalse(os.path.exists(stale_backup))
        with open(ilink.EVENT_LOG_FILE, encoding="utf-8") as f:
            lines = [json.loads(ln) for ln in f if ln.strip()]
        self.assertEqual([x["event"] for x in lines], ["new_ev"])

        # Size rotation test
        ilink._rotate_and_prune_log(ilink.EVENT_LOG_FILE, max_bytes=10, retention_days=7, now=now)
        rotated = [n for n in os.listdir(self.data_dir) if n.startswith("relay.log.")]
        self.assertGreaterEqual(len(rotated), 1)
        self.assertEqual(stat.S_IMODE(os.stat(os.path.join(self.data_dir, rotated[0])).st_mode), 0o600)

    # --- 5. Media not downloaded by default, non-text ignored & logged by type, <=24h prune ---

    def test_media_ignored_not_downloaded_and_logged_by_type(self):
        self._set_owner("owner-1")
        media_msgs = [
            _make_media_msg(31, "owner-1", 2, "image_item"),
            _make_media_msg(32, "owner-1", 4, "file_item", {"file_name": "secret-plan.pdf"}),
            _make_media_msg(33, "owner-1", 3, "voice_item", {"text": "secret voice transcript", "playtime": 3000}),
            _make_media_msg(34, "owner-1", 5, "video_item"),
        ]
        with mock.patch.object(
            ilink, "api", return_value={"msgs": media_msgs, "get_updates_buf": "C5"}
        ), mock.patch.object(ilink, "_http_get_range", side_effect=AssertionError("must not download")):
            status, payload = ilink._poll_round()

        self.assertEqual(status, "ok")
        self.assertEqual(payload["msgs"], [])
        self.assertEqual(payload["filtered"]["ignored_non_text"], 4)
        self.assertEqual(set(payload["commit"]["ids"]), {"31", "32", "33", "34"})
        self.assertFalse(os.path.exists(ilink.MEDIA_DIR))

        with open(ilink.EVENT_LOG_FILE, encoding="utf-8") as f:
            events = [json.loads(ln) for ln in f if ln.strip()]
        ignored_types = [e.get("msg_type") for e in events if e.get("status") == "ignored"]
        self.assertEqual(ignored_types, ["image", "file", "voice", "video"])
        raw_log = json.dumps(events)
        self.assertNotIn("secret-plan.pdf", raw_log)
        self.assertNotIn("secret voice transcript", raw_log)

        # Direct download_media_item and cmd_fetch_media refuse without network call
        with mock.patch.object(ilink, "_http_get_range", side_effect=AssertionError("must not download")):
            path, err = ilink.download_media_item(media_msgs[0]["item_list"][0], 2)
        self.assertIsNone(path)
        self.assertEqual(err, "media_download_disabled")
        rc, out, _ = self._run_cmd(ilink.cmd_fetch_media, ["ilink.py", "fetch-media"])
        self.assertEqual(rc, 1)
        self.assertIn("MEDIA_DOWNLOAD_DISABLED", out)

        # Outbound media commands refuse in default text_only mode
        dummy = os.path.join(self.tmp, "a.png")
        with open(dummy, "wb") as f:
            f.write(b"\x89PNG\r\n\x1a\n")
        rc, out, _ = self._run_cmd(ilink.cmd_send_media, "owner-1", "ctx-1", dummy, 2)
        self.assertEqual(rc, 1)
        self.assertIn("TEXT_ONLY_MODE", out)

        # Media pruning defaults to <= 24 hours
        os.makedirs(ilink.MEDIA_DIR, mode=0o700, exist_ok=True)
        old_media = os.path.join(ilink.MEDIA_DIR, "old.jpg")
        fresh_media = os.path.join(ilink.MEDIA_DIR, "fresh.jpg")
        for p in (old_media, fresh_media):
            with open(p, "wb") as f:
                f.write(b"x")
        now = time.time()
        os.utime(old_media, (now - 25 * 3600, now - 25 * 3600))
        os.utime(fresh_media, (now - 2 * 3600, now - 2 * 3600))
        rc, out, _ = self._run_cmd(ilink.cmd_prune_media)
        self.assertEqual(rc, 0)
        self.assertIn("deleted=1", out)
        self.assertFalse(os.path.exists(old_media))
        self.assertTrue(os.path.exists(fresh_media))

    # --- 6. Permissions, disabled commands, health alerts without body, uninstall script ---

    def test_permissions_disabled_commands_and_body_free_health(self):
        self._set_owner("owner-1")
        self.assertEqual(stat.S_IMODE(os.stat(self.data_dir).st_mode), 0o700)
        self.assertEqual(stat.S_IMODE(os.stat(ilink.SESSION_FILE).st_mode), 0o600)
        self.assertEqual(
            stat.S_IMODE(os.stat(os.path.join(self.data_dir, "owner.json")).st_mode),
            0o600,
        )

        # Disabled commands fail with exit code 2
        for cmd in (
            "version-check", "update-to", "update-offer-check",
            "subscribe", "unsubscribe", "rollback",
            "daemon", "append-chatlog", "rotate-chatlog",
        ):
            rc, _, err = self._run_cmd(ilink.main, ["ilink.py", cmd])
            self.assertEqual(rc, 2, cmd)
            self.assertIn("COMMAND_DISABLED", err, cmd)

        # Health output has status categories only, never message body
        secret_body = "HEALTH-MUST-NOT-LEAK-THIS-TEXT"
        with open(os.path.join(self.state_dir, "ilink-pending.json"), "w") as f:
            json.dump({"msgs": [{"from_user_id": "owner-1", "text": secret_body}]}, f)
        with open(os.path.join(self.data_dir, "poll.log"), "w") as f:
            f.write(f"[2026-12-29 10:00:00] POLL_ERROR: {secret_body}\n")
        rc, out, _ = self._run_cmd(ilink.cmd_health, True)
        self.assertEqual(rc, 0, out)
        self.assertIn("relay: msg-relay", out)
        self.assertIn("verdict: OK", out)
        self.assertNotIn(secret_body, out)
        self.assertNotIn("snapshot:", out)
        self.assertNotIn("daemon heartbeat:", out)

    def test_uninstall_script_dry_run_and_execute(self):
        script = os.path.join(REPO_ROOT, "scripts", "uninstall.sh")
        # Dry run keeps files intact
        r = subprocess.run(
            ["bash", script, "--dry-run", "--skip-cron",
             "--data-dir", self.data_dir, "--state-dir", self.state_dir],
            capture_output=True, text=True, check=False,
        )
        self.assertEqual(r.returncode, 0, r.stderr)
        self.assertIn("UNINSTALL_OK", r.stdout)
        self.assertTrue(os.path.exists(ilink.SESSION_FILE))

        # Real execution removes session.json, data dir, and state dir
        r2 = subprocess.run(
            ["bash", script, "--yes", "--skip-cron",
             "--data-dir", self.data_dir, "--state-dir", self.state_dir],
            capture_output=True, text=True, check=False,
        )
        self.assertEqual(r2.returncode, 0, r2.stderr)
        self.assertIn("UNINSTALL_OK", r2.stdout)
        self.assertFalse(os.path.exists(self.data_dir))
        self.assertFalse(os.path.exists(self.state_dir))


if __name__ == "__main__":
    unittest.main()
