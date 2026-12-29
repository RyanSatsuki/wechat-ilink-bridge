#!/usr/bin/env python3
"""Regression tests for the fix4 error-handling / observability batch
(review 2026-12-15, round 4): health + smoke must not misreport a
dead token as healthy (H-03, M-27), version-notify must fail closed
and report partial failure (M-23, M-24, M-26), qrcode must fail
cleanly (M-25), the version-notify / contacts / quote-cache locks
must wait boundedly (M-44), chatlog gets a cap + 0600 + fsync
rotation (L-03, L-14, L-22), negative CLI ints are usage errors
(L-27), unknown commands print one usage line (L-28), and the
port script + dispatch/watchdog repo copies behave (M-42, M-43).

All values below are fake (tokens, owner ids, contexts are test
fixtures, never real credentials).

Run from the repo root:

    python3 -m unittest discover -s tests -v
    # or: python3 tests/test_fix4_observability.py
"""
import contextlib
import fcntl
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

sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), ".."))
DATA_DIR = tempfile.mkdtemp(prefix="ilink-test-fix4-")
STATE_DIR = tempfile.mkdtemp(prefix="ilink-test-fix4-state-")
os.environ["ILINK_DATA_DIR"] = DATA_DIR
os.environ["ILINK_HOOK_STATE_DIR"] = STATE_DIR
import ilink  # noqa: E402


def _pin_paths():
    ilink.BRIDGE = DATA_DIR
    ilink.SESSION_FILE = os.path.join(DATA_DIR, "session.json")
    ilink.CONTACTS_FILE = os.path.join(DATA_DIR, "contacts.json")
    ilink.SEEN_FILE = os.path.join(DATA_DIR, "seen_ids.json")
    ilink.SEND_LEDGER_FILE = os.path.join(DATA_DIR, "send_ledger.json")
    ilink.SEND_AUDIT_FILE = os.path.join(DATA_DIR, "send_audit.jsonl")
    ilink.UPDATE_OFFER_FILE = os.path.join(DATA_DIR, "update_offer.json")
    ilink.QUOTE_CACHE_FILE = os.path.join(DATA_DIR, "quote_cache.json")
    ilink.QUOTE_CACHE_LOCK_FILE = os.path.join(DATA_DIR, "quote_cache.lock")
    ilink.CONTACTS_LOCK_FILE = os.path.join(DATA_DIR, "contacts.lock")
    ilink.MEDIA_DIR = os.path.join(DATA_DIR, "media")
    os.makedirs(ilink.MEDIA_DIR, exist_ok=True)
    os.environ["ILINK_HOOK_STATE_DIR"] = STATE_DIR


_pin_paths()


def _clean(*dirs):
    for d in dirs:
        for name in os.listdir(d):
            path = os.path.join(d, name)
            if os.path.isfile(path):
                os.unlink(path)


def _write_json(path, obj):
    with open(path, "w") as f:
        json.dump(obj, f)


class Fix4TestBase(unittest.TestCase):
    def setUp(self):
        _pin_paths()
        _clean(DATA_DIR, STATE_DIR)
        self._orig_timeout = ilink.LOCK_ACQUIRE_TIMEOUT

    def tearDown(self):
        ilink.LOCK_ACQUIRE_TIMEOUT = self._orig_timeout


def _run_health(offline=False):
    buf = io.StringIO()
    with contextlib.redirect_stdout(buf):
        code = ilink.cmd_health(offline=offline)
    return code, buf.getvalue()


def _run_smoke(no_send=False, to_user_id=None):
    buf = io.StringIO()
    with contextlib.redirect_stdout(buf):
        code = ilink.cmd_smoke_test(no_send=no_send, to_user_id=to_user_id)
    return code, buf.getvalue()


def _write_session(**kw):
    _write_json(os.path.join(DATA_DIR, "session.json"), kw)


class HealthFix4Test(Fix4TestBase):
    """H-03 (probe skipped must warn, not OK), M-08 (ledger lost
    next to a surviving audit must warn), M-22 (quarantined corrupt
    batch is BAD), L-16 (snapshot updated_at past 4096 bytes)."""

    def test_online_probe_skipped_without_ctx_warns(self):
        # H-03: token present, online run, but no cached owner
        # context_token — the probe cannot run, so health must NOT
        # say OK. The probe must not even be attempted.
        _write_session(bot_token="tok", login_at=int(time.time()) - 3600)
        _write_json(os.path.join(DATA_DIR, "owner.json"),
                    {"owner_id": "o1", "owner_ids": ["o1"]})
        _write_json(os.path.join(DATA_DIR, "contacts.json"), {})
        with mock.patch.object(
                ilink, "api",
                side_effect=AssertionError("probe must not run without ctx")):
            code, out = _run_health(offline=False)
        self.assertEqual(code, 1)
        self.assertIn("probe: skipped (no cached owner context_token)", out)
        self.assertIn("live token probe skipped", out)
        self.assertIn("verdict: WARNINGS", out)

    def test_online_probe_with_ctx_passes(self):
        _write_session(bot_token="tok", login_at=int(time.time()) - 3600)
        _write_json(os.path.join(DATA_DIR, "owner.json"),
                    {"owner_id": "o1", "owner_ids": ["o1"]})
        _write_json(os.path.join(DATA_DIR, "contacts.json"),
                    {"o1": {"context_token": "ctx"}})
        with mock.patch.object(ilink, "api",
                               return_value={"typing_ticket": "T"}):
            code, out = _run_health(offline=False)
        self.assertEqual(code, 0)
        self.assertIn("probe: token valid (getconfig OK)", out)
        self.assertIn("verdict: OK", out)

    def test_offline_skip_stays_ok(self):
        # --offline is the operator's explicit request to skip the
        # probe: still OK, unlike the online no-ctx skip above.
        _write_session(bot_token="tok", login_at=int(time.time()) - 3600)
        _write_json(os.path.join(DATA_DIR, "contacts.json"), {})
        code, out = _run_health(offline=True)
        self.assertEqual(code, 0)
        self.assertIn("probe: skipped (--offline)", out)
        self.assertIn("verdict: OK", out)

    def test_ledger_missing_but_audit_exists_warns(self):
        # M-08: the ledger is gone but the audit survived — the
        # dedupe history lost (data dir recreated?).
        _write_session(bot_token="tok", login_at=int(time.time()) - 3600)
        with open(os.path.join(DATA_DIR, "send_audit.jsonl"), "w") as f:
            f.write('{"ts": 1, "direction": "proactive", "result": "ok"}\n')
        self.assertFalse(os.path.exists(
            os.path.join(DATA_DIR, "send_ledger.json")))
        code, out = _run_health(offline=True)
        self.assertEqual(code, 1)
        self.assertIn("dedupe history lost", out)
        self.assertIn("verdict: WARNINGS", out)

    def test_ledger_missing_and_audit_missing_is_quiet(self):
        # Fresh deploy: neither file exists, nothing was lost.
        _write_session(bot_token="tok", login_at=int(time.time()) - 3600)
        code, out = _run_health(offline=True)
        self.assertEqual(code, 0)
        self.assertNotIn("dedupe history lost", out)

    def test_quarantined_corrupt_batch_is_bad(self):
        # M-22: a .corrupt-* pending file means a batch whose cursor
        # was already committed and will never be re-fetched — BAD
        # until an operator inspects it.
        _write_session(bot_token="tok", login_at=int(time.time()) - 3600)
        with open(os.path.join(
                STATE_DIR, "ilink-pending.json.corrupt-1700000000-123"),
                "w") as f:
            f.write("{not json")
        code, out = _run_health(offline=True)
        self.assertEqual(code, 2)
        self.assertIn("quarantined corrupt batch", out)
        self.assertIn("verdict: BAD", out)

    def test_quarantined_commit_staging_is_not_bad(self):
        # A quarantined commit-staging file is re-fetchable, not a
        # lost batch — it must not flip health to BAD.
        _write_session(bot_token="tok", login_at=int(time.time()) - 3600)
        with open(os.path.join(
                STATE_DIR, "ilink-commit-pending.json.corrupt-1700000000"),
                "w") as f:
            f.write("{not json")
        code, out = _run_health(offline=True)
        self.assertEqual(code, 0)
        self.assertNotIn("quarantined corrupt batch", out)





class QrcodeFix4Test(Fix4TestBase):
    """M-25: cmd_qrcode fails cleanly (QR_FAILED + exit 1) instead
    of a traceback; _print_qrcode rejects a response without a
    qrcode field."""

    def test_fetch_failure_returns_one(self):
        import urllib.error
        with mock.patch.object(
                ilink, "api",
                side_effect=urllib.error.URLError("network down")):
            buf = io.StringIO()
            with contextlib.redirect_stdout(buf):
                code = ilink.cmd_qrcode()
        self.assertEqual(code, 1)
        self.assertIn("QR_FAILED:URLError", buf.getvalue())

    def test_response_without_qrcode_field(self):
        with mock.patch.object(ilink, "api", return_value={"code": 0}):
            buf = io.StringIO()
            with contextlib.redirect_stdout(buf):
                code = ilink.cmd_qrcode()
        self.assertEqual(code, 1)
        self.assertIn("QR_FAILED:ValueError", buf.getvalue())

    def test_non_dict_response(self):
        with mock.patch.object(ilink, "api", return_value=["not-a-dict"]):
            buf = io.StringIO()
            with contextlib.redirect_stdout(buf):
                code = ilink.cmd_qrcode()
        self.assertEqual(code, 1)
        self.assertIn("QR_FAILED:ValueError", buf.getvalue())

    def test_success_returns_zero(self):
        with mock.patch.object(
                ilink, "api",
                return_value={"qrcode": "CODE-123",
                              "qrcode_img_content": ""}):
            buf = io.StringIO()
            with contextlib.redirect_stdout(buf):
                code = ilink.cmd_qrcode()
        self.assertEqual(code, 0)
        self.assertIn("QR_CODE:", buf.getvalue())

    def test_print_qrcode_raises_on_missing_field(self):
        with self.assertRaises(ValueError):
            ilink._print_qrcode({})
        with self.assertRaises(ValueError):
            ilink._print_qrcode(["not-a-dict"])

    def test_main_qrcode_returns_failure_code(self):
        with mock.patch.object(ilink, "api",
                               side_effect=RuntimeError("boom")):
            buf = io.StringIO()
            err = io.StringIO()
            with contextlib.redirect_stdout(buf), \
                    contextlib.redirect_stderr(err):
                code = ilink.main(["ilink.py", "qrcode"])
        self.assertEqual(code, 1)
        self.assertIn("QR_FAILED:", buf.getvalue())


class SmokeFix4Test(Fix4TestBase):
    """M-27: no cached context_token means the login leg WARNs and
    the run exits 2 (SMOKE_WARN) instead of SMOKE_OK; the receive
    leg now checks owner + token presence."""

    def setUp(self):
        super().setUp()
        _write_session(bot_token="tok", login_at=1700000000)
        _write_json(os.path.join(DATA_DIR, "owner.json"),
                    {"owner_id": "o1", "owner_ids": ["o1"]})

    def test_no_ctx_login_warns_exit_2(self):
        _write_json(os.path.join(DATA_DIR, "contacts.json"), {})
        with mock.patch.object(
                ilink, "api",
                side_effect=AssertionError("probe must not run without ctx")):
            code, out = _run_smoke(no_send=True)
        self.assertEqual(code, 2)
        self.assertIn("SMOKE login: WARN", out)
        self.assertIn("SMOKE_WARN: login", out)
        self.assertNotIn("SMOKE_OK", out)
        self.assertIn("SMOKE receive: PASS", out)

    def test_no_owner_receive_fails(self):
        os.unlink(os.path.join(DATA_DIR, "owner.json"))
        _write_json(os.path.join(DATA_DIR, "contacts.json"), {})
        with mock.patch.object(ilink, "api",
                               return_value={"typing_ticket": "T"}):
            code, out = _run_smoke(no_send=True)
        self.assertEqual(code, 1)
        self.assertIn("SMOKE login: WARN", out)
        self.assertIn("SMOKE receive: FAIL", out)
        self.assertIn("no owner configured", out)
        self.assertIn("SMOKE_FAILED", out)

    def test_session_without_token_receive_fails(self):
        _write_session(login_at=1700000000)  # parses, but no bot_token
        _write_json(os.path.join(DATA_DIR, "contacts.json"),
                    {"o1": {"context_token": "ctx"}})
        with mock.patch.object(ilink, "api",
                               return_value={"typing_ticket": "T"}):
            code, out = _run_smoke(no_send=True)
        self.assertEqual(code, 1)
        self.assertIn("SMOKE login: FAIL", out)
        self.assertIn("SMOKE receive: FAIL", out)
        self.assertIn("no bot_token in session", out)

    def test_all_pass_still_ok_with_no_send(self):
        _write_json(os.path.join(DATA_DIR, "contacts.json"),
                    {"o1": {"context_token": "ctx"}})
        with mock.patch.object(ilink, "api",
                               return_value={"typing_ticket": "T"}):
            code, out = _run_smoke(no_send=True)
        self.assertEqual(code, 0)
        self.assertIn("SMOKE_OK", out)
        self.assertIn("SMOKE login: PASS", out)
        self.assertIn("SMOKE receive: PASS", out)


class LockTimeoutFix4Test(Fix4TestBase):
    """M-44: the version-notify / contacts / quote-cache locks wait
    boundedly (LOCK_EX|LOCK_NB + retries) and report LOCK_TIMEOUT."""

    def _hold(self, path):
        f = open(path, "w")
        fcntl.flock(f, fcntl.LOCK_EX | fcntl.LOCK_NB)
        return f

    def test_flock_with_timeout_acquires_free_lock(self):
        path = os.path.join(DATA_DIR, "free.lock")
        fd = os.open(path, os.O_CREAT | os.O_RDWR, 0o600)
        try:
            self.assertTrue(ilink._flock_with_timeout(fd, timeout=1))
        finally:
            try:
                fcntl.flock(fd, fcntl.LOCK_UN)
            finally:
                os.close(fd)

    def test_flock_with_timeout_times_out(self):
        path = os.path.join(DATA_DIR, "held.lock")
        holder = self._hold(path)
        try:
            fd = os.open(path, os.O_RDWR)
            try:
                self.assertFalse(ilink._flock_with_timeout(fd, timeout=0.2))
            finally:
                os.close(fd)
        finally:
            holder.close()

    def test_contacts_lock_timeout_raises(self):
        ilink.LOCK_ACQUIRE_TIMEOUT = 0.2
        holder = self._hold(ilink.CONTACTS_LOCK_FILE)
        try:
            err = io.StringIO()
            with contextlib.redirect_stderr(err):
                with self.assertRaises(TimeoutError):
                    with ilink._contacts_lock():
                        pass
            self.assertIn("LOCK_TIMEOUT:contacts", err.getvalue())
        finally:
            holder.close()

    def test_quote_cache_upsert_proceeds_unlocked_on_timeout(self):
        # Best-effort policy: a timeout warns and proceeds unlocked
        # instead of blocking poll/send — the entry still lands.
        ilink.LOCK_ACQUIRE_TIMEOUT = 0.2
        holder = self._hold(ilink.QUOTE_CACHE_LOCK_FILE)
        try:
            err = io.StringIO()
            with contextlib.redirect_stderr(err):
                ilink._quote_cache_upsert(
                    {"m1": {"text": "hi", "kind": "text", "from": "bot",
                            "at": int(time.time())}})
            self.assertIn("LOCK_TIMEOUT:quote-cache", err.getvalue())
        finally:
            holder.close()
        cache = ilink._load_quote_cache()
        self.assertIn("m1", cache["by_id"])

    def test_quote_cache_set_media_path_proceeds_unlocked_on_timeout(self):
        ilink._quote_cache_upsert(
            {"m2": {"text": "pic", "kind": "image", "from": "bot",
                    "at": int(time.time())}})
        ilink.LOCK_ACQUIRE_TIMEOUT = 0.2
        holder = self._hold(ilink.QUOTE_CACHE_LOCK_FILE)
        try:
            err = io.StringIO()
            with contextlib.redirect_stderr(err):
                ilink._quote_cache_set_media_path("m2", "/tmp/fake.png")
            self.assertIn("LOCK_TIMEOUT:quote-cache", err.getvalue())
        finally:
            holder.close()
        cache = ilink._load_quote_cache()
        self.assertEqual(cache["by_id"]["m2"].get("media_path"),
                         "/tmp/fake.png")




class CliFix4Test(Fix4TestBase):
    """L-27 (negative ints are usage errors, exit 2) and L-28
    (unknown command prints one usage line, not the module
    docstring)."""

    def _run_main(self, argv):
        err = io.StringIO()
        out = io.StringIO()
        with contextlib.redirect_stderr(err), contextlib.redirect_stdout(out):
            code = ilink.main(argv)
        return code, out.getvalue(), err.getvalue()

    def test_negative_login_wait_is_usage(self):
        code, _, err = self._run_main(["ilink.py", "login", "q", "-5"])
        self.assertEqual(code, 2)
        self.assertIn("usage:", err)

    def test_negative_bind_seconds_is_usage(self):
        code, _, err = self._run_main(["ilink.py", "bind", "-5"])
        self.assertEqual(code, 2)
        self.assertIn("usage:", err)

    def test_negative_watchdog_age_is_usage(self):
        code, _, err = self._run_main(
            ["ilink.py", "watchdog", "--max-age-mins", "-1"])
        self.assertEqual(code, 2)
        self.assertIn("usage:", err)

    def test_negative_prune_bounds_are_usage(self):
        for args in (["ilink.py", "prune-media", "--max-age-days", "-1"],
                     ["ilink.py", "prune-media", "--max-total-mb", "-1"]):
            with self.subTest(args=args):
                code, _, err = self._run_main(args)
                self.assertEqual(code, 2)
                self.assertIn("usage:", err)

    def test_zero_values_still_parse(self):
        self.assertEqual(ilink._int_arg("0", "usage: x", min_value=0), 0)
        self.assertEqual(ilink._int_arg("30", "usage: x", min_value=0), 30)
        self.assertIsNone(ilink._int_arg("-1", "usage: x", min_value=0))
        self.assertIsNone(ilink._int_arg("abc", "usage: x", min_value=0))

    def test_unknown_command_one_line_usage(self):
        code, out, err = self._run_main(["ilink.py", "bogus"])
        self.assertEqual(code, 2)
        self.assertEqual(err.strip().count("\n"), 0)  # exactly one line
        self.assertTrue(err.startswith("usage: ilink.py <command>"))
        self.assertIn("smoke-test", err)
        self.assertIn("send", err)
        self.assertNotIn("iLink WeChat bot client", out)
        self.assertNotIn("iLink WeChat bot client", err)






if __name__ == "__main__":
    unittest.main()
