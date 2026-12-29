# Security Policy (msg-relay / slim-forwarder)

## Credentials & Sensitive Files

The data directory (`ILINK_DATA_DIR`, mode `0700`) and hook state directory
(`ILINK_HOOK_STATE_DIR`, mode `0700`) contain sensitive credentials and runtime
state (created with mode `0600`). Never commit or share them:

- `session.json` — WeChat iLink bot login token.
- `owner.json` — local owner allowlist (modified only locally, never via WeChat).
- `contacts.json` — cached owner `context_token` and `typing_ticket` values.
- `qrcode.*` — QR login images.
- `ilink-pending.json` / `ilink-processing.json` — queued owner text messages
  awaiting forwarding.
- `send_ledger.json` / `send_audit.jsonl` / `relay.log` — idempotency ledger and
  body-free audit/event logs (rotated and auto-pruned within <= 7 days).
- `relay.conf` — local configuration overrides.

## Security Defaults

- Strangers are rejected by default (not queued, no media download, no reply).
- Outbound `send` / `proactive` enforce the local owner allowlist (fail-closed).
- `api()` and login redirects refuse HTTP redirects (`_NoRedirectHandler`) so
  `bot_token` cannot leak to another host.
- Self-update, version checking, release reminders, memory merging, systemd
  services, keeper, and maintenance dispatchers are removed/disabled and cannot
  be re-enabled by WeChat messages.
- Media download is disabled by default; when explicitly enabled in local
  config, retention is capped at <= 24 hours. Note that Tencent's iLink media
  CDN protocol uses AES-128-ECB without an authenticated MAC (protocol
  requirement); do not rely on it for integrity-sensitive files.
- Network calls go strictly to official WeChat iLink endpoints only.
