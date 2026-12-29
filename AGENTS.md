# Operator Notes (slim-forwarder / msg-relay)

This branch (`slim-forwarder`) is a minimal, secure-by-default, pure-forwarding
WeChat iLink relay. Do NOT run automated deployment flows, do NOT install
systemd units or cron dispatchers, and do NOT enable self-update or memory
merging.

See [README.md](README.md), [relay.conf.example](relay.conf.example),
[examples/hook/README.md](examples/hook/README.md), and
[scripts/uninstall.sh](scripts/uninstall.sh) for manual isolated deployment,
configuration defaults, hook operation, and rollback steps.

## Forwarding Contract

- Inbound: `ilink.py poll` + `ilink.py commit` via `examples/hook/ilink-watch.sh`.
  - Non-allowlisted senders are rejected (not queued, no media download, no reply).
  - Default `text_only = true`, `media.download_enabled = false`: non-text items
    (image, file, voice, video) are ignored and logged by type only.
- Outbound: `ilink.py send <to> <ctx> - --key <message_id>` and
  `ilink.py proactive <to> - --key <id>` send caller-provided text verbatim to
  allowlisted recipients only.
- Never parse WeChat message content as administrative commands (no in-chat
  subscribe, update, or allowlist modification).
- Never log message bodies; health alerts report status categories only.
