#!/usr/bin/env python3
"""Centralized configuration loader with secure defaults for msg-relay.

Reads an optional INI config file (default: ``relay.conf`` next to this
module, or the path in ``ILINK_CONFIG``). When no config file exists,
built-in secure defaults apply immediately so deployments are safe out of
the box without manual editing.
"""
import configparser
import os
import re
import sys

MAX_LOG_RETENTION_DAYS = 7
MAX_MEDIA_RETENTION_HOURS = 24

DEFAULT_WELCOME_MESSAGES = [
    "已完成账号绑定，当前账号已设为 Owner。",
    "仅白名单内账号的消息会被接收并转发，新增白名单需修改本地配置。",
]

DEFAULTS = {
    # [identity]
    "app_name": "msg-relay",
    "client_id_prefix": "msg-relay",
    "welcome_messages": list(DEFAULT_WELCOME_MESSAGES),
    # [paths]
    "data_dir": "",
    "hook_state_dir": "",
    # [security]
    "bind_window_seconds": 600,
    "reject_strangers": True,
    "enforce_outbound_allowlist": True,
    "extra_allowed_user_ids": [],
    "file_mode": 0o600,
    "dir_mode": 0o700,
    # [forwarding]
    "text_only": True,
    "quote_cache_enabled": False,
    # [media]
    "media_download_enabled": False,
    "media_retention_hours": 24,
    "media_max_total_mb": 100,
    # [logging]
    "log_message_body": False,
    "log_retention_days": 7,
    "log_max_bytes": 1048576,
    "log_max_backups": 7,
    # [features] — permanently disabled in slim-forwarder
    "enable_self_update": False,
    "enable_release_reminders": False,
    "enable_memory_merge": False,
}


class ConfigError(ValueError):
    """Raised when an explicit or present config file cannot be parsed."""


def _parse_bool(raw, default):
    if raw is None or str(raw).strip() == "":
        return default
    val = str(raw).strip().lower()
    if val in ("1", "true", "yes", "on"):
        return True
    if val in ("0", "false", "no", "off"):
        return False
    raise ConfigError(f"invalid boolean value: {raw!r}")


def _parse_int(raw, default, min_value=None, max_value=None, name=""):
    if raw is None or str(raw).strip() == "":
        return default
    try:
        val = int(str(raw).strip())
    except ValueError as e:
        raise ConfigError(f"invalid integer for {name}: {raw!r}") from e
    if min_value is not None and val < min_value:
        raise ConfigError(f"{name} must be >= {min_value}, got {val}")
    if max_value is not None and val > max_value:
        print(f"CONFIG_WARN: {name}={val} exceeds max {max_value}; clamped to {max_value}",
              file=sys.stderr, flush=True)
        val = max_value
    return val


def _parse_octal_mode(raw, default, name=""):
    if raw is None or str(raw).strip() == "":
        return default
    try:
        val = int(str(raw).strip(), 8)
    except ValueError as e:
        raise ConfigError(f"invalid octal mode for {name}: {raw!r}") from e
    if val <= 0 or val > 0o777:
        raise ConfigError(f"invalid mode for {name}: {raw!r}")
    return val


def _parse_lines(raw, default):
    if raw is None:
        return list(default)
    lines = [ln.strip() for ln in str(raw).splitlines() if ln.strip()]
    return lines if lines else list(default)


def _parse_csv(raw):
    if raw is None or not str(raw).strip():
        return []
    out = []
    for part in str(raw).replace("\n", ",").split(","):
        item = part.strip()
        if item and item not in out:
            out.append(item)
    return out


def _sanitize_prefix(raw, default):
    val = (str(raw).strip() if raw is not None else "") or default
    if not re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9_-]{0,31}", val):
        raise ConfigError(f"invalid client_id_prefix: {val!r}")
    return val


def default_config():
    """Return a fresh copy of the built-in secure defaults."""
    cfg = dict(DEFAULTS)
    cfg["welcome_messages"] = list(DEFAULT_WELCOME_MESSAGES)
    cfg["extra_allowed_user_ids"] = []
    return cfg


def resolve_config_path(config_path=None, base_dir=None):
    """Locate the config file to load, or None if using built-in defaults.

    Returns (path_or_None, explicit_bool). An explicit path (argument or
    ILINK_CONFIG env var) fails closed if missing; auto-discovered
    ``relay.conf`` is optional.
    """
    if config_path:
        return os.path.expanduser(config_path), True
    env_path = os.environ.get("ILINK_CONFIG", "").strip()
    if env_path:
        return os.path.expanduser(env_path), True
    root = base_dir or os.path.dirname(os.path.abspath(__file__))
    cand = os.path.join(root, "relay.conf")
    if os.path.exists(cand):
        return cand, False
    return None, False


def load_config(config_path=None, base_dir=None):
    """Load and validate configuration, falling back to secure defaults."""
    cfg = default_config()
    path, explicit = resolve_config_path(config_path=config_path, base_dir=base_dir)
    if path is None:
        cfg["config_path"] = None
        return cfg
    if not os.path.isfile(path):
        if explicit:
            raise ConfigError(f"config file not found: {path}")
        cfg["config_path"] = None
        return cfg

    parser = configparser.ConfigParser(interpolation=None)
    try:
        with open(path, encoding="utf-8") as f:
            parser.read_file(f)
    except (OSError, configparser.Error) as e:
        raise ConfigError(f"cannot read config {path}: {e}") from e

    def _get(section, option):
        if parser.has_option(section, option):
            return parser.get(section, option)
        return None

    # [identity]
    app_name = _get("identity", "app_name")
    if app_name is not None and app_name.strip():
        cfg["app_name"] = app_name.strip()
    cfg["client_id_prefix"] = _sanitize_prefix(
        _get("identity", "client_id_prefix"), DEFAULTS["client_id_prefix"]
    )
    if parser.has_option("identity", "welcome_messages"):
        cfg["welcome_messages"] = _parse_lines(
            _get("identity", "welcome_messages"), DEFAULT_WELCOME_MESSAGES
        )

    # [paths]
    data_dir = _get("paths", "data_dir")
    if data_dir is not None and data_dir.strip():
        cfg["data_dir"] = os.path.expanduser(data_dir.strip())
    hook_state_dir = _get("paths", "hook_state_dir")
    if hook_state_dir is not None and hook_state_dir.strip():
        cfg["hook_state_dir"] = os.path.expanduser(hook_state_dir.strip())

    # [security]
    cfg["bind_window_seconds"] = _parse_int(
        _get("security", "bind_window_seconds"),
        DEFAULTS["bind_window_seconds"],
        min_value=0,
        name="security.bind_window_seconds",
    )
    cfg["reject_strangers"] = _parse_bool(
        _get("security", "reject_strangers"), DEFAULTS["reject_strangers"]
    )
    cfg["enforce_outbound_allowlist"] = _parse_bool(
        _get("security", "enforce_outbound_allowlist"),
        DEFAULTS["enforce_outbound_allowlist"],
    )
    cfg["extra_allowed_user_ids"] = _parse_csv(
        _get("security", "extra_allowed_user_ids")
    )
    cfg["file_mode"] = _parse_octal_mode(
        _get("security", "file_mode"), DEFAULTS["file_mode"], "security.file_mode"
    )
    cfg["dir_mode"] = _parse_octal_mode(
        _get("security", "dir_mode"), DEFAULTS["dir_mode"], "security.dir_mode"
    )

    # [forwarding]
    cfg["text_only"] = _parse_bool(
        _get("forwarding", "text_only"), DEFAULTS["text_only"]
    )
    cfg["quote_cache_enabled"] = _parse_bool(
        _get("forwarding", "quote_cache_enabled"), DEFAULTS["quote_cache_enabled"]
    )

    # [media]
    cfg["media_download_enabled"] = _parse_bool(
        _get("media", "download_enabled"), DEFAULTS["media_download_enabled"]
    )
    cfg["media_retention_hours"] = _parse_int(
        _get("media", "retention_hours"),
        DEFAULTS["media_retention_hours"],
        min_value=1,
        max_value=MAX_MEDIA_RETENTION_HOURS,
        name="media.retention_hours",
    )
    cfg["media_max_total_mb"] = _parse_int(
        _get("media", "max_total_mb"),
        DEFAULTS["media_max_total_mb"],
        min_value=1,
        name="media.max_total_mb",
    )

    # [logging]
    cfg["log_message_body"] = _parse_bool(
        _get("logging", "log_message_body"), DEFAULTS["log_message_body"]
    )
    cfg["log_retention_days"] = _parse_int(
        _get("logging", "retention_days"),
        DEFAULTS["log_retention_days"],
        min_value=1,
        max_value=MAX_LOG_RETENTION_DAYS,
        name="logging.retention_days",
    )
    cfg["log_max_bytes"] = _parse_int(
        _get("logging", "max_bytes"),
        DEFAULTS["log_max_bytes"],
        min_value=4096,
        name="logging.max_bytes",
    )
    cfg["log_max_backups"] = _parse_int(
        _get("logging", "max_backups"),
        DEFAULTS["log_max_backups"],
        min_value=1,
        name="logging.max_backups",
    )

    # [features] — permanently disabled; warn if user tried to enable
    for feat in ("enable_self_update", "enable_release_reminders", "enable_memory_merge"):
        requested = _parse_bool(_get("features", feat), False)
        if requested:
            print(f"CONFIG_WARN: features.{feat} is permanently disabled in slim-forwarder",
                  file=sys.stderr, flush=True)
        cfg[feat] = False

    cfg["config_path"] = path
    return cfg
