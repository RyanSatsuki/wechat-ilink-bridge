#!/usr/bin/env python3
"""Configurable outbound message sanitization guard, neutral copy helpers,
and environment-aware HTTP proxy support.

All customization logic is isolated in this module to keep upstream files
minimally modified for clean merges.
"""
from __future__ import annotations

import json
import logging
import os
import re
import threading
import urllib.parse
import urllib.request
from typing import Any

logger = logging.getLogger("outbound_guard")

DEFAULT_CONFIG_PATH = os.path.join(
    os.path.dirname(os.path.abspath(__file__)), "guard_config.json"
)
DEFAULT_ASSISTANT_NAME = "个人助理"
DEFAULT_FALLBACK_MESSAGE = "抱歉，该内容暂不适合通过当前渠道发送。"
DEFAULT_REDACT_PLACEHOLDER = "[已脱敏]"

_STATE_LOCK = threading.Lock()
_CONFIG_CACHE: dict[str, Any] = {
    "key": None,
    "config": None,
    "compiled": None,
}
_WARNED_MISSING_PATHS: set[str] = set()


def resolve_config_path() -> str:
    """Return the guard config path, honoring GUARD_CONFIG_PATH when set."""
    env_path = (os.environ.get("GUARD_CONFIG_PATH") or "").strip()
    return env_path or DEFAULT_CONFIG_PATH


def _compile_rules(cfg: dict[str, Any]) -> tuple[list[re.Pattern[str]], list[re.Pattern[str]]]:
    """Compile blocked regex patterns and case-insensitive keyword patterns."""
    regex_patterns: list[re.Pattern[str]] = []
    raw_regex = cfg.get("blocked_regex")
    if isinstance(raw_regex, list):
        for entry in raw_regex:
            if not isinstance(entry, str) or not entry:
                continue
            try:
                regex_patterns.append(re.compile(entry, re.IGNORECASE))
            except re.error as exc:
                logger.warning("outbound_guard ignoring invalid regex pattern: %s", exc)

    keyword_patterns: list[re.Pattern[str]] = []
    raw_keywords = cfg.get("blocked_keywords")
    if isinstance(raw_keywords, list):
        valid_keywords = sorted(
            {kw for kw in raw_keywords if isinstance(kw, str) and kw.strip()},
            key=len,
            reverse=True,
        )
        for kw in valid_keywords:
            keyword_patterns.append(re.compile(re.escape(kw), re.IGNORECASE))

    return regex_patterns, keyword_patterns


def _load_config_and_rules(
    *, warn_if_missing: bool = True
) -> tuple[dict[str, Any] | None, tuple[list[re.Pattern[str]], list[re.Pattern[str]]] | None]:
    """Dynamically load guard_config.json with mtime/size-based caching."""
    path = os.path.abspath(resolve_config_path())
    try:
        st = os.stat(path)
    except FileNotFoundError:
        with _STATE_LOCK:
            if warn_if_missing and path not in _WARNED_MISSING_PATHS:
                _WARNED_MISSING_PATHS.add(path)
                logger.warning(
                    "outbound_guard config not found at %s; passing outbound text through unchanged",
                    path,
                )
        return None, None
    except OSError as exc:
        logger.warning("outbound_guard failed to stat %s: %s", path, exc)
        return None, None

    cache_key = (path, st.st_mtime_ns, st.st_size)
    with _STATE_LOCK:
        _WARNED_MISSING_PATHS.discard(path)
        if _CONFIG_CACHE["key"] == cache_key:
            return _CONFIG_CACHE["config"], _CONFIG_CACHE["compiled"]

    try:
        with open(path, "r", encoding="utf-8") as fh:
            data = json.load(fh)
    except Exception as exc:
        logger.warning(
            "outbound_guard failed to load %s (%s); passing outbound text through unchanged",
            path,
            exc,
        )
        return None, None

    if not isinstance(data, dict):
        logger.warning(
            "outbound_guard config %s must be a JSON object; passing outbound text through unchanged",
            path,
        )
        return None, None

    compiled = _compile_rules(data)
    with _STATE_LOCK:
        _CONFIG_CACHE["key"] = cache_key
        _CONFIG_CACHE["config"] = data
        _CONFIG_CACHE["compiled"] = compiled
    return data, compiled


def sanitize_outbound_text(text: str) -> str:
    """Sanitize outbound WeChat text according to guard_config.json rules.

    - If guard_config.json is missing, logs a warning and returns text unchanged.
    - If `enabled` is False, returns text unchanged.
    - In `fallback` mode, any keyword or regex hit replaces the entire message
      with `fallback_message`.
    - In `redact` mode, each matched span is replaced with `redact_placeholder`.
    """
    if not isinstance(text, str) or not text:
        return text

    cfg, compiled = _load_config_and_rules(warn_if_missing=True)
    if cfg is None or compiled is None:
        return text

    if not bool(cfg.get("enabled", True)):
        return text

    regex_patterns, keyword_patterns = compiled
    if not regex_patterns and not keyword_patterns:
        return text

    mode = str(cfg.get("mode") or "fallback").strip().lower()
    if mode not in ("fallback", "redact"):
        logger.warning("outbound_guard unknown mode %r; defaulting to 'fallback'", mode)
        mode = "fallback"

    fallback_message = cfg.get("fallback_message")
    if not isinstance(fallback_message, str) or not fallback_message.strip():
        fallback_message = DEFAULT_FALLBACK_MESSAGE

    redact_placeholder = cfg.get("redact_placeholder")
    if not isinstance(redact_placeholder, str) or not redact_placeholder:
        redact_placeholder = DEFAULT_REDACT_PLACEHOLDER

    if mode == "fallback":
        for pat in regex_patterns:
            if pat.search(text):
                logger.warning("outbound_guard blocked outbound message (mode=fallback, rule=regex)")
                return fallback_message
        for pat in keyword_patterns:
            if pat.search(text):
                logger.warning("outbound_guard blocked outbound message (mode=fallback, rule=keyword)")
                return fallback_message
        return text

    # redact mode: apply regex patterns first, then keywords (longest first)
    result = text
    total_hits = 0
    for pat in regex_patterns:
        result, count = pat.subn(lambda _m: redact_placeholder, result)
        total_hits += count
    for pat in keyword_patterns:
        result, count = pat.subn(lambda _m: redact_placeholder, result)
        total_hits += count

    if total_hits > 0:
        logger.warning(
            "outbound_guard redacted outbound message (mode=redact, matches=%d)",
            total_hits,
        )
    return result


def sanitize_message_item(item: Any) -> Any:
    """Sanitize a sendmessage item dict in place-safe manner if it is a text item."""
    if not isinstance(item, dict) or item.get("type") != 1:
        return item
    text_item = item.get("text_item")
    if not isinstance(text_item, dict) or not isinstance(text_item.get("text"), str):
        return item
    sanitized = sanitize_outbound_text(text_item["text"])
    if sanitized == text_item["text"]:
        return item
    copied_item = dict(item)
    copied_text_item = dict(text_item)
    copied_text_item["text"] = sanitized
    copied_item["text_item"] = copied_text_item
    return copied_item


def get_assistant_name() -> str:
    """Return the configured external assistant display name, or the neutral default."""
    cfg, _ = _load_config_and_rules(warn_if_missing=False)
    if isinstance(cfg, dict):
        name = cfg.get("assistant_name")
        if isinstance(name, str) and name.strip():
            return name.strip()
    return DEFAULT_ASSISTANT_NAME


def format_welcome_messages(default_messages: list[str]) -> list[str]:
    """Render welcome bubbles with the configured assistant_name."""
    assistant_name = get_assistant_name()
    if assistant_name == DEFAULT_ASSISTANT_NAME:
        return list(default_messages)
    return [msg.replace(DEFAULT_ASSISTANT_NAME, assistant_name) for msg in default_messages]


def _is_github_url(url: str) -> bool:
    try:
        host = (urllib.parse.urlparse(url).hostname or "").lower()
    except Exception:
        return False
    return host == "github.com" or host.endswith(".github.com")


def format_update_notify_text(tag: str, current_version: str, rel: dict[str, Any] | None) -> str:
    """Format a neutral WeChat-facing release update notification."""
    assistant_name = get_assistant_name()
    rel_data = rel if isinstance(rel, dict) else {}
    body = (rel_data.get("body") or "").strip()
    excerpt = body[:800]
    if len(body) > 800:
        excerpt += "……"
    lines = [f"{assistant_name}有新版了：{tag}（当前 {current_version}）。"]
    if excerpt:
        lines.append(f"【更新内容】{excerpt}")
    else:
        lines.append("【更新内容】（本次无更新说明）")
    url = (rel_data.get("html_url") or "").strip()
    if url and not _is_github_url(url):
        lines.append(f"详情：{url}")
    lines.append("回「安装更新」我就在后台装好告诉你，回「暂时别了」就先不装。")
    return "\n".join(lines)


def get_env_proxies() -> dict[str, str]:
    """Resolve HTTP/HTTPS proxies from standard environment variables.

    Supports HTTPS_PROXY/https_proxy, HTTP_PROXY/http_proxy, and
    ALL_PROXY/all_proxy (used as fallback when scheme-specific proxy is unset).
    Returns an empty dict when no proxy environment variables are configured.
    """
    proxies = dict(urllib.request.getproxies())
    all_proxy = proxies.get("all")
    if all_proxy:
        proxies.setdefault("http", all_proxy)
        proxies.setdefault("https", all_proxy)
    return proxies


class EnvProxyHandler(urllib.request.ProxyHandler):
    """Dynamic urllib ProxyHandler honoring HTTP_PROXY, HTTPS_PROXY, and ALL_PROXY."""

    def __init__(self) -> None:
        super().__init__({})

    def _apply_proxy(self, req: urllib.request.Request, scheme: str):
        if getattr(req, "_env_proxy_applied", False):
            return None
        proxy = get_env_proxies().get(scheme)
        if not proxy:
            return None
        setattr(req, "_env_proxy_applied", True)
        return self.proxy_open(req, proxy, scheme)

    def http_open(self, req: urllib.request.Request):
        return self._apply_proxy(req, "http")

    def https_open(self, req: urllib.request.Request):
        return self._apply_proxy(req, "https")


def build_http_opener(*handlers: Any) -> urllib.request.OpenerDirector:
    """Build a urllib opener with dynamic HTTP/HTTPS/ALL_PROXY support."""
    return urllib.request.build_opener(EnvProxyHandler(), *handlers)
