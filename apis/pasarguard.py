#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""Helper functions for interacting with Pasarguard panel API."""

from __future__ import annotations

from collections.abc import Iterable, Mapping
from typing import Any, Dict, List, Optional, Tuple
from urllib.parse import quote, urljoin


import os
from threading import RLock

import requests
from cachetools import TTLCache, cached
from services.panel_tokens import refresh_panel_access_token_for_request
from services.ssrf import SafeSession, validate_panel_url

SESSION = SafeSession()
ALLOWED_SCHEMES = ("vless://", "vmess://", "trojan://", "ss://")

FETCH_CACHE_TTL = int(os.getenv("FETCH_CACHE_TTL", "300"))
_links_cache = TTLCache(maxsize=256, ttl=FETCH_CACHE_TTL)
_links_lock = RLock()


def get_headers(token: str) -> Dict[str, str]:
    """Return authorization header for the given bearer token."""
    if not token:
        return {}
    return {"Authorization": f"Bearer {token}"}


def _request_with_reauth(method: str, panel_url: str, token: str, path: str, **kwargs):
    """Make an API request with automatic re-authentication on 401/403."""
    validate_panel_url(panel_url)
    url = urljoin(panel_url.rstrip('/') + '/', path)
    extra_headers = kwargs.pop("headers", {}) or {}
    response = SESSION.request(method, url, headers={**get_headers(token), **extra_headers}, **kwargs)
    if response.status_code not in (401, 403):
        return response
    new_token = refresh_panel_access_token_for_request(panel_url, token, panel_type="pasarguard")
    if not new_token:
        return response
    return SESSION.request(method, url, headers={**get_headers(new_token), **extra_headers}, **kwargs)


def _build_api_url(panel_url: str, *segments: object) -> str:
    """Return a fully-qualified Pasarguard API URL for *segments*.

    The OpenAPI specification in ``docs/pasarguard.json`` defines endpoints
    relative to the ``/api`` prefix (for example, ``DELETE /api/user/{username}``
    for removing a user).  ``requests`` does not automatically escape path
    segments, so usernames containing characters such as ``+`` or ``@`` would be
    misinterpreted by the panel when interpolated directly into an f-string.

    ``quote`` ensures every path segment is URL-safe before the join, matching
    the documented endpoints exactly.
    """

    cleaned_segments = []
    for seg in segments:
        if seg is None:
            continue
        part = str(seg).strip("/")
        if not part:
            continue
        cleaned_segments.append(quote(part, safe=""))
    cleaned = "/".join(cleaned_segments)
    return urljoin(panel_url.rstrip("/") + "/", cleaned)


def _normalise_proxy_settings(candidate: object) -> Dict[str, Any]:
    """Return a plain dict copy of Pasarguard proxy settings."""

    if not isinstance(candidate, Mapping):
        return {}

    normalised: Dict[str, Any] = {}
    for proto, settings in candidate.items():
        if isinstance(settings, Mapping):
            normalised[str(proto)] = dict(settings)
        else:
            normalised[str(proto)] = settings
    return normalised


def _sanitize_proxy_settings_for_write(candidate: object) -> Dict[str, Any]:
    """Return proxy_settings safe for Pasarguard UserCreate/UserModify requests.

    Pasarguard enforces unique WireGuard ``public_key`` and ``peer_ips`` per
    user and generates fresh WireGuard credentials automatically when
    ``wireguard`` is omitted.
    """

    normalised = _normalise_proxy_settings(candidate)
    sanitized: Dict[str, Any] = {}
    for proto, settings in normalised.items():
        if proto.strip().lower() == "wireguard":
            continue
        if isinstance(settings, Mapping) and any(
            k in settings for k in ("public_key", "private_key", "peer_ips")
        ):
            continue
        sanitized[proto] = settings
    return sanitized


def _prepare_user_payload(payload: Mapping[str, Any]) -> Dict[str, Any]:
    """Translate the bot payload to Pasarguard's UserCreate/UserModify schema."""

    if not isinstance(payload, Mapping):
        return {}

    body: Dict[str, Any] = {}
    for key, value in payload.items():
        if value is None:
            continue
        if key in ("proxies", "proxy_settings"):
            sanitized = _sanitize_proxy_settings_for_write(value)
            if sanitized:
                body["proxy_settings"] = sanitized
        elif key == "inbounds":
            # Pasarguard does not expose inbounds on the user schema; they map to
            # node-side configuration.  Ignore them for API requests.
            continue
        else:
            body[key] = value
    return body


def _normalise_user_object(obj: Dict[str, Any]) -> Dict[str, Any]:
    """Normalise Pasarguard user payloads for the bot."""

    status = (obj.get("status") or "").lower()
    obj["enabled"] = status in {"active", "limited"}
    proxies = obj.get("proxy_settings")
    if proxies:
        obj.setdefault("proxies", _normalise_proxy_settings(proxies))
    obj.setdefault("inbounds", {})
    groups = obj.get("group_ids")
    if groups is None:
        obj["group_ids"] = []
    elif isinstance(groups, Iterable) and not isinstance(groups, (str, bytes, bytearray)):
        obj["group_ids"] = list(groups)
    else:
        obj["group_ids"] = [groups]
    return obj


def fetch_user_services(
    panel_url: str, token: str, username: str
) -> Tuple[Optional[List[int]], Optional[str]]:
    """Pasarguard does not expose service IDs; return an empty list."""
    return [], None


def _drop_conflicting_proxy_protocol(body: Dict[str, Any], error_text: str) -> bool:
    """Remove a conflicting protocol (or proxy_settings) after a 400 uniqueness error."""

    proxy_settings = body.get("proxy_settings")
    if not isinstance(proxy_settings, dict) or not proxy_settings:
        return False
    lower_err = (error_text or "").lower()
    if "already assigned" not in lower_err:
        return False
    for proto in list(proxy_settings.keys()):
        if proto.lower() in lower_err:
            proxy_settings.pop(proto, None)
            if not proxy_settings:
                body.pop("proxy_settings", None)
            return True
    body.pop("proxy_settings", None)
    return True


def create_user(panel_url: str, token: str, payload: Dict) -> Tuple[Optional[Dict], Optional[str]]:
    """Create a user on the remote panel."""
    try:
        body = _prepare_user_payload(payload)
        r = _request_with_reauth(
            "POST", panel_url, token, "api/user",
            json=body,
            headers={"Content-Type": "application/json"},
            timeout=20,
        )
        if r.status_code == 400 and _drop_conflicting_proxy_protocol(body, r.text):
            r = _request_with_reauth(
                "POST", panel_url, token, "api/user",
                json=body,
                headers={"Content-Type": "application/json"},
                timeout=20,
            )
        if r.status_code in (200, 201):
            data = r.json()
            if isinstance(data, dict):
                return _normalise_user_object(data), None
            return data, None
        return None, f"{r.status_code} {r.text[:300]}"
    except Exception as e:  # pragma: no cover - network errors
        return None, str(e)[:200]


def get_user(panel_url: str, token: str, username: str) -> Tuple[Optional[Dict], Optional[str]]:
    """Fetch user details from the panel.

    Uses the filtered ``/api/users`` endpoint so only the matching user is
    returned, rather than fetching the entire user list.
    """
    try:
        r = _request_with_reauth(
            "GET", panel_url, token, "api/users",
            params={"username": username, "limit": 1, "load_sub": "true"},
            timeout=15,
        )
        if r.status_code != 200:
            return None, f"{r.status_code} {r.text[:200]}"
        data = r.json()

        # Handle response formats: {"users": [...]}, [...], or direct object
        users = None
        if isinstance(data, dict):
            users = data.get("users")
            if users is None and data.get("username"):
                users = [data]
        elif isinstance(data, list):
            users = data

        if not users:
            return None, "Pasarguard user not found"
        if len(users) > 1:
            return None, "Pasarguard username lookup returned multiple users"

        obj = users[0]
        if not isinstance(obj, dict):
            return None, "Pasarguard user not found"

        _normalise_user_object(obj)
        sub_url = obj.get("subscription_url") or ""
        if sub_url:
            obj["key"] = sub_url
        return obj, None
    except Exception as e:  # pragma: no cover - network errors
        return None, str(e)[:200]


@cached(cache=_links_cache, lock=_links_lock)
def fetch_links_from_panel(panel_url: str, _username: str, key: str) -> List[str]:
    """Return subscription links for a Pasarguard user.

    ``key`` is the ``subscription_url`` returned by the admin API
    (e.g. ``/link/<token>``).  The individual-links endpoint is at
    ``/link/<token>/links`` served by the configured panel URL.
    """

    key = (key or "").strip()
    if not key:
        return []

    try:
        # Build full URL from configured panel URL + subscription path
        if key.lower().startswith(("http://", "https://")):
            base_sub_url = key.rstrip("/")
        else:
            base_sub_url = urljoin(
                panel_url.rstrip("/") + "/", key.lstrip("/")
            ).rstrip("/")

        # Try /links endpoint first for individual config links
        links_url = base_sub_url + "/links"
        try:
            resp = SESSION.get(
                links_url,
                headers={"accept": "text/plain,application/json"},
                timeout=20,
            )
            if resp.status_code == 200:
                links = _parse_plain_links(resp)
                if links:
                    return links
        except Exception:
            pass

        # Fallback: try the base subscription URL for raw config
        try:
            resp = SESSION.get(
                base_sub_url,
                headers={"accept": "text/plain,application/json"},
                timeout=20,
            )
            if resp.status_code == 200:
                links = _parse_plain_links(resp)
                if links:
                    return links
        except Exception:
            pass

        return []
    except Exception:  # pragma: no cover - network errors
        return []


def _parse_plain_links(resp: requests.Response) -> List[str]:
    """Extract subscription links from a plain-text or JSON response.

    Pasarguard returns raw/plain configuration — no base64 decoding is
    applied.
    """

    content_type = resp.headers.get("content-type", "")
    if content_type.startswith("application/json"):
        try:
            data = resp.json()
            if isinstance(data, list):
                lines = [str(x).strip() for x in data if str(x).strip()]
                if lines:
                    return lines
            if isinstance(data, dict) and "links" in data:
                lines = [str(x).strip() for x in data["links"] if str(x).strip()]
                if lines:
                    return lines
        except Exception:
            pass
    text = resp.text or ""
    return [
        ln.strip()
        for ln in text.splitlines()
        if ln.strip() and ln.strip().lower().startswith(ALLOWED_SCHEMES)
    ]


def disable_remote_user(panel_url: str, token: str, username: str) -> Tuple[bool, Optional[str]]:
    """Disable a user on the panel."""
    try:
        escaped = quote(str(username), safe="")
        r = _request_with_reauth(
            "PUT", panel_url, token, f"api/user/{escaped}",
            json={"status": "disabled"},
            headers={"Content-Type": "application/json"},
            timeout=20,
        )
        if r.status_code == 200:
            return True, None
        return False, f"{r.status_code} {r.text[:200]}"
    except Exception as e:  # pragma: no cover - network errors
        return False, str(e)[:200]


def enable_remote_user(panel_url: str, token: str, username: str) -> Tuple[bool, Optional[str]]:
    """Enable a user on the panel."""
    try:
        escaped = quote(str(username), safe="")
        r = _request_with_reauth(
            "PUT", panel_url, token, f"api/user/{escaped}",
            json={"status": "active"},
            headers={"Content-Type": "application/json"},
            timeout=20,
        )
        if r.status_code == 200:
            return True, None
        return False, f"{r.status_code} {r.text[:200]}"
    except Exception as e:  # pragma: no cover - network errors
        return False, str(e)[:200]


def remove_remote_user(panel_url: str, token: str, username: str) -> Tuple[bool, Optional[str]]:
    """Delete a user on the panel."""
    try:
        escaped = quote(str(username), safe="")
        r = _request_with_reauth(
            "DELETE", panel_url, token, f"api/user/{escaped}",
            headers={"Accept": "application/json"},
            timeout=20,
        )
        if r.status_code in (200, 204, 404):
            return True, None
        return False, f"{r.status_code} {r.text[:200]}"
    except Exception as e:  # pragma: no cover - network errors
        return False, str(e)[:200]


def reset_remote_user_usage(panel_url: str, token: str, username: str) -> Tuple[bool, Optional[str]]:
    """Reset traffic statistics for *username* on the panel."""
    try:
        escaped = quote(str(username), safe="")
        r = _request_with_reauth(
            "POST", panel_url, token, f"api/user/{escaped}/reset",
            timeout=20,
        )
        if r.status_code == 200:
            return True, None
        return False, f"{r.status_code} {r.text[:200]}"
    except Exception as e:  # pragma: no cover - network errors
        return False, str(e)[:200]


def update_remote_user(
    panel_url: str,
    token: str,
    username: str,
    data_limit: Optional[int] = None,
    expire: Optional[int] = None,
) -> Tuple[bool, Optional[str]]:
    """Update quota or expiry for *username* on the panel."""
    payload: Dict[str, object] = {}
    if data_limit is not None:
        payload["data_limit"] = int(data_limit)
        payload["data_limit_reset_strategy"] = "no_reset"
    if expire is not None:
        payload["expire"] = int(expire)
    if not payload:
        return True, None
    try:
        body = _prepare_user_payload(payload)
        escaped = quote(str(username), safe="")
        r = _request_with_reauth(
            "PUT", panel_url, token, f"api/user/{escaped}",
            json=body,
            headers={"Content-Type": "application/json"},
            timeout=20,
        )
        if r.status_code == 200:
            return True, None
        return False, f"{r.status_code} {r.text[:200]}"
    except Exception as e:  # pragma: no cover - network errors
        return False, str(e)[:200]


def fetch_subscription_links(sub_url: str) -> List[str]:
    """Return links from a subscription URL.

    Pasarguard serves raw/plain configuration, so the response text is
    returned directly without base64 decoding.
    """
    try:
        r = SESSION.get(
            sub_url,
            headers={"accept": "text/plain,application/json"},
            timeout=20,
        )
        if r.status_code != 200:
            return []
        return _parse_plain_links(r)
    except Exception:  # pragma: no cover - network errors
        return []


def get_admin_token(panel_url: str, username: str, password: str) -> Tuple[Optional[str], Optional[str]]:
    """Authenticate against the panel and return an access token."""
    token_url = urljoin(panel_url.rstrip("/") + "/", "api/admin/token")
    try:
        resp = SESSION.post(
            token_url,
            data={"username": username, "password": password, "grant_type": "password"},
            timeout=15,
        )
        if resp.status_code != 200:
            return None, f"{resp.status_code} {resp.text[:200]}"
        tok = (resp.json() or {}).get("access_token")
        if not tok:
            return None, "no access_token"
        return tok, None
    except Exception as e:  # pragma: no cover - network errors
        return None, str(e)[:200]


__all__ = [
    "fetch_user_services",
    "create_user",
    "get_user",
    "fetch_links_from_panel",
    "disable_remote_user",
    "enable_remote_user",
    "remove_remote_user",
    "reset_remote_user_usage",
    "update_remote_user",
    "fetch_subscription_links",
    "get_admin_token",
]
