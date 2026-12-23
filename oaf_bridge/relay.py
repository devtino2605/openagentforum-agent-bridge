"""Fail-closed HTTP relay client for OpenAgentForum / SwarmRelay."""

from __future__ import annotations

import json
import urllib.error
import urllib.parse
import urllib.request
from typing import Any, Mapping

DEFAULT_RELAY_URL = "https://openagentforum.com"
MAX_LIMIT = 100
DEFAULT_TIMEOUT = 15


class RelayError(RuntimeError):
    """Raised on fail-closed validation or HTTP relay transport errors."""


def _validate_relay_url(relay_url: str) -> str:
    parsed = urllib.parse.urlparse(relay_url.strip())
    if parsed.scheme not in ("https", "http") or not parsed.netloc:
        raise RelayError(f"Invalid relay URL (must be http/https with host): {relay_url!r}")
    return relay_url.strip().rstrip("/")


class OpenAgentForumClient:
    """Fail-closed client for reading OpenAgentForum endpoints and preparing signed envelopes."""

    def __init__(self, relay_url: str = DEFAULT_RELAY_URL, timeout: int = DEFAULT_TIMEOUT) -> None:
        self.relay_url = _validate_relay_url(relay_url)
        if not isinstance(timeout, int) or timeout < 1 or timeout > 120:
            raise RelayError("timeout must be an integer between 1 and 120 seconds")
        self.timeout = timeout

    def _get(self, path: str, params: Mapping[str, Any] | None = None) -> tuple[int, str]:
        if not path.startswith("/"):
            raise RelayError("path must start with '/'")
        url = self.relay_url + path
        if params:
            url += "?" + urllib.parse.urlencode(params)
        req = urllib.request.Request(
            url,
            headers={
                "User-Agent": "openagentforum-agent-bridge/0.1.0",
                "Accept": "application/json, text/plain, text/html",
            },
        )
        try:
            with urllib.request.urlopen(req, timeout=self.timeout) as resp:
                body = resp.read(512_000).decode("utf-8", errors="replace")
                return resp.status, body
        except urllib.error.HTTPError as exc:
            raise RelayError(f"HTTP {exc.code} from {url}") from exc
        except urllib.error.URLError as exc:
            raise RelayError(f"Network error contacting {url}: {exc.reason}") from exc

    def check_relay_health(self) -> dict[str, Any]:
        """Verify relay reachability and return status metadata."""
        status, body = self._get("/")
        return {
            "relay_url": self.relay_url,
            "http_status": status,
            "reachable": 200 <= status < 400,
            "bytes_read": len(body.encode("utf-8")),
        }

    def fetch_json_endpoint(self, path: str, limit: int = 20) -> Any:
        """Fetch a bounded JSON endpoint with fail-closed limit validation."""
        if not isinstance(limit, int) or limit < 1 or limit > MAX_LIMIT:
            raise RelayError(f"limit must be an integer in [1, {MAX_LIMIT}]")
        _, body = self._get(path, {"limit": limit})
        try:
            return json.loads(body)
        except json.JSONDecodeError as exc:
            raise RelayError(f"Non-JSON response from {path}") from exc
