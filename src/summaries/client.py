"""Minimal client for a LOCAL Ollama server (standard library only).

Incident data must not leave the machine and the project must never cost money, so:
  * the server URL comes from the environment only (CTD_OLLAMA_URL), never from the dashboard UI;
  * it must be loopback ("localhost", 127.0.0.0/8, ::1) unless the exact host name is listed in CTD_OLLAMA_ALLOWED_HOSTS
    (needed for Docker: host.docker.internal);
  * proxies from the environment are ignored and redirects are refused;
  * Ollama's hosted "cloud" models are refused: only models that run locally are used.
"""
from __future__ import annotations

import http.client
import ipaddress
import json
import os
import re
import urllib.error
import urllib.request
from dataclasses import dataclass
from typing import Optional
from urllib.parse import urlparse

DEFAULT_URL = "http://127.0.0.1:11434"
MAX_RESPONSE_BYTES = 2_000_000
_MODEL = re.compile(r"[A-Za-z0-9][A-Za-z0-9_.\-/]{0,80}(:[A-Za-z0-9_.\-]{1,80})?")


class OllamaError(Exception):
    """Any reason the local model could not be used; the message is safe to show."""


class _NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, *a, **k):
        return None


_OPENER = urllib.request.build_opener(urllib.request.ProxyHandler({}), _NoRedirect)


def _is_loopback(host: str) -> bool:
    if host == "localhost":
        return True
    try:
        return ipaddress.ip_address(host).is_loopback
    except ValueError:
        return False


def check_url(url: str, allowed_hosts: Optional[set[str]] = None) -> str:
    """Return the normalised base URL or raise OllamaError explaining why it will not be contacted."""
    if allowed_hosts is None:
        allowed_hosts = {h.strip().lower() for h in os.environ.get("CTD_OLLAMA_ALLOWED_HOSTS", "").split(",") if h.strip()}
    try:
        u = urlparse(url)
        host, port = (u.hostname or "").lower(), u.port
    except ValueError as ex:
        raise OllamaError(f"invalid Ollama URL: {ex}") from ex
    if u.scheme not in ("http", "https") or not host:
        raise OllamaError("the Ollama URL must be http(s)://host[:port]")
    if u.username or u.password or u.query or u.fragment or u.path not in ("", "/"):
        raise OllamaError("the Ollama URL must be a plain base URL (no credentials, path or query)")
    if not _is_loopback(host) and host not in allowed_hosts:
        raise OllamaError(f"'{host}' is not this machine. Only loopback is used unless the host is listed in CTD_OLLAMA_ALLOWED_HOSTS.")
    shown = f"[{host}]" if ":" in host else host
    return f"{u.scheme}://{shown}" + (f":{port}" if port else "")


def check_model(model: str) -> str:
    m = (model or "").strip()
    if not _MODEL.fullmatch(m):
        raise OllamaError("invalid model name")
    tag = m.rsplit(":", 1)[1] if ":" in m else ""
    if tag == "cloud" or tag.endswith("-cloud") or m.endswith("-cloud"):
        raise OllamaError("cloud models are refused: incident data must stay on this machine")
    return m


@dataclass
class ChatResult:
    content: str
    prompt_tokens: int = 0
    output_tokens: int = 0
    total_s: float = 0.0
    load_s: float = 0.0
    done_reason: str = ""


class OllamaClient:
    def __init__(self, url: Optional[str] = None, timeout: float = 180.0, allowed_hosts: Optional[set[str]] = None):
        self.url = check_url(url or os.environ.get("CTD_OLLAMA_URL") or DEFAULT_URL, allowed_hosts)
        self.timeout = timeout

    def _request(self, path: str, payload: Optional[dict] = None, timeout: Optional[float] = None) -> dict:
        req = urllib.request.Request(self.url + path, data=None if payload is None else json.dumps(payload).encode("utf-8"),
                                     headers={"Content-Type": "application/json", "User-Agent": "cloud-threat-detection/0.1"},
                                     method="GET" if payload is None else "POST")
        try:
            with _OPENER.open(req, timeout=timeout or self.timeout) as r:   # noqa: S310 - scheme and host validated in check_url
                body = r.read(MAX_RESPONSE_BYTES + 1)
        except urllib.error.HTTPError as ex:
            detail = ex.read(300).decode("utf-8", "replace") if ex.fp else ""
            raise OllamaError(f"Ollama answered HTTP {ex.code}: {detail[:200]}") from ex
        except (urllib.error.URLError, http.client.HTTPException, OSError, ValueError) as ex:
            raise OllamaError(f"cannot reach Ollama at {self.url}: {getattr(ex, 'reason', ex)}") from ex
        if len(body) > MAX_RESPONSE_BYTES:
            raise OllamaError("Ollama response too large")
        try:
            out = json.loads(body)
        except ValueError as ex:
            raise OllamaError("Ollama returned something that is not JSON") from ex
        if not isinstance(out, dict):
            raise OllamaError("unexpected response shape from Ollama")
        return out

    def local_models(self, timeout: float = 5.0) -> list[str]:
        """Names of installed models that run on this machine (hosted ones are filtered out)."""
        out = self._request("/api/tags", timeout=timeout)
        names = []
        listed = out.get("models")
        for m in listed if isinstance(listed, list) else []:
            if not isinstance(m, dict) or m.get("remote_host") or m.get("remote_model"):
                continue
            n = m.get("name") or m.get("model")
            try:
                names.append(check_model(n if isinstance(n, str) else ""))
            except OllamaError:
                continue
        return sorted(names)

    def require_local(self, model: str) -> str:
        m = check_model(model)
        have = self.local_models()
        full = m if ":" in m else f"{m}:latest"
        if full not in have and m not in have:
            raise OllamaError(f"model '{m}' is not installed locally (run: ollama pull {m})")
        return m

    def chat(self, model: str, system: str, user: str, schema: dict, seed: int = 0, temperature: float = 0.0, num_ctx: int = 8192,
             num_predict: int = 900) -> ChatResult:
        out = self._request("/api/chat", {
            "model": check_model(model), "stream": False, "think": False, "format": schema, "keep_alive": "2m",                   # a loaded model holds several GB of RAM: let it go soon
            "messages": [{"role": "system", "content": system}, {"role": "user", "content": user}],
            "options": {"temperature": temperature, "seed": seed, "num_ctx": num_ctx, "num_predict": num_predict}})
        msg = out.get("message")
        if not isinstance(msg, dict) or not isinstance(msg.get("content"), str):
            raise OllamaError("Ollama response has no message content")
        return ChatResult(msg["content"], int(out.get("prompt_eval_count") or 0), int(out.get("eval_count") or 0),
                          (out.get("total_duration") or 0) / 1e9, (out.get("load_duration") or 0) / 1e9, str(out.get("done_reason") or ""))
