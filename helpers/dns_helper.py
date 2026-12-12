#!/usr/bin/env python3
"""
DnsLens helper for Omarchy.

Pure Python 3 stdlib only. Unified HTTPS client for AdGuard Home, Pi-hole v6,
and Pi-hole v5 with:
  - Strictly HTTPS-only transport (credentials never traverse plaintext HTTP)
  - Pre-request TOFU SHA-256 TLS pinning (peer cert verified BEFORE sending
    session cookies, passwords, or API tokens)
  - Origin- and provider-bound credential reuse
  - No-redirect HTTPSConnection with monotonic wall-clock deadlines on connect,
    handshake, headers, and read1() chunks
  - Private 0600 config storage (O_NOFOLLOW | O_NONBLOCK, fstat UID/mode
    checks, atomic mkstemp + fsync + os.replace, verified deletion)
  - Strict duration allowlist (0/300/900/1800s) and read-only enforcement
"""

from __future__ import annotations

import argparse
import hashlib
import hmac
import http.client
import ipaddress
import json
import os
import re
import selectors
import shutil
import socket
import ssl
import stat
import subprocess
import sys
import tempfile
import time
import urllib.parse
from typing import Any

MAX_CONFIG_BYTES = 64 * 1024
MAX_BODY_BYTES = 512 * 1024
DEFAULT_TIMEOUT_SEC = 5.0
HOST_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9.-]{0,252}$")
DOMAIN_RE = re.compile(r"^(?=.{1,253}$)(?:[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?\.)+[A-Za-z]{2,63}$")
SECRET_CLIP_RE = re.compile(r"^[\x20-\x7e]{1,512}$")
SHA256_HEX_RE = re.compile(r"^[0-9a-f]{64}$")
PROVIDERS = ("adguard", "pihole6", "pihole5")
ALLOWED_PAUSE_DURATIONS = {0, 300, 900, 1800}


def clean_text(raw: Any, max_len: int = 120) -> str:
    s = re.sub(r"[\x00-\x1f\x7f]+", " ", str("" if raw is None else raw)).strip()
    if len(s) > max_len:
        return s[: max(1, max_len - 1)] + "…"
    return s


def config_dir_path() -> str:
    base = os.environ.get("XDG_CONFIG_HOME") or os.path.join(os.path.expanduser("~"), ".config")
    return os.path.join(base, "omarchy", "dns-lens")


def config_file_path() -> str:
    return os.path.join(config_dir_path(), "config.json")


def normalize_provider(raw: str) -> str:
    p = str(raw or "").strip().lower()
    return p if p in PROVIDERS else ""


def normalize_sha256(raw: str) -> str:
    c = re.sub(r"[^0-9a-fA-F]", "", str(raw or "")).lower()
    return c if SHA256_HEX_RE.match(c) else ""


def format_fingerprint(hex64: str) -> str:
    h = normalize_sha256(hex64)
    return ":".join(h[i : i + 2].upper() for i in range(0, len(h), 2)) if h else ""


def normalize_base_url(raw: str) -> tuple[str, tuple[str, str, int]] | tuple[None, None]:
    """Normalize server URL. Strictly requires https:// so credentials never cross plaintext HTTP."""
    s = (raw or "").strip()
    if not s or any(c in s for c in ("\r", "\n", "\x00", " ")):
        return None, None
    if "://" not in s:
        s = "https://" + s
    try:
        u = urllib.parse.urlparse(s)
    except ValueError:
        return None, None
    if (u.scheme or "").lower() != "https":
        return None, None
    if u.username is not None or u.password is not None:
        return None, None
    host = (u.hostname or "").strip().lower()
    if not host:
        return None, None
    is_ip = False
    try:
        ipaddress.ip_address(host)
        is_ip = True
    except ValueError:
        if not HOST_RE.match(host) or host.startswith("-"):
            return None, None
    try:
        port = u.port or 443
    except ValueError:
        return None, None
    if port < 1 or port > 65535:
        return None, None
    netloc_host = f"[{host}]" if (is_ip and ":" in host) else host
    netloc = netloc_host if port == 443 else f"{netloc_host}:{port}"
    return f"https://{netloc}", ("https", host, int(port))


def origin_key(raw_url: str) -> tuple[str, str, int] | None:
    _, key = normalize_base_url(raw_url)
    return key


# ==================== PRIVATE 0600 CONFIG STORE ====================

def read_private_config(path: str | None = None) -> tuple[dict[str, Any], str]:
    cfg_path = path or config_file_path()
    flags = os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_NONBLOCK", 0)
    try:
        fd = os.open(cfg_path, flags)
    except FileNotFoundError:
        return {}, ""
    except OSError:
        return {}, "unreadable"

    try:
        st = os.fstat(fd)
        if not stat.S_ISREG(st.st_mode) or st.st_uid != os.getuid():
            return {}, "invalid_owner"
        if st.st_mode & 0o077:
            try:
                os.fchmod(fd, 0o600)
            except OSError:
                pass
            return {}, "permissive_remediated"
        chunks: list[bytes] = []
        total = 0
        while True:
            part = os.read(fd, 8192)
            if not part:
                break
            total += len(part)
            if total > MAX_CONFIG_BYTES:
                return {}, "too_large"
            chunks.append(part)
        data = json.loads(b"".join(chunks).decode("utf-8"))
        return (data, "") if isinstance(data, dict) else ({}, "invalid_json")
    except (OSError, ValueError):
        return {}, "invalid_json"
    finally:
        try:
            os.close(fd)
        except OSError:
            pass


def write_private_config(data: dict[str, Any], path: str | None = None) -> None:
    cfg_path = path or config_file_path()
    cfg_dir = os.path.dirname(cfg_path)
    os.makedirs(cfg_dir, mode=0o700, exist_ok=True)
    try:
        os.chmod(cfg_dir, 0o700)
    except OSError:
        pass
    payload = (json.dumps(data, ensure_ascii=False, indent=2) + "\n").encode("utf-8")
    fd, tmp_path = tempfile.mkstemp(dir=cfg_dir, prefix=".dns-", suffix=".tmp")
    try:
        os.fchmod(fd, 0o600)
        view = memoryview(payload)
        written = 0
        while written < len(view):
            written += os.write(fd, view[written:])
        os.fsync(fd)
        os.close(fd)
        fd = -1
        os.replace(tmp_path, cfg_path)
    except Exception:
        if fd >= 0:
            try:
                os.close(fd)
            except OSError:
                pass
        try:
            os.unlink(tmp_path)
        except OSError:
            pass
        raise


def delete_private_config(path: str | None = None) -> tuple[bool, str]:
    cfg_path = path or config_file_path()
    try:
        os.unlink(cfg_path)
        return True, ""
    except FileNotFoundError:
        return True, ""
    except OSError as exc:
        return False, clean_text(str(exc), 120)


# ==================== STRICT HTTPS + PRE-AUTH TOFU TRANSPORT ====================

class DnsTlsUntrustedError(Exception):
    def __init__(self, cert_info: dict[str, Any], message: str) -> None:
        super().__init__(message)
        self.cert_info = cert_info


class DnsRequestError(Exception):
    pass


def _inspect_peer_certificate(host: str, port: int, timeout: float = 3.0) -> dict[str, Any]:
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
    ctx.check_hostname = False
    ctx.verify_mode = ssl.CERT_NONE
    sni: str | None = host
    try:
        ipaddress.ip_address(host)
        sni = None
    except ValueError:
        pass
    with socket.create_connection((host, port), timeout=max(0.4, timeout)) as raw_sock:
        raw_sock.settimeout(max(0.4, timeout))
        with ctx.wrap_socket(raw_sock, server_hostname=sni) as tls_sock:
            der = tls_sock.getpeercert(binary_form=True)
    if not der:
        raise DnsRequestError("Server did not present a TLS certificate.")
    sha_hex = hashlib.sha256(der).hexdigest()
    return {
        "host": host,
        "port": port,
        "sha256": sha_hex,
        "fingerprint": format_fingerprint(sha_hex),
    }


def _https_request(
    base_url: str,
    endpoint: str,
    method: str = "GET",
    headers: dict[str, str] | None = None,
    body_bytes: bytes | None = None,
    pinned_sha256: str = "",
    timeout_sec: float = DEFAULT_TIMEOUT_SEC,
    max_bytes: int = MAX_BODY_BYTES,
) -> tuple[int, dict[str, str], str]:
    norm_url, okey = normalize_base_url(base_url)
    if not norm_url or not okey:
        raise DnsRequestError("Invalid server URL (HTTPS is strictly required).")
    _, host, port = okey
    pin = normalize_sha256(pinned_sha256)
    deadline = time.monotonic() + max(0.4, float(timeout_sec))

    def rem_time() -> float:
        r = deadline - time.monotonic()
        if r <= 0:
            raise DnsRequestError("DNS server request timed out.")
        return r

    req_headers = {
        "Accept": "application/json",
        "User-Agent": "DnsLens/1.0",
        "Connection": "close",
    }
    if headers:
        req_headers.update(headers)

    if pin:
        ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
        ctx.check_hostname = False
        ctx.verify_mode = ssl.CERT_NONE
    else:
        ctx = ssl.create_default_context()

    conn = http.client.HTTPSConnection(host, port, timeout=rem_time(), context=ctx)
    try:
        try:
            conn.connect()
        except ssl.SSLCertVerificationError as exc:
            if not pin:
                cinfo = _inspect_peer_certificate(host, port, timeout=min(3.0, max(0.5, deadline - time.monotonic())))
                raise DnsTlsUntrustedError(cinfo, clean_text(str(exc), 140)) from exc
            raise DnsRequestError(f"TLS verification failed: {clean_text(str(exc), 120)}") from exc
        except (ssl.SSLError, socket.timeout, TimeoutError, OSError) as exc:
            raise DnsRequestError(f"Connection failed: {clean_text(str(exc), 120)}") from exc

        # Verify pinned leaf certificate BEFORE sending ANY request or credentials!
        if pin:
            sock = conn.sock
            if not isinstance(sock, ssl.SSLSocket):
                raise DnsRequestError("TLS socket unavailable for pin verification.")
            der = sock.getpeercert(binary_form=True)
            if not der:
                raise DnsRequestError("Peer did not present a TLS certificate.")
            actual = hashlib.sha256(der).hexdigest()
            if not hmac.compare_digest(actual, pin):
                raise DnsTlsUntrustedError(
                    {"host": host, "port": port, "sha256": actual, "fingerprint": format_fingerprint(actual), "mismatch": True},
                    "Pinned TLS certificate fingerprint mismatch.",
                )

        if conn.sock is not None:
            conn.sock.settimeout(rem_time())
        conn.request(method, endpoint, body=body_bytes, headers=req_headers)
        if conn.sock is not None:
            conn.sock.settimeout(rem_time())
        resp = conn.getresponse()

        if 300 <= resp.status < 400:
            raise DnsRequestError(f"Redirects are disabled (HTTP {resp.status}). Use the final HTTPS URL.")

        chunks: list[bytes] = []
        total = 0
        while True:
            left = rem_time()
            if conn.sock is not None:
                conn.sock.settimeout(left)
            want = min(16384, max_bytes - total + 1)
            part = resp.read1(want) if hasattr(resp, "read1") else resp.read(want)
            if not part:
                break
            total += len(part)
            if total > max_bytes:
                raise DnsRequestError("DNS server response exceeded safety size limit.")
            chunks.append(part)

        resp_headers = {k.lower(): v for k, v in resp.getheaders()}
        raw_body = b"".join(chunks).decode("utf-8", errors="replace")
        return int(resp.status), resp_headers, raw_body
    except (socket.timeout, TimeoutError) as exc:
        raise DnsRequestError("DNS server request timed out.") from exc
    except http.client.HTTPException as exc:
        raise DnsRequestError(f"HTTP error: {clean_text(str(exc), 120)}") from exc
    finally:
        try:
            conn.close()
        except OSError:
            pass


def _json_loads_safe(raw: str) -> Any:
    if not raw or not raw.strip():
        return None
    try:
        return json.loads(raw)
    except ValueError:
        return None


def _extract_agh_cookie(resp_headers: dict[str, str]) -> str:
    sc = resp_headers.get("set-cookie", "")
    m = re.search(r"(agh_session=[^;\r\n]+)", sc)
    return m.group(1) if m else ""


# ==================== PROVIDER ADAPTERS ====================

def _adguard_login(base_url: str, username: str, secret: str, pin: str) -> str:
    if not secret:
        return ""
    body = json.dumps({"name": username or "admin", "password": secret}).encode("utf-8")
    st, hdrs, _ = _https_request(
        base_url, "/control/login", method="POST",
        headers={"Content-Type": "application/json"},
        body_bytes=body, pinned_sha256=pin,
    )
    if st in (401, 403):
        raise DnsRequestError("AdGuard Home authentication failed. Check username and password.")
    if st >= 400:
        raise DnsRequestError(f"AdGuard Home login failed (HTTP {st}).")
    cookie = _extract_agh_cookie(hdrs)
    if not cookie:
        raise DnsRequestError("AdGuard Home did not issue a session cookie.")
    return cookie


def _fetch_adguard(base_url: str, username: str, secret: str, pin: str, full: bool) -> dict[str, Any]:
    cookie = _adguard_login(base_url, username, secret, pin)
    hdrs = {"Cookie": cookie} if cookie else {}

    st, _, raw_status = _https_request(base_url, "/control/status", headers=hdrs, pinned_sha256=pin)
    if st in (401, 403):
        raise DnsRequestError("AdGuard Home authentication failed.")
    if st >= 400:
        raise DnsRequestError(f"AdGuard Home /control/status failed (HTTP {st}).")
    status_d = _json_loads_safe(raw_status) or {}

    st2, _, raw_stats = _https_request(base_url, "/control/stats", headers=hdrs, pinned_sha256=pin)
    stats_d = (_json_loads_safe(raw_stats) or {}) if st2 == 200 else {}

    queries: list[dict[str, Any]] = []
    if full:
        st3, _, raw_ql = _https_request(base_url, "/control/querylog?limit=40", headers=hdrs, pinned_sha256=pin, timeout_sec=4.0)
        ql_d = (_json_loads_safe(raw_ql) or {}) if st3 == 200 else {}
        for item in (ql_d.get("data") or [])[:40]:
            if not isinstance(item, dict):
                continue
            q = item.get("question") if isinstance(item.get("question"), dict) else {}
            reason = str(item.get("reason") or "")
            rule_s = str(item.get("rule") or "")
            blocked = reason.startswith("Filtered") or (not reason and bool(rule_s) and not rule_s.startswith("@@"))
            queries.append({
                "domain": clean_text(q.get("name") or "", 96),
                "type": clean_text(q.get("type") or "A", 12),
                "client": clean_text(item.get("client") or "", 48),
                "blocked": blocked,
                "reason": clean_text(reason or ("Blocked" if blocked else "Allowed"), 32),
                "time": clean_text(item.get("time") or "", 32),
            })

    total_q = int(stats_d.get("num_dns_queries") or 0)
    blocked_q = int(stats_d.get("num_blocked_filtering") or 0)
    pct = round((blocked_q * 100.0) / total_q, 1) if total_q > 0 else 0.0
    avg_ms = round(float(stats_d.get("avg_processing_time") or 0.0) * 1000.0, 1)

    enabled = bool(status_d.get("protection_enabled", True))
    pause_ms = int(status_d.get("protection_disabled_duration") or 0)
    pause_rem_sec = max(0, pause_ms // 1000) if not enabled else 0

    top_blocked: list[dict[str, Any]] = []
    for entry in (stats_d.get("top_blocked_domains") or [])[:8]:
        if isinstance(entry, dict):
            for dom, cnt in entry.items():
                top_blocked.append({"name": clean_text(dom, 80), "count": int(cnt or 0)})
    top_clients: list[dict[str, Any]] = []
    for entry in (stats_d.get("top_clients") or [])[:8]:
        if isinstance(entry, dict):
            for cli, cnt in entry.items():
                top_clients.append({"name": clean_text(cli, 64), "count": int(cnt or 0)})

    hourly: list[dict[str, int]] = []
    h_tot = stats_d.get("dns_queries") if isinstance(stats_d.get("dns_queries"), list) else []
    h_blk = stats_d.get("blocked_filtering") if isinstance(stats_d.get("blocked_filtering"), list) else []
    if h_tot:
        n = min(24, len(h_tot))
        for i in range(len(h_tot) - n, len(h_tot)):
            t_val = max(0, int(h_tot[i] or 0))
            b_val = max(0, int(h_blk[i] or 0)) if i < len(h_blk) else 0
            hourly.append({"total": t_val, "blocked": min(t_val, b_val)})

    host = urllib.parse.urlparse(base_url).hostname or "AdGuard"
    return {
        "ok": True,
        "configured": True,
        "nowEpochSec": int(time.time()),
        "server": {
            "provider": "adguard",
            "providerLabel": "AdGuard Home",
            "url": base_url,
            "hostname": clean_text(host, 48),
            "version": clean_text(status_d.get("version") or "", 32),
        },
        "protection": {
            "enabled": enabled,
            "pauseRemainingSec": pause_rem_sec,
        },
        "stats": {
            "queriesTotal": total_q,
            "blockedTotal": blocked_q,
            "blockedPct": pct,
            "avgLatencyMs": avg_ms,
            "blocklistDomains": 0,
        },
        "hourly": hourly,
        "queries": queries,
        "topBlocked": top_blocked[:8],
        "topClients": top_clients[:8],
    }


def _pihole6_auth(base_url: str, secret: str, pin: str) -> str:
    body = json.dumps({"password": secret}).encode("utf-8")
    st, _, raw = _https_request(
        base_url, "/api/auth", method="POST",
        headers={"Content-Type": "application/json"},
        body_bytes=body, pinned_sha256=pin,
    )
    if st in (401, 403):
        raise DnsRequestError("Pi-hole v6 authentication failed. Check your password / app password.")
    if st >= 400:
        raise DnsRequestError(f"Pi-hole v6 auth failed (HTTP {st}).")
    d = _json_loads_safe(raw) or {}
    sid = str(((d.get("session") or {}).get("sid")) or "")
    if not sid:
        raise DnsRequestError("Pi-hole v6 did not return a session ID.")
    return sid


def _pihole6_logout(base_url: str, sid: str, pin: str) -> None:
    if not sid:
        return
    try:
        _https_request(base_url, "/api/auth", method="DELETE", headers={"X-FTL-SID": sid}, pinned_sha256=pin, timeout_sec=1.5)
    except Exception:
        pass


def _fetch_pihole6(base_url: str, secret: str, pin: str, full: bool) -> dict[str, Any]:
    sid = _pihole6_auth(base_url, secret, pin)
    hdrs = {"X-FTL-SID": sid}
    try:
        st_b, _, raw_b = _https_request(base_url, "/api/dns/blocking", headers=hdrs, pinned_sha256=pin)
        if st_b >= 400:
            raise DnsRequestError(f"Pi-hole v6 /api/dns/blocking failed (HTTP {st_b}).")
        blk_d = _json_loads_safe(raw_b) or {}

        st_s, _, raw_s = _https_request(base_url, "/api/stats/summary", headers=hdrs, pinned_sha256=pin)
        sum_d = (_json_loads_safe(raw_s) or {}) if st_s == 200 else {}
        q_sec = sum_d.get("queries") if isinstance(sum_d.get("queries"), dict) else {}
        g_sec = sum_d.get("gravity") if isinstance(sum_d.get("gravity"), dict) else {}

        queries: list[dict[str, Any]] = []
        top_blocked: list[dict[str, Any]] = []
        top_clients: list[dict[str, Any]] = []
        hourly: list[dict[str, int]] = []
        if full:
            st_h, _, raw_h = _https_request(base_url, "/api/history", headers=hdrs, pinned_sha256=pin, timeout_sec=3.0)
            hd = (_json_loads_safe(raw_h) or {}) if st_h == 200 else {}
            hlist = hd.get("history") if isinstance(hd.get("history"), list) else []
            if hlist:
                step = max(1, len(hlist) // 24)
                for i in range(0, len(hlist), step):
                    chunk = hlist[i : i + step]
                    t_sum = sum(int(c.get("total") or 0) for c in chunk if isinstance(c, dict))
                    b_sum = sum(int(c.get("blocked") or 0) for c in chunk if isinstance(c, dict))
                    hourly.append({"total": max(0, t_sum), "blocked": min(max(0, t_sum), max(0, b_sum))})
                hourly = hourly[-24:]
            st_q, _, raw_q = _https_request(base_url, "/api/queries?length=40", headers=hdrs, pinned_sha256=pin, timeout_sec=4.0)
            qd = (_json_loads_safe(raw_q) or {}) if st_q == 200 else {}
            for item in (qd.get("queries") or [])[:40]:
                if not isinstance(item, dict):
                    continue
                status_s = str(item.get("status") or "").upper()
                blocked = status_s in ("GRAVITY", "REGEX", "DENYLIST", "BLOCKED", "EXTERNAL_BLOCKED_IP", "EXTERNAL_BLOCKED_NULL")
                cli = item.get("client")
                cli_name = cli.get("name") or cli.get("ip") if isinstance(cli, dict) else str(cli or "")
                queries.append({
                    "domain": clean_text(item.get("domain") or "", 96),
                    "type": clean_text(item.get("type") or "A", 12),
                    "client": clean_text(cli_name, 48),
                    "blocked": blocked,
                    "reason": clean_text(status_s or ("BLOCKED" if blocked else "OK"), 32),
                    "time": "",
                })
            st_td, _, raw_td = _https_request(base_url, "/api/stats/top_domains?blocked=true&count=8", headers=hdrs, pinned_sha256=pin, timeout_sec=3.5)
            tdd = (_json_loads_safe(raw_td) or {}) if st_td == 200 else {}
            for item in (tdd.get("domains") or [])[:8]:
                if isinstance(item, dict):
                    top_blocked.append({"name": clean_text(item.get("domain") or "", 80), "count": int(item.get("count") or 0)})

            st_tc, _, raw_tc = _https_request(base_url, "/api/stats/top_clients?count=8", headers=hdrs, pinned_sha256=pin, timeout_sec=3.5)
            tcd = (_json_loads_safe(raw_tc) or {}) if st_tc == 200 else {}
            for item in (tcd.get("clients") or [])[:8]:
                if isinstance(item, dict):
                    top_clients.append({"name": clean_text(item.get("name") or item.get("ip") or "", 64), "count": int(item.get("count") or 0)})
    finally:
        _pihole6_logout(base_url, sid, pin)

    enabled = str(blk_d.get("blocking") or "enabled").lower() == "enabled"
    timer_rem = int(blk_d.get("timer") or 0) if not enabled else 0
    total_q = int(q_sec.get("total") or 0)
    blocked_q = int(q_sec.get("blocked") or 0)
    pct = round(float(q_sec.get("percent_blocked") or ((blocked_q * 100.0 / total_q) if total_q > 0 else 0.0)), 1)
    host = urllib.parse.urlparse(base_url).hostname or "Pi-hole"
    return {
        "ok": True,
        "configured": True,
        "nowEpochSec": int(time.time()),
        "server": {
            "provider": "pihole6",
            "providerLabel": "Pi-hole v6",
            "url": base_url,
            "hostname": clean_text(host, 48),
            "version": "v6",
        },
        "protection": {"enabled": enabled, "pauseRemainingSec": max(0, timer_rem)},
        "stats": {
            "queriesTotal": total_q,
            "blockedTotal": blocked_q,
            "blockedPct": pct,
            "avgLatencyMs": 0.0,
            "blocklistDomains": int(g_sec.get("domains_being_blocked") or 0),
        },
        "hourly": hourly,
        "queries": queries,
        "topBlocked": top_blocked[:8],
        "topClients": top_clients[:8],
    }


def _fetch_pihole5(base_url: str, secret: str, pin: str, full: bool) -> dict[str, Any]:
    form = urllib.parse.urlencode({"auth": secret}).encode("utf-8")
    hdrs = {"Content-Type": "application/x-www-form-urlencoded"}
    ep = "/admin/api.php?summaryRaw&topItems=8&getAllQueries=40" if full else "/admin/api.php?summaryRaw"
    st, _, raw = _https_request(base_url, ep, method="POST", headers=hdrs, body_bytes=form, pinned_sha256=pin)
    if st in (401, 403):
        raise DnsRequestError("Pi-hole v5 authentication failed.")
    if st >= 400:
        raise DnsRequestError(f"Pi-hole v5 API failed (HTTP {st}).")
    d = _json_loads_safe(raw)
    if not isinstance(d, dict) or not d:
        raise DnsRequestError("Pi-hole v5 returned empty response (check API token).")

    enabled = str(d.get("status") or "enabled").lower() == "enabled"
    total_q = int(d.get("dns_queries_today") or 0)
    blocked_q = int(d.get("ads_blocked_today") or 0)
    pct = round(float(d.get("ads_percentage_today") or ((blocked_q * 100.0 / total_q) if total_q > 0 else 0.0)), 1)

    top_blocked: list[dict[str, Any]] = []
    if isinstance(d.get("top_ads"), dict):
        for dom, cnt in list(d["top_ads"].items())[:8]:
            top_blocked.append({"name": clean_text(dom, 80), "count": int(cnt or 0)})
    top_clients: list[dict[str, Any]] = []
    if isinstance(d.get("top_sources"), dict):
        for cli, cnt in list(d["top_sources"].items())[:8]:
            top_clients.append({"name": clean_text(cli.split("|")[0], 64), "count": int(cnt or 0)})

    queries: list[dict[str, Any]] = []
    if isinstance(d.get("data"), list):
        for row in reversed(d["data"][-40:]):
            if isinstance(row, list) and len(row) >= 5:
                st_code = str(row[4])
                blocked = st_code in ("1", "4", "5", "6", "7", "8", "9", "10", "11")
                queries.append({
                    "domain": clean_text(row[2], 96),
                    "type": clean_text(row[1], 12),
                    "client": clean_text(row[3], 48),
                    "blocked": blocked,
                    "reason": "Blocked" if blocked else "Allowed",
                    "time": "",
                })

    host = urllib.parse.urlparse(base_url).hostname or "Pi-hole"
    return {
        "ok": True,
        "configured": True,
        "nowEpochSec": int(time.time()),
        "server": {
            "provider": "pihole5",
            "providerLabel": "Pi-hole v5",
            "url": base_url,
            "hostname": clean_text(host, 48),
            "version": "v5",
        },
        "protection": {"enabled": enabled, "pauseRemainingSec": 0},
        "stats": {
            "queriesTotal": total_q,
            "blockedTotal": blocked_q,
            "blockedPct": pct,
            "avgLatencyMs": 0.0,
            "blocklistDomains": int(d.get("domains_being_blocked") or 0),
        },
        "hourly": [],
        "queries": queries,
        "topBlocked": top_blocked[:8],
        "topClients": top_clients[:8],
    }


def _fetch_provider_snapshot(provider: str, base_url: str, username: str, secret: str, pin: str, full: bool) -> dict[str, Any]:
    if provider == "adguard":
        return _fetch_adguard(base_url, username, secret, pin, full)
    if provider == "pihole6":
        return _fetch_pihole6(base_url, secret, pin, full)
    if provider == "pihole5":
        return _fetch_pihole5(base_url, secret, pin, full)
    raise DnsRequestError("Unsupported DNS server type.")


def _set_provider_protection(provider: str, base_url: str, username: str, secret: str, pin: str, duration_sec: int) -> None:
    if provider == "adguard":
        cookie = _adguard_login(base_url, username, secret, pin)
        hdrs = {"Content-Type": "application/json"}
        if cookie:
            hdrs["Cookie"] = cookie
        payload = {"enabled": True} if duration_sec == 0 else {"enabled": False, "duration": duration_sec * 1000}
        st, _, _ = _https_request(base_url, "/control/protection", method="POST", headers=hdrs, body_bytes=json.dumps(payload).encode("utf-8"), pinned_sha256=pin)
        if st >= 400:
            raise DnsRequestError(f"AdGuard Home protection update failed (HTTP {st}).")
    elif provider == "pihole6":
        sid = _pihole6_auth(base_url, secret, pin)
        try:
            payload = {"blocking": True, "timer": None} if duration_sec == 0 else {"blocking": False, "timer": duration_sec}
            st, _, _ = _https_request(
                base_url, "/api/dns/blocking", method="POST",
                headers={"X-FTL-SID": sid, "Content-Type": "application/json"},
                body_bytes=json.dumps(payload).encode("utf-8"), pinned_sha256=pin,
            )
            if st >= 400:
                raise DnsRequestError(f"Pi-hole v6 blocking update failed (HTTP {st}).")
        finally:
            _pihole6_logout(base_url, sid, pin)
    elif provider == "pihole5":
        form = urllib.parse.urlencode({"auth": secret}).encode("utf-8")
        ep = "/admin/api.php?enable" if duration_sec == 0 else f"/admin/api.php?disable={duration_sec}"
        st, _, _ = _https_request(base_url, ep, method="POST", headers={"Content-Type": "application/x-www-form-urlencoded"}, body_bytes=form, pinned_sha256=pin)
        if st >= 400:
            raise DnsRequestError(f"Pi-hole v5 blocking update failed (HTTP {st}).")


def _apply_provider_domain_rule(provider: str, base_url: str, username: str, secret: str, pin: str, domain: str, action: str) -> None:
    if provider == "adguard":
        cookie = _adguard_login(base_url, username, secret, pin)
        hdrs = {"Cookie": cookie} if cookie else {}
        st, _, raw = _https_request(base_url, "/control/filtering/status", headers=hdrs, pinned_sha256=pin)
        if st >= 400:
            raise DnsRequestError(f"AdGuard Home filtering status failed (HTTP {st}).")
        cur = _json_loads_safe(raw) or {}
        rules = [str(r) for r in (cur.get("user_rules") or []) if isinstance(r, str)]
        # Use anchored exact-hostname RE2 rules so AdGuard Home matches ONLY the
        # displayed hostname and never subdomains (unlike ||domain^ / @@||domain^).
        escaped = domain.replace(".", r"\.")
        allow_rule = f"@@/^{escaped}$/"
        block_rule = f"/^{escaped}$/"
        target_rule = allow_rule if action == "allow" else block_rule
        opposite_rule = block_rule if action == "allow" else allow_rule
        updated = [r for r in rules if r.strip() not in (target_rule, opposite_rule)]
        updated.append(target_rule)
        post_hdrs = {"Content-Type": "application/json"}
        if cookie:
            post_hdrs["Cookie"] = cookie
        st2, _, _ = _https_request(
            base_url, "/control/filtering/set_rules", method="POST",
            headers=post_hdrs, body_bytes=json.dumps({"rules": updated}).encode("utf-8"), pinned_sha256=pin,
        )
        if st2 >= 400:
            raise DnsRequestError(f"AdGuard Home rule update failed (HTTP {st2}).")
    elif provider == "pihole6":
        sid = _pihole6_auth(base_url, secret, pin)
        try:
            ep = "/api/domains/allow/exact" if action == "allow" else "/api/domains/deny/exact"
            st, _, _ = _https_request(
                base_url, ep, method="POST",
                headers={"X-FTL-SID": sid, "Content-Type": "application/json"},
                body_bytes=json.dumps({"domain": domain, "comment": "Added via DnsLens"}).encode("utf-8"),
                pinned_sha256=pin,
            )
            if st >= 400:
                raise DnsRequestError(f"Pi-hole v6 domain rule failed (HTTP {st}).")
        finally:
            _pihole6_logout(base_url, sid, pin)
    elif provider == "pihole5":
        lst = "white" if action == "allow" else "black"
        form = urllib.parse.urlencode({"auth": secret}).encode("utf-8")
        ep = f"/admin/api.php?list={lst}&add={urllib.parse.quote(domain, safe='')}"
        st, _, _ = _https_request(base_url, ep, method="POST", headers={"Content-Type": "application/x-www-form-urlencoded"}, body_bytes=form, pinned_sha256=pin)
        if st >= 400:
            raise DnsRequestError(f"Pi-hole v5 domain rule failed (HTTP {st}).")


def _run_bounded_clip(argv: list[str], timeout: float = 1.5, max_bytes: int = 512) -> tuple[int, str]:
    try:
        proc = subprocess.Popen(argv, stdout=subprocess.PIPE, stderr=subprocess.DEVNULL)
    except OSError:
        return 127, ""
    assert proc.stdout is not None
    sel = selectors.DefaultSelector()
    os.set_blocking(proc.stdout.fileno(), False)
    sel.register(proc.stdout.fileno(), selectors.EVENT_READ)
    chunks: list[bytes] = []
    total = 0
    deadline = time.monotonic() + max(0.3, float(timeout))
    try:
        while sel.get_map():
            rem = deadline - time.monotonic()
            if rem <= 0:
                proc.kill()
                proc.wait(timeout=1.0)
                return 124, ""
            ev = sel.select(timeout=min(0.15, rem))
            if not ev:
                if proc.poll() is not None:
                    break
                continue
            for key, _ in ev:
                try:
                    part = os.read(key.fileobj, 4096)
                except (BlockingIOError, OSError):
                    part = b""
                if not part:
                    sel.unregister(key.fileobj)
                    continue
                if total + len(part) > max_bytes:
                    proc.kill()
                    proc.wait(timeout=1.0)
                    return 122, ""
                chunks.append(part)
                total += len(part)
        try:
            rc = proc.wait(timeout=max(0.2, deadline - time.monotonic()))
        except subprocess.TimeoutExpired:
            proc.kill()
            proc.wait(timeout=1.0)
            return 124, ""
        return int(rc), b"".join(chunks).decode("utf-8", errors="replace")
    finally:
        sel.close()
        try:
            proc.stdout.close()
        except OSError:
            pass
        if proc.poll() is None:
            proc.kill()
            proc.wait(timeout=1.0)


def cmd_read_secret_clipboard(
    argv_override: list[str] | None = None,
    timeout: float = 1.5,
    max_bytes: int = 512,
) -> dict[str, Any]:
    if argv_override is not None:
        argv = argv_override
    else:
        wl_paste = shutil.which("wl-paste")
        if not wl_paste:
            return {"ok": False, "error": "wl-paste is not installed."}
        argv = [wl_paste, "--no-newline", "--type", "text/plain"]
    rc, out = _run_bounded_clip(argv, timeout=timeout, max_bytes=max_bytes)
    if rc == 124:
        return {"ok": False, "error": "Clipboard read timed out."}
    if rc == 122:
        return {"ok": False, "error": "Clipboard content exceeds credential size limit."}
    if rc != 0:
        return {"ok": False, "error": "Clipboard is empty or unreadable."}
    tok = out.strip()
    if not SECRET_CLIP_RE.match(tok):
        return {"ok": False, "error": "Clipboard does not contain a valid password or API token."}
    return {"ok": True, "secret": tok}


def cmd_domain_rule(
    domain: str,
    action: str,
    expected_url: str = "",
    read_only: bool = False,
    cfg_path: str | None = None,
) -> dict[str, Any]:
    if read_only:
        return {"ok": False, "error": "Read-only mode is enabled."}
    dom = str(domain or "").strip().lower().rstrip(".")
    act = str(action or "").strip().lower()
    if not DOMAIN_RE.match(dom) or act not in ("allow", "block"):
        return {"ok": False, "error": "Invalid domain or rule action."}
    _, exp_origin = normalize_base_url(expected_url)
    if not exp_origin:
        return {"ok": False, "error": "Displayed DNS server origin is required before applying a rule."}
    cfg, warn = read_private_config(cfg_path)
    if warn or not cfg.get("url") or not cfg.get("secret"):
        return {"ok": False, "error": "DNS server is not configured."}
    provider = normalize_provider(str(cfg.get("provider") or ""))
    url = str(cfg["url"])
    saved_origin = origin_key(url)
    if not saved_origin or exp_origin != saved_origin:
        return {"ok": False, "staleOrigin": True, "error": "DNS server changed before rule ran; refresh and confirm again."}
    user = str(cfg.get("username") or "")
    secret = str(cfg["secret"])
    pin = normalize_sha256(str(cfg.get("pinnedCertSha256") or ""))
    try:
        _apply_provider_domain_rule(provider, url, user, secret, pin, dom, act)
        snap = _fetch_provider_snapshot(provider, url, user, secret, pin, full=True)
        snap["ruleDomain"] = dom
        snap["ruleAction"] = act
        return snap
    except DnsTlsUntrustedError as exc:
        return {"ok": False, "tlsUntrusted": True, "certInfo": exc.cert_info, "error": str(exc)}
    except DnsRequestError as exc:
        return {"ok": False, "error": str(exc)}


# ==================== COMMAND HANDLERS ====================

def cmd_status(cfg_path: str | None = None) -> dict[str, Any]:
    cfg, warn = read_private_config(cfg_path)
    if warn == "permissive_remediated":
        return {
            "ok": True, "configured": False, "provider": "adguard", "url": "", "username": "",
            "hasSecret": False, "hasPin": False,
            "warning": "Config permissions were tightened to 0600; please re-save your credentials.",
        }
    provider = normalize_provider(cfg.get("provider") or "")
    url = str(cfg.get("url") or "")
    has_sec = bool(cfg.get("secret"))
    return {
        "ok": True,
        "configured": bool(provider and url and has_sec),
        "provider": provider or "adguard",
        "url": url,
        "username": clean_text(cfg.get("username") or "", 48),
        "hasSecret": has_sec,
        "hasPin": bool(normalize_sha256(cfg.get("pinnedCertSha256") or "")),
    }


def cmd_save_config(payload: dict[str, Any], cfg_path: str | None = None) -> dict[str, Any]:
    provider = normalize_provider(str(payload.get("provider") or ""))
    if not provider:
        return {"ok": False, "error": "Select AdGuard Home, Pi-hole v6, or Pi-hole v5."}
    norm_url, new_origin = normalize_base_url(str(payload.get("url") or ""))
    if not norm_url or not new_origin:
        return {"ok": False, "error": "Invalid URL. HTTPS (https://) is strictly required."}

    raw_user = clean_text(payload.get("username") or "", 64)
    raw_secret = str(payload.get("secret") or "").strip()
    raw_pin = normalize_sha256(str(payload.get("pinnedCertSha256") or ""))

    existing, warn = read_private_config(cfg_path)
    existing_origin = origin_key(str(existing.get("url") or "")) if existing else None
    same_target = bool(
        warn == ""
        and existing_origin
        and existing_origin == new_origin
        and normalize_provider(str(existing.get("provider") or "")) == provider
    )

    eff_secret = raw_secret
    if not eff_secret:
        if same_target and existing.get("secret"):
            eff_secret = str(existing["secret"])
        else:
            return {"ok": False, "error": "Enter password or API token for this DNS server."}

    eff_pin = raw_pin
    if not eff_pin and same_target and existing.get("pinnedCertSha256"):
        eff_pin = normalize_sha256(str(existing["pinnedCertSha256"]))

    try:
        snap = _fetch_provider_snapshot(provider, norm_url, raw_user, eff_secret, eff_pin, full=True)
    except DnsTlsUntrustedError as exc:
        return {"ok": False, "tlsUntrusted": True, "certInfo": exc.cert_info, "error": str(exc)}
    except DnsRequestError as exc:
        return {"ok": False, "error": str(exc)}

    write_private_config(
        {
            "provider": provider,
            "url": norm_url,
            "username": raw_user,
            "secret": eff_secret,
            "pinnedCertSha256": eff_pin,
        },
        cfg_path,
    )
    return snap


def cmd_snapshot(full: bool = False, expected_url: str = "", cfg_path: str | None = None) -> dict[str, Any]:
    cfg, warn = read_private_config(cfg_path)
    if warn == "permissive_remediated":
        return {"ok": False, "configured": False, "error": "Config permissions were tightened to 0600; please re-save credentials."}
    provider = normalize_provider(str(cfg.get("provider") or ""))
    url = str(cfg.get("url") or "")
    secret = str(cfg.get("secret") or "")
    username = str(cfg.get("username") or "")
    pin = normalize_sha256(str(cfg.get("pinnedCertSha256") or ""))
    if not provider or not url or not secret:
        return {"ok": True, "configured": False, "hourly": [], "queries": [], "topBlocked": [], "topClients": [], "stats": {}, "protection": {"enabled": True, "pauseRemainingSec": 0}}
    if expected_url:
        _, exp_origin = normalize_base_url(expected_url)
        saved_origin = origin_key(url)
        if not exp_origin or not saved_origin or exp_origin != saved_origin:
            return {"ok": False, "configured": True, "staleOrigin": True, "error": "Configured DNS server changed."}
    try:
        return _fetch_provider_snapshot(provider, url, username, secret, pin, full=full)
    except DnsTlsUntrustedError as exc:
        return {"ok": False, "configured": True, "tlsUntrusted": True, "certInfo": exc.cert_info, "error": str(exc)}
    except DnsRequestError as exc:
        return {"ok": False, "configured": True, "error": str(exc)}


def cmd_set_protection(
    duration_sec: int,
    expected_url: str = "",
    read_only: bool = False,
    cfg_path: str | None = None,
) -> dict[str, Any]:
    if read_only:
        return {"ok": False, "error": "Read-only mode is enabled."}
    if int(duration_sec) not in ALLOWED_PAUSE_DURATIONS:
        return {"ok": False, "error": "Invalid pause duration."}
    _, exp_origin = normalize_base_url(expected_url)
    if not exp_origin:
        return {"ok": False, "error": "Displayed DNS server origin is required before changing protection."}
    cfg, warn = read_private_config(cfg_path)
    if warn or not cfg.get("url") or not cfg.get("secret"):
        return {"ok": False, "error": "DNS server is not configured."}
    provider = normalize_provider(str(cfg.get("provider") or ""))
    url = str(cfg["url"])
    saved_origin = origin_key(url)
    if not saved_origin or exp_origin != saved_origin:
        return {"ok": False, "staleOrigin": True, "error": "DNS server changed before protection update ran; refresh and confirm again."}
    user = str(cfg.get("username") or "")
    secret = str(cfg["secret"])
    pin = normalize_sha256(str(cfg.get("pinnedCertSha256") or ""))
    try:
        _set_provider_protection(provider, url, user, secret, pin, int(duration_sec))
        snap = _fetch_provider_snapshot(provider, url, user, secret, pin, full=True)
        snap["changedDurationSec"] = int(duration_sec)
        return snap
    except DnsTlsUntrustedError as exc:
        return {"ok": False, "tlsUntrusted": True, "certInfo": exc.cert_info, "error": str(exc)}
    except DnsRequestError as exc:
        return {"ok": False, "error": str(exc)}


def main(argv: list[str]) -> int:
    parser = argparse.ArgumentParser(prog="dns_helper.py", add_help=False)
    sub = parser.add_subparsers(dest="cmd")
    sub.add_parser("status")
    p_snap = sub.add_parser("snapshot")
    p_snap.add_argument("--full", action="store_true")
    p_snap.add_argument("--expected-url", default="")
    sub.add_parser("save-config")
    sub.add_parser("clear-config")
    p_prot = sub.add_parser("set-protection")
    p_prot.add_argument("--duration", type=int, required=True)
    p_prot.add_argument("--expected-url", required=True)
    p_prot.add_argument("--read-only", action="store_true")
    p_rule = sub.add_parser("domain-rule")
    p_rule.add_argument("--domain", required=True)
    p_rule.add_argument("--action", required=True)
    p_rule.add_argument("--expected-url", required=True)
    p_rule.add_argument("--read-only", action="store_true")
    sub.add_parser("read-secret-clipboard")

    try:
        ns = parser.parse_args(argv)
    except SystemExit:
        print(json.dumps({"ok": False, "error": "Invalid arguments."}))
        return 1

    if ns.cmd == "status":
        res = cmd_status()
    elif ns.cmd == "snapshot":
        res = cmd_snapshot(full=ns.full, expected_url=ns.expected_url)
    elif ns.cmd == "save-config":
        try:
            raw_in = sys.stdin.read(MAX_CONFIG_BYTES)
            payload = json.loads(raw_in) if raw_in.strip() else {}
            if not isinstance(payload, dict):
                payload = {}
        except ValueError:
            payload = {}
        res = cmd_save_config(payload)
    elif ns.cmd == "clear-config":
        ok_del, err_del = delete_private_config()
        if ok_del:
            res = {"ok": True, "configured": False}
        else:
            res = {"ok": False, "configured": os.path.exists(config_file_path()), "error": f"Could not remove saved credentials: {err_del}"}
    elif ns.cmd == "set-protection":
        res = cmd_set_protection(ns.duration, expected_url=ns.expected_url, read_only=ns.read_only)
    elif ns.cmd == "domain-rule":
        res = cmd_domain_rule(ns.domain, ns.action, expected_url=ns.expected_url, read_only=ns.read_only)
    elif ns.cmd == "read-secret-clipboard":
        res = cmd_read_secret_clipboard()
    else:
        res = {"ok": False, "error": "Unknown command."}

    print(json.dumps(res, ensure_ascii=False))
    return 0 if res.get("ok") else 1


if __name__ == "__main__":
    raise SystemExit(main(sys.argv[1:]))
