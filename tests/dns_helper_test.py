#!/usr/bin/env python3
import hashlib
import http.server
import json
import os
import re
import shutil
import ssl
import stat
import subprocess
import sys
import tempfile
import threading
import time
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "helpers"))
import dns_helper as dh  # noqa: E402


def _make_self_signed_cert(directory: str) -> tuple[str, str, str]:
    cert_path = os.path.join(directory, "dns.crt")
    key_path = os.path.join(directory, "dns.key")
    subprocess.run(
        [
            "openssl", "req", "-x509", "-newkey", "rsa:2048", "-nodes",
            "-keyout", key_path, "-out", cert_path, "-days", "30",
            "-subj", "/CN=127.0.0.1",
            "-addext", "subjectAltName=IP:127.0.0.1",
        ],
        check=True,
        stdout=subprocess.DEVNULL,
        stderr=subprocess.DEVNULL,
    )
    der = ssl.PEM_cert_to_DER_cert(Path(cert_path).read_text(encoding="utf-8"))
    return cert_path, key_path, hashlib.sha256(der).hexdigest()


class MockDnsHandler(http.server.BaseHTTPRequestHandler):
    mode = "ok"
    protection_enabled = True
    pause_ms = 0
    adguard_rules: list[str] = ["||existing.example.com^"]
    pihole6_rules: list[tuple[str, str]] = []
    received_reqs: list[str] = []

    def log_message(self, fmt, *args):
        pass

    def _send_json(self, code: int, obj, extra_headers=None):
        body = json.dumps(obj).encode("utf-8")
        self.send_response(code)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(body)))
        if extra_headers:
            for k, v in extra_headers.items():
                self.send_header(k, v)
        self.end_headers()
        self.wfile.write(body)

    def do_DELETE(self):
        self.__class__.received_reqs.append(f"DELETE {self.path}")
        self._send_json(204, {})

    def do_GET(self):
        self.__class__.received_reqs.append(f"GET {self.path}")
        if self.__class__.mode == "redirect":
            self.send_response(302)
            self.send_header("Location", "https://127.0.0.1/other")
            self.end_headers()
            return
        if self.__class__.mode == "trickle":
            self.send_response(200)
            self.send_header("Content-Type", "application/json")
            self.end_headers()
            try:
                for _ in range(30):
                    self.wfile.write(b" ")
                    self.wfile.flush()
                    time.sleep(0.15)
            except OSError:
                pass
            return

        # AdGuard Home GET endpoints
        if self.path == "/control/status":
            if self.headers.get("Cookie") != "agh_session=valid-sid":
                self._send_json(401, {})
                return
            self._send_json(200, {
                "version": "v0.107.56",
                "protection_enabled": self.__class__.protection_enabled,
                "protection_disabled_duration": self.__class__.pause_ms,
            })
        elif self.path == "/control/stats":
            self._send_json(200, {
                "num_dns_queries": 1000,
                "num_blocked_filtering": 250,
                "avg_processing_time": 0.0085,
                "dns_queries": [40 + i for i in range(24)],
                "blocked_filtering": [10 + (i % 5) for i in range(24)],
                "top_blocked_domains": [{"ads.example.com": 120}],
                "top_clients": [{"10.0.0.5": 500}],
            })
        elif self.path == "/control/filtering/status":
            if self.headers.get("Cookie") != "agh_session=valid-sid":
                self._send_json(401, {})
                return
            self._send_json(200, {"user_rules": list(self.__class__.adguard_rules)})
        elif self.path.startswith("/control/querylog"):
            self._send_json(200, {
                "data": [
                    {"question": {"name": "ads.example.com", "type": "A"}, "client": "10.0.0.5", "reason": "FilteredBlackList", "time": "2s"},
                    {"question": {"name": "ok.example.com", "type": "A"}, "client": "10.0.0.5", "reason": "NotFilteredWhiteList", "rule": "@@||ok.example.com^", "time": "4s"},
                ]
            })
        # Pi-hole v6 GET endpoints
        elif self.path == "/api/dns/blocking":
            if self.headers.get("X-FTL-SID") != "pihole6-sid":
                self._send_json(401, {})
                return
            self._send_json(200, {
                "blocking": "enabled" if self.__class__.protection_enabled else "disabled",
                "timer": self.__class__.pause_ms // 1000,
            })
        elif self.path == "/api/stats/summary":
            self._send_json(200, {"queries": {"total": 2000, "blocked": 500, "percent_blocked": 25.0}, "gravity": {"domains_being_blocked": 150000}})
        elif self.path == "/api/history":
            self._send_json(200, {"history": [{"total": 100 + i, "blocked": 25} for i in range(24)]})
        elif self.path.startswith("/api/queries"):
            self._send_json(200, {"queries": [{"domain": "track.example.com", "type": "A", "client": {"ip": "10.0.0.9"}, "status": "GRAVITY"}]})
        elif self.path.startswith("/api/stats/top_domains"):
            self._send_json(200, {"domains": [{"domain": "track.example.com", "count": 90}]})
        elif self.path.startswith("/api/stats/top_clients"):
            self._send_json(200, {"clients": [{"ip": "10.0.0.9", "count": 400}]})
        else:
            self._send_json(404, {})

    def do_POST(self):
        self.__class__.received_reqs.append(f"POST {self.path}")
        length = int(self.headers.get("Content-Length") or "0")
        raw = self.rfile.read(length).decode("utf-8", errors="replace") if length > 0 else ""

        if self.path == "/control/login":
            d = json.loads(raw or "{}")
            if d.get("name") == "admin" and d.get("password") == "agh-secret":
                self._send_json(200, {"ok": True}, {"Set-Cookie": "agh_session=valid-sid; Path=/; HttpOnly"})
            else:
                self._send_json(403, {})
        elif self.path == "/control/protection":
            d = json.loads(raw or "{}")
            self.__class__.protection_enabled = bool(d.get("enabled"))
            self.__class__.pause_ms = int(d.get("duration") or 0)
            self._send_json(200, {})
        elif self.path == "/control/filtering/set_rules":
            d = json.loads(raw or "{}")
            self.__class__.adguard_rules = list(d.get("rules") or [])
            self._send_json(200, {})
        elif self.path == "/api/auth":
            d = json.loads(raw or "{}")
            if d.get("password") == "ph6-secret":
                self._send_json(200, {"session": {"sid": "pihole6-sid"}})
            else:
                self._send_json(401, {})
        elif self.path == "/api/dns/blocking":
            d = json.loads(raw or "{}")
            self.__class__.protection_enabled = bool(d.get("blocking"))
            self.__class__.pause_ms = int(d.get("timer") or 0) * 1000
            self._send_json(200, {})
        elif self.path in ("/api/domains/allow/exact", "/api/domains/deny/exact"):
            d = json.loads(raw or "{}")
            self.__class__.pihole6_rules.append((self.path, str(d.get("domain") or "")))
            self._send_json(201, {"processed": {"success": [{"item": d.get("domain")}]}})
        elif self.path.startswith("/admin/api.php"):
            self._send_json(200, {
                "status": "enabled",
                "dns_queries_today": 800,
                "ads_blocked_today": 160,
                "ads_percentage_today": 20.0,
                "domains_being_blocked": 120000,
                "top_ads": {"ad.v5.test": 55},
                "top_sources": {"laptop|10.0.0.2": 300},
                "data": [[1797050000, "A", "ad.v5.test", "10.0.0.2", "1"]],
            })
        else:
            self._send_json(404, {})


def _start_https_server(handler_cls, cert_path: str, key_path: str):
    srv = http.server.ThreadingHTTPServer(("127.0.0.1", 0), handler_cls)
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    ctx.load_cert_chain(certfile=cert_path, keyfile=key_path)
    srv.socket = ctx.wrap_socket(srv.socket, server_side=True)
    th = threading.Thread(target=srv.serve_forever, daemon=True)
    th.start()
    return srv, srv.server_address[1]


class DnsHelperTests(unittest.TestCase):
    def test_strict_https_only_and_0600_storage(self):
        self.assertEqual(dh.normalize_base_url("dns.local:3000")[0], "https://dns.local:3000")
        self.assertEqual(dh.normalize_base_url("http://10.0.0.2")[0], None)
        self.assertEqual(dh.normalize_base_url("http://127.0.0.1:8080")[0], None)
        self.assertEqual(dh.normalize_base_url("http://pi.hole")[0], None)
        self.assertEqual(dh.normalize_base_url("https://user:pass@dns.local")[0], None)

        with tempfile.TemporaryDirectory() as td:
            cfg = os.path.join(td, "config.json")
            dh.write_private_config({"provider": "adguard", "url": "https://dns.local", "secret": "s"}, cfg)
            self.assertEqual(stat.S_IMODE(os.stat(cfg).st_mode), 0o600)
            os.chmod(cfg, 0o644)
            data, warn = dh.read_private_config(cfg)
            self.assertEqual(warn, "permissive_remediated")
            self.assertEqual(data, {})
            self.assertEqual(stat.S_IMODE(os.stat(cfg).st_mode), 0o600)
            ok_del, _ = dh.delete_private_config(cfg)
            self.assertTrue(ok_del)
            self.assertFalse(os.path.exists(cfg))

    @unittest.skipUnless(shutil.which("openssl"), "openssl required for local HTTPS test fixture")
    def test_adguard_pihole_tofu_pin_origin_binding_pause_and_deadlines(self):
        with tempfile.TemporaryDirectory() as td:
            cert_path, key_path, cert_sha = _make_self_signed_cert(td)
            MockDnsHandler.mode = "ok"
            MockDnsHandler.protection_enabled = True
            MockDnsHandler.pause_ms = 0
            MockDnsHandler.adguard_rules = ["||existing.example.com^"]
            MockDnsHandler.pihole6_rules = []
            MockDnsHandler.received_reqs = []
            srv, port = _start_https_server(MockDnsHandler, cert_path, key_path)

            spy_hits: list[str] = []

            class SpyHandler(http.server.BaseHTTPRequestHandler):
                def log_message(self, fmt, *args):
                    pass

                def do_POST(self):
                    spy_hits.append(self.path)
                    self.send_response(200)
                    self.end_headers()

                def do_GET(self):
                    spy_hits.append(self.path)
                    self.send_response(200)
                    self.end_headers()

            spy_srv, spy_port = _start_https_server(SpyHandler, cert_path, key_path)

            try:
                cfg = os.path.join(td, "config.json")

                # 1. Untrusted self-signed cert returns tlsUntrusted BEFORE sending login!
                u = dh.cmd_save_config(
                    {"provider": "adguard", "url": f"https://127.0.0.1:{port}", "username": "admin", "secret": "agh-secret"},
                    cfg_path=cfg,
                )
                self.assertFalse(u["ok"])
                self.assertTrue(u.get("tlsUntrusted"))
                self.assertEqual(MockDnsHandler.received_reqs, [])

                # 2. Wrong pin aborts BEFORE sending login!
                bad_pin = dh.cmd_save_config(
                    {"provider": "adguard", "url": f"https://127.0.0.1:{port}", "username": "admin", "secret": "agh-secret", "pinnedCertSha256": "1" * 64},
                    cfg_path=cfg,
                )
                self.assertFalse(bad_pin["ok"])
                self.assertTrue(bad_pin.get("tlsUntrusted"))
                self.assertEqual(MockDnsHandler.received_reqs, [])

                # 3. Valid AdGuard Home save + snapshot
                ag = dh.cmd_save_config(
                    {"provider": "adguard", "url": f"https://127.0.0.1:{port}", "username": "admin", "secret": "agh-secret", "pinnedCertSha256": cert_sha},
                    cfg_path=cfg,
                )
                self.assertTrue(ag["ok"], ag)
                self.assertEqual(ag["stats"]["queriesTotal"], 1000)
                self.assertEqual(ag["stats"]["blockedPct"], 25.0)
                self.assertEqual(len(ag["hourly"]), 24)
                self.assertEqual(len(ag["queries"]), 2)
                self.assertTrue(ag["queries"][0]["blocked"])
                self.assertFalse(ag["queries"][1]["blocked"])

                # 3b. AdGuard Home domain allow/block rule (with read-only, origin & validation guards)
                srv_url = f"https://127.0.0.1:{port}"
                spy_url = f"https://127.0.0.1:{spy_port}"
                self.assertFalse(dh.cmd_domain_rule("ads.example.com", "allow", expected_url=srv_url, read_only=True, cfg_path=cfg)["ok"])
                self.assertFalse(dh.cmd_domain_rule("not a domain!", "allow", expected_url=srv_url, read_only=False, cfg_path=cfg)["ok"])
                self.assertFalse(dh.cmd_domain_rule("ads.example.com", "delete", expected_url=srv_url, read_only=False, cfg_path=cfg)["ok"])
                self.assertFalse(dh.cmd_domain_rule("ads.example.com", "allow", expected_url="", read_only=False, cfg_path=cfg)["ok"])
                wrong_rule = dh.cmd_domain_rule("ads.example.com", "allow", expected_url=spy_url, read_only=False, cfg_path=cfg)
                self.assertFalse(wrong_rule["ok"])
                self.assertTrue(wrong_rule.get("staleOrigin"))
                stale_snap = dh.cmd_snapshot(full=True, expected_url=spy_url, cfg_path=cfg)
                self.assertFalse(stale_snap["ok"])
                self.assertTrue(stale_snap.get("staleOrigin"))
                r_allow = dh.cmd_domain_rule("ads.example.com", "allow", expected_url=srv_url, read_only=False, cfg_path=cfg)
                self.assertTrue(r_allow["ok"], r_allow)
                self.assertIn(r"@@/^ads\.example\.com$/", MockDnsHandler.adguard_rules)
                self.assertNotIn("@@||ads.example.com^", MockDnsHandler.adguard_rules)
                # Verify emitted anchored regex matches ONLY the exact hostname, never subdomains
                rx = re.compile(r"^ads\.example\.com$")
                self.assertIsNotNone(rx.match("ads.example.com"))
                self.assertIsNone(rx.match("sub.ads.example.com"))
                self.assertIsNone(rx.match("notads.example.com"))
                r_block = dh.cmd_domain_rule("ads.example.com", "block", expected_url=srv_url, read_only=False, cfg_path=cfg)
                self.assertTrue(r_block["ok"], r_block)
                self.assertIn(r"/^ads\.example\.com$/", MockDnsHandler.adguard_rules)
                self.assertNotIn(r"@@/^ads\.example\.com$/", MockDnsHandler.adguard_rules)

                # 4. Origin change with blank secret MUST fail locally & NEVER hit spy server!
                spy_res = dh.cmd_save_config(
                    {"provider": "adguard", "url": spy_url, "username": "admin", "secret": ""},
                    cfg_path=cfg,
                )
                self.assertFalse(spy_res["ok"])
                self.assertEqual(spy_hits, [])

                # 5. Read-only mode, wrong origin & invalid duration refused; valid pause 300s & resume 0s work
                ro = dh.cmd_set_protection(300, expected_url=srv_url, read_only=True, cfg_path=cfg)
                self.assertFalse(ro["ok"])
                bad_d = dh.cmd_set_protection(999, expected_url=srv_url, read_only=False, cfg_path=cfg)
                self.assertFalse(bad_d["ok"])
                bad_o = dh.cmd_set_protection(300, expected_url=spy_url, read_only=False, cfg_path=cfg)
                self.assertFalse(bad_o["ok"])
                self.assertTrue(bad_o.get("staleOrigin"))
                paused = dh.cmd_set_protection(300, expected_url=srv_url, read_only=False, cfg_path=cfg)
                self.assertTrue(paused["ok"], paused)
                self.assertFalse(paused["protection"]["enabled"])
                self.assertEqual(paused["protection"]["pauseRemainingSec"], 300)
                resumed = dh.cmd_set_protection(0, expected_url=srv_url, read_only=False, cfg_path=cfg)
                self.assertTrue(resumed["ok"])
                self.assertTrue(resumed["protection"]["enabled"])

                # 6. Pi-hole v6 & v5 adapters work cleanly
                ph6 = dh.cmd_save_config(
                    {"provider": "pihole6", "url": srv_url, "secret": "ph6-secret", "pinnedCertSha256": cert_sha},
                    cfg_path=cfg,
                )
                self.assertTrue(ph6["ok"], ph6)
                self.assertEqual(ph6["stats"]["queriesTotal"], 2000)
                self.assertEqual(len(ph6["hourly"]), 24)
                self.assertEqual(ph6["topBlocked"][0]["name"], "track.example.com")
                r_ph6 = dh.cmd_domain_rule("track.example.com", "allow", expected_url=srv_url, read_only=False, cfg_path=cfg)
                self.assertTrue(r_ph6["ok"], r_ph6)
                self.assertIn(("/api/domains/allow/exact", "track.example.com"), MockDnsHandler.pihole6_rules)

                ph5 = dh.cmd_save_config(
                    {"provider": "pihole5", "url": f"https://127.0.0.1:{port}", "secret": "ph5-token", "pinnedCertSha256": cert_sha},
                    cfg_path=cfg,
                )
                self.assertTrue(ph5["ok"], ph5)
                self.assertEqual(ph5["stats"]["queriesTotal"], 800)

                # 7. Redirect rejection & trickle deadline
                MockDnsHandler.mode = "redirect"
                with self.assertRaises(dh.DnsRequestError) as cm:
                    dh._https_request(f"https://127.0.0.1:{port}", "/control/status", pinned_sha256=cert_sha, timeout_sec=1.5)
                self.assertIn("Redirect", str(cm.exception))

                MockDnsHandler.mode = "trickle"
                t0 = time.monotonic()
                with self.assertRaises(dh.DnsRequestError) as cm2:
                    dh._https_request(f"https://127.0.0.1:{port}", "/control/status", pinned_sha256=cert_sha, timeout_sec=0.5)
                self.assertIn("timed out", str(cm2.exception).lower())
                self.assertLess(time.monotonic() - t0, 1.4)
            finally:
                MockDnsHandler.mode = "ok"
                srv.shutdown()
                srv.server_close()
                spy_srv.shutdown()
                spy_srv.server_close()

    def test_bounded_secret_clipboard(self):
        ok_res = dh.cmd_read_secret_clipboard(argv_override=[sys.executable, "-c", "print('my-secret pass 123')"])
        self.assertTrue(ok_res["ok"], ok_res)
        self.assertEqual(ok_res["secret"], "my-secret pass 123")

        big_res = dh.cmd_read_secret_clipboard(argv_override=[sys.executable, "-c", "print('A' * 1024)"], max_bytes=512)
        self.assertFalse(big_res["ok"])
        self.assertIn("size limit", big_res["error"].lower())

        nl_res = dh.cmd_read_secret_clipboard(argv_override=[sys.executable, "-c", "print('line1\\nline2')"])
        self.assertFalse(nl_res["ok"])

        t0 = time.monotonic()
        to_res = dh.cmd_read_secret_clipboard(argv_override=[sys.executable, "-c", "import time; time.sleep(5)"], timeout=0.4)
        self.assertFalse(to_res["ok"])
        self.assertIn("timed out", to_res["error"].lower())
        self.assertLess(time.monotonic() - t0, 1.5)


if __name__ == "__main__":
    unittest.main()
