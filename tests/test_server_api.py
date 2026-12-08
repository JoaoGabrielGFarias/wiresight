import io
import json
import os
import socket
import threading
import time
import unittest
from unittest import mock
import urllib.error
import urllib.request

from app.config import Config
from app.main import create_server, main


class TestWireSightServerAPI(unittest.TestCase):
    def setUp(self) -> None:
        cfg = Config(host="127.0.0.1", port=0)
        self.server, self.app = create_server(cfg)
        self.port = self.server.server_address[1]
        self.base_url = f"http://127.0.0.1:{self.port}"
        self.thread = threading.Thread(target=self.server.serve_forever, daemon=True)
        self.thread.start()

    def tearDown(self) -> None:
        self.app.close()
        self.server.shutdown()
        self.server.server_close()
        self.thread.join(timeout=2.0)

    def _get(self, path: str) -> tuple[int, dict[str, str], bytes]:
        with urllib.request.urlopen(f"{self.base_url}{path}", timeout=4) as resp:
            return resp.status, dict(resp.headers.items()), resp.read()

    def _post_json(self, path: str, payload: dict) -> tuple[int, dict]:
        req = urllib.request.Request(
            f"{self.base_url}{path}",
            data=json.dumps(payload).encode("utf-8"),
            headers={"Content-Type": "application/json"},
            method="POST",
        )
        with urllib.request.urlopen(req, timeout=4) as resp:
            return resp.status, json.loads(resp.read().decode("utf-8"))

    def test_config_defaults_and_strict_resolve_ptr(self) -> None:
        default_cfg = Config()
        self.assertEqual(default_cfg.host, "127.0.0.1")
        self.assertEqual(default_cfg.port, 8765)
        self.assertFalse(default_cfg.resolve_ptr)

        with mock.patch.dict(os.environ, {}, clear=True):
            env_cfg = Config.from_env()
            self.assertEqual(env_cfg.host, "127.0.0.1")
            self.assertEqual(env_cfg.port, 8765)
            self.assertFalse(env_cfg.resolve_ptr)

        with mock.patch.dict(os.environ, {"RESOLVE_PTR": "1"}, clear=True):
            self.assertFalse(Config.from_env().resolve_ptr)

        with mock.patch.dict(os.environ, {"RESOLVE_PTR": "true"}, clear=True):
            self.assertTrue(Config.from_env().resolve_ptr)

    def test_security_headers_host_validation_and_content_types(self) -> None:
        # HEAD / returns 200 with strict CSP and no CORS headers
        head_req = urllib.request.Request(f"{self.base_url}/", method="HEAD")
        with urllib.request.urlopen(head_req, timeout=4) as resp:
            self.assertEqual(resp.status, 200)
            hdrs = {k.lower(): v for k, v in resp.headers.items()}
            self.assertIn("default-src 'self'", hdrs.get("content-security-policy", ""))
            self.assertEqual(hdrs.get("x-content-type-options"), "nosniff")
            self.assertEqual(hdrs.get("referrer-policy"), "no-referrer")
            self.assertFalse(any(k.startswith("access-control-allow-") for k in hdrs))

        # Host rebinding check -> 403
        evil_req = urllib.request.Request(
            f"{self.base_url}/api/status",
            headers={"Host": "evil.com"},
        )
        with self.assertRaises(urllib.error.HTTPError) as ctx:
            urllib.request.urlopen(evil_req, timeout=4)
        self.assertEqual(ctx.exception.code, 403)
        ctx.exception.close()

        # Wrong Content-Type on /api/capture/start -> 415
        bad_start = urllib.request.Request(
            f"{self.base_url}/api/capture/start",
            data=b'{"demo":true}',
            headers={"Content-Type": "text/plain"},
            method="POST",
        )
        with self.assertRaises(urllib.error.HTTPError) as ctx:
            urllib.request.urlopen(bad_start, timeout=4)
        self.assertEqual(ctx.exception.code, 415)
        ctx.exception.close()

        # Wrong Content-Type on /api/pcap -> 415
        bad_pcap = urllib.request.Request(
            f"{self.base_url}/api/pcap",
            data=b"dummy",
            headers={"Content-Type": "application/json"},
            method="POST",
        )
        with self.assertRaises(urllib.error.HTTPError) as ctx:
            urllib.request.urlopen(bad_pcap, timeout=4)
        self.assertEqual(ctx.exception.code, 415)
        ctx.exception.close()

    def test_static_and_demo_capture_and_sse_limit_and_export(self) -> None:
        # 1. Static files
        code, hdrs, html = self._get("/")
        self.assertEqual(code, 200)
        self.assertIn(b"WireSight", html)
        self.assertEqual(hdrs.get("X-Content-Type-Options"), "nosniff")

        code, _, js = self._get("/static/app.js")
        self.assertEqual(code, 200)
        self.assertIn(b"EventSource", js)

        # 2. Status & Interfaces
        code, _, raw_status = self._get("/api/status")
        self.assertEqual(code, 200)
        status = json.loads(raw_status.decode("utf-8"))
        self.assertIn("capabilities", status)
        self.assertFalse(status["running"])

        _, _, raw_ifaces = self._get("/api/interfaces")
        ifaces = json.loads(raw_ifaces.decode("utf-8"))
        self.assertIn("interfaces", ifaces)

        _, _, raw_filtered = self._get("/api/snapshot?app=Desconhecido")
        filtered_snap = json.loads(raw_filtered.decode("utf-8"))
        self.assertEqual(filtered_snap["summary"]["sites"], [])
        self.assertEqual(filtered_snap["summary"]["flows"], [])

        # 3. Start Demo capture
        code, start_res = self._post_json("/api/capture/start", {"demo": True})
        self.assertEqual(code, 200)
        self.assertTrue(start_res["ok"])

        snap = {}
        for _ in range(25):
            _, _, raw_snap = self._get("/api/snapshot?limit=100")
            snap = json.loads(raw_snap.decode("utf-8"))
            if len(snap.get("packets", [])) >= 3:
                break
            time.sleep(0.1)

        self.assertGreaterEqual(len(snap.get("packets", [])), 3)
        self.assertGreaterEqual(len(snap["summary"]["apps"]), 1)
        self.assertGreaterEqual(len(snap["summary"]["sites"]), 1)

        # 4. SSE stream emits init event and enforces 10-subscriber limit
        open_streams = []
        try:
            for _ in range(10):
                sse_resp = urllib.request.urlopen(f"{self.base_url}/api/stream", timeout=4)
                open_streams.append(sse_resp)
                self.assertEqual(sse_resp.status, 200)
                event_line = sse_resp.readline().decode("utf-8").strip()
                data_line = sse_resp.readline().decode("utf-8").strip()
                self.assertEqual(event_line, "event: init")
                self.assertTrue(data_line.startswith("data: "))
                init_payload = json.loads(data_line[6:])
                self.assertIn("packets", init_payload)
                self.assertIn("summary", init_payload)

            # 11th subscriber must receive 503
            with self.assertRaises(urllib.error.HTTPError) as ctx:
                urllib.request.urlopen(f"{self.base_url}/api/stream", timeout=4)
            self.assertEqual(ctx.exception.code, 503)
            ctx.exception.close()
        finally:
            for s in open_streams:
                s.close()

        # 5. Export JSON & CSV: no app_cmdline, every packet has app_confidence
        code, _, exp_json = self._get("/api/export?format=json")
        self.assertEqual(code, 200)
        exported = json.loads(exp_json.decode("utf-8"))
        self.assertIsInstance(exported, list)
        self.assertGreaterEqual(len(exported), 3)
        for pkt in exported:
            self.assertNotIn("app_cmdline", pkt)
            self.assertNotIn("sni_mismatch", pkt)
            self.assertIn("app_confidence", pkt)
            self.assertIn("sni_check", pkt)
            self.assertIn(pkt["sni_check"], {"", "confere", "divergente", "sem_dns"})
            self.assertIn(pkt["app_confidence"], {"exato", "porta", "historico", "desconhecida"})

        code, _, exp_csv = self._get("/api/export?format=csv")
        self.assertEqual(code, 200)
        self.assertIn(b"app_name,app_pid,app_confidence,site_name", exp_csv)
        self.assertIn(b"sni_check", exp_csv)
        self.assertNotIn(b"app_cmdline", exp_csv)

        # 6. Stop & Clear
        code, stop_res = self._post_json("/api/capture/stop", {})
        self.assertEqual(code, 200)
        self.assertFalse(stop_res["status"]["running"])

        code, clr_res = self._post_json("/api/clear", {})
        self.assertEqual(code, 200)
        self.assertTrue(clr_res["ok"])

        _, _, raw_after = self._get("/api/snapshot")
        after = json.loads(raw_after.decode("utf-8"))
        self.assertEqual(after["summary"]["total_packets"], 0)

    def test_status_exposes_runtime_mode_uid_and_warning(self) -> None:
        _, _, raw_status = self._get("/api/status")
        status = json.loads(raw_status.decode("utf-8"))
        self.assertIn("runtime", status)
        rt = status["runtime"]
        self.assertIn(rt["mode"], {"nativo", "container"})
        self.assertIsInstance(rt["in_container"], bool)
        self.assertIsInstance(rt["uid"], int)
        self.assertIsInstance(rt["can_read_other_users"], bool)
        self.assertIsInstance(rt["attribution_limited"], bool)
        self.assertIn(rt["attribution_severity"], {"info", "warn", "ok"})
        self.assertIsInstance(rt["attribution_label"], str)
        self.assertIsInstance(rt["attribution_warning"], str)
        self.assertIsInstance(rt["attribution_tooltip"], str)

        # 1. Native as session's own non-root UID -> neutral/info badge, NO yellow warning
        with mock.patch("app.main.detect_container_runtime", return_value=False):
            with mock.patch("app.main.detect_session_uid", return_value=1000):
                with mock.patch.object(
                    self.app.proc_mapper,
                    "host_pid_status",
                    return_value={
                        "proc_root": "/proc",
                        "uid": 1000,
                        "pid_count_sampled": 25,
                        "host_pids_visible": True,
                        "fd_readable": True,
                        "other_uid_pids": 10,
                        "other_uid_readable_fds": 0,
                        "can_read_other_users": False,
                    },
                ):
                    caps_native = self.app.get_capabilities(refresh=True)
                    nrt = caps_native["runtime"]
                    self.assertEqual(nrt["mode"], "nativo")
                    self.assertEqual(nrt["attribution_severity"], "info")
                    self.assertEqual(nrt["attribution_label"], "Atribuição: processos do UID 1000")
                    self.assertEqual(nrt["attribution_warning"], "")
                    self.assertIn("serviços do sistema", nrt["attribution_tooltip"].lower())

        # 2. Native with UID differing from session UID -> yellow warning
        with mock.patch("app.main.detect_container_runtime", return_value=False):
            with mock.patch("app.main.detect_session_uid", return_value=1000):
                with mock.patch.object(
                    self.app.proc_mapper,
                    "host_pid_status",
                    return_value={
                        "proc_root": "/proc",
                        "uid": 10001,
                        "pid_count_sampled": 25,
                        "host_pids_visible": True,
                        "fd_readable": True,
                        "other_uid_pids": 10,
                        "other_uid_readable_fds": 0,
                        "can_read_other_users": False,
                    },
                ):
                    caps_diff_uid = self.app.get_capabilities(refresh=True)
                    drt = caps_diff_uid["runtime"]
                    self.assertEqual(drt["mode"], "nativo")
                    self.assertEqual(drt["attribution_severity"], "warn")
                    self.assertEqual(
                        drt["attribution_label"],
                        "Atribuição limitada aos processos do UID 10001",
                    )
                    self.assertEqual(
                        drt["attribution_warning"],
                        "Atribuição limitada aos processos do UID 10001",
                    )

        # 3. Container UID 10001 scenario -> yellow warning
        with mock.patch("app.main.detect_container_runtime", return_value=True):
            with mock.patch("app.main.detect_session_uid", return_value=None):
                with mock.patch.object(
                    self.app.proc_mapper,
                    "host_pid_status",
                    return_value={
                        "proc_root": "/proc",
                        "uid": 10001,
                        "pid_count_sampled": 25,
                        "host_pids_visible": True,
                        "fd_readable": True,
                        "other_uid_pids": 10,
                        "other_uid_readable_fds": 0,
                        "can_read_other_users": False,
                    },
                ):
                    caps = self.app.get_capabilities(refresh=True)
                    self.assertEqual(caps["runtime"]["mode"], "container")
                    self.assertEqual(caps["runtime"]["uid"], 10001)
                    self.assertEqual(caps["runtime"]["attribution_severity"], "warn")
                    self.assertTrue(caps["runtime"]["attribution_limited"])
                    self.assertEqual(
                        caps["runtime"]["attribution_warning"],
                        "Atribuição limitada aos processos do UID 10001",
                    )

        # 4. Full access scenario -> ok
        with mock.patch("app.main.detect_container_runtime", return_value=False):
            with mock.patch("app.main.detect_session_uid", return_value=1000):
                with mock.patch.object(
                    self.app.proc_mapper,
                    "host_pid_status",
                    return_value={
                        "proc_root": "/proc",
                        "uid": 0,
                        "pid_count_sampled": 25,
                        "host_pids_visible": True,
                        "fd_readable": True,
                        "other_uid_pids": 10,
                        "other_uid_readable_fds": 10,
                        "can_read_other_users": True,
                    },
                ):
                    caps_full = self.app.get_capabilities(refresh=True)
                    self.assertEqual(caps_full["runtime"]["mode"], "nativo")
                    self.assertEqual(caps_full["runtime"]["attribution_severity"], "ok")
                    self.assertFalse(caps_full["runtime"]["attribution_limited"])
                    self.assertEqual(caps_full["runtime"]["attribution_warning"], "")

    def test_port_in_use_exits_gracefully_with_code_1(self) -> None:
        busy_sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        try:
            busy_sock.bind(("127.0.0.1", 0))
            busy_sock.listen(1)
            busy_port = busy_sock.getsockname()[1]

            stderr_buf = io.StringIO()
            with mock.patch.dict(os.environ, {"HOST": "127.0.0.1", "PORT": str(busy_port)}, clear=False):
                with mock.patch("sys.stderr", stderr_buf):
                    with self.assertRaises(SystemExit) as ctx:
                        main()
            self.assertEqual(ctx.exception.code, 1)
            msg = stderr_buf.getvalue()
            self.assertIn(f"WireSight já está rodando em 127.0.0.1:{busy_port}", msg)
            self.assertIn("docker rm -f wiresight", msg)
            self.assertIn("PORT=", msg)
            self.assertNotIn("Traceback", msg)
        finally:
            busy_sock.close()


if __name__ == "__main__":
    unittest.main()
