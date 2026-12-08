"""HTTP & SSE server entrypoint for WireSight."""

from __future__ import annotations

import csv
import errno
from functools import partial
from http import HTTPStatus
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import io
import json
import mimetypes
import os
import queue
import signal
import sys
import tempfile
from typing import Any
from urllib.parse import parse_qs, urlparse

from .classifier import SiteClassifier
from .config import Config
from .demo_generator import DemoGenerator
from .dns_cache import DomainResolver
from .proc_mapper import ProcSocketMapper, detect_container_runtime, detect_session_uid
from .state import CaptureState
from .tshark_engine import TSharkEngine

STATIC_DIR = os.path.realpath(os.path.join(os.path.dirname(__file__), "static"))

CSP_POLICY = (
    "default-src 'self'; "
    "script-src 'self'; "
    "style-src 'self'; "
    "img-src 'self' data:; "
    "connect-src 'self'; "
    "object-src 'none'; "
    "base-uri 'none'; "
    "frame-ancestors 'none'"
)


class WireSightApp:
    """Owns WireSight runtime components and lifecycle."""

    def __init__(self, config: Config) -> None:
        self.config = config
        self.classifier = SiteClassifier()
        self.resolver = DomainResolver(resolve_ptr=config.resolve_ptr)
        self.proc_mapper = ProcSocketMapper(proc_root=config.proc_root)
        self.state = CaptureState(max_packets=config.max_packets, max_flows=config.max_flows)
        self.engine = TSharkEngine(
            state=self.state,
            resolver=self.resolver,
            proc_mapper=self.proc_mapper,
            classifier=self.classifier,
            listen_port=config.port,
        )
        self.demo = DemoGenerator(
            state=self.state,
            resolver=self.resolver,
            classifier=self.classifier,
        )
        self._capabilities_cache: dict[str, Any] | None = None

    def get_runtime_info(self, proc_status: dict[str, Any] | None = None) -> dict[str, Any]:
        proc = proc_status if proc_status is not None else self.proc_mapper.host_pid_status()
        in_container = detect_container_runtime(proc_root=self.config.proc_root)
        uid = int(proc.get("uid", -1))
        session_uid = detect_session_uid(proc_root=self.config.proc_root)
        can_read_other = bool(proc.get("can_read_other_users", False))
        uid_differs_from_session = session_uid is not None and uid >= 0 and uid != session_uid

        if can_read_other:
            severity = "ok"
            label = "Atribuição: todos os processos"
            warning = ""
            tooltip = "Leitura de sockets em /proc/<pid>/fd disponível para todos os usuários do host."
        elif in_container or uid_differs_from_session:
            severity = "warn"
            label = f"Atribuição limitada aos processos do UID {uid}"
            warning = label
            if in_container:
                tooltip = (
                    f"Executando em container como UID {uid}: processos do host pertencentes a "
                    "outros usuários aparecerão como Desconhecido."
                )
            else:
                tooltip = (
                    f"UID do processo ({uid}) difere do UID da sessão ({session_uid}): processos da "
                    "sua sessão e serviços do sistema aparecerão como Desconhecido."
                )
        else:
            severity = "info"
            label = f"Atribuição: processos do UID {uid}"
            warning = ""
            tooltip = (
                f"Modo nativo sem root: atribui processos do UID {uid}. "
                "Serviços do sistema e processos de outros usuários aparecem como Desconhecido."
            )

        return {
            "mode": "container" if in_container else "nativo",
            "in_container": in_container,
            "uid": uid,
            "session_uid": session_uid,
            "can_read_other_users": can_read_other,
            "attribution_limited": not can_read_other,
            "attribution_severity": severity,
            "attribution_label": label,
            "attribution_warning": warning,
            "attribution_tooltip": tooltip,
        }

    def get_capabilities(self, refresh: bool = False) -> dict[str, Any]:
        if self._capabilities_cache is None or refresh:
            proc_status = self.proc_mapper.host_pid_status()
            self._capabilities_cache = {
                "tshark": self.engine.check_tshark(),
                "proc": proc_status,
                "runtime": self.get_runtime_info(proc_status),
            }
        return self._capabilities_cache

    def attach_status_meta(self, status: dict[str, Any]) -> dict[str, Any]:
        caps = self.get_capabilities()
        status["capabilities"] = caps
        status["runtime"] = caps["runtime"]
        return status

    def start_capture(
        self,
        *,
        interface: str | None = None,
        display_filter: str = "",
        demo: bool = False,
    ) -> tuple[bool, str]:
        self.stop_capture()
        if demo:
            self.demo.start()
            return True, ""
        iface = (interface or self.config.default_interface or "any").strip()
        return self.engine.start_live(interface=iface, display_filter=display_filter)

    def stop_capture(self) -> None:
        self.demo.stop()
        self.engine.stop()
        self.state.set_status(running=False, demo_active=False, source_mode="idle")

    def close(self) -> None:
        self.stop_capture()
        self.resolver.close()
        self.state.close()


class WireSightHandler(BaseHTTPRequestHandler):
    """REST, static asset, and SSE request handler."""

    protocol_version = "HTTP/1.1"

    def __init__(self, *args: Any, wiresight: WireSightApp, **kwargs: Any) -> None:
        self.wiresight = wiresight
        super().__init__(*args, **kwargs)

    def log_message(self, format: str, *args: Any) -> None:  # noqa: A002
        # Suppress noisy per-request logs in stdout.
        return

    def end_headers(self) -> None:
        self.send_header("Content-Security-Policy", CSP_POLICY)
        self.send_header("X-Content-Type-Options", "nosniff")
        self.send_header("Referrer-Policy", "no-referrer")
        super().end_headers()

    def _validate_host_header(self) -> bool:
        actual_port = self.server.server_address[1]
        allowed = {f"127.0.0.1:{actual_port}", f"localhost:{actual_port}"}
        host_hdr = (self.headers.get("Host") or "").strip().lower()
        if host_hdr not in allowed:
            self._send_json(HTTPStatus.FORBIDDEN, {"ok": False, "error": "Cabeçalho Host não permitido"})
            return False
        return True

    def _media_type(self) -> str:
        raw = self.headers.get("Content-Type") or ""
        return raw.split(";", 1)[0].strip().lower()

    def do_HEAD(self) -> None:  # noqa: N802
        if not self._validate_host_header():
            return
        self._dispatch_get(send_body=False)

    def do_GET(self) -> None:  # noqa: N802
        if not self._validate_host_header():
            return
        self._dispatch_get(send_body=True)

    def _dispatch_get(self, *, send_body: bool) -> None:
        parsed = urlparse(self.path)
        path = parsed.path
        qs = parse_qs(parsed.query)

        if path == "/" or path == "/index.html":
            self._serve_static("index.html", send_body=send_body)
            return
        if path.startswith("/static/"):
            rel = path[len("/static/"):]
            self._serve_static(rel, send_body=send_body)
            return

        if path == "/api/status":
            status = self.wiresight.attach_status_meta(self.wiresight.state.get_status())
            self._send_json(HTTPStatus.OK, status, send_body=send_body)
            return

        if path == "/api/interfaces":
            self._send_json(HTTPStatus.OK, self.wiresight.engine.list_interfaces(), send_body=send_body)
            return

        if path == "/api/snapshot":
            limit_raw = _first_qs(qs, "limit", "400")
            try:
                limit = max(1, min(3000, int(limit_raw)))
            except ValueError:
                limit = 400
            snap = self.wiresight.state.get_snapshot(
                q=_first_qs(qs, "q"),
                app=_first_qs(qs, "app"),
                site=_first_qs(qs, "site"),
                proto=_first_qs(qs, "proto"),
                limit=limit,
            )
            self.wiresight.attach_status_meta(snap["status"])
            self._send_json(HTTPStatus.OK, snap, send_body=send_body)
            return

        if path == "/api/export":
            fmt = _first_qs(qs, "format", "json").lower()
            self._handle_export(fmt, send_body=send_body)
            return

        if path == "/api/stream":
            if not send_body:
                self._send_json(HTTPStatus.METHOD_NOT_ALLOWED, {"error": "Use GET para /api/stream"}, send_body=False)
                return
            self._handle_sse()
            return

        self._send_json(HTTPStatus.NOT_FOUND, {"error": "Endpoint não encontrado"}, send_body=send_body)

    def do_POST(self) -> None:  # noqa: N802
        if not self._validate_host_header():
            return
        parsed = urlparse(self.path)
        path = parsed.path
        qs = parse_qs(parsed.query)

        if path == "/api/capture/start":
            if self._media_type() != "application/json":
                self._send_json(
                    HTTPStatus.UNSUPPORTED_MEDIA_TYPE,
                    {"ok": False, "error": "Content-Type deve ser application/json"},
                )
                return
            body, err = self._read_json_body()
            if err:
                self._send_json(HTTPStatus.BAD_REQUEST, {"ok": False, "error": err})
                return
            iface = str(body.get("interface") or self.wiresight.config.default_interface)
            display_filter = str(body.get("display_filter") or "")
            demo = bool(body.get("demo", False))
            ok, msg = self.wiresight.start_capture(
                interface=iface,
                display_filter=display_filter,
                demo=demo,
            )
            code = HTTPStatus.OK if ok else HTTPStatus.BAD_REQUEST
            self._send_json(code, {"ok": ok, "error": msg, "status": self.wiresight.state.get_status()})
            return

        if path == "/api/capture/stop":
            self.wiresight.stop_capture()
            self._send_json(HTTPStatus.OK, {"ok": True, "status": self.wiresight.state.get_status()})
            return

        if path == "/api/clear":
            self.wiresight.state.clear()
            self.wiresight.resolver.clear()
            self._send_json(HTTPStatus.OK, {"ok": True})
            return

        if path == "/api/pcap":
            if self._media_type() != "application/octet-stream":
                self._send_json(
                    HTTPStatus.UNSUPPORTED_MEDIA_TYPE,
                    {"ok": False, "error": "Content-Type deve ser application/octet-stream"},
                )
                return
            self._handle_pcap_upload(qs)
            return

        self._send_json(HTTPStatus.NOT_FOUND, {"error": "Endpoint não encontrado"})

    def _serve_static(self, rel_path: str, *, send_body: bool = True) -> None:
        clean_rel = rel_path.lstrip("/").replace("\\", "/")
        candidate = os.path.realpath(os.path.join(STATIC_DIR, clean_rel))
        if not candidate.startswith(STATIC_DIR + os.sep) and candidate != STATIC_DIR:
            self._send_json(HTTPStatus.FORBIDDEN, {"error": "Acesso negado"}, send_body=send_body)
            return
        if not os.path.isfile(candidate):
            self._send_json(HTTPStatus.NOT_FOUND, {"error": "Arquivo não encontrado"}, send_body=send_body)
            return

        ctype, _ = mimetypes.guess_type(candidate)
        if candidate.endswith(".js"):
            ctype = "application/javascript; charset=utf-8"
        elif candidate.endswith(".css"):
            ctype = "text/css; charset=utf-8"
        elif candidate.endswith(".html"):
            ctype = "text/html; charset=utf-8"
        elif not ctype:
            ctype = "application/octet-stream"

        with open(candidate, "rb") as f:
            data = f.read()

        try:
            self.send_response(HTTPStatus.OK)
            self.send_header("Content-Type", ctype)
            self.send_header("Content-Length", str(len(data)))
            self.send_header("Cache-Control", "no-cache")
            self.end_headers()
            if send_body:
                self.wfile.write(data)
        except (BrokenPipeError, ConnectionResetError):
            pass

    def _handle_sse(self) -> None:
        sub_q = self.wiresight.state.subscribe()
        if sub_q is None:
            self._send_json(
                HTTPStatus.SERVICE_UNAVAILABLE,
                {"ok": False, "error": "Limite de assinantes SSE atingido (máximo 10)."},
            )
            return

        try:
            self.send_response(HTTPStatus.OK)
            self.send_header("Content-Type", "text/event-stream; charset=utf-8")
            self.send_header("Cache-Control", "no-cache")
            self.send_header("Connection", "keep-alive")
            self.send_header("X-Accel-Buffering", "no")
            self.end_headers()
        except (BrokenPipeError, ConnectionResetError):
            self.wiresight.state.unsubscribe(sub_q)
            return

        try:
            init_snap = self.wiresight.state.get_snapshot(limit=400)
            self.wiresight.attach_status_meta(init_snap["status"])
            self._write_sse_event("init", json.dumps(init_snap))

            while True:
                try:
                    event_name, payload = sub_q.get(timeout=12.0)
                    self._write_sse_event(event_name, payload)
                except queue.Empty:
                    self.wfile.write(b": ping\n\n")
                    self.wfile.flush()
        except (BrokenPipeError, ConnectionResetError, OSError):
            pass
        finally:
            self.wiresight.state.unsubscribe(sub_q)

    def _write_sse_event(self, event_name: str, payload: str) -> None:
        msg = f"event: {event_name}\ndata: {payload}\n\n".encode("utf-8")
        self.wfile.write(msg)
        self.wfile.flush()

    def _handle_export(self, fmt: str, *, send_body: bool = True) -> None:
        packets = self.wiresight.state.get_packets_for_export()
        if fmt == "csv":
            buf = io.StringIO()
            fieldnames = [
                "id", "frame_number", "time_str", "direction", "app_name", "app_pid",
                "app_confidence", "site_name", "site_hostname", "site_category", "site_source",
                "sni_check", "src_ip", "src_port", "dst_ip", "dst_port", "protocol",
                "length", "http_uri", "info",
            ]
            writer = csv.DictWriter(buf, fieldnames=fieldnames, extrasaction="ignore")
            writer.writeheader()
            for pkt in packets:
                writer.writerow(pkt)
            raw = buf.getvalue().encode("utf-8")
            ctype = "text/csv; charset=utf-8"
            ext = "csv"
        else:
            raw = json.dumps(packets, ensure_ascii=False, indent=2).encode("utf-8")
            ctype = "application/json; charset=utf-8"
            ext = "json"

        try:
            self.send_response(HTTPStatus.OK)
            self.send_header("Content-Type", ctype)
            self.send_header("Content-Disposition", f'attachment; filename="wiresight-captura.{ext}"')
            self.send_header("Content-Length", str(len(raw)))
            self.end_headers()
            if send_body:
                self.wfile.write(raw)
        except (BrokenPipeError, ConnectionResetError):
            pass

    def _handle_pcap_upload(self, qs: dict[str, list[str]]) -> None:
        content_len_str = self.headers.get("Content-Length", "0")
        try:
            content_len = int(content_len_str)
        except ValueError:
            self._send_json(HTTPStatus.BAD_REQUEST, {"ok": False, "error": "Content-Length inválido"})
            return

        if content_len <= 0:
            self._send_json(HTTPStatus.BAD_REQUEST, {"ok": False, "error": "Arquivo PCAP vazio"})
            return
        if content_len > self.wiresight.config.max_pcap_bytes:
            self._send_json(HTTPStatus.REQUEST_ENTITY_TOO_LARGE, {"ok": False, "error": "Arquivo excede o limite de 50 MB"})
            return

        raw = self.rfile.read(content_len)
        filename = _first_qs(qs, "filename", "capture.pcapng")
        suffix = ".pcapng" if filename.lower().endswith(".pcapng") else ".pcap"
        display_filter = _first_qs(qs, "display_filter", "")

        tmp_path = ""
        try:
            with tempfile.NamedTemporaryFile(delete=False, suffix=suffix, prefix="wiresight-") as tmp:
                tmp.write(raw)
                tmp_path = tmp.name
            count, err = self.wiresight.engine.analyze_pcap(tmp_path, display_filter=display_filter)
        finally:
            if tmp_path and os.path.exists(tmp_path):
                try:
                    os.unlink(tmp_path)
                except OSError:
                    pass

        if err:
            self._send_json(HTTPStatus.BAD_REQUEST, {"ok": False, "error": err})
            return

        snap = self.wiresight.state.get_snapshot(limit=400)
        self.wiresight.attach_status_meta(snap["status"])
        self._send_json(HTTPStatus.OK, {"ok": True, "imported_packets": count, "snapshot": snap})

    def _read_json_body(self) -> tuple[dict[str, Any], str]:
        length_str = self.headers.get("Content-Length", "0")
        try:
            length = int(length_str)
        except ValueError:
            return {}, "Content-Length inválido"
        if length <= 0:
            return {}, ""
        if length > 1024 * 1024:
            return {}, "Payload JSON muito grande"
        raw = self.rfile.read(length)
        try:
            data = json.loads(raw.decode("utf-8"))
        except (UnicodeDecodeError, json.JSONDecodeError):
            return {}, "JSON inválido"
        if not isinstance(data, dict):
            return {}, "Objeto JSON esperado"
        return data, ""

    def _send_json(self, status: HTTPStatus, payload: Any, *, send_body: bool = True) -> None:
        raw = json.dumps(payload, ensure_ascii=False).encode("utf-8")
        try:
            self.send_response(status)
            self.send_header("Content-Type", "application/json; charset=utf-8")
            self.send_header("Content-Length", str(len(raw)))
            self.send_header("Cache-Control", "no-store")
            self.end_headers()
            if send_body:
                self.wfile.write(raw)
        except (BrokenPipeError, ConnectionResetError):
            pass


class WireSightServer(ThreadingHTTPServer):
    daemon_threads = True
    allow_reuse_address = True


def _first_qs(qs: dict[str, list[str]], key: str, default: str = "") -> str:
    vals = qs.get(key)
    if not vals:
        return default
    return vals[0]


def create_server(config: Config) -> tuple[WireSightServer, WireSightApp]:
    app = WireSightApp(config)
    handler_cls = partial(WireSightHandler, wiresight=app)
    try:
        server = WireSightServer((config.host, config.port), handler_cls)
    except OSError:
        app.close()
        raise
    app.engine.set_listen_port(server.server_address[1])
    return server, app


def main() -> None:
    config = Config.from_env()
    if config.host not in {"127.0.0.1", "localhost"}:
        print(
            f"[AVISO] HOST={config.host!r} expõe a interface do WireSight fora de localhost (127.0.0.1). "
            "Qualquer máquina na rede alcançável poderá visualizar metadados de tráfego.",
            file=sys.stderr,
            flush=True,
        )
    if hasattr(os, "geteuid") and os.geteuid() == 0:
        print(
            "[AVISO] WireSight está rodando como root (UID 0). "
            "Recomenda-se executar como usuário comum pertencente ao grupo 'wireshark' "
            "(dumpcap com capabilities), reduzindo a superfície de ataque.",
            file=sys.stderr,
            flush=True,
        )

    try:
        server, app = create_server(config)
    except OSError as exc:
        if exc.errno == errno.EADDRINUSE:
            print(
                f"WireSight já está rodando em {config.host}:{config.port} "
                "(talvez o container Docker: docker rm -f wiresight). "
                "Feche a outra instância ou use PORT=<outra>.",
                file=sys.stderr,
                flush=True,
            )
            sys.exit(1)
        raise

    if config.demo_mode:
        app.start_capture(demo=True)

    def _shutdown_handler(_signum: int, _frame: Any) -> None:
        raise KeyboardInterrupt

    signal.signal(signal.SIGTERM, _shutdown_handler)
    signal.signal(signal.SIGINT, _shutdown_handler)

    print(f"WireSight escutando em http://{config.host}:{config.port}", flush=True)
    try:
        server.serve_forever(poll_interval=0.5)
    except KeyboardInterrupt:
        pass
    finally:
        app.close()
        server.server_close()


if __name__ == "__main__":
    main()
