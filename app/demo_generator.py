"""Realistic demo traffic generator exercising the real enrichment pipeline."""

from __future__ import annotations

import random
import threading
import time

from .classifier import SiteClassifier
from .dns_cache import DomainResolver
from .models import ProcessInfo
from .state import CaptureState
from .tshark_engine import enrich_packet

DEMO_SCENARIOS = [
    {
        "app": ProcessInfo(pid=4120, name="Google Chrome", binary="chrome", cmdline="/usr/bin/google-chrome --enable-features=WebUIDarkMode"),
        "confidence": "exato",
        "domain": "www.youtube.com",
        "sni": "www.youtube.com",
        "remote_ip": "142.250.219.14",
        "remote_port": 443,
        "local_port": 51432,
        "protocol": "QUIC",
        "transport": "udp",
        "info": "Protected Payload (KP0), Video Stream Segment",
    },
    {
        "app": ProcessInfo(pid=4120, name="Google Chrome", binary="chrome", cmdline="/usr/bin/google-chrome"),
        "domain": "chatgpt.com",
        "sni": "chatgpt.com",
        "remote_ip": "104.18.32.47",
        "remote_port": 443,
        "local_port": 51488,
        "protocol": "TLSv1.3",
        "transport": "tcp",
        "info": "Application Data [SSE Stream]",
    },
    {
        "app": ProcessInfo(pid=5310, name="VS Code", binary="code", cmdline="/usr/share/code/code"),
        "domain": "api.github.com",
        "sni": "api.github.com",
        "remote_ip": "140.82.113.6",
        "remote_port": 443,
        "local_port": 48912,
        "protocol": "TLSv1.3",
        "transport": "tcp",
        "info": "Application Data [GitHub REST API]",
    },
    {
        "app": ProcessInfo(pid=6042, name="Spotify", binary="spotify", cmdline="/opt/spotify/spotify"),
        "domain": "audio-fa.scdn.co",
        "sni": "audio-fa.scdn.co",
        "remote_ip": "104.199.65.12",
        "remote_port": 443,
        "local_port": 39104,
        "protocol": "TLSv1.2",
        "transport": "tcp",
        "info": "Application Data [Audio Chunk]",
    },
    {
        "app": ProcessInfo(pid=7201, name="Discord", binary="Discord", cmdline="/usr/share/discord/Discord"),
        "domain": "gateway.discord.gg",
        "sni": "gateway.discord.gg",
        "remote_ip": "162.159.135.234",
        "remote_port": 443,
        "local_port": 44210,
        "protocol": "TLSv1.3",
        "transport": "tcp",
        "info": "Application Data [WebSocket Heartbeat]",
    },
    {
        "app": ProcessInfo(pid=8110, name="Docker Engine", binary="dockerd", cmdline="/usr/bin/dockerd"),
        "confidence": "porta",
        "domain": "registry-1.docker.io",
        "sni": "registry-1.docker.io",
        "remote_ip": "54.236.113.205",
        "remote_port": 443,
        "local_port": 55002,
        "protocol": "TLSv1.3",
        "transport": "tcp",
        "info": "Application Data [Image Layer Pull]",
    },
    {
        "app": ProcessInfo(pid=9014, name="Telegram", binary="telegram-desktop", cmdline="/usr/bin/telegram-desktop"),
        "confidence": "historico",
        "domain": "venus.web.telegram.org",
        "sni": "venus.web.telegram.org",
        "remote_ip": "149.154.167.91",
        "remote_port": 443,
        "local_port": 46700,
        "protocol": "TLSv1.3",
        "transport": "tcp",
        "info": "Application Data [MTProto]",
    },
    {
        "app": ProcessInfo(pid=4120, name="Google Chrome", binary="chrome", cmdline="/usr/bin/google-chrome"),
        "domain": "www.mercadolivre.com.br",
        "sni": "www.mercadolivre.com.br",
        "remote_ip": "216.137.41.80",
        "remote_port": 443,
        "local_port": 51920,
        "protocol": "TLSv1.3",
        "transport": "tcp",
        "info": "Application Data [HTTPS]",
    },
    {
        "app": ProcessInfo(pid=4120, name="Google Chrome", binary="chrome", cmdline="/usr/bin/google-chrome"),
        "confidence": "exato",
        "domain": "web.whatsapp.com",
        "sni": "web.whatsapp.com",
        "remote_ip": "157.240.222.60",
        "remote_port": 443,
        "local_port": 52010,
        "protocol": "TLSv1.3",
        "transport": "tcp",
        "info": "Application Data [WhatsApp Web]",
    },
    {
        "app": ProcessInfo(pid=4120, name="Google Chrome", binary="chrome", cmdline="/usr/bin/google-chrome"),
        "confidence": "exato",
        "domain": "cdn.example",
        "sni": "tracker.example",
        "remote_ip": "192.0.2.50",
        "remote_port": 443,
        "local_port": 52199,
        "protocol": "TLSv1.3",
        "transport": "tcp",
        "info": "Application Data [CDN Compartilhada - Demo]",
    },
]


class _StaticDemoProcMapper:
    """Lookup adapter returning the scenario (ProcessInfo, confidence) for demo packets."""

    def __init__(self) -> None:
        self._by_port: dict[tuple[str, int], tuple[ProcessInfo, str]] = {}
        for sc in DEMO_SCENARIOS:
            self._by_port[(sc["transport"], sc["local_port"])] = (
                sc["app"],
                sc.get("confidence", "exato"),
            )
        self._by_port[("udp", 53100)] = (
            ProcessInfo(
                pid=912,
                name="systemd-resolved",
                binary="systemd-resolve",
                cmdline="/lib/systemd/systemd-resolved",
            ),
            "exato",
        )

    def lookup(self, protocol: str, local_ip: str, local_port: int | None) -> tuple[ProcessInfo | None, str]:
        if local_port is None:
            return None, "desconhecida"
        proto = "udp" if "udp" in protocol.lower() or "quic" in protocol.lower() else "tcp"
        hit = self._by_port.get((proto, local_port))
        if hit is None:
            return None, "desconhecida"
        return hit


class DemoGenerator:
    """Emits realistic simulated traffic so WireSight can be explored without root/tshark."""

    def __init__(
        self,
        *,
        state: CaptureState,
        resolver: DomainResolver,
        classifier: SiteClassifier,
    ) -> None:
        self._state = state
        self._resolver = resolver
        self._classifier = classifier
        self._proc_mapper = _StaticDemoProcMapper()
        self._local_ips = {"192.168.1.42"}
        self._stop_event = threading.Event()
        self._thread: threading.Thread | None = None
        self._frame = 1

    def start(self) -> None:
        self.stop()
        self._stop_event.clear()
        self._thread = threading.Thread(target=self._run, daemon=True, name="wiresight-demo")
        self._thread.start()
        self._state.set_status(
            running=True,
            demo_active=True,
            interface="demo0",
            last_error="",
            source_mode="demo",
        )

    def stop(self) -> None:
        self._stop_event.set()
        if self._thread is not None and self._thread.is_alive():
            self._thread.join(timeout=1.5)
        self._thread = None

    def _run(self) -> None:
        seen_handshakes: set[str] = set()
        rng = random.Random()

        while not self._stop_event.is_set():
            sc = rng.choice(DEMO_SCENARIOS)
            domain = sc["domain"]
            now = time.time()

            # Emit an initial DNS resolution + TLS ClientHello with SNI the first time
            if domain not in seen_handshakes:
                seen_handshakes.add(domain)
                dns_parsed = {
                    "frame_number": self._frame,
                    "timestamp": now,
                    "length": 118,
                    "protocol": "DNS",
                    "info": f"Standard query response A {domain} -> {sc['remote_ip']}",
                    "protocols_stack": "eth:ip:udp:dns",
                    "transport": "udp",
                    "src_ip": "1.1.1.1",
                    "dst_ip": "192.168.1.42",
                    "src_port": 53,
                    "dst_port": 53100,
                    "tls_sni": "",
                    "http_host": "",
                    "http_method": "",
                    "http_uri": "",
                    "http_user_agent": "",
                    "dns_query": domain,
                    "dns_ips": [sc["remote_ip"]],
                    "dns_cnames": [],
                    "is_dns_response": True,
                    "dns_ttl": 300.0,
                    "eth_src": "00:11:22:33:44:01",
                    "eth_dst": "aa:bb:cc:dd:ee:02",
                }
                self._emit(dns_parsed)
                self._frame += 1

                hello_parsed = {
                    "frame_number": self._frame,
                    "timestamp": now + 0.004,
                    "length": 517,
                    "protocol": sc["protocol"],
                    "info": f"Client Hello (SNI={sc['sni']})",
                    "protocols_stack": f"eth:ip:{sc['transport']}:tls",
                    "transport": sc["transport"],
                    "src_ip": "192.168.1.42",
                    "dst_ip": sc["remote_ip"],
                    "src_port": sc["local_port"],
                    "dst_port": sc["remote_port"],
                    "tls_sni": sc["sni"],
                    "http_host": "",
                    "http_method": "",
                    "http_uri": "",
                    "http_user_agent": "",
                    "dns_query": "",
                    "dns_ips": [],
                    "dns_cnames": [],
                    "is_dns_response": False,
                    "eth_src": "aa:bb:cc:dd:ee:02",
                    "eth_dst": "00:11:22:33:44:01",
                }
                self._emit(hello_parsed)
                self._frame += 1

            # Emit data packet (higher download probability for streaming/apps)
            inbound = rng.random() < 0.72
            length = rng.randint(680, 1460) if inbound else rng.randint(90, 420)
            src_ip = sc["remote_ip"] if inbound else "192.168.1.42"
            dst_ip = "192.168.1.42" if inbound else sc["remote_ip"]
            src_port = sc["remote_port"] if inbound else sc["local_port"]
            dst_port = sc["local_port"] if inbound else sc["remote_port"]

            data_parsed = {
                "frame_number": self._frame,
                "timestamp": time.time(),
                "length": length,
                "protocol": sc["protocol"],
                "info": sc["info"],
                "protocols_stack": f"eth:ip:{sc['transport']}:tls",
                "transport": sc["transport"],
                "src_ip": src_ip,
                "dst_ip": dst_ip,
                "src_port": src_port,
                "dst_port": dst_port,
                "tls_sni": "",
                "http_host": "",
                "http_method": "",
                "http_uri": "",
                "http_user_agent": "",
                "dns_query": "",
                "dns_ips": [],
                "dns_cnames": [],
                "is_dns_response": False,
                "eth_src": "00:11:22:33:44:01" if inbound else "aa:bb:cc:dd:ee:02",
                "eth_dst": "aa:bb:cc:dd:ee:02" if inbound else "00:11:22:33:44:01",
            }
            self._emit(data_parsed)
            self._frame += 1

            self._stop_event.wait(rng.uniform(0.12, 0.36))

    def _emit(self, parsed: dict) -> None:
        event = enrich_packet(
            parsed,
            packet_id=self._state.next_packet_id(),
            local_ips=self._local_ips,
            resolver=self._resolver,
            proc_mapper=self._proc_mapper,  # type: ignore[arg-type]
            classifier=self._classifier,
            trigger_ptr=False,
        )
        self._state.add_packet(event, emit_sse=True)
