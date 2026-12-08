"""Core data models for WireSight."""

from __future__ import annotations

from dataclasses import asdict, dataclass, field
from typing import Any


@dataclass(frozen=True)
class ProcessInfo:
    pid: int
    name: str
    binary: str
    cmdline: str = ""

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


@dataclass(frozen=True)
class SiteIdentity:
    name: str
    hostname: str = ""
    category: str = "Outro"
    color: str = "#64748b"
    source: str = ""

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


@dataclass
class PacketEvent:
    id: int
    frame_number: int
    timestamp: float
    time_str: str
    length: int
    protocol: str
    protocols_stack: str
    direction: str  # "in" | "out" | "local" | "unknown"
    src_ip: str
    dst_ip: str
    src_port: int | None
    dst_port: int | None
    local_ip: str
    remote_ip: str
    local_port: int | None
    remote_port: int | None
    app_name: str
    app_pid: int | None
    app_binary: str
    app_confidence: str = "desconhecida"
    site_name: str = ""
    site_hostname: str = ""
    site_category: str = ""
    site_color: str = "#64748b"
    site_source: str = ""
    sni_check: str = ""  # "" | "confere" | "divergente" | "sem_dns"
    info: str = ""
    tls_sni: str = ""
    http_host: str = ""
    http_method: str = ""
    http_uri: str = ""
    http_user_agent: str = ""
    dns_query: str = ""
    dns_answers: list[str] = field(default_factory=list)
    eth_src: str = ""
    eth_dst: str = ""
    flow_key: str = ""

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


@dataclass
class FlowRecord:
    flow_key: str
    app_name: str
    app_pid: int | None
    site_name: str
    site_hostname: str
    site_category: str
    site_color: str
    site_source: str
    local_ip: str
    local_port: int | None
    remote_ip: str
    remote_port: int | None
    protocol: str
    app_confidence: str = "desconhecida"
    sni_check: str = ""
    packets: int = 0
    bytes_in: int = 0
    bytes_out: int = 0
    first_seen: float = 0.0
    last_seen: float = 0.0

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)
