"""Configuration loaded from environment variables."""

from __future__ import annotations

import os
from dataclasses import dataclass


def _parse_bool_strict_true(value: str | None) -> bool:
    if value is None:
        return False
    return value.strip().lower() == "true"


def _parse_bool(value: str | None, default: bool) -> bool:
    if value is None:
        return default
    return value.strip().lower() in {"1", "true", "yes", "on", "sim"}


def _parse_int(value: str | None, default: int, minimum: int = 1) -> int:
    if value is None:
        return default
    try:
        parsed = int(value.strip())
        return max(minimum, parsed)
    except ValueError:
        return default


@dataclass(frozen=True)
class Config:
    host: str = "127.0.0.1"
    port: int = 8765
    default_interface: str = "any"
    max_packets: int = 3000
    max_flows: int = 1000
    proc_root: str = "/proc"
    # Desativado por padrão: consultas DNS reverso (PTR) podem alertar o dono de um IP
    # investigado via logs do DNS autoritativo e geram ruído adicional no servidor DNS.
    resolve_ptr: bool = False
    demo_mode: bool = False
    max_pcap_bytes: int = 50 * 1024 * 1024

    @classmethod
    def from_env(cls) -> "Config":
        return cls(
            host=os.environ.get("HOST", "127.0.0.1").strip() or "127.0.0.1",
            port=_parse_int(os.environ.get("PORT"), 8765, minimum=1),
            default_interface=os.environ.get("DEFAULT_INTERFACE", "any").strip() or "any",
            max_packets=_parse_int(os.environ.get("MAX_PACKETS"), 3000, minimum=100),
            max_flows=_parse_int(os.environ.get("MAX_FLOWS"), 1000, minimum=50),
            proc_root=os.environ.get("PROC_ROOT", "/proc").strip() or "/proc",
            resolve_ptr=_parse_bool_strict_true(os.environ.get("RESOLVE_PTR")),
            demo_mode=_parse_bool(os.environ.get("DEMO_MODE"), False),
        )
