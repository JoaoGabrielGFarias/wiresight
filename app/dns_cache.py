"""Real-time DNS snooping cache, flow SNI table, and async reverse-DNS PTR resolver."""

from __future__ import annotations

from collections import OrderedDict
from concurrent.futures import ThreadPoolExecutor
import ipaddress
import socket
import threading
import time

from .classifier import extract_literal_ip, normalize_hostname

MAX_DNS_TTL = 3600.0

SOURCE_PRIORITY = {
    "SNI": 5,
    "HTTP": 4,
    "DNS": 3,
    "PTR": 1,
}


class DomainResolver:
    """Thread-safe cache mapping IPs and 5-tuple flows to hostnames/domains."""

    def __init__(
        self,
        # PTR desativado por padrão: consultas reversas podem alertar o dono de um IP
        # investigado e geram ruído adicional no servidor DNS configurado.
        resolve_ptr: bool = False,
        max_ip_entries: int = 8192,
        max_flow_entries: int = 8192,
        dns_ttl: float = MAX_DNS_TTL,
        negative_ptr_ttl: float = 300.0,
        ptr_ttl: float = 1800.0,
    ) -> None:
        self._resolve_ptr = resolve_ptr
        self._max_ip_entries = max_ip_entries
        self._max_flow_entries = max_flow_entries
        self._dns_ttl = min(MAX_DNS_TTL, max(0.01, dns_ttl))
        self._negative_ptr_ttl = negative_ptr_ttl
        self._ptr_ttl = ptr_ttl

        self._lock = threading.Lock()
        # ip -> (hostname, source, expires_at)
        self._ip_cache: OrderedDict[str, tuple[str, str, float]] = OrderedDict()
        # ip -> {dns_domain: expires_at} (mantido separado de SNI/HTTP para detectar divergências)
        self._dns_by_ip: OrderedDict[str, dict[str, float]] = OrderedDict()
        # ip -> expires_at for negative PTR cache
        self._neg_ptr: dict[str, float] = {}
        # ips currently queued/running PTR resolution
        self._pending_ptr: set[str] = set()
        # flow_key -> (hostname, source, updated_at)
        self._flow_cache: OrderedDict[str, tuple[str, str, float]] = OrderedDict()

        self._executor: ThreadPoolExecutor | None = (
            ThreadPoolExecutor(max_workers=4, thread_name_prefix="wiresight-ptr")
            if resolve_ptr
            else None
        )

    def clear(self) -> None:
        with self._lock:
            self._ip_cache.clear()
            self._dns_by_ip.clear()
            self._neg_ptr.clear()
            self._flow_cache.clear()

    def close(self) -> None:
        if self._executor is not None:
            self._executor.shutdown(wait=False, cancel_futures=True)

    def record_dns_response(
        self,
        query_name: str,
        ips: list[str],
        ttl: float | None = None,
        cnames: list[str] | None = None,
    ) -> None:
        if extract_literal_ip(query_name) is not None:
            return
        clean_host = normalize_hostname(query_name)
        if not clean_host:
            return
        if ttl is not None:
            effective_ttl = min(MAX_DNS_TTL, max(0.01, float(ttl)))
        else:
            effective_ttl = self._dns_ttl
        expires_at = time.time() + effective_ttl
        clean_cnames = [
            normalize_hostname(c)
            for c in (cnames or [])
            if normalize_hostname(c) and extract_literal_ip(c) is None
        ]
        for raw_ip in ips:
            ip = raw_ip.strip()
            if not ip:
                continue
            self._set_ip_entry(ip, clean_host, "DNS", expires_at)
            self._record_dns_domain(ip, clean_host, expires_at)
            for cname in clean_cnames:
                self._record_dns_domain(ip, cname, expires_at)

    def _record_dns_domain(self, ip: str, hostname: str, expires_at: float) -> None:
        now = time.time()
        with self._lock:
            domains = self._dns_by_ip.get(ip)
            if domains is None:
                domains = {}
                self._dns_by_ip[ip] = domains
            else:
                domains = {k: v for k, v in domains.items() if v > now}
                self._dns_by_ip[ip] = domains
            domains[hostname] = expires_at
            self._dns_by_ip.move_to_end(ip)
            while len(self._dns_by_ip) > self._max_ip_entries:
                self._dns_by_ip.popitem(last=False)

    def lookup_dns_domains(self, ip: str) -> list[str]:
        clean_ip = ip.strip()
        if not clean_ip:
            return []
        now = time.time()
        with self._lock:
            domains = self._dns_by_ip.get(clean_ip)
            if not domains:
                return []
            valid = {k: v for k, v in domains.items() if v > now}
            if not valid:
                del self._dns_by_ip[clean_ip]
                return []
            self._dns_by_ip[clean_ip] = valid
            self._dns_by_ip.move_to_end(clean_ip)
            return list(valid.keys())

    def record_host_for_ip(
        self,
        ip: str,
        hostname: str,
        source: str,
        ttl: float | None = None,
    ) -> None:
        if extract_literal_ip(hostname) is not None:
            return
        clean_ip = ip.strip()
        clean_host = normalize_hostname(hostname)
        if not clean_ip or not clean_host:
            return
        effective_ttl = ttl if ttl is not None else self._dns_ttl
        self._set_ip_entry(clean_ip, clean_host, source, time.time() + effective_ttl)

    def record_flow_host(self, flow_key: str, hostname: str, source: str) -> None:
        if extract_literal_ip(hostname) is not None:
            return
        clean_host = normalize_hostname(hostname)
        if not flow_key or not clean_host:
            return
        now = time.time()
        with self._lock:
            existing = self._flow_cache.get(flow_key)
            if existing is not None:
                _, existing_src, _ = existing
                if SOURCE_PRIORITY.get(existing_src, 0) > SOURCE_PRIORITY.get(source, 0):
                    self._flow_cache.move_to_end(flow_key)
                    return
            self._flow_cache[flow_key] = (clean_host, source, now)
            self._flow_cache.move_to_end(flow_key)
            while len(self._flow_cache) > self._max_flow_entries:
                self._flow_cache.popitem(last=False)

    def lookup_flow_host(self, flow_key: str) -> tuple[str, str]:
        if not flow_key:
            return "", ""
        with self._lock:
            entry = self._flow_cache.get(flow_key)
            if entry is None:
                return "", ""
            self._flow_cache.move_to_end(flow_key)
            return entry[0], entry[1]

    def lookup_ip(self, ip: str, trigger_ptr: bool = True) -> tuple[str, str]:
        clean_ip = ip.strip()
        if not clean_ip:
            return "", ""
        now = time.time()
        should_schedule = False

        with self._lock:
            entry = self._ip_cache.get(clean_ip)
            if entry is not None:
                hostname, source, expires_at = entry
                if expires_at > now:
                    self._ip_cache.move_to_end(clean_ip)
                    return hostname, source
                del self._ip_cache[clean_ip]

            if trigger_ptr and self._executor is not None:
                neg_exp = self._neg_ptr.get(clean_ip, 0.0)
                if neg_exp <= now and clean_ip not in self._pending_ptr and self._is_public_ip(clean_ip):
                    self._pending_ptr.add(clean_ip)
                    should_schedule = True

        if should_schedule and self._executor is not None:
            try:
                self._executor.submit(self._resolve_ptr_worker, clean_ip)
            except RuntimeError:
                with self._lock:
                    self._pending_ptr.discard(clean_ip)

        return "", ""

    def _set_ip_entry(self, ip: str, hostname: str, source: str, expires_at: float) -> None:
        now = time.time()
        with self._lock:
            existing = self._ip_cache.get(ip)
            if existing is not None:
                _, existing_src, existing_exp = existing
                if existing_exp > now and SOURCE_PRIORITY.get(existing_src, 0) > SOURCE_PRIORITY.get(source, 0):
                    # Preserve higher-priority DNS/SNI over PTR, unless updating same/higher priority.
                    return
            self._ip_cache[ip] = (hostname, source, expires_at)
            self._ip_cache.move_to_end(ip)
            self._neg_ptr.pop(ip, None)
            while len(self._ip_cache) > self._max_ip_entries:
                self._ip_cache.popitem(last=False)

    def _resolve_ptr_worker(self, ip: str) -> None:
        try:
            host, _, _ = socket.gethostbyaddr(ip)
            clean_host = normalize_hostname(host)
            if clean_host and clean_host != ip:
                self._set_ip_entry(ip, clean_host, "PTR", time.time() + self._ptr_ttl)
            else:
                with self._lock:
                    self._neg_ptr[ip] = time.time() + self._negative_ptr_ttl
        except (OSError, socket.herror, socket.gaierror):
            with self._lock:
                self._neg_ptr[ip] = time.time() + self._negative_ptr_ttl
        finally:
            with self._lock:
                self._pending_ptr.discard(ip)

    @staticmethod
    def _is_public_ip(ip: str) -> bool:
        try:
            addr = ipaddress.ip_address(ip)
        except ValueError:
            return False
        return not (
            addr.is_private
            or addr.is_loopback
            or addr.is_multicast
            or addr.is_link_local
            or addr.is_reserved
            or addr.is_unspecified
        )
