"""Thread-safe capture state, live aggregations, and SSE pub/sub broker."""

from __future__ import annotations

from collections import OrderedDict, deque
import json
import queue
import threading
import time
from typing import Any

from .models import FlowRecord, PacketEvent


CONFIDENCE_RANK = {
    "exato": 3,
    "porta": 2,
    "historico": 1,
    "desconhecida": 0,
}

SNI_FLOW_RANK = {
    "confere": 3,
    "divergente": 2,
    "sem_dns": 1,
    "": 0,
}


def _norm_app_name(name: str | None) -> str:
    clean = (name or "").strip()
    return clean if clean else "Desconhecido"


class CaptureState:
    """Stores captured packets, live aggregates, and broadcasts SSE events."""

    def __init__(
        self,
        max_packets: int = 3000,
        max_flows: int = 1000,
        max_subscribers: int = 10,
    ) -> None:
        self._max_packets = max_packets
        self._max_flows = max_flows
        self._max_subscribers = max_subscribers
        self._lock = threading.Lock()

        self._packets: deque[dict[str, Any]] = deque(maxlen=max_packets)
        self._pending_sse_packets: list[dict[str, Any]] = []
        self._next_id = 1
        self._total_packets = 0
        self._total_bytes = 0

        # Aggregations
        # app_name -> stats dict
        self._apps: dict[str, dict[str, Any]] = {}
        # site_name -> stats dict
        self._sites: dict[str, dict[str, Any]] = {}
        # flow_key -> FlowRecord
        self._flows: OrderedDict[str, FlowRecord] = OrderedDict()
        # protocol -> {"packets": int, "bytes": int}
        self._protocols: dict[str, dict[str, int]] = {}
        # epoch_sec -> {"ts": int, "bytes_in": int, "bytes_out": int, "packets": int}
        self._timeline: OrderedDict[int, dict[str, int]] = OrderedDict()

        # Status metadata
        self._running = False
        self._demo_active = False
        self._active_interface = "any"
        self._display_filter = ""
        self._last_error = ""
        self._source_mode = "idle"  # "idle" | "live" | "demo" | "pcap"

        # SSE subscribers
        self._sub_lock = threading.Lock()
        self._subscribers: list[queue.Queue[tuple[str, str]]] = []
        self._stop_event = threading.Event()
        self._flusher_thread = threading.Thread(
            target=self._flush_loop,
            daemon=True,
            name="wiresight-sse-flusher",
        )
        self._flusher_thread.start()

    @property
    def max_packets(self) -> int:
        return self._max_packets

    def close(self) -> None:
        self._stop_event.set()

    def next_packet_id(self) -> int:
        with self._lock:
            pid = self._next_id
            self._next_id += 1
            return pid

    def set_status(
        self,
        *,
        running: bool | None = None,
        demo_active: bool | None = None,
        interface: str | None = None,
        display_filter: str | None = None,
        last_error: str | None = None,
        source_mode: str | None = None,
    ) -> None:
        with self._lock:
            if running is not None:
                self._running = running
            if demo_active is not None:
                self._demo_active = demo_active
            if interface is not None:
                self._active_interface = interface
            if display_filter is not None:
                self._display_filter = display_filter
            if last_error is not None:
                self._last_error = last_error
            if source_mode is not None:
                self._source_mode = source_mode
            status_payload = self._status_dict_locked()
        self._broadcast("status", json.dumps(status_payload))

    def get_status(self) -> dict[str, Any]:
        with self._lock:
            return self._status_dict_locked()

    def _status_dict_locked(self) -> dict[str, Any]:
        return {
            "running": self._running,
            "demo_active": self._demo_active,
            "interface": self._active_interface,
            "display_filter": self._display_filter,
            "last_error": self._last_error,
            "source_mode": self._source_mode,
            "total_packets": self._total_packets,
            "total_bytes": self._total_bytes,
            "buffered_packets": len(self._packets),
        }

    def clear(self) -> None:
        with self._lock:
            self._packets.clear()
            self._pending_sse_packets.clear()
            self._next_id = 1
            self._total_packets = 0
            self._total_bytes = 0
            self._apps.clear()
            self._sites.clear()
            self._flows.clear()
            self._protocols.clear()
            self._timeline.clear()
            self._last_error = ""
            summary = self._summary_locked()
        self._broadcast("summary", json.dumps(summary))

    def add_packet(self, event: PacketEvent, emit_sse: bool = True) -> None:
        pkt_dict = event.to_dict()
        with self._lock:
            self._packets.append(pkt_dict)
            if emit_sse:
                self._pending_sse_packets.append(pkt_dict)
            self._total_packets += 1
            self._total_bytes += event.length

            self._update_app_agg_locked(event)
            self._update_site_agg_locked(event)
            self._update_flow_locked(event)
            self._update_protocol_locked(event)
            self._update_timeline_locked(event)

    def _update_app_agg_locked(self, event: PacketEvent) -> None:
        key = _norm_app_name(event.app_name)
        agg = self._apps.get(key)
        if agg is None:
            agg = {
                "name": key,
                "pid": event.app_pid,
                "binary": event.app_binary,
                "confidence": event.app_confidence,
                "packets": 0,
                "bytes_in": 0,
                "bytes_out": 0,
                "sites": {},
                "last_seen": event.timestamp,
            }
            self._apps[key] = agg
        if event.app_pid and not agg["pid"]:
            agg["pid"] = event.app_pid
        if event.app_binary and not agg["binary"]:
            agg["binary"] = event.app_binary
        if CONFIDENCE_RANK.get(event.app_confidence, 0) > CONFIDENCE_RANK.get(agg["confidence"], 0):
            agg["confidence"] = event.app_confidence
        agg["packets"] += 1
        if event.direction == "in":
            agg["bytes_in"] += event.length
        else:
            agg["bytes_out"] += event.length
        agg["last_seen"] = max(agg["last_seen"], event.timestamp)
        if event.site_name:
            agg["sites"][event.site_name] = agg["sites"].get(event.site_name, 0) + event.length

    @staticmethod
    def _site_agg_key(event: PacketEvent) -> str:
        # Fallback entries without a resolved domain/service name are keyed by the
        # remote (IP, port) endpoint so inbound and outbound packets always aggregate together.
        is_fallback = (
            event.site_source in {"IP", "IP Privado", "IP Local", "IP Multicast", ""}
            or event.site_source.startswith("Porta ")
        )
        if event.remote_ip and is_fallback:
            return f"ep:{event.remote_ip}:{event.remote_port or 0}"
        return f"name:{event.site_name or 'Desconhecido'}"

    def _update_site_agg_locked(self, event: PacketEvent) -> None:
        key = self._site_agg_key(event)
        agg = self._sites.get(key)
        if agg is None:
            agg = {
                "name": event.site_name or "Desconhecido",
                "category": event.site_category,
                "color": event.site_color,
                "hostnames": set(),
                "sources": set(),
                "sni_check": "",
                "apps": {},
                "packets": 0,
                "bytes_in": 0,
                "bytes_out": 0,
                "last_seen": event.timestamp,
            }
            self._sites[key] = agg
        agg["packets"] += 1
        if event.sni_check == "divergente":
            agg["sni_check"] = "divergente"
        elif event.sni_check and agg["sni_check"] != "divergente":
            if SNI_FLOW_RANK.get(event.sni_check, 0) > SNI_FLOW_RANK.get(agg["sni_check"], 0):
                agg["sni_check"] = event.sni_check
        if event.direction == "in":
            agg["bytes_in"] += event.length
        else:
            agg["bytes_out"] += event.length
        agg["last_seen"] = max(agg["last_seen"], event.timestamp)
        if event.site_hostname and len(agg["hostnames"]) < 12:
            agg["hostnames"].add(event.site_hostname)
        if event.site_source:
            agg["sources"].add(event.site_source)
        app_key = _norm_app_name(event.app_name)
        app_stats = agg["apps"].get(app_key)
        if app_stats is None:
            app_stats = {"packets": 0, "bytes_in": 0, "bytes_out": 0}
            agg["apps"][app_key] = app_stats
        app_stats["packets"] += 1
        if event.direction == "in":
            app_stats["bytes_in"] += event.length
        else:
            app_stats["bytes_out"] += event.length

    def _update_flow_locked(self, event: PacketEvent) -> None:
        key = event.flow_key or f"{event.src_ip}:{event.src_port}->{event.dst_ip}:{event.dst_port}:{event.protocol}"
        flow = self._flows.get(key)
        app_key = _norm_app_name(event.app_name)
        if flow is None:
            flow = FlowRecord(
                flow_key=key,
                app_name=app_key,
                app_pid=event.app_pid,
                site_name=event.site_name,
                site_hostname=event.site_hostname,
                site_category=event.site_category,
                site_color=event.site_color,
                site_source=event.site_source,
                local_ip=event.local_ip or event.src_ip,
                local_port=event.local_port or event.src_port,
                remote_ip=event.remote_ip or event.dst_ip,
                remote_port=event.remote_port or event.dst_port,
                protocol=event.protocol,
                app_confidence=event.app_confidence,
                sni_check=event.sni_check,
                first_seen=event.timestamp,
                last_seen=event.timestamp,
            )
            self._flows[key] = flow
        else:
            # Upgrade attribution if a later packet identifies app or specific site
            if flow.app_name == "Desconhecido" and app_key != "Desconhecido":
                flow.app_name = app_key
                flow.app_pid = event.app_pid
                flow.app_confidence = event.app_confidence
            elif (
                app_key == flow.app_name
                and CONFIDENCE_RANK.get(event.app_confidence, 0) > CONFIDENCE_RANK.get(flow.app_confidence, 0)
            ):
                flow.app_confidence = event.app_confidence
            if event.site_source in {"SNI", "HTTP", "DNS"} and flow.site_source not in {"SNI", "HTTP"}:
                flow.site_name = event.site_name
                flow.site_hostname = event.site_hostname
                flow.site_category = event.site_category
                flow.site_color = event.site_color
                flow.site_source = event.site_source
            if SNI_FLOW_RANK.get(event.sni_check, 0) > SNI_FLOW_RANK.get(flow.sni_check, 0):
                flow.sni_check = event.sni_check
            flow.protocol = event.protocol or flow.protocol
            flow.last_seen = max(flow.last_seen, event.timestamp)

        flow.packets += 1
        if event.direction == "in":
            flow.bytes_in += event.length
        else:
            flow.bytes_out += event.length

        self._flows.move_to_end(key)
        while len(self._flows) > self._max_flows:
            self._flows.popitem(last=False)

    def _update_protocol_locked(self, event: PacketEvent) -> None:
        proto = event.protocol or "OTHER"
        entry = self._protocols.get(proto)
        if entry is None:
            entry = {"packets": 0, "bytes": 0}
            self._protocols[proto] = entry
        entry["packets"] += 1
        entry["bytes"] += event.length

    def _update_timeline_locked(self, event: PacketEvent) -> None:
        sec = int(event.timestamp)
        bucket = self._timeline.get(sec)
        if bucket is None:
            bucket = {"ts": sec, "bytes_in": 0, "bytes_out": 0, "packets": 0}
            self._timeline[sec] = bucket
        bucket["packets"] += 1
        if event.direction == "in":
            bucket["bytes_in"] += event.length
        else:
            bucket["bytes_out"] += event.length
        while len(self._timeline) > 90:
            self._timeline.popitem(last=False)

    def get_snapshot(
        self,
        *,
        q: str = "",
        app: str = "",
        site: str = "",
        proto: str = "",
        limit: int = 400,
    ) -> dict[str, Any]:
        with self._lock:
            packets = list(self._packets)
            summary = self._summary_locked()
            status = self._status_dict_locked()

        filtered = self._filter_packets(packets, q=q, app=app, site=site, proto=proto)
        if limit > 0 and len(filtered) > limit:
            filtered = filtered[-limit:]

        filtered_summary = self._filter_summary(summary, q=q, app=app, site=site, proto=proto)
        return {
            "status": status,
            "summary": filtered_summary,
            "packets": filtered,
        }

    def get_packets_for_export(self) -> list[dict[str, Any]]:
        with self._lock:
            return list(self._packets)

    @staticmethod
    def _filter_summary(
        summary: dict[str, Any],
        *,
        q: str = "",
        app: str = "",
        site: str = "",
        proto: str = "",
    ) -> dict[str, Any]:
        app_low = app.strip().lower()
        site_low = site.strip().lower()
        proto_low = proto.strip().lower()
        q_low = q.strip().lower()

        if not (app_low or site_low or proto_low or q_low):
            return summary

        sites = summary.get("sites", [])
        if app_low:
            projected_sites: list[dict[str, Any]] = []
            for s in sites:
                by_app = s.get("by_app") or {}
                matched_stats = None
                for k, stats in by_app.items():
                    if _norm_app_name(k).lower() == app_low:
                        matched_stats = stats
                        break
                if matched_stats is None:
                    continue
                copy_site = dict(s)
                copy_site["packets"] = matched_stats["packets"]
                copy_site["bytes_in"] = matched_stats["bytes_in"]
                copy_site["bytes_out"] = matched_stats["bytes_out"]
                copy_site["total_bytes"] = matched_stats["total_bytes"]
                projected_sites.append(copy_site)
            projected_sites.sort(key=lambda x: x["total_bytes"], reverse=True)
            sites = projected_sites

        flows = summary.get("flows", [])
        filtered_flows: list[dict[str, Any]] = []
        for f in flows:
            if app_low and _norm_app_name(f.get("app_name")).lower() != app_low:
                continue
            if (
                site_low
                and site_low not in str(f.get("site_name", "")).lower()
                and site_low not in str(f.get("site_hostname", "")).lower()
            ):
                continue
            if proto_low and proto_low not in str(f.get("protocol", "")).lower():
                continue
            if q_low:
                haystack = " ".join(
                    str(f.get(k, ""))
                    for k in ("app_name", "site_name", "site_hostname", "local_ip", "remote_ip", "protocol")
                ).lower()
                if q_low not in haystack:
                    continue
            filtered_flows.append(f)

        out = dict(summary)
        out["sites"] = sites
        out["flows"] = filtered_flows
        out["sites_count"] = len(sites)
        return out

    @staticmethod
    def _filter_packets(
        packets: list[dict[str, Any]],
        *,
        q: str = "",
        app: str = "",
        site: str = "",
        proto: str = "",
    ) -> list[dict[str, Any]]:
        q_low = q.strip().lower()
        app_low = app.strip().lower()
        site_low = site.strip().lower()
        proto_low = proto.strip().lower()

        if not (q_low or app_low or site_low or proto_low):
            return packets

        result: list[dict[str, Any]] = []
        for p in packets:
            if app_low and _norm_app_name(p.get("app_name")).lower() != app_low:
                continue
            if site_low and site_low not in p.get("site_name", "").lower() and site_low not in p.get("site_hostname", "").lower():
                continue
            if proto_low and proto_low not in p.get("protocol", "").lower():
                continue
            if q_low:
                haystack = " ".join(
                    str(p.get(k, ""))
                    for k in (
                        "app_name",
                        "site_name",
                        "site_hostname",
                        "src_ip",
                        "dst_ip",
                        "protocol",
                        "info",
                        "tls_sni",
                        "http_host",
                        "dns_query",
                    )
                ).lower()
                if q_low not in haystack:
                    continue
            result.append(p)
        return result

    def _summary_locked(self) -> dict[str, Any]:
        apps_list = []
        for agg in self._apps.values():
            top_sites = sorted(agg["sites"].items(), key=lambda item: item[1], reverse=True)[:4]
            apps_list.append({
                "name": agg["name"],
                "pid": agg["pid"],
                "binary": agg["binary"],
                "confidence": agg["confidence"],
                "packets": agg["packets"],
                "bytes_in": agg["bytes_in"],
                "bytes_out": agg["bytes_out"],
                "total_bytes": agg["bytes_in"] + agg["bytes_out"],
                "top_sites": [{"name": k, "bytes": v} for k, v in top_sites],
                "last_seen": agg["last_seen"],
            })
        apps_list.sort(key=lambda x: x["total_bytes"], reverse=True)

        sites_list = []
        for agg in self._sites.values():
            by_app = {
                k: {
                    "packets": st["packets"],
                    "bytes_in": st["bytes_in"],
                    "bytes_out": st["bytes_out"],
                    "total_bytes": st["bytes_in"] + st["bytes_out"],
                }
                for k, st in agg["apps"].items()
            }
            top_apps = sorted(by_app.items(), key=lambda item: item[1]["total_bytes"], reverse=True)[:4]
            sites_list.append({
                "name": agg["name"],
                "category": agg["category"],
                "color": agg["color"],
                "hostnames": sorted(agg["hostnames"])[:6],
                "sources": sorted(agg["sources"]),
                "sni_check": agg["sni_check"],
                "packets": agg["packets"],
                "bytes_in": agg["bytes_in"],
                "bytes_out": agg["bytes_out"],
                "total_bytes": agg["bytes_in"] + agg["bytes_out"],
                "top_apps": [{"name": k, "bytes": v["total_bytes"]} for k, v in top_apps],
                "by_app": by_app,
                "last_seen": agg["last_seen"],
            })
        sites_list.sort(key=lambda x: x["total_bytes"], reverse=True)

        flows_list = [f.to_dict() for f in self._flows.values()]
        flows_list.sort(key=lambda f: f["bytes_in"] + f["bytes_out"], reverse=True)

        protocols_list = [
            {"protocol": k, "packets": v["packets"], "bytes": v["bytes"]}
            for k, v in self._protocols.items()
        ]
        protocols_list.sort(key=lambda x: x["bytes"], reverse=True)

        timeline_list = list(self._timeline.values())[-60:]

        # Compute recent 2-second rate (bytes/s)
        now_sec = int(time.time())
        recent_in = 0
        recent_out = 0
        for sec in (now_sec, now_sec - 1):
            b = self._timeline.get(sec)
            if b:
                recent_in += b["bytes_in"]
                recent_out += b["bytes_out"]

        return {
            "total_packets": self._total_packets,
            "total_bytes": self._total_bytes,
            "rate_in_bps": recent_in // 2,
            "rate_out_bps": recent_out // 2,
            "apps_count": len([a for a in apps_list if a["name"] != "Desconhecido"]),
            "sites_count": len(sites_list),
            "apps": apps_list[:40],
            "sites": sites_list[:50],
            "flows": flows_list[:150],
            "protocols": protocols_list[:15],
            "timeline": timeline_list,
        }

    def subscribe(self) -> queue.Queue[tuple[str, str]] | None:
        q: queue.Queue[tuple[str, str]] = queue.Queue(maxsize=128)
        with self._sub_lock:
            if len(self._subscribers) >= self._max_subscribers:
                return None
            self._subscribers.append(q)
        return q

    def unsubscribe(self, q: queue.Queue[tuple[str, str]]) -> None:
        with self._sub_lock:
            try:
                self._subscribers.remove(q)
            except ValueError:
                pass

    def _broadcast(self, event_name: str, payload_json: str) -> None:
        with self._sub_lock:
            subs = list(self._subscribers)
        for q in subs:
            try:
                q.put_nowait((event_name, payload_json))
            except queue.Full:
                try:
                    q.get_nowait()
                except queue.Empty:
                    pass
                try:
                    q.put_nowait((event_name, payload_json))
                except queue.Full:
                    pass

    def _flush_loop(self) -> None:
        last_summary_at = 0.0
        while not self._stop_event.is_set():
            time.sleep(0.15)
            batch: list[dict[str, Any]] = []
            with self._lock:
                if self._pending_sse_packets:
                    batch = self._pending_sse_packets[-250:]
                    self._pending_sse_packets.clear()

            if batch:
                self._broadcast("packets", json.dumps(batch))

            now = time.monotonic()
            if now - last_summary_at >= 1.0:
                last_summary_at = now
                with self._lock:
                    summary = self._summary_locked()
                self._broadcast("summary", json.dumps(summary))
