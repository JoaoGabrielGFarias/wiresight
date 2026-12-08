"""Wireshark (tshark) capture engine, parser, and packet enrichment pipeline."""

from __future__ import annotations

from datetime import datetime
import ipaddress
import re
import shutil
import subprocess
import threading
import time
from typing import Any

from .classifier import WELL_KNOWN_PORTS, SiteClassifier, extract_literal_ip, normalize_hostname
from .dns_cache import DomainResolver
from .models import PacketEvent, ProcessInfo, SiteIdentity
from .proc_mapper import ProcSocketMapper
from .state import CaptureState

INTERFACE_RE = re.compile(r"^[a-zA-Z0-9._:@-]+$")
MAX_DISPLAY_FILTER_LEN = 500
SENSITIVE_QUERY_RE = re.compile(
    r"([?&](?:token|key|apikey|api_key|password|passwd|secret|auth|sig)=)([^&#\s]+)",
    re.IGNORECASE,
)

TSHARK_FIELDS: list[str] = [
    "frame.number",
    "frame.time_epoch",
    "frame.len",
    "_ws.col.protocol",
    "_ws.col.info",
    "frame.protocols",
    "ip.src",
    "ip.dst",
    "ipv6.src",
    "ipv6.dst",
    "tcp.srcport",
    "tcp.dstport",
    "udp.srcport",
    "udp.dstport",
    "tls.handshake.extensions_server_name",
    "http.host",
    "http.request.method",
    "http.request.uri",
    "http.user_agent",
    "dns.qry.name",
    "dns.a",
    "dns.aaaa",
    "dns.cname",
    "dns.flags.response",
    "dns.resp.ttl",
    "eth.src",
    "eth.dst",
]

IDX = {name: i for i, name in enumerate(TSHARK_FIELDS)}


def _first_val(raw: str) -> str:
    if not raw:
        return ""
    return raw.split(",", 1)[0].strip()


def _split_vals(raw: str) -> list[str]:
    if not raw:
        return []
    return [part.strip() for part in raw.split(",") if part.strip()]


def _parse_int(raw: str) -> int | None:
    val = _first_val(raw)
    if not val:
        return None
    try:
        return int(val)
    except ValueError:
        return None


def _parse_float(raw: str, default: float = 0.0) -> float:
    val = _first_val(raw)
    if not val:
        return default
    try:
        return float(val)
    except ValueError:
        return default


def build_self_capture_filter(port: int) -> str:
    """Build BPF capture filter excluding WireSight's own HTTP/SSE loopback traffic."""
    if port <= 0:
        return ""
    return f"not (tcp port {port} and (host 127.0.0.1 or host ::1))"


def mask_sensitive_uri(uri: str) -> str:
    """Mask sensitive query parameter values such as token, key, password, secret, auth, sig."""
    if not uri:
        return ""
    return SENSITIVE_QUERY_RE.sub(r"\1***", uri)


def sni_matches_dns_name(sni: str, dns_name: str) -> bool:
    """Return True if normalized SNI matches DNS name or is a parent/subdomain of it."""
    s = normalize_hostname(sni)
    d = normalize_hostname(dns_name)
    if not s or not d:
        return False
    return s == d or s.endswith(f".{d}") or d.endswith(f".{s}")


def evaluate_sni_check(sni: str, dns_domains: list[str]) -> str:
    """Classify SNI against DNS names observed for the remote IP within TTL.

    Returns:
        ""          when no SNI is present on the packet/flow.
        "confere"   when SNI matches any observed DNS name (or parent/subdomain).
        "divergente" when DNS was observed for the IP, but none match SNI
                    (common and legitimate on CDNs/shared IPs).
        "sem_dns"   when no DNS response was observed for that IP.
    """
    if not normalize_hostname(sni):
        return ""
    if not dns_domains:
        return "sem_dns"
    if any(sni_matches_dns_name(sni, d) for d in dns_domains):
        return "confere"
    return "divergente"


def _parse_dns_ttl(raw: str) -> float | None:
    vals: list[int] = []
    for part in _split_vals(raw):
        try:
            v = int(part)
            if v > 0:
                vals.append(v)
        except ValueError:
            continue
    if not vals:
        return None
    return float(min(vals))


def canonical_flow_key(
    proto_transport: str,
    ip_a: str,
    port_a: int | None,
    ip_b: str,
    port_b: int | None,
) -> str:
    """Build direction-independent 5-tuple key so request and response share SNI."""
    ep1 = f"{ip_a}:{port_a or 0}"
    ep2 = f"{ip_b}:{port_b or 0}"
    if ep1 <= ep2:
        return f"{proto_transport}|{ep1}<->{ep2}"
    return f"{proto_transport}|{ep2}<->{ep1}"


def parse_tshark_line(line: str) -> dict[str, Any] | None:
    """Parse one tab-separated tshark output line into a normalized dict."""
    stripped = line.rstrip("\r\n")
    if not stripped:
        return None
    cols = stripped.split("\t")
    if len(cols) < 6:
        return None
    if len(cols) < len(TSHARK_FIELDS):
        cols.extend([""] * (len(TSHARK_FIELDS) - len(cols)))

    src_ip = _first_val(cols[IDX["ip.src"]]) or _first_val(cols[IDX["ipv6.src"]])
    dst_ip = _first_val(cols[IDX["ip.dst"]]) or _first_val(cols[IDX["ipv6.dst"]])

    tcp_src = _parse_int(cols[IDX["tcp.srcport"]])
    tcp_dst = _parse_int(cols[IDX["tcp.dstport"]])
    udp_src = _parse_int(cols[IDX["udp.srcport"]])
    udp_dst = _parse_int(cols[IDX["udp.dstport"]])

    if tcp_src is not None or tcp_dst is not None:
        transport = "tcp"
        src_port, dst_port = tcp_src, tcp_dst
    elif udp_src is not None or udp_dst is not None:
        transport = "udp"
        src_port, dst_port = udp_src, udp_dst
    else:
        transport = "other"
        src_port, dst_port = None, None

    timestamp = _parse_float(cols[IDX["frame.time_epoch"]], default=time.time())
    length = _parse_int(cols[IDX["frame.len"]]) or 0
    frame_number = _parse_int(cols[IDX["frame.number"]]) or 0
    protocol = _first_val(cols[IDX["_ws.col.protocol"]]) or "UNKNOWN"
    info = cols[IDX["_ws.col.info"]].strip()
    protocols_stack = cols[IDX["frame.protocols"]].strip()

    tls_sni = _first_val(cols[IDX["tls.handshake.extensions_server_name"]])
    http_host = _first_val(cols[IDX["http.host"]])
    if http_host:
        lit_http_ip = extract_literal_ip(http_host)
        if lit_http_ip is not None:
            http_host = lit_http_ip
        elif ":" in http_host and not http_host.startswith("["):
            host_part, _, maybe_port = http_host.rpartition(":")
            if maybe_port.isdigit():
                http_host = host_part

    dns_query = _first_val(cols[IDX["dns.qry.name"]])
    dns_ips = _split_vals(cols[IDX["dns.a"]]) + _split_vals(cols[IDX["dns.aaaa"]])
    dns_cnames = _split_vals(cols[IDX["dns.cname"]])
    dns_resp_raw = _first_val(cols[IDX["dns.flags.response"]]).lower()
    is_dns_response = dns_resp_raw in {"1", "true", "0x01", "response"} or bool(dns_ips)
    dns_ttl = _parse_dns_ttl(cols[IDX["dns.resp.ttl"]])

    return {
        "frame_number": frame_number,
        "timestamp": timestamp,
        "length": length,
        "protocol": protocol,
        "info": mask_sensitive_uri(info),
        "protocols_stack": protocols_stack,
        "transport": transport,
        "src_ip": src_ip,
        "dst_ip": dst_ip,
        "src_port": src_port,
        "dst_port": dst_port,
        "tls_sni": tls_sni,
        "http_host": http_host,
        "http_method": _first_val(cols[IDX["http.request.method"]]),
        "http_uri": mask_sensitive_uri(_first_val(cols[IDX["http.request.uri"]])),
        "http_user_agent": cols[IDX["http.user_agent"]].strip(),
        "dns_query": dns_query,
        "dns_ips": dns_ips,
        "dns_cnames": dns_cnames,
        "is_dns_response": is_dns_response,
        "dns_ttl": dns_ttl,
        "eth_src": _first_val(cols[IDX["eth.src"]]),
        "eth_dst": _first_val(cols[IDX["eth.dst"]]),
    }


def _canonical_ip(ip_str: str) -> str:
    if not ip_str:
        return ""
    try:
        return str(ipaddress.ip_address(ip_str.strip()))
    except ValueError:
        return ip_str.strip()


def _is_local_ip(ip_str: str, local_ips: set[str]) -> bool:
    if not ip_str:
        return False
    canon = _canonical_ip(ip_str)
    if ip_str in local_ips or canon in local_ips:
        return True
    try:
        addr = ipaddress.ip_address(canon)
        return addr.is_loopback
    except ValueError:
        return False


def _is_private_or_special_ip(ip_str: str) -> bool:
    if not ip_str:
        return True
    try:
        addr = ipaddress.ip_address(ip_str)
        return addr.is_private or addr.is_loopback or addr.is_multicast or addr.is_link_local
    except ValueError:
        return False


def enrich_packet(
    parsed: dict[str, Any],
    *,
    packet_id: int,
    local_ips: set[str],
    resolver: DomainResolver,
    proc_mapper: ProcSocketMapper | None,
    classifier: SiteClassifier,
    trigger_ptr: bool = True,
) -> PacketEvent:
    """Enrich parsed packet fields with local App attribution and remote Site identity."""
    src_ip = parsed["src_ip"]
    dst_ip = parsed["dst_ip"]
    src_port = parsed["src_port"]
    dst_port = parsed["dst_port"]
    transport = parsed["transport"]
    protocol = parsed["protocol"]

    # 1. Record DNS snooping mappings before classifying (using real DNS TTL capped at 1h)
    dns_query = parsed["dns_query"]
    dns_ips = parsed["dns_ips"]
    if parsed["is_dns_response"] and dns_query and dns_ips and extract_literal_ip(dns_query) is None:
        resolver.record_dns_response(
            dns_query,
            dns_ips,
            ttl=parsed.get("dns_ttl"),
            cnames=parsed.get("dns_cnames"),
        )

    # 2. Determine packet direction and local/remote endpoints
    src_is_local = _is_local_ip(src_ip, local_ips)
    dst_is_local = _is_local_ip(dst_ip, local_ips)

    if src_is_local and dst_is_local:
        direction = "local"
        local_ip, local_port = src_ip, src_port
        remote_ip, remote_port = dst_ip, dst_port
    elif src_is_local and not dst_is_local:
        direction = "out"
        local_ip, local_port = src_ip, src_port
        remote_ip, remote_port = dst_ip, dst_port
    elif dst_is_local and not src_is_local:
        direction = "in"
        local_ip, local_port = dst_ip, dst_port
        remote_ip, remote_port = src_ip, src_port
    else:
        # Fallback heuristic (e.g., PCAP captured on another host)
        src_priv = _is_private_or_special_ip(src_ip)
        dst_priv = _is_private_or_special_ip(dst_ip)
        if src_priv and not dst_priv:
            direction = "out"
            local_ip, local_port = src_ip, src_port
            remote_ip, remote_port = dst_ip, dst_port
        elif dst_priv and not src_priv:
            direction = "in"
            local_ip, local_port = dst_ip, dst_port
            remote_ip, remote_port = src_ip, src_port
        else:
            direction = "unknown"
            if src_port in WELL_KNOWN_PORTS and dst_port not in WELL_KNOWN_PORTS:
                local_ip, local_port = dst_ip, dst_port
                remote_ip, remote_port = src_ip, src_port
            else:
                local_ip, local_port = src_ip, src_port
                remote_ip, remote_port = dst_ip, dst_port

    flow_key = canonical_flow_key(transport, src_ip, src_port, dst_ip, dst_port)

    # 3. Attribute Local App via /proc socket mapper
    proc_info: ProcessInfo | None = None
    app_confidence = "desconhecida"
    if proc_mapper is not None:
        lookup_proto = transport if transport in {"tcp", "udp"} else protocol
        proc_info, app_confidence = proc_mapper.lookup(lookup_proto, local_ip, local_port)
        if proc_info is None and direction in {"local", "unknown"}:
            proc_info, app_confidence = proc_mapper.lookup(lookup_proto, dst_ip, dst_port)

    # 4. Identify Remote Site / Service
    # Atenção: o campo TLS/QUIC SNI é enviado em texto claro pelo cliente e não prova
    # o destino real. Além disso, divergência entre SNI e DNS é comum e legítima em
    # CDNs e IPs compartilhados (Cloudflare, Google, Akamai).
    hostname = ""
    id_source = ""
    tls_sni = parsed["tls_sni"]
    http_host = parsed["http_host"]
    sni_candidate = ""
    literal_host_ip = ""

    tls_sni_ip = extract_literal_ip(tls_sni) if tls_sni else None
    http_host_ip = extract_literal_ip(http_host) if http_host else None
    dns_query_ip = extract_literal_ip(dns_query) if dns_query else None

    if tls_sni and tls_sni_ip is None:
        hostname = tls_sni
        sni_candidate = tls_sni
        id_source = "SNI"
        resolver.record_flow_host(flow_key, hostname, "SNI")
        if remote_ip:
            resolver.record_host_for_ip(remote_ip, hostname, "SNI")
    elif http_host and http_host_ip is None:
        hostname = http_host
        id_source = "HTTP"
        resolver.record_flow_host(flow_key, hostname, "HTTP")
        if remote_ip:
            resolver.record_host_for_ip(remote_ip, hostname, "HTTP")
    else:
        if tls_sni_ip is not None:
            literal_host_ip = tls_sni_ip
        elif http_host_ip is not None:
            literal_host_ip = http_host_ip

        flow_host, flow_src = resolver.lookup_flow_host(flow_key)
        if flow_host and extract_literal_ip(flow_host) is None:
            hostname, id_source = flow_host, flow_src
            if flow_src == "SNI":
                sni_candidate = flow_host
        elif dns_query and dns_query_ip is None and protocol.upper() in {"DNS", "MDNS"}:
            hostname = dns_query
            id_source = "DNS"
        elif dns_query_ip is not None and not literal_host_ip:
            literal_host_ip = dns_query_ip
        elif remote_ip:
            ip_host, ip_src = resolver.lookup_ip(remote_ip, trigger_ptr=trigger_ptr)
            if ip_host and extract_literal_ip(ip_host) is None:
                hostname, id_source = ip_host, ip_src

    dns_domains = resolver.lookup_dns_domains(remote_ip) if (sni_candidate and remote_ip) else []
    sni_check = evaluate_sni_check(sni_candidate, dns_domains)

    site: SiteIdentity = classifier.classify(
        hostname=hostname,
        ip=remote_ip or literal_host_ip,
        port=remote_port,
        protocol=protocol,
        source=id_source,
    )

    ts = parsed["timestamp"]
    time_str = datetime.fromtimestamp(ts).strftime("%H:%M:%S.") + f"{int((ts % 1) * 1000):03d}"

    return PacketEvent(
        id=packet_id,
        frame_number=parsed["frame_number"],
        timestamp=ts,
        time_str=time_str,
        length=parsed["length"],
        protocol=protocol,
        protocols_stack=parsed["protocols_stack"],
        direction=direction,
        src_ip=src_ip,
        dst_ip=dst_ip,
        src_port=src_port,
        dst_port=dst_port,
        local_ip=local_ip,
        remote_ip=remote_ip,
        local_port=local_port,
        remote_port=remote_port,
        app_name=proc_info.name if proc_info else "Desconhecido",
        app_pid=proc_info.pid if proc_info else None,
        app_binary=proc_info.binary if proc_info else "",
        app_confidence=app_confidence if proc_info else "desconhecida",
        site_name=site.name,
        site_hostname=site.hostname,
        site_category=site.category,
        site_color=site.color,
        site_source=site.source,
        sni_check=sni_check,
        info=mask_sensitive_uri(parsed["info"]),
        tls_sni=tls_sni,
        http_host=http_host,
        http_method=parsed["http_method"],
        http_uri=mask_sensitive_uri(parsed["http_uri"]),
        http_user_agent=parsed["http_user_agent"],
        dns_query=dns_query,
        dns_answers=dns_ips,
        eth_src=parsed["eth_src"],
        eth_dst=parsed["eth_dst"],
        flow_key=flow_key,
    )


class TSharkEngine:
    """Manages live tshark capture subprocess and offline PCAP analysis."""

    def __init__(
        self,
        *,
        state: CaptureState,
        resolver: DomainResolver,
        proc_mapper: ProcSocketMapper,
        classifier: SiteClassifier,
        listen_port: int = 8765,
    ) -> None:
        self._state = state
        self._resolver = resolver
        self._proc_mapper = proc_mapper
        self._classifier = classifier
        self._listen_port = listen_port

        self._lock = threading.Lock()
        self._process: subprocess.Popen[str] | None = None
        self._thread: threading.Thread | None = None
        self._stop_requested = False

    def set_listen_port(self, port: int) -> None:
        self._listen_port = port

    def check_tshark(self) -> dict[str, Any]:
        binary = shutil.which("tshark")
        if not binary:
            return {"available": False, "path": "", "version": "", "error": "tshark não encontrado no PATH"}
        try:
            res = subprocess.run(
                [binary, "-v"],
                capture_output=True,
                text=True,
                timeout=4,
                check=False,
            )
            first_line = (res.stdout or res.stderr).splitlines()[0] if (res.stdout or res.stderr) else ""
            return {"available": res.returncode == 0, "path": binary, "version": first_line, "error": ""}
        except OSError as exc:
            return {"available": False, "path": binary, "version": "", "error": str(exc)}

    def list_interfaces(self) -> dict[str, Any]:
        binary = shutil.which("tshark")
        if not binary:
            return {"interfaces": [{"name": "any", "label": "any (Todas as interfaces)"}], "error": "tshark indisponível"}
        try:
            res = subprocess.run(
                [binary, "-D"],
                capture_output=True,
                text=True,
                timeout=5,
                check=False,
            )
            interfaces: list[dict[str, str]] = []
            if res.returncode == 0:
                for raw_line in res.stdout.splitlines():
                    line = raw_line.strip()
                    if not line:
                        continue
                    # Format: "1. eth0 (Desc)" or "1. any"
                    if ". " in line:
                        _, rest = line.split(". ", 1)
                    else:
                        rest = line
                    parts = rest.split(" ", 1)
                    iface_name = parts[0].strip()
                    desc = parts[1].strip(" ()") if len(parts) > 1 else ""
                    label = f"{iface_name} — {desc}" if desc else iface_name
                    interfaces.append({"name": iface_name, "label": label})
            if not any(i["name"] == "any" for i in interfaces):
                interfaces.insert(0, {"name": "any", "label": "any (Todas as interfaces)"})
            err = res.stderr.strip() if res.returncode != 0 else ""
            return {"interfaces": interfaces, "error": err}
        except OSError as exc:
            return {"interfaces": [{"name": "any", "label": "any"}], "error": str(exc)}

    @staticmethod
    def get_local_ips() -> set[str]:
        ips: set[str] = {"127.0.0.1", "::1"}
        ip_bin = shutil.which("ip")
        if ip_bin:
            try:
                res = subprocess.run(
                    [ip_bin, "-o", "addr", "show"],
                    capture_output=True,
                    text=True,
                    timeout=3,
                    check=False,
                )
                for line in res.stdout.splitlines():
                    tokens = line.split()
                    for idx, tok in enumerate(tokens):
                        if tok in {"inet", "inet6"} and idx + 1 < len(tokens):
                            addr_cidr = tokens[idx + 1]
                            addr = addr_cidr.split("/", 1)[0]
                            ips.add(_canonical_ip(addr))
            except OSError:
                pass
        return ips

    @staticmethod
    def build_tshark_command(
        *,
        binary: str,
        interface: str = "",
        pcap_path: str = "",
        display_filter: str = "",
        capture_filter: str = "",
    ) -> list[str]:
        cmd = [binary]
        if pcap_path:
            cmd.extend(["-r", pcap_path])
        else:
            # -p desativa o modo promíscuo: captura apenas o tráfego originado ou destinado
            # a este host, preservando a privacidade e o escopo sem capturar pacotes de
            # outros aparelhos na rede local (e dispensa CAP_NET_ADMIN).
            cmd.extend(["-i", interface or "any", "-p", "-l"])
            if capture_filter.strip():
                cmd.extend(["-f", capture_filter.strip()])

        cmd.extend(["-n", "-Q"])
        if display_filter.strip():
            cmd.extend(["-Y", display_filter.strip()])

        cmd.extend(["-T", "fields", "-E", "separator=/t", "-E", "occurrence=a", "-E", "aggregator=,"])
        for field in TSHARK_FIELDS:
            cmd.extend(["-e", field])
        return cmd

    def start_live(self, interface: str = "any", display_filter: str = "") -> tuple[bool, str]:
        clean_iface = (interface or "any").strip()
        if not INTERFACE_RE.match(clean_iface):
            return False, "Nome de interface inválido."

        clean_filter = display_filter.strip()
        if len(clean_filter) > MAX_DISPLAY_FILTER_LEN:
            return False, f"Filtro Wireshark excede o limite de {MAX_DISPLAY_FILTER_LEN} caracteres."

        binary = shutil.which("tshark")
        if not binary:
            return False, "tshark não instalado. Ative o Modo Demo ou execute via Docker."

        iface_info = self.list_interfaces()
        allowed_ifaces = {item["name"] for item in iface_info.get("interfaces", []) if item.get("name")}
        if clean_iface not in allowed_ifaces:
            return False, f"Interface '{clean_iface}' não encontrada na lista de interfaces disponíveis."

        self.stop()

        self._proc_mapper.refresh(force=True)
        self._proc_mapper.start_background_refresh(interval=1.5)
        local_ips = self.get_local_ips()
        cmd = self.build_tshark_command(
            binary=binary,
            interface=clean_iface,
            display_filter=clean_filter,
            capture_filter=build_self_capture_filter(self._listen_port),
        )

        try:
            proc = subprocess.Popen(
                cmd,
                stdout=subprocess.PIPE,
                stderr=subprocess.PIPE,
                text=True,
                encoding="utf-8",
                errors="replace",
                bufsize=1,
            )
        except OSError as exc:
            self._proc_mapper.stop_background_refresh()
            return False, f"Falha ao iniciar tshark: {exc}"

        with self._lock:
            self._process = proc
            self._stop_requested = False
            self._thread = threading.Thread(
                target=self._read_loop,
                args=(proc, local_ips),
                daemon=True,
                name="wiresight-tshark-reader",
            )
            self._thread.start()

        self._state.set_status(
            running=True,
            demo_active=False,
            interface=clean_iface,
            display_filter=clean_filter,
            last_error="",
            source_mode="live",
        )
        return True, ""

    def stop(self) -> None:
        with self._lock:
            self._stop_requested = True
            proc = self._process
            self._process = None

        self._proc_mapper.stop_background_refresh()

        if proc is not None and proc.poll() is None:
            proc.terminate()
            try:
                proc.wait(timeout=2.5)
            except subprocess.TimeoutExpired:
                proc.kill()

        self._state.set_status(running=False, source_mode="idle")

    def _read_loop(self, proc: subprocess.Popen[str], local_ips: set[str]) -> None:
        stderr_lines: list[str] = []

        def _drain_stderr() -> None:
            if proc.stderr is None:
                return
            for err_line in proc.stderr:
                clean = err_line.strip()
                if clean:
                    stderr_lines.append(clean)

        err_thread = threading.Thread(target=_drain_stderr, daemon=True)
        err_thread.start()

        try:
            if proc.stdout is not None:
                for line in proc.stdout:
                    if self._stop_requested:
                        break
                    parsed = parse_tshark_line(line)
                    if parsed is None:
                        continue
                    event = enrich_packet(
                        parsed,
                        packet_id=self._state.next_packet_id(),
                        local_ips=local_ips,
                        resolver=self._resolver,
                        proc_mapper=self._proc_mapper,
                        classifier=self._classifier,
                        trigger_ptr=True,
                    )
                    self._state.add_packet(event, emit_sse=True)
        finally:
            rc = proc.wait()
            err_thread.join(timeout=1.0)
            with self._lock:
                was_stopped = self._stop_requested
                if self._process is proc:
                    self._process = None
            self._proc_mapper.stop_background_refresh()

            err_msg = ""
            if not was_stopped and rc != 0:
                err_msg = self.format_tshark_error(stderr_lines, rc)
            self._state.set_status(
                running=False,
                last_error=err_msg,
                source_mode="idle",
            )

    @staticmethod
    def format_tshark_error(stderr_lines: list[str], rc: int) -> str:
        joined = " | ".join(stderr_lines[-3:]) if stderr_lines else ""
        low = joined.lower()
        perm_markers = (
            "permission",
            "permissão",
            "operation not permitted",
            "you don't have permission",
            "couldn't run",
            "dumpcap",
            "cap_net",
        )
        if any(m in low for m in perm_markers):
            return (
                "Sem permissão para capturar pacotes com seu usuário atual. "
                "Adicione seu usuário ao grupo 'wireshark' (usermod -aG wireshark <usuario>), "
                "configure o dumpcap com capabilities durante a instalação do pacote wireshark-common/tshark "
                "e faça novo login (sem executar o WireSight como root)."
            )
        return joined or f"tshark encerrou com código {rc}"

    def analyze_pcap(self, file_path: str, display_filter: str = "") -> tuple[int, str]:
        clean_filter = display_filter.strip()
        if len(clean_filter) > MAX_DISPLAY_FILTER_LEN:
            return 0, f"Filtro Wireshark excede o limite de {MAX_DISPLAY_FILTER_LEN} caracteres."

        binary = shutil.which("tshark")
        if not binary:
            return 0, "tshark não instalado para analisar arquivos PCAP."

        self.stop()
        self._state.clear()
        self._resolver.clear()

        cmd = self.build_tshark_command(
            binary=binary,
            pcap_path=file_path,
            display_filter=clean_filter,
        )

        try:
            proc = subprocess.Popen(
                cmd,
                stdout=subprocess.PIPE,
                stderr=subprocess.PIPE,
                text=True,
                encoding="utf-8",
                errors="replace",
                bufsize=1,
            )
        except OSError as exc:
            return 0, f"Erro ao processar PCAP: {exc}"

        stderr_lines: list[str] = []

        def _drain_stderr() -> None:
            if proc.stderr is None:
                return
            for err_line in proc.stderr:
                clean = err_line.strip()
                if clean:
                    stderr_lines.append(clean)

        err_thread = threading.Thread(target=_drain_stderr, daemon=True)
        err_thread.start()

        local_ips = self.get_local_ips()
        count = 0
        max_packets = self._state.max_packets
        capped = False
        timed_out = False
        deadline = time.monotonic() + 45.0

        try:
            if proc.stdout is not None:
                for line in proc.stdout:
                    if time.monotonic() > deadline:
                        timed_out = True
                        proc.terminate()
                        break
                    parsed = parse_tshark_line(line)
                    if parsed is None:
                        continue
                    event = enrich_packet(
                        parsed,
                        packet_id=self._state.next_packet_id(),
                        local_ips=local_ips,
                        resolver=self._resolver,
                        proc_mapper=None,
                        classifier=self._classifier,
                        trigger_ptr=False,
                    )
                    self._state.add_packet(event, emit_sse=False)
                    count += 1
                    if count >= max_packets:
                        capped = True
                        proc.terminate()
                        break
        finally:
            try:
                rc = proc.wait(timeout=3.0)
            except subprocess.TimeoutExpired:
                proc.kill()
                rc = proc.wait()
            err_thread.join(timeout=1.0)

        if timed_out:
            err = "Tempo limite excedido ao analisar o arquivo PCAP."
            self._state.set_status(running=False, last_error=err, source_mode="pcap")
            return count, err

        if not capped and rc != 0:
            err = self.format_tshark_error(stderr_lines, rc)
            self._state.set_status(running=False, last_error=err, source_mode="pcap")
            return 0, err

        self._state.set_status(
            running=False,
            demo_active=False,
            display_filter=clean_filter,
            last_error="",
            source_mode="pcap",
        )
        return count, ""
