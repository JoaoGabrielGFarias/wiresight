"""Linux /proc socket-to-process mapper for attributing packets to local apps."""

from __future__ import annotations

import ipaddress
import os
import socket
import struct
import threading
import time

from .models import ProcessInfo

APP_DISPLAY_NAMES: dict[str, str] = {
    "chrome": "Google Chrome",
    "google-chrome": "Google Chrome",
    "chromium": "Chromium",
    "chromium-browser": "Chromium",
    "firefox": "Firefox",
    "firefox-bin": "Firefox",
    "brave": "Brave",
    "brave-browser": "Brave",
    "msedge": "Microsoft Edge",
    "opera": "Opera",
    "vivaldi-bin": "Vivaldi",
    "code": "VS Code",
    "code-insiders": "VS Code Insiders",
    "spotify": "Spotify",
    "discord": "Discord",
    "Discord": "Discord",
    "telegram-deskto": "Telegram",
    "telegram-desktop": "Telegram",
    "slack": "Slack",
    "zoom": "Zoom",
    "teams": "Microsoft Teams",
    "steam": "Steam",
    "steamwebhelper": "Steam",
    "dockerd": "Docker Engine",
    "docker-proxy": "Docker Proxy",
    "containerd": "containerd",
    "docker": "Docker CLI",
    "podman": "Podman",
    "python": "Python",
    "python3": "Python",
    "node": "Node.js",
    "deno": "Deno",
    "bun": "Bun",
    "go": "Go",
    "curl": "curl",
    "wget": "wget",
    "git": "Git",
    "git-remote-http": "Git",
    "git-remote-https": "Git",
    "ssh": "SSH",
    "sshd": "SSH Server",
    "nginx": "Nginx",
    "caddy": "Caddy",
    "postgres": "PostgreSQL",
    "mysqld": "MySQL",
    "redis-server": "Redis",
    "systemd-resolve": "systemd-resolved",
    "systemd-resolved": "systemd-resolved",
    "NetworkManager": "NetworkManager",
    "avahi-daemon": "Avahi (mDNS)",
    "tailscaled": "Tailscale",
    "wg": "WireGuard",
    "openvpn": "OpenVPN",
    "qbittorrent": "qBittorrent",
    "transmission-gt": "Transmission",
    "vlc": "VLC",
    "obs": "OBS Studio",
    "java": "Java",
    "dotnet": ".NET",
    "antigravity": "Antigravity",
}


def decode_proc_ipv4(hex_ip: str) -> str:
    """Decode /proc/net/tcp IPv4 8-hex-char address using host endianness."""
    val = int(hex_ip, 16)
    return socket.inet_ntop(socket.AF_INET, struct.pack("=I", val))


def decode_proc_ipv6(hex_ip: str) -> str:
    """Decode /proc/net/tcp6 32-hex-char address into canonical IPv6 string."""
    if len(hex_ip) != 32:
        raise ValueError(f"Invalid IPv6 hex length: {len(hex_ip)}")
    words = [struct.pack("=I", int(hex_ip[i : i + 8], 16)) for i in range(0, 32, 8)]
    return socket.inet_ntop(socket.AF_INET6, b"".join(words))


def detect_container_runtime(
    proc_root: str = "/proc",
    dockerenv_path: str = "/.dockerenv",
    containerenv_path: str = "/run/.containerenv",
) -> bool:
    """Return True when running inside a Linux container environment."""
    if os.path.exists(dockerenv_path) or os.path.exists(containerenv_path):
        return True

    markers = ("docker", "containerd", "kubepods", "libpod")
    cgroup_path = os.path.join(proc_root, "self", "cgroup")
    try:
        with open(cgroup_path, "r", encoding="utf-8", errors="replace") as f:
            lines = f.read(8192).splitlines()
        for raw_line in lines:
            parts = raw_line.strip().split(":", 2)
            # Only inspect cgroup v1 paths (hierarchy_id != "0" and non-empty controllers).
            if len(parts) == 3 and parts[0] != "0" and parts[1] != "":
                path_lower = parts[2].lower()
                if any(marker in path_lower for marker in markers):
                    return True
    except OSError:
        pass
    return False


def detect_session_uid(proc_root: str = "/proc") -> int | None:
    """Best-effort detection of the interactive desktop/terminal session owner UID."""
    sudo_uid = os.environ.get("SUDO_UID", "").strip()
    if sudo_uid.isdigit():
        return int(sudo_uid)

    loginuid_path = os.path.join(proc_root, "self", "loginuid")
    try:
        with open(loginuid_path, "r", encoding="utf-8", errors="replace") as f:
            raw_loginuid = f.read(32).strip()
        if raw_loginuid.isdigit():
            val = int(raw_loginuid)
            if 0 <= val < 0xFFFFFFFF:
                return val
    except OSError:
        pass

    xdg_dir = os.environ.get("XDG_RUNTIME_DIR", "").strip()
    if xdg_dir:
        try:
            return os.stat(xdg_dir).st_uid
        except OSError:
            pass

    try:
        if os.isatty(0):
            return os.fstat(0).st_uid
    except OSError:
        pass

    return None


def friendly_app_name(binary: str, cmdline: str = "") -> str:
    base = os.path.basename(binary.strip()) if binary else ""
    if not base:
        return "Desconhecido"

    if base in APP_DISPLAY_NAMES:
        mapped = APP_DISPLAY_NAMES[base]
        # Enrich generic runtimes using cmdline hint when possible.
        if base in {"python", "python3", "node", "java", "electron"} and cmdline:
            hint = _extract_runtime_hint(cmdline)
            if hint:
                return f"{mapped} ({hint})"
        return mapped

    lower = base.lower()
    if lower in APP_DISPLAY_NAMES:
        return APP_DISPLAY_NAMES[lower]

    if lower.startswith("python"):
        hint = _extract_runtime_hint(cmdline)
        return f"Python ({hint})" if hint else "Python"

    return base


def _extract_runtime_hint(cmdline: str) -> str:
    parts = [p for p in cmdline.split(" ") if p]
    for token in parts[1:5]:
        if token.startswith("-"):
            continue
        name = os.path.basename(token)
        if name and name not in {"-m", "-c"}:
            return name[:28]
    return ""


class ProcSocketMapper:
    """Maps (protocol, local_ip, local_port) to the owning local ProcessInfo via /proc.

    Limitações conhecidas da atribuição via /proc:
    - Sem root, apenas processos do próprio usuário são visíveis (ler /proc/<pid>/fd
      de processos de outros usuários falha com PermissionError).
    - Tráfego originado em containers (outro namespace de rede) aparece no host como
      docker-proxy / dockerd ou como Desconhecido.
    - Conexões muito curtas (ex.: consultas UDP rápidas ou TCP efêmeras) podem fechar
      antes da leitura de /proc e não serem atribuídas.
    """

    def __init__(
        self,
        proc_root: str = "/proc",
        min_refresh_interval: float = 0.35,
        history_ttl: float = 10.0,
    ) -> None:
        self._proc_root = proc_root
        self._min_refresh_interval = min_refresh_interval
        self._history_ttl = history_ttl
        self._lock = threading.Lock()
        self._last_refresh = 0.0

        # Exact: (proto, ip, port) -> ProcessInfo
        self._exact: dict[tuple[str, str, int], ProcessInfo] = {}
        # Wildcard / port fallback: (proto, port) -> ProcessInfo
        self._by_port: dict[tuple[str, int], ProcessInfo] = {}
        # Short-term history for closing/ephemeral sockets: (proto, port) -> (ProcessInfo, expires_at)
        self._history: dict[tuple[str, int], tuple[ProcessInfo, float]] = {}

        self._stop_event = threading.Event()
        self._bg_thread: threading.Thread | None = None

    def start_background_refresh(self, interval: float = 1.5) -> None:
        with self._lock:
            if self._bg_thread is not None and self._bg_thread.is_alive():
                return
            self._stop_event.clear()
            self._bg_thread = threading.Thread(
                target=self._refresh_loop,
                args=(interval,),
                daemon=True,
                name="wiresight-proc",
            )
            self._bg_thread.start()

    def stop_background_refresh(self) -> None:
        self._stop_event.set()

    def _refresh_loop(self, interval: float) -> None:
        while not self._stop_event.is_set():
            self.refresh(force=True)
            self._stop_event.wait(interval)

    def host_pid_status(self) -> dict[str, object]:
        """Inspect whether /proc exposes host PIDs and cross-UID /proc/<pid>/fd sockets."""
        uid = os.geteuid() if hasattr(os, "geteuid") else -1
        pid_count = 0
        readable_fds = 0
        other_uid_pids = 0
        other_uid_readable_fds = 0
        try:
            for entry in os.scandir(self._proc_root):
                if not entry.name.isdigit():
                    continue
                pid_count += 1
                proc_uid: int | None = None
                try:
                    proc_uid = entry.stat().st_uid
                except OSError:
                    pass
                is_other_uid = proc_uid is not None and uid >= 0 and proc_uid != uid
                if is_other_uid:
                    other_uid_pids += 1

                fd_dir = os.path.join(entry.path, "fd")
                try:
                    os.listdir(fd_dir)
                    can_read = True
                except OSError:
                    can_read = False

                if can_read:
                    readable_fds += 1
                    if is_other_uid:
                        other_uid_readable_fds += 1

                if pid_count >= 120 and readable_fds >= 5 and other_uid_readable_fds >= 1:
                    break
        except OSError:
            pass

        can_read_other_users = (other_uid_readable_fds > 0) if other_uid_pids > 0 else (uid == 0)
        return {
            "proc_root": self._proc_root,
            "uid": uid,
            "pid_count_sampled": pid_count,
            "host_pids_visible": pid_count > 10,
            "fd_readable": readable_fds > 0,
            "other_uid_pids": other_uid_pids,
            "other_uid_readable_fds": other_uid_readable_fds,
            "can_read_other_users": can_read_other_users,
        }

    def lookup(
        self, protocol: str, local_ip: str, local_port: int | None
    ) -> tuple[ProcessInfo | None, str]:
        """Return (ProcessInfo | None, method) where method is exato|porta|historico|desconhecida."""
        if local_port is None or local_port <= 0:
            return None, "desconhecida"
        proto = self._normalize_proto(protocol)
        if not proto:
            return None, "desconhecida"

        hit, method = self._lookup_cached(proto, local_ip, local_port)
        if hit is not None:
            return hit, method

        now = time.monotonic()
        with self._lock:
            due = (now - self._last_refresh) >= self._min_refresh_interval
        if due:
            self.refresh(force=False)
            hit, method = self._lookup_cached(proto, local_ip, local_port)
            if hit is not None:
                return hit, method

        # Check short-term history (10s) for FIN/RST/fast UDP packets
        wall_now = time.time()
        with self._lock:
            hist = self._history.get((proto, local_port))
            if hist is not None and hist[1] > wall_now:
                return hist[0], "historico"
        return None, "desconhecida"

    def _lookup_cached(
        self, proto: str, local_ip: str, local_port: int
    ) -> tuple[ProcessInfo | None, str]:
        with self._lock:
            if local_ip:
                proc = self._exact.get((proto, local_ip, local_port))
                if proc is not None:
                    return proc, "exato"
            proc = self._by_port.get((proto, local_port))
            if proc is not None:
                return proc, "porta"
            return None, "desconhecida"

    def refresh(self, force: bool = False) -> None:
        now_mono = time.monotonic()
        with self._lock:
            if not force and (now_mono - self._last_refresh) < self._min_refresh_interval:
                return
            self._last_refresh = now_mono

        inode_to_proc = self._scan_proc_inodes()
        new_exact: dict[tuple[str, str, int], ProcessInfo] = {}
        new_by_port: dict[tuple[str, int], ProcessInfo] = {}

        table_specs = (
            ("tcp", "tcp", False),
            ("tcp6", "tcp", True),
            ("udp", "udp", False),
            ("udp6", "udp", True),
        )

        for filename, proto, is_v6 in table_specs:
            path = os.path.join(self._proc_root, "net", filename)
            self._parse_net_table(path, proto, is_v6, inode_to_proc, new_exact, new_by_port)

        wall_now = time.time()
        expires = wall_now + self._history_ttl
        with self._lock:
            self._exact = new_exact
            self._by_port = new_by_port
            for key, proc in new_by_port.items():
                self._history[key] = (proc, expires)
            if len(self._history) > 4096:
                self._history = {
                    k: v for k, v in self._history.items() if v[1] > wall_now
                }

    def _scan_proc_inodes(self) -> dict[str, ProcessInfo]:
        inode_map: dict[str, ProcessInfo] = {}
        try:
            entries = list(os.scandir(self._proc_root))
        except OSError:
            return inode_map

        for entry in entries:
            if not entry.name.isdigit():
                continue
            pid = int(entry.name)
            fd_dir = os.path.join(entry.path, "fd")
            try:
                fd_entries = os.listdir(fd_dir)
            except OSError:
                continue

            proc_info: ProcessInfo | None = None
            for fd_name in fd_entries:
                fd_path = os.path.join(fd_dir, fd_name)
                try:
                    target = os.readlink(fd_path)
                except OSError:
                    continue
                if target.startswith("socket:[") and target.endswith("]"):
                    inode = target[8:-1]
                    if proc_info is None:
                        proc_info = self._read_process_info(entry.path, pid)
                    inode_map[inode] = proc_info
        return inode_map

    @staticmethod
    def _read_process_info(proc_dir: str, pid: int) -> ProcessInfo:
        comm = ""
        cmdline = ""
        try:
            with open(os.path.join(proc_dir, "comm"), "r", encoding="utf-8", errors="replace") as f:
                comm = f.read().strip()
        except OSError:
            pass

        try:
            with open(os.path.join(proc_dir, "cmdline"), "rb") as f:
                raw_cmd = f.read(1024)
            parts = [p.decode("utf-8", errors="replace") for p in raw_cmd.split(b"\x00") if p]
            cmdline = " ".join(parts)
            if not comm and parts:
                comm = os.path.basename(parts[0])
        except OSError:
            pass

        binary = comm or f"pid-{pid}"
        return ProcessInfo(
            pid=pid,
            name=friendly_app_name(binary, cmdline),
            binary=binary,
            cmdline=cmdline,
        )

    @staticmethod
    def _parse_net_table(
        path: str,
        proto: str,
        is_v6: bool,
        inode_to_proc: dict[str, ProcessInfo],
        exact: dict[tuple[str, str, int], ProcessInfo],
        by_port: dict[tuple[str, int], ProcessInfo],
    ) -> None:
        try:
            with open(path, "r", encoding="utf-8", errors="replace") as f:
                lines = f.readlines()
        except OSError:
            return

        for line in lines[1:]:
            cols = line.split()
            if len(cols) < 10:
                continue
            local_addr = cols[1]
            inode = cols[9]
            if inode == "0" or inode not in inode_to_proc:
                continue
            if ":" not in local_addr:
                continue
            hex_ip, hex_port = local_addr.split(":", 1)
            try:
                port = int(hex_port, 16)
                ip_str = decode_proc_ipv6(hex_ip) if is_v6 else decode_proc_ipv4(hex_ip)
            except (ValueError, OSError):
                continue

            if port <= 0:
                continue
            proc = inode_to_proc[inode]
            exact[(proto, ip_str, port)] = proc
            by_port.setdefault((proto, port), proc)

            # Handle IPv4-mapped IPv6 sockets (::ffff:192.168.1.10)
            if is_v6:
                try:
                    v6_obj = ipaddress.IPv6Address(ip_str)
                    if v6_obj.ipv4_mapped is not None:
                        v4_str = str(v6_obj.ipv4_mapped)
                        exact[(proto, v4_str, port)] = proc
                except ValueError:
                    pass

    @staticmethod
    def _normalize_proto(protocol: str) -> str:
        p = protocol.strip().upper()
        if p in {"TCP", "TLS", "TLSV1.2", "TLSV1.3", "SSL", "HTTP", "HTTP2", "SSH", "MQTT", "WEBSOCKET"}:
            return "tcp"
        if p in {"UDP", "QUIC", "DNS", "MDNS", "SSDP", "NTP", "DHCP", "WIREGUARD"}:
            return "udp"
        if "UDP" in p or "QUIC" in p:
            return "udp"
        if "TCP" in p or "TLS" in p or "HTTP" in p:
            return "tcp"
        return ""
