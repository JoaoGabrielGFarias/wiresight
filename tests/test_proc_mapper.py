import os
import socket
import struct
import tempfile
import unittest

from unittest import mock

from app.proc_mapper import (
    ProcSocketMapper,
    decode_proc_ipv4,
    decode_proc_ipv6,
    detect_container_runtime,
    detect_session_uid,
)


def _encode_ipv4_proc(ip_str: str) -> str:
    packed = socket.inet_pton(socket.AF_INET, ip_str)
    val = struct.unpack("=I", packed)[0]
    return f"{val:08X}"


def _encode_ipv6_proc(ip_str: str) -> str:
    packed = socket.inet_pton(socket.AF_INET6, ip_str)
    words = struct.unpack("=4I", packed)
    return "".join(f"{w:08X}" for w in words)


class TestProcSocketMapper(unittest.TestCase):
    def test_ipv4_and_ipv6_hex_decode(self) -> None:
        hex4 = _encode_ipv4_proc("192.168.1.42")
        self.assertEqual(decode_proc_ipv4(hex4), "192.168.1.42")

        hex6 = _encode_ipv6_proc("2001:db8::1")
        self.assertEqual(decode_proc_ipv6(hex6), "2001:db8::1")

    def test_synthetic_proc_tree_lookup(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            net_dir = os.path.join(tmp, "net")
            os.makedirs(net_dir)

            ip4_hex = _encode_ipv4_proc("192.168.1.42")
            port4_hex = f"{51432:04X}"
            with open(os.path.join(net_dir, "tcp"), "w", encoding="utf-8") as f:
                f.write("  sl  local_address rem_address   st tx_queue rx_queue tr tm->when retrnsmt   uid  timeout inode\n")
                f.write(f"   0: {ip4_hex}:{port4_hex} 00000000:0000 01 00000000:00000000 00:00000000 00000000  1000        0 98765 1 00000000 0\n")

            mapped_hex = _encode_ipv6_proc("::ffff:10.0.0.5")
            port6_hex = f"{48888:04X}"
            with open(os.path.join(net_dir, "udp6"), "w", encoding="utf-8") as f:
                f.write("  sl  local_address rem_address   st tx_queue rx_queue tr tm->when retrnsmt   uid  timeout inode\n")
                f.write(f"   0: {mapped_hex}:{port6_hex} 00000000000000000000000000000000:0000 07 00000000:00000000 00:00000000 00000000  1000        0 54321 0\n")

            # Empty tcp6/udp tables
            for empty_tbl in ("tcp6", "udp"):
                with open(os.path.join(net_dir, empty_tbl), "w", encoding="utf-8") as f:
                    f.write("  sl  local_address rem_address st tx rx tr tm retrnsmt uid timeout inode\n")

            # PID 4120 -> chrome (socket 98765)
            p1 = os.path.join(tmp, "4120")
            os.makedirs(os.path.join(p1, "fd"))
            with open(os.path.join(p1, "comm"), "w", encoding="utf-8") as f:
                f.write("chrome\n")
            with open(os.path.join(p1, "cmdline"), "wb") as f:
                f.write(b"/usr/bin/google-chrome\x00--type=network\x00")
            os.symlink("socket:[98765]", os.path.join(p1, "fd", "12"))

            # PID 7777 -> python3 (socket 54321)
            p2 = os.path.join(tmp, "7777")
            os.makedirs(os.path.join(p2, "fd"))
            with open(os.path.join(p2, "comm"), "w", encoding="utf-8") as f:
                f.write("python3\n")
            with open(os.path.join(p2, "cmdline"), "wb") as f:
                f.write(b"python3\x00worker.py\x00")
            os.symlink("socket:[54321]", os.path.join(p2, "fd", "4"))

            mapper = ProcSocketMapper(proc_root=tmp, min_refresh_interval=0.0)
            self.assertEqual(mapper._history_ttl, 10.0)
            mapper.refresh(force=True)

            chrome, conf1 = mapper.lookup("TLSv1.3", "192.168.1.42", 51432)
            self.assertIsNotNone(chrome)
            assert chrome is not None
            self.assertEqual(chrome.pid, 4120)
            self.assertEqual(chrome.name, "Google Chrome")
            self.assertEqual(conf1, "exato")

            # Different local IP, same port -> fallback "porta"
            chrome_port, conf2 = mapper.lookup("TLSv1.3", "10.99.99.99", 51432)
            self.assertIsNotNone(chrome_port)
            self.assertEqual(conf2, "porta")

            py, conf3 = mapper.lookup("QUIC", "10.0.0.5", 48888)
            self.assertIsNotNone(py)
            assert py is not None
            self.assertEqual(py.pid, 7777)
            self.assertEqual(py.name, "Python (worker.py)")
            self.assertEqual(conf3, "exato")

            # Remove active sockets and refresh -> should hit "historico"
            with open(os.path.join(net_dir, "tcp"), "w", encoding="utf-8") as f:
                f.write("  sl  local_address rem_address st tx rx tr tm retrnsmt uid timeout inode\n")
            mapper.refresh(force=True)
            hist_proc, conf_hist = mapper.lookup("TCP", "192.168.1.42", 51432)
            self.assertIsNotNone(hist_proc)
            self.assertEqual(conf_hist, "historico")

            missing, conf_miss = mapper.lookup("TCP", "192.168.1.42", 65000)
            self.assertIsNone(missing)
            self.assertEqual(conf_miss, "desconhecida")

    def test_detect_container_runtime_and_host_pid_status(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            os.makedirs(os.path.join(tmp, "self"))
            os.makedirs(os.path.join(tmp, "1"))
            with open(os.path.join(tmp, "self", "cgroup"), "w", encoding="utf-8") as f:
                f.write("0::/user.slice/user-1000.slice/session.scope\n")
            # Host /proc/1/cgroup or /proc/self/mountinfo with Docker container mounts must NOT mark host as container
            with open(os.path.join(tmp, "1", "cgroup"), "w", encoding="utf-8") as f:
                f.write("12:memory:/docker/pid-1-ignored\n")
            with open(os.path.join(tmp, "self", "mountinfo"), "w", encoding="utf-8") as f:
                f.write(
                    "1402 1345 0:91 / /var/lib/docker/overlay2/abc123/merged rw,relatime - overlay overlay rw\n"
                    "1403 1345 0:92 / /run/docker/netns/c3f1a2 rw,relatime - nsfs nsfs rw\n"
                )

            missing_dockerenv = os.path.join(tmp, "no-dockerenv")
            missing_containerenv = os.path.join(tmp, "no-containerenv")
            self.assertFalse(
                detect_container_runtime(
                    proc_root=tmp,
                    dockerenv_path=missing_dockerenv,
                    containerenv_path=missing_containerenv,
                )
            )

            # cgroup v2 line mentioning docker (no /.dockerenv) -> False
            with open(os.path.join(tmp, "self", "cgroup"), "w", encoding="utf-8") as f:
                f.write("0::/user.slice/docker-helper.scope\n")
            self.assertFalse(
                detect_container_runtime(
                    proc_root=tmp,
                    dockerenv_path=missing_dockerenv,
                    containerenv_path=missing_containerenv,
                )
            )

            # cgroup v1 containing docker path -> True
            with open(os.path.join(tmp, "self", "cgroup"), "w", encoding="utf-8") as f:
                f.write("12:memory:/docker/abcdef123456\n")
            self.assertTrue(
                detect_container_runtime(
                    proc_root=tmp,
                    dockerenv_path=missing_dockerenv,
                    containerenv_path=missing_containerenv,
                )
            )

            # .dockerenv marker -> True even with clean cgroup
            with open(os.path.join(tmp, "self", "cgroup"), "w", encoding="utf-8") as f:
                f.write("0::/init.scope\n")
            with open(missing_dockerenv, "w", encoding="utf-8") as f:
                f.write("")
            self.assertTrue(
                detect_container_runtime(
                    proc_root=tmp,
                    dockerenv_path=missing_dockerenv,
                    containerenv_path=missing_containerenv,
                )
            )

            # /run/.containerenv marker -> True
            os.unlink(missing_dockerenv)
            with open(missing_containerenv, "w", encoding="utf-8") as f:
                f.write("")
            self.assertTrue(
                detect_container_runtime(
                    proc_root=tmp,
                    dockerenv_path=missing_dockerenv,
                    containerenv_path=missing_containerenv,
                )
            )

            # detect_session_uid reads valid loginuid and ignores 4294967295 (unset)
            with mock.patch.dict(os.environ, {}, clear=True):
                with open(os.path.join(tmp, "self", "loginuid"), "w", encoding="utf-8") as f:
                    f.write("1000\n")
                self.assertEqual(detect_session_uid(proc_root=tmp), 1000)

                with open(os.path.join(tmp, "self", "loginuid"), "w", encoding="utf-8") as f:
                    f.write("4294967295\n")
                with mock.patch("os.isatty", return_value=False):
                    self.assertIsNone(detect_session_uid(proc_root=tmp))

            # Remove dummy PID 1 directory before sampling PIDs 100 and 200
            os.unlink(os.path.join(tmp, "1", "cgroup"))
            os.rmdir(os.path.join(tmp, "1"))

            # host_pid_status distinguishes readable current UID vs blocked other UID
            for pid in ("100", "200"):
                os.makedirs(os.path.join(tmp, pid, "fd"))

            mapper = ProcSocketMapper(proc_root=tmp, min_refresh_interval=0.0)
            orig_listdir = os.listdir

            def fake_listdir(path: str) -> list[str]:
                if path.endswith(os.path.join("200", "fd")):
                    raise PermissionError("EACCES")
                return orig_listdir(path)

            class FakeStat:
                def __init__(self, uid: int) -> None:
                    self.st_uid = uid

            with mock.patch("os.geteuid", return_value=10001):
                with mock.patch("os.listdir", side_effect=fake_listdir):
                    real_scandir = os.scandir

                    def fake_scandir(root: str):
                        entries = list(real_scandir(root))
                        wrapped = []
                        for ent in entries:
                            if ent.name == "100":
                                m = mock.MagicMock()
                                m.name = ent.name
                                m.path = ent.path
                                m.stat.return_value = FakeStat(10001)
                                wrapped.append(m)
                            elif ent.name == "200":
                                m = mock.MagicMock()
                                m.name = ent.name
                                m.path = ent.path
                                m.stat.return_value = FakeStat(1000)
                                wrapped.append(m)
                            else:
                                wrapped.append(ent)
                        return wrapped

                    with mock.patch("os.scandir", side_effect=fake_scandir):
                        status = mapper.host_pid_status()
                        self.assertEqual(status["uid"], 10001)
                        self.assertEqual(status["other_uid_pids"], 1)
                        self.assertEqual(status["other_uid_readable_fds"], 0)
                        self.assertFalse(status["can_read_other_users"])


if __name__ == "__main__":
    unittest.main()
