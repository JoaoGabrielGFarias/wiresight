import io
import unittest
from unittest import mock

from app.classifier import SiteClassifier
from app.dns_cache import DomainResolver
from app.models import ProcessInfo
from app.state import CaptureState
from app.tshark_engine import (
    MAX_DISPLAY_FILTER_LEN,
    TSHARK_FIELDS,
    TSharkEngine,
    build_self_capture_filter,
    enrich_packet,
    mask_sensitive_uri,
    parse_tshark_line,
)


class _FakeProcMapper:
    def lookup(self, protocol: str, local_ip: str, local_port: int | None) -> tuple[ProcessInfo | None, str]:
        if local_port == 52010:
            return ProcessInfo(pid=4120, name="Google Chrome", binary="chrome", cmdline="/usr/bin/google-chrome"), "exato"
        if local_port == 53100:
            return ProcessInfo(pid=900, name="systemd-resolved", binary="systemd-resolve", cmdline="systemd-resolved"), "porta"
        return None, "desconhecida"

    def refresh(self, force: bool = False) -> None:
        return None

    def start_background_refresh(self, interval: float = 1.5) -> None:
        return None

    def stop_background_refresh(self) -> None:
        return None


def _make_line(overrides: dict[str, str]) -> str:
    cols = [""] * len(TSHARK_FIELDS)
    for k, v in overrides.items():
        cols[TSHARK_FIELDS.index(k)] = v
    return "\t".join(cols)


class TestTSharkParser(unittest.TestCase):
    def test_dns_then_tls_sni_then_followup_packet_enrichment(self) -> None:
        resolver = DomainResolver(resolve_ptr=False)
        clf = SiteClassifier()
        proc_mapper = _FakeProcMapper()
        local_ips = {"192.168.1.42"}

        # 1. DNS Response mapping 157.240.222.60 -> web.whatsapp.com
        dns_line = _make_line({
            "frame.number": "1",
            "frame.time_epoch": "1733600000.123",
            "frame.len": "114",
            "_ws.col.protocol": "DNS",
            "_ws.col.info": "Standard query response A web.whatsapp.com",
            "frame.protocols": "eth:ip:udp:dns",
            "ip.src": "1.1.1.1",
            "ip.dst": "192.168.1.42",
            "udp.srcport": "53",
            "udp.dstport": "53100",
            "dns.qry.name": "web.whatsapp.com",
            "dns.a": "157.240.222.60",
            "dns.flags.response": "1",
        })
        p1 = parse_tshark_line(dns_line)
        self.assertIsNotNone(p1)
        assert p1 is not None
        e1 = enrich_packet(
            p1,
            packet_id=1,
            local_ips=local_ips,
            resolver=resolver,
            proc_mapper=proc_mapper,  # type: ignore[arg-type]
            classifier=clf,
            trigger_ptr=False,
        )
        self.assertEqual(e1.app_name, "systemd-resolved")
        self.assertEqual(e1.app_confidence, "porta")
        self.assertEqual(e1.direction, "in")
        self.assertNotIn("app_cmdline", e1.to_dict())

        # 2. TLS ClientHello with SNI to shared CDN IP 104.18.32.47
        sni_line = _make_line({
            "frame.number": "2",
            "frame.time_epoch": "1733600000.250",
            "frame.len": "517",
            "_ws.col.protocol": "TLSv1.3",
            "_ws.col.info": "Client Hello",
            "frame.protocols": "eth:ip:tcp:tls",
            "ip.src": "192.168.1.42",
            "ip.dst": "104.18.32.47",
            "tcp.srcport": "52010",
            "tcp.dstport": "443",
            "tls.handshake.extensions_server_name": "chatgpt.com",
        })
        p2 = parse_tshark_line(sni_line)
        assert p2 is not None
        e2 = enrich_packet(
            p2,
            packet_id=2,
            local_ips=local_ips,
            resolver=resolver,
            proc_mapper=proc_mapper,  # type: ignore[arg-type]
            classifier=clf,
            trigger_ptr=False,
        )
        self.assertEqual(e2.app_name, "Google Chrome")
        self.assertEqual(e2.app_confidence, "exato")
        self.assertEqual(e2.site_name, "ChatGPT / OpenAI")
        self.assertEqual(e2.site_hostname, "chatgpt.com")
        self.assertEqual(e2.site_source, "SNI")
        self.assertEqual(e2.sni_check, "sem_dns")
        self.assertEqual(e2.direction, "out")

        # 3. Subsequent encrypted inbound packet on same 5-tuple without SNI
        data_line = _make_line({
            "frame.number": "3",
            "frame.time_epoch": "1733600000.310",
            "frame.len": "1420",
            "_ws.col.protocol": "TLSv1.3",
            "_ws.col.info": "Application Data",
            "frame.protocols": "eth:ip:tcp:tls",
            "ip.src": "104.18.32.47",
            "ip.dst": "192.168.1.42",
            "tcp.srcport": "443",
            "tcp.dstport": "52010",
        })
        p3 = parse_tshark_line(data_line)
        assert p3 is not None
        e3 = enrich_packet(
            p3,
            packet_id=3,
            local_ips=local_ips,
            resolver=resolver,
            proc_mapper=proc_mapper,  # type: ignore[arg-type]
            classifier=clf,
            trigger_ptr=False,
        )
        self.assertEqual(e3.direction, "in")
        self.assertEqual(e3.app_name, "Google Chrome")
        self.assertEqual(e3.site_name, "ChatGPT / OpenAI")
        self.assertEqual(e3.site_source, "SNI")

        # 4. Follow-up packet to 157.240.222.60 resolved via earlier DNS snoop
        wa_line = _make_line({
            "frame.number": "4",
            "frame.time_epoch": "1733600000.400",
            "frame.len": "312",
            "_ws.col.protocol": "TCP",
            "_ws.col.info": "443 -> 52010 [ACK]",
            "frame.protocols": "eth:ip:tcp",
            "ip.src": "157.240.222.60",
            "ip.dst": "192.168.1.42",
            "tcp.srcport": "443",
            "tcp.dstport": "52010",
        })
        p4 = parse_tshark_line(wa_line)
        assert p4 is not None
        e4 = enrich_packet(
            p4,
            packet_id=4,
            local_ips=local_ips,
            resolver=resolver,
            proc_mapper=proc_mapper,  # type: ignore[arg-type]
            classifier=clf,
            trigger_ptr=False,
        )
        self.assertEqual(e4.site_name, "WhatsApp")
        self.assertEqual(e4.site_hostname, "web.whatsapp.com")
        self.assertEqual(e4.site_source, "DNS")

    @staticmethod
    def _make_pipeline() -> tuple[DomainResolver, SiteClassifier, _FakeProcMapper, set[str]]:
        return (
            DomainResolver(resolve_ptr=False),
            SiteClassifier(),
            _FakeProcMapper(),
            {"192.168.1.42"},
        )

    def _enrich_dns(
        self,
        resolver: DomainResolver,
        clf: SiteClassifier,
        proc_mapper: _FakeProcMapper,
        local_ips: set[str],
        *,
        frame: int,
        qname: str,
        ip: str,
        ttl: str = "120",
    ) -> None:
        line = _make_line({
            "frame.number": str(frame),
            "frame.time_epoch": "1733600010.000",
            "frame.len": "96",
            "_ws.col.protocol": "DNS",
            "_ws.col.info": f"Standard query response A {qname}",
            "frame.protocols": "eth:ip:udp:dns",
            "ip.src": "1.1.1.1",
            "ip.dst": "192.168.1.42",
            "udp.srcport": "53",
            "udp.dstport": "53100",
            "dns.qry.name": qname,
            "dns.a": ip,
            "dns.flags.response": "1",
            "dns.resp.ttl": ttl,
        })
        parsed = parse_tshark_line(line)
        assert parsed is not None
        self.assertEqual(parsed["dns_ttl"], float(ttl))
        enrich_packet(
            parsed,
            packet_id=frame,
            local_ips=local_ips,
            resolver=resolver,
            proc_mapper=proc_mapper,  # type: ignore[arg-type]
            classifier=clf,
            trigger_ptr=False,
        )

    @staticmethod
    def _enrich_sni(
        resolver: DomainResolver,
        clf: SiteClassifier,
        proc_mapper: _FakeProcMapper,
        local_ips: set[str],
        *,
        frame: int,
        ip: str,
        port: int,
        sni: str,
    ):
        line = _make_line({
            "frame.number": str(frame),
            "frame.time_epoch": "1733600010.100",
            "frame.len": "517",
            "_ws.col.protocol": "TLSv1.3",
            "_ws.col.info": "Client Hello",
            "frame.protocols": "eth:ip:tcp:tls",
            "ip.src": "192.168.1.42",
            "ip.dst": ip,
            "tcp.srcport": str(port),
            "tcp.dstport": "443",
            "tls.handshake.extensions_server_name": sni,
        })
        parsed = parse_tshark_line(line)
        assert parsed is not None
        return enrich_packet(
            parsed,
            packet_id=frame,
            local_ips=local_ips,
            resolver=resolver,
            proc_mapper=proc_mapper,  # type: ignore[arg-type]
            classifier=clf,
            trigger_ptr=False,
        )

    def test_sni_check_confere(self) -> None:
        resolver, clf, proc_mapper, local_ips = self._make_pipeline()
        self._enrich_dns(resolver, clf, proc_mapper, local_ips, frame=10, qname="example.org", ip="192.0.2.10")
        ev_exact = self._enrich_sni(resolver, clf, proc_mapper, local_ips, frame=11, ip="192.0.2.10", port=52010, sni="example.org")
        self.assertEqual(ev_exact.sni_check, "confere")

        ev_sub = self._enrich_sni(resolver, clf, proc_mapper, local_ips, frame=12, ip="192.0.2.10", port=52011, sni="cdn.example.org")
        self.assertEqual(ev_sub.sni_check, "confere")

        self._enrich_dns(resolver, clf, proc_mapper, local_ips, frame=13, qname="sub.example.net", ip="192.0.2.11")
        ev_parent = self._enrich_sni(resolver, clf, proc_mapper, local_ips, frame=14, ip="192.0.2.11", port=52012, sni="example.net")
        self.assertEqual(ev_parent.sni_check, "confere")

    def test_sni_check_divergente(self) -> None:
        resolver, clf, proc_mapper, local_ips = self._make_pipeline()
        self._enrich_dns(resolver, clf, proc_mapper, local_ips, frame=10, qname="cdn.example", ip="192.0.2.50")
        ev = self._enrich_sni(resolver, clf, proc_mapper, local_ips, frame=11, ip="192.0.2.50", port=52012, sni="tracker.example")
        self.assertEqual(ev.sni_check, "divergente")

    def test_sni_check_sem_dns(self) -> None:
        resolver, clf, proc_mapper, local_ips = self._make_pipeline()
        ev = self._enrich_sni(resolver, clf, proc_mapper, local_ips, frame=10, ip="198.51.100.88", port=52013, sni="app.example")
        self.assertEqual(ev.sni_check, "sem_dns")

    def test_sni_check_cdn_multiple_dns_names(self) -> None:
        resolver, clf, proc_mapper, local_ips = self._make_pipeline()
        self._enrich_dns(resolver, clf, proc_mapper, local_ips, frame=10, qname="site-a.example", ip="203.0.113.10")
        self._enrich_dns(resolver, clf, proc_mapper, local_ips, frame=11, qname="site-b.example", ip="203.0.113.10")
        self._enrich_dns(resolver, clf, proc_mapper, local_ips, frame=12, qname="site-c.example", ip="203.0.113.10")
        ev = self._enrich_sni(resolver, clf, proc_mapper, local_ips, frame=13, ip="203.0.113.10", port=52014, sni="site-a.example")
        self.assertEqual(ev.sni_check, "confere")

    def test_sni_check_normalization(self) -> None:
        resolver, clf, proc_mapper, local_ips = self._make_pipeline()
        self._enrich_dns(resolver, clf, proc_mapper, local_ips, frame=10, qname="API.Example.COM.", ip="203.0.113.20")
        ev_lower = self._enrich_sni(resolver, clf, proc_mapper, local_ips, frame=11, ip="203.0.113.20", port=52015, sni="api.example.com")
        self.assertEqual(ev_lower.sni_check, "confere")

        ev_upper_dot = self._enrich_sni(resolver, clf, proc_mapper, local_ips, frame=12, ip="203.0.113.20", port=52016, sni="V2.API.EXAMPLE.COM.")
        self.assertEqual(ev_upper_dot.sni_check, "confere")

    def test_sensitive_uri_masking(self) -> None:
        masked = mask_sensitive_uri("/api/data?token=abc123&page=2&API_KEY=xyz&secret=s1&password=p1")
        self.assertEqual(masked, "/api/data?token=***&page=2&API_KEY=***&secret=***&password=***")

        http_line = _make_line({
            "frame.number": "23",
            "frame.time_epoch": "1733600010.200",
            "frame.len": "210",
            "_ws.col.protocol": "HTTP",
            "_ws.col.info": "GET /login?auth=secret99&ok=1 HTTP/1.1",
            "frame.protocols": "eth:ip:tcp:http",
            "ip.src": "192.168.1.42",
            "ip.dst": "93.184.216.34",
            "tcp.srcport": "52010",
            "tcp.dstport": "80",
            "http.host": "example.com",
            "http.request.method": "GET",
            "http.request.uri": "/login?auth=secret99&ok=1",
        })
        p_http = parse_tshark_line(http_line)
        assert p_http is not None
        self.assertEqual(p_http["http_uri"], "/login?auth=***&ok=1")
        self.assertEqual(p_http["info"], "GET /login?auth=***&ok=1 HTTP/1.1")

    def test_bidirectional_same_connection_aggregates_into_single_site(self) -> None:
        resolver, clf, proc_mapper, _ = self._make_pipeline()
        local_ips = {"192.168.1.42", "2001:db8::42"}
        state = CaptureState(max_packets=100, max_flows=50)
        try:
            # IPv6 connection: local:52000 <-> 2607:6bc0::10:443 (sem DNS/SNI)
            out_v6 = parse_tshark_line(_make_line({
                "frame.number": "1",
                "frame.time_epoch": "1733600100.000",
                "frame.len": "300",
                "_ws.col.protocol": "TCP",
                "_ws.col.info": "52000 -> 443 [SYN]",
                "frame.protocols": "eth:ipv6:tcp",
                "ipv6.src": "2001:db8::42",
                "ipv6.dst": "2607:6bc0::10",
                "tcp.srcport": "52000",
                "tcp.dstport": "443",
            }))
            in_v6 = parse_tshark_line(_make_line({
                "frame.number": "2",
                "frame.time_epoch": "1733600100.050",
                "frame.len": "1200",
                "_ws.col.protocol": "TCP",
                "_ws.col.info": "443 -> 52000 [SYN, ACK]",
                "frame.protocols": "eth:ipv6:tcp",
                "ipv6.src": "2607:6bc0::10",
                "ipv6.dst": "2001:db8::42",
                "tcp.srcport": "443",
                "tcp.dstport": "52000",
            }))
            assert out_v6 is not None and in_v6 is not None

            ev_out = enrich_packet(
                out_v6,
                packet_id=1,
                local_ips=local_ips,
                resolver=resolver,
                proc_mapper=proc_mapper,  # type: ignore[arg-type]
                classifier=clf,
                trigger_ptr=False,
            )
            ev_in = enrich_packet(
                in_v6,
                packet_id=2,
                local_ips=local_ips,
                resolver=resolver,
                proc_mapper=proc_mapper,  # type: ignore[arg-type]
                classifier=clf,
                trigger_ptr=False,
            )
            self.assertEqual(ev_out.direction, "out")
            self.assertEqual(ev_in.direction, "in")
            self.assertEqual(ev_out.site_name, "Web HTTPS (2607:6bc0::10)")
            self.assertEqual(ev_in.site_name, "Web HTTPS (2607:6bc0::10)")

            state.add_packet(ev_out, emit_sse=False)
            state.add_packet(ev_in, emit_sse=False)

            # IPv4 connection: local:52001 <-> 44.253.115.88:443
            out_v4 = parse_tshark_line(_make_line({
                "frame.number": "3",
                "frame.time_epoch": "1733600101.000",
                "frame.len": "250",
                "_ws.col.protocol": "TCP",
                "_ws.col.info": "52001 -> 443 [PSH, ACK]",
                "frame.protocols": "eth:ip:tcp",
                "ip.src": "192.168.1.42",
                "ip.dst": "44.253.115.88",
                "tcp.srcport": "52001",
                "tcp.dstport": "443",
            }))
            in_v4 = parse_tshark_line(_make_line({
                "frame.number": "4",
                "frame.time_epoch": "1733600101.050",
                "frame.len": "950",
                "_ws.col.protocol": "TCP",
                "_ws.col.info": "443 -> 52001 [ACK]",
                "frame.protocols": "eth:ip:tcp",
                "ip.src": "44.253.115.88",
                "ip.dst": "192.168.1.42",
                "tcp.srcport": "443",
                "tcp.dstport": "52001",
            }))
            assert out_v4 is not None and in_v4 is not None
            state.add_packet(
                enrich_packet(
                    out_v4,
                    packet_id=3,
                    local_ips=local_ips,
                    resolver=resolver,
                    proc_mapper=proc_mapper,  # type: ignore[arg-type]
                    classifier=clf,
                    trigger_ptr=False,
                ),
                emit_sse=False,
            )
            state.add_packet(
                enrich_packet(
                    in_v4,
                    packet_id=4,
                    local_ips=local_ips,
                    resolver=resolver,
                    proc_mapper=proc_mapper,  # type: ignore[arg-type]
                    classifier=clf,
                    trigger_ptr=False,
                ),
                emit_sse=False,
            )

            sites = state.get_snapshot()["summary"]["sites"]
            self.assertEqual(len(sites), 2)
            by_name = {s["name"]: s for s in sites}

            v6_site = by_name["Web HTTPS (2607:6bc0::10)"]
            self.assertEqual(v6_site["packets"], 2)
            self.assertEqual(v6_site["bytes_out"], 300)
            self.assertEqual(v6_site["bytes_in"], 1200)
            self.assertEqual(v6_site["total_bytes"], 1500)

            v4_site = by_name["Web HTTPS (44.253.115.88)"]
            self.assertEqual(v4_site["packets"], 2)
            self.assertEqual(v4_site["bytes_out"], 250)
            self.assertEqual(v4_site["bytes_in"], 950)
            self.assertEqual(v4_site["total_bytes"], 1200)
        finally:
            state.close()

    def test_filter_by_app_including_desconhecido(self) -> None:
        from app.models import PacketEvent

        state = CaptureState(max_packets=100, max_flows=50)
        try:
            def _pkt(pid: int, app: str, site: str, length: int, direction: str, rport: int) -> PacketEvent:
                return PacketEvent(
                    id=pid,
                    frame_number=pid,
                    timestamp=1733600200.0 + pid,
                    time_str="12:00:00.000",
                    length=length,
                    protocol="TLSv1.3",
                    protocols_stack="eth:ip:tcp:tls",
                    direction=direction,
                    src_ip="192.168.1.42" if direction == "out" else "198.51.100.1",
                    dst_ip="198.51.100.1" if direction == "out" else "192.168.1.42",
                    src_port=52000 + pid if direction == "out" else rport,
                    dst_port=rport if direction == "out" else 52000 + pid,
                    local_ip="192.168.1.42",
                    remote_ip="198.51.100.1",
                    local_port=52000 + pid,
                    remote_port=rport,
                    app_name=app,
                    app_pid=1000 if app == "Google Chrome" else None,
                    app_binary="chrome" if app == "Google Chrome" else "",
                    app_confidence="exato" if app == "Google Chrome" else "desconhecida",
                    site_name=site,
                    site_hostname=site,
                    site_category="Web",
                    site_color="#3b82f6",
                    site_source="SNI",
                    flow_key=f"tcp|192.168.1.42:{52000 + pid}<->198.51.100.1:{rport}",
                )

            # Chrome -> GitHub + shared Cloudflare
            state.add_packet(_pkt(1, "Google Chrome", "GitHub", 400, "out", 443), emit_sse=False)
            state.add_packet(_pkt(2, "Google Chrome", "Cloudflare", 600, "in", 443), emit_sse=False)
            # Desconhecido (and empty app_name) -> Web HTTPS + shared Cloudflare + cdn.example
            state.add_packet(_pkt(3, "Desconhecido", "Web HTTPS (2607:6bc0::10)", 300, "out", 443), emit_sse=False)
            state.add_packet(_pkt(4, "Desconhecido", "Cloudflare", 150, "in", 443), emit_sse=False)
            state.add_packet(_pkt(5, "", "cdn.example", 220, "out", 8443), emit_sse=False)

            snap_desc = state.get_snapshot(app="Desconhecido")
            desc_sites = {s["name"]: s for s in snap_desc["summary"]["sites"]}
            self.assertEqual(set(desc_sites.keys()), {"Web HTTPS (2607:6bc0::10)", "Cloudflare", "cdn.example"})
            # Projected to Desconhecido's bytes on shared Cloudflare (150, not Chrome's 600)
            self.assertEqual(desc_sites["Cloudflare"]["total_bytes"], 150)
            self.assertEqual(len(snap_desc["summary"]["flows"]), 3)
            self.assertTrue(all(f["app_name"] == "Desconhecido" for f in snap_desc["summary"]["flows"]))
            self.assertEqual(len(snap_desc["packets"]), 3)
            # Full apps list preserved so UI can keep highlighting the selected app
            app_names = {a["name"] for a in snap_desc["summary"]["apps"]}
            self.assertEqual(app_names, {"Google Chrome", "Desconhecido"})

            snap_chrome = state.get_snapshot(app="Google Chrome")
            self.assertEqual({s["name"] for s in snap_chrome["summary"]["sites"]}, {"GitHub", "Cloudflare"})
            self.assertEqual(len(snap_chrome["packets"]), 2)
            self.assertEqual(len(snap_chrome["summary"]["flows"]), 2)
        finally:
            state.close()

    def test_engine_input_validation_permission_error_and_streaming_pcap_cap(self) -> None:
        state = CaptureState(max_packets=2, max_flows=10)
        resolver = DomainResolver(resolve_ptr=False)
        clf = SiteClassifier()
        engine = TSharkEngine(
            state=state,
            resolver=resolver,
            proc_mapper=_FakeProcMapper(),  # type: ignore[arg-type]
            classifier=clf,
        )
        try:
            live_cmd = engine.build_tshark_command(binary="/usr/bin/tshark", interface="any")
            self.assertIn("-p", live_cmd)
            pcap_cmd = engine.build_tshark_command(binary="/usr/bin/tshark", pcap_path="/tmp/fake.pcap")
            self.assertNotIn("-p", pcap_cmd)

            ok, msg = engine.start_live(interface="eth0", display_filter="a" * (MAX_DISPLAY_FILTER_LEN + 1))
            self.assertFalse(ok)
            self.assertIn("500", msg)

            with mock.patch.object(engine, "list_interfaces", return_value={"interfaces": [{"name": "any", "label": "any"}]}):
                with mock.patch("shutil.which", return_value="/usr/bin/tshark"):
                    ok, msg = engine.start_live(interface="eth99", display_filter="")
                    self.assertFalse(ok)
                    self.assertIn("não encontrada", msg)

            perm_msg = engine.format_tshark_error(["Couldn't run /usr/bin/dumpcap: Permission denied"], 1)
            self.assertIn("wireshark", perm_msg.lower())
            self.assertNotIn("sudo", perm_msg.lower())

            # Streaming analyze_pcap stops at state.max_packets (2)
            sample_lines = "\n".join(
                _make_line({
                    "frame.number": str(i),
                    "frame.time_epoch": "1733600000.000",
                    "frame.len": "100",
                    "_ws.col.protocol": "TCP",
                    "_ws.col.info": "ACK",
                    "frame.protocols": "eth:ip:tcp",
                    "ip.src": "192.168.1.42",
                    "ip.dst": "93.184.216.34",
                    "tcp.srcport": "52010",
                    "tcp.dstport": "443",
                })
                for i in range(1, 6)
            ) + "\n"

            fake_proc = mock.MagicMock()
            fake_proc.stdout = io.StringIO(sample_lines)
            fake_proc.stderr = io.StringIO("")
            fake_proc.wait.return_value = 0

            with mock.patch("shutil.which", return_value="/usr/bin/tshark"):
                with mock.patch.object(engine, "get_local_ips", return_value={"192.168.1.42"}):
                    with mock.patch("subprocess.Popen", return_value=fake_proc):
                        count, err = engine.analyze_pcap("/tmp/fake.pcap")
                        self.assertEqual(err, "")
                        self.assertEqual(count, 2)
                        fake_proc.terminate.assert_called_once()
        finally:
            state.close()

    def test_self_capture_filter_uses_configured_port(self) -> None:
        self.assertEqual(
            build_self_capture_filter(8765),
            "not (tcp port 8765 and (host 127.0.0.1 or host ::1))",
        )
        self.assertEqual(
            build_self_capture_filter(9123),
            "not (tcp port 9123 and (host 127.0.0.1 or host ::1))",
        )

        state = CaptureState(max_packets=20, max_flows=10)
        resolver = DomainResolver(resolve_ptr=False)
        clf = SiteClassifier()
        engine = TSharkEngine(
            state=state,
            resolver=resolver,
            proc_mapper=_FakeProcMapper(),  # type: ignore[arg-type]
            classifier=clf,
            listen_port=9123,
        )
        try:
            pcap_cmd = engine.build_tshark_command(
                binary="/usr/bin/tshark",
                pcap_path="/tmp/x.pcap",
                capture_filter=build_self_capture_filter(9123),
            )
            self.assertNotIn("-f", pcap_cmd)

            fake_proc = mock.MagicMock()
            fake_proc.stdout = io.StringIO("")
            fake_proc.stderr = io.StringIO("")
            fake_proc.poll.return_value = 0
            fake_proc.wait.return_value = 0

            with mock.patch("shutil.which", return_value="/usr/bin/tshark"):
                with mock.patch.object(engine, "list_interfaces", return_value={"interfaces": [{"name": "any", "label": "any"}]}):
                    with mock.patch.object(engine, "get_local_ips", return_value={"127.0.0.1"}):
                        with mock.patch("subprocess.Popen", return_value=fake_proc) as popen_mock:
                            ok, err = engine.start_live(interface="any")
                            self.assertTrue(ok, err)
                            cmd = popen_mock.call_args[0][0]
                            self.assertIn("-f", cmd)
                            f_idx = cmd.index("-f")
                            self.assertEqual(
                                cmd[f_idx + 1],
                                "not (tcp port 9123 and (host 127.0.0.1 or host ::1))",
                            )
                            engine.stop()
        finally:
            state.close()

    def test_literal_ip_in_http_host_sni_and_dns_treated_as_ip(self) -> None:
        resolver, clf, proc_mapper, _ = self._make_pipeline()
        local_ips = {"127.0.0.1", "::1"}

        # IPv4 HTTP Host "127.0.0.1:8765"
        http_v4 = parse_tshark_line(_make_line({
            "frame.number": "1",
            "frame.time_epoch": "1733600300.100",
            "frame.len": "180",
            "_ws.col.protocol": "HTTP",
            "_ws.col.info": "GET /api/status HTTP/1.1",
            "frame.protocols": "eth:ip:tcp:http",
            "ip.src": "127.0.0.1",
            "ip.dst": "127.0.0.1",
            "tcp.srcport": "52010",
            "tcp.dstport": "8765",
            "http.host": "127.0.0.1:8765",
        }))
        assert http_v4 is not None
        self.assertEqual(http_v4["http_host"], "127.0.0.1")
        ev_http_v4 = enrich_packet(
            http_v4,
            packet_id=1,
            local_ips=local_ips,
            resolver=resolver,
            proc_mapper=proc_mapper,  # type: ignore[arg-type]
            classifier=clf,
            trigger_ptr=False,
        )
        self.assertEqual(ev_http_v4.site_name, "Localhost")
        self.assertNotEqual(ev_http_v4.site_name, "0.1")
        self.assertEqual(ev_http_v4.site_hostname, "127.0.0.1")

        # IPv6 HTTP Host "[::1]:8765"
        http_v6 = parse_tshark_line(_make_line({
            "frame.number": "2",
            "frame.time_epoch": "1733600300.200",
            "frame.len": "180",
            "_ws.col.protocol": "HTTP",
            "_ws.col.info": "GET /api/status HTTP/1.1",
            "frame.protocols": "eth:ipv6:tcp:http",
            "ipv6.src": "::1",
            "ipv6.dst": "::1",
            "tcp.srcport": "52010",
            "tcp.dstport": "8765",
            "http.host": "[::1]:8765",
        }))
        assert http_v6 is not None
        self.assertEqual(http_v6["http_host"], "::1")
        ev_http_v6 = enrich_packet(
            http_v6,
            packet_id=2,
            local_ips=local_ips,
            resolver=resolver,
            proc_mapper=proc_mapper,  # type: ignore[arg-type]
            classifier=clf,
            trigger_ptr=False,
        )
        self.assertEqual(ev_http_v6.site_name, "Localhost")
        self.assertEqual(ev_http_v6.site_hostname, "::1")

        # IPv4 TLS SNI "127.0.0.1"
        sni_v4 = parse_tshark_line(_make_line({
            "frame.number": "3",
            "frame.time_epoch": "1733600300.300",
            "frame.len": "300",
            "_ws.col.protocol": "TLSv1.3",
            "_ws.col.info": "Client Hello",
            "frame.protocols": "eth:ip:tcp:tls",
            "ip.src": "127.0.0.1",
            "ip.dst": "127.0.0.1",
            "tcp.srcport": "52010",
            "tcp.dstport": "8443",
            "tls.handshake.extensions_server_name": "127.0.0.1",
        }))
        assert sni_v4 is not None
        ev_sni_v4 = enrich_packet(
            sni_v4,
            packet_id=3,
            local_ips=local_ips,
            resolver=resolver,
            proc_mapper=proc_mapper,  # type: ignore[arg-type]
            classifier=clf,
            trigger_ptr=False,
        )
        self.assertEqual(ev_sni_v4.site_name, "Localhost")
        self.assertEqual(ev_sni_v4.sni_check, "")

        # IPv6 TLS SNI "[::1]:8765"
        sni_v6 = parse_tshark_line(_make_line({
            "frame.number": "4",
            "frame.time_epoch": "1733600300.400",
            "frame.len": "300",
            "_ws.col.protocol": "TLSv1.3",
            "_ws.col.info": "Client Hello",
            "frame.protocols": "eth:ipv6:tcp:tls",
            "ipv6.src": "::1",
            "ipv6.dst": "::1",
            "tcp.srcport": "52010",
            "tcp.dstport": "8443",
            "tls.handshake.extensions_server_name": "[::1]:8765",
        }))
        assert sni_v6 is not None
        ev_sni_v6 = enrich_packet(
            sni_v6,
            packet_id=4,
            local_ips=local_ips,
            resolver=resolver,
            proc_mapper=proc_mapper,  # type: ignore[arg-type]
            classifier=clf,
            trigger_ptr=False,
        )
        self.assertEqual(ev_sni_v6.site_name, "Localhost")
        self.assertEqual(ev_sni_v6.sni_check, "")

        # DNS query "127.0.0.1" must not pollute resolver or become "0.1"
        dns_lit = parse_tshark_line(_make_line({
            "frame.number": "5",
            "frame.time_epoch": "1733600300.500",
            "frame.len": "90",
            "_ws.col.protocol": "DNS",
            "_ws.col.info": "Standard query A 127.0.0.1",
            "frame.protocols": "eth:ip:udp:dns",
            "ip.src": "127.0.0.1",
            "ip.dst": "127.0.0.1",
            "udp.srcport": "53100",
            "udp.dstport": "53",
            "dns.qry.name": "127.0.0.1",
            "dns.a": "127.0.0.1",
            "dns.flags.response": "1",
        }))
        assert dns_lit is not None
        ev_dns = enrich_packet(
            dns_lit,
            packet_id=5,
            local_ips=local_ips,
            resolver=resolver,
            proc_mapper=proc_mapper,  # type: ignore[arg-type]
            classifier=clf,
            trigger_ptr=False,
        )
        self.assertEqual(ev_dns.site_name, "Localhost")
        self.assertEqual(resolver.lookup_ip("127.0.0.1", trigger_ptr=False), ("", ""))


if __name__ == "__main__":
    unittest.main()
