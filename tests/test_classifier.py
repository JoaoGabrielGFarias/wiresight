import unittest

from app.classifier import SiteClassifier, extract_literal_ip, extract_registrable_domain


class TestClassifier(unittest.TestCase):
    def setUp(self) -> None:
        self.clf = SiteClassifier()

    def test_curated_services(self) -> None:
        cases = [
            ("rr3---sn-bg0s7n7e.googlevideo.com", "YouTube", "Streaming"),
            ("web.whatsapp.com", "WhatsApp", "Mensagens"),
            ("api.github.com", "GitHub", "Dev"),
            ("dash.cloudflare.com", "Cloudflare", "Cloud / CDN"),
            ("www.mercadolivre.com.br", "Mercado Livre", "E-commerce"),
            ("chatgpt.com", "ChatGPT / OpenAI", "IA"),
            ("audio-fa.scdn.co", "Spotify", "Música"),
        ]
        for host, expected_name, expected_cat in cases:
            res = self.clf.classify(hostname=host, source="SNI")
            self.assertEqual(res.name, expected_name)
            self.assertEqual(res.category, expected_cat)
            self.assertEqual(res.source, "SNI")

    def test_extract_registrable_domain_two_level_tlds(self) -> None:
        self.assertEqual(extract_registrable_domain("cdn.api.meusite.com.br."), "meusite.com.br")
        self.assertEqual(extract_registrable_domain("portal.servico.co.uk"), "servico.co.uk")
        self.assertEqual(extract_registrable_domain("sub.example.org"), "example.org")

    def test_unknown_domain_uses_registrable_domain(self) -> None:
        res = self.clf.classify(hostname="api.v2.acme-corp.com.br", source="HTTP")
        self.assertEqual(res.name, "acme-corp.com.br")
        self.assertEqual(res.hostname, "api.v2.acme-corp.com.br")
        self.assertEqual(res.source, "HTTP")

    def test_known_ips_and_private_ranges(self) -> None:
        cf = self.clf.classify(ip="1.1.1.1")
        self.assertEqual(cf.name, "Cloudflare DNS")
        self.assertEqual(cf.category, "DNS")

        goog = self.clf.classify(ip="8.8.8.8")
        self.assertEqual(goog.name, "Google DNS")

        lan = self.clf.classify(ip="192.168.10.25")
        self.assertEqual(lan.category, "Rede Local")
        self.assertIn("192.168.10.25", lan.name)

        ts = self.clf.classify(ip="100.80.12.3")
        self.assertEqual(ts.name, "Tailscale / CGNAT")

    def test_port_fallback(self) -> None:
        res = self.clf.classify(ip="93.184.216.34", port=22, protocol="TCP")
        self.assertIn("SSH", res.name)
        self.assertEqual(res.category, "Acesso Remoto")

    def test_literal_ipv4_and_ipv6_not_treated_as_domain(self) -> None:
        self.assertEqual(extract_literal_ip("127.0.0.1"), "127.0.0.1")
        self.assertEqual(extract_literal_ip("127.0.0.1:8765"), "127.0.0.1")
        self.assertEqual(extract_literal_ip("::1"), "::1")
        self.assertEqual(extract_literal_ip("[::1]"), "::1")
        self.assertEqual(extract_literal_ip("[::1]:8765"), "::1")
        self.assertEqual(extract_literal_ip("[2607:6bc0::10]:443"), "2607:6bc0::10")
        self.assertIsNone(extract_literal_ip("example.com"))
        self.assertIsNone(extract_literal_ip("localhost:8765"))

        self.assertEqual(extract_registrable_domain("127.0.0.1"), "127.0.0.1")
        self.assertEqual(extract_registrable_domain("127.0.0.1:8765"), "127.0.0.1")
        self.assertEqual(extract_registrable_domain("[::1]:8765"), "::1")

        # IPv4 literal hostnames must classify as IP, never "0.1"
        v4_loop = self.clf.classify(hostname="127.0.0.1", source="HTTP")
        self.assertEqual(v4_loop.name, "Localhost")
        self.assertEqual(v4_loop.hostname, "127.0.0.1")
        self.assertNotEqual(v4_loop.category, "Web / Domínio")

        v4_port = self.clf.classify(hostname="127.0.0.1:8765", port=8765, source="HTTP")
        self.assertEqual(v4_port.name, "Localhost")
        self.assertEqual(v4_port.hostname, "127.0.0.1")

        v4_priv = self.clf.classify(hostname="192.168.1.5:8080", source="HTTP")
        self.assertEqual(v4_priv.name, "Rede Local (192.168.1.5)")
        self.assertEqual(v4_priv.category, "Rede Local")

        # IPv6 literal hostnames (bare and [ip]:port) must classify as IP, never domain
        v6_loop = self.clf.classify(hostname="::1", source="HTTP")
        self.assertEqual(v6_loop.name, "Localhost")
        self.assertEqual(v6_loop.hostname, "::1")

        v6_bracket_port = self.clf.classify(hostname="[::1]:8765", port=8765, source="HTTP")
        self.assertEqual(v6_bracket_port.name, "Localhost")
        self.assertEqual(v6_bracket_port.hostname, "::1")

        v6_ext = self.clf.classify(hostname="[2607:6bc0::10]:443", port=443, source="SNI")
        self.assertEqual(v6_ext.name, "Web HTTPS (2607:6bc0::10)")
        self.assertEqual(v6_ext.hostname, "2607:6bc0::10")
        self.assertNotEqual(v6_ext.category, "Web / Domínio")


if __name__ == "__main__":
    unittest.main()
