import time
import unittest

from app.dns_cache import DomainResolver


class TestDomainResolver(unittest.TestCase):
    def test_ptr_disabled_by_default(self) -> None:
        resolver = DomainResolver()
        self.assertFalse(resolver._resolve_ptr)
        self.assertIsNone(resolver._executor)

    def test_dns_snooping_and_sni_precedence(self) -> None:
        resolver = DomainResolver(resolve_ptr=False, dns_ttl=60.0)
        resolver.record_dns_response("www.youtube.com.", ["142.250.1.10", "2800:3f0:4001::10"])

        host, src = resolver.lookup_ip("142.250.1.10", trigger_ptr=False)
        self.assertEqual(host, "www.youtube.com")
        self.assertEqual(src, "DNS")

        # PTR should NOT overwrite DNS
        resolver.record_host_for_ip("142.250.1.10", "gru06s71-in-f14.1e100.net", "PTR")
        host, src = resolver.lookup_ip("142.250.1.10", trigger_ptr=False)
        self.assertEqual(host, "www.youtube.com")
        self.assertEqual(src, "DNS")

        # SNI SHOULD overwrite DNS in _ip_cache, while DNS domain stays tracked separately
        resolver.record_host_for_ip("142.250.1.10", "rr1.googlevideo.com", "SNI")
        host, src = resolver.lookup_ip("142.250.1.10", trigger_ptr=False)
        self.assertEqual(host, "rr1.googlevideo.com")
        self.assertEqual(src, "SNI")
        self.assertEqual(resolver.lookup_dns_domains("142.250.1.10"), ["www.youtube.com"])

    def test_real_dns_ttl_and_one_hour_cap(self) -> None:
        resolver = DomainResolver(resolve_ptr=False)
        resolver.record_dns_response("short.example.com", ["93.184.216.34"], ttl=0.05)
        self.assertEqual(resolver.lookup_dns_domains("93.184.216.34"), ["short.example.com"])
        time.sleep(0.08)
        self.assertEqual(resolver.lookup_dns_domains("93.184.216.34"), [])

        before = time.time()
        resolver.record_dns_response("long.example.com", ["93.184.216.35"], ttl=999999.0)
        _, _, exp = resolver._ip_cache["93.184.216.35"]
        self.assertLessEqual(exp - before, 3601.0)

    def test_flow_cache_preserves_shared_cdn_sni(self) -> None:
        resolver = DomainResolver(resolve_ptr=False)
        flow1 = "tcp|192.168.1.10:50001<->104.18.32.47:443"
        flow2 = "tcp|192.168.1.10:50002<->104.18.32.47:443"

        resolver.record_flow_host(flow1, "chatgpt.com", "SNI")
        resolver.record_flow_host(flow2, "discord.com", "SNI")

        self.assertEqual(resolver.lookup_flow_host(flow1), ("chatgpt.com", "SNI"))
        self.assertEqual(resolver.lookup_flow_host(flow2), ("discord.com", "SNI"))

    def test_ttl_expiration(self) -> None:
        resolver = DomainResolver(resolve_ptr=False, dns_ttl=0.05)
        resolver.record_dns_response("example.com", ["93.184.216.34"])
        self.assertEqual(resolver.lookup_ip("93.184.216.34", trigger_ptr=False), ("example.com", "DNS"))
        time.sleep(0.08)
        self.assertEqual(resolver.lookup_ip("93.184.216.34", trigger_ptr=False), ("", ""))


if __name__ == "__main__":
    unittest.main()
