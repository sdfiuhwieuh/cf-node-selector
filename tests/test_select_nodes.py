"""Unit tests for cf-node-selector parsing, deduplication, classification, and B2 scoring."""

import ipaddress
from pathlib import Path
import sys
import tempfile
import unittest

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

import select_nodes as sn


class SelectNodesTests(unittest.TestCase):
    def test_parse_line_cleans_zero_width_and_rejects_banners(self) -> None:
        banner1 = "162.159.198.1:443#WeTest优选| 12-18 01:30 | BestCF.pages.dev"
        banner2 = "162.159.197.1:443#Mia优选 | 分享免费优选网 BestCF.pages.dev"
        self.assertIsNone(sn.parse_line(banner1))
        self.assertIsNone(sn.parse_line(banner2))
        self.assertIsNone(sn.parse_line("<html>502 Bad Gateway</html>"))
        self.assertIsNone(sn.parse_line("127.0.0.1:443#loopback"))

        zw_line = "149.104.22.2:40867#Mia优选 | H\u200bK\u200b \u200bT\u200bG\u200b:\u200b@\u200bM\u200bi\u200ba"
        entry = sn.parse_line(zw_line)
        self.assertIsNotNone(entry)
        self.assertEqual(entry.host, "149.104.22.2")
        self.assertEqual(entry.port, 40867)
        self.assertTrue(entry.is_ip)
        self.assertNotIn("\u200b", entry.remark)
        self.assertEqual(entry.region_hint, "HK")

    def test_parse_line_extracts_upstream_metrics_and_isp_tags(self) -> None:
        line_uouin = "172.64.229.180:443#麒麟优选 | 电信 | 172.64.229.180 | 63.89ms | 14.91mb/s"
        e1 = sn.parse_line(line_uouin)
        self.assertIsNotNone(e1)
        self.assertEqual(e1.isp_tags, {"ct"})
        self.assertEqual(e1.upstream_ms, 63.89)
        self.assertEqual(e1.upstream_mbps, 14.91)

        line_multi = "172.64.157.5:443#麒麟优选 | 多线 | 172.64.157.5 | 65.94ms | 0.14mb/s"
        e2 = sn.parse_line(line_multi)
        self.assertIsNotNone(e2)
        self.assertEqual(e2.isp_tags, set())

        line_domain = "china-unicom.cname.cloudflare.468123.xyz:443#VPS789优选"
        e3 = sn.parse_line(line_domain)
        self.assertIsNotNone(e3)
        self.assertFalse(e3.is_ip)
        self.assertEqual(e3.isp_tags, {"cu"})

    def test_parse_host_port_variants(self) -> None:
        self.assertEqual(sn.parse_host_port("[2606:4700::1]:8443"), ("2606:4700::1", 8443, True))
        self.assertEqual(sn.parse_host_port("2606:4700:0000::1"), ("2606:4700::1", 443, True))
        self.assertEqual(sn.parse_host_port("cf.877774.xyz"), ("cf.877774.xyz", 443, False))
        self.assertIsNone(sn.parse_host_port("10.0.0.1:443"))
        self.assertIsNone(sn.parse_host_port("104.16.1.1:70000"))

    def test_cf_classification_and_b2_scoring(self) -> None:
        nets = [ipaddress.ip_network(c) for c in sn.FALLBACK_CF_CIDRS]
        self.assertTrue(sn.is_cf_ip("104.17.22.145", nets))
        self.assertTrue(sn.is_cf_ip("104.29.111.18", nets))
        self.assertFalse(sn.is_cf_ip("149.104.22.2", nets))

        hkg_node = sn.CandidateNode(
            ip="172.64.229.180",
            port=443,
            is_cf=True,
            isp_tags={"ct"},
            upstream_ms=63.89,
            upstream_mbps=14.91,
            ttfb_ms=190.0,
            colo="HKG",
            speed_mbps=25.0,
        )
        us_east_node = sn.CandidateNode(
            ip="104.18.1.1",
            port=443,
            is_cf=True,
            ttfb_ms=15.0,
            colo="IAD",
            speed_mbps=35.0,
        )
        slow_stale_node = sn.CandidateNode(
            ip="104.18.45.14",
            port=443,
            is_cf=True,
            upstream_mbps=70.0,
            ttfb_ms=820.0,
            colo="SIN",
            speed_mbps=1.4,
        )
        self.assertGreater(sn.score_node(hkg_node, mode="b2"), sn.score_node(us_east_node, mode="b2"))
        self.assertGreater(sn.score_node(hkg_node, mode="b2"), sn.score_node(slow_stale_node, mode="b2"))
        self.assertEqual(sn.format_endpoint(hkg_node), "172.64.229.180:443#HKG | 电信 | 190ms | 25.00MB/s")

    def test_merge_and_output_split(self) -> None:
        bucket = {}
        sn.merge_entry(bucket, sn.RawEntry("104.16.1.1", 443, True, isp_tags={"ct"}, upstream_ms=120.0))
        sn.merge_entry(bucket, sn.RawEntry("104.16.1.1", 443, True, isp_tags={"cu"}, upstream_ms=80.0, upstream_mbps=20.0))
        merged = bucket[("104.16.1.1", 443)]
        self.assertEqual(merged.sources, 2)
        self.assertEqual(merged.isp_tags, {"ct", "cu"})
        self.assertEqual(merged.upstream_ms, 80.0)
        self.assertEqual(merged.upstream_mbps, 20.0)

        nodes = [
            sn.CandidateNode("104.16.1.1", 443, True, isp_tags={"ct"}, ttfb_ms=100, colo="HKG", speed_mbps=20.0, score=280.0),
            sn.CandidateNode("149.104.22.2", 40867, False, ttfb_ms=150, colo="HKG", speed_mbps=15.0, score=240.0),
        ]
        with tempfile.TemporaryDirectory() as tmp:
            out_dir = Path(tmp)
            res = sn.write_outputs(
                out_dir=out_dir,
                ranked=nodes,
                source_stats=[{"url": "u1", "ok": True, "parsed": 2}],
                total_raw=2,
                total_candidates=2,
                total_alive=2,
                top_n=10,
                min_speed_mbps=1.0,
                mode="b2",
            )
            self.assertEqual(len(res["best"]), 2)
            self.assertEqual(len(res["cf"]), 1)
            self.assertEqual(len(res["proxyip"]), 1)
            self.assertIn("反代", (out_dir / "proxyip.txt").read_text(encoding="utf-8"))
            self.assertNotIn("反代", (out_dir / "cf.txt").read_text(encoding="utf-8"))


if __name__ == "__main__":
    unittest.main()
