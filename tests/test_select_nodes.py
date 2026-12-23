"""Unit tests for cf-node-selector parsing, JSON APIs, strict trace, jitter, and outputs."""

import ipaddress
import json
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

    def test_parse_json_apis_and_source_specs(self) -> None:
        vps_json = json.dumps({
            "code": 0,
            "data": {
                "CT": [{"ip": "104.18.40.189", "dxLatencyAvg": 87.47, "ydLatencyAvg": 67.82}],
                "good": [{"ip": "test.cloudflare.182682.xyz", "avgLatency": 80, "ltLatency": 0}],
            },
        })
        vps_entries = sn.parse_response_entries(vps_json)
        self.assertEqual(len(vps_entries), 2)
        self.assertEqual(vps_entries[0].isp_tags, {"ct"})
        self.assertEqual(vps_entries[0].upstream_ms, 87.47)
        self.assertFalse(vps_entries[1].is_ip)
        self.assertEqual(vps_entries[1].upstream_ms, 80.0)

        wetest_json = json.dumps({
            "status": True,
            "info": {
                "CM": [{"ip": "2606:4700:83bb::1029:565a", "line": "cm", "colo": "MAA", "rtt_avg": 117.24, "bandwidth": 5.31}],
            },
        })
        wetest_entries = sn.parse_response_entries(wetest_json)
        self.assertEqual(len(wetest_entries), 1)
        self.assertEqual(wetest_entries[0].isp_tags, {"cmcc"})
        self.assertEqual(wetest_entries[0].upstream_mbps, 5.31)
        self.assertEqual(wetest_entries[0].region_hint, "MAA")

        hostmonit_json = json.dumps({
            "code": 200,
            "info": [{"colo": "Default", "ip": "162.159.160.33", "latency": 146, "line": "CU", "speed": 2048}],
        })
        hm_entries = sn.parse_response_entries(hostmonit_json)
        self.assertEqual(len(hm_entries), 1)
        self.assertEqual(hm_entries[0].isp_tags, {"cu"})
        self.assertEqual(hm_entries[0].upstream_ms, 146.0)
        self.assertEqual(hm_entries[0].upstream_mbps, 2.0)

        faas_json = json.dumps({
            "Cf": {
                "result": {
                    "dianxin": ["172.64.53.176"],
                    "liantong": ["172.64.52.20"],
                    "yidong": ["172.64.229.80"],
                    "default": ["172.67.70.92"],
                }
            }
        })
        faas_entries = sn.parse_response_entries(faas_json)
        self.assertEqual(len(faas_entries), 4)
        self.assertEqual(faas_entries[0].isp_tags, {"ct"})
        self.assertEqual(faas_entries[1].isp_tags, {"cu"})
        self.assertEqual(faas_entries[2].isp_tags, {"cmcc"})
        self.assertEqual(faas_entries[3].isp_tags, set())

        with tempfile.TemporaryDirectory() as tmp:
            src = Path(tmp) / "sources.txt"
            src.write_text(
                "# comment\nhttps://example.com/list.txt\npost|https://api.hostmonit.com/get_optimization_ip|{\"key\":\"k\"}\n",
                encoding="utf-8",
            )
            specs = sn.load_source_specs(src)
            self.assertEqual(len(specs), 2)
            self.assertEqual(specs[0].method, "GET")
            self.assertEqual(specs[1].method, "POST")
            self.assertEqual(specs[1].body, '{"key":"k"}')

    def test_strict_trace_validation(self) -> None:
        raw_ok = (
            "HTTP/1.1 200 OK\r\n"
            "Server: cloudflare\r\n"
            "CF-RAY: 123456-HKG\r\n\r\n"
            f"ip=1.2.3.4\ncolo=HKG\nvisit_scheme=https\ntls=TLSv1.3\nkex=X25519\nuag={sn.DEFAULT_USER_AGENT}\n"
        )
        st, hdrs, tr = sn.parse_trace_response(raw_ok)
        self.assertTrue(sn.is_valid_cf_trace(st, hdrs, tr, sn.DEFAULT_USER_AGENT, self_public_ip="9.9.9.9", reject_self_ip=True))
        self.assertFalse(sn.is_valid_cf_trace(st, hdrs, tr, sn.DEFAULT_USER_AGENT, self_public_ip="1.2.3.4", reject_self_ip=True))
        # Official CF edge nodes legitimately echo the caller's own public IP in trace.
        self.assertTrue(sn.is_valid_cf_trace(st, hdrs, tr, sn.DEFAULT_USER_AGENT, self_public_ip="1.2.3.4", reject_self_ip=False))
        self.assertFalse(sn.is_valid_cf_trace(st, {"server": "nginx"}, tr, sn.DEFAULT_USER_AGENT))
        self.assertFalse(sn.is_valid_cf_trace(st, hdrs, {**tr, "uag": "curl/8.0"}, sn.DEFAULT_USER_AGENT))

    def test_cf_classification_b2_scoring_and_jitter(self) -> None:
        nets = [ipaddress.ip_network(c) for c in sn.FALLBACK_CF_CIDRS]
        self.assertTrue(sn.is_cf_ip("104.17.22.145", nets))
        self.assertTrue(sn.is_cf_ip("104.29.111.18", nets))
        self.assertFalse(sn.is_cf_ip("149.104.22.2", nets))

        stable = sn.CandidateNode(
            ip="172.64.229.180",
            port=443,
            is_cf=True,
            isp_tags={"ct"},
            upstream_ms=63.89,
            upstream_mbps=14.91,
            ttfb_ms=190.0,
            jitter_ms=5.0,
            colo="HKG",
            speed_mbps=25.0,
        )
        jittery = sn.CandidateNode(
            ip="172.64.229.181",
            port=443,
            is_cf=True,
            isp_tags={"ct"},
            upstream_ms=63.89,
            upstream_mbps=14.91,
            ttfb_ms=190.0,
            jitter_ms=150.0,
            colo="HKG",
            speed_mbps=25.0,
        )
        slow_stale = sn.CandidateNode(
            ip="104.18.45.14",
            port=443,
            is_cf=True,
            upstream_mbps=70.0,
            ttfb_ms=820.0,
            colo="SIN",
            speed_mbps=1.4,
        )
        self.assertGreater(sn.score_node(stable, mode="b2"), sn.score_node(jittery, mode="b2"))
        self.assertGreater(sn.score_node(stable, mode="b2"), sn.score_node(slow_stale, mode="b2"))
        # Purity dominates download speed (and download speed is hidden from formatted remarks).
        clean_slow = sn.CandidateNode("103.1.1.1", 443, False, ttfb_ms=180.0, jitter_ms=5.0, colo="HKG", clean_score=100, speed_mbps=1.0)
        dirty_fast = sn.CandidateNode("103.1.1.2", 443, False, ttfb_ms=180.0, jitter_ms=5.0, colo="HKG", clean_score=20, speed_mbps=200.0)
        self.assertGreater(sn.score_node(clean_slow, mode="b2"), sn.score_node(dirty_fast, mode="b2"))
        self.assertEqual(sn.compute_clean_score({"status": "success", "hosting": False, "proxy": False, "mobile": False, "isp": "Chunghwa Telecom"}), 100)
        self.assertEqual(sn.compute_clean_score({"status": "success", "hosting": True, "proxy": False, "mobile": False, "org": "Amazon AWS"}), 0)
        self.assertEqual(sn.compute_clean_score(None, is_cf=True), 40)
        self.assertEqual(sn.format_endpoint(stable, region_rank=1), "172.64.229.180:443#香港01 | HKG")
        self.assertEqual(sn.format_endpoint(clean_slow, region_rank=1), "103.1.1.1:443#香港01 | HKG | 净100")

        # ProxyIP with verified real IP country overrides CF colo country while preserving PoP code.
        tw_via_hkg = sn.CandidateNode(
            ip="45.221.115.182",
            port=443,
            is_cf=False,
            colo="HKG",
            ip_country="TW",
            clean_score=85,
            speed_mbps=2.79,
        )
        self.assertEqual(sn.format_endpoint(tw_via_hkg, region_rank=1), "45.221.115.182:443#台湾01 | HKG | 净85")

        # Every built-in PoP mapping must resolve to a Chinese name.
        for iata, cc in sn.COLO_TO_COUNTRY.items():
            self.assertIn(cc, sn.COUNTRY_TO_ZH, f"{iata} -> {cc} missing Chinese label")

    def test_merge_and_output_files(self) -> None:
        nodes = [
            sn.CandidateNode("104.16.1.1", 443, True, isp_tags={"ct"}, ttfb_ms=100, jitter_ms=3, colo="HKG", speed_mbps=20.0, score=280.0),
            sn.CandidateNode("149.104.22.2", 40867, False, ttfb_ms=150, jitter_ms=6, colo="HKG", speed_mbps=15.0, score=240.0),
            sn.CandidateNode("2606:4700::1", 443, True, ttfb_ms=120, jitter_ms=4, colo="SIN", speed_mbps=18.0, score=230.0),
        ]
        with tempfile.TemporaryDirectory() as tmp:
            out_dir = Path(tmp)
            res = sn.write_outputs(
                out_dir=out_dir,
                ranked=nodes,
                source_stats=[{"url": "u1", "ok": True, "parsed": 3}],
                total_raw=3,
                total_candidates=3,
                total_alive=3,
                top_n=10,
                min_speed_mbps=1.0,
                mode="b2",
            )
            self.assertEqual(len(res["top20"]), 3)
            self.assertEqual(len(res["best"]), 3)
            self.assertEqual(len(res["cf"]), 2)
            self.assertEqual(len(res["proxyip"]), 1)
            self.assertEqual(len(res["ipv6"]), 1)
            self.assertTrue((out_dir / "top20.txt").exists())
            self.assertIn("[2606:4700::1]:443#新加坡01 | SIN", (out_dir / "ipv6.txt").read_text(encoding="utf-8"))
            self.assertNotIn("MB/s", (out_dir / "ipv6.txt").read_text(encoding="utf-8"))
            self.assertIn("149.104.22.2:40867#香港01 | HKG", (out_dir / "proxyip.txt").read_text(encoding="utf-8"))

        # Verify top_n=0 retains all nodes meeting min_speed_mbps when >=10 qualify.
        many = [
            sn.CandidateNode(f"104.16.1.{i}", 443, True, ttfb_ms=50, colo="SJC", speed_mbps=float(i))
            for i in range(1, 16)
        ]
        all_qualified = sn.filter_and_select(many, min_speed_mbps=2.0, top_n=0)
        self.assertEqual(len(all_qualified), 14)

    def test_per_region_selection_and_files(self) -> None:
        self.assertEqual(sn.COLO_TO_COUNTRY["CMH"], "US")
        self.assertEqual(sn.COLO_TO_COUNTRY["DUB"], "IE")
        self.assertEqual(sn.COLO_TO_COUNTRY["HAM"], "DE")
        self.assertEqual(sn.COLO_TO_COUNTRY["VIE"], "AT")
        self.assertEqual(sn.COLO_TO_COUNTRY["KIV"], "MD")
        self.assertEqual(sn.get_country_zh("KZ"), "哈萨克斯坦")
        self.assertEqual(sn.get_country_zh("RS"), "塞尔维亚")

        nodes = [
            sn.CandidateNode(f"104.16.1.{i}", 443, True, ttfb_ms=50, colo="ORD", speed_mbps=30.0 - i * 0.1, score=280.0 - i)
            for i in range(8)
        ] + [
            sn.CandidateNode(f"152.175.37.{i}", 443, False, ttfb_ms=200, colo="HKG", speed_mbps=10.0, score=320.0 - i)
            for i in range(3)
        ]
        grouped = sn.select_per_region(nodes, per_region=5)
        # Region ordering follows top tested node score (HK 320 > US 280).
        self.assertEqual(list(grouped.keys()), ["HK", "US"])
        self.assertEqual(len(grouped["US"]), 5)
        self.assertEqual(len(grouped["HK"]), 3)

        with tempfile.TemporaryDirectory() as tmp:
            out_dir = Path(tmp)
            stale_dir = out_dir / "regions"
            stale_dir.mkdir()
            (stale_dir / "OLD.txt").write_text("stale\n", encoding="utf-8")

            res = sn.write_outputs(
                out_dir=out_dir,
                ranked=nodes,
                source_stats=[{"url": "u1", "ok": True, "parsed": 11}],
                total_raw=11,
                total_candidates=11,
                total_alive=11,
                top_n=0,
                min_speed_mbps=1.0,
                mode="b2",
                per_region=5,
            )
            self.assertEqual(len(res["region_top5"]), 8)
            self.assertFalse((stale_dir / "OLD.txt").exists())
            us_lines = (stale_dir / "US.txt").read_text(encoding="utf-8").splitlines()
            hk_lines = (stale_dir / "HK.txt").read_text(encoding="utf-8").splitlines()
            self.assertEqual(len(us_lines), 5)
            self.assertEqual(len(hk_lines), 3)
            self.assertTrue(hk_lines[0].endswith("#香港01 | HKG"))
            self.assertTrue(us_lines[4].endswith("#美国05 | ORD"))

    def test_asia_usw_443_and_region_priority(self) -> None:
        nodes = [
            sn.CandidateNode("172.64.1.1", 443, True, colo="IAD", speed_mbps=140.0, score=500.0),   # US East CF -> excluded
            sn.CandidateNode("172.64.1.9", 443, True, colo="PDX", speed_mbps=80.0, score=490.0),    # Official CF Anycast PDX -> excluded
            sn.CandidateNode("43.174.1.1", 443, False, colo="IAD", ip_country="SG", speed_mbps=120.0, score=480.0),  # fake SG via IAD -> excluded
            sn.CandidateNode("104.248.1.1", 443, False, colo="SIN", ip_country="SG", clean_score=60, speed_mbps=2.0, score=200.0),   # real SG 443 -> kept
            sn.CandidateNode("166.88.1.1", 8443, False, colo="HKG", ip_country="HK", clean_score=100, speed_mbps=3.0, score=220.0),  # non-443 -> excluded
            sn.CandidateNode("103.97.1.1", 443, False, colo="HKG", ip_country="HK", clean_score=100, speed_mbps=2.5, score=210.0),   # real HK 443 -> kept
            sn.CandidateNode("43.170.1.1", 443, False, colo="NRT", ip_country="JP", clean_score=85, speed_mbps=2.8, score=205.0),    # real JP 443 -> kept
            sn.CandidateNode("45.32.2.1", 443, False, colo="SJC", ip_country="US", clean_score=60, speed_mbps=15.0, score=310.0),    # non-CF US-West 443 -> kept
            sn.CandidateNode("104.16.2.2", 8443, False, colo="LAX", ip_country="US", clean_score=60, speed_mbps=12.0, score=300.0),  # US-West 8443 -> excluded
            sn.CandidateNode("147.78.1.1", 443, False, colo="DXB", ip_country="AE", clean_score=60, speed_mbps=1.9, score=250.0),    # AE -> excluded
        ]
        grouped = sn.select_per_region(nodes, per_region=5)
        self.assertEqual(list(grouped.keys())[:3], ["HK", "JP", "SG"])

        picked = sn.select_asia_usw_443(nodes, per_region=3, min_clean_score=65, max_jitter_ms=50.0, max_ttfb_ms=600.0)
        self.assertEqual(
            [(n.ip, n.colo) for n in picked],
            [
                ("103.97.1.1", "HKG"),
                ("43.170.1.1", "NRT"),
            ],
        )

        # Drops jittery/slow ProxyIPs and caps each region at 3 entries.
        noisy = [
            sn.CandidateNode("103.97.2.1", 443, False, colo="HKG", ip_country="HK", clean_score=100, ttfb_ms=150, jitter_ms=80),   # high jitter -> dropped
            sn.CandidateNode("103.97.2.2", 443, False, colo="HKG", ip_country="HK", clean_score=100, ttfb_ms=750, jitter_ms=10),   # high ttfb -> dropped
            *[
                sn.CandidateNode(f"103.97.2.{10 + i}", 443, False, colo="HKG", ip_country="HK", clean_score=100, ttfb_ms=120 + i, jitter_ms=5)
                for i in range(5)
            ],
        ]
        capped = sn.select_asia_usw_443(noisy, per_region=3, min_clean_score=65, max_jitter_ms=50.0, max_ttfb_ms=600.0)
        self.assertEqual([n.ip for n in capped], ["103.97.2.10", "103.97.2.11", "103.97.2.12"])

    def test_fast_cn_443_and_formatting(self) -> None:
        nodes = [
            sn.CandidateNode("104.18.1.1", 443, True, isp_tags={"ct"}, upstream_ms=95.0, colo="PDX", clean_score=40),
            sn.CandidateNode("104.18.1.2", 443, True, isp_tags={"ct"}, upstream_ms=62.0, colo="IAD", clean_score=0),
            sn.CandidateNode("104.18.1.3", 8443, True, isp_tags={"ct"}, upstream_ms=30.0, colo="LAX", clean_score=40),  # non-443 -> excluded
            sn.CandidateNode("172.64.2.1", 443, True, isp_tags={"cmcc"}, upstream_ms=58.0, colo="SJC", clean_score=40),
            sn.CandidateNode("162.159.3.1", 443, True, isp_tags={"cu"}, upstream_ms=71.0, colo="ORD", clean_score=40),
            sn.CandidateNode("104.16.4.1", 443, True, isp_tags=set(), upstream_ms=80.0, colo="PDX", clean_score=40),
        ]
        fast = sn.select_fast_cn_443(nodes, per_isp=10)
        lines = sn.format_fast_endpoints(fast)
        self.assertEqual(
            lines,
            [
                "104.18.1.2:443#电信01 | 美国",
                "104.18.1.1:443#电信02 | 美国",
                "162.159.3.1:443#联通01 | 美国",
                "172.64.2.1:443#移动01 | 美国",
                "104.16.4.1:443#优选01 | 美国",
            ],
        )
        self.assertTrue(all("MB/s" not in l and "PDX" not in l and "ms" not in l for l in lines))
        split_map = sn.split_fast_by_isp(fast)
        self.assertEqual([n.ip for _, n in split_map["ct"]], ["104.18.1.2", "104.18.1.1", "104.16.4.1"])
        self.assertEqual([n.ip for _, n in split_map["cu"]], ["162.159.3.1", "104.16.4.1"])
        self.assertEqual([n.ip for _, n in split_map["cmcc"]], ["172.64.2.1", "104.16.4.1"])

        # Fallback to lowest-TTFB official CF 443 when no upstream_ms exists.
        fb = sn.select_fast_cn_443([
            sn.CandidateNode("104.16.9.1", 443, True, ttfb_ms=110.0),
            sn.CandidateNode("104.16.9.2", 443, True, ttfb_ms=85.0),
        ])
        self.assertEqual([n.ip for _, n in fb], ["104.16.9.2", "104.16.9.1"])

        # ISP-tagged official CF nodes without upstream_ms (e.g. DustinWin/BestCF) are accepted.
        bestcf = sn.select_fast_cn_443([
            sn.CandidateNode("172.66.0.172", 443, True, isp_tags={"ct"}, ttfb_ms=120.0),
        ])
        self.assertEqual([(isp, n.ip) for isp, n in bestcf], [("ct", "172.66.0.172")])

    def test_refine_with_globalping_reranks_drops_slow_and_falls_back(self) -> None:
        fast = [
            ("ct", sn.CandidateNode("172.64.229.71", 443, True, isp_tags={"ct"}, upstream_ms=40.0)),
            ("ct", sn.CandidateNode("172.64.155.159", 443, True, isp_tags={"ct"}, upstream_ms=70.0)),
            ("ct", sn.CandidateNode("104.17.1.1", 443, True, isp_tags={"ct"}, upstream_ms=50.0)),
            ("cu", sn.CandidateNode("104.18.46.131", 443, True, isp_tags={"cu"}, upstream_ms=65.0)),
        ]
        asia = [
            sn.CandidateNode("78.105.183.2", 443, False, colo="TPE", ip_country="TW", clean_score=100),
            sn.CandidateNode("45.192.201.140", 443, False, colo="NRT", ip_country="JP", clean_score=100),
            sn.CandidateNode("103.97.1.1", 443, False, colo="HKG", ip_country="HK", clean_score=100),
            sn.CandidateNode("123.111.169.70", 443, False, colo="ICN", ip_country="KR", clean_score=100),
        ]

        def fake_measure(ip: str, isps: list[str]):
            table = {
                "172.64.229.71": {"ct": {"tcp_ms": 122.0, "tls_ms": 128.0, "colo": "NRT"}},
                "172.64.155.159": {"ct": {"tcp_ms": 63.0, "tls_ms": 69.0, "colo": "SIN"}},
                "104.17.1.1": {"ct": {"tcp_ms": 290.0, "tls_ms": 300.0, "colo": "LAX"}},
                "104.18.46.131": {"cu": {"tcp_ms": 88.0, "tls_ms": 95.0, "colo": "NRT"}},
                "78.105.183.2": {
                    "ct": {"tcp_ms": 312.0, "tls_ms": 330.0, "colo": "TPE"},
                    "cu": {"tcp_ms": 220.0, "tls_ms": 226.0, "colo": "TPE"},
                    "cmcc": {"tcp_ms": 199.0, "tls_ms": 206.0, "colo": "TPE"},
                },
                "45.192.201.140": {"ct": {"tcp_ms": 95.0, "tls_ms": 100.0, "colo": "NRT"}},
                "103.97.1.1": {"ct": {"tcp_ms": 58.0, "tls_ms": 60.0, "colo": "HKG"}},
                "123.111.169.70": {"ct": {"tcp_ms": 82.0, "tls_ms": 88.0, "colo": "ICN"}},
            }
            return {k: v for k, v in table.get(ip, {}).items() if k in isps}, False

        r_fast, r_asia, cn_stats, gp_sum = sn.refine_with_globalping(
            fast, asia, measure_fn=fake_measure, max_fast_tcp_ms=250.0, max_asia_tcp_ms=200.0
        )
        self.assertEqual([n.ip for isp, n in r_fast if isp == "ct"], ["172.64.229.71"])
        self.assertEqual(sn.format_fast_endpoints(r_fast, cn_stats)[0], "172.64.229.71:443#电信01 | 日本")
        self.assertNotIn("78.105.183.2", [n.ip for n in r_asia])
        self.assertEqual(gp_sum["asia_dropped"], 1)

        # Hot-region fast_ct_443 builder skips congested CF SIN for SG and drops >300ms ProxyIPs.
        ct_cf = [
            sn.CandidateNode("172.64.229.71", 443, True, isp_tags={"ct"}),     # NRT -> JP
            sn.CandidateNode("172.64.155.159", 443, True, isp_tags={"ct"}),    # SIN -> SG (skipped)
        ]
        qualified = [
            *ct_cf,
            sn.CandidateNode("61.15.60.54", 443, False, ip_country="HK", colo="HKG", clean_score=100),
            sn.CandidateNode("123.111.169.70", 443, False, ip_country="KR", colo="ICN", clean_score=80),
            sn.CandidateNode("203.0.113.10", 443, False, ip_country="SG", colo="SIN", clean_score=50),
            sn.CandidateNode("203.0.113.99", 443, False, ip_country="TW", colo="TPE", clean_score=100),  # slow >300ms -> dropped
        ]
        def fake_ct_proxy(ip: str, isps: list[str]):
            tbl = {
                "61.15.60.54": {"ct": {"tcp_ms": 55.0, "tls_ms": 60.0, "colo": "HKG"}},
                "203.0.113.10": {"ct": {"tcp_ms": 92.0, "tls_ms": 95.0, "colo": "SIN"}},
                "203.0.113.99": {"ct": {"tcp_ms": 360.0, "tls_ms": 380.0, "colo": "TPE"}},
            }
            return tbl.get(ip, {}), False
        hot, _ = sn.build_ct_hot_fast_list(ct_cf, qualified, cn_stats, per_region=5, measure_fn=fake_ct_proxy)
        hot_lines = sn.format_fast_endpoints(hot, cn_stats)
        self.assertEqual(
            hot_lines,
            [
                "61.15.60.54:443#电信01 | 香港",
                "172.64.229.71:443#电信02 | 日本",
                "123.111.169.70:443#电信03 | 韩国",
                "203.0.113.10:443#电信04 | 新加坡",
            ],
        )

        # Rate-limit fallback keeps original lists intact.
        fb_fast, fb_asia, _, fb_sum = sn.refine_with_globalping(
            fast, asia, measure_fn=lambda ip, isps: ({}, True)
        )
        self.assertTrue(fb_sum["rate_limited"])
        self.assertEqual(len(fb_asia), 4)
        self.assertEqual([n.ip for isp, n in fb_fast if isp == "ct"], ["172.64.229.71", "172.64.155.159", "104.17.1.1"])

    def test_regions_best_history_streak_and_asn_cap(self) -> None:
        now_iso = sn.datetime.now(sn.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
        history = {
            "43.174.192.1:443": {"streak": 4, "ok_runs": 4, "avg_ms": 90.0, "last_seen": now_iso},
            "9.9.9.9:443": {"streak": 10, "ok_runs": 10, "avg_ms": 50.0, "last_seen": "2020-01-01T00:00:00Z"},
        }
        with tempfile.TemporaryDirectory() as tmp:
            hp = Path(tmp) / "ip_history.json"
            hp.write_text(json.dumps(history), encoding="utf-8")
            loaded = sn.load_ip_history(hp, max_age_hours=168.0)
            self.assertIn("43.174.192.1:443", loaded)
            self.assertNotIn("9.9.9.9:443", loaded)

        # HK: 1 passing, 1 CF (excluded), 1 failed on 1 ISP, 1 with high ttfb (>300ms), 1 with only 1 probe -> only 1 emitted (no padding).
        # SG: 3 on AS45102 + 1 on AS132203 -> Pass 1 caps AS45102 at 2 and picks AS132203 ahead of 3rd AS45102.
        # US: med=240/worst=320 passes US threshold (260/350) even though it would fail Asia threshold (220/300).
        nodes = [
            sn.CandidateNode("43.174.192.1", 443, False, ip_country="SG", asn="AS45102", clean_score=80, ttfb_ms=110),
            sn.CandidateNode("43.174.193.1", 443, False, ip_country="SG", asn="AS45102", clean_score=80, ttfb_ms=100),
            sn.CandidateNode("43.174.195.1", 443, False, ip_country="SG", asn="AS45102", clean_score=80, ttfb_ms=105),
            sn.CandidateNode("104.234.174.130", 443, False, ip_country="SG", asn="AS132203", clean_score=90, ttfb_ms=120),
            sn.CandidateNode("172.64.154.246", 443, True, colo="HKG", asn="AS13335", clean_score=40),
            sn.CandidateNode("47.86.176.143", 443, False, ip_country="HK", asn="AS132203", clean_score=90, ttfb_ms=80),
            sn.CandidateNode("188.253.6.249", 443, False, ip_country="HK", asn="AS38136", clean_score=90, ttfb_ms=90),
            sn.CandidateNode("103.247.28.203", 443, False, ip_country="HK", asn="AS967", clean_score=90, ttfb_ms=95),
            sn.CandidateNode("198.51.100.10", 443, False, ip_country="HK", asn="AS1234", clean_score=90, ttfb_ms=100),
            sn.CandidateNode("192.220.64.171", 443, False, ip_country="US", asn="AS2914", clean_score=100, ttfb_ms=180),
        ]
        cn_stats = {
            ("43.174.192.1", "ct"): {"tcp_ms": 95.0, "tls_ms": 100.0, "ttfb_ms": 98.0, "colo": "SIN"},
            ("43.174.192.1", "cu"): {"tcp_ms": 110.0, "tls_ms": 115.0, "ttfb_ms": 112.0, "colo": "SIN"},
            ("43.174.193.1", "ct"): {"tcp_ms": 80.0, "tls_ms": 85.0, "ttfb_ms": 84.0, "colo": "SIN"},
            ("43.174.193.1", "cu"): {"tcp_ms": 88.0, "tls_ms": 92.0, "ttfb_ms": 90.0, "colo": "SIN"},
            ("43.174.195.1", "ct"): {"tcp_ms": 82.0, "tls_ms": 88.0, "ttfb_ms": 86.0, "colo": "SIN"},
            ("43.174.195.1", "cu"): {"tcp_ms": 90.0, "tls_ms": 95.0, "ttfb_ms": 92.0, "colo": "SIN"},
            ("104.234.174.130", "ct"): {"tcp_ms": 92.0, "tls_ms": 98.0, "ttfb_ms": 96.0, "colo": "SIN"},
            ("104.234.174.130", "cmcc"): {"tcp_ms": 100.0, "tls_ms": 104.0, "ttfb_ms": 102.0, "colo": "SIN"},
            ("172.64.154.246", "ct"): {"tcp_ms": 40.0, "tls_ms": 45.0, "ttfb_ms": 42.0, "colo": "HKG"},
            ("172.64.154.246", "cmcc"): {"tcp_ms": 45.0, "tls_ms": 48.0, "ttfb_ms": 46.0, "colo": "HKG"},
            ("47.86.176.143", "ct"): {"tcp_ms": 48.0, "tls_ms": 50.0, "ttfb_ms": 52.0, "colo": "HKG"},
            ("47.86.176.143", "cmcc"): {"tcp_ms": 55.0, "tls_ms": 58.0, "ttfb_ms": 60.0, "colo": "HKG"},
            ("188.253.6.249", "ct"): {"tcp_ms": 60.0, "tls_ms": 65.0, "ttfb_ms": 62.0, "colo": "HKG"},
            ("188.253.6.249", "cu"): {"tcp_ms": 65.0, "tls_ms": 70.0, "ttfb_ms": 68.0, "colo": "HKG"},
            ("188.253.6.249", "cmcc"): {"failed": True, "tcp_ms": 0.0, "tls_ms": 0.0, "ttfb_ms": 0.0, "colo": ""},
            ("103.247.28.203", "ct"): {"tcp_ms": 100.0, "tls_ms": 110.0, "ttfb_ms": 340.0, "colo": "HKG"},
            ("103.247.28.203", "cu"): {"tcp_ms": 110.0, "tls_ms": 120.0, "ttfb_ms": 125.0, "colo": "HKG"},
            ("103.247.28.203", "cmcc"): {"tcp_ms": 115.0, "tls_ms": 120.0, "ttfb_ms": 130.0, "colo": "HKG"},
            ("198.51.100.10", "ct"): {"tcp_ms": 55.0, "tls_ms": 60.0, "ttfb_ms": 58.0, "colo": "HKG"},
            ("192.220.64.171", "ct"): {"tcp_ms": 200.0, "tls_ms": 210.0, "ttfb_ms": 220.0, "colo": "LAX"},
            ("192.220.64.171", "cu"): {"tcp_ms": 230.0, "tls_ms": 235.0, "ttfb_ms": 240.0, "colo": "LAX"},
            ("192.220.64.171", "cmcc"): {"tcp_ms": 250.0, "tls_ms": 260.0, "ttfb_ms": 320.0, "colo": "LAX"},
        }
        items, _, rb_stats = sn.build_regions_best(
            nodes, cn_stats, loaded, regions=("HK", "SG", "US"), per_region=3, max_per_asn=2, measure_fn=lambda ip, isps: ({}, False)
        )
        lines = sn.format_regions_best(items)
        self.assertEqual(
            lines,
            [
                "47.86.176.143:443#香港01",
                "43.174.192.1:443#新加坡01",     # streak=4 promoted ahead of streak=0
                "43.174.193.1:443#新加坡02",     # 2nd AS45102 allowed (faster than .195.1)
                "104.234.174.130:443#新加坡03",  # AS132203 picked ahead of 3rd AS45102
                "192.220.64.171:443#美国01",
            ],
        )
        self.assertEqual(rb_stats["HK"]["candidates"], 4)  # CF excluded
        self.assertEqual(rb_stats["HK"]["selected"], 1)
        self.assertEqual(rb_stats["HK"]["dropped"]["isp_failed"], 1)
        self.assertEqual(rb_stats["HK"]["dropped"]["high_worst"], 1)
        self.assertEqual(rb_stats["HK"]["dropped"]["insufficient_probes"], 1)

        # Pass 2 fills from remaining verified passing nodes even if same ASN.
        sg_only, _, _ = sn.build_regions_best(
            nodes, cn_stats, loaded, regions=("SG",), per_region=4, max_per_asn=2, measure_fn=lambda ip, isps: ({}, False)
        )
        self.assertEqual(len(sg_only), 4)

        updated = sn.update_ip_history(loaded, nodes, cn_stats)
        self.assertEqual(updated["43.174.192.1:443"]["streak"], 5)
        self.assertEqual(updated["47.86.176.143:443"]["streak"], 1)

    def test_regions_best_round_robin_budget(self) -> None:
        nodes = [
            sn.CandidateNode(f"203.0.113.{i}", 443, False, ip_country="HK", asn=f"AS{i}", ttfb_ms=50 + i)
            for i in range(1, 5)
        ] + [
            sn.CandidateNode(f"198.51.100.{i}", 443, False, ip_country="US", asn=f"AS{100 + i}", ttfb_ms=100 + i)
            for i in range(1, 5)
        ]
        probed_ips: list[str] = []

        def fake_probe(ip: str, isps: list[str]):
            probed_ips.append(ip)
            return {isp: {"tcp_ms": 80.0, "tls_ms": 90.0, "ttfb_ms": 85.0, "colo": "HKG"} for isp in isps}, False

        # Budget for 2 nodes (6 probes): round-robin must probe 1 HK and 1 US instead of 2 HK and 0 US.
        _, sent, _ = sn.build_regions_best(
            nodes, {}, {}, regions=("HK", "US"), max_probe_per_region=4, max_extra_probes=6, measure_fn=fake_probe
        )
        self.assertEqual(sent, 6)
        self.assertEqual(set(probed_ips), {"203.0.113.1", "198.51.100.1"})


if __name__ == "__main__":
    unittest.main()
