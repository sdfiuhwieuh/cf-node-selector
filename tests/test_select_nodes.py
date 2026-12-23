"""Unit tests for the minimal cf-node-selector list merger."""

from pathlib import Path
import sys
import unittest

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

import select_nodes as sn


class MinimalSelectorTests(unittest.TestCase):
    def test_clean_parse_rejects_banners_and_tg_code(self) -> None:
        self.assertIsNone(sn.parse_line("162.159.198.1:443#天诚优选1 全量版 | 12-23 18:35 | BestCF.pages.dev"))
        self.assertIsNone(sn.parse_line("104.168.88.182:443#Mia优选 | 分享免费优选网 BestCF.pages.dev"))
        self.assertIsNone(sn.parse_line("<html>502 Bad Gateway</html>"))

        # Zero-width chars stripped; TG:@... ignored so Togo is never matched.
        mia_hk = "45.221.115.25:8443#Mia优选 | H\u200bK\u200b \u200bT\u200bG\u200b:\u200b@\u200bM\u200bi\u200ba | 45.221.115.25:8443"
        self.assertEqual(sn.parse_line(mia_hk), ("45.221.115.25", 8443, "HK"))

        tc_seeck = "ctcc.cloudflare.seeck.cn:443#天诚优选1 | 中国电信🐲™️【免费共享】 | ctcc.cloudflare.seeck.cn:443"
        self.assertEqual(sn.parse_line(tc_seeck), ("ctcc.cloudflare.seeck.cn", 443, "CT"))

        vps_dom = "vip.cf.3666888.xyz:443#VPS789优选 | vip.cf.3666888.xyz"
        self.assertEqual(sn.parse_line(vps_dom), ("vip.cf.3666888.xyz", 443, "OPT"))

    def test_dedup_rename_and_top_per_region(self) -> None:
        src1 = "\n".join([
            "162.159.198.1:443#广告 | BestCF.pages.dev",
            *[f"10.0.0.{i}:443#天诚 | HK" for i in range(1, 8)],
            "1.1.1.1:8004#天诚 | HK",
            "ctcc.cloudflare.seeck.cn:443#天诚 | 中国电信",
            "cmcc.cloudflare.seeck.cn:443#天诚 | 中国移动",
            "cucc.cloudflare.seeck.cn:443#天诚 | 中国联通",
            "cloudflare.seeck.cn:443#天诚 | 中国三网",
        ])
        src2 = "\n".join([
            *[f"d{i}.example.com:443#VPS789优选 | d{i}.example.com" for i in range(1, 8)],
        ])
        src3 = "\n".join([
            "10.0.0.1:443#Mia | H\u200bK\u200b \u200bT\u200bG\u200b:@Mia",  # duplicate of src1
            "47.250.81.46:2087#Mia | M\u200bY\u200b \u200bT\u200bG\u200b:@Mia",
            "1.165.68.168:4443#Mia | T\u200bW\u200b \u200bT\u200bG\u200b:@Mia",
        ])
        out = sn.build_regions_best([src1, src2, src3], per_region=5)
        self.assertEqual(
            out,
            [
                "10.0.0.1:443#香港01",
                "10.0.0.2:443#香港02",
                "10.0.0.3:443#香港03",
                "10.0.0.4:443#香港04",
                "10.0.0.5:443#香港05",
                "1.165.68.168:4443#台湾01",
                "47.250.81.46:2087#马来西亚01",
                "ctcc.cloudflare.seeck.cn:443#电信01",
                "cucc.cloudflare.seeck.cn:443#联通01",
                "cmcc.cloudflare.seeck.cn:443#移动01",
                "cloudflare.seeck.cn:443#三网01",
                "d1.example.com:443#优选01",
                "d2.example.com:443#优选02",
                "d3.example.com:443#优选03",
                "d4.example.com:443#优选04",
                "d5.example.com:443#优选05",
            ],
        )


if __name__ == "__main__":
    unittest.main()
