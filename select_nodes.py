#!/usr/bin/env python3
"""Fetch configured node lists, strip ads/zero-width chars, deduplicate, rename by region, and keep top N per group."""

from __future__ import annotations

import argparse
import ipaddress
from pathlib import Path
import re
import ssl
import sys
import urllib.request

ZERO_WIDTH_RE = re.compile(r"[\u200b\u200c\u200d\ufeff]")
BANNER_RE = re.compile(r"(BestCF\.pages\.dev|分享免费优选网|优选网BestCF)", re.IGNORECASE)
TG_HANDLE_RE = re.compile(r"\bTG\s*:\s*@\S+", re.IGNORECASE)
CODE_RE = re.compile(r"\b([A-Z]{2})\b")
DOMAIN_RE = re.compile(r"^(?=.{1,253}$)(?:[a-zA-Z0-9](?:[a-zA-Z0-9-]{0,61}[a-zA-Z0-9])?\.)+[a-zA-Z]{2,63}$")

COUNTRY_ZH = {
    "HK": "香港", "TW": "台湾", "JP": "日本", "KR": "韩国", "SG": "新加坡", "MY": "马来西亚",
    "US": "美国", "DE": "德国", "GB": "英国", "FR": "法国", "NL": "荷兰", "CA": "加拿大",
    "AU": "澳大利亚", "NZ": "新西兰", "RU": "俄罗斯", "IN": "印度", "ID": "印度尼西亚",
    "VN": "越南", "TH": "泰国", "PH": "菲律宾", "MO": "澳门", "BR": "巴西", "AR": "阿根廷",
    "CL": "智利", "MX": "墨西哥", "IT": "意大利", "ES": "西班牙", "PT": "葡萄牙", "SE": "瑞典",
    "NO": "挪威", "FI": "芬兰", "DK": "丹麦", "CH": "瑞士", "AT": "奥地利", "BE": "比利时",
    "IE": "爱尔兰", "PL": "波兰", "CZ": "捷克", "HU": "匈牙利", "RO": "罗马尼亚", "BG": "保加利亚",
    "GR": "希腊", "TR": "土耳其", "AE": "阿联酋", "IL": "以色列", "ZA": "南非", "UA": "乌克兰",
}

SPECIAL_LABELS = {
    "CT": "电信",
    "CU": "联通",
    "CMCC": "移动",
    "ALL": "三网",
    "OPT": "优选",
}

GROUP_PRIORITY = ("HK", "TW", "JP", "KR", "SG", "MY", "US", "DE")
TAIL_ORDER = ("CT", "CU", "CMCC", "ALL", "OPT")
USER_AGENT = "Mozilla/5.0 (compatible; cf-node-selector/3.0)"


def clean_text(value: str) -> str:
    return ZERO_WIDTH_RE.sub("", value).strip()


def detect_group(remark: str) -> str:
    text = TG_HANDLE_RE.sub("", clean_text(remark))
    for keyword, code in (("中国电信", "CT"), ("中国联通", "CU"), ("中国移动", "CMCC"), ("中国三网", "ALL")):
        if keyword in text:
            return code
    for match in CODE_RE.finditer(text):
        code = match.group(1)
        if code in COUNTRY_ZH:
            return code
    return "OPT"


def parse_host_port(raw: str, default_port: int = 443) -> tuple[str, int] | None:
    addr = raw.strip()
    if not addr:
        return None
    port = default_port
    if addr.startswith("["):
        end = addr.find("]")
        if end == -1:
            return None
        host = addr[1:end]
        rest = addr[end + 1 :]
        if rest:
            if not rest.startswith(":") or not rest[1:].isdigit():
                return None
            port = int(rest[1:])
    elif addr.count(":") >= 2:
        host = addr
    elif ":" in addr:
        host, port_str = addr.rsplit(":", 1)
        if not port_str.isdigit():
            return None
        port = int(port_str)
    else:
        host = addr

    if not (1 <= port <= 65535):
        return None
    try:
        ip_obj = ipaddress.ip_address(host)
        return (str(ip_obj), port)
    except ValueError:
        domain = host.lower().rstrip(".")
        return (domain, port) if DOMAIN_RE.match(domain) else None


def parse_line(line: str) -> tuple[str, int, str] | None:
    cleaned = clean_text(line)
    if not cleaned or cleaned.startswith(("#", "//", ";", "<")):
        return None
    addr_part, _, remark = cleaned.partition("#")
    remark = clean_text(remark)
    if BANNER_RE.search(remark):
        return None
    parsed = parse_host_port(addr_part)
    if not parsed:
        return None
    host, port = parsed
    return (host, port, detect_group(remark))


def group_sort_key(code: str) -> tuple[int, int, str]:
    if code in GROUP_PRIORITY:
        return (0, GROUP_PRIORITY.index(code), code)
    if code in TAIL_ORDER:
        return (2, TAIL_ORDER.index(code), code)
    return (1, 0, code)


def build_regions_best(texts: list[str], per_region: int = 5) -> list[str]:
    seen: set[tuple[str, int]] = set()
    buckets: dict[str, list[tuple[str, int]]] = {}
    for text in texts:
        for line in text.splitlines():
            item = parse_line(line)
            if not item:
                continue
            host, port, group = item
            key = (host.lower(), port)
            if key in seen:
                continue
            seen.add(key)
            bucket = buckets.setdefault(group, [])
            if per_region <= 0 or len(bucket) < per_region:
                bucket.append((host, port))

    lines: list[str] = []
    for code in sorted(buckets.keys(), key=group_sort_key):
        label = COUNTRY_ZH.get(code) or SPECIAL_LABELS.get(code, code)
        for idx, (host, port) in enumerate(buckets[code], start=1):
            host_out = f"[{host}]" if ":" in host else host
            lines.append(f"{host_out}:{port}#{label}{idx:02d}")
    return lines


def load_sources(path: Path) -> list[str]:
    urls: list[str] = []
    for raw in path.read_text(encoding="utf-8").splitlines():
        line = clean_text(raw)
        if line and not line.startswith("#"):
            urls.append(line.split("#", 1)[0].strip())
    return urls


def fetch_text(url: str, timeout: float = 15.0, retries: int = 2) -> str:
    req = urllib.request.Request(url, headers={"User-Agent": USER_AGENT})
    ctx = ssl.create_default_context()
    last_err: Exception | None = None
    for _ in range(retries + 1):
        try:
            with urllib.request.urlopen(req, timeout=timeout, context=ctx) as resp:
                if resp.status < 200 or resp.status >= 300:
                    raise RuntimeError(f"HTTP {resp.status}")
                return resp.read().decode("utf-8", errors="replace")
        except Exception as exc:
            last_err = exc
    raise last_err if last_err else RuntimeError("fetch failed")


def main() -> int:
    parser = argparse.ArgumentParser(description="Merge configured node lists, dedupe, rename by region, keep top N.")
    parser.add_argument("--sources", type=Path, default=Path("sources.txt"))
    parser.add_argument("--out", type=Path, default=Path("out/regions_best.txt"))
    parser.add_argument("--per-region", type=int, default=5)
    args = parser.parse_args()

    urls = load_sources(args.sources)
    if not urls:
        raise SystemExit(f"No sources found in {args.sources}")

    texts: list[str] = []
    for url in urls:
        try:
            text = fetch_text(url)
            texts.append(text)
            print(f"OK   {url} ({len(text.splitlines())} lines)")
        except Exception as exc:
            print(f"FAIL {url}: {exc}", file=sys.stderr)

    if not texts:
        raise SystemExit("All sources failed to fetch.")

    lines = build_regions_best(texts, per_region=args.per_region)
    args.out.parent.mkdir(parents=True, exist_ok=True)
    args.out.write_text("\n".join(lines) + ("\n" if lines else ""), encoding="utf-8")
    print(f"Wrote {len(lines)} nodes to {args.out}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
