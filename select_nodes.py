#!/usr/bin/env python3
"""Fetch, clean, expand, strictly verify, speedtest, and rank Cloudflare & ProxyIP nodes."""

from __future__ import annotations

import argparse
from concurrent.futures import ThreadPoolExecutor, as_completed
from dataclasses import dataclass, field
from datetime import datetime, timezone
import ipaddress
import json
import os
from pathlib import Path
import re
import shutil
import socket
import ssl
import subprocess
import time
import urllib.error
import urllib.parse
import urllib.request

DEFAULT_PROBE_HOST = "speed.cloudflare.com"
DEFAULT_USER_AGENT = "Mozilla/5.0 (compatible; cf-node-selector/2.0)"
DEFAULT_TIMEOUT = 3.5

ZERO_WIDTH_RE = re.compile(r"[\u200b\u200c\u200d\ufeff]")
BANNER_RE = re.compile(r"(BestCF\.pages\.dev|分享免费优选网|优选网BestCF)", re.IGNORECASE)
DOMAIN_RE = re.compile(r"^(?=.{1,253}$)(?:[a-zA-Z0-9](?:[a-zA-Z0-9-]{0,61}[a-zA-Z0-9])?\.)+[a-zA-Z]{2,63}$")
MS_RE = re.compile(r"(\d+(?:\.\d+)?)\s*ms\b", re.IGNORECASE)
MBPS_RE = re.compile(r"(\d+(?:\.\d+)?)\s*(?:mb/s|mbps)\b", re.IGNORECASE)
HINT_REGION_RE = re.compile(r"\b(HKG|MFM|TPE|KHH|NRT|KIX|ICN|SIN|SJC|LAX|SEA|HK|TW|JP|KR|SG|US|DE|NL|UK|FRA|LHR)\b", re.IGNORECASE)

FALLBACK_CF_CIDRS = (
    "173.245.48.0/20",
    "103.21.244.0/22",
    "103.22.200.0/22",
    "103.31.4.0/22",
    "141.101.64.0/18",
    "108.162.192.0/18",
    "190.93.240.0/20",
    "188.114.96.0/20",
    "197.234.240.0/22",
    "198.41.128.0/17",
    "162.158.0.0/15",
    "104.16.0.0/13",
    "104.24.0.0/14",
    "104.28.0.0/14",
    "172.64.0.0/13",
    "131.0.72.0/22",
    "2400:cb00::/32",
    "2606:4700::/32",
    "2803:f800::/32",
    "2405:b500::/32",
    "2405:8100::/32",
    "2a06:98c0::/29",
    "2c0f:f248::/32",
)

COLO_TO_COUNTRY = {
    "HKG": "HK", "MFM": "MO", "TPE": "TW", "KHH": "TW",
    "NRT": "JP", "KIX": "JP", "FUK": "JP", "OKA": "JP",
    "ICN": "KR", "PUS": "KR", "SIN": "SG",
    "SJC": "US", "LAX": "US", "SEA": "US", "PAO": "US", "SFO": "US",
    "ORD": "US", "IAD": "US", "EWR": "US", "JFK": "US", "DFW": "US",
    "ATL": "US", "MIA": "US", "DEN": "US", "BOS": "US", "PHX": "US",
    "CMH": "US", "MSP": "US", "IAH": "US", "CLT": "US", "LAS": "US",
    "SLC": "US", "PDX": "US", "STL": "US", "MCI": "US", "RDU": "US",
    "IND": "US", "BNA": "US", "AUS": "US", "PIT": "US", "BUF": "US",
    "JAX": "US", "SAN": "US", "SMF": "US", "BWI": "US", "TPA": "US",
    "MCO": "US", "CLE": "US", "DTW": "US",
    "YYZ": "CA", "YVR": "CA", "YUL": "CA",
    "LHR": "GB", "MAN": "GB", "DUB": "IE",
    "FRA": "DE", "DUS": "DE", "MUC": "DE", "HAM": "DE", "TXL": "DE", "BER": "DE",
    "AMS": "NL", "CDG": "FR", "MRS": "FR", "ZRH": "CH", "GVA": "CH", "VIE": "AT",
    "BRU": "BE", "CPH": "DK", "PRG": "CZ", "LIS": "PT", "ATH": "GR",
    "MXP": "IT", "FCO": "IT", "PMO": "IT", "MAD": "ES", "BCN": "ES", "WAW": "PL",
    "ARN": "SE", "HEL": "FI", "OSL": "NO", "BUD": "HU", "OTP": "RO",
    "SOF": "BG", "RIX": "LV", "VNO": "LT", "TLL": "EE", "KEF": "IS",
    "BEG": "RS", "BTS": "SK", "TIA": "AL", "KIV": "MD", "RMO": "MD", "KBP": "UA",
    "DME": "RU", "TBS": "GE", "EVN": "AM", "GYD": "AZ", "LCA": "CY",
    "AKX": "KZ", "ALA": "KZ", "NQZ": "KZ",
    "SYD": "AU", "MEL": "AU", "BNE": "AU", "AKL": "NZ",
    "KUL": "MY", "BKK": "TH", "MNL": "PH", "CGK": "ID", "SGN": "VN", "HAN": "VN",
    "DEL": "IN", "BOM": "IN", "MAA": "IN", "BLR": "IN",
    "DXB": "AE", "AUH": "AE", "DOH": "QA", "RUH": "SA", "JED": "SA", "MCT": "OM",
    "IST": "TR", "TLV": "IL", "JNB": "ZA", "CPT": "ZA", "LOS": "NG",
    "GRU": "BR", "GIG": "BR", "EZE": "AR", "SCL": "CL", "BOG": "CO",
    "MEX": "MX", "QRO": "MX", "SDQ": "DO",
}

COUNTRY_TO_ZH = {
    "AE": "阿联酋", "AL": "阿尔巴尼亚", "AM": "亚美尼亚", "AO": "安哥拉", "AR": "阿根廷",
    "AT": "奥地利", "AU": "澳大利亚", "AZ": "阿塞拜疆", "BB": "巴巴多斯", "BD": "孟加拉国",
    "BE": "比利时", "BF": "布基纳法索", "BG": "保加利亚", "BH": "巴林", "BN": "文莱",
    "BO": "玻利维亚", "BR": "巴西", "BT": "不丹", "BW": "博茨瓦纳", "BY": "白俄罗斯",
    "CA": "加拿大", "CD": "刚果(金)", "CH": "瑞士", "CI": "科特迪瓦", "CL": "智利",
    "CM": "喀麦隆", "CN": "中国", "CO": "哥伦比亚", "CR": "哥斯达黎加", "CY": "塞浦路斯",
    "CZ": "捷克", "DE": "德国", "DJ": "吉布提", "DK": "丹麦", "DO": "多米尼加",
    "DZ": "阿尔及利亚", "EC": "厄瓜多尔", "EE": "爱沙尼亚", "EG": "埃及", "ES": "西班牙",
    "ET": "埃塞俄比亚", "FI": "芬兰", "FJ": "斐济", "FR": "法国", "GB": "英国",
    "GD": "格林纳达", "GE": "格鲁吉亚", "GH": "加纳", "GR": "希腊", "GT": "危地马拉",
    "GU": "关岛", "GY": "圭亚那", "HK": "香港", "HN": "洪都拉斯", "HR": "克罗地亚",
    "HU": "匈牙利", "ID": "印度尼西亚", "IE": "爱尔兰", "IL": "以色列", "IN": "印度",
    "IQ": "伊拉克", "IS": "冰岛", "IT": "意大利", "JM": "牙买加", "JO": "约旦",
    "JP": "日本", "KE": "肯尼亚", "KG": "吉尔吉斯斯坦", "KH": "柬埔寨", "KR": "韩国",
    "KW": "科威特", "KZ": "哈萨克斯坦", "LA": "老挝", "LB": "黎巴嫩", "LK": "斯里兰卡",
    "LT": "立陶宛", "LU": "卢森堡", "LV": "拉脱维亚", "MD": "摩尔多瓦", "MG": "马达加斯加",
    "MK": "北马其顿", "MN": "蒙古", "MO": "澳门", "MT": "马耳他", "MU": "毛里求斯",
    "MV": "马尔代夫", "MW": "马拉维", "MX": "墨西哥", "MY": "马来西亚", "MZ": "莫桑比克",
    "NA": "纳米比亚", "NC": "新喀里多尼亚", "NG": "尼日利亚", "NL": "荷兰", "NO": "挪威",
    "NP": "尼泊尔", "NZ": "新西兰", "OM": "阿曼", "PA": "巴拿马", "PE": "秘鲁",
    "PF": "法属波利尼西亚", "PH": "菲律宾", "PK": "巴基斯坦", "PL": "波兰", "PR": "波多黎各",
    "PS": "巴勒斯坦", "PT": "葡萄牙", "PY": "巴拉圭", "QA": "卡塔尔", "RE": "留尼汪",
    "RO": "罗马尼亚", "RS": "塞尔维亚", "RU": "俄罗斯", "RW": "卢旺达", "SA": "沙特阿拉伯",
    "SE": "瑞典", "SG": "新加坡", "SI": "斯洛文尼亚", "SK": "斯洛伐克", "SN": "塞内加尔",
    "SR": "苏里南", "TH": "泰国", "TJ": "塔吉克斯坦", "TN": "突尼斯", "TR": "土耳其",
    "TT": "特立尼达和多巴哥", "TW": "台湾", "TZ": "坦桑尼亚", "UA": "乌克兰", "UG": "乌干达",
    "US": "美国", "VN": "越南", "XK": "科索沃", "ZA": "南非", "ZM": "赞比亚", "ZW": "津巴布韦",
}

APAC_TIER1_COLOS = frozenset({"HKG", "MFM", "TPE", "KHH", "NRT", "KIX", "ICN", "SIN"})
US_WEST_COLOS = frozenset({"SJC", "LAX", "SEA", "PAO", "SFO", "PDX", "SAN"})

HOSTING_ORG_KEYWORDS = (
    "AMAZON", "AWS", "GOOGLE", "MICROSOFT", "AZURE", "ORACLE", "DIGITALOCEAN",
    "LINODE", "AKAMAI", "VULTR", "HETZNER", "OVH", "CHOOPA", "CONTABO", "CLOUVIDER",
    "ALIBABA", "ALIYUN", "TENCENT", "HUAWEI", "LEASEWEB", "M247", "DATACENTER",
    "DATA CENTER", "HOSTING", "VPS", "COLOCATION", "CLOUDFLARE", "SAKURA",
    "CONOHA", "GMO INTERNET", "XSERVER", "KAGOYA", "NTT PC", "ARTERIA", "VECTANT",
)
APAC_OTHER_COLOS = frozenset({"SYD", "MEL", "KUL", "BKK", "MNL", "CGK", "DEL", "BOM", "MAA", "SGN", "HAN"})

ISP_ECS = {"ct": "113.108.0.0/16", "cu": "221.13.0.0/16", "cmcc": "221.179.0.0/16"}
ISP_LABELS = {"ct": "电信", "cu": "联通", "cmcc": "移动"}
ISP_CODE_ALIASES = {
    "ct": "ct", "dx": "ct", "dianxin": "ct",
    "cu": "cu", "lt": "cu", "liantong": "cu",
    "cm": "cmcc", "cmcc": "cmcc", "yd": "cmcc", "yidong": "cmcc",
}


@dataclass(frozen=True)
class SourceSpec:
    url: str
    method: str = "GET"
    body: str | None = None


@dataclass
class RawEntry:
    host: str
    port: int
    is_ip: bool
    remark: str = ""
    isp_tags: set[str] = field(default_factory=set)
    upstream_ms: float | None = None
    upstream_mbps: float | None = None
    region_hint: str = ""
    sources: int = 1


@dataclass
class CandidateNode:
    ip: str
    port: int
    is_cf: bool
    isp_tags: set[str] = field(default_factory=set)
    upstream_ms: float | None = None
    upstream_mbps: float | None = None
    region_hint: str = ""
    sources: int = 1
    tcp_ms: float = 0.0
    tls_ms: float = 0.0
    ttfb_ms: float = 0.0
    jitter_ms: float = 0.0
    colo: str = ""
    ip_country: str = ""
    asn: str = ""
    clean_score: int | None = None
    speed_mbps: float = 0.0
    dl_bytes: int = 0
    score: float = 0.0


def clean_text(value: str) -> str:
    """Remove zero-width formatting characters and surrounding whitespace."""
    return ZERO_WIDTH_RE.sub("", value).strip()


def extract_isp_tags(remark: str, host: str = "") -> set[str]:
    """Identify China ISP hints from a node remark or domain prefix."""
    text = f"{remark} {host}".lower()
    if any(k in text for k in ("三网", "多线", "通用", "bgp")):
        return set()
    tags: set[str] = set()
    if re.search(r"电信|ctcc|china[-_ ]?telecom|cn2|\bct\b", text) or host.lower().startswith(("ct.", "ctcc.")):
        tags.add("ct")
    if re.search(r"联通|cucc|china[-_ ]?unicom|cuvip|\bcu\b", text) or host.lower().startswith(("cu.", "cucc.")):
        tags.add("cu")
    if re.search(r"移动|cmcc|cmnet|china[-_ ]?mobile|\bcm\b", text) or host.lower().startswith(("cm.", "cmcc.")):
        tags.add("cmcc")
    return tags


def is_usable_ip(ip_obj: ipaddress.IPv4Address | ipaddress.IPv6Address) -> bool:
    """Return True only for globally routable public IP addresses."""
    return ip_obj.is_global and not (
        ip_obj.is_private
        or ip_obj.is_loopback
        or ip_obj.is_link_local
        or ip_obj.is_multicast
        or ip_obj.is_reserved
        or ip_obj.is_unspecified
    )


def parse_host_port(addr: str, default_port: int = 443) -> tuple[str, int, bool] | None:
    """Parse host[:port] supporting IPv4, bracketed/bare IPv6, and domain names."""
    raw = addr.strip()
    if not raw:
        return None

    host = ""
    port = default_port
    if raw.startswith("["):
        end_bracket = raw.find("]")
        if end_bracket == -1:
            return None
        host = raw[1:end_bracket]
        rest = raw[end_bracket + 1 :]
        if rest:
            if not rest.startswith(":") or not rest[1:].isdigit():
                return None
            port = int(rest[1:])
    elif raw.count(":") >= 2:
        host = raw
    elif ":" in raw:
        host_part, port_part = raw.rsplit(":", 1)
        if not port_part.isdigit():
            return None
        host = host_part
        port = int(port_part)
    else:
        host = raw

    if not (1 <= port <= 65535):
        return None

    try:
        ip_obj = ipaddress.ip_address(host)
        if not is_usable_ip(ip_obj):
            return None
        return (str(ip_obj), port, True)
    except ValueError:
        domain = host.lower().rstrip(".")
        if DOMAIN_RE.match(domain):
            return (domain, port, False)
        return None


def build_raw_entry(
    addr: str,
    remark: str = "",
    isp_tags: set[str] | None = None,
    upstream_ms: float | None = None,
    upstream_mbps: float | None = None,
    region_hint: str = "",
) -> RawEntry | None:
    """Validate and construct a RawEntry from host/ip fields."""
    parsed = parse_host_port(addr)
    if not parsed:
        return None
    host, port, is_ip = parsed
    tags = set(isp_tags or set())
    if not tags:
        tags = extract_isp_tags(remark, "" if is_ip else host)
    return RawEntry(
        host=host,
        port=port,
        is_ip=is_ip,
        remark=clean_text(remark),
        isp_tags=tags,
        upstream_ms=upstream_ms,
        upstream_mbps=upstream_mbps,
        region_hint=region_hint.upper() if region_hint else "",
    )


def parse_line(line: str) -> RawEntry | None:
    """Parse and sanitize a single `host:port#remark` line; return None if ad/invalid."""
    cleaned = clean_text(line)
    if not cleaned or cleaned.startswith(("<", "//", ";", "#")):
        return None

    addr_part, _, remark = cleaned.partition("#")
    remark = clean_text(remark)
    if BANNER_RE.search(remark):
        return None

    ms_match = MS_RE.search(remark)
    mb_match = MBPS_RE.search(remark)
    hint_match = HINT_REGION_RE.search(remark)
    return build_raw_entry(
        addr=addr_part,
        remark=remark,
        upstream_ms=float(ms_match.group(1)) if ms_match else None,
        upstream_mbps=float(mb_match.group(1)) if mb_match else None,
        region_hint=hint_match.group(1) if hint_match else "",
    )


def _positive_float(value: object) -> float | None:
    try:
        num = float(value)
        return num if num > 0 else None
    except (TypeError, ValueError):
        return None


def _map_isp_code(code: str) -> set[str]:
    mapped = ISP_CODE_ALIASES.get(code.strip().lower(), "")
    return {mapped} if mapped else set()


def _parse_json_item(item: dict, default_isp: set[str]) -> RawEntry | None:
    host = str(item.get("ip") or item.get("address") or item.get("host") or "").strip()
    if not host:
        return None
    port = item.get("port")
    addr = f"[{host}]:{port}" if (port and ":" in host and not host.startswith("[")) else (f"{host}:{port}" if port else host)

    tags = set(default_isp) or _map_isp_code(str(item.get("line") or ""))
    if not tags:
        tags = extract_isp_tags(str(item.get("line_name") or ""))

    latency = None
    if tags == {"ct"}:
        latency = _positive_float(item.get("dxLatencyAvg"))
    elif tags == {"cu"}:
        latency = _positive_float(item.get("ltLatencyAvg"))
    elif tags == {"cmcc"}:
        latency = _positive_float(item.get("ydLatencyAvg"))
    if latency is None:
        for key in ("rtt_avg", "latency", "avgLatency", "dxLatency", "ydLatency", "ltLatency"):
            latency = _positive_float(item.get(key))
            if latency is not None:
                break

    mbps = _positive_float(item.get("bandwidth"))
    if mbps is None:
        raw_speed = _positive_float(item.get("speed"))
        if raw_speed is not None:
            mbps = round(raw_speed / 1024.0, 2)

    colo = str(item.get("colo") or "").strip()
    if colo.lower() in ("default", "none", "unknown"):
        colo = ""
    return build_raw_entry(addr=addr, isp_tags=tags, upstream_ms=latency, upstream_mbps=mbps, region_hint=colo)


def parse_json_entries(text: str) -> list[RawEntry]:
    """Parse vps789, wetest, hostmonit, and generic JSON node payloads."""
    try:
        payload = json.loads(text)
    except json.JSONDecodeError:
        return []

    entries: list[RawEntry] = []
    if isinstance(payload, list):
        buckets: list[tuple[set[str], list]] = [(set(), payload)]
    elif isinstance(payload, dict):
        buckets = []
        container = payload.get("data") if "data" in payload else payload.get("info")
        if container is None and isinstance(payload.get("Cf"), dict):
            container = payload["Cf"].get("result")
        if isinstance(container, dict):
            for key, val in container.items():
                if isinstance(val, list):
                    buckets.append((_map_isp_code(str(key)), val))
        elif isinstance(container, list):
            buckets.append((set(), container))
        else:
            for key in ("ips", "list", "nodes"):
                if isinstance(payload.get(key), list):
                    buckets.append((set(), payload[key]))
                    break
    else:
        return []

    for default_isp, items in buckets:
        for item in items:
            if isinstance(item, str):
                entry = parse_line(item)
                if entry and default_isp:
                    entry.isp_tags |= default_isp
            elif isinstance(item, dict):
                entry = _parse_json_item(item, default_isp)
            else:
                entry = None
            if entry:
                entries.append(entry)
    return entries


def parse_response_entries(text: str) -> list[RawEntry]:
    """Parse either JSON API responses or plain-text node lists."""
    stripped = text.lstrip()
    if stripped.startswith(("{", "[")):
        parsed = parse_json_entries(stripped)
        if parsed:
            return parsed
    return [entry for line in text.splitlines() if (entry := parse_line(line)) is not None]


def load_source_specs(path: Path) -> list[SourceSpec]:
    """Read source definitions (`url` or `post|url|json_body`) from sources.txt."""
    specs: list[SourceSpec] = []
    for raw in path.read_text(encoding="utf-8").splitlines():
        line = clean_text(raw)
        if not line or line.startswith("#"):
            continue
        if line.lower().startswith("post|"):
            parts = line.split("|", 2)
            if len(parts) == 3 and parts[1].strip():
                specs.append(SourceSpec(url=parts[1].strip(), method="POST", body=parts[2].strip()))
        else:
            specs.append(SourceSpec(url=line.split("#", 1)[0].strip(), method="GET"))
    return specs


def fetch_source_text(spec: SourceSpec, timeout: float = 15.0) -> str:
    """Fetch UTF-8 response text via GET or POST JSON."""
    headers = {"User-Agent": DEFAULT_USER_AGENT}
    data: bytes | None = None
    if spec.method == "POST":
        headers["Content-Type"] = "application/json"
        data = (spec.body or "{}").encode("utf-8")
    req = urllib.request.Request(spec.url, data=data, headers=headers, method=spec.method)
    ctx = ssl.create_default_context()
    with urllib.request.urlopen(req, timeout=timeout, context=ctx) as resp:
        if resp.status < 200 or resp.status >= 300:
            raise RuntimeError(f"HTTP {resp.status}")
        return resp.read().decode("utf-8", errors="replace")


def merge_entry(bucket: dict[tuple[str, int], RawEntry], entry: RawEntry) -> None:
    """Merge an entry into a (host, port) dict while retaining best upstream metrics."""
    key = (entry.host, entry.port)
    existing = bucket.get(key)
    if existing is None:
        bucket[key] = entry
        return
    existing.sources += entry.sources
    existing.isp_tags |= entry.isp_tags
    if entry.upstream_ms is not None and (existing.upstream_ms is None or entry.upstream_ms < existing.upstream_ms):
        existing.upstream_ms = entry.upstream_ms
    if entry.upstream_mbps is not None and (existing.upstream_mbps is None or entry.upstream_mbps > existing.upstream_mbps):
        existing.upstream_mbps = entry.upstream_mbps
    if not existing.region_hint and entry.region_hint:
        existing.region_hint = entry.region_hint


def fetch_and_merge_sources(specs: list[SourceSpec], timeout: float = 15.0) -> tuple[list[RawEntry], list[dict]]:
    """Fetch all upstream sources concurrently, parse entries, and deduplicate by (host, port)."""
    merged: dict[tuple[str, int], RawEntry] = {}
    source_stats: list[dict] = []

    pool = ThreadPoolExecutor(max_workers=min(16, max(1, len(specs))))
    try:
        future_map = {pool.submit(fetch_source_text, s, timeout): s for s in specs}
        for fut in as_completed(future_map):
            spec = future_map[fut]
            try:
                text = fut.result()
                entries = parse_response_entries(text)
                for entry in entries:
                    merge_entry(merged, entry)
                source_stats.append({"url": spec.url, "ok": True, "parsed": len(entries)})
            except Exception as exc:
                source_stats.append({"url": spec.url, "ok": False, "error": str(exc)})
    finally:
        pool.shutdown(wait=False, cancel_futures=True)

    return list(merged.values()), source_stats


def load_cf_networks() -> list[ipaddress.IPv4Network | ipaddress.IPv6Network]:
    """Load official Cloudflare IPv4/IPv6 CIDR blocks with built-in fallback."""
    cidrs: set[str] = set(FALLBACK_CF_CIDRS)
    for url in ("https://www.cloudflare.com/ips-v4", "https://www.cloudflare.com/ips-v6"):
        try:
            for line in fetch_source_text(SourceSpec(url), timeout=6.0).splitlines():
                line = line.strip()
                if line and "/" in line:
                    cidrs.add(line)
        except Exception:
            pass
    networks: list[ipaddress.IPv4Network | ipaddress.IPv6Network] = []
    for cidr in cidrs:
        try:
            networks.append(ipaddress.ip_network(cidr, strict=False))
        except ValueError:
            continue
    return networks


def is_cf_ip(ip_str: str, cf_networks: list[ipaddress.IPv4Network | ipaddress.IPv6Network]) -> bool:
    """Check whether an IP falls inside known Cloudflare CIDR allocations."""
    ip_obj = ipaddress.ip_address(ip_str)
    return any(ip_obj.version == net.version and ip_obj in net for net in cf_networks)


def resolve_domain_alidns(domain: str, ecs: str = "", timeout: float = 6.0, max_ips: int = 4) -> list[str]:
    """Resolve a domain to IPv4 addresses via AliDNS DoH JSON API, falling back to system DNS."""
    params = {"name": domain, "type": "1"}
    if ecs:
        params["edns_client_subnet"] = ecs
    url = f"https://dns.alidns.com/resolve?{urllib.parse.urlencode(params)}"
    ips: list[str] = []
    try:
        data = json.loads(fetch_source_text(SourceSpec(url), timeout=timeout))
        for ans in data.get("Answer") or []:
            if ans.get("type") != 1:
                continue
            cand = str(ans.get("data", "")).strip()
            try:
                ip_obj = ipaddress.ip_address(cand)
                if is_usable_ip(ip_obj) and str(ip_obj) not in ips:
                    ips.append(str(ip_obj))
            except ValueError:
                continue
            if len(ips) >= max_ips:
                break
    except Exception:
        pass

    if ips:
        return ips

    try:
        for info in socket.getaddrinfo(domain, None, socket.AF_INET, socket.SOCK_STREAM):
            cand = info[4][0]
            try:
                ip_obj = ipaddress.ip_address(cand)
                if is_usable_ip(ip_obj) and str(ip_obj) not in ips:
                    ips.append(str(ip_obj))
            except ValueError:
                continue
            if len(ips) >= max_ips:
                break
    except OSError:
        pass
    return ips


def expand_to_candidates(
    entries: list[RawEntry],
    cf_networks: list[ipaddress.IPv4Network | ipaddress.IPv6Network],
    max_ips_per_domain: int = 4,
) -> list[CandidateNode]:
    """Expand domains via AliDNS DoH and deduplicate all candidates by (ip, port)."""
    merged_raw: dict[tuple[str, int], RawEntry] = {}
    domains = [e for e in entries if not e.is_ip]

    for entry in entries:
        if entry.is_ip:
            merge_entry(merged_raw, entry)

    if domains:
        domain_cache: dict[tuple[str, str], list[str]] = {}
        tasks: list[tuple[RawEntry, str]] = []
        for entry in domains:
            ecs = ISP_ECS.get(next(iter(entry.isp_tags)), "") if len(entry.isp_tags) == 1 else ""
            tasks.append((entry, ecs))

        unique_queries = {(e.host, ecs) for e, ecs in tasks}
        pool = ThreadPoolExecutor(max_workers=min(24, max(1, len(unique_queries))))
        try:
            futs = {pool.submit(resolve_domain_alidns, dom, ecs, 6.0, max_ips_per_domain): (dom, ecs) for dom, ecs in unique_queries}
            for fut in as_completed(futs):
                key = futs[fut]
                try:
                    domain_cache[key] = fut.result()
                except Exception:
                    domain_cache[key] = []
        finally:
            pool.shutdown(wait=False, cancel_futures=True)

        for entry, ecs in tasks:
            for ip_str in domain_cache.get((entry.host, ecs), []):
                expanded = RawEntry(
                    host=ip_str,
                    port=entry.port,
                    is_ip=True,
                    remark=entry.remark,
                    isp_tags=set(entry.isp_tags),
                    upstream_ms=entry.upstream_ms,
                    upstream_mbps=entry.upstream_mbps,
                    region_hint=entry.region_hint,
                    sources=entry.sources,
                )
                merge_entry(merged_raw, expanded)

    return [
        CandidateNode(
            ip=ip_str,
            port=port,
            is_cf=is_cf_ip(ip_str, cf_networks),
            isp_tags=set(raw.isp_tags),
            upstream_ms=raw.upstream_ms,
            upstream_mbps=raw.upstream_mbps,
            region_hint=raw.region_hint,
            sources=raw.sources,
        )
        for (ip_str, port), raw in merged_raw.items()
    ]


def make_unverified_tls_context() -> ssl.SSLContext:
    """Create a TLS client context allowing IP connect with custom SNI."""
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
    ctx.check_hostname = False
    ctx.verify_mode = ssl.CERT_NONE
    return ctx


def parse_trace_response(raw_resp: str) -> tuple[int, dict[str, str], dict[str, str]]:
    """Split raw HTTP response into status_code, lowercase headers, and trace key-value map."""
    head, sep, body = raw_resp.partition("\r\n\r\n")
    if not sep:
        head, _, body = raw_resp.partition("\n\n")
    head_lines = head.splitlines()
    if not head_lines:
        return 0, {}, {}
    parts = head_lines[0].split()
    status = int(parts[1]) if len(parts) >= 2 and parts[1].isdigit() else 0

    headers: dict[str, str] = {}
    for line in head_lines[1:]:
        if ":" in line:
            k, v = line.split(":", 1)
            headers[k.strip().lower()] = v.strip()

    trace: dict[str, str] = {}
    for line in body.splitlines():
        if "=" in line:
            k, v = line.split("=", 1)
            trace[k.strip()] = v.strip()
    return status, headers, trace


def is_valid_cf_trace(
    status: int,
    headers: dict[str, str],
    trace: dict[str, str],
    expected_ua: str,
    self_public_ip: str = "",
    reject_self_ip: bool = True,
) -> bool:
    """Verify strict Cloudflare/reverse-proxy authenticity on /cdn-cgi/trace responses."""
    if status != 200:
        return False
    if not headers.get("server", "").lower().startswith("cloudflare"):
        return False
    if not headers.get("cf-ray"):
        return False
    if not trace.get("colo") or not trace.get("ip"):
        return False
    if trace.get("visit_scheme") != "https" or trace.get("tls") == "off" or trace.get("kex") == "none":
        return False
    if expected_ua and trace.get("uag") != expected_ua:
        return False
    # Official CF Anycast nodes echo the caller's own public IP; only non-CF ProxyIPs must differ.
    if reject_self_ip and self_public_ip and trace.get("ip") == self_public_ip:
        return False
    return True


def fetch_self_public_ip(timeout: float = 4.0) -> str:
    """Direct (no-proxy) public IP lookup to reject transparent self-loopback proxies."""
    opener = urllib.request.build_opener(urllib.request.ProxyHandler({}))
    ctx = ssl.create_default_context()
    for host in ("speed.cloudflare.com", "www.cf-ns.com"):
        try:
            req = urllib.request.Request(f"https://{host}/cdn-cgi/trace", headers={"User-Agent": DEFAULT_USER_AGENT})
            with opener.open(req, timeout=timeout) as resp:
                text = resp.read().decode("utf-8", errors="replace")
            for line in text.splitlines():
                if line.startswith("ip="):
                    return line[3:].strip()
        except Exception:
            continue
    return ""


def probe_trace_once(
    ip: str,
    port: int,
    probe_host: str,
    timeout: float,
    self_public_ip: str = "",
    reject_self_ip: bool = True,
) -> tuple[float, float, float, str] | None:
    """Execute one TCP + TLS + /cdn-cgi/trace check; return (tcp_ms, tls_ms, ttfb_ms, colo) or None."""
    tls_ctx = make_unverified_tls_context()
    ssock: ssl.SSLSocket | None = None
    sock: socket.socket | None = None
    try:
        t0 = time.perf_counter()
        sock = socket.create_connection((ip, port), timeout=timeout)
        tcp_ms = (time.perf_counter() - t0) * 1000.0
        sock.settimeout(timeout)

        ssock = tls_ctx.wrap_socket(sock, server_hostname=probe_host)
        tls_ms = (time.perf_counter() - t0) * 1000.0

        req = (
            f"GET /cdn-cgi/trace HTTP/1.1\r\n"
            f"Host: {probe_host}\r\n"
            f"User-Agent: {DEFAULT_USER_AGENT}\r\n"
            f"Connection: close\r\n\r\n"
        ).encode("ascii")
        ssock.sendall(req)

        chunks: list[bytes] = []
        total = 0
        while total < 4096:
            chunk = ssock.recv(2048)
            if not chunk:
                break
            chunks.append(chunk)
            total += len(chunk)
        ttfb_ms = (time.perf_counter() - t0) * 1000.0

        status, headers, trace = parse_trace_response(b"".join(chunks).decode("utf-8", errors="replace"))
        if not is_valid_cf_trace(
            status,
            headers,
            trace,
            DEFAULT_USER_AGENT,
            self_public_ip=self_public_ip,
            reject_self_ip=reject_self_ip,
        ):
            return None
        return (tcp_ms, tls_ms, ttfb_ms, trace["colo"].upper())
    except Exception:
        return None
    finally:
        if ssock is not None:
            try:
                ssock.close()
            except OSError:
                pass
        elif sock is not None:
            try:
                sock.close()
            except OSError:
                pass


def probe_node_rounds(
    node: CandidateNode,
    probe_host: str,
    timeout: float,
    rounds: int,
    self_public_ip: str = "",
) -> CandidateNode | None:
    """Verify node across `rounds` trace probes and compute mean TTFB + jitter std dev."""
    ttfb_samples: list[float] = []
    tcp_last = 0.0
    tls_last = 0.0
    colo = ""
    for _ in range(max(1, rounds)):
        res = probe_trace_once(
            node.ip,
            node.port,
            probe_host,
            timeout,
            self_public_ip=self_public_ip,
            reject_self_ip=not node.is_cf,
        )
        if res is None:
            return None
        tcp_last, tls_last, ttfb, colo = res
        ttfb_samples.append(ttfb)

    mean_ttfb = sum(ttfb_samples) / len(ttfb_samples)
    variance = sum((x - mean_ttfb) ** 2 for x in ttfb_samples) / len(ttfb_samples)
    node.tcp_ms = tcp_last
    node.tls_ms = tls_last
    node.ttfb_ms = mean_ttfb
    node.jitter_ms = variance ** 0.5
    node.colo = colo
    return node


def _run_probe_batch(
    nodes: list[CandidateNode],
    probe_host: str,
    timeout: float,
    workers: int,
    rounds: int,
    self_public_ip: str,
) -> list[CandidateNode]:
    alive: list[CandidateNode] = []
    if not nodes:
        return alive
    pool = ThreadPoolExecutor(max_workers=max(1, workers))
    try:
        futures = [pool.submit(probe_node_rounds, n, probe_host, timeout, rounds, self_public_ip) for n in nodes]
        overall_deadline = max(20.0, len(nodes) * rounds * timeout / max(1, workers) + 15.0)
        for fut in as_completed(futures, timeout=overall_deadline):
            try:
                res = fut.result()
                if res is not None:
                    alive.append(res)
            except Exception:
                continue
    except TimeoutError:
        pass
    finally:
        pool.shutdown(wait=False, cancel_futures=True)
    return alive


def probe_all_alive(
    candidates: list[CandidateNode],
    probe_host: str,
    timeout: float,
    workers: int,
    rounds: int = 3,
    self_public_ip: str = "",
) -> list[CandidateNode]:
    """Two-step Stage 1: fast 1-round filter across all candidates, then extra rounds on survivors for jitter."""
    first_pass = _run_probe_batch(candidates, probe_host, timeout, workers, rounds=1, self_public_ip=self_public_ip)
    if rounds <= 1 or not first_pass:
        return first_pass

    extra_rounds = rounds - 1
    first_samples = {id(n): n.ttfb_ms for n in first_pass}
    verified = _run_probe_batch(first_pass, probe_host, timeout, min(workers, 32), rounds=extra_rounds, self_public_ip=self_public_ip)
    for node in verified:
        s1 = first_samples[id(node)]
        # Combine Stage 1a sample with Stage 1b mean/std accurately for small rounds.
        total_n = rounds
        mean_rest = node.ttfb_ms
        mean_all = (s1 + mean_rest * extra_rounds) / total_n
        var_rest = node.jitter_ms ** 2
        sum_sq = (s1 - mean_all) ** 2 + extra_rounds * (var_rest + (mean_rest - mean_all) ** 2)
        node.ttfb_ms = mean_all
        node.jitter_ms = (sum_sq / total_n) ** 0.5
    return verified


def detect_curl() -> tuple[str | None, bool]:
    """Return (curl_path, supports_http2) if curl CLI is available."""
    curl_bin = shutil.which("curl") or shutil.which("curl.exe")
    if not curl_bin:
        return None, False
    try:
        out = subprocess.run([curl_bin, "--version"], capture_output=True, text=True, timeout=3)
        supports_h2 = "HTTP2" in out.stdout or "http2" in out.stdout
        if supports_h2 and os.name == "nt":
            # Windows Schannel curl builds sometimes list HTTP2 in Features or reject --http2.
            chk = subprocess.run([curl_bin, "--http2", "--version"], capture_output=True, text=True, timeout=3)
            supports_h2 = chk.returncode == 0
        return curl_bin, supports_h2
    except Exception:
        return None, False


def measure_download_curl(
    node: CandidateNode,
    curl_bin: str,
    use_http2: bool,
    probe_host: str,
    dl_bytes: int,
    max_dl_sec: float,
    connect_timeout: float,
) -> bool:
    """Measure download throughput using curl --resolve --noproxy *."""
    resolve_ip = f"[{node.ip}]" if ":" in node.ip else node.ip
    null_dev = "NUL" if os.name == "nt" else "/dev/null"
    total_budget = max(2.0, connect_timeout + max_dl_sec)
    cmd = [
        curl_bin, "-s", "-k", "-o", null_dev, "--noproxy", "*",
        "-w", "%{http_code} %{size_download} %{time_starttransfer} %{time_total}",
        "--resolve", f"{probe_host}:{node.port}:{resolve_ip}",
        "--connect-timeout", f"{connect_timeout:.1f}",
        "--max-time", f"{total_budget:.1f}",
    ]
    if use_http2:
        cmd.append("--http2")
    cmd.append(f"https://{probe_host}:{node.port}/__down?bytes={dl_bytes}")

    try:
        proc = subprocess.run(cmd, capture_output=True, text=True, timeout=total_budget + 2.0)
        if proc.returncode not in (0, 28):
            return False
        parts = proc.stdout.strip().split()
        if len(parts) < 4:
            return False
        http_code = int(parts[0])
        size_dl = int(float(parts[1]))
        t_ttfb = float(parts[2])
        t_total = float(parts[3])
        if http_code != 200 or size_dl <= 0:
            return False

        dl_sec = max(0.02, t_total - t_ttfb)
        if size_dl < 65536 and dl_sec < max_dl_sec * 0.75:
            return False

        node.dl_bytes = size_dl
        node.speed_mbps = (size_dl / (1024.0 * 1024.0)) / dl_sec
        return True
    except Exception:
        return False


def measure_download_socket(
    node: CandidateNode,
    probe_host: str = DEFAULT_PROBE_HOST,
    dl_bytes: int = 4_000_000,
    max_dl_sec: float = 3.0,
    connect_timeout: float = DEFAULT_TIMEOUT,
) -> bool:
    """Fallback raw TLS socket download speedtest when curl is unavailable."""
    tls_ctx = make_unverified_tls_context()
    ssock: ssl.SSLSocket | None = None
    sock: socket.socket | None = None
    try:
        sock = socket.create_connection((node.ip, node.port), timeout=connect_timeout)
        sock.settimeout(connect_timeout)
        ssock = tls_ctx.wrap_socket(sock, server_hostname=probe_host)

        req = (
            f"GET /__down?bytes={dl_bytes} HTTP/1.1\r\n"
            f"Host: {probe_host}\r\n"
            f"User-Agent: {DEFAULT_USER_AGENT}\r\n"
            f"Connection: close\r\n\r\n"
        ).encode("ascii")
        ssock.sendall(req)

        header_buf = bytearray()
        body_bytes = 0
        body_start = 0.0
        hdr_done = False
        deadline = time.perf_counter() + max_dl_sec + connect_timeout

        while True:
            remaining = deadline - time.perf_counter()
            if remaining <= 0:
                break
            ssock.settimeout(min(2.5, remaining))
            chunk = ssock.recv(32768)
            if not chunk:
                break
            now = time.perf_counter()
            if not hdr_done:
                header_buf.extend(chunk)
                idx = header_buf.find(b"\r\n\r\n")
                if idx != -1:
                    status_line = bytes(header_buf[: header_buf.find(b"\r\n")]).decode("ascii", errors="replace")
                    if " 200 " not in status_line:
                        return False
                    hdr_done = True
                    body_start = now
                    deadline = body_start + max_dl_sec
                    body_bytes += len(header_buf) - (idx + 4)
                    header_buf.clear()
                elif len(header_buf) > 16384:
                    return False
            else:
                body_bytes += len(chunk)

        if not hdr_done or body_bytes <= 0:
            return False

        dl_sec = max(0.02, time.perf_counter() - body_start)
        if body_bytes < 65536 and dl_sec < max_dl_sec * 0.75:
            return False

        node.dl_bytes = body_bytes
        node.speed_mbps = (body_bytes / (1024.0 * 1024.0)) / dl_sec
        return True
    except Exception:
        return False
    finally:
        if ssock is not None:
            try:
                ssock.close()
            except OSError:
                pass
        elif sock is not None:
            try:
                sock.close()
            except OSError:
                pass


def colo_bonus(colo: str) -> float:
    """Assign geographic priority bonus for China/APAC-friendly Cloudflare colos."""
    c = colo.upper()
    if c in APAC_TIER1_COLOS:
        return 180.0
    if c in US_WEST_COLOS:
        return 110.0
    if c in APAC_OTHER_COLOS:
        return 60.0
    return 0.0


def compute_clean_score(ipa_row: dict | None, is_cf: bool = False) -> int | None:
    """Estimate IP purity score (0-100) from ip-api.com batch metadata; official CF Anycast is scored distinctly."""
    if is_cf:
        return 40
    if not isinstance(ipa_row, dict) or ipa_row.get("status") != "success":
        return None
    risk = 0
    proxy = ipa_row.get("proxy") is True
    hosting = ipa_row.get("hosting") is True
    mobile = ipa_row.get("mobile") is True
    org_text = " ".join(str(ipa_row.get(k) or "") for k in ("isp", "org", "as", "asname")).upper()
    is_hosting_org = any(k in org_text for k in HOSTING_ORG_KEYWORDS)
    if (hosting and not mobile) or is_hosting_org:
        return 0
    if hosting:
        risk += 40
    if proxy:
        risk += 35
    if mobile:
        risk = max(0, risk - 15)
    return max(0, min(100, 100 - risk))


def score_node(node: CandidateNode, mode: str = "b2") -> float:
    """Compute composite ranking score based on IP purity, region, TTFB latency, and jitter (no download speed bias)."""
    purity = float(node.clean_score) if node.clean_score is not None else 50.0
    purity_part = purity * 4.0
    jitter_penalty = min(node.jitter_ms, 200.0) * 0.5
    if mode == "local":
        latency_part = max(0.0, 400.0 - node.ttfb_ms) * 1.2 - max(0.0, node.ttfb_ms - 400.0) * 0.4
        return round(purity_part + latency_part - jitter_penalty, 2)

    geo_part = colo_bonus(node.colo)
    latency_part = max(0.0, 400.0 - node.ttfb_ms) * 0.4 - max(0.0, node.ttfb_ms - 400.0) * 0.2

    upstream_part = 0.0
    if node.upstream_ms is not None:
        upstream_part += max(0.0, 150.0 - node.upstream_ms) * 0.4
    if node.isp_tags:
        upstream_part += 20.0

    return round(purity_part + geo_part + latency_part + upstream_part - jitter_penalty, 2)


def pre_rank_for_speedtest(alive: list[CandidateNode], mode: str = "b2") -> list[CandidateNode]:
    """Order Stage 1 survivors before running Stage 2 downloads."""
    def key_fn(n: CandidateNode) -> float:
        base = colo_bonus(n.colo) + max(0.0, 400.0 - n.ttfb_ms) * (0.8 if mode == "local" else 0.2) - min(n.jitter_ms, 200.0) * 0.4
        if n.upstream_mbps is not None:
            base += min(n.upstream_mbps, 40.0) * 0.4
        if n.upstream_ms is not None:
            base += max(0.0, 150.0 - n.upstream_ms) * 0.4
        return base

    return sorted(alive, key=key_fn, reverse=True)


def run_speedtests(
    alive: list[CandidateNode],
    mode: str,
    max_speedtest: int,
    dl_workers: int,
    probe_host: str,
    dl_bytes: int,
    max_dl_sec: float,
    connect_timeout: float,
    use_curl: bool = True,
) -> list[CandidateNode]:
    """Run low-concurrency download speedtests (curl --http2 when available, else Python socket)."""
    ordered = pre_rank_for_speedtest(alive, mode=mode)
    if max_speedtest <= 0 or len(ordered) <= max_speedtest:
        targets = ordered
    else:
        proxy_cap = min(max(20, max_speedtest // 3), sum(1 for n in ordered if not n.is_cf))
        proxy_targets = [n for n in ordered if not n.is_cf][:proxy_cap]
        cf_targets = [n for n in ordered if n.is_cf][: max_speedtest - len(proxy_targets)]
        targets = cf_targets + proxy_targets

    curl_bin, use_h2 = detect_curl() if use_curl else (None, False)

    def test_one(n: CandidateNode) -> bool:
        if curl_bin:
            return measure_download_curl(n, curl_bin, use_h2, probe_host, dl_bytes, max_dl_sec, connect_timeout)
        return measure_download_socket(n, probe_host, dl_bytes, max_dl_sec, connect_timeout)

    passed: list[CandidateNode] = []
    pool = ThreadPoolExecutor(max_workers=max(1, dl_workers))
    try:
        futures = {pool.submit(test_one, n): n for n in targets}
        overall_deadline = max(45.0, len(targets) * (max_dl_sec + connect_timeout) / max(1, dl_workers) + 25.0)
        for fut in as_completed(futures, timeout=overall_deadline):
            node = futures[fut]
            try:
                if fut.result():
                    node.score = score_node(node, mode=mode)
                    passed.append(node)
            except Exception:
                continue
    except TimeoutError:
        pass
    finally:
        pool.shutdown(wait=False, cancel_futures=True)

    passed.sort(key=lambda n: (n.score, n.speed_mbps, -n.ttfb_ms), reverse=True)
    return passed


def load_cf_colo_map() -> dict[str, str]:
    """Load Cloudflare official IATA PoP -> ISO country map merged over built-in fallback."""
    colo_map = dict(COLO_TO_COUNTRY)
    try:
        req = urllib.request.Request(
            "https://speed.cloudflare.com/locations",
            headers={"User-Agent": DEFAULT_USER_AGENT, "Referer": "https://speed.cloudflare.com/"},
        )
        ctx = ssl.create_default_context()
        with urllib.request.urlopen(req, timeout=8.0, context=ctx) as resp:
            if resp.status == 200:
                items = json.loads(resp.read().decode("utf-8", errors="replace"))
                if isinstance(items, list):
                    for item in items:
                        iata = str(item.get("iata") or "").upper().strip()
                        cca2 = str(item.get("cca2") or "").upper().strip()
                        if iata and cca2:
                            colo_map[iata] = cca2
    except Exception:
        pass
    return colo_map


def verify_proxy_countries(nodes: list[CandidateNode], batch_size: int = 100, timeout: float = 10.0) -> None:
    """Verify real country codes and IP purity metadata for non-CF ProxyIPs via ip-api.com batch endpoint."""
    unique_ips = sorted({n.ip for n in nodes if not n.is_cf})
    ip_meta: dict[str, dict] = {}
    for start in range(0, len(unique_ips), batch_size):
        chunk = unique_ips[start : start + batch_size]
        try:
            req = urllib.request.Request(
                "http://ip-api.com/batch?fields=query,countryCode,status,isp,org,as,asname,mobile,proxy,hosting",
                data=json.dumps(chunk).encode("utf-8"),
                headers={"Content-Type": "application/json", "User-Agent": DEFAULT_USER_AGENT},
                method="POST",
            )
            with urllib.request.urlopen(req, timeout=timeout) as resp:
                if resp.status != 200:
                    continue
                results = json.loads(resp.read().decode("utf-8", errors="replace"))
            if isinstance(results, list):
                for item in results:
                    if item.get("status") == "success":
                        query = str(item.get("query") or "").strip()
                        if query:
                            ip_meta[query] = item
        except Exception:
            continue
        if start + batch_size < len(unique_ips):
            time.sleep(0.2)

    for node in nodes:
        if node.is_cf:
            node.asn = "AS13335"
            node.clean_score = compute_clean_score(None, is_cf=True)
        elif node.ip in ip_meta:
            row = ip_meta[node.ip]
            cc = str(row.get("countryCode") or "").upper().strip()
            if cc:
                node.ip_country = cc
            raw_as = str(row.get("as") or "").strip()
            if raw_as:
                node.asn = raw_as.split()[0].upper()
            node.clean_score = compute_clean_score(row, is_cf=False)


def get_node_country_code(node: CandidateNode, colo_map: dict[str, str] | None = None) -> str:
    """Return verified ISO country code (real IP geolocation for ProxyIP, CF PoP for official CF)."""
    if not node.is_cf and node.ip_country:
        return node.ip_country.upper()
    cmap = colo_map if colo_map is not None else COLO_TO_COUNTRY
    return cmap.get(node.colo.upper(), "")


def get_country_zh(country_code: str) -> str:
    """Translate an ISO-3166 country code to Chinese name."""
    cc = country_code.upper().strip()
    return COUNTRY_TO_ZH.get(cc, cc)


def format_endpoint(
    node: CandidateNode,
    colo_map: dict[str, str] | None = None,
    region_rank: int | None = None,
) -> str:
    """Format a scored node as `host:port#中文地区01 | 机房 | 净XX` (hiding download speed)."""
    host = f"[{node.ip}]" if ":" in node.ip else node.ip
    colo = node.colo or "CF"
    country_code = get_node_country_code(node, colo_map)
    purity_label = f"净{node.clean_score}" if node.clean_score is not None else ""
    if country_code:
        country_zh = get_country_zh(country_code)
        region_label = f"{country_zh}{region_rank:02d}" if region_rank is not None else country_zh
        parts = [p for p in (region_label, colo, purity_label) if p]
    else:
        parts = [p for p in (colo, purity_label) if p]
    return f"{host}:{node.port}#{' | '.join(parts)}"


def format_ranked_endpoints(nodes: list[CandidateNode], colo_map: dict[str, str] | None = None) -> list[str]:
    """Format nodes with sequential per-region rank suffixes (01, 02, ...)."""
    counts: dict[str, int] = {}
    lines: list[str] = []
    for node in nodes:
        region_key = get_node_country_code(node, colo_map) or node.colo or "OTHER"
        rank = counts.get(region_key, 0) + 1
        counts[region_key] = rank
        lines.append(format_endpoint(node, colo_map, region_rank=rank))
    return lines


def filter_and_select(nodes: list[CandidateNode], min_speed_mbps: float, top_n: int) -> list[CandidateNode]:
    """Keep nodes meeting min_speed_mbps (falling back if too few) up to top_n."""
    qualified = [n for n in nodes if n.speed_mbps >= min_speed_mbps]
    pool = qualified if len(qualified) >= min(10, len(nodes)) else nodes
    return pool[:top_n] if top_n > 0 else pool


ASIA_PRIORITY_REGIONS = ("HK", "TW", "JP", "KR", "SG")
ASIA_ALLOWED_COLOS = {
    "HK": {"HKG", "MFM"},
    "TW": {"TPE", "KHH"},
    "JP": {"NRT", "KIX", "FUK", "OKA"},
    "KR": {"ICN", "PUS"},
    "SG": {"SIN", "KUL"},
}


def select_per_region(
    nodes: list[CandidateNode],
    per_region: int = 5,
    colo_map: dict[str, str] | None = None,
) -> dict[str, list[CandidateNode]]:
    """Group pre-ranked nodes by verified country/region, prioritizing East/SE Asia ahead of remote regions."""
    grouped: dict[str, list[CandidateNode]] = {}
    for node in nodes:
        region = get_node_country_code(node, colo_map) or node.colo or "OTHER"
        bucket = grouped.setdefault(region, [])
        if per_region <= 0 or len(bucket) < per_region:
            bucket.append(node)
    priority_idx = {cc: i for i, cc in enumerate(ASIA_PRIORITY_REGIONS)}
    return dict(
        sorted(
            grouped.items(),
            key=lambda kv: (
                0 if kv[0] in priority_idx else 1,
                priority_idx.get(kv[0], 0),
                -(kv[1][0].score if kv[1] else 0.0),
                kv[0],
            ),
        )
    )


def select_fast_cn_443(nodes: list[CandidateNode], per_isp: int = 10) -> list[tuple[str, CandidateNode]]:
    """Select lowest domestic-latency port-443 nodes grouped by CT/CU/CMCC/generic (upstream_ms first, then ISP-tagged CF)."""
    buckets: dict[str, list[CandidateNode]] = {"ct": [], "cu": [], "cmcc": [], "generic": []}
    for n in nodes:
        if n.port != 443:
            continue
        has_ms = n.upstream_ms is not None and n.upstream_ms > 0
        tags = n.isp_tags or set()
        if not has_ms and not (n.is_cf and (tags & {"ct", "cu", "cmcc"})):
            continue
        if "ct" in tags:
            buckets["ct"].append(n)
        if "cu" in tags:
            buckets["cu"].append(n)
        if "cmcc" in tags:
            buckets["cmcc"].append(n)
        if has_ms and not (tags & {"ct", "cu", "cmcc"}):
            buckets["generic"].append(n)

    out: list[tuple[str, CandidateNode]] = []
    seen: set[tuple[str, int, str]] = set()
    for isp in ("ct", "cu", "cmcc", "generic"):
        ordered = sorted(
            buckets[isp],
            key=lambda x: (
                0 if (x.upstream_ms is not None and x.upstream_ms > 0) else 1,
                x.upstream_ms if (x.upstream_ms is not None and x.upstream_ms > 0) else 9999.0,
                x.jitter_ms,
                x.ttfb_ms,
            ),
        )
        count = 0
        for n in ordered:
            key = (n.ip, n.port, isp)
            if key in seen:
                continue
            seen.add(key)
            out.append((isp, n))
            count += 1
            if per_isp > 0 and count >= per_isp:
                break

    if not out:
        cf_fallback = sorted(
            (n for n in nodes if n.port == 443 and n.is_cf),
            key=lambda x: (x.ttfb_ms, x.jitter_ms),
        )[:16]
        out = [("generic", n) for n in cf_fallback]
    return out


GLOBALPING_API = "https://api.globalping.io/v1/measurements"
GLOBALPING_ISP_ASN = {"ct": 4134, "cu": 4837, "cmcc": 9808}
# Telecom HTTP proxy traffic suffers heavy congestion on SIN/FRA despite low SYN-ACK RTT; prefer NRT/HKG/TPE/ICN -> US-West -> SIN -> other.
_GP_FAST_COLO_CT_CU = frozenset({"NRT", "KIX", "ICN", "PUS", "HKG", "MFM", "TPE", "KHH"})
_GP_FAST_COLO_CMCC = frozenset({"HKG", "MFM", "TPE", "KHH", "NRT", "KIX", "ICN", "PUS", "SIN", "KUL"})
_GP_USW_COLOS = frozenset({"SJC", "LAX", "SEA", "SFO", "PAO", "PDX", "SAN"})
_GP_SIN_COLOS = frozenset({"SIN", "KUL"})


def _globalping_colo_rank(isp: str, colo: str) -> int:
    c = (colo or "").upper().strip()
    if isp == "cmcc":
        if c in _GP_FAST_COLO_CMCC:
            return 0
        if c in _GP_USW_COLOS:
            return 1
        return 2
    if c in _GP_FAST_COLO_CT_CU:
        return 0
    if c in _GP_USW_COLOS:
        return 1
    if c in _GP_SIN_COLOS:
        return 2
    return 3


def _globalping_measure(ip: str, isps: list[str], timeout: float = 12.0) -> tuple[dict[str, dict], bool]:
    """Run one Globalping HTTPS /cdn-cgi/trace measurement from mainland China ISP probes. Returns (results_by_isp, rate_limited)."""
    asn_to_isp = {GLOBALPING_ISP_ASN[c]: c for c in isps if c in GLOBALPING_ISP_ASN}
    locations = [{"country": "CN", "asn": asn, "limit": 1} for asn in asn_to_isp]
    if not locations:
        return {}, False
    payload = {
        "type": "http",
        "target": ip,
        "locations": locations,
        "measurementOptions": {
            "protocol": "HTTPS",
            "port": 443,
            "request": {"method": "GET", "host": "cloudflare.com", "path": "/cdn-cgi/trace"},
        },
    }
    req = urllib.request.Request(
        GLOBALPING_API,
        data=json.dumps(payload).encode("utf-8"),
        headers={"Content-Type": "application/json", "User-Agent": DEFAULT_USER_AGENT},
        method="POST",
    )
    try:
        with urllib.request.urlopen(req, timeout=timeout) as resp:
            mid = json.loads(resp.read().decode("utf-8")).get("id", "")
    except urllib.error.HTTPError as exc:
        return {}, exc.code == 429
    except Exception:
        return {}, False
    if not mid:
        return {}, False

    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        time.sleep(1.2)
        try:
            greq = urllib.request.Request(f"{GLOBALPING_API}/{mid}", headers={"User-Agent": DEFAULT_USER_AGENT})
            with urllib.request.urlopen(greq, timeout=timeout) as resp:
                data = json.loads(resp.read().decode("utf-8"))
        except urllib.error.HTTPError as exc:
            return {}, exc.code == 429
        except Exception:
            return {}, False
        if data.get("status") != "in-progress":
            out: dict[str, dict] = {}
            for item in data.get("results") or []:
                asn = (item.get("probe") or {}).get("asn")
                isp_code = asn_to_isp.get(asn)
                res = item.get("result") or {}
                timings = res.get("timings") or {}
                tcp_ms = timings.get("tcp")
                if not isp_code:
                    continue
                if res.get("status") != "finished" or not isinstance(tcp_ms, (int, float)) or tcp_ms <= 0:
                    out[isp_code] = {"failed": True, "tcp_ms": 0.0, "tls_ms": 0.0, "ttfb_ms": 0.0, "colo": ""}
                    continue
                body = str(res.get("rawBody") or "")
                colo = next((ln[5:].strip() for ln in body.splitlines() if ln.startswith("colo=")), "")
                tls_ms = timings.get("tls")
                ttfb_ms = timings.get("firstByte")
                out[isp_code] = {
                    "tcp_ms": float(tcp_ms),
                    "tls_ms": float(tls_ms) if isinstance(tls_ms, (int, float)) and tls_ms > 0 else 9999.0,
                    "ttfb_ms": float(ttfb_ms) if isinstance(ttfb_ms, (int, float)) and ttfb_ms > 0 else 0.0,
                    "colo": colo,
                }
            return out, False
    return {}, False


def refine_with_globalping(
    fast_items: list[tuple[str, CandidateNode]],
    asia_candidates: list[CandidateNode],
    *,
    per_isp_final: int = 10,
    asia_per_region_final: int = 3,
    colo_map: dict[str, str] | None = None,
    max_fast_tcp_ms: float = 250.0,
    max_asia_tcp_ms: float = 200.0,
    max_fast_probe_per_isp: int = 15,
    max_ct_probe: int = 25,
    max_generic_probe: int = 10,
    max_asia_probe: int = 12,
    measure_fn=None,
) -> tuple[list[tuple[str, CandidateNode]], list[CandidateNode], dict[tuple[str, str], dict], dict]:
    """Verify top fast_443 and asia_443 candidates from mainland China via Globalping, gracefully falling back on errors/429."""
    fn = measure_fn or _globalping_measure
    cmap = colo_map if colo_map is not None else COLO_TO_COUNTRY
    cn_stats: dict[tuple[str, str], dict] = {}
    asia_medians: dict[str, float] = {}
    summary = {"enabled": True, "probes_sent": 0, "rate_limited": False, "fast_verified": 0, "asia_verified": 0, "asia_dropped": 0}
    rate_limited = False

    def run_batch(jobs: list[tuple[str, list[str]]]) -> dict[str, dict[str, dict]]:
        nonlocal rate_limited
        out: dict[str, dict[str, dict]] = {}
        if rate_limited or not jobs:
            return out
        with ThreadPoolExecutor(max_workers=4) as pool:
            futs = {pool.submit(fn, ip, isps): (ip, isps) for ip, isps in jobs}
            for fut in as_completed(futs):
                ip, isps = futs[fut]
                summary["probes_sent"] += len(isps)
                try:
                    res, rl = fut.result()
                except Exception:
                    res, rl = {}, False
                if rl:
                    rate_limited = True
                    summary["rate_limited"] = True
                if res:
                    out[ip] = res
        return out

    # 1. Per-ISP fast_443 check (CT=20, CU=10, CMCC=10, generic via CT=10 -> <= 50 probes).
    fast_by_isp: dict[str, list[CandidateNode]] = {"ct": [], "cu": [], "cmcc": [], "generic": []}
    for isp, n in fast_items:
        fast_by_isp.setdefault(isp, []).append(n)
    ip_isps: dict[str, list[str]] = {}
    probe_limits = {"ct": min(max_ct_probe, 15), "cu": min(max_fast_probe_per_isp, 8), "cmcc": min(max_fast_probe_per_isp, 8)}
    for isp in ("ct", "cu", "cmcc"):
        for n in fast_by_isp[isp][:probe_limits[isp]]:
            ip_isps.setdefault(n.ip, []).append(isp)
    for n in fast_by_isp["generic"][:min(max_generic_probe, 8)]:
        if "ct" not in ip_isps.get(n.ip, []):
            ip_isps.setdefault(n.ip, []).append("ct")
    fast_res = run_batch(list(ip_isps.items()))

    refined_fast: list[tuple[str, CandidateNode]] = []
    for isp in ("ct", "cu", "cmcc", "generic"):
        probe_isp = "ct" if isp == "generic" else isp
        tested_ok: list[tuple[int, float, float, CandidateNode]] = []
        untested: list[CandidateNode] = []
        for n in fast_by_isp[isp]:
            info = (fast_res.get(n.ip) or {}).get(probe_isp)
            if info and not info.get("failed") and info.get("tcp_ms", 0) > 0:
                cn_stats[(n.ip, isp)] = info
                summary["fast_verified"] += 1
                if info["tcp_ms"] <= max_fast_tcp_ms:
                    rank = _globalping_colo_rank(probe_isp, info.get("colo", ""))
                    tested_ok.append((rank, info["tcp_ms"], info["tls_ms"], n))
            else:
                untested.append(n)
        tested_ok.sort(key=lambda x: (x[0], x[1], x[2]))
        # Drop congested CF SIN/FRA (rank >= 2) for Telecom/generic whenever better colos exist.
        if probe_isp == "ct":
            non_sin = [x for x in tested_ok if x[0] < 2]
            if non_sin:
                tested_ok = non_sin
        chosen = [n for _, _, _, n in tested_ok[:per_isp_final]]
        if len(chosen) < 3:
            chosen_ips = {n.ip for n in chosen}
            for n in untested:
                if n.ip not in chosen_ips:
                    chosen.append(n)
                    chosen_ips.add(n.ip)
                if len(chosen) >= per_isp_final:
                    break
        refined_fast.extend((isp, n) for n in chosen)

    # 2. asia_443 cross-ISP check (top 12 candidates across CT/CU/CMCC: <= 36 measurements).
    asia_jobs = [(n.ip, ["ct", "cu", "cmcc"]) for n in asia_candidates[:max_asia_probe]]
    asia_res = run_batch(asia_jobs)
    asia_passed: list[CandidateNode] = []
    asia_fallback: list[tuple[float, CandidateNode]] = []
    for n in asia_candidates:
        info_map = asia_res.get(n.ip) or {}
        if not info_map:
            if rate_limited or len(asia_res) == 0:
                asia_passed.append(n)
            else:
                asia_fallback.append((9999.0, n))
            continue
        vals = sorted(
            v["tcp_ms"]
            for v in info_map.values()
            if not v.get("failed") and v.get("tcp_ms", 0) > 0
        )
        if not vals:
            asia_fallback.append((9999.0, n))
            continue
        summary["asia_verified"] += 1
        mid = len(vals) // 2
        med = vals[mid] if len(vals) % 2 == 1 else (vals[mid - 1] + vals[mid]) / 2.0
        asia_medians[n.ip] = med
        asia_fallback.append((med, n))
        if med <= max_asia_tcp_ms:
            asia_passed.append(n)
        else:
            summary["asia_dropped"] += 1

    # Re-sort verified asia_443 candidates by real China median TCP ms, then cap per region.
    asia_pool = asia_passed if len(asia_passed) >= 3 else [n for _, n in sorted(asia_fallback, key=lambda x: x[0])]
    asia_pool.sort(key=lambda n: (asia_medians.get(n.ip, 500.0), n.ttfb_ms))
    buckets: dict[str, list[CandidateNode]] = {cc: [] for cc in ASIA_PRIORITY_REGIONS}
    us_west: list[CandidateNode] = []
    for n in asia_pool:
        cc = get_node_country_code(n, cmap)
        if cc in buckets:
            if len(buckets[cc]) < asia_per_region_final:
                buckets[cc].append(n)
        elif cc == "US" and len(us_west) < asia_per_region_final:
            us_west.append(n)
    refined_asia: list[CandidateNode] = []
    for cc in ASIA_PRIORITY_REGIONS:
        refined_asia.extend(buckets[cc])
    refined_asia.extend(us_west)
    # Also attach all multi-ISP probe data collected during asia_443 checks so downstream builders reuse them.
    for ip, info_map in asia_res.items():
        for isp_k, info in info_map.items():
            if (ip, isp_k) not in cn_stats:
                cn_stats[(ip, isp_k)] = info
    return refined_fast, refined_asia, cn_stats, summary


def load_ip_history(path: Path, max_age_hours: float = 168.0) -> dict[str, dict]:
    """Load rolling 7-day ip:port stability history, pruning stale entries."""
    if not path.is_file():
        return {}
    try:
        raw = json.loads(path.read_text(encoding="utf-8"))
    except Exception:
        return {}
    if not isinstance(raw, dict):
        return {}
    now = datetime.now(timezone.utc)
    kept: dict[str, dict] = {}
    for key, entry in raw.items():
        if not isinstance(entry, dict):
            continue
        ts_raw = str(entry.get("last_seen") or "")
        try:
            ts = datetime.strptime(ts_raw, "%Y-%m-%dT%H:%M:%SZ").replace(tzinfo=timezone.utc)
            if (now - ts).total_seconds() > max_age_hours * 3600:
                continue
        except ValueError:
            continue
        kept[str(key)] = {
            "streak": max(1, int(entry.get("streak") or 1)),
            "ok_runs": max(1, int(entry.get("ok_runs") or 1)),
            "avg_ms": float(entry.get("avg_ms") or 0.0),
            "last_seen": ts_raw,
        }
    return kept


def update_ip_history(
    history: dict[str, dict],
    qualified: list[CandidateNode],
    cn_stats: dict[tuple[str, str], dict] | None = None,
    max_entries: int = 1500,
) -> dict[str, dict]:
    """Advance consecutive streak and EMA latency for every node passing this run."""
    now_iso = datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
    updated = dict(history)
    seen_keys: set[str] = set()
    for n in qualified:
        key = f"{n.ip}:{n.port}"
        if key in seen_keys:
            continue
        seen_keys.add(key)
        gp_vals = sorted(
            info["tcp_ms"]
            for isp in ("ct", "cu", "cmcc")
            for info in [(cn_stats or {}).get((n.ip, isp))]
            if info and info.get("tcp_ms", 0) > 0
        )
        cur_ms = gp_vals[len(gp_vals) // 2] if gp_vals else float(n.ttfb_ms or 0.0)
        prev = history.get(key)
        if prev:
            prev_ms = float(prev.get("avg_ms") or 0.0)
            ema_ms = round((prev_ms * 0.7 + cur_ms * 0.3) if (prev_ms > 0 and cur_ms > 0) else (cur_ms or prev_ms), 1)
            updated[key] = {
                "streak": int(prev.get("streak") or 0) + 1,
                "ok_runs": int(prev.get("ok_runs") or 0) + 1,
                "avg_ms": ema_ms,
                "last_seen": now_iso,
            }
        else:
            updated[key] = {"streak": 1, "ok_runs": 1, "avg_ms": round(cur_ms, 1), "last_seen": now_iso}
    if len(updated) > max_entries:
        top_keys = sorted(updated.keys(), key=lambda k: (updated[k]["streak"], updated[k]["last_seen"]), reverse=True)[:max_entries]
        updated = {k: updated[k] for k in top_keys}
    return updated


def build_regions_best(
    qualified_all: list[CandidateNode],
    cn_stats: dict[tuple[str, str], dict],
    history: dict[str, dict],
    *,
    regions: tuple[str, ...] = ("HK", "TW", "JP", "KR", "SG", "US"),
    per_region: int = 5,
    max_per_asn: int = 2,
    max_probe_per_region: int = 10,
    asia_max_median_ms: float = 220.0,
    asia_max_worst_ms: float = 300.0,
    us_max_median_ms: float = 260.0,
    us_max_worst_ms: float = 350.0,
    max_extra_probes: int = 135,
    measure_fn=None,
) -> tuple[list[tuple[str, CandidateNode]], int, dict[str, dict]]:
    """Select carrier-free non-CF ProxyIPs per region via 3-ISP Globalping (0 failed, >=2 OK, max(tcp, ttfb)), history streak, and ASN spread."""
    fn = measure_fn or _globalping_measure
    by_cc: dict[str, list[CandidateNode]] = {cc: [] for cc in regions}
    for n in qualified_all:
        if n.port != 443 or n.is_cf:
            continue
        cc = (n.ip_country or "").upper().strip()
        if cc in by_cc:
            by_cc[cc].append(n)

    def pre_sort_key(n: CandidateNode) -> tuple:
        streak = int((history.get(f"{n.ip}:{n.port}") or {}).get("streak") or 0)
        return (-(min(streak, 10) // 2), n.ttfb_ms, n.jitter_ms, -(n.clean_score or 0))

    for cc in regions:
        by_cc[cc].sort(key=pre_sort_key)

    # Round-robin across regions so every region probes top candidates first,
    # while HK/TW take extra slots first once base coverage is done.
    jobs: list[tuple[str, list[str]]] = []
    seen_ip: set[str] = set()
    budget_left = max_extra_probes
    for idx in range(max_probe_per_region):
        for cc in regions:
            if idx >= len(by_cc[cc]) or budget_left <= 0:
                continue
            n = by_cc[cc][idx]
            if n.ip in seen_ip:
                continue
            missing = [isp for isp in ("ct", "cmcc", "cu") if (n.ip, isp) not in cn_stats]
            if not missing or len(missing) > budget_left:
                continue
            seen_ip.add(n.ip)
            jobs.append((n.ip, missing))
            budget_left -= len(missing)

    probes_sent = 0
    if jobs and (measure_fn is not None or cn_stats):
        with ThreadPoolExecutor(max_workers=4) as pool:
            futs = {pool.submit(fn, ip, isps): (ip, isps) for ip, isps in jobs}
            for fut in as_completed(futs):
                ip, isps = futs[fut]
                probes_sent += len(isps)
                try:
                    res, _ = fut.result()
                except Exception:
                    res = {}
                for isp_k, info in (res or {}).items():
                    cn_stats[(ip, isp_k)] = info

    def eff_ms(info: dict) -> float:
        return max(float(info.get("tcp_ms") or 0.0), float(info.get("ttfb_ms") or 0.0))

    out: list[tuple[str, CandidateNode]] = []
    stats: dict[str, dict] = {}
    for cc in regions:
        cands = by_cc[cc]
        max_med = us_max_median_ms if cc == "US" else asia_max_median_ms
        max_worst = us_max_worst_ms if cc == "US" else asia_max_worst_ms
        dropped = {"isp_failed": 0, "insufficient_probes": 0, "high_median": 0, "high_worst": 0}
        probed_count = 0
        verified_ok: list[tuple[int, float, int, float, CandidateNode]] = []

        for n in cands:
            infos = [cn_stats.get((n.ip, isp)) for isp in ("ct", "cu", "cmcc")]
            if any(i is not None for i in infos):
                probed_count += 1
            if any(i is not None and i.get("failed") for i in infos):
                dropped["isp_failed"] += 1
                continue
            vals = sorted(eff_ms(i) for i in infos if i and not i.get("failed") and eff_ms(i) > 0)
            if len(vals) < 2:
                dropped["insufficient_probes"] += 1
                continue
            mid = len(vals) // 2
            med = vals[mid] if len(vals) % 2 == 1 else (vals[mid - 1] + vals[mid]) / 2.0
            worst = vals[-1]
            if med > max_med:
                dropped["high_median"] += 1
                continue
            if worst > max_worst:
                dropped["high_worst"] += 1
                continue
            streak = int((history.get(f"{n.ip}:{n.port}") or {}).get("streak") or 0)
            s_bucket = min(streak, 10) // 2
            verified_ok.append((-s_bucket, med, -(n.clean_score or 0), n.jitter_ms, n))

        verified_ok.sort(key=lambda x: x[:4])

        # Pass 1: prefer <= max_per_asn for provider diversity.
        chosen: list[CandidateNode] = []
        asn_counts: dict[str, int] = {}
        used_ips: set[str] = set()
        for _, _, _, _, n in verified_ok:
            if len(chosen) >= per_region:
                break
            asn = (n.asn or "").upper().strip()
            if asn and max_per_asn > 0 and asn_counts.get(asn, 0) >= max_per_asn:
                continue
            if n.ip in used_ips:
                continue
            used_ips.add(n.ip)
            if asn:
                asn_counts[asn] = asn_counts.get(asn, 0) + 1
            chosen.append(n)
        # Pass 2: fill remaining slots only from already-verified passing nodes.
        if len(chosen) < per_region:
            for _, _, _, _, n in verified_ok:
                if len(chosen) >= per_region:
                    break
                if n.ip in used_ips:
                    continue
                used_ips.add(n.ip)
                chosen.append(n)
        out.extend((cc, n) for n in chosen)
        stats[cc] = {
            "candidates": len(cands),
            "probed": probed_count,
            "selected": len(chosen),
            "dropped": dropped,
        }
    return out, probes_sent, stats


def format_regions_best(items: list[tuple[str, CandidateNode]]) -> list[str]:
    """Format carrier-free regional winners as `host:port#香港01`."""
    counts: dict[str, int] = {}
    lines: list[str] = []
    for cc, node in items:
        counts[cc] = counts.get(cc, 0) + 1
        host = f"[{node.ip}]" if ":" in node.ip else node.ip
        lines.append(f"{host}:{node.port}#{get_country_zh(cc)}{counts[cc]:02d}")
    return lines


HOT_CT_REGIONS = ("HK", "TW", "JP", "KR", "SG", "US")


def resolve_fast_country_zh(
    node: CandidateNode,
    isp: str,
    cn_stats: dict[tuple[str, str], dict] | None = None,
    colo_map: dict[str, str] | None = None,
) -> str:
    """Resolve accurate Chinese landing/edge country name: CF uses ISP-specific Globalping colo; ProxyIP uses ip-api ip_country."""
    cmap = colo_map if colo_map is not None else COLO_TO_COUNTRY
    if not node.is_cf and node.ip_country:
        return get_country_zh(node.ip_country.upper().strip())
    gp = (cn_stats or {}).get((node.ip, isp)) or ((cn_stats or {}).get((node.ip, "ct")) if isp == "generic" else None)
    if gp and gp.get("colo"):
        gp_cc = cmap.get(gp["colo"].upper().strip(), "")
        if gp_cc:
            return get_country_zh(gp_cc)
    cc = get_node_country_code(node, cmap)
    return get_country_zh(cc) if cc else "未知"


def build_ct_hot_fast_list(
    fast_ct_cf: list[CandidateNode],
    qualified_all: list[CandidateNode],
    cn_stats: dict[tuple[str, str], dict],
    *,
    colo_map: dict[str, str] | None = None,
    per_region: int = 5,
    max_proxy_probe_per_region: int = 8,
    max_tcp_ms: float = 300.0,
    measure_fn=None,
) -> tuple[list[tuple[str, CandidateNode]], int]:
    """Build Telecom fast_ct_443 covering HK/TW/JP/KR/SG/US (<=per_region each) using CF edge + ip-api-verified ProxyIPs."""
    cmap = colo_map if colo_map is not None else COLO_TO_COUNTRY
    fn = measure_fn or _globalping_measure
    proxy_by_cc: dict[str, list[CandidateNode]] = {cc: [] for cc in HOT_CT_REGIONS}
    for n in qualified_all:
        if n.port != 443 or n.is_cf:
            continue
        cc = (n.ip_country or "").upper().strip()
        if cc in proxy_by_cc:
            proxy_by_cc[cc].append(n)
    for cc in HOT_CT_REGIONS:
        proxy_by_cc[cc].sort(key=lambda n: (n.ttfb_ms, n.jitter_ms, -(n.clean_score or 0)))

    # Probe uncached top ProxyIP candidates via China Telecom AS4134 only (reusing asia_443 CT hits).
    to_probe: list[str] = []
    seen_probe: set[str] = set()
    for cc in HOT_CT_REGIONS:
        for n in proxy_by_cc[cc][:max_proxy_probe_per_region]:
            if (n.ip, "ct") not in cn_stats and n.ip not in seen_probe:
                seen_probe.add(n.ip)
                to_probe.append(n.ip)

    probes_sent = 0
    rate_limited = False
    if to_probe and (measure_fn is not None or cn_stats):
        with ThreadPoolExecutor(max_workers=4) as pool:
            futs = {pool.submit(fn, ip, ["ct"]): ip for ip in to_probe}
            for fut in as_completed(futs):
                ip = futs[fut]
                probes_sent += 1
                try:
                    res, rl = fut.result()
                except Exception:
                    res, rl = {}, False
                if rl:
                    rate_limited = True
                if res and "ct" in res:
                    cn_stats[(ip, "ct")] = res["ct"]

    # Bucket official CF Telecom entries by their CT-probed landing country.
    cf_by_cc: dict[str, list[CandidateNode]] = {cc: [] for cc in HOT_CT_REGIONS}
    for n in fast_ct_cf:
        gp = cn_stats.get((n.ip, "ct"))
        if gp and gp.get("colo"):
            cc = cmap.get(gp["colo"].upper().strip(), "")
        else:
            cc = get_node_country_code(n, cmap)
        if cc in cf_by_cc:
            cf_by_cc[cc].append(n)

    out: list[tuple[str, CandidateNode]] = []
    used_ips: set[str] = set()
    for cc in HOT_CT_REGIONS:
        cf_cands = cf_by_cc[cc]
        # Filter ProxyIPs by CT latency <= max_tcp_ms when verified; keep fallback order on total probe outage.
        px_ok: list[tuple[float, int, CandidateNode]] = []
        px_untested: list[CandidateNode] = []
        for n in proxy_by_cc[cc]:
            gp = cn_stats.get((n.ip, "ct"))
            if gp and gp.get("tcp_ms", 0) > 0:
                if gp["tcp_ms"] <= max_tcp_ms:
                    px_ok.append((gp["tcp_ms"], -(n.clean_score or 0), n))
            else:
                px_untested.append(n)
        px_ok.sort(key=lambda x: (x[0], x[1]))
        px_chosen = [n for _, _, n in px_ok]
        if not px_chosen and (rate_limited or not cn_stats):
            px_chosen = px_untested

        # For SG, use only verified low-latency ProxyIPs (skip congested CF SIN); for other regions prefer CF first then ProxyIP fill.
        ordered = px_chosen if cc == "SG" else (cf_cands + px_chosen)
        count = 0
        for n in ordered:
            if n.ip in used_ips:
                continue
            used_ips.add(n.ip)
            out.append(("ct", n))
            count += 1
            if count >= per_region:
                break
    return out, probes_sent


def format_fast_endpoints(
    items: list[tuple[str, CandidateNode]],
    cn_stats: dict[tuple[str, str], dict] | None = None,
    colo_map: dict[str, str] | None = None,
) -> list[str]:
    """Format fast domestic nodes strictly as `host:port#电信01 | 日本` (no ms, no trailing pipe, accurate country)."""
    label_map = {"ct": "电信", "cu": "联通", "cmcc": "移动", "generic": "优选"}
    counts: dict[str, int] = {}
    lines: list[str] = []
    for isp, node in items:
        counts[isp] = counts.get(isp, 0) + 1
        host = f"[{node.ip}]" if ":" in node.ip else node.ip
        tag = f"{label_map.get(isp, '优选')}{counts[isp]:02d}"
        country_zh = resolve_fast_country_zh(node, isp, cn_stats, colo_map)
        lines.append(f"{host}:{node.port}#{tag} | {country_zh}")
    return lines


def select_asia_usw_443(
    nodes: list[CandidateNode],
    per_region: int = 3,
    colo_map: dict[str, str] | None = None,
    min_clean_score: int = 65,
    max_jitter_ms: float = 50.0,
    max_ttfb_ms: float = 600.0,
) -> list[CandidateNode]:
    """Select clean, low-jitter non-CF port-443 endpoints in HK/TW/JP/KR/SG (PoP-matched) plus non-CF US-West."""
    buckets: dict[str, list[CandidateNode]] = {cc: [] for cc in ASIA_PRIORITY_REGIONS}
    us_west: list[CandidateNode] = []
    for node in nodes:
        if node.port != 443 or node.is_cf:
            continue
        if min_clean_score > 0 and (node.clean_score is None or node.clean_score < min_clean_score):
            continue
        if max_jitter_ms > 0 and node.jitter_ms > max_jitter_ms:
            continue
        if max_ttfb_ms > 0 and node.ttfb_ms > max_ttfb_ms:
            continue
        cc = get_node_country_code(node, colo_map)
        colo = node.colo.upper().strip()
        if cc in ASIA_ALLOWED_COLOS and colo in ASIA_ALLOWED_COLOS[cc]:
            if per_region <= 0 or len(buckets[cc]) < per_region:
                buckets[cc].append(node)
        elif cc == "US" and colo in US_WEST_COLOS:
            if per_region <= 0 or len(us_west) < per_region:
                us_west.append(node)
    out: list[CandidateNode] = []
    for cc in ASIA_PRIORITY_REGIONS:
        out.extend(buckets[cc])
    out.extend(us_west)
    return out


def split_fast_by_isp(items: list[tuple[str, CandidateNode]]) -> dict[str, list[tuple[str, CandidateNode]]]:
    """Build per-ISP fast lists (each ISP plus generic entries) for direct single-carrier consumption."""
    generic = [(isp, n) for isp, n in items if isp == "generic"]
    return {
        code: [(isp, n) for isp, n in items if isp == code] + generic
        for code in ("ct", "cu", "cmcc")
    }


def write_outputs(
    out_dir: Path,
    ranked: list[CandidateNode],
    source_stats: list[dict],
    total_raw: int,
    total_candidates: int,
    total_alive: int,
    top_n: int,
    min_speed_mbps: float,
    mode: str,
    per_region: int = 5,
    colo_map: dict[str, str] | None = None,
    enable_globalping: bool = False,
    gp_max_asia_ms: float = 200.0,
) -> dict[str, list[CandidateNode]]:
    """Write top20.txt, best.txt, cf.txt, proxyip.txt, ipv6.txt, region_top5.txt, regions/*.txt, and report.json."""
    out_dir.mkdir(parents=True, exist_ok=True)
    cmap = colo_map if colo_map is not None else COLO_TO_COUNTRY

    best_nodes = filter_and_select(ranked, min_speed_mbps=min_speed_mbps, top_n=top_n)
    top20_nodes = best_nodes[:20]
    cf_nodes = filter_and_select([n for n in ranked if n.is_cf], min_speed_mbps=min_speed_mbps, top_n=top_n)
    proxy_nodes = filter_and_select([n for n in ranked if not n.is_cf], min_speed_mbps=min_speed_mbps, top_n=top_n)
    ipv6_nodes = filter_and_select([n for n in ranked if ":" in n.ip], min_speed_mbps=min_speed_mbps, top_n=top_n)

    qualified_all = filter_and_select(ranked, min_speed_mbps=min_speed_mbps, top_n=0)
    region_groups = select_per_region(
        qualified_all,
        per_region=per_region,
        colo_map=cmap,
    )
    region_top_nodes = [n for items in region_groups.values() for n in items]
    cn_stats: dict[tuple[str, str], dict] = {}
    gp_summary: dict = {"enabled": False}
    if enable_globalping:
        asia_candidates = select_asia_usw_443(qualified_all, per_region=4, colo_map=cmap, min_clean_score=65, max_jitter_ms=50.0, max_ttfb_ms=600.0)
        fast_candidates = select_fast_cn_443(qualified_all, per_isp=20)
        fast_443_items, asia_443_nodes, cn_stats, gp_summary = refine_with_globalping(
            fast_candidates,
            asia_candidates,
            per_isp_final=10,
            asia_per_region_final=3,
            colo_map=cmap,
            max_asia_tcp_ms=gp_max_asia_ms,
        )
    else:
        asia_443_nodes = select_asia_usw_443(qualified_all, per_region=3, colo_map=cmap, min_clean_score=65, max_jitter_ms=50.0, max_ttfb_ms=600.0)
        fast_443_items = select_fast_cn_443(qualified_all, per_isp=10)
    fast_isp_map = split_fast_by_isp(fast_443_items)

    # Expand fast_ct_443.txt with HK/TW/JP/KR/SG/US (<=5 each) using CF + ip-api-verified ProxyIPs.
    ct_cf_only = [n for isp, n in fast_443_items if isp == "ct"]
    generic_tail = [(isp, n) for isp, n in fast_443_items if isp == "generic"]
    ct_hot_items, ct_hot_probes = build_ct_hot_fast_list(
        ct_cf_only,
        qualified_all,
        cn_stats,
        colo_map=cmap,
        per_region=5,
        measure_fn=None if enable_globalping else (lambda ip, isps: ({}, False)),
    )
    if enable_globalping:
        gp_summary["ct_hot_probes"] = ct_hot_probes
        gp_summary["probes_sent"] = gp_summary.get("probes_sent", 0) + ct_hot_probes
    if ct_hot_items:
        fast_isp_map["ct"] = ct_hot_items + generic_tail

    # Build carrier-free regions_best.txt with 7-day rolling stability + ASN cap (<=2) + 3-ISP Globalping median.
    hist_path = out_dir / "ip_history.json"
    history = load_ip_history(hist_path)
    regions_best_items, rb_probes, rb_stats = build_regions_best(
        qualified_all,
        cn_stats,
        history,
        regions=HOT_CT_REGIONS,
        per_region=5,
        max_per_asn=2,
        measure_fn=None if enable_globalping else (lambda ip, isps: ({}, False)),
    )
    if enable_globalping:
        gp_summary["regions_best_probes"] = rb_probes
        gp_summary["probes_sent"] = gp_summary.get("probes_sent", 0) + rb_probes
    rb_lines = format_regions_best(regions_best_items)
    (out_dir / "regions_best.txt").write_text("\n".join(rb_lines) + ("\n" if rb_lines else ""), encoding="utf-8")
    updated_history = update_ip_history(history, qualified_all, cn_stats)
    hist_path.write_text(json.dumps(updated_history, ensure_ascii=False, separators=(",", ":")) + "\n", encoding="utf-8")

    for filename, items in (
        ("top20.txt", top20_nodes),
        ("best.txt", best_nodes),
        ("cf.txt", cf_nodes),
        ("proxyip.txt", proxy_nodes),
        ("ipv6.txt", ipv6_nodes),
        ("region_top5.txt", region_top_nodes),
        ("asia_443.txt", asia_443_nodes),
    ):
        lines = format_ranked_endpoints(items, cmap)
        (out_dir / filename).write_text("\n".join(lines) + ("\n" if lines else ""), encoding="utf-8")

    fast_lines = format_fast_endpoints(fast_443_items, cn_stats, cmap)
    (out_dir / "fast_443.txt").write_text("\n".join(fast_lines) + ("\n" if fast_lines else ""), encoding="utf-8")
    for isp_code, isp_items in fast_isp_map.items():
        isp_lines = format_fast_endpoints(isp_items, cn_stats, cmap)
        (out_dir / f"fast_{isp_code}_443.txt").write_text("\n".join(isp_lines) + ("\n" if isp_lines else ""), encoding="utf-8")

    regions_dir = out_dir / "regions"
    regions_dir.mkdir(parents=True, exist_ok=True)
    for stale in regions_dir.glob("*.txt"):
        stale.unlink()
    for region, items in region_groups.items():
        safe_name = re.sub(r"[^A-Za-z0-9_-]", "_", region)
        lines = format_ranked_endpoints(items, cmap)
        (regions_dir / f"{safe_name}.txt").write_text("\n".join(lines) + ("\n" if lines else ""), encoding="utf-8")

    report = {
        "updated_utc": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
        "mode": mode,
        "summary": {
            "sources_ok": sum(1 for s in source_stats if s.get("ok")),
            "sources_total": len(source_stats),
            "raw_unique_entries": total_raw,
            "expanded_candidates": total_candidates,
            "stage1_verified": total_alive,
            "stage2_measured": len(ranked),
            "selected_top20": len(top20_nodes),
            "selected_best": len(best_nodes),
            "selected_cf": len(cf_nodes),
            "selected_proxyip": len(proxy_nodes),
            "selected_ipv6": len(ipv6_nodes),
            "selected_region_top5": len(region_top_nodes),
            "selected_asia_443": len(asia_443_nodes),
            "selected_fast_443": len(fast_443_items),
            "selected_fast_ct_443": len(fast_isp_map["ct"]),
            "selected_fast_cu_443": len(fast_isp_map["cu"]),
            "selected_fast_cmcc_443": len(fast_isp_map["cmcc"]),
            "selected_regions_best": len(regions_best_items),
            "regions_best_stats": rb_stats,
            "history_tracked": len(updated_history),
            "globalping": gp_summary,
            "regions": {k: len(v) for k, v in region_groups.items()},
            "regions_zh": {get_country_zh(k): len(v) for k, v in region_groups.items()},
        },
        "sources": source_stats,
        "top_best": [
            {
                "endpoint": f"[{n.ip}]:{n.port}" if ":" in n.ip else f"{n.ip}:{n.port}",
                "type": "cf" if n.is_cf else "proxyip",
                "country": get_node_country_code(n, cmap),
                "country_zh": get_country_zh(get_node_country_code(n, cmap)),
                "colo": n.colo,
                "colo_country": cmap.get(n.colo.upper(), ""),
                "ip_country": n.ip_country,
                "isp": sorted(n.isp_tags),
                "ttfb_ms": round(n.ttfb_ms, 1),
                "jitter_ms": round(n.jitter_ms, 1),
                "clean_score": n.clean_score,
                "speed_mbps": round(n.speed_mbps, 2),
                "score": n.score,
            }
            for n in top20_nodes
        ],
    }
    (out_dir / "report.json").write_text(json.dumps(report, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")
    return {
        "top20": top20_nodes,
        "best": best_nodes,
        "cf": cf_nodes,
        "proxyip": proxy_nodes,
        "ipv6": ipv6_nodes,
        "region_top5": region_top_nodes,
        "asia_443": asia_443_nodes,
        "fast_443": [n for _, n in fast_443_items],
        "regions_best": [n for _, n in regions_best_items],
    }


def main() -> int:
    parser = argparse.ArgumentParser(description="Fetch, strictly verify, speedtest, and rank CF/ProxyIP nodes.")
    parser.add_argument("--sources", type=Path, default=Path("sources.txt"))
    parser.add_argument("--out", type=Path, default=Path("out"))
    parser.add_argument("--mode", choices=("b2", "local"), default="b2")
    parser.add_argument("--top", type=int, default=0, help="Max nodes per output list (0 = all qualified)")
    parser.add_argument("--per-region", type=int, default=5, help="Max nodes per country/region in region_top5.txt")
    parser.add_argument("--min-speed", type=float, default=0.5, help="Minimum MB/s threshold")
    parser.add_argument("--max-speedtest", type=int, default=0, help="Max Stage 1 survivors to download-test (0 = all)")
    parser.add_argument("--probe-workers", type=int, default=64)
    parser.add_argument("--probe-rounds", type=int, default=3, help="Trace verification rounds for jitter")
    parser.add_argument("--dl-workers", type=int, default=5, help="Download concurrency")
    parser.add_argument("--timeout", type=float, default=DEFAULT_TIMEOUT)
    parser.add_argument("--dl-bytes", type=int, default=3_000_000)
    parser.add_argument("--max-dl-sec", type=float, default=2.5)
    parser.add_argument("--max-ips-per-domain", type=int, default=4)
    parser.add_argument("--probe-host", default=DEFAULT_PROBE_HOST)
    parser.add_argument("--no-curl", action="store_true", help="Force Python TLS socket downloader instead of curl")
    parser.add_argument("--no-globalping", action="store_true", help="Skip Globalping mainland China verification")
    parser.add_argument("--gp-max-asia-ms", type=float, default=200.0, help="Max CN median TCP ms for asia_443 nodes")
    args = parser.parse_args()

    specs = load_source_specs(args.sources)
    if not specs:
        raise SystemExit(f"No sources found in {args.sources}")

    t0 = time.perf_counter()
    raw_entries, source_stats = fetch_and_merge_sources(specs)
    cf_networks = load_cf_networks()
    candidates = expand_to_candidates(raw_entries, cf_networks, max_ips_per_domain=args.max_ips_per_domain)
    self_ip = fetch_self_public_ip()
    alive = probe_all_alive(
        candidates,
        probe_host=args.probe_host,
        timeout=args.timeout,
        workers=args.probe_workers,
        rounds=args.probe_rounds,
        self_public_ip=self_ip,
    )
    ranked = run_speedtests(
        alive,
        mode=args.mode,
        max_speedtest=args.max_speedtest,
        dl_workers=args.dl_workers,
        probe_host=args.probe_host,
        dl_bytes=args.dl_bytes,
        max_dl_sec=args.max_dl_sec,
        connect_timeout=args.timeout,
        use_curl=not args.no_curl,
    )
    colo_map = load_cf_colo_map()
    verify_proxy_countries(ranked)
    for node in ranked:
        node.score = score_node(node, mode=args.mode)
    ranked.sort(
        key=lambda n: (
            n.score,
            n.clean_score if n.clean_score is not None else -1,
            -n.ttfb_ms,
            -n.jitter_ms,
        ),
        reverse=True,
    )
    selected = write_outputs(
        out_dir=args.out,
        ranked=ranked,
        source_stats=source_stats,
        total_raw=len(raw_entries),
        total_candidates=len(candidates),
        total_alive=len(alive),
        top_n=args.top,
        min_speed_mbps=args.min_speed,
        mode=args.mode,
        per_region=args.per_region,
        colo_map=colo_map,
        enable_globalping=not args.no_globalping,
        gp_max_asia_ms=args.gp_max_asia_ms,
    )

    elapsed = time.perf_counter() - t0
    print(
        f"Done in {elapsed:.1f}s | raw={len(raw_entries)} candidates={len(candidates)} "
        f"verified={len(alive)} measured={len(ranked)} | "
        f"top20={len(selected['top20'])} best={len(selected['best'])} "
        f"cf={len(selected['cf'])} proxyip={len(selected['proxyip'])} "
        f"region_top5={len(selected['region_top5'])} asia_443={len(selected['asia_443'])} fast_443={len(selected['fast_443'])} ipv6={len(selected['ipv6'])}"
    )
    for line in format_ranked_endpoints(selected["top20"][:10], colo_map):
        print(" ", line)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
