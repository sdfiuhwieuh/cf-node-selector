#!/usr/bin/env python3
"""Fetch, clean, expand, probe, speedtest, and rank Cloudflare & reverse-proxy nodes."""

from __future__ import annotations

import argparse
from concurrent.futures import ThreadPoolExecutor, as_completed
from dataclasses import dataclass, field
from datetime import datetime, timezone
import ipaddress
import json
from pathlib import Path
import re
import socket
import ssl
import time
import urllib.parse
import urllib.request

DEFAULT_PROBE_HOST = "speed.cloudflare.com"
DEFAULT_TIMEOUT = 3.5
ZERO_WIDTH_RE = re.compile(r"[\u200b\u200c\u200d\ufeff]")
BANNER_RE = re.compile(r"(BestCF\.pages\.dev|分享免费优选网|优选网BestCF)", re.IGNORECASE)
DOMAIN_RE = re.compile(r"^(?=.{1,253}$)(?:[a-zA-Z0-9](?:[a-zA-Z0-9-]{0,61}[a-zA-Z0-9])?\.)+[a-zA-Z]{2,63}$")
MS_RE = re.compile(r"(\d+(?:\.\d+)?)\s*ms\b", re.IGNORECASE)
MBPS_RE = re.compile(r"(\d+(?:\.\d+)?)\s*(?:mb/s|mbps)\b", re.IGNORECASE)
COLO_RE = re.compile(r"^colo=([A-Z0-9]{3,6})$", re.MULTILINE)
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
    "104.28.0.0/14",  # Cloudflare WARP / Zero Trust block seen in public CF lists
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

APAC_TIER1_COLOS = frozenset({"HKG", "MFM", "TPE", "KHH", "NRT", "KIX", "ICN", "SIN"})
US_WEST_COLOS = frozenset({"SJC", "LAX", "SEA", "PAO"})
APAC_OTHER_COLOS = frozenset({"SYD", "MEL", "KUL", "BKK", "MNL", "CGK", "DEL", "BOM"})

ISP_ECS = {
    "ct": "113.108.0.0/16",
    "cu": "221.13.0.0/16",
    "cmcc": "221.179.0.0/16",
}
ISP_LABELS = {"ct": "电信", "cu": "联通", "cmcc": "移动"}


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
    colo: str = ""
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


def parse_line(line: str) -> RawEntry | None:
    """Parse and sanitize a single `host:port#remark` line; return None if ad/invalid."""
    cleaned = clean_text(line)
    if not cleaned or cleaned.startswith(("<", "//", ";", "#")):
        return None

    addr_part, _, remark = cleaned.partition("#")
    remark = clean_text(remark)
    if BANNER_RE.search(remark):
        return None

    parsed = parse_host_port(addr_part)
    if not parsed:
        return None
    host, port, is_ip = parsed

    ms_match = MS_RE.search(remark)
    mb_match = MBPS_RE.search(remark)
    hint_match = HINT_REGION_RE.search(remark)

    return RawEntry(
        host=host,
        port=port,
        is_ip=is_ip,
        remark=remark,
        isp_tags=extract_isp_tags(remark, "" if is_ip else host),
        upstream_ms=float(ms_match.group(1)) if ms_match else None,
        upstream_mbps=float(mb_match.group(1)) if mb_match else None,
        region_hint=hint_match.group(1).upper() if hint_match else "",
    )


def load_source_urls(path: Path) -> list[str]:
    """Read upstream URL list from a text file, ignoring comments and blank lines."""
    urls: list[str] = []
    for raw in path.read_text(encoding="utf-8").splitlines():
        line = clean_text(raw)
        if not line or line.startswith("#"):
            continue
        urls.append(line.split("#", 1)[0].strip())
    return urls


def fetch_url_text(url: str, timeout: float = 15.0) -> str:
    """Fetch UTF-8 text from an HTTP/HTTPS URL."""
    req = urllib.request.Request(url, headers={"User-Agent": "Mozilla/5.0 (compatible; cf-node-selector/1.0)"})
    ctx = ssl.create_default_context()
    with urllib.request.urlopen(req, timeout=timeout, context=ctx) as resp:
        if resp.status < 200 or resp.status >= 300:
            raise RuntimeError(f"HTTP {resp.status}")
        return resp.read().decode("utf-8", errors="replace")


def fetch_and_merge_sources(urls: list[str], timeout: float = 15.0) -> tuple[list[RawEntry], list[dict]]:
    """Fetch all upstream URLs concurrently, parse entries, and deduplicate by host:port."""
    merged: dict[tuple[str, int], RawEntry] = {}
    source_stats: list[dict] = []

    pool = ThreadPoolExecutor(max_workers=min(10, max(1, len(urls))))
    try:
        future_map = {pool.submit(fetch_url_text, u, timeout): u for u in urls}
        for fut in as_completed(future_map):
            url = future_map[fut]
            try:
                text = fut.result()
                count = 0
                for raw_line in text.splitlines():
                    entry = parse_line(raw_line)
                    if not entry:
                        continue
                    count += 1
                    merge_entry(merged, entry)
                source_stats.append({"url": url, "ok": True, "parsed": count})
            except Exception as exc:
                source_stats.append({"url": url, "ok": False, "error": str(exc)})
    finally:
        pool.shutdown(wait=False, cancel_futures=True)

    return list(merged.values()), source_stats


def merge_entry(bucket: dict[tuple[str, int], RawEntry], entry: RawEntry) -> None:
    """Merge an entry into a host:port keyed dict while retaining best upstream metrics."""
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


def load_cf_networks() -> list[ipaddress.IPv4Network | ipaddress.IPv6Network]:
    """Load official Cloudflare IPv4/IPv6 CIDR blocks with built-in fallback."""
    cidrs: set[str] = set(FALLBACK_CF_CIDRS)
    for url in ("https://www.cloudflare.com/ips-v4", "https://www.cloudflare.com/ips-v6"):
        try:
            for line in fetch_url_text(url, timeout=6.0).splitlines():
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
        data = json.loads(fetch_url_text(url, timeout=timeout))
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
            ecs = ""
            if len(entry.isp_tags) == 1:
                ecs = ISP_ECS.get(next(iter(entry.isp_tags)), "")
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

    candidates: list[CandidateNode] = []
    for (ip_str, port), raw in merged_raw.items():
        candidates.append(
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
        )
    return candidates


def make_unverified_tls_context() -> ssl.SSLContext:
    """Create a TLS client context allowing IP connect with custom SNI."""
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
    ctx.check_hostname = False
    ctx.verify_mode = ssl.CERT_NONE
    return ctx


def probe_trace(node: CandidateNode, probe_host: str = DEFAULT_PROBE_HOST, timeout: float = DEFAULT_TIMEOUT) -> CandidateNode | None:
    """Verify TCP + TLS + /cdn-cgi/trace HTTP 200 and extract CF colo code."""
    tls_ctx = make_unverified_tls_context()
    ssock: ssl.SSLSocket | None = None
    sock: socket.socket | None = None
    try:
        t0 = time.perf_counter()
        sock = socket.create_connection((node.ip, node.port), timeout=timeout)
        tcp_ms = (time.perf_counter() - t0) * 1000.0
        sock.settimeout(timeout)

        ssock = tls_ctx.wrap_socket(sock, server_hostname=probe_host)
        tls_ms = (time.perf_counter() - t0) * 1000.0

        req = (
            f"GET /cdn-cgi/trace HTTP/1.1\r\n"
            f"Host: {probe_host}\r\n"
            f"User-Agent: curl/8.5.0\r\n"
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
        resp = b"".join(chunks).decode("utf-8", errors="replace")

        first_line = resp.splitlines()[0] if resp else ""
        if " 200 " not in first_line:
            return None
        colo_match = COLO_RE.search(resp)
        if not colo_match:
            return None

        node.tcp_ms = tcp_ms
        node.tls_ms = tls_ms
        node.ttfb_ms = ttfb_ms
        node.colo = colo_match.group(1).upper()
        return node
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


def probe_all_alive(candidates: list[CandidateNode], probe_host: str, timeout: float, workers: int) -> list[CandidateNode]:
    """Run Stage 1 liveness & colo probing concurrently with hard shutdown cleanup."""
    alive: list[CandidateNode] = []
    pool = ThreadPoolExecutor(max_workers=max(1, workers))
    try:
        futures = [pool.submit(probe_trace, c, probe_host, timeout) for c in candidates]
        overall_deadline = max(20.0, len(candidates) * timeout / max(1, workers) + 15.0)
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


def measure_download(
    node: CandidateNode,
    probe_host: str = DEFAULT_PROBE_HOST,
    dl_bytes: int = 4_000_000,
    max_dl_sec: float = 3.0,
    connect_timeout: float = DEFAULT_TIMEOUT,
) -> bool:
    """Measure real HTTPS download throughput via /__down within a bounded time window."""
    tls_ctx = make_unverified_tls_context()
    ssock: ssl.SSLSocket | None = None
    sock: socket.socket | None = None
    try:
        sock = socket.create_connection((node.ip, node.port), timeout=connect_timeout)
        sock.settimeout(connect_timeout)
        ssock = tls_ctx.wrap_socket(sock, server_hostname=probe_host)
        ssock.settimeout(min(2.5, max_dl_sec))

        req = (
            f"GET /__down?bytes={dl_bytes} HTTP/1.1\r\n"
            f"Host: {probe_host}\r\n"
            f"User-Agent: curl/8.5.0\r\n"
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
        # Disqualify truncated stubs (<64KB) unless the connection stayed open near full window.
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


def score_node(node: CandidateNode, mode: str = "b2") -> float:
    """Compute composite ranking score (`b2` = APAC/upstream weighted; `local` = latency+speed)."""
    if mode == "local":
        latency_part = max(0.0, 400.0 - node.ttfb_ms) * 1.2 - max(0.0, node.ttfb_ms - 400.0) * 0.4
        speed_part = min(node.speed_mbps, 100.0) * 4.0
        return round(latency_part + speed_part, 2)

    speed_part = min(node.speed_mbps, 80.0) * 4.0
    geo_part = colo_bonus(node.colo)
    latency_part = max(0.0, 400.0 - node.ttfb_ms) * 0.25 - max(0.0, node.ttfb_ms - 400.0) * 0.15

    upstream_part = 0.0
    if node.upstream_ms is not None:
        upstream_part += max(0.0, 150.0 - node.upstream_ms) * 0.4
    if node.upstream_mbps is not None:
        upstream_part += min(node.upstream_mbps, 40.0) * 0.4
    if node.isp_tags:
        upstream_part += 20.0

    return round(speed_part + geo_part + latency_part + upstream_part, 2)


def pre_rank_for_speedtest(alive: list[CandidateNode], mode: str = "b2") -> list[CandidateNode]:
    """Order Stage 1 survivors before running bounded-concurrency Stage 2 downloads."""
    def key_fn(n: CandidateNode) -> float:
        base = colo_bonus(n.colo) + max(0.0, 400.0 - n.ttfb_ms) * (0.8 if mode == "local" else 0.2)
        if n.upstream_mbps is not None:
            base += min(n.upstream_mbps, 80.0)
        if n.upstream_ms is not None:
            base += max(0.0, 150.0 - n.upstream_ms) * 0.5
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
) -> list[CandidateNode]:
    """Run low-concurrency download speedtests on pre-ranked alive candidates."""
    ordered = pre_rank_for_speedtest(alive, mode=mode)
    if max_speedtest <= 0 or len(ordered) <= max_speedtest:
        targets = ordered
    else:
        proxy_cap = min(max(40, max_speedtest // 3), sum(1 for n in ordered if not n.is_cf))
        proxy_targets = [n for n in ordered if not n.is_cf][:proxy_cap]
        cf_targets = [n for n in ordered if n.is_cf][: max_speedtest - len(proxy_targets)]
        targets = cf_targets + proxy_targets
    passed: list[CandidateNode] = []

    pool = ThreadPoolExecutor(max_workers=max(1, dl_workers))
    try:
        futures = {
            pool.submit(measure_download, n, probe_host, dl_bytes, max_dl_sec, connect_timeout): n
            for n in targets
        }
        overall_deadline = max(30.0, len(targets) * (max_dl_sec + connect_timeout) / max(1, dl_workers) + 20.0)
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


def format_endpoint(node: CandidateNode) -> str:
    """Format a scored node as `host:port#remark` compatible with edgetunnel ADDAPI."""
    host = f"[{node.ip}]" if ":" in node.ip else node.ip
    parts = [node.colo or "CF"]
    if node.isp_tags:
        isp_str = "/".join(ISP_LABELS[k] for k in ("ct", "cu", "cmcc") if k in node.isp_tags)
        if isp_str:
            parts.append(isp_str)
    if not node.is_cf:
        parts.append("反代")
    parts.append(f"{round(node.ttfb_ms)}ms")
    parts.append(f"{node.speed_mbps:.2f}MB/s")
    return f"{host}:{node.port}#{' | '.join(parts)}"


def filter_and_select(nodes: list[CandidateNode], min_speed_mbps: float, top_n: int) -> list[CandidateNode]:
    """Keep nodes meeting min_speed_mbps (falling back if too few) up to top_n."""
    qualified = [n for n in nodes if n.speed_mbps >= min_speed_mbps]
    pool = qualified if len(qualified) >= min(10, len(nodes)) else nodes
    return pool[:top_n] if top_n > 0 else pool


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
) -> dict[str, list[CandidateNode]]:
    """Write best.txt, cf.txt, proxyip.txt, and report.json into out_dir."""
    out_dir.mkdir(parents=True, exist_ok=True)

    best_nodes = filter_and_select(ranked, min_speed_mbps=min_speed_mbps, top_n=top_n)
    cf_nodes = filter_and_select([n for n in ranked if n.is_cf], min_speed_mbps=min_speed_mbps, top_n=top_n)
    proxy_nodes = filter_and_select([n for n in ranked if not n.is_cf], min_speed_mbps=min_speed_mbps, top_n=top_n)

    (out_dir / "best.txt").write_text("\n".join(format_endpoint(n) for n in best_nodes) + ("\n" if best_nodes else ""), encoding="utf-8")
    (out_dir / "cf.txt").write_text("\n".join(format_endpoint(n) for n in cf_nodes) + ("\n" if cf_nodes else ""), encoding="utf-8")
    (out_dir / "proxyip.txt").write_text("\n".join(format_endpoint(n) for n in proxy_nodes) + ("\n" if proxy_nodes else ""), encoding="utf-8")

    report = {
        "updated_utc": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
        "mode": mode,
        "summary": {
            "sources_ok": sum(1 for s in source_stats if s.get("ok")),
            "sources_total": len(source_stats),
            "raw_unique_entries": total_raw,
            "expanded_candidates": total_candidates,
            "stage1_alive": total_alive,
            "stage2_measured": len(ranked),
            "selected_best": len(best_nodes),
            "selected_cf": len(cf_nodes),
            "selected_proxyip": len(proxy_nodes),
        },
        "sources": source_stats,
        "top_best": [
            {
                "endpoint": f"{n.ip}:{n.port}",
                "type": "cf" if n.is_cf else "proxyip",
                "colo": n.colo,
                "isp": sorted(n.isp_tags),
                "ttfb_ms": round(n.ttfb_ms, 1),
                "speed_mbps": round(n.speed_mbps, 2),
                "score": n.score,
            }
            for n in best_nodes[:20]
        ],
    }
    (out_dir / "report.json").write_text(json.dumps(report, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")
    return {"best": best_nodes, "cf": cf_nodes, "proxyip": proxy_nodes}


def main() -> int:
    parser = argparse.ArgumentParser(description="Fetch, probe, speedtest, and rank CF/ProxyIP nodes.")
    parser.add_argument("--sources", type=Path, default=Path("sources.txt"))
    parser.add_argument("--out", type=Path, default=Path("out"))
    parser.add_argument("--mode", choices=("b2", "local"), default="b2")
    parser.add_argument("--top", type=int, default=50)
    parser.add_argument("--min-speed", type=float, default=0.5, help="Minimum MB/s threshold")
    parser.add_argument("--max-speedtest", type=int, default=140, help="Max Stage 1 survivors to download-test (0 = all)")
    parser.add_argument("--probe-workers", type=int, default=48)
    parser.add_argument("--dl-workers", type=int, default=4)
    parser.add_argument("--timeout", type=float, default=DEFAULT_TIMEOUT)
    parser.add_argument("--dl-bytes", type=int, default=4_000_000)
    parser.add_argument("--max-dl-sec", type=float, default=3.0)
    parser.add_argument("--max-ips-per-domain", type=int, default=4)
    parser.add_argument("--probe-host", default=DEFAULT_PROBE_HOST)
    args = parser.parse_args()

    urls = load_source_urls(args.sources)
    if not urls:
        raise SystemExit(f"No URLs found in {args.sources}")

    t0 = time.perf_counter()
    raw_entries, source_stats = fetch_and_merge_sources(urls)
    cf_networks = load_cf_networks()
    candidates = expand_to_candidates(raw_entries, cf_networks, max_ips_per_domain=args.max_ips_per_domain)
    alive = probe_all_alive(candidates, probe_host=args.probe_host, timeout=args.timeout, workers=args.probe_workers)
    ranked = run_speedtests(
        alive,
        mode=args.mode,
        max_speedtest=args.max_speedtest,
        dl_workers=args.dl_workers,
        probe_host=args.probe_host,
        dl_bytes=args.dl_bytes,
        max_dl_sec=args.max_dl_sec,
        connect_timeout=args.timeout,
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
    )

    elapsed = time.perf_counter() - t0
    print(
        f"Done in {elapsed:.1f}s | raw={len(raw_entries)} candidates={len(candidates)} "
        f"alive={len(alive)} measured={len(ranked)} | "
        f"best={len(selected['best'])} cf={len(selected['cf'])} proxyip={len(selected['proxyip'])}"
    )
    for node in selected["best"][:10]:
        print(" ", format_endpoint(node))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
