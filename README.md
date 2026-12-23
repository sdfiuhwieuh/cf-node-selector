# cf-node-selector

自动拉取、清洗、去重并对一手 JSON API 与多个聚合源中的 Cloudflare IP / 优选域名 / 非 CF 反代 ProxyIP 执行**严格三轮反代验真（含抖动采样）**与**单并发 `curl --http2` 下载测速**，按 **B2（实测吞吐 + 亚太机房权重 + 抖动惩罚 + 上游三网参考）** 算法筛选低延迟高速节点。

## 输出文件

运行后会在 `out/` 生成以下清单（可直接通过 GitHub Raw 地址喂给 `edgetunnel` 的 `ADDAPI` / `PROXYIP` 或 Mihomo/Sing-box）：

- `out/top20.txt`：全量精选 Top 20（极简高频）
- `out/fast_443.txt`：日常国内低延迟池——仅 `:443` 端口，优先聚合 `vps789` / `wetest` / `hostmonit` 等国内三网测速源（不限净分、按国内上游 `ms` 升序、`电信/联通/移动` 标注，无 `MB/s` 与假 `PDX`）
- `out/asia_443.txt`：精简高纯净度池——仅 `:443` 端口、非 CF 反代、`净分 >= 65`（剔除全部 `净0` IDC），覆盖亚太 `HK/TW/JP/KR/SG`（真实 PoP 校验）+ 美西（`SJC/LAX/SEA/SFO/PDX/SAN`），每区前 5
- `out/region_top5.txt`：每个国家/地区按测试排名取前 5（`HK/TW/JP/KR/SG` 置顶，其余按实测分排序）的合并列表
- `out/regions/<国家代码>.txt`：按国家/地区拆分的独立 Top 5 订阅文件（如 `US.txt`、`HK.txt`、`JP.txt`、`SG.txt` 等）
- `out/best.txt`：全量测速合格节点总榜（CF + 反代混合，按综合分降序）
- `out/cf.txt`：纯 Cloudflare 官方 / 优选域名全量合格节点
- `out/proxyip.txt`：非 CF ASN 反代 IP 全量合格节点（支持 `8443` / `40867` 等自定义端口，可直接作为 `PROXYIP`）
- `out/ipv6.txt`：IPv6 优选节点（在支持 IPv6 的 Runner/本机环境自动产出）
- `out/report.json`：来源状态与 Top 20 详细实测数据（含国家代码、平均延迟、抖动与速率）

## 借鉴与核心机制

1. **一手 API + 聚合源直连**：支持 `vps789` / `wetest` / `hostmonit`（含 `post|URL|JSON`）一手 JSON API 与纯文本源，剔除广告占位行与 `\u200b` 零宽字符。
2. **国内 DoH 展开**：通过阿里 DoH (`dns.alidns.com`) 配合运营商 EDNS 展开域名，减少海外 Runner DNS 偏差。
3. **严格反代验真 + 3 轮抖动采集**：Stage 1 校验 `Server: cloudflare`、`CF-RAY`、`visit_scheme=https`、`tls!=off`、`kex!=none`、`uag` 一致性且 `trace.ip != 本机公网 IP`，对存活节点连续采 3 轮计算平均 TTFB 与抖动标准差 `±jitter`。
4. **全量真实带宽测速**：Stage 2 默认 `max-speedtest=0`（对 Stage 1 全部验真存活节点跑测速）、`dl-workers=5`，优先调用 `curl --http2 --resolve --noproxy *`（自动降级回 Python TLS socket），并将所有达标节点全量输出。
5. **真实地区与纯净度校验**：动态加载 Cloudflare 官方 310 个 PoP 机房表（`speed.cloudflare.com/locations`）+ 内置遗留码回退，并通过 `ip-api.com/batch` 校验非 CF 反代 IP 真实国家与 **IP 纯净度（`clean_score`，按 `hosting/proxy/mobile/org` 计算 `0–100`）**；排序改以纯净度 + 延迟/抖动为主，不再以下载速度主导或展示 `MB/s`，文本输出统一为 `ip:port#中文地区01 | 机房 | 净XX`（`out/asia_443.txt` 已剔除官方 CF Anycast `PDX` 误标节点）。

## 本地运行与测试

纯 Python 3.11+ 标准库实现（零第三方 Python 依赖）：

```bash
python -m unittest discover -s tests -v
python select_nodes.py --mode b2
```

在本地电脑或亚太/国内探针机上按本机真实延迟与带宽排序时，可切到 `local` 模式：

```bash
python select_nodes.py --mode local
```

## 定时自动化

`.github/workflows/select.yml` 默认每 45 分钟运行一次（4 条 cron 组成 3 小时循环）并自动提交 `out/`，也支持在 GitHub Actions 页面手动 `Run workflow` 触发。若后续接入本地或亚太自建 Runner，只需把 `runs-on: ubuntu-latest` 改为 `self-hosted` 并将 `--mode` 设为 `local`。
