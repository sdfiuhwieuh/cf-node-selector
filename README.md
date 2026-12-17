# cf-node-selector

自动拉取、清洗、去重并对多个 Cloudflare 优选 IP / 优选域名 / 反代 ProxyIP 源执行两阶段真实 TLS 验活与下载测速，按 **B2（实测吞吐 + 亚太机房权重 + 上游三网参考）** 算法筛选低延迟高速节点。

## 输出文件

运行后会在 `out/` 生成 4 个文件（可直接通过 GitHub Raw 地址喂给 `edgetunnel` 的 `ADDAPI` / `PROXYIP`）：

- `out/best.txt`：全量精选 Top 50（CF + 反代混合）
- `out/cf.txt`：纯 Cloudflare 官方 / 优选域名解析节点 Top 50
- `out/proxyip.txt`：非 CF ASN 反代 IP（支持 `8443` / `40867` 等自定义端口，可直接作为 `PROXYIP`）
- `out/report.json`：来源状态与 Top 20 详细实测数据

## 筛选原理

1. **清洗去重**：过滤广告占位行与 `\u200b` 零宽字符，提取来源的三网标识与历史测速参考，按 `host:port` 去重。
2. **国内 DoH 展开**：通过阿里 DoH (`dns.alidns.com`) 配合运营商 EDNS 展开域名，避免海外 Runner DNS 偏差。
3. **Stage 1（高并发验活）**：发起 TCP + TLS (`SNI=speed.cloudflare.com`) 并请求 `/cdn-cgi/trace`，校验 HTTP 200 且提取真实 `colo` 机房。
4. **Stage 2（低并发真测速）**：按比例为 CF 与 ProxyIP 分配压测名额，低并发请求 `/__down` 测算真实吞吐与丢包/卡死剔除。
5. **B2 综合打分**：实测带宽 + 实测延迟奖惩 + 亚太/美西机房权重 + 上游三网参考加分。

## 本地运行与测试

纯 Python 3.11+ 标准库实现，无需安装第三方包：

```bash
python -m unittest discover -s tests -v
python select_nodes.py --mode b2 --top 50
```

如在本地电脑或国内/亚太服务器运行并完全以当前网络延迟与速度为准，可切到 `local` 模式：

```bash
python select_nodes.py --mode local --top 50
```

## 定时自动化

`.github/workflows/select.yml` 默认每 6 小时运行一次并自动提交 `out/`，也支持在 GitHub Actions 页面手动 `Run workflow` 触发。若后续接入本地或亚太自建 Runner，只需把 `runs-on: ubuntu-latest` 改为 `self-hosted` 并将 `--mode` 设为 `local`。
