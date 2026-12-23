# cf-node-selector

极简聚合脚本：从 `sources.txt` 中的 3 个源拉取节点，过滤广告行与零宽字符，按 `(host, port)` 去重（保留全端口），按上游地区改名为中文并每组保留前 5 条，输出到 `out/regions_best.txt`。

## 数据源 (`sources.txt`)

- `https://bestcf.pages.dev/tiancheng/all.txt`
- `https://bestcf.pages.dev/vps789/top10.txt`
- `https://bestcf.pages.dev/xinyitang3/ipv4.txt`

## 本地运行

```bash
python -m unittest discover -s tests -v
python select_nodes.py
```

## 自动化

`.github/workflows/select.yml` 每小时第 17 分钟（`17 * * * *`）自动更新 `out/regions_best.txt`，并支持手动 `workflow_dispatch` 触发。
