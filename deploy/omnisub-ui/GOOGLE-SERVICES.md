# Google 服务离线规则快照

`google_services.routing_rules(policy)` 返回可嵌入 JSON/YAML 的标准 classical 规则字符串列表。调用方负责选择策略名与规则插入位置；模块本身不接入任何模板，也不修改默认路由。

```python
from google_services import routing_rules
rules = routing_rules('Google')
domains_only = routing_rules('Google', include_ips=False)
```

运行时只读取同目录已编译的 `google_services_snapshot.json`，不联网、不查询 DNS、不使用 ASN、不读用户配置，也没有后台更新线程。返回值互相独立。策略名禁止逗号和控制字符；使用 JSON/YAML 库序列化整个列表，不要自行拼接 YAML 标量。

## 来源与覆盖

2026-12-02 快照：829 个 domain suffix、19 个 exact domain、297 个 IPv4 CIDR、98 个 IPv6 CIDR，共 1243 条。数据 JSON 约 30 KB；`routing_rules('Google')` 的紧凑规则列表 JSON 约 50 KB。策略名更长时体积会增加。它不会增加模板数量；集成方仍须核查生成配置的总规则数与字节上限。

域名来自 [v2fly/domain-list-community](https://github.com/v2fly/domain-list-community)，固定提交 `f3813aaebe12433cbbe0489cdc0fdec72e677aa7`，MIT 授权全文保留于 `google_services_DLC_LICENSE.txt`。根列表 `google`、`google-gemini`、`google-play`、`youtube` 递归展开了 20 个源文件。普通域名编译为 `DOMAIN-SUFFIX`，`full:` 编译为 `DOMAIN`；`@cn`、`@ads` 等属性不作为排除条件，因此 Google 中国、广告、统计等综合子项也包含在内。相同与子级 suffix 合并，已被 suffix 覆盖的 exact 删除。

固定源中的两条地区下载正则已被各自完整的 `googlevideo.com`、`xn--ngstr-lra8j.com` suffix 覆盖，因此无需生成正则规则。编译器遇到新的未知正则、未知条目类型、带属性过滤的 include 或循环引用会失败，要求维护者检查，不能静默丢项。

生成时独立核对 [MetaCubeX/meta-rules-dat](https://github.com/MetaCubeX/meta-rules-dat) 固定提交 `d937cf3145c4e086d941df59fe718ae4b583e2a8` 的 `geo/geosite/{google,google-cn,google-gemini,google-play,youtube}.list`，所有条目均被本快照 exact/suffix 覆盖。MetaCubeX 数据没有复制进分发文件，仅保留对比文件 SHA-256 和结论。此结论针对上述固定版本，不表示未来版本永久覆盖。

Pay 的 `pay.google.com`、支付中心以及登录域名由 Google 综合 suffix 覆盖；Antigravity 的入口与多个 API 由 Google/Gemini 综合条目覆盖。综合集也含用户托管的 Google 域名，匹配归属不等于判断应用身份。此模块将所有条目交给同一个策略；如果需要 YouTube、AI 等不同出口，应在此模块规则之前放业务专集。对于“所有 Google 走指定出口”的策略，不应再在它之前插入 Google 中国直连集。

## IP 差集与限制

地址来源是 Google 官方 [goog.json](https://www.gstatic.com/ipranges/goog.json) 与 [cloud.json](https://www.gstatic.com/ipranges/cloud.json)。当前两份 `creationTime` 为 `2026-12-02T00:14:18.922493`。原始公开输入保存在 `google_services_sources/`，SHA-256、syncToken、来源 URL 记录在快照 metadata，便于离线审计。

按 [Google 官方说明](https://docs.cloud.google.com/vpc/docs/configure-private-google-access#ip-addr-defaults)，对 IPv4/IPv6 分别计算 `goog - cloud`。`cloud.json` 是可分配给 GCP 客户的范围，不能全部当作 Google 自营服务。编译器扣除所有重叠客户区间、合并剩余网段；没有整个 GCP ASN 或云地址兜底。Google Public DNS 的 8.8.8.8、8.8.4.4、2001:4860:4860::8888、2001:4860:4860::8844 在当前差集中。

IP 规则全部带 `no-resolve`，避免为了匹配 IP 规则而触发 DNS 解析。它们仅作域名之后的共享服务 IP 兜底，不能区分 Play、Pay、Gemini、YouTube 等具体产品，也不能保证 Google CDN、第三方承载节点与后续新增范围全部覆盖。Google 官方 IP 公开事实数据单独标注来源，不宣称其适用 DLC 的 MIT 授权。

## 维护与离线重建

只有维护者显式运行同步工具才会联网。默认没有网络许可；固定版本更新应单独审查后提交新的快照、许可证和 metadata，不在应用启动或用户请求过程中刷新。

使用本地固定提交的 DLC 源码和已归档的公开 IP 输入，可完全离线重建：

```sh
python3 deploy/omnisub-ui/sync_google_services.py \
  --source-dir /path/to/domain-list-community \
  --revision f3813aaebe12433cbbe0489cdc0fdec72e677aa7 \
  --goog-json deploy/omnisub-ui/google_services_sources/goog.json \
  --cloud-json deploy/omnisub-ui/google_services_sources/cloud.json \
  --generated-date 2026-12-02 \
  --output-dir /tmp/google-rules-review
```

`--source-dir` 指向含 `data/` 与 `LICENSE` 的公开源码，不指向私有模板或客户端目录。维护者负责核对它确实对应 `--revision`；编译器另记录每个实际读取源文件的 SHA-256。离线不执行 MetaCubeX 远程对比，因此重建结果 metadata 的 comparison 为空；域名/IP规则数据仍可逐项核对。

需要更新公开数据时，显式执行：

```sh
python3 deploy/omnisub-ui/sync_google_services.py \
  --download --archive-ip-inputs \
  --revision <reviewed-full-DLC-commit-sha> \
  --verify-metacubex <reviewed-full-MetaCubeX-commit-sha> \
  --output-dir /tmp/google-rules-review
```

先比较规则变化、IP 差集、来源 hash 与授权，再将产物更新到仓库。可选由维护环境按月安排该工具生成待审查产物；本模块不创建计划任务、不自动应用更新、不在后台访问网络。本地域名补充可在调用方显式加入标准 DOMAIN/DOMAIN-SUFFIX 规则，不读机器 DNS 缓存或用户浏览记录。

验收：

```sh
python3 -B -m unittest discover -s deploy/omnisub-ui -p test_google_services.py
```
