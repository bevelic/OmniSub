# OmniSubUI 和公网网关

OmniSub 通过 `OmniSubUI` Git 子模块固定前端提交。前端托管版本使用现有网关的 `POST /api/links`、`GET /s/<token>`。网关继续通过内部网络向 `engine:25500` 转换订阅。托管和直连共用原版表单。托管首页通过 `GET /healthz?capabilities=1` 获取目标和参数；诊断使用 `POST /api/links` 的 `action: "diagnose"`，只返回校验状态、目标和节点数。普通静态前端构建和直连后端配置见 [OmniSubUI README](../../OmniSubUI/README.md)。

## 构建

使用 `OmniSubUI/.node-version` 指定的 Node.js 版本。在 OmniSub 根目录执行：

```sh
git submodule update --init OmniSubUI
scripts/package-web-ui.sh /tmp/omnisub-ui-www
```

制品目录是网关的平铺 `www/` 布局：`index.html`、`app.js`、`style.css`、`favicon.svg`。路由保持为 `/`、`/assets/app.js`、`/assets/style.css`、`/favicon.svg`。CSS 和 JavaScript 的 URL 带有前端提交标识，因此可以保留反代原来的精确路径白名单。网关的其他图标可以继续保留。

## 托管站点能做什么

打开「更多参数」，页面依据本站网关返回的能力和所选客户端展示选项。节点列表不使用规则模板；切换客户端时不会把不适用的参数带入下一次转换。

| 功能 | 用法 |
| --- | --- |
| 节点名称 | 添加或移除 Emoji、排序、追加节点类型；不设置时保留原有默认行为。 |
| 筛选与改名 | 按原名称包含或排除关键词（不区分大小写）；再用一条字面替换，如 `Hong Kong@香港`。点号按原文匹配。 |
| 传输与 TLS | UDP、TCP Fast Open、跳过证书验证和 TLS 1.3 按目标分别开放。实际效果也取决于节点协议。 |
| 文件与路由 | 自定下载文件名；完整配置可选本站默认、全部直连、局域网直连（其余走代理）。YAML 还可只导出节点列表。 |

三个模板都在引擎本地，局域网模板列出 IPv4/IPv6 的回环、链路本地及私有网段。模板不改变订阅转换服务自身的网络出口。服务器拉取订阅使用的 `proxy_bypass` 是另一项部署设置；自定义 DOMAIN/CIDR 默认合计 64 条，可用 `SUBCONVERTER_MAX_PROXY_BYPASS_RULES` 设置为 1–1024，重建引擎容器后生效。

任意脚本、任意远程规则地址和 Provider 参数不通过匿名网关转发。独立部署仍可使用直连表单中后端真正支持的设置。

## 更新现有网关

以下是基于现有 Flask 网关的增量部署。保持服务原有的进程、内部网络和密钥挂载；勿重新生成 `state/link-key`，旧链接需要它来解密。

1. **准备引擎。** 保留当前引擎镜像，并以它为基础构建站点镜像。示例中的 `$ENGINE_IMAGE` 应指向当前服务的固定版本或本地回滚标签。继续挂载原有 `base/public.ini`；两个额外模板随镜像安装。镜像将 `/base/pref.example.toml` 中 Emoji 处理设为可选，默认不添加、不清除。若部署覆盖了该首选项文件，也要在实际使用的文件中设置 `[emojis].enabled = true`、`add_emoji = false`、`remove_old_emoji = false`。
2. **准备网关。** 备份现有的 `app.py`、`www/`、Compose 文件和正在运行的两个镜像。在临时目录对网关副本运行 `patch --dry-run -p1 < PATCH`，再应用缺少的补丁。依次为 [内联 YAML 节点](gateway-inline.patch)、[具体客户端目标](gateway-client-catalog.patch)、[托管选项与模板](gateway-options.patch)。若站点已能选择 26 个目标、只开放三个参数，只需最后一个补丁。继续使用原有的响应节点数和 Hysteria2 认证校验。
3. **预演与切换。** 用新的 `app.py` 和打包好的四个前端文件构建 Web 镜像，把新的 Web 与引擎放到独立 Compose 项目，仅绑定回环地址。运行下面的验收，用之前保存的合成链接核对响应内容；通过后将同一对镜像用于生产，并同步更新部署源文件。出现问题时恢复原文件与两个镜像，一起重建两个服务。

```sh
docker build --build-arg ENGINE_IMAGE="$ENGINE_IMAGE" -t omnisub-engine:hosted-options deploy/omnisub-ui/engine
python3 deploy/omnisub-ui/smoke.py https://sub.example.com/
python3 deploy/omnisub-ui/client-matrix.py https://sub.example.com/
python3 deploy/omnisub-ui/hosted-options.py https://sub.example.com/ --all-templates
```

验收脚本只使用合成节点，不打印更新地址。覆盖页面资源、全部具体目标、显式开关、节点筛选改名、模板 IPv4/IPv6 分流和旧格式回归；这些检查不代表已在真实客户端建立节点连接。
