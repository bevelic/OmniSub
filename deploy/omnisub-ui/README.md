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
| 筛选与改名 | 按原名称包含或排除关键词（不区分大小写），再按地区和编号、指定原文或正则批量改名。默认不改名。 |
| 传输与 TLS | UDP、TCP Fast Open、跳过证书验证和 TLS 1.3 按目标分别开放。实际效果也取决于节点协议。 |
| 文件与路由 | 自定下载文件名；完整配置可选本站默认、全部直连、局域网直连（其余走代理）。YAML 还可只导出节点列表。 |

在「更多参数 → 批量整理节点名称」选择「按地区和编号整理」，`🇩🇪 [DE-01]Vless|Ciallo|x1` 和 `🇩🇪 [DE-03]Vless|Ciallo|x1` 会变为 `🇩🇪 德国 01` 和 `🇩🇪 德国 03`。预设识别开头的 `[地区代码-数字]`（前面可有国旗和空格），保留前导零；未识别的名称保持原样。只想改一段文字可选「查找替换」，不需要转义点号或竖线。

「高级正则」使用 RE2，可载入德国示例或自己写规则。在替换文本中用 `$1` 至 `$9` 引用捕获组；模式中不支持环视和反向引用。预览只发送测试名称与规则。若两个不同的原名会改成同名，转换会提示调整规则。新生成的订阅每次刷新都按同一规则处理；添加 Emoji、追加类型等选项随后生效，可能进一步改变最终名称。旧链接仍可使用。

三个模板都在引擎本地，局域网模板列出 IPv4/IPv6 的回环、链路本地及私有网段。模板不改变订阅转换服务自身的网络出口。服务器拉取订阅使用的 `proxy_bypass` 是另一项部署设置；自定义 DOMAIN/CIDR 默认合计 64 条，可用 `SUBCONVERTER_MAX_PROXY_BYPASS_RULES` 设置为 1–1024，重建引擎容器后生效。

任意脚本、任意远程规则地址和 Provider 参数不通过匿名网关转发。独立部署仍可使用直连表单中后端真正支持的设置。

## 更新现有网关

以下是基于现有 Flask 网关的增量部署。保持服务原有的进程、内部网络和密钥挂载；勿重新生成 `state/link-key`，旧链接需要它来解密。

1. **准备引擎。** 保留当前引擎镜像，并以它为基础构建站点镜像。示例中的 `$ENGINE_IMAGE` 应指向当前服务的固定版本或本地回滚标签。继续挂载原有 `base/public.ini`；两个额外模板随镜像安装。镜像将 `/base/pref.example.toml` 中 Emoji 处理设为可选，默认不添加、不清除。若部署覆盖了该首选项文件，也要在实际使用的文件中设置 `[emojis].enabled = true`、`add_emoji = false`、`remove_old_emoji = false`。
2. **准备网关。** 备份现有的 `app.py`、`www/`、Compose 文件和正在运行的两个镜像。在临时目录对网关副本运行 `patch --dry-run -p1 < PATCH`，再应用缺少的补丁。依次为 [内联 YAML 节点](gateway-inline.patch)、[具体客户端目标](gateway-client-catalog.patch)、[托管选项与模板](gateway-options.patch)、[批量改名与预览](gateway-batch-rename.patch)。若站点已经能按原文改名，只需应用批量改名补丁。将 [rename_rules.py](rename_rules.py) 放在网关的 `app.py` 同一目录；在 Web Dockerfile 中安装 [requirements-rename.txt](requirements-rename.txt) 指定的 Python 包，并将 `rename_rules.py` 与 `app.py` 一起复制到镜像内。继续使用原有的响应节点数和 Hysteria2 认证校验。
3. **预演与切换。** 用新的网关文件和打包好的四个前端文件构建 Web 镜像，把新的 Web 与引擎放到独立 Compose 项目，仅绑定回环地址。运行下面的验收，用之前保存的合成链接核对响应内容；通过后将同一对镜像用于生产，并同步更新部署源文件。如果只升级批量改名，预演及部署沿用原引擎，切换或回滚时仅需重建 Web 容器。

```sh
docker build --build-arg ENGINE_IMAGE="$ENGINE_IMAGE" -t omnisub-engine:hosted-options deploy/omnisub-ui/engine
python3 deploy/omnisub-ui/smoke.py https://sub.example.com/
python3 deploy/omnisub-ui/client-matrix.py https://sub.example.com/
python3 deploy/omnisub-ui/hosted-options.py https://sub.example.com/ --all-templates
python3 deploy/omnisub-ui/batch-rename-check.py https://sub.example.com/
```

验收脚本只使用合成节点，不打印更新地址。覆盖页面资源、全部具体目标、显式开关、节点筛选改名、模板 IPv4/IPv6 分流和旧格式回归；这些检查不代表已在真实客户端建立节点连接。
