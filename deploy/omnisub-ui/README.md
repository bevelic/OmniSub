# OmniSubUI 和公网网关

OmniSub 通过 `OmniSubUI` Git 子模块固定前端提交。前端托管版本使用现有网关的 `POST /api/links`、`GET /s/<token>`。网关继续通过内部网络向 `engine:25500` 转换订阅。托管和直连共用原版表单。托管首页通过 `GET /healthz?capabilities=1` 获取目标和参数；诊断使用 `POST /api/links` 的 `action: "diagnose"`，按实际导出返回目标、模板、输出方式、可用节点数、可核对的协议分布及跳过原因。订阅链接在浏览器中直接显示原文；同一链接追加 `?download=1` 保存文件。两种方式交付相同格式。普通静态前端构建和直连后端配置见 [OmniSubUI README](../../OmniSubUI/README.md)。

## 构建

使用 `OmniSubUI/.node-version` 指定的 Node.js 版本。在 OmniSub 根目录执行：

```sh
git submodule update --init OmniSubUI
scripts/package-web-ui.sh /tmp/omnisub-ui-www
```

制品目录是网关的平铺 `www/` 布局：`index.html`、`app.js`、`style.css`、`favicon.svg`。路由保持为 `/`、`/assets/app.js`、`/assets/style.css`、`/favicon.svg`。CSS 和 JavaScript 的 URL 带有前端提交标识，因此可以保留反代原来的精确路径白名单。网关的其他图标可以继续保留。

## 托管站点能做什么

订阅地址每行一个，最多合并 4 个。可直接粘贴以 `http://` 开头的旧地址（默认端口或显式 `:80`）；网关保留路径和查询参数，直接通过同一站点的 HTTPS 443 端口读取。来源须支持有效的 HTTPS，重定向也须保持 HTTPS；网关不会以明文发送订阅令牌。订阅内容内不接受嵌套订阅地址。

如果 m-ui 订阅站和转换站共用一个被 `DENY_IPS` 拦截的公网 IP，可在 Web 服务设置 `OMNISUB_MUI_FEED_ORIGIN=feed.example.org=93.184.216.34`（换成订阅域名和公网 IP；不填订阅令牌）。网关仅接受该域名的 `https://域名/sub/<令牌>?format=clash`，令牌为 16–128 位英文字母、数字、下划线或连字符。所有 DNS 结果必须与配置的 IP 一致，证书须匹配域名；此入口不接受跳转。未配置时保持原行为，始终不开放内网和回环地址。

Hysteria2 节点如果只在 YAML 的 `ports` 中给出跳跃端口，网关用第一段的起始端口补全 `port`，保留完整的跳跃范围。若目标格式丢失跳跃端口，转换会返回错误。

打开「更多参数」，页面依据本站网关返回的能力和所选客户端展示选项。节点列表不使用规则模板；切换客户端时不会把不适用的参数带入下一次转换。

| 功能 | 用法 |
| --- | --- |
| 节点名称 | 添加或移除 Emoji、排序、追加节点类型；不设置时保留原有默认行为。 |
| 筛选与改名 | 按原名称包含或排除关键词（不区分大小写），再按地区和编号、指定原文或正则批量改名。默认不改名。 |
| 传输与 TLS | UDP、TCP Fast Open、跳过证书验证和 TLS 1.3 按目标分别开放。实际效果也取决于节点协议。 |
| 文件与路由 | 自定下载文件名；完整配置可选本站默认、全部直连、局域网直连（其余走代理）。YAML 默认输出完整配置，也可显式选择仅节点。名称任意位置含 `🔒` 的节点保留完整原名，仍可按原名筛选。 |

检查与生成沿用同一套节点筛选。Stash 遇到单节点明确要求关闭 UDP 的 VLESS，或指定 TLS 客户端指纹的 VMess，会跳过该节点；不会修改其他节点的 UDP 或 TLS 设置。依据是 [Stash 的协议说明](https://stash.wiki/en/proxy-protocols/proxy-types)：VLESS 的 UDP 编码选项并非禁用开关，VMess 部分也没有约定客户端指纹。生成后可展开查看跳过原因；若没有可用节点，不发放空链接。

在「更多参数 → 批量整理节点名称」选择「按地区和编号整理」，`🇩🇪 [DE-01] Sample A` 和 `🇩🇪 [DE-03] Sample B` 会变为 `🇩🇪 德国 01` 和 `🇩🇪 德国 03`。预设识别开头的 `[地区代码-数字]`（前面可有国旗和空格），保留前导零；未识别的名称保持原样。只想改一段文字可选「查找替换」，不需要转义点号或竖线。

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

## 当前托管入口：规则中心和智能改名

部署新版本时使用完整入口 `hosted_gateway.py` 作为 `app.py`，配套复制 `rename_rules.py`、`smart_names.py`、`source_preview.py`、`rules_center.py`、`site_profiles.py`、`region_data.py`、`private_profile.py`、`stash_input.py` 与固定提交的 UI。上面的补丁链只用于旧版本迁移，不要重新叠加在完整入口上。通过 HTTPS 同源开放 `/rules`、`/api/rules` 和 `/api/admin/{session,unlock,lock,test,rules}`（详情允许 `rules/<id>`）。API 拒绝未解锁管理访问；公开目录仅列发布内容。关闭代理和应用的请求访问日志以及请求体落盘，允许管理表单最多 96 KiB。在公共边缘改写真实来源头 `X-Omnisub-Peer`；只有 Web 端口限制于可信回环代理时才设置 `OMNISUB_TRUST_EDGE=1`。

- 管理 PIN：将六位字符串通过私有部署环境的 `OMNISUB_ADMIN_PIN` 仅注入 Web 服务。不要写进 Git、Dockerfile、前端变量、命令行或日志。缺失或格式错误时，管理关闭，转换可继续。`OMNISUB_ADMIN_ENABLED=0` 可关闭所有管理读写而保持旧链接、公开规则和转换。设置 `OMNISUB_SMART_ENABLED=0` 或 `OMNISUB_PREVIEW_ENABLED=0` 可分别暂停新建智能改名或新的整批预览；已发行的更新链接仍可读取。
- 将私有持久目录挂载在 `/state`，所有者为容器 Web 用户（当前 UID 10001），目录权限 0700。数据库由 `OMNISUB_RULES_DB` 指定，默认 `/state/rules.sqlite3`；智能命名的独立持久密钥位于同目录。请使用 SQLite 在线备份接口或停止写入后备份，同时保留命名密钥与原 `/run/secrets/link-key`。恢复后用已发布版本和旧订阅读取验收；不要把私有备份加入容器构建上下文。
- `/rules` 可查看、编辑、测试、新建、保存草稿、发布、删除和恢复。内置条目复制后修改；发布产生不可变版本。自定义模板首版支持 Mihomo/ClashR/Stash、Surge/Surfboard/Loon 和 sing-box；编辑器指明的协议与匹配类型可直接导出，其他客户端保留已有能力。旧订阅不会跟随新默认值或模板版本。新表单默认选择通用命名方案，可改为保留原名。旧更新链接及未携带改名参数的 API 请求保持原行为。
- 全批预览抓取实际来源并验证导出，最多 512 节点。智能规则的自动编号、倍率、保留词和短时快照见 [智能改名与预览](SMART-NAMES.md)。地区不明时保留原名。名称中的解锁标签不代表已测试服务可用性。
- HTTP 与客户端回归见上面的 smoke 和矩阵脚本；后端回归：`python -B -m unittest discover -s deploy/omnisub-ui -p 'test_*.py'`。回滚时保留能读取已发新格式链接的版本、卷与密钥；先关闭新的管理写入，可将首页切回旧 UI，不能直接用只识别旧 token 的旧镜像覆盖读取路径。

规则中心的模板语法、兼容范围和版本保存方式见[外部模板 YAML](TEMPLATE-YAML.md)。

部署提供的完整分流模板可放入只读挂载目录，通过 `OMNISUB_SITE_PROFILES` 指定容器内路径；未设置时无需该目录。模板文件及实际订阅来源不随镜像分发。管理员可在规则中心切换默认。新建的完整订阅固定当时选用的版本；更新默认后，保留旧版本文件，以便已有订阅继续刷新。节点列表、未支持该模板的客户端及旧版 `/sub` 直链保持原格式。

设置 `OMNISUB_SITE_CATALOG_ONLY=1` 后，新的模板选择仅展示部署模板及管理员发布的模板，隐藏旧内置分流项。格式 2 的模板可包含固定节点，只能在部署目录提供；用户选择时需输入同一部署管理 PIN。PIN 只随同源 POST 提交；刷新链接本身可读取所选配置，请私下保存。更换 PIN 会使已签发的受限链接失效。
