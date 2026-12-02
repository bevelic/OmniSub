# 规则中心的外部模板 YAML

管理 API 的模板项、草稿及版本历史增加 `template_yaml`。`POST /api/admin/rules[/<id>]` 的 draft/publish 与 `POST /api/admin/test` 接受该字段；保留旧 `body` 请求，若同时传入则以 `template_yaml` 为准。公开目录不提供模板源文。

新 YAML 的原文和注释写入独立的 `template_sources(id, version, source)` 表，version=0 为草稿。既有数据库自动新增此表，无须重写 `versions.body`；规则仍规范化为原 JSON 并由既有导出逻辑执行，已发布 vN、加密订阅引用和旧 JSON API 保持原语义。旧数据无源文时按规范化内容生成 YAML。用 JSON 保存会生成新版本的 YAML 视图，不继承旧源文。

```yaml
custom:
  enable_rule_generator: true
  overwrite_original_rules: true
  proxy_groups:
    - name: Proxy
      type: select
      rule: ['.*', '[]DIRECT']
  rulesets:
    - rule: DOMAIN-SUFFIX,example.com
      group: DIRECT
    - rule: IP-CIDR6,fc00::/7,no-resolve
      group: DIRECT
    - rule: FINAL
      group: Proxy
```

这是 `config=` 外部配置的受限子集，不是成品 Mihomo 配置。依据 `base/config/example_external_config.yml` 和 `src/handler/settings.cpp` 的 `loadExternalYAML`、`readGroup`、`readRuleset`：`rule` + `group` 转换为 `group,[]rule`，不是远程 `ruleset` URL，也不把策略拼入 `rule`。生成的 Proxy select 组包含匹配全部节点和 DIRECT；网关已有导出逻辑将抽象动作 PROXY 映射到本地验证过的 Proxy 组。

仅支持 DOMAIN、DOMAIN-SUFFIX、IP-CIDR、IP-CIDR6，最多 256 条；末条 FINAL（也接受 MATCH）必须单独指定 group。group 仅 DIRECT、Proxy、REJECT，也接受 PROXY 并规范化为旧 JSON 的 PROXY 动作。IP 可带 no-resolve，网关输出始终使用 no-resolve。可省略 proxy_groups（网关提供标准组）；如果填写必须与上例标准组相同。两个生成开关必须为 true。拒绝所有其他字段，包括远程资源、import、script、base 文件、任意代理组、规则集 URL、interval、ruleprepend/ruleappend；不执行文件读取或网络访问。拒绝重复 YAML key、alias 和超过 64 KiB 的源文。

内置 default、direct 和 lan 均提供等价 YAML。转换引擎使用区分大小写的 `Proxy` 策略组。验证模板时，可以对照仓库的 `engine/templates/public-direct.ini` 和 `public-lan.ini`，以及当前站点部署的默认规则。

可运行 `python -m unittest discover -s deploy/omnisub-ui -p test_rules_center.py` 检查草稿、历史、旧 JSON、试匹配、格式校验与内置规则。

完整的 Mihomo 成品配置与 `custom:` 编辑器格式不同。含策略组或外部域名规则集的部署模板走只读配置目录；规则中心可查看有序规则和设为默认，不会把完整配置降级为只含单条规则的可编辑副本。

目录中文件名为 `site-<文件 SHA256 前 24 位小写十六进制>.json`。格式 1 的四个字段为 `format: 1`、`title`、`targets`（clash / stash）和 `config`（已审查的输出配置）。策略组通过 `use: [input]` 引用本次转换的节点；禁止嵌入固定节点、上游订阅地址或设备管理配置。新版本用新文件名，保留已有文件。更新后用合成来源检查最终 YAML 的策略组及规则，再切换默认。

格式 2 用于部署者审核的完整专用配置；必须设置 `locked: true`、`sort_order` 及单一客户端目标。可用同目录的 `package_site_profile.py` 在私有目录中打包：参数为源 YAML、输出目录、`--title`、`--target clash|stash` 和 `--order`。输入源保持在构建上下文之外，输出目录仅向 Web 容器只读挂载。打包时移除订阅占位地址与设备管理入口。无改名的 Clash 使用内联来源；Stash 或启用改名时，按来源原名称计算筛选后的分组成员，成员引用最终显示名称。两者均保留固定节点和分流规则顺序。
