# 部署模板的业务规则覆盖

部署 JSON 和节点配置保持只读。新增 `site_rule_overrides.py` 存储业务规则修订，数据库为 `OMNISUB_SITE_RULES_DB`，未设置时使用 `OMNISUB_RULES_DB` 路径加 `.site-overrides.sqlite3`（默认 `/state/rules.sqlite3.site-overrides.sqlite3`）。备份和迁移 Web state 时需同时保留该文件。

管理员现有会话、同源 Origin 和 X-CSRF-Token 检查保持不变。公开目录不会返回编辑 YAML、历史、策略组详情或受限模板规则。管理员详细 GET `/api/admin/rules/<site-id>` 返回：

- `editable: true`、`editable_groups`：部署原有策略组名。
- `template_yaml`：仅业务规则的 `custom.rulesets`，不含节点、密码、provider URL 或 Google 强制前缀。
- `protected_rules`：只读规则前缀；`protected_fallback`：部署原兜底，供参考（可用合法策略修改新修订兜底）。
- `revision` / `version`：当前保存次数，从 0 开始；`ref`：未编辑为 `site-id`，编辑后为 `site-id@N`。
- `history`：已保存修订的版本、时间、publish/restore 操作及业务 YAML。

保存：POST 同一路径，JSON `{action: "publish", revision: 0, template_yaml: "..."}`。恢复部署业务规则：`{action: "restore", revision: 1}`。成功返回最新 `item`；并发冲突或未提供整数修订返回 409。没有草稿、删除、改名或配置字段修改操作。默认选择的操作仍为 `default`，受限模板不可设为匿名默认。

编辑格式：

```yaml
custom:
  rulesets:
    - rule: DOMAIN-SUFFIX,example.net
      group: 已有业务组
    - rule: IP-CIDR,192.0.2.0/24,no-resolve
      group: DIRECT
    - rule: FINAL
      group: 已有业务组
```

不接受配置成品、YAML 别名、重复键、上游链接、新策略组、固定节点名作为新业务规则策略。只允许原有策略组、DIRECT、REJECT。规则语法和规则集引用由原 site validator 校验，不新增 provider。Google 规则由部署维护，业务 YAML 不接受 Google 标识。部署注入的 `site_egress._PREFIX` 始终保留在业务规则前；涉及原固定节点策略的规则同样保留在只读前缀。组顺序、成员、固定节点和其原直连策略不变。

UI 必须在新建链接时提交选中条目的 `ref`。`id` 继续用于管理和默认选择。裸 `site-id` 始终读取原部署规则，保证现有加密链接不变；`site-id@N` 固定修订，后续保存或恢复不会改变它。新默认签发通过 `preferred_template()` 固定当前修订。受限模板仍走原 PIN 签发保护，版本后缀不绕过授权。

此提交只修改规则中心、新独立模块、合成测试和本文档。集成时请检查任何直接调用 `site_profiles.load(ref)` 的新路径：版本引用必须经 `rules_center.site_profile(ref)` 解析。构建打包需新增 `site_rule_overrides.py`，不需要改动部署原模板文件。
