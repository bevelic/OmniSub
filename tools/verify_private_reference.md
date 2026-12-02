# 私有参考配置验收

使用应用已安装 PyYAML 的 Python 运行；不读取远程资源，不写输入文件。输出只有计数、交付形态及固定差异类别，不输出文件路径、节点名、地址、凭据、YAML 原文或异常详情。

```sh
python tools/verify_private_reference.py EXPECTED.yaml ACTUAL.yaml
python tools/verify_private_reference.py --deployed --google EXPECTED.yaml ACTUAL.yaml
```

退出码：0 通过，1 结构或值不符，2 输入或参数无效。

默认保留预期配置全部策略组及其顺序、固定节点全部字段值、providers、规则及顺序、DNS 和其他顶层字段。允许额外生成的订阅节点；固定节点名称必须唯一且逐项保留。比较 YAML 解析后的字符串值，不能验证原文引号和空格排版。

`--deployed` 允许且要求 `package_site_profile` 的监听与控制器清理、`allow-lan: false`、删除 DNS listen。`--google` 复用仓库 `site_egress` 规则，要求 Google 组位于末尾、规则精确置顶，仅移除被覆盖的 Google DOMAIN/DOMAIN-SUFFIX；其余规则严格比较。允许已选固定节点补充与该组相同的 benchmark-url。Google 组成员和 URL 属部署输入，本工具仅验证字段形态和成员存在，不证明出口地区和节点连通。

来源内联与 provider 是两种交付形态，输出分别报告 inline_nodes、proxy_providers、groups_using_providers、rules_using_providers。`--inline-inputs` 允许输入 provider 内联，保留组顺序、非筛选设置及显式固定成员，并检查成员无重复或悬空。提供 `--original-names FILE.json`（实际节点名到原名的完整映射）时按 private_profile.render 的筛选和排序语义逐项验证动态成员；未提供时明确输出动态成员未验证的限制。原始模板的 Jinja URL 占位符与实际 provider URL 不同，也会报告 provider 差异，调用方应提供完成绑定的预期文件。

仅用于本地验收，不替代 Stash 真机导入与连接测试。
