# 命名方案与兼容约定

新建表单从 `/api/rules` 的 `kind=rename` 项读取 `body`、`is_default`、`id` 和 `version`。默认选择 `is_default=true` 的项；提交 `rename_preset: "<id>@<version>"`。预览可以直接使用对应 `body`。界面显示 `title`，不显示算法版本。

- `smart-general@1`：通用地区与编号，默认保留可信原编号、倍率和 Netflix、Disney+、OpenAI、Claude 标签。
- `smart-sequential@1`：地区与顺序编号，忽略来源编号，同一地区按输入顺序从 01 排号。来源顺序改变会改变编号，适用于来源没有可靠编号的情况。
- `smart-labels@1`：地区与业务标签，额外保留游戏、家宽、原生、流媒体、IPLC、IEPL、BGP、CN2、GIA。标签来自原名，不表示已实际验证服务可用。
- `smart@1`：经典地区与编号，保留既有算法，适用于旧订阅和旧预设。

“不改名”必须作为独立选项：不发送 `rename_preset` 和 `options.rename_rule`。后端不会为缺少改名参数的请求补上新默认。旧链接内的算法、缺少算法版本的旧规则以及旧 `smart@1` 继续使用原算法。新表单通过明确的新引用启用新默认。

通用示例（均为合成名称）：

| 原名 | 通用结果 |
| --- | --- |
| 大阪03 x2 Netflix | 日本 03 x2 Netflix |
| Tokyo 04 0.5x OpenAI | 日本 04 x0.5 OpenAI |
| KIX-05 2倍 Disney Plus | 日本 05 x2 Disney+ |
| HND08 | 日本 08 |
| ICN-4 | 韩国 04 |
| Seoul8 | 韩国 08 |
| Seattle 11 | 美国 11 |
| LAX 5 | 美国 05 |
| JP CN2 | 日本 01 |
| Tokyo 1 Netflix unavailable | 日本 01 |

机场码和 ISO 国家代码需要完整边界；不会把 `SINgle` 当作新加坡，也不会从 `NRTfoo` 猜测机场。`CN2`、协议版本、IPv6、IP 地址、端口、日期、速率和倍率不会成为线路编号。无法确定地区或同时出现多个地区时保留原名，并在预览给出提示。词尾随机三字母加数字不被当作可信编号。

通用方案缺少编号时，以来源身份生成稳定的补号顺序；顺序编号方案明确按输入顺序编号。重复编号会自动避让，预览仍逐项展示变更。
