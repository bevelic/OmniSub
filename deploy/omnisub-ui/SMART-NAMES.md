# 智能命名及完整预览

`hosted_gateway.py` 是由发布版入口迁入的完整网关，替代仅靠增量补丁组装的入口。与 `rename_rules.py`、`smart_names.py`、`source_preview.py` 一同放入镜像。依赖沿用 Flask、PyYAML、cryptography，并安装 `requirements-rename.txt`。内部转换服务为 `engine:25500`；没有宿主机专用地址。

旧 `region`、`literal`、`regex` 不改语义。新选择使用 `{ "mode":"smart", "version":"smart-v1", "keep_multiplier":false, "keep_words":[] }`，首次校验补齐 version 并固定在加密链接。`smart_names.py` 是 smart-v1 的算法及字典制品；后续版本必须新增实现及版本分派，不能原地改变 v1。默认仍不改名。

## JSON 接口

所有接口同源。名称预览 `POST /api/links`：`{action:"preview_rename",rule,names}`；响应 `{rows,final:false}`。样例不调用目标导出器，不代表最终客户端名字。名称或规则不合法返回422。

整批预览 `POST /api/links`：`{action:"preview_sources",sources,target,list,ver?,template?,options?}`。options.rename_rule 可为上述 smart-v1 或既有三种规则。响应 `{snapshot,expires_at,count,target,rows,final:true}`；expires_at 是 Unix 秒。每行 `{before,after,changed,warnings,region?,number?,number_source?}`。全部节点先筛选、整批分配，再经过实际目标导出器和引用/数量校验；显示分页应仅发生在前端。响应不包含连接地址、认证、节点指纹。浏览器应丢弃早于最新请求的响应。

预览设置 Secure/HttpOnly/SameSite=Strict 的随机 `omnisub_preview` Cookie。随后传相同参数并添加 `snapshot` 给 `convert`，使用预览的原始节点快照；也可以改输出选项、筛选、目标或模板后重导出。来源文本变化或过期拒绝使用旧快照。新预览会得到新 snapshot。首次生成会保存已经验证的输出字节；首次取返回的 `/s/<token>` 在5分钟内使用同一结果，不会重新抓源。其后刷新按固定参数重新抓源。快照不改变长期订阅的动态更新语义。

## 密钥与缓存

`OMNISUB_LINK_KEY_FILE` 可覆盖旧链接密钥路径，默认 `/run/secrets/link-key`，保持已有密钥才能读取旧链接。密钥延迟读取，公共健康和目录不依赖其是否挂载。

`OMNISUB_NAME_KEY_FILE` 指向独立32字节原始随机密钥；未指定时放在 `OMNISUB_RULES_DB`（默认 `/state/rules.sqlite3`）同目录的 `name-key`。首次安全创建，多个 worker 原子竞争，不覆盖已有值。文件0600，与 PIN 无关。备份、恢复此文件；丢失会使自动编号的稳定映射改变。智能样例不需要持久密钥。

默认短期缓存为 `/dev/shm/omnisub-preview/snapshots.sqlite3`，目录0700、数据库0600；`OMNISUB_SNAPSHOT_DIR` 仅供部署/隔离测试指定另一处私有易失内存目录。SQLite 事务共用全局64份/32MB上限，包含源预览和首次导出，各TTL5分钟；读写时清理过期条目。缓存包含敏感来源，只供本次 Cookie 或加密订阅持有者使用，不挂静态目录、不纳入备份、诊断或日志。3个 worker 可共享，不要求粘性路由。闲置时过期记录等下一次访问清理；容器停止后易失卷消失。

## 验证边界

`python -B -m unittest discover -s deploy/omnisub-ui -p test_smart_names.py -v` 使用合成 URI/VMess/SSR、禁止网络的测试、模拟引擎输出、跨实例 SQLite 快照、首次下载和512/513边界。它验证网关逻辑，不能替代实际引擎和客户端矩阵。

实际目标导出会校验完整节点数、现有 Hysteria2 认证、名称可读性/唯一性，并对 YAML、sing-box、Surge/Loon/Surfboard 的名称引用做检查。Emoji/追加类型只有能从实际输出唯一还原对应关系时接受；不确定时422停止，不猜测行对应关系。尚不能可靠展示名称的格式也明确拒绝智能导出或完整预览；旧转换路径保留。Stash、Mihomo、Surge/Loon、sing-box、Shadowrocket 等真实引擎输出、其余客户端兼容及配置引用，需要在隔离实例跑矩阵后才能作为发布依据。

同一节点集合的排序变化不影响编号映射；集合增删、筛选或连接参数变化可能改变自动号。相同连接属性且完全相同名称的重复节点按数量保留，不声称能区分它们。未知/冲突地区保留原名；普通英文 IN/NO 不直接定地区。不能表达或不能无歧义映射的目标停止整份导出，不静默删节点。
