# 放映点 DNS 通信审查

供活动运维在本地核对 DNS 解析证据和终端现有依据。工具接收自有采集系统导出的结构化观察与 DNS 回复字节，处理结果留在本地 SQLite。示例地址、场站、域名和网络证据均为合成数据。工具不发起 DNS 查询或对外连接。

## 运行

冻结环境为 Python 3.11.2，使用标准库，无第三方 Python 包。通过 `python3 -m reel_dns --help` 查看命令。命令前可用 `--db` 选择数据库路径。运行 `python3 -m unittest discover -s tests` 和 `python3 -m examples.acceptance` 可验证实际采集、缓存、审批和审计；运行 `python3 -m examples.dual_stack` 可用合成记录复查 A/AAAA 两类回答错峰到达后的成组决定与新旧客户端依据。CLI 输出 JSON。操作依赖受信本地账户及文件权限。输入中的操作者与采集方字段是调用者转入的证据，工具不进行网络登录或现场证书链采集。

## 政策和采集

政策含 `id`、`since`、`sites`。场站的 `resolvers` 按解析器名称、地址 `endpoints`、`transports` 管理许可，DoT 另登记 `tls_name`。每个分站的 `rules` 由域名 `suffix`、允许 `resolvers`、别名 `aliases`、最终地址网段 `addresses`、最多别名级数 `max_aliases` 以及 `ttl_ceiling`、`negative_ceiling` 构成。名称按标签匹配，优先使用更具体的规则。同一个策略内可为不同场站登记同名域名的不同网段。策略为完整配置版本。

通过 `ingest` 导入一条观察。必填 `id`、`site`、`resolver`、`endpoint`、`transport`、`observed_at`、`token`、`question` 与 `event`。问题使用 `name` 和 `type`，支持 IN A、AAAA。收到回复时 event 为 reply 并含标准 Base64 `message`，超时使用 timeout。DoT 观察提供 `tls`，其中 `name` 与 `verified` 来自受信采集记录。报文独立检查 DNS 响应头、问题、事务号、地址与 CNAME。完整否定缓存另需适用的 SOA，其有效期取最小约束。NXDOMAIN 和 NODATA 各自在其记录的问题类型下保留，未确证的否定和截断不会成为可用依据。

项目是场站端核验记录器，使用自有采集结果作为已发生的观测。不实现通用递归器、DNSSEC 验证或 TLS 客户端。缓存仅代表观测支持的依据。

## 双栈成组确认

每个分站可在 `groups` 中按服务名登记双栈组合要求（缺省为空，旧政策无需改动）。组含 `id`、服务 `name` 与若干 `combos`；每个 combo 是一次获准的线路配置，同时登记 A 侧 `a_addresses`（IPv4 网段）与 AAAA 侧 `aaaa_addresses`（IPv6 网段）。同一场站内组编号与服务名均唯一，combo 编号在组内唯一，两侧网段的地址族必须与字段一致。示例：

```json
{"id": "ticket-dual", "name": "tickets.events.test", "combos": [
  {"id": "legacy-line", "a_addresses": ["192.0.2.0/25"], "aaaa_addresses": ["2001:db8::/48"]},
  {"id": "new-line", "a_addresses": ["192.0.2.128/25"], "aaaa_addresses": ["2001:db8:1::/48"]}
]}
```

A 与 AAAA 观察仍各自走既有报文、政策与缓存流程，`lookup` 的族级依据保持独立：长期运行的单栈 IPv4 播放器继续用 `lookup` 查 A，另一族晚到或成组失败都不会覆盖它。成组确认只在族级缓存投影之上派生，不另存缓存。

`group-lookup` 接收 `{"site", "reference", "items"}`，每个 item 用 `{"group": "组编号"}` 或 `{"name": "服务名"}` 选择登记组（也接受顶层 `groups` 与裸字符串）；`dual-lookup`、`dual-stack-lookup`、`pair-lookup`、`group-check` 是同一命令的别名。每个条目返回 `state`、`access`、`combo`、`matches`、`interval`、`expires`、`waiting_for`、`invalid_families` 与 `families.A`/`families.AAAA`：

- `confirmed`（`access=granted`）：两族在参考时刻都有合规且未过期的地址证据，且两侧地址能共同命中同一个 combo；`combo` 为唯一命中组合（多组合同时命中时给 `combo_ids`）。结论期限取两侧有效期交集，`interval`/`expires` 为 `[max(两族 captured), min(两族 expires))`。
- `waiting`（`access=pending`）：尚缺一族或其依据缺失、过期、晚于参考时刻、超时/截断；`waiting_for` 与 `reason`（`family_absent`、`family_expired`、`family_not_yet`、`family_unavailable` 等）说明在等什么。只缺 IPv6 时 AAAA 侧为 `missing`。
- `combination_mismatch`（`access=refused`）：两族各自合规却拼不成同一组——典型是新 IPv6 配旧 IPv4 分属不同 combo，`matches` 分别给出每侧命中的 combo 编号；或某族的合规回答是否定（NXDOMAIN/NODATA），没有可接入地址（`family_without_addresses`）。
- `evidence_invalid`（`access=refused`）：某一族的最新投影是政策拒绝（`rejected`，附原判 `reason`，如 `address_outside_policy`）或同刻冲突（`conflict`）；`invalid_families` 指出是 A 还是 AAAA。已收到不合规 IPv6 与“只缺 IPv6”由此区分。
- `unregistered` 表示参考时刻政策的该场站没有登记此组，`policy_missing` 表示参考时刻尚无政策。

`families` 每侧都带 `observation`、`policy`、`captured`、`expires`、原判 `status`/`reason`/`route`/`addresses` 以及采集出处 `source`（resolver、endpoint、transport、TLS 名称与核验状态），可用 `capture-report`、`packet-summary`、`history` 与哈希链 `logs` 复查两份记录各自的来源。配对键始终包含场站、服务名、政策版本与 combo，跨场站或跨获准组合的同名回答不会拼接。

成组口径也接入审查与采集：`propose` 的报告新增 `groups` 段，按候选政策对近期每族最新观察重新判定并配对（审批时随报告指纹一起复核，证据变化会要求重新提案）；每条 `ingest` 的分析日志在观察所属服务已登记组时附带当时的 `group` 状态摘要。`examples/dual_stack.py` 用合成报文演练旧 A 先到、新 AAAA 错峰（跨组合）、新 A 补齐确认、不合规 AAAA 无效、恢复与单族到期的完整值班场景。

## 缓存与变更

`lookup` 接收场站、`reference` 和一组 `items`。按场站、域名、问题类型和参考时间的政策选择缓存，过期不返回地址。迟来的旧观察留档；不获准来源、超时或截断不会覆盖现有缓存。获准解析器的较新明确违规会收回缓存。同一时刻不一致的有效结果标为分歧，较新的合规记录才可恢复。当前缓存早于输入参考时间时可以使用，参考时间在最近采集之前则需用 `timeline` 核对保存过的依据。所有时间使用 UTC 并保留三位小数。

`initialize` 登记初始策略，`propose` 以 `id`、`expected` 和完整 `policy` 申请后续策略。审查记录会将近期同范围证据重算一遍。审批需要计划摘要和报告指纹，预览后新增的相关证据若改变报告，需要在新编号下重新提案。只允许非追溯变更，策略切换后重新取得相应缓存。`policy-diff` 可在入库前核对范围相同或不同的权限。

`incident-open` 把明确政策拒绝或同刻冲突登记为安全事件。`incident-resolve` 验证负责经办人以及原证据。当使用 cleared 标明已恢复时，要求相同场站及问题的较新合规观察成为当前仍有效的依据。使用 closed 仅记录办结原因。

`history`、`trends`、`replay` 按时段、可选场站/域名/类型和游标输出；`matrix` 比较多个场站的现行依据；`group-lookup` 输出按场站登记的双栈组合成组结论与两族各自出处；`packet-summary` 返回报文摘要与结构而无需返回原始字节。`logs` 支持分页和外部保留的哈希锚点，`verify` 从留存数据复查政策、观察与缓存投影的一致性。
