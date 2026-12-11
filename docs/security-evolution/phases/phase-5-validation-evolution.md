# Phase 5/6 — C05 检测验证 + C06 持续改进（实现记录）

## 实现摘要

**C05**：授权测试计划（负责人、时间窗口、停止条件、资产范围）→ 审批 → 运行 → 导入观测结果
→ 计算检出率 / 误报率 / 证据完整度 / 平均告警延迟。
**C06**：验证结果自动转成安全发现（去重）→ 升级建议 → 审批 → **Ed25519 签名发布包** → 回滚。

本轮**不向任何第三方发送流量**：C05 只管理计划与导入观测结果，测试事件由使用方在自有环境产生。

## 数据模型

| 表 | 用途 |
|---|---|
| `sec_validation_plans` | 计划：owner / window / stop_conditions / asset_scope / status |
| `sec_validation_cases` | 用例：正例（应告警）与负例（不应告警） |
| `sec_validation_runs` | 运行记录 |
| `sec_validation_results` | 导入的观测结果（alert_ref / severity / latency / evidence） |
| `sec_findings` | 安全发现，`dedupe_key` 唯一 |
| `sec_upgrade_proposals` | 升级建议：问题 / 根因 / 变更 / 风险 / 测试计划 / 回滚方案 |
| `sec_release_packages` | 发布包：version / hash / signature / public_key / status |

## 关键约束（均有测试）

| 约束 | 证据 |
|---|---|
| 未审批计划不能运行 | `TestValidationPlanLifecycleAndReport`：run 前返回 409 |
| 不完整的计划不能审批（无 owner/window/stop/cases） | `TestValidationPlanApprovalRequiresCompleteDefinition` |
| 未审批建议不能发布 | `TestSecurityEvolutionLifecycle`：draft → 409 |
| 建议必须带测试计划与回滚方案 | `TestProposalRequiresTestAndRollbackPlans` |
| 发布包可验签，篡改后验签失败 | 同一测试先 verify=valid，改 change_summary 后 valid=false |
| 回滚幂等拒绝 | 第二次 rollback 返回 409 |
| 指标分母公开 | `security/validation` 单测：检出率 2/3、误报率 1/2、证据 2/5、延迟仅统计已告警用例 |

## 指标定义（与任务书一致）

- 检出率 = 命中正例数 / 已执行正例数
- 误报率 = 负例被误报数 / 已执行负例数
- 漏报 = 未观测到告警的正例（列表返回 `missed_cases`）
- 平均延迟 = 已告警用例的延迟均值（未知记为 -1，不参与平均）
- 证据完整率 = 同时具备 alert_ref 与 evidence 的已告警用例 / 全部用例

## 端到端验证（真实实例）

一次演示运行：4 个用例（3 正 1 负），导入 3 条告警（其中 1 条落在负例上）→
检出率 66.7%、误报率 100%、证据完整率 75%；自动生成 2 条发现；
对「Detection gap: credential dump」创建建议 → 审批 → 发布 v1 → 验签通过。

## 已知限制

1. **连接器到通用格式为止**：`security/validation/connectors.go` 支持 CSV / JSONL / Syslog
   （RFC5424、RFC3164）导入，无法解析的行按行号返回原因。厂商专有 API 适配器仍属 Phase 6。
2. **范围校验未强制**：按委托方要求，本轮不实现主机级授权范围拦截；计划中的 `asset_scope` 仅记录。
3. 发布包已包含**启用规则正文快照**、**策略包**（工具调用策略 + 目标允许/阻止规则）与签名，
   `artex-release` 可离线验签后落盘；签名密钥支持公告后继密钥与轮换（见 Phase 6 文档）。
4. 建议审批支持双人复核：存在第二个具备审批权限的账号时，提案与验证计划都需要两名不同
   审批人，且作者不能审批自己的变更；只有内置 ARTEX 管理员的单账号安装保持单人审批。
   工具/资产规则的例外有效期已支持（见 Phase 2），但审批动作本身没有有效期。
5. 由验证发现驱动的发布，门禁要求该计划在源运行之后有 completed 重跑，且同一用例通过；
   已完成计划可再次启动运行以产生这条证据。

## 回滚说明

删除 S 章三张表与 R 章四张表即可下线本轮能力；签名私钥仅存于进程内存，
重启后新包使用新密钥，历史包仍可用其 `public_key` 独立验签。
