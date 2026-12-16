# 03 — Data Model（Phase 1 已落地）

- 版本：Phase 1，2026-12-06
- 位置：`db/schema.sql` 第 N 章（`N. Security Intelligence Hub (C01)`）
- 原则：所有 `sec_` 表带 `tenant_id`（首期固定 `default`，见 ADR-0005）；外部导入内容先入隔离区；规则正文只存不可变版本行。

## 1. sec_sources — 情报源登记

| 字段 | 类型 | 说明 |
|---|---|---|
| `id` | BIGSERIAL | 主键 |
| `tenant_id` | TEXT | 默认 `default` |
| `name` | TEXT | 每租户唯一（`UNIQUE (tenant_id, name)`） |
| `source_type` | TEXT | `git` / `http` / `file` / `manual`，CHECK 约束 |
| `source_uri` | TEXT | 绝对 URL（DB 层不校验，Go 层校验） |
| `license` / `license_url` | TEXT | 许可证标识与链接 |
| `trust_level` | TEXT | `unverified` / `community` / `verified` / `internal` |
| `enabled` | BOOLEAN | 停用保留历史 |
| `notes` | TEXT | 备注 |
| `created_at` / `updated_at` | TIMESTAMPTZ | `updated_at` 由 `set_updated_at()` 触发器维护 |

## 2. sec_source_sync_runs — 同步审计

`status ∈ running | succeeded | failed | partial`。`finished_at` 在 `FinishSourceSyncRun` 前保持 NULL，崩溃的运行会一直显示为 `running` 而不是伪装成功。记录 `imported` / `rejected` 计数与首个错误。

## 3. sec_rule_imports — 隔离区

外部文档的唯一入口。

| 字段 | 说明 |
|---|---|
| `status` | `pending`（待审）/ `promoted`（已并入规则）/ `rejected`（不合法或人工拒绝） |
| `content` | 原始文档（仅详情查询返回，列表不带） |
| `content_hash` | SHA-256；`uq_sec_imports_pending_hash` 保证同一文档不会重复排队 |
| `reject_reason` | 解析错误或人工拒绝理由 |
| `created_by` / `reviewed_by` / `reviewed_at` | 操作者与时间 |

## 4. sec_detection_rules — 规则主表

| 字段 | 说明 |
|---|---|
| `external_id` | 规则自带 ID；`UNIQUE (tenant_id, format, external_id)` |
| `status` | `draft` / `quarantined` / `validated` / `approved` / `active` / `disabled` / `revoked` |
| `confidence` | 0–1，分析师置信度 |
| `current_version` | 指向 `sec_rule_versions.version` |
| `tags` / `logsource` | JSONB |
| `license` | 从来源复制，便于审计 |
| `approved_by` / `approved_at` | 审批痕迹 |

## 5. sec_rule_versions — 不可变版本

`UNIQUE (rule_id, version)`。回滚**追加**新版本而不是改写历史，因此每次回滚本身也可审计。内容哈希相同的再次导入不会产生新版本。

## 6. sec_threat_indicators — IOC

`UNIQUE (tenant_id, type, value_hash)`，去重基于规范化值的哈希而非明文。`type ∈ ipv4 | ipv6 | domain | url | file_hash`（Go 层枚举校验）。`valid_until` 过期后列表接口返回派生状态 `expired`。

## 7. 状态机（Go 层强制，`db/security_intel.go`）

```
draft       → validated | quarantined | revoked
quarantined → draft | revoked
validated   → approved | quarantined | revoked
approved    → active | revoked
active      → disabled | revoked
disabled    → active | revoked
revoked     → (终态)
```

新内容进入既有规则时（版本 +1），若规则此前是 `active`/`approved`/`disabled`/`revoked`，状态回落为 `validated` 并清空审批人——满足"导入≠启用、内容变更需重新审批"。

## 8. 迁移与兼容

- 全部 DDL 为 `CREATE TABLE IF NOT EXISTS` / `ADD COLUMN IF NOT EXISTS`，与现有幂等迁移风格一致，升级路径纯增量。
- 无外键指向既有业务表（除 `source_id` 外），不影响现有任务/漏洞数据。
