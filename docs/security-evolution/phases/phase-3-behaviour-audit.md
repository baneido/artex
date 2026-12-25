# Phase 3 — C03 Behaviour Monitor & Audit（实现记录）

## 实现摘要

建立**追加写入、带哈希链的行为事件表**，并在任务生命周期、工具调用、模型调用三个边界埋点，
使一次任务的决策链可以被还原、导出与校验。

## 文件变更清单

| 文件 | 内容 |
|---|---|
| `security/audit/event.go` | 统一事件 Schema（OTel 命名：trace_id/span_id/parent_span_id）、事件类型封闭词表、UTC 时间 |
| `security/audit/redact.go` | 敏感键名与值模式脱敏、长值截断 |
| `security/audit/hash.go` | 事件规范化与哈希（含 prev_hash 链） |
| `security/audit/recorder.go` | 异步记录器：有界队列、丢弃计数、critical 同步写入、Flush 屏障 |
| `security/audit/*_test.go` | 脱敏/哈希/记录器/丢弃计数测试 |
| `db/security_audit.go` | 追加（advisory lock 串行化）、查询、任务时间线、链校验 |
| `db/schema.sql` | 第 P 章 `sec_security_events` |
| `guard/guard.go` | Pre/PostToolUse 埋点：requested / allowed / blocked / completed |
| `server/engine.go` | 任务 start/pause/resume/stop + trace 生成与传播 |
| `llmrec/llmrec.go` | model.call 事件（仅维度，不含 prompt/响应正文） |
| `server/security_audit.go` | 事件查询、时间线、链校验、JSONL/CSV 导出、采集健康 |
| `web/.../threat-intel/page.tsx` | 「Behaviour timeline」页签 |
| `screenshots/en/audit-timeline.png` | 真实截图 |

## 验收对照（任务书 C03）

| 验收项 | 结果 |
|---|---|
| 统一事件 Schema（OTel 兼容命名） | ✅ 见 `security/audit/event.go` |
| UTC 时间与稳定 trace/span | ✅ `Normalize` 强制 UTC 并按微秒截断（与 PG 精度一致），trace 32 位 / span 16 位 |
| 敏感字段脱敏或哈希 | ✅ 键名匹配 + Bearer/sk-/gh*_/DSN/私钥/`password=` 值模式 |
| 追加写入/防篡改 | ✅ `prev_hash`/`integrity_hash` 链；`VerifySecurityChain` 可定位首个断点 |
| 事件关联、时间线、导出、保留 | ✅ 任务时间线、trace 过滤、JSONL/CSV 导出；保留策略仍待定 |
| 采集失败可观测 | ✅ 记录器统计 enqueued/written/failed/dropped，`/events/health` 暴露 |
| 不记录明文凭据 | ✅ API 测试断言存储属性中不含 secret |

## 测试结果

```
$ go test ./security/audit        ok
$ ARTEX_PG_DSN=... go test ./db -run 'TestSecurityEvent|TestTaskTimeline'   ok
$ ARTEX_PG_DSN=... go test ./server -run TestSecurityAuditEventsAPIFlow     ok
$ cd web && npx tsc --noEmit / npm run check:i18n / npm run build:static    ok
$ CGO_ENABLED=0 go build -tags embedui                                      ok
```

链校验测试会实际改写一行 `severity`，断言 `VerifySecurityChain` 报告 `broken_at` 指向该行——
证明篡改不会被静默放过。

## 已知限制

1. **主机/网络元数据**只记录启动快照（hostname 哈希、OS/arch、PID），未接入进程/文件/连接级采集；
   任务书要求的「按操作系统能力分层」适配器留待后续。
2. **保留策略与导出审计**（谁导出了什么）尚未实现。
3. **模型调用**只记录维度（模型、耗时、token、状态），不含正文；正文仍在单独的 LLM 录制开关下。
4. 时间线 UI 目前为全局/按任务查询，未做逐 trace 折叠视图。

## 回滚说明

- 移除 `sec_security_events` 表即可下线全部审计能力；其他功能不依赖它。
- 记录器可置 nil（`Manager.audit`），guard/engine/llmrec 的埋点均为可空安全。
