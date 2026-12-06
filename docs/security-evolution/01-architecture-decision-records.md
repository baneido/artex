# 01 — Architecture Decision Records（架构决策记录）

- Phase 0 输出，2026-12-06。每条 ADR 含：状态 / 背景 / 决策 / 备选 / 后果。
- 本文件只记录 Phase 0 阶段即可冻结的决策；其余以"候选方案"形式列出待 Phase 1+ 评审。

---

## ADR-0001：安全能力以进程内模块起步，API 预留独立 Security Service 形态

- 状态：**建议（待批准）**
- 背景：任务书 §2.1 选型"本地核心安全模块 + 独立 Security Service"混合架构。现状是单 Go 单体 + 单 PG，无队列/对象存储，无多节点。
- 决策：Phase 1–3 的安全模块（情报、策略决策、审计）作为**同一 Go 进程内的独立 package**（建议 `security/` 顶层包），通过内部接口调用；HTTP 层挂在统一前缀 `/api/v1/security` 下，handler 只依赖 `security/` 暴露的接口而非直接访问其表。表结构独立（新表不与现有表互相 FK，除 tasks/findings 的引用外）。
- 备选：(a) 立即拆独立服务——否决：当前单管理员单节点，拆服务引入部署/运维成本，无消费者；(b) 直接塞进 `server/`/`db/`——否决：与未来拆分冲突，且边界腐烂风险高。
- 后果：拆分成本被推迟而非消除；接口纪律（handler 不摸表）必须靠 code review 维持；单点故障域不变。

## ADR-0002：沿用 PostgreSQL 作为安全元数据主库

- 状态：**建议（待批准）**
- 背景：任务书 §4 允许"按现有技术栈确定"。现状 PG 已是主库，有成熟的迁移方式（schema.sql 顺序执行 + `IF NOT EXISTS`/`ADD COLUMN IF NOT EXISTS` 幂等升级，`db/db.go`）。
- 决策：C01–C06 的元数据表全部建在同一 PG 库、独立 schema 前缀（建议表名前缀 `sec_`），沿用现有幂等迁移风格。
- 备选：(a) 独立库——否决：单节点部署下徒增运维；租户隔离靠 `tenant_id` 列 + 行级约束而非物理分库（见 ADR-0005）；(b) SQLite——否决：与现有 PG 部署形态冲突。
- 后果：迁移脚本纳入 `db/schema.sql` 同一文件尾部新章节；升级路径与现有版本兼容（纯增量）。

## ADR-0003：反诱捕/策略决策复用 guard + intercept 挂点，不新建执行钩子

- 状态：**建议（待批准）**
- 背景：任务书 §2.4 要求反诱捕判断"接入工具调用前的 Policy Decision 流程"。现状所有工具调用已收敛到 norma `hook.PreToolUse`（`guard/guard.go:57`）→ `intercept.Match`（`intercept/intercept.go:531`），且有 ask 审批原语。
- 决策：新增"风险评估 Decision 来源"插入现有拦截链（规则判定之后、LLM judge 之前或作为其替代），产出任务书 §2.4.2 的风险结论结构；处置动作映射到现有 allow/deny/ask + 新增 quarantine（任务级暂停）。不新建第二套钩子。
- 备选：(a) 在 norma SDK 层再注册一个独立 hook——否决：两套判定并存会产生优先级与审计割裂；(b) 改 norma 源码——否决：上游不可达（见 ADR-0006）。
- 后果：risk 结论需要持久化（新表 `sec_policy_decisions`）；现有拦截规则的语义不变，向后兼容。

## ADR-0004：沙箱执行采用"适配层 + 分级落地"，首期不实装强隔离

- 状态：**建议（待批准）**
- 背景：任务书 C02 要求沙箱执行不可信代码；现状 Bash 裸跑宿主机（`agent/worker.go:453`）。强隔离（每任务容器/gVisor/Firecracker）是部署形态级改动，Phase 0 不可直接冻结。
- 决策：定义 `Executor` 接口（execute in workdir with env allowlist），当前实现保持现状（host executor）；同时做两件零成本加固：(1) worker Bash 环境变量白名单化——剥离 `ANTHROPIC_API_KEY`/`OPENAI_API_KEY`/`ARTEX_PG_DSN` 等敏感变量再注入代理变量；(2) workDir 每任务独立子目录。强隔离实现（docker executor）作为 Phase 2+ 的可插拔后端。
- 备选：(a) 立即上每任务容器——否决：改动面含 Dockerfile、dev 流程、工具可用性矩阵，超出一个 Phase；(b) 什么都不做——否决：凭据泄露是当前最高现实风险（目标内容诱导 `env`/`cat ~/.ssh` 即可外泄）。
- 后果：env 白名单可能破坏依赖隐式环境变量的用户工作流，需要配置开关与迁移说明。

## ADR-0005：租户模型以 tenant_id 列预留，首期单租户

- 状态：**建议（待批准）**
- 背景：任务书 §4.2 要求租户隔离；现状无租户概念，全部改造是侵入式的。
- 决策：新建 `sec_` 表一律带 `tenant_id`（默认 `'default'`）+ 复合唯一约束含 tenant_id；查询层强制 tenant 过滤参数。现有业务表（tasks/findings 等）本期不加列。
- 备选：(a) 全表立刻加 tenant_id——否决：侵入式、无消费者；(b) 完全不预留——否决：未来补列成本高。
- 后果：单租户语义被显式编码，未来多租户只需放开默认值约束。

## ADR-0006：norma SDK 采取 vendor + 最小补丁策略

- 状态：**建议（待批准）**
- 背景：`github.com/Autumn-27/norma v0.4.4` 上游仓库不可达（README 自述，2026-10 核实）。安全演进必然需要 hook/permission 层的语义确定性。
- 决策：将 norma v0.4.4 vendor 进仓库（`vendor/` 或 `third_party/norma`），补丁以独立 commit 管理并记录补丁清单；中期评估 fork 到自有 org。
- 备选：(a) 继续依赖 module proxy——风险：proxy 不可控下架则无法构建；且安全补丁无处上游提交；(b) 重写自研 SDK——否决：Phase 0 明确禁止重写核心引擎。
- 后果：vendor 引入 AGPL 兼容性确认事项（norma 许可证未知，**待核实**——见 §外部依赖许可证清单）。

## ADR-0007：审计事件采用统一 sec_security_events 表，不迁移历史数据

- 状态：**建议（待批准）**
- 背景：任务书 C03 要求统一事件 Schema 与 trace 关联；现状事件散落于多表。
- 决策：新建统一事件表（trace_id/span_id/event_type/severity/payload_redacted/integrity_hash 链），新埋点全部写新表；旧表（activity 等）继续原用途，不做历史回填。
- 备选：(a) 回填历史——否决：成本高、收益低，旧数据保留只读即可；(b) 直接用 OTel collector——否决：无既有 OTel 基础设施，首期用表内 JSONB 保持 OTel 语义字段命名即可。
- 后果：查询层需要做"新旧两源"的时间线合并，或接受时间线从启用日起算。

## ADR-0008：流量记录增加脱敏配置，默认保持现状（明文），Phase 3 切换默认

- 状态：**建议（待批准）**
- 背景：任务书要求敏感字段脱敏；现状 `traffic/` 明文全量记录是渗透取证特性，直接改会破坏现有用户预期。
- 决策：新增 `traffic.redact_headers` 配置（默认关闭 = 现状），开启后对 Authorization/Cookie 等头做哈希化；默认切换留到 Phase 3 与审计体系一起发布，配迁移说明。
- 备选：立即默认脱敏——否决：破坏取证完整性承诺（README 明示 full capture）。
- 后果：在默认关闭期间，"凭据不进入普通日志"的验收仅对新增 sec_security_events 生效。

---

## 候选方案登记（Phase 1+ 决策）

| 主题 | 候选 | 倾向 | 决策时点 |
|---|---|---|---|
| Sigma 解析 | 自研 YAML 子集解析 vs 引入 github.com/br0-space/sigma 等第三方库 | 先自研最小子集（title/id/status/logsource/detection），避免重依赖 | Phase 1 |
| STIX 2.1 | 自研 JSON 结构 vs 引入 TAXII 客户端库 | 自研最小对象导入（indicator/observed-data），TAXII 留 Phase 6 | Phase 1 |
| 签名方案 | ed25519 静态公钥内置 vs Sigstore/cosign | ed25519 + 内置公钥（与 selfupdate 的校验思路一致） | Phase 5 |
| 队列 | PG SKIP LOCKED vs 引入 NATS/Redis | PG SKIP LOCKED（单节点、零新依赖） | Phase 4 |
| 对象存储 | 本地文件树（沿用 traffic/ 模式） | 本地文件树 + content_hash 索引 | Phase 1 |
| 前端 | 沿用 Next.js + 五语 messages | 新增 Security 板块页面，复用现有 i18n | Phase 1 |

---

## 外部依赖许可证清单（待核实项）

| 依赖 | 许可证 | 状态 |
|---|---|---|
| 本仓 artex-global | AGPL-3.0 | 已确认（`LICENSE`） |
| norma v0.4.4 | **未知** | 待核实（module cache 内有 `LICENSE` 文件可检查） |
| ArtexPot（任务书点名研究源） | 未核实 | Phase 1 前置任务，仅查证元数据，不复制内容 |
| beelzebub | 未核实 | 同上 |
| agentic-attack-detections | 未核实 | 同上 |
| go.mod 全部直接依赖 | 未逐一审计 | Phase 1 用 `go-licenses` 出报告 |

---

## Phase 1 最小可交付范围（对应任务书 §14 第 9 条）

**目标**：C01 情报中心 MVP 的垂直切片——"登记源 → 隔离导入 Sigma → 规范化 → 版本 → 审批 → 启用"，外加外部仓库许可证核实报告。

**文件改动计划（预估）**：

- 新增 `security/intel/`：source registry、import quarantine、Sigma 解析校验、规范化/去重、版本与状态机。
- 新增 `db/schema.sql` 章节：`sec_sources`、`sec_source_sync_runs`、`sec_detection_rules`、`sec_rule_versions`、`sec_threat_indicators`（均含 tenant_id，ADR-0005）。
- 新增 `server/security_intel.go`：`/api/v1/security/sources|rules|rules/{id}/approve` 等 handler（仅调 `security/intel` 接口）。
- 新增 `web/src/app/...security/` 最小页面：源列表 + 规则列表 + 审批按钮（五语文案）。
- 测试：`security/intel/` 单元测试（解析/去重/状态流转/审批）+ API 集成测试（沿用现有 `server/*_test.go` 模式）。
- 文档：`docs/security-evolution/03-data-model.md`、`04-api-spec.md`、`phases/phase-1-intelligence-hub.md`。

**验收测试**：
1. Sigma 文件导入 → 隔离区 → 校验通过 → 版本 v1 → 审批 → active；同内容二次导入不产生新版本（哈希去重）。
2. 不合规内容停留隔离区且不影响正式库。
3. 规则可禁用、可回滚到上一版本。
4. 每条记录可追溯 source/license/version/审批人/时间。
5. 许可证核实报告覆盖任务书点名的三个外部仓库 + norma。

**明确不做（Phase 1）**：STIX 导入、IOC 高级关联、TAXII/MISP、运行时消费规则（C02 联动属 Phase 2）、多租户放开。
