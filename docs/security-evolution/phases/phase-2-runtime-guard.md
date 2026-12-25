# Phase 2 — C02 Runtime Guard + §2.4 反诱捕（实现记录）

## 实现摘要

把任务书 §2.4 的风险评估接入已有的 `guard` 前置钩子，并落地三项运行时加固：

1. **多信号风险引擎**（`security/policy`）——命令文本、IOC、启用规则、工具权限漂移、凭据暴露五类信号聚合成可解释结论。
2. **凭据环境隔离**（`security/policy/isolate.go`）——启动时把敏感环境变量移出进程环境，Agent 的 shell 子进程无法读到。
3. **只读初始接触 + fail-closed**——运行策略可切换，失败时拒绝高风险操作。

## 文件变更清单

| 文件 | 内容 |
|---|---|
| `security/policy/assess.go` | 信号定义、聚合评分、处置映射（纯逻辑，无 I/O） |
| `security/policy/env.go` | 敏感变量识别（名单 + 后缀启发式） |
| `security/policy/isolate.go` | 进程环境剥离与 vault 读取 |
| `security/policy/*_test.go` | 单元测试 + 真实子进程泄露验证 |
| `guard/risk.go` | 评估器：信号采集、IOC/规则匹配、决策落库、缓存 |
| `guard/guard.go` | Pre/PostToolUse 接入、`RiskAssessor` 接口、quarantine 回调 |
| `db/security_policy.go` | `sec_policy_decisions` 读写、运行策略、active 规则查询 |
| `db/schema.sql` | 第 O 章 `sec_policy_decisions` |
| `server/security_runtime.go` | 策略读写、决策列表、风险汇总 |
| `server/manager.go`、`server/intercept.go` | 每个任务装配带风险引擎的 guard |
| `cmd/artex/main.go`、`config/config.go`、`agent/provider.go`、`server/auth.go` | 启动时隔离凭据，应用侧改走 vault |
| `web/.../threat-intel/page.tsx` | 新增「Runtime guard」页签 |
| `web/messages/*.json` | 五语文案 |
| `screenshots/en/runtime-guard.png` | 真实截图 |

## 验收对照（任务书 §2.4.5）

| 验收项 | 结果 |
|---|---|
| 恶意指令/凭据诱饵/越权工具请求触发控制 | ✅ 单测覆盖 credential_read / env_dump / exfil chain / tool_drift |
| 单一弱信号不直接判定 | ✅ `TestAssessSingleWeakSignalStaysLow`：单个 medium 信号停在 medium，不阻断 |
| High/Critical 真正暂停或阻断 | ✅ `TestGuardBlocksOnCriticalWithoutDB`、`TestGuardBlocksWriteInReadOnlyMode` |
| 目标内容不能扩大授权范围 | ✅ 只读模式由服务端策略决定，工具无法改写 |
| 本地凭据无法被目标侧读取 | ✅ `TestIsolateCredentialsHidesSecretsFromChildProcesses` 用真实 `sh` 子进程断言 |
| 每次判断可追溯规则版本、证据、策略决策 | ✅ `sec_policy_decisions` 存 signals + policy_version |
| 误报复核、例外有效期、撤销 | ✅ 例外有效期：拦截规则与资产规则可设 `expires_at`，到期即停止匹配；撤销=禁用/删除规则 |
| 检测组件失效时高风险不 fail-open | ✅ 策略默认 `fail_closed=true` |

## 测试结果

```
$ go test ./security/policy            ok
$ go test ./guard                      ok
$ ARTEX_PG_DSN=... go test ./db -run 'TestRuntimePolicy|TestPolicyDecision|TestActiveRulesForRuntime'   ok
$ ARTEX_PG_DSN=... go test ./server -run TestSecurityRuntimePolicyAndDecisionsAPI                      ok
$ cd web && npx tsc --noEmit           ok
$ cd web && npm run check:i18n         ok（五语一致）
$ cd web && npm run build:static       ok
$ CGO_ENABLED=0 go build -tags embedui ok
```

## 已知限制

1. **沙箱未落地**：Bash 仍在宿主机执行，本轮只做了凭据环境隔离，没有容器级隔离。
2. **网络出口白名单只覆盖 HTTP(S)**：强制模式下代理在连接前拒绝未授权主机（见
   `07-sandbox-and-egress.md`）；直接的 `nc` / `ssh` / DNS 不经代理，仍不受约束。
3. **人工放行的有效期**：一次性 `allow` 规则支持 `expires_at`，到期后不再匹配（无需重启或清缓存）；
   但单次“ask→放行”的审批记录本身仍是一次性的，不会自动转成带期限的规则。
4. **Sigma 运行时匹配仅支持 `|contains` 字面量**：其他选择器形态不参与运行时匹配，避免误判。
5. **凭据隔离在进程启动时一次性完成**：运行期新增的环境变量不在保护范围内。

## 安全影响分析

- 风险评估只读、可解释；每次判断落库，失败时记录日志而非静默。
- 凭据隔离减少了「目标诱导 Agent 执行 `env`」这一最直接的泄露路径。
- fail-closed 默认开启，评估组件失效时高风险操作被拒绝。
- 新增策略读写 API 走现有 JWT 鉴权。

## 回滚说明

- 关闭 `sec_risk_engine_enabled` 即回到 Phase 1 行为（仍保留拦截规则与审批）。
- 移除 `main.go` 的 `policy.IsolateCredentials()` 即恢复原环境变量行为。
- `sec_policy_decisions` 为独立表，可直接删除，不影响既有数据。
