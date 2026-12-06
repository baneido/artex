# Phase 6 — C06 回归门禁与版本差异（实现记录）

## 实现摘要

补上 C06 发布链路缺失的两项：

1. **回归门禁**：发布前**现场重跑**全部启用的实验室场景。任一场景未通过，发布被拒绝，
   并把这次门禁结果（总数 / 失败数 / 失败明细）落库，形成证据。
2. **版本差异**：比较相邻两个发布包**被签名的原始载荷**，而不是建议当前的（可编辑）文本。

同时修正了一个真实缺陷：此前验签是用建议的**当前内容**重建载荷，
一旦审阅者事后编辑建议，历史发布就会验签失败。现在发布时把签名载荷原样存库
（`sec_release_packages.payload`），验签与差异都基于这份存证。

## 关键设计

| 点 | 理由 |
|---|---|
| 门禁**每次重新运行**场景 | 用"上次运行结果"等于让几周前的通过为今天的改动背书 |
| 门禁失败也落库 | 被拒绝的发布同样需要可审计的证据 |
| 门禁同时校验 action 与 risk | 防止"因为错误原因被拦截"也算通过（沿用 Phase 4 语义） |
| 差异比较存证载荷 | 节点校验的就是这份字节；比较建议文本会与真实发布不一致 |
| 历史发布无载荷时显式提示 | 不回填、不猜基线，避免伪造差异 |

## API

| 方法 | 路径 | 说明 |
|---|---|---|
| POST | `/api/v1/security/proposals/{id}/gate` | 主动评估门禁（不发布） |
| GET | `/api/v1/security/proposals/{id}/gate` | 最近一次门禁结果 |
| GET | `/api/v1/security/releases/{id}/diff` | 与上一版本的差异（含 `from_available`） |
| GET | `/api/v1/security/releases/{id}/package` | 节点可下载的签名包（payload + 签名 + 公钥 + 哈希） |

## 节点侧验签后加载

发布包现在携带**启用规则快照**（`payload.rules`），不再只是建议元数据。
节点拿到 `/package` 的输出后，用 `artex-release` 校验并落盘：

```
artex-release -package release-v3.json -dir /etc/artex/rules   # 验签 → 原子写入
artex-release -package release-v3.json -verify                 # 只验签，不写盘
```

验签与哈希校验在**任何写入之前**完成；签名或哈希不匹配时目录保持原样、退出码非零。
文件名由 `external_id` 白名单化，路径穿越（`../`）无法逃出目标目录。

## 测试

```
$ go test ./server -run 'TestRegressionGate|TestReleaseDiff|TestSecurityEvolution'
--- PASS: TestSecurityEvolutionLifecycle
--- PASS: TestRegressionGateBlocksReleaseWhenScenarioRegresses
--- PASS: TestReleaseDiffComparesSignedPayloads
```

`TestRegressionGateBlocksReleaseWhenScenarioRegresses` 会先注入一个必然失败的场景，
断言发布返回 409 且门禁记录为 `fail`；移除该场景后同一建议可正常发布。

## 端到端验证（真实实例）

一次完整链路：验证计划 → 导入结果（检出率 66.7%、误报 100%）→ 自动生成 2 条发现 →
对「Detection gap」与「False positive」各建建议 → 审批 → 门禁 `pass` → 发布 v1、v2 →
`v1 → v2` 差异正确列出 `change_summary / test_plan / rollback_plan / finding_id`。

## 已知限制

- 门禁只覆盖**实验室场景**；尚未把 C05 验证计划的回归结果纳入门禁（当前可作为第二步扩展）。
- 门禁是同步执行，场景很多时会拉长发布请求耗时；尚未做异步任务化。
- 节点侧加载只覆盖**启用规则正文**；策略包（policy bundle）与证书轮换尚未纳入同一载荷。
