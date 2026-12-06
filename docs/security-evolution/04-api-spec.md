# 04 — API Spec（Phase 1 已落地）

统一前缀 `/api/v1/security`，全部走现有 JWT 鉴权（`server.requireAuth`）。写操作的 actor 取自 `X-Artex-Actor` 头，缺省 `admin`。

| 方法 | 路径 | 说明 |
|---|---|---|
| GET | `/sources` | 列出情报源 |
| POST | `/sources` | 登记情报源（名称冲突 409） |
| POST | `/sources/{id}/enabled` | 启用/停用 |
| POST | `/sources/{id}/sync` | 以操作者提供的文档批次启动一次同步运行 |
| GET | `/sources/{id}/sync-runs` | 同步运行历史 |
| POST | `/rules/import` | 导入单份 Sigma 文档到隔离区 |
| GET | `/imports?status=` | 隔离区列表（`pending`/`promoted`/`rejected`） |
| POST | `/imports/{id}/promote` | 提升为规则版本（重校验，一次性） |
| POST | `/imports/{id}/reject` | 拒绝（必须给理由） |
| GET | `/rules?status=` | 规则列表 |
| GET | `/rules/{id}` | 规则详情 + 版本列表 |
| GET | `/rules/{id}/versions/{version}` | 单版本正文 |
| POST | `/rules/{id}/transition` | 状态迁移（非法迁移 409） |
| POST | `/rules/{id}/rollback` | 回滚到指定版本（追加新版本） |
| GET | `/indicators?type=` | IOC 列表 |
| POST | `/indicators/import` | 批量导入/刷新 IOC |

## 错误语义

| 状态码 | 场景 |
|---|---|
| 400 | 请求体不合法、未知枚举值、内容超限、IOC 规范化失败 |
| 404 | 源 / 导入 / 规则 / 版本不存在 |
| 409 | 源重名、状态迁移非法、重复提升 |
| 500 | 数据库故障（不吞错，原样返回） |

## 安全约束

- Sigma 文档大小上限 `security/intel.MaxSigmaBytes`（256 KiB），在 handler 与解析器双层校验。
- 隔离区列表不返回正文，只有详情路径读取内容。
- 不存在任何"直接写 active"的入口：`active` 只能经 `validated → approved → active`。
