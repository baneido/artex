# 08 — RBAC 与双人审批（实现说明）

## 角色矩阵

| 能力 | viewer | auditor | operator | security_operator | approver | security_admin | admin |
|---|---|---|---|---|---|---|---|
| 读取控制台 / 安全数据 | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ |
| 任务、对话、资产等常规操作 | — | — | ✅ | ✅ | ✅ | ✅ | ✅ |
| 情报导入、规则编辑、实验室、验证结果 | — | — | — | ✅ | — | ✅ | ✅ |
| 审批、发布、密钥轮换、回归门禁 | — | — | — | — | ✅ | ✅ | ✅ |
| 用户与角色管理 | — | — | — | — | — | — | ✅ |

实现位置：

- 角色枚举与账号 CRUD：`db/users.go`、`db/schema.sql` 的 `sec_users`。
- JWT 身份与登录：`server/auth.go`；具名账号的 token 用该账号自己的口令哈希派生签名密钥，
  改密即吊销该账号的既有会话。
- 路由级权限：`server/rbac.go` 的 `requiredPermission` / `requirePermission`。它按
  `方法 + 路径` 判定能力，管理端新增接口默认要求 `operator` 以上，安全写接口要求
  `security_operator`，审批/发布要求 `approver`，用户管理只允许 `admin`。
- 审计 actor：`securityActor(r)` 从已验证 token 的上下文取用户名，不再使用常量或请求头。

## 双人审批

`sec_approvals` 记录 `(subject_kind, subject_id, actor, decision)`，唯一约束保证同一账号
无法投两票。审批流程：

1. `CountApprovers()` = 内置 ARTEX 管理员 + 启用的 `admin`/`security_admin`/`approver` 账号。
2. 只有 1 个审批人时保持单人审批，避免单管理员安装被锁死。
3. 有 2 个及以上审批人时：
   - 提案/验证计划作者不能审批自己的变更；
   - 第一位审批人通过后状态变为 `pending_approval`；
   - 第二位不同审批人通过后才变为 `approved`；
   - 任一审批人拒绝则直接 `rejected`。

发布与密钥轮换仍沿用 `approved` 状态门禁，因此双人审批在提案层就阻断了未获第二人同意的
发布。

## API

| 方法 | 路径 | 权限 |
|---|---|---|
| GET | `/api/auth/me` | 任意已登录 |
| GET | `/api/v1/security/users` | admin |
| POST | `/api/v1/security/users` | admin |
| PATCH | `/api/v1/security/users/{id}` | admin |
| POST | `/api/v1/security/users/{id}/password` | admin |
| DELETE | `/api/v1/security/users/{id}` | admin |

## 已知限制

- 没有第二个审批人时仍是单人审批；这是显式的兼容模式，不是“看起来像双人”。
- 审批本身没有有效期；例外有效期在工具/资产规则层实现（见 Phase 2）。
- 角色变更在下一次请求生效（token 不缓存角色，服务端每次读取账号），但没有细粒度的
  租户级 RBAC。
- 内置 ARTEX 账号不能被删除或降级；它是恢复入口。

## 验收

```
$ ARTEX_PG_DSN=... go test ./server -run 'TestRBACRoleEnforcement|TestDualApprovalRequiresTwoDistinctApprovers|TestUserCreationRejectsReservedAndPrivilegeEscalation'
$ ARTEX_PG_DSN=... go test ./server -count=1
$ cd web && npx tsc --noEmit
$ cd web && npm run check:i18n
```
