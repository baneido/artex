# 07 — 运行隔离与出站控制（实现边界）

本文件说明**已经强制生效的控制**、**仍然依赖部署的边界**，以及为什么这样取舍。

## 已强制（代码层，可测试）

| 控制 | 位置 | 行为 |
|---|---|---|
| 出站白名单 | `traffic/egress.go` + `sink.Request` | 强制模式下，代理在**建立连接前**返回 403；匹配精确主机、`.suffix`、CIDR、IP、`*`。覆盖 Bash（经 `HTTP_PROXY`）与 `WebFetch`（经记录代理）。 |
| 出站拒绝留痕 | `server/manager.go` 的 `OnEgressBlock` | 每次拒绝写一条 `sec_policy_decisions`（tool=egress）与一条审计事件。 |
| 搜索旁路封堵 | `guard.preToolUse` | 强制模式下，`web_search` 走独立出口、不经代理，因此直接拒绝，除非白名单为 `*`。 |
| 主机逃逸信号 | `security/policy/assess.go` | `/var/run/docker.sock`、`/proc/1/root`、`/proc/*/environ`、`nsenter`、`mount --bind`、`chroot /` 单独命中即 critical → quarantine。 |
| 凭据环境隔离 | `security/policy/isolate.go` | 敏感变量在启动时移出进程环境；已用真实子进程断言。 |
| 只读初始接触 | 运行策略开关 | 非只读白名单工具一律拦截。 |
| fail-closed | 运行策略开关（默认开） | 评估失败时高风险操作被拒绝。 |

## 仍然依赖部署（代码无法单独保证）

1. **内核级沙箱**：ARTeX 把 Bash 作为宿主机进程执行。真正的每任务容器/命名空间隔离尚未实现；
   当前隔离来自"ARTeX 自身跑在容器里"这一部署事实。加固覆盖层见
   [`docker-compose.hardened.yml`](../../docker-compose.hardened.yml)（只读根文件系统、`cap_drop: ALL`、
   `no-new-privileges`、/tmp tmpfs）。
2. **非 HTTP 出站**：白名单只作用于 HTTP(S) 代理通道。强制模式下，guard 会拒绝命令首段为
   `nc`/`ncat`/`socat`/`ssh`/`scp`/`telnet`/`dig`/`nslookup`/`host` 的 Bash 调用；这是对明显旁路的
   拦截，不是内核级强制，仍需宿主/容器网络策略兜底（如 `--network` 内部网络 + 正向代理）。
3. **LLM 出口**：模型调用走独立 HTTP 客户端，不受代理白名单约束；若需要，应在部署层限制。
4. **文件系统隔离**：未做 mount 级隔离；仅对已知敏感路径做策略拦截（`/etc/shadow`、`~/.ssh` 等）。
5. **凭据撤销 / Kill Switch**：已提供紧急停止——冻结全部工具调用、暂停所有非终态任务并吊销全部会话
   （token epoch）；仍然没有“撤销某个外部凭据/隔离某台节点”的通道。

## 为什么不做"看起来像沙箱"的假隔离

任务书要求"未授权目标和越权工具调用可被阻断"并且"检测组件失效时高风险不 fail-open"。
一个只在 UI 上显示"已沙箱"、实际仍以宿主机权限执行的设计，会让操作者高估安全性。
因此这里选择：**能强制的强制（出站白名单、主机逃逸拦截、凭据剥离），不能强制的明确写清楚**。

## 验收参考

```
$ go test ./traffic -run 'TestEgress|TestSink'     # 白名单匹配与 403 短路
$ go test ./security/policy                        # 主机逃逸/凭据/内容信号
$ go test ./guard                                  # web_search 旁路封堵
```
