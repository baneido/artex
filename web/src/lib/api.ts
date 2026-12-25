// Real backend client. /api/* is proxied to the Go backend (next.config rewrites).
// Returns the domain types in lib/types.ts. Shapes match the backend handlers;
// a few fields the backend serializes differently (e.g. created_at as a unix int)
// are passed through and formatted at the call site.

import type { ChatMention } from "@/lib/chat-mentions";
import { MOCK } from "@/lib/mock/enabled";
import { mockHandle, mockTaskFileURL } from "@/lib/mock/handler";
import type {
  ActiveFindingRetest,
  Activity,
  Agent,
  AgentDetail,
  AgentTrigger,
  ArchiveBatchItem,
  Asset,
  AssetAuthEntry,
  AssetInterceptRule,
  AssetInterceptRuleInput,
  Audit,
  AuditHealth,
  BatchCategoryItem,
  BatchControlItem,
  ChainVerification,
  ChatAttachment,
  CommandRecord,
  Company,
  CompanyScopeMutation,
  CompanyScopeRule,
  Conversation,
  ConvTokenSummary,
  CoverageAssetRefs,
  CoverageGraphData,
  CredentialTrafficDetail,
  DailyTokenBucket,
  DeleteTaskOptions,
  DeleteTaskResult,
  DetectionRule,
  Edge,
  EgressReport,
  EvidenceBodyPreview,
  ExplorationNodePage,
  ExplorationNodeQuery,
  Finding,
  FindingAssetTree,
  FindingCaseDetail,
  FindingCasePage,
  FindingCaseReviewRun,
  FindingDeepenResponse,
  FindingGroupsPage,
  FindingQuery,
  FindingRetest,
  FindingStats,
  FindingStatus,
  FindingsPage,
  FindingTraffic,
  FindingTrafficDetail,
  IntelligencePage,
  IntentAsset,
  InterceptApprovalFilter,
  InterceptApprovalPage,
  InterceptApprovalRow,
  InterceptDetail,
  InterceptPending,
  InterceptPendingSummary,
  InterceptRule,
  JudgeConfig,
  JudgeUsage,
  LabRun,
  LabScenario,
  LabSummary,
  LLMPoolStatus,
  LLMProfile,
  LLMRecordDetail,
  LLMRecordItem,
  LLMRetryOverride,
  LLMRetryPolicy,
  LLMTask,
  LocalGateway,
  MCPServer,
  MCPTool,
  MissingSkill,
  ModelTokenStat,
  NotificationChannel,
  NotificationDelivery,
  NotificationFilter,
  NotificationMeta,
  PolicyDecision,
  PolicyDecisionSummary,
  PromptVar,
  PromptVersion,
  ProxyPoolEntry,
  ProxySwitchLog,
  RepeaterSendRequest,
  RepeaterSendResponse,
  RegressionGate,
  ReleaseDiff,
  ReleaseKeyStatus,
  ReleasePackage,
  RuleImport,
  RuleStatus,
  RuleVersion,
  RuntimePolicy,
  SecurityEvent,
  SecurityFinding,
  SecurityRole,
  SecuritySource,
  SecurityUser,
  SessionTokenUsage,
  Settings,
  Severity,
  SkillCall,
  SkillItem,
  SourceSyncRun,
  SSProject,
  SSTask,
  Stats,
  SystemMetrics,
  StixImportResult,
  Task,
  TaskArchive,
  TaskArchivePage,
  TaskAssetMutation,
  TaskAssetScopeMutation,
  TaskCategory,
  TaskConstraint,
  TaskFileListing,
  TaskGoal,
  TaskIntelligence,
  TaskLLMResolutions,
  TaskNode,
  TaskSchedule,
  TaskScopeRow,
  TaskTemplate,
  TaxiiCollection,
  ThreatIndicator,
  TokenTotal,
  TokenUsage,
  Tool,
  ToolStat,
  TrafficDetail,
  TrafficEvidenceRef,
  TrafficEvidenceRole,
  TrafficHost,
  TrafficResp,
  UpdateCheck,
  UpdateSettings,
  UpgradeProposal,
  UsageStats,
  ValidationPlan,
  ValidationReport,
  ValidationRun,
  WorkspaceFile,
  WorkspaceListing,
} from "@/lib/types";

/**
 * Read a download name from Content-Disposition. RFC 5987's filename* is
 * preferred because it preserves UTF-8 names; older filename remains the
 * fallback for clients that do not understand it.
 */
export function downloadFilename(contentDisposition: string, fallback: string): string {
  const encoded = contentDisposition.match(/(?:^|;)\s*filename\*\s*=\s*UTF-8''([^;]+)/i)?.[1];
  if (encoded) {
    try {
      return decodeURIComponent(encoded.replace(/^"|"$/g, ""));
    } catch {
      // Fall through to the legacy token when a malformed header is received.
    }
  }
  const legacy = contentDisposition.match(/(?:^|;)\s*filename\s*=\s*(?:"([^"]*)"|([^;\s]+))/i);
  return (legacy?.[1] ?? legacy?.[2] ?? fallback).trim() || fallback;
}

function getToken(): string | null {
  if (typeof window === "undefined") return null;
  return localStorage.getItem("artex_token");
}

let basicAuthReloading = false;
let basicAuthProbe: Promise<void> | null = null;

// Renew the outer gate through a page navigation, where the browser can send
// Basic credentials without replacing an API request's Bearer authorization.
// Keep the admin token and collapse concurrent failures into one reload.
export async function apiFetch(input: string, init?: RequestInit): Promise<Response> {
  if (basicAuthReloading) throw new Error("Access verification has expired; verifying again");
  const response = await fetch(input, init);
  if (basicAuthReloading) throw new Error("Access verification has expired; verifying again");
  if (response.status === 401 && response.headers.get("X-Artex-Auth") === "basic") {
    basicAuthReloading = true;
    window.location.reload();
    throw new Error("Access verification has expired; verifying again");
  }
  return response;
}

export interface BackupStatus {
  // A backup that has been uploaded and will be restored on restart.
  pending: boolean;
  // Result of the restore performed during this startup; null when no restore ran.
  last_restore: {
    id?: string;
    applied: boolean;
    error?: string;
    at: string;
    source_version?: string;
    backup_created_at?: string;
  } | null;
}

export type McpServerScope = "read" | "task:create" | "task:control";

export interface McpServerSettings {
  enabled: boolean;
  path: string;
  basic_auth_enabled: boolean;
  allowed_ips: string[];
  trusted_proxies: string[];
  // Source address of the current admin request, resolved by the server with the same rules as /mcp.
  client_ip?: string;
}

export interface McpServerToken {
  id: number;
  name: string;
  token_prefix: string;
  scopes: McpServerScope[];
  company_ids: number[];
  max_active_tasks: number;
  max_tasks_per_hour: number;
  expires_at: string | null;
  last_used_at: string | null;
  revoked_at: string | null;
  created_at: string;
}

export interface McpServerTokenInput {
  name: string;
  scopes: McpServerScope[];
  company_ids: number[];
  max_active_tasks: number;
  max_tasks_per_hour: number;
  expires_in_days: number;
}

export interface McpServerAuditEntry {
  id: number;
  token_id: number;
  token_name: string;
  tool: string;
  args: string;
  ok: boolean;
  result: string;
  remote_addr: string;
  duration_ms: number;
  created_at: string;
}

export class ApiError extends Error {
  constructor(
    message: string,
    public readonly code?: string,
    public readonly params?: Record<string, unknown>,
  ) {
    super(message);
    this.name = "ApiError";
  }
}

export async function http<T>(path: string, init?: RequestInit): Promise<T> {
  if (MOCK) return mockHandle<T>(init?.method ?? "GET", path, init?.body ?? null);
  const token = getToken();
  const r = await apiFetch(`/api${path}`, {
    ...init,
    headers: {
      ...(init?.body ? { "Content-Type": "application/json" } : {}),
      ...(token ? { Authorization: `Bearer ${token}` } : {}),
      ...(init?.headers as Record<string, string> | undefined),
    },
  });
  if (!r.ok) {
    const fallback = r.status === 401 ? "Unauthorized" : `${init?.method ?? "GET"} ${path}: ${r.status}`;
    let message = fallback;
    let code: string | undefined = r.status === 401 ? "unauthorized" : undefined;
    let params: Record<string, unknown> | undefined;
    try {
      const payload = (await r.json()) as { error?: unknown; code?: unknown; params?: unknown };
      if (typeof payload.error === "string" && payload.error.trim()) {
        message = payload.error.trim();
      }
      if (typeof payload.code === "string") code = payload.code;
      if (payload.params && typeof payload.params === "object" && !Array.isArray(payload.params)) {
        params = payload.params as Record<string, unknown>;
      }
    } catch {
      // Keep the status-based fallback for empty or non-JSON error responses.
    }
    if (r.status === 401 && typeof window !== "undefined") {
      localStorage.removeItem("artex_token");
      document.cookie = "artex_token=; path=/; max-age=0";
      window.location.href = "/login";
    }
    throw new ApiError(message, code, params);
  }
  if (r.status === 204) return undefined as T;
  return r.json();
}

// sseUrl builds a URL for Server-Sent Events streams.
//
// Production (static export / Docker): the Go backend serves the web UI *and* the
// SSE streams on the same port, so we default to a same-origin (relative) URL.
// This is what makes reverse-proxy deploys work: a page loaded from
// https://<domain>/ connects to https://<domain>/api/..., which the proxy forwards
// to the backend — no need to expose :8787 publicly. Hardcoding :8787 here used to
// break exactly that (https://<domain>:8787/... is unreachable when only 443 is open).
//
// Dev (next dev): SSE must NOT go through the Next.js `/api` rewrite — that proxy
// buffers the streamed response, so event frames never reach the browser (the
// EventSource opens but receives 0 messages). So in dev only we connect straight
// to the Go backend on :8787, whose CORS is open.
//
// Override either default with NEXT_PUBLIC_SSE_BASE (set it to "" to force same-origin).
// Token is appended as ?token= because SSE can't carry cookies cross-origin.
// mockReport returns a canned Markdown report for the demo.
function mockReport(_task?: string): string {
  return `# ARTEX penetration test report — Acme Corp

## Overview
- Scope: acme.com (including www / admin / api / shop / vpn subdomains)
- Confirmed findings: 6 (3 high · 3 medium · 2 low)
- Engine mode: exploring

## Key findings
1. **[High] Default admin credentials** admin.acme.com admin/admin123 → full takeover of the admin panel.
2. **[High] SQL injection** www.acme.com/search?q= → can read the acme_prod database.
3. **[High] IDOR** api.acme.com/v1/orders?id= → unauthorized access to other users' orders (including phone/address).
4. **[Medium] Reflected XSS**, **exposed .git source code**, **no login rate limiting**.

## Recommendations
- Enforce password changes + MFA on the admin panel, and ban default credentials.
- Use parameterized queries and output encoding for the search endpoint.
- Add object-level authorization checks (IDOR) to the API and rotate to a strong JWT secret.

> (demo) This report is generated from mock data and is for UI demonstration only.`;
}

export function sseUrl(path: string): string {
  const base =
    process.env.NEXT_PUBLIC_SSE_BASE ??
    (process.env.NODE_ENV !== "production" && typeof window !== "undefined"
      ? `${window.location.protocol}//${window.location.hostname}:8787`
      : "");
  const token = getToken();
  const sep = path.includes("?") ? "&" : "?";
  return token ? `${base}${path}${sep}token=${encodeURIComponent(token)}` : `${base}${path}`;
}

export function openSSE(path: string): EventSource {
  const url = sseUrl(path);
  const target = new URL(url, window.location.href);
  // Same-origin streams already send cookies. Only opt into cross-port cookies
  // for the local Next/Go dev pair; keep custom remote SSE endpoints unchanged.
  const local = ["localhost", "127.0.0.1", "[::1]"].includes(target.hostname);
  const source = new EventSource(url, { withCredentials: local && target.hostname === window.location.hostname });
  source.addEventListener("error", () => {
    // EventSource hides the response status. Probe a same-origin auth endpoint
    // to distinguish an expired gate from an ordinary stream/network failure.
    if (basicAuthProbe !== null || basicAuthReloading) return;
    basicAuthProbe = apiFetch("/api/auth/status", { cache: "no-store" })
      .then(() => undefined)
      .catch(() => undefined)
      .finally(() => {
        basicAuthProbe = null;
      });
  });
  return source;
}

const get = <T>(p: string) => http<T>(p);
const post = <T>(p: string, body?: unknown) =>
  http<T>(p, { method: "POST", body: body ? JSON.stringify(body) : undefined });
const put = <T>(p: string, body?: unknown) =>
  http<T>(p, { method: "PUT", body: body ? JSON.stringify(body) : undefined });
const patch = <T>(p: string, body?: unknown) =>
  http<T>(p, { method: "PATCH", body: body ? JSON.stringify(body) : undefined });
const del = <T>(p: string, body?: unknown) =>
  http<T>(p, { method: "DELETE", body: body ? JSON.stringify(body) : undefined });

// Go serializes nil slices as JSON null — coerce to [].
const arr = <T>(x: T[] | null | undefined): T[] => x ?? [];

// Empty Go slices can arrive as null from older servers. Keep proxy-pool
// consumers safe across initial load, import, and health-check refreshes.
function normalizeProxyPool<T extends { entries: ProxyPoolEntry[]; switch_log: ProxySwitchLog[] }>(pool: T): T {
  return { ...pool, entries: arr(pool.entries), switch_log: arr(pool.switch_log) };
}

const tq = (task?: string, sep: "?" | "&" = "?") => (task ? `${sep}task=${encodeURIComponent(task)}` : "");

// findingFilterParams serializes the findings-page filters into a query string. The list / groups /
// asset tree / export all share it; new filters are added only here (the backend parses only this).
function findingFilterParams(q: Omit<FindingQuery, "page" | "pageSize">): URLSearchParams {
  const p = new URLSearchParams();
  if (q.severity && q.severity !== "all") p.set("severity", q.severity);
  if (q.status && q.status !== "all") p.set("status", q.status);
  if (q.vulnclass && q.vulnclass !== "all") p.set("vulnclass", q.vulnclass);
  if (q.task && q.task !== "all") p.set("task_id", q.task);
  if (q.query?.trim()) p.set("q", q.query.trim());
  if (q.sort) p.set("sort", q.sort);
  if (q.timeDirection) p.set("time_direction", q.timeDirection);
  if (q.from) p.set("from", q.from);
  if (q.to) p.set("to", q.to);
  if (q.assetScope) p.set("asset_scope", q.assetScope);
  return p;
}

function interceptPageQuery(page: number, size: number, filter: InterceptApprovalFilter) {
  const query = new URLSearchParams({ page: String(page), size: String(size) });
  if (filter.status) query.set("status", filter.status);
  if (filter.decision_source) query.set("decision_source", filter.decision_source);
  if (filter.q?.trim()) query.set("q", filter.q.trim());
  if (filter.from) query.set("from", filter.from);
  if (filter.to) query.set("to", filter.to);
  return query.toString();
}

export type ScheduleInput = {
  name: string;
  enabled?: boolean;
  timezone_mode?: "beijing" | "system";
  schedule_type: "once" | "weekly";
  run_date?: string;
  end_date?: string;
  weekdays?: number[];
  start_time: string;
  end_time?: string;
  start_immediately?: boolean;
  task_ids: number[];
};

function schedulePayload(input: ScheduleInput) {
  return {
    name: input.name,
    enabled: input.enabled ?? true,
    timezone_mode: input.timezone_mode ?? "beijing",
    schedule_type: input.schedule_type,
    run_date: input.run_date ?? "",
    end_date: input.end_date ?? "",
    weekdays: input.weekdays ?? [],
    start_time: input.start_time,
    end_time: input.end_time ?? "",
    start_immediately: input.start_immediately ?? false,
    task_ids: input.task_ids,
  };
}

export const api = {
  // The health check sits behind the optional Basic Auth and returns no application name or version;
  // the version is only available to signed-in admins.
  health: () => get<{ ok: boolean }>("/health"),
  version: () => http<{ version: string }>("/version", { cache: "no-store" }),
  systemMetrics: () => get<SystemMetrics>("/system/metrics"),

  // ---- one-click backup / restore ----
  backupStatus: () => get<BackupStatus>("/system/backup/status"),
  // A backup package can be several GB: like task file downloads, verify the login with HEAD first,
  // then hand it to the browser to write straight to disk (cookie auth) without reading it into memory.
  downloadBackup: async () => {
    if (MOCK) throw new ApiError("Backup and restore are not available in the demo", "demo_backup_disabled");
    const token = getToken();
    const response = await apiFetch("/api/system/backup/export", {
      method: "HEAD",
      headers: token ? { Authorization: `Bearer ${token}` } : {},
    });
    if (!response.ok) {
      const code = response.headers.get("X-Artex-Error-Code") ?? (response.status === 409 ? "backup_busy" : undefined);
      throw new ApiError(`HEAD /system/backup/export: ${response.status}`, code);
    }
    const a = document.createElement("a");
    a.href = "/api/system/backup/export";
    document.body.appendChild(a);
    a.click();
    a.remove();
  },
  restoreBackup: (file: File) =>
    http<{ ok: boolean; restore_id: string; version: string; created_at: string }>("/system/backup/restore", {
      method: "POST",
      body: file,
      headers: { "Content-Type": "application/octet-stream" },
    }),

  // ---- auth ----
  authStatus: () => get<{ initialized: boolean }>("/auth/status"),
  me: () => get<{ username: string; role: SecurityRole }>("/auth/me"),
  login: (username: string, password: string) => post<{ token: string }>("/auth/login", { username, password }),
  initPassword: (password: string) => post<{ token: string }>("/auth/init", { password }),
  changePassword: (oldPassword: string, newPassword: string) =>
    post<{ ok: boolean }>("/auth/change-password", { old_password: oldPassword, new_password: newPassword }),

  // ---- RBAC users (admin only) ----
  securityUsers: () => get<{ users: SecurityUser[]; roles: SecurityRole[]; builtin: string }>("/v1/security/users"),
  createSecurityUser: (input: { username: string; password: string; role: SecurityRole }) =>
    post<SecurityUser>("/v1/security/users", input),
  updateSecurityUser: (id: number, input: { role: SecurityRole; enabled: boolean }) =>
    patch<SecurityUser>(`/v1/security/users/${id}`, input),
  resetSecurityUserPassword: (id: number, password: string) =>
    post<{ ok: boolean }>(`/v1/security/users/${id}/password`, { password }),
  deleteSecurityUser: (id: number) => del<{ deleted: number }>(`/v1/security/users/${id}`),

  // ---- tasks ----
  tasks: () =>
    get<{ tasks: Task[]; active: string }>("/tasks").then((r) => ({ tasks: arr(r.tasks), active: r.active ?? "" })),
  task: (id: string) => get<Task>(`/tasks/${encodeURIComponent(id)}`),
  createTask: (input: {
    name?: string;
    remark?: string;
    categoryId?: number;
    description: string;
    goal: string;
    llmProfileIds?: number[];
    sourceTaskIds?: string[];
    companyIds?: number[];
    timeoutSeconds?: number;
    noResultSeconds?: number;
    noResultMinFindings?: number;
    noResultMinSeverity?: "" | "low" | "medium" | "high" | "critical";
    seedFirstIntent?: boolean;
    planHeartbeatSeconds?: number;
    shareGlobalAssets?: boolean;
    coverageEnabled?: boolean;
    workerCount?: number;
    interceptRules?: AssetInterceptRuleInput[];
    schedule?: ScheduleInput;
  }) =>
    post<Task>("/tasks", {
      name: input.name ?? "",
      remark: input.remark ?? "",
      category_id: input.categoryId ?? null,
      description: input.description,
      goal: input.goal,
      llm_profile_ids: input.llmProfileIds ?? [],
      source_task_ids: input.sourceTaskIds ?? [],
      company_ids: input.companyIds ?? [],
      timeout_seconds: input.timeoutSeconds ?? 0,
      no_result_seconds: input.noResultSeconds ?? 0,
      no_result_min_findings: input.noResultMinFindings ?? 1,
      no_result_min_severity: input.noResultMinSeverity ?? "",
      seed_first_intent: input.seedFirstIntent ?? false,
      plan_heartbeat_seconds: input.planHeartbeatSeconds ?? 0, // 0 = backend normalizes to default 600 (10min)
      share_global_assets: input.shareGlobalAssets ?? false,
      coverage_enabled: input.coverageEnabled ?? true, // on by default; false = disable the asset coverage feature
      worker_count: input.workerCount ?? 0, // 0 = use the global default workers
      intercept_rules: input.interceptRules ?? [], // task-level asset intercept rules
      schedule: input.schedule ? schedulePayload(input.schedule) : undefined,
    }),
  schedules: () => get<{ schedules: TaskSchedule[] }>("/schedules").then((r) => arr(r.schedules)),
  renameSchedule: (id: number, name: string) => patch<TaskSchedule>(`/schedules/${id}/metadata`, { name }),
  updateScheduleRemark: (id: number, remark: string) => patch<TaskSchedule>(`/schedules/${id}/remark`, { remark }),
  schedule: (id: number) => get<TaskSchedule>(`/schedules/${id}`),
  createSchedule: (input: ScheduleInput) => post<TaskSchedule>("/schedules", schedulePayload(input)),
  updateSchedule: (id: number, input: ScheduleInput) => patch<TaskSchedule>(`/schedules/${id}`, schedulePayload(input)),
  deleteSchedule: (id: number) => del<{ ok: boolean }>(`/schedules/${id}`),
  pauseSchedule: (id: number) => post<{ ok: boolean }>(`/schedules/${id}/pause`, {}),
  resumeSchedule: (id: number) => post<{ ok: boolean }>(`/schedules/${id}/resume`, {}),
  runScheduleNow: (id: number) =>
    post<{ ok: boolean; started: number; errors?: string[] }>(`/schedules/${id}/run-now`, {}),
  taskCategories: () => get<{ categories: TaskCategory[] }>("/task-categories").then((r) => arr(r.categories)),
  updateTask: (
    id: string,
    input: { name?: string; pinned?: boolean; remark?: string; share_global_assets?: boolean; worker_count?: number },
  ) => patch<Task>(`/tasks/${id}`, input),
  renameTask: (id: string, name: string) => patch<Task>(`/tasks/${id}`, { name }),
  pinTask: (id: string, pinned: boolean) => patch<Task>(`/tasks/${id}`, { pinned }),
  createTaskCategory: (name: string) => post<TaskCategory>("/task-categories", { name }),
  renameTaskCategory: (id: number, name: string) => patch<TaskCategory>(`/task-categories/${id}`, { name }),
  deleteTaskCategory: (id: number) => del<{ deleted: number }>(`/task-categories/${id}`),
  updateTaskCategory: (taskId: string, categoryId?: number) =>
    patch<Task>(`/tasks/${taskId}/category`, { category_id: categoryId ?? null }),
  // categoryId omitted/undefined = remove from category (backend receives null)
  updateTasksCategory: (taskIds: string[], categoryId?: number) =>
    post<{ items: BatchCategoryItem[]; category: TaskCategory | null }>("/tasks/category/batch", {
      task_ids: taskIds,
      category_id: categoryId ?? null,
    }),
  taskTemplates: () => get<{ templates: TaskTemplate[] }>("/task-templates").then((r) => arr(r.templates)),
  createTaskTemplate: (
    input: Pick<
      TaskTemplate,
      "name" | "description" | "goal" | "remark" | "category_id" | "intercept_rules" | "worker_count"
    >,
  ) => post<TaskTemplate>("/task-templates", input),
  updateTaskTemplate: (
    id: number,
    input: Partial<
      Pick<
        TaskTemplate,
        "name" | "description" | "goal" | "remark" | "category_id" | "intercept_rules" | "worker_count"
      >
    >,
  ) => patch<TaskTemplate>(`/task-templates/${id}`, input),
  deleteTaskTemplate: (id: number) => del<{ deleted: number }>(`/task-templates/${id}`),
  updateTaskLLMProfiles: (id: string, llmProfileIds: number[], activeLLMProfileId?: number) =>
    put<{
      id: string;
      llm_profile_ids: number[];
      active_llm_profile_id?: number;
      llm_failover_state: string;
      reopened_intents: number;
      switch_event?: Activity;
    }>(`/tasks/${id}/llm`, {
      llm_profile_ids: llmProfileIds,
      active_llm_profile_id: activeLLMProfileId ?? null,
    }),
  deleteTask: (id: string, options: DeleteTaskOptions) => del<DeleteTaskResult>(`/tasks/${id}`, options),
  controlTask: (id: string, action: "pause" | "resume") =>
    post<{ id: string; paused: boolean; queued: boolean; status: string }>(`/tasks/${id}/control`, { action }),
  controlTasksBatch: (taskIds: string[], action: "pause" | "resume") =>
    post<{ items: BatchControlItem[] }>("/tasks/control/batch", { task_ids: taskIds, action }),
  taskArchives: (input?: { page?: number; size?: number; q?: string; state?: string }) => {
    const query = new URLSearchParams();
    query.set("page", String(input?.page ?? 1));
    query.set("size", String(input?.size ?? 20));
    if (input?.q) query.set("q", input.q);
    if (input?.state) query.set("state", input.state);
    return get<TaskArchivePage>(`/task-archives?${query.toString()}`).then((response) => ({
      ...response,
      items: arr(response.items),
    }));
  },
  taskArchive: (id: number) => get<TaskArchive>(`/task-archives/${id}`),
  archiveTask: (id: string) => post<TaskArchive>(`/tasks/${id}/archive`),
  archiveTasks: (taskIds: string[]) =>
    post<{ items: ArchiveBatchItem[] }>("/tasks/archive/batch", { task_ids: taskIds }),
  restoreTaskArchive: (id: number) => post<TaskArchive>(`/task-archives/${id}/restore`),
  restoreTaskArchives: (archiveIds: number[]) =>
    post<{ items: ArchiveBatchItem[] }>("/task-archives/restore/batch", { archive_ids: archiveIds }),
  deleteTaskArchive: (id: number) => del<TaskArchive>(`/task-archives/${id}`),
  deleteTaskArchives: (archiveIds: number[]) =>
    post<{ items: ArchiveBatchItem[] }>("/task-archives/delete/batch", { archive_ids: archiveIds }),
  controlIntent: (
    taskId: string,
    intentId: string,
    action: "pause" | "resume" | "cancel",
    reason?: string,
    // cancel-specific: soft (default, fake-delete, intent marked deleted + deletion reason) | hard (real delete, cascade-removes exclusive descendants).
    mode?: "soft" | "hard",
  ) =>
    post<{
      id: number;
      state: "paused" | "open" | "deleted" | "";
      deleted?: { intents: number; facts: number; findings: number; activities: number };
    }>(`/tasks/${taskId}/intents/${intentId}/control`, { action, reason: reason ?? "", mode: mode ?? "soft" }),
  sendWorkerMessage: (taskId: string, intentId: string, message: string, requestId: string) =>
    post<{
      id: number;
      state: "running";
      accepted: true;
      request_id: string;
    }>(`/tasks/${taskId}/intents/${intentId}/messages`, { message, request_id: requestId }),
  taskLLMResolution: (id: string) => get<TaskLLMResolutions>(`/tasks/${id}/llm/resolution`),
  // Rerun an intent that did not succeed (blocked/exhausted/stopped): set back to open; the worker re-claims and reruns from the start.
  rerunIntent: (taskId: string, intentId: string) =>
    post<{ id: string; reopened: number }>(`/tasks/${taskId}/intents/${intentId}/rerun`),
  // Rerun all blocked intents in this task (one click retries everything when a single network/LLM disconnect blocks many).
  rerunBlocked: (taskId: string) => post<{ id: string; reopened: number }>(`/tasks/${taskId}/intents/rerun-blocked`),
  setActive: (id: string) => post<{ active: string }>("/active", { id }),
  // ---- stats ----
  stats: (task?: string) => get<Stats>(`/stats${tq(task)}`),
  // Asset test coverage (rough estimate, for reference): share of in-scope assets touched by a fact + per-type total/tested.
  taskCoverage: (id: string) =>
    get<{
      enabled: boolean; // whether the asset coverage feature is on; when false the other fields are zero
      scope_rows: number;
      denominator: number;
      tested: number;
      pct: number | null;
      by_type: { type: string; total: number; tested: number }[];
    }>(`/tasks/${id}/coverage`),
  // Asset coverage graph: all in-scope assets + root-domain/company nodes used for connections, including tested/in_scope.
  taskCoverageGraph: (id: string) => get<CoverageGraphData>(`/tasks/${id}/coverage-graph`),
  startTopologyMapping: (id: string) =>
    post<{ status: string; agent_key: string; conversation_id: number }>(`/tasks/${id}/topology-mapping`, {}),
  topologyMappingStatus: (id: string) =>
    get<{ running: boolean; conversation_id?: number }>(`/tasks/${id}/topology-mapping/status`),
  // Global llm_usage aggregate (dashboard token view): totals per profile + daily buckets.
  usageStats: (days = 365) => get<UsageStats>(`/tokens/usage?days=${days}`),
  // ---- goal management (overview) ----
  // All goals of this task (text/vulnclass/state).
  taskGoals: (id: string) =>
    get<{ goals: TaskGoal[] | null }>(`/tasks/${id}/goals`).then((response) => ({ goals: arr(response.goals) })),
  // Manually add a goal: writes to the graph, notifies the planner, and revives the task.
  addGoal: (id: string, text: string, vulnclass?: string) =>
    post<TaskGoal>(`/tasks/${id}/goals`, { text, vulnclass: vulnclass ?? "" }),
  // Manually edit goal text (and vulnclass): notifies the planner "old → new" and revives the task.
  updateGoal: (id: string, goalId: string, text: string, vulnclass?: string) =>
    patch<TaskGoal>(`/tasks/${id}/goals/${goalId}`, { text, vulnclass: vulnclass ?? "" }),
  // Manually delete a goal (hard delete): notifies the planner; deletion does not revive the task.
  deleteGoal: (id: string, goalId: string) => del<{ ok: boolean }>(`/tasks/${id}/goals/${goalId}`),

  // ---- operation constraint management (overview) ----
  // All operation constraints of this task (allow/deny).
  taskConstraints: (id: string) =>
    get<{ constraints: TaskConstraint[] | null }>(`/tasks/${id}/constraints`).then((response) => ({
      constraints: arr(response.constraints),
    })),
  // Add a constraint (does not notify the planner; the next planning round reads it naturally).
  addConstraint: (id: string, text: string, kind: TaskConstraint["kind"]) =>
    post<TaskConstraint>(`/tasks/${id}/constraints`, { text, kind }),
  // Edit a constraint (text + allow/deny).
  updateConstraint: (id: string, constraintId: string, text: string, kind: TaskConstraint["kind"]) =>
    patch<TaskConstraint>(`/tasks/${id}/constraints/${constraintId}`, { text, kind }),
  // Delete a constraint.
  deleteConstraint: (id: string, constraintId: string) =>
    del<{ ok: boolean }>(`/tasks/${id}/constraints/${constraintId}`),

  // ---- task-level asset intercept/allow rules (overview) ----
  taskInterceptRules: (id: string) =>
    get<{ rules: AssetInterceptRule[] | null }>(`/tasks/${id}/intercept-rules`).then((r) => arr(r.rules)),
  createTaskInterceptRule: (id: string, rule: AssetInterceptRuleInput) =>
    post<AssetInterceptRule>(`/tasks/${id}/intercept-rules`, rule),
  updateTaskInterceptRule: (id: string, ruleId: number, rule: AssetInterceptRuleInput) =>
    put<AssetInterceptRule>(`/tasks/${id}/intercept-rules/${ruleId}`, rule),
  deleteTaskInterceptRule: (id: string, ruleId: number) =>
    del<{ deleted: boolean }>(`/tasks/${id}/intercept-rules/${ruleId}`),
  toggleTaskInterceptRule: (id: string, ruleId: number, enabled: boolean) =>
    post<{ ok: boolean; enabled: boolean }>(`/tasks/${id}/intercept-rules/${ruleId}/toggle`, { enabled }),

  // Test scope list of this task (including scope inherited from source tasks).
  taskScope: (id: string) => get<{ scope: TaskScopeRow[] }>(`/tasks/${id}/scope`),
  // Manually add a test scope entry (kind=company/root_domain/subdomain/ip/cidr).
  addTaskScope: (id: string, kind: string, value: string, reason?: string) =>
    post<TaskScopeRow>(`/tasks/${id}/scope`, { kind, value, reason }),
  // Delete a test scope entry from this task.
  deleteTaskScope: (id: string, scopeId: number) => del<{ ok: boolean }>(`/tasks/${id}/scope/${scopeId}`),
  // Intents / facts / findings linked to an asset in this task (used by the coverage graph node drawer).
  taskAssetRefs: (id: string, assetId: number) => get<CoverageAssetRefs>(`/tasks/${id}/asset-refs?asset_id=${assetId}`),

  taskFiles: (id: string, path = "") => get<TaskFileListing>(`/tasks/${id}/files?path=${encodeURIComponent(path)}`),
  taskFilesAll: (id: string) => get<TaskFileListing>(`/tasks/${id}/files/all`),
  taskFileRead: (id: string, path: string) =>
    get<WorkspaceFile>(`/tasks/${id}/files/read?path=${encodeURIComponent(path)}`),
  // Browser downloads stream to disk using the same auth cookie as SSE. Avoid
  // fetching ZIPs into a Blob, which would buffer the entire archive in memory.
  taskFileDownload: async (id: string, path: string, archive = false) => {
    const action = archive ? "archive" : "download";
    if (!MOCK) {
      const token = getToken();
      const response = await apiFetch(`/api/tasks/${id}/files/${action}?path=${encodeURIComponent(path)}`, {
        method: "HEAD",
        headers: token ? { Authorization: `Bearer ${token}` } : {},
      });
      if (!response.ok) throw new Error(response.status === 404 ? "taskFiles.unavailable" : "taskFiles.failed");
    }
    const a = document.createElement("a");
    a.href = MOCK ? mockTaskFileURL(path, action) : `/api/tasks/${id}/files/${action}?path=${encodeURIComponent(path)}`;
    a.download = archive ? `${path.split("/").pop() || `task-${id}`}.zip` : path.split("/").pop() || "download";
    document.body.appendChild(a);
    a.click();
    a.remove();
    if (MOCK && a.href.startsWith("blob:")) setTimeout(() => URL.revokeObjectURL(a.href), 60_000);
  },
  taskFilePreview: (id: string, path: string) =>
    MOCK ? mockTaskFileURL(path, "preview") : `/api/tasks/${id}/files/preview?path=${encodeURIComponent(path)}`,

  // ---- workspace file manager (workDir) ----
  workspaceList: (path = "") => get<WorkspaceListing>(`/workspace/list?path=${encodeURIComponent(path)}`),
  workspaceRead: (path: string) => get<WorkspaceFile>(`/workspace/read?path=${encodeURIComponent(path)}`),
  workspaceWrite: (path: string, content: string) =>
    post<{ ok: boolean; path: string }>(`/workspace/write`, { path, content }),
  workspaceMkdir: (path: string) => post<{ ok: boolean; path: string }>(`/workspace/mkdir`, { path }),
  workspaceDelete: (path: string) => del<{ ok: boolean }>(`/workspace/delete?path=${encodeURIComponent(path)}`),
  workspaceUpload: async (dir: string, files: File[]) => {
    if (MOCK) return { uploaded: files.length };
    const fd = new FormData();
    for (const f of files) fd.append("file", f);
    const token = getToken();
    const r = await apiFetch(`/api/workspace/upload?path=${encodeURIComponent(dir)}`, {
      method: "POST",
      headers: { ...(token ? { Authorization: `Bearer ${token}` } : {}) },
      body: fd,
    });
    if (!r.ok) throw new Error(`Upload failed: ${r.status}`);
    return r.json() as Promise<{ uploaded: number }>;
  },
  workspaceDownload: async (path: string) => {
    let blob: Blob;
    let contentDisposition = "";
    if (MOCK) {
      blob = new Blob([`(demo) Sample download content for ${path}.`], { type: "text/plain" });
    } else {
      const token = getToken();
      const r = await apiFetch(`/api/workspace/download?path=${encodeURIComponent(path)}`, {
        headers: { ...(token ? { Authorization: `Bearer ${token}` } : {}) },
      });
      if (!r.ok) throw new Error(`Download failed: ${r.status}`);
      contentDisposition = r.headers.get("Content-Disposition") ?? "";
      blob = await r.blob();
    }
    const objUrl = URL.createObjectURL(blob);
    const a = document.createElement("a");
    a.href = objUrl;
    a.download = downloadFilename(contentDisposition, path.split("/").pop() || "download");
    document.body.appendChild(a);
    a.click();
    a.remove();
    URL.revokeObjectURL(objUrl);
  },

  // ---- assets ----
  // Server-side paginated: pass limit/offset, get back the page + full match total.
  assets: (type = "", limit = 50, offset = 0) =>
    get<{ count: number; total: number; assets: Asset[] }>(`/assets?type=${type}&limit=${limit}&offset=${offset}`).then(
      (r) => ({ assets: r?.assets ?? [], total: r?.total ?? r?.count ?? 0 }),
    ),
  searchAssets: (dsl: string, type = "", limit = 50, offset = 0) =>
    get<{ count: number; total: number; assets: Asset[] }>(
      `/assets?dsl=${encodeURIComponent(dsl)}${type ? `&type=${encodeURIComponent(type)}` : ""}&limit=${limit}&offset=${offset}`,
    ).then((r) => ({ assets: r?.assets ?? [], total: r?.total ?? r?.count ?? 0 })),
  assetCounts: (taskId = "") =>
    get<Record<string, number>>(`/assets/counts${taskId ? `?task_id=${encodeURIComponent(taskId)}` : ""}`),
  deleteAssets: (ids: number[]) =>
    http<{ deleted: number }>("/assets", { method: "DELETE", body: JSON.stringify({ ids }) }),
  // Stores a credential on a target, creating the service or host asset if it does not exist yet.
  // `asset` is one POST /api/assets element carrying an `auth` list.
  addAssetCredential: (asset: Record<string, unknown>) =>
    post<{ results: { index: number; id: number; type: string }[]; errors: { index: number; error: string }[] }>(
      "/assets",
      { assets: [asset] },
    ),
  // Replaces the credentials stored on one service or ip asset; an empty list clears them.
  setAssetAuth: (id: number, auth: AssetAuthEntry[]) =>
    http<{ auth: AssetAuthEntry[] }>(`/assets/${id}/auth`, { method: "PUT", body: JSON.stringify({ auth }) }),
  // task-scoped view of the same endpoint — server-side paginated like `assets`
  taskAssets: (taskId: string, type = "", limit = 50, offset = 0) =>
    get<{ count: number; total: number; assets: Asset[] }>(
      `/assets?task_id=${encodeURIComponent(taskId)}&type=${encodeURIComponent(type)}&limit=${limit}&offset=${offset}`,
    ).then((r) => ({ assets: r?.assets ?? [], total: r?.total ?? r?.count ?? 0 })),
  // DSL search scoped to a task — the backend forces the task_id filter, so it
  // always stays within that task's assets (same DSL grammar as `searchAssets`).
  searchTaskAssets: (taskId: string, dsl: string, type = "", limit = 50, offset = 0) =>
    get<{ count: number; total: number; assets: Asset[] }>(
      `/assets?task_id=${encodeURIComponent(taskId)}&dsl=${encodeURIComponent(dsl)}&type=${encodeURIComponent(type)}&limit=${limit}&offset=${offset}`,
    ).then((r) => ({ assets: r?.assets ?? [], total: r?.total ?? r?.count ?? 0 })),
  attachTaskAssets: (taskId: string, assetIds: number[], sourceSummary: string) =>
    post<TaskAssetMutation>(`/tasks/${taskId}/assets`, {
      asset_ids: assetIds,
      source_summary: sourceSummary,
    }),
  registerTaskAssetScopes: (taskId: string, scope: CompanyScopeRule[]) =>
    post<TaskAssetScopeMutation>(`/tasks/${taskId}/assets`, { scope }),
  detachTaskAsset: (taskId: string, assetId: number) => del<{ detached: number }>(`/tasks/${taskId}/assets/${assetId}`),
  taskIntentAssets: (taskId: string) =>
    get<{ assets: IntentAsset[] }>(`/tasks/${taskId}/intent-assets`).then((r) => arr(r.assets)),

  // ---- companies (companies + asset scope; sole source of ownership) ----
  companies: () => get<Company[]>("/companies").then(arr),
  createCompany: (name: string, scope: CompanyScopeRule[]) =>
    post<{ id: number; created: boolean; scope_added?: number; scope_invalid?: number; scope_errors?: string[] }>(
      "/companies",
      {
        name,
        scope,
      },
    ),
  addCompanyScope: (id: number, scope: CompanyScopeRule[], reason = "") =>
    post<CompanyScopeMutation>(`/companies/${id}/scope`, {
      scope,
      reason,
    }),
  updateCompanyScope: (id: number, scope: CompanyScopeRule[], reason = "") =>
    post<CompanyScopeMutation>(`/companies/${id}/scope`, {
      scope,
      reason,
      reset: true,
    }),
  // Replaces the credentials stored on a company (the ones given for the engagement).
  setCompanyAuth: (id: number, auth: AssetAuthEntry[]) =>
    http<{ auth: AssetAuthEntry[] }>(`/companies/${id}/auth`, { method: "PUT", body: JSON.stringify({ auth }) }),
  deleteCompany: (id: number, deleteAssets = false) =>
    http<{ deleted: number; assets_deleted: number }>(`/companies/${id}`, {
      method: "DELETE",
      body: JSON.stringify({ delete_assets: deleteAssets }),
    }),

  // ---- exploration (per task) ----
  frontier: (task?: string) => get<TaskNode[]>(`/exploration/frontier${tq(task)}`).then(arr),
  findings: (task?: string) => get<Finding[]>(`/exploration/findings${tq(task)}`).then(arr),
  findingsPage: (q: FindingQuery) => {
    const p = findingFilterParams(q);
    p.set("page", String(q.page));
    p.set("limit", String(q.pageSize));
    return get<FindingsPage>(`/exploration/findings?${p.toString()}`);
  },
  findingGroups: (q: FindingQuery) => {
    const p = findingFilterParams(q);
    p.set("page", String(q.page));
    p.set("limit", String(q.pageSize));
    return get<FindingGroupsPage>(`/exploration/findings/groups?${p.toString()}`);
  },
  // findingAssetTree fetches the left tree of the "by asset" view: only assets with findings and their
  // ancestors, with subtree aggregate counts on each node. Not paginated — the tree is navigation, fetched once.
  findingAssetTree: (q: Omit<FindingQuery, "page" | "pageSize">) =>
    get<FindingAssetTree>(`/exploration/findings/asset-tree?${findingFilterParams(q).toString()}`),

  findingCases: (q: FindingQuery, originalRows = false) => {
    const p = findingFilterParams(q);
    p.set("page", String(q.page));
    p.set("limit", String(q.pageSize));
    if (originalRows) p.set("original_rows", "1");
    return get<FindingCasePage>(`/exploration/finding-cases?${p}`);
  },
  getFindingCase: (id: string, contextTask?: string) =>
    get<FindingCaseDetail>(
      `/exploration/finding-cases/${id}${contextTask ? `?context_task=${encodeURIComponent(contextTask)}` : ""}`,
    ),
  findingCaseMembers: (id: string, page = 1, contextTask?: string, pageSize = 20) =>
    get<FindingsPage>(
      `/exploration/finding-cases/${id}/members?page=${page}&limit=${pageSize}${contextTask ? `&context_task=${encodeURIComponent(contextTask)}` : ""}`,
    ),
  removeFindingCaseMember: (id: string, fid: string, reason: string) =>
    http<{ ok: boolean }>(`/exploration/finding-cases/${id}/members/${fid}`, {
      method: "DELETE",
      body: JSON.stringify({ reason }),
    }),
  autoMergeFindings: (filters?: Omit<FindingQuery, "page" | "pageSize">) =>
    post<{ runs: { conversation_id: number; task_id: string }[]; skipped_busy?: number }>(
      "/exploration/finding-case-review",
      filters
        ? {
            filters: {
              severity: filters.severity && filters.severity !== "all" ? filters.severity : undefined,
              status: filters.status && filters.status !== "all" ? filters.status : undefined,
              vulnclass: filters.vulnclass && filters.vulnclass !== "all" ? filters.vulnclass : undefined,
              task_id: filters.task && filters.task !== "all" ? filters.task : undefined,
              q: filters.query || undefined,
              from: filters.from || undefined,
              to: filters.to || undefined,
              asset_scope: filters.assetScope || undefined,
            },
          }
        : {},
    ),
  regenerateFindingCase: (id: string, contextTask?: string) =>
    post<{ runs: { conversation_id: number; task_id: string }[] }>(
      `/exploration/finding-case-review${contextTask ? `?context_task=${encodeURIComponent(contextTask)}` : ""}`,
      { case_id: id },
    ),
  findingCaseReviewRuns: () => get<FindingCaseReviewRun[]>("/exploration/finding-case-review"),
  findingStats: (q: Omit<FindingQuery, "page" | "pageSize"> = {}) =>
    get<FindingStats>(`/exploration/findings/stats?${findingFilterParams(q).toString()}`),
  // exportFindings triggers the findings-page export and downloads the file. scope=selected passes ids
  // (finding_id list); scope=filtered passes the current filters (reusing FindingQuery fields);
  // scope=all ignores filters.
  exportFindings: async (opts: {
    format: "md-single" | "md-zip" | "csv" | "json";
    scope: "filtered" | "all" | "selected";
    filters?: Omit<FindingQuery, "page" | "pageSize">;
    ids?: string[];
    includeOriginals?: boolean;
    consolidated?: boolean;
  }) => {
    const p = new URLSearchParams({ format: opts.format, scope: opts.scope });
    p.set("mode", opts.consolidated === false ? "raw" : "consolidated");
    p.set("include_originals", String(opts.includeOriginals ?? false));
    if (opts.scope === "selected") {
      p.set("ids", (opts.ids ?? []).join(","));
    } else if (opts.scope === "filtered" && opts.filters) {
      for (const [k, v] of findingFilterParams(opts.filters)) p.set(k, v);
    }
    const token = getToken();
    const r = await apiFetch(`/api/exploration/findings/export?${p.toString()}`, {
      headers: token ? { Authorization: `Bearer ${token}` } : {},
    });
    if (!r.ok) throw new Error(`export: ${r.status}`);
    const blob = await r.blob();
    // File name prefers the backend Content-Disposition and falls back to a default name.
    const disp = r.headers.get("Content-Disposition") ?? "";
    const filename = downloadFilename(disp, `findings-export`);
    const url = URL.createObjectURL(blob);
    const a = document.createElement("a");
    a.href = url;
    a.download = filename;
    document.body.appendChild(a);
    a.click();
    a.remove();
    URL.revokeObjectURL(url);
  },
  getFinding: (id: string, contextTaskId?: string) =>
    get<Finding>(
      `/exploration/findings/${id}${contextTaskId ? `?context_task=${encodeURIComponent(contextTaskId)}` : ""}`,
    ),
  generateFindingReport: (id: string) =>
    post<{ queued: boolean; agent_key: "reporter"; finding_id: number; finding_node_id: number }>(
      `/exploration/findings/${encodeURIComponent(id)}/generate-report`,
      {},
    ),
  findingTraffic: (id: string, contextTask?: string) =>
    get<FindingTraffic>(
      `/exploration/findings/${id}/traffic${contextTask ? `?context_task=${encodeURIComponent(contextTask)}` : ""}`,
    ),
  bindFindingTraffic: (id: string, traffic_refs: TrafficEvidenceRef[], contextTask?: string) =>
    post<FindingTraffic>(
      `/exploration/findings/${id}/traffic${contextTask ? `?context_task=${encodeURIComponent(contextTask)}` : ""}`,
      { traffic_refs },
    ),
  editFindingTraffic: (
    id: string,
    bindingId: string,
    version: number,
    fields: { role: TrafficEvidenceRole; note: string },
    contextTask?: string,
  ) =>
    patch<FindingTraffic>(
      `/exploration/findings/${id}/traffic/${bindingId}${contextTask ? `?context_task=${encodeURIComponent(contextTask)}` : ""}`,
      { version, ...fields },
    ),
  removeFindingTraffic: (id: string, bindingId: string, version: number, contextTask?: string) =>
    del<FindingTraffic>(
      `/exploration/findings/${id}/traffic/${bindingId}${contextTask ? `?context_task=${encodeURIComponent(contextTask)}` : ""}`,
      { version },
    ),
  orderFindingTraffic: (id: string, binding_ids: string[], version: number, contextTask?: string) =>
    http<FindingTraffic>(
      `/exploration/findings/${id}/traffic/order${contextTask ? `?context_task=${encodeURIComponent(contextTask)}` : ""}`,
      { method: "PUT", body: JSON.stringify({ binding_ids, version }) },
    ),
  findingTrafficDetail: (id: string, bindingId: string, contextTask?: string) =>
    get<FindingTrafficDetail>(
      `/exploration/findings/${id}/traffic/${bindingId}${contextTask ? `?context_task=${encodeURIComponent(contextTask)}` : ""}`,
    ),
  repeaterSend: (req: RepeaterSendRequest) => post<RepeaterSendResponse>("/repeater/send", req),
  findingTrafficBody: (
    id: string,
    bindingId: string,
    side: "request" | "response",
    offset: number,
    contextTask?: string,
  ) =>
    get<EvidenceBodyPreview>(
      `/exploration/findings/${id}/traffic/${bindingId}/body?side=${side}&offset=${offset}${contextTask ? `&context_task=${encodeURIComponent(contextTask)}` : ""}`,
    ),
  downloadFindingTrafficBody: async (
    id: string,
    bindingId: string,
    side: "request" | "response",
    contextTask?: string,
  ) => {
    const token = getToken();
    const response = await apiFetch(
      `/api/exploration/findings/${id}/traffic/${bindingId}/body?side=${side}&download=1${contextTask ? `&context_task=${encodeURIComponent(contextTask)}` : ""}`,
      { headers: token ? { Authorization: `Bearer ${token}` } : {} },
    );
    if (!response.ok) {
      const error = await response.json().catch(() => ({ error: "Download failed" }));
      throw new Error(error.error ?? "Download failed");
    }
    const blob = await response.blob();
    const url = URL.createObjectURL(blob);
    const a = document.createElement("a");
    a.href = url;
    a.download = `evidence-${bindingId}-${side}.bin`;
    a.click();
    setTimeout(() => URL.revokeObjectURL(url), 1000);
  },
  // Finding lineage: subgraph from the finding node back to the task's initial node (nodes + relations).
  findingLineage: (id: string) => get<{ nodes: TaskNode[]; edges: Edge[] }>(`/exploration/findings/${id}/lineage`),
  setFindingStatus: (id: string, status: FindingStatus) => patch<Finding>(`/exploration/findings/${id}`, { status }),
  setFindingSeverity: (id: string, severity: Severity) => patch<Finding>(`/exploration/findings/${id}`, { severity }),
  // Save a finding's editable fields (shared by inline list editing and detail-page editing/notes);
  // only fields that are present are sent.
  updateFinding: (
    id: string,
    fields: {
      name?: string;
      vulnclass?: string;
      severity?: Severity;
      status?: FindingStatus;
      summary?: string;
      evidence?: string;
      report?: string;
      remark?: string;
    },
  ) => patch<Finding>(`/exploration/findings/${id}`, fields),
  // Delete a finding: removes the findings record + source exploration node (disappears from the findings list, task findings tab, and exploration graph).
  deleteFinding: (id: string) => del<{ deleted: boolean; id: number }>(`/exploration/findings/${id}`),
  // Bulk one-click finding cleanup: remove findings records and their source exploration nodes by
  // scope (current filter/all/selected).
  cleanupFindings: (opts: {
    scope: "filtered" | "all" | "selected";
    filters?: Omit<FindingQuery, "page" | "pageSize">;
    ids?: string[];
  }) => {
    const body: Record<string, unknown> = { scope: opts.scope };
    if (opts.scope === "selected") {
      body.ids = opts.ids ?? [];
    } else if (opts.scope === "filtered" && opts.filters) {
      const f = opts.filters;
      body.filters = {
        ...(f.severity && f.severity !== "all" ? { severity: f.severity } : {}),
        ...(f.status && f.status !== "all" ? { status: f.status } : {}),
        ...(f.vulnclass && f.vulnclass !== "all" ? { vulnclass: f.vulnclass } : {}),
        ...(f.task && f.task !== "all" ? { task_id: f.task } : {}),
        ...(f.query?.trim() ? { q: f.query.trim() } : {}),
        ...(f.from ? { from: f.from } : {}),
        ...(f.to ? { to: f.to } : {}),
        ...(f.assetScope ? { asset_scope: f.assetScope } : {}),
      };
    }
    return del<{ deleted: number }>("/exploration/findings", body);
  },
  findingRetests: (id: string) =>
    get<{ retests: FindingRetest[] }>(`/exploration/findings/${encodeURIComponent(id)}/retests`).then((r) =>
      arr(r.retests),
    ),
  activeFindingRetests: () =>
    get<{ retests: ActiveFindingRetest[] }>("/exploration/findings/retests/active").then((r) => arr(r.retests)),
  startFindingRetest: (id: string, notes: string) =>
    post<{ retest: FindingRetest; created: boolean }>(`/exploration/findings/${encodeURIComponent(id)}/retests`, {
      notes,
    }),
  deepenFinding: (id: string, description: string) =>
    post<FindingDeepenResponse>(`/exploration/findings/${id}/deepen`, { description }),
  intents: (task?: string) => get<TaskNode[]>(`/exploration/intents${tq(task)}`).then(arr),
  tokenStats: (task?: string) =>
    get<{ workers: TokenUsage[]; sessions: SessionTokenUsage[]; total: TokenTotal }>(
      `/exploration/tokens${tq(task)}`,
    ).then((r) => ({
      workers: arr(r.workers),
      sessions: arr(r.sessions),
      total: r.total,
    })),
  tokenDaily: (days = 30) => get<DailyTokenBucket[]>(`/tokens/daily?days=${days}`).then(arr),
  conversationTokens: () =>
    get<ConvTokenSummary[]>("/tokens/conversations")
      .then(arr)
      .catch(() => [] as ConvTokenSummary[]),
  explorationGraph: (task?: string) => get<{ nodes: TaskNode[]; edges: Edge[] }>(`/exploration/graph${tq(task)}`),
  // Broadcast board: exploration nodes paginated by creation order on the server (newest first by default).
  explorationNodes: (task: string, query: ExplorationNodeQuery = {}) => {
    const q = new URLSearchParams();
    if (task) q.set("task", task);
    q.set("page", String(query.page ?? 1));
    q.set("size", String(query.size ?? 20));
    if (query.kinds?.length) q.set("kind", query.kinds.join(","));
    if (query.states?.length) q.set("state", query.states.join(","));
    if (query.q?.trim()) q.set("q", query.q.trim());
    if (query.order === "asc") q.set("order", "asc");
    return get<ExplorationNodePage>(`/exploration/nodes?${q.toString()}`).then((r) => ({
      items: arr(r.items),
      total: r.total ?? 0,
      page: r.page ?? 1,
      size: r.size ?? query.size ?? 20,
      edges: arr(r.edges),
      refs: r.refs ?? {},
      assets: r.assets ?? {},
    }));
  },
  activity: (task?: string, opts?: { intent?: string; since?: number; limit?: number }) => {
    const q = new URLSearchParams();
    if (task) q.set("task", task);
    if (opts?.intent) q.set("intent", opts.intent);
    if (opts?.since) q.set("since", String(opts.since));
    if (opts?.limit) q.set("limit", String(opts.limit));
    return get<{ items: Activity[]; cursor: number }>(`/exploration/activity?${q.toString()}`).then((r) => ({
      items: arr(r.items),
      cursor: r.cursor ?? 0,
    }));
  },
  activityDetail: (id: number, task?: string) => get<{ detail: string }>(`/exploration/activity/${id}${tq(task)}`),
  // Reverse-paginated session history. session = "main" | "plan" | "intent:<id>".
  // before=0 → latest page; before=<id> → the older page ending before that id.
  // snapshotCursor is the TASK-level max id at query time — open the task SSE at
  // since=snapshotCursor so history (id≤cursor) and the live tail (id>cursor) meet
  // gap-free. hasMore = still-older steps exist (drives scroll-up loading).
  activityHistory: (task: string, session: string, before = 0, limit = 200) => {
    const q = new URLSearchParams({ session, limit: String(limit) });
    if (task) q.set("task", task);
    if (before > 0) q.set("before", String(before));
    return get<{ items: Activity[]; snapshot_cursor: number; earliest_cursor: number; has_more: boolean }>(
      `/exploration/activity/history?${q.toString()}`,
    ).then((r) => ({
      items: arr(r.items),
      snapshotCursor: r.snapshot_cursor ?? 0,
      earliestCursor: r.earliest_cursor ?? 0,
      hasMore: !!r.has_more,
    }));
  },
  // Paged worker (intent) session list — reaches past the legacy fixed 300 cap.
  // before=0 → newest page; before=<id> → older page. has_more = older intents exist.
  intentsPage: (task: string, before = 0, limit = 300) => {
    const q = new URLSearchParams({ limit: String(limit) });
    if (task) q.set("task", task);
    q.set("before", String(before > 0 ? before : 0));
    q.set("page", "1"); // marker so the backend returns the paged {items,has_more} shape
    return get<{ items: TaskNode[]; has_more: boolean }>(`/exploration/intents?${q.toString()}`).then((r) => ({
      items: arr(r.items),
      hasMore: !!r.has_more,
    }));
  },

  // Main-agent conversation segments of a task. Each segment is a resettable session
  // (clean transcript/context) over the same task; `current` is the writable one.
  mainSessions: (task: string) =>
    get<{ sessions: { seq: number; created_at: string }[]; current: number }>(
      `/exploration/main-sessions${tq(task)}`,
    ).then((r) => ({ sessions: arr(r.sessions), current: r.current ?? 0 })),
  // Start a fresh main-agent session segment (does not touch the task's graph/assets/goal).
  newMainSession: (task: string) =>
    post<{ seq: number; created_at: string; current: number }>(`/exploration/main-session/new${tq(task)}`),

  // ---- traffic / audit / report / chat ----
  audit: (task?: string) => get<Audit>(`/audit${tq(task)}`),
  traffic: (
    page = 0,
    size = 100,
    host = "",
    method = "",
    q = "",
    opts: {
      taskId?: string;
      body?: string;
      path?: string;
      status?: string;
      respMin?: string;
      respMax?: string;
      sort?: string;
      order?: string;
    } = {},
  ) =>
    get<TrafficResp>(
      `/traffic?page=${page}&size=${size}` +
        (opts.taskId ? `&task_id=${encodeURIComponent(opts.taskId)}` : "") +
        (host ? `&host=${encodeURIComponent(host)}` : "") +
        (method && method !== "all" ? `&method=${encodeURIComponent(method)}` : "") +
        (q ? `&q=${encodeURIComponent(q)}` : "") +
        (opts.body ? `&body=${encodeURIComponent(opts.body)}` : "") +
        (opts.path ? `&path=${encodeURIComponent(opts.path)}` : "") +
        (opts.status && opts.status !== "all" ? `&status=${encodeURIComponent(opts.status)}` : "") +
        (opts.respMin ? `&resp_min=${encodeURIComponent(opts.respMin)}` : "") +
        (opts.respMax ? `&resp_max=${encodeURIComponent(opts.respMax)}` : "") +
        (opts.sort ? `&sort=${encodeURIComponent(opts.sort)}` : "") +
        (opts.order ? `&order=${encodeURIComponent(opts.order)}` : ""),
    ),
  trafficExchange: (id: string) => get<TrafficDetail>(`/traffic/exchange?id=${encodeURIComponent(id)}`),
  trafficHosts: (taskId?: string) =>
    get<{ hosts: TrafficHost[] }>(`/traffic/hosts${taskId ? `?task_id=${encodeURIComponent(taskId)}` : ""}`),
  trafficDeleteHost: (host: string) => del<{ deleted: number }>(`/traffic?host=${encodeURIComponent(host)}`),
  trafficDeleteHosts: (hosts: string[]) => del<{ deleted: number }>(`/traffic/hosts`, { hosts }),
  // Purges every exchange and compacts the index; `reclaimed` is the bytes of
  // index handed back to the filesystem. Evidence bound to findings is kept.
  trafficDeleteAll: () => del<{ deleted: number; reclaimed: number }>(`/traffic/all`),

  // ---- app settings (runtime toggles) ----
  intelligence: (scope: "tasks" | "assets", id: string, query: URLSearchParams) =>
    get<IntelligencePage>(`/${scope}/${id}/intelligence?${query.toString()}`).then((page) => {
      if (
        !page ||
        !Array.isArray(page.items) ||
        !page.counts ||
        typeof page.counts !== "object" ||
        Array.isArray(page.counts) ||
        !["credential", "lead", "sensitive_data"].every((kind) => {
          const count = page.counts[kind as keyof typeof page.counts];
          return Number.isSafeInteger(count) && count >= 0;
        }) ||
        !Number.isSafeInteger(page.total) ||
        page.total < 0 ||
        typeof page.enabled !== "boolean"
      ) {
        throw new ApiError(
          "The intelligence response is incomplete. Refresh to try again.",
          "intelligence_response_invalid",
        );
      }
      return page;
    }),
  intelligenceDetail: (scope: "tasks" | "assets", id: string, intelligenceId: number) =>
    get<TaskIntelligence>(`/${scope}/${id}/intelligence/${intelligenceId}`),
  updateIntelligence: (taskId: number, intelligenceId: number, status: string) =>
    patch<{ updated: boolean }>(`/tasks/${taskId}/intelligence/${intelligenceId}`, { status }),
  retryCredentials: (taskId: number, intelligenceId: number) =>
    post<{ queued: boolean }>(`/tasks/${taskId}/intelligence/${intelligenceId}/credentials/retry`),
  credentialTraffic: (scope: "tasks" | "assets", scopeId: string, intelligenceId: number, trafficId: string) =>
    get<CredentialTrafficDetail>(
      `/${scope}/${scopeId}/intelligence/${intelligenceId}/traffic/${encodeURIComponent(trafficId)}`,
    ),
  settings: () => get<Settings>(`/settings`),
  basicAuthSettings: () => get<{ enabled: boolean; username: string; password_set: boolean }>("/settings/basic-auth"),
  setBasicAuthSettings: (settings: { enabled: boolean; username: string; password: string }) =>
    put<{ enabled: boolean; username: string; password_set: boolean }>("/settings/basic-auth", settings),
  setSettings: (patch: Partial<Settings>) => put<Settings>(`/settings`, patch),

  // ---- MCP server (the /mcp endpoint ARTEX exposes): toggle, access tokens, call audit ----
  mcpServerSettings: () => get<McpServerSettings>("/mcp-server/settings"),
  setMcpServerEnabled: (enabled: boolean) => put<McpServerSettings>("/mcp-server/settings", { enabled }),
  setMcpServerAccess: (access: { allowed_ips: string[]; trusted_proxies: string[] }) =>
    put<McpServerSettings>("/mcp-server/settings", access),
  mcpServerTokens: () => get<{ tokens: McpServerToken[] }>("/mcp-server/tokens").then((r) => arr(r.tokens)),
  // The plaintext token is returned only once, in the create response.
  createMcpServerToken: (input: McpServerTokenInput) =>
    post<{ token: string; item: McpServerToken }>("/mcp-server/tokens", input),
  revokeMcpServerToken: (id: number) => post<{ ok: boolean }>(`/mcp-server/tokens/${id}/revoke`),
  deleteMcpServerToken: (id: number) => del<{ ok: boolean }>(`/mcp-server/tokens/${id}`),
  mcpServerAudit: (limit = 50) =>
    get<{ entries: McpServerAuditEntry[] }>(`/mcp-server/audit?limit=${limit}`).then((r) => arr(r.entries)),
  // Run a real "test" search with the given (or saved) config to verify it works.
  testWebSearch: (patch: {
    web_search_backend?: string;
    web_search_proxy?: string;
    brave_search_api_key?: string;
    tavily_search_api_key?: string;
    deepseek_search_api_key?: string;
  }) => post<{ ok: boolean; error?: string; count?: number; backend?: string }>(`/settings/web-search/test`, patch),

  // global_proxy empty = test direct; probe_url omitted = saved URL, empty string = default,
  // non-empty = temporary override.
  testEgressProxy: (patch: { global_proxy?: string; probe_url?: string; resume?: boolean }) =>
    post<EgressReport>(`/settings/proxy/test`, patch),
  proxyPool: () =>
    get<{ entries: ProxyPoolEntry[]; active_id: string; active_proxy: string; switch_log: ProxySwitchLog[] }>(
      `/settings/proxy-pool`,
    ).then(normalizeProxyPool),
  importProxyPool: (payload: Record<string, unknown>) =>
    post<{
      entries: ProxyPoolEntry[];
      active_id: string;
      switch_log: ProxySwitchLog[];
      errors: Array<{ line: number; input: string; error: string }>;
    }>(`/settings/proxy-pool/import`, payload).then((r) => ({ ...normalizeProxyPool(r), errors: arr(r.errors) })),
  updateProxyPool: (id: string, payload: Partial<Pick<ProxyPoolEntry, "url" | "name" | "remark" | "enabled">>) =>
    put<{ entry: ProxyPoolEntry }>(`/settings/proxy-pool/${encodeURIComponent(id)}`, payload),
  deleteProxyPool: (id: string) => del<{ ok: boolean }>(`/settings/proxy-pool/${encodeURIComponent(id)}`),
  testProxyPoolEntry: (id: string) =>
    post<{ ok: boolean; result?: EgressReport["checks"][number]["result"] }>(
      `/settings/proxy-pool/${encodeURIComponent(id)}/test`,
      {},
    ),
  testAllProxyPool: () =>
    post<{ entries: ProxyPoolEntry[]; active_id: string; switch_log: ProxySwitchLog[] }>(
      `/settings/proxy-pool/test-all`,
      {},
    ).then(normalizeProxyPool),
  activateProxyPool: (id: string) =>
    post<{ ok: boolean; active_id: string; active_proxy: string }>(
      `/settings/proxy-pool/${encodeURIComponent(id)}/activate`,
      {},
    ),
  testTaskProxy: (taskID: string) => post<{ ok: boolean; error?: string }>(`/tasks/${taskID}/proxy/test`, {}),

  // ---- finding IM notifications ----
  // Channels are multi-instance resources (multiple bots of the same type, each with its own filter
  // rules), so they are a separate group rather than being crammed into flat settings keys.
  notifyMeta: () =>
    get<NotificationMeta>(`/notify/meta`).then((meta) => {
      // An empty demo/proxy response must enter the page's load-error path,
      // rather than crash the render when it reads kinds.find or stats.
      if (!meta || !Array.isArray(meta.kinds) || !meta.stats || !meta.defaults) {
        throw new Error("Notification settings are incomplete. Refresh and try again.");
      }
      return meta;
    }),
  notifyChannels: () => get<{ channels: NotificationChannel[] }>(`/notify/channels`).then((r) => arr(r.channels)),
  notifyCreateChannel: (payload: {
    name: string;
    kind: string;
    enabled?: boolean;
    mode?: string;
    config: Record<string, unknown>;
    filter?: NotificationFilter;
    rate_per_min?: number;
  }) => post<{ id: number }>(`/notify/channels`, payload),
  // PATCH semantics: submit only the fields to change. Echoing back a masked value in config means "keep the existing value".
  notifyUpdateChannel: (
    id: number,
    payload: {
      name?: string;
      kind?: string;
      enabled?: boolean;
      mode?: string;
      config?: Record<string, unknown>;
      filter?: NotificationFilter;
      rate_per_min?: number;
    },
  ) => patch<{ id: number }>(`/notify/channels/${id}`, payload),
  notifyDeleteChannel: (id: number) => del<{ ok: boolean }>(`/notify/channels/${id}`),
  // Also sends a test message; on failure the backend returns the channel's raw error for troubleshooting.
  notifyTestChannel: (id: number) => post<{ ok: boolean; latency_ms: number }>(`/notify/channels/${id}/test`),
  notifyDeliveries: (q: { channelId?: number; state?: string; page?: number; pageSize?: number } = {}) => {
    const p = new URLSearchParams();
    if (q.channelId) p.set("channel_id", String(q.channelId));
    if (q.state) p.set("state", q.state);
    p.set("page", String(q.page ?? 1));
    p.set("page_size", String(q.pageSize ?? 50));
    return get<{ deliveries: NotificationDelivery[]; total: number; page: number; page_size: number }>(
      `/notify/deliveries?${p.toString()}`,
    ).then((r) => ({ ...r, deliveries: arr(r.deliveries) }));
  },
  notifyRetryDelivery: (id: number) => post<{ ok: boolean }>(`/notify/deliveries/${id}/retry`),
  report: async (task?: string) => {
    if (MOCK) return mockReport(task);
    const token = getToken();
    const r = await apiFetch(`/api/report${tq(task)}`, {
      headers: token ? { Authorization: `Bearer ${token}` } : {},
    });
    if (!r.ok) throw new Error(`report: ${r.status}`);
    return r.text();
  },
  chatMentions: (kind: string, query: string, signal?: AbortSignal, cursor = "") =>
    http<{ items: ChatMention[]; next_cursor?: string }>(
      `/chat/mentions?${new URLSearchParams({ kind, q: query, cursor })}`,
      { signal },
    ),
  chat: (message: string, task?: string, attachments?: ChatAttachment[], seg?: number) =>
    post<{ reply: string; mode: string }>(`/chat${tq(task)}`, { message, attachments, seg }),
  chatStatus: (taskId: string) => get<{ running: boolean }>(`/tasks/${taskId}/chat/status`),
  // Option 1 file upload: stored under the conversation/task workdir uploads/, returning a relative path the agent can Read.
  chatUpload: async (scope: "task" | "session" | "staging", id: string, files: File[]) => {
    if (MOCK)
      return {
        attachments: files.map((f) => ({
          name: f.name,
          path: `uploads/${f.name}`,
          size: f.size,
          abs: `/mock/${f.name}`,
        })),
      };
    const fd = new FormData();
    for (const f of files) fd.append("file", f);
    const token = getToken();
    const r = await apiFetch(`/api/chat/upload?scope=${scope}&id=${encodeURIComponent(id)}`, {
      method: "POST",
      headers: { ...(token ? { Authorization: `Bearer ${token}` } : {}) },
      body: fd,
    });
    if (!r.ok) throw new Error(`Upload failed: ${r.status} ${await r.text()}`);
    return r.json() as Promise<{ attachments: ChatAttachment[] }>;
  },
  stopChat: (taskId: string) => post<{ status: string }>(`/tasks/${taskId}/chat/stop`, {}),
  gc: (ttl = 86400) => post<{ removed: number }>(`/gc?ttl=${ttl}`, {}),

  // ---- LLM ----
  getLLM: () =>
    get<{
      configured: boolean;
      provider: string;
      model: string;
      base_url: string;
      proxy?: string;
      key_set: boolean;
      rate_per_second?: number;
      rate_per_minute?: number;
      context_window_k?: number;
      thinking_type?: string;
      reasoning_effort?: string;
    }>("/llm"),
  setLLM: (
    provider: string,
    model: string,
    base_url: string,
    api_key: string,
    rate_per_second = 0,
    rate_per_minute = 0,
    proxy = "",
    context_window_k = 0,
  ) => post("/llm", { provider, model, base_url, proxy, api_key, rate_per_second, rate_per_minute, context_window_k }),
  testLLM: (
    provider: string,
    model: string,
    base_url: string,
    api_key: string,
    proxy = "",
    thinking_type = "",
    reasoning_effort = "",
    profile_id?: number,
    streaming = true, // Test with the profile's real streaming mode so "streaming works, non-streaming doesn't" does not slip into conversations
    session_header_key = "", // non-empty = the test request also carries this custom session header (value is a one-off session id)
  ) =>
    // reply = the model's actual reply (truncated); a profile that returns no characters at all is judged failed by the backend
    post<{ ok: boolean; error?: string; latency_ms?: number; model?: string; reply?: string }>("/llm/test", {
      provider,
      model,
      base_url,
      proxy,
      api_key,
      thinking_type,
      reasoning_effort,
      profile_id,
      streaming,
      session_header_key,
    }),
  llmProfiles: () => get<{ profiles: LLMProfile[] }>("/llm/profiles").then((r) => arr(r.profiles)),
  saveLLMProfile: (p: {
    id?: number; // omit/0 = create; set = update that profile
    name: string;
    format: string;
    model: string;
    base_url?: string;
    proxy?: string;
    api_key?: string; // blank on update keeps the existing key
    rate_per_second?: number;
    rate_per_minute?: number;
    context_window_k?: number;
    thinking_type?: string; // ""(not sent)|"disabled"|"enabled"
    reasoning_effort?: string; // ""(not sent)|"low"|"medium"|"high"|"xhigh"|"max"
    priority?: number; // polling order; higher runs first
    pool_exclude?: boolean; // true = not used as a failover target
    streaming?: boolean; // true (default) = streaming | false = non-streaming
    max_tokens?: number; // output cap per reply; 0 = not sent, server default decides
    max_tokens_field?: string; // ""=max_tokens (default) | "max_completion_tokens" (openai format only)
    session_header_key?: string; // non-empty = every request carries this HTTP header; value = current session id; "" = not sent
    retry?: LLMRetryOverride; // per-profile retry override; leave each value at 0 to follow the global retry policy
  }) => post<{ id: number }>("/llm/profiles", p),
  deleteLLMProfile: (id: string) => del<{ deleted: number }>(`/llm/profiles/${id}`),
  activateLLMProfile: (id: string) => post<{ ok: boolean }>("/llm/profiles/active", { id: Number(id) }),
  // Actual polling-chain order + circuit-breaker state of each profile.
  llmPool: () => get<LLMPoolStatus>("/llm/pool"),
  // Clear the breaker so the next call retries that profile immediately; omit id = clear all.
  resetLLMPool: (id?: string) => post<LLMPoolStatus>("/llm/pool/reset", { id: id ? Number(id) : 0 }),
  // Global retry policy (attempts + interval for each of the five layers). All 0 = use built-in defaults.
  llmRetryPolicy: () => get<LLMRetryPolicy>("/llm/retry-policy"),
  saveLLMRetryPolicy: (p: LLMRetryPolicy) => post<LLMRetryPolicy>("/llm/retry-policy", p),
  fetchLLMModels: (provider: string, base_url: string, api_key: string, proxy = "", profile_id?: number) =>
    post<{ ok: boolean; error?: string; models?: string[] }>("/llm/models", {
      provider,
      base_url,
      api_key,
      proxy,
      profile_id,
    }),
  localGateways: () => get<{ gateways: LocalGateway[] }>("/llm/gateways").then((r) => arr(r.gateways)),

  // ---- agents ----
  agents: () => get<{ agents: Agent[] }>("/agents").then((r) => arr(r.agents)),
  getAgent: (key: string) => get<AgentDetail>(`/agents/${key}`),
  createAgent: (key: string, name: string, description = "") => post<Agent>("/agents", { key, name, description }),
  updateAgent: (key: string, name: string, description = "") =>
    patch<{ ok: boolean }>(`/agents/${key}`, { name, description }),
  deleteAgent: (key: string) => del<{ deleted: string }>(`/agents/${key}`),

  // ---- conversations (chat page) ----
  conversations: () => get<{ conversations: Conversation[] }>("/conversations").then((r) => arr(r.conversations)),
  createConversation: (agent_key: string, title = "", llm_profile_id?: number | null) =>
    post<Conversation>("/conversations", { agent_key, title, llm_profile_id: llm_profile_id ?? null }),
  updateConversation: (id: number, input: { title?: string; pinned?: boolean }) =>
    patch<Conversation>(`/conversations/${id}`, input),
  renameConversation: (id: number, title: string) => patch<Conversation>(`/conversations/${id}`, { title }),
  pinConversation: (id: number, pinned: boolean) => patch<Conversation>(`/conversations/${id}`, { pinned }),
  updateConversationProfile: (id: number, llm_profile_id: number | null) =>
    patch<{ ok: boolean }>(`/conversations/${id}/profile`, { llm_profile_id }),
  deleteConversation: (id: number) => del<{ deleted: number }>(`/conversations/${id}`),
  deleteConversations: (ids: number[]) =>
    post<{ items: { id: number; ok: boolean; error?: string }[] }>("/conversations/delete/batch", { ids }),
  // Incremental tail: steps after `since` (id ASC) — live poll + post-send fetch.
  conversationMessages: (id: number, since = 0) =>
    get<{ items: Activity[]; cursor: number; running: boolean }>(`/conversations/${id}/messages?since=${since}`).then(
      (r) => ({ items: arr(r.items), cursor: r.cursor ?? 0, running: !!r.running }),
    ),
  // Reverse pagination: the latest `limit` steps (before=0) or the page of older
  // steps ending before id `before`. hasMore = still-older steps exist.
  conversationHistory: (id: number, before = 0, limit = 200) => {
    const q = new URLSearchParams({ limit: String(limit) });
    if (before > 0) q.set("before", String(before));
    return get<{ items: Activity[]; cursor: number; running: boolean; hasMore: boolean }>(
      `/conversations/${id}/messages?${q.toString()}`,
    ).then((r) => ({ items: arr(r.items), cursor: r.cursor ?? 0, running: !!r.running, hasMore: !!r.hasMore }));
  },
  conversationMsgDetail: (id: number, seq: number) =>
    get<{ detail: string }>(`/conversations/${id}/messages/${seq}`).then((r) => r.detail ?? ""),
  sendConversationMessage: (id: number, message: string, attachments?: ChatAttachment[]) =>
    post<{ status: string }>(`/conversations/${id}/messages`, { message, attachments }),
  stopConversation: (id: number) => post<{ status: string }>(`/conversations/${id}/stop`, {}),
  saveAgentPrompt: (key: string, template: string, note = "") =>
    put<{ version: number }>(`/agents/${key}/prompt`, { template, note }),
  resetAgentPrompt: (key: string) => post<{ version: number }>(`/agents/${key}/prompt/reset`, {}),
  // Wrap-up prompt (settlement hint on timeout/exhausted steps); empty prompt = clear override, use built-in default;
  // omit max_turns to leave unchanged, pass 0 = use the built-in default turn count
  saveAgentWrapup: (key: string, prompt: string, maxTurns?: number) =>
    put<{ ok: boolean }>(`/agents/${key}/wrapup`, { prompt, max_turns: maxTurns }),
  resetAgentWrapup: (key: string) =>
    post<{ ok: boolean; wrapup_default: string; wrapup_max_turns_default: number }>(`/agents/${key}/wrapup/reset`, {}),
  // Task-level timeout wrap-up text (worker/planner only); empty prompt = clear, use built-in default
  saveAgentTaskTimeoutWrapup: (key: string, prompt: string, maxTurns?: number) =>
    put<{ ok: boolean }>(`/agents/${key}/wrapup/task-timeout`, { prompt, max_turns: maxTurns }),
  resetAgentTaskTimeoutWrapup: (key: string) =>
    post<{ ok: boolean; task_timeout_wrapup_default: string; task_timeout_wrapup_max_turns_default: number }>(
      `/agents/${key}/wrapup/task-timeout/reset`,
      {},
    ),
  // P3 triggers (custom agents only)
  agentTriggers: (key: string) =>
    get<{ triggers: AgentTrigger[] }>(`/agents/${key}/triggers`).then((r) => arr(r.triggers)),
  createTrigger: (key: string, t: Omit<AgentTrigger, "id" | "agent_key" | "last_fire">) =>
    post<AgentTrigger>(`/agents/${key}/triggers`, t),
  updateTrigger: (id: number, t: Omit<AgentTrigger, "id" | "agent_key" | "last_fire">) =>
    patch<{ ok: boolean }>(`/triggers/${id}`, t),
  deleteTrigger: (id: number) => del<{ deleted: number }>(`/triggers/${id}`),
  saveAgentConfig: (
    key: string,
    patch: {
      llm_profile_id?: number | null; // number = bind; null = unbind (follow task/global); omitted = leave unchanged
      max_turns?: number;
      run_seconds?: number;
      web_search?: boolean;
      interactive_shell?: boolean;
      trigger_run_mode?: "serial" | "parallel";
      trigger_merge_mode?: "by_task" | "all" | "none";
      trigger_max_parallel?: number;
    },
  ) => put<{ ok: boolean }>(`/agents/${key}/config`, patch),
  agentPromptVersions: (key: string) =>
    get<{ versions: PromptVersion[] }>(`/agents/${key}/prompts`).then((r) => arr(r.versions)),
  agentVariables: (key: string) =>
    get<{ variables: PromptVar[] }>(`/agents/${key}/variables`).then((r) => arr(r.variables)),
  previewAgentPrompt: (key: string, template: string, sample?: Record<string, string>) =>
    post<{ rendered: string; error?: string }>(`/agents/${key}/prompt/preview`, { template, sample }),
  getAgentVisibility: (key: string) => get<{ mcp: number[]; skill: string[] }>(`/agents/${key}/visibility`),
  setAgentVisibility: (key: string, mcp: number[], skill: string[]) =>
    put<{ ok: boolean }>(`/agents/${key}/visibility`, { mcp, skill }),

  // ---- tools (built-in tool catalog) ----
  tools: () => get<{ tools: Tool[] }>("/tools").then((r) => arr(r.tools)),
  saveTool: (key: string, patch: Pick<Tool, "description" | "schema" | "agents" | "enabled">) =>
    put<{ ok: boolean }>(`/tools/${key}`, patch),
  resetTool: (key: string) => post<{ ok: boolean }>(`/tools/${key}/reset`, {}),
  // custom tools
  createCustomTool: (
    t: Pick<Tool, "key" | "description" | "schema" | "agents" | "enabled" | "kind" | "exec" | "deferred">,
  ) => post<{ key: string }>("/tools/custom", t),
  updateCustomTool: (
    key: string,
    t: Pick<Tool, "description" | "schema" | "agents" | "enabled" | "kind" | "exec" | "deferred">,
  ) => put<{ ok: boolean }>(`/tools/custom/${key}`, t),
  deleteCustomTool: (key: string) => del<{ deleted: string }>(`/tools/custom/${key}`),
  testCustomTool: (body: { kind: string; exec: Record<string, unknown>; params: Record<string, unknown> }) =>
    post<{ output: string; is_error: boolean }>("/tools/custom/test", body),
  detectPython: () => post<{ python_interpreter: string }>("/settings/python/detect", {}),

  // ---- mcp ----
  mcpServers: () => get<{ servers: MCPServer[] }>("/mcp").then((r) => arr(r.servers)),
  saveMcpServer: (m: Partial<MCPServer>) => post<{ id: number }>("/mcp", m),
  deleteMcpServer: (id: number) => del<{ deleted: number }>(`/mcp/${id}`),
  mcpTools: (id: number) => get<{ tools: MCPTool[] }>(`/mcp/${id}/tools`).then((r) => arr(r.tools)),
  refreshMcpServer: (id: number) => post<{ tools: MCPTool[] }>(`/mcp/${id}/refresh`, {}).then((r) => arr(r.tools)),

  // ---- asset sync (ScopeSentry data source) ----
  ssStatus: () =>
    get<{ exists: boolean; configured: boolean; enabled: boolean; reachable: boolean; url?: string; tools: string[] }>(
      "/sync/scopesentry/status",
    ),
  ssDatasource: (body: { url?: string; api_key?: string }) =>
    post<{ id: number; enabled: boolean }>("/sync/scopesentry/datasource", body),
  ssProjects: (page = 1, size = 50, search = "") =>
    get<{ projects: SSProject[]; tag: Record<string, number> }>(
      `/sync/scopesentry/projects?page=${page}&size=${size}${search ? `&search=${encodeURIComponent(search)}` : ""}`,
    ).then((r) => ({ projects: arr(r.projects), tag: r.tag ?? {} })),
  ssTasks: (page = 1, size = 50, search = "") =>
    get<{ tasks: SSTask[] }>(
      `/sync/scopesentry/tasks?page=${page}&size=${size}${search ? `&search=${encodeURIComponent(search)}` : ""}`,
    ).then((r) => arr(r.tasks)),
  ssSync: (body: {
    dimension: "project" | "task";
    targets: string[];
    asset_types: string[];
    create_company?: boolean;
    page_size?: number;
  }) =>
    post<{
      synced: Record<string, number>;
      companies: string[] | null;
      warnings: string[] | null;
      errors: string[] | null;
    }>("/sync/scopesentry/sync", body),

  // ---- skills (filesystem) ----
  skills: () => get<{ skills: SkillItem[] }>("/skills").then((r) => arr(r.skills)),
  createSkill: (s: {
    name: string;
    description: string;
    license?: string;
    compatibility?: string;
    mcps?: string[];
    instructions?: string;
  }) => post<{ name: string }>("/skills", s),
  // uploadSkill installs a skill from a .zip (multipart). Surfaces the backend
  // error text (e.g. already exists / missing SKILL.md) so the UI can show a precise message.
  uploadSkill: async (file: File, overwrite = false): Promise<{ name: string; files: number }> => {
    if (MOCK) return { name: file.name.replace(/\.zip$/i, ""), files: 1 };
    const fd = new FormData();
    fd.append("file", file);
    const token = getToken();
    const r = await apiFetch(`/api/skills/upload${overwrite ? "?overwrite=true" : ""}`, {
      method: "POST",
      body: fd,
      headers: token ? { Authorization: `Bearer ${token}` } : {},
    });
    const body = await r.json().catch(() => ({}));
    if (!r.ok) throw new Error(body?.error || `Upload failed (${r.status})`);
    return body;
  },
  deleteSkill: (name: string) => del<{ deleted: string }>(`/skills/${name}`),
  updateSkillMeta: (
    name: string,
    meta: { mcps?: string[]; description?: string; license?: string; compatibility?: string },
  ) => put<{ ok: boolean }>(`/skills/${name}/meta`, meta),
  createSkillDir: (skill: string, path: string) => post<{ dir: string }>(`/skills/${skill}/dirs`, { path }),
  skillFiles: (name: string) => get<{ files: string[] }>(`/skills/${name}/files`).then((r) => r.files),
  readSkillFile: (name: string, file: string) =>
    get<{ content: string; file: string }>(`/skills/${name}/files/${file}`).then((r) => r.content),
  writeSkillFile: (name: string, file: string, content: string) =>
    put<{ ok: boolean }>(`/skills/${name}/files/${file}`, { content }),
  deleteSkillPath: (skill: string, path: string) => del<{ deleted: string }>(`/skills/${skill}/files/${path}`),
  skillUsage: (name: string, limit = 50) =>
    get<{ calls: SkillCall[] }>(`/skills/${name}/usage?limit=${limit}`).then((r) => arr(r.calls)),
  missingSkills: (limit = 20) =>
    get<{ missing: MissingSkill[] }>(`/skills/missing?limit=${limit}`).then((r) => arr(r.missing)),

  // ---- visibility (MCP resource side) ---- (agent ids are strings per spec)
  resourceVisibility: (kind: string, id: number) =>
    get<{ agents: string[] }>(`/visibility/${kind}/${id}`).then((r) => arr(r.agents)),
  toggleVisibility: (agentId: string, kind: string, resourceId: number, visible: boolean) =>
    post<{ ok: boolean }>("/visibility/toggle", { agent_id: agentId, kind, resource_id: resourceId, visible }),

  // ---- visibility (Skill, by name) ----
  skillVisibility: (name: string) => get<{ agents: string[] }>(`/visibility/skill/${name}`).then((r) => arr(r.agents)),
  toggleSkillVisibility: (agentId: string, skillName: string, visible: boolean) =>
    post<{ ok: boolean }>("/visibility/skill/toggle", { agent_id: agentId, skill_name: skillName, visible }),

  // ---- intercept rules ----
  interceptRules: () => get<{ rules: InterceptRule[] }>("/intercept/rules").then((r) => arr(r.rules)),
  createInterceptRule: (rule: Omit<InterceptRule, "id" | "created_at" | "updated_at">) =>
    post<InterceptRule>("/intercept/rules", rule),
  updateInterceptRule: (id: number, rule: Omit<InterceptRule, "id" | "created_at" | "updated_at">) =>
    put<InterceptRule>(`/intercept/rules/${id}`, rule),
  deleteInterceptRule: (id: number) => del<{ deleted: number }>(`/intercept/rules/${id}`),
  toggleInterceptRule: (id: number, enabled: boolean) =>
    post<{ ok: boolean; enabled: boolean }>(`/intercept/rules/${id}/toggle`, { enabled }),

  // ---- asset intercept rules (asset blocking: global blocklist) ----
  assetInterceptRules: () => get<{ rules: AssetInterceptRule[] }>("/asset-intercept/rules").then((r) => arr(r.rules)),
  createAssetInterceptRule: (rule: Pick<AssetInterceptRule, "enabled" | "kind" | "pattern" | "note" | "expires_at">) =>
    post<AssetInterceptRule>("/asset-intercept/rules", rule),
  updateAssetInterceptRule: (
    id: number,
    rule: Pick<AssetInterceptRule, "enabled" | "kind" | "pattern" | "note" | "expires_at">,
  ) => put<AssetInterceptRule>(`/asset-intercept/rules/${id}`, rule),
  deleteAssetInterceptRule: (id: number) => del<{ deleted: number }>(`/asset-intercept/rules/${id}`),
  toggleAssetInterceptRule: (id: number, enabled: boolean) =>
    post<{ ok: boolean; enabled: boolean }>(`/asset-intercept/rules/${id}/toggle`, { enabled }),

  // ---- intercept pending (ask) ----
  interceptPending: (taskId?: string) =>
    get<{ pending: InterceptPending[] }>(
      taskId ? `/intercept/pending?task_id=${encodeURIComponent(taskId)}` : "/intercept/pending",
    ).then((r) => arr(r.pending)),
  interceptPendingSummary: (taskId?: string): Promise<InterceptPendingSummary> =>
    get<{ count?: number; agent_names?: string[] }>(
      taskId ? `/intercept/pending/summary?task_id=${encodeURIComponent(taskId)}` : "/intercept/pending/summary",
    ).then((r) => ({
      count: r.count ?? 0,
      agent_names: arr(r.agent_names),
    })),
  interceptGetOne: (id: number) => get<InterceptPending>(`/intercept/pending/${id}`),
  interceptDecide: (id: number, decision: "allowed" | "denied") =>
    post<{ ok: boolean }>(`/intercept/pending/${id}/decide`, { decision }),
  interceptExecution: (id: number, conversationId?: number) =>
    get<import("@/lib/types").InterceptExecution>(
      `/intercept/history/${id}/execution${conversationId ? `?conversation=${conversationId}` : ""}`,
    ),
  interceptDetail: (id: number) => get<InterceptDetail>(`/intercept/history/${id}`),
  interceptHistory: () => get<{ items: InterceptApprovalRow[] }>("/intercept/history").then((r) => arr(r.items)),
  interceptHistoryPage: (page = 1, size = 20, filter: InterceptApprovalFilter = {}): Promise<InterceptApprovalPage> =>
    get<{
      items: InterceptApprovalRow[];
      total?: number;
      total_approximate?: boolean;
      total_capped?: boolean;
      has_more?: boolean;
    }>(`/intercept/history?${interceptPageQuery(page, size, filter)}`).then((r) => ({
      items: arr(r.items),
      total: r.total ?? r.items?.length ?? 0,
      total_approximate: Boolean(r.total_approximate),
      total_capped: Boolean(r.total_capped),
      has_more: Boolean(r.has_more),
    })),
  interceptTaskPage: (
    taskId: string,
    page = 1,
    size = 20,
    filter: InterceptApprovalFilter = {},
  ): Promise<InterceptApprovalPage> =>
    get<{
      items: InterceptApprovalRow[];
      total?: number;
      total_approximate?: boolean;
      total_capped?: boolean;
      has_more?: boolean;
    }>(`/intercept/task/${encodeURIComponent(taskId)}?${interceptPageQuery(page, size, filter)}`).then((r) => ({
      items: arr(r.items),
      total: r.total ?? r.items?.length ?? 0,
      total_approximate: Boolean(r.total_approximate),
      total_capped: Boolean(r.total_capped),
      has_more: Boolean(r.has_more),
    })),

  // ---- intercept tool-config (global tool interception scope) ----
  interceptGetToolConfig: async (): Promise<{ enabled_tools: string[] }> => {
    if (MOCK) return { enabled_tools: ["bash"] };
    const token = getToken();
    const r = await apiFetch("/api/intercept/tool-config", {
      headers: token ? { Authorization: `Bearer ${token}` } : {},
    });
    if (!r.ok) throw new Error(await r.text());
    return r.json();
  },
  interceptSetToolConfig: async (enabledTools: string[]): Promise<void> => {
    if (MOCK) return;
    const token = getToken();
    const r = await apiFetch("/api/intercept/tool-config", {
      method: "PUT",
      headers: {
        "Content-Type": "application/json",
        ...(token ? { Authorization: `Bearer ${token}` } : {}),
      },
      body: JSON.stringify({ enabled_tools: enabledTools }),
    });
    if (!r.ok) throw new Error(await r.text());
  },

  // ---- intercept LLM judge (model-based fallback approval, global config) ----
  interceptGetJudgeConfig: () => get<JudgeConfig>("/intercept/judge"),
  interceptSetJudgeConfig: (cfg: JudgeConfig) => put<{ ok: boolean }>("/intercept/judge", cfg),
  interceptJudgeUsage: (days = 30) => get<JudgeUsage>(`/intercept/judge/usage?days=${days}`),

  // ---- commands (tool execution history, any tool) ----
  commands: (params?: { task?: string; q?: string; page?: number; size?: number }) => {
    const sp = new URLSearchParams();
    if (params?.task) sp.set("task", params.task);
    if (params?.q) sp.set("q", params.q);
    sp.set("page", String(params?.page ?? 0));
    sp.set("size", String(params?.size ?? 50));
    return get<{ commands: CommandRecord[]; total: number }>(`/commands?${sp}`);
  },
  // Tool call counts; reuses the list's task/q filters and counts the full result set, not just the current page.
  commandStats: (params?: { task?: string; q?: string }) => {
    const sp = new URLSearchParams();
    if (params?.task) sp.set("task", params.task);
    if (params?.q) sp.set("q", params.q);
    return get<{ stats: ToolStat[] }>(`/commands/stats?${sp}`);
  },

  // ---- LLM records ----
  llmRecords: (params?: { model?: string; session?: string; task?: string; page?: number; size?: number }) => {
    const sp = new URLSearchParams();
    if (params?.model) sp.set("model", params.model);
    if (params?.session) sp.set("session", params.session);
    if (params?.task) sp.set("task", params.task);
    if (params?.page !== undefined) sp.set("page", String(params.page));
    sp.set("size", String(params?.size ?? 50));
    return get<{ records: LLMRecordItem[]; total: number }>(`/llm/records?${sp}`);
  },
  llmRecordDetail: (id: number) => get<LLMRecordDetail>(`/llm/records/${id}`),
  llmTasks: () => get<{ tasks: LLMTask[] }>(`/llm/records/tasks`),
  llmRecordsDeleteTask: (task: string) => del<{ deleted: number }>(`/llm/records?task=${encodeURIComponent(task)}`),
  // Aggregate this task's token usage by model (from the always-on llm_usage ledger, exact per call;
  // per-agent binding / polling / interruption usage all covered).
  tokensByModel: (task: string) =>
    get<{ models: ModelTokenStat[] }>(`/llm/records/by-model?task=${encodeURIComponent(task)}`),

  // ---- one-click update ----
  // The backend is authoritative for checks: it performs the download, and it is common for the
  // browser to reach GitHub while the server cannot (server on an intranet, proxy configured only
  // in the browser); updating would then always fail. The backend caches GitHub query results for
  // 30 minutes (unauthenticated GitHub API is 60 req/hour/IP, and the top bar checks on every full
  // page load, so no cache would exhaust the quota quickly). force=true bypasses the cache, for
  // when the user explicitly clicks "Check for updates".
  getUpdateSettings: () => get<UpdateSettings>("/update/settings"),
  saveUpdateSettings: (settings: UpdateSettings) => put<UpdateSettings>("/update/settings", settings),
  checkUpdate: (force = false) => get<UpdateCheck>(`/update/check${force ? "?force=1" : ""}`),
  // Returns 202 immediately; the actual download runs in the background and progress goes through /api/update/stream.
  applyUpdate: () => post<{ ok: boolean; target: string }>(`/update/apply`),
  rollbackUpdate: () => post<{ ok: boolean }>(`/update/rollback`),

  // ---- security intelligence (C01) ----
  securitySources: () => get<{ sources: SecuritySource[] }>("/v1/security/sources").then((r) => arr(r.sources)),
  createSecuritySource: (input: {
    name: string;
    source_type: SecuritySource["source_type"];
    source_uri?: string;
    license?: string;
    license_url?: string;
    trust_level?: SecuritySource["trust_level"];
    enabled?: boolean;
    notes?: string;
    default_format?: SecuritySource["default_format"];
    sync_interval_seconds?: number;
    auth_token?: string;
  }) => post<SecuritySource>("/v1/security/sources", input),
  setSecuritySourceEnabled: (id: number, enabled: boolean) =>
    post<SecuritySource>(`/v1/security/sources/${id}/enabled`, { enabled }),
  updateSecuritySourceSchedule: (
    id: number,
    input: { sync_interval_seconds: number; default_format: SecuritySource["default_format"]; auth_token?: string },
  ) => post<SecuritySource>(`/v1/security/sources/${id}/schedule`, input),
  discoverTaxiiCollections: (base_url: string, auth_token?: string) =>
    post<{ collections: TaxiiCollection[] }>("/v1/security/taxii/discover", { base_url, auth_token: auth_token ?? "" }),
  securitySyncRuns: (id: number) =>
    get<{ runs: SourceSyncRun[] }>(`/v1/security/sources/${id}/sync-runs`).then((r) => arr(r.runs)),
  securitySyncSource: (id: number, documents: string[] = []) =>
    post<{ run_id: number; status: string; format?: string; imported: number; rejected: number; error?: string }>(
      `/v1/security/sources/${id}/sync`,
      { documents },
    ),
  securityImports: (status?: RuleImport["status"]) => {
    const q = status ? `?status=${status}` : "";
    return get<{ imports: RuleImport[] }>(`/v1/security/imports${q}`).then((r) => arr(r.imports));
  },
  securityImportRule: (content: string, sourceId?: number | null, format: "sigma" | "yara" | "suricata" = "sigma") =>
    post<{ import: RuleImport; imports?: RuleImport[]; duplicate: boolean; rejected?: number }>(
      "/v1/security/rules/import",
      {
        content,
        source_id: sourceId ?? null,
        format,
      },
    ),
  securityImportStix: (content: string, sourceId?: number | null) =>
    post<StixImportResult>("/v1/security/stix/import", { content, source_id: sourceId ?? null }),
  securityPromoteImport: (id: number, changelog?: string) =>
    post<{ rule: DetectionRule; version: number }>(`/v1/security/imports/${id}/promote`, {
      changelog: changelog ?? "",
    }),
  securityRejectImport: (id: number, reason: string) =>
    post<{ rejected: number }>(`/v1/security/imports/${id}/reject`, { reason }),
  securityRules: (status?: RuleStatus) => {
    const q = status ? `?status=${status}` : "";
    return get<{ rules: DetectionRule[] }>(`/v1/security/rules${q}`).then((r) => arr(r.rules));
  },
  securityRule: (id: number) => get<{ rule: DetectionRule; versions: RuleVersion[] }>(`/v1/security/rules/${id}`),
  securityRuleVersion: (id: number, version: number) =>
    get<RuleVersion>(`/v1/security/rules/${id}/versions/${version}`),
  securityTransitionRule: (id: number, status: RuleStatus) =>
    post<DetectionRule>(`/v1/security/rules/${id}/transition`, { status }),
  securityRollbackRule: (id: number, version: number) =>
    post<DetectionRule>(`/v1/security/rules/${id}/rollback`, { version }),
  securityIndicators: (type?: ThreatIndicator["type"]) => {
    const q = type ? `?type=${type}` : "";
    return get<{ indicators: ThreatIndicator[] }>(`/v1/security/indicators${q}`).then((r) => arr(r.indicators));
  },
  securityRuntimePolicy: () => get<RuntimePolicy>("/v1/security/policy"),
  setSecurityRuntimePolicy: (policy: RuntimePolicy) => put<RuntimePolicy>("/v1/security/policy", policy),
  securityEmergencyStop: (stop: boolean, reason = "") =>
    post<{ emergency_stop: boolean; paused_tasks: number; session_epoch: number }>("/v1/security/emergency-stop", {
      stop,
      reason,
    }),
  securityDecisions: (opts?: { task?: string; minRisk?: string; limit?: number }) => {
    const sp = new URLSearchParams();
    if (opts?.task) sp.set("task", opts.task);
    if (opts?.minRisk) sp.set("min_risk", opts.minRisk);
    if (opts?.limit) sp.set("limit", String(opts.limit));
    const q = sp.toString();
    return get<{ decisions: PolicyDecision[] }>(`/v1/security/decisions${q ? `?${q}` : ""}`).then((r) =>
      arr(r.decisions),
    );
  },
  securityDecisionSummary: () => get<PolicyDecisionSummary>("/v1/security/decisions/summary"),
  securityEvents: (opts?: { task?: string; trace?: string; type?: string; minSeverity?: string; limit?: number }) => {
    const sp = new URLSearchParams();
    if (opts?.task) sp.set("task", opts.task);
    if (opts?.trace) sp.set("trace", opts.trace);
    if (opts?.type) sp.set("type", opts.type);
    if (opts?.minSeverity) sp.set("min_severity", opts.minSeverity);
    if (opts?.limit) sp.set("limit", String(opts.limit));
    const q = sp.toString();
    return get<{ events: SecurityEvent[] }>(`/v1/security/events${q ? `?${q}` : ""}`).then((r) => arr(r.events));
  },
  securityTaskTimeline: (taskId: string) =>
    get<{ task_id: string; events: SecurityEvent[] }>(`/v1/security/tasks/${encodeURIComponent(taskId)}/timeline`).then(
      (r) => arr(r.events),
    ),
  securityVerifyChain: () => get<ChainVerification>("/v1/security/events/verify"),
  securityAuditHealth: () => get<AuditHealth>("/v1/security/events/health"),
  securityLabScenarios: () =>
    get<{ scenarios: LabScenario[] }>("/v1/security/lab/scenarios").then((r) => arr(r.scenarios)),
  securityLabRuns: (scenarioId?: number) =>
    get<{ runs: LabRun[] }>(`/v1/security/lab/runs${scenarioId ? `?scenario=${scenarioId}` : ""}`).then((r) =>
      arr(r.runs),
    ),
  securityLabRunAll: () => post<{ pass: number; fail: number; runs: LabRun[] }>("/v1/security/lab/run-all"),
  securityLabRunScenario: (id: number) => post<LabRun>(`/v1/security/lab/scenarios/${id}/run`),
  securityLabSetEnabled: (id: number, enabled: boolean) =>
    post<LabScenario>(`/v1/security/lab/scenarios/${id}/enabled`, { enabled }),
  securityLabSummary: () => get<LabSummary>("/v1/security/lab/summary"),
  securityValidationPlans: () =>
    get<{ plans: ValidationPlan[] }>("/v1/security/validation/plans").then((r) => arr(r.plans)),
  securityValidationRuns: (planId: number) =>
    get<{ runs: ValidationRun[] }>(`/v1/security/validation/plans/${planId}/runs`).then((r) => arr(r.runs)),
  securityValidationReport: (runId: number) => get<ValidationReport>(`/v1/security/validation/runs/${runId}/report`),
  securityApproveValidationPlan: (id: number) => post<ValidationPlan>(`/v1/security/validation/plans/${id}/approve`),
  securityStartValidationRun: (id: number) => post<ValidationRun>(`/v1/security/validation/plans/${id}/run`),
  securityFindings: (status?: string) =>
    get<{ findings: SecurityFinding[] }>(`/v1/security/findings${status ? `?status=${status}` : ""}`).then((r) =>
      arr(r.findings),
    ),
  securityFindingsFromValidation: (runId: number) =>
    post<{ findings: SecurityFinding[] }>(`/v1/security/findings/from-validation/${runId}`),
  securityProposals: () =>
    get<{ proposals: UpgradeProposal[] }>("/v1/security/proposals").then((r) => arr(r.proposals)),
  securityDecideProposal: (id: number, approve: boolean) =>
    post<UpgradeProposal>(`/v1/security/proposals/${id}/${approve ? "approve" : "reject"}`),
  securityReleases: () => get<{ releases: ReleasePackage[] }>("/v1/security/releases").then((r) => arr(r.releases)),
  securityCreateRelease: (proposalId: number) =>
    post<ReleasePackage>("/v1/security/releases", { proposal_id: proposalId }),
  securityReleaseKey: () => get<ReleaseKeyStatus>("/v1/security/release-key"),
  securityRotateReleaseKey: () => post<ReleaseKeyStatus>("/v1/security/release-key/rotate"),
  securityVerifyRelease: (id: number) => get<{ valid: boolean; reason?: string }>(`/v1/security/releases/${id}/verify`),
  securityProposalGate: (id: number) =>
    get<{ gate: RegressionGate | null }>(`/v1/security/proposals/${id}/gate`).then((r) => r.gate),
  securityRunProposalGate: (id: number) => post<RegressionGate>(`/v1/security/proposals/${id}/gate`),
  securityReleaseDiff: (id: number) => get<ReleaseDiff>(`/v1/security/releases/${id}/diff`),
  securityReleasePackageUrl: (id: number) => `/api/v1/security/releases/${id}/package`,
  securityRollbackRelease: (id: number) =>
    post<{ rolled_back: ReleasePackage; current: ReleasePackage | null }>(`/v1/security/releases/${id}/rollback`),
  securityEventsExportUrl: (opts?: { task?: string; format?: "jsonl" | "csv" }) => {
    const sp = new URLSearchParams();
    if (opts?.task) sp.set("task", opts.task);
    sp.set("format", opts?.format ?? "jsonl");
    return `/api/v1/security/events/export?${sp}`;
  },
  securityImportIndicators: (
    indicators: { type: ThreatIndicator["type"]; value: string; confidence?: number }[],
    sourceId?: number | null,
  ) =>
    post<{ imported: number }>("/v1/security/indicators/import", {
      indicators,
      source_id: sourceId ?? null,
    }),
};
