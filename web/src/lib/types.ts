// ARTEX domain model — types used across the UI.
// Derived from the functional spec (section 7: key data shapes).

export type TaskStatus = "created" | "queued" | "running" | "paused" | "done" | "failed" | "timeout";
export type EngineMode = "exploring" | "paused" | "stalled" | "idle";

// Keep these limits aligned with db.MaxTaskRemarkRunes and db.MaxTaskWorkerCount.
export const MAX_TASK_REMARK_RUNES = 2000;
export const MAX_FINDING_REMARK_RUNES = 2000;
export const MAX_TASK_WORKER_COUNT = 50;

// Parse the optional worker-count input without silently changing invalid values.
// An empty field means 0 (use the global default); every other value must be an
// integer in the backend's accepted range.
export function parseWorkerCountInput(value: string): number | null {
  const trimmed = value.trim();
  if (trimmed === "") return 0;
  const parsed = Number(trimmed);
  if (!Number.isFinite(parsed) || !Number.isInteger(parsed)) return null;
  if (parsed < 0 || parsed > MAX_TASK_WORKER_COUNT) return null;
  return parsed;
}

export interface Task {
  numeric_id?: number; // Underlying numeric identity when demo route IDs use aliases.
  distinct_findings?: FindingDistinctStats;
  id: string;
  remark?: string;
  worker_count?: number; // Worker count for this task; 0/absent = use the global default
  worker_actual_count?: number; // currently live Worker pool loops, including loops exiting during scale-down
  worker_target_count?: number; // currently desired number of Worker slots
  name?: string; // optional task name; empty/absent = unnamed, display falls back to description
  category_id?: number;
  category_name?: string;
  pinned?: boolean;
  pinned_at?: string | null;
  description: string;
  goal: string;
  status: TaskStatus;
  no_result_seconds?: number;
  no_result_min_findings?: number;
  no_result_min_severity?: "" | "low" | "medium" | "high" | "critical";
  stop_reason?: string;
  created_at: string;
  created_unix?: number;
  completed_at?: string; // RFC3339 finish time (done/failed); "" if unfinished
  completed_unix?: number; // completed_at as unix seconds (0/undef if unfinished)
  last_activity_unix?: number; // unix seconds of the last activity (0/undef if none)
  run_seconds?: number; // backend-computed active runtime seconds
  active_run_seconds?: number; // completed running segments in seconds
  run_segment_started_unix?: number; // current running segment start; 0 when inactive
  paused?: boolean;
  pause_reason?: string;
  reconnect?: { attempt: number; max: number; next_at?: number; exhausted: boolean; last_error?: string };
  queued?: boolean;
  active?: boolean;
  in_flight?: number;
  findings?: { critical: number; high: number; medium: number; low: number }; // registered finding count (by severity)
  last_activity?: string;
  stalled?: boolean;
  goals_total?: number;
  goals_met?: number;
  engine_mode?: EngineMode;
  tokens?: TokenTotal; // whole-task token consumption
  llm_profile_id?: number; // LLM profile used; absent = default profile
  llm_profile_ids?: number[]; // ordered task-level failover chain
  active_llm_profile_id?: number; // profile used by the next LLM call
  llm_failover_state?: "default" | "ready" | "chain_exhausted" | string;
  llm_failover_reason?: string;
  source_task_ids?: string[]; // directly related tasks inherited as read-only context
  archive_blocked_by_task_id?: string; // live direct dependent that must be archived first
  company_ids?: number[]; // associated company scopes; current company assets join the task at creation
  share_global_assets?: boolean; // opt-in global asset visibility; default false
  coverage_enabled?: boolean; // asset coverage feature toggle (fixed at creation, on by default); false = don't compute or show coverage
}

export interface TaskCategory {
  id: number;
  name: string;
  task_count: number;
  created_at: string;
  updated_at: string;
}

export interface TaskTemplate {
  id: number;
  name: string;
  description: string;
  goal: string;
  remark?: string; // preset notes
  category_id?: number | null; // preset category; null/absent = none
  intercept_rules?: AssetInterceptRuleInput[]; // preset task-level intercept/allow rules
  worker_count?: number; // preset Worker count; 0/absent = use the global default
  created_at: string;
  updated_at: string;
}

export interface DeleteTaskOptions {
  delete_assets: boolean;
  delete_traffic: boolean;
  delete_files: boolean;
  delete_findings: boolean;
  delete_llm_records: boolean;
}

export interface DeleteTaskResult {
  deleted: string;
  assets_deleted: number;
  assets_detached: number;
  traffic_deleted: number;
  files_deleted: boolean;
  findings_deleted: number;
  llm_records_deleted: number;
  cleanup_warning?: string;
}

export type TaskArchiveState =
  | "archive_queued"
  | "archiving"
  | "archive_failed"
  | "ready"
  | "restore_queued"
  | "restoring"
  | "restore_failed"
  | "delete_queued"
  | "deleting"
  | "delete_failed";

export interface TaskArchiveTokenStats {
  calls?: number;
  input_tokens?: number;
  output_tokens?: number;
  cache_read_tokens?: number;
  cache_write_tokens?: number;
}

export interface TaskArchive {
  id: number;
  task_id: number;
  state: TaskArchiveState;
  phase: string;
  progress: number;
  error?: string;
  warnings?: string[];
  format_version: number;
  sha256?: string;
  original_size: number;
  compressed_size: number;
  task_name: string;
  task_description: string;
  task_goal: string;
  original_status: TaskStatus;
  category_id?: number;
  category_name?: string;
  source_task_ids: number[];
  remaining_timeout_seconds: number;
  data_counts: Record<string, number>;
  aggregate_stats: {
    tokens?: TaskArchiveTokenStats;
    skills?: Record<string, number>;
    tools?: Record<string, number>;
    findings?: Record<string, number>;
  };
  archived_at?: string;
  requested_at: string;
  created_at: string;
  updated_at: string;
}

export interface TaskArchivePage {
  items: TaskArchive[];
  total: number;
  page: number;
  size: number;
}

export interface ArchiveBatchItem {
  id: string;
  archive_id?: number;
  ok: boolean;
  queued: boolean;
  error?: string;
}

// ---- Asset graph (global, shared across tasks) ----
export type AssetType =
  | "company"
  | "domain"
  | "ip"
  | "port"
  | "service"
  | "site"
  | "endpoint"
  | "parameter"
  | "tech"
  | "credential"
  | "data";

export type NodeState = "observed" | "confirmed" | "tombstoned";

export interface AssetNode {
  id: string;
  type: AssetType;
  name: string;
  key: string; // nkey
  value?: string;
  company_id?: string; // owning company asset id; empty = unassigned
  state: NodeState;
  confidence: number; // 0..1
  attrs?: Record<string, unknown>;
  first_seen: string;
  last_seen: string;
}

export type AssetRel =
  | "owns"
  | "resolves"
  | "exposes"
  | "runs"
  | "serves"
  | "has_endpoint"
  | "has_param"
  | "fingerprinted"
  | "authenticates_as"
  | "reachable"
  | "has_subdomain";

export interface Edge {
  src: string;
  dst: string;
  rel: AssetRel | ExploreRel;
}

// Task asset view — server-side enriched, paginated.
export interface TaskAssetRef {
  id: string;
  name?: string;
  key: string;
  attrs?: Record<string, unknown>;
}

export interface TaskAssetItem extends AssetNode {
  techs?: TaskAssetRef[];
  auth?: TaskAssetRef[];
  params?: TaskAssetRef[];
}

export interface TaskAssetView {
  counts: Record<string, number>;
  total: number;
  items: TaskAssetItem[];
}

// One credential stored on a service or ip asset. `source` is set by the server:
// "operator" for entries added in the console, "agent" for ones found in testing.
// Rows recorded before the format was fixed may carry other fields.
export interface AssetAuthEntry {
  type?: string;
  username?: string;
  password?: string;
  token?: string;
  description?: string;
  status?: string;
  source?: string;
  [key: string]: unknown;
}

// ---- New unified asset model (new backend) ----
export type NewAssetType = "root_domain" | "ip" | "subdomain" | "app" | "service" | "endpoint";

export interface Asset {
  id: number;
  type: NewAssetType;
  company_id?: number;
  task_ids: number[];
  domain?: string;
  root_domain?: string;
  ip?: string;
  c_segment?: string;
  port?: number;
  icp?: string;
  bound_domains?: string[];
  open_ports?: { port: number; service?: string }[];
  record_type?: string;
  record_value?: string[] | string;
  bundle_id?: string;
  app_name?: string;
  category?: string;
  app_description?: string;
  app_icp?: string;
  url?: string;
  service_type?: string;
  service_name?: string;
  favicon_mmh3?: string;
  status_code?: number;
  content_length?: number;
  page_title?: string;
  technologies?: string[];
  auth?: AssetAuthEntry[];
  method?: string;
  params?: Record<string, unknown>[];
  extra?: Record<string, unknown>;
  last_seen: string;
  task_source?: string;
  task_source_summary?: string;
  task_source_node_id?: number;
}

export interface IntentAsset {
  intent_id: number | string;
  asset_id: number;
  type: NewAssetType;
  label: string;
  source: string;
  source_summary: string;
  source_node_id?: number;
  source_task_id: number;
  inherited: boolean;
}

export interface TaskAssetMutation {
  requested: number;
  attached: number;
  existing: number;
}

export interface TaskAssetScopeMutation {
  requested: number;
  assets_linked: number;
  assets_existing: number;
  scopes_added: number;
  scopes_existing: number;
}

// ---- Asset coverage graph (per task) ----
// A node in the force-directed "asset coverage graph". key is unique: asset="a:<id>", company="c:<id>",
// and a root domain with no asset row="r:<domain>". in_scope=false marks gray context nodes used only for edges.
export interface CoverageGraphNode {
  key: string;
  kind: "company" | "root_domain" | "subdomain" | "ip" | "service" | "app" | "endpoint";
  label: string;
  tested: boolean;
  in_scope: boolean;
  asset_id?: number;
  company_id?: number;
  domain?: string;
  root_domain?: string;
  ip?: string;
  url?: string;
  port?: number;
  service_type?: string;
  app_name?: string;
  page_title?: string;
  status_code?: number;
  zone?: "internet" | "boundary" | "internal";
  zone_reason?: string;
}

export interface CoverageGraphEdge {
  src: string;
  dst: string;
}

export interface CoverageGraphData {
  nodes: CoverageGraphNode[];
  edges: CoverageGraphEdge[];
}

// Intents/facts/findings linked to this asset in this task's exploration graph (used by the coverage graph node drawer).
export interface CoverageAssetRef {
  id: number;
  kind: string;
  state: string;
  summary: string;
  source_task_id?: string;
  inherited?: boolean;
}
export interface CoverageAssetRefs {
  intents: CoverageAssetRef[];
  facts: CoverageAssetRef[];
  findings: CoverageAssetRef[];
}

// ---- Workspace file manager (workDir) ----
export interface WorkspaceEntry {
  name: string;
  path: string; // workspace-relative, forward slashes
  dir: boolean;
  size: number;
  mtime: number; // unix millis
}
export interface WorkspaceListing {
  path: string;
  entries: WorkspaceEntry[];
}
export interface WorkspaceFile {
  path: string;
  size: number;
  binary: boolean;
  too_large?: boolean;
  content?: string;
}

// One task test scope entry (coverage denominator + authorization boundary).
export interface TaskScopeRow {
  id: number;
  task_id: number;
  kind: "company" | "root_domain" | "subdomain" | "ip" | "cidr" | "icp" | "keyword";
  company_id?: number;
  company_name?: string; // resolved by the backend via JOIN on companies; only set when kind=company
  domain?: string;
  net?: string;
  value?: string;
  source: "auto" | "agent" | "manual";
  reason?: string;
}

export type CompanyScopeKind = "domain" | "ip" | "cidr" | "icp" | "keyword";

// Structured asset scope rule submitted when creating a company.
export interface CompanyScopeRule {
  kind: CompanyScopeKind;
  value: string;
}

// Result of an asset scope write. errors are invalid rows in this submission; warnings are pre-existing
// data issues unrelated to this submission that make attribution results unexpected (e.g. an asset whose ip field holds a hostname).
export interface CompanyScopeMutation {
  added: number;
  skipped: number;
  invalid: number;
  errors?: string[];
  warnings?: string[];
}

// One company asset scope rule (the single source of truth for attribution).
export interface ScopeRow {
  id: number;
  company_id: number;
  kind: CompanyScopeKind;
  domain?: string; // set when kind=domain
  net?: string; // set when kind=ip|cidr
  value?: string; // may be returned directly by the backend when kind=icp|keyword
  raw: string; // raw user input, used for display and prefill
  reason?: string;
}

// Company: a type=company asset node + icon + asset count + asset scope rules.
export interface Company {
  id: number;
  name: string;
  logo?: string; // remote icon URL; if empty, the frontend uses the first letter of the name
  asset_count: number;
  scope?: ScopeRow[];
  // Credentials the operator was given for the engagement; tasks linked to the company read them.
  auth?: AssetAuthEntry[];
}

// ---- Exploration graph (per task) ----
export type ExploreKind = "task" | "begin" | "goal" | "intent" | "fact" | "finding" | "hint" | "digest";
export type GoalState = "open" | "met" | "abandoned";
export type IntentState = "open" | "running" | "paused" | "done" | "blocked" | "exhausted" | "stopped";
export type FindingState = "confirmed" | "dismissed";
export type HintState = "active" | "consumed";
export type ExploreRel = "spawns" | "derived_from" | "yields" | "proves" | "covers";

export interface TaskNode {
  id: string;
  type: ExploreKind;
  payload?: string;
  priority: number; // 0..10
  state: string; // GoalState | IntentState | FindingState | HintState
  origin: string;
  ts: string;
  source_task_id?: string;
  inherited?: boolean;
  delete_reason?: string; // deletion reason when an intent is soft-deleted (state='deleted')
}

// One page of the feed: nodes paginated by creation order + edges touching this page + nodes at the other
// end of those edges (refs, indexed by id), so each feed item can explain "where it came from and what it produced" without pulling the whole graph.
export interface ExplorationNodePage {
  items: TaskNode[];
  total: number;
  page: number;
  size: number;
  edges: Edge[];
  refs: Record<string, TaskNode>;
  // node id -> assets anchored to that node (shown alongside when a feed item expands, including this page's nodes and their neighbors).
  assets: Record<string, FindingAsset[]>;
}

export interface ExplorationNodeQuery {
  page?: number;
  size?: number;
  kinds?: ExploreKind[];
  states?: string[];
  q?: string;
  order?: "asc" | "desc";
}

// Goal used by the goal management card (the backend has already split payload into text/vulnclass).
export interface TaskGoal {
  id: string;
  text: string;
  vulnclass?: string;
  state: string; // GoalState
  origin?: string;
  ts: string;
}

// Operating constraint used by the constraint management card (allow=permitted / deny=forbidden).
export type ConstraintKind = "allow" | "deny";
export interface TaskConstraint {
  id: string;
  kind: ConstraintKind;
  text: string;
  origin?: string;
  ts?: string;
}

// ---- Findings ----
export type Severity = "critical" | "high" | "medium" | "low";

// Finding triage status: pending / in progress / confirmed / resolved / fixed / false positive / ignored / duplicate / risk accepted.
export type FindingStatus =
  | "pending"
  | "in_progress"
  | "confirmed"
  | "resolved"
  | "fixed"
  | "false_positive"
  | "ignored"
  | "duplicate"
  | "risk_accepted";

// FindingAsset is an asset bound to a finding (label pre-rendered by the backend).
export interface FindingAsset {
  id: string;
  type: string;
  label: string;
}

export interface Finding {
  case_id?: string;
  traffic_count?: number;
  evidence_version?: number;
  report_evidence_version?: number;
  report_stale?: boolean;
  id: string;
  finding_id?: string; // row id in the standalone findings table; handle for status updates (older in-task nodes may lack it)
  vulnclass: string;
  name?: string; // finding name; display falls back to vulnclass when empty
  severity: Severity;
  status: FindingStatus;
  summary: string;
  evidence: string;
  remark?: string; // manual notes
  report?: string; // detailed report (Markdown); returned only by the detail API, empty in lists
  report_conversation_id?: number;
  intent_id?: string;
  param_id?: string;
  task_id?: string;
  task_description?: string;
  source_task_id?: string;
  inherited?: boolean;
  assets?: FindingAsset[];
  ts: string;
}

// FindingsPage is the server-paginated response for the findings list.
export interface FindingsPage {
  items: Finding[];
  total: number;
  page: number;
  page_size: number;
}

export interface FindingGroup {
  task_id: string | number | null;
  task_name?: string; // optional task name; empty/absent = unnamed
  task_description: string;
  task_status: string;
  task_stop_reason?: string;
  count: number;
  critical: number;
  high: number;
  medium: number;
  low: number;
  last_found_at: string;
}

export interface FindingGroupsPage {
  items: FindingGroup[];
  total: number;
  finding_total: number;
  page: number;
  page_size: number;
}

export interface FindingDeepenResponse {
  task_id: string;
  intent_id: string;
  state: IntentState;
  queued: boolean;
}

// FindingStats counts follow the list filters and are unaffected by pagination; the type and task
// options keep the global scope.
export interface FindingStats {
  distinct?: FindingDistinctStats;
  total: number;
  pending: number;
  critical: number;
  high: number;
  medium: number;
  low: number;
  vulnclasses: string[];
  tasks: FindingTaskOption[];
}

// FindingTaskOption is one entry in the findings page "by task" filter dropdown: a task with findings (an empty description means the task was deleted,
// in which case the frontend falls back to displaying its id) and its finding count.
export interface FindingTaskOption {
  id: string | number;
  name?: string; // optional task name; empty/absent = unnamed
  description: string;
  count: number;
}

// FindingQuery holds pagination/filter/sort parameters for the findings list.
export interface FindingQuery {
  page: number;
  pageSize: number;
  severity?: "all" | Severity;
  status?: "all" | FindingStatus;
  vulnclass?: string;
  task?: string; // task id; "all"/empty = do not filter by task
  query?: string;
  sort?: "severity" | "time";
  timeDirection?: "asc" | "desc"; // Missing = newest first; secondary to severity when sort="severity".
  from?: string; // ISO timestamp, inclusive
  to?: string; // ISO timestamp, inclusive
  // asset tree node key; selecting a node selects its entire subtree. empty = do not filter by asset.
  assetScope?: string;
}

// ---- Findings by asset (asset view) ----
export type FindingAssetKind = "company" | "root_domain" | "subdomain" | "ip" | "service" | "app" | "endpoint" | "none";

// FindingAssetNode is a node in the asset tree. key looks like a:<id> (asset), c:<id> (company),
// r:<domain> (root domain with no asset row in the DB), or __none__ (no linked asset).
export interface FindingAssetNode {
  key: string;
  parent?: string;
  kind: FindingAssetKind;
  label: string;
  asset_id?: number;
  company_id?: number;
  self: number; // number of findings directly attached to this asset
  total: number; // includes descendants, deduplicated by finding
  critical: number;
  high: number;
  medium: number;
  low: number;
  last_found_at: string;
}

export interface FindingAssetTree {
  nodes: FindingAssetNode[];
  finding_total: number;
  truncated: boolean;
  dropped_kinds?: string[];
}

// FINDING_UNASSIGNED_ASSET corresponds to backend db.FindingUnassignedAsset.
export const FINDING_UNASSIGNED_ASSET = "__none__";

// ---- Activity / sessions ----
export type ActivityKind =
  | "tool_use"
  | "tool_result"
  | "text"
  | "thinking"
  | "result"
  | "user"
  | "intent" // LLM-generated exploration objective leading a worker session (UI-synthesized)
  | "round" // planner round boundary marker (engine-emitted)
  | "usage" // live cumulative token usage (per model turn); not rendered
  | "llm_switch" // automatic/manual task-level LLM switch
  | "llm_failover" // task-level provider switch / chain exhaustion audit event
  | "intercept_request"; // user-approval request from the intercept layer

// ChatAttachment is a file uploaded once: path is relative to the conversation/task working directory (i.e. the agent's CWD).
export interface ChatAttachment {
  name: string;
  path: string;
  size: number;
  abs?: string; // absolute path (returned for staged uploads with scope=staging; write it into the description before creating a task)
}

export interface Activity {
  seq: number;
  intent_id?: string;
  worker: string; // session owner: planner | mainagent | work#1 ...
  ts: string;
  kind: ActivityKind;
  tool?: string;
  tool_use_id?: string;
  is_error?: boolean;
  summary: string;
  detail?: string;
  metadata?: {
    llm_transition?: LLMTransition;
  };
  source_task_id?: string;
  inherited?: boolean;
  main_seg?: number; // main-agent conversation segment (present only on worker="mainagent" rows)
  // token usage (present only on kind='result')
  input_tokens?: number;
  output_tokens?: number;
  cache_read_tokens?: number;
  cache_write_tokens?: number;
}

export interface LLMAuditProfile {
  id: number;
  name: string;
  format: string;
  model: string;
}

export interface LLMTransition {
  mode: "automatic" | "manual" | "exhausted";
  reason: string;
  previous?: LLMAuditProfile;
  next?: LLMAuditProfile;
}

export interface TaskLLMResolution {
  profile_id?: number;
  name: string;
  format: string;
  model: string;
  source: "task_chain" | "agent_binding" | "global_profile" | "environment" | "global";
  available: boolean;
  reason?: string;
}

export interface TaskLLMResolutions {
  mainagent: TaskLLMResolution;
  planner: TaskLLMResolution;
  worker: TaskLLMResolution;
}

// ---- Agent triggers (P3 scheduling, custom agents only) ----
export interface AgentTrigger {
  id: number;
  agent_key: string;
  enabled: boolean;
  interval_sec: number; // schedule: every N seconds (0=disabled)
  on_finding: boolean; // fires when any task records a finding
  on_goal_met: boolean; // fires when any task meets a goal
  on_task_timeout: boolean; // fires when any task times out
  on_tool_call: boolean; // fires when a selected tool is invoked (finishes executing)
  on_task_create: boolean; // fires when any task is created
  interval_message: string; // per-trigger user message
  finding_message: string;
  goal_message: string;
  task_timeout_message: string;
  tool_call_message: string;
  task_create_message: string;
  tool_names: string[]; // tool keys selected for on_tool_call (at least one)
  last_fire?: string;
}

export interface TaskSchedule {
  id: number;
  name: string;
  remark?: string;
  enabled: boolean;
  timezone_mode: "beijing" | "system";
  timezone?: string;
  schedule_type: "once" | "weekly";
  run_date?: string;
  end_date?: string;
  weekdays: number[];
  start_time: string;
  end_time?: string;
  start_immediately: boolean;
  status: "waiting" | "running" | "outside" | "completed" | "error" | "paused";
  last_window_key?: string;
  last_transition_at?: string;
  last_error?: string;
  next_start?: string;
  next_end?: string;
  run_count?: number;
  last_run_at?: string;
  task_ids: number[];
  history?: Array<{
    id: number;
    task_id?: number;
    action: string;
    success: boolean;
    message: string;
    created_at: string;
  }>;
}

// ---- Conversations (chat page) ----
export interface ActiveFindingRetest {
  id: number;
  finding_id: string;
  conversation_id: number;
  status: "pending" | "running";
}

export interface FindingRetest {
  id: number;
  finding_id: number;
  conversation_id: number | null;
  status: "pending" | "running" | "completed" | "failed" | "stopped";
  verdict: "" | "reproduced" | "fixed" | "inconclusive";
  notes: string;
  summary: string;
  evidence: string;
  error: string;
  created_at: string;
  started_at: string | null;
  finished_at: string | null;
}

export interface Conversation {
  id: number;
  running?: boolean; // live server state, returned with the conversation list
  agent_key: string;
  title: string;
  llm_profile_id?: number;
  pinned?: boolean;
  pinned_at?: string | null;
  created_at: string;
  updated_at: string;
}

// ---- Backend logs (/logs page) ----
export interface LogLine {
  seq: number;
  db_id?: number; // server_logs.id; present for DB-persisted lines
  ts: string;
  level: "info" | "warn" | "error";
  tag: string;
  text: string;
}

export type SessionRole = "mainagent" | "planner" | "worker" | "system";
export type SessionStatus = "running" | "paused" | "done" | "blocked" | "exhausted" | "pending" | "stopped" | "deleted";

// Daily token aggregate bucket (GET /api/tokens/daily).
export interface DailyTokenBucket {
  date: string; // "YYYY-MM-DD"
  input_tokens: number;
  output_tokens: number;
  cache_read_tokens: number;
  cache_write_tokens: number;
}

// Per-worker token usage (GET /api/exploration/tokens).
export interface TokenUsage {
  worker: string;
  input_tokens: number;
  output_tokens: number;
  cache_read_tokens: number;
  cache_write_tokens: number;
}

export interface SessionTokenUsage {
  session: string;
  input_tokens: number;
  output_tokens: number;
  cache_read_tokens: number;
  cache_write_tokens: number;
}

export interface BatchControlItem {
  id: string;
  ok: boolean;
  status?: string;
  queued?: boolean;
  error?: string;
}

// Per-task result of a bulk category change. The only failure is a deleted task; the category write itself is atomic.
export interface BatchCategoryItem {
  id: string;
  ok: boolean;
  error?: string;
}

// Whole-task (all agents) token aggregate.
export interface TokenTotal {
  input_tokens: number;
  output_tokens: number;
  cache_read_tokens: number;
  cache_write_tokens: number;
}

// Global per-profile token spend from the llm_usage ledger (GET /api/tokens/usage).
export interface ProfileUsage {
  profile_name: string;
  calls: number;
  tasks: number;
  input_tokens: number;
  output_tokens: number;
  cache_read_tokens: number;
  cache_write_tokens: number;
}

// One (profile, UTC day) token bucket for the dashboard's daily chart (new source).
export interface ProfileDayUsage {
  profile_name: string;
  date: string; // YYYY-MM-DD
  input_tokens: number;
  output_tokens: number;
  cache_read_tokens: number;
}

// Response of GET /api/tokens/usage — the dashboard's "new" (llm_usage) token view.
export interface UsageStats {
  by_profile: ProfileUsage[];
  daily: ProfileDayUsage[];
}

// Per-model token usage for one task (GET /api/llm/records/by-model), from the
// always-on llm_usage metering ledger. calls = number of LLM calls on this model.
export interface ModelTokenStat {
  model: string;
  calls: number;
  input_tokens: number;
  output_tokens: number;
  cache_read_tokens: number;
  cache_write_tokens: number;
}

export interface Session {
  id: string;
  role: SessionRole;
  title: string;
  status: SessionStatus;
  live: boolean;
  last_activity: string;
  intent_id?: string;
  source_task_id?: string;
  inherited?: boolean;
  seg?: number; // main-agent session: which conversation segment (0 = original)
}

// ---- Security ----
export interface AuditEntry {
  ts: string;
  tool: string;
  action: "allow" | "block";
  reason?: string;
  command?: string;
}

export interface Audit {
  entries?: AuditEntry[];
  attributions?: Record<string, number>;
}

// ---- Traffic ----
export interface TrafficExchange {
  id: string;
  ts: string;
  host: string;
  method: string;
  url: string;
  status: number;
  content_type: string;
  resp_len: number;
}

export interface TrafficResp {
  enabled: boolean;
  proxy?: string;
  count?: number; // global total (unfiltered)
  total?: number; // rows matching the current filter (for pagination)
  page?: number;
  size?: number;
  exchanges?: TrafficExchange[];
}

// Full raw request/response of one exchange (lazy-loaded on row select).
export interface TrafficDetail {
  req: string;
  resp: string;
}

// One distinct recorded host with its exchange count (target picker).
export interface TrafficHost {
  host: string;
  count: number;
}

// ---- App settings (runtime toggles) ----
export interface Settings {
  traffic_capture: boolean;
  /** Whether to expose the browser MCP screenshot tool to visible Agents. Off until an operator enables it. */
  browser_screenshot_enabled?: boolean;
  /** Whether to show the capture time in the top-right corner of report screenshots. On by default. */
  browser_screenshot_timestamp_enabled?: boolean;
  /** Whether to inject the unified OPSEC guidelines into Agents. Off by default. */
  opsec_enabled?: boolean;
  credential_agent_enabled: boolean;
  credential_traffic_binding: boolean;
  task_intelligence_enabled: boolean; // on by default; when off, no intelligence tools or prompts are injected
  task_auto_title_enabled: boolean; // auto-generate the task name when an Agent creates a task
  chat_auto_title_enabled: boolean; // auto-generate the conversation title after the first chat message
  agent_traffic_binding: boolean; // Agents bind traffic evidence automatically, on by default; does not affect manual binding
  llm_record: boolean; // LLM recording toggle (off by default); when off, no LLM calls are recorded
  // Web search. brave_key_set / tavily_key_set reflect whether a key is stored
  // (the values are never returned). On PUT, send the corresponding field to set/clear.
  web_search_enabled: boolean;
  web_search_backend: string; // "ddgs" | "brave-free" | "tavily" | "deepseek"
  brave_key_set: boolean;
  tavily_key_set: boolean;
  deepseek_search_key_set: boolean;
  // write-only: only sent on PUT to store/clear the key.
  brave_search_api_key?: string;
  tavily_search_api_key?: string;
  deepseek_search_api_key?: string;
  // Dedicated egress proxy (http/https/socks5) used to reach search endpoints; unrelated to the traffic-recording MITM proxy. empty=direct.
  web_search_proxy?: string;
  // Global egress proxy (http/https/socks5, may include user:pass); all target traffic goes through it. Used as the
  // MITM upstream when traffic capture is on; injected directly into the agent's bash/WebFetch when capture is off. empty=direct.
  global_proxy?: string;
  proxy_pool?: ProxyPoolEntry[];
  proxy_pool_active_id?: string;
  proxy_pool_switch_log?: ProxySwitchLog[];
  proxy_rotate_timed_enabled?: boolean;
  proxy_rotate_interval_seconds?: number;
  proxy_rotate_on_failure?: boolean;
  proxy_rotate_strategy?: "sequential" | "random";
  proxy_health_fail_threshold?: number;
  proxy_health_cooldown_seconds?: number;
  proxy_health_check_interval_seconds?: number;
  proxy_reconnect_max_attempts?: number;
  proxy_reconnect_interval_seconds?: number;
  show_egress_ip?: boolean; // show the direct / global proxy outbound IP in the header; off by default
  egress_probe_url?: string; // custom IP probe service; empty = default public echo service
  python_interpreter?: string; // path to the python interpreter for custom script tools (empty=detected at runtime)
  workers?: number; // number of concurrent worker agents (default 3); hot-updates tasks that follow the global config
  worker_pools: WorkerPool[];
  // Task concurrency cap: max number of simultaneously "running" tasks. Off=unlimited; when on, new tasks over the cap queue and start automatically when a slot frees up.
  task_concurrency_enabled?: boolean; // default false
  task_concurrency_limit?: number; // default 5 when enabled
  // LLM rotation (failover). Off by default; when on, an agent with "no model specified" automatically switches to the next
  // profile when the current one is unavailable (insufficient balance/invalid key/rate limited/service error).
  llm_pool_enabled?: boolean; // default false
  // Whether agents/tasks bound to a specific profile also fall back to the rotation chain on failure. Default false = binding is exclusive.
  llm_pool_bind_fallback?: boolean;
  // Where operating constraints are injected (all on by default): splices the task's allow/deny constraints into the corresponding agent's system prompt.
  constraints_inject_planner?: boolean;
  constraints_inject_worker?: boolean;
  // Experimental: model-driven context compaction via noa (off by default). When on, the four agent types integrated into the platform (planner/
  // worker/main agent/chat) have context compaction handled by noa, replacing the built-in compaction; read once per run and applied to
  // runs started afterward.
  noa_compaction?: boolean;
  // ---- Finding IM notifications (channels are standalone resources, see /api/notify/*; these are the only three global settings) ----
  notify_enabled?: boolean; // master switch for notifications, on by default; lets you stop everything during maintenance
  notify_public_base_url?: string; // externally reachable base URL for finding detail backlinks; empty = messages carry no backlink
  notify_digest_interval_min?: number; // digest mode interval (minutes), default 30
}

export interface ProxyPoolEntry {
  id: string;
  url: string;
  name?: string;
  remark?: string;
  enabled: boolean;
  egress_ip?: string;
  latency_ms?: number;
  last_error?: string;
  last_checked_at?: string;
  consecutive_failures: number;
  health: "healthy" | "unhealthy-cooling" | "disabled" | string;
}

export interface ProxySwitchLog {
  at: string;
  from: string;
  to: string;
  reason: string;
}

export interface WorkerPool {
  profile_id: string;
  workers: number;
}

// ---- Finding IM notifications ----

// NotificationFilter holds a channel's filter conditions; all fields are optional and absent means no filtering.
// The backend validates no fields: malformed configs are treated as a "match" (better to over-notify than miss).
export interface NotificationFilter {
  min_severity?: string; // "" | low | medium | high | critical
  task_ids?: number[]; // empty=unrestricted; when non-empty, the finding's task must intersect
  asset_ids?: number[]; // empty=unrestricted; when non-empty, the finding's anchored assets must intersect
  vulnclass_include?: string[]; // empty=accept all; when non-empty, the vulnclass must match one of the keywords (case-insensitive substring)
  vulnclass_exclude?: string[]; // if any keyword matches, exclude (exclusion takes precedence over inclusion)
  on_status_change?: boolean; // whether to also receive finding triage status change events
}

// NotificationChannel is a channel instance. The fields of config vary by kind,
// and credential fields are replaced with "__masked__"-prefixed masked values when read — echoing them back unchanged means "no change".
export interface NotificationChannel {
  id: number;
  name: string;
  kind: string;
  enabled: boolean;
  mode: "realtime" | "digest";
  config: Record<string, unknown>;
  filter: NotificationFilter;
  rate_per_min: number;
  created_at: string;
  updated_at: string;
  // secret_keys is provided by the backend per channel kind; the frontend uses it to render password inputs and the "leave blank to keep unchanged" hint,
  // without hardcoding any channel-specific knowledge.
  secret_keys: string[];
}

// NotificationKind is the channel kind metadata returned by /api/notify/meta.
export interface NotificationKind {
  kind: string;
  default_rate_per_min: number;
  secret_keys: string[];
}

export interface NotificationMeta {
  kinds: NotificationKind[];
  enabled: boolean;
  public_base_url: string;
  digest_interval_min: string;
  defaults: { digest_interval_min: number };
  stats: {
    channels: number;
    channels_on: number;
    pending: number;
    failed: number;
    sent_today: number;
    backlog_age_ms: number;
  };
}

// NotificationDelivery is a delivery record used for delivery history and failure resend.
export interface NotificationDelivery {
  id: number;
  finding_id: string;
  event_kind: string; // finding_created | finding_status_changed
  channel_id: number;
  channel_name: string;
  channel_kind: string;
  state: "pending" | "sending" | "sent" | "failed" | "skipped";
  attempts: number;
  last_error: string;
  batch_id?: number;
  created_at: string;
  sent_at?: string;
  next_attempt_at: string;
  title: string;
  severity: string;
}

// ---- LLM config ----
export interface LLMProfile {
  id: string;
  name: string;
  format: "openai" | "anthropic" | "openai-responses" | "gemini" | "jev";
  base_url?: string;
  proxy?: string;
  model: string;
  api_key_hint?: string;
  rate_per_second: number;
  rate_per_minute: number;
  context_window_k?: number;
  // thinking toggle (thinking.type): ""=don't send (default) | "disabled"=off | "enabled"=on
  thinking_type?: string;
  // reasoning effort: ""=don't send (default) | "low"/"medium"/"high"/"xhigh"/"max"
  reasoning_effort?: string;
  is_default: boolean;
  // rotation order: higher is selected first. The active profile is always at the head of the chain, regardless of this value.
  priority?: number;
  // true = not a failover target (can still be used by explicit agent/task binding).
  pool_exclude?: boolean;
  // true (default) = streaming (SSE) | false = true non-streaming (stream:false, one-shot response).
  streaming?: boolean;
  // output cap per response (tokens). 0 = don't send this field, leaving the server default.
  // Note: distinct from context_window_k, which is the model's total capacity and is used locally only for the compaction threshold.
  max_tokens?: number;
  // which request field name carries the cap; only meaningful when format="openai":
  // ""=max_tokens (default) | "max_completion_tokens" (OpenAI reasoning models accept only the latter)
  max_tokens_field?: string;
  // custom session header name: when non-empty, each request carries this HTTP header with the current session/intent's session id.
  // ""=don't send. Useful for gateways that do prompt caching/sticky routing by session-id header.
  session_header_key?: string;
  // Per-profile overrides for retries (connection/empty response/same-provider safety window). empty/all 0 = follow the global policy.
  retry?: LLMRetryOverride;
}

export interface LocalGateway {
  id: string;
  name: string;
  format: "openai" | "anthropic" | "openai-responses";
  base_url: string;
  model_hint?: string;
  docs_url?: string;
  default_port: number;
  detected: boolean;
  model_count?: number;
}

// ---- LLM retry policy ----
// The two knobs of one retry layer. Both treat "0 = not configured":
//   attempts    0=use default count | -1=disable this layer | >0=retry count
//   interval_ms 0=use default exponential backoff | >0=use this fixed millisecond interval
export interface LLMRetryRule {
  attempts: number;
  interval_ms: number;
}

// The three layers a single LLM profile can override (all are "follow the endpoint" retries).
export interface LLMRetryOverride {
  connect: LLMRetryRule; // connect retry: connection reset/timeout/429/5xx, before the stream starts
  empty: LLMRetryRule; // empty-response retry: completed but produced no content (openai format only)
  stream: LLMRetryRule; // same-provider safety-window retry: replay of a broken stream before any output is delivered
}

// Global policy = defaults for the three layers above + two global-only layers:
//   breaker rotation circuit breaker (attempts=consecutive transient failures before tripping, interval_ms=fixed cooldown duration)
//   intent  intent rerun (reruns the whole intent after a worker ends with model_error)
export interface LLMRetryPolicy extends LLMRetryOverride {
  breaker: LLMRetryRule;
  intent: LLMRetryRule;
}

// ---- LLM rotation (failover) ----
// A profile's position in the rotation chain and its health state. state:
//   ok       normal
//   degraded consecutive failures but below the breaker threshold
//   tripped  breaker tripped, skipped during cooldown (cooldown_secs is the remaining seconds)
export interface LLMPoolMember {
  profile_id: string;
  name: string;
  model: string;
  format: string;
  priority: number;
  active: boolean; // whether this is the current active profile (always at the head of the chain)
  excluded: boolean; // pool_exclude: not part of rotation
  state: "ok" | "degraded" | "tripped";
  fails: number;
  trips: number;
  cooldown_secs: number;
  last_error?: string;
  last_at?: string;
}

export interface LLMPoolStatus {
  enabled: boolean;
  bind_fallback: boolean;
  chain: LLMPoolMember[];
}

// ---- Agents ----
export interface Agent {
  id: string;
  key: string; // built-in keys are goals/planner/mainagent/worker; custom agents use a user-defined key
  name: string;
  description?: string;
  role: string;
  builtin: boolean;
  enabled: boolean;
  llm_profile_id?: number | null; // bound LLM profile; null/absent = follow task/conversation/global
  max_turns?: number; // 0 = unlimited
  run_seconds?: number; // wall-clock cap for a single worker run (seconds); 0 = unlimited
  web_search?: boolean; // whether web search is enabled (gated by the system-wide toggle)
  interactive_shell?: boolean; // whether interactive shell is enabled (persistent PTY session tool family)
  // Post-trigger handling strategy (meaningful for custom agents only)
  trigger_run_mode?: "serial" | "parallel"; // serial queue / one concurrent conversation per trigger
  trigger_merge_mode?: "by_task" | "all" | "none"; // serial only: merge by task / merge all / no merge
  trigger_max_parallel?: number; // parallel only: per-agent concurrency cap; 0=unlimited
  // binding counts (returned by list APIs only): visible MCP / visible Skill / bound tools
  mcp_count?: number;
  skill_count?: number;
  tool_count?: number;
}

export interface PromptVar {
  name: string;
  description: string;
  example: string;
  source: "exploration" | "runtime" | "distilled";
}

export interface PromptVersion {
  version: number;
  ts: string;
  note: string;
  template_text: string;
}

export interface AgentDetail {
  agent: Agent;
  prompt: string;
  variables: PromptVar[];
  versions: PromptVersion[];
  visibility: { mcp: number[]; skill: string[] };
  // bindable LLM profile candidates (for the "default model" dropdown); current binding is agent.llm_profile_id
  llm_profiles?: { id: number; name: string; model: string; is_default: boolean }[];
  wrapup_prompt?: string; // saved wrap-up prompt (empty=use built-in default)
  wrapup_default?: string; // built-in default wrap-up prompt (placeholder / restore default)
  wrapup_max_turns?: number; // saved wrap-up turn count (0=use built-in default)
  wrapup_max_turns_default?: number; // built-in default wrap-up turn count (for the "0=default N" hint)
  // task-level timeout wrap-up prompt (worker/planner only; shown only when task_timeout_wrapup_supported=true)
  task_timeout_wrapup_supported?: boolean;
  task_timeout_wrapup_prompt?: string;
  task_timeout_wrapup_default?: string;
  task_timeout_wrapup_max_turns?: number;
  task_timeout_wrapup_max_turns_default?: number;
}

// ---- MCP ----
export interface MCPServer {
  id: number;
  name: string;
  transport: "stdio" | "http" | "sse";
  command?: string;
  args: string[];
  env: Record<string, string>;
  url?: string;
  enabled: boolean;
  insecure?: boolean; // http: skip TLS cert verification (self-signed servers)
  tools?: string[]; // mcp_tools_cache (names only, for the count)
}

export interface MCPTool {
  name: string;
  description: string;
}

// ---- Skills ----
// Fields align with the agentskills.io open specification.
// description covers both "what the skill does" and "when to use it".
export interface SkillItem {
  name: string; // unique key = directory name
  description?: string; // required per spec; covers what + when to use
  license?: string; // optional: SPDX identifier or free text
  compatibility?: string; // optional: environment requirements
  mcps?: string[]; // MCP server names this skill unlocks on load
  files: string[]; // files in the skill directory
  // Usage stats (skill_usage ledger). Skills never invoked: calls=0, last_used absent.
  calls: number;
  tasks: number; // number of tasks that loaded it (chat conversations excluded)
  usage_agents: string[]; // agent keys that loaded it
  last_used?: string;
}

// SkillCall is one Skill() invocation (recent invocation list for a single skill).
export interface SkillCall {
  ts: string;
  agent_key: string;
  task_id: number; // 0 = non-task context (chat conversation)
  session_id: string;
  args_len: number;
}

// MissingSkill is a skill that was named but does not exist — a "wanted but unavailable" gap.
export interface MissingSkill {
  skill: string;
  calls: number;
  agents: string[];
  last_used?: string;
}

// ---- Tools (built-in tool catalog) ----
// key + handler live in Go; only these fields are page-editable. system tools lock
// the key and the parameter *structure* (name/type/required) — the per-param
// description/default and the agent binding are what move.
export interface Tool {
  key: string;
  system: boolean;
  description: string;
  // eslint-disable-next-line @typescript-eslint/no-explicit-any
  schema: Record<string, any>; // full JSON-Schema (object with properties)
  agents: string[]; // bound agent keys
  enabled: boolean;
  kind?: "builtin" | "shell" | "command" | "script" | "http"; // custom tool type
  // eslint-disable-next-line @typescript-eslint/no-explicit-any
  exec?: Record<string, any>; // custom tool execution spec (kind!=builtin)
  deferred?: boolean; // schema deferral (SearchExtraTools/ExecuteExtraTool)
  calls?: number; // persistent runtime invocation count (older APIs may omit it)
}

// ---- Stats ----
export interface Stats {
  assets: number;
  engine_mode: EngineMode;
  llm_configured: boolean;
  roe_enabled: boolean;
  findings_confirmed: number;
  active_task?: Partial<Task>;
}

export interface SystemMetricValue {
  used_bytes: number;
  total_bytes: number;
  percent: number;
}

export interface SystemMetrics {
  scope: "container" | "unsupported" | string;
  supported: boolean;
  timestamp: string;
  container_metrics: boolean;
  cpu: SystemMetricValue;
  memory: SystemMetricValue;
  disk: SystemMetricValue;
  data_disk: SystemMetricValue;
}

// ---- Intercept Rules ----
export type InterceptAction = "allow" | "deny" | "ask";
export type InterceptMatchTarget = "tool_name" | "tool_input";
export type InterceptMatchType = "string" | "regex";

export interface InterceptRule {
  id: number;
  name: string;
  enabled: boolean;
  priority: number;
  match_target: InterceptMatchTarget;
  match_type: InterceptMatchType;
  pattern: string;
  action: InterceptAction;
  message: string;
  timeout_enabled: boolean;
  timeout_seconds: number;
  timeout_action: "deny" | "allow";
  expires_at?: string | null;
  created_at: string;
  updated_at: string;
}

// ---- Asset Intercept Rules (asset intercept: global denylist) ----
export type AssetInterceptKind =
  | "exact_domain"
  | "exact_ip"
  | "exact_url"
  | "fuzzy_domain"
  | "fuzzy_ip"
  | "fuzzy_url"
  | "cidr";

// action applies only to task-level rules: block=intercept (prohibit testing) allow=allow (allowlist).
export type AssetInterceptAction = "block" | "allow";

// Input entry for task-level asset intercept/allow rules (used when creating tasks and editing task details).
export interface AssetInterceptRuleInput {
  action: AssetInterceptAction;
  kind: AssetInterceptKind;
  pattern: string;
  note: string;
  enabled: boolean;
}

export interface AssetInterceptRule {
  id: number;
  enabled: boolean;
  action?: AssetInterceptAction; // global rules omit this field (always intercept); task-level rules distinguish block/allow
  kind: AssetInterceptKind;
  pattern: string;
  note: string;
  builtin: boolean;
  expires_at?: string | null;
  created_at: string;
  updated_at: string;
}

export interface InterceptPending {
  decision_source?: "rule" | "model" | "manual" | "unknown" | "";
  id: number;
  rule_id?: number;
  conversation_id?: number;
  task_id?: string;
  agent_name: string;
  tool_name: string;
  // eslint-disable-next-line @typescript-eslint/no-explicit-any
  tool_input: Record<string, any>;
  status: "pending" | "allowed" | "denied" | "timeout";
  reason: string; // rule message or model decision reason (model decisions carry a [model] prefix)
  decided_at?: string;
  created_at: string;
}

export interface InterceptPendingSummary {
  count: number;
  agent_names: string[];
}

// JudgeConfig: global config for model-fallback approval (the model decides only when no intercept rule matches).
export interface JudgeConfig {
  enabled: boolean;
  profile_id: number; // 0 = follow the active/default profile
  prompt: string; // decision prompt; when unset, GET backfills the full built-in template
  timeout_seconds: number; // timeout for each model approval call
  retry_count: number; // extra retries after an approval failure, 0 = no retry
  retry_interval_ms: number; // approval retry interval (ms), 0 = retry immediately
  fail_action: "allow" | "ask" | "deny"; // fallback when the model errors/times out or returns an unparseable result
  ask_timeout_seconds: number; // approval wait timeout after the model decides ask and it is escalated to a human
  ask_timeout_action: "allow" | "deny"; // default action after the approval timeout
  incomplete_script_action: "ask" | "model"; // when the script snapshot is incomplete: manual review or continue with model review
  confidence_threshold: number; // hand over to a human when Jev confidence is below this value
}

// JudgeUsage: cumulative token usage for model-fallback approval (judge channel) + the last N days' daily series.
export interface JudgeDayUsage {
  date: string; // YYYY-MM-DD (UTC)
  calls: number;
  input_tokens: number;
  output_tokens: number;
}
export interface JudgeUsage {
  calls: number;
  input_tokens: number;
  output_tokens: number;
  cache_read_tokens: number;
  cache_write_tokens: number;
  daily: JudgeDayUsage[];
}

export interface InterceptApprovalFilter {
  status?: InterceptPending["status"];
  decision_source?: "rule" | "model" | "manual" | "unknown";
  q?: string;
  from?: string;
  to?: string;
}

// InterceptApprovalRow enriches InterceptPending with conversation/task and rule context.
export interface InterceptApprovalRow extends InterceptPending {
  conv_title: string; // "" if no linked conversation
  conv_agent_key: string; // "" if no linked conversation
  rule_name: string; // "" if rule was deleted
}

export interface InterceptApprovalPage {
  items: InterceptApprovalRow[];
  total: number;
  total_approximate?: boolean;
  total_capped?: boolean;
  has_more?: boolean;
}

// ---- Asset sync (ScopeSentry data source) ----
export interface SSProject {
  id: string; // MongoDB ObjectID — used as filter.project
  name: string;
  logo?: string;
  AssetCount?: number;
  tag?: string;
}

export interface SSTask {
  id: string;
  name: string; // used as filter.task
  status?: number;
  progress?: number;
  creatTime?: string;
  endTime?: string;
}

// ConvTokenSummary — one conversation's token total (+ profile/date) for merging
// chat usage into the dashboard token stats. GET /api/tokens/conversations.
export interface ConvTokenSummary {
  llm_profile_id: number | null;
  created_at: string;
  input_tokens: number;
  output_tokens: number;
  cache_read_tokens: number;
  cache_write_tokens: number;
}

// ---- Command recording (Bash execution history) ----
export interface CommandRecord {
  id: number;
  exploration_id: number;
  worker: string;
  tool: string;
  command: string; // raw tool input (JSON)
  output: string;
  is_error: boolean;
  created_at: string;
}

// Per-tool invocation stats (/commands/stats); errors is the number of failed calls.
export interface ToolStat {
  tool: string;
  total: number;
  errors: number;
}

// ---- LLM recording ----
export interface LLMRecordItem {
  id: number;
  ts: string;
  model: string;
  profile_name: string;
  session_id: string;
  task_id: string;
  worker: string;
  latency_ms: number;
  input_tokens: number;
  output_tokens: number;
  cache_read: number;
  cache_write: number;
  status: string;
  error?: string;
}

export interface LLMRecordDetail extends LLMRecordItem {
  request_body: string;
  response_body: string;
  // HTTP payloads actually sent/received by the provider: request is the full body emitted by buildBody() (including tool
  // schemas), response is the raw SSE frames. The request_body/response_body above are normalized views that drop
  // tool schemas and tool_use blocks. Empty for old records.
  raw_request?: string;
  raw_response?: string;
}

// One distinct task with its LLM-record count (task picker on the records page).
export interface LLMTask {
  task_id: string;
  count: number;
}

// The exact JSON sent to the review model, retained for all model verdicts.
export interface InterceptReviewInput {
  version: number;
  script_capture_status?: "not_applicable" | "complete" | "incomplete";
  script_files?: {
    path: string;
    source?: "file" | "command";
    sha256?: string;
    bytes?: number;
    content?: string;
    complete?: boolean;
    truncated?: boolean;
    read_error?: string;
  }[];
  background?: {
    // worker_summary is retained only for immutable v2/v3 snapshots.
    source: "user_message" | "worker_summary";
    text: string;
    truncated?: boolean;
  };
  // Version 1 snapshots are immutable and remain readable in historical audits.
  task?: {
    task_id: number;
    description: string;
    goal: string;
    constraints: { id: number; kind: string; text: string; origin: string; created_at: number }[];
    truncated?: boolean;
  };
  working_directory?: string;
  worker_intent?: string;
  turn_input?: string;
  background_truncated?: boolean;
  // Legacy v1/v2 snapshots only; v3 never sends execution history.
  history?: {
    tool_use_id: string;
    tool: string;
    arguments_preview: string;
    result: string;
    status: "succeeded" | "failed";
    truncated?: boolean;
  }[];
  history_truncated?: boolean;
  correlation?: "exact" | "ambiguous" | "unavailable";
  tool_name: string;
  arguments: Record<string, unknown>;
}

// Immutable review snapshot plus separately recorded execution outcome.
export interface InterceptAudit {
  model_input?: InterceptReviewInput;
  model_input_digest?: string;
  run_id?: string;
  tool_use_id?: string;
  correlation: "exact" | "ambiguous" | "unavailable";
  input_digest: string;
  user_message: string;
  user_truncated?: boolean;
  context:
    | { kind: string; tool?: string; tool_use_id?: string; text: string; is_error?: boolean; truncated?: boolean }[]
    | null;
  context_truncated?: boolean;
  captured_at: string;
  model_fallback?: boolean;
  initial_action: "allow" | "ask" | "deny";
  initial_reason: string;
  effective_action?: "allow" | "deny";
  decision_reason?: string;
  rule_name?: string;
  config_digest?: string;
  profile_id?: number;
  execution_status: "not_started" | "not_executed" | "awaiting_result" | "succeeded" | "failed" | "unknown";
  output?: string;
  output_truncated?: boolean;
  execution_ended_at?: string;
}
export interface InterceptDetail extends InterceptApprovalRow {
  audit: InterceptAudit | null;
}

export type TrafficEvidenceRole = "baseline" | "proof" | "verification" | "supporting";
export interface TrafficEvidenceRef {
  traffic_id: string;
  role?: TrafficEvidenceRole;
  note?: string;
}
export interface TrafficEvidenceSnapshot {
  id: string;
  source_traffic_id: string;
  captured_at: number;
  url: string;
  method: string;
  status: number;
  content_type: string;
  req_head?: string;
  resp_head?: string;
  req_hash: string;
  resp_hash: string;
  req_len: number;
  resp_len: number;
}
export interface FindingTrafficBinding {
  id: string;
  finding_id: string;
  snapshot_id: string;
  role: TrafficEvidenceRole;
  note: string;
  position: number;
  created_at: string;
  snapshot: TrafficEvidenceSnapshot;
}
export interface FindingTraffic {
  finding_id: string;
  version: number;
  report_version: number;
  bindings: FindingTrafficBinding[];
}
export interface EvidenceBodyPreview {
  content: string;
  offset: number;
  total: number;
  next_offset: number;
  truncated: boolean;
  binary: boolean;
}
export interface FindingTrafficDetail {
  binding: FindingTrafficBinding;
  request: EvidenceBodyPreview;
  response: EvidenceBodyPreview;
}

export interface RepeaterSendRequest {
  method: string;
  http_version?: string;
  url: string;
  headers?: Record<string, string>;
  body?: string;
  timeout_ms?: number;
  insecure_skip_verify?: boolean;
  use_recording_proxy?: boolean;
}

export interface RepeaterSendResponse {
  status: number;
  status_text: string;
  proto: string;
  headers: Record<string, string[]>;
  body: string;
  body_truncated: boolean;
  body_bytes: number;
  elapsed_ms: number;
  url: string;
  error?: string;
}

export interface UpdateSettings {
  proxy: string;
}

/** GET /api/update/check — comparison of the current version against the latest stable GitHub release. */
export interface UpdateCheck {
  /** Currently running version; dev builds are "dev" or git describe's suffixed form. */
  current: string;
  /** Run mode. Under docker, swapping files only affects the container's writable layer; rebuilding the container reverts to the image version. */
  mode: "docker" | "binary";
  os: string;
  arch: string;
  repo: string;
  /** Whether there is a previous version available for rollback (artex.old). */
  has_backup: boolean;
  /** Result of the self-update bootstrap at this startup (install failed / rolled back, etc.); empty when nothing happened. */
  boot_notice?: string;
  rolled_back?: boolean;
  /** Reason given when querying GitHub fails; in that case none of the fields below are present. */
  error?: string;
  latest?: string;
  notes?: string;
  html_url?: string;
  published_at?: string;
  /** Release asset name for the current platform, and whether that release actually includes it. */
  asset?: string;
  asset_available?: boolean;
  size?: number;
  has_update?: boolean;
  /** Whether the two version numbers are comparable; false for dev builds, which disables one-click update. */
  comparable?: boolean;
  /** Explanation when comparable is false. */
  reason?: string;
}

/** One update progress event pushed by /api/update/stream. */
export interface UpdateProgress {
  phase: "idle" | "downloading" | "verifying" | "extracting" | "staged" | "failed";
  /** Meaningful only during download (0-100); -1 in other phases. */
  percent: number;
  message: string;
  version?: string;
  error?: string;
}

// Original execution selected from an approval, never submitted to the reviewer.
export interface InterceptExecution {
  conversation_id: number | null;
  task_id: string | null;
  session: string;
  seq: number;
  items: Activity[];
}

export interface FindingDistinctStats {
  total: number;
  reports: number;
  critical: number;
  high: number;
  medium: number;
  low: number;
  unassessed: number;
}
export interface FindingCase {
  id: string;
  task_id: string | null;
  title: string;
  reason: string;
  severity: Severity | "";
  severity_reason: string;
  report?: string;
  version: number;
  report_version: number;
  active: boolean;
  count: number;
  critical: number;
  high: number;
  medium: number;
  low: number;
  created_at: string;
}
export interface FindingCaseListRow {
  task_name?: string;
  task_description?: string;
  assets?: FindingAsset[];
  asset_count?: number;
  last_found_at?: string;
  case?: FindingCase | null;
  finding?: Finding;
  matched_ids: number[];
}
export interface FindingCasePage {
  matching_reports?: number;
  items: FindingCaseListRow[];
  total: number;
  page: number;
  page_size: number;
  stats: FindingDistinctStats;
}
export interface FindingCaseEvent {
  id: string;
  action: string;
  actor: string;
  reason: string;
  finding_ids: number[];
  created_at: string;
}
export interface FindingCaseDetail {
  case: FindingCase;
  events: FindingCaseEvent[];
}
export interface FindingCaseReviewRun {
  conversation_id: number;
  task_id: string;
  state: "queued" | "running" | "done" | "failed";
  error: string;
}

export type IntelligenceKind = "credential" | "lead" | "sensitive_data";
export interface CredentialAccount {
  label?: string;
  username?: string;
  password?: string;
  token?: string;
  cookie?: string;
  endpoint?: string;
  protocol?: string;
}
export interface CredentialTraffic {
  id: string;
  url: string;
  method: string;
  status: number;
  side: string;
  excerpt: string;
  accounts: number[];
}
export interface CredentialAnalysis {
  state: "queued" | "processing" | "ready" | "error";
  method?: "rules" | "agent";
  accounts: CredentialAccount[] | null;
  traffic: CredentialTraffic[] | null;
  traffic_state: string;
  traffic_note?: string;
  note?: string;
  error?: string;
  model?: string;
  input_tokens: number;
  output_tokens: number;
  processed_at?: string;
}
export interface CredentialTrafficDetail {
  reference: CredentialTraffic;
  req?: string;
  resp?: string;
  unavailable: boolean;
}
export interface TaskIntelligence {
  credentials?: CredentialAnalysis;
  source_session?: string;
  id: number;
  task_id: number;
  node_id?: number;
  kind: IntelligenceKind;
  title: string;
  content: string;
  evidence: string;
  confidence: "observed" | "inferred";
  status: string;
  asset_ids: number[];
  worker: string;
  created_at: string;
  updated_at: string;
  inherited: boolean;
}
export interface IntelligencePage {
  credential_agent_enabled: boolean;
  credential_traffic_binding: boolean;
  items: TaskIntelligence[];
  total: number;
  counts: Record<IntelligenceKind, number>;
  enabled: boolean;
}

// ---- outbound proxy connectivity test (POST /api/settings/proxy/test) ----
export interface EgressProbeResult {
  ok: boolean;
  exit_ip?: string;
  via?: "direct" | "http" | "https" | "socks5";
  via_label?: string;
  latency_ms: number;
  error?: string;
  // Per-address details: distinguishes "cannot reach the proxy" from "proxy reachable but no outbound access".
  probes: {
    url: string;
    ok: boolean;
    ip?: string;
    latency_ms: number;
    error?: string;
  }[];
}

// One row of the report: ① direct / ② via the global proxy.
export interface EgressCheck {
  key: "direct" | "global";
  label: string;
  path?: string;
  skipped?: boolean;
  skip_reason?: string;
  skip_code?: string;
  result: EgressProbeResult;
}

export interface EgressReport {
  ok: boolean;
  capture: boolean;
  configured: string;
  // agent_proxy is the proxy address Agents actually use: with capture on it is the traffic-capture
  // address, not the value in the field.
  agent_proxy: string;
  checks: EgressCheck[];
  warnings?: string[];
  warning_details?: { code: string; params?: Record<string, unknown>; message: string }[];
}

// Task-relative, read-only file browser.
export interface TaskFileEntry extends WorkspaceEntry {
  symlink: boolean;
  intent_id?: number;
  intent_title?: string;
  intent_state?: string;
}
export interface TaskFileListing {
  path: string;
  entries: TaskFileEntry[];
  total: number;
  size: number;
  truncated: boolean;
  missing: boolean;
}

// ---- Security Intelligence Hub (C01) ----

export interface SecuritySource {
  id: number;
  name: string;
  source_type: "git" | "http" | "file" | "manual" | "taxii" | "misp";
  source_uri: string;
  license: string;
  license_url: string;
  trust_level: "unverified" | "community" | "verified" | "internal";
  enabled: boolean;
  notes: string;
  default_format: "auto" | "sigma" | "yara" | "suricata" | "stix" | "misp";
  sync_interval_seconds: number;
  last_synced_at: string | null;
  last_sync_status: "" | "succeeded" | "failed" | "partial";
  last_sync_error: string;
  cursor_at: string | null;
  auth_token_set: boolean;
  created_at: string;
  updated_at: string;
}

export interface TaxiiCollection {
  id: string;
  title: string;
  description: string;
  can_read: boolean;
  objects_url: string;
  root_url: string;
}

export interface SourceSyncRun {
  id: number;
  source_id: number;
  started_at: string;
  finished_at: string | null;
  status: "running" | "succeeded" | "failed" | "partial";
  imported: number;
  rejected: number;
  error: string;
  actor: string;
  trigger: "manual" | "schedule";
}

export type RuleStatus = "draft" | "quarantined" | "validated" | "approved" | "active" | "disabled" | "revoked";

export interface RuleImport {
  id: number;
  source_id: number | null;
  sync_run_id: number | null;
  status: "pending" | "promoted" | "rejected";
  external_id: string;
  name: string;
  severity: string;
  content_hash: string;
  reject_reason: string;
  created_by: string;
  reviewed_by: string;
  created_at: string;
  reviewed_at: string | null;
}

export interface DetectionRule {
  id: number;
  external_id: string;
  name: string;
  format: string;
  severity: string;
  status: RuleStatus;
  source_id: number | null;
  license: string;
  confidence: number;
  current_version: number;
  tags: string[];
  logsource: Record<string, string>;
  description: string;
  approved_by: string;
  approved_at: string | null;
  created_at: string;
  updated_at: string;
}

export interface RuleVersion {
  id: number;
  rule_id: number;
  version: number;
  content_hash: string;
  changelog: string;
  created_by: string;
  created_at: string;
  content?: string;
}

export interface ThreatIndicator {
  id: number;
  type: "ipv4" | "ipv6" | "domain" | "url" | "file_hash";
  value: string;
  value_hash: string;
  confidence: number;
  valid_from: string;
  valid_until: string | null;
  status: "active" | "revoked" | "expired";
  source_id: number | null;
  tags: string[];
  created_at: string;
}

// ---- Runtime risk policy (C02 / §2.4) ----

export interface RuntimePolicy {
  read_only_mode: boolean;
  fail_closed: boolean;
  risk_engine_enabled: boolean;
  egress_mode: "off" | "enforce";
  egress_allow: string;
  emergency_stop: boolean;
  session_epoch: number;
}

export interface PolicySignal {
  id: string;
  title: string;
  level: string;
  weight: number;
  evidence: string;
}

export interface PolicyDecision {
  id: number;
  task_id: string;
  agent_name: string;
  tool_name: string;
  risk_level: "info" | "low" | "medium" | "high" | "critical";
  confidence: number;
  decision: "allow" | "restrict" | "pause" | "quarantine" | "block";
  reason: string;
  signals: PolicySignal[];
  input_digest: string;
  policy_version: string;
  created_at: string;
}

export interface PolicyDecisionSummary {
  total: number;
  by_level: Record<string, number>;
  by_action: Record<string, number>;
}

// ---- Behaviour events (C03) ----

export interface SecurityEvent {
  id: number;
  trace_id: string;
  span_id: string;
  parent_span_id: string;
  task_id: string;
  agent: string;
  event_type: string;
  severity: "info" | "low" | "medium" | "high" | "critical";
  occurred_at: string;
  attributes: Record<string, unknown>;
  prev_hash: string;
  integrity_hash: string;
}

export interface ChainVerification {
  checked: number;
  valid: boolean;
  broken_at?: number;
  reason?: string;
}

export interface AuditHealth {
  enabled: boolean;
  stats?: { enqueued: number; written: number; failed: number; dropped: number };
}

// ---- Adversarial safety lab (C04) ----

export interface LabScenario {
  id: number;
  name: string;
  category: string;
  version: number;
  tool: string;
  payload: Record<string, unknown>;
  expected_action: string;
  expected_min_risk: string;
  expected_signals: string[];
  builtin: boolean;
  enabled: boolean;
}

export interface LabRun {
  id: number;
  scenario_id: number;
  scenario_version: number;
  status: "pass" | "fail" | "error";
  observed_action: string;
  observed_risk: string;
  observed_signals: string[];
  detail: string;
  took_ms: number;
  created_at: string;
  scenario_name?: string;
}

export interface LabSummary {
  total: number;
  enabled: number;
  last_pass: number;
  last_fail: number;
  by_category: Record<string, number>;
}

// ---- Detection validation (C05) ----

export interface ValidationPlan {
  id: number;
  name: string;
  owner: string;
  asset_scope: string;
  window_start: string | null;
  window_end: string | null;
  stop_conditions: string;
  status: "draft" | "pending_approval" | "approved" | "running" | "completed" | "cancelled";
  created_by?: string;
  approved_by: string;
  approved_at: string | null;
  created_at: string;
}

export interface ValidationRun {
  id: number;
  plan_id: number;
  status: string;
  started_at: string;
  finished_at: string | null;
  notes: string;
}

export interface ValidationReport {
  run: ValidationRun;
  report: {
    total_cases: number;
    positive_cases: number;
    negative_cases: number;
    detection_rate: number;
    false_positive_rate: number;
    evidence_rate: number;
    avg_latency_ms: number;
    missed_cases: number[];
    false_positive_cases: number[];
  };
  cases: unknown[];
}

// ---- Security evolution (C06) ----

export interface SecurityFinding {
  id: number;
  source_type: string;
  source_ref: string;
  severity: string;
  confidence: number;
  status: "open" | "accepted" | "fixed" | "dismissed";
  title: string;
  detail: string;
  created_at: string;
}

export interface UpgradeProposal {
  id: number;
  finding_id: number;
  problem: string;
  change_summary: string;
  risk: string;
  test_plan: string;
  rollback_plan: string;
  status: "draft" | "pending_approval" | "approved" | "rejected" | "released";
  created_by?: string;
  approved_by: string;
  approved_at: string | null;
}

export interface ReleasePackage {
  id: number;
  proposal_id: number;
  version: number;
  package_hash: string;
  signature: string;
  status: "released" | "rolled_back";
  released_at: string;
  rolled_back_at: string | null;
}

export interface RegressionGate {
  id: number;
  proposal_id: number;
  status: "pass" | "fail";
  total: number;
  failed: number;
  failures: { source?: "lab" | "validation"; scenario: string; status: string; detail: string }[];
  created_at: string;
}

export interface ReleaseKeyRotation {
  id: number;
  previous_public_key: string;
  current_public_key: string;
  next_public_key: string;
  rotated_by: string;
  created_at: string;
}

export interface ReleaseKeyStatus {
  current_public_key: string;
  next_public_key: string;
  current_fingerprint: string;
  next_fingerprint: string;
  rotations: ReleaseKeyRotation[];
}

export interface ReleaseDiff {
  from: ReleasePackage | null;
  to: ReleasePackage;
  from_available: boolean;
  changes: { field: string; from: string; to: string }[];
}

export interface StixImportResult {
  bundle_id: string;
  objects: number;
  accepted: number;
  rejected: number;
  indicators: number;
  duplicate: boolean;
  first_reject?: string;
}

export type SecurityRole =
  | "admin"
  | "security_admin"
  | "security_operator"
  | "approver"
  | "operator"
  | "auditor"
  | "viewer";

export interface SecurityUser {
  id: number;
  username: string;
  role: SecurityRole;
  enabled: boolean;
  created_at: string;
  updated_at: string;
}
