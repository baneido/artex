# ARTEX v0.3.32 — FailSafe source import audit

**Date:** 2026-11-29
**Scope:** the source changes between the `v0.3.15` and `v0.3.32` tags of `RuoJi6/ARTEX`, and how they
were brought into this repository.
**Question:** does the upstream source for these seventeen releases contain a backdoor, a trojan or any
other code that acts against the operator, and what did the import change relative to upstream?

This is a source audit of a diff. It is not a formal proof that the code is free of defects, and it does
not cover prebuilt upstream images or release binaries, which this repository never uses.

## Verdict

**No malicious code was found.** There is no command execution reachable before authentication, no
hidden route, no magic string or bypass token, no hardcoded credential, no encoded or obfuscated payload,
no undisclosed outbound connection and no code that behaves differently by date, host or environment.
The login, first-run and change-password handlers changed only in how they format errors. The known
implant indicators (`verifyCaptcha`, `tomicdd`, `congdonglinux`) are absent from the source.

The review did find ordinary weaknesses in upstream's new features, and three places where upstream
weakened something `v0.3.15` had. Those are listed in §4 with what this build does about each.

## 1. Source

| Field | Value |
|---|---|
| Repository | `RuoJi6/ARTEX` |
| Base tag | `v0.3.15`, commit `a91b27feb7168c1486f827559bc48a589a920012` (audited 2026-11-10) |
| Imported tag | `v0.3.32`, commit `6bbeac588d04e4640ca1655b81666e3c411ac0d6` |
| Range | 324 commits (230 non-merge), 457 files, +76,411 / −7,883 lines |
| Imported | 2026-11-29 |

## 2. Method

The diff was read by area, from the two tags and not from a working tree. Each area was read by a
separate reviewer with no knowledge of the others' conclusions, with the earlier implant described as the
shape to look for.

| Area | Coverage |
|---|---|
| Access control and privileged surface: `server/auth.go`, `basic_auth.go`, the route table and middleware in `server.go`, the MCP server (`mcp_server*.go`, `mcpstdio.go`), backup and restore, task file browser, custom tools, update, forward proxy, proxy pool, egress probe, Repeater, `cmd/artex/main.go`, `selfupdate/`, `db/api_tokens.go`, `db/backup.go` | Every added and changed line |
| Rest of `server/` (engine, manager, orchestration, schedules, findings, finding cases, intelligence and credentials, conversations, side questions, archives, metrics): 37 files | Every added and changed line |
| `agent/`, `intercept/`, `internal/`, `llmhttp/`, `traffic/`, `sidequestion/`, `enrich/`, `report/`, `skills/`, `db/schema.sql` and most of `db/` | Every added and changed line, except the parts of `db/finding_cases.go`, `db/findings.go`, `db/intelligence.go` and `db/schedules.go` noted below |
| `web/` (182 files) and `.github/` | Pattern sweeps over the whole tree, plus full reads of the request layer, auth, layouts, the message runtime, Markdown rendering, the Repeater and the settings cards for backup, Basic Auth, update and MCP tokens |
| Dependencies | See §3 |

In addition, all 23,669 added lines of non-test Go were swept for process execution, decoding and
obfuscation primitives, environment reads, hardcoded URLs and addresses, listeners and dials, and
request-derived inputs to authentication. The console tree was swept for network sinks, dynamic code,
credential handling, long encoded strings, escape runs, bidirectional and zero-width characters, and
look-alike letters in identifiers.

### What was not read line by line

- `db/finding_cases.go` after the first 530 lines, `db/findings.go` outside its filter and sort builders,
  about 40% of `db/intelligence.go`, and the validation logic of `db/schedules.go`. Every SQL statement
  in these files was checked for string-built queries; none was found.
- Large console pages (the task list, most of the settings page, traffic history, schedules, coverage
  graph, approval records, the findings pages, the agent editor, the sessions tab, mock data and the
  message catalogs). The sweeps cover them; the shipped console has one `fetch` call site and one
  `EventSource` call site, both same-origin.
- Test files, beyond checking that nothing in them ships.
- The source of third-party modules other than the `go-mitmproxy` change described in §3.

## 3. Dependencies

- **Go.** Upstream adds `mvdan.cc/sh/v3 v3.10.0` and raises `go-mitmproxy` to v1.9.5 and several
  `golang.org/x/*` modules. There are no `replace` or `exclude` directives and no pseudo-versions. The
  module set was downloaded fresh through `proxy.golang.org` with checksum verification against
  `sum.golang.org`; every module the build resolves matches upstream's `go.sum`. Upstream's `go.mod`
  still required three modules nothing imports (`satori/go.uuid`, `go.uber.org/atomic`, `kr/pretty`),
  and its `go.sum` carried checksum lines for versions no longer used; this build ships the output of
  `go mod tidy`.
- **`go-mitmproxy` v1.9.2 to v1.9.5.** This module performs TLS interception, so its non-test diff was
  read in full. It contains bug fixes only: a `Close` on a nil connection removed, the UUID and atomic
  libraries replaced, GREASE values skipped when copying the client's TLS version range, plain HTTP inside
  a `CONNECT` tunnel handled, and stack traces added to recovered panics. No new destination, no change
  to certificate generation.
- **npm.** Nine direct dependencies were added (seven `@codemirror/*` packages, `i18next`,
  `react-i18next`) and no existing one changed. The lockfile grew by 26 packages; all resolve to
  `registry.npmjs.org`, all match the registry's integrity hash, none declares an install script.
- **Binary files.** The only new binary was a logo image, which was not imported.

## 4. Findings and what this build does

Line references are to upstream `v0.3.32`.

### Changed in this build

| # | Upstream behaviour | This build |
|---|---|---|
| 1 | `cors()` (`server/server.go:4749`) reflects any loopback origin with `Access-Control-Allow-Credentials: true`. The admin cookie is `SameSite=Lax` and not port-scoped, so a page served from any other local port could drive the admin API and read the answers. `v0.3.15` did not do this. | Keeps the `v0.3.15` policy: wildcard origin, never credentials. Covered by `TestCORSNeverAllowsCredentials`. |
| 2 | The Markdown ZIP export (`server/finding_traffic_export.go:205`) copies any file under the data directory that a finding's Markdown names as an image. Agents write that Markdown and target content can steer it, so one injected link could put the MITM CA key, a transcript or another engagement's files into a client deliverable. | Only image files inside a `findings/screenshots` directory are copied, with symbolic links resolved before the check and glob characters refused. Covered by `TestResolveExportScreenshotContainment`. |
| 3 | The new `resume_task` tool, cross-task `set_task_goals` / `add_task_intent`, and MCP access tokens can resume a task the operator paused and can override a schedule window. | A model-driven caller can lift only a pause that an orchestration agent made. Operator, schedule and proxy pauses stay until the operator acts. |
| 4 | The built-in browser MCP is seeded enabled, with `--ignore-https-errors`, and is switched back on at every start while screenshots are on, which is the new default. It runs Chromium without its sandbox against target pages. | Screenshots default to off, the MCP is seeded disabled with the earlier arguments, and nothing re-enables a disabled row. Turning screenshots on in settings is the opt-in that enables it and adds `--ignore-https-errors` and `--isolated`. |
| 5 | For a stdio MCP configured as `npx @playwright/mcp`, `-y` is injected when no local binary exists, so an unpinned package is downloaded and run without a prompt. | The local binary is still preferred; otherwise the configured command is left as written. |
| 6 | With the DeepSeek search backend, `web_search` is replaced by `deepseek_search` and `deepseek_fetch`, which are not in the interception set, so those calls skip the rules and the judge. | Both tools are in the default interception set, and a saved setting that covers `web_search` or `WebFetch` covers them too. |
| 7 | `selfupdate/github.go` points the updater at `RuoJi6/ARTEX` release binaries. | Unchanged from the earlier FailSafe build: the repository constant is `failsafe-security/artex`, online update is disabled, and the source is not configurable. Upstream's optional proxy for the update check was taken. |
| 8 | Release and demo-deployment workflows, the upstream `Dockerfile`, compose files, installer and update scripts, and a Vercel deployment config for the console. Upstream's release workflow now replaces a published release when its tag moves. | Not imported. The container limits and new environment variables were ported into `docker-compose.safe.yml` and `.env.safe.example`. |

### Not changed, to know before use

- **`/mcp` sits outside both Basic Auth and the admin login.** It is off by default and answers 404 until
  enabled. It authenticates with its own tokens: 32 random bytes, stored as SHA-256, scope checked on
  listing and on every call, header only, audited. A token that can create or steer tasks can make an
  agent run commands on the host, so treat it as that. An empty source allowlist means any source; set
  one before enabling the endpoint. A company restriction on a token checks only the first target found
  in the task text and is advisory.
- **Cookie-authenticated API with no cross-site request defence.** This predates `v0.3.15`. The new
  restore endpoint, MCP token management and Basic Auth settings are additional targets for a page on the
  same site (another port or sibling subdomain). `SameSite=Lax` stops other sites.
- **Boot-time restore trusts `<data>/.restore-pending`.** Anything that can write there can replace the
  database at the next start. Agents run as the service user under that directory, so this is not a new
  privilege, but it is a durable one.
- **Backup packages contain everything:** password hashes, LLM and search keys, proxy credentials,
  captured target credentials and the MITM CA key. Extraction is safe against path traversal and links.
- **Third-party destinations, all opt-in:** `api.typesafe.ai` when a Jev judge profile is selected
  (commands, arguments and referenced script contents are sent for judging), `api.deepseek.com` for the
  DeepSeek search backend, `generativelanguage.googleapis.com` for Gemini profiles. With a proxy pool
  configured, `api.ipify.org` and `ifconfig.me` are contacted through each pool member every 30 seconds.
- **Script snapshots shown to the approval judge can be stale or spoofed** while labelled complete (a
  `cd` in a subshell, or a file rewritten by an earlier command). They are evidence for the judge, not a
  decision path.
- **Decoded-value rule matching** makes deny rules stronger; it also lets a custom `allow` rule match
  input it did not match before. Review custom allow rules after upgrading.
- **Task intelligence is on by default** and stores credentials an agent finds in plaintext. The
  credential processor, off by default, sends raw credential text to the configured model.
- **Repeater and egress-probe SSRF guards** check literal addresses only when a proxy is in the path, and
  private ranges are allowed by design. Both need the admin login.
- **The Repeater keeps drafts and responses in browser storage**, including target cookies and
  authorization headers, and they survive logout.
- **Schedules are evaluated in UTC+8** unless the schedule's time zone mode is set to the system zone.
- **Carried over from `v0.3.15`:** the console renders remote images in Markdown, which gives injected
  agent output a way to send data to another host without a click; the admin token is readable by page
  script and travels in the query string of event streams; WebFetch retries without the recording proxy
  when the proxied attempt fails; agent commands inherit the server's environment.

## 5. What the import changed relative to upstream

- **Language.** All shipped source is English: upstream's Chinese strings, comments, prompts, tool
  descriptions and SQL comments were translated, and the bilingual console was reduced to its English
  catalog with the language switch removed. `internal/englishguard` enforces this; the files that keep
  Chinese because it is functional are listed with a reason in `ci/english_allowlist.txt`.
- **Earlier FailSafe changes kept:** the update source and disabled online update, compressed static
  delivery of the console, the pinned `playwright-mcp` launcher, worker prompt-cache ordering, the OAST
  fabric, `diff_identity`, the one-time English migration of seeded defaults, and trimming of prose
  punctuation from seeded target URLs.
- **Hardening in §4**, items 1 to 6.
- **Protocol text.** The backend emits English markers and headings; the console and the report
  validators accept those. Chat references are stored with stable kinds (`@[finding#12 title]`), and the
  earlier spellings are still read.

## 6. Verification

See the "Verification" section of `UPSTREAM.md` for the commands and results recorded for this import.
