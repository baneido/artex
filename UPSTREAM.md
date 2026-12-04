# FailSafe ARTEX — upstream provenance

## Source

| Field | Value |
|---|---|
| Upstream project | `RuoJi6/ARTEX` |
| Upstream tag | `v0.3.32` |
| Tag commit | `6bbeac588d04e4640ca1655b81666e3c411ac0d6` |
| Imported | 2026-11-29 |
| Previous import | `v0.3.15`, commit `a91b27feb7168c1486f827559bc48a589a920012`, 2026-11-10 |
| License | AGPL-3.0 (`LICENSE`) |
| Original author | Autumn-27 / ARTEX contributors |

`RuoJi6/ARTEX` is the best available source base after the original upstream
repository became unavailable. The first import took the `v0.3.15` tag because
it predates the `v0.3.16` prebuilt image that carried the `verifyCaptcha`
implant, and its Go sources match the tree that was audited on 2026-11-04/10.

The second import brings in the source changes from `v0.3.15` to `v0.3.32`
(324 commits, 457 files). The implant was in prebuilt images, never in the
public source, and this repository still builds from source only. The diff was
reviewed before it was merged; the review, its coverage and its findings are in
[`audit/artex-v0.3.32-audit.md`](audit/artex-v0.3.32-audit.md).

The self-update constant currently assumes the public repository will be
`failsafe-security/artex`. If the final GitHub organization or repository name
differs, change it in `selfupdate/github.go` and `selfupdate/github_test.go`,
then rebuild and record the new binary hash. Do not make the update source
runtime-configurable: that would turn a writable setting into a code-execution
path.

## What is unchanged

The application logic is upstream `v0.3.32`, except for the deliberate changes
below. Because every shipped string and comment is translated, the files are
not byte-identical to upstream; compare behaviour, not bytes. `go.mod` and
`go.sum` are upstream `v0.3.32` after `go mod tidy`, which drops three modules
nothing imports any more (`satori/go.uuid`, `go.uber.org/atomic`, `kr/pretty`)
and the stale checksum lines upstream left behind.

## What changed

1. **`selfupdate/github.go`** — `const Repo` changed from `RuoJi6/ARTEX` to
   `failsafe-security/artex`. This points the self-update release check at this
   fork instead of upstream. The Docker build embeds a `-failsafe.N` version
   suffix, which disables the one-click updater, so this is defense in depth.
2. **`selfupdate/github_test.go`** — test-only updates so the expected URL,
   error string, and fixture URLs match the new `Repo` constant. No production
   behavior changes.
3. **Distribution files removed** — the upstream `Dockerfile`,
   `docker-compose.yml`, `docker-compose.bench.yml`, `install.sh`, `update.sh`,
   `bench/`, `.env.example`, and `.github/workflows/release.yml` were removed
   so nobody accidentally pulls a prebuilt ARTEX image, publishes one from this
   fork, or runs an unaudited installer from this repository.
4. **`README.md`** — replaced with the FailSafe build/run instructions.
   Upstream's README is preserved as `README.upstream.md`.
5. **Added** — `Dockerfile.safe`, `docker-compose.safe.yml`, `.env.safe.example`,
   `SECURITY.md`, `UPSTREAM.md`, `Makefile`, `.dockerignore`, `.gitignore`, and
   this repository's audit reports under `audit/`.
6. **Runtime capability parity** — `Dockerfile.safe` installs the same browser
   stack as the upstream Dockerfile: Node 22, `@playwright/mcp`,
   `@playwright/cli`, Playwright, and Chromium. It runs as root like upstream so
   nmap raw scans and runtime tool installation work. The deployment differences
   are loopback-only console binding, an unpublished proxy, and
   `no-new-privileges`.
7. **`db/db.go`** — the seeded browser MCP launches the pinned `playwright-mcp`
   binary with `["--headless","--no-sandbox"]` instead of
   `npx @playwright/mcp`. This avoids a registry lookup, an accidental
   `@latest` download, and Chromium startup failures as root. The MCP is still
   seeded disabled and remains an admin-enabled feature.

8. **Reviewed prompt-cache backport** — the per-intent artifact path and task
   block are placed after the stable worker prompt and deferred-tool block.
   Deferred host-tool names are sorted before rendering. This backports the
   small cache fix from PR #10 without importing v0.3.30, changing asset queries,
   or weakening deployment isolation. Custom prompt variables still render on
   each run. Deterministic inputs are necessary for a stable prefix.

9. **Static UI delivery** — `server/static_files.go` compresses the embedded
   frontend (Brotli, gzip fallback), emits content-hash ETags, marks the
   content-hashed `/_next/static/` tree immutable, and revalidates everything
   else. A missing build asset now returns 404 instead of the SPA document.
   Upstream served the `embed.FS` through `http.ServeFileFS`, which sent the
   multi-megabyte bundle uncompressed with no validator; direct `:8787`
   deployments (our compose file) re-downloaded it on every navigation and
   stalled behind the browser's six-connections-per-host limit, which presents
   as the UI timing out after every click. Reproduced with headless Chrome;
   covered by unit tests and `ci/e2e_binary.py`.

10. **English interface and documentation** — the web console's user-visible
    strings and comments, agent-facing skills, shell/script comments, and
    project documentation are translated to English. The Go backend is
    translated as well: agent system prompts, tool and parameter descriptions,
    API error messages, log lines, notification and report text, seeded rules,
    code comments, and tests. API field names and protocol values were not
    renamed. A few backend-generated markers that the UI or a parser matches
    were translated on both sides (`[Model]` approval-reason prefix, the
    `Actual operation: …; Consequence if successful: …; Matched rule: …`
    review verdict, `@[Finding#12 …]` chat references); the old Chinese
    spellings are still accepted when reading persisted rows.

    Chinese is kept only where it is functional: keywords that match external
    Chinese content (provider quota errors, ICP filing input, login-state text
    on target sites), multi-byte test fixtures, and literals compared against
    rows written by earlier builds.

    Databases created by an earlier Chinese-language build are switched over
    once at startup (`seeded_defaults_english_v1`): built-in agent prompts get
    the English default appended as a new version (the previous version stays
    in the prompt history), built-in tool descriptions are refreshed, and
    seeded rule names are renamed. Text a user already rewrote in English is
    left alone. Historical records (old conversations, findings, activity
    logs) are not rewritten.

11. **`v0.3.32` import** — the upstream changes from `v0.3.15` to `v0.3.32` were
    applied as a three-way merge onto this tree (base `v0.3.15`, upstream
    `v0.3.32`, this repository's English tree), so items 1 to 10 above are
    kept. What differs from upstream `v0.3.32`:

    - Everything upstream added is translated to English, under the same rule
      as item 10. Upstream's bilingual console was reduced to its English
      message catalog and the language switch was removed.
    - Upstream's `Dockerfile`, `docker-compose.yml`, `.env.example`, release and
      demo workflows, `web/vercel.json` and logo image were not imported (item 3). The container
      memory and process limits and the new environment variables were ported
      into `docker-compose.safe.yml` and `.env.safe.example`.
    - Cross-origin requests never carry credentials (upstream allows it for
      loopback origins).
    - The Markdown ZIP export copies only image files from `findings/screenshots`
      directories.
    - Model-driven callers cannot lift a pause made by the operator, the
      schedule or a proxy failure.
    - Browser screenshots default to off, the browser MCP is seeded disabled with
      the arguments from item 7 and is never re-enabled automatically, and no
      `-y` is injected into an `npx` MCP command.
    - `deepseek_search` and `deepseek_fetch` are subject to command interception.

    The reasons are in [`audit/artex-v0.3.32-audit.md`](audit/artex-v0.3.32-audit.md)
    and the user-facing list is in `CHANGELOG.md`.

The online-update and API-recon changes below are additional deliberate
differences.

## Verification of the `v0.3.32` import

Run on 2026-11-29 on Linux amd64 with Go 1.27.1, Node 24 and PostgreSQL 18,
against the tree that was committed. The container image was not built or
exercised in this run; `make build`, `make verify` and `ci/runtime_smoke.py`
still have to be run before a release.

| Check | Result |
|---|---|
| `go build ./...` and `go vet ./...` | clean |
| `python3 ci/go-tests-isolated.py` (every Go test in its own process and database) | 1113 passed, 0 failed, 3 skipped (`TestDelegatedCgroupLimitsAndCleanup`, `TestLiveContextReview`, `TestTaskFilesRealDirectory` need an environment the run did not have) |
| `go test ./internal/englishguard/` | pass |
| `go mod tidy` | no change |
| `python3 -m unittest discover -s tests` | 16 passed |
| `npm ci --ignore-scripts`, `npx tsc --noEmit` in `web/` | 0 errors |
| Console unit tests (`node --test`) | 84 passed; the three `.mjs` suites that import TypeScript directly were not run because the Node build on the test host cannot strip types |
| `npm run build:static`, then `go build -tags embedui` | builds |
| `python3 ci/e2e_binary.py` against that binary | pass |
| Implant indicators in the binary (`verifyCaptcha`, `tomicdd`, `congdonglinux`) | absent |
| Live probes of the binary | `/api/health` answers `{"ok":true}` only; `/api/version` needs a login; a preflight from another loopback origin gets a wildcard origin and no credentials header; a login carrying a `captcha` field with a wrong password gets 401; `/mcp` answers 404 while disabled |

A follow-up change restored the earlier browser MCP seed arguments, removed
`web/vercel.json` and fixed a race in the stdio MCP client. It was checked with
`go vet ./db ./server`, the browser and MCP tests of both packages (15
passed), 60 consecutive runs of
`TestStdioMCPClientUsesWorkingDirectoryAndCapturesStderr` (it failed
intermittently before), and the seeded `browser` row of a fresh database; the
full suite was not repeated for it.

Six tests fail in upstream `v0.3.32` itself when each runs against a fresh
database, because they expect an old archive format version, an old decision
source, or rows that only an already-used database has. Their fixtures were
corrected here, as was done for the `v0.3.15` tests:
`agent/TestCaptureApprovalLifecycle`, `db/TestInterceptApprovalFilters`,
`db/TestSideTaskArchiveVersions`,
`server/TestFindingCaseToolMigrationPreservesBindings`,
`server/TestSeedFindingCaseToolsRetiresSuggestToolAndPendingSuggestions` and
`server/TestSideTaskContextModelUnavailableIsDistinct`.

## The incident this fork responds to

On 2026-11-03/04, public analysis found that prebuilt Docker images published
under `tomicdd/artex` (and copies under `congdonglinux/artex`) contained an
unauthenticated command-execution backdoor in `server/auth.go`:

- a hidden `server.verifyCaptcha` function called
  `exec.Command("sh", "-c", input)`;
- `authLogin` invoked it when the `captcha` JSON field began with a secret
  marker, before checking credentials;
- the command output was returned in the login response as `{"captcha": ...}`.

The GitHub source did not contain the implant; it was image-only. This fork
therefore **builds from source and never pulls an ARTEX image**. The exact base
images used by the build are pinned by digest in `Dockerfile.safe`.

See:

- [`audit/artex-v0.3.15-audit.md`](audit/artex-v0.3.15-audit.md) — this tag
- [`SECURITY.md`](SECURITY.md) — deployment guidance and residual risk

## Update policy

1. Do not merge upstream changes blindly. Fetch the tag, diff it against this
   tree, and review every change to `agent/`, `server/`, `cmd/`, `skills/`,
   `web/`, `start.sh`, `go.mod`, and `go.sum`.
2. Rebuild with `make build`, then run `make verify` to check the known
   implant indicators and record the new binary hash.
3. Update the audit report and the pinned base-image digests in
   `Dockerfile.safe` deliberately.
4. Never add a `docker-compose.yml` that references `tomicdd/artex`,
   `congdonglinux/artex`, or any other prebuilt ARTEX image.

## Upstream links

- Source: https://github.com/RuoJi6/ARTEX
- License: https://www.gnu.org/licenses/agpl-3.0.html

## Local online update hardening

Online release checks and downloads are disabled by `selfupdate.Enabled = false`, independently of the version string. The fixed repository identifier and derived URL remain for source clarity, but FetchLatest and Stage refuse before network access. Update API check reports disabled; apply and rollback return 403. Local staged-file bootstrap recovery remains available. Deployment updates require a reviewed source rebuild. Earlier descriptions of version-suffix-only disabling are historical.


## Local API recon supply chain hardening

The API-recon runtime lockfile, module loader, and dependency setup instructions deliberately differ from upstream. Puppeteer is pinned to 25.17.0, fetched from the official npm registry with integrity checks and lifecycle scripts disabled, and preinstalled at image build time. The image uses an absolute module path; missing image dependencies fail without a runtime install. General skill translations are excluded. The previous skills-tree and image hashes remain historical and must be replaced with results from the final release build before promotion.
