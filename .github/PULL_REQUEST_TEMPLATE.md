## Summary

<!-- Describe what this PR changes and why. -->

## Type of Change

- [ ] Bug fix
- [ ] Performance improvement
- [ ] New capability / feature
- [ ] Security hardening
- [ ] Documentation / OSS maintenance
- [ ] Upstream sync (requires audit report under `audit/`)

## Verification

<!-- List the commands and checks you ran locally. -->

- [ ] `go vet ./...`
- [ ] `go test ./internal/englishguard/...`
- [ ] Focused Go tests / isolated PostgreSQL suite
- [ ] Web console build (`npm ci --ignore-scripts && npm run build:static`) — if `web/` changed
- [ ] `make build && make verify` — if Docker / runtime / skills changed

## Gatekeeper Checklist

- [ ] Preserves ARTEX vulnerability-finding capabilities (no unnecessary guardrails blocking authorized testing)
- [ ] No prebuilt upstream ARTEX images, unpinned runtime installers, or re-enabled remote self-update
- [ ] Console remains loopback-bound and CORS never allows credentials
- [ ] Shipped code, prompts, UI copy, and docs are in English
- [ ] No local run data, engagement artifacts, credentials, or `.env.safe` files included
