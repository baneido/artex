# Console messages

The console ships in English only. Product text is not written inline in components; it lives in
message catalogs keyed by a stable id and is read through i18next:

- `screen-catalog.json`: page-level text (`screen.<hash>` keys).
- `*-messages.ts`, `terms.ts`, `messages.ts`: text grouped by area. `messages.ts` merges every module
  into the single `en` resource and adds the `status.<domain>.<value>` labels.

In a component, use `useTranslation()` or `useLiveTranslation()` (`t` for rendering, `liveT` inside
polling and event callbacks) or `useUITranslation()` for the `ui(key, values)` shorthand.

Rules:

- Add a key for new product text; do not hardcode strings in components.
- Object ids, enums, API fields, tool keys, DSL and mention kinds are protocol values and are never
  translated. User-entered names, remarks, templates, reports, request/response bodies and raw command
  output are shown verbatim.
- Counts use the `count` option and the `_one` / `_other` plural keys.
- Server error messages arrive in English and are shown as they are; errors that carry a `code` are
  resolved through `error.<code>` (see `errors.ts`).

The source is checked for non-English text by `internal/englishguard` (see `ci/english_allowlist.txt`).
