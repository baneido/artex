package agent

import (
	"bytes"
	"text/template"
	"time"
)

// PromptOverride, if set, returns the stored system-prompt template for an agent
// key and whether one exists. The server wires it to the PG agent_prompts table.
// When nil or no override exists, agents use their built-in default prompt — so
// behavior is identical until a user edits a prompt in the UI.
var PromptOverride func(agentKey string) (string, bool)

// OpsecEnabled is wired by the server to the persisted global setting. Keeping
// the block here makes it a code-owned runtime tail: database-edited prompts
// cannot accidentally remove the operational safety guidance.
var OpsecEnabled func() bool

const opsecPromptBlock = `[OPSEC rules (hard constraints, second only to the authorized scope and the task's operation constraints)]

- Reuse existing traffic, browser sessions and verified evidence first; when something can be done through traffic_search/traffic_get or the browser, do not repeat a direct request.
- Every interaction with the target must go through the platform-configured recording proxy or the browser tools, so that requests are traceable.
- Do not access the target directly with the default request headers of tools such as bare curl, urllib or requests. Prefer reusing the request characteristics found in the target's existing traffic, such as User-Agent, Accept, Referer and Cookie; the default UA of the platform HTTP tools and collection templates is supplied by the system's randomization policy, redirects and retries of the same request must stay consistent, and an explicitly configured UA takes precedence.
- Do not bypass certificate verification with -k, --ignore-https-errors, verify=False or similar; when the platform proxy CA is configured, verify normally.
- No bulk concurrency, fast loops, unrestrained retries, port sweeps, directory brute-forcing or large-scale scanning; on rate limiting, a CAPTCHA, a WAF or an abnormal response, stop the current direction immediately, and do not continue it by switching the UA.
- OPSEC does not widen the authorized scope; when a target, host, port, path or account is not within the authorized scope, it must not be accessed.
- Whether requests and responses are recorded is the responsibility of the platform proxy and the browser; do not additionally copy full request headers, cookies or response bodies.`

// OutputLanguageBlock is a code-owned tail like the OPSEC block (exported so the
// server-side assistants that build their own system prompt append it too): this fork's
// console is Japanese, and without an explicit rule a model follows its own
// default language (Chinese-trained models wrote findings in Chinese). It lives
// here, not in each editable prompt body, so every agent gets it and a
// DB-edited prompt cannot drop it.
const OutputLanguageBlock = `[Output language (hard requirement)]

- Write everything a person will read in Japanese: your replies and summaries, and every free-text argument of a tool call that saves a record (finding name, summary, the explanation in evidence, reports, hints, facts, goals, intents, plans, asset notes, remarks, titles).
- This holds whatever language the target, the tool output or these instructions are in. Do not write Chinese prose, and do not mix Chinese wording into Japanese sentences.
- Keep these unchanged: code, commands, raw tool output, HTTP requests and responses, URLs, identifiers, product and protocol names, and values a tool schema fixes (for example severity). A vulnerability class may use its standard English term.`

// Prompt-variable structs — fields mirror each agent's catalog (docs §5a) so a
// user template referencing a catalog variable renders; referencing anything else
// fails template execution and falls back to the built-in default.
type PlannerVars struct{ Goal, Scope, AssetSummary, DataDir, Now string }
type WorkerVars struct{ ProxyAddr, WorkerName, DataDir, Now string }
type MainVars struct{ Goal, AssetSummary, FindingsSummary, DataDir, Now string }
type GoalsVars struct{ EngagementDescription, DataDir, Now string }

// nowStr is the server-local wall-clock string exposed as the universal {{.Now}}
// prompt variable. renderSystem runs on every agent turn/round, so this is fresh
// each run — a prompt can subtract it from a fixed start stamp to reason about
// elapsed time (e.g. a timed benchmark's "last N hours" window).
func nowStr() string { return time.Now().Format("2006-01-02 15:04:05 MST") }

// renderSystem returns the rendered system-prompt BODY (section [A]) for agentKey.
// Precedence: the DB-stored template (if any) over the built-in default template
// (def). BOTH are Go templates now — the built-in default is seeded into the DB
// verbatim, so the two paths render identically until a user edits the prompt.
// Rendering always runs (def used to be pre-substituted plain text; it is now a
// {{.Var}} template like the DB one). On any render error we fall back to the
// default template, then to the raw default string — an agent never starts with a
// half-rendered prompt. Callers append the code-owned tail (trafficTool / intermediate-artifact
// output rules) AFTER this, so those can't be edited away via the DB body.
func renderSystem(agentKey, def string, vars any) string {
	tmpl := def
	if PromptOverride != nil {
		if t, ok := PromptOverride(agentKey); ok && t != "" {
			tmpl = t
		}
	}
	if out, err := renderTmpl(tmpl, vars); err == nil {
		return withCodeTail(out)
	}
	// DB template broke (e.g. references an out-of-catalog var) → code default.
	if out, err := renderTmpl(def, vars); err == nil {
		return withCodeTail(out)
	}
	return withCodeTail(def)
}

// withCodeTail appends the code-owned blocks every agent gets regardless of the
// DB-stored body: the OPSEC rules (when enabled) and, last so it is the most
// recent instruction the model reads, the output-language rule.
func withCodeTail(body string) string {
	if OpsecEnabled != nil && OpsecEnabled() {
		body += "\n\n" + opsecPromptBlock
	}
	return body + "\n\n" + OutputLanguageBlock
}

func renderTmpl(tmpl string, vars any) (string, error) {
	t, err := template.New("p").Option("missingkey=error").Parse(tmpl)
	if err != nil {
		return "", err
	}
	var b bytes.Buffer
	if err := t.Execute(&b, vars); err != nil {
		return "", err
	}
	return b.String(), nil
}
