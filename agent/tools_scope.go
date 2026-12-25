package agent

import "github.com/Autumn-27/artex/db"

// The test scope the operator set reaches a task's agents in the launch snapshot
// (graph_overview), next to the credentials block. Without it a new task starts
// blind: a company's range is a scope rule, not an asset, so list_assets is empty
// until something has been recorded, and the range was only readable through
// list_companies, which nothing told the Planner to call and Workers do not have.
//
// The block is bounded (see the limits below) because the snapshot is sent again
// on every Planner round and every Worker launch, and a company can hold
// thousands of rules.

const (
	// scopeOverviewRulesPerCompany and scopeOverviewRulesTotal bound the company
	// rules in the snapshot; rule_count tells the agent when there are more.
	scopeOverviewRulesPerCompany = 30
	scopeOverviewRulesTotal      = 60
	// scopeOverviewEntries bounds the targets stated on the task itself.
	scopeOverviewEntries = 30
	// scopeOverviewValueRunes bounds one rule value (a keyword rule can be 1024 runes).
	scopeOverviewValueRunes = 200
)

const scopeOverviewNote = "The test scope the operator set for this task: the scope rules of the companies linked to it (companies) and the targets stated on the task itself (entries). " +
	"It is where testing is authorized, together with any target the operator named in the task description or goal. " +
	"A rule is a boundary, not a discovered asset: a range listed here says nothing about which hosts in it are alive. " +
	"On a new task list_assets is empty because nothing has been recorded yet, so start discovery from these ranges and domains; assets appear as they are found and recorded. " +
	"When a rule_count is larger than the rules shown, the Planner reads every rule of that company with list_companies."

// scopeOverview is the snapshot block: the companies linked to the task with their
// scope rules, and the targets stated on the task itself. nil when the task has
// neither, and outside a task.
func (t *ToolSet) scopeOverview() map[string]any {
	if t.taskID <= 0 {
		return nil
	}
	out := map[string]any{}
	if t.cs != nil {
		if scopes, err := t.cs.TaskCompanyScopes(t.taskID, scopeOverviewRulesPerCompany, scopeOverviewRulesTotal); err == nil && len(scopes) > 0 {
			companies := make([]map[string]any, 0, len(scopes))
			for _, c := range scopes {
				rules := make([]map[string]any, 0, len(c.Rules))
				for _, r := range c.Rules {
					rules = append(rules, map[string]any{
						"kind":  r.Kind,
						"value": truncateRunes(scopeRuleValue(r), scopeOverviewValueRunes),
					})
				}
				companies = append(companies, map[string]any{
					"company_id": c.CompanyID,
					"company":    c.Company,
					"rules":      rules,
					"rule_count": c.RuleCount,
				})
			}
			out["companies"] = companies
		}
	}
	if t.as != nil {
		if entries, total, err := t.as.ListStatedTaskScope(t.taskID, scopeOverviewEntries); err == nil && total > 0 {
			items := make([]map[string]any, 0, len(entries))
			for _, e := range entries {
				items = append(items, map[string]any{
					"kind":   e.Kind,
					"value":  truncateRunes(firstNonEmpty(e.Domain, e.Net, e.Value), scopeOverviewValueRunes),
					"source": e.Source,
				})
			}
			out["entries"] = items
			out["entry_count"] = total
		}
	}
	if len(out) == 0 {
		return nil
	}
	out["note"] = scopeOverviewNote
	return out
}

// scopeRuleValue is the normalized value of a company rule, or what the operator
// typed when the rule kind keeps none.
func scopeRuleValue(r db.ScopeRule) string {
	return firstNonEmpty(r.Domain, r.Net, r.Value, r.Raw)
}

func firstNonEmpty(values ...string) string {
	for _, v := range values {
		if v != "" {
			return v
		}
	}
	return ""
}
