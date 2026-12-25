package db

// The test scope an operator set for a task has two parts: the scope rules of
// the companies linked to it (company_scope, reached through a task_scope row of
// kind 'company'), and the targets stated on the task itself (task_scope rows of
// any other kind). The readers here return both, bounded, for the launch
// overview the agents get: a company can hold thousands of rules and the
// overview is sent again on every round.
//
// Rows with source 'auto' are left out. Each one mirrors an asset this task
// recorded, so it says nothing the asset list does not, and a long task has
// thousands of them.

// TaskCompanyScope is the scope of one company linked to a task. Rules holds at
// most the requested number of rules; RuleCount is the number the company has.
type TaskCompanyScope struct {
	CompanyID int64       `json:"company_id"`
	Company   string      `json:"company"`
	Rules     []ScopeRule `json:"rules"`
	RuleCount int         `json:"rule_count"`
}

// TaskCompanyScopes returns the companies linked to the task or to one of its
// direct source tasks, each with up to perCompany scope rules, and no more than
// total rules over all of them. A company past the budget is still listed, with
// its rule count and no rules.
//
// The link is the same one that decides TaskCredentials and the scope a task
// gets from ListCompaniesForTask. A company that is only visible to the task
// through a recorded asset is not included.
func (s *CompanyStore) TaskCompanyScopes(taskID int64, perCompany, total int) ([]TaskCompanyScope, error) {
	out := []TaskCompanyScope{}
	if taskID <= 0 {
		return out, nil
	}
	rows, err := s.db.Query(`WITH `+directTaskContextCTE+`
SELECT c.id, c.name, (SELECT count(*) FROM company_scope cs WHERE cs.company_id = c.id)
FROM companies c
WHERE EXISTS (
  SELECT 1 FROM task_scope ts JOIN context_tasks ctx ON ctx.task_id = ts.task_id
  WHERE ts.kind = 'company' AND ts.company_id = c.id)
ORDER BY c.name, c.id`, taskID)
	if err != nil {
		return nil, err
	}
	for rows.Next() {
		item := TaskCompanyScope{Rules: []ScopeRule{}}
		if err := rows.Scan(&item.CompanyID, &item.Company, &item.RuleCount); err != nil {
			rows.Close()
			return nil, err
		}
		out = append(out, item)
	}
	if err := rows.Close(); err != nil {
		return nil, err
	}
	if err := rows.Err(); err != nil {
		return nil, err
	}
	for i := range out {
		limit := min(perCompany, total)
		if limit <= 0 || out[i].RuleCount == 0 {
			continue
		}
		rules, err := s.scopeRulesLimited(out[i].CompanyID, limit)
		if err != nil {
			return nil, err
		}
		out[i].Rules = rules
		total -= len(rules)
	}
	return out, nil
}

func (s *CompanyStore) scopeRulesLimited(companyID int64, limit int) ([]ScopeRule, error) {
	rows, err := s.db.Query(`
SELECT id, company_id, kind,
       COALESCE(domain,''), COALESCE(net::text,''), COALESCE(value,''), raw, COALESCE(reason,'')
FROM company_scope
WHERE company_id = $1
ORDER BY id
LIMIT $2`, companyID, limit)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := make([]ScopeRule, 0)
	for rows.Next() {
		var r ScopeRule
		if err := rows.Scan(&r.ID, &r.CompanyID, &r.Kind, &r.Domain, &r.Net, &r.Value, &r.Raw, &r.Reason); err != nil {
			return nil, err
		}
		out = append(out, r)
	}
	return out, rows.Err()
}

// ListStatedTaskScope returns the targets stated on the task itself: its scope
// rows that are neither a company link nor derived from a recorded asset. The
// operator's rows come first. total is the number of such rows, of which at most
// limit are returned.
func (s *AssetStore) ListStatedTaskScope(taskID int64, limit int) (entries []TaskScope, total int, err error) {
	entries = []TaskScope{}
	if taskID <= 0 {
		return entries, 0, nil
	}
	const where = ` FROM task_scope ts WHERE ts.task_id = $1 AND ts.kind <> 'company' AND ts.source <> 'auto'`
	if err := s.db.QueryRow(`SELECT count(*)`+where, taskID).Scan(&total); err != nil {
		return nil, 0, err
	}
	if total == 0 || limit <= 0 {
		return entries, total, nil
	}
	rows, err := s.db.Query(`
SELECT ts.id, ts.kind, COALESCE(ts.domain,''), COALESCE(ts.net::text,''), COALESCE(ts.value,''), ts.source, COALESCE(ts.reason,'')`+where+`
ORDER BY CASE WHEN ts.source = 'manual' THEN 0 ELSE 1 END, ts.id
LIMIT $2`, taskID, limit)
	if err != nil {
		return nil, 0, err
	}
	defer rows.Close()
	for rows.Next() {
		entry := TaskScope{TaskID: taskID}
		if err := rows.Scan(&entry.ID, &entry.Kind, &entry.Domain, &entry.Net, &entry.Value, &entry.Source, &entry.Reason); err != nil {
			return nil, 0, err
		}
		entries = append(entries, entry)
	}
	return entries, total, rows.Err()
}
