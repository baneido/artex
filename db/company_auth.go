package db

import (
	"database/sql"
	"encoding/json"
	"errors"
)

// =====================================================================
// Credentials on a company (companies.auth)
// =====================================================================
//
// A company is the engagement. The credentials an operator is given for it -
// domain accounts, VPN logins, application test accounts - are a value of the
// company, next to its scope rules. They use the entry format of assets.auth
// (see asset_auth.go) and are stored and returned in plaintext.
//
// They are never asset rows, so neither the asset visibility rule nor a task's
// share_global_assets setting decides who reads them. The agents of a task read
// them when the operator linked the company to that task or to one of its direct
// source tasks, and in no other case. An agent cannot create that link.
//
// Only the operator writes them. What agents find during testing goes on the
// asset it was found on.

// CompanyCredentials is the credential list of one company.
type CompanyCredentials struct {
	CompanyID   int64            `json:"company_id"`
	Company     string           `json:"company"`
	Credentials []map[string]any `json:"credentials"`
}

// CompanyAuth returns the credentials stored on a company.
func (s *CompanyStore) CompanyAuth(id int64) ([]map[string]any, error) {
	var raw []byte
	err := s.db.QueryRow(`SELECT array_to_json(auth)::text FROM companies WHERE id = $1`, id).Scan(&raw)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, ErrCompanyNotFound
	}
	if err != nil {
		return nil, err
	}
	return decodeAuthArray(raw)
}

// SetCompanyAuth replaces the credentials stored on a company. Callers pass
// entries through NormalizeAuth first. An empty list clears them.
func (s *CompanyStore) SetCompanyAuth(id int64, items []map[string]any) error {
	authJSON, err := marshalJSONBArray(items)
	if err != nil {
		return err
	}
	res, err := s.db.Exec(`UPDATE companies SET auth = $1::jsonb[] WHERE id = $2`, authJSON, id)
	if err != nil {
		return err
	}
	if n, _ := res.RowsAffected(); n == 0 {
		return ErrCompanyNotFound
	}
	return nil
}

// LoadCompanyAuth fills Auth on a company list. It is the operator console's
// read path and must not be used for anything an agent or an API token reads.
func (s *CompanyStore) LoadCompanyAuth(companies []*CompanyWithScope) error {
	if len(companies) == 0 {
		return nil
	}
	rows, err := s.db.Query(`SELECT id, array_to_json(auth)::text FROM companies WHERE cardinality(auth) > 0`)
	if err != nil {
		return err
	}
	defer rows.Close()
	byID := map[int64][]map[string]any{}
	for rows.Next() {
		var id int64
		var raw []byte
		if err := rows.Scan(&id, &raw); err != nil {
			return err
		}
		items, err := decodeAuthArray(raw)
		if err != nil {
			return err
		}
		byID[id] = items
	}
	if err := rows.Err(); err != nil {
		return err
	}
	for _, c := range companies {
		c.Auth = byID[c.ID]
	}
	return nil
}

// TaskCredentials returns the credentials of the companies the operator linked
// to the task or to one of its direct source tasks; companies without any are
// left out. This is the only path by which a task's agents read company
// credentials: a company that is merely visible to the task (it owns an asset
// the task recorded, or the task shares global assets) is not included.
func (s *CompanyStore) TaskCredentials(taskID int64) ([]CompanyCredentials, error) {
	out := []CompanyCredentials{}
	if taskID <= 0 {
		return out, nil
	}
	rows, err := s.db.Query(`WITH `+directTaskContextCTE+`
SELECT c.id, c.name, array_to_json(c.auth)::text
FROM companies c
WHERE cardinality(c.auth) > 0
  AND EXISTS (
    SELECT 1 FROM task_scope ts
    JOIN context_tasks ctx ON ctx.task_id = ts.task_id
    WHERE ts.kind = 'company' AND ts.company_id = c.id
  )
ORDER BY c.name, c.id`, taskID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	for rows.Next() {
		var c CompanyCredentials
		var raw []byte
		if err := rows.Scan(&c.CompanyID, &c.Company, &raw); err != nil {
			return nil, err
		}
		if c.Credentials, err = decodeAuthArray(raw); err != nil {
			return nil, err
		}
		out = append(out, c)
	}
	return out, rows.Err()
}

func decodeAuthArray(raw []byte) ([]map[string]any, error) {
	items := []map[string]any{}
	if len(raw) == 0 {
		return items, nil
	}
	if err := json.Unmarshal(raw, &items); err != nil {
		return nil, err
	}
	if items == nil {
		items = []map[string]any{}
	}
	return items, nil
}
