package agent

import (
	"context"
	"encoding/json"
	"unicode/utf8"

	actool "github.com/Autumn-27/norma/tool"
)

// Credentials the operator supplied for the engagement are stored on the
// companies linked to the task (db/company_auth.go). They reach the task's agents
// in two steps:
//
//   - the launch snapshot (graph_overview) lists which ones exist, so the Planner
//     and every Worker know about them from the first round without a tool call;
//   - list_credentials returns the secret values when an agent is about to use one.
//
// The snapshot is sent again on every Planner round and every Worker launch, so
// it carries no secret values: a private key can be 16 KB, and repeating secrets
// in every prompt and transcript buys nothing.

// credentialNoteRunes bounds the operator's note in the snapshot; the full note
// comes back from list_credentials.
const credentialNoteRunes = 200

const credentialOverviewNote = "Credentials the operator supplied for this engagement, stored on the companies linked to this task. " +
	"They are authorized for use on targets inside the test scope: plan and test with them (authenticated testing, password reuse, lateral movement) instead of treating the targets as unauthenticated only. " +
	"Secret values are not shown here; call list_credentials to read them. Credentials found during testing are separate: they are on assets (list_assets with has_auth==true)."

// credentialOverview is the snapshot block: which operator-supplied credentials
// this task has, without their secret values. nil when there are none.
func (t *ToolSet) credentialOverview() map[string]any {
	if t.cs == nil || t.taskID <= 0 {
		return nil
	}
	creds, err := t.cs.TaskCredentials(t.taskID)
	if err != nil || len(creds) == 0 {
		return nil
	}
	companies := make([]map[string]any, 0, len(creds))
	for _, c := range creds {
		entries := make([]map[string]any, 0, len(c.Credentials))
		for _, entry := range c.Credentials {
			item := map[string]any{}
			for _, key := range []string{"type", "username", "status"} {
				if v, _ := entry[key].(string); v != "" {
					item[key] = v
				}
			}
			if note, _ := entry["description"].(string); note != "" {
				item["description"] = truncateRunes(note, credentialNoteRunes)
			}
			entries = append(entries, item)
		}
		companies = append(companies, map[string]any{
			"company_id":  c.CompanyID,
			"company":     c.Company,
			"credentials": entries,
		})
	}
	return map[string]any{"note": credentialOverviewNote, "companies": companies}
}

func truncateRunes(s string, n int) string {
	if utf8.RuneCountInString(s) <= n {
		return s
	}
	return string([]rune(s)[:n]) + "..."
}

// listCredentials returns the operator-supplied credentials of the companies
// linked to the current task, with their secret values.
func (t *ToolSet) listCredentials() actool.CoreTool {
	return readTool(
		"list_credentials",
		"Return the credentials the operator supplied for this engagement, with their secret values: the ones stored on the companies linked to the current task. "+
			"Each entry has type, username, password or token, description (where it works) and status. They are authorized for use on targets inside the test scope. "+
			"The graph overview lists which ones exist; call this when you are about to use one. "+
			"Credentials found during testing are not here: they are on the asset they were found on (list_assets with has_auth==true), and new ones are recorded with insert_assets.",
		obj(map[string]any{}),
		func(context.Context, json.RawMessage) (actool.Result, error) {
			if t.cs == nil {
				return actool.Errorf("list_credentials not enabled: CompanyStore is not initialized"), nil
			}
			if t.taskID <= 0 {
				return actool.Errorf("list_credentials only works inside a task: company credentials are given to the tasks the operator linked the company to"), nil
			}
			creds, err := t.cs.TaskCredentials(t.taskID)
			if err != nil {
				return actool.Errorf("failed to query credentials: " + err.Error()), nil
			}
			count := 0
			for _, c := range creds {
				count += len(c.Credentials)
			}
			return jsonResult(map[string]any{"count": count, "companies": creds})
		},
	)
}
