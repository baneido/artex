package agent

import (
	"encoding/json"
	"fmt"
	"strings"
	"testing"
	"time"

	"github.com/Autumn-27/artex/db"
)

// A new task has no assets, so the launch snapshot of the Planner and of every
// Worker states the scope the operator set: the rules of the linked companies and
// the targets stated on the task. A company the task is not linked to stays out.
func TestOperatorScopeReachesTaskAgentsFromTheStart(t *testing.T) {
	d := testDB(t)
	defer d.Close()
	companies := d.Companies()
	assets := d.Assets()
	stamp := time.Now().UnixNano()

	newCompany := func(label string, rules ...string) int64 {
		t.Helper()
		id, _, err := companies.UpsertCompany(fmt.Sprintf("scope-tool-%s-%d", label, stamp), "")
		if err != nil {
			t.Fatal(err)
		}
		if added, _, _, errs := companies.AddScope(id, rules, "test"); added != len(rules) {
			t.Fatalf("seed %s scope: added=%d %v", label, added, errs)
		}
		return id
	}
	ownDomain := fmt.Sprintf("scope-tool-own-%d.invalid", stamp)
	otherDomain := fmt.Sprintf("scope-tool-other-%d.invalid", stamp)
	ownID := newCompany("own", ownDomain, "10.77.3.0/24")
	otherID := newCompany("other", otherDomain)
	many := make([]string, 0, scopeOverviewRulesPerCompany+5)
	for i := 0; i < scopeOverviewRulesPerCompany+5; i++ {
		many = append(many, fmt.Sprintf("scope-tool-big-%d-%d.invalid", i, stamp))
	}
	bigID := newCompany("big", many...)

	task, err := d.CreateTaskWithOptions("scope delivery", "goal", db.TaskCreateOptions{CompanyIDs: []int64{ownID, bigID}})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		_ = d.DeleteTask(task.ID)
		for _, id := range []int64{ownID, otherID, bigID} {
			_ = companies.DeleteCompany(id)
		}
	})
	// A target the operator stated on the task, and a row derived from a recorded asset.
	if _, err := assets.AddAgentScope(task.ID, "cidr", "10.77.4.0/24", "", "manual"); err != nil {
		t.Fatal(err)
	}
	if err := assets.AddAutoScope(task.ID, "ip", "", "", "10.77.3.9"); err != nil {
		t.Fatal(err)
	}

	for _, role := range []string{"planner", "worker"} {
		tools := NewToolSet(d.Exploration(task.ExplorationID), role)
		tools.SetTaskID(task.ID)
		tools.SetAssetStore(assets, companies)

		// The Worker's launch overview is built without coverage; the block must be in both.
		overview := tools.graphOverviewDataWithOptions(role == "planner")
		raw, err := json.Marshal(overview["scope"])
		if err != nil {
			t.Fatal(err)
		}
		var block struct {
			Note      string `json:"note"`
			Companies []struct {
				CompanyID int64 `json:"company_id"`
				Rules     []struct {
					Kind  string `json:"kind"`
					Value string `json:"value"`
				} `json:"rules"`
				RuleCount int `json:"rule_count"`
			} `json:"companies"`
			Entries []struct {
				Kind   string `json:"kind"`
				Value  string `json:"value"`
				Source string `json:"source"`
			} `json:"entries"`
			EntryCount int `json:"entry_count"`
		}
		if err := json.Unmarshal(raw, &block); err != nil || len(block.Companies) != 2 {
			t.Fatalf("%s: the overview has no usable scope block: %v %s", role, err, raw)
		}
		text := string(raw)
		if !strings.Contains(block.Note, "list_assets") || !strings.Contains(block.Note, "list_companies") {
			t.Errorf("%s: the note does not explain the empty asset list or the full rule list: %s", role, block.Note)
		}
		if strings.Contains(text, otherDomain) {
			t.Fatalf("%s: the overview carries the scope of an unlinked company: %s", role, text)
		}
		for _, c := range block.Companies {
			switch c.CompanyID {
			case ownID:
				if c.RuleCount != 2 || len(c.Rules) != 2 {
					t.Errorf("%s: own company: %+v", role, c)
				}
			case bigID:
				if c.RuleCount != scopeOverviewRulesPerCompany+5 || len(c.Rules) != scopeOverviewRulesPerCompany {
					t.Errorf("%s: the large company is not bounded: count=%d shown=%d", role, c.RuleCount, len(c.Rules))
				}
			default:
				t.Errorf("%s: unexpected company %d", role, c.CompanyID)
			}
		}
		if !strings.Contains(text, ownDomain) || !strings.Contains(text, "10.77.3.0/24") {
			t.Errorf("%s: the company's rules are missing: %s", role, text)
		}
		if block.EntryCount != 1 || len(block.Entries) != 1 || block.Entries[0].Value != "10.77.4.0/24" || block.Entries[0].Source != "manual" {
			t.Errorf("%s: stated targets: %+v count=%d", role, block.Entries, block.EntryCount)
		}
		if strings.Contains(text, "10.77.3.9") {
			t.Errorf("%s: a row derived from a recorded asset is listed as a stated target: %s", role, text)
		}

		// With a scope set and nothing recorded, coverage no longer says the scope is missing.
		if role == "planner" {
			coverage, _ := overview["coverage"].(map[string]any)
			if status, _ := coverage["status"].(string); !strings.Contains(status, "scope set") {
				t.Errorf("coverage status of a new task with a scope: %q (%v)", status, coverage)
			}
		}
	}
}

// A task with no scope set, and a tool set outside a task, get no scope block.
func TestScopeOverviewNeedsAScope(t *testing.T) {
	d := testDB(t)
	defer d.Close()
	task, err := d.CreateTask("no scope", "goal", nil, 0, 0)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = d.DeleteTask(task.ID) })

	inTask := NewToolSet(d.Exploration(task.ExplorationID), "planner")
	inTask.SetTaskID(task.ID)
	inTask.SetAssetStore(d.Assets(), d.Companies())
	overview := inTask.graphOverviewDataWithOptions(true)
	if _, ok := overview["scope"]; ok {
		t.Errorf("a task with no scope has a scope block: %v", overview["scope"])
	}
	if coverage, _ := overview["coverage"].(map[string]any); coverage["status"] != "scope not anchored" {
		t.Errorf("coverage status of a task with no scope: %v", coverage["status"])
	}

	outside := NewToolSet(d.Exploration(task.ExplorationID), "mainagent")
	outside.SetAssetStore(d.Assets(), d.Companies())
	if block := outside.scopeOverview(); block != nil {
		t.Errorf("outside a task: %v", block)
	}
}
