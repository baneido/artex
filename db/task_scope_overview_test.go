package db

import (
	"fmt"
	"testing"
	"time"
)

// The scope a task's agents are told about at launch is the scope of the companies
// the operator linked, within the given bounds, and the targets stated on the task.
func TestTaskScopeOverviewFollowsTheCompanyLink(t *testing.T) {
	d, assets, companies := testSetup(t)
	defer d.Close()
	stamp := time.Now().UnixNano()

	newCompany := func(label string, rules ...string) int64 {
		t.Helper()
		id, _, err := companies.UpsertCompany(fmt.Sprintf("scope-ov-%s-%d", label, stamp), "")
		if err != nil {
			t.Fatal(err)
		}
		if added, _, _, errs := companies.AddScope(id, rules, "test"); added != len(rules) {
			t.Fatalf("seed %s scope: added=%d %v", label, added, errs)
		}
		return id
	}
	domain := func(label string, n int) string { return fmt.Sprintf("scope-ov-%s-%d-%d.invalid", label, n, stamp) }
	firstID := newCompany("a", domain("a", 1), domain("a", 2), domain("a", 3))
	secondID := newCompany("b", domain("b", 1), domain("b", 2))
	otherID := newCompany("other", domain("other", 1))

	task, err := d.CreateTaskWithOptions("scope overview", "goal", TaskCreateOptions{CompanyIDs: []int64{firstID, secondID}})
	if err != nil {
		t.Fatal(err)
	}
	unlinked, err := d.CreateTask("no company", "goal", nil, 0, 0)
	if err != nil {
		t.Fatal(err)
	}
	followUp, err := d.CreateTaskWithOptions("follow-up", "goal", TaskCreateOptions{SourceTaskIDs: []int64{task.ID}})
	if err != nil {
		t.Fatal(err)
	}
	// An asset of another engagement that this task recorded makes that company
	// visible to the task. Its scope must still stay out.
	otherAsset, err := assets.UpsertRootDomain(UpsertRootDomainReq{Domain: domain("other", 1), TaskID: task.ID})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		_ = d.DeleteTask(followUp.ID)
		_ = d.DeleteTask(task.ID)
		_ = d.DeleteTask(unlinked.ID)
		_, _ = assets.DeleteByIDs([]int64{otherAsset})
		for _, id := range []int64{firstID, secondID, otherID} {
			_ = companies.DeleteCompany(id)
		}
	})

	check := func(label string, taskID int64) {
		t.Helper()
		scopes, err := companies.TaskCompanyScopes(taskID, 30, 60)
		if err != nil {
			t.Fatal(err)
		}
		if len(scopes) != 2 || scopes[0].CompanyID != firstID || scopes[1].CompanyID != secondID {
			t.Fatalf("%s: companies=%+v", label, scopes)
		}
		if scopes[0].RuleCount != 3 || len(scopes[0].Rules) != 3 || scopes[0].Rules[0].Domain != domain("a", 1) {
			t.Errorf("%s: first company: %+v", label, scopes[0])
		}
		if scopes[1].RuleCount != 2 || len(scopes[1].Rules) != 2 {
			t.Errorf("%s: second company: %+v", label, scopes[1])
		}
	}
	check("linked task", task.ID)
	check("follow-up of the linked task", followUp.ID)
	sharing := true
	if _, err := d.UpdateTask(task.ID, TaskPatch{ShareGlobalAssets: &sharing}); err != nil {
		t.Fatal(err)
	}
	check("linked task sharing global assets", task.ID)

	// Both bounds hold, and a company past the budget keeps its count.
	bounded, err := companies.TaskCompanyScopes(task.ID, 2, 3)
	if err != nil {
		t.Fatal(err)
	}
	if len(bounded) != 2 || len(bounded[0].Rules) != 2 || bounded[0].RuleCount != 3 || len(bounded[1].Rules) != 1 || bounded[1].RuleCount != 2 {
		t.Errorf("bounded: %+v", bounded)
	}
	spent, err := companies.TaskCompanyScopes(task.ID, 3, 3)
	if err != nil {
		t.Fatal(err)
	}
	if len(spent) != 2 || len(spent[0].Rules) != 3 || len(spent[1].Rules) != 0 || spent[1].RuleCount != 2 {
		t.Errorf("budget spent on the first company: %+v", spent)
	}

	for label, id := range map[string]int64{"unlinked task": unlinked.ID, "no task": 0} {
		if scopes, err := companies.TaskCompanyScopes(id, 30, 60); err != nil || len(scopes) != 0 {
			t.Errorf("%s: %+v %v", label, scopes, err)
		}
	}
}

// Targets stated on the task are its scope rows other than company links and the
// rows derived from recorded assets, the operator's first.
func TestListStatedTaskScope(t *testing.T) {
	d, assets, companies := testSetup(t)
	defer d.Close()
	stamp := time.Now().UnixNano()
	companyID, _, err := companies.UpsertCompany(fmt.Sprintf("scope-stated-%d", stamp), "")
	if err != nil {
		t.Fatal(err)
	}
	task, err := d.CreateTaskWithOptions("stated scope", "goal", TaskCreateOptions{CompanyIDs: []int64{companyID}})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		_ = d.DeleteTask(task.ID)
		_ = companies.DeleteCompany(companyID)
	})

	if entries, total, err := assets.ListStatedTaskScope(task.ID, 10); err != nil || total != 0 || len(entries) != 0 {
		t.Fatalf("a company link is not a stated target: %+v total=%d %v", entries, total, err)
	}

	agentDomain := fmt.Sprintf("scope-stated-%d.invalid", stamp)
	if err := assets.upsertTaskScope(TaskScope{TaskID: task.ID, Kind: "subdomain", Domain: agentDomain, Source: "agent"}); err != nil {
		t.Fatal(err)
	}
	if _, err := assets.AddAgentScope(task.ID, "cidr", "10.77.2.0/24", "", "manual"); err != nil {
		t.Fatal(err)
	}
	if err := assets.AddAutoScope(task.ID, "ip", "", "", "10.77.1.5"); err != nil {
		t.Fatal(err)
	}

	entries, total, err := assets.ListStatedTaskScope(task.ID, 10)
	if err != nil {
		t.Fatal(err)
	}
	if total != 2 || len(entries) != 2 {
		t.Fatalf("entries=%+v total=%d", entries, total)
	}
	if entries[0].Kind != "cidr" || entries[0].Net != "10.77.2.0/24" || entries[0].Source != "manual" {
		t.Errorf("the operator's row is not first: %+v", entries[0])
	}
	if entries[1].Domain != agentDomain || entries[1].Source != "agent" {
		t.Errorf("second row: %+v", entries[1])
	}

	limited, total, err := assets.ListStatedTaskScope(task.ID, 1)
	if err != nil || total != 2 || len(limited) != 1 || limited[0].Source != "manual" {
		t.Errorf("limited: %+v total=%d %v", limited, total, err)
	}
	if entries, total, err := assets.ListStatedTaskScope(0, 10); err != nil || total != 0 || len(entries) != 0 {
		t.Errorf("no task: %+v total=%d %v", entries, total, err)
	}
}
