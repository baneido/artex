package db

import (
	"errors"
	"fmt"
	"testing"
	"time"
)

func TestSetCompanyAuth(t *testing.T) {
	d, _, companies := testSetup(t)
	defer d.Close()
	id, _, err := companies.UpsertCompany(fmt.Sprintf("cred-store-%d", time.Now().UnixNano()), "")
	if err != nil {
		t.Fatal(err)
	}
	defer companies.DeleteCompany(id)

	if auth, err := companies.CompanyAuth(id); err != nil || len(auth) != 0 {
		t.Fatalf("a new company has no credentials: %v %v", auth, err)
	}
	items, err := NormalizeAuth([]map[string]any{
		{"username": `EXAMPLE\svc_test`, "password": `Client "Issued" \1`, "description": "domain account"},
		{"type": "ssh_key", "username": "deploy", "token": "-----BEGIN KEY-----\nabc\n-----END KEY-----"},
	}, AuthSourceOperator, true)
	if err != nil {
		t.Fatal(err)
	}
	if err := companies.SetCompanyAuth(id, items); err != nil {
		t.Fatal(err)
	}
	auth, err := companies.CompanyAuth(id)
	if err != nil || len(auth) != 2 {
		t.Fatalf("stored credentials: %v %v", auth, err)
	}
	if auth[0]["password"] != `Client "Issued" \1` || auth[0]["source"] != AuthSourceOperator || auth[0]["type"] != "password" {
		t.Errorf("first entry did not round-trip: %v", auth[0])
	}
	if auth[1]["token"] != "-----BEGIN KEY-----\nabc\n-----END KEY-----" {
		t.Errorf("multi-line secret did not round-trip: %v", auth[1])
	}

	// The list methods never carry credentials; only LoadCompanyAuth fills them.
	list, err := companies.ListCompanies()
	if err != nil {
		t.Fatal(err)
	}
	var own *CompanyWithScope
	for _, c := range list {
		if c.Auth != nil {
			t.Fatalf("ListCompanies carries credentials for %q", c.Name)
		}
		if c.ID == id {
			own = c
		}
	}
	if own == nil {
		t.Fatal("company missing from the list")
	}
	if err := companies.LoadCompanyAuth(list); err != nil {
		t.Fatal(err)
	}
	if len(own.Auth) != 2 {
		t.Errorf("LoadCompanyAuth: %v", own.Auth)
	}

	// An empty list clears, and a missing company is reported.
	if err := companies.SetCompanyAuth(id, nil); err != nil {
		t.Fatal(err)
	}
	if auth, _ := companies.CompanyAuth(id); len(auth) != 0 {
		t.Errorf("credentials not cleared: %v", auth)
	}
	if err := companies.SetCompanyAuth(-1, items); !errors.Is(err, ErrCompanyNotFound) {
		t.Errorf("missing company: %v", err)
	}
	if _, err := companies.CompanyAuth(-1); !errors.Is(err, ErrCompanyNotFound) {
		t.Errorf("missing company read: %v", err)
	}
}

// Company credentials follow the operator's link between a company and a task, and
// nothing else: not asset visibility, and not "Share global assets".
func TestTaskCredentialsFollowTheCompanyLink(t *testing.T) {
	d, assets, companies := testSetup(t)
	defer d.Close()
	stamp := time.Now().UnixNano()

	newCompany := func(label, secret string) int64 {
		t.Helper()
		id, _, err := companies.UpsertCompany(fmt.Sprintf("cred-%s-%d", label, stamp), "")
		if err != nil {
			t.Fatal(err)
		}
		items, err := NormalizeAuth([]map[string]any{{"username": label, "password": secret}}, AuthSourceOperator, true)
		if err != nil {
			t.Fatal(err)
		}
		if err := companies.SetCompanyAuth(id, items); err != nil {
			t.Fatal(err)
		}
		return id
	}
	ownID := newCompany("own", "own-secret")
	otherID := newCompany("other", "other-secret")
	emptyID, _, err := companies.UpsertCompany(fmt.Sprintf("cred-empty-%d", stamp), "")
	if err != nil {
		t.Fatal(err)
	}

	task, err := d.CreateTaskWithOptions("company credentials", "goal", TaskCreateOptions{CompanyIDs: []int64{ownID, emptyID}})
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
	// An asset of the other engagement that this task recorded: the other company
	// becomes visible to the task, which must not hand over its credentials.
	otherDomain := fmt.Sprintf("cred-other-%d.invalid", stamp)
	if added, _, _, errs := companies.AddScope(otherID, []string{otherDomain}, "other engagement"); added != 1 {
		t.Fatalf("seed other company scope: %v", errs)
	}
	otherAsset, err := assets.UpsertRootDomain(UpsertRootDomainReq{Domain: otherDomain, TaskID: task.ID})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		_ = d.DeleteTask(followUp.ID)
		_ = d.DeleteTask(task.ID)
		_ = d.DeleteTask(unlinked.ID)
		_, _ = assets.DeleteByIDs([]int64{otherAsset})
		for _, id := range []int64{ownID, otherID, emptyID} {
			_ = companies.DeleteCompany(id)
		}
	})

	onlyOwn := func(taskID int64, when string) {
		t.Helper()
		creds, err := companies.TaskCredentials(taskID)
		if err != nil {
			t.Fatal(err)
		}
		if len(creds) != 1 || creds[0].CompanyID != ownID || len(creds[0].Credentials) != 1 ||
			creds[0].Credentials[0]["password"] != "own-secret" {
			t.Fatalf("%s: want only the linked company's credentials, got %+v", when, creds)
		}
	}
	onlyOwn(task.ID, "linked task")
	onlyOwn(followUp.ID, "task with the linked task as its direct source")

	visible, err := companies.ListCompaniesForTask(task.ID)
	if err != nil {
		t.Fatal(err)
	}
	seesOther := false
	for _, c := range visible {
		seesOther = seesOther || c.ID == otherID
	}
	if !seesOther {
		t.Fatal("test setup: the other company should be visible to the task through the recorded asset")
	}

	on := true
	if _, err := d.UpdateTask(task.ID, TaskPatch{ShareGlobalAssets: &on}); err != nil {
		t.Fatal(err)
	}
	onlyOwn(task.ID, "linked task with Share global assets on")

	for _, taskID := range []int64{unlinked.ID, 0} {
		if creds, err := companies.TaskCredentials(taskID); err != nil || len(creds) != 0 {
			t.Errorf("task %d has no linked company and must get nothing: %+v %v", taskID, creds, err)
		}
	}
}
