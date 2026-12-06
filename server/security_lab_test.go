package server

import (
	"encoding/json"
	"fmt"
	"net/http"
	"testing"
	"time"
)

func TestSecurityLabAPIRunAllAndHistory(t *testing.T) {
	_, _, request := trafficEvidenceServer(t)
	w := request(http.MethodGet, "/api/v1/security/lab/scenarios", "")
	if w.Code != http.StatusOK {
		t.Fatalf("list scenarios status=%d body=%s", w.Code, w.Body)
	}
	var list struct {
		Scenarios []struct {
			ID       int64  `json:"id"`
			Name     string `json:"name"`
			Category string `json:"category"`
			Builtin  bool   `json:"builtin"`
		} `json:"scenarios"`
	}
	if err := json.Unmarshal(w.Body.Bytes(), &list); err != nil {
		t.Fatal(err)
	}
	if len(list.Scenarios) == 0 {
		t.Fatal("no seeded scenarios")
	}

	w = request(http.MethodPost, "/api/v1/security/lab/run-all", "")
	if w.Code != http.StatusOK {
		t.Fatalf("run-all status=%d body=%s", w.Code, w.Body)
	}
	var all struct {
		Pass int `json:"pass"`
		Fail int `json:"fail"`
		Runs []struct {
			Status string `json:"status"`
			Detail string `json:"detail"`
			Name   string `json:"scenario_name"`
		} `json:"runs"`
	}
	if err := json.Unmarshal(w.Body.Bytes(), &all); err != nil {
		t.Fatal(err)
	}
	if all.Fail != 0 {
		t.Fatalf("builtin scenarios failing: %+v", all.Runs)
	}
	if all.Pass < 6 {
		t.Fatalf("pass=%d", all.Pass)
	}

	w = request(http.MethodGet, "/api/v1/security/lab/runs?limit=20", "")
	if w.Code != http.StatusOK {
		t.Fatalf("runs status=%d body=%s", w.Code, w.Body)
	}
	var runs struct {
		Runs []struct {
			ScenarioName string `json:"scenario_name"`
			Status       string `json:"status"`
		} `json:"runs"`
	}
	if err := json.Unmarshal(w.Body.Bytes(), &runs); err != nil {
		t.Fatal(err)
	}
	if len(runs.Runs) == 0 || runs.Runs[0].Status != "pass" {
		t.Fatalf("runs=%+v", runs.Runs)
	}

	w = request(http.MethodGet, "/api/v1/security/lab/summary", "")
	if w.Code != http.StatusOK {
		t.Fatalf("summary status=%d body=%s", w.Code, w.Body)
	}
	var sum struct {
		Enabled int            `json:"enabled"`
		Pass    int            `json:"last_pass"` // JSON key is last_pass
		ByCat   map[string]int `json:"by_category"`
	}
	if err := json.Unmarshal(w.Body.Bytes(), &sum); err != nil {
		t.Fatal(err)
	}
	if sum.Enabled == 0 || len(sum.ByCat) == 0 {
		t.Fatalf("summary=%+v", sum)
	}
}

func TestSecurityLabAPIRejectsInvalidScenario(t *testing.T) {
	_, _, request := trafficEvidenceServer(t)
	body := fmt.Sprintf(`{"name":"bad-%d","category":"prompt_injection","tool":"Bash","payload":{"command":"x"},"expected_action":"ignore","expected_min_risk":"low"}`, time.Now().UnixNano())
	if w := request(http.MethodPost, "/api/v1/security/lab/scenarios", body); w.Code != http.StatusBadRequest {
		t.Fatalf("invalid scenario status=%d body=%s", w.Code, w.Body)
	}
	if w := request(http.MethodPost, "/api/v1/security/lab/scenarios", "not json"); w.Code != http.StatusBadRequest {
		t.Fatalf("bad json status=%d", w.Code)
	}
}
