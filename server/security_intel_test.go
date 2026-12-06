package server

import (
	"encoding/json"
	"fmt"
	"net/http"
	"testing"
	"time"
)

func TestSecurityIntelAPIEndToEnd(t *testing.T) {
	s, _, request := trafficEvidenceServer(t)
	pg := s.m.pg

	stamp := time.Now().UnixNano()
	sourceBody := fmt.Sprintf(`{"name":"api-feed-%d","source_type":"manual","license":"MIT","trust_level":"community"}`, stamp)
	w := request(http.MethodPost, "/api/v1/security/sources", sourceBody)
	if w.Code != http.StatusCreated {
		t.Fatalf("create source status=%d body=%s", w.Code, w.Body)
	}
	var src struct {
		ID int64 `json:"id"`
	}
	if err := json.Unmarshal(w.Body.Bytes(), &src); err != nil || src.ID == 0 {
		t.Fatalf("create source body=%s err=%v", w.Body, err)
	}
	t.Cleanup(func() { _, _ = pg.Exec(`DELETE FROM sec_sources WHERE id=$1`, src.ID) })

	// Duplicate name is a conflict, not a silent overwrite.
	if w := request(http.MethodPost, "/api/v1/security/sources", sourceBody); w.Code != http.StatusConflict {
		t.Fatalf("duplicate source status=%d body=%s", w.Code, w.Body)
	}

	ruleDoc := fmt.Sprintf(`title: API Rule %d
id: api-rule-%d
level: high
logsource:
  product: linux
detection:
  selection:
    CommandLine|contains:
      - 'api-token-%d'
  condition: selection
`, stamp, stamp, stamp)
	importBody, _ := json.Marshal(map[string]any{"source_id": src.ID, "content": ruleDoc})
	w = request(http.MethodPost, "/api/v1/security/rules/import", string(importBody))
	if w.Code != http.StatusCreated {
		t.Fatalf("import status=%d body=%s", w.Code, w.Body)
	}
	var imp struct {
		Import struct {
			ID     int64  `json:"id"`
			Status string `json:"status"`
		} `json:"import"`
	}
	if err := json.Unmarshal(w.Body.Bytes(), &imp); err != nil || imp.Import.ID == 0 {
		t.Fatalf("import body=%s err=%v", w.Body, err)
	}
	if imp.Import.Status != "pending" {
		t.Fatalf("import status=%q, want pending", imp.Import.Status)
	}
	t.Cleanup(func() { _, _ = pg.Exec(`DELETE FROM sec_rule_imports WHERE source_id=$1`, src.ID) })

	// Pending imports show up in the review queue.
	w = request(http.MethodGet, "/api/v1/security/imports?status=pending&limit=500", "")
	if w.Code != http.StatusOK {
		t.Fatalf("list imports status=%d body=%s", w.Code, w.Body)
	}
	var pending struct {
		Imports []struct {
			ID int64 `json:"id"`
		} `json:"imports"`
	}
	if err := json.Unmarshal(w.Body.Bytes(), &pending); err != nil {
		t.Fatal(err)
	}
	found := false
	for _, i := range pending.Imports {
		if i.ID == imp.Import.ID {
			found = true
		}
	}
	if !found {
		t.Fatal("pending import missing from the review queue")
	}

	w = request(http.MethodPost, fmt.Sprintf("/api/v1/security/imports/%d/promote", imp.Import.ID), `{"changelog":"api test"}`)
	if w.Code != http.StatusOK {
		t.Fatalf("promote status=%d body=%s", w.Code, w.Body)
	}
	var promoted struct {
		Rule struct {
			ID             int64  `json:"id"`
			Status         string `json:"status"`
			CurrentVersion int    `json:"current_version"`
		} `json:"rule"`
		Version int `json:"version"`
	}
	if err := json.Unmarshal(w.Body.Bytes(), &promoted); err != nil {
		t.Fatal(err)
	}
	ruleID := promoted.Rule.ID
	t.Cleanup(func() {
		_, _ = pg.Exec(`DELETE FROM sec_rule_versions WHERE rule_id=$1`, ruleID)
		_, _ = pg.Exec(`DELETE FROM sec_detection_rules WHERE id=$1`, ruleID)
	})
	if promoted.Rule.Status != "validated" || promoted.Version != 1 {
		t.Fatalf("promoted=%+v", promoted)
	}

	// validated -> active is illegal; the API must refuse it with 409.
	if w := request(http.MethodPost, fmt.Sprintf("/api/v1/security/rules/%d/transition", ruleID), `{"status":"active"}`); w.Code != http.StatusConflict {
		t.Fatalf("illegal transition status=%d body=%s", w.Code, w.Body)
	}
	if w := request(http.MethodPost, fmt.Sprintf("/api/v1/security/rules/%d/transition", ruleID), `{"status":"approved"}`); w.Code != http.StatusOK {
		t.Fatalf("approve status=%d body=%s", w.Code, w.Body)
	}
	if w := request(http.MethodPost, fmt.Sprintf("/api/v1/security/rules/%d/transition", ruleID), `{"status":"active"}`); w.Code != http.StatusOK {
		t.Fatalf("activate status=%d body=%s", w.Code, w.Body)
	}

	w = request(http.MethodGet, fmt.Sprintf("/api/v1/security/rules/%d", ruleID), "")
	if w.Code != http.StatusOK {
		t.Fatalf("get rule status=%d body=%s", w.Code, w.Body)
	}
	var detail struct {
		Rule struct {
			Status     string `json:"status"`
			ApprovedBy string `json:"approved_by"`
		} `json:"rule"`
		Versions []struct {
			Version int `json:"version"`
		} `json:"versions"`
	}
	if err := json.Unmarshal(w.Body.Bytes(), &detail); err != nil {
		t.Fatal(err)
	}
	if detail.Rule.Status != "active" || detail.Rule.ApprovedBy == "" || len(detail.Versions) != 1 {
		t.Fatalf("rule detail=%+v", detail)
	}

	if w := request(http.MethodPost, fmt.Sprintf("/api/v1/security/rules/%d/rollback", ruleID), `{"version":99}`); w.Code != http.StatusNotFound {
		t.Fatalf("rollback missing version status=%d body=%s", w.Code, w.Body)
	}

	// IOC import + listing.
	iocBody := fmt.Sprintf(`{"source_id":%d,"indicators":[{"type":"domain","value":"Evil-%d.Example","confidence":0.7}]}`, src.ID, stamp)
	if w := request(http.MethodPost, "/api/v1/security/indicators/import", iocBody); w.Code != http.StatusCreated {
		t.Fatalf("indicator import status=%d body=%s", w.Code, w.Body)
	}
	t.Cleanup(func() { _, _ = pg.Exec(`DELETE FROM sec_threat_indicators WHERE source_id=$1`, src.ID) })
	if w := request(http.MethodGet, "/api/v1/security/indicators?type=domain&limit=500", ""); w.Code != http.StatusOK {
		t.Fatalf("list indicators status=%d body=%s", w.Code, w.Body)
	}
	if w := request(http.MethodPost, "/api/v1/security/indicators/import", `{"indicators":[{"type":"domain","value":"bad domain/x"}]}`); w.Code != http.StatusBadRequest {
		t.Fatalf("invalid indicator status=%d body=%s", w.Code, w.Body)
	}

	// STIX 2.1: the bundle's indicator becomes an IOC, the malformed object is
	// quarantined with a reason instead of being dropped.
	ip := fmt.Sprintf("198.51.100.%d", stamp%200+1)
	stixBody, _ := json.Marshal(map[string]any{"source_id": src.ID, "content": fmt.Sprintf(`{
		"type":"bundle","id":"bundle--11111111-2222-3333-4444-555555555555","objects":[
		  {"type":"indicator","spec_version":"2.1","id":"indicator--aaaaaaaa-2222-3333-4444-555555555555",
		   "pattern":"[ipv4-addr:value = '%s']","valid_from":"2026-01-02T03:04:05Z"},
		  {"type":"indicator","spec_version":"2.1","id":"indicator--bbbbbbbb-2222-3333-4444-555555555555",
		   "pattern":"[url:value = 'http://evil.example/%d']"}
		]}`, ip, stamp)})
	t.Cleanup(func() { _, _ = pg.Exec(`DELETE FROM sec_stix_objects WHERE source_id=$1`, src.ID) })
	w = request(http.MethodPost, "/api/v1/security/stix/import", string(stixBody))
	if w.Code != http.StatusCreated {
		t.Fatalf("stix import status=%d body=%s", w.Code, w.Body)
	}
	var stixRes struct {
		Accepted    int    `json:"accepted"`
		Rejected    int    `json:"rejected"`
		Indicators  int    `json:"indicators"`
		FirstReject string `json:"first_reject"`
	}
	if err := json.Unmarshal(w.Body.Bytes(), &stixRes); err != nil {
		t.Fatal(err)
	}
	if stixRes.Accepted != 1 || stixRes.Rejected != 1 || stixRes.Indicators != 1 || stixRes.FirstReject == "" {
		t.Fatalf("stix result=%+v", stixRes)
	}
	w = request(http.MethodGet, "/api/v1/security/stix/objects?status=rejected", "")
	if w.Code != http.StatusOK {
		t.Fatalf("stix objects status=%d body=%s", w.Code, w.Body)
	}
	var stixList struct {
		Objects []struct {
			StixID       string `json:"stix_id"`
			RejectReason string `json:"reject_reason"`
		} `json:"objects"`
	}
	if err := json.Unmarshal(w.Body.Bytes(), &stixList); err != nil {
		t.Fatal(err)
	}
	if len(stixList.Objects) != 1 || stixList.Objects[0].RejectReason == "" {
		t.Fatalf("stix objects=%+v", stixList.Objects)
	}
	if w := request(http.MethodGet, "/api/v1/security/indicators?type=ipv4&limit=500", ""); w.Code != http.StatusOK {
		t.Fatalf("list stix indicators status=%d", w.Code)
	}
	if w := request(http.MethodPost, "/api/v1/security/stix/import", `{"content":"{\"type\":\"bundle\",\"objects\":[]}"}`); w.Code != http.StatusBadRequest {
		t.Fatalf("empty stix bundle status=%d body=%s", w.Code, w.Body)
	}
}

func TestSecurityIntelAPISyncRunRecordsRejections(t *testing.T) {
	s, _, request := trafficEvidenceServer(t)
	pg := s.m.pg
	stamp := time.Now().UnixNano()

	w := request(http.MethodPost, "/api/v1/security/sources", fmt.Sprintf(`{"name":"sync-feed-%d","source_type":"manual"}`, stamp))
	if w.Code != http.StatusCreated {
		t.Fatalf("create source status=%d body=%s", w.Code, w.Body)
	}
	var src struct {
		ID int64 `json:"id"`
	}
	_ = json.Unmarshal(w.Body.Bytes(), &src)
	t.Cleanup(func() { _, _ = pg.Exec(`DELETE FROM sec_sources WHERE id=$1`, src.ID) })

	good := fmt.Sprintf("title: Sync %d\nid: sync-%d\nlogsource:\n  product: linux\ndetection:\n  s:\n    a: b\n  condition: s\n", stamp, stamp)
	body, _ := json.Marshal(map[string]any{"documents": []string{good, "not: [valid"}})
	w = request(http.MethodPost, fmt.Sprintf("/api/v1/security/sources/%d/sync", src.ID), string(body))
	if w.Code != http.StatusOK {
		t.Fatalf("sync status=%d body=%s", w.Code, w.Body)
	}
	var run struct {
		Status   string `json:"status"`
		Imported int    `json:"imported"`
		Rejected int    `json:"rejected"`
	}
	if err := json.Unmarshal(w.Body.Bytes(), &run); err != nil {
		t.Fatal(err)
	}
	if run.Status != "partial" || run.Imported != 1 || run.Rejected != 1 {
		t.Fatalf("sync run=%+v", run)
	}
	t.Cleanup(func() { _, _ = pg.Exec(`DELETE FROM sec_rule_imports WHERE source_id=$1`, src.ID) })

	w = request(http.MethodGet, fmt.Sprintf("/api/v1/security/sources/%d/sync-runs", src.ID), "")
	if w.Code != http.StatusOK {
		t.Fatalf("sync runs status=%d body=%s", w.Code, w.Body)
	}
	var runs struct {
		Runs []struct {
			Status     string  `json:"status"`
			FinishedAt *string `json:"finished_at"`
		} `json:"runs"`
	}
	if err := json.Unmarshal(w.Body.Bytes(), &runs); err != nil {
		t.Fatal(err)
	}
	if len(runs.Runs) == 0 || runs.Runs[0].FinishedAt == nil {
		t.Fatalf("sync runs=%+v", runs)
	}
}
