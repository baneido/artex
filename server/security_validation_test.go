package server

import (
	"encoding/json"
	"fmt"
	"net/http"
	"testing"
	"time"
)

func TestValidationPlanLifecycleAndReport(t *testing.T) {
	s, _, request := trafficEvidenceServer(t)
	pg := s.m.pg
	stamp := time.Now().UnixNano()
	start := time.Now().UTC().Add(-time.Hour).Format(time.RFC3339)
	end := time.Now().UTC().Add(time.Hour).Format(time.RFC3339)

	body := fmt.Sprintf(`{
		"name":"plan-%d","owner":"red-team","asset_scope":"lab only",
		"window_start":%q,"window_end":%q,"stop_conditions":"stop on production impact",
		"cases":[
			{"name":"ssh brute force","technique":"T1110","expected_alert":true},
			{"name":"benign heartbeat","expected_alert":false}
		]}`, stamp, start, end)
	w := request(http.MethodPost, "/api/v1/security/validation/plans", body)
	if w.Code != http.StatusCreated {
		t.Fatalf("create plan status=%d body=%s", w.Code, w.Body)
	}
	var plan struct {
		ID int64 `json:"id"`
	}
	if err := json.Unmarshal(w.Body.Bytes(), &plan); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		// Plans cascade to cases, runs and results.
		_, _ = pg.Exec(`DELETE FROM sec_validation_plans WHERE id=$1`, plan.ID)
	})

	// An unapproved plan cannot start.
	if w := request(http.MethodPost, fmt.Sprintf("/api/v1/security/validation/plans/%d/run", plan.ID), ""); w.Code != http.StatusConflict {
		t.Fatalf("run before approval status=%d body=%s", w.Code, w.Body)
	}
	w = request(http.MethodPost, fmt.Sprintf("/api/v1/security/validation/plans/%d/approve", plan.ID), "")
	if w.Code != http.StatusOK {
		t.Fatalf("approve status=%d body=%s", w.Code, w.Body)
	}

	w = request(http.MethodPost, fmt.Sprintf("/api/v1/security/validation/plans/%d/run", plan.ID), "")
	if w.Code != http.StatusCreated {
		t.Fatalf("start run status=%d body=%s", w.Code, w.Body)
	}
	var run struct {
		ID int64 `json:"id"`
	}
	if err := json.Unmarshal(w.Body.Bytes(), &run); err != nil {
		t.Fatal(err)
	}

	// Import one true positive and one false positive.
	results := `{"notes":"lab run","results":[
		{"case":"ssh brute force","observed":true,"alert_ref":"SIEM-1","severity":"high","latency_ms":1200,"evidence":"rule 42 fired"},
		{"case":"benign heartbeat","observed":true,"alert_ref":"SIEM-2","severity":"low","latency_ms":900,"evidence":"noise"}
	]}`
	if w := request(http.MethodPost, fmt.Sprintf("/api/v1/security/validation/runs/%d/results", run.ID), results); w.Code != http.StatusOK {
		t.Fatalf("import results status=%d body=%s", w.Code, w.Body)
	}

	w = request(http.MethodGet, fmt.Sprintf("/api/v1/security/validation/runs/%d/report", run.ID), "")
	if w.Code != http.StatusOK {
		t.Fatalf("report status=%d body=%s", w.Code, w.Body)
	}
	var report struct {
		Report struct {
			TotalCases        int     `json:"total_cases"`
			DetectionRate     float64 `json:"detection_rate"`
			FalsePositiveRate float64 `json:"false_positive_rate"`
			EvidenceRate      float64 `json:"evidence_rate"`
			AvgLatencyMs      float64 `json:"avg_latency_ms"`
		} `json:"report"`
	}
	if err := json.Unmarshal(w.Body.Bytes(), &report); err != nil {
		t.Fatal(err)
	}
	if report.Report.TotalCases != 2 {
		t.Fatalf("total=%d", report.Report.TotalCases)
	}
	if report.Report.DetectionRate != 1 || report.Report.FalsePositiveRate != 1 {
		t.Fatalf("rates=%+v", report.Report)
	}
	if report.Report.EvidenceRate != 1 {
		t.Fatalf("evidence rate=%v", report.Report.EvidenceRate)
	}
	if report.Report.AvgLatencyMs != 1050 {
		t.Fatalf("avg latency=%v", report.Report.AvgLatencyMs)
	}

	if w := request(http.MethodGet, fmt.Sprintf("/api/v1/security/validation/plans/%d/runs", plan.ID), ""); w.Code != http.StatusOK {
		t.Fatalf("list runs status=%d", w.Code)
	}
}

func TestValidationPlanApprovalRequiresCompleteDefinition(t *testing.T) {
	s, _, request := trafficEvidenceServer(t)
	pg := s.m.pg
	stamp := time.Now().UnixNano()
	body := fmt.Sprintf(`{"name":"incomplete-%d","cases":[{"name":"c1"}]}`, stamp)
	w := request(http.MethodPost, "/api/v1/security/validation/plans", body)
	if w.Code != http.StatusCreated {
		t.Fatalf("create status=%d body=%s", w.Code, w.Body)
	}
	var plan struct {
		ID int64 `json:"id"`
	}
	_ = json.Unmarshal(w.Body.Bytes(), &plan)
	t.Cleanup(func() { _, _ = pg.Exec(`DELETE FROM sec_validation_plans WHERE id=$1`, plan.ID) })

	w = request(http.MethodPost, fmt.Sprintf("/api/v1/security/validation/plans/%d/approve", plan.ID), "")
	if w.Code != http.StatusConflict {
		t.Fatalf("incomplete plan approved: status=%d body=%s", w.Code, w.Body)
	}
}
