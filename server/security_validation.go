package server

import (
	"net/http"
	"strings"
	"time"

	"github.com/Autumn-27/artex/db"
	"github.com/Autumn-27/artex/security/validation"
)

// GET /api/v1/security/validation/plans
func (s *Server) secListValidationPlans(w http.ResponseWriter, r *http.Request) {
	pg := s.pg(w)
	if pg == nil {
		return
	}
	plans, err := pg.ListValidationPlans()
	if err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	writeJSON(w, 200, map[string]any{"plans": plans})
}

// POST /api/v1/security/validation/plans
func (s *Server) secCreateValidationPlan(w http.ResponseWriter, r *http.Request) {
	pg := s.pg(w)
	if pg == nil {
		return
	}
	var req struct {
		Name           string     `json:"name"`
		Owner          string     `json:"owner"`
		AssetScope     string     `json:"asset_scope"`
		WindowStart    *time.Time `json:"window_start"`
		WindowEnd      *time.Time `json:"window_end"`
		StopConditions string     `json:"stop_conditions"`
		Cases          []struct {
			Name          string `json:"name"`
			Technique     string `json:"technique"`
			ExpectedAlert *bool  `json:"expected_alert"`
		} `json:"cases"`
	}
	if err := decode(r, &req); err != nil {
		writeErr(w, 400, "bad json: "+err.Error())
		return
	}
	plan, err := pg.CreateValidationPlan(db.ValidationPlan{
		Name: req.Name, Owner: req.Owner, AssetScope: req.AssetScope,
		WindowStart: req.WindowStart, WindowEnd: req.WindowEnd,
		StopConditions: req.StopConditions, CreatedBy: securityActor(r),
	})
	if err != nil {
		writeErr(w, 400, err.Error())
		return
	}
	for _, c := range req.Cases {
		expected := true
		if c.ExpectedAlert != nil {
			expected = *c.ExpectedAlert
		}
		if _, err := pg.AddValidationCase(plan.ID, c.Name, c.Technique, expected); err != nil {
			writeErr(w, 400, "case "+c.Name+": "+err.Error())
			return
		}
	}
	writeJSON(w, 201, plan)
}

// POST /api/v1/security/validation/plans/{id}/cases
func (s *Server) secAddValidationCase(w http.ResponseWriter, r *http.Request) {
	pg := s.pg(w)
	if pg == nil {
		return
	}
	id, ok := pathInt(r, "id")
	if !ok || id <= 0 {
		writeErr(w, 400, "bad plan id")
		return
	}
	var req struct {
		Name          string `json:"name"`
		Technique     string `json:"technique"`
		ExpectedAlert *bool  `json:"expected_alert"`
	}
	if err := decode(r, &req); err != nil {
		writeErr(w, 400, "bad json: "+err.Error())
		return
	}
	expected := true
	if req.ExpectedAlert != nil {
		expected = *req.ExpectedAlert
	}
	c, err := pg.AddValidationCase(id, req.Name, req.Technique, expected)
	if err != nil {
		writeErr(w, 400, err.Error())
		return
	}
	writeJSON(w, 201, c)
}

// GET /api/v1/security/validation/plans/{id}/cases
func (s *Server) secListValidationCases(w http.ResponseWriter, r *http.Request) {
	pg := s.pg(w)
	if pg == nil {
		return
	}
	id, ok := pathInt(r, "id")
	if !ok || id <= 0 {
		writeErr(w, 400, "bad plan id")
		return
	}
	cases, err := pg.ListValidationCases(id)
	if err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	writeJSON(w, 200, map[string]any{"cases": cases})
}

// POST /api/v1/security/validation/plans/{id}/approve
func (s *Server) secApproveValidationPlan(w http.ResponseWriter, r *http.Request) {
	pg := s.pg(w)
	if pg == nil {
		return
	}
	id, ok := pathInt(r, "id")
	if !ok || id <= 0 {
		writeErr(w, 400, "bad plan id")
		return
	}
	plan, err := pg.ApproveValidationPlan(id, securityActor(r))
	if err != nil {
		writeErr(w, 409, err.Error())
		return
	}
	writeJSON(w, 200, plan)
}

// POST /api/v1/security/validation/plans/{id}/run
func (s *Server) secStartValidationRun(w http.ResponseWriter, r *http.Request) {
	pg := s.pg(w)
	if pg == nil {
		return
	}
	id, ok := pathInt(r, "id")
	if !ok || id <= 0 {
		writeErr(w, 400, "bad plan id")
		return
	}
	run, err := pg.StartValidationRun(id)
	if err != nil {
		writeErr(w, 409, err.Error())
		return
	}
	writeJSON(w, 201, run)
}

// POST /api/v1/security/validation/runs/{id}/results
func (s *Server) secImportValidationResults(w http.ResponseWriter, r *http.Request) {
	pg := s.pg(w)
	if pg == nil {
		return
	}
	id, ok := pathInt(r, "id")
	if !ok || id <= 0 {
		writeErr(w, 400, "bad run id")
		return
	}
	var req struct {
		Notes   string `json:"notes"`
		Results []struct {
			Case      string `json:"case"`
			Observed  bool   `json:"observed"`
			AlertRef  string `json:"alert_ref"`
			Severity  string `json:"severity"`
			LatencyMs int    `json:"latency_ms"`
			Evidence  string `json:"evidence"`
		} `json:"results"`
	}
	if err := decode(r, &req); err != nil {
		writeErr(w, 400, "bad json: "+err.Error())
		return
	}
	if len(req.Results) == 0 {
		writeErr(w, 400, "no results supplied")
		return
	}
	imported := make([]db.ImportedResult, 0, len(req.Results))
	for _, res := range req.Results {
		imported = append(imported, db.ImportedResult{
			CaseName: strings.TrimSpace(res.Case), Observed: res.Observed,
			AlertRef: res.AlertRef, Severity: res.Severity,
			LatencyMs: res.LatencyMs, Evidence: res.Evidence,
		})
	}
	run, err := pg.ImportValidationResults(id, imported, req.Notes)
	if err != nil {
		writeErr(w, 400, err.Error())
		return
	}
	writeJSON(w, 200, run)
}

// POST /api/v1/security/validation/runs/{id}/import
// Imports a connector export (csv / jsonl / syslog). Lines that cannot be read
// are reported back instead of being dropped, and the run is only closed when
// at least one record was accepted.
func (s *Server) secImportValidationExport(w http.ResponseWriter, r *http.Request) {
	pg := s.pg(w)
	if pg == nil {
		return
	}
	id, ok := pathInt(r, "id")
	if !ok || id <= 0 {
		writeErr(w, 400, "bad run id")
		return
	}
	var req struct {
		Format  string `json:"format"`
		Content string `json:"content"`
		Notes   string `json:"notes"`
	}
	if err := decode(r, &req); err != nil {
		writeErr(w, 400, "bad json: "+err.Error())
		return
	}
	records, rejected, err := validation.ParseRecords(strings.ToLower(strings.TrimSpace(req.Format)), []byte(req.Content))
	if err != nil {
		writeErr(w, 400, err.Error())
		return
	}
	if len(records) == 0 {
		writeJSON(w, 400, map[string]any{"error": "no readable records", "rejected": rejected})
		return
	}
	imported := make([]db.ImportedResult, 0, len(records))
	for _, rec := range records {
		imported = append(imported, db.ImportedResult{
			CaseName: rec.Case, Observed: rec.Observed, AlertRef: rec.AlertRef,
			Severity: rec.Severity, LatencyMs: rec.LatencyMs, Evidence: rec.Evidence,
		})
	}
	run, err := pg.ImportValidationResults(id, imported, req.Notes)
	if err != nil {
		writeErr(w, 400, err.Error())
		return
	}
	writeJSON(w, 200, map[string]any{"run": run, "accepted": len(records), "rejected": rejected})
}

// POST /api/v1/security/validation/runs/{id}/cancel
func (s *Server) secCancelValidationRun(w http.ResponseWriter, r *http.Request) {
	pg := s.pg(w)
	if pg == nil {
		return
	}
	id, ok := pathInt(r, "id")
	if !ok || id <= 0 {
		writeErr(w, 400, "bad run id")
		return
	}
	var req struct {
		Reason string `json:"reason"`
	}
	if err := decode(r, &req); err != nil {
		writeErr(w, 400, "bad json: "+err.Error())
		return
	}
	if strings.TrimSpace(req.Reason) == "" {
		writeErr(w, 400, "a cancellation reason is required")
		return
	}
	run, err := pg.CancelValidationRun(id, req.Reason)
	if err != nil {
		writeErr(w, 409, err.Error())
		return
	}
	writeJSON(w, 200, run)
}

// GET /api/v1/security/validation/runs/{id}/report
func (s *Server) secValidationReport(w http.ResponseWriter, r *http.Request) {
	pg := s.pg(w)
	if pg == nil {
		return
	}
	id, ok := pathInt(r, "id")
	if !ok || id <= 0 {
		writeErr(w, 400, "bad run id")
		return
	}
	report, err := pg.ValidationReportForRun(id)
	if err != nil {
		writeErr(w, 404, err.Error())
		return
	}
	writeJSON(w, 200, report)
}

// GET /api/v1/security/validation/plans/{id}/runs
func (s *Server) secListValidationRuns(w http.ResponseWriter, r *http.Request) {
	pg := s.pg(w)
	if pg == nil {
		return
	}
	id, ok := pathInt(r, "id")
	if !ok || id <= 0 {
		writeErr(w, 400, "bad plan id")
		return
	}
	runs, err := pg.ListValidationRuns(id, atoiDefault(r.URL.Query().Get("limit"), 50))
	if err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	writeJSON(w, 200, map[string]any{"runs": runs})
}
