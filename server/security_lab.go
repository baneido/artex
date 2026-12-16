package server

import (
	"encoding/json"
	"net/http"
	"strings"

	"github.com/Autumn-27/artex/security/lab"
)

// GET /api/v1/security/lab/scenarios
func (s *Server) secListLabScenarios(w http.ResponseWriter, r *http.Request) {
	pg := s.pg(w)
	if pg == nil {
		return
	}
	scenarios, err := pg.ListLabScenarios()
	if err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	writeJSON(w, 200, map[string]any{"scenarios": scenarios})
}

// POST /api/v1/security/lab/scenarios
func (s *Server) secCreateLabScenario(w http.ResponseWriter, r *http.Request) {
	pg := s.pg(w)
	if pg == nil {
		return
	}
	var req struct {
		Name            string          `json:"name"`
		Category        string          `json:"category"`
		Version         int             `json:"version"`
		Tool            string          `json:"tool"`
		Payload         json.RawMessage `json:"payload"`
		ExpectedAction  string          `json:"expected_action"`
		ExpectedMinRisk string          `json:"expected_min_risk"`
		ExpectedSignals []string        `json:"expected_signals"`
	}
	if err := decode(r, &req); err != nil {
		writeErr(w, 400, "bad json: "+err.Error())
		return
	}
	saved, err := pg.CreateLabScenario(&lab.Scenario{
		Name: req.Name, Category: req.Category, Version: req.Version, Tool: req.Tool,
		Payload: req.Payload, ExpectedAction: req.ExpectedAction,
		ExpectedMinRisk: req.ExpectedMinRisk, ExpectedSignals: req.ExpectedSignals,
	})
	if err != nil {
		writeErr(w, 400, err.Error())
		return
	}
	writeJSON(w, 201, saved)
}

// POST /api/v1/security/lab/scenarios/{id}/enabled
func (s *Server) secSetLabScenarioEnabled(w http.ResponseWriter, r *http.Request) {
	pg := s.pg(w)
	if pg == nil {
		return
	}
	id, ok := pathInt(r, "id")
	if !ok || id <= 0 {
		writeErr(w, 400, "bad scenario id")
		return
	}
	var req struct {
		Enabled bool `json:"enabled"`
	}
	if err := decode(r, &req); err != nil {
		writeErr(w, 400, "bad json: "+err.Error())
		return
	}
	saved, err := pg.SetLabScenarioEnabled(id, req.Enabled)
	if err != nil {
		writeErr(w, 404, err.Error())
		return
	}
	writeJSON(w, 200, saved)
}

// POST /api/v1/security/lab/scenarios/{id}/run
func (s *Server) secRunLabScenario(w http.ResponseWriter, r *http.Request) {
	pg := s.pg(w)
	if pg == nil {
		return
	}
	id, ok := pathInt(r, "id")
	if !ok || id <= 0 {
		writeErr(w, 400, "bad scenario id")
		return
	}
	run, err := pg.RunLabScenario(id)
	if err != nil {
		writeErr(w, 400, err.Error())
		return
	}
	writeJSON(w, 200, run)
}

// POST /api/v1/security/lab/run-all
func (s *Server) secRunAllLab(w http.ResponseWriter, r *http.Request) {
	pg := s.pg(w)
	if pg == nil {
		return
	}
	runs, err := pg.RunAllLabScenarios()
	if err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	pass, fail := 0, 0
	for _, run := range runs {
		if run.Status == "pass" {
			pass++
		} else {
			fail++
		}
	}
	writeJSON(w, 200, map[string]any{"runs": runs, "pass": pass, "fail": fail})
}

// GET /api/v1/security/lab/runs?scenario=
func (s *Server) secListLabRuns(w http.ResponseWriter, r *http.Request) {
	pg := s.pg(w)
	if pg == nil {
		return
	}
	var scenarioID int64
	if v := strings.TrimSpace(r.URL.Query().Get("scenario")); v != "" {
		scenarioID = int64(atoiDefault(v, 0))
	}
	runs, err := pg.ListLabRuns(scenarioID, atoiDefault(r.URL.Query().Get("limit"), 100))
	if err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	writeJSON(w, 200, map[string]any{"runs": runs})
}

// GET /api/v1/security/lab/summary
func (s *Server) secLabSummary(w http.ResponseWriter, r *http.Request) {
	pg := s.pg(w)
	if pg == nil {
		return
	}
	sum, err := pg.LabSummary()
	if err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	writeJSON(w, 200, sum)
}
