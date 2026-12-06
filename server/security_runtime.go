package server

import (
	"net/http"
	"strings"

	"github.com/Autumn-27/artex/db"
)

// GET /api/v1/security/policy
func (s *Server) secGetRuntimePolicy(w http.ResponseWriter, r *http.Request) {
	pg := s.pg(w)
	if pg == nil {
		return
	}
	writeJSON(w, 200, pg.GetRuntimePolicy())
}

// PUT /api/v1/security/policy
func (s *Server) secSetRuntimePolicy(w http.ResponseWriter, r *http.Request) {
	pg := s.pg(w)
	if pg == nil {
		return
	}
	var req db.RuntimePolicy
	if err := decode(r, &req); err != nil {
		writeErr(w, 400, "bad json: "+err.Error())
		return
	}
	if err := pg.SetRuntimePolicy(req); err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	// Push the egress policy to the recording proxy immediately; a control that
	// only takes effect after restart is not a control.
	s.applyEgressPolicy()
	writeJSON(w, 200, pg.GetRuntimePolicy())
}

// applyEgressPolicy copies the stored policy into the live proxy.
func (s *Server) applyEgressPolicy() {
	if s == nil || s.m == nil || s.m.traffic == nil || s.m.pg == nil {
		return
	}
	pol := s.m.pg.GetRuntimePolicy()
	s.m.traffic.SetEgressPolicy(pol.EgressMode, pol.EgressAllow)
}

// GET /api/v1/security/decisions?task=&min_risk=&limit=
func (s *Server) secListDecisions(w http.ResponseWriter, r *http.Request) {
	pg := s.pg(w)
	if pg == nil {
		return
	}
	minRisk := strings.TrimSpace(r.URL.Query().Get("min_risk"))
	switch minRisk {
	case "", "info", "low", "medium", "high", "critical":
	default:
		writeErr(w, 400, "unknown min_risk: "+minRisk)
		return
	}
	decisions, err := pg.ListPolicyDecisions(db.PolicyDecisionFilter{
		TaskID:  strings.TrimSpace(r.URL.Query().Get("task")),
		MinRisk: minRisk,
		Limit:   atoiDefault(r.URL.Query().Get("limit"), 100),
	})
	if err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	writeJSON(w, 200, map[string]any{"decisions": decisions})
}

// GET /api/v1/security/decisions/summary
func (s *Server) secDecisionSummary(w http.ResponseWriter, r *http.Request) {
	pg := s.pg(w)
	if pg == nil {
		return
	}
	summary, err := pg.PolicyDecisionSummary()
	if err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	writeJSON(w, 200, summary)
}
