package server

import (
	"errors"
	"log"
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
	// The kill switch has its own endpoint because it also pauses tasks and
	// revokes sessions; echoing the policy back must not flip it implicitly.
	req.EmergencyStop = pg.GetRuntimePolicy().EmergencyStop
	if err := pg.SetRuntimePolicy(req); err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	// Push the egress policy to the recording proxy immediately; a control that
	// only takes effect after restart is not a control.
	s.applyEgressPolicy()
	writeJSON(w, 200, pg.GetRuntimePolicy())
}

// POST /api/v1/security/emergency-stop
// One call that freezes every tool call, pauses every running task and revokes
// every existing session. Separate from the policy PUT so the kill switch can be
// hit without first reading and echoing the whole policy document.
func (s *Server) secEmergencyStop(w http.ResponseWriter, r *http.Request) {
	pg := s.pg(w)
	if pg == nil {
		return
	}
	var req struct {
		Stop   bool   `json:"stop"`
		Reason string `json:"reason"`
	}
	if err := decode(r, &req); err != nil {
		writeErr(w, 400, "bad json: "+err.Error())
		return
	}
	pol := pg.GetRuntimePolicy()
	pol.EmergencyStop = req.Stop
	if err := pg.SetRuntimePolicy(pol); err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	actor := securityActor(r)
	var paused int
	var epoch int64
	if req.Stop {
		paused = s.pauseAllTasks("emergency stop by " + actor + ": " + strings.TrimSpace(req.Reason))
		if n, err := pg.BumpSessionEpoch(); err != nil {
			writeErr(w, 500, err.Error())
			return
		} else {
			epoch = n
		}
	} else {
		epoch = pg.SessionEpoch()
	}
	log.Printf("[security] emergency stop=%v by %q (tasks paused=%d, session epoch=%d)", req.Stop, actor, paused, epoch)
	writeJSON(w, 200, map[string]any{
		"emergency_stop": req.Stop,
		"paused_tasks":   paused,
		"session_epoch":  epoch,
	})
}

// pauseAllTasks pauses every non-terminal task. Returns how many were paused.
func (s *Server) pauseAllTasks(reason string) int {
	if s == nil || s.engine == nil || s.m == nil {
		return 0
	}
	s.m.mu.RLock()
	ids := make([]string, 0, len(s.m.tasks))
	for id, task := range s.m.tasks {
		if task != nil && !isTerminalStatus(task.Status) {
			ids = append(ids, id)
		}
	}
	s.m.mu.RUnlock()
	for _, id := range ids {
		s.engine.Pause(id, errors.New(reason))
	}
	return len(ids)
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
