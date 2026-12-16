package server

import (
	"encoding/json"
	"fmt"
	"net/http"
	"strings"
	"time"

	"github.com/Autumn-27/artex/db"
	"github.com/Autumn-27/artex/security/audit"
)

// GET /api/v1/security/events?task=&trace=&type=&min_severity=&before=&limit=
func (s *Server) secListEvents(w http.ResponseWriter, r *http.Request) {
	pg := s.pg(w)
	if pg == nil {
		return
	}
	q := r.URL.Query()
	minSev := strings.TrimSpace(q.Get("min_severity"))
	switch minSev {
	case "", "info", "low", "medium", "high", "critical":
	default:
		writeErr(w, 400, "unknown min_severity: "+minSev)
		return
	}
	events, err := pg.ListSecurityEvents(db.SecurityEventFilter{
		TaskID:      strings.TrimSpace(q.Get("task")),
		TraceID:     strings.TrimSpace(q.Get("trace")),
		EventType:   strings.TrimSpace(q.Get("type")),
		MinSeverity: minSev,
		BeforeID:    int64(atoiDefault(q.Get("before"), 0)),
		Limit:       atoiDefault(q.Get("limit"), 200),
	})
	if err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	writeJSON(w, 200, map[string]any{"events": events})
}

// GET /api/v1/security/tasks/{id}/timeline
func (s *Server) secTaskTimeline(w http.ResponseWriter, r *http.Request) {
	pg := s.pg(w)
	if pg == nil {
		return
	}
	taskID := strings.TrimSpace(r.PathValue("id"))
	if taskID == "" {
		writeErr(w, 400, "bad task id")
		return
	}
	events, err := pg.TaskTimeline(taskID, atoiDefault(r.URL.Query().Get("limit"), 500))
	if err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	writeJSON(w, 200, map[string]any{"task_id": taskID, "events": events})
}

// GET /api/v1/security/events/verify
func (s *Server) secVerifyChain(w http.ResponseWriter, r *http.Request) {
	pg := s.pg(w)
	if pg == nil {
		return
	}
	res, err := pg.VerifySecurityChain(atoiDefault(r.URL.Query().Get("limit"), 100000))
	if err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	writeJSON(w, 200, res)
}

// GET /api/v1/security/events/export?format=jsonl|csv
// Exports the same filter as the list endpoint, bounded so one call cannot drain
// the whole table.
func (s *Server) secExportEvents(w http.ResponseWriter, r *http.Request) {
	pg := s.pg(w)
	if pg == nil {
		return
	}
	q := r.URL.Query()
	format := strings.ToLower(strings.TrimSpace(q.Get("format")))
	if format == "" {
		format = "jsonl"
	}
	if format != "jsonl" && format != "csv" {
		writeErr(w, 400, "format must be jsonl or csv")
		return
	}
	events, err := pg.ListSecurityEvents(db.SecurityEventFilter{
		TaskID:    strings.TrimSpace(q.Get("task")),
		TraceID:   strings.TrimSpace(q.Get("trace")),
		EventType: strings.TrimSpace(q.Get("type")),
		Limit:     5000,
	})
	if err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	// Exporting evidence is itself an auditable act. Record it synchronously so
	// the accountability trail cannot be lost to a full event queue.
	if rec := s.auditFor(); rec != nil {
		_ = rec.EmitSync(r.Context(), &audit.Event{
			TaskID:   strings.TrimSpace(q.Get("task")),
			Agent:    "console",
			Type:     audit.TypePolicyVerdict,
			Severity: audit.SeverityLow,
			Attributes: map[string]any{
				"action": "audit.export",
				"actor":  securityActor(r),
				"format": format,
				"task":   strings.TrimSpace(q.Get("task")),
				"trace":  strings.TrimSpace(q.Get("trace")),
				"type":   strings.TrimSpace(q.Get("type")),
				"count":  len(events),
			},
		})
	}
	name := "artex-audit-" + timeStamp() + "." + format
	w.Header().Set("Content-Disposition", fmt.Sprintf(`attachment; filename="%s"`, name))
	if format == "jsonl" {
		w.Header().Set("Content-Type", "application/x-ndjson")
		enc := json.NewEncoder(w)
		for i := len(events) - 1; i >= 0; i-- { // oldest first for a readable export
			_ = enc.Encode(events[i])
		}
		return
	}
	w.Header().Set("Content-Type", "text/csv")
	fmt.Fprintln(w, "id,trace_id,span_id,parent_span_id,task_id,agent,event_type,severity,occurred_at,attributes")
	for i := len(events) - 1; i >= 0; i-- {
		e := events[i]
		attrs := strings.ReplaceAll(string(e.Attributes), `"`, `""`)
		fmt.Fprintf(w, "%d,%s,%s,%s,%s,%s,%s,%s,%s,\"%s\"\n",
			e.ID, csvSafe(e.TraceID), csvSafe(e.SpanID), csvSafe(e.ParentSpanID),
			csvSafe(e.TaskID), csvSafe(e.Agent), csvSafe(e.EventType), csvSafe(e.Severity),
			e.OccurredAt.UTC().Format("2006-01-02T15:04:05Z"), attrs)
	}
}

func csvSafe(s string) string {
	if strings.ContainsAny(s, ",\"\n") {
		return `"` + strings.ReplaceAll(s, `"`, `""`) + `"`
	}
	return s
}

func timeStamp() string {
	return time.Now().UTC().Format("20060102T150405Z")
}

// GET /api/v1/security/events/health
func (s *Server) secAuditHealth(w http.ResponseWriter, r *http.Request) {
	r2 := s.auditFor()
	if r2 == nil {
		writeJSON(w, 200, map[string]any{"enabled": false})
		return
	}
	writeJSON(w, 200, map[string]any{"enabled": true, "stats": r2.Stats()})
}
