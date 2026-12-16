package server

import (
	"encoding/json"
	"fmt"
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/Autumn-27/artex/security/audit"
)

func TestSecurityAuditEventsAPIFlow(t *testing.T) {
	s, _, request := trafficEvidenceServer(t)
	if s.m.audit == nil {
		t.Fatal("audit recorder not wired into the manager")
	}

	// Events are append-only: no cleanup, and unique ids keep runs isolated.
	taskID := fmt.Sprintf("api-audit-%d", time.Now().UnixNano())
	trace := audit.NewTraceID()
	ctx := audit.WithTrace(t.Context(), trace)

	// Two events through the real recorder; Flush before reading.
	s.m.audit.Emit(ctx, &audit.Event{
		TaskID: taskID, Agent: "worker", Type: audit.TypeToolAllowed,
		Severity: audit.SeverityInfo, Attributes: map[string]any{"tool": "Bash"},
	})
	if err := s.m.audit.EmitSync(ctx, &audit.Event{
		TaskID: taskID, Agent: "worker", Type: audit.TypeToolBlocked,
		Severity:   audit.SeverityHigh,
		Attributes: map[string]any{"tool": "Bash", "reason": "blocked by policy", "authorization": "Bearer secret"},
	}); err != nil {
		t.Fatal(err)
	}
	if err := s.m.audit.Flush(ctx); err != nil {
		t.Fatal(err)
	}

	w := request(http.MethodGet, "/api/v1/security/events?task="+taskID, "")
	if w.Code != http.StatusOK {
		t.Fatalf("list status=%d body=%s", w.Code, w.Body)
	}
	var list struct {
		Events []struct {
			EventType  string          `json:"event_type"`
			TraceID    string          `json:"trace_id"`
			Attributes json.RawMessage `json:"attributes"`
		} `json:"events"`
	}
	if err := json.Unmarshal(w.Body.Bytes(), &list); err != nil {
		t.Fatal(err)
	}
	if len(list.Events) != 2 {
		t.Fatalf("events=%d want 2", len(list.Events))
	}
	for _, e := range list.Events {
		if e.TraceID != trace {
			t.Fatalf("trace id=%q want %q", e.TraceID, trace)
		}
	}
	// The sensitive attribute must be redacted before storage.
	blob := string(list.Events[1].Attributes) + string(list.Events[0].Attributes)
	if strings.Contains(blob, "secret") {
		t.Fatalf("secret leaked into stored attributes: %s", blob)
	}

	w = request(http.MethodGet, "/api/v1/security/tasks/"+taskID+"/timeline", "")
	if w.Code != http.StatusOK {
		t.Fatalf("timeline status=%d body=%s", w.Code, w.Body)
	}
	var tl struct {
		Events []struct {
			ID int64 `json:"id"`
		} `json:"events"`
	}
	if err := json.Unmarshal(w.Body.Bytes(), &tl); err != nil {
		t.Fatal(err)
	}
	if len(tl.Events) != 2 || tl.Events[0].ID >= tl.Events[1].ID {
		t.Fatalf("timeline order=%+v", tl.Events)
	}

	w = request(http.MethodGet, "/api/v1/security/events/verify", "")
	if w.Code != http.StatusOK {
		t.Fatalf("verify status=%d body=%s", w.Code, w.Body)
	}
	var ver struct {
		Valid    bool   `json:"valid"`
		Checked  int    `json:"checked"`
		BrokenAt int64  `json:"broken_at"`
		Reason   string `json:"reason"`
	}
	if err := json.Unmarshal(w.Body.Bytes(), &ver); err != nil {
		t.Fatal(err)
	}
	if !ver.Valid {
		t.Fatalf("chain verification failed: %+v body=%s", ver, w.Body)
	}

	w = request(http.MethodGet, "/api/v1/security/events/export?task="+taskID+"&format=jsonl", "")
	if w.Code != http.StatusOK || !strings.Contains(w.Header().Get("Content-Type"), "ndjson") {
		t.Fatalf("jsonl export status=%d type=%s", w.Code, w.Header().Get("Content-Type"))
	}
	if got := strings.Count(strings.TrimSpace(w.Body.String()), "\n") + 1; got != 2 {
		t.Fatalf("jsonl lines=%d body=%s", got, w.Body)
	}
	w = request(http.MethodGet, "/api/v1/security/events/export?task="+taskID+"&format=csv", "")
	if w.Code != http.StatusOK || !strings.Contains(w.Body.String(), "event_type") {
		t.Fatalf("csv export status=%d body=%s", w.Code, w.Body)
	}
	if w := request(http.MethodGet, "/api/v1/security/events/export?format=xml", ""); w.Code != http.StatusBadRequest {
		t.Fatalf("bad format status=%d", w.Code)
	}

	w = request(http.MethodGet, "/api/v1/security/events/health", "")
	if w.Code != http.StatusOK {
		t.Fatalf("health status=%d", w.Code)
	}
	var health struct {
		Enabled bool        `json:"enabled"`
		Stats   audit.Stats `json:"stats"`
	}
	if err := json.Unmarshal(w.Body.Bytes(), &health); err != nil {
		t.Fatal(err)
	}
	if !health.Enabled || health.Stats.Written == 0 {
		t.Fatalf("health=%+v", health)
	}
}
