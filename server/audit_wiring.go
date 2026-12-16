package server

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"os"
	"runtime"

	"github.com/Autumn-27/artex/security/audit"
)

// auditFor returns the audit recorder attached to this server (may be nil in
// tests that build a Server by hand).
func (s *Server) auditFor() *audit.Recorder {
	if s == nil || s.m == nil {
		return nil
	}
	return s.m.audit
}

// emitTaskEvent records a task lifecycle transition. Severity is derived from
// the event type: being stopped is worth noticing, a normal start is not.
func (s *Server) emitTaskEvent(ctx context.Context, taskID, agentName string, typ audit.EventType, attrs map[string]any) {
	r := s.auditFor()
	if r == nil {
		return
	}
	sev := audit.SeverityInfo
	switch typ {
	case audit.TypeTaskStopped:
		sev = audit.SeverityMedium
	case audit.TypeTaskPaused:
		sev = audit.SeverityLow
	}
	traceID := audit.TraceFrom(ctx)
	if traceID == "" {
		traceID = audit.NewTraceID()
	}
	r.Emit(ctx, &audit.Event{
		TraceID: traceID, TaskID: taskID, Agent: agentName,
		Type: typ, Severity: sev, Attributes: attrs,
	})
}

// hostMetadata captures a minimal, non-sensitive host snapshot. It is recorded
// once per task start so a timeline can be attributed to a node without storing
// the machine's identity in clear text.
func hostMetadata() map[string]any {
	host, _ := os.Hostname()
	sum := sha256.Sum256([]byte(host))
	return map[string]any{
		"hostname_hash": hex.EncodeToString(sum[:8]),
		"os":            runtime.GOOS,
		"arch":          runtime.GOARCH,
		"go_version":    runtime.Version(),
		"pid":           os.Getpid(),
	}
}

// emitTaskStarted records the task's first transition and the host snapshot.
func (e *Engine) emitTaskStarted(ctx context.Context, t *Task) {
	if e == nil || e.m == nil || e.m.audit == nil {
		return
	}
	attrs := hostMetadata()
	attrs["exploration_id"] = t.ExpID
	e.m.audit.Emit(ctx, &audit.Event{
		TraceID: audit.TraceFrom(ctx), TaskID: t.ID,
		Type: audit.TypeTaskStarted, Severity: audit.SeverityInfo, Attributes: attrs,
	})
}

// emitTaskLifecycle records pause/resume/stop. cause is attached when present.
func (e *Engine) emitTaskLifecycle(ctx context.Context, taskID string, typ audit.EventType, cause error) {
	if e == nil || e.m == nil || e.m.audit == nil || taskID == "" {
		return
	}
	attrs := map[string]any{}
	if cause != nil {
		attrs["cause"] = cause.Error()
	}
	e.m.audit.Emit(ctx, &audit.Event{
		TaskID: taskID, Type: typ,
		Severity:   audit.SeverityLow,
		Attributes: attrs,
	})
}
