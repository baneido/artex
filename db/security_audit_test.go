package db

import (
	"context"
	"testing"
	"time"

	"github.com/Autumn-27/artex/security/audit"
)

func TestSecurityEventChainAndVerification(t *testing.T) {
	d := openSecurityTestDB(t)
	defer d.Close()

	// Events are append-only by design: deleting a row breaks the hash chain that
	// verification relies on, so this test intentionally leaves its rows behind.
	taskID := "audit-test-" + time.Now().Format("150405.000000")
	ctx := context.Background()
	trace := audit.NewTraceID()

	var ids []int64
	for i := 0; i < 5; i++ {
		ev := &audit.Event{
			TraceID: trace, TaskID: taskID, Agent: "worker",
			Type: audit.TypeToolRequested, Severity: audit.SeverityInfo,
			Attributes: map[string]any{"i": i},
		}
		audit.Normalize(ev)
		id, err := d.AppendSecurityEvent(ctx, ev)
		if err != nil {
			t.Fatal(err)
		}
		ids = append(ids, id)
	}

	events, err := d.TaskTimeline(taskID, 100)
	if err != nil {
		t.Fatal(err)
	}
	if len(events) != 5 {
		t.Fatalf("timeline=%d want 5", len(events))
	}
	if events[0].ID >= events[4].ID {
		t.Fatal("timeline is not oldest-first")
	}

	res, err := d.VerifySecurityChain(100000)
	if err != nil {
		t.Fatal(err)
	}
	if !res.Valid {
		t.Fatalf("chain should be valid: %+v", res)
	}
	if res.Checked < 5 {
		t.Fatalf("checked=%d", res.Checked)
	}

	// Tamper with one stored event: verification must flag it, not pass silently.
	if _, err := d.Exec(`UPDATE sec_security_events SET severity='critical' WHERE id=$1`, ids[2]); err != nil {
		t.Fatal(err)
	}
	// Restore even if an assertion below fails, so one bad run cannot leave the
	// shared dev database's chain permanently broken for other packages.
	defer func() {
		_, _ = d.Exec(`UPDATE sec_security_events SET severity='info' WHERE id=$1`, ids[2])
	}()
	res, err = d.VerifySecurityChain(100000)
	if err != nil {
		t.Fatal(err)
	}
	if res.Valid {
		t.Fatal("tampered chain verified as valid")
	}
	if res.BrokenAt != ids[2] {
		t.Fatalf("broken_at=%d want %d (reason=%s)", res.BrokenAt, ids[2], res.Reason)
	}
	// Restore the original value: the hash covers only the row's content, so
	// restoring it re-aligns the chain for every later verification in this DB.
	if _, err := d.Exec(`UPDATE sec_security_events SET severity='info' WHERE id=$1`, ids[2]); err != nil {
		t.Fatal(err)
	}
	if res, err := d.VerifySecurityChain(100000); err != nil || !res.Valid {
		t.Fatalf("chain did not recover after restore: %+v %v", res, err)
	}
}

func TestSecurityEventRejectsUnknownType(t *testing.T) {
	d := openSecurityTestDB(t)
	defer d.Close()
	ev := &audit.Event{TraceID: "t", SpanID: "s", Type: "made.up", Severity: audit.SeverityInfo}
	audit.Normalize(ev)
	if _, err := d.AppendSecurityEvent(context.Background(), ev); err == nil {
		t.Fatal("unknown event type was accepted")
	}
}

func TestSecurityEventFilterBySeverityAndTask(t *testing.T) {
	d := openSecurityTestDB(t)
	defer d.Close()
	taskID := "audit-filter-" + time.Now().Format("150405.000000")

	other := taskID + "-other"
	for _, spec := range []struct {
		task string
		sev  audit.Severity
	}{
		{taskID, audit.SeverityInfo},
		{taskID, audit.SeverityHigh},
		{other, audit.SeverityCritical},
	} {
		ev := &audit.Event{
			TraceID: audit.NewTraceID(), TaskID: spec.task,
			Type: audit.TypeToolBlocked, Severity: spec.sev,
		}
		audit.Normalize(ev)
		if _, err := d.AppendSecurityEvent(context.Background(), ev); err != nil {
			t.Fatal(err)
		}
	}

	got, err := d.ListSecurityEvents(SecurityEventFilter{TaskID: taskID})
	if err != nil {
		t.Fatal(err)
	}
	if len(got) != 2 {
		t.Fatalf("task filter=%d want 2", len(got))
	}
	high, err := d.ListSecurityEvents(SecurityEventFilter{TaskID: taskID, MinSeverity: "high"})
	if err != nil {
		t.Fatal(err)
	}
	if len(high) != 1 || high[0].Severity != "high" {
		t.Fatalf("severity filter=%+v", high)
	}
}

// TestTaskTimelineIsOldestFirst guards the ordering the review UI depends on.
func TestTaskTimelineIsOldestFirst(t *testing.T) {
	d := openSecurityTestDB(t)
	defer d.Close()
	taskID := "audit-order-" + time.Now().Format("150405.000000")

	var ids []int64
	for i := 0; i < 3; i++ {
		ev := &audit.Event{TraceID: audit.NewTraceID(), TaskID: taskID, Type: audit.TypeToolRequested}
		audit.Normalize(ev)
		id, err := d.AppendSecurityEvent(context.Background(), ev)
		if err != nil {
			t.Fatal(err)
		}
		ids = append(ids, id)
	}
	got, err := d.TaskTimeline(taskID, 100)
	if err != nil {
		t.Fatal(err)
	}
	if len(got) != 3 {
		t.Fatalf("timeline=%d", len(got))
	}
	for i := 1; i < len(got); i++ {
		if got[i-1].ID >= got[i].ID {
			t.Fatalf("timeline not oldest-first: %v", []int64{got[0].ID, got[1].ID, got[2].ID})
		}
	}
	if got[0].ID != ids[0] || got[2].ID != ids[2] {
		t.Fatalf("timeline ids=%v want %v", []int64{got[0].ID, got[2].ID}, []int64{ids[0], ids[2]})
	}
}
