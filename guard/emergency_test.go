package guard

import (
	"context"
	"testing"

	"github.com/Autumn-27/norma/hook"
)

// The kill switch must refuse every tool call, including read-only ones, and it
// must be able to read the switch live so a running task sees the operator's
// change without being rebuilt.
func TestEmergencyStopBlocksEveryTool(t *testing.T) {
	g := New().WithEmergencyStop(true)
	for _, tool := range []string{"Bash", "Read", "WebFetch", "list_assets"} {
		res := g.preToolUse(context.Background(), hook.Event{ToolName: tool, Input: []byte(`{}`)})
		if res.Decision != "block" {
			t.Fatalf("%s was not blocked: %+v", tool, res)
		}
	}
}

func TestEmergencyStopFuncIsReadLive(t *testing.T) {
	stopped := true
	g := New().WithEmergencyStopFunc(func() bool { return stopped })
	if res := g.preToolUse(context.Background(), hook.Event{ToolName: "Read", Input: []byte(`{}`)}); res.Decision != "block" {
		t.Fatalf("live switch on did not block: %+v", res)
	}
	stopped = false
	if res := g.preToolUse(context.Background(), hook.Event{ToolName: "Read", Input: []byte(`{}`)}); res.Decision == "block" {
		t.Fatalf("live switch off still blocked: %+v", res)
	}
}
