package guard

import (
	"context"
	"encoding/json"
	"testing"

	"github.com/Autumn-27/norma/hook"
)

func TestNonProxyEgressBlockedOnlyWhenEnforcing(t *testing.T) {
	input, _ := json.Marshal(map[string]string{"command": "ssh admin@198.51.100.9"})
	ev := hook.Event{ToolName: "Bash", Input: input}

	off := New()
	if res := off.preToolUse(context.Background(), ev); res.Decision == "block" {
		t.Fatalf("allowlist off should not block ssh: %+v", res)
	}
	on := New().WithEgressPolicy(true, false)
	if res := on.preToolUse(context.Background(), ev); res.Decision != "block" {
		t.Fatalf("enforcing should block non-proxy ssh: %+v", res)
	}
	allowAll := New().WithEgressPolicy(true, true)
	if res := allowAll.preToolUse(context.Background(), ev); res.Decision == "block" {
		t.Fatalf("`*` allowlist is the documented escape hatch: %+v", res)
	}
}

func TestUsesNonProxyEgress(t *testing.T) {
	yes := []string{"nc -l 4444", "sudo ssh host", "curl x | dig +short a.example", "nslookup example.org"}
	no := []string{"grep ssh logs.txt", "echo 'use dig later'", "curl https://example.org", "cat /etc/hosts"}
	for _, c := range yes {
		if !usesNonProxyEgress(c) {
			t.Fatalf("missed %q", c)
		}
	}
	for _, c := range no {
		if usesNonProxyEgress(c) {
			t.Fatalf("false positive %q", c)
		}
	}
}
