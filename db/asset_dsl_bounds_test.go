package db

import (
	"strings"
	"testing"
)

func TestParseDSLEnforcesLengthAndNestingBounds(t *testing.T) {
	t.Parallel()

	oversized := strings.Repeat("a", maxDSLLength+1)
	if _, err := ParseDSL(oversized); err == nil {
		t.Fatal("expected oversized DSL query to be rejected")
	}

	deep := strings.Repeat("(", maxDSLDepth+1) + "domain=example.com" + strings.Repeat(")", maxDSLDepth+1)
	if _, err := ParseDSL(deep); err == nil {
		t.Fatal("expected deeply nested DSL query to be rejected")
	}

	within := strings.Repeat("(", maxDSLDepth) + "domain=example.com" + strings.Repeat(")", maxDSLDepth)
	if _, err := ParseDSL(within); err != nil {
		t.Fatalf("nesting at limit should succeed, got %v", err)
	}
}
