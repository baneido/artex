package db

import (
	"testing"
	"time"
)

// Expiry must survive a round trip for both rule families; the matchers read
// these values on every call, so a silently dropped column would make a
// temporary exception permanent.
func TestRuleExpiryRoundTrip(t *testing.T) {
	d, err := Open(testDSN(t))
	if err != nil {
		t.Skipf("postgres unavailable (%v) — skipping", err)
	}
	t.Cleanup(func() { _ = d.Close() })

	exp := time.Now().Add(2 * time.Hour).UTC().Truncate(time.Second)
	rule, err := d.CreateInterceptRule("expiry fixture", "tool_name", "string", "ExpiryFixtureTool", "allow", "", 0, true, false, 0, "deny", &exp)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _, _ = d.Exec(`DELETE FROM intercept_rules WHERE id=$1`, rule.ID) })
	if rule.ExpiresAt == nil || !rule.ExpiresAt.Equal(exp) {
		t.Fatalf("intercept rule expiry = %v, want %v", rule.ExpiresAt, exp)
	}
	rules, err := d.ListInterceptRules()
	if err != nil {
		t.Fatal(err)
	}
	found := false
	for _, r := range rules {
		if r.ID == rule.ID {
			found = true
			if r.ExpiresAt == nil || !r.ExpiresAt.Equal(exp) {
				t.Fatalf("listed intercept expiry = %v, want %v", r.ExpiresAt, exp)
			}
		}
	}
	if !found {
		t.Fatal("created intercept rule not listed")
	}

	asset, err := d.CreateAssetInterceptRule("fuzzy_domain", "expiry-fixture.example", "", true, &exp)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _, _ = d.Exec(`DELETE FROM asset_intercept_rules WHERE id=$1`, asset.ID) })
	assets, err := d.ListAssetInterceptRules()
	if err != nil {
		t.Fatal(err)
	}
	found = false
	for _, r := range assets {
		if r.ID == asset.ID {
			found = true
			if r.ExpiresAt == nil || !r.ExpiresAt.Equal(exp) {
				t.Fatalf("listed asset expiry = %v, want %v", r.ExpiresAt, exp)
			}
		}
	}
	if !found {
		t.Fatal("created asset rule not listed")
	}
}
