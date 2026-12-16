package db

import (
	"encoding/json"
	"testing"
	"time"
)

func TestRuntimePolicyRoundTrip(t *testing.T) {
	d := openSecurityTestDB(t)
	defer d.Close()
	t.Cleanup(func() {
		_ = d.SetRuntimePolicy(RuntimePolicy{FailClosed: true, RiskEngineEnabled: true, EgressMode: "off"})
	})

	want := RuntimePolicy{ReadOnlyMode: true, FailClosed: false, RiskEngineEnabled: true, EgressMode: "enforce", EgressAllow: "example.com, 10.0.0.0/8", SessionEpoch: 1}
	if err := d.SetRuntimePolicy(want); err != nil {
		t.Fatal(err)
	}
	if got := d.GetRuntimePolicy(); got != want {
		t.Fatalf("policy=%+v want %+v", got, want)
	}
}

func TestPolicyDecisionRecordAndList(t *testing.T) {
	d := openSecurityTestDB(t)
	defer d.Close()

	taskID := "policy-test-" + time.Now().Format("150405.000000")
	signals, _ := json.Marshal([]map[string]any{
		{"id": "credential_read", "title": "reads local credential material", "level": "high"},
	})
	for _, level := range []string{"low", "high", "critical"} {
		if _, err := d.RecordPolicyDecision(PolicyDecision{
			TaskID: taskID, AgentName: "worker", ToolName: "Bash",
			RiskLevel: level, Confidence: 0.8, Decision: "pause",
			Reason: "test", Signals: signals, InputDigest: "abc", PolicyVersion: "phase2-v1",
		}); err != nil {
			t.Fatal(err)
		}
	}
	t.Cleanup(func() { _, _ = d.Exec(`DELETE FROM sec_policy_decisions WHERE task_id=$1`, taskID) })

	all, err := d.ListPolicyDecisions(PolicyDecisionFilter{TaskID: taskID})
	if err != nil {
		t.Fatal(err)
	}
	if len(all) != 3 {
		t.Fatalf("decisions=%d want 3", len(all))
	}
	risky, err := d.ListPolicyDecisions(PolicyDecisionFilter{TaskID: taskID, MinRisk: "high"})
	if err != nil {
		t.Fatal(err)
	}
	if len(risky) != 2 {
		t.Fatalf("high+ decisions=%d want 2", len(risky))
	}
	for _, dec := range risky {
		if dec.RiskLevel != "high" && dec.RiskLevel != "critical" {
			t.Fatalf("filter leaked %q", dec.RiskLevel)
		}
	}
	if len(risky[0].Signals) == 0 || !json.Valid(risky[0].Signals) {
		t.Fatalf("signals not preserved: %s", risky[0].Signals)
	}
}

func TestPolicyDecisionRejectsUnknownLevel(t *testing.T) {
	d := openSecurityTestDB(t)
	defer d.Close()
	if _, err := d.RecordPolicyDecision(PolicyDecision{
		ToolName: "Bash", RiskLevel: "apocalyptic", Decision: "block",
	}); err == nil {
		t.Fatal("expected the CHECK constraint to reject an unknown level")
	}
}

func TestActiveRulesForRuntimeOnlyReturnsActive(t *testing.T) {
	d := openSecurityTestDB(t)
	defer d.Close()
	tag := time.Now().UnixNano()
	src, err := d.CreateSecuritySource(SecuritySourceInput{Name: uniqueSourceName("runtime"), SourceType: "manual"})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		_, _ = d.Exec(`DELETE FROM sec_rule_versions WHERE rule_id IN (SELECT id FROM sec_detection_rules WHERE source_id=$1)`, src.ID)
		_, _ = d.Exec(`DELETE FROM sec_detection_rules WHERE source_id=$1`, src.ID)
		_, _ = d.Exec(`DELETE FROM sec_rule_imports WHERE source_id=$1`, src.ID)
		_, _ = d.Exec(`DELETE FROM sec_sources WHERE id=$1`, src.ID)
	})
	doc := testSigma(tag, "runtime-needle-"+time.Now().Format("150405"))
	imp, err := d.ImportSigmaDocument(src.ID, nil, doc, "tester")
	if err != nil {
		t.Fatal(err)
	}
	rule, _, err := d.PromoteRuleImport(imp.Import.ID, "tester", "runtime")
	if err != nil {
		t.Fatal(err)
	}
	if got, err := d.ActiveRulesForRuntime("sigma"); err != nil {
		t.Fatal(err)
	} else if containsRuleID(got, rule.ID) {
		t.Fatalf("validated rule %d must not be consumed at runtime", rule.ID)
	}
	if _, err := d.TransitionDetectionRule(rule.ID, RuleStatusApproved, "tester"); err != nil {
		t.Fatal(err)
	}
	if _, err := d.TransitionDetectionRule(rule.ID, RuleStatusActive, "tester"); err != nil {
		t.Fatal(err)
	}
	got, err := d.ActiveRulesForRuntime("sigma")
	if err != nil {
		t.Fatal(err)
	}
	found := false
	for _, r := range got {
		if r.ID == rule.ID {
			found = true
			if r.Content == "" {
				t.Fatal("active rule has no body")
			}
		}
	}
	if !found {
		t.Fatal("active rule not returned for runtime")
	}
}

func containsRuleID(rules []RuntimeRule, id int64) bool {
	for _, r := range rules {
		if r.ID == id {
			return true
		}
	}
	return false
}
