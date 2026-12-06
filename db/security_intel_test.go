package db

import (
	"errors"
	"fmt"
	"strings"
	"testing"
	"time"
)

const testSigmaTemplate = `title: Test Rule %d
id: test-rule-%d
level: high
logsource:
  product: linux
detection:
  selection:
    CommandLine|contains:
      - 'token-%d'
  condition: selection
`

func testSigma(tag int64, marker string) string {
	s := fmt.Sprintf(testSigmaTemplate, tag, tag, tag)
	if marker != "" {
		s = strings.Replace(s, fmt.Sprintf("token-%d", tag), marker, 1)
	}
	return s
}

func openSecurityTestDB(t *testing.T) *DB {
	t.Helper()
	d, err := Open(testDSN(t))
	if err != nil {
		t.Skipf("postgres unavailable (%v)", err)
	}
	return d
}

func uniqueSourceName(prefix string) string {
	return fmt.Sprintf("%s-%d", prefix, time.Now().UnixNano())
}

func TestSecuritySourceCRUDAndConflict(t *testing.T) {
	d := openSecurityTestDB(t)
	defer d.Close()

	name := uniqueSourceName("feed")
	src, err := d.CreateSecuritySource(SecuritySourceInput{
		Name:       "  " + name + "  ",
		SourceType: "git",
		SourceURI:  "https://github.com/example/rules",
		License:    "MIT",
		TrustLevel: "community",
		Enabled:    true,
	})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _, _ = d.Exec(`DELETE FROM sec_sources WHERE id=$1`, src.ID) })
	if src.Name != name {
		t.Fatalf("name=%q, want trimmed %q", src.Name, name)
	}
	if _, err := d.CreateSecuritySource(SecuritySourceInput{Name: name, SourceType: "git"}); !errors.Is(err, ErrSecuritySourceConflict) {
		t.Fatalf("duplicate error=%v, want %v", err, ErrSecuritySourceConflict)
	}
	if _, err := d.CreateSecuritySource(SecuritySourceInput{Name: uniqueSourceName("bad"), SourceType: "carrier-pigeon"}); err == nil {
		t.Fatal("expected unknown source_type rejection")
	}
	if _, err := d.CreateSecuritySource(SecuritySourceInput{Name: uniqueSourceName("bad"), SourceType: "http", SourceURI: "not-a-url"}); err == nil {
		t.Fatal("expected invalid source_uri rejection")
	}

	disabled, err := d.SetSecuritySourceEnabled(src.ID, false)
	if err != nil {
		t.Fatal(err)
	}
	if disabled.Enabled {
		t.Fatal("source should be disabled")
	}
	if _, err := d.SetSecuritySourceEnabled(-1, true); !errors.Is(err, ErrSecuritySourceNotFound) {
		t.Fatalf("missing source error=%v", err)
	}
}

func TestSigmaImportQuarantineAndPromotion(t *testing.T) {
	d := openSecurityTestDB(t)
	defer d.Close()

	tag := time.Now().UnixNano()
	src, err := d.CreateSecuritySource(SecuritySourceInput{
		Name: uniqueSourceName("sigma"), SourceType: "manual", License: "MIT", Enabled: true,
	})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _, _ = d.Exec(`DELETE FROM sec_sources WHERE id=$1`, src.ID) })

	run, err := d.StartSourceSyncRun(src.ID, "tester")
	if err != nil {
		t.Fatal(err)
	}

	doc := testSigma(tag, "")
	res, err := d.ImportSigmaDocument(src.ID, &run.ID, doc, "tester")
	if err != nil {
		t.Fatal(err)
	}
	if res.Import.Status != "pending" || res.Duplicate {
		t.Fatalf("first import=%+v", res.Import)
	}
	t.Cleanup(func() { _, _ = d.Exec(`DELETE FROM sec_rule_imports WHERE id=$1`, res.Import.ID) })

	// The same document must not create a second pending entry.
	dup, err := d.ImportSigmaDocument(src.ID, &run.ID, doc, "tester")
	if err != nil {
		t.Fatal(err)
	}
	if !dup.Duplicate || dup.Import.ID != res.Import.ID {
		t.Fatalf("duplicate import=%+v", dup)
	}

	// Malformed content is filed as rejected and never becomes a rule.
	bad, err := d.ImportSigmaDocument(src.ID, &run.ID, "title: broken\nid: x\n", "tester")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _, _ = d.Exec(`DELETE FROM sec_rule_imports WHERE id=$1`, bad.Import.ID) })
	if bad.Import.Status != "rejected" || bad.Import.RejectReason == "" {
		t.Fatalf("bad import=%+v", bad.Import)
	}

	rule, version, err := d.PromoteRuleImport(res.Import.ID, "approver", "initial import")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		_, _ = d.Exec(`DELETE FROM sec_rule_versions WHERE rule_id=$1`, rule.ID)
		_, _ = d.Exec(`DELETE FROM sec_detection_rules WHERE id=$1`, rule.ID)
	})
	if version != 1 || rule.CurrentVersion != 1 {
		t.Fatalf("version=%d current=%d", version, rule.CurrentVersion)
	}
	if rule.Status != RuleStatusValidated {
		t.Fatalf("status=%q, want %q", rule.Status, RuleStatusValidated)
	}
	if rule.License != "MIT" {
		t.Fatalf("license=%q, want MIT", rule.License)
	}

	// Promotion is one-shot.
	if _, _, err := d.PromoteRuleImport(res.Import.ID, "approver", "again"); !errors.Is(err, ErrSecurityInvalidState) {
		t.Fatalf("second promote error=%v", err)
	}

	if err := d.FinishSourceSyncRun(run.ID, "partial", 1, 1, "one rejected"); err != nil {
		t.Fatal(err)
	}
	if err := d.FinishSourceSyncRun(run.ID, "bogus", 0, 0, ""); !errors.Is(err, ErrSecurityInvalidState) {
		t.Fatalf("bad run status error=%v", err)
	}
}

func TestRuleStateMachineApprovalAndRollback(t *testing.T) {
	d := openSecurityTestDB(t)
	defer d.Close()

	tag := time.Now().UnixNano()
	src, err := d.CreateSecuritySource(SecuritySourceInput{Name: uniqueSourceName("fsm"), SourceType: "manual"})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _, _ = d.Exec(`DELETE FROM sec_sources WHERE id=$1`, src.ID) })

	first, err := d.ImportSigmaDocument(src.ID, nil, testSigma(tag, "marker-one"), "tester")
	if err != nil {
		t.Fatal(err)
	}
	rule, _, err := d.PromoteRuleImport(first.Import.ID, "tester", "v1")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		_, _ = d.Exec(`DELETE FROM sec_rule_versions WHERE rule_id=$1`, rule.ID)
		_, _ = d.Exec(`DELETE FROM sec_detection_rules WHERE id=$1`, rule.ID)
		_, _ = d.Exec(`DELETE FROM sec_rule_imports WHERE source_id=$1`, src.ID)
	})

	if _, err := d.TransitionDetectionRule(rule.ID, RuleStatusActive, "tester"); !errors.Is(err, ErrSecurityInvalidState) {
		t.Fatalf("validated -> active should be rejected, got %v", err)
	}
	if _, err := d.TransitionDetectionRule(rule.ID, RuleStatusApproved, "approver"); err != nil {
		t.Fatal(err)
	}
	active, err := d.TransitionDetectionRule(rule.ID, RuleStatusActive, "approver")
	if err != nil {
		t.Fatal(err)
	}
	if active.ApprovedBy != "approver" || active.ApprovedAt == nil {
		t.Fatalf("approval not recorded: %+v", active)
	}

	// A second document with new content adds v2 and drops the rule back to review.
	second, err := d.ImportSigmaDocument(src.ID, nil, testSigma(tag, "marker-two"), "tester")
	if err != nil {
		t.Fatal(err)
	}
	updated, version, err := d.PromoteRuleImport(second.Import.ID, "tester", "v2")
	if err != nil {
		t.Fatal(err)
	}
	if version != 2 {
		t.Fatalf("version=%d, want 2", version)
	}
	if updated.Status != RuleStatusValidated {
		t.Fatalf("status=%q, want %q after content change", updated.Status, RuleStatusValidated)
	}

	rolled, err := d.RollbackDetectionRule(rule.ID, 1, "auditor")
	if err != nil {
		t.Fatal(err)
	}
	if rolled.CurrentVersion != 3 {
		t.Fatalf("rollback version=%d, want 3", rolled.CurrentVersion)
	}
	versions, err := d.ListRuleVersions(rule.ID)
	if err != nil {
		t.Fatal(err)
	}
	if len(versions) != 3 {
		t.Fatalf("versions=%d, want 3", len(versions))
	}
	v1, err := d.GetRuleVersion(rule.ID, 1)
	if err != nil {
		t.Fatal(err)
	}
	v3, err := d.GetRuleVersion(rule.ID, 3)
	if err != nil {
		t.Fatal(err)
	}
	if v1.Content != v3.Content || v1.ContentHash != v3.ContentHash {
		t.Fatal("rollback did not restore version 1 content")
	}
	if _, err := d.GetRuleVersion(rule.ID, 99); !errors.Is(err, ErrSecurityVersionNotFound) {
		t.Fatalf("missing version error=%v", err)
	}
}

func TestIndicatorNormalizationAndImport(t *testing.T) {
	d := openSecurityTestDB(t)
	defer d.Close()

	kind, value, hash, err := NormalizeIndicator(IndicatorInput{Type: "IPv4", Value: " 203.0.113.9 "})
	if err != nil {
		t.Fatal(err)
	}
	if kind != IndicatorIPv4 || value != "203.0.113.9" || len(hash) != 64 {
		t.Fatalf("normalized=%q %q %q", kind, value, hash)
	}
	if _, _, _, err := NormalizeIndicator(IndicatorInput{Type: "domain", Value: "bad domain/x"}); err == nil {
		t.Fatal("expected domain rejection")
	}
	if _, _, _, err := NormalizeIndicator(IndicatorInput{Type: "file_hash", Value: "zzzz"}); err == nil {
		t.Fatal("expected hash rejection")
	}
	if _, _, _, err := NormalizeIndicator(IndicatorInput{Type: "ipv6", Value: "203.0.113.9"}); err == nil {
		t.Fatal("expected ipv6 rejection for an IPv4 address")
	}

	tag := time.Now().UnixNano()
	ip := fmt.Sprintf("198.51.100.%d", tag%200+1)
	src, err := d.CreateSecuritySource(SecuritySourceInput{Name: uniqueSourceName("ioc"), SourceType: "manual"})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		_, _ = d.Exec(`DELETE FROM sec_threat_indicators WHERE source_id=$1`, src.ID)
		_, _ = d.Exec(`DELETE FROM sec_sources WHERE id=$1`, src.ID)
	})

	inputs := []IndicatorInput{
		{Type: "ipv4", Value: ip, Confidence: 0.8},
		{Type: "domain", Value: strings.ToUpper(fmt.Sprintf("evil-%d.example", tag)), Confidence: 0.6},
	}
	if n, err := d.ImportIndicators(src.ID, inputs, "analyst"); err != nil || n != 2 {
		t.Fatalf("imported=%d err=%v", n, err)
	}
	// Re-import refreshes instead of duplicating.
	if n, err := d.ImportIndicators(src.ID, inputs, "analyst"); err != nil || n != 2 {
		t.Fatalf("re-import=%d err=%v", n, err)
	}
	list, err := d.ListThreatIndicators("ipv4", 200)
	if err != nil {
		t.Fatal(err)
	}
	found := 0
	for _, i := range list {
		if i.Value == ip {
			found++
			if i.Status != "active" {
				t.Fatalf("indicator status=%q", i.Status)
			}
		}
	}
	if found != 1 {
		t.Fatalf("ipv4 indicator rows=%d, want 1", found)
	}
	if _, err := d.ImportIndicators(src.ID, []IndicatorInput{{Type: "ipv4", Value: "nope"}}, "analyst"); err == nil {
		t.Fatal("expected invalid indicator to fail the whole import")
	}
}

func TestStixBundleImportQuarantinesAndNormalizes(t *testing.T) {
	d := openSecurityTestDB(t)
	defer d.Close()

	tag := time.Now().UnixNano()
	ip := fmt.Sprintf("203.0.113.%d", tag%200+1)
	doc := fmt.Sprintf(`{
  "type": "bundle",
  "id": "bundle--11111111-2222-3333-4444-555555555555",
  "objects": [
    {"type":"indicator","spec_version":"2.1","id":"indicator--aaaaaaaa-2222-3333-4444-555555555555",
     "pattern":"[ipv4-addr:value = '%s']","valid_from":"2026-01-02T03:04:05Z","confidence":90},
    {"type":"indicator","spec_version":"2.1","id":"indicator--bbbbbbbb-2222-3333-4444-555555555555",
     "pattern":"[url:value = 'http://evil.example/%d']"}
  ]
}`, ip, tag)

	src, err := d.CreateSecuritySource(SecuritySourceInput{Name: uniqueSourceName("stix"), SourceType: "manual"})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		_, _ = d.Exec(`DELETE FROM sec_stix_objects WHERE source_id=$1`, src.ID)
		_, _ = d.Exec(`DELETE FROM sec_threat_indicators WHERE source_id=$1`, src.ID)
		_, _ = d.Exec(`DELETE FROM sec_sources WHERE id=$1`, src.ID)
	})

	res, err := d.ImportStixBundle(src.ID, nil, doc, "analyst")
	if err != nil {
		t.Fatal(err)
	}
	if res.Accepted != 1 || res.Rejected != 1 || res.Indicators != 1 {
		t.Fatalf("result=%+v", res)
	}
	if res.FirstReject == "" {
		t.Fatal("a rejected object must explain itself")
	}

	accepted, err := d.ListStixObjects("accepted", 50)
	if err != nil {
		t.Fatal(err)
	}
	if len(accepted) != 1 || accepted[0].StixID != "indicator--aaaaaaaa-2222-3333-4444-555555555555" {
		t.Fatalf("accepted=%+v", accepted)
	}
	rejected, err := d.ListStixObjects("rejected", 50)
	if err != nil {
		t.Fatal(err)
	}
	if len(rejected) != 1 || rejected[0].RejectReason == "" {
		t.Fatalf("rejected=%+v", rejected)
	}

	indicators, err := d.ListThreatIndicators("ipv4", 200)
	if err != nil {
		t.Fatal(err)
	}
	found := false
	for _, ind := range indicators {
		if ind.Value == ip {
			found = true
			// confidence is REAL (float4) in the schema, so compare with tolerance.
			if ind.Confidence < 0.89 || ind.Confidence > 0.91 {
				t.Fatalf("confidence=%v, want 0.9", ind.Confidence)
			}
		}
	}
	if !found {
		t.Fatalf("STIX indicator %s was not normalized into the IOC table", ip)
	}

	// Re-importing the same bundle is idempotent: objects are not duplicated and
	// the indicator is refreshed in place.
	if res, err := d.ImportStixBundle(src.ID, nil, doc, "analyst"); err != nil || res.Accepted != 1 {
		t.Fatalf("re-import=%+v err=%v", res, err)
	}
	accepted, err = d.ListStixObjects("accepted", 50)
	if err != nil {
		t.Fatal(err)
	}
	if len(accepted) != 1 {
		t.Fatalf("re-import duplicated objects: %d", len(accepted))
	}

	if _, err := d.ImportStixBundle(src.ID, nil, `{"type":"bundle","objects":[]}`, "analyst"); err == nil {
		t.Fatal("expected an empty bundle to be rejected")
	}
}
