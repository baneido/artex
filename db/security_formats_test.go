package db

import (
	"fmt"
	"testing"
	"time"
)

func TestImportAndPromoteYARAAndSuricata(t *testing.T) {
	d := openSecurityTestDB(t)
	defer d.Close()
	src, err := d.CreateSecuritySource(SecuritySourceInput{Name: uniqueSourceName("formats"), SourceType: "manual"})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		_, _ = d.Exec(`DELETE FROM sec_rule_versions WHERE rule_id IN (SELECT id FROM sec_detection_rules WHERE source_id=$1)`, src.ID)
		_, _ = d.Exec(`DELETE FROM sec_detection_rules WHERE source_id=$1`, src.ID)
		_, _ = d.Exec(`DELETE FROM sec_rule_imports WHERE source_id=$1`, src.ID)
		_, _ = d.Exec(`DELETE FROM sec_sources WHERE id=$1`, src.ID)
	})

	stamp := time.Now().UnixNano()
	yara := fmt.Sprintf(`rule DemoOne_%d
{
  meta:
    severity = "high"
  condition:
    true
}
rule DemoTwo_%d
{
  meta:
    level = "low"
  condition:
    true
}`, stamp, stamp)
	res, err := d.ImportRuleDocuments(src.ID, nil, "yara", yara, "tester")
	if err != nil {
		t.Fatal(err)
	}
	if res.Parsed != 2 || len(res.Imports) != 2 || res.Rejected != 0 {
		t.Fatalf("yara import = %+v", res)
	}
	rule, version, err := d.PromoteRuleImport(res.Imports[0].ID, "tester", "yara import")
	if err != nil || rule.Format != "yara" || version == 0 {
		t.Fatalf("promote yara = %+v v%d err=%v", rule, version, err)
	}
	if rule.Severity != "high" {
		t.Fatalf("yara severity = %q", rule.Severity)
	}

	suricata := fmt.Sprintf(`alert tcp any any -> any any (msg:"Demo %d"; sid:%d; rev:1;)`, stamp, stamp)
	sres, err := d.ImportRuleDocuments(src.ID, nil, "suricata", suricata, "tester")
	if err != nil {
		t.Fatal(err)
	}
	if sres.Parsed != 1 || len(sres.Imports) != 1 {
		t.Fatalf("suricata import = %+v", sres)
	}
	srule, _, err := d.PromoteRuleImport(sres.Imports[0].ID, "tester", "suricata import")
	if err != nil || srule.Format != "suricata" {
		t.Fatalf("promote suricata = %+v err=%v", srule, err)
	}

	bad, err := d.ImportRuleDocuments(src.ID, nil, "yara", "rule Broken { condition: true", "tester")
	if err != nil {
		t.Fatal(err)
	}
	if bad.Rejected != 1 || bad.Imports[0].Status != "rejected" {
		t.Fatalf("broken yara = %+v", bad)
	}
}
