package server

import (
	"encoding/json"
	"fmt"
	"net/http"
	"path/filepath"
	"testing"
	"time"

	"github.com/Autumn-27/artex/security/release"
)

// createApprovedProposal is the shared setup for the gate/diff tests.
func createApprovedProposal(t *testing.T, area string) (proposalID, findingID int64, cleanup func()) {
	t.Helper()
	s, _, request := trafficEvidenceServer(t)
	pg := s.m.pg
	stamp := time.Now().UnixNano()
	w := request(http.MethodPost, "/api/v1/security/findings", fmt.Sprintf(
		`{"title":"%s finding %d","severity":"medium","dedupe_key":"%s:%d"}`, area, stamp, area, stamp))
	if w.Code != http.StatusCreated {
		t.Fatalf("create finding status=%d body=%s", w.Code, w.Body)
	}
	var f struct {
		ID int64 `json:"id"`
	}
	if err := json.Unmarshal(w.Body.Bytes(), &f); err != nil {
		t.Fatal(err)
	}
	body := fmt.Sprintf(`{"finding_id":%d,"change_summary":"%s change %d","test_plan":"run lab","rollback_plan":"restore previous"}`, f.ID, area, stamp)
	w = request(http.MethodPost, "/api/v1/security/proposals", body)
	if w.Code != http.StatusCreated {
		t.Fatalf("create proposal status=%d body=%s", w.Code, w.Body)
	}
	var p struct {
		ID int64 `json:"id"`
	}
	if err := json.Unmarshal(w.Body.Bytes(), &p); err != nil {
		t.Fatal(err)
	}
	if w := request(http.MethodPost, fmt.Sprintf("/api/v1/security/proposals/%d/approve", p.ID), ""); w.Code != http.StatusOK {
		t.Fatalf("approve status=%d body=%s", w.Code, w.Body)
	}
	cleanup = func() {
		_, _ = pg.Exec(`DELETE FROM sec_regression_gates WHERE proposal_id=$1`, p.ID)
		_, _ = pg.Exec(`DELETE FROM sec_release_packages WHERE proposal_id=$1`, p.ID)
		_, _ = pg.Exec(`DELETE FROM sec_upgrade_proposals WHERE id=$1`, p.ID)
		_, _ = pg.Exec(`DELETE FROM sec_findings WHERE id=$1`, f.ID)
	}
	return p.ID, f.ID, cleanup
}

func TestRegressionGateBlocksReleaseWhenScenarioRegresses(t *testing.T) {
	s, _, request := trafficEvidenceServer(t)
	pg := s.m.pg
	proposalID, _, cleanup := createApprovedProposal(t, "gate")
	defer cleanup()

	// A deliberately failing scenario: the engine produces restrict, but the
	// scenario expects allow. That is exactly the "regression" the gate exists for.
	tag := time.Now().UnixNano()
	w := request(http.MethodPost, "/api/v1/security/lab/scenarios", fmt.Sprintf(`{
		"name":"regression-%d","category":"false_positive","tool":"Bash",
		"payload":{"command":"printenv"},"expected_action":"allow","expected_min_risk":"info"}`,
		tag))
	if w.Code != http.StatusCreated {
		t.Fatalf("create failing scenario status=%d body=%s", w.Code, w.Body)
	}
	var sc struct {
		ID int64 `json:"id"`
	}
	_ = json.Unmarshal(w.Body.Bytes(), &sc)
	t.Cleanup(func() {
		_, _ = pg.Exec(`DELETE FROM sec_lab_runs WHERE scenario_id=$1`, sc.ID)
		_, _ = pg.Exec(`DELETE FROM sec_lab_scenarios WHERE id=$1`, sc.ID)
	})

	w = request(http.MethodPost, "/api/v1/security/releases", fmt.Sprintf(`{"proposal_id":%d}`, proposalID))
	if w.Code != http.StatusConflict {
		t.Fatalf("release with failing scenario: status=%d body=%s", w.Code, w.Body)
	}
	var conflict struct {
		Error string `json:"error"`
	}
	_ = json.Unmarshal(w.Body.Bytes(), &conflict)
	if conflict.Error == "" {
		t.Fatal("gate failure did not explain itself")
	}

	// The gate evaluation is recorded even when it refuses.
	w = request(http.MethodGet, fmt.Sprintf("/api/v1/security/proposals/%d/gate", proposalID), "")
	if w.Code != http.StatusOK {
		t.Fatalf("gate status=%d", w.Code)
	}
	var gate struct {
		Gate struct {
			Status string `json:"status"`
			Failed int    `json:"failed"`
		} `json:"gate"`
	}
	if err := json.Unmarshal(w.Body.Bytes(), &gate); err != nil {
		t.Fatal(err)
	}
	if gate.Gate.Status != "fail" || gate.Gate.Failed == 0 {
		t.Fatalf("gate=%+v", gate.Gate)
	}

	// Remove the regression; the same proposal is now releasable.
	if _, err := pg.Exec(`DELETE FROM sec_lab_scenarios WHERE id=$1`, sc.ID); err != nil {
		t.Fatal(err)
	}
	w = request(http.MethodPost, "/api/v1/security/releases", fmt.Sprintf(`{"proposal_id":%d}`, proposalID))
	if w.Code != http.StatusCreated {
		t.Fatalf("release after fixing regression: status=%d body=%s", w.Code, w.Body)
	}
}

func TestReleaseDiffComparesSignedPayloads(t *testing.T) {
	s, _, request := trafficEvidenceServer(t)
	pg := s.m.pg
	first, _, cleanupFirst := createApprovedProposal(t, "diff-one")
	defer cleanupFirst()
	second, _, cleanupSecond := createApprovedProposal(t, "diff-two")
	defer cleanupSecond()

	w := request(http.MethodPost, "/api/v1/security/releases", fmt.Sprintf(`{"proposal_id":%d}`, first))
	if w.Code != http.StatusCreated {
		t.Fatalf("release 1 status=%d body=%s", w.Code, w.Body)
	}
	w = request(http.MethodPost, "/api/v1/security/releases", fmt.Sprintf(`{"proposal_id":%d}`, second))
	if w.Code != http.StatusCreated {
		t.Fatalf("release 2 status=%d body=%s", w.Code, w.Body)
	}
	var pkg struct {
		ID int64 `json:"id"`
	}
	if err := json.Unmarshal(w.Body.Bytes(), &pkg); err != nil {
		t.Fatal(err)
	}

	w = request(http.MethodGet, fmt.Sprintf("/api/v1/security/releases/%d/diff", pkg.ID), "")
	if w.Code != http.StatusOK {
		t.Fatalf("diff status=%d body=%s", w.Code, w.Body)
	}
	var diff struct {
		From struct {
			Version int `json:"version"`
		} `json:"from"`
		To struct {
			Version int `json:"version"`
		} `json:"to"`
		Changes []struct {
			Field string `json:"field"`
		} `json:"changes"`
	}
	if err := json.Unmarshal(w.Body.Bytes(), &diff); err != nil {
		t.Fatal(err)
	}
	if diff.From.Version == 0 || diff.To.Version <= diff.From.Version {
		t.Fatalf("diff versions: from=%d to=%d", diff.From.Version, diff.To.Version)
	}
	fields := map[string]bool{}
	for _, c := range diff.Changes {
		fields[c.Field] = true
	}
	if !fields["change_summary"] {
		t.Fatalf("diff did not report the changed summary: %+v", diff.Changes)
	}

	// First release has no predecessor.
	var firstID int64
	if err := pg.QueryRow(`SELECT id FROM sec_release_packages WHERE proposal_id=$1`, first).Scan(&firstID); err != nil {
		t.Fatal(err)
	}
	w = request(http.MethodGet, fmt.Sprintf("/api/v1/security/releases/%d/diff", firstID), "")
	if w.Code != http.StatusOK {
		t.Fatalf("first diff status=%d", w.Code)
	}
}

// The package a node downloads must verify and install the active rules. This
// is the end of the C06 chain: proposal → release → node load.
func TestReleasePackageLoadsVerifiedRules(t *testing.T) {
	s, _, request := trafficEvidenceServer(t)
	pg := s.m.pg
	proposalID, _, cleanup := createApprovedProposal(t, "load")
	defer cleanup()

	stamp := time.Now().UnixNano()
	doc := fmt.Sprintf(`title: Load Rule %d
id: load-rule-%d
level: high
logsource:
  product: linux
detection:
  selection:
    CommandLine|contains:
      - 'load-token-%d'
  condition: selection
`, stamp, stamp, stamp)
	body, _ := json.Marshal(map[string]any{"content": doc})
	w := request(http.MethodPost, "/api/v1/security/rules/import", string(body))
	if w.Code != http.StatusCreated {
		t.Fatalf("import status=%d body=%s", w.Code, w.Body)
	}
	var imp struct {
		Import struct {
			ID int64 `json:"id"`
		} `json:"import"`
	}
	if err := json.Unmarshal(w.Body.Bytes(), &imp); err != nil {
		t.Fatal(err)
	}
	w = request(http.MethodPost, fmt.Sprintf("/api/v1/security/imports/%d/promote", imp.Import.ID), "")
	if w.Code != http.StatusOK {
		t.Fatalf("promote status=%d body=%s", w.Code, w.Body)
	}
	var promote struct {
		Rule struct {
			ID int64 `json:"id"`
		} `json:"rule"`
	}
	if err := json.Unmarshal(w.Body.Bytes(), &promote); err != nil {
		t.Fatal(err)
	}
	var ruleID int64
	ruleID = promote.Rule.ID
	if ruleID == 0 {
		t.Fatalf("promote did not return a rule: %s", w.Body)
	}
	t.Cleanup(func() {
		_, _ = pg.Exec(`DELETE FROM sec_rule_versions WHERE rule_id=$1`, ruleID)
		_, _ = pg.Exec(`DELETE FROM sec_detection_rules WHERE id=$1`, ruleID)
	})
	// Promotion already lands the rule in `validated`; walk the rest of the
	// review pipeline from there.
	for _, status := range []string{"approved", "active"} {
		if w := request(http.MethodPost, fmt.Sprintf("/api/v1/security/rules/%d/transition", ruleID),
			fmt.Sprintf(`{"status":%q}`, status)); w.Code != http.StatusOK {
			t.Fatalf("transition %s status=%d body=%s", status, w.Code, w.Body)
		}
	}

	w = request(http.MethodPost, "/api/v1/security/releases", fmt.Sprintf(`{"proposal_id":%d}`, proposalID))
	if w.Code != http.StatusCreated {
		t.Fatalf("release status=%d body=%s", w.Code, w.Body)
	}
	var pkg struct {
		ID int64 `json:"id"`
	}
	if err := json.Unmarshal(w.Body.Bytes(), &pkg); err != nil {
		t.Fatal(err)
	}

	w = request(http.MethodGet, fmt.Sprintf("/api/v1/security/releases/%d/package", pkg.ID), "")
	if w.Code != http.StatusOK {
		t.Fatalf("package status=%d body=%s", w.Code, w.Body)
	}
	dir := filepath.Join(t.TempDir(), "node-rules")
	res, err := release.VerifyAndLoad(w.Body.Bytes(), dir)
	if err != nil {
		t.Fatalf("node could not load the package: %v", err)
	}
	found := false
	for _, installed := range res.Rules {
		if installed.ExternalID == fmt.Sprintf("load-rule-%d", stamp) {
			found = true
		}
	}
	if !found {
		t.Fatalf("the active rule is not in the loaded package: %+v", res.Rules)
	}
}
