package server

import (
	"encoding/json"
	"fmt"
	"net/http"
	"testing"
	"time"
)

func TestSecurityEvolutionLifecycle(t *testing.T) {
	s, _, request := trafficEvidenceServer(t)
	pg := s.m.pg

	stamp := time.Now().UnixNano()
	findingBody := fmt.Sprintf(`{
		"title":"Detection gap: ssh brute force %d","detail":"missed positive case",
		"severity":"high","confidence":0.9,"source_type":"manual","dedupe_key":"test:%d",
		"evidence":{"case":"ssh brute force"}}`, stamp, stamp)
	w := request(http.MethodPost, "/api/v1/security/findings", findingBody)
	if w.Code != http.StatusCreated {
		t.Fatalf("create finding status=%d body=%s", w.Code, w.Body)
	}
	var finding struct {
		ID int64 `json:"id"`
	}
	if err := json.Unmarshal(w.Body.Bytes(), &finding); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		_, _ = pg.Exec(`DELETE FROM sec_release_packages WHERE proposal_id IN (SELECT id FROM sec_upgrade_proposals WHERE finding_id=$1)`, finding.ID)
		_, _ = pg.Exec(`DELETE FROM sec_upgrade_proposals WHERE finding_id=$1`, finding.ID)
		_, _ = pg.Exec(`DELETE FROM sec_findings WHERE id=$1`, finding.ID)
	})

	// Re-reporting the same key dedupes instead of creating a second finding.
	if w := request(http.MethodPost, "/api/v1/security/findings", findingBody); w.Code != http.StatusOK {
		t.Fatalf("duplicate finding status=%d body=%s", w.Code, w.Body)
	}

	proposalBody := fmt.Sprintf(`{"finding_id":%d,"problem":"missed detection","root_cause":"rule threshold too high",
		"change_summary":"lower threshold for ssh failures","risk":"more noise","test_plan":"re-run validation plan",
		"rollback_plan":"restore previous rule version"}`, finding.ID)
	w = request(http.MethodPost, "/api/v1/security/proposals", proposalBody)
	if w.Code != http.StatusCreated {
		t.Fatalf("create proposal status=%d body=%s", w.Code, w.Body)
	}
	var proposal struct {
		ID int64 `json:"id"`
	}
	if err := json.Unmarshal(w.Body.Bytes(), &proposal); err != nil {
		t.Fatal(err)
	}

	// A draft proposal cannot be released.
	if w := request(http.MethodPost, "/api/v1/security/releases", fmt.Sprintf(`{"proposal_id":%d}`, proposal.ID)); w.Code != http.StatusConflict {
		t.Fatalf("release before approval status=%d body=%s", w.Code, w.Body)
	}

	if w := request(http.MethodPost, fmt.Sprintf("/api/v1/security/proposals/%d/approve", proposal.ID), ""); w.Code != http.StatusOK {
		t.Fatalf("approve proposal status=%d body=%s", w.Code, w.Body)
	}

	w = request(http.MethodPost, "/api/v1/security/releases", fmt.Sprintf(`{"proposal_id":%d}`, proposal.ID))
	if w.Code != http.StatusCreated {
		t.Fatalf("create release status=%d body=%s", w.Code, w.Body)
	}
	var pkg struct {
		ID      int64  `json:"id"`
		Version int    `json:"version"`
		Hash    string `json:"package_hash"`
		Sig     string `json:"signature"`
	}
	if err := json.Unmarshal(w.Body.Bytes(), &pkg); err != nil {
		t.Fatal(err)
	}
	if pkg.Version < 1 || pkg.Hash == "" || pkg.Sig == "" {
		t.Fatalf("release=%+v", pkg)
	}

	w = request(http.MethodGet, fmt.Sprintf("/api/v1/security/releases/%d/verify", pkg.ID), "")
	if w.Code != http.StatusOK {
		t.Fatalf("verify status=%d body=%s", w.Code, w.Body)
	}
	var ver struct {
		Valid bool `json:"valid"`
	}
	if err := json.Unmarshal(w.Body.Bytes(), &ver); err != nil {
		t.Fatal(err)
	}
	if !ver.Valid {
		t.Fatalf("signature did not verify: %s", w.Body)
	}

	// Tampering with the *stored payload* must invalidate verification: that is
	// the exact byte sequence a node would load.
	var original []byte
	if err := pg.QueryRow(`SELECT payload FROM sec_release_packages WHERE id=$1`, pkg.ID).Scan(&original); err != nil {
		t.Fatal(err)
	}
	if _, err := pg.Exec(`UPDATE sec_release_packages SET payload=jsonb_set(payload,'{change_summary}','"tampered"') WHERE id=$1`, pkg.ID); err != nil {
		t.Fatal(err)
	}
	w = request(http.MethodGet, fmt.Sprintf("/api/v1/security/releases/%d/verify", pkg.ID), "")
	var tampered struct {
		Valid bool `json:"valid"`
	}
	_ = json.Unmarshal(w.Body.Bytes(), &tampered)
	if tampered.Valid {
		t.Fatal("tampered release payload still verified")
	}
	if _, err := pg.Exec(`UPDATE sec_release_packages SET payload=$2 WHERE id=$1`, pkg.ID, original); err != nil {
		t.Fatal(err)
	}

	// Rollback marks the package and reports the previous release (none here).
	w = request(http.MethodPost, fmt.Sprintf("/api/v1/security/releases/%d/rollback", pkg.ID), "")
	if w.Code != http.StatusOK {
		t.Fatalf("rollback status=%d body=%s", w.Code, w.Body)
	}
	if w := request(http.MethodPost, fmt.Sprintf("/api/v1/security/releases/%d/rollback", pkg.ID), ""); w.Code != http.StatusConflict {
		t.Fatalf("double rollback status=%d", w.Code)
	}
}

func TestProposalRequiresTestAndRollbackPlans(t *testing.T) {
	s, _, request := trafficEvidenceServer(t)
	pg := s.m.pg
	stamp := time.Now().UnixNano()
	w := request(http.MethodPost, "/api/v1/security/findings",
		fmt.Sprintf(`{"title":"f-%d","severity":"low","dedupe_key":"p:%d"}`, stamp, stamp))
	var f struct {
		ID int64 `json:"id"`
	}
	_ = json.Unmarshal(w.Body.Bytes(), &f)
	t.Cleanup(func() { _, _ = pg.Exec(`DELETE FROM sec_findings WHERE id=$1`, f.ID) })

	body := fmt.Sprintf(`{"finding_id":%d,"change_summary":"do it"}`, f.ID)
	if w := request(http.MethodPost, "/api/v1/security/proposals", body); w.Code != http.StatusBadRequest {
		t.Fatalf("proposal without test/rollback accepted: %d %s", w.Code, w.Body)
	}
}
