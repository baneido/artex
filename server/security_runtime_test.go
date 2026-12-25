package server

import (
	"encoding/json"
	"fmt"
	"net/http"
	"testing"
	"time"

	"github.com/Autumn-27/artex/db"
)

func TestSecurityRuntimePolicyAndDecisionsAPI(t *testing.T) {
	s, _, request := trafficEvidenceServer(t)
	pg := s.m.pg

	// Restore defaults so this test cannot leak policy into others.
	t.Cleanup(func() {
		_ = pg.SetRuntimePolicy(db.RuntimePolicy{FailClosed: true, RiskEngineEnabled: true, EgressMode: "off"})
	})

	w := request(http.MethodGet, "/api/v1/security/policy", "")
	if w.Code != http.StatusOK {
		t.Fatalf("get policy status=%d body=%s", w.Code, w.Body)
	}
	var before struct {
		FailClosed bool `json:"fail_closed"`
	}
	if err := json.Unmarshal(w.Body.Bytes(), &before); err != nil {
		t.Fatal(err)
	}

	body := `{"read_only_mode":true,"fail_closed":true,"risk_engine_enabled":true,"egress_mode":"enforce","egress_allow":"example.com"}`
	w = request(http.MethodPut, "/api/v1/security/policy", body)
	if w.Code != http.StatusOK {
		t.Fatalf("put policy status=%d body=%s", w.Code, w.Body)
	}
	var updated struct {
		ReadOnlyMode bool `json:"read_only_mode"`
	}
	if err := json.Unmarshal(w.Body.Bytes(), &updated); err != nil {
		t.Fatal(err)
	}
	if !updated.ReadOnlyMode {
		t.Fatal("read_only_mode was not persisted")
	}
	var egress struct {
		Mode  string `json:"egress_mode"`
		Allow string `json:"egress_allow"`
	}
	_ = json.Unmarshal(w.Body.Bytes(), &egress)
	if egress.Mode != "enforce" || egress.Allow != "example.com" {
		t.Fatalf("egress policy not persisted: %+v", egress)
	}
	// The live proxy must pick the change up immediately, not after a restart.
	if s.m.traffic == nil {
		t.Fatal("traffic proxy not available in this fixture")
	}
	if mode, allow := s.m.traffic.EgressPolicy(); mode != "enforce" || allow != "example.com" {
		t.Fatalf("proxy policy=%q %q", mode, allow)
	}

	taskID := fmt.Sprintf("api-policy-%d", time.Now().UnixNano())
	t.Cleanup(func() { _, _ = pg.Exec(`DELETE FROM sec_policy_decisions WHERE task_id=$1`, taskID) })
	signals := json.RawMessage(`[{"id":"credential_read","title":"reads credential material","level":"high"}]`)
	if _, err := pg.RecordPolicyDecision(db.PolicyDecision{
		TaskID: taskID, AgentName: "worker", ToolName: "Bash",
		RiskLevel: "critical", Confidence: 0.95, Decision: "quarantine",
		Reason: "credential read plus outbound transfer", Signals: signals,
		InputDigest: "deadbeef", PolicyVersion: "phase2-v1",
	}); err != nil {
		t.Fatal(err)
	}

	w = request(http.MethodGet, "/api/v1/security/decisions?task="+taskID, "")
	if w.Code != http.StatusOK {
		t.Fatalf("list decisions status=%d body=%s", w.Code, w.Body)
	}
	var list struct {
		Decisions []struct {
			RiskLevel string          `json:"risk_level"`
			Decision  string          `json:"decision"`
			Signals   json.RawMessage `json:"signals"`
		} `json:"decisions"`
	}
	if err := json.Unmarshal(w.Body.Bytes(), &list); err != nil {
		t.Fatal(err)
	}
	if len(list.Decisions) != 1 || list.Decisions[0].RiskLevel != "critical" {
		t.Fatalf("decisions=%+v", list.Decisions)
	}
	if len(list.Decisions[0].Signals) == 0 {
		t.Fatal("signals missing from the API response")
	}

	if w := request(http.MethodGet, "/api/v1/security/decisions?min_risk=nonsense", ""); w.Code != http.StatusBadRequest {
		t.Fatalf("bad min_risk status=%d", w.Code)
	}
	if w := request(http.MethodGet, "/api/v1/security/decisions/summary", ""); w.Code != http.StatusOK {
		t.Fatalf("summary status=%d body=%s", w.Code, w.Body)
	}
}
