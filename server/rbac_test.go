package server

import (
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"golang.org/x/crypto/bcrypt"

	"github.com/Autumn-27/artex/db"
)

type rbacRig struct {
	t     *testing.T
	s     *Server
	pg    *db.DB
	h     http.Handler
	token string
}

func newRBACRig(t *testing.T) *rbacRig {
	t.Helper()
	dsn, _, err := db.DSN()
	if err != nil {
		t.Skipf("no database config (%v) — skipping", err)
	}
	d, err := db.Open(dsn)
	if err != nil {
		t.Skipf("postgres unavailable (%v) — skipping", err)
	}
	t.Cleanup(func() { _ = d.Close() })
	s := &Server{m: &Manager{pg: d}, jwtKey: []byte(strings.Repeat("r", 32))}
	mux := http.NewServeMux()
	mux.HandleFunc("POST /api/auth/login", s.authLogin)
	mux.HandleFunc("POST /api/auth/change-password", s.authChangePassword)
	mux.HandleFunc("GET /api/auth/me", s.authMe)
	mux.HandleFunc("GET /api/v1/security/sources", s.secListSources)
	mux.HandleFunc("POST /api/v1/security/sources", s.secCreateSource)
	mux.HandleFunc("GET /api/v1/security/users", s.secListUsers)
	mux.HandleFunc("POST /api/v1/security/users", s.secCreateUser)
	mux.HandleFunc("POST /api/v1/security/proposals/{id}/approve", s.secDecideProposal)
	mux.HandleFunc("POST /api/v1/security/proposals/{id}/reject", s.secDecideProposal)
	mux.HandleFunc("GET /api/v1/security/proposals", s.secListProposals)
	mux.HandleFunc("GET /api/v1/security/policy", s.secGetRuntimePolicy)
	mux.HandleFunc("PUT /api/v1/security/policy", s.secSetRuntimePolicy)
	mux.HandleFunc("POST /api/v1/security/emergency-stop", s.secEmergencyStop)

	hash, err := bcrypt.GenerateFromPassword([]byte("admin-pass-123"), bcrypt.DefaultCost)
	if err != nil {
		t.Fatal(err)
	}
	if err := d.SetSetting(authPassKey, string(hash)); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _, _ = d.Exec(`DELETE FROM settings WHERE key=$1`, authPassKey) })
	s.setPassHash(string(hash))
	rig := &rbacRig{t: t, s: s, pg: d, h: s.requireAuth(s.requirePermission(mux))}
	rig.token = rig.login(t, "ARTEX", "admin-pass-123")
	return rig
}

func (r *rbacRig) do(method, path, token, body string) *httptest.ResponseRecorder {
	r.t.Helper()
	req := httptest.NewRequest(method, path, strings.NewReader(body))
	req.Header.Set("Content-Type", "application/json")
	if token != "" {
		req.Header.Set("Authorization", "Bearer "+token)
	}
	rec := httptest.NewRecorder()
	r.h.ServeHTTP(rec, req)
	return rec
}

func (r *rbacRig) login(t *testing.T, username, password string) string {
	t.Helper()
	rec := r.do(http.MethodPost, "/api/auth/login", "", fmt.Sprintf(`{"username":%q,"password":%q}`, username, password))
	if rec.Code != http.StatusOK {
		t.Fatalf("login %s: %d %s", username, rec.Code, rec.Body)
	}
	var out struct {
		Token string `json:"token"`
		Role  string `json:"role"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &out); err != nil || out.Token == "" {
		t.Fatalf("login body: %s", rec.Body)
	}
	return out.Token
}

func (r *rbacRig) mkUser(t *testing.T, username, password, role string) {
	t.Helper()
	hash, err := bcrypt.GenerateFromPassword([]byte(password), bcrypt.DefaultCost)
	if err != nil {
		t.Fatal(err)
	}
	u, err := r.pg.CreateSecurityUser(username, string(hash), role)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _, _ = r.pg.Exec(`DELETE FROM sec_users WHERE id=$1`, u.ID) })
}

func TestRBACRoleEnforcement(t *testing.T) {
	rig := newRBACRig(t)
	stamp := time.Now().UnixNano()

	// viewer may read but not write security state.
	viewer := fmt.Sprintf("viewer-%d", stamp)
	rig.mkUser(t, viewer, "viewer-pass-123", "viewer")
	viewerTok := rig.login(t, viewer, "viewer-pass-123")
	if rec := rig.do(http.MethodGet, "/api/v1/security/sources", viewerTok, ""); rec.Code != http.StatusOK {
		t.Fatalf("viewer read = %d %s", rec.Code, rec.Body)
	}
	if rec := rig.do(http.MethodPost, "/api/v1/security/sources", viewerTok, `{"name":"x","source_type":"manual"}`); rec.Code != http.StatusForbidden {
		t.Fatalf("viewer write = %d, want 403", rec.Code)
	}

	// security_operator may write content but not approve or manage users.
	oper := fmt.Sprintf("operator-%d", stamp)
	rig.mkUser(t, oper, "operator-pass-123", "security_operator")
	operTok := rig.login(t, oper, "operator-pass-123")
	if rec := rig.do(http.MethodPost, "/api/v1/security/sources", operTok, fmt.Sprintf(`{"name":"feed-%d","source_type":"manual"}`, stamp)); rec.Code != http.StatusCreated {
		t.Fatalf("security_operator write = %d %s", rec.Code, rec.Body)
	}
	if rec := rig.do(http.MethodGet, "/api/v1/security/users", operTok, ""); rec.Code != http.StatusForbidden {
		t.Fatalf("security_operator user list = %d, want 403", rec.Code)
	}

	// The built-in admin can manage accounts and sees the role list.
	rec := rig.do(http.MethodGet, "/api/v1/security/users", rig.token, "")
	if rec.Code != http.StatusOK {
		t.Fatalf("admin user list = %d %s", rec.Code, rec.Body)
	}
	var list struct {
		Users []db.SecurityUser `json:"users"`
		Roles []string          `json:"roles"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &list); err != nil || len(list.Roles) != 7 {
		t.Fatalf("user list body: %s", rec.Body)
	}
}

func TestDualApprovalRequiresTwoDistinctApprovers(t *testing.T) {
	rig := newRBACRig(t)
	stamp := time.Now().UnixNano()

	f, _, err := rig.pg.UpsertSecurityFinding(db.SecurityFinding{
		Title: "dual approval fixture", DedupeKey: fmt.Sprintf("rbac:%d", stamp),
		Severity: "high", Confidence: 0.9, SourceType: "manual",
	})
	if err != nil {
		t.Fatal(err)
	}
	p, err := rig.pg.CreateUpgradeProposal(db.UpgradeProposal{
		FindingID: f.ID, Problem: "p", ChangeSummary: "c", TestPlan: "t", RollbackPlan: "r",
		CreatedBy: "author",
	})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		_, _ = rig.pg.Exec(`DELETE FROM sec_approvals WHERE subject_kind='proposal' AND subject_id=$1`, p.ID)
		_, _ = rig.pg.Exec(`DELETE FROM sec_upgrade_proposals WHERE id=$1`, p.ID)
		_, _ = rig.pg.Exec(`DELETE FROM sec_findings WHERE id=$1`, f.ID)
	})

	a1 := fmt.Sprintf("approver1-%d", stamp)
	a2 := fmt.Sprintf("approver2-%d", stamp)
	rig.mkUser(t, a1, "approver-pass-123", "approver")
	rig.mkUser(t, a2, "approver-pass-123", "approver")
	tok1 := rig.login(t, a1, "approver-pass-123")
	tok2 := rig.login(t, a2, "approver-pass-123")

	path := fmt.Sprintf("/api/v1/security/proposals/%d/approve", p.ID)
	rec := rig.do(http.MethodPost, path, tok1, "")
	if rec.Code != http.StatusOK {
		t.Fatalf("first approval = %d %s", rec.Code, rec.Body)
	}
	var first db.UpgradeProposal
	_ = json.Unmarshal(rec.Body.Bytes(), &first)
	if first.Status != "pending_approval" {
		t.Fatalf("first approval status = %q, want pending_approval", first.Status)
	}
	if rec := rig.do(http.MethodPost, path, tok1, ""); rec.Code != http.StatusConflict {
		t.Fatalf("repeat approval by same actor = %d, want 409", rec.Code)
	}
	rec = rig.do(http.MethodPost, path, tok2, "")
	if rec.Code != http.StatusOK {
		t.Fatalf("second approval = %d %s", rec.Code, rec.Body)
	}
	var second db.UpgradeProposal
	_ = json.Unmarshal(rec.Body.Bytes(), &second)
	if second.Status != "approved" {
		t.Fatalf("second approval status = %q, want approved", second.Status)
	}
}

func TestUserCreationRejectsReservedAndPrivilegeEscalation(t *testing.T) {
	rig := newRBACRig(t)
	rec := rig.do(http.MethodPost, "/api/v1/security/users", rig.token, `{"username":"ARTEX","password":"whatever-123","role":"viewer"}`)
	if rec.Code != http.StatusBadRequest {
		t.Fatalf("reserved username = %d, want 400", rec.Code)
	}
	// security_admin cannot mint another admin (only the built-in admin can).
	stamp := time.Now().UnixNano()
	name := fmt.Sprintf("secadmin-%d", stamp)
	rig.mkUser(t, name, "secadmin-pass-123", "security_admin")
	tok := rig.login(t, name, "secadmin-pass-123")
	rec = rig.do(http.MethodPost, "/api/v1/security/users", tok, fmt.Sprintf(`{"username":"newadmin-%d","password":"newadmin-pass-123","role":"admin"}`, stamp))
	if rec.Code != http.StatusForbidden && rec.Code != http.StatusBadRequest {
		t.Fatalf("escalation attempt = %d, want 400/403", rec.Code)
	}
}

func TestNamedUserPasswordChangeInvalidatesOldTokens(t *testing.T) {
	rig := newRBACRig(t)
	name := fmt.Sprintf("pwd-%d", time.Now().UnixNano())
	rig.mkUser(t, name, "old-pass-12345", "viewer")
	oldTok := rig.login(t, name, "old-pass-12345")

	rec := rig.do(http.MethodPost, "/api/auth/change-password", oldTok,
		`{"old_password":"old-pass-12345","new_password":"new-pass-12345"}`)
	if rec.Code != http.StatusOK {
		t.Fatalf("change password = %d %s", rec.Code, rec.Body)
	}
	var body struct {
		Token string `json:"token"`
	}
	_ = json.Unmarshal(rec.Body.Bytes(), &body)
	if body.Token == "" {
		t.Fatal("change password returned no replacement token")
	}
	if rec := rig.do(http.MethodGet, "/api/auth/me", oldTok, ""); rec.Code != http.StatusUnauthorized {
		t.Fatalf("old token after reset = %d, want 401", rec.Code)
	}
	if rec := rig.do(http.MethodGet, "/api/auth/me", body.Token, ""); rec.Code != http.StatusOK {
		t.Fatalf("new token after reset = %d %s", rec.Code, rec.Body)
	}
}

func TestEmergencyStopFreezesPolicyAndRevokesSessions(t *testing.T) {
	rig := newRBACRig(t)
	t.Cleanup(func() {
		_, _ = rig.pg.Exec(`DELETE FROM settings WHERE key IN ('sec_emergency_stop','sec_session_epoch')`)
	})

	rec := rig.do(http.MethodPost, "/api/v1/security/emergency-stop", rig.token, `{"stop":true,"reason":"test drill"}`)
	if rec.Code != http.StatusOK {
		t.Fatalf("emergency stop = %d %s", rec.Code, rec.Body)
	}
	var out struct {
		Stop  bool  `json:"emergency_stop"`
		Epoch int64 `json:"session_epoch"`
	}
	_ = json.Unmarshal(rec.Body.Bytes(), &out)
	if !out.Stop || out.Epoch < 2 {
		t.Fatalf("emergency stop body = %s", rec.Body)
	}
	// The token used to hit the switch is itself revoked: that is the point.
	if rec := rig.do(http.MethodGet, "/api/auth/me", rig.token, ""); rec.Code != http.StatusUnauthorized {
		t.Fatalf("pre-stop token = %d, want 401", rec.Code)
	}
	// Logging in again mints a token at the new epoch and shows the policy frozen.
	fresh := rig.login(t, "ARTEX", "admin-pass-123")
	rec = rig.do(http.MethodGet, "/api/v1/security/policy", fresh, "")
	var pol struct {
		EmergencyStop bool  `json:"emergency_stop"`
		Epoch         int64 `json:"session_epoch"`
	}
	_ = json.Unmarshal(rec.Body.Bytes(), &pol)
	if !pol.EmergencyStop || pol.Epoch != out.Epoch {
		t.Fatalf("policy after stop = %s", rec.Body)
	}
	// A policy PUT that echoes the document must not silently clear the switch.
	rec = rig.do(http.MethodPut, "/api/v1/security/policy", fresh,
		`{"read_only_mode":false,"fail_closed":true,"risk_engine_enabled":true,"egress_mode":"off","egress_allow":""}`)
	_ = json.Unmarshal(rec.Body.Bytes(), &pol)
	if !pol.EmergencyStop {
		t.Fatal("policy PUT cleared the emergency stop")
	}
	// Clearing is explicit.
	rec = rig.do(http.MethodPost, "/api/v1/security/emergency-stop", fresh, `{"stop":false}`)
	if rec.Code != http.StatusOK {
		t.Fatalf("clear emergency stop = %d %s", rec.Code, rec.Body)
	}
	_ = json.Unmarshal(rec.Body.Bytes(), &pol)
	if pol.EmergencyStop {
		t.Fatal("emergency stop not cleared")
	}
}
