package server

import (
	"net/http/httptest"
	"strings"
	"testing"
)

// Routes that expose every stored secret or replace code must not fall through
// to the generic "operator may mutate / anyone may read" defaults.
func TestRequiredPermissionAdminAndApprovalRoutes(t *testing.T) {
	cases := []struct {
		method, path, body string
		role               string
		allowed            bool
	}{
		{"GET", "/api/system/backup/export", "", "viewer", false},
		{"GET", "/api/system/backup/export", "", "operator", false},
		{"POST", "/api/system/backup/restore", "", "operator", false},
		{"GET", "/api/system/backup/export", "", "admin", true},
		{"POST", "/api/update/apply", "", "security_admin", false},
		{"PUT", "/api/settings/basic-auth", "", "operator", false},
		{"POST", "/api/llm/profiles", "", "operator", false},
		{"POST", "/api/tools/custom", "", "operator", false},
		{"POST", "/api/mcp-server/tokens", "", "operator", false},
		{"GET", "/api/settings", "", "viewer", true},
		{"POST", "/api/tasks", "", "operator", true},
		{"POST", "/api/v1/security/rules/1/transition", `{"status":"approved"}`, "security_operator", false},
		{"POST", "/api/v1/security/rules/1/transition", `{"status":"active"}`, "security_operator", false},
		{"POST", "/api/v1/security/rules/1/transition", `{"status":"validated"}`, "security_operator", true},
		{"POST", "/api/v1/security/rules/1/transition", `{"status":"approved"}`, "approver", true},
	}
	for _, c := range cases {
		r := httptest.NewRequest(c.method, c.path, strings.NewReader(c.body))
		if got := authorize(r, authIdentity{Username: "u", Role: c.role}); got != c.allowed {
			t.Errorf("%s %s as %s: allowed=%v, want %v", c.method, c.path, c.role, got, c.allowed)
		}
	}
}
