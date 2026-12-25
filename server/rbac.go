package server

import (
	"bytes"
	"context"
	"encoding/json"
	"io"
	"log"
	"net/http"
	"strings"

	"golang.org/x/crypto/bcrypt"

	"github.com/Autumn-27/artex/db"
)

// Role capability model. Seven roles, least privileged first:
//
//	viewer / auditor   — read-only console (auditor also exports audit data)
//	operator           — normal product operations: tasks, chat, assets
//	security_operator  — security content/imports/lab, but not approvals/releases
//	security_admin     — security evolution incl. approvals and releases
//	approver           — approval votes only (no content edits)
//	admin              — everything, including user management
//
// The built-in ARTEX account is always admin.
type authIdentity struct {
	Username string
	Role     string
}

type identityKey struct{}

func withAuthIdentity(ctx context.Context, id authIdentity) context.Context {
	return context.WithValue(ctx, identityKey{}, id)
}

// identityFrom returns the authenticated identity, or the legacy admin when a
// handler is invoked directly in a test without the auth middleware.
func identityFrom(r *http.Request) authIdentity {
	id, ok := r.Context().Value(identityKey{}).(authIdentity)
	if !ok || id.Username == "" {
		return authIdentity{Username: "admin", Role: "admin"}
	}
	return id
}

type rolePerm uint

const (
	permRead rolePerm = 1 << iota
	permOperate
	permSecurityWrite
	permSecurityApprove
	permAdmin
)

func rolePermission(role string) rolePerm {
	switch role {
	case "admin":
		return permRead | permOperate | permSecurityWrite | permSecurityApprove | permAdmin
	case "security_admin":
		return permRead | permOperate | permSecurityWrite | permSecurityApprove
	case "security_operator":
		return permRead | permOperate | permSecurityWrite
	case "approver":
		return permRead | permSecurityApprove
	case "operator":
		return permRead | permOperate
	case "auditor", "viewer":
		return permRead
	default:
		return permRead
	}
}

// requiredPermission maps the request to the capability it needs. Approval and
// release transitions are high-risk; ordinary security edits need
// security_operator; everything else mutating needs operator.
func requiredPermission(r *http.Request) rolePerm {
	p := r.URL.Path
	read := r.Method == http.MethodGet || r.Method == http.MethodHead
	if strings.HasPrefix(p, "/api/v1/security/users") {
		return permAdmin
	}
	if strings.HasSuffix(p, "/emergency-stop") {
		return permAdmin
	}
	if strings.HasPrefix(p, "/api/v1/security/") {
		if read {
			return permRead
		}
		switch {
		case strings.HasSuffix(p, "/transition") && transitionNeedsApproval(r):
			return permSecurityApprove
		case strings.HasSuffix(p, "/approve"), strings.HasSuffix(p, "/reject"),
			strings.Contains(p, "/releases"), strings.Contains(p, "/release-key"),
			strings.HasSuffix(p, "/gate"):
			return permSecurityApprove
		default:
			return permSecurityWrite
		}
	}
	// System administration: backups hold every table (password hashes, API keys),
	// updates replace the binary, settings and LLM profiles hold credentials, and
	// custom tools, skills, MCP servers and notify channels run code or reach out
	// with stored secrets. These are admin-only, reads included where they expose
	// secrets (backup export).
	if strings.HasPrefix(p, "/api/system/backup") || strings.HasPrefix(p, "/api/update/") ||
		strings.HasPrefix(p, "/api/mcp-server/") {
		return permAdmin
	}
	if !read && (strings.HasPrefix(p, "/api/settings") || strings.HasPrefix(p, "/api/llm") ||
		strings.HasPrefix(p, "/api/tools/custom") || strings.HasPrefix(p, "/api/skills") ||
		strings.HasPrefix(p, "/api/mcp") || strings.HasPrefix(p, "/api/notify/channels") ||
		p == "/api/gc") {
		return permAdmin
	}
	// Intercept/asset policies are security state too. Deciding an individual
	// "ask" stays an operator action; editing the rule set does not.
	if !read && (strings.HasPrefix(p, "/api/asset-intercept/") ||
		(strings.HasPrefix(p, "/api/intercept/") && !strings.Contains(p, "/pending/"))) {
		return permSecurityWrite
	}
	if read {
		return permRead
	}
	return permOperate
}

// transitionNeedsApproval reports whether a rule transition request moves the
// rule to approved or active. The body is restored for the handler.
func transitionNeedsApproval(r *http.Request) bool {
	if r.Body == nil {
		return true
	}
	body, err := io.ReadAll(io.LimitReader(r.Body, 1<<20))
	r.Body = io.NopCloser(bytes.NewReader(body))
	if err != nil {
		return true
	}
	var req struct {
		Status string `json:"status"`
	}
	if json.Unmarshal(body, &req) != nil {
		return true
	}
	switch strings.TrimSpace(req.Status) {
	case db.RuleStatusApproved, db.RuleStatusActive:
		return true
	}
	return false
}

func authorize(r *http.Request, id authIdentity) bool {
	need := requiredPermission(r)
	return rolePermission(id.Role)&need == need
}

// requirePermission is the route-level gate; it runs after requireAuth has
// attached the identity to the request context.
func (s *Server) requirePermission(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		id := identityFrom(r)
		if !authorize(r, id) {
			writeErr(w, http.StatusForbidden, "permission denied for role "+id.Role)
			return
		}
		next.ServeHTTP(w, r)
	})
}

func (id authIdentity) isBuiltinAdmin() bool {
	return strings.EqualFold(id.Username, "ARTEX")
}

// --- user management API (admin only, enforced by requiredPermission) ---

func (s *Server) secListUsers(w http.ResponseWriter, r *http.Request) {
	pg := s.pg(w)
	if pg == nil {
		return
	}
	users, err := pg.ListSecurityUsers()
	if err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	writeJSON(w, 200, map[string]any{"users": users, "roles": db.SecurityRoles, "builtin": "ARTEX"})
}

func (s *Server) secCreateUser(w http.ResponseWriter, r *http.Request) {
	pg := s.pg(w)
	if pg == nil {
		return
	}
	var req struct {
		Username string `json:"username"`
		Password string `json:"password"`
		Role     string `json:"role"`
	}
	if err := decode(r, &req); err != nil {
		writeErr(w, 400, "bad json: "+err.Error())
		return
	}
	req.Username = strings.ToLower(strings.TrimSpace(req.Username))
	if req.Username == "" || req.Username == "artex" {
		writeErr(w, 400, "username is required and ARTEX is reserved")
		return
	}
	if validatePassword(req.Password) != "" {
		writeErr(w, 400, "password must be 8-72 bytes")
		return
	}
	if !db.ValidSecurityRole(req.Role) || (req.Role == "admin" && !identityFrom(r).isBuiltinAdmin()) {
		writeErr(w, 400, "unknown or unauthorized role")
		return
	}
	hash, err := bcrypt.GenerateFromPassword([]byte(req.Password), bcrypt.DefaultCost)
	if err != nil {
		writeErr(w, 500, "password hash failed")
		return
	}
	u, err := pg.CreateSecurityUser(req.Username, string(hash), req.Role)
	if err != nil {
		writeErr(w, 409, err.Error())
		return
	}
	log.Printf("[rbac] user %q created by %q with role %s", u.Username, identityFrom(r).Username, u.Role)
	writeJSON(w, 201, u)
}

func (s *Server) secUpdateUser(w http.ResponseWriter, r *http.Request) {
	pg := s.pg(w)
	if pg == nil {
		return
	}
	id, ok := pathInt(r, "id")
	if !ok || id <= 0 {
		writeErr(w, 400, "bad user id")
		return
	}
	var req struct {
		Role    string `json:"role"`
		Enabled bool   `json:"enabled"`
	}
	if err := decode(r, &req); err != nil {
		writeErr(w, 400, "bad json: "+err.Error())
		return
	}
	if !db.ValidSecurityRole(req.Role) || (req.Role == "admin" && !identityFrom(r).isBuiltinAdmin()) {
		writeErr(w, 400, "unknown or unauthorized role")
		return
	}
	u, err := pg.UpdateSecurityUser(id, req.Role, req.Enabled)
	if err != nil {
		writeErr(w, 409, err.Error())
		return
	}
	log.Printf("[rbac] user %q updated by %q: role=%s enabled=%v", u.Username, identityFrom(r).Username, u.Role, u.Enabled)
	writeJSON(w, 200, u)
}

func (s *Server) secResetUserPassword(w http.ResponseWriter, r *http.Request) {
	pg := s.pg(w)
	if pg == nil {
		return
	}
	id, ok := pathInt(r, "id")
	if !ok || id <= 0 {
		writeErr(w, 400, "bad user id")
		return
	}
	var req struct {
		Password string `json:"password"`
	}
	if err := decode(r, &req); err != nil {
		writeErr(w, 400, "bad json: "+err.Error())
		return
	}
	if validatePassword(req.Password) != "" {
		writeErr(w, 400, "password must be 8-72 bytes")
		return
	}
	hash, err := bcrypt.GenerateFromPassword([]byte(req.Password), bcrypt.DefaultCost)
	if err != nil {
		writeErr(w, 500, "password hash failed")
		return
	}
	if err := pg.SetSecurityUserPassword(id, string(hash)); err != nil {
		writeErr(w, 409, err.Error())
		return
	}
	log.Printf("[rbac] password reset for user id %d by %q", id, identityFrom(r).Username)
	writeJSON(w, 200, map[string]any{"ok": true})
}

func (s *Server) secDeleteUser(w http.ResponseWriter, r *http.Request) {
	pg := s.pg(w)
	if pg == nil {
		return
	}
	id, ok := pathInt(r, "id")
	if !ok || id <= 0 {
		writeErr(w, 400, "bad user id")
		return
	}
	if err := pg.DeleteSecurityUser(id); err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	log.Printf("[rbac] user id %d deleted by %q", id, identityFrom(r).Username)
	writeJSON(w, 200, map[string]any{"deleted": id})
}
