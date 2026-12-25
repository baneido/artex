package server

import (
	"encoding/json"
	"fmt"
	"net/http"
	"strings"
	"time"

	"github.com/Autumn-27/artex/db"
	"github.com/Autumn-27/artex/security/release"
)

// GET /api/v1/security/findings?status=
func (s *Server) secListFindings(w http.ResponseWriter, r *http.Request) {
	pg := s.pg(w)
	if pg == nil {
		return
	}
	status := strings.TrimSpace(r.URL.Query().Get("status"))
	switch status {
	case "", "open", "accepted", "fixed", "dismissed":
	default:
		writeErr(w, 400, "unknown status: "+status)
		return
	}
	findings, err := pg.ListSecurityFindings(status, atoiDefault(r.URL.Query().Get("limit"), 200))
	if err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	writeJSON(w, 200, map[string]any{"findings": findings})
}

// POST /api/v1/security/findings
func (s *Server) secCreateFinding(w http.ResponseWriter, r *http.Request) {
	pg := s.pg(w)
	if pg == nil {
		return
	}
	var req struct {
		Title      string          `json:"title"`
		Detail     string          `json:"detail"`
		Severity   string          `json:"severity"`
		Confidence *float64        `json:"confidence"`
		SourceType string          `json:"source_type"`
		SourceRef  string          `json:"source_ref"`
		DedupeKey  string          `json:"dedupe_key"`
		Evidence   json.RawMessage `json:"evidence"`
	}
	if err := decode(r, &req); err != nil {
		writeErr(w, 400, "bad json: "+err.Error())
		return
	}
	if req.SourceType == "" {
		req.SourceType = "manual"
	}
	if req.DedupeKey == "" {
		req.DedupeKey = "manual:" + strings.ToLower(req.Title)
	}
	confidence := 0.5
	if req.Confidence != nil {
		confidence = *req.Confidence
	}
	finding, created, err := pg.UpsertSecurityFinding(db.SecurityFinding{
		SourceType: req.SourceType, SourceRef: req.SourceRef, DedupeKey: req.DedupeKey,
		Severity: req.Severity, Confidence: confidence, Title: req.Title,
		Detail: req.Detail, Evidence: req.Evidence,
	})
	if err != nil {
		writeErr(w, 400, err.Error())
		return
	}
	code := 200
	if created {
		code = 201
	}
	writeJSON(w, code, finding)
}

// POST /api/v1/security/findings/from-validation/{runID}
func (s *Server) secFindingsFromValidation(w http.ResponseWriter, r *http.Request) {
	pg := s.pg(w)
	if pg == nil {
		return
	}
	id, ok := pathInt(r, "runID")
	if !ok || id <= 0 {
		writeErr(w, 400, "bad run id")
		return
	}
	findings, err := pg.FindingsFromValidationRun(id)
	if err != nil {
		writeErr(w, 400, err.Error())
		return
	}
	writeJSON(w, 201, map[string]any{"findings": findings, "created": len(findings)})
}

// GET /api/v1/security/proposals?status=
func (s *Server) secListProposals(w http.ResponseWriter, r *http.Request) {
	pg := s.pg(w)
	if pg == nil {
		return
	}
	status := strings.TrimSpace(r.URL.Query().Get("status"))
	switch status {
	case "", "draft", "pending_approval", "approved", "rejected", "released":
	default:
		writeErr(w, 400, "unknown status: "+status)
		return
	}
	proposals, err := pg.ListUpgradeProposals(status, atoiDefault(r.URL.Query().Get("limit"), 200))
	if err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	writeJSON(w, 200, map[string]any{"proposals": proposals})
}

// POST /api/v1/security/proposals
func (s *Server) secCreateProposal(w http.ResponseWriter, r *http.Request) {
	pg := s.pg(w)
	if pg == nil {
		return
	}
	var req db.UpgradeProposal
	if err := decode(r, &req); err != nil {
		writeErr(w, 400, "bad json: "+err.Error())
		return
	}
	req.CreatedBy = securityActor(r)
	saved, err := pg.CreateUpgradeProposal(req)
	if err != nil {
		writeErr(w, 400, err.Error())
		return
	}
	writeJSON(w, 201, saved)
}

// POST /api/v1/security/proposals/{id}/approve  |  /reject
func (s *Server) secDecideProposal(w http.ResponseWriter, r *http.Request) {
	pg := s.pg(w)
	if pg == nil {
		return
	}
	id, ok := pathInt(r, "id")
	if !ok || id <= 0 {
		writeErr(w, 400, "bad proposal id")
		return
	}
	approve := strings.HasSuffix(r.URL.Path, "/approve")
	saved, err := pg.DecideUpgradeProposal(id, approve, securityActor(r))
	if err != nil {
		writeErr(w, 409, err.Error())
		return
	}
	writeJSON(w, 200, saved)
}

// POST /api/v1/security/releases
func (s *Server) secCreateRelease(w http.ResponseWriter, r *http.Request) {
	pg := s.pg(w)
	if pg == nil {
		return
	}
	if s.m == nil {
		writeErr(w, 503, "release signing key is unavailable")
		return
	}
	var req struct {
		ProposalID int64 `json:"proposal_id"`
	}
	if err := decode(r, &req); err != nil {
		writeErr(w, 400, "bad json: "+err.Error())
		return
	}
	key, nextPublicKey := s.m.releaseSigningKeys()
	if key == nil {
		writeErr(w, 503, "release signing key is unavailable")
		return
	}
	pkg, err := pg.CreateReleasePackage(req.ProposalID, key, nextPublicKey, time.Now())
	if err != nil {
		writeErr(w, 409, err.Error())
		return
	}
	writeJSON(w, 201, pkg)
}

// GET /api/v1/security/release-key
// Shows the current signing key and the successor announced in new packages.
func (s *Server) secGetReleaseKey(w http.ResponseWriter, r *http.Request) {
	pg := s.pg(w)
	if pg == nil || s.m == nil {
		return
	}
	current, next := s.m.releaseKeyStatus()
	currentFP, err := release.Fingerprint(current)
	if err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	nextFP, err := release.Fingerprint(next)
	if err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	rotations, err := pg.ListReleaseKeyRotations(20)
	if err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	writeJSON(w, 200, map[string]any{
		"current_public_key":  current,
		"next_public_key":     next,
		"current_fingerprint": currentFP,
		"next_fingerprint":    nextFP,
		"rotations":           rotations,
	})
}

// POST /api/v1/security/release-key/rotate
// Promotes the announced successor. Nodes that pinned the announced key accept
// the packages that follow without a trust gap.
func (s *Server) secRotateReleaseKey(w http.ResponseWriter, r *http.Request) {
	if s.m == nil {
		writeErr(w, 503, "release signing key is unavailable")
		return
	}
	current, next, err := s.m.rotateReleaseKey(securityActor(r))
	if err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	currentFP, _ := release.Fingerprint(current)
	nextFP, _ := release.Fingerprint(next)
	writeJSON(w, 200, map[string]any{
		"current_public_key":  current,
		"next_public_key":     next,
		"current_fingerprint": currentFP,
		"next_fingerprint":    nextFP,
	})
}

// GET /api/v1/security/releases
func (s *Server) secListReleases(w http.ResponseWriter, r *http.Request) {
	pg := s.pg(w)
	if pg == nil {
		return
	}
	pkgs, err := pg.ListReleasePackages(atoiDefault(r.URL.Query().Get("limit"), 200))
	if err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	writeJSON(w, 200, map[string]any{"releases": pkgs})
}

// POST /api/v1/security/releases/{id}/rollback
func (s *Server) secRollbackRelease(w http.ResponseWriter, r *http.Request) {
	pg := s.pg(w)
	if pg == nil {
		return
	}
	id, ok := pathInt(r, "id")
	if !ok || id <= 0 {
		writeErr(w, 400, "bad release id")
		return
	}
	rolled, previous, err := pg.RollbackRelease(id)
	if err != nil {
		writeErr(w, 409, err.Error())
		return
	}
	writeJSON(w, 200, map[string]any{"rolled_back": rolled, "current": previous})
}

// GET /api/v1/security/releases/{id}/verify
func (s *Server) secVerifyRelease(w http.ResponseWriter, r *http.Request) {
	pg := s.pg(w)
	if pg == nil {
		return
	}
	id, ok := pathInt(r, "id")
	if !ok || id <= 0 {
		writeErr(w, 400, "bad release id")
		return
	}
	pkg, err := pg.GetReleasePackage(id)
	if err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	if pkg == nil {
		writeErr(w, 404, "release not found")
		return
	}
	// Verify against the payload stored at release time. Rebuilding it from the
	// proposal would break verification whenever a reviewer legitimately edits
	// the proposal afterwards, and would let an edit pass unnoticed.
	var payload release.Payload
	if isEmptyPayload(pkg.Payload) {
		writeErr(w, 500, "release payload is missing")
		return
	}
	if err := json.Unmarshal(pkg.Payload, &payload); err != nil {
		writeErr(w, 500, "release payload is corrupt")
		return
	}
	if err := release.Verify(pkg.PublicKey, pkg.Signature, payload); err != nil {
		writeJSON(w, 200, map[string]any{"valid": false, "reason": err.Error()})
		return
	}
	hash, err := release.Hash(payload)
	if err != nil {
		writeErr(w, 500, "cannot hash release payload")
		return
	}
	if hash != pkg.Hash {
		writeJSON(w, 200, map[string]any{"valid": false, "reason": "package hash mismatch"})
		return
	}
	writeJSON(w, 200, map[string]any{"valid": true, "version": pkg.Version})
}

// GET /api/v1/security/releases/{id}/diff
func (s *Server) secReleaseDiff(w http.ResponseWriter, r *http.Request) {
	pg := s.pg(w)
	if pg == nil {
		return
	}
	id, ok := pathInt(r, "id")
	if !ok || id <= 0 {
		writeErr(w, 400, "bad release id")
		return
	}
	diff, err := pg.ReleaseDiff(id)
	if err != nil {
		writeErr(w, 404, err.Error())
		return
	}
	writeJSON(w, 200, diff)
}

// GET /api/v1/security/releases/{id}/package
// The downloadable, verifiable form a node installs: payload bytes, signature,
// public key and hash, all taken from the stored release row.
func (s *Server) secReleasePackage(w http.ResponseWriter, r *http.Request) {
	pg := s.pg(w)
	if pg == nil {
		return
	}
	id, ok := pathInt(r, "id")
	if !ok || id <= 0 {
		writeErr(w, 400, "bad release id")
		return
	}
	pkg, err := pg.GetReleasePackage(id)
	if err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	if pkg == nil {
		writeErr(w, 404, "release not found")
		return
	}
	if isEmptyPayload(pkg.Payload) {
		writeErr(w, 409, "release predates stored payloads and cannot be loaded")
		return
	}
	w.Header().Set("Content-Disposition", fmt.Sprintf(`attachment; filename="artex-release-v%d.json"`, pkg.Version))
	writeJSON(w, 200, release.Package{
		Payload: pkg.Payload, Signature: pkg.Signature, PublicKey: pkg.PublicKey, PackageHash: pkg.Hash,
	})
}

// isEmptyPayload reports the stored '{}' default left on releases created before
// payloads were recorded. Such a release has nothing to verify or install and
// must not be mistaken for a package whose signature simply does not match.
func isEmptyPayload(raw json.RawMessage) bool {
	trimmed := strings.TrimSpace(string(raw))
	return trimmed == "" || trimmed == "{}" || trimmed == "null"
}

// POST /api/v1/security/proposals/{id}/gate
// Evaluates the regression gate without cutting a release, so a reviewer can see
// the suite state before approving.
func (s *Server) secRunRegressionGate(w http.ResponseWriter, r *http.Request) {
	pg := s.pg(w)
	if pg == nil {
		return
	}
	id, ok := pathInt(r, "id")
	if !ok || id <= 0 {
		writeErr(w, 400, "bad proposal id")
		return
	}
	gate, err := pg.EvaluateRegressionGate(id)
	if err != nil {
		writeErr(w, 400, err.Error())
		return
	}
	writeJSON(w, 200, gate)
}

// GET /api/v1/security/proposals/{id}/gate
func (s *Server) secGetRegressionGate(w http.ResponseWriter, r *http.Request) {
	pg := s.pg(w)
	if pg == nil {
		return
	}
	id, ok := pathInt(r, "id")
	if !ok || id <= 0 {
		writeErr(w, 400, "bad proposal id")
		return
	}
	gate, err := pg.LastRegressionGate(id)
	if err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	writeJSON(w, 200, map[string]any{"gate": gate})
}
