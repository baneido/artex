package server

import (
	"encoding/json"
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
	case "", "draft", "approved", "rejected", "released":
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
	if s.m == nil || s.m.releaseKey == nil {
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
	pkg, err := pg.CreateReleasePackage(req.ProposalID, s.m.releaseKey, time.Now())
	if err != nil {
		writeErr(w, 409, err.Error())
		return
	}
	writeJSON(w, 201, pkg)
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
	proposal, err := pg.GetUpgradeProposal(pkg.ProposalID)
	if err != nil || proposal == nil {
		writeErr(w, 500, "proposal for this release is missing")
		return
	}
	payload := release.Payload{
		ProposalID: proposal.ID, FindingID: proposal.FindingID, Version: pkg.Version,
		ChangeSummary: proposal.ChangeSummary, TestPlan: proposal.TestPlan,
		RollbackPlan: proposal.RollbackPlan,
	}
	// The signed timestamp is part of the payload; recover it from the release row
	// so verification does not depend on a client-supplied value.
	payload.CreatedAt = pkg.ReleasedAt.UTC().Format(time.RFC3339)
	if err := release.Verify(pkg.PublicKey, pkg.Signature, payload); err != nil {
		writeJSON(w, 200, map[string]any{"valid": false, "reason": err.Error()})
		return
	}
	hash, _ := release.Hash(payload)
	if hash != pkg.Hash {
		writeJSON(w, 200, map[string]any{"valid": false, "reason": "package hash mismatch"})
		return
	}
	writeJSON(w, 200, map[string]any{"valid": true, "version": pkg.Version})
}
