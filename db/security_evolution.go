package db

import (
	"crypto/ed25519"
	"database/sql"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"strings"
	"time"

	"github.com/Autumn-27/artex/security/release"
	"github.com/Autumn-27/artex/security/validation"
)

// SecurityFinding is one security defect or gap worth fixing.
type SecurityFinding struct {
	ID         int64           `json:"id"`
	SourceType string          `json:"source_type"`
	SourceRef  string          `json:"source_ref"`
	DedupeKey  string          `json:"dedupe_key"`
	Severity   string          `json:"severity"`
	Confidence float64         `json:"confidence"`
	Status     string          `json:"status"`
	Title      string          `json:"title"`
	Detail     string          `json:"detail"`
	Evidence   json.RawMessage `json:"evidence"`
	CreatedAt  time.Time       `json:"created_at"`
	UpdatedAt  time.Time       `json:"updated_at"`
}

const securityFindingCols = `id, source_type, source_ref, dedupe_key, severity, confidence,
       status, title, detail, evidence, created_at, updated_at`

func scanSecurityFinding(row interface{ Scan(...any) error }) (SecurityFinding, error) {
	var f SecurityFinding
	var evidence []byte
	err := row.Scan(&f.ID, &f.SourceType, &f.SourceRef, &f.DedupeKey, &f.Severity, &f.Confidence,
		&f.Status, &f.Title, &f.Detail, &evidence, &f.CreatedAt, &f.UpdatedAt)
	f.Evidence = json.RawMessage(evidence)
	return f, err
}

// UpsertSecurityFinding deduplicates by key: re-reporting the same gap refreshes
// its evidence instead of creating a second finding.
func (d *DB) UpsertSecurityFinding(f SecurityFinding) (*SecurityFinding, bool, error) {
	if strings.TrimSpace(f.Title) == "" {
		return nil, false, fmt.Errorf("finding title is required")
	}
	if strings.TrimSpace(f.DedupeKey) == "" {
		return nil, false, fmt.Errorf("finding dedupe_key is required")
	}
	switch f.Severity {
	case "info", "low", "medium", "high", "critical":
	default:
		return nil, false, fmt.Errorf("unknown severity %q", f.Severity)
	}
	if len(f.Evidence) == 0 {
		f.Evidence = json.RawMessage("{}")
	}
	saved, err := scanSecurityFinding(d.QueryRow(`
INSERT INTO sec_findings(tenant_id, source_type, source_ref, dedupe_key, severity, confidence,
                         status, title, detail, evidence)
VALUES ($1,$2,$3,$4,$5,$6,'open',$7,$8,$9)
ON CONFLICT (tenant_id, dedupe_key) DO UPDATE
   SET severity=EXCLUDED.severity, confidence=EXCLUDED.confidence,
       title=EXCLUDED.title, detail=EXCLUDED.detail, evidence=EXCLUDED.evidence
RETURNING `+securityFindingCols,
		DefaultTenant, f.SourceType, f.SourceRef, f.DedupeKey, f.Severity, f.Confidence,
		f.Title, f.Detail, []byte(f.Evidence)))
	if err != nil {
		return nil, false, err
	}
	created := saved.CreatedAt.Equal(saved.UpdatedAt)
	return &saved, created, nil
}

func (d *DB) ListSecurityFindings(status string, limit int) ([]*SecurityFinding, error) {
	if limit <= 0 || limit > 500 {
		limit = 200
	}
	query := `SELECT ` + securityFindingCols + ` FROM sec_findings WHERE tenant_id=$1`
	args := []any{DefaultTenant}
	if status != "" {
		args = append(args, status)
		query += fmt.Sprintf(" AND status=$%d", len(args))
	}
	query += fmt.Sprintf(" ORDER BY id DESC LIMIT %d", limit)
	rows, err := d.Query(query, args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []*SecurityFinding{}
	for rows.Next() {
		f, err := scanSecurityFinding(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, &f)
	}
	return out, rows.Err()
}

func (d *DB) GetSecurityFinding(id int64) (*SecurityFinding, error) {
	f, err := scanSecurityFinding(d.QueryRow(`SELECT `+securityFindingCols+`
FROM sec_findings WHERE tenant_id=$1 AND id=$2`, DefaultTenant, id))
	if err == sql.ErrNoRows {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	return &f, nil
}

// FindingsFromValidationRun turns missed positives and false positives into
// findings. Dedupe is keyed by run+case so re-importing the same run does not
// multiply the findings.
func (d *DB) FindingsFromValidationRun(runID int64) ([]*SecurityFinding, error) {
	report, err := d.ValidationReportForRun(runID)
	if err != nil {
		return nil, err
	}
	out := []*SecurityFinding{}
	for _, c := range report.Cases {
		var (
			title    string
			severity string
		)
		switch {
		case c.Expected && !c.Observed:
			title = "Detection gap: " + c.Name
			severity = "high"
		case !c.Expected && c.Observed:
			title = "False positive: " + c.Name
			severity = "medium"
		default:
			continue
		}
		key := fmt.Sprintf("validation:%d:%d", runID, c.CaseID)
		evidence, _ := json.Marshal(map[string]any{
			"run_id": runID, "case_id": c.CaseID, "case": c.Name,
			"expected_alert": c.Expected, "observed": c.Observed,
			"alert_ref": c.AlertRef, "latency_ms": c.LatencyMs,
			"technique": c.Technique,
		})
		f, _, err := d.UpsertSecurityFinding(SecurityFinding{
			SourceType: "validation", SourceRef: fmt.Sprint(runID), DedupeKey: key,
			Severity: severity, Confidence: 0.8, Title: title,
			Detail:   fmt.Sprintf("case %q: expected alert=%v, observed=%v", c.Name, c.Expected, c.Observed),
			Evidence: evidence,
		})
		if err != nil {
			return out, err
		}
		out = append(out, f)
	}
	return out, nil
}

// UpgradeProposal is one reviewed change proposal.
type UpgradeProposal struct {
	ID            int64      `json:"id"`
	FindingID     int64      `json:"finding_id"`
	Problem       string     `json:"problem"`
	RootCause     string     `json:"root_cause"`
	ChangeSummary string     `json:"change_summary"`
	Risk          string     `json:"risk"`
	TestPlan      string     `json:"test_plan"`
	RollbackPlan  string     `json:"rollback_plan"`
	Status        string     `json:"status"`
	ApprovedBy    string     `json:"approved_by"`
	ApprovedAt    *time.Time `json:"approved_at"`
	CreatedAt     time.Time  `json:"created_at"`
}

const upgradeProposalCols = `id, finding_id, problem, root_cause, change_summary, risk,
       test_plan, rollback_plan, status, approved_by, approved_at, created_at`

func scanUpgradeProposal(row interface{ Scan(...any) error }) (UpgradeProposal, error) {
	var p UpgradeProposal
	err := row.Scan(&p.ID, &p.FindingID, &p.Problem, &p.RootCause, &p.ChangeSummary, &p.Risk,
		&p.TestPlan, &p.RollbackPlan, &p.Status, &p.ApprovedBy, &p.ApprovedAt, &p.CreatedAt)
	return p, err
}

// CreateUpgradeProposal requires the evidence a reviewer needs: a change, a test
// plan and a rollback plan. Without those, "approve" would be a rubber stamp.
func (d *DB) CreateUpgradeProposal(p UpgradeProposal) (*UpgradeProposal, error) {
	finding, err := d.GetSecurityFinding(p.FindingID)
	if err != nil {
		return nil, err
	}
	if finding == nil {
		return nil, fmt.Errorf("finding not found")
	}
	if strings.TrimSpace(p.ChangeSummary) == "" {
		return nil, fmt.Errorf("change_summary is required")
	}
	if strings.TrimSpace(p.TestPlan) == "" {
		return nil, fmt.Errorf("test_plan is required")
	}
	if strings.TrimSpace(p.RollbackPlan) == "" {
		return nil, fmt.Errorf("rollback_plan is required")
	}
	if strings.TrimSpace(p.Problem) == "" {
		p.Problem = finding.Title
	}
	saved, err := scanUpgradeProposal(d.QueryRow(`
INSERT INTO sec_upgrade_proposals(tenant_id, finding_id, problem, root_cause, change_summary,
                                  risk, test_plan, rollback_plan)
VALUES ($1,$2,$3,$4,$5,$6,$7,$8)
RETURNING `+upgradeProposalCols,
		DefaultTenant, p.FindingID, p.Problem, p.RootCause, p.ChangeSummary, p.Risk,
		p.TestPlan, p.RollbackPlan))
	if err != nil {
		return nil, err
	}
	return &saved, nil
}

func (d *DB) ListUpgradeProposals(status string, limit int) ([]*UpgradeProposal, error) {
	if limit <= 0 || limit > 500 {
		limit = 200
	}
	query := `SELECT ` + upgradeProposalCols + ` FROM sec_upgrade_proposals WHERE tenant_id=$1`
	args := []any{DefaultTenant}
	if status != "" {
		args = append(args, status)
		query += fmt.Sprintf(" AND status=$%d", len(args))
	}
	query += fmt.Sprintf(" ORDER BY id DESC LIMIT %d", limit)
	rows, err := d.Query(query, args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []*UpgradeProposal{}
	for rows.Next() {
		p, err := scanUpgradeProposal(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, &p)
	}
	return out, rows.Err()
}

func (d *DB) GetUpgradeProposal(id int64) (*UpgradeProposal, error) {
	p, err := scanUpgradeProposal(d.QueryRow(`SELECT `+upgradeProposalCols+`
FROM sec_upgrade_proposals WHERE tenant_id=$1 AND id=$2`, DefaultTenant, id))
	if err == sql.ErrNoRows {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	return &p, nil
}

// DecideUpgradeProposal approves or rejects a draft proposal.
func (d *DB) DecideUpgradeProposal(id int64, approve bool, actor string) (*UpgradeProposal, error) {
	p, err := d.GetUpgradeProposal(id)
	if err != nil {
		return nil, err
	}
	if p == nil {
		return nil, fmt.Errorf("proposal not found")
	}
	if p.Status != "draft" {
		return nil, fmt.Errorf("proposal is %s, not draft", p.Status)
	}
	status := "rejected"
	if approve {
		status = "approved"
	}
	saved, err := scanUpgradeProposal(d.QueryRow(`
UPDATE sec_upgrade_proposals
SET status=$3, approved_by=CASE WHEN $4 THEN $5 ELSE approved_by END,
    approved_at=CASE WHEN $4 THEN now() ELSE approved_at END
WHERE tenant_id=$1 AND id=$2
RETURNING `+upgradeProposalCols, DefaultTenant, id, status, approve, actor))
	if err != nil {
		return nil, err
	}
	if approve {
		if _, err := d.Exec(`UPDATE sec_findings SET status='accepted' WHERE tenant_id=$1 AND id=$2`,
			DefaultTenant, p.FindingID); err != nil {
			return nil, err
		}
	}
	return &saved, nil
}

// ReleasePackage is a signed release.
type ReleasePackage struct {
	ID           int64           `json:"id"`
	ProposalID   int64           `json:"proposal_id"`
	Version      int             `json:"version"`
	Hash         string          `json:"package_hash"`
	Signature    string          `json:"signature"`
	PublicKey    string          `json:"public_key"`
	Status       string          `json:"status"`
	Payload      json.RawMessage `json:"payload"`
	ReleasedAt   time.Time       `json:"released_at"`
	RolledBackAt *time.Time      `json:"rolled_back_at"`
}

// RegressionGate is one evaluation of the lab suite for a proposal.
type RegressionGate struct {
	ID         int64           `json:"id"`
	ProposalID int64           `json:"proposal_id"`
	Status     string          `json:"status"`
	Total      int             `json:"total"`
	Failed     int             `json:"failed"`
	Failures   json.RawMessage `json:"failures"`
	CreatedAt  time.Time       `json:"created_at"`
}

// EvaluateRegressionGate runs every enabled lab scenario and records the result.
// It runs the suite fresh: a cached "last run" would let a scenario that passed
// weeks ago vouch for a change made today.
func (d *DB) EvaluateRegressionGate(proposalID int64) (*RegressionGate, error) {
	if p, err := d.GetUpgradeProposal(proposalID); err != nil {
		return nil, err
	} else if p == nil {
		return nil, fmt.Errorf("proposal not found")
	}
	runs, err := d.RunAllLabScenarios()
	if err != nil {
		return nil, err
	}
	type failure struct {
		Scenario string `json:"scenario"`
		Status   string `json:"status"`
		Detail   string `json:"detail"`
	}
	failures := []failure{}
	for _, run := range runs {
		if run.Status == "pass" {
			continue
		}
		failures = append(failures, failure{Scenario: run.ScenarioName, Status: run.Status, Detail: run.Detail})
	}
	status := "pass"
	if len(failures) > 0 {
		status = "fail"
	}
	raw, err := json.Marshal(failures)
	if err != nil {
		return nil, err
	}
	var gate RegressionGate
	err = d.QueryRow(`
INSERT INTO sec_regression_gates(tenant_id, proposal_id, status, total, failed, failures)
VALUES ($1,$2,$3,$4,$5,$6)
RETURNING id, proposal_id, status, total, failed, failures, created_at`,
		DefaultTenant, proposalID, status, len(runs), len(failures), raw).
		Scan(&gate.ID, &gate.ProposalID, &gate.Status, &gate.Total, &gate.Failed, &gate.Failures, &gate.CreatedAt)
	if err != nil {
		return nil, err
	}
	return &gate, nil
}

func (d *DB) LastRegressionGate(proposalID int64) (*RegressionGate, error) {
	var gate RegressionGate
	err := d.QueryRow(`
SELECT id, proposal_id, status, total, failed, failures, created_at
FROM sec_regression_gates WHERE tenant_id=$1 AND proposal_id=$2 ORDER BY id DESC LIMIT 1`,
		DefaultTenant, proposalID).
		Scan(&gate.ID, &gate.ProposalID, &gate.Status, &gate.Total, &gate.Failed, &gate.Failures, &gate.CreatedAt)
	if err == sql.ErrNoRows {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	return &gate, nil
}

// CreateReleasePackage signs an approved proposal. Refusing drafts is deliberate:
// a release is the point where a change becomes loadable by a node.
func (d *DB) CreateReleasePackage(proposalID int64, key ed25519.PrivateKey, createdAt time.Time) (*ReleasePackage, error) {
	p, err := d.GetUpgradeProposal(proposalID)
	if err != nil {
		return nil, err
	}
	if p == nil {
		return nil, fmt.Errorf("proposal not found")
	}
	if p.Status != "approved" {
		return nil, fmt.Errorf("proposal is %s; approve it before releasing", p.Status)
	}
	var version int
	if err := d.QueryRow(`SELECT COALESCE(max(version),0)+1 FROM sec_release_packages WHERE tenant_id=$1`,
		DefaultTenant).Scan(&version); err != nil {
		return nil, err
	}
	payload := release.Payload{
		ProposalID: p.ID, FindingID: p.FindingID, Version: version,
		ChangeSummary: p.ChangeSummary, TestPlan: p.TestPlan, RollbackPlan: p.RollbackPlan,
		CreatedAt: createdAt.UTC().Format(time.RFC3339),
	}
	// Freeze the active rule bodies into the signed payload. Without this the
	// package names a version but carries nothing a node could install.
	if payload.Rules, err = d.activeRuleSnapshots(); err != nil {
		return nil, err
	}
	// Regression gate: a change that breaks a safety scenario is not shippable.
	gate, err := d.EvaluateRegressionGate(proposalID)
	if err != nil {
		return nil, err
	}
	if gate.Status != "pass" {
		return nil, fmt.Errorf("regression gate failed: %d/%d scenarios failing (%s)",
			gate.Failed, gate.Total, string(gate.Failures))
	}
	hash, err := release.Hash(payload)
	if err != nil {
		return nil, err
	}
	sig, err := release.Sign(key, payload)
	if err != nil {
		return nil, err
	}
	payloadRaw, err := release.Canonical(payload)
	if err != nil {
		return nil, err
	}
	// The node refuses anything above release.MaxPackageBytes. Refusing here,
	// at signing time, keeps the two sides from disagreeing about what is
	// installable and tells the operator which rule set is too large.
	if len(payloadRaw) > release.MaxPackageBytes {
		return nil, fmt.Errorf("release payload is %d bytes, above the %d-byte node limit",
			len(payloadRaw), release.MaxPackageBytes)
	}
	pub := hex.EncodeToString(key.Public().(ed25519.PublicKey))
	var pkg ReleasePackage
	err = d.QueryRow(`
INSERT INTO sec_release_packages(tenant_id, proposal_id, version, package_hash, signature, public_key, payload, released_at)
VALUES ($1,$2,$3,$4,$5,$6,$7,$8)
RETURNING id, proposal_id, version, package_hash, signature, public_key, payload, status, released_at, rolled_back_at`,
		DefaultTenant, proposalID, version, hash, sig, pub, payloadRaw, createdAt.UTC()).
		Scan(&pkg.ID, &pkg.ProposalID, &pkg.Version, &pkg.Hash, &pkg.Signature, &pkg.PublicKey,
			&pkg.Payload, &pkg.Status, &pkg.ReleasedAt, &pkg.RolledBackAt)
	if err != nil {
		return nil, err
	}
	if _, err := d.Exec(`UPDATE sec_upgrade_proposals SET status='released' WHERE tenant_id=$1 AND id=$2`,
		DefaultTenant, proposalID); err != nil {
		return nil, err
	}
	if _, err := d.Exec(`UPDATE sec_findings SET status='fixed'
WHERE tenant_id=$1 AND id=$2`, DefaultTenant, p.FindingID); err != nil {
		return nil, err
	}
	return &pkg, nil
}

// activeRuleSnapshots copies the body of every active rule. The release is a
// point-in-time image: a later edit to a rule must not change what this
// package installs, which is why the content is inlined rather than referenced.
func (d *DB) activeRuleSnapshots() ([]release.RuleSnapshot, error) {
	rows, err := d.Query(`
SELECT r.id, r.external_id, r.format, r.name, r.severity, r.current_version, v.content_hash, v.content
FROM sec_detection_rules r
JOIN sec_rule_versions v ON v.rule_id = r.id AND v.version = r.current_version
WHERE r.tenant_id=$1 AND r.status='active'
ORDER BY r.id`, DefaultTenant)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []release.RuleSnapshot{}
	for rows.Next() {
		var s release.RuleSnapshot
		if err := rows.Scan(&s.RuleID, &s.ExternalID, &s.Format, &s.Name, &s.Severity,
			&s.Version, &s.ContentHash, &s.Content); err != nil {
			return nil, err
		}
		out = append(out, s)
	}
	return out, rows.Err()
}

func (d *DB) ListReleasePackages(limit int) ([]*ReleasePackage, error) {
	if limit <= 0 || limit > 500 {
		limit = 200
	}
	rows, err := d.Query(`
SELECT id, proposal_id, version, package_hash, signature, public_key, payload, status, released_at, rolled_back_at
FROM sec_release_packages WHERE tenant_id=$1 ORDER BY version DESC LIMIT $2`, DefaultTenant, limit)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []*ReleasePackage{}
	for rows.Next() {
		var pkg ReleasePackage
		var payload []byte
		if err := rows.Scan(&pkg.ID, &pkg.ProposalID, &pkg.Version, &pkg.Hash, &pkg.Signature,
			&pkg.PublicKey, &payload, &pkg.Status, &pkg.ReleasedAt, &pkg.RolledBackAt); err != nil {
			return nil, err
		}
		pkg.Payload = json.RawMessage(payload)
		out = append(out, &pkg)
	}
	return out, rows.Err()
}

func (d *DB) GetReleasePackage(id int64) (*ReleasePackage, error) {
	var pkg ReleasePackage
	var payload []byte
	err := d.QueryRow(`
SELECT id, proposal_id, version, package_hash, signature, public_key, payload, status, released_at, rolled_back_at
FROM sec_release_packages WHERE tenant_id=$1 AND id=$2`, DefaultTenant, id).
		Scan(&pkg.ID, &pkg.ProposalID, &pkg.Version, &pkg.Hash, &pkg.Signature,
			&pkg.PublicKey, &payload, &pkg.Status, &pkg.ReleasedAt, &pkg.RolledBackAt)
	if err == sql.ErrNoRows {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	pkg.Payload = json.RawMessage(payload)
	return &pkg, nil
}

// RollbackRelease marks a package rolled_back and returns the newest remaining
// released package, which is the version a node should load next.
func (d *DB) RollbackRelease(id int64) (*ReleasePackage, *ReleasePackage, error) {
	pkg, err := d.GetReleasePackage(id)
	if err != nil {
		return nil, nil, err
	}
	if pkg == nil {
		return nil, nil, fmt.Errorf("release not found")
	}
	if pkg.Status != "released" {
		return nil, nil, fmt.Errorf("release is already %s", pkg.Status)
	}
	if _, err := d.Exec(`UPDATE sec_release_packages SET status='rolled_back', rolled_back_at=now()
WHERE tenant_id=$1 AND id=$2`, DefaultTenant, id); err != nil {
		return nil, nil, err
	}
	var previous ReleasePackage
	var prevPayload []byte
	err = d.QueryRow(`
SELECT id, proposal_id, version, package_hash, signature, public_key, payload, status, released_at, rolled_back_at
FROM sec_release_packages
WHERE tenant_id=$1 AND status='released' AND version < $2
ORDER BY version DESC LIMIT 1`, DefaultTenant, pkg.Version).
		Scan(&previous.ID, &previous.ProposalID, &previous.Version, &previous.Hash, &previous.Signature,
			&previous.PublicKey, &prevPayload, &previous.Status, &previous.ReleasedAt, &previous.RolledBackAt)
	if err == sql.ErrNoRows {
		return pkg, nil, nil
	}
	if err != nil {
		return nil, nil, err
	}
	previous.Payload = json.RawMessage(prevPayload)
	rolled, err := d.GetReleasePackage(id)
	return rolled, &previous, err
}

// ValidationReportForRun is declared in security_validation.go; this alias keeps
// the evolution code readable without importing the validation package's types.
var _ = validation.CaseResult{}

// ReleaseChange is one field that differs between two releases.
type ReleaseChange struct {
	Field string `json:"field"`
	From  string `json:"from"`
	To    string `json:"to"`
}

// ReleaseDiff compares a release with the immediately previous version. It
// compares the *signed* payloads, so the diff reflects exactly what each node
// would verify — not the proposal's current, editable text.
type ReleaseDiff struct {
	From *ReleasePackage `json:"from"`
	To   *ReleasePackage `json:"to"`
	// FromAvailable is false for a release created before payloads were stored;
	// the diff then compares nothing rather than inventing a baseline.
	FromAvailable bool            `json:"from_available"`
	Changes       []ReleaseChange `json:"changes"`
}

func (d *DB) ReleaseDiff(id int64) (*ReleaseDiff, error) {
	to, err := d.GetReleasePackage(id)
	if err != nil {
		return nil, err
	}
	if to == nil {
		return nil, fmt.Errorf("release not found")
	}
	var from ReleasePackage
	var prevPayload []byte
	err = d.QueryRow(`
SELECT id, proposal_id, version, package_hash, signature, public_key, payload, status, released_at, rolled_back_at
FROM sec_release_packages WHERE tenant_id=$1 AND version < $2
ORDER BY version DESC LIMIT 1`, DefaultTenant, to.Version).
		Scan(&from.ID, &from.ProposalID, &from.Version, &from.Hash, &from.Signature,
			&from.PublicKey, &prevPayload, &from.Status, &from.ReleasedAt, &from.RolledBackAt)
	if err == sql.ErrNoRows {
		from = ReleasePackage{}
	} else if err != nil {
		return nil, err
	} else {
		from.Payload = json.RawMessage(prevPayload)
	}

	diff := &ReleaseDiff{To: to, Changes: []ReleaseChange{}}
	if from.ID == 0 {
		return diff, nil
	}
	diff.From = &from
	if len(from.Payload) == 0 || string(from.Payload) == "{}" {
		return diff, nil
	}
	diff.FromAvailable = true
	var a, b release.Payload
	if err := json.Unmarshal(from.Payload, &a); err != nil {
		return nil, fmt.Errorf("previous release payload is corrupt: %w", err)
	}
	if err := json.Unmarshal(to.Payload, &b); err != nil {
		return nil, fmt.Errorf("release payload is corrupt: %w", err)
	}
	add := func(field, x, y string) {
		if x != y {
			diff.Changes = append(diff.Changes, ReleaseChange{Field: field, From: x, To: y})
		}
	}
	add("change_summary", a.ChangeSummary, b.ChangeSummary)
	add("test_plan", a.TestPlan, b.TestPlan)
	add("rollback_plan", a.RollbackPlan, b.RollbackPlan)
	add("finding_id", fmt.Sprint(a.FindingID), fmt.Sprint(b.FindingID))
	return diff, nil
}
