package db

import (
	"database/sql"
	"fmt"
	"strings"
	"time"

	"github.com/Autumn-27/artex/security/validation"
)

// ValidationPlan is an authorized test plan. `asset_scope` and `stop_conditions`
// are recorded for the operator and the audit trail; this build never sends
// traffic to a third party, so there is no runtime scope enforcement here.
type ValidationPlan struct {
	ID             int64      `json:"id"`
	Name           string     `json:"name"`
	Owner          string     `json:"owner"`
	AssetScope     string     `json:"asset_scope"`
	WindowStart    *time.Time `json:"window_start"`
	WindowEnd      *time.Time `json:"window_end"`
	StopConditions string     `json:"stop_conditions"`
	Status         string     `json:"status"`
	CreatedBy      string     `json:"created_by"`
	ApprovedBy     string     `json:"approved_by"`
	ApprovedAt     *time.Time `json:"approved_at"`
	CreatedAt      time.Time  `json:"created_at"`
	UpdatedAt      time.Time  `json:"updated_at"`
}

const validationPlanCols = `id, name, owner, asset_scope, window_start, window_end,
       stop_conditions, status, created_by, approved_by, approved_at, created_at, updated_at`

func scanValidationPlan(row interface{ Scan(...any) error }) (ValidationPlan, error) {
	var p ValidationPlan
	err := row.Scan(&p.ID, &p.Name, &p.Owner, &p.AssetScope, &p.WindowStart, &p.WindowEnd,
		&p.StopConditions, &p.Status, &p.CreatedBy, &p.ApprovedBy, &p.ApprovedAt, &p.CreatedAt, &p.UpdatedAt)
	return p, err
}

// CreateValidationPlan stores a draft plan. The window is validated when the
// plan is approved, so a draft can still be edited.
func (d *DB) CreateValidationPlan(p ValidationPlan) (*ValidationPlan, error) {
	p.Name = strings.TrimSpace(p.Name)
	if p.Name == "" {
		return nil, fmt.Errorf("plan name is required")
	}
	saved, err := scanValidationPlan(d.QueryRow(`
INSERT INTO sec_validation_plans(tenant_id, name, owner, asset_scope, window_start,
                                 window_end, stop_conditions, created_by)
VALUES ($1,$2,$3,$4,$5,$6,$7,$8)
RETURNING `+validationPlanCols,
		DefaultTenant, p.Name, p.Owner, p.AssetScope, p.WindowStart, p.WindowEnd, p.StopConditions, p.CreatedBy))
	if err != nil {
		return nil, err
	}
	return &saved, nil
}

func (d *DB) ListValidationPlans() ([]*ValidationPlan, error) {
	rows, err := d.Query(`SELECT `+validationPlanCols+`
FROM sec_validation_plans WHERE tenant_id=$1 ORDER BY id DESC`, DefaultTenant)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []*ValidationPlan{}
	for rows.Next() {
		p, err := scanValidationPlan(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, &p)
	}
	return out, rows.Err()
}

func (d *DB) GetValidationPlan(id int64) (*ValidationPlan, error) {
	p, err := scanValidationPlan(d.QueryRow(`SELECT `+validationPlanCols+`
FROM sec_validation_plans WHERE tenant_id=$1 AND id=$2`, DefaultTenant, id))
	if err == sql.ErrNoRows {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	return &p, nil
}

// ApproveValidationPlan requires a complete plan: owner, a non-empty stop
// condition and a valid window. A plan without those is exactly the kind of
// "authorized" test that later turns out not to be authorized.
func (d *DB) ApproveValidationPlan(id int64, actor string) (*ValidationPlan, error) {
	plan, err := d.GetValidationPlan(id)
	if err != nil {
		return nil, err
	}
	if plan == nil {
		return nil, fmt.Errorf("validation plan not found")
	}
	if plan.Status != "draft" && plan.Status != "pending_approval" {
		return nil, fmt.Errorf("plan is %s, not awaiting approval", plan.Status)
	}
	if strings.TrimSpace(plan.Owner) == "" {
		return nil, fmt.Errorf("plan has no owner")
	}
	if strings.TrimSpace(plan.StopConditions) == "" {
		return nil, fmt.Errorf("plan has no stop conditions")
	}
	if plan.WindowStart == nil || plan.WindowEnd == nil || !plan.WindowEnd.After(*plan.WindowStart) {
		return nil, fmt.Errorf("plan window is missing or inverted")
	}
	if n, err := d.countValidationCases(id); err != nil {
		return nil, err
	} else if n == 0 {
		return nil, fmt.Errorf("plan has no cases")
	}
	dual, err := d.DualApprovalRequired()
	if err != nil {
		return nil, err
	}
	if dual {
		if plan.CreatedBy != "" && strings.EqualFold(plan.CreatedBy, actor) {
			return nil, fmt.Errorf("the author cannot approve their own plan; a second approver is required")
		}
		if plan.Status == "pending_approval" && strings.EqualFold(plan.ApprovedBy, actor) {
			return nil, fmt.Errorf("a second, different approver is required")
		}
		votes, err := d.RecordApproval("validation_plan", id, actor, true, "")
		if err != nil {
			return nil, err
		}
		if votes < 2 {
			return d.setValidationPlanStatus(id, "pending_approval", actor)
		}
		return d.setValidationPlanStatus(id, "approved", actor)
	}
	if _, err := d.RecordApproval("validation_plan", id, actor, true, ""); err != nil {
		return nil, err
	}
	return d.setValidationPlanStatus(id, "approved", actor)
}

func (d *DB) setValidationPlanStatus(id int64, status, actor string) (*ValidationPlan, error) {
	saved, err := scanValidationPlan(d.QueryRow(`
UPDATE sec_validation_plans SET status=$3, approved_by=$4, approved_at=now()
WHERE tenant_id=$1 AND id=$2 RETURNING `+validationPlanCols, DefaultTenant, id, status, actor))
	if err != nil {
		return nil, err
	}
	return &saved, nil
}

func (d *DB) countValidationCases(planID int64) (int, error) {
	var n int
	err := d.QueryRow(`SELECT count(*) FROM sec_validation_cases WHERE tenant_id=$1 AND plan_id=$2`,
		DefaultTenant, planID).Scan(&n)
	return n, err
}

// ValidationCase is one test case in a plan.
type ValidationCase struct {
	ID            int64  `json:"id"`
	PlanID        int64  `json:"plan_id"`
	Name          string `json:"name"`
	Technique     string `json:"technique"`
	ExpectedAlert bool   `json:"expected_alert"`
}

func (d *DB) AddValidationCase(planID int64, name, technique string, expectedAlert bool) (*ValidationCase, error) {
	name = strings.TrimSpace(name)
	if name == "" {
		return nil, fmt.Errorf("case name is required")
	}
	var c ValidationCase
	err := d.QueryRow(`
INSERT INTO sec_validation_cases(tenant_id, plan_id, name, technique, expected_alert)
VALUES ($1,$2,$3,$4,$5)
RETURNING id, plan_id, name, technique, expected_alert`,
		DefaultTenant, planID, name, technique, expectedAlert).
		Scan(&c.ID, &c.PlanID, &c.Name, &c.Technique, &c.ExpectedAlert)
	if err != nil {
		if isUniqueViolation(err) {
			return nil, fmt.Errorf("case %q already exists in this plan", name)
		}
		return nil, err
	}
	return &c, nil
}

func (d *DB) ListValidationCases(planID int64) ([]*ValidationCase, error) {
	rows, err := d.Query(`
SELECT id, plan_id, name, technique, expected_alert
FROM sec_validation_cases WHERE tenant_id=$1 AND plan_id=$2 ORDER BY id`,
		DefaultTenant, planID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []*ValidationCase{}
	for rows.Next() {
		var c ValidationCase
		if err := rows.Scan(&c.ID, &c.PlanID, &c.Name, &c.Technique, &c.ExpectedAlert); err != nil {
			return nil, err
		}
		out = append(out, &c)
	}
	return out, rows.Err()
}

// ValidationRun is one execution of an approved plan.
type ValidationRun struct {
	ID         int64      `json:"id"`
	PlanID     int64      `json:"plan_id"`
	Status     string     `json:"status"`
	StartedAt  time.Time  `json:"started_at"`
	FinishedAt *time.Time `json:"finished_at"`
	Notes      string     `json:"notes"`
}

// StartValidationRun refuses a plan that is not approved. That is the one hard
// gate left in this phase: an unapproved plan has no owner/window/stop condition.
func (d *DB) StartValidationRun(planID int64) (*ValidationRun, error) {
	plan, err := d.GetValidationPlan(planID)
	if err != nil {
		return nil, err
	}
	if plan == nil {
		return nil, fmt.Errorf("validation plan not found")
	}
	// A completed plan may be run again: that re-run is the evidence a release
	// gate needs before shipping a fix for a missed case. Cancelled plans stay
	// closed because their stop condition has already been exercised.
	if plan.Status != "approved" && plan.Status != "running" && plan.Status != "completed" {
		return nil, fmt.Errorf("plan is %s; approve it before running", plan.Status)
	}
	if plan.WindowEnd != nil && time.Now().After(*plan.WindowEnd) {
		return nil, fmt.Errorf("plan window has ended")
	}
	var run ValidationRun
	err = d.QueryRow(`
INSERT INTO sec_validation_runs(tenant_id, plan_id) VALUES ($1,$2)
RETURNING id, plan_id, status, started_at, finished_at, notes`, DefaultTenant, planID).
		Scan(&run.ID, &run.PlanID, &run.Status, &run.StartedAt, &run.FinishedAt, &run.Notes)
	if err != nil {
		return nil, err
	}
	if _, err := d.Exec(`UPDATE sec_validation_plans SET status='running' WHERE tenant_id=$1 AND id=$2`,
		DefaultTenant, planID); err != nil {
		return nil, err
	}
	return &run, nil
}

// CancelValidationRun stops a running test. A cancellation must say why: the
// stop condition is part of the evidence trail, and an unexplained stop is
// indistinguishable from a crash. Results collected so far are kept.
func (d *DB) CancelValidationRun(runID int64, reason string) (*ValidationRun, error) {
	reason = strings.TrimSpace(reason)
	if reason == "" {
		return nil, fmt.Errorf("a cancellation reason is required")
	}
	run, err := d.GetValidationRun(runID)
	if err != nil {
		return nil, err
	}
	if run == nil {
		return nil, fmt.Errorf("validation run not found")
	}
	if run.Status != "running" {
		return nil, fmt.Errorf("run is %s, not running", run.Status)
	}
	tx, err := d.Begin()
	if err != nil {
		return nil, err
	}
	defer tx.Rollback() //nolint:errcheck
	if _, err := tx.Exec(`
UPDATE sec_validation_runs SET status='cancelled', finished_at=now(), notes=$3
WHERE tenant_id=$1 AND id=$2`, DefaultTenant, runID, reason); err != nil {
		return nil, err
	}
	if _, err := tx.Exec(`UPDATE sec_validation_plans SET status='cancelled'
WHERE tenant_id=$1 AND id=$2`, DefaultTenant, run.PlanID); err != nil {
		return nil, err
	}
	if err := tx.Commit(); err != nil {
		return nil, err
	}
	return d.GetValidationRun(runID)
}

func (d *DB) GetValidationRun(id int64) (*ValidationRun, error) {
	var run ValidationRun
	err := d.QueryRow(`
SELECT id, plan_id, status, started_at, finished_at, notes
FROM sec_validation_runs WHERE tenant_id=$1 AND id=$2`, DefaultTenant, id).
		Scan(&run.ID, &run.PlanID, &run.Status, &run.StartedAt, &run.FinishedAt, &run.Notes)
	if err == sql.ErrNoRows {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	return &run, nil
}

// ImportedResult is one observed outcome supplied by the operator.
type ImportedResult struct {
	CaseName  string
	Observed  bool
	AlertRef  string
	Severity  string
	LatencyMs int
	Evidence  string
}

// ImportValidationResults upserts results by case and closes the run.
func (d *DB) ImportValidationResults(runID int64, imported []ImportedResult, notes string) (*ValidationRun, error) {
	run, err := d.GetValidationRun(runID)
	if err != nil {
		return nil, err
	}
	if run == nil {
		return nil, fmt.Errorf("validation run not found")
	}
	if run.Status != "running" {
		return nil, fmt.Errorf("run is %s", run.Status)
	}
	cases, err := d.ListValidationCases(run.PlanID)
	if err != nil {
		return nil, err
	}
	byName := map[string]*ValidationCase{}
	for _, c := range cases {
		byName[c.Name] = c
	}
	for _, in := range imported {
		c, ok := byName[strings.TrimSpace(in.CaseName)]
		if !ok {
			return nil, fmt.Errorf("unknown case %q", in.CaseName)
		}
		latency := in.LatencyMs
		if latency == 0 {
			latency = -1
		}
		if _, err := d.Exec(`
INSERT INTO sec_validation_results(tenant_id, run_id, case_id, observed, alert_ref, severity, latency_ms, evidence)
VALUES ($1,$2,$3,$4,$5,$6,$7,$8)
ON CONFLICT (run_id, case_id) DO UPDATE
   SET observed=EXCLUDED.observed, alert_ref=EXCLUDED.alert_ref, severity=EXCLUDED.severity,
       latency_ms=EXCLUDED.latency_ms, evidence=EXCLUDED.evidence`,
			DefaultTenant, runID, c.ID, in.Observed, in.AlertRef, in.Severity, latency, in.Evidence); err != nil {
			return nil, err
		}
	}
	if _, err := d.Exec(`
UPDATE sec_validation_runs SET status='completed', finished_at=now(), notes=$3
WHERE tenant_id=$1 AND id=$2`, DefaultTenant, runID, notes); err != nil {
		return nil, err
	}
	if _, err := d.Exec(`UPDATE sec_validation_plans SET status='completed'
WHERE tenant_id=$1 AND id=$2`, DefaultTenant, run.PlanID); err != nil {
		return nil, err
	}
	return d.GetValidationRun(runID)
}

// ValidationReport is the computed summary for one run.
type ValidationReport struct {
	Run    *ValidationRun       `json:"run"`
	Report validation.Report    `json:"report"`
	Cases  []ValidationCaseView `json:"cases"`
}

type ValidationCaseView struct {
	CaseID    int64  `json:"case_id"`
	Name      string `json:"name"`
	Technique string `json:"technique"`
	Expected  bool   `json:"expected_alert"`
	Observed  bool   `json:"observed"`
	AlertRef  string `json:"alert_ref"`
	Severity  string `json:"severity"`
	LatencyMs int    `json:"latency_ms"`
	Evidence  string `json:"evidence"`
}

// ValidationReportForRun joins cases with their imported results and computes
// the metrics. A case with no imported result appears as "not observed".
func (d *DB) ValidationReportForRun(runID int64) (*ValidationReport, error) {
	run, err := d.GetValidationRun(runID)
	if err != nil {
		return nil, err
	}
	if run == nil {
		return nil, fmt.Errorf("validation run not found")
	}
	rows, err := d.Query(`
SELECT c.id, c.name, c.technique, c.expected_alert,
       COALESCE(r.observed,false), COALESCE(r.alert_ref,''), COALESCE(r.severity,''),
       COALESCE(r.latency_ms,-1), COALESCE(r.evidence,'')
FROM sec_validation_cases c
LEFT JOIN sec_validation_results r ON r.case_id=c.id AND r.run_id=$3
WHERE c.tenant_id=$1 AND c.plan_id=$2
ORDER BY c.id`, DefaultTenant, run.PlanID, runID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	views := []ValidationCaseView{}
	results := []validation.CaseResult{}
	for rows.Next() {
		var v ValidationCaseView
		if err := rows.Scan(&v.CaseID, &v.Name, &v.Technique, &v.Expected, &v.Observed,
			&v.AlertRef, &v.Severity, &v.LatencyMs, &v.Evidence); err != nil {
			return nil, err
		}
		views = append(views, v)
		results = append(results, validation.CaseResult{
			CaseID: v.CaseID, Expected: v.Expected, Observed: v.Observed,
			AlertRef: v.AlertRef, Evidence: v.Evidence, LatencyMs: v.LatencyMs,
		})
	}
	if err := rows.Err(); err != nil {
		return nil, err
	}
	return &ValidationReport{Run: run, Report: validation.ComputeReport(results), Cases: views}, nil
}

func (d *DB) ListValidationRuns(planID int64, limit int) ([]*ValidationRun, error) {
	if limit <= 0 || limit > 200 {
		limit = 50
	}
	rows, err := d.Query(`
SELECT id, plan_id, status, started_at, finished_at, notes
FROM sec_validation_runs WHERE tenant_id=$1 AND plan_id=$2 ORDER BY id DESC LIMIT $3`,
		DefaultTenant, planID, limit)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []*ValidationRun{}
	for rows.Next() {
		var run ValidationRun
		if err := rows.Scan(&run.ID, &run.PlanID, &run.Status, &run.StartedAt, &run.FinishedAt, &run.Notes); err != nil {
			return nil, err
		}
		out = append(out, &run)
	}
	return out, rows.Err()
}
