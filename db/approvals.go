package db

import (
	"fmt"
	"time"
)

// ApprovalVote is one recorded decision on a high-risk subject.
type ApprovalVote struct {
	ID          int64     `json:"id"`
	SubjectKind string    `json:"subject_kind"`
	SubjectID   int64     `json:"subject_id"`
	Actor       string    `json:"actor"`
	Decision    string    `json:"decision"`
	Note        string    `json:"note"`
	CreatedAt   time.Time `json:"created_at"`
}

const approvalCols = `id, subject_kind, subject_id, actor, decision, note, created_at`

func (d *DB) ListApprovals(subjectKind string, subjectID int64) ([]ApprovalVote, error) {
	rows, err := d.Query(`SELECT `+approvalCols+` FROM sec_approvals
WHERE tenant_id=$1 AND subject_kind=$2 AND subject_id=$3 ORDER BY id`, DefaultTenant, subjectKind, subjectID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []ApprovalVote{}
	for rows.Next() {
		var v ApprovalVote
		if err := rows.Scan(&v.ID, &v.SubjectKind, &v.SubjectID, &v.Actor, &v.Decision, &v.Note, &v.CreatedAt); err != nil {
			return nil, err
		}
		out = append(out, v)
	}
	return out, rows.Err()
}

// RecordApproval stores one distinct approver's vote. Repeating the same actor
// is a conflict, not a second vote.
func (d *DB) RecordApproval(subjectKind string, subjectID int64, actor string, approve bool, note string) (int, error) {
	decision := "approve"
	if !approve {
		decision = "reject"
	}
	_, err := d.Exec(`INSERT INTO sec_approvals(tenant_id, subject_kind, subject_id, actor, decision, note)
VALUES ($1,$2,$3,$4,$5,$6)`, DefaultTenant, subjectKind, subjectID, actor, decision, note)
	if err != nil {
		if isUniqueViolation(err) {
			return 0, fmt.Errorf("%s already voted on this %s", actor, subjectKind)
		}
		return 0, err
	}
	return d.CountApprovalVotes(subjectKind, subjectID)
}

func (d *DB) CountApprovalVotes(subjectKind string, subjectID int64) (int, error) {
	var n int
	err := d.QueryRow(`SELECT count(*) FROM sec_approvals
WHERE tenant_id=$1 AND subject_kind=$2 AND subject_id=$3 AND decision='approve'`,
		DefaultTenant, subjectKind, subjectID).Scan(&n)
	return n, err
}

// DualApprovalRequired is true once a second approver-capable account exists.
// A single-admin install keeps working (and is explicitly single-approver);
// adding a second admin/approver turns two-person control on automatically.
func (d *DB) DualApprovalRequired() (bool, error) {
	n, err := d.CountApprovers()
	if err != nil {
		return false, err
	}
	return n >= 2, nil
}
