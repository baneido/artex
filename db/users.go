package db

import (
	"database/sql"
	"fmt"
	"time"
)

// SecurityUser is one named operator account. The built-in ARTEX admin lives in
// settings (legacy) and is not stored here; it always resolves to the admin role.
type SecurityUser struct {
	ID           int64     `json:"id"`
	Username     string    `json:"username"`
	PasswordHash string    `json:"-"`
	Role         string    `json:"role"`
	Enabled      bool      `json:"enabled"`
	TokenVersion int64     `json:"-"`
	CreatedAt    time.Time `json:"created_at"`
	UpdatedAt    time.Time `json:"updated_at"`
}

// SecurityRoles lists every role the API accepts, most privileged first.
var SecurityRoles = []string{
	"admin",
	"security_admin",
	"security_operator",
	"approver",
	"operator",
	"auditor",
	"viewer",
}

var securityRoleSet = func() map[string]bool {
	m := make(map[string]bool, len(SecurityRoles))
	for _, r := range SecurityRoles {
		m[r] = true
	}
	return m
}()

func ValidSecurityRole(role string) bool { return securityRoleSet[role] }

const securityUserCols = `id, username, password_hash, role, enabled, token_version, created_at, updated_at`

func scanSecurityUser(row interface{ Scan(...any) error }) (SecurityUser, error) {
	var u SecurityUser
	err := row.Scan(&u.ID, &u.Username, &u.PasswordHash, &u.Role, &u.Enabled, &u.TokenVersion, &u.CreatedAt, &u.UpdatedAt)
	return u, err
}

func (d *DB) ListSecurityUsers() ([]SecurityUser, error) {
	rows, err := d.Query(`SELECT ` + securityUserCols + ` FROM sec_users ORDER BY id`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []SecurityUser{}
	for rows.Next() {
		u, err := scanSecurityUser(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, u)
	}
	return out, rows.Err()
}

// GetSecurityUser returns nil, nil when the username is unknown.
func (d *DB) GetSecurityUser(username string) (*SecurityUser, error) {
	u, err := scanSecurityUser(d.QueryRow(`SELECT `+securityUserCols+` FROM sec_users WHERE username=$1`, username))
	if err == sql.ErrNoRows {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	return &u, nil
}

func (d *DB) CreateSecurityUser(username, passwordHash, role string) (*SecurityUser, error) {
	if !ValidSecurityRole(role) {
		return nil, fmt.Errorf("unknown role %q", role)
	}
	if username == "" {
		return nil, fmt.Errorf("username is required")
	}
	u, err := scanSecurityUser(d.QueryRow(`
INSERT INTO sec_users(username, password_hash, role) VALUES ($1,$2,$3)
RETURNING `+securityUserCols, username, passwordHash, role))
	if err != nil {
		if isUniqueViolation(err) {
			return nil, fmt.Errorf("username %q already exists", username)
		}
		return nil, err
	}
	return &u, nil
}

func (d *DB) UpdateSecurityUser(id int64, role string, enabled bool) (*SecurityUser, error) {
	if !ValidSecurityRole(role) {
		return nil, fmt.Errorf("unknown role %q", role)
	}
	u, err := scanSecurityUser(d.QueryRow(`
UPDATE sec_users SET role=$2, enabled=$3 WHERE id=$1
RETURNING `+securityUserCols, id, role, enabled))
	if err == sql.ErrNoRows {
		return nil, fmt.Errorf("user not found")
	}
	if err != nil {
		return nil, err
	}
	return &u, nil
}

// SetSecurityUserPassword rotates the hash and bumps token_version so every
// token issued for that user before the reset stops verifying.
func (d *DB) SetSecurityUserPassword(id int64, passwordHash string) error {
	res, err := d.Exec(`UPDATE sec_users SET password_hash=$2, token_version=token_version+1 WHERE id=$1`, id, passwordHash)
	if err != nil {
		return err
	}
	n, _ := res.RowsAffected()
	if n == 0 {
		return fmt.Errorf("user not found")
	}
	return nil
}

func (d *DB) DeleteSecurityUser(id int64) error {
	_, err := d.Exec(`DELETE FROM sec_users WHERE id=$1`, id)
	return err
}

// CountApprovers counts accounts allowed to approve a security change: the
// built-in ARTEX admin plus enabled users with an approval-capable role.
func (d *DB) CountApprovers() (int, error) {
	var n int
	err := d.QueryRow(`
SELECT 1 + count(*) FROM sec_users
WHERE enabled=true AND role IN ('admin','security_admin','approver')`).Scan(&n)
	return n, err
}
