package db

import (
	"database/sql"
	"errors"
	"fmt"
	"slices"
	"strings"
)

// =====================================================================
// Credentials on an asset (assets.auth)
// =====================================================================
//
// assets.auth holds the credentials that belong to one target: the ones agents
// find there and the ones an operator attaches to it. Credentials an operator is
// given for a whole engagement live on the company instead (company_auth.go) and
// share this entry format. Each entry is a JSON object with the fields below.
// Entries are stored and returned in plaintext - agents read them through
// list_assets in order to use them. What keeps one engagement's credentials away
// from another's task is the visibility rule list_assets applies: a task reads the
// assets it and its linked tasks recorded. A task with share_global_assets enabled
// reads every asset, credentials included.
//
//	type        what the secret is; see AuthTypes. Older rows may hold other values.
//	username    account name, including any domain ("CORP\alice", "alice@corp.example")
//	password    the password, when type is "password"
//	token       any other secret: token, API key, cookie, private key, hash
//	description where it works and where it came from
//	status      unverified | valid | invalid
//	source      operator | agent; set by the server, never taken from the model

const (
	AuthSourceOperator = "operator"
	AuthSourceAgent    = "agent"

	// MaxAuthEntries bounds the credentials stored on one asset.
	MaxAuthEntries = 50
	// MaxAuthValueLen bounds one field. A private key fits; a file dump does not.
	MaxAuthValueLen = 16 << 10
)

// AuthTypes is the vocabulary offered to agents and to the console. It is not
// enforced on read or write, so entries recorded before it existed stay valid.
var AuthTypes = []string{"password", "token", "api_key", "cookie", "ssh_key", "hash", "other"}

// AuthStatuses are the accepted values of an entry's status.
var AuthStatuses = []string{"unverified", "valid", "invalid"}

var (
	// ErrAssetNotFound means no asset has the given id.
	ErrAssetNotFound = errors.New("asset not found")
	// ErrAssetAuthUnsupported means the asset is of a type that carries no credentials.
	ErrAssetAuthUnsupported = errors.New("credentials can only be stored on service and ip assets")
)

// authStringFields are the standard fields; each is stored as a string.
var authStringFields = []string{"type", "username", "password", "token", "description", "status", "source"}

// NormalizeAuth validates credential entries and brings them to the standard
// shape. source is who is writing. With forceSource every entry is stamped with
// it - the agent path, so a model cannot label its own entry as the operator's.
// Without it an entry keeps a valid source it already carries and takes source
// otherwise - the console path, where editing an agent's entry must not turn it
// into an operator one.
//
// Fields outside the standard set are kept as they are: entries recorded before
// the format was fixed carry them, and dropping them would lose evidence.
func NormalizeAuth(items []map[string]any, source string, forceSource bool) ([]map[string]any, error) {
	if source != AuthSourceOperator && source != AuthSourceAgent {
		return nil, fmt.Errorf("unknown credential source %q", source)
	}
	if len(items) > MaxAuthEntries {
		return nil, fmt.Errorf("too many credentials on one asset: %d (limit %d)", len(items), MaxAuthEntries)
	}
	out := make([]map[string]any, 0, len(items))
	for i, in := range items {
		entry := make(map[string]any, len(in)+1)
		for k, v := range in {
			entry[k] = v
		}
		for _, k := range authStringFields {
			v, ok := entry[k]
			if !ok {
				continue
			}
			s, isString := v.(string)
			if !isString {
				if v == nil {
					delete(entry, k)
					continue
				}
				return nil, fmt.Errorf("credential %d: %s must be a string", i+1, k)
			}
			if len(s) > MaxAuthValueLen {
				return nil, fmt.Errorf("credential %d: %s is too long (limit %d bytes)", i+1, k, MaxAuthValueLen)
			}
			if s == "" {
				delete(entry, k)
			}
		}

		username := strings.TrimSpace(authField(entry, "username"))
		setAuthField(entry, "username", username)
		password, token := authField(entry, "password"), authField(entry, "token")
		if username == "" && password == "" && token == "" {
			return nil, fmt.Errorf("credential %d: give at least one of username, password or token", i+1)
		}

		typ := strings.ToLower(strings.TrimSpace(authField(entry, "type")))
		if typ == "" {
			switch {
			case password != "":
				typ = "password"
			case token != "":
				typ = "token"
			default:
				typ = "other"
			}
		}
		entry["type"] = typ

		status := strings.ToLower(strings.TrimSpace(authField(entry, "status")))
		if status != "" && !slices.Contains(AuthStatuses, status) {
			return nil, fmt.Errorf("credential %d: status must be one of %s", i+1, strings.Join(AuthStatuses, ", "))
		}
		setAuthField(entry, "status", status)

		current := strings.ToLower(strings.TrimSpace(authField(entry, "source")))
		if forceSource || (current != AuthSourceOperator && current != AuthSourceAgent) {
			current = source
		}
		entry["source"] = current

		out = append(out, entry)
	}
	return out, nil
}

func authField(entry map[string]any, key string) string {
	s, _ := entry[key].(string)
	return s
}

func setAuthField(entry map[string]any, key, value string) {
	if value == "" {
		delete(entry, key)
		return
	}
	entry[key] = value
}

// authMergeExpr is the SQL value of assets.auth after merging the incoming
// jsonb[] expression into the stored entries. Two entries are the same
// credential when type, username, password and token all match. The stored
// entry wins, so a credential reported again is neither duplicated nor
// relabelled, and stored order is kept.
func authMergeExpr(incoming string) string {
	return `(
        SELECT COALESCE(array_agg(merged.elem ORDER BY merged.ord), '{}'::jsonb[])
        FROM (
            SELECT DISTINCT ON (
                lower(COALESCE(u.elem->>'type','')), COALESCE(u.elem->>'username',''),
                COALESCE(u.elem->>'password',''), COALESCE(u.elem->>'token','')
            ) u.elem, u.ord
            FROM unnest(assets.auth || ` + incoming + `) WITH ORDINALITY AS u(elem, ord)
            ORDER BY lower(COALESCE(u.elem->>'type','')), COALESCE(u.elem->>'username',''),
                     COALESCE(u.elem->>'password',''), COALESCE(u.elem->>'token',''), u.ord
        ) merged
    )`
}

// authMergeSQL is the merge used by the service upserts, where the incoming
// entries are the row that met the conflict.
var authMergeSQL = authMergeExpr("EXCLUDED.auth")

// SetAssetAuth replaces the credentials stored on a service or ip asset. Callers
// pass entries through NormalizeAuth first. An empty list clears them.
func (s *AssetStore) SetAssetAuth(id int64, items []map[string]any) error {
	authJSON, err := marshalJSONBArray(items)
	if err != nil {
		return err
	}
	res, err := s.db.Exec(
		`UPDATE assets SET auth = $1::jsonb[] WHERE id = $2 AND type IN ('service','ip')`,
		authJSON, id)
	if err != nil {
		return err
	}
	return s.authWriteResult(res, id)
}

// AppendAssetAuth merges credentials into the ones stored on a service or ip
// asset, with the same rule as the service upserts. It is how a credential is
// attached to a host, whose upsert carries no credentials of its own.
func (s *AssetStore) AppendAssetAuth(id int64, items []map[string]any) error {
	if len(items) == 0 {
		return nil
	}
	authJSON, err := marshalJSONBArray(items)
	if err != nil {
		return err
	}
	res, err := s.db.Exec(
		`UPDATE assets SET auth = `+authMergeExpr("$1::jsonb[]")+` WHERE id = $2 AND type IN ('service','ip')`,
		authJSON, id)
	if err != nil {
		return err
	}
	return s.authWriteResult(res, id)
}

// authWriteResult turns "no row updated" into the reason: the asset is missing,
// or it is of a type that carries no credentials.
func (s *AssetStore) authWriteResult(res sql.Result, id int64) error {
	if n, _ := res.RowsAffected(); n > 0 {
		return nil
	}
	var typ string
	if err := s.db.QueryRow(`SELECT type FROM assets WHERE id = $1`, id).Scan(&typ); err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			return ErrAssetNotFound
		}
		return err
	}
	return ErrAssetAuthUnsupported
}
