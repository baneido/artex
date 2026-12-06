// Package release signs policy/rule release packages with Ed25519 so a node can
// verify that a package it is about to load came from this instance and was not
// modified in transit.
package release

import (
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
)

// Payload is what gets signed. It deliberately contains only the release's
// identity and the human-reviewed fields; no secrets and no machine state.
type Payload struct {
	ProposalID    int64  `json:"proposal_id"`
	FindingID     int64  `json:"finding_id"`
	Version       int    `json:"version"`
	ChangeSummary string `json:"change_summary"`
	TestPlan      string `json:"test_plan"`
	RollbackPlan  string `json:"rollback_plan"`
	CreatedAt     string `json:"created_at"`
	// Rules is the active detection-rule snapshot a node installs. It is
	// omitted when empty so payloads signed before snapshots existed keep
	// verifying byte-for-byte.
	Rules []RuleSnapshot `json:"rules,omitempty"`
}

// RuleSnapshot is one immutable rule body at release time. A node writes these
// verbatim; it never re-parses or re-fetches the rule, because the signed bytes
// are the whole point.
type RuleSnapshot struct {
	RuleID      int64  `json:"rule_id"`
	ExternalID  string `json:"external_id"`
	Format      string `json:"format"`
	Name        string `json:"name"`
	Severity    string `json:"severity"`
	Version     int    `json:"version"`
	ContentHash string `json:"content_hash"`
	Content     string `json:"content"`
}

// GenerateKey returns a fresh signing key pair.
func GenerateKey() (ed25519.PublicKey, ed25519.PrivateKey, error) {
	return ed25519.GenerateKey(nil)
}

// Canonical returns the deterministic bytes that are hashed and signed.
func Canonical(p Payload) ([]byte, error) {
	return json.Marshal(p)
}

// Hash returns the SHA-256 of the canonical payload.
func Hash(p Payload) (string, error) {
	raw, err := Canonical(p)
	if err != nil {
		return "", err
	}
	sum := sha256.Sum256(raw)
	return hex.EncodeToString(sum[:]), nil
}

// Sign returns the hex-encoded signature of the canonical payload.
func Sign(key ed25519.PrivateKey, p Payload) (string, error) {
	raw, err := Canonical(p)
	if err != nil {
		return "", err
	}
	return hex.EncodeToString(ed25519.Sign(key, raw)), nil
}

// Verify checks a hex signature against a hex public key and payload.
func Verify(pubHex, sigHex string, p Payload) error {
	pub, err := hex.DecodeString(pubHex)
	if err != nil || len(pub) != ed25519.PublicKeySize {
		return errors.New("invalid public key")
	}
	sig, err := hex.DecodeString(sigHex)
	if err != nil || len(sig) != ed25519.SignatureSize {
		return errors.New("invalid signature")
	}
	raw, err := Canonical(p)
	if err != nil {
		return err
	}
	if !ed25519.Verify(ed25519.PublicKey(pub), raw, sig) {
		return errors.New("signature does not match the package")
	}
	return nil
}
