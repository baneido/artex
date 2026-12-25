package agent

import (
	"crypto/sha256"
	"encoding/hex"
	"net/url"
	"regexp"
	"slices"
	"sort"
	"strconv"
	"strings"

	"github.com/Autumn-27/artex/db"
)

var (
	fpURLRe        = regexp.MustCompile(`(?i)\bhttps?://[^\s"'<>\]\)]+`)
	fpMethodPathRe = regexp.MustCompile(`(?i)\b(?:GET|POST|PUT|PATCH|DELETE|HEAD|OPTIONS)\s+(/[^\s"'<>\]\)]+)`)
	fpBarePathRe   = regexp.MustCompile(`(?:^|[\s(\["'])(/[a-zA-Z0-9._~/%{}:-]+(?:\?[a-zA-Z0-9._~=&%-]+)?)`)
	fpParamRe      = regexp.MustCompile(`(?i)\b(?:param(?:eter)?|field|query\s+param(?:eter)?)\s*(?:=|:|\s+)\s*["'\x60]?([a-zA-Z_][a-zA-Z0-9_.-]{0,63})["'\x60]?`)
	fpNonAlnumRe   = regexp.MustCompile(`[^a-z0-9]+`)
)

// FindingFingerprint returns a deterministic SHA-256 fingerprint for a finding
// from three required axes:
//  1. normalized vulnerability class / CWE,
//  2. canonical sorted/deduplicated asset IDs or URL host,
//  3. normalized affected endpoint path and/or parameter name.
//
// If any of the three axes cannot be extracted unambiguously, it returns "" so
// callers never suppress genuinely distinct findings on a weak collision.
func FindingFingerprint(in db.RecordFindingInput) string {
	vulnClass := normalizeFingerprintToken(in.VulnClass)
	if vulnClass == "" {
		return ""
	}
	corpus := strings.Join([]string{in.Name, in.Summary, in.Evidence}, "\n")
	assetKey := canonicalFindingAssetKey(in.AssetIDs, corpus)
	if assetKey == "" {
		return ""
	}
	locKey := canonicalFindingLocationKey(corpus)
	if locKey == "" {
		return ""
	}
	raw := vulnClass + "|" + assetKey + "|" + locKey
	sum := sha256.Sum256([]byte(raw))
	return hex.EncodeToString(sum[:16])
}

func normalizeFingerprintToken(s string) string {
	s = strings.ToLower(strings.TrimSpace(s))
	s = fpNonAlnumRe.ReplaceAllString(s, "_")
	return strings.Trim(s, "_")
}

func canonicalFindingAssetKey(assetIDs []int64, corpus string) string {
	if len(assetIDs) > 0 {
		ids := make([]int64, 0, len(assetIDs))
		for _, id := range assetIDs {
			if id > 0 {
				ids = append(ids, id)
			}
		}
		if len(ids) > 0 {
			sort.Slice(ids, func(i, j int) bool { return ids[i] < ids[j] })
			ids = slices.Compact(ids)
			parts := make([]string, len(ids))
			for i, id := range ids {
				parts[i] = strconv.FormatInt(id, 10)
			}
			return "assets:" + strings.Join(parts, ",")
		}
	}
	if m := fpURLRe.FindString(corpus); m != "" {
		if u, err := url.Parse(strings.TrimRight(m, ".,;:)")); err == nil && u.Host != "" {
			return "host:" + strings.ToLower(u.Host)
		}
	}
	return ""
}

func canonicalFindingLocationKey(corpus string) string {
	var pathPart, paramPart string

	if m := fpURLRe.FindString(corpus); m != "" {
		if u, err := url.Parse(strings.TrimRight(m, ".,;:)")); err == nil {
			if p := normalizeEndpointPath(u.Path); p != "" {
				pathPart = p
			}
			if q := u.Query(); len(q) > 0 {
				keys := make([]string, 0, len(q))
				for k := range q {
					if nk := strings.ToLower(strings.TrimSpace(k)); nk != "" {
						keys = append(keys, nk)
					}
				}
				sort.Strings(keys)
				if len(keys) > 0 {
					paramPart = strings.Join(keys, ",")
				}
			}
		}
	}

	if pathPart == "" {
		if m := fpMethodPathRe.FindStringSubmatch(corpus); len(m) == 2 {
			pathPart, paramPart = splitPathAndQuery(m[1], paramPart)
		} else if m := fpBarePathRe.FindStringSubmatch(corpus); len(m) == 2 {
			pathPart, paramPart = splitPathAndQuery(m[1], paramPart)
		}
	}

	if paramPart == "" {
		if m := fpParamRe.FindStringSubmatch(corpus); len(m) == 2 {
			paramPart = strings.ToLower(strings.TrimSpace(m[1]))
		}
	}

	if pathPart == "" && paramPart == "" {
		return ""
	}
	return "path:" + pathPart + "|param:" + paramPart
}

func splitPathAndQuery(raw, existingParam string) (string, string) {
	pathOnly, query, hasQ := strings.Cut(raw, "?")
	p := normalizeEndpointPath(pathOnly)
	if existingParam == "" && hasQ {
		if vals, err := url.ParseQuery(query); err == nil && len(vals) > 0 {
			keys := make([]string, 0, len(vals))
			for k := range vals {
				if nk := strings.ToLower(strings.TrimSpace(k)); nk != "" {
					keys = append(keys, nk)
				}
			}
			sort.Strings(keys)
			existingParam = strings.Join(keys, ",")
		}
	}
	return p, existingParam
}

func normalizeEndpointPath(p string) string {
	p = strings.TrimSpace(p)
	if p == "" || p == "/" {
		return ""
	}
	p = strings.TrimRight(p, "/")
	if !strings.HasPrefix(p, "/") {
		p = "/" + p
	}
	return strings.ToLower(p)
}
