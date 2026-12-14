package intel

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"strings"
	"time"
)

// MaxFetchBytes bounds one fetched feed. It matches the STIX bundle limit: a
// source that needs more than this must be split into several sources.
const MaxFetchBytes = MaxStixBytes

// maxTaxiiPages stops a broken or hostile TAXII server from keeping a sync run
// alive forever with a "more: true" loop.
const maxTaxiiPages = 20

// FetchResult is the normalized body plus the format the caller should parse it
// with ("sigma", "yara", "suricata" or "stix").
type FetchResult struct {
	Body        []byte
	Format      string
	ContentType string
	// Empty is true when an incremental TAXII pull had no new objects. That is a
	// successful sync with zero imports, not a parse error.
	Empty bool
}

// FetchOptions carries per-run state. Since is the previous successful pull's
// start time; TAXII maps it to added_after, so a normal run fetches increments
// instead of the whole collection.
type FetchOptions struct {
	Since time.Time
}

var fetchClient = &http.Client{
	Timeout: 30 * time.Second,
	CheckRedirect: func(req *http.Request, via []*http.Request) error {
		if len(via) >= 5 {
			return errors.New("too many redirects")
		}
		if req.URL.Scheme != "http" && req.URL.Scheme != "https" {
			return fmt.Errorf("redirect to unsupported scheme %q", req.URL.Scheme)
		}
		return nil
	},
}

// Fetch pulls one source without trusting it: the body is bounded, the scheme
// is restricted to http(s), and redirects cannot downgrade to file:// or ftp://.
// TAXII responses are wrapped into a STIX bundle so the same object-level
// validator handles both paths.
func Fetch(ctx context.Context, sourceType, uri, formatHint string) (*FetchResult, error) {
	return FetchWithOptions(ctx, sourceType, uri, formatHint, FetchOptions{})
}

func FetchWithOptions(ctx context.Context, sourceType, uri, formatHint string, opts FetchOptions) (*FetchResult, error) {
	formatHint = strings.ToLower(strings.TrimSpace(formatHint))
	if formatHint == "" {
		formatHint = "auto"
	}
	var (
		body        []byte
		contentType string
		err         error
	)
	switch sourceType {
	case "file":
		body, err = readFileLimited(uri)
	case "http":
		body, contentType, err = fetchHTTP(ctx, uri, "")
	case "taxii":
		body, err = fetchTaxii(ctx, uri, opts.Since)
		if err == nil {
			formatHint = "stix"
			if len(body) == 0 {
				return &FetchResult{Format: "stix", Empty: true}, nil
			}
		}
	default:
		return nil, fmt.Errorf("source type %q cannot be pulled; upload documents instead", sourceType)
	}
	if err != nil {
		return nil, err
	}
	format := formatHint
	if format == "auto" {
		format = DetectFormat(body)
	}
	if format != "sigma" && format != "yara" && format != "suricata" && format != "stix" {
		return nil, fmt.Errorf("unsupported feed format %q", format)
	}
	return &FetchResult{Body: body, Format: format, ContentType: contentType}, nil
}

func readFileLimited(path string) ([]byte, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	body, err := io.ReadAll(io.LimitReader(f, MaxFetchBytes+1))
	if err != nil {
		return nil, err
	}
	if len(body) > MaxFetchBytes {
		return nil, fmt.Errorf("feed exceeds %d bytes", MaxFetchBytes)
	}
	return body, nil
}

func fetchHTTP(ctx context.Context, rawURL, accept string) ([]byte, string, error) {
	u, err := url.Parse(rawURL)
	if err != nil || (u.Scheme != "http" && u.Scheme != "https") || u.Host == "" {
		return nil, "", fmt.Errorf("feed URL must be absolute http(s)")
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, u.String(), nil)
	if err != nil {
		return nil, "", err
	}
	req.Header.Set("User-Agent", "ARTEX-Ultra/intel-fetch")
	if accept != "" {
		req.Header.Set("Accept", accept)
	}
	resp, err := fetchClient.Do(req)
	if err != nil {
		return nil, "", err
	}
	defer resp.Body.Close()
	if resp.StatusCode < 200 || resp.StatusCode > 299 {
		return nil, "", fmt.Errorf("feed returned HTTP %d", resp.StatusCode)
	}
	body, err := io.ReadAll(io.LimitReader(resp.Body, MaxFetchBytes+1))
	if err != nil {
		return nil, "", err
	}
	if len(body) > MaxFetchBytes {
		return nil, "", fmt.Errorf("feed exceeds %d bytes", MaxFetchBytes)
	}
	return body, resp.Header.Get("Content-Type"), nil
}

type taxiiEnvelope struct {
	Objects []json.RawMessage `json:"objects"`
	More    bool              `json:"more"`
	Next    string            `json:"next"`
}

func fetchTaxii(ctx context.Context, rawURL string, since time.Time) ([]byte, error) {
	u, err := url.Parse(rawURL)
	if err != nil || (u.Scheme != "http" && u.Scheme != "https") || u.Host == "" {
		return nil, fmt.Errorf("TAXII URL must be absolute http(s)")
	}
	objects := []json.RawMessage{}
	next := ""
	for page := 0; page < maxTaxiiPages; page++ {
		pageURL := *u
		q := pageURL.Query()
		if !since.IsZero() {
			q.Set("added_after", since.UTC().Format(time.RFC3339))
		}
		if next != "" {
			q.Set("next", next)
		}
		pageURL.RawQuery = q.Encode()
		body, _, err := fetchHTTP(ctx, pageURL.String(), "application/taxii+json;version=2.1")
		if err != nil {
			return nil, err
		}
		var env taxiiEnvelope
		if err := json.Unmarshal(body, &env); err != nil {
			return nil, fmt.Errorf("invalid TAXII response: %w", err)
		}
		objects = append(objects, env.Objects...)
		if len(objects) > MaxStixObjects {
			return nil, fmt.Errorf("TAXII response exceeds %d objects", MaxStixObjects)
		}
		if !env.More || env.Next == "" {
			break
		}
		next = env.Next
	}
	if len(objects) == 0 {
		return nil, nil
	}
	bundle, err := json.Marshal(map[string]any{"type": "bundle", "objects": objects})
	if err != nil {
		return nil, err
	}
	if len(bundle) > MaxFetchBytes {
		return nil, fmt.Errorf("TAXII bundle exceeds %d bytes", MaxFetchBytes)
	}
	return bundle, nil
}

// DetectFormat classifies an untrusted feed body. The parser that consumes the
// body still validates it; this only picks which boundary parser to call.
func DetectFormat(body []byte) string {
	trimmed := strings.TrimSpace(strings.TrimPrefix(string(body), "\ufeff"))
	if trimmed == "" {
		return "sigma"
	}
	if strings.HasPrefix(trimmed, "{") {
		var probe struct {
			Type    string            `json:"type"`
			Objects []json.RawMessage `json:"objects"`
		}
		if json.Unmarshal([]byte(trimmed), &probe) == nil {
			if strings.EqualFold(probe.Type, "bundle") || probe.Objects != nil {
				return "stix"
			}
		}
	}
	lower := strings.ToLower(trimmed)
	if strings.Contains(lower, "rule ") && strings.Contains(lower, "condition:") && strings.Contains(trimmed, "{") {
		return "yara"
	}
	for _, line := range strings.Split(trimmed, "\n") {
		line = strings.ToLower(strings.TrimSpace(line))
		if line == "" {
			continue
		}
		if (strings.HasPrefix(line, "alert ") || strings.HasPrefix(line, "drop ") ||
			strings.HasPrefix(line, "pass ") || strings.HasPrefix(line, "reject ")) &&
			strings.Contains(line, "sid:") {
			return "suricata"
		}
		break
	}
	return "sigma"
}
