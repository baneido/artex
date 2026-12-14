package intel

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestDetectFormat(t *testing.T) {
	cases := []struct{ name, body, want string }{
		{"sigma", "title: Test\nid: t-1\nlogsource:\n  product: linux\ndetection:\n  condition: selection\n", "sigma"},
		{"stix", `{"type":"bundle","objects":[]}`, "stix"},
		{"yara", `rule Demo { strings: $a = "x" condition: $a }`, "yara"},
		{"suricata", "alert tcp any any -> any any (msg:\"x\"; sid:1; rev:1;)", "suricata"},
	}
	for _, c := range cases {
		if got := DetectFormat([]byte(c.body)); got != c.want {
			t.Fatalf("%s: DetectFormat = %q, want %q", c.name, got, c.want)
		}
	}
}

func TestFetchHTTPAndTaxii(t *testing.T) {
	var taxiiPages int
	var addedAfter string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/sigma":
			_, _ = w.Write([]byte("title: Feed Rule\nid: feed-1\nlogsource:\n  product: linux\ndetection:\n  condition: selection\n"))
		case "/stix":
			_, _ = w.Write([]byte(`{"type":"bundle","objects":[{"type":"indicator","id":"indicator--aaaaaaaa-2222-3333-4444-555555555555","pattern":"[ipv4-addr:value = '198.51.100.9']","valid_from":"2026-01-02T03:04:05Z"}]}`))
		case "/taxii":
			taxiiPages++
			addedAfter = r.URL.Query().Get("added_after")
			if r.URL.Query().Get("next") == "p2" {
				_ = json.NewEncoder(w).Encode(map[string]any{
					"objects": []map[string]any{{"type": "indicator", "id": "indicator--bbbbbbbb-2222-3333-4444-555555555555"}},
					"more":    false,
				})
				return
			}
			_ = json.NewEncoder(w).Encode(map[string]any{
				"objects": []map[string]any{{"type": "indicator", "id": "indicator--aaaaaaaa-2222-3333-4444-555555555555"}},
				"more":    true,
				"next":    "p2",
			})
		case "/taxii-empty":
			addedAfter = r.URL.Query().Get("added_after")
			_ = json.NewEncoder(w).Encode(map[string]any{"objects": []any{}, "more": false})
		default:
			http.NotFound(w, r)
		}
	}))
	defer srv.Close()

	sigma, err := Fetch(context.Background(), "http", srv.URL+"/sigma", "auto")
	if err != nil || sigma.Format != "sigma" || !strings.Contains(string(sigma.Body), "Feed Rule") {
		t.Fatalf("sigma fetch: %+v err=%v", sigma, err)
	}
	stix, err := Fetch(context.Background(), "http", srv.URL+"/stix", "auto")
	if err != nil || stix.Format != "stix" {
		t.Fatalf("stix fetch: %+v err=%v", stix, err)
	}
	taxii, err := Fetch(context.Background(), "taxii", srv.URL+"/taxii", "auto")
	if err != nil || taxii.Format != "stix" {
		t.Fatalf("taxii fetch: %+v err=%v", taxii, err)
	}
	if taxiiPages != 2 {
		t.Fatalf("taxii pages = %d, want 2", taxiiPages)
	}
	var bundle struct {
		Type    string            `json:"type"`
		Objects []json.RawMessage `json:"objects"`
	}
	if err := json.Unmarshal(taxii.Body, &bundle); err != nil || bundle.Type != "bundle" || len(bundle.Objects) != 2 {
		t.Fatalf("taxii bundle = %s err=%v", taxii.Body, err)
	}

	since := time.Date(2026, 12, 1, 2, 3, 4, 0, time.UTC)
	if _, err := FetchWithOptions(context.Background(), "taxii", srv.URL+"/taxii", "auto", FetchOptions{Since: since}); err != nil {
		t.Fatal(err)
	}
	if addedAfter != "2026-12-01T02:03:04Z" {
		t.Fatalf("added_after = %q", addedAfter)
	}
	empty, err := FetchWithOptions(context.Background(), "taxii", srv.URL+"/taxii-empty", "auto", FetchOptions{Since: since})
	if err != nil || !empty.Empty {
		t.Fatalf("empty incremental pull = %+v err=%v", empty, err)
	}
}

func TestFetchFileAndRejectsBadScheme(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "feed.yar")
	if err := os.WriteFile(path, []byte(`rule Demo { condition: true }`), 0o644); err != nil {
		t.Fatal(err)
	}
	res, err := Fetch(context.Background(), "file", path, "auto")
	if err != nil || res.Format != "yara" {
		t.Fatalf("file fetch: %+v err=%v", res, err)
	}
	if _, err := Fetch(context.Background(), "http", "file:///etc/passwd", "auto"); err == nil {
		t.Fatal("file:// scheme must be rejected for http sources")
	}
}
