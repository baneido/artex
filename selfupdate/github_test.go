package selfupdate

import (
	"context"
	"errors"
	"io"
	"net/http"
	"strings"
	"testing"
)

type releaseTransport func(*http.Request) (*http.Response, error)

func (f releaseTransport) RoundTrip(r *http.Request) (*http.Response, error) { return f(r) }

// Online self-update is compiled out in this fork (Enabled == false). The two
// online entry points must refuse before touching the network.

func TestFetchLatestDisabledMakesNoRequest(t *testing.T) {
	if Enabled {
		t.Fatal("this distribution must compile online self-update disabled")
	}
	called := false
	client := &http.Client{Transport: releaseTransport(func(*http.Request) (*http.Response, error) {
		called = true
		return &http.Response{StatusCode: http.StatusOK, Body: io.NopCloser(strings.NewReader("{}"))}, nil
	})}
	_, err := FetchLatest(context.Background(), client)
	if !errors.Is(err, ErrDisabled) {
		t.Fatalf("want ErrDisabled, got %v", err)
	}
	if called {
		t.Fatal("FetchLatest must not make a network request when self-update is disabled")
	}
}

func TestStageDisabledMakesNoRequest(t *testing.T) {
	if Enabled {
		t.Fatal("this distribution must compile online self-update disabled")
	}
	called := false
	client := &http.Client{Transport: releaseTransport(func(*http.Request) (*http.Response, error) {
		called = true
		return &http.Response{StatusCode: http.StatusOK, Body: io.NopCloser(strings.NewReader(""))}, nil
	})}
	rel := &Release{TagName: "v9.9.9", Assets: []Asset{{Name: "SHA256SUMS", URL: "https://example.invalid/SHA256SUMS"}}}
	err := Stage(context.Background(), client, rel, "v0.0.1", nil)
	if !errors.Is(err, ErrDisabled) {
		t.Fatalf("want ErrDisabled, got %v", err)
	}
	if called {
		t.Fatal("Stage must not make a network request when self-update is disabled")
	}
}

func TestUpdateUserAgent(t *testing.T) {
	for _, tc := range []struct{ env, want string }{
		{"", ""},
		{"Captured-UA/1.0", "Captured-UA/1.0"},
	} {
		t.Run(tc.env, func(t *testing.T) {
			t.Setenv("ARTEX_HTTP_USER_AGENT", tc.env)
			calls := 0
			client := &http.Client{Transport: releaseTransport(func(req *http.Request) (*http.Response, error) {
				calls++
				if got := req.UserAgent(); tc.want == "" && !strings.HasPrefix(got, "Mozilla/5.0 ") {
					t.Errorf("random UA missing: %q", got)
				} else if tc.want != "" && got != tc.want {
					t.Errorf("User-Agent = %q, want %q", got, tc.want)
				}
				body := `{"tag_name":"v0.3.17"}`
				return &http.Response{StatusCode: http.StatusOK, Body: io.NopCloser(strings.NewReader(body))}, nil
			})}
			// FetchLatest refuses without a request while online update is
			// compiled out (Enabled == false); the download helper still has to
			// carry the configured identity.
			wantCalls := 2
			if Enabled {
				wantCalls = 3
				if _, err := FetchLatest(context.Background(), client); err != nil {
					t.Fatal(err)
				}
			}
			for _, name := range []string{"SHA256SUMS", "artex.zip"} {
				body, err := get(context.Background(), client, "https://github.com/"+Repo+"/releases/download/v0.3.17/"+name)
				if err != nil {
					t.Fatal(err)
				}
				body.Close()
			}
			if calls != wantCalls {
				t.Fatalf("calls = %d, want %d", calls, wantCalls)
			}
		})
	}
}
