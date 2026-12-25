package mcphttp

import (
	"context"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

func TestStreamableClientRejectsOversizedJSONResponse(t *testing.T) {
	t.Parallel()
	oversized := strings.Repeat("a", maxMCPResponseBytes+1024)
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		fmt.Fprintf(w, `{"jsonrpc":"2.0","id":1,"result":{"padding":"%s"}}`, oversized)
	}))
	defer srv.Close()

	_, err := New(context.Background(), "oversized", srv.URL, nil, false)
	if err == nil || !strings.Contains(err.Error(), "exceeds") {
		t.Fatalf("expected oversized response rejection, got %v", err)
	}
}
