package config

import (
	"strings"
	"testing"
)

func TestRedactMasksSecretsAcrossFormats(t *testing.T) {
	t.Parallel()
	cases := []struct {
		name   string
		in     string
		secret string
	}{
		{"url userinfo", "postgres://artex:SuperSecret99@127.0.0.1:5432/artex?sslmode=disable", "SuperSecret99"},
		{"query params", "postgres://artex@127.0.0.1:5432/artex?password=QueryPass1&token=Tok2&api_key=Key3", "QueryPass1"},
		{"query token", "https://api.example.com/v1?api_key=SkSecretKey&ok=1", "SkSecretKey"},
		{"libpq keyword", "host=127.0.0.1 user=artex password='My Secret Pass' dbname=artex", "My Secret Pass"},
		{"malformed query fail closed", "postgres://artex@127.0.0.1/artex?password=RawSecret&bad=%ZZ", "RawSecret"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			got := Redact(tc.in)
			if strings.Contains(got, tc.secret) {
				t.Fatalf("Redact(%q) leaked secret %q in %q", tc.in, tc.secret, got)
			}
		})
	}
}
