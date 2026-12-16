package traffic

import (
	"net/url"
	"testing"

	mproxy "github.com/lqqyt2423/go-mitmproxy/proxy"
)

func TestEgressMatcher(t *testing.T) {
	m := parseEgressAllow([]string{"example.com, .corp.example, 10.0.0.0/8, 203.0.113.7"})
	if !m.Allowed("example.com") || !m.Allowed("EXAMPLE.com") {
		t.Fatal("exact host not allowed")
	}
	if m.Allowed("evil.com") {
		t.Fatal("unlisted host allowed")
	}
	sub := parseEgressAllow([]string{".corp.example"})
	if !sub.Allowed("a.corp.example") || !sub.Allowed("corp.example") || sub.Allowed("evilcorp.example") {
		t.Fatal("suffix matching is wrong")
	}
	cidr := parseEgressAllow([]string{"10.0.0.0/8"})
	if !cidr.Allowed("10.2.3.4") || cidr.Allowed("11.2.3.4") {
		t.Fatal("cidr matching is wrong")
	}
	ip := parseEgressAllow([]string{"203.0.113.7"})
	if !ip.Allowed("203.0.113.7") || !ip.Allowed("203.0.113.7:8443") {
		t.Fatal("ip matching is wrong")
	}
	star := parseEgressAllow([]string{"*"})
	if !star.Allowed("anything.example") {
		t.Fatal("wildcard should allow all")
	}
}

func TestSinkBlocksUnlistedHostWhenEnforcing(t *testing.T) {
	tr := &Traffic{}
	tr.SetEgressPolicy(EgressEnforce, "example.com")
	var blocked []string
	tr.OnEgressBlock(func(host, method, url string) { blocked = append(blocked, host) })

	s := &sink{t: tr}
	denied := &mproxy.Flow{Request: &mproxy.Request{
		Method: "GET",
		URL:    mustURL(t, "https://evil.example/path"),
	}}
	s.Request(denied)
	if denied.Response == nil || denied.Response.StatusCode != 403 {
		t.Fatalf("denied request was not blocked: %+v", denied.Response)
	}
	if len(blocked) != 1 || blocked[0] != "evil.example" {
		t.Fatalf("block callback=%v", blocked)
	}

	allowed := &mproxy.Flow{Request: &mproxy.Request{
		Method: "GET",
		URL:    mustURL(t, "https://example.com/ok"),
	}}
	s.Request(allowed)
	if allowed.Response != nil {
		t.Fatal("allowed request was blocked")
	}
	if len(blocked) != 1 {
		t.Fatalf("callback fired for an allowed host: %v", blocked)
	}
}

func TestSinkDoesNotBlockWhenRecordingOnly(t *testing.T) {
	tr := &Traffic{}
	tr.SetEgressPolicy(EgressOff, "")
	s := &sink{t: tr}
	f := &mproxy.Flow{Request: &mproxy.Request{Method: "GET", URL: mustURL(t, "https://evil.example/")}}
	s.Request(f)
	if f.Response != nil {
		t.Fatal("record-only mode blocked a request")
	}
}

func mustURL(t *testing.T, raw string) *url.URL {
	t.Helper()
	u, err := url.Parse(raw)
	if err != nil {
		t.Fatal(err)
	}
	return u
}
