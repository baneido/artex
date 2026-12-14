package intel

import (
	"testing"
)

func TestParseMispEventAndRestSearchShapes(t *testing.T) {
	cases := []struct {
		name string
		body string
		want int
	}{
		{"event", `{"Event":{"Attribute":[
			{"type":"ip-dst","value":"198.51.100.7","to_ids":true},
			{"type":"domain","value":"Evil.Example."},
			{"type":"filename","value":"dropper.exe"}
		]}}`, 2},
		{"restSearch", `{"response":[{"Event":{"Attribute":[
			{"type":"url","value":"https://evil.example/x"},
			{"type":"md5","value":"d41d8cd98f00b204e9800998ecf8427e"}
		]}}]}`, 2},
		{"bare", `{"Attribute":[{"type":"ip-src|port","value":"203.0.113.9|4444"}]}`, 1},
	}
	for _, c := range cases {
		res, err := ParseMisp([]byte(c.body))
		if err != nil {
			t.Fatalf("%s: %v", c.name, err)
		}
		if len(res.Indicators) != c.want {
			t.Fatalf("%s: indicators=%d want %d (%+v)", c.name, len(res.Indicators), c.want, res.Indicators)
		}
		if len(res.Skipped) == 0 && c.name == "event" {
			t.Fatalf("event: expected the filename attribute to be skipped")
		}
	}
}

func TestParseMispNormalizesPortSuffixAndConfidence(t *testing.T) {
	res, err := ParseMisp([]byte(`{"Attribute":[
		{"type":"ip-dst|port","value":"203.0.113.9|8443","to_ids":true},
		{"type":"domain","value":"Bad.Example.","confidence":0.9}
	]}`))
	if err != nil {
		t.Fatal(err)
	}
	if len(res.Indicators) != 2 {
		t.Fatalf("indicators = %+v", res.Indicators)
	}
	if res.Indicators[0].Value != "203.0.113.9" {
		t.Fatalf("port suffix not stripped: %+v", res.Indicators[0])
	}
	if res.Indicators[0].Confidence != 0.7 {
		t.Fatalf("to_ids confidence = %v, want 0.7", res.Indicators[0].Confidence)
	}
	if res.Indicators[1].Confidence != 0.9 {
		t.Fatalf("explicit confidence = %v, want 0.9", res.Indicators[1].Confidence)
	}
}

func TestParseMispRejectsEmptyAndBadInput(t *testing.T) {
	if _, err := ParseMisp(nil); err == nil {
		t.Fatal("empty document must be rejected")
	}
	if _, err := ParseMisp([]byte(`{"Attribute":[]}`)); err == nil {
		t.Fatal("attribute-less document must be rejected")
	}
	if _, err := ParseMisp([]byte(`{"Attribute":[{"type":"filename","value":"a.exe"}]}`)); err == nil {
		t.Fatal("document with no usable indicators must be rejected")
	}
	if _, err := ParseMisp([]byte(`not json`)); err == nil {
		t.Fatal("invalid JSON must be rejected")
	}
}
