package intel

import (
	"encoding/json"
	"errors"
	"fmt"
	"strings"
)

// MISP exports are untrusted input. This file only turns the JSON into typed
// attribute values and maps MISP's type vocabulary onto the platform's IOC
// kinds; normalization and storage stay in the db layer so every importer goes
// through exactly the same validator.

// MaxMispAttributes bounds one export. A larger event should be split by time
// window on the MISP side instead of being pulled in one request.
const MaxMispAttributes = 20000

// MispAttribute is one attribute that maps to an IOC kind.
type MispAttribute struct {
	MispType   string
	Kind       string // ipv4 / ipv6 / domain / url / file_hash
	Value      string
	Confidence float64
}

// MispSkip is one attribute that could not become an IOC, with its reason.
type MispSkip struct {
	Index  int    `json:"index"`
	Type   string `json:"type"`
	Value  string `json:"value"`
	Reason string `json:"reason"`
}

// MispResult is the parsed form of one MISP document.
type MispResult struct {
	Attributes int             `json:"attributes"`
	Indicators []MispAttribute `json:"-"`
	Skipped    []MispSkip      `json:"skipped"`
}

// mispAttribute is the subset of the MISP attribute schema this parser reads.
type mispAttribute struct {
	Type       string    `json:"type"`
	Value      string    `json:"value"`
	ToIDS      bool      `json:"to_ids"`
	Deleted    bool      `json:"deleted"`
	Confidence float64   `json:"confidence"`
	Tags       []mispTag `json:"Tag"`
}

type mispTag struct {
	Name string `json:"name"`
}

// mispDocument accepts a full MISP event, a restSearch response envelope, and
// the bare attribute list, because operators paste all three forms.
type mispDocument struct {
	Event struct {
		Attributes []mispAttribute `json:"Attribute"`
	} `json:"Event"`
	Response []struct {
		Event struct {
			Attributes []mispAttribute `json:"Attribute"`
		} `json:"Event"`
	} `json:"response"`
	Attributes []mispAttribute `json:"Attribute"`
}

// MispTypeToKind maps the MISP attribute types that have an exact IOC
// counterpart. Anything else (filename, regkey, mutex, …) is skipped with a
// reason rather than forced into a lossy type.
var MispTypeToKind = map[string]string{
	"ip-src":      "ipv4",
	"ip-dst":      "ipv4",
	"ip-src|port": "ipv4",
	"ip-dst|port": "ipv4",
	"domain":      "domain",
	"hostname":    "domain",
	"domain|ip":   "domain",
	"url":         "url",
	"link":        "url",
	"md5":         "file_hash",
	"sha1":        "file_hash",
	"sha256":      "file_hash",
	"sha512":      "file_hash",
}

// ParseMisp converts one MISP JSON document into typed attributes. Unmappable,
// deleted or empty attributes are reported in Skipped instead of disappearing.
func ParseMisp(body []byte) (*MispResult, error) {
	if len(body) == 0 {
		return nil, errors.New("empty MISP document")
	}
	if len(body) > MaxStixBytes {
		return nil, fmt.Errorf("MISP document exceeds %d bytes", MaxStixBytes)
	}
	var doc mispDocument
	if err := json.Unmarshal(body, &doc); err != nil {
		return nil, fmt.Errorf("invalid MISP JSON: %w", err)
	}
	attrs := doc.Attributes
	attrs = append(attrs, doc.Event.Attributes...)
	for _, item := range doc.Response {
		attrs = append(attrs, item.Event.Attributes...)
	}
	if len(attrs) == 0 {
		return nil, errors.New("MISP document contains no attributes")
	}
	if len(attrs) > MaxMispAttributes {
		return nil, fmt.Errorf("MISP document exceeds %d attributes", MaxMispAttributes)
	}

	out := &MispResult{Attributes: len(attrs), Indicators: []MispAttribute{}, Skipped: []MispSkip{}}
	for i, attr := range attrs {
		if attr.Deleted {
			out.Skipped = append(out.Skipped, MispSkip{Index: i, Type: attr.Type, Value: attr.Value, Reason: "attribute is deleted"})
			continue
		}
		kind, ok := MispTypeToKind[strings.ToLower(strings.TrimSpace(attr.Type))]
		if !ok {
			out.Skipped = append(out.Skipped, MispSkip{Index: i, Type: attr.Type, Value: attr.Value, Reason: "no IOC counterpart for this MISP type"})
			continue
		}
		value := strings.TrimSpace(attr.Value)
		// ip-src|port / ip-dst|port carry "1.2.3.4|80"; keep the address only.
		if strings.HasSuffix(strings.ToLower(attr.Type), "|port") {
			if cut := strings.IndexByte(value, '|'); cut > 0 {
				value = value[:cut]
			}
		}
		if value == "" {
			out.Skipped = append(out.Skipped, MispSkip{Index: i, Type: attr.Type, Reason: "empty value"})
			continue
		}
		out.Indicators = append(out.Indicators, MispAttribute{
			MispType: attr.Type, Kind: kind, Value: value, Confidence: mispConfidence(attr),
		})
	}
	if len(out.Indicators) == 0 {
		return nil, fmt.Errorf("MISP document yielded no usable indicators (%d skipped)", len(out.Skipped))
	}
	return out, nil
}

// mispConfidence prefers MISP's own confidence, then the to_ids flag (an
// attribute marked for IDS use is actionable), then a neutral 0.5 so an
// unannotated export is neither over- nor under-trusted.
func mispConfidence(attr mispAttribute) float64 {
	if attr.Confidence > 0 && attr.Confidence <= 1 {
		return attr.Confidence
	}
	if attr.ToIDS {
		return 0.7
	}
	return 0.5
}
