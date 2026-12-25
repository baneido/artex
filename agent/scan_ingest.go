package agent

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"encoding/xml"
	"fmt"
	"io"
	"net/url"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"

	"github.com/Autumn-27/artex/db"
	actool "github.com/Autumn-27/norma/tool"
)

const (
	// scanMaxFileBytes caps scanner output files read by ingest_scan_output (32 MiB).
	scanMaxFileBytes = 32 * 1024 * 1024
	// scanMaxAssets caps assets ingested from one scanner output file.
	scanMaxAssets = 10000
	// scanMaxNotable caps notable summary items returned per category.
	scanMaxNotable = 25
)

type scanSummary struct {
	Format               string              `json:"format"`
	Path                 string              `json:"path"`
	ParsedRecords        int                 `json:"parsed_records"`
	InsertedAssets       int                 `json:"inserted_assets"`
	BlockedAssets        int                 `json:"blocked_assets,omitempty"`
	SkippedRecords       int                 `json:"skipped_records,omitempty"`
	Truncated            bool                `json:"truncated,omitempty"`
	InconclusiveFiltered []string            `json:"inconclusive_filtered_hosts,omitempty"`
	Notable              map[string][]string `json:"notable,omitempty"`
	Errors               []string            `json:"errors,omitempty"`
}

type parsedScanResult struct {
	format               string
	parsedRecords        int
	skippedRecords       int
	truncated            bool
	assets               []assetInputItem
	inconclusiveFiltered []string
	notable              map[string][]string
}

func (p *parsedScanResult) addNotable(kind, item string) {
	if p.notable == nil {
		p.notable = map[string][]string{}
	}
	if len(p.notable[kind]) < scanMaxNotable {
		p.notable[kind] = append(p.notable[kind], item)
	}
}

func (p *parsedScanResult) addAsset(item assetInputItem) {
	if len(p.assets) >= scanMaxAssets {
		p.truncated = true
		return
	}
	p.assets = append(p.assets, item)
}

// ingestScanOutput parses structured output from nmap (-oX), nuclei (-jsonl),
// httpx (-json/-jsonl), or ffuf (-of json), upserts in-scope discovered assets
// deterministically into AssetStore, and returns a compact summary so raw
// scanner output never floods the LLM context window.
func (t *ToolSet) ingestScanOutput() actool.CoreTool {
	return writeTool("ingest_scan_output",
		"Parse a structured scanner output file in the current workspace (nmap -oX XML, nuclei -jsonl, httpx -json, or ffuf -of json), deterministically upsert discovered in-scope assets into the asset graph, and return a compact summary (hosts, open services, endpoints, nuclei hits, and filtered-only inconclusive nmap hosts). Use this instead of reading large raw scanner outputs into context.",
		obj(map[string]any{
			"path":   str("Path to the scanner output file inside the current working directory (relative or absolute within workspace)"),
			"format": map[string]any{"type": "string", "enum": []string{"auto", "nmap", "nuclei", "httpx", "ffuf"}, "description": "Scanner output format (default auto)"},
		}, "path"),
		func(ctx context.Context, in json.RawMessage) (actool.Result, error) {
			var a struct {
				Path   string `json:"path"`
				Format string `json:"format"`
			}
			if err := json.Unmarshal(in, &a); err != nil {
				return actool.Errorf(fmt.Sprintf("invalid arguments: %v", err)), nil
			}
			rawPath := strings.TrimSpace(a.Path)
			if rawPath == "" {
				return actool.Errorf("path is required"), nil
			}
			resolved, err := resolveScanFilePath(ctx, rawPath)
			if err != nil {
				return actool.Errorf(err.Error()), nil
			}
			data, err := readCappedFile(resolved, scanMaxFileBytes)
			if err != nil {
				return actool.Errorf(fmt.Sprintf("read scan file: %v", err)), nil
			}
			parsed, err := parseScanOutput(data, a.Format)
			if err != nil {
				return actool.Errorf(fmt.Sprintf("parse scan output: %v", err)), nil
			}
			sum := scanSummary{
				Format:               parsed.format,
				Path:                 rawPath,
				ParsedRecords:        parsed.parsedRecords,
				SkippedRecords:       parsed.skippedRecords,
				Truncated:            parsed.truncated,
				InconclusiveFiltered: parsed.inconclusiveFiltered,
				Notable:              parsed.notable,
			}
			if t.as != nil && len(parsed.assets) > 0 {
				t.persistParsedScanAssets(parsed.assets, &sum)
			}
			return jsonResult(sum)
		})
}

func resolveScanFilePath(ctx context.Context, rawPath string) (string, error) {
	ri := RunInfoFrom(ctx)
	root := strings.TrimSpace(ri.WorkDir)
	if root == "" {
		return "", fmt.Errorf("workspace directory unavailable")
	}
	absRoot, err := filepath.Abs(root)
	if err != nil {
		return "", err
	}
	realRoot, err := filepath.EvalSymlinks(absRoot)
	if err != nil {
		realRoot = absRoot
	}
	cand := rawPath
	if !filepath.IsAbs(cand) {
		cand = filepath.Join(absRoot, cand)
	}
	absCand, err := filepath.Abs(cand)
	if err != nil {
		return "", err
	}
	realCand, err := filepath.EvalSymlinks(absCand)
	if err != nil {
		return "", fmt.Errorf("scan output file not found: %s", rawPath)
	}
	rel, err := filepath.Rel(realRoot, realCand)
	if err != nil || rel == ".." || strings.HasPrefix(rel, ".."+string(filepath.Separator)) {
		return "", fmt.Errorf("path %q is outside workspace (%s)", rawPath, root)
	}
	return realCand, nil
}

func readCappedFile(path string, limit int64) ([]byte, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	data, err := io.ReadAll(io.LimitReader(f, limit+1))
	if err != nil {
		return nil, err
	}
	if int64(len(data)) > limit {
		return nil, fmt.Errorf("file exceeds maximum size (%d bytes)", limit)
	}
	return data, nil
}

func (t *ToolSet) persistParsedScanAssets(items []assetInputItem, sum *scanSummary) {
	blockRules, _ := t.as.ListAssetInterceptRules()
	var allowRules []db.AssetInterceptRule
	if t.taskID > 0 {
		if tb, ta, err := t.as.TaskInterceptRulesSplit(t.taskID); err == nil {
			blockRules = append(blockRules, tb...)
			allowRules = ta
		}
	}
	for _, item := range items {
		domains, ips, urls := assetInterceptCandidates(item)
		if d := db.EvaluateAssetGate(blockRules, allowRules, domains, ips, urls); !d.Allowed {
			sum.BlockedAssets++
			continue
		}
		var (
			id  int64
			err error
		)
		switch item.Type {
		case "ip":
			id, err = t.as.UpsertIP(db.UpsertIPReq{
				IP:           item.IP,
				BoundDomains: item.BoundDomains,
				OpenPorts:    item.OpenPorts,
				TaskID:       t.taskID,
			})
		case "service":
			if item.URL != "" {
				id, err = t.as.UpsertHTTPService(db.UpsertHTTPServiceReq{
					URL:           item.URL,
					Technologies:  item.Technologies,
					StatusCode:    item.StatusCode,
					ContentLength: item.ContentLength,
					PageTitle:     item.PageTitle,
					IP:            item.IP,
					TaskID:        t.taskID,
				})
			} else {
				id, err = t.as.UpsertOtherService(db.UpsertOtherServiceReq{
					Domain:      item.Domain,
					IP:          item.IP,
					Port:        item.Port,
					ServiceName: item.ServiceName,
					TaskID:      t.taskID,
				})
			}
		case "endpoint":
			id, err = t.as.UpsertEndpoint(db.UpsertEndpointReq{
				URL:    item.URL,
				Method: item.Method,
				TaskID: t.taskID,
			})
		}
		if err != nil {
			if len(sum.Errors) < 10 {
				sum.Errors = append(sum.Errors, err.Error())
			}
			continue
		}
		if id > 0 {
			sum.InsertedAssets++
			t.writes.Assets++
			if t.ts != nil && t.ownerNode > 0 {
				_ = t.ts.Anchor(t.ownerNode, id)
			}
		}
	}
}

func parseScanOutput(data []byte, format string) (*parsedScanResult, error) {
	trimmed := bytes.TrimSpace(data)
	if len(trimmed) == 0 {
		return nil, fmt.Errorf("empty scan output file")
	}
	fmtName := strings.ToLower(strings.TrimSpace(format))
	if fmtName == "" || fmtName == "auto" {
		fmtName = detectScanFormat(trimmed)
	}
	switch fmtName {
	case "nmap":
		return parseNmapXML(trimmed)
	case "ffuf":
		return parseFfufJSON(trimmed)
	case "nuclei":
		return parseNucleiJSONL(trimmed)
	case "httpx":
		return parseHttpxJSONL(trimmed)
	default:
		return nil, fmt.Errorf("unable to detect scan format (specify format: nmap, nuclei, httpx, or ffuf)")
	}
}

func detectScanFormat(trimmed []byte) string {
	if bytes.HasPrefix(trimmed, []byte("<")) && bytes.Contains(trimmed[:min(len(trimmed), 512)], []byte("nmaprun")) {
		return "nmap"
	}
	if bytes.HasPrefix(trimmed, []byte("{")) {
		var probe map[string]any
		if json.Unmarshal(trimmed, &probe) == nil {
			if _, ok := probe["results"]; ok {
				if _, hasCmd := probe["commandline"]; hasCmd {
					return "ffuf"
				}
			}
		}
	}
	// Line-delimited JSON: inspect first non-empty JSON line.
	sc := bufio.NewScanner(bytes.NewReader(trimmed))
	sc.Buffer(make([]byte, 0, 64*1024), 2*1024*1024)
	for sc.Scan() {
		line := bytes.TrimSpace(sc.Bytes())
		if len(line) == 0 {
			continue
		}
		var obj map[string]any
		if json.Unmarshal(line, &obj) != nil {
			continue
		}
		if _, ok := obj["template-id"]; ok {
			return "nuclei"
		}
		if _, ok := obj["matched-at"]; ok {
			return "nuclei"
		}
		if _, ok := obj["status_code"]; ok {
			return "httpx"
		}
		if _, ok := obj["webserver"]; ok {
			return "httpx"
		}
		if _, ok := obj["url"]; ok {
			return "httpx"
		}
	}
	return ""
}

// --- nmap -oX XML ---

type nmapRun struct {
	Hosts []nmapHost `xml:"host"`
}

type nmapHost struct {
	Addresses []nmapAddr `xml:"address"`
	Hostnames struct {
		Items []struct {
			Name string `xml:"name,attr"`
		} `xml:"hostname"`
	} `xml:"hostnames"`
	Ports struct {
		Items []nmapPort `xml:"port"`
	} `xml:"ports"`
}

type nmapAddr struct {
	Addr     string `xml:"addr,attr"`
	AddrType string `xml:"addrtype,attr"`
}

type nmapPort struct {
	Protocol string `xml:"protocol,attr"`
	PortID   int    `xml:"portid,attr"`
	State    struct {
		State string `xml:"state,attr"`
	} `xml:"state"`
	Service struct {
		Name    string `xml:"name,attr"`
		Product string `xml:"product,attr"`
		Version string `xml:"version,attr"`
		Tunnel  string `xml:"tunnel,attr"`
	} `xml:"service"`
}

func parseNmapXML(data []byte) (*parsedScanResult, error) {
	var run nmapRun
	if err := xml.Unmarshal(data, &run); err != nil {
		return nil, fmt.Errorf("invalid nmap XML: %w", err)
	}
	res := &parsedScanResult{format: "nmap"}
	for _, h := range run.Hosts {
		res.parsedRecords++
		var ip string
		for _, a := range h.Addresses {
			if a.AddrType == "ipv4" || a.AddrType == "ipv6" {
				ip = strings.TrimSpace(a.Addr)
				break
			}
		}
		var domains []string
		for _, hn := range h.Hostnames.Items {
			if d := strings.ToLower(strings.TrimSpace(hn.Name)); d != "" {
				domains = append(domains, d)
			}
		}
		var openPorts []db.PortService
		openCount, closedCount, filteredCount := 0, 0, 0
		for _, p := range h.Ports.Items {
			switch strings.ToLower(strings.TrimSpace(p.State.State)) {
			case "open":
				openCount++
				svcName := strings.ToLower(strings.TrimSpace(p.Service.Name))
				if svcName == "" {
					svcName = "tcp"
				}
				openPorts = append(openPorts, db.PortService{Port: p.PortID, Service: svcName})
				host := ip
				if len(domains) > 0 {
					host = domains[0]
				}
				if isHTTPService(svcName, p.Service.Tunnel) && host != "" {
					scheme := "http"
					if p.Service.Tunnel == "ssl" || strings.Contains(svcName, "https") || p.PortID == 443 || p.PortID == 8443 {
						scheme = "https"
					}
					u := fmt.Sprintf("%s://%s:%d", scheme, host, p.PortID)
					if (scheme == "http" && p.PortID == 80) || (scheme == "https" && p.PortID == 443) {
						u = fmt.Sprintf("%s://%s", scheme, host)
					}
					var techs []string
					if prod := strings.TrimSpace(p.Service.Product + " " + p.Service.Version); prod != "" {
						techs = append(techs, prod)
					}
					res.addAsset(assetInputItem{Type: "service", URL: u, IP: ip, Technologies: techs})
					res.addNotable("http_services", u)
				} else if host != "" {
					var dom string
					if len(domains) > 0 {
						dom = domains[0]
					}
					res.addAsset(assetInputItem{Type: "service", Domain: dom, IP: ip, Port: p.PortID, ServiceName: svcName})
					res.addNotable("open_ports", fmt.Sprintf("%s:%d/%s (%s)", host, p.PortID, p.Protocol, svcName))
				}
			case "closed":
				closedCount++
			case "filtered", "open|filtered":
				filteredCount++
			}
		}
		if ip != "" && len(openPorts) > 0 {
			sort.Slice(openPorts, func(i, j int) bool { return openPorts[i].Port < openPorts[j].Port })
			res.addAsset(assetInputItem{Type: "ip", IP: ip, BoundDomains: domains, OpenPorts: openPorts})
		}
		// Filtered-only host scans are inconclusive (firewall/packet drop), NOT dead hosts.
		if openCount == 0 && closedCount == 0 && filteredCount > 0 {
			label := ip
			if label == "" && len(domains) > 0 {
				label = domains[0]
			}
			if label != "" && len(res.inconclusiveFiltered) < scanMaxNotable {
				res.inconclusiveFiltered = append(res.inconclusiveFiltered, fmt.Sprintf("%s (%d filtered ports; inconclusive — do not assume host is dead)", label, filteredCount))
			}
		}
	}
	return res, nil
}

func isHTTPService(name, tunnel string) bool {
	if name == "http" || name == "https" || name == "http-proxy" || name == "http-alt" || strings.HasPrefix(name, "http") {
		return true
	}
	return tunnel == "ssl" && strings.Contains(name, "http")
}

// --- httpx -json / -jsonl ---

type httpxEntry struct {
	URL           string   `json:"url"`
	StatusCode    int      `json:"status_code"`
	ContentLength int      `json:"content_length"`
	Title         string   `json:"title"`
	Host          string   `json:"host"`
	Tech          []string `json:"tech"`
	WebServer     string   `json:"webserver"`
}

func parseHttpxJSONL(data []byte) (*parsedScanResult, error) {
	res := &parsedScanResult{format: "httpx"}
	sc := bufio.NewScanner(bytes.NewReader(data))
	sc.Buffer(make([]byte, 0, 64*1024), 4*1024*1024)
	for sc.Scan() {
		line := bytes.TrimSpace(sc.Bytes())
		if len(line) == 0 {
			continue
		}
		var e httpxEntry
		if err := json.Unmarshal(line, &e); err != nil {
			res.skippedRecords++
			continue
		}
		rawURL := strings.TrimSpace(e.URL)
		if rawURL == "" {
			res.skippedRecords++
			continue
		}
		res.parsedRecords++
		techs := append([]string(nil), e.Tech...)
		if ws := strings.TrimSpace(e.WebServer); ws != "" {
			techs = append(techs, ws)
		}
		var scPtr *int
		if e.StatusCode > 0 {
			v := e.StatusCode
			scPtr = &v
		}
		var clPtr *int64
		if e.ContentLength > 0 {
			v := int64(e.ContentLength)
			clPtr = &v
		}
		res.addAsset(assetInputItem{
			Type:          "service",
			URL:           rawURL,
			StatusCode:    scPtr,
			ContentLength: clPtr,
			PageTitle:     e.Title,
			Technologies:  techs,
			IP:            strings.TrimSpace(e.Host),
		})
		res.addNotable("http_services", fmt.Sprintf("%d %s (len=%d)", e.StatusCode, rawURL, e.ContentLength))
	}
	return res, nil
}

// --- nuclei -jsonl ---

type nucleiEntry struct {
	TemplateID string `json:"template-id"`
	MatchedAt  string `json:"matched-at"`
	Host       string `json:"host"`
	IP         string `json:"ip"`
	Info       struct {
		Name     string `json:"name"`
		Severity string `json:"severity"`
	} `json:"info"`
}

func parseNucleiJSONL(data []byte) (*parsedScanResult, error) {
	res := &parsedScanResult{format: "nuclei"}
	sc := bufio.NewScanner(bytes.NewReader(data))
	sc.Buffer(make([]byte, 0, 64*1024), 4*1024*1024)
	for sc.Scan() {
		line := bytes.TrimSpace(sc.Bytes())
		if len(line) == 0 {
			continue
		}
		var e nucleiEntry
		if err := json.Unmarshal(line, &e); err != nil {
			res.skippedRecords++
			continue
		}
		if strings.TrimSpace(e.TemplateID) == "" && strings.TrimSpace(e.MatchedAt) == "" {
			res.skippedRecords++
			continue
		}
		res.parsedRecords++
		target := strings.TrimSpace(e.MatchedAt)
		if target == "" {
			target = strings.TrimSpace(e.Host)
		}
		if u, err := url.Parse(target); err == nil && (u.Scheme == "http" || u.Scheme == "https") && u.Host != "" {
			base := u.Scheme + "://" + u.Host
			res.addAsset(assetInputItem{Type: "service", URL: base, IP: strings.TrimSpace(e.IP)})
			if u.Path != "" && u.Path != "/" {
				res.addAsset(assetInputItem{Type: "endpoint", URL: target, Method: "GET"})
			}
		}
		sev := strings.ToLower(strings.TrimSpace(e.Info.Severity))
		if sev == "" {
			sev = "info"
		}
		// Keep notable items strictly structured (template-id + severity + URL)
		// without interpolating untrusted target-controlled response text.
		res.addNotable("nuclei_hits", fmt.Sprintf("[%s] %s @ %s", sev, strings.TrimSpace(e.TemplateID), target))
	}
	return res, nil
}

// --- ffuf -of json ---

type ffufOutput struct {
	Results []struct {
		URL    string `json:"url"`
		Status int    `json:"status"`
		Length int    `json:"length"`
		Words  int    `json:"words"`
		Lines  int    `json:"lines"`
	} `json:"results"`
}

func parseFfufJSON(data []byte) (*parsedScanResult, error) {
	var doc ffufOutput
	if err := json.Unmarshal(data, &doc); err != nil {
		return nil, fmt.Errorf("invalid ffuf JSON: %w", err)
	}
	res := &parsedScanResult{format: "ffuf"}
	for _, r := range doc.Results {
		rawURL := strings.TrimSpace(r.URL)
		if rawURL == "" {
			res.skippedRecords++
			continue
		}
		res.parsedRecords++
		res.addAsset(assetInputItem{Type: "endpoint", URL: rawURL, Method: "GET"})
		res.addNotable("endpoints", fmt.Sprintf("%d %s (len=%s)", r.Status, rawURL, strconv.Itoa(r.Length)))
	}
	return res, nil
}
