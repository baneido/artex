package server

import (
	"context"
	"errors"
	"fmt"
	"log"
	"os/exec"
	"path/filepath"
	"strings"
	"time"

	"github.com/Autumn-27/artex/db"
	"github.com/Autumn-27/artex/mcphttp"
	"github.com/Autumn-27/artex/security/sandbox"
	actool "github.com/Autumn-27/norma/tool"
)

// mcpClient is the shared surface of a connected MCP server (stdio, Streamable HTTP,
// or legacy SSE),
// so tools/list and cleanup are handled uniformly regardless of transport.
type mcpClient interface {
	Tools(context.Context) ([]actool.CoreTool, error)
	Close() error
}

var lookPath = exec.LookPath

// resolveStdioMCPCommand prefers a locally installed playwright-mcp binary
// when an MCP server is configured as `npx @playwright/mcp ...`. In images
// where `@playwright/mcp` is installed globally, calling the binary directly
// keeps `npx` from contacting the registry. When no local binary exists the
// configured command is left exactly as the operator wrote it: upstream
// v0.3.32 injected `-y` here, which made an unpinned package download and run
// without a prompt.
func resolveStdioMCPCommand(command string, args []string) (string, []string) {
	out := append([]string(nil), args...)
	if filepath.Base(strings.TrimSpace(command)) != "npx" {
		return command, out
	}
	pkgIdx := -1
	for i, arg := range out {
		if arg == "-y" || arg == "--yes" {
			continue
		}
		if strings.HasPrefix(arg, "-") {
			continue
		}
		if arg == "@playwright/mcp" || strings.HasPrefix(arg, "@playwright/mcp@") {
			pkgIdx = i
		}
		break
	}
	if pkgIdx < 0 {
		return command, out
	}
	if bin, err := lookPath("playwright-mcp"); err == nil && strings.TrimSpace(bin) != "" {
		rest := make([]string, 0, len(out)-1)
		for i, arg := range out {
			if i == pkgIdx || (i < pkgIdx && (arg == "-y" || arg == "--yes")) {
				continue
			}
			rest = append(rest, arg)
		}
		return bin, rest
	}
	return command, out
}

// connectMCP dials one MCP server per its transport. Callers must Close the client.
// workDir sets the subprocess working directory for stdio MCP servers when non-empty.
func connectMCP(ctx context.Context, m *db.MCPServer, workDir string) (mcpClient, error) {
	switch m.Transport {
	case "stdio":
		if m.Command == "" {
			return nil, fmt.Errorf("stdio transport is missing a command")
		}
		if sandbox.Enabled() {
			return nil, errors.New("stdio MCP is disabled in sandbox mode; use an explicit HTTP MCP trust boundary or ARTEX_TOOL_SANDBOX=host")
		}
		cmd, args := resolveStdioMCPCommand(m.Command, jsonStrSlice(m.Args))
		return newStdioMCPClient(ctx, m.Name, workDir, cmd, jsonStrMap(m.Env), args...)
	case "http":
		if m.URL == "" {
			return nil, fmt.Errorf("http transport is missing a URL")
		}
		// env map doubles as HTTP headers (e.g. Authorization).
		return mcphttp.New(ctx, m.Name, m.URL, jsonStrMap(m.Env), m.Insecure)
	case "sse":
		if m.URL == "" {
			return nil, fmt.Errorf("sse transport is missing a URL")
		}
		return mcphttp.NewSSE(ctx, m.Name, m.URL, jsonStrMap(m.Env), m.Insecure)
	default:
		return nil, fmt.Errorf("unknown transport %q", m.Transport)
	}
}

// discoverAndCacheMCP connects to one MCP, lists its tools, and persists the tool
// names to mcp_tools_cache so the UI shows them without a live connection.
func (s *Server) discoverAndCacheMCP(ctx context.Context, m *db.MCPServer) error {
	cl, err := connectMCP(ctx, m, s.m.dir)
	if err != nil {
		return err
	}
	defer cl.Close()
	ts, err := cl.Tools(ctx)
	if err != nil {
		return err
	}
	tools := make([]db.MCPTool, 0, len(ts))
	for _, t := range ts {
		tools = append(tools, db.MCPTool{Name: t.Name(), Description: t.Description()})
	}
	if err := s.m.pg.SaveMCPTools(m.ID, tools); err != nil {
		return err
	}
	log.Printf("[mcp] %s discovered and cached %d tools", m.Name, len(tools))
	return nil
}

// discoverEmptyMCPsOnStartup fills the tool cache for any enabled MCP that has none
// yet (notably the seeded browser MCP on first run). Runs sequentially in one
// goroutine so we never spawn many stdio servers (npx) at once, and never blocks
// startup. Best-effort: a failure leaves the cache empty to retry next start.
func (s *Server) discoverEmptyMCPsOnStartup() {
	servers, err := s.m.pg.ListMCP()
	if err != nil {
		log.Printf("[mcp] startup auto-discovery: failed to read list: %v", err)
		return
	}
	for _, m := range servers {
		if !m.Enabled || len(m.Tools) > 0 {
			continue
		}
		ctx, cancel := context.WithTimeout(s.ctx, 90*time.Second)
		if err := s.discoverAndCacheMCP(ctx, m); err != nil {
			log.Printf("[mcp] startup auto-discovery of %s failed: %v", m.Name, err)
		}
		cancel()
	}
}
