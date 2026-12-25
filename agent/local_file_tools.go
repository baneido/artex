package agent

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strings"

	actool "github.com/Autumn-27/norma/tool"
)

// ensureTmpDir builds and creates a per-task or per-session private temporary
// directory (<root>/.tmp) so local-mode tools never share the host /tmp.
func ensureTmpDir(root string) string {
	dir := filepath.Join(root, ".tmp")
	_ = os.MkdirAll(dir, 0o755)
	return dir
}

// wrapLocalFileTools confines built-in filesystem tools to hostRoot in local
// mode so Task A cannot read Task B's files, temp artifacts, or host /tmp via
// path traversal or symlink escapes.
func wrapLocalFileTools(tools []actool.CoreTool, hostRoot, defaultSubdir string) []actool.CoreTool {
	cleanRoot := filepath.Clean(hostRoot)
	out := make([]actool.CoreTool, len(tools))
	for i, t := range tools {
		switch t.Name() {
		case "Read", "Write", "Edit", "MultiEdit", "LS", "Glob", "Grep":
			out[i] = &confinedFileTool{
				CoreTool:      t,
				hostRoot:      cleanRoot,
				defaultSubdir: defaultSubdir,
			}
		default:
			out[i] = t
		}
	}
	return out
}

type confinedFileTool struct {
	actool.CoreTool
	hostRoot      string
	defaultSubdir string
}

func (c *confinedFileTool) Call(ctx context.Context, in json.RawMessage, tc *actool.ToolContext) (actool.Result, error) {
	rewritten, err := c.checkAndRewriteInput(in)
	if err != nil {
		return actool.Errorf(err.Error()), nil
	}
	return c.CoreTool.Call(ctx, rewritten, tc)
}

func (c *confinedFileTool) checkAndRewriteInput(in json.RawMessage) (json.RawMessage, error) {
	if len(bytes.TrimSpace(in)) == 0 {
		return in, nil
	}
	var m map[string]any
	if err := json.Unmarshal(in, &m); err != nil {
		return nil, fmt.Errorf("invalid tool arguments: %w", err)
	}
	seenCanon := map[string]bool{}
	rewrites := map[string]struct {
		canon string
		val   string
	}{}
	for k, raw := range m {
		var canon string
		switch {
		case strings.EqualFold(k, "file_path"):
			canon = "file_path"
		case strings.EqualFold(k, "path"):
			canon = "path"
		default:
			continue
		}
		if seenCanon[canon] {
			return nil, fmt.Errorf("duplicate %s parameter", canon)
		}
		seenCanon[canon] = true
		if raw == nil {
			continue
		}
		strVal, ok := raw.(string)
		if !ok {
			return nil, fmt.Errorf("%s must be a string", canon)
		}
		if strings.TrimSpace(strVal) == "" {
			continue
		}
		resolved, allowed := resolveConfinedPath(c.hostRoot, c.defaultSubdir, strVal)
		if !allowed {
			return nil, fmt.Errorf("path %q is outside task workspace (%s)", strVal, c.hostRoot)
		}
		rewrites[k] = struct {
			canon string
			val   string
		}{canon: canon, val: resolved}
	}
	if len(rewrites) == 0 {
		return in, nil
	}
	for origKey, rw := range rewrites {
		if origKey != rw.canon {
			delete(m, origKey)
		}
		m[rw.canon] = rw.val
	}
	out, err := json.Marshal(m)
	if err != nil {
		return nil, fmt.Errorf("encode tool arguments: %w", err)
	}
	return out, nil
}

// resolveConfinedPath resolves rawPath relative to hostRoot/defaultSubdir (if
// relative) or directly (if absolute), follows symlinks along the deepest
// existing ancestor, and verifies the resulting path stays within hostRoot.
func resolveConfinedPath(hostRoot, defaultSubdir, rawPath string) (string, bool) {
	absRoot, err := filepath.Abs(hostRoot)
	if err != nil {
		return "", false
	}
	realRoot, err := evalPathWithTail(absRoot)
	if err != nil {
		return "", false
	}

	candidate := strings.TrimSpace(rawPath)
	if !filepath.IsAbs(candidate) {
		base := absRoot
		if strings.TrimSpace(defaultSubdir) != "" {
			base = filepath.Join(absRoot, defaultSubdir)
		}
		candidate = filepath.Join(base, candidate)
	}
	absCand, err := filepath.Abs(candidate)
	if err != nil {
		return "", false
	}
	realCand, err := evalPathWithTail(absCand)
	if err != nil {
		return "", false
	}
	rel, err := filepath.Rel(realRoot, realCand)
	if err != nil {
		return "", false
	}
	if rel == ".." || strings.HasPrefix(rel, ".."+string(filepath.Separator)) {
		return "", false
	}
	return realCand, true
}

const maxSymlinkHops = 40

// evalPathWithTail resolves symlinks on the deepest existing ancestor of p and
// re-attaches any non-existent trailing path components. Dangling symlinks are
// inspected with os.Lstat and followed explicitly so a symlink pointing to a
// non-existent target outside the workspace cannot bypass confinement on Write.
func evalPathWithTail(p string) (string, error) {
	cur := filepath.Clean(p)
	var tail []string
	hops := 0
	for {
		resolved, err := filepath.EvalSymlinks(cur)
		if err == nil {
			for i := len(tail) - 1; i >= 0; i-- {
				resolved = filepath.Join(resolved, tail[i])
			}
			return filepath.Clean(resolved), nil
		}
		if !os.IsNotExist(err) {
			return "", err
		}
		// EvalSymlinks returns ENOENT for both non-existent entries and dangling
		// symlinks. Inspect with Lstat to catch and resolve dangling symlinks.
		if info, lerr := os.Lstat(cur); lerr == nil && info.Mode()&os.ModeSymlink != 0 {
			hops++
			if hops > maxSymlinkHops {
				return "", fmt.Errorf("too many symlink hops resolving %q", p)
			}
			target, rerr := os.Readlink(cur)
			if rerr != nil {
				return "", rerr
			}
			if !filepath.IsAbs(target) {
				target = filepath.Join(filepath.Dir(cur), target)
			}
			for i := len(tail) - 1; i >= 0; i-- {
				target = filepath.Join(target, tail[i])
			}
			tail = nil
			cur = filepath.Clean(target)
			continue
		}
		parent := filepath.Dir(cur)
		if parent == cur {
			return "", err
		}
		tail = append(tail, filepath.Base(cur))
		cur = parent
	}
}
