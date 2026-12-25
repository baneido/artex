package agent

import (
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"

	actool "github.com/Autumn-27/norma/tool"
)

func TestLocalFileToolsIsolateTaskAFromTaskBAndHostTmp(t *testing.T) {
	base := t.TempDir()
	taskARoot := ensureRunDir(base, 1, 0)
	taskARun := ensureRunDir(base, 1, 11)
	taskATmp := ensureTmpDir(taskARoot)

	taskBRoot := ensureRunDir(base, 2, 0)
	taskBTmp := ensureTmpDir(taskBRoot)

	if err := os.WriteFile(filepath.Join(taskARun, "a.txt"), []byte("task-A-ok"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(taskATmp, "a_tmp.txt"), []byte("task-A-tmp"), 0o600); err != nil {
		t.Fatal(err)
	}
	taskBSecret := filepath.Join(taskBTmp, "b_secret.txt")
	if err := os.WriteFile(taskBSecret, []byte("task-B-secret"), 0o600); err != nil {
		t.Fatal(err)
	}
	outsideTmp := filepath.Join(t.TempDir(), "global-tmp.txt")
	if err := os.WriteFile(outsideTmp, []byte("global-secret"), 0o600); err != nil {
		t.Fatal(err)
	}
	escapeLink := filepath.Join(taskARun, "escape.txt")
	if err := os.Symlink(taskBSecret, escapeLink); err != nil {
		t.Fatal(err)
	}

	wrapped := wrapLocalFileTools(guardedDefaultTools(), taskARoot, "i11")
	byName := map[string]actool.CoreTool{}
	for _, tl := range wrapped {
		byName[tl.Name()] = tl
	}
	readTool := byName["Read"]
	writeTool := byName["Write"]
	lsTool := byName["LS"]
	if readTool == nil || writeTool == nil || lsTool == nil {
		t.Fatal("expected Read, Write, and LS tools")
	}

	tc := &actool.ToolContext{WorkingDir: taskARun}

	// Task A can read its own intent file, read its own .tmp file, and write a new file inside its workspace.
	inOwn, _ := json.Marshal(map[string]any{"file_path": "a.txt"})
	res, err := readTool.Call(context.Background(), inOwn, tc)
	if err != nil || res.IsError || !strings.Contains(res.Flatten(), "task-A-ok") {
		t.Fatalf("task A failed reading own file: %s %v", res.Flatten(), err)
	}
	inOwnTmp, _ := json.Marshal(map[string]any{"file_path": filepath.Join(taskATmp, "a_tmp.txt")})
	res, err = readTool.Call(context.Background(), inOwnTmp, tc)
	if err != nil || res.IsError || !strings.Contains(res.Flatten(), "task-A-tmp") {
		t.Fatalf("task A failed reading own tmp file: %s %v", res.Flatten(), err)
	}
	inNewWrite, _ := json.Marshal(map[string]any{"file_path": "sub/new.txt", "content": "created-inside"})
	res, err = writeTool.Call(context.Background(), inNewWrite, tc)
	if err != nil || res.IsError {
		t.Fatalf("task A failed writing inside own dir: %s %v", res.Flatten(), err)
	}

	// Task A must not read Task B's temp file, host /tmp, traversal, or symlink escape.
	for _, blocked := range []string{
		taskBSecret,
		outsideTmp,
		"../../2/.tmp/b_secret.txt",
		escapeLink,
	} {
		inBlocked, _ := json.Marshal(map[string]any{"file_path": blocked})
		res, err = readTool.Call(context.Background(), inBlocked, tc)
		if err != nil {
			t.Fatalf("unexpected error for %q: %v", blocked, err)
		}
		if !res.IsError || strings.Contains(res.Flatten(), "task-B-secret") || strings.Contains(res.Flatten(), "global-secret") {
			t.Fatalf("task A unexpectedly accessed %q: %s", blocked, res.Flatten())
		}
	}

	// Task A must not list Task B's directory.
	inLSB, _ := json.Marshal(map[string]any{"path": taskBRoot})
	res, err = lsTool.Call(context.Background(), inLSB, tc)
	if err != nil || !res.IsError {
		t.Fatalf("task A unexpectedly listed task B dir: %s %v", res.Flatten(), err)
	}

	// Alert 1 regression: case-variant JSON keys (File_Path / PATH) must not bypass confinement.
	for _, rawIn := range []string{
		`{"File_Path":` + jsonQuote(taskBSecret) + `}`,
		`{"FILE_PATH":` + jsonQuote(outsideTmp) + `}`,
		`{"file_path":"a.txt","File_Path":` + jsonQuote(taskBSecret) + `}`,
	} {
		res, err = readTool.Call(context.Background(), []byte(rawIn), tc)
		if err != nil || !res.IsError || strings.Contains(res.Flatten(), "task-B-secret") || strings.Contains(res.Flatten(), "global-secret") {
			t.Fatalf("case-variant Read unexpectedly succeeded for %s: %s %v", rawIn, res.Flatten(), err)
		}
	}
	res, err = lsTool.Call(context.Background(), []byte(`{"PATH":`+jsonQuote(taskBRoot)+`}`), tc)
	if err != nil || !res.IsError {
		t.Fatalf("case-variant LS unexpectedly succeeded: %s %v", res.Flatten(), err)
	}

	// Alert 2 regression: dangling file and directory symlinks pointing outside workspace must be rejected on Write.
	outsideTarget := filepath.Join(t.TempDir(), "pwned.txt")
	danglingFile := filepath.Join(taskARun, "dangling_out.txt")
	if err := os.Symlink(outsideTarget, danglingFile); err != nil {
		t.Fatal(err)
	}
	inDanglingFile, _ := json.Marshal(map[string]any{"file_path": "dangling_out.txt", "content": "escape"})
	res, err = writeTool.Call(context.Background(), inDanglingFile, tc)
	if err != nil || !res.IsError {
		t.Fatalf("Write through dangling file symlink should fail, got %s %v", res.Flatten(), err)
	}
	if _, statErr := os.Stat(outsideTarget); !os.IsNotExist(statErr) {
		t.Fatalf("outside target %s was created through dangling symlink", outsideTarget)
	}

	outsideDir := filepath.Join(t.TempDir(), "newdir")
	danglingDir := filepath.Join(taskARun, "dangling_dir")
	if err := os.Symlink(outsideDir, danglingDir); err != nil {
		t.Fatal(err)
	}
	inDanglingDir, _ := json.Marshal(map[string]any{"file_path": "dangling_dir/pwned.txt", "content": "escape"})
	res, err = writeTool.Call(context.Background(), inDanglingDir, tc)
	if err != nil || !res.IsError {
		t.Fatalf("Write through dangling dir symlink should fail, got %s %v", res.Flatten(), err)
	}
	if _, statErr := os.Stat(filepath.Join(outsideDir, "pwned.txt")); !os.IsNotExist(statErr) {
		t.Fatalf("outside file was created through dangling directory symlink")
	}
}

func jsonQuote(s string) string {
	b, _ := json.Marshal(s)
	return string(b)
}
