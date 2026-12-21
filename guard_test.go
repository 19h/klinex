package main

import (
	"os"
	"path/filepath"
	"testing"
)

func expectDenied(t *testing.T, response object) {
	t.Helper()
	spec, ok := response["hookSpecificOutput"].(object)
	if !ok || spec["permissionDecision"] != "deny" || spec["permissionDecisionReason"] != denial || response["continue"] != nil || spec["updatedInput"] != nil {
		t.Fatalf("expected per-call denial, got %v", response)
	}
}

func TestDenyRules(t *testing.T) {
	off := false
	p := policy(t, Config{Input: "replace", Rules: []Rule{
		{Action: "deny", Match: "fulltext", Pattern: "internal"},
		{Action: "deny", Match: "regex", Pattern: "private-[0-9]+", CaseSensitive: &off},
		{Pattern: "internal", Replacement: "public"},
		{Pattern: "alias", Replacement: "private-9"},
		{Action: "deny", Pattern: "disabled", Enabled: &off},
	}})
	for _, value := range []any{"some internal text", "PRIVATE-8", object{"internal": "value"}, "alias"} {
		expectDenied(t, p.handle(object{"hook_event_name": "PreToolUse", "tool_name": "mcp__test__tool", "tool_input": object{"args": []any{value}}}))
	}
	if p.handle(object{"hook_event_name": "PreToolUse", "tool_input": object{"x": "disabled"}}) != nil {
		t.Fatal("disabled rule blocked input")
	}
	if _, err := compile(Config{Rules: []Rule{{Action: "typo", Pattern: "x"}}}); err == nil {
		t.Fatal("unknown action accepted")
	}
}

func TestProtectedPolicies(t *testing.T) {
	home := t.TempDir()
	t.Setenv("HOME", home)
	t.Setenv("CLAUDE_CONFIG_DIR", filepath.Join(home, "custom"))
	file := filepath.Join(home, "active.json")
	t.Setenv("KLINEX_POLICY", file)
	if err := os.WriteFile(file, []byte(`{"rules":[]}`), 0600); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(file, filepath.Join(home, "link")); err != nil {
		t.Fatal(err)
	}
	if err := os.Link(file, filepath.Join(home, "hardlink")); err != nil {
		t.Fatal(err)
	}
	p, err := load()
	if err != nil {
		t.Fatal(err)
	}
	for _, value := range []string{"cat ~/.claude/klinex.rules.json", "cat $HOME/.config/klinex/rules.json", "$CLAUDE_CONFIG_DIR/klinex.rules.json", "cat \"$KLINEX_POLICY\"", "cat ./active.json", "cat link", "hardlink", "file://" + file, "./act*.json", file} {
		expectDenied(t, p.handle(object{"hook_event_name": "PreToolUse", "tool_name": "Read", "cwd": home, "tool_input": object{"file_path": value}}))
	}
	if p.handle(object{"hook_event_name": "PreToolUse", "cwd": home, "tool_input": object{"file_path": "elsewhere.json"}}) != nil {
		t.Fatal("unrelated file blocked")
	}
}
