package main

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestCodexPolicySelection(t *testing.T) {
	home := t.TempDir()
	t.Setenv("HOME", home)
	t.Setenv("KLINEX_POLICY", "")
	t.Setenv("CODEX_HOME", "")
	for _, dir := range []string{".codex", "other"} {
		if dir == "other" {
			t.Setenv("CODEX_HOME", filepath.Join(home, dir))
		}
		folder := filepath.Join(home, dir)
		if err := os.Mkdir(folder, 0700); err != nil {
			t.Fatal(err)
		}
		file := filepath.Join(folder, "klinex.rules.json")
		if err := os.WriteFile(file, []byte(`{"rules":[{"pattern":"test","replacement":"`+dir+`"}]}`), 0600); err != nil {
			t.Fatal(err)
		}
		p, err := loadFor("CODEX_HOME", ".codex")
		if err != nil || p.mask("test") != dir {
			t.Fatal(dir, err)
		}
		expectDenied(t, p.codexHook(object{"hook_event_name": "PreToolUse", "tool_input": object{"command": "cat " + file}}, true))
	}
	t.Setenv("KLINEX_POLICY", filepath.Join(home, ".codex", "klinex.rules.json"))
	p, err := loadFor("CODEX_HOME", ".codex")
	if err != nil || p.mask("test") != ".codex" {
		t.Fatal(err)
	}
}

func TestCodexHooks(t *testing.T) {
	on := true
	p := policy(t, Config{Input: "replace", Rules: []Rule{
		{Pattern: "alpha", IgnoreCase: &on, PreserveCase: true, Replacement: "bravo"},
		{Pattern: "secret", Action: "deny"},
	}})
	pre := object{"hook_event_name": "PreToolUse", "tool_name": "apply_patch", "tool_input": object{"command": "Add Alpha"}}
	spec := p.codexHook(pre, true)["hookSpecificOutput"].(object)
	if spec["permissionDecision"] != "allow" || spec["updatedInput"].(object)["command"] != "Add Bravo" {
		t.Fatal(spec)
	}
	pre["tool_input"] = object{"command": "secret"}
	expectDenied(t, p.codexHook(pre, true))
	post := object{"hook_event_name": "PostToolUse", "tool_name": "mcp__test__search"}
	for _, tc := range []struct {
		value any
		want  string
	}{
		{"Alpha", "Bravo"},
		{object{"content": []any{object{"text": "ALPHA"}}}, `{"content":[{"text":"BRAVO"}]}`},
		{object{"content": []any{object{"type": "image", "data": "pixels"}}}, "[media withheld]"},
		{object{"secret": "unrelated"}, withheld},
	} {
		post["tool_response"] = tc.value
		out := p.codexHook(post, true)
		if out["decision"] != "block" || !strings.Contains(out["reason"].(string), tc.want) {
			t.Fatal(out)
		}
		if strings.HasPrefix(out["reason"].(string), filteredNote) != (tc.want != withheld) {
			t.Fatal(out)
		}
	}
	post["tool_response"] = "ordinary"
	if p.codexHook(post, true) != nil {
		t.Fatal("changed ordinary result")
	}
	for _, e := range []object{pre, post} {
		data, _ := json.Marshal(p.codexHook(e, false))
		if !strings.Contains(string(data), policyFailure) || strings.Contains(string(data), "secret") {
			t.Fatal(string(data))
		}
	}
}

func TestCodexDirectText(t *testing.T) {
	on := true
	p := policy(t, Config{CodexTextFeedback: &on, Rules: []Rule{{Pattern: "original", Replacement: "filtered"}, {Action: "deny", Pattern: "secret"}}})
	event := object{"hook_event_name": "PostToolUse", "tool_response": "original"}
	out := p.codexHook(event, true)
	if out["continue"] != false || out["reason"] != "filtered" || out["decision"] != nil {
		t.Fatal(out)
	}
	for _, value := range []any{"secret", object{"text": "original"}} {
		event["tool_response"] = value
		if p.codexHook(event, true)["decision"] != "block" {
			t.Fatal("expected blocked result")
		}
	}
}
