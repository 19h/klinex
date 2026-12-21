package main

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func policy(t *testing.T, configs ...Config) Policy {
	t.Helper()
	p, err := compile(configs...)
	if err != nil {
		t.Fatal(err)
	}
	return p
}
func TestRules(t *testing.T) {
	off := false
	defaults := Config{Rules: []Rule{
		{ID: "short", Pattern: "Secret", Replacement: "X"},
		{Pattern: "SecretProject", Replacement: "Alias"},
		{Pattern: "Alias", Replacement: "Other"},
		{Pattern: "Alias", Replacement: "Ignored"},
		{Match: "regex", Pattern: "ID-([0-9]+)", CaseSensitive: &off, Replacement: "$$$1x"},
	}}
	p := policy(t, defaults)
	if got := p.mask("SecretProject Alias id-4 Secret"); got != "Alias Other $4x X" {
		t.Fatal(got)
	}
	p = policy(t, defaults, Config{Rules: []Rule{{ID: "short", Enabled: &off}, {Pattern: "Project", Replacement: "Local"}}})
	if got := p.mask("SecretProject"); got != "SecretLocal" {
		t.Fatal(got)
	}
	p = policy(t, Config{Rules: []Rule{{Pattern: "Secret", Extent: "value", Replacement: "hidden"}}})
	if got := p.mask("before Secret after"); got != "hidden" {
		t.Fatal(got)
	}
}
func TestInvalid(t *testing.T) {
	for _, r := range []Rule{{}, {Match: "regex", Pattern: "a*"}, {Match: "regex", Pattern: "\\b"}, {Match: "regex", Pattern: "(?=x)"}, {Match: "regex", Pattern: "a", Replacement: "$1"}, {Category: "functions", Pattern: "x"}} {
		if _, err := compile(Config{Rules: []Rule{r}}); err == nil {
			t.Errorf("accepted %+v", r)
		}
	}
}
func TestHooks(t *testing.T) {
	c := Config{Rules: []Rule{{Pattern: "Secret", Replacement: "Alias"}}}
	p := policy(t, c)
	event := object{"hook_event_name": "PostToolUse", "tool_name": "mcp__test__search", "tool_response": []any{object{"type": "text", "text": "Secret"}, object{"type": "image", "data": "pixels"}}}
	if (Policy{}).handle(event) != nil {
		t.Fatal("disabled policy changed result")
	}
	data, _ := json.Marshal(p.handle(event))
	if strings.Contains(string(data), "Secret") || strings.Contains(string(data), "pixels") || !strings.Contains(string(data), "Alias") {
		t.Fatal(string(data))
	}
	e := object{"hook_event_name": "PreToolUse", "tool_name": "FutureTool", "tool_input": object{"nested": []any{"Secret", false}}}
	if p.handle(e)["hookSpecificOutput"].(object)["permissionDecision"] != "deny" {
		t.Fatal("expected denial")
	}
	c.Input = "replace"
	e["tool_input"] = object{"nested": []any{"Secret", false}}
	spec := policy(t, c).handle(e)["hookSpecificOutput"].(object)
	if spec["permissionDecision"] != nil || spec["updatedInput"].(object)["nested"].([]any)[0] != "Alias" {
		t.Fatal(spec)
	}
	if p.handle(object{"hook_event_name": "PostToolUseFailure", "error": "Secret"})["continue"] != false {
		t.Fatal("expected stop")
	}
}
func TestPaths(t *testing.T) {
	on := true
	c := Config{RestorePaths: &on, Rules: []Rule{{Pattern: "Secret", Replacement: "Alias"}}}
	p := policy(t, c)
	e := object{"hook_event_name": "PreToolUse", "tool_name": "Read", "tool_input": object{"file_path": "/Alias/test"}}
	spec := p.handle(e)["hookSpecificOutput"].(object)
	if spec["updatedInput"].(object)["file_path"] != "/Secret/test" {
		t.Fatal(spec)
	}
	e["tool_name"] = "Bash"
	e["tool_input"] = object{"command": "echo Alias"}
	if p.handle(e) != nil {
		t.Fatal("expanded command")
	}
	c.Rules = append(c.Rules, Rule{Pattern: "Other", Replacement: "Alias"})
	if _, err := compile(c); err == nil {
		t.Fatal("accepted ambiguous path")
	}
}

func TestPolicyLookup(t *testing.T) {
	home := t.TempDir()
	t.Setenv("HOME", home)
	t.Setenv("CLAUDE_CONFIG_DIR", "")
	t.Setenv("KLINEX_POLICY", "")
	write := func(dir, name, pattern string) string {
		t.Helper()
		if err := os.MkdirAll(dir, 0700); err != nil {
			t.Fatal(err)
		}
		path := filepath.Join(dir, name)
		if err := os.WriteFile(path, []byte(`{"rules":[{"pattern":"`+pattern+`","replacement":"X"}]}`), 0600); err != nil {
			t.Fatal(err)
		}
		return path
	}
	check := func(want string) {
		t.Helper()
		p, err := load()
		if err != nil {
			t.Fatal(err)
		}
		if got := p.mask("base normal custom explicit"); got != want {
			t.Fatalf("got %q, want %q", got, want)
		}
	}
	check("base normal custom explicit")
	write(filepath.Join(home, ".config", "klinex"), "rules.json", "base")
	write(filepath.Join(home, ".claude"), "klinex.rules.json", "normal")
	check("X X custom explicit")
	custom := t.TempDir()
	t.Setenv("CLAUDE_CONFIG_DIR", custom)
	check("X normal custom explicit")
	write(custom, "klinex.rules.json", "custom")
	check("X normal X explicit")
	t.Setenv("KLINEX_POLICY", write(home, "override.json", "explicit"))
	check("X normal custom X")
	t.Setenv("KLINEX_POLICY", filepath.Join(home, "missing.json"))
	if _, err := load(); !os.IsNotExist(err) {
		t.Fatalf("missing explicit file: %v", err)
	}
}
