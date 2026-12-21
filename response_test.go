package main

import (
	"encoding/json"
	"strings"
	"testing"
)

func TestWholeResponse(t *testing.T) {
	on := true
	p := policy(t, Config{Rules: []Rule{{Action: "deny", Pattern: "restricted", IgnoreCase: &on}}})
	for _, tool := range []string{"Read", "Bash", "Glob", "Grep", "Write", "Edit", "mcp__test__search", "Unknown"} {
		t.Run(tool, func(t *testing.T) {
			for _, result := range []any{
				"sibling RESTRICTED",
				object{"sibling": "other", "values": []any{object{"text": "RESTRICTED"}}},
				object{"RESTRICTED": "sibling"},
			} {
				out := p.handle(object{"hook_event_name": "PostToolUse", "tool_name": tool, "tool_response": result})
				spec, ok := out["hookSpecificOutput"].(object)
				if !ok || spec["updatedToolOutput"] == nil || spec["additionalContext"] != withheld || out["continue"] != nil {
					t.Fatal(out)
				}
				data, _ := json.Marshal(out)
				if strings.Contains(string(data), "RESTRICTED") || strings.Contains(string(data), "other") {
					t.Fatal(string(data))
				}
			}
		})
	}
	if p.handle(object{"hook_event_name": "PostToolUse", "tool_response": "ordinary"}) != nil {
		t.Fatal("unrelated result changed")
	}
}

func TestIgnoreCase(t *testing.T) {
	var c Config
	if err := json.Unmarshal([]byte(`{"rules":[{"pattern":"A.B","ignoreCase":true,"replacement":"changed"},{"pattern":"Exact","ignoreCase":false,"replacement":"X"},{"match":"fulltext","action":"deny","pattern":"TopSecret","ignoreCase":true}]}`), &c); err != nil {
		t.Fatal(err)
	}
	p := policy(t, c)
	if got := p.mask("a.b Axb exact Exact"); got != "changed Axb exact X" {
		t.Fatal(got)
	}
	expectDenied(t, p.handle(object{"hook_event_name": "PreToolUse", "tool_input": object{"args": []any{"TOPSECRET"}}}))
	on := true
	c.Rules[0].CaseSensitive = &on
	if _, err := compile(c); err == nil {
		t.Fatal("conflicting case options accepted")
	}
}

func TestDenyBeforeAndAfterReplacement(t *testing.T) {
	p := policy(t, Config{Rules: []Rule{
		{Action: "deny", Match: "regex", Pattern: "private-[0-9]+"},
		{Pattern: "private-1", Replacement: "public"},
		{Pattern: "alias", Replacement: "private-2"},
	}})
	for _, value := range []string{"private-1", "alias"} {
		out := p.handle(object{"hook_event_name": "PostToolUse", "tool_name": "mcp__test__search", "tool_response": value})
		if out["hookSpecificOutput"].(object)["updatedToolOutput"] != withheld {
			t.Fatal(out)
		}
	}
}

func TestPreserveCase(t *testing.T) {
	var c Config
	if err := json.Unmarshal([]byte(`{"rules":[{"pattern":"redwood","replacement":"generic","ignoreCase":true,"preserveCase":true}]}`), &c); err != nil {
		t.Fatal(err)
	}
	p := policy(t, c)
	if got := p.mask("redwood RedWooD REDWOOD Redwood"); got != "generic GenEriC GENERIC Generic" {
		t.Fatal(got)
	}
	for _, test := range []struct{ source, replacement, want string }{
		{"Äb", "öXYZ", "ÖxYZ"}, {"aBcd", "XY", "xY"}, {"a-2B", "XYZa", "xYZA"},
	} {
		if got := preserveCase(test.source, test.replacement); got != test.want {
			t.Fatal(got)
		}
	}
}
