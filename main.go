package main

import (
	"encoding/json"
	"fmt"
	"io"
	"os"
	"strings"
)

type object = map[string]any

func stop() object {
	return object{"continue": false, "stopReason": "Klinex could not safely filter this event. Check the policy and hook configuration locally."}
}

func binaryBlock(m object) bool {
	switch m["type"] {
	case "image", "audio", "document", "pdf", "video":
		return true
	}
	if m["isImage"] == true || m["blob"] != nil {
		return true
	}
	return false
}

func (p Policy) walk(value any) (any, bool) {
	switch v := value.(type) {
	case string:
		masked := p.mask(v)
		return masked, masked != v
	case []any:
		changed := false
		for i, item := range v {
			updated, diff := p.walk(item)
			v[i] = updated
			changed = changed || diff
		}
		return v, changed
	case object:
		if binaryBlock(v) {
			return object{"type": "text", "text": "[media withheld]"}, true
		}
		changed := false
		for key, item := range v {
			updated, diff := p.walk(item)
			v[key] = updated
			changed = changed || diff
		}
		return v, changed
	}
	return value, false
}

// Restore only dedicated local path fields. Commands, content and remote
// calls must never acquire original names from the reverse mapping.
func (p Policy) restorePath(tool string, input object) (changed, refused bool) {
	var field string
	switch tool {
	case "Read", "Write", "Edit":
		field = "file_path"
	case "Glob", "Grep":
		field = "path"
	default:
		return false, false
	}
	path, ok := input[field].(string)
	if !ok || len(p.paths) == 0 {
		return false, false
	}
	original := Policy{rules: p.paths}.mask(path)
	if original == path {
		return false, false
	}
	if p.mask(original) != path {
		return false, true
	}
	input[field] = original
	return true, false
}

func (p Policy) handle(e object) object {
	if len(p.rules) == 0 && len(p.deny) == 0 && e["hook_event_name"] != "PreToolUse" {
		return nil
	}
	event, _ := e["hook_event_name"].(string)
	tool, _ := e["tool_name"].(string)
	spec := object{"hookEventName": event}
	switch event {
	case "PreToolUse":
		input, ok := e["tool_input"].(object)
		if !ok {
			return stop()
		}
		guard := newGuard(e)
		if len(p.blocked) > 0 {
			guard.scope = newPathScope(guard.cwd, tool, p.blocked, e["tool_target_is_remote"] == true)
		}
		if decision := p.checkInput(guard, input); decision != nil {
			return decision
		}
		if len(p.rules) == 0 {
			return nil
		}
		updated, changed := p.walk(input)
		restored, refused := false, false
		if !changed {
			restored, refused = p.restorePath(tool, input)
		}
		if changed || restored {
			if decision := p.checkInput(guard, updated); decision != nil {
				return decision
			}
		}
		switch {
		case refused || (changed && p.input == "deny"):
			return denyCall()
		case restored || changed:
			spec["updatedInput"] = updated
		default:
			return nil
		}
	case "PostToolUse":
		result, ok := e["tool_response"]
		if !ok {
			return stop()
		}
		if p.denied(result) {
			return p.withhold(e, result)
		}
		if m, ok := result.(object); ok && binaryBlock(m) {
			switch tool {
			case "Read":
				result = object{"type": "text", "file": object{"filePath": "[withheld]", "content": "[media withheld]", "numLines": 1, "startLine": 1, "totalLines": 1}}
			case "Bash":
				result = object{"stdout": "[media withheld]", "stderr": "", "interrupted": false, "isImage": false}
			default:
				result = "[media withheld]"
			}
			spec["updatedToolOutput"] = result
		} else {
			updated, changed := p.walk(result)
			if changed && p.denied(updated) {
				return p.withhold(e, updated)
			}
			if !changed {
				return nil
			}
			if strings.HasPrefix(tool, "mcp__") || e["mcp_server"] != nil {
				switch updated.(type) {
				case string, []any:
				default:
					data, err := json.Marshal(updated)
					if err != nil {
						return stop()
					}
					updated = string(data)
				}
			}
			spec["updatedToolOutput"] = updated
		}
	case "PostToolUseFailure":
		if _, changed := p.walk(e["error"]); changed {
			return object{"continue": false, "stopReason": "Klinex detected sensitive text in a tool failure. Claude Code cannot rewrite this error."}
		}
		if p.denied(e["error"]) {
			return object{"hookSpecificOutput": object{"hookEventName": event, "additionalContext": "The tool error contains confidential text. Do not repeat it or try to bypass this restriction."}}
		}
		return nil
	default:
		return stop()
	}
	return object{"hookSpecificOutput": spec}
}

func main() {
	args := os.Args[1:]
	codex := len(args) > 0 && args[0] == "codex"
	var p Policy
	var err error
	if codex {
		args = args[1:]
		p, err = loadFor("CODEX_HOME", ".codex")
	} else {
		p, err = load()
	}
	if len(args) == 1 && args[0] == "preview" {
		data, readErr := io.ReadAll(os.Stdin)
		if err != nil || readErr != nil {
			fmt.Fprintln(os.Stderr, "Klinex could not read policy or sample.")
			os.Exit(1)
		}
		masked := p.mask(string(data))
		if p.denied(string(data)) || p.denied(masked) {
			fmt.Println(withheld)
			return
		}
		fmt.Print(masked)
		return
	}
	dec := json.NewDecoder(os.Stdin)
	dec.UseNumber()
	var event object
	response := stop()
	valid := dec.Decode(&event) == nil && dec.Decode(new(any)) == io.EOF
	if codex {
		response = p.codexHook(event, valid && err == nil)
	} else if valid {
		if err == nil {
			response = p.handle(event)
		} else if event["hook_event_name"] == "PreToolUse" {
			response = object{"hookSpecificOutput": object{"hookEventName": "PreToolUse", "permissionDecision": "deny", "permissionDecisionReason": "Klinex could not load its confidentiality policy. Check the policy locally."}}
		}
	}
	if response != nil {
		json.NewEncoder(os.Stdout).Encode(response)
	}
}
