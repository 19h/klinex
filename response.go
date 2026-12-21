package main

import "strings"

const withheld = "Klinex withheld the entire tool result because it contained confidential text. You are forbidden from trying to bypass this restriction."

// Claude validates built-in results against each tool's schema. Construct
// fresh results for known shapes so even unrelated fields are discarded.
func (p Policy) withhold(e object, result any) object {
	tool, _ := e["tool_name"].(string)
	var replacement any
	switch {
	case strings.HasPrefix(tool, "mcp__") || e["mcp_server"] != nil:
		replacement = withheld
	case tool == "Read":
		replacement = object{"type": "text", "file": object{"filePath": "[withheld]", "content": withheld, "numLines": 1, "startLine": 1, "totalLines": 1}}
	case tool == "Bash" || tool == "PowerShell":
		replacement = object{"stdout": withheld, "stderr": "", "interrupted": false, "isImage": false}
	case tool == "Grep":
		replacement = object{"mode": "content", "numFiles": 0, "filenames": []any{}, "content": withheld, "numLines": 1}
	case tool == "Glob":
		replacement = object{"durationMs": 0, "numFiles": 0, "filenames": []any{}, "truncated": false}
	case tool == "Write":
		replacement = object{"type": "update", "filePath": "[withheld]", "content": withheld, "structuredPatch": []any{}, "originalFile": nil}
	case tool == "Edit":
		replacement = object{"filePath": "[withheld]", "oldString": "", "newString": "", "originalFile": "", "structuredPatch": []any{}, "replaceAll": false}
	default:
		replacement = p.emptyResult(result)
	}
	return object{"hookSpecificOutput": object{"hookEventName": "PostToolUse", "updatedToolOutput": replacement, "additionalContext": withheld}}
}

// Preserve structural fields for otherwise unknown built-in schemas. Drop
// arrays and any keys that themselves match a deny rule.
func (p Policy) emptyResult(value any) any {
	switch v := value.(type) {
	case object:
		out := object{}
		for key, item := range v {
			if !p.denied(key) {
				out[key] = p.emptyResult(item)
			}
		}
		return out
	case []any:
		return []any{}
	case string:
		return withheld
	case bool:
		return false
	case nil:
		return nil
	default:
		return 0
	}
}
