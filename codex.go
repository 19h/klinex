package main

import (
	"encoding/json"
	"strings"
)

const filteredNote = "[Klinex] The tool ran. The blocked status reflects output filtering. Do not infer failure or retry solely because of this status."

const policyFailure = "Klinex could not filter this call. Check the local policy and hook configuration."

// Codex replaces the model-visible result with the hook reason. It doesn't
// accept Claude's updatedToolOutput or preserve a rewritten result's type.
func filteredFeedback(text string) object {
	if strings.TrimSpace(text) == "" {
		text = "[Klinex removed the entire output]"
	}
	return feedback(filteredNote + "\n\n" + text)
}

func feedback(reason string) object {
	return object{"decision": "block", "reason": reason}
}

func (p Policy) codexHook(e object, valid bool) object {
	switch e["hook_event_name"] {
	case "PreToolUse":
		input, ok := e["tool_input"].(object)
		if !valid || !ok || input == nil {
			return object{"hookSpecificOutput": object{"hookEventName": "PreToolUse", "permissionDecision": "deny", "permissionDecisionReason": policyFailure}}
		}
		response := p.handle(e)
		if spec, ok := response["hookSpecificOutput"].(object); ok && spec["updatedInput"] != nil {
			spec["permissionDecision"] = "allow"
		}
		return response
	case "PostToolUse":
		result, ok := e["tool_response"]
		if !ok || !valid {
			return feedback(policyFailure)
		}
		if len(p.rules) == 0 && len(p.deny) == 0 {
			return nil
		}
		if p.denied(result) {
			return feedback(withheld)
		}
		updated, changed := p.walk(result)
		if !changed {
			return nil
		}
		if p.denied(updated) {
			return feedback(withheld)
		}
		if s, ok := updated.(string); ok {
			// PostToolUse continue:false swaps model-facing text without a tool
			// error. Nested code-mode calls retain their original return value.
			if p.codexTextFeedback && strings.TrimSpace(s) != "" {
				return object{"continue": false, "stopReason": "Klinex filtered the tool result.", "reason": s}
			}
			return filteredFeedback(s)
		}
		data, err := json.Marshal(updated)
		if err != nil {
			return feedback(policyFailure)
		}
		return filteredFeedback(string(data))
	default:
		return feedback(policyFailure)
	}
}
