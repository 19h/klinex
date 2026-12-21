package main

import (
	"os"
	"path/filepath"
	"strings"
)

const denial = "This tool call contained text marked as confidential. You are forbidden from trying to bypass this restriction."

// Inspect keys as well as values before applying any replacement rules.
func containsText(value any, match func(string) bool) bool {
	switch v := value.(type) {
	case string:
		return match(v)
	case []any:
		for _, item := range v {
			if containsText(item, match) {
				return true
			}
		}
	case object:
		for key, item := range v {
			if match(key) || containsText(item, match) {
				return true
			}
		}
	}
	return false
}

func denyCall() object {
	return object{"hookSpecificOutput": object{
		"hookEventName":            "PreToolUse",
		"permissionDecision":       "deny",
		"permissionDecisionReason": denial,
	}}
}

func (p Policy) checkInput(g *guard, input any) object {
	if g.scope != nil && g.scope.reject(input) {
		return denyCall()
	}
	if containsText(input, g.referencesPolicy) {
		return denyCall()
	}
	if p.denied(input) {
		return denyCall()
	}
	return nil
}

func (p Policy) denied(value any) bool {
	for _, re := range p.deny {
		if containsText(value, re.MatchString) {
			return true
		}
	}
	return false
}

type guard struct {
	scope      *pathScope
	cwd        string
	files      []string
	identities []os.FileInfo
	expand     *strings.Replacer
}

func newGuard(e object) *guard {
	home, _ := os.UserHomeDir()
	cwd, _ := e["cwd"].(string)
	if cwd == "" {
		cwd, _ = os.Getwd()
	}
	dir := os.Getenv("CLAUDE_CONFIG_DIR")
	standard := filepath.Join(home, ".claude")
	if dir == "" {
		dir = standard
	}
	codexDir := os.Getenv("CODEX_HOME")
	if codexDir == "" {
		codexDir = filepath.Join(home, ".codex")
	}
	g := &guard{cwd: cwd, expand: strings.NewReplacer("${CODEX_HOME}", codexDir, "$CODEX_HOME", codexDir, "${HOME}", home, "$HOME", home, "${CLAUDE_CONFIG_DIR}", dir, "$CLAUDE_CONFIG_DIR", dir)}
	for _, name := range []string{filepath.Join(codexDir, "klinex.rules.json"), filepath.Join(home, ".codex", "klinex.rules.json"), filepath.Join(home, ".config", "klinex", "rules.json"), filepath.Join(standard, "klinex.rules.json"), filepath.Join(dir, "klinex.rules.json"), os.Getenv("KLINEX_POLICY")} {
		if name == "" {
			continue
		}
		path, err := filepath.Abs(name)
		if err != nil {
			continue
		}
		g.files = append(g.files, path)
		if e["tool_target_is_remote"] == true {
			continue
		}
		if info, err := os.Stat(path); err == nil {
			g.identities = append(g.identities, info)
			if resolved, err := filepath.EvalSymlinks(path); err == nil && resolved != path {
				g.files = append(g.files, resolved)
			}
		}
	}
	return g
}

// Shell arguments are inspected as text. Never execute commands or expand arbitrary variables.
func (g *guard) referencesPolicy(s string) bool {
	if s == "" {
		return false
	}
	if strings.Contains(s, "$KLINEX_POLICY") || strings.Contains(s, "${KLINEX_POLICY}") || strings.Contains(s, "klinex.rules.json") || strings.Contains(s, ".config/klinex/rules.json") {
		return true
	}
	for _, file := range g.files {
		if strings.Contains(s, file) {
			return true
		}
	}
	if g.isFile(s) {
		return true
	}
	for _, word := range strings.FieldsFunc(s, func(r rune) bool { return strings.ContainsRune(" \t\r\n'\";|&<>()=,\u0060", r) }) {
		if word != s && g.isFile(word) {
			return true
		}
	}
	return false
}

func (g *guard) isFile(word string) bool {
	if word == "" || len(word) > 4096 {
		return false
	}
	path := g.expand.Replace(strings.TrimPrefix(word, "file://"))
	if strings.HasPrefix(path, "~/") {
		path = g.expand.Replace("$HOME" + path[1:])
	}
	if !filepath.IsAbs(path) {
		path = filepath.Join(g.cwd, path)
	}
	path = filepath.Clean(path)
	for _, file := range g.files {
		if path == file {
			return true
		}
		if strings.ContainsAny(path, "*?[") {
			if ok, _ := filepath.Match(path, file); ok {
				return true
			}
		}
	}
	if len(g.identities) > 0 {
		if info, err := os.Stat(path); err == nil {
			for _, protected := range g.identities {
				if os.SameFile(info, protected) {
					return true
				}
			}
		}
	}
	return false
}
