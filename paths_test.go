package main

import (
	"os"
	"path/filepath"
	"testing"
)

func TestBlockedTrees(t *testing.T) {
	p := policy(t, Config{BlockedPaths: []string{"/foo/bar"}})
	for _, tc := range []struct {
		cwd, cmd string
		deny     bool
	}{
		{"/tmp", "find / -name '*.foo'", true},
		{"/tmp", "find /tmp /foo -type f", true},
		{"/tmp", "/usr/bin/find /foo/bar -print", true},
		{"/foo", "find -name '*.foo'", true},
		{"/foo", "find .", true},
		{"/foo", "find safe -name '*.foo'", false},
		{"/foo", "find /foo/barista -type f", false},
		{"/tmp", "find /foo -path /foo/bar -prune", true},
		{"/tmp", "find /safe -name '*.foo' | head", false},
		{"/tmp", "true && find / | head", true},
		{"/tmp", "find \"$ROOT\" -type f", true},
		{"/tmp", "find /foo/* -type d", true},
		{"/tmp", "cat '/foo/bar/a b'", true},
		{"/tmp", "cat /foo/ba'r'/file", true},
		{"/tmp", "cat /foo/barista", false},
		{"/tmp", "cat /foo/bar/../other", true},
		{"/foo", "cat ./bar/notes", true},
		{"/foo", "printf ok > bar/new", true},
		{"/foo", "cp -r . /tmp/copy", true},
		{"/tmp", "rm -r /foo", true},
		{"/tmp", "grep -R pattern /foo", true},
		{"/foo", "rg pattern", true},
		{"/tmp", "rg pattern /safe", false},
		{"/tmp", "ls /foo/other/../bar", true},
		{"/foo/bar", "pwd", true},
	} {
		t.Run(tc.cmd, func(t *testing.T) {
			e := object{"hook_event_name": "PreToolUse", "tool_name": "Bash", "cwd": tc.cwd, "tool_input": object{"command": tc.cmd}}
			for _, out := range []object{p.handle(e), p.codexHook(e, true)} {
				if tc.deny {
					expectDenied(t, out)
				} else if out != nil {
					t.Fatalf("unexpected denial: %v", out)
				}
			}
		})
	}
}

func TestPathTools(t *testing.T) {
	dir := t.TempDir()
	root := filepath.Join(dir, "private")
	if err := os.Mkdir(root, 0700); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(root, filepath.Join(dir, "alias")); err != nil {
		t.Fatal(err)
	}
	file := filepath.Join(dir, "record")
	if err := os.WriteFile(file, []byte("sample"), 0600); err != nil {
		t.Fatal(err)
	}
	if err := os.Link(file, filepath.Join(dir, "link")); err != nil {
		t.Fatal(err)
	}
	p := policy(t, Config{BlockedPaths: []string{root}}, Config{BlockedPaths: []string{file}, Input: "replace", Rules: []Rule{{Pattern: "rewrite", Replacement: "private"}}})
	for _, tc := range []struct {
		tool  string
		input object
		deny  bool
	}{
		{"Read", object{"file_path": "alias/new"}, true},
		{"Glob", object{"path": "public", "pattern": "../private/*.go"}, true},
		{"mcp__test__run", object{"argv": []any{"find", "/", "-name", "*.foo"}}, true},
		{"Bash", object{"command": "find public -name '*.foo'"}, false},
		{"Read", object{"file_path": "link"}, true},
		{"Read", object{"file_path": "file://" + root + "/test"}, true},
		{"Write", object{"file_path": "rewrite/test"}, true},
		{"Edit", object{"file_path": "public.txt"}, false},
		{"Glob", object{"pattern": "**/*.foo"}, true},
		{"Grep", object{"path": ".", "pattern": "value"}, true},
		{"Grep", object{"path": "public", "pattern": "value"}, false},
		{"Bash", object{"command": "find .", "workdir": "public"}, false},
		{"Bash", object{"command": "find .", "workdir": "private"}, true},
		{"mcp__test__files", object{"params": []any{object{"path": root}}}, true},
		{"apply_patch", object{"command": "*** Begin Patch\n*** Update File: public\n*** Move to: private/new\n*** End Patch"}, true},
	} {
		t.Run(tc.tool, func(t *testing.T) {
			e := object{"hook_event_name": "PreToolUse", "tool_name": tc.tool, "cwd": dir, "tool_input": tc.input}
			out := p.handle(e)
			if tc.deny {
				expectDenied(t, out)
			} else if out != nil {
				t.Fatal(out)
			}
		})
	}
}

func TestPathPolicy(t *testing.T) {
	for _, bad := range []string{"", "relative", "/foo/*"} {
		if _, err := compile(Config{BlockedPaths: []string{bad}}); err == nil {
			t.Fatalf("accepted %q", bad)
		}
	}
	file := filepath.Join(t.TempDir(), "paths.json")
	if err := os.WriteFile(file, []byte(`{"blocked_paths":["/foo/bar"]}`), 0600); err != nil {
		t.Fatal(err)
	}
	t.Setenv("HOME", t.TempDir())
	t.Setenv("KLINEX_POLICY", file)
	p, err := load()
	if err != nil || len(p.blocked) != 1 {
		t.Fatal(err)
	}
	expectDenied(t, p.handle(object{"hook_event_name": "PreToolUse", "tool_name": "Bash", "tool_input": object{"command": "find / -name '*.foo'"}}))
}
