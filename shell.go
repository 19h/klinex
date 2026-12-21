package main

import (
	"os"
	"path/filepath"
	"strings"

	"mvdan.cc/sh/v3/syntax"
)

// Parse without evaluating the command. Accept static words and simple
// pipelines. If the shell determines a path at runtime, deny the call.
func (s *pathScope) shell(command string) bool {
	file, err := syntax.NewParser().Parse(strings.NewReader(command), "")
	if err != nil {
		return true
	}
	for _, stmt := range file.Stmts {
		if s.statement(stmt) {
			return true
		}
	}
	return false
}

func (s *pathScope) statement(stmt *syntax.Stmt) bool {
	for _, redirect := range stmt.Redirs {
		if redirect.Hdoc != nil {
			return true
		}
		name, ok := s.word(redirect.Word.Parts)
		if !ok || s.blocked(name, true) {
			return true
		}
	}
	switch cmd := stmt.Cmd.(type) {
	case *syntax.BinaryCmd:
		return s.statement(cmd.X) || s.statement(cmd.Y)
	case *syntax.Subshell:
		for _, sub := range cmd.Stmts {
			if s.statement(sub) {
				return true
			}
		}
		return false
	case *syntax.CallExpr:
		if len(cmd.Assigns) > 0 {
			return true
		}
		var args []string
		for _, arg := range cmd.Args {
			word, ok := s.word(arg.Parts)
			if !ok {
				return true
			}
			args = append(args, word)
		}
		return s.arguments(args)
	default:
		return true
	}
}

func (s *pathScope) word(parts []syntax.WordPart) (string, bool) {
	var b strings.Builder
	for _, part := range parts {
		switch p := part.(type) {
		case *syntax.Lit:
			if strings.ContainsAny(p.Value, "\\{}") {
				return "", false
			}
			b.WriteString(p.Value)
		case *syntax.SglQuoted:
			if p.Dollar {
				return "", false
			}
			b.WriteString(p.Value)
		case *syntax.DblQuoted:
			t, ok := s.word(p.Parts)
			if !ok || p.Dollar {
				return "", false
			}
			b.WriteString(t)
		case *syntax.ParamExp:
			if p.Excl || p.Length || p.Width || p.Index != nil || p.Slice != nil || p.Repl != nil || p.Exp != nil || p.Names != 0 {
				return "", false
			}
			switch p.Param.Value {
			case "HOME":
				home, err := os.UserHomeDir()
				if err != nil || s.remote {
					return "", false
				}
				b.WriteString(home)
			case "PWD":
				b.WriteString(s.cwd)
			default:
				return "", false
			}
		default:
			return "", false
		}
	}
	return b.String(), true
}

func (s *pathScope) arguments(args []string) bool {
	if len(args) == 0 {
		return true
	}
	name := filepath.Base(args[0])
	if strings.Contains(args[0], "/") && s.blocked(args[0], false) {
		return true
	}
	args = args[1:]
	switch name {
	case "sh", "bash", "zsh", "dash", "ksh", "fish", "eval", "source", ".", "cd", "pushd", "popd", "xargs", "exec", "sudo", "env", "command", "timeout", "nice", "nohup", "busybox":
		// Avoid guessing the effective working directory, arguments or shell.
		return true
	case "find", "gfind":
		return s.find(args)
	case "rg", "grep", "egrep", "fgrep", "fd", "fdfind", "ag", "tree", "ls", "du", "git", "tar", "rsync":
		// Search tools have different option grammars. When the current
		// directory spans a protected tree, assume an implicit recursive root.
		if s.blocked(".", true) {
			return true
		}
	}
	for _, arg := range args {
		if arg == "" {
			continue
		}
		if strings.HasPrefix(arg, "-") {
			if _, value, ok := strings.Cut(arg, "="); ok {
				arg = value
			} else if i := strings.IndexByte(arg, '/'); i >= 0 {
				arg = arg[i:]
			} else {
				continue
			}
		}
		if s.blocked(arg, true) {
			return true
		}
		for _, root := range s.roots {
			if containsPath(arg, root) {
				return true
			}
		}
	}
	return false
}

// A find expression cannot narrow the traversal permission. Check every
// starting point before considering predicates, including the implicit ".".
func (s *pathScope) find(args []string) bool {
	roots := 0
	for len(args) > 0 {
		arg := args[0]
		if arg == "-H" || arg == "-P" || arg == "--" || strings.HasPrefix(arg, "-O") {
			args = args[1:]
			continue
		}
		if arg == "-L" || arg == "-D" {
			return true
		}
		if strings.HasPrefix(arg, "-") || arg == "(" || arg == "!" {
			break
		}
		if s.blocked(arg, true) {
			return true
		}
		roots++
		args = args[1:]
	}
	if roots == 0 && s.blocked(".", true) {
		return true
	}
	for i := 0; i < len(args); i++ {
		switch args[i] {
		case "-files0-from", "-follow", "-exec", "-execdir", "-ok", "-okdir", "-fls", "-fprint", "-fprint0", "-fprintf":
			return true
		case "-name", "-iname", "-path", "-ipath", "-regex", "-iregex", "-printf", "-wholename", "-iwholename":
			i++ // Pattern or format, not a second starting point.
		default:
			if !strings.HasPrefix(args[i], "-") && s.blocked(args[i], false) {
				return true
			}
		}
	}
	return false
}
