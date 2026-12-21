package main

import (
	"errors"
	"net/url"
	"os"
	"path/filepath"
	"strings"
)

type pathScope struct {
	cwd, tool string
	roots     []string
	files     []os.FileInfo
	remote    bool
}

func newPathScope(cwd, tool string, paths []string, remote bool) *pathScope {
	s := &pathScope{cwd: cwd, tool: tool, remote: remote}
	for _, root := range paths {
		s.roots = append(s.roots, root)
		if !remote {
			if resolved, err := resolvePath(root); err == nil && resolved != root {
				s.roots = append(s.roots, resolved)
			}
			if info, err := os.Stat(root); err == nil && !info.IsDir() {
				s.files = append(s.files, info)
			}
		}
	}
	return s
}

// Resolve the existing prefix as well as symlinks to directories that will
// receive new files. A missing leaf must not disable checks on its parents.
func resolvePath(path string) (string, error) {
	var suffix string
	for {
		resolved, err := filepath.EvalSymlinks(path)
		if err == nil {
			return filepath.Join(resolved, suffix), nil
		}
		if !errors.Is(err, os.ErrNotExist) || path == "/" {
			return "", err
		}
		if info, statErr := os.Lstat(path); statErr == nil && info.Mode()&os.ModeSymlink != 0 {
			return "", err
		}
		suffix = filepath.Join(filepath.Base(path), suffix)
		path = filepath.Dir(path)
	}
}

func within(root, path string) bool {
	return root == "/" || root == path || strings.HasPrefix(path, root+"/")
}

func (s *pathScope) overlaps(path string, tree bool) bool {
	for _, root := range s.roots {
		if within(root, path) || tree && within(path, root) {
			return true
		}
	}
	return false
}

func (s *pathScope) blocked(name string, tree bool) bool {
	if strings.HasPrefix(name, "file://") {
		u, err := url.Parse(name)
		if err != nil {
			return true
		}
		name = u.Path
	}
	if strings.HasPrefix(name, "~") && name != "~" && !strings.HasPrefix(name, "~/") {
		return true
	}
	if name == "~" || strings.HasPrefix(name, "~/") {
		home, err := os.UserHomeDir()
		if err != nil || s.remote {
			return true
		}
		name = home + name[1:]
	}
	// A wildcard can select any child of its last literal directory.
	if i := strings.IndexAny(name, "*?[{"); i >= 0 {
		prefix := name[:i]
		name = filepath.Dir(prefix)
		tree = true
	}
	if !filepath.IsAbs(name) {
		name = s.cwd + "/" + name
	}
	// Do not clean away a protected directory entered on the way to "..".
	if strings.Contains(name, "/..") {
		parts := strings.Split(name, "/")
		for i, part := range parts {
			if part == ".." && i > 0 {
				prefix := strings.Join(parts[:i], "/")
				if s.overlaps(filepath.Clean(prefix), false) {
					return true
				}
			}
		}
	}
	if s.overlaps(filepath.Clean(name), tree) {
		return true
	}
	if s.remote {
		return false
	}
	resolved, err := resolvePath(name)
	if err != nil || s.overlaps(resolved, tree) {
		return true
	}
	if len(s.files) > 0 {
		if info, err := os.Stat(resolved); err == nil {
			for _, file := range s.files {
				if os.SameFile(info, file) {
					return true
				}
			}
		}
	}
	return false
}

func (s pathScope) reject(input any) bool {
	obj, ok := input.(object)
	if !ok || !filepath.IsAbs(s.cwd) {
		return true
	}
	for _, field := range []string{"cwd", "workdir", "working_directory"} {
		if dir, ok := obj[field].(string); ok && dir != "" {
			if !filepath.IsAbs(dir) {
				dir = s.cwd + "/" + dir
			}
			s.cwd = dir
			break
		}
	}
	if s.blocked(".", false) {
		return true
	}
	tool := strings.ToLower(s.tool)
	if tool == "apply_patch" {
		patch, _ := obj["command"].(string)
		if patch == "" {
			patch, _ = obj["patch"].(string)
		}
		if patch == "" {
			return true
		}
		for _, line := range strings.Split(patch, "\n") {
			for _, tag := range []string{"*** Add File: ", "*** Delete File: ", "*** Update File: ", "*** Move to: "} {
				if name, ok := strings.CutPrefix(strings.TrimSpace(line), tag); ok && s.blocked(strings.TrimSpace(name), true) {
					return true
				}
			}
		}
		return false
	}
	if tool == "powershell" {
		return true
	}
	if tool == "grep" || tool == "glob" || tool == "find" || strings.Contains(tool, "search_files") || strings.Contains(tool, "list_directory") {
		if tool == "glob" {
			if pattern, ok := obj["pattern"].(string); ok {
				base := s
				if dir, ok := obj["path"].(string); ok && dir != "" {
					if filepath.IsAbs(dir) {
						base.cwd = dir
					} else {
						base.cwd += "/" + dir
					}
				}
				if base.blocked(pattern, true) {
					return true
				}
			}
		}
		if dir, _ := obj["path"].(string); dir == "" && s.blocked(".", true) {
			return true
		}
	}
	return s.fields(obj, "")
}

func (s *pathScope) fields(value any, key string) bool {
	switch v := value.(type) {
	case object:
		for k, item := range v {
			if s.fields(item, strings.ToLower(k)) {
				return true
			}
		}
	case []any:
		if key == "command" || key == "cmd" || key == "argv" {
			var args []string
			for _, item := range v {
				arg, ok := item.(string)
				if !ok {
					return true
				}
				args = append(args, arg)
			}
			return s.arguments(args)
		}
		for _, item := range v {
			if s.fields(item, key) {
				return true
			}
		}
	case string:
		switch key {
		case "command", "cmd", "script":
			return s.shell(v)
		case "cwd", "workdir", "working_directory":
			return filepath.IsAbs(v) && s.blocked(v, false)
		case "path", "file", "file_path", "filepath", "paths", "files", "uri", "root", "directory", "dir", "source", "destination", "target", "notebook_path":
			return s.blocked(v, true)
		}
		if strings.HasSuffix(key, "path") || strings.HasPrefix(v, "/") || strings.HasPrefix(v, "./") || strings.HasPrefix(v, "../") || strings.HasPrefix(v, "~/") || strings.HasPrefix(v, "file://") {
			if !strings.Contains(v, "\n") {
				return s.blocked(v, true)
			}
		}
		for _, root := range s.roots {
			if containsPath(v, root) {
				return true
			}
		}
	}
	return false
}

func containsPath(text, root string) bool {
	for {
		_, tail, found := strings.Cut(text, root)
		if !found {
			return false
		}
		if tail == "" || strings.ContainsAny(tail[:1], "/ \t\r\n'\";|&<>()=,") {
			return true
		}
		text = tail
	}
}
