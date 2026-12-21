package main

import (
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"regexp"
	"regexp/syntax"
	"sort"
	"strings"
	"unicode"
	"unicode/utf8"
)

type Rule struct {
	PreserveCase                          bool `json:"preserveCase"`
	ID                                    string
	Enabled                               *bool
	Category, Match, Pattern, Replacement string
	Action                                string
	IgnoreCase                            *bool  `json:"ignoreCase"`
	CaseSensitive                         *bool  `json:"case_sensitive"`
	Extent                                string `json:"replacement_extent"`
}
type Config struct {
	BlockedPaths      []string `json:"blocked_paths"`
	CodexTextFeedback *bool    `json:"codexTextFeedback"`
	Version           int
	Input             string
	Rules             []Rule
	RestorePaths      *bool `json:"restore_paths"`
}
type compiled struct {
	Rule
	re       *regexp.Regexp
	priority int
}
type Policy struct {
	blocked           []string
	codexTextFeedback bool
	rules             []compiled
	deny              []*regexp.Regexp
	input             string
	paths             []compiled
}

var invalid = errors.New("invalid confidentiality policy")

func load() (Policy, error) { return loadFor("CLAUDE_CONFIG_DIR", ".claude") }

func loadFor(env, fallback string) (Policy, error) {
	home, err := os.UserHomeDir()
	if err != nil {
		return Policy{}, err
	}
	path := os.Getenv("KLINEX_POLICY")
	explicit := path != ""
	if !explicit {
		dir := os.Getenv(env)
		if dir == "" {
			dir = filepath.Join(home, fallback)
		}
		path = filepath.Join(dir, "klinex.rules.json")
	}
	var configs []Config
	for i, file := range []string{filepath.Join(home, ".config", "klinex", "rules.json"), path} {
		data, err := os.ReadFile(file)
		if (i == 0 || !explicit) && os.IsNotExist(err) {
			continue
		}
		if err != nil {
			return Policy{}, err
		}
		var c Config
		if json.Unmarshal(data, &c) != nil || (c.Rules == nil && len(c.BlockedPaths) == 0) || c.Version < 0 || c.Version > 2 {
			return Policy{}, invalid
		}
		configs = append(configs, c)
	}
	return compile(configs...)
}

// A zero-width assertion can match without consuming a character even when
// the expression doesn't match the empty string (for example a word boundary).
func nullable(r *syntax.Regexp) bool {
	switch r.Op {
	case syntax.OpLiteral, syntax.OpCharClass, syntax.OpAnyChar, syntax.OpAnyCharNotNL, syntax.OpNoMatch:
		return false
	case syntax.OpCapture, syntax.OpPlus:
		return nullable(r.Sub[0])
	case syntax.OpRepeat:
		return r.Min == 0 || nullable(r.Sub[0])
	case syntax.OpConcat:
		for _, s := range r.Sub {
			if !nullable(s) {
				return false
			}
		}
		return true
	case syntax.OpAlternate:
		for _, s := range r.Sub {
			if nullable(s) {
				return true
			}
		}
		return false
	}
	return true
}

func compile(configs ...Config) (Policy, error) {
	p := Policy{input: "deny"}
	restore := false
	for _, c := range configs {
		for _, path := range c.BlockedPaths {
			if !filepath.IsAbs(path) || strings.ContainsAny(path, "*?[\x00") {
				return Policy{}, invalid
			}
			p.blocked = append(p.blocked, filepath.Clean(path))
		}
		if c.CodexTextFeedback != nil {
			p.codexTextFeedback = *c.CodexTextFeedback
		}
		if c.RestorePaths != nil {
			restore = *c.RestorePaths
		}
		if c.Input != "" {
			if c.Input != "deny" && c.Input != "replace" {
				return Policy{}, invalid
			}
			p.input = c.Input
		}
	}
	if restore && p.input != "deny" {
		return Policy{}, invalid
	}
	seen := map[string]bool{}
	for i := len(configs) - 1; i >= 0; i-- {
		c := configs[i]
		ids := map[string]bool{}
		for _, r := range c.Rules {
			if r.ID != "" {
				if ids[r.ID] {
					return Policy{}, invalid
				}
				ids[r.ID] = true
				if seen[r.ID] {
					continue
				}
				seen[r.ID] = true
			}
			if r.Enabled != nil && !*r.Enabled {
				continue
			}
			if r.Category != "" && r.Category != "all" || r.Extent != "" && r.Extent != "match" && r.Extent != "value" || strings.Contains(r.Pattern, "__assist_") || strings.Contains(r.Replacement, "__assist_") {
				return Policy{}, invalid
			}
			pat := r.Pattern
			switch r.Match {
			case "", "literal", "fulltext":
				pat = regexp.QuoteMeta(pat)
			case "regex":
			default:
				return Policy{}, invalid
			}
			if r.IgnoreCase != nil {
				sensitive := !*r.IgnoreCase
				if r.CaseSensitive != nil && *r.CaseSensitive != sensitive {
					return Policy{}, invalid
				}
				r.CaseSensitive = &sensitive
			}
			if r.CaseSensitive != nil && !*r.CaseSensitive {
				pat = "(?i:" + pat + ")"
			}
			tree, err := syntax.Parse(pat, syntax.Perl)
			if err != nil || nullable(tree) {
				return Policy{}, invalid
			}
			re, err := regexp.Compile(pat)
			if err != nil {
				return Policy{}, invalid
			}
			switch r.Action {
			case "", "replace":
			case "deny":
				if r.Replacement != "" || r.Extent != "" {
					return Policy{}, invalid
				}
				p.deny = append(p.deny, re)
				continue
			default:
				return Policy{}, invalid
			}
			if r.Match == "regex" {
				for j := 0; j < len(r.Replacement); j++ {
					if r.Replacement[j] != '$' {
						continue
					}
					j++
					if j == len(r.Replacement) {
						return Policy{}, invalid
					}
					ch := r.Replacement[j]
					if ch != '$' && (ch < '1' || ch > '9' || int(ch-'0') > re.NumSubexp()) {
						return Policy{}, invalid
					}
				}
			}
			p.rules = append(p.rules, compiled{r, re, i})
			if restore {
				// Inverting a regular expression or a lossy match would guess a path.
				if r.PreserveCase || r.Match == "regex" || r.Extent == "value" || r.Replacement == "" || (r.CaseSensitive != nil && !*r.CaseSensitive) {
					return Policy{}, invalid
				}
				for _, prev := range p.paths {
					if prev.Pattern == r.Replacement && prev.Replacement != r.Pattern {
						return Policy{}, invalid
					}
				}
				reverse := Rule{Pattern: r.Replacement, Replacement: r.Pattern}
				aliasRE, err := regexp.Compile(regexp.QuoteMeta(reverse.Pattern))
				if err != nil {
					return Policy{}, invalid
				}
				p.paths = append(p.paths, compiled{reverse, aliasRE, i})
			}
		}
	}
	return p, nil
}

// Match Unicode code points by position, keeping unmatched suffixes as written.
func preserveCase(source, replacement string) string {
	return strings.Map(func(ch rune) rune {
		if source == "" {
			return ch
		}
		original, n := utf8.DecodeRuneInString(source)
		source = source[n:]
		switch {
		case unicode.IsUpper(original), unicode.IsTitle(original):
			return unicode.ToUpper(ch)
		case unicode.IsLower(original):
			return unicode.ToLower(ch)
		default:
			return ch
		}
	}, replacement)
}

func (r compiled) expand(s string, m []int) string {
	replacement := r.expandTemplate(s, m)
	if r.PreserveCase {
		return preserveCase(s[m[0]:m[1]], replacement)
	}
	return replacement
}

func (r compiled) expandTemplate(s string, m []int) string {
	if r.Match != "regex" {
		return r.Replacement
	}
	var b strings.Builder
	for i := 0; i < len(r.Replacement); i++ {
		ch := r.Replacement[i]
		if ch != '$' {
			b.WriteByte(ch)
			continue
		}
		i++
		ch = r.Replacement[i]
		if ch == '$' {
			b.WriteByte('$')
			continue
		}
		k := 2 * int(ch-'0')
		if m[k] >= 0 {
			b.WriteString(s[m[k]:m[k+1]])
		}
	}
	return b.String()
}

func (p Policy) mask(s string) string {
	type hit struct {
		start, end, size, order int
		replacement             string
	}
	var hits []hit
	for i, r := range p.rules {
		for _, m := range r.re.FindAllStringSubmatchIndex(s, -1) {
			a, b := m[0], m[1]
			n := utf8.RuneCountInString(s[a:b])
			if r.Extent == "value" {
				a, b = 0, len(s)
			}
			hits = append(hits, hit{a, b, n, i, r.expand(s, m)})
			if r.Extent == "value" {
				break
			}
		}
	}
	if len(hits) == 0 {
		return s
	}
	sort.SliceStable(hits, func(i, j int) bool {
		a, b := hits[i], hits[j]
		x, y := p.rules[a.order].priority, p.rules[b.order].priority
		if x != y {
			return x > y
		}
		if a.size != b.size {
			return a.size > b.size
		}
		return a.order < b.order
	})
	used := make([]bool, len(s))
	chosen := hits[:0]
next:
	for _, h := range hits {
		for _, taken := range used[h.start:h.end] {
			if taken {
				continue next
			}
		}
		for j := h.start; j < h.end; j++ {
			used[j] = true
		}
		chosen = append(chosen, h)
	}
	sort.Slice(chosen, func(i, j int) bool { return chosen[i].start < chosen[j].start })
	var b strings.Builder
	cursor := 0
	for _, h := range chosen {
		b.WriteString(s[cursor:h.start])
		b.WriteString(h.replacement)
		cursor = h.end
	}
	b.WriteString(s[cursor:])
	return b.String()
}
