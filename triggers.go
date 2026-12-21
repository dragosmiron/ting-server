package main

import (
	"errors"
	"fmt"
	"regexp"
	"sort"
	"strings"
)

var varNameRe = regexp.MustCompile(`^[A-Za-z_][A-Za-z0-9_]*$`)

func compileTemplate(s string) ([]tmplSeg, error) {
	if s == "" {
		return []tmplSeg{{literal: true, text: ""}}, nil
	}
	var segs []tmplSeg
	i := 0
	n := len(s)
	for i < n {
		idx := strings.Index(s[i:], "{{")
		if idx < 0 {
			if strings.Contains(s[i:], "}}") {
				return nil, errors.New("unmatched closing braces")
			}
			segs = append(segs, tmplSeg{literal: true, text: s[i:]})
			break
		}
		if idx > 0 {
			if strings.Contains(s[i:i+idx], "}}") {
				return nil, errors.New("unmatched closing braces")
			}
			segs = append(segs, tmplSeg{literal: true, text: s[i : i+idx]})
		}
		start := i + idx
		closeIdx := strings.Index(s[start:], "}}")
		if closeIdx < 0 {
			return nil, errors.New("unclosed template variable")
		}
		inner := s[start+2 : start+closeIdx]
		name := strings.TrimSpace(inner)
		if !varNameRe.MatchString(name) {
			return nil, fmt.Errorf("invalid variable name %q", inner)
		}
		segs = append(segs, tmplSeg{literal: false, text: name})
		i = start + closeIdx + 2
	}
	if len(segs) == 0 {
		segs = []tmplSeg{{literal: true, text: ""}}
	}
	return segs, nil
}

func renderTemplate(segs []tmplSeg, vars map[string]string) (string, []string) {
	var b strings.Builder
	var missing []string
	seen := make(map[string]bool)
	for _, seg := range segs {
		if seg.literal {
			b.WriteString(seg.text)
			continue
		}
		v, ok := vars[seg.text]
		if !ok {
			if !seen[seg.text] {
				missing = append(missing, seg.text)
				seen[seg.text] = true
			}
			continue
		}
		b.WriteString(v)
	}
	sort.Strings(missing)
	return b.String(), missing
}
