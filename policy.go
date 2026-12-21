package main

import (
	"crypto/sha256"
	"encoding/json"
	"errors"
	"fmt"
	"log"
	"regexp"
)

var (
	validTopicRe  = regexp.MustCompile(`^[a-zA-Z0-9-_.~%]{1,900}$`)
	validSourceRe = regexp.MustCompile(`^[A-Za-z0-9_./-]{1,64}$`)
	validLabelRe  = regexp.MustCompile(`^[A-Za-z0-9_.-]{1,64}$`)
)

type tokenConfig struct {
	Label   string   `json:"label"`
	Token   string   `json:"token"`
	Sources []string `json:"sources"`
}

type authToken struct {
	label   string
	digest  [sha256.Size]byte
	sources []string
}

type tmplSeg struct {
	literal bool
	text    string
}

type compiledTrigger struct {
	ID        string
	Source    string
	Topic     string
	Priority  string
	Title     []tmplSeg
	Body      []tmplSeg
	URL       []tmplSeg
	Image     []tmplSeg
	DedupeKey []tmplSeg
	HasDedupe bool
}

type Policy struct {
	DefaultTopic  string
	Topics        []string
	allowedTopics map[string]bool
	tokens        []authToken
	triggers      map[string]compiledTrigger
}

func (p Policy) TokenLabels() []string {
	labels := make([]string, len(p.tokens))
	for i, t := range p.tokens {
		labels[i] = t.label
	}
	return labels
}

type triggerConfig struct {
	ID        string `json:"id"`
	Title     string `json:"title"`
	Body      string `json:"body"`
	Priority  string `json:"priority"`
	Source    string `json:"source"`
	Topic     string `json:"topic"`
	URL       string `json:"url"`
	Image     string `json:"image"`
	DedupeKey string `json:"dedupe_key"`
	Clear     *bool  `json:"clear"`
}

type fileConfig struct {
	DefaultTopic string   `json:"default_topic"`
	Topics       []string `json:"topics"`
	Sources      []struct {
		Name string `json:"name"`
	} `json:"sources"`
	Tokens   []tokenConfig   `json:"tokens"`
	Triggers []triggerConfig `json:"triggers"`
}

func isValidPriority(p string) bool {
	switch p {
	case "info", "low", "normal", "high", "urgent":
		return true
	default:
		return false
	}
}

func parseConfig(raw []byte) (Policy, error) {
	var parsed fileConfig
	if err := json.Unmarshal(raw, &parsed); err != nil {
		return Policy{}, fmt.Errorf("invalid TING_CONFIG JSON: %w", err)
	}

	registry := make(map[string]bool, len(parsed.Sources))
	for _, s := range parsed.Sources {
		if !validSourceRe.MatchString(s.Name) {
			return Policy{}, fmt.Errorf("invalid source name %q", s.Name)
		}
		if registry[s.Name] {
			return Policy{}, fmt.Errorf("duplicate source name %q", s.Name)
		}
		registry[s.Name] = true
	}

	if len(parsed.Tokens) == 0 {
		return Policy{}, errors.New("TING_CONFIG must define at least one token")
	}
	seenTokens := make(map[string]bool, len(parsed.Tokens))
	tokens := make([]authToken, 0, len(parsed.Tokens))
	for _, t := range parsed.Tokens {
		if !validLabelRe.MatchString(t.Label) {
			return Policy{}, fmt.Errorf("invalid token label %q", t.Label)
		}
		if t.Token == "" {
			return Policy{}, fmt.Errorf("token with label %q is empty", t.Label)
		}
		if seenTokens[t.Token] {
			return Policy{}, fmt.Errorf("duplicate token for label %q", t.Label)
		}
		seenTokens[t.Token] = true
		if len(t.Sources) == 0 {
			return Policy{}, fmt.Errorf("token %q links no source", t.Label)
		}
		seenSources := make(map[string]bool, len(t.Sources))
		linkedSources := make([]string, 0, len(t.Sources))
		for _, name := range t.Sources {
			if !registry[name] {
				return Policy{}, fmt.Errorf("token %q links unknown source %q", t.Label, name)
			}
			if seenSources[name] {
				continue
			}
			seenSources[name] = true
			linkedSources = append(linkedSources, name)
		}
		tokens = append(tokens, authToken{
			label:   t.Label,
			digest:  sha256.Sum256([]byte(t.Token)),
			sources: linkedSources,
		})
	}

	if len(parsed.Topics) == 0 {
		return Policy{}, errors.New("TING_CONFIG requires a non-empty topics allowlist")
	}
	allowedTopics := make(map[string]bool, len(parsed.Topics))
	for _, t := range parsed.Topics {
		if !validTopicRe.MatchString(t) {
			return Policy{}, fmt.Errorf("invalid topic name %q", t)
		}
		if allowedTopics[t] {
			return Policy{}, fmt.Errorf("duplicate topic name %q", t)
		}
		allowedTopics[t] = true
	}
	defaultTopic := parsed.DefaultTopic
	if defaultTopic == "" {
		return Policy{}, errors.New("TING_CONFIG requires default_topic")
	}
	if !validTopicRe.MatchString(defaultTopic) {
		return Policy{}, fmt.Errorf("invalid default_topic name %q", defaultTopic)
	}
	if !allowedTopics[defaultTopic] {
		return Policy{}, fmt.Errorf("default_topic %q is not in the topics allowlist", defaultTopic)
	}

	// Count tokens linked to each source (for orphaned-source warning).
	linkedCount := make(map[string]int, len(registry))
	for _, t := range tokens {
		for _, s := range t.sources {
			linkedCount[s]++
		}
	}

	// Parse and validate triggers.
	triggers := make(map[string]compiledTrigger, len(parsed.Triggers))
	seenTriggers := make(map[string]bool, len(parsed.Triggers))
	for _, tc := range parsed.Triggers {
		if !validLabelRe.MatchString(tc.ID) || tc.ID == "." || tc.ID == ".." {
			return Policy{}, fmt.Errorf("invalid trigger id %q", tc.ID)
		}
		if seenTriggers[tc.ID] {
			return Policy{}, fmt.Errorf("duplicate trigger id %q", tc.ID)
		}
		seenTriggers[tc.ID] = true

		if tc.Title == "" {
			return Policy{}, fmt.Errorf("trigger %q missing title", tc.ID)
		}
		if tc.Clear != nil {
			return Policy{}, fmt.Errorf("trigger %q must not declare clear", tc.ID)
		}

		prio := tc.Priority
		if prio == "" {
			prio = "normal"
		}
		if !isValidPriority(prio) {
			return Policy{}, fmt.Errorf("invalid priority for trigger %q: %q", tc.ID, tc.Priority)
		}

		topic := tc.Topic
		if topic == "" {
			topic = defaultTopic
		}
		if !allowedTopics[topic] {
			return Policy{}, fmt.Errorf("unknown topic for trigger %q: %q", tc.ID, tc.Topic)
		}

		source := tc.Source
		if source != "" {
			if !registry[source] {
				return Policy{}, fmt.Errorf("unknown source for trigger %q: %q", tc.ID, source)
			}
			if linkedCount[source] == 0 {
				log.Printf("warning: trigger %q declares source %q which has no linked tokens", tc.ID, source)
			}
		}

		titleSegs, err := compileTemplate(tc.Title)
		if err != nil {
			return Policy{}, fmt.Errorf("invalid template in trigger %q title: %w", tc.ID, err)
		}
		bodySegs, err := compileTemplate(tc.Body)
		if err != nil {
			return Policy{}, fmt.Errorf("invalid template in trigger %q body: %w", tc.ID, err)
		}
		urlSegs, err := compileTemplate(tc.URL)
		if err != nil {
			return Policy{}, fmt.Errorf("invalid template in trigger %q url: %w", tc.ID, err)
		}
		imageSegs, err := compileTemplate(tc.Image)
		if err != nil {
			return Policy{}, fmt.Errorf("invalid template in trigger %q image: %w", tc.ID, err)
		}
		dedupeSegs, err := compileTemplate(tc.DedupeKey)
		if err != nil {
			return Policy{}, fmt.Errorf("invalid template in trigger %q dedupe_key: %w", tc.ID, err)
		}
		hasDedupe := tc.DedupeKey != ""

		triggers[tc.ID] = compiledTrigger{
			ID:        tc.ID,
			Source:    source,
			Topic:     topic,
			Priority:  prio,
			Title:     titleSegs,
			Body:      bodySegs,
			URL:       urlSegs,
			Image:     imageSegs,
			DedupeKey: dedupeSegs,
			HasDedupe: hasDedupe,
		}
	}

	return Policy{
		DefaultTopic:  defaultTopic,
		Topics:        parsed.Topics,
		allowedTopics: allowedTopics,
		tokens:        tokens,
		triggers:      triggers,
	}, nil
}
