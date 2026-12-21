package main

import (
	"crypto/sha256"
	"encoding/json"
	"errors"
	"fmt"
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

type Policy struct {
	DefaultTopic  string
	Topics        []string
	allowedTopics map[string]bool
	tokens        []authToken
}

func (p Policy) TokenLabels() []string {
	labels := make([]string, len(p.tokens))
	for i, t := range p.tokens {
		labels[i] = t.label
	}
	return labels
}

type fileConfig struct {
	DefaultTopic string   `json:"default_topic"`
	Topics       []string `json:"topics"`
	Sources      []struct {
		Name string `json:"name"`
	} `json:"sources"`
	Tokens []tokenConfig `json:"tokens"`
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

	return Policy{
		DefaultTopic:  defaultTopic,
		Topics:        parsed.Topics,
		allowedTopics: allowedTopics,
		tokens:        tokens,
	}, nil
}
