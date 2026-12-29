package main

import (
	"crypto/sha256"
	"strings"
	"testing"
)

func TestParseConfig_ValidConfigCompilesPolicy(t *testing.T) {
	p, err := parseConfig([]byte(`{
  "default_topic": "alerts",
  "topics": ["alerts", "test"],
  "sources": [{"name": "gatus/api"}, {"name": "gatus/db"}, {"name": "cron"}],
  "tokens": [
    {"label": "neo2", "token": "tok-neo2", "sources": ["gatus/api", "gatus/db", "gatus/api"]},
    {"label": "backup", "token": "tok-backup", "sources": ["cron"]}
  ]
}`))
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if p.DefaultTopic != "alerts" {
		t.Errorf("expected default topic 'alerts', got %q", p.DefaultTopic)
	}
	if got := strings.Join(p.Topics, ","); got != "alerts,test" {
		t.Errorf("expected topics [alerts test], got %v", p.Topics)
	}
	if !p.allowedTopics["alerts"] || !p.allowedTopics["test"] || p.allowedTopics["other"] {
		t.Errorf("unexpected allowedTopics: %v", p.allowedTopics)
	}
	if len(p.tokens) != 2 {
		t.Fatalf("expected 2 tokens, got %d", len(p.tokens))
	}
	if p.tokens[0].label != "neo2" {
		t.Errorf("expected label 'neo2', got %q", p.tokens[0].label)
	}
	if got := strings.Join(p.tokens[0].sources, ","); got != "gatus/api,gatus/db" {
		t.Errorf("expected deduplicated sources [gatus/api gatus/db], got %v", p.tokens[0].sources)
	}
	if want := sha256.Sum256([]byte("tok-neo2")); p.tokens[0].digest != want {
		t.Errorf("expected pre-hashed SHA-256 digest for tok-neo2")
	}
	if got := strings.Join(p.TokenLabels(), ","); got != "neo2,backup" {
		t.Errorf("expected token labels [neo2 backup], got %v", p.TokenLabels())
	}
}

func TestParseConfig_AllowsUnknownFieldsUnlinkedSourcesAndDuplicateLabels(t *testing.T) {
	p, err := parseConfig([]byte(`{
  "version": 99,
  "default_topic": "alerts",
  "topics": ["alerts"],
  "sources": [{"name": "gatus/api", "icon": "x"}, {"name": "spare"}],
  "tokens": [
    {"label": "neo2", "token": "a", "sources": ["gatus/api"], "note": "rotating"},
    {"label": "neo2", "token": "b", "sources": ["gatus/api"]}
  ]
}`))
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if len(p.tokens) != 2 {
		t.Fatalf("expected 2 tokens, got %d", len(p.tokens))
	}
}

func TestParseConfig_AcceptsIdentifiersAtLimit(t *testing.T) {
	label := strings.Repeat("l", 32)
	source := strings.Repeat("s", 48)
	topic := strings.Repeat("t", 64)
	p, err := parseConfig([]byte(`{
  "default_topic": "` + topic + `",
  "topics": ["` + topic + `"],
  "sources": [{"name": "` + source + `"}],
  "tokens": [{"label": "` + label + `", "token": "tok", "sources": ["` + source + `"]}]
}`))
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if p.tokens[0].label != label {
		t.Errorf("expected 32-char label preserved, got %q", p.tokens[0].label)
	}
	if len(p.tokens[0].sources) != 1 || p.tokens[0].sources[0] != source {
		t.Errorf("expected 48-char source preserved, got %v", p.tokens[0].sources)
	}
	if p.DefaultTopic != topic || !p.allowedTopics[topic] {
		t.Errorf("expected 64-char topic preserved, got %q", p.DefaultTopic)
	}
}

func TestParseConfig_RejectsInvalidConfigs(t *testing.T) {
	cases := []struct {
		name    string
		content string
		want    string
	}{
		{name: "invalid json", content: `{not json`, want: "JSON"},
		{name: "empty token list", content: `{"sources":[{"name":"a"}],"tokens":[]}`, want: "token"},
		{name: "missing token list", content: `{"sources":[{"name":"a"}]}`, want: "token"},
		{name: "invalid source name", content: `{"sources":[{"name":"bad name"}],"tokens":[{"label":"a","token":"t","sources":["bad name"]}]}`, want: "source"},
		{name: "empty source name", content: `{"sources":[{"name":""}],"tokens":[{"label":"a","token":"t","sources":[""]}]}`, want: "source"},
		{name: "over-long source name", content: `{"sources":[{"name":"` + strings.Repeat("a", 49) + `"}],"tokens":[{"label":"a","token":"t","sources":["` + strings.Repeat("a", 49) + `"]}]}`, want: "source"},
		{name: "duplicate source name", content: `{"sources":[{"name":"a"},{"name":"a"}],"tokens":[{"label":"a","token":"t","sources":["a"]}]}`, want: "source"},
		{name: "token references unknown source", content: `{"sources":[{"name":"a"}],"tokens":[{"label":"a","token":"t","sources":["b"]}]}`, want: "source"},
		{name: "token links no sources", content: `{"sources":[{"name":"a"}],"tokens":[{"label":"a","token":"t","sources":[]}]}`, want: "source"},
		{name: "token missing sources", content: `{"sources":[{"name":"a"}],"tokens":[{"label":"a","token":"t"}]}`, want: "source"},
		{name: "missing label", content: `{"sources":[{"name":"a"}],"tokens":[{"token":"t","sources":["a"]}]}`, want: "label"},
		{name: "invalid label chars", content: `{"sources":[{"name":"a"}],"tokens":[{"label":"bad label","token":"t","sources":["a"]}]}`, want: "label"},
		{name: "over-long label", content: `{"sources":[{"name":"a"}],"tokens":[{"label":"` + strings.Repeat("l", 33) + `","token":"t","sources":["a"]}]}`, want: "label"},
		{name: "over-long topic", content: `{"default_topic":"` + strings.Repeat("a", 65) + `","topics":["` + strings.Repeat("a", 65) + `"],"sources":[{"name":"a"}],"tokens":[{"label":"a","token":"t","sources":["a"]}]}`, want: "invalid topic"},
		{name: "missing token value", content: `{"sources":[{"name":"a"}],"tokens":[{"label":"l","sources":["a"]}]}`, want: "token"},
		{name: "empty token value", content: `{"sources":[{"name":"a"}],"tokens":[{"label":"l","token":"","sources":["a"]}]}`, want: "token"},
		{name: "duplicate token value", content: `{"sources":[{"name":"a"}],"tokens":[{"label":"l1","token":"same","sources":["a"]},{"label":"l2","token":"same","sources":["a"]}]}`, want: "duplicate"},
		{name: "missing default_topic", content: `{"topics":["alerts"],"sources":[{"name":"a"}],"tokens":[{"label":"a","token":"t","sources":["a"]}]}`, want: "default_topic"},
		{name: "invalid default_topic charset", content: `{"default_topic":"bad/topic","topics":["alerts"],"sources":[{"name":"a"}],"tokens":[{"label":"a","token":"t","sources":["a"]}]}`, want: "default_topic"},
		{name: "missing topics array", content: `{"default_topic":"alerts","sources":[{"name":"a"}],"tokens":[{"label":"a","token":"t","sources":["a"]}]}`, want: "topics"},
		{name: "empty topics array", content: `{"default_topic":"alerts","topics":[],"sources":[{"name":"a"}],"tokens":[{"label":"a","token":"t","sources":["a"]}]}`, want: "topics"},
		{name: "invalid topic entry", content: `{"default_topic":"alerts","topics":["alerts","bad/topic"],"sources":[{"name":"a"}],"tokens":[{"label":"a","token":"t","sources":["a"]}]}`, want: "invalid topic"},
		{name: "duplicate topic entry", content: `{"default_topic":"alerts","topics":["alerts","alerts"],"sources":[{"name":"a"}],"tokens":[{"label":"a","token":"t","sources":["a"]}]}`, want: "duplicate topic"},
		{name: "reserved heartbeat topic", content: `{"default_topic":"alerts","topics":["alerts","ting_heartbeat"],"sources":[{"name":"a"}],"tokens":[{"label":"a","token":"t","sources":["a"]}]}`, want: "reserved"},
		{name: "default_topic not in topics", content: `{"default_topic":"test","topics":["alerts"],"sources":[{"name":"a"}],"tokens":[{"label":"a","token":"t","sources":["a"]}]}`, want: "allowlist"},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			_, err := parseConfig([]byte(tc.content))
			if err == nil {
				t.Fatalf("expected error, got nil")
			}
			if !strings.Contains(strings.ToLower(err.Error()), strings.ToLower(tc.want)) {
				t.Errorf("expected error mentioning %q, got %v", tc.want, err)
			}
		})
	}
}
