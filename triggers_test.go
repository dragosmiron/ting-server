package main

import (
	"bytes"
	"errors"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

type errReader struct{}

func (errReader) Read([]byte) (int, error) { return 0, errors.New("read failed") }

func triggerTestPolicy(t *testing.T, triggersJSON string) Policy {
	t.Helper()
	return mustParsePolicy(t, `{
		"default_topic": "alerts",
		"topics": ["alerts", "ops"],
		"sources": [{"name": "cron/backups"}, {"name": "gatus/api"}, {"name": "orphan"}],
		"tokens": [
			{"label": "backup", "token": "tok-backup", "sources": ["cron/backups"]},
			{"label": "multi", "token": "tok-multi", "sources": ["cron/backups", "gatus/api"]},
			{"label": "gatus", "token": "tok-gatus", "sources": ["gatus/api"]}
		],
		"triggers": `+triggersJSON+`
	}`)
}

func TestParseConfig_TriggersValid(t *testing.T) {
	p := triggerTestPolicy(t, `[
		{"id": "minimal", "title": "Ping"},
		{
			"id": "backup.failed",
			"source": "cron/backups",
			"topic": "ops",
			"priority": "high",
			"dedupe_key": "backup-{{ job }}",
			"title": "Backup failed: {{job}}",
			"body": "{{reason}}",
			"url": "https://backups.example.com/{{job}}",
			"image": "https://backups.example.com/{{job}}.png"
		},
		{"id": "info.ping", "title": "Quiet", "priority": "info"}
	]`)

	if len(p.triggers) != 3 {
		t.Fatalf("expected 3 triggers, got %d", len(p.triggers))
	}
	minTrig := p.triggers["minimal"]
	if minTrig.Priority != "normal" || minTrig.Topic != "alerts" || minTrig.Source != "" || minTrig.HasDedupe {
		t.Errorf("unexpected minimal trigger defaults: %+v", minTrig)
	}
	fullTrig := p.triggers["backup.failed"]
	if fullTrig.Priority != "high" || fullTrig.Topic != "ops" || fullTrig.Source != "cron/backups" || !fullTrig.HasDedupe {
		t.Errorf("unexpected full trigger fields: %+v", fullTrig)
	}
}

func TestParseConfig_TriggersOrphanedSourceWarnsAndStarts(t *testing.T) {
	var buf bytes.Buffer
	orig := slog.Default()
	slog.SetDefault(slog.New(slog.NewTextHandler(&buf, nil)))
	defer slog.SetDefault(orig)

	_ = triggerTestPolicy(t, `[{"id": "orphan.job", "title": "Orphan", "source": "orphan"}]`)

	if !strings.Contains(buf.String(), "orphan.job") || !strings.Contains(buf.String(), "no linked tokens") {
		t.Errorf("expected warning for orphaned source, got log: %q", buf.String())
	}
}

func TestParseConfig_TriggerIDAtLimit(t *testing.T) {
	id := strings.Repeat("a", 32)
	p := triggerTestPolicy(t, `[{"id":"`+id+`","title":"T"}]`)
	if _, ok := p.triggers[id]; !ok {
		t.Fatalf("expected 32-char trigger id accepted, got %v", p.triggers)
	}
}

func TestParseConfig_TriggersRejectsInvalid(t *testing.T) {
	cases := []struct {
		name     string
		triggers string
		want     string
	}{
		{name: "empty id", triggers: `[{"id":"","title":"T"}]`, want: "invalid trigger id"},
		{name: "bad id charset", triggers: `[{"id":"bad id","title":"T"}]`, want: "invalid trigger id"},
		{name: "over-long id", triggers: `[{"id":"` + strings.Repeat("a", 33) + `","title":"T"}]`, want: "invalid trigger id"},
		{name: "dot id", triggers: `[{"id":".","title":"T"}]`, want: "invalid trigger id"},
		{name: "dot-dot id", triggers: `[{"id":"..","title":"T"}]`, want: "invalid trigger id"},
		{name: "duplicate id", triggers: `[{"id":"dup","title":"A"},{"id":"dup","title":"B"}]`, want: "duplicate trigger id"},
		{name: "missing title", triggers: `[{"id":"no-title"}]`, want: "missing title"},
		{name: "clear true forbidden", triggers: `[{"id":"c1","title":"T","clear":true}]`, want: "must not declare clear"},
		{name: "clear false forbidden", triggers: `[{"id":"c2","title":"T","clear":false}]`, want: "must not declare clear"},
		{name: "invalid priority", triggers: `[{"id":"p","title":"T","priority":"critical"}]`, want: "invalid priority"},
		{name: "unknown topic", triggers: `[{"id":"t","title":"T","topic":"nope"}]`, want: "unknown topic"},
		{name: "unknown source", triggers: `[{"id":"s","title":"T","source":"nope"}]`, want: "unknown source"},
		{name: "unclosed template", triggers: `[{"id":"u","title":"Hi {{name"}]`, want: "unclosed"},
		{name: "stray closing braces", triggers: `[{"id":"sb","title":"Hi name}}"}]`, want: "unmatched closing braces"},
		{name: "empty var name", triggers: `[{"id":"e","title":"Hi {{}}"}]`, want: "invalid variable name"},
		{name: "digit-leading var name", triggers: `[{"id":"d","title":"Hi {{1bad}}"}]`, want: "invalid variable name"},
		{name: "hyphenated var name", triggers: `[{"id":"h","title":"Hi {{a-b}}"}]`, want: "invalid variable name"},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			raw := `{
				"default_topic": "alerts",
				"topics": ["alerts"],
				"sources": [{"name": "cron"}],
				"tokens": [{"label": "t", "token": "tok", "sources": ["cron"]}],
				"triggers": ` + tc.triggers + `
			}`
			_, err := parseConfig([]byte(raw))
			if err == nil {
				t.Fatalf("expected error, got nil")
			}
			if !strings.Contains(strings.ToLower(err.Error()), tc.want) {
				t.Errorf("expected error mentioning %q, got %v", tc.want, err)
			}
		})
	}
}

func TestTrigger_AuthAndLookupOrdering(t *testing.T) {
	p := triggerTestPolicy(t, `[{"id": "ping", "title": "Ping"}]`)
	h := NewHandler(p, &fakeFCMSender{})

	// 401 before 404 for missing or invalid tokens.
	requireStatus(t, post(h, "/trigger/does-not-exist", "", nil), http.StatusUnauthorized)
	requireStatus(t, post(h, "/trigger/does-not-exist", "", map[string]string{"Authorization": "Bearer wrong"}), http.StatusUnauthorized)
	// Reject Gotify and ntfy auth mechanisms.
	requireStatus(t, post(h, "/trigger/ping", "", map[string]string{"X-Gotify-Key": "tok-backup"}), http.StatusUnauthorized)
	requireStatus(t, post(h, "/trigger/ping?auth=tok-backup", "", nil), http.StatusUnauthorized)

	// Valid token + unknown trigger -> 404.
	requireStatus(t, post(h, "/trigger/does-not-exist", "", map[string]string{"Authorization": "Bearer tok-backup"}), http.StatusNotFound)

	// Both Bearer and ?token= succeed.
	requireStatus(t, post(h, "/trigger/ping", "", map[string]string{"Authorization": "Bearer tok-backup"}), http.StatusOK)
	requireStatus(t, post(h, "/trigger/ping?token=tok-backup", "", nil), http.StatusOK)
}

func TestTrigger_SourceACLAndMultiSourceRejection(t *testing.T) {
	p := triggerTestPolicy(t, `[
		{"id": "scoped", "title": "Scoped", "source": "cron/backups"},
		{"id": "shared", "title": "Shared"}
	]`)

	// Declared source allowed for linked token, forbidden for unlinked token.
	sender := &fakeFCMSender{}
	h := NewHandler(p, sender)
	rec := post(h, "/trigger/scoped", "", map[string]string{"Authorization": "Bearer tok-backup"})
	requireStatus(t, rec, http.StatusOK)
	msgs := requireMessages(t, sender, 1)
	requireData(t, msgs[0].Data, map[string]string{"source": "cron/backups", "label": "backup"})

	requireStatus(t, post(h, "/trigger/scoped", "", map[string]string{"Authorization": "Bearer tok-gatus"}), http.StatusForbidden)
	requireStatus(t, post(h, "/trigger/scoped", "", map[string]string{"Authorization": "Bearer tok-multi"}), http.StatusOK)

	// Sourceless trigger infers single-source token, rejects multi-source even with ?source= / X-Source.
	sender = &fakeFCMSender{}
	h = NewHandler(p, sender)
	requireStatus(t, post(h, "/trigger/shared", "", map[string]string{"Authorization": "Bearer tok-gatus"}), http.StatusOK)
	msgs = requireMessages(t, sender, 1)
	requireData(t, msgs[0].Data, map[string]string{"source": "gatus/api", "label": "gatus"})

	requireStatus(t, post(h, "/trigger/shared?source=cron/backups", "", map[string]string{
		"Authorization": "Bearer tok-multi",
		"X-Source":      "cron/backups",
	}), http.StatusBadRequest)
}

func TestTrigger_TemplateVarsAndValidation(t *testing.T) {
	p := triggerTestPolicy(t, `[
		{"id": "static", "title": "Static"},
		{"id": "info.ping", "title": "Quiet", "priority": "info", "topic": "ops"},
		{
			"id": "job",
			"source": "cron/backups",
			"topic": "ops",
			"priority": "urgent",
			"dedupe_key": "job-{{ job }}",
			"title": "Job {{job}} ({{id}})",
			"body": "ok={{ok}} note={{note}} pi={{pi}}",
			"url": "https://example.com/{{job}}",
			"image": "https://example.com/{{job}}.png"
		}
	]`)

	// Empty / whitespace body succeeds when no placeholders exist.
	sender := &fakeFCMSender{}
	h := NewHandler(p, sender)
	rec := post(h, "/trigger/static", "   \n ", map[string]string{"Authorization": "Bearer tok-backup"})
	requireStatus(t, rec, http.StatusOK)
	if ct := rec.Header().Get("Content-Type"); ct != "application/json" {
		t.Errorf("expected application/json, got %q", ct)
	}
	if rec.Body.String() != "{\"status\":\"sent\"}\n" {
		t.Errorf("unexpected response body: %q", rec.Body.String())
	}

	// Empty body fails when placeholders are required, listing missing vars deterministically.
	rec = post(h, "/trigger/job", "", map[string]string{"Authorization": "Bearer tok-backup"})
	requireStatus(t, rec, http.StatusBadRequest)
	for _, name := range []string{"id", "job", "note", "ok", "pi"} {
		if !strings.Contains(rec.Body.String(), name) {
			t.Errorf("expected missing var %q in %q", name, rec.Body.String())
		}
	}

	// Coercion preserves exact digits for >53-bit integer, handles bool/float/empty string, ignores extra keys.
	sender = &fakeFCMSender{}
	h = NewHandler(p, sender)
	rec = post(h, "/trigger/job", `{
		"vars": {
			"job": "db",
			"id": 1234567890123456789,
			"ok": false,
			"note": "",
			"pi": 3.14,
			"unused": "ignored"
		}
	}`, map[string]string{"Authorization": "Bearer tok-backup"})
	requireStatus(t, rec, http.StatusOK)
	msgs := requireMessages(t, sender, 1)
	if msgs[0].Topic != "ops" || msgs[0].Android.Priority != "high" {
		t.Errorf("unexpected topic/android priority: %+v", msgs[0])
	}
	requireData(t, msgs[0].Data, map[string]string{
		"title":      "Job db (1234567890123456789)",
		"body":       "ok=false note= pi=3.14",
		"priority":   "urgent",
		"source":     "cron/backups",
		"label":      "backup",
		"url":        "https://example.com/db",
		"image":      "https://example.com/db.png",
		"dedupe_key": "job-db",
	})

	// info priority uses normal FCM transport priority.
	sender = &fakeFCMSender{}
	h = NewHandler(p, sender)
	requireStatus(t, post(h, "/trigger/info.ping", `{"vars": null}`, map[string]string{"Authorization": "Bearer tok-backup"}), http.StatusOK)
	msgs = requireMessages(t, sender, 1)
	if msgs[0].Android.Priority != "normal" {
		t.Errorf("expected normal FCM priority for info, got %q", msgs[0].Android.Priority)
	}

	// Invalid request bodies.
	badBodies := []struct {
		name string
		body string
	}{
		{name: "unknown top-level field", body: `{"title":"override"}`},
		{name: "trailing json", body: `{"vars":{}} {}`},
		{name: "non-object vars", body: `{"vars":"nope"}`},
		{name: "null clear", body: `{"clear":null}`},
		{name: "null inside vars", body: `{"vars":{"job":null}}`},
		{name: "object inside vars", body: `{"vars":{"job":{"a":1}}}`},
		{name: "array inside vars", body: `{"vars":{"job":["a"]}}`},
	}
	for _, tc := range badBodies {
		t.Run(tc.name, func(t *testing.T) {
			requireStatus(t, post(h, "/trigger/static", tc.body, map[string]string{"Authorization": "Bearer tok-backup"}), http.StatusBadRequest)
		})
	}

	// Body read error returns 400 instead of silently firing a placeholder-free trigger.
	req := httptest.NewRequest(http.MethodPost, "/trigger/static", errReader{})
	req.Header.Set("Authorization", "Bearer tok-backup")
	errRec := httptest.NewRecorder()
	h.ServeHTTP(errRec, req)
	requireStatus(t, errRec, http.StatusBadRequest)
}

func TestTrigger_ClearResolveAndTruncation(t *testing.T) {
	p := triggerTestPolicy(t, `[
		{"id": "no-dedupe", "title": "No dedupe"},
		{
			"id": "backup.failed",
			"source": "cron/backups",
			"dedupe_key": "backup-{{job}}",
			"title": "Backup failed: {{job}}",
			"body": "{{reason}}"
		},
		{"id": "long", "title": "Long", "body": "{{msg}}"}
	]`)

	// clear: true without dedupe_key -> 400.
	sender := &fakeFCMSender{}
	h := NewHandler(p, sender)
	requireStatus(t, post(h, "/trigger/no-dedupe", `{"clear": true}`, map[string]string{"Authorization": "Bearer tok-backup"}), http.StatusBadRequest)

	// clear: true with missing dedupe_key var -> 400.
	requireStatus(t, post(h, "/trigger/backup.failed", `{"clear": true}`, map[string]string{"Authorization": "Bearer tok-backup"}), http.StatusBadRequest)

	// clear: true with empty or whitespace-only rendered dedupe_key -> 400.
	pBlank := triggerTestPolicy(t, `[{"id": "blank", "title": "T", "dedupe_key": "{{k}}"}]`)
	hBlank := NewHandler(pBlank, sender)
	requireStatus(t, post(hBlank, "/trigger/blank", `{"clear": true, "vars": {"k": ""}}`, map[string]string{"Authorization": "Bearer tok-backup"}), http.StatusBadRequest)
	requireStatus(t, post(hBlank, "/trigger/blank", `{"clear": true, "vars": {"k": "   "}}`, map[string]string{"Authorization": "Bearer tok-backup"}), http.StatusBadRequest)

	// clear: true skips rendering title/body (reason not required) and sets clear=true.
	sender = &fakeFCMSender{}
	h = NewHandler(p, sender)
	rec := post(h, "/trigger/backup.failed", `{"clear": true, "vars": {"job": "db"}}`, map[string]string{"Authorization": "Bearer tok-backup"})
	requireStatus(t, rec, http.StatusOK)
	msgs := requireMessages(t, sender, 1)
	requireData(t, msgs[0].Data, map[string]string{
		"title":          "",
		"body":           "",
		"url":            "",
		"dedupe_key":     "backup-db",
		"clear":          "true",
		"source":         "cron/backups",
		"label":          "backup",
		"schema_version": "1",
		"server_id":      "ting-server",
	})

	// 4096-byte truncation applies via shared dispatchAlert path.
	sender = &fakeFCMSender{}
	h = NewHandler(p, sender)
	big := strings.Repeat("é", 3000)
	requireStatus(t, post(h, "/trigger/long", `{"vars":{"msg":"`+big+`"}}`, map[string]string{"Authorization": "Bearer tok-backup"}), http.StatusOK)
	msgs = requireMessages(t, sender, 1)
	requireTruncatedData(t, msgs[0].Data, "backup")
}
