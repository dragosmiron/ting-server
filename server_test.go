package main

import (
	"context"
	"encoding/json"
	"errors"
	"mime"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"
	"unicode/utf8"
)

type fakeFCMSender struct {
	messages []FCMMessage
	err      error
}

func (f *fakeFCMSender) Send(_ context.Context, msg FCMMessage) error {
	if f.err != nil {
		return f.err
	}
	f.messages = append(f.messages, msg)
	return nil
}

// testPolicy has a multi-source token and a single-source token.
func testPolicy() Policy {
	return testPolicyWithTopic("alerts")
}

func testPolicyWithTopic(defaultTopic string) Policy {
	p, err := parseConfig([]byte(`{
		"default_topic": "` + defaultTopic + `",
		"topics": ["alerts", "test", "homelab", "homelab-alerts", "backups", "proxmox", "proxmox-01_prod.eu~%20"],
		"sources": [{"name": "gatus/api"}, {"name": "gatus/db"}, {"name": "cron"}],
		"tokens": [
			{"label": "neo2", "token": "tok-neo2", "sources": ["gatus/api", "gatus/db"]},
			{"label": "backup", "token": "tok-backup", "sources": ["cron"]}
		]
	}`))
	if err != nil {
		panic(err)
	}
	return p
}

func mustParsePolicy(t *testing.T, raw string) Policy {
	t.Helper()
	p, err := parseConfig([]byte(raw))
	if err != nil {
		t.Fatalf("parseConfig: %v", err)
	}
	return p
}

func request(h http.Handler, method, target, body string, headers map[string]string) *httptest.ResponseRecorder {
	req := httptest.NewRequest(method, target, strings.NewReader(body))
	for k, v := range headers {
		req.Header.Set(k, v)
	}
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	return rec
}

func post(h http.Handler, target, body string, headers map[string]string) *httptest.ResponseRecorder {
	return request(h, http.MethodPost, target, body, headers)
}

func notifySourceRequest(t *testing.T, target, body string, headers map[string]string) (*httptest.ResponseRecorder, *fakeFCMSender) {
	t.Helper()
	sender := &fakeFCMSender{}
	h := NewHandler(testPolicy(), sender)
	merged := map[string]string{"Authorization": "Bearer tok-neo2"}
	for k, v := range headers {
		merged[k] = v
	}
	return post(h, target, body, merged), sender
}

func requireStatus(t *testing.T, rec *httptest.ResponseRecorder, want int) {
	t.Helper()
	if rec.Code != want {
		t.Fatalf("expected %d, got %d (%s)", want, rec.Code, rec.Body.String())
	}
}

func requireMessages(t *testing.T, sender *fakeFCMSender, want int) []FCMMessage {
	t.Helper()
	if len(sender.messages) != want {
		t.Fatalf("expected %d sent messages, got %d", want, len(sender.messages))
	}
	return sender.messages
}

func requireData(t *testing.T, data map[string]string, want map[string]string) {
	t.Helper()
	for k, v := range want {
		if data[k] != v {
			t.Errorf("unexpected data[%q]: %q, want %q", k, data[k], v)
		}
	}
}

func requireTruncatedData(t *testing.T, data map[string]string, wantLabel string) {
	t.Helper()
	gotBody := data["body"]
	if !strings.HasSuffix(gotBody, "…") {
		t.Errorf("expected truncated body to end with '…', got tail %q", gotBody[max(0, len(gotBody)-10):])
	}
	if !utf8.ValidString(gotBody) {
		t.Errorf("truncated body is not valid UTF-8")
	}
	raw, err := json.Marshal(data)
	if err != nil {
		t.Fatalf("marshal data: %v", err)
	}
	if len(raw) > 4096 {
		t.Errorf("serialized data payload %d bytes exceeds 4096", len(raw))
	}
	if len(raw) < 3900 {
		t.Errorf("serialized data payload %d bytes was over-truncated", len(raw))
	}
	if data["label"] != wantLabel {
		t.Errorf("expected stamped label %q preserved after truncation, got %q", wantLabel, data["label"])
	}
	if data["schema_version"] != "1" {
		t.Errorf("expected schema_version '1' preserved after truncation, got %q", data["schema_version"])
	}
	if data["server_id"] != defaultServerID {
		t.Errorf("expected server_id %q preserved after truncation, got %q", defaultServerID, data["server_id"])
	}
}

func TestHealthz_Returns200WithoutAuth(t *testing.T) {
	sender := &fakeFCMSender{}
	h := NewHandler(testPolicy(), sender)

	req := httptest.NewRequest(http.MethodGet, "/healthz", nil)
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)

	if rec.Code != http.StatusOK {
		t.Fatalf("expected status 200, got %d", rec.Code)
	}
}

func TestNotify_RejectsMissingInvalidOrRevokedCredentials(t *testing.T) {
	cases := []struct {
		name   string
		target string
		auth   string
	}{
		{name: "no credentials", target: "/notify"},
		{name: "wrong bearer token", target: "/notify", auth: "Bearer wrong"},
		{name: "previous shared TING_SECRET is revoked", target: "/notify", auth: "Bearer super-secret"},
		{name: "non-bearer scheme", target: "/notify", auth: "Basic c2VjcmV0"},
		{name: "wrong query token", target: "/notify?token=wrong"},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			sender := &fakeFCMSender{}
			h := NewHandler(testPolicy(), sender)

			headers := map[string]string{}
			if tc.auth != "" {
				headers["Authorization"] = tc.auth
			}
			rec := post(h, tc.target, `{"title":"Hi","body":"There"}`, headers)

			requireStatus(t, rec, http.StatusUnauthorized)
			requireMessages(t, sender, 0)
			body := rec.Body.String()
			if strings.Contains(body, "neo2") || strings.Contains(body, "backup") {
				t.Errorf("401 response must not reveal token labels, got %q", body)
			}
		})
	}
}

func TestNotify_AcceptsBearerAndQueryTokenAndSendsDataOnlyHighPriority(t *testing.T) {
	cases := []struct {
		name   string
		target string
		auth   string
	}{
		{name: "bearer header", target: "/notify", auth: "Bearer tok-backup"},
		{name: "query token", target: "/notify?token=tok-backup"},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			sender := &fakeFCMSender{}
			h := NewHandler(testPolicy(), sender)

			body := `{"title":"Gatus: API","body":"502 Bad Gateway","source":"cron","url":"https://gatus.example.com"}`
			headers := map[string]string{}
			if tc.auth != "" {
				headers["Authorization"] = tc.auth
			}
			rec := post(h, tc.target, body, headers)

			if rec.Code != http.StatusOK && rec.Code != http.StatusAccepted {
				t.Fatalf("expected 2xx, got %d (%s)", rec.Code, rec.Body.String())
			}
			requireMessages(t, sender, 1)

			msg := sender.messages[0]
			if msg.Topic != "alerts" {
				t.Errorf("expected default topic 'alerts', got %q", msg.Topic)
			}
			if msg.Android.Priority != "high" {
				t.Errorf("expected android.priority 'high', got %q", msg.Android.Priority)
			}
			requireData(t, msg.Data, map[string]string{
				"title":          "Gatus: API",
				"body":           "502 Bad Gateway",
				"priority":       "normal",
				"source":         "cron",
				"label":          "backup",
				"url":            "https://gatus.example.com",
				"schema_version": "1",
				"server_id":      "ting-server",
			})
		})
	}
}

func TestNotify_AcceptsArbitraryTokenStrings(t *testing.T) {
	policy := mustParsePolicy(t, `{
		"default_topic": "alerts",
		"topics": ["alerts"],
		"sources": [{"name": "gatus/api"}],
		"tokens": [{"label": "odd.one", "token": "any chars: with spaces & ünïcode!", "sources": ["gatus/api"]}]
	}`)
	sender := &fakeFCMSender{}
	h := NewHandler(policy, sender)

	rec := post(h, "/notify", `{"title":"Hi","source":"gatus/api"}`, map[string]string{
		"Authorization": "Bearer any chars: with spaces & ünïcode!",
	})

	requireStatus(t, rec, http.StatusOK)
	if got := sender.messages[0].Data["label"]; got != "odd.one" {
		t.Errorf("expected label 'odd.one', got %q", got)
	}
}

func TestNotify_RejectsMalformedJSONAndUnknownPriority(t *testing.T) {
	cases := []struct {
		name string
		body string
	}{
		{name: "empty body", body: ""},
		{name: "null json", body: "null"},
		{name: "invalid json", body: "{not json"},
		{name: "trailing json", body: `{"title":"a"}{"title":"b"}`},
		{name: "unknown field", body: `{"title":"a","source":"gatus/api","message":"apprise"}`},
		{name: "unknown priority", body: `{"title":"a","source":"gatus/api","priority":"critical"}`},
		{name: "uppercase priority", body: `{"title":"a","source":"gatus/api","priority":"HIGH"}`},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			sender := &fakeFCMSender{}
			h := NewHandler(testPolicy(), sender)

			rec := post(h, "/notify", tc.body, map[string]string{"Authorization": "Bearer tok-neo2"})

			requireStatus(t, rec, http.StatusBadRequest)
			requireMessages(t, sender, 0)
		})
	}
}

func TestNotify_CustomTopicAndExplicitPriorities(t *testing.T) {
	for _, prio := range []string{"info", "low", "normal", "high", "urgent"} {
		t.Run("priority_"+prio, func(t *testing.T) {
			sender := &fakeFCMSender{}
			h := NewHandler(testPolicyWithTopic("homelab-alerts"), sender)

			rec := post(h, "/notify",
				`{"title":"T","source":"gatus/api","priority":"`+prio+`"}`,
				map[string]string{"Authorization": "Bearer tok-neo2"})

			if rec.Code != http.StatusOK {
				t.Fatalf("expected 200, got %d", rec.Code)
			}
			msg := sender.messages[0]
			if msg.Topic != "homelab-alerts" {
				t.Errorf("expected topic 'homelab-alerts', got %q", msg.Topic)
			}
			if msg.Data["priority"] != prio {
				t.Errorf("expected data priority %q, got %q", prio, msg.Data["priority"])
			}
			wantAndroidPriority := "high"
			if prio == "info" {
				wantAndroidPriority = "normal"
			}
			if msg.Android.Priority != wantAndroidPriority {
				t.Errorf("expected android.priority %q, got %q", wantAndroidPriority, msg.Android.Priority)
			}
		})
	}
}

func TestNotify_SourcePrecedence(t *testing.T) {
	cases := []struct {
		name       string
		target     string
		body       string
		headers    map[string]string
		wantSource string
	}{
		{
			name:       "body source is used when no override",
			target:     "/notify",
			body:       `{"title":"Hi","source":"gatus/api"}`,
			wantSource: "gatus/api",
		},
		{
			name:       "header beats body",
			target:     "/notify",
			body:       `{"title":"Hi","source":"gatus/api"}`,
			headers:    map[string]string{"X-Source": "gatus/db"},
			wantSource: "gatus/db",
		},
		{
			name:       "query beats header and body",
			target:     "/notify?source=gatus/api",
			body:       `{"title":"Hi","source":"gatus/db"}`,
			headers:    map[string]string{"X-Source": "gatus/db"},
			wantSource: "gatus/api",
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			rec, sender := notifySourceRequest(t, tc.target, tc.body, tc.headers)
			requireStatus(t, rec, http.StatusOK)
			if got := sender.messages[0].Data["source"]; got != tc.wantSource {
				t.Errorf("expected source %q, got %q", tc.wantSource, got)
			}
		})
	}
}

func TestNotify_PercentDecodesSourceAndRejectsBadEncoding(t *testing.T) {
	t.Run("decodes body, header and query percent encoding once", func(t *testing.T) {
		cases := []struct {
			name    string
			target  string
			body    string
			headers map[string]string
		}{
			{name: "body", target: "/notify", body: `{"title":"Hi","source":"gatus%2Fapi"}`},
			{name: "header", target: "/notify", body: `{"title":"Hi"}`, headers: map[string]string{"X-Source": "gatus%2Fapi"}},
			{name: "query", target: "/notify?source=gatus%2Fapi", body: `{"title":"Hi"}`},
		}
		for _, tc := range cases {
			t.Run(tc.name, func(t *testing.T) {
				rec, sender := notifySourceRequest(t, tc.target, tc.body, tc.headers)
				requireStatus(t, rec, http.StatusOK)
				if got := sender.messages[0].Data["source"]; got != "gatus/api" {
					t.Errorf("expected decoded source 'gatus/api', got %q", got)
				}
			})
		}
	})

	t.Run("bad percent encoding returns 400", func(t *testing.T) {
		cases := []struct {
			name    string
			body    string
			headers map[string]string
		}{
			{name: "body", body: `{"title":"Hi","source":"gatus%2Gapi"}`},
			{name: "header", body: `{"title":"Hi"}`, headers: map[string]string{"X-Source": "gatus%2Gapi"}},
		}
		for _, tc := range cases {
			t.Run(tc.name, func(t *testing.T) {
				rec, sender := notifySourceRequest(t, "/notify", tc.body, tc.headers)
				requireStatus(t, rec, http.StatusBadRequest)
				requireMessages(t, sender, 0)
			})
		}
	})

	t.Run("bad percent encoding in query returns 400 even when fallback exists", func(t *testing.T) {
		sender := &fakeFCMSender{}
		h := NewHandler(testPolicy(), sender)

		rec := post(h, "/notify?source=%ZZ", `{"title":"Hi"}`, map[string]string{"Authorization": "Bearer tok-backup"})

		requireStatus(t, rec, http.StatusBadRequest)
		requireMessages(t, sender, 0)
	})

	t.Run("double-encoded value is not decoded twice", func(t *testing.T) {
		sender := &fakeFCMSender{}
		h := NewHandler(testPolicy(), sender)

		rec := post(h, "/notify", `{"title":"Hi","source":"gatus%252Fapi"}`,
			map[string]string{"Authorization": "Bearer tok-neo2"})
		if rec.Code != http.StatusBadRequest {
			t.Fatalf("expected 400 for gatus%%2Fapi after single decode, got %d (%s)", rec.Code, rec.Body.String())
		}
	})
}

func TestNotify_SourceAuthorizationErrors(t *testing.T) {
	cases := []struct {
		name       string
		target     string
		body       string
		headers    map[string]string
		wantStatus int
	}{
		{name: "missing source with multi-source token", target: "/notify", body: `{"title":"Hi"}`, wantStatus: http.StatusBadRequest},
		{name: "malformed source name", target: "/notify", body: `{"title":"Hi","source":"gatus api"}`, wantStatus: http.StatusBadRequest},
		{name: "over-long source name", target: "/notify", body: `{"title":"Hi","source":"` + strings.Repeat("a", 49) + `"}`, wantStatus: http.StatusBadRequest},
		{name: "unregistered source", target: "/notify", body: `{"title":"Hi","source":"nope"}`, wantStatus: http.StatusForbidden},
		{name: "registered but unlinked source", target: "/notify", body: `{"title":"Hi","source":"cron"}`, wantStatus: http.StatusForbidden},
		{name: "source names are case-sensitive", target: "/notify", body: `{"title":"Hi","source":"GATUS/API"}`, wantStatus: http.StatusForbidden},
		{name: "malformed header source", target: "/notify", body: `{"title":"Hi"}`, headers: map[string]string{"X-Source": "bad source"}, wantStatus: http.StatusBadRequest},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			rec, sender := notifySourceRequest(t, tc.target, tc.body, tc.headers)
			if rec.Code != tc.wantStatus {
				t.Fatalf("expected %d, got %d (%s)", tc.wantStatus, rec.Code, rec.Body.String())
			}
			requireMessages(t, sender, 0)
		})
	}
}

func TestNotify_SingleSourceTokenFallsBackWhenSourceOmitted(t *testing.T) {
	sender := &fakeFCMSender{}
	h := NewHandler(testPolicy(), sender)

	rec := post(h, "/notify", `{"title":"Hi"}`, map[string]string{"Authorization": "Bearer tok-backup"})
	requireStatus(t, rec, http.StatusOK)
	msg := sender.messages[0]
	if msg.Data["source"] != "cron" {
		t.Errorf("expected fallback source 'cron', got %q", msg.Data["source"])
	}
	if msg.Data["label"] != "backup" {
		t.Errorf("expected label 'backup', got %q", msg.Data["label"])
	}
}

func TestNotify_TruncatesOversizedBodyUTF8SafelyWithin4096Bytes(t *testing.T) {
	cases := []struct {
		name string
		body string
	}{
		{name: "ascii", body: strings.Repeat("a", 5000)},
		{name: "4-byte emoji", body: strings.Repeat("🔥", 1500)},
		{name: "mixed multibyte and quotes", body: strings.Repeat(`"ă🔥`, 1200)},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			sender := &fakeFCMSender{}
			h := NewHandler(testPolicy(), sender)

			payload, _ := json.Marshal(map[string]string{
				"title":  "Disk Full",
				"body":   tc.body,
				"source": "gatus/api",
				"url":    "https://gatus.example.com/endpoints/nas",
			})
			rec := post(h, "/notify", string(payload), map[string]string{"Authorization": "Bearer tok-neo2"})

			requireStatus(t, rec, http.StatusOK)
			requireMessages(t, sender, 1)
			requireTruncatedData(t, sender.messages[0].Data, "neo2")
		})
	}
}

func TestNotify_LabelCountsToward4096ByteBudget(t *testing.T) {
	policy := mustParsePolicy(t, `{
		"default_topic": "alerts",
		"topics": ["alerts"],
		"sources": [{"name": "gatus/api"}],
		"tokens": [{"label": "`+strings.Repeat("L", 32)+`", "token": "tok", "sources": ["gatus/api"]}]
	}`)
	sender := &fakeFCMSender{}
	h := NewHandler(policy, sender)

	payload, _ := json.Marshal(map[string]string{
		"title":  "Big",
		"body":   strings.Repeat("b", 4000),
		"source": "gatus/api",
	})
	rec := post(h, "/notify", string(payload), map[string]string{"Authorization": "Bearer tok"})
	requireStatus(t, rec, http.StatusOK)
	msg := sender.messages[0]
	if msg.Data["label"] != strings.Repeat("L", 32) {
		t.Errorf("expected 32-char label preserved")
	}
	raw, _ := json.Marshal(msg.Data)
	if len(raw) > 4096 {
		t.Errorf("serialized data payload %d bytes exceeds 4096", len(raw))
	}
	if !strings.HasSuffix(msg.Data["body"], "…") {
		t.Errorf("expected body truncated to make room for the label")
	}
}

func TestNotify_RotationOverlapWithDuplicateLabels(t *testing.T) {
	policy := mustParsePolicy(t, `{
		"default_topic": "alerts",
		"topics": ["alerts"],
		"sources": [{"name": "gatus/api"}],
		"tokens": [
			{"label": "neo2", "token": "old-secret", "sources": ["gatus/api"]},
			{"label": "neo2", "token": "new-secret", "sources": ["gatus/api"]}
		]
	}`)
	for _, secret := range []string{"old-secret", "new-secret"} {
		t.Run(secret, func(t *testing.T) {
			sender := &fakeFCMSender{}
			h := NewHandler(policy, sender)

			rec := post(h, "/notify", `{"title":"Hi","source":"gatus/api"}`,
				map[string]string{"Authorization": "Bearer " + secret})
			requireStatus(t, rec, http.StatusOK)
			if got := sender.messages[0].Data["label"]; got != "neo2" {
				t.Errorf("expected label 'neo2', got %q", got)
			}
		})
	}
}

func TestNotify_RejectsEmptyTokenListNonBodyOverflowAndUpstreamFailure(t *testing.T) {
	t.Run("empty token list fails closed", func(t *testing.T) {
		sender := &fakeFCMSender{}
		h := NewHandler(Policy{}, sender)

		rec := post(h, "/notify", `{"title":"Hi","source":"gatus/api"}`, nil)

		requireStatus(t, rec, http.StatusUnauthorized)
	})

	t.Run("non-body fields exceeding 4096 bytes return 400", func(t *testing.T) {
		sender := &fakeFCMSender{}
		h := NewHandler(testPolicy(), sender)

		payload, _ := json.Marshal(map[string]string{
			"title":  strings.Repeat("T", 4100),
			"body":   "short",
			"source": "gatus/api",
		})
		rec := post(h, "/notify", string(payload), map[string]string{"Authorization": "Bearer tok-neo2"})

		if rec.Code != http.StatusBadRequest {
			t.Fatalf("expected 400, got %d", rec.Code)
		}
		requireMessages(t, sender, 0)
	})

	t.Run("rejects when metadata leaves no room for ellipsis on non-empty body", func(t *testing.T) {
		sender := &fakeFCMSender{}
		h := NewHandler(testPolicy(), sender)

		baseData := map[string]string{
			"title":    "",
			"body":     "",
			"priority": "normal",
			"source":   "gatus/api",
			"label":    "neo2",
			"url":      "",
		}
		baseBytes, _ := json.Marshal(baseData)
		padLen := 4096 - len(baseBytes) - 2
		payload, _ := json.Marshal(map[string]string{
			"title":  strings.Repeat("T", padLen),
			"body":   "non-empty",
			"source": "gatus/api",
		})
		rec := post(h, "/notify", string(payload), map[string]string{"Authorization": "Bearer tok-neo2"})

		requireStatus(t, rec, http.StatusBadRequest)
		requireMessages(t, sender, 0)
	})

	t.Run("upstream fcm failure returns 502", func(t *testing.T) {
		sender := &fakeFCMSender{err: errors.New("fcm down")}
		h := NewHandler(testPolicy(), sender)

		rec := post(h, "/notify", `{"title":"Hi","source":"gatus/api"}`,
			map[string]string{"Authorization": "Bearer tok-neo2"})

		requireStatus(t, rec, http.StatusBadGateway)
	})
}

func TestNotify_ImageURLSerializationAnd4KBBudget(t *testing.T) {
	t.Run("serializes optional image URL to FCM data map", func(t *testing.T) {
		sender := &fakeFCMSender{}
		h := NewHandler(testPolicy(), sender)

		body := `{"title":"Snapshot","body":"Motion detected","source":"gatus/api","image":"https://cam.example.com/snap.jpg"}`
		rec := post(h, "/notify", body, map[string]string{"Authorization": "Bearer tok-neo2"})

		requireStatus(t, rec, http.StatusOK)
		requireMessages(t, sender, 1)
		if got := sender.messages[0].Data["image"]; got != "https://cam.example.com/snap.jpg" {
			t.Errorf("expected data[image] = %q, got %q", "https://cam.example.com/snap.jpg", got)
		}
	})

	t.Run("omits image key when not provided", func(t *testing.T) {
		sender := &fakeFCMSender{}
		h := NewHandler(testPolicy(), sender)

		rec := post(h, "/notify", `{"title":"Ping","source":"gatus/api"}`,
			map[string]string{"Authorization": "Bearer tok-neo2"})

		if rec.Code != http.StatusOK {
			t.Fatalf("expected 200, got %d", rec.Code)
		}
		if _, exists := sender.messages[0].Data["image"]; exists {
			t.Errorf("expected data[image] to be omitted when empty, got %q", sender.messages[0].Data["image"])
		}
	})

	t.Run("rejects oversized image exceeding 4096 bytes", func(t *testing.T) {
		sender := &fakeFCMSender{}
		h := NewHandler(testPolicy(), sender)

		payload, _ := json.Marshal(map[string]string{
			"title":  "Snapshot",
			"source": "gatus/api",
			"image":  "https://cam.example.com/" + strings.Repeat("a", 4100),
		})
		rec := post(h, "/notify", string(payload), map[string]string{"Authorization": "Bearer tok-neo2"})

		requireStatus(t, rec, http.StatusBadRequest)
		requireMessages(t, sender, 0)
	})

	t.Run("truncates body to fit image within 4096 bytes", func(t *testing.T) {
		sender := &fakeFCMSender{}
		h := NewHandler(testPolicy(), sender)

		imgURL := "https://cam.example.com/" + strings.Repeat("x", 500)
		payload, _ := json.Marshal(map[string]string{
			"title":  "Snapshot",
			"body":   strings.Repeat("b", 4000),
			"source": "gatus/api",
			"image":  imgURL,
		})
		rec := post(h, "/notify", string(payload), map[string]string{"Authorization": "Bearer tok-neo2"})

		requireStatus(t, rec, http.StatusOK)
		msg := sender.messages[0]
		if msg.Data["image"] != imgURL {
			t.Errorf("expected image URL preserved")
		}
		raw, _ := json.Marshal(msg.Data)
		if len(raw) > 4096 {
			t.Errorf("expected <= 4096 bytes, got %d", len(raw))
		}
	})
}

func TestNotify_DedupeKeyAndClearSerializationAnd4KBBudget(t *testing.T) {
	t.Run("serializes optional dedupe_key and clear=true to FCM data map", func(t *testing.T) {
		sender := &fakeFCMSender{}
		h := NewHandler(testPolicy(), sender)

		body := `{"title":"Disk Full","body":"Resolved","source":"gatus/api","dedupe_key":"disk-neo2","clear":true}`
		rec := post(h, "/notify", body, map[string]string{"Authorization": "Bearer tok-neo2"})

		requireStatus(t, rec, http.StatusOK)
		requireMessages(t, sender, 1)
		data := sender.messages[0].Data
		if data["dedupe_key"] != "disk-neo2" {
			t.Errorf("expected data[dedupe_key] = %q, got %q", "disk-neo2", data["dedupe_key"])
		}
		if data["clear"] != "true" {
			t.Errorf("expected data[clear] = %q, got %q", "true", data["clear"])
		}
		if data["schema_version"] != "1" || data["server_id"] != "ting-server" {
			t.Errorf("expected clear payload stamped with schema_version '1' and server_id 'ting-server', got %q/%q", data["schema_version"], data["server_id"])
		}
	})

	t.Run("omits dedupe_key and clear when empty or false", func(t *testing.T) {
		sender := &fakeFCMSender{}
		h := NewHandler(testPolicy(), sender)

		rec := post(h, "/notify", `{"title":"Ping","source":"gatus/api","clear":false}`,
			map[string]string{"Authorization": "Bearer tok-neo2"})

		requireStatus(t, rec, http.StatusOK)
		data := sender.messages[0].Data
		if _, exists := data["dedupe_key"]; exists {
			t.Errorf("expected data[dedupe_key] to be omitted when empty, got %q", data["dedupe_key"])
		}
		if _, exists := data["clear"]; exists {
			t.Errorf("expected data[clear] to be omitted when false, got %q", data["clear"])
		}
	})

	t.Run("rejects oversized dedupe_key exceeding 4096 bytes", func(t *testing.T) {
		sender := &fakeFCMSender{}
		h := NewHandler(testPolicy(), sender)

		payload, _ := json.Marshal(map[string]any{
			"title":      "Alert",
			"source":     "gatus/api",
			"dedupe_key": strings.Repeat("k", 4100),
		})
		rec := post(h, "/notify", string(payload), map[string]string{"Authorization": "Bearer tok-neo2"})

		requireStatus(t, rec, http.StatusBadRequest)
		requireMessages(t, sender, 0)
	})

	t.Run("truncates body to fit dedupe_key and clear within 4096 bytes", func(t *testing.T) {
		sender := &fakeFCMSender{}
		h := NewHandler(testPolicy(), sender)

		dedupeKey := "incident-" + strings.Repeat("x", 500)
		payload, _ := json.Marshal(map[string]any{
			"title":      "Incident",
			"body":       strings.Repeat("b", 4000),
			"source":     "gatus/api",
			"dedupe_key": dedupeKey,
			"clear":      true,
		})
		rec := post(h, "/notify", string(payload), map[string]string{"Authorization": "Bearer tok-neo2"})

		requireStatus(t, rec, http.StatusOK)
		msg := sender.messages[0]
		if msg.Data["dedupe_key"] != dedupeKey {
			t.Errorf("expected dedupe_key preserved")
		}
		if msg.Data["clear"] != "true" {
			t.Errorf("expected clear preserved")
		}
		raw, _ := json.Marshal(msg.Data)
		if len(raw) > 4096 {
			t.Errorf("expected <= 4096 bytes, got %d", len(raw))
		}
	})

	t.Run("rejects clear=true without usable dedupe_key", func(t *testing.T) {
		for _, body := range []string{
			`{"title":"Resolved","source":"gatus/api","clear":true}`,
			`{"title":"Resolved","source":"gatus/api","dedupe_key":"   ","clear":true}`,
		} {
			sender := &fakeFCMSender{}
			h := NewHandler(testPolicy(), sender)

			rec := post(h, "/notify", body, map[string]string{"Authorization": "Bearer tok-neo2"})

			requireStatus(t, rec, http.StatusBadRequest)
			if ct := rec.Header().Get("Content-Type"); ct != "application/json" {
				t.Errorf("expected application/json error response, got %q", ct)
			}
			var errResp struct {
				Error string `json:"error"`
			}
			if err := json.Unmarshal(rec.Body.Bytes(), &errResp); err != nil {
				t.Fatalf("expected JSON error body, got %q: %v", rec.Body.String(), err)
			}
			if errResp.Error != "missing dedupe_key" {
				t.Errorf("expected error 'missing dedupe_key', got %q", errResp.Error)
			}
			requireMessages(t, sender, 0)
		}
	})
}

func TestGotifyMessage_Auth(t *testing.T) {
	cases := []struct {
		name       string
		target     string
		header     string
		value      string
		wantStatus int
	}{
		{name: "bearer", target: "/gotify/message", header: "Authorization", value: "Bearer tok-backup", wantStatus: http.StatusOK},
		{name: "x-gotify-key", target: "/gotify/message", header: "X-Gotify-Key", value: "tok-backup", wantStatus: http.StatusOK},
		{name: "query token", target: "/gotify/message?token=tok-backup", wantStatus: http.StatusOK},
		{name: "no credentials", target: "/gotify/message", wantStatus: http.StatusUnauthorized},
		{name: "wrong bearer", target: "/gotify/message", header: "Authorization", value: "Bearer wrong", wantStatus: http.StatusUnauthorized},
		{name: "previous shared TING_SECRET is revoked", target: "/gotify/message", header: "X-Gotify-Key", value: "super-secret", wantStatus: http.StatusUnauthorized},
		{name: "wrong x-gotify-key", target: "/gotify/message", header: "X-Gotify-Key", value: "wrong", wantStatus: http.StatusUnauthorized},
		{name: "wrong query token", target: "/gotify/message?token=wrong", wantStatus: http.StatusUnauthorized},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			sender := &fakeFCMSender{}
			h := NewHandler(testPolicy(), sender)

			headers := map[string]string{}
			if tc.header != "" {
				headers[tc.header] = tc.value
			}
			rec := post(h, tc.target, `{"title":"Proxmox","message":"Backup ok"}`, headers)

			requireStatus(t, rec, tc.wantStatus)
			if tc.wantStatus == http.StatusOK {
				requireMessages(t, sender, 1)
				if got := sender.messages[0].Data["label"]; got != "backup" {
					t.Errorf("expected stamped label 'backup', got %q", got)
				}
			} else {
				requireMessages(t, sender, 0)
			}
		})
	}
}

func TestGotifyMessage_PayloadMappingAndResponse(t *testing.T) {
	t.Run("decodes Gotify payload, ignores unknown fields, extracts extras, and returns Gotify JSON", func(t *testing.T) {
		sender := &fakeFCMSender{}
		h := NewHandler(testPolicyWithTopic("homelab"), sender)

		body := `{
			"title": "Proxmox Backup",
			"message": "vzdump 101 completed",
			"priority": 7,
			"appid": 42,
			"date": "2026-12-18T10:00:00Z",
			"extras": {
				"client::display": {"contentType": "text/markdown"},
				"client::notification": {
					"click": {"url": "https://pve.example.com/101"},
					"bigImageUrl": "https://pve.example.com/chart.png"
				}
			}
		}`
		rec := post(h, "/gotify/message", body, map[string]string{"X-Gotify-Key": "tok-backup"})

		requireStatus(t, rec, http.StatusOK)
		requireMessages(t, sender, 1)

		msg := sender.messages[0]
		if msg.Topic != "homelab" {
			t.Errorf("expected topic 'homelab', got %q", msg.Topic)
		}
		requireData(t, msg.Data, map[string]string{
			"title":          "Proxmox Backup",
			"body":           "vzdump 101 completed",
			"priority":       "high",
			"source":         "cron",
			"label":          "backup",
			"url":            "https://pve.example.com/101",
			"image":          "https://pve.example.com/chart.png",
			"schema_version": "1",
			"server_id":      "ting-server",
		})

		var resp struct {
			ID       int    `json:"id"`
			AppID    int    `json:"appid"`
			Title    string `json:"title"`
			Message  string `json:"message"`
			Priority int    `json:"priority"`
		}
		if err := json.Unmarshal(rec.Body.Bytes(), &resp); err != nil {
			t.Fatalf("unmarshal response: %v", err)
		}
		if resp.ID == 0 || resp.AppID == 0 {
			t.Errorf("expected non-zero id and appid, got id=%d appid=%d", resp.ID, resp.AppID)
		}
		if resp.Title != "Proxmox Backup" || resp.Message != "vzdump 101 completed" || resp.Priority != 7 {
			t.Errorf("unexpected response body: %+v", resp)
		}
	})

	t.Run("maps Gotify numeric priority buckets", func(t *testing.T) {
		cases := []struct {
			name string
			body string
			want string
		}{
			{name: "omitted", body: `{"title":"T"}`, want: "normal"},
			{name: "0 -> info", body: `{"title":"T","priority":0}`, want: "info"},
			{name: "3 -> low", body: `{"title":"T","priority":3}`, want: "low"},
			{name: "4 -> normal", body: `{"title":"T","priority":4}`, want: "normal"},
			{name: "6 -> normal", body: `{"title":"T","priority":6}`, want: "normal"},
			{name: "7 -> high", body: `{"title":"T","priority":7}`, want: "high"},
			{name: "8 -> high", body: `{"title":"T","priority":8}`, want: "high"},
			{name: "9 -> urgent", body: `{"title":"T","priority":9}`, want: "urgent"},
			{name: "10 -> urgent", body: `{"title":"T","priority":10}`, want: "urgent"},
		}
		for _, tc := range cases {
			t.Run(tc.name, func(t *testing.T) {
				sender := &fakeFCMSender{}
				h := NewHandler(testPolicy(), sender)

				rec := post(h, "/gotify/message", tc.body,
					map[string]string{"Authorization": "Bearer tok-backup"})

				requireStatus(t, rec, http.StatusOK)
				if got := sender.messages[0].Data["priority"]; got != tc.want {
					t.Errorf("expected priority %q, got %q", tc.want, got)
				}
			})
		}
	})

	t.Run("rejects negative priority with 400", func(t *testing.T) {
		for _, body := range []string{`{"title":"T","priority":-1}`, `{"title":"T","priority":-5}`} {
			sender := &fakeFCMSender{}
			h := NewHandler(testPolicy(), sender)

			rec := post(h, "/gotify/message", body, map[string]string{"Authorization": "Bearer tok-backup"})

			requireStatus(t, rec, http.StatusBadRequest)
			requireMessages(t, sender, 0)
		}
	})

	t.Run("rejects malformed JSON with 400", func(t *testing.T) {
		for _, body := range []string{"", "null", "{bad", `{"title":"a"}{"title":"b"}`} {
			sender := &fakeFCMSender{}
			h := NewHandler(testPolicy(), sender)

			rec := post(h, "/gotify/message", body, map[string]string{"Authorization": "Bearer tok-backup"})

			if rec.Code != http.StatusBadRequest {
				t.Fatalf("expected 400 for %q, got %d", body, rec.Code)
			}
			requireMessages(t, sender, 0)
		}
	})
}

func compatTarget(base, query, source string) string {
	params := []string{}
	if source != "" {
		params = append(params, "source="+source)
	}
	if query != "" {
		params = append(params, query)
	}
	if len(params) == 0 {
		return base
	}
	return base + "?" + strings.Join(params, "&")
}

func runCompatSourceResolution(
	t *testing.T,
	base string,
	authQuery func(token string) string,
	authHeaders func(token string) map[string]string,
) {
	t.Helper()
	withSource := func(token, source string) map[string]string {
		headers := authHeaders(token)
		if source != "" {
			if headers == nil {
				headers = map[string]string{}
			}
			headers["X-Source"] = source
		}
		return headers
	}

	t.Run("single-source token uses its only source when none named", func(t *testing.T) {
		sender := &fakeFCMSender{}
		h := NewHandler(testPolicy(), sender)

		target := compatTarget(base, authQuery("tok-backup"), "")
		rec := post(h, target, `{"title":"Ping"}`, withSource("tok-backup", ""))

		requireStatus(t, rec, http.StatusOK)
		if got := sender.messages[0].Data["source"]; got != "cron" {
			t.Errorf("expected 'cron', got %q", got)
		}
	})

	t.Run("multi-source token must name a source", func(t *testing.T) {
		sender := &fakeFCMSender{}
		h := NewHandler(testPolicy(), sender)

		target := compatTarget(base, authQuery("tok-neo2"), "")
		rec := post(h, target, `{"title":"Ping"}`, withSource("tok-neo2", ""))

		requireStatus(t, rec, http.StatusBadRequest)
		requireMessages(t, sender, 0)
	})

	t.Run("query and header sources follow precedence", func(t *testing.T) {
		cases := []struct {
			name   string
			source string
			header string
			want   string
		}{
			{name: "query only", source: "gatus%2Fapi", want: "gatus/api"},
			{name: "header only", header: "gatus%2Fdb", want: "gatus/db"},
			{name: "query beats header", source: "gatus%2Fapi", header: "gatus%2Fdb", want: "gatus/api"},
		}
		for _, tc := range cases {
			t.Run(tc.name, func(t *testing.T) {
				sender := &fakeFCMSender{}
				h := NewHandler(testPolicy(), sender)

				target := compatTarget(base, authQuery("tok-neo2"), tc.source)
				rec := post(h, target, `{"title":"Ping"}`, withSource("tok-neo2", tc.header))

				requireStatus(t, rec, http.StatusOK)
				if got := sender.messages[0].Data["source"]; got != tc.want {
					t.Errorf("expected source %q, got %q", tc.want, got)
				}
			})
		}
	})

	t.Run("explicit source must be linked and well-formed", func(t *testing.T) {
		cases := []struct {
			name       string
			source     string
			header     string
			wantStatus int
		}{
			{name: "unlinked source", source: "gatus%2Fapi", wantStatus: http.StatusForbidden},
			{name: "unregistered source", source: "nope", wantStatus: http.StatusForbidden},
			{name: "malformed source", source: "bad%20source", wantStatus: http.StatusBadRequest},
			{name: "bad header encoding", header: "gatus%2Gapi", wantStatus: http.StatusBadRequest},
			{name: "bad query encoding", source: "%ZZ", wantStatus: http.StatusBadRequest},
		}
		for _, tc := range cases {
			t.Run(tc.name, func(t *testing.T) {
				sender := &fakeFCMSender{}
				h := NewHandler(testPolicy(), sender)

				target := compatTarget(base, authQuery("tok-backup"), tc.source)
				rec := post(h, target, `{"title":"Ping"}`, withSource("tok-backup", tc.header))

				if rec.Code != tc.wantStatus {
					t.Fatalf("expected %d, got %d (%s)", tc.wantStatus, rec.Code, rec.Body.String())
				}
				requireMessages(t, sender, 0)
			})
		}
	})
}

func TestGotifyMessage_SourceResolution(t *testing.T) {
	runCompatSourceResolution(t, "/gotify/message",
		func(string) string { return "" },
		func(token string) map[string]string {
			return map[string]string{"X-Gotify-Key": token}
		},
	)

	t.Run("allows empty message", func(t *testing.T) {
		sender := &fakeFCMSender{}
		h := NewHandler(testPolicy(), sender)

		rec := post(h, "/gotify/message", `{"title":"Ping"}`,
			map[string]string{"X-Gotify-Key": "tok-backup"})

		requireStatus(t, rec, http.StatusOK)
		if msg := sender.messages[0]; msg.Data["body"] != "" {
			t.Errorf("expected empty body, got %q", msg.Data["body"])
		}
	})
}

func ntfyRequest(h http.Handler, method, target, body string, headers map[string]string) *httptest.ResponseRecorder {
	return request(h, method, target, body, headers)
}

func TestNtfy_Auth(t *testing.T) {
	t.Run("accepts Bearer, auth, and token credentials with POST and PUT", func(t *testing.T) {
		cases := []struct {
			name    string
			method  string
			target  string
			headers map[string]string
		}{
			{
				name:    "bearer POST",
				method:  http.MethodPost,
				target:  "/ntfy",
				headers: map[string]string{"Authorization": "Bearer tok-backup"},
			},
			{
				name:   "auth query PUT",
				method: http.MethodPut,
				target: "/ntfy/backups?auth=tok-backup",
			},
			{
				name:   "token query POST",
				method: http.MethodPost,
				target: "/ntfy?token=tok-backup",
			},
		}
		for _, tc := range cases {
			t.Run(tc.name, func(t *testing.T) {
				sender := &fakeFCMSender{}
				h := NewHandler(testPolicy(), sender)

				rec := ntfyRequest(h, tc.method, tc.target, "ping", tc.headers)

				requireStatus(t, rec, http.StatusOK)
				requireMessages(t, sender, 1)
				if got := sender.messages[0].Data["label"]; got != "backup" {
					t.Errorf("expected stamped label 'backup', got %q", got)
				}
			})
		}
	})

	t.Run("rejects missing or invalid credentials", func(t *testing.T) {
		cases := []struct {
			name    string
			target  string
			headers map[string]string
		}{
			{name: "no credentials", target: "/ntfy"},
			{name: "wrong bearer", target: "/ntfy", headers: map[string]string{"Authorization": "Bearer wrong"}},
			{name: "previous shared secret", target: "/ntfy", headers: map[string]string{"Authorization": "Bearer super-secret"}},
			{name: "wrong auth query", target: "/ntfy?auth=wrong"},
			{name: "wrong token query", target: "/ntfy?token=wrong"},
			{name: "gotify key not accepted", target: "/ntfy", headers: map[string]string{"X-Gotify-Key": "tok-backup"}},
		}
		for _, tc := range cases {
			t.Run(tc.name, func(t *testing.T) {
				sender := &fakeFCMSender{}
				h := NewHandler(testPolicy(), sender)

				rec := ntfyRequest(h, http.MethodPost, tc.target, "ping", tc.headers)

				requireStatus(t, rec, http.StatusUnauthorized)
				requireMessages(t, sender, 0)
			})
		}
	})
}

func TestNtfy_PayloadMappingAndResponse(t *testing.T) {
	t.Run("decodes ntfy JSON, ignores unknown fields, maps fields, and returns ntfy JSON", func(t *testing.T) {
		sender := &fakeFCMSender{}
		h := NewHandler(testPolicyWithTopic("homelab"), sender)

		body := `{
			"topic": "backups",
			"title": "Disk Full",
			"message": "/var/log at 98%",
			"priority": 4,
			"click": "https://pve.example.com/alert",
			"attach": "https://pve.example.com/chart.png",
			"tags": ["warning"],
			"actions": [{"action": "view"}]
		}`
		rec := ntfyRequest(
			h,
			http.MethodPost,
			"/ntfy",
			body,
			map[string]string{
				"Authorization": "Bearer tok-backup",
				"Content-Type":  "application/json; charset=utf-8",
			},
		)

		requireStatus(t, rec, http.StatusOK)
		requireMessages(t, sender, 1)

		msg := sender.messages[0]
		if msg.Topic != "backups" {
			t.Errorf("expected topic 'backups', got %q", msg.Topic)
		}
		requireData(t, msg.Data, map[string]string{
			"title":          "Disk Full",
			"body":           "/var/log at 98%",
			"priority":       "high",
			"source":         "cron",
			"label":          "backup",
			"url":            "https://pve.example.com/alert",
			"image":          "https://pve.example.com/chart.png",
			"schema_version": "1",
			"server_id":      "ting-server",
		})

		var resp struct {
			ID    string `json:"id"`
			Event string `json:"event"`
		}
		if err := json.Unmarshal(rec.Body.Bytes(), &resp); err != nil {
			t.Fatalf("unmarshal response: %v", err)
		}
		if resp.ID == "" {
			t.Error("expected non-empty id")
		}
		if resp.Event != "message" {
			t.Errorf("expected event 'message', got %q", resp.Event)
		}
	})

	t.Run("maps ntfy priority numbers and aliases", func(t *testing.T) {
		cases := []struct {
			name     string
			priority string
			want     string
		}{
			{name: "omitted -> normal", want: "normal"},
			{name: "1 -> low", priority: "1", want: "low"},
			{name: "2 -> low", priority: "2", want: "low"},
			{name: "min -> info", priority: `"min"`, want: "info"},
			{name: "low -> low", priority: `"low"`, want: "low"},
			{name: "3 -> normal", priority: "3", want: "normal"},
			{name: "default -> normal", priority: `"default"`, want: "normal"},
			{name: "4 -> high", priority: "4", want: "high"},
			{name: "high -> high", priority: `"high"`, want: "high"},
			{name: "5 -> urgent", priority: "5", want: "urgent"},
			{name: "urgent -> urgent", priority: `"urgent"`, want: "urgent"},
			{name: "max -> urgent", priority: `"max"`, want: "urgent"},
		}
		for _, tc := range cases {
			t.Run(tc.name, func(t *testing.T) {
				sender := &fakeFCMSender{}
				h := NewHandler(testPolicy(), sender)

				body := `{"title":"T"}`
				if tc.priority != "" {
					body = `{"title":"T","priority":` + tc.priority + `}`
				}
				rec := ntfyRequest(h, http.MethodPost, "/ntfy", body, map[string]string{
					"Authorization": "Bearer tok-backup",
					"Content-Type":  "application/json",
				})

				requireStatus(t, rec, http.StatusOK)
				if got := sender.messages[0].Data["priority"]; got != tc.want {
					t.Errorf("expected priority %q, got %q", tc.want, got)
				}
			})
		}

		t.Run("rejects unknown priority alias and out-of-range numbers", func(t *testing.T) {
			for _, raw := range []string{`"extreme"`, `"info"`, `"normal"`, "6", "0"} {
				sender := &fakeFCMSender{}
				h := NewHandler(testPolicy(), sender)

				rec := ntfyRequest(h, http.MethodPost, "/ntfy", `{"title":"T","priority":`+raw+`}`, map[string]string{
					"Authorization": "Bearer tok-backup",
					"Content-Type":  "application/json",
				})

				if rec.Code != http.StatusBadRequest {
					t.Fatalf("expected 400 for priority %s, got %d (%s)", raw, rec.Code, rec.Body.String())
				}
				requireMessages(t, sender, 0)
			}
		})
	})

	t.Run("accepts raw text bodies with standard and X- headers", func(t *testing.T) {
		cases := []struct {
			name    string
			headers map[string]string
			wantPr  string
		}{
			{
				name: "standard headers",
				headers: map[string]string{
					"Title":    "Raw Alert",
					"Priority": "5",
					"Click":    "https://example.com/a",
					"Attach":   "https://example.com/b.png",
				},
				wantPr: "urgent",
			},
			{
				name: "X- aliases",
				headers: map[string]string{
					"X-Title":    "X Alert",
					"X-Priority": "high",
					"X-Click":    "https://example.com/x",
					"X-Attach":   "https://example.com/x.png",
				},
				wantPr: "high",
			},
		}
		for _, tc := range cases {
			t.Run(tc.name, func(t *testing.T) {
				sender := &fakeFCMSender{}
				h := NewHandler(testPolicy(), sender)

				tc.headers["Authorization"] = "Bearer tok-backup"
				rec := ntfyRequest(h, http.MethodPost, "/ntfy", "line one\nline two", tc.headers)

				requireStatus(t, rec, http.StatusOK)
				msg := sender.messages[0]
				if msg.Data["body"] != "line one\nline two" {
					t.Errorf("unexpected body: %q", msg.Data["body"])
				}
				if msg.Data["priority"] != tc.wantPr {
					t.Errorf("expected priority %q, got %q", tc.wantPr, msg.Data["priority"])
				}
				if !strings.HasPrefix(msg.Data["url"], "https://example.com/") || msg.Data["url"] == "" {
					t.Errorf("unexpected url: %q", msg.Data["url"])
				}
				if !strings.HasPrefix(msg.Data["image"], "https://example.com/") || !strings.HasSuffix(msg.Data["image"], ".png") {
					t.Errorf("unexpected image: %q", msg.Data["image"])
				}
			})
		}
	})

	t.Run("decodes RFC 2047 header values", func(t *testing.T) {
		sender := &fakeFCMSender{}
		h := NewHandler(testPolicy(), sender)
		encoded := func(s string) string { return mime.BEncoding.Encode("UTF-8", s) }

		rec := ntfyRequest(h, http.MethodPost, "/ntfy", "body", map[string]string{
			"Authorization": "Bearer tok-backup",
			"Title":         encoded("Café ☕"),
			"Priority":      encoded("high"),
			"Click":         encoded("https://example.com/café"),
			"Attach":        encoded("https://example.com/chart.png"),
		})

		requireStatus(t, rec, http.StatusOK)
		msg := sender.messages[0]
		if msg.Data["title"] != "Café ☕" {
			t.Errorf("expected decoded title, got %q", msg.Data["title"])
		}
		if msg.Data["priority"] != "high" {
			t.Errorf("expected decoded priority 'high', got %q", msg.Data["priority"])
		}
		if msg.Data["url"] != "https://example.com/café" {
			t.Errorf("expected decoded url, got %q", msg.Data["url"])
		}
		if msg.Data["image"] != "https://example.com/chart.png" {
			t.Errorf("expected decoded image, got %q", msg.Data["image"])
		}
	})

	t.Run("allows empty message and raw body", func(t *testing.T) {
		cases := []struct {
			name    string
			body    string
			headers map[string]string
		}{
			{
				name: "JSON without message",
				body: `{"title":"Only title"}`,
				headers: map[string]string{
					"Authorization": "Bearer tok-backup",
					"Content-Type":  "application/json",
				},
			},
			{
				name: "raw empty body",
				body: "",
				headers: map[string]string{
					"Authorization": "Bearer tok-backup",
					"Title":         "Ping",
				},
			},
		}
		for _, tc := range cases {
			t.Run(tc.name, func(t *testing.T) {
				sender := &fakeFCMSender{}
				h := NewHandler(testPolicy(), sender)

				rec := ntfyRequest(h, http.MethodPost, "/ntfy", tc.body, tc.headers)

				requireStatus(t, rec, http.StatusOK)
				if msg := sender.messages[0]; msg.Data["body"] != "" {
					t.Errorf("expected empty body, got %q", msg.Data["body"])
				}
			})
		}
	})

	t.Run("rejects negative priority with 400", func(t *testing.T) {
		for _, body := range []string{`{"title":"T","priority":-1}`, `{"title":"T","priority":-5}`} {
			sender := &fakeFCMSender{}
			h := NewHandler(testPolicy(), sender)

			rec := post(h, "/gotify/message", body, map[string]string{"Authorization": "Bearer tok-backup"})

			requireStatus(t, rec, http.StatusBadRequest)
			requireMessages(t, sender, 0)
		}
	})

	t.Run("rejects malformed JSON with 400", func(t *testing.T) {
		for _, body := range []string{"", "null", "{bad", `{"a":1}{"a":2}`} {
			sender := &fakeFCMSender{}
			h := NewHandler(testPolicy(), sender)

			rec := ntfyRequest(h, http.MethodPost, "/ntfy", body, map[string]string{
				"Authorization": "Bearer tok-backup",
				"Content-Type":  "application/json",
			})

			if rec.Code != http.StatusBadRequest {
				t.Fatalf("expected 400 for %q, got %d", body, rec.Code)
			}
			requireMessages(t, sender, 0)
		}
	})
}

func TestNtfy_TruncatesOversizedBodyWithin4096Bytes(t *testing.T) {
	sender := &fakeFCMSender{}
	h := NewHandler(testPolicy(), sender)

	payload, _ := json.Marshal(map[string]string{
		"title":   "Disk Full",
		"message": strings.Repeat("a", 5000),
	})
	rec := ntfyRequest(
		h,
		http.MethodPost,
		"/ntfy",
		string(payload),
		map[string]string{
			"Authorization": "Bearer tok-backup",
			"Content-Type":  "application/json",
		},
	)

	requireStatus(t, rec, http.StatusOK)
	requireMessages(t, sender, 1)
	requireTruncatedData(t, sender.messages[0].Data, "backup")
}

func TestNtfy_TopicRouting(t *testing.T) {
	cases := []struct {
		name    string
		method  string
		target  string
		body    string
		headers map[string]string
		want    string
	}{
		{
			name:   "path topic with POST",
			method: http.MethodPost,
			target: "/ntfy/backups",
			body:   "hi",
			want:   "backups",
		},
		{
			name:   "path topic with PUT",
			method: http.MethodPut,
			target: "/ntfy/proxmox",
			body:   "hi",
			want:   "proxmox",
		},
		{
			name:    "path topic overrides JSON topic",
			method:  http.MethodPost,
			target:  "/ntfy/backups",
			body:    `{"topic":"proxmox","message":"hi"}`,
			headers: map[string]string{"Content-Type": "application/json"},
			want:    "backups",
		},
		{
			name:    "JSON topic routes",
			method:  http.MethodPost,
			target:  "/ntfy",
			body:    `{"topic":"proxmox","message":"hi"}`,
			headers: map[string]string{"Content-Type": "application/json"},
			want:    "proxmox",
		},
		{
			name:   "falls back to configured topic",
			method: http.MethodPost,
			target: "/ntfy",
			body:   "hi",
			want:   "homelab",
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			sender := &fakeFCMSender{}
			h := NewHandler(testPolicyWithTopic("homelab"), sender)

			headers := map[string]string{"Authorization": "Bearer tok-backup"}
			for k, v := range tc.headers {
				headers[k] = v
			}
			rec := ntfyRequest(h, tc.method, tc.target, tc.body, headers)

			requireStatus(t, rec, http.StatusOK)
			if got := sender.messages[0].Topic; got != tc.want {
				t.Errorf("expected topic %q, got %q", tc.want, got)
			}
		})
	}

	invalid := []struct {
		name   string
		target string
		body   string
	}{
		{name: "space in path topic", target: "/ntfy/bad%20topic", body: `{"message":"hi"}`},
		{
			name:   "slash in JSON topic",
			target: "/ntfy",
			body:   `{"topic":"bad/topic","message":"hi"}`,
		},
		{
			name:   "over 64 chars in JSON topic",
			target: "/ntfy",
			body:   `{"topic":"` + strings.Repeat("a", 65) + `","message":"hi"}`,
		},
	}
	for _, tc := range invalid {
		t.Run("rejects invalid topic: "+tc.name, func(t *testing.T) {
			sender := &fakeFCMSender{}
			h := NewHandler(testPolicy(), sender)

			rec := ntfyRequest(h, http.MethodPost, tc.target, tc.body, map[string]string{
				"Authorization": "Bearer tok-backup",
				"Content-Type":  "application/json",
			})

			requireStatus(t, rec, http.StatusBadRequest)
			if !strings.Contains(rec.Body.String(), "invalid topic") {
				t.Errorf("expected body to contain 'invalid topic', got %q", rec.Body.String())
			}
			requireMessages(t, sender, 0)
		})
	}
}

func TestNtfy_SourceResolution(t *testing.T) {
	runCompatSourceResolution(t, "/ntfy",
		func(token string) string { return "auth=" + token },
		func(string) map[string]string { return nil },
	)
}

func TestNotify_TopicOverrideFallbackAndValidation(t *testing.T) {
	for _, tc := range []struct {
		name      string
		target    string
		body      string
		wantTopic string
	}{
		{
			name:      "falls back to configured topic when omitted",
			target:    "/notify",
			body:      `{"title":"Hi","source":"gatus/api"}`,
			wantTopic: "homelab",
		},
		{
			name:      "JSON topic overrides default topic",
			target:    "/notify",
			body:      `{"title":"Hi","source":"gatus/api","topic":"proxmox-01_prod.eu~%20"}`,
			wantTopic: "proxmox-01_prod.eu~%20",
		},
		{
			name:      "query topic overrides default topic",
			target:    "/notify?topic=backups",
			body:      `{"title":"Hi","source":"gatus/api"}`,
			wantTopic: "backups",
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			sender := &fakeFCMSender{}
			h := NewHandler(testPolicyWithTopic("homelab"), sender)

			rec := post(h, tc.target, tc.body, map[string]string{"Authorization": "Bearer tok-neo2"})

			requireStatus(t, rec, http.StatusOK)
			if sender.messages[0].Topic != tc.wantTopic {
				t.Errorf("expected topic %q, got %q", tc.wantTopic, sender.messages[0].Topic)
			}
		})
	}

	for _, tc := range []struct {
		name   string
		target string
		body   string
	}{
		{name: "slash in JSON topic", target: "/notify", body: `{"title":"Hi","source":"gatus/api","topic":"bad/topic"}`},
		{name: "space in query topic", target: "/notify?topic=bad%20topic", body: `{"title":"Hi","source":"gatus/api"}`},
		{name: "over 64 chars", target: "/notify", body: `{"title":"Hi","source":"gatus/api","topic":"` + strings.Repeat("a", 65) + `"}`},
	} {
		t.Run("rejects invalid topic: "+tc.name, func(t *testing.T) {
			sender := &fakeFCMSender{}
			h := NewHandler(testPolicy(), sender)

			rec := post(h, tc.target, tc.body, map[string]string{"Authorization": "Bearer tok-neo2"})

			requireStatus(t, rec, http.StatusBadRequest)
			if !strings.Contains(rec.Body.String(), "invalid topic") {
				t.Errorf("expected body to contain 'invalid topic', got %q", rec.Body.String())
			}
			requireMessages(t, sender, 0)
		})
	}
}

func writeConfigFile(t *testing.T, content string) string {
	t.Helper()
	path := filepath.Join(t.TempDir(), "ting.json")
	if err := os.WriteFile(path, []byte(content), 0o600); err != nil {
		t.Fatalf("write config: %v", err)
	}
	return path
}

func configEnv(configPath, creds string) func(string) string {
	return func(k string) string {
		switch k {
		case "TING_CONFIG":
			return configPath
		case "FIREBASE_CREDENTIALS_FILE":
			return creds
		default:
			return ""
		}
	}
}

const validConfigJSON = `{
  "default_topic": "alerts",
  "topics": ["alerts", "test"],
  "sources": [{"name": "gatus/api"}, {"name": "gatus/db"}, {"name": "cron"}],
  "tokens": [
    {"label": "neo2", "token": "tok-neo2", "sources": ["gatus/api", "gatus/db"]},
    {"label": "backup", "token": "tok-backup", "sources": ["cron"]}
  ]
}`

func TestLoadConfig_ReadsConfigFileAndAppliesDefaults(t *testing.T) {
	path := writeConfigFile(t, validConfigJSON)
	cfg, err := loadConfig(configEnv(path, "/tmp/sa.json"))
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if cfg.policy.DefaultTopic != "alerts" || cfg.port != "8080" || cfg.credsFile != "/tmp/sa.json" {
		t.Fatalf("unexpected config: %+v", cfg)
	}
	if got := strings.Join(cfg.policy.Topics, ","); got != "alerts,test" {
		t.Errorf("expected allowlist [alerts test], got %v", cfg.policy.Topics)
	}
	if got := strings.Join(cfg.policy.TokenLabels(), ","); got != "neo2,backup" {
		t.Errorf("expected token labels [neo2 backup], got %v", cfg.policy.TokenLabels())
	}

	// A leftover FCM_TOPIC env var is ignored: topic policy comes from JSON only.
	env := configEnv(path, "/tmp/sa.json")
	cfg, err = loadConfig(func(k string) string {
		switch k {
		case "FCM_TOPIC":
			return "homelab"
		case "PORT":
			return "9000"
		default:
			return env(k)
		}
	})
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if cfg.policy.DefaultTopic != "alerts" {
		t.Errorf("expected leftover FCM_TOPIC to be ignored and JSON default_topic used, got topic=%q", cfg.policy.DefaultTopic)
	}
	if cfg.port != "9000" {
		t.Errorf("expected PORT env override, got port=%q", cfg.port)
	}
}

func TestLoadConfig_RequiresEnvVars(t *testing.T) {
	_, err := loadConfig(func(string) string { return "" })
	if err == nil || !strings.Contains(err.Error(), "TING_CONFIG") {
		t.Fatalf("expected TING_CONFIG error, got %v", err)
	}

	path := writeConfigFile(t, validConfigJSON)
	_, err = loadConfig(func(k string) string {
		if k == "TING_CONFIG" {
			return path
		}
		return ""
	})
	if err == nil || !strings.Contains(err.Error(), "FIREBASE_CREDENTIALS_FILE") {
		t.Fatalf("expected FIREBASE_CREDENTIALS_FILE error, got %v", err)
	}
}

func TestLoadConfig_RejectsFileReadErrors(t *testing.T) {
	t.Run("missing config file", func(t *testing.T) {
		missing := filepath.Join(t.TempDir(), "absent.json")
		_, err := loadConfig(configEnv(missing, "/tmp/sa.json"))
		if err == nil {
			t.Fatalf("expected error for missing config file, got nil")
		}
	})

	t.Run("unreadable config path is a directory", func(t *testing.T) {
		_, err := loadConfig(configEnv(t.TempDir(), "/tmp/sa.json"))
		if err == nil {
			t.Fatalf("expected error for unreadable config file, got nil")
		}
	})
}

func TestTopicAllowlist_RejectsNonAllowedDestinations(t *testing.T) {
	cases := []struct {
		name    string
		method  string
		target  string
		body    string
		headers map[string]string
	}{
		{
			name:    "ntfy path topic",
			method:  http.MethodPost,
			target:  "/ntfy/secret-stream",
			body:    "hi",
			headers: map[string]string{"Authorization": "Bearer tok-backup"},
		},
		{
			name:    "notify query topic",
			method:  http.MethodPost,
			target:  "/notify?topic=secret-stream",
			body:    `{"title":"Hi","source":"gatus/api"}`,
			headers: map[string]string{"Authorization": "Bearer tok-neo2"},
		},
		{
			name:    "notify body topic",
			method:  http.MethodPost,
			target:  "/notify",
			body:    `{"title":"Hi","source":"gatus/api","topic":"secret-stream"}`,
			headers: map[string]string{"Authorization": "Bearer tok-neo2"},
		},
		{
			name:    "gotify query topic",
			method:  http.MethodPost,
			target:  "/gotify/message?topic=secret-stream",
			body:    `{"title":"T","message":"m"}`,
			headers: map[string]string{"X-Gotify-Key": "tok-backup"},
		},
		{
			name:    "gotify header topic",
			method:  http.MethodPost,
			target:  "/gotify/message",
			body:    `{"title":"T","message":"m"}`,
			headers: map[string]string{"X-Gotify-Key": "tok-backup", "X-Topic": "secret-stream"},
		},
		{
			name:    "ntfy json topic",
			method:  http.MethodPost,
			target:  "/ntfy",
			body:    `{"topic":"secret-stream","message":"hi"}`,
			headers: map[string]string{"Authorization": "Bearer tok-backup", "Content-Type": "application/json"},
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			sender := &fakeFCMSender{}
			h := NewHandler(testPolicy(), sender)

			rec := request(h, tc.method, tc.target, tc.body, tc.headers)

			requireStatus(t, rec, http.StatusForbidden)
			if !strings.Contains(rec.Body.String(), "topic not allowed") {
				t.Errorf("expected body to contain 'topic not allowed', got %q", rec.Body.String())
			}
			requireMessages(t, sender, 0)
		})
	}
}

func TestTopicAllowlist_AllowsListedDestinationsAndRecordsTopic(t *testing.T) {
	cases := []struct {
		name    string
		method  string
		target  string
		body    string
		headers map[string]string
		want    string
	}{
		{
			name:    "ntfy path",
			method:  http.MethodPost,
			target:  "/ntfy/test",
			body:    "hi",
			headers: map[string]string{"Authorization": "Bearer tok-backup"},
			want:    "test",
		},
		{
			name:    "notify query wins over body",
			method:  http.MethodPost,
			target:  "/notify?topic=backups",
			body:    `{"title":"Hi","source":"gatus/api","topic":"proxmox"}`,
			headers: map[string]string{"Authorization": "Bearer tok-neo2"},
			want:    "backups",
		},
		{
			name:    "gotify query",
			method:  http.MethodPost,
			target:  "/gotify/message?topic=test",
			body:    `{"title":"T","message":"m"}`,
			headers: map[string]string{"X-Gotify-Key": "tok-backup"},
			want:    "test",
		},
		{
			name:    "gotify header",
			method:  http.MethodPost,
			target:  "/gotify/message",
			body:    `{"title":"T","message":"m"}`,
			headers: map[string]string{"X-Gotify-Key": "tok-backup", "X-Topic": "alerts"},
			want:    "alerts",
		},
		{
			name:    "gotify query wins over header",
			method:  http.MethodPost,
			target:  "/gotify/message?topic=test",
			body:    `{"title":"T","message":"m"}`,
			headers: map[string]string{"X-Gotify-Key": "tok-backup", "X-Topic": "alerts"},
			want:    "test",
		},
		{
			name:    "default fallback when no override",
			method:  http.MethodPost,
			target:  "/gotify/message",
			body:    `{"title":"T","message":"m"}`,
			headers: map[string]string{"X-Gotify-Key": "tok-backup"},
			want:    "alerts",
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			sender := &fakeFCMSender{}
			h := NewHandler(testPolicy(), sender)

			rec := request(h, tc.method, tc.target, tc.body, tc.headers)

			requireStatus(t, rec, http.StatusOK)
			msgs := requireMessages(t, sender, 1)
			if got := msgs[0].Topic; got != tc.want {
				t.Errorf("expected resolved FCM topic %q, got %q", tc.want, got)
			}
		})
	}
}

func TestTopicQuery_MalformedPercentEncodingReturns400(t *testing.T) {
	cases := []struct {
		name    string
		target  string
		body    string
		headers map[string]string
	}{
		{
			name:    "notify query topic",
			target:  "/notify?topic=%ZZ",
			body:    `{"title":"Hi","source":"gatus/api"}`,
			headers: map[string]string{"Authorization": "Bearer tok-neo2"},
		},
		{
			name:    "gotify query topic",
			target:  "/gotify/message?topic=%ZZ",
			body:    `{"title":"T","message":"m"}`,
			headers: map[string]string{"X-Gotify-Key": "tok-backup"},
		},
		{
			name:    "gotify header topic",
			target:  "/gotify/message",
			body:    `{"title":"T","message":"m"}`,
			headers: map[string]string{"X-Gotify-Key": "tok-backup", "X-Topic": "bad%ZZ"},
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			sender := &fakeFCMSender{}
			h := NewHandler(testPolicy(), sender)

			rec := request(h, http.MethodPost, tc.target, tc.body, tc.headers)

			requireStatus(t, rec, http.StatusBadRequest)
			if !strings.Contains(rec.Body.String(), "invalid topic") {
				t.Errorf("expected body to contain 'invalid topic', got %q", rec.Body.String())
			}
			requireMessages(t, sender, 0)
		})
	}
}

func TestIngest_MissingSourcePrecedesInvalidPercentEncodedTopic(t *testing.T) {
	cases := []struct {
		name    string
		target  string
		body    string
		headers map[string]string
	}{
		{
			name:    "notify",
			target:  "/notify?topic=%ZZ",
			body:    `{"title":"Hi"}`,
			headers: map[string]string{"Authorization": "Bearer tok-neo2"},
		},
		{
			name:    "gotify",
			target:  "/gotify/message?topic=%ZZ",
			body:    `{"title":"T","message":"m"}`,
			headers: map[string]string{"X-Gotify-Key": "tok-neo2"},
		},
		{
			// /ntfy receives topic via path or JSON literal fallback (not percent-decoded
			// by resolveRequestField), so test invalid topic syntax rather than %ZZ.
			name:    "ntfy",
			target:  "/ntfy",
			body:    `{"title":"T","message":"m","topic":"bad/topic"}`,
			headers: map[string]string{"Authorization": "Bearer tok-neo2", "Content-Type": "application/json"},
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			sender := &fakeFCMSender{}
			h := NewHandler(testPolicy(), sender)

			rec := request(h, http.MethodPost, tc.target, tc.body, tc.headers)

			requireStatus(t, rec, http.StatusBadRequest)
			if !strings.Contains(rec.Body.String(), "missing source") {
				t.Errorf("expected body to contain 'missing source', got %q", rec.Body.String())
			}
			requireMessages(t, sender, 0)
		})
	}
}

func TestNotify_AcceptsCaseInsensitiveBearerScheme(t *testing.T) {
	for _, header := range []string{"bearer tok-backup", "BeArEr tok-backup"} {
		t.Run(header, func(t *testing.T) {
			sender := &fakeFCMSender{}
			h := NewHandler(testPolicy(), sender)

			rec := post(h, "/notify", `{"title":"Hi"}`, map[string]string{"Authorization": header})

			requireStatus(t, rec, http.StatusOK)
			requireMessages(t, sender, 1)
		})
	}
}

type channelFCMSender struct {
	ch chan FCMMessage
}

func (c *channelFCMSender) Send(_ context.Context, msg FCMMessage) error {
	c.ch <- msg
	return nil
}

func TestRunHeartbeat_SendsNormalPriorityInfoMessageAndStopsOnCancel(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	sender := &channelFCMSender{ch: make(chan FCMMessage, 4)}

	var wg sync.WaitGroup
	wg.Add(1)
	go func() {
		defer wg.Done()
		runHeartbeat(ctx, sender, "alerts", "neo2", 5*time.Millisecond)
	}()

	var msg FCMMessage
	select {
	case msg = <-sender.ch:
	case <-time.After(time.Second):
		cancel()
		t.Fatal("timed out waiting for heartbeat message")
	}

	cancel()
	wg.Wait()

	if msg.Topic != "alerts" {
		t.Errorf("expected topic 'alerts', got %q", msg.Topic)
	}
	if msg.Android.Priority != "normal" {
		t.Errorf("expected android.priority 'normal', got %q", msg.Android.Priority)
	}
	if _, hasLabel := msg.Data["label"]; hasLabel {
		t.Errorf("expected heartbeat payload to omit 'label', got %q", msg.Data["label"])
	}
	requireData(t, msg.Data, map[string]string{
		"title":          "Heartbeat",
		"priority":       "info",
		"source":         heartbeatSource,
		"server_id":      "neo2",
		"heartbeat":      "true",
		"schema_version": "1",
	})
}

func TestLoadConfig_ServerID(t *testing.T) {
	path := writeConfigFile(t, validConfigJSON)
	withServerID := func(id string) func(string) string {
		env := configEnv(path, "/tmp/sa.json")
		return func(k string) string {
			if k == "TING_SERVER_ID" {
				return id
			}
			return env(k)
		}
	}

	for _, tc := range []struct {
		name string
		env  string
		want string
	}{
		{name: "missing defaults", env: "", want: defaultServerID},
		{name: "blank defaults", env: "  ", want: defaultServerID},
		{name: "trimmed value", env: "  nas-01  ", want: "nas-01"},
		{name: "valid at limit", env: strings.Repeat("s", 32), want: strings.Repeat("s", 32)},
	} {
		t.Run(tc.name, func(t *testing.T) {
			cfg, err := loadConfig(withServerID(tc.env))
			if err != nil {
				t.Fatalf("unexpected error: %v", err)
			}
			if cfg.serverID != tc.want {
				t.Errorf("expected serverID %q, got %q", tc.want, cfg.serverID)
			}
		})
	}

	for _, tc := range []struct {
		name string
		env  string
	}{
		{name: "over limit", env: strings.Repeat("s", 33)},
		{name: "invalid chars", env: "bad id"},
		{name: "slash", env: "nas/01"},
	} {
		t.Run("rejects "+tc.name, func(t *testing.T) {
			_, err := loadConfig(withServerID(tc.env))
			if err == nil || !strings.Contains(err.Error(), "TING_SERVER_ID") {
				t.Fatalf("expected TING_SERVER_ID error, got %v", err)
			}
		})
	}
}

func TestRunHeartbeat_SendsImmediatelyOnStartupAndSkipsWhenCanceled(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	sender := &channelFCMSender{ch: make(chan FCMMessage, 2)}

	var wg sync.WaitGroup
	wg.Add(1)
	go func() {
		defer wg.Done()
		runHeartbeat(ctx, sender, "alerts", "neo2", 12*time.Hour)
	}()

	select {
	case msg := <-sender.ch:
		if msg.Data["heartbeat"] != "true" || msg.Android.Priority != "normal" {
			t.Fatalf("unexpected startup heartbeat: %+v", msg)
		}
	case <-time.After(time.Second):
		cancel()
		t.Fatal("timed out waiting for immediate startup heartbeat")
	}

	cancel()
	wg.Wait()

	canceledCtx, cancelNow := context.WithCancel(context.Background())
	cancelNow()
	canceledSender := &channelFCMSender{ch: make(chan FCMMessage, 1)}
	runHeartbeat(canceledCtx, canceledSender, "alerts", "neo2", 12*time.Hour)
	select {
	case msg := <-canceledSender.ch:
		t.Fatalf("expected no heartbeat when context is already canceled, got %+v", msg)
	default:
	}
}

type blockingFCMSender struct {
	deadlineSeen time.Time
	hasDeadline  bool
}

func (b *blockingFCMSender) Send(ctx context.Context, _ FCMMessage) error {
	b.deadlineSeen, b.hasDeadline = ctx.Deadline()
	<-ctx.Done()
	return ctx.Err()
}

func TestDispatchAlert_AppliesDeadlineWithinWriteTimeoutAndReturns502(t *testing.T) {
	sender := &blockingFCMSender{}
	h := &handler{
		sender: sender,
		policy: Policy{
			DefaultTopic:  "alerts",
			allowedTopics: map[string]bool{"alerts": true},
		},
	}

	ctx, cancel := context.WithTimeout(context.Background(), 50*time.Millisecond)
	defer cancel()

	start := time.Now()
	status, _ := h.dispatchAlert(ctx, "alerts", Alert{Title: "Hi", Priority: "high"}, "neo2")
	if status != http.StatusBadGateway {
		t.Fatalf("expected 502, got %d", status)
	}
	if !sender.hasDeadline {
		t.Fatal("expected dispatchAlert to pass a context with a deadline")
	}

	// Verify dispatchTimeout itself is strictly shorter than the HTTP server WriteTimeout (20s).
	if dispatchTimeout >= 20*time.Second {
		t.Fatalf("expected dispatchTimeout (%s) < 20s WriteTimeout", dispatchTimeout)
	}

	// Also verify parent without a deadline still receives dispatchTimeout.
	noDeadlineSender := &blockingFCMSender{}
	h2 := &handler{
		sender: noDeadlineSender,
		policy: Policy{
			DefaultTopic:  "alerts",
			allowedTopics: map[string]bool{"alerts": true},
		},
	}
	pCtx, pCancel := context.WithCancel(context.Background())
	go func() {
		time.Sleep(25 * time.Millisecond)
		pCancel()
	}()
	st2, _ := h2.dispatchAlert(pCtx, "alerts", Alert{Title: "Hi", Priority: "high"}, "neo2")
	if st2 != http.StatusBadGateway {
		t.Fatalf("expected 502 on canceled parent context, got %d", st2)
	}
	if !noDeadlineSender.hasDeadline {
		t.Fatal("expected dispatchAlert to attach a deadline even when parent context has none")
	}
	if remaining := time.Until(noDeadlineSender.deadlineSeen); remaining > dispatchTimeout {
		t.Fatalf("expected no-deadline parent to get deadline within %s, got %s", dispatchTimeout, remaining)
	}
	if time.Since(start) > 2*time.Second {
		t.Fatalf("expected prompt return on canceled context, took %s", time.Since(start))
	}
}

func TestPayloads_StampSchemaVersionAndServerIDFromConfig(t *testing.T) {
	cases := []struct {
		name   string
		env    string
		wantID string
	}{
		{name: "default server id", env: "", wantID: defaultServerID},
		{name: "custom server id", env: "  nas-01  ", wantID: "nas-01"},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			path := writeConfigFile(t, validConfigJSON)
			base := configEnv(path, "/tmp/sa.json")
			cfg, err := loadConfig(func(k string) string {
				if k == "TING_SERVER_ID" {
					return tc.env
				}
				return base(k)
			})
			if err != nil {
				t.Fatalf("loadConfig: %v", err)
			}

			sender := &fakeFCMSender{}
			h := newHandler(cfg.policy, sender, cfg.serverID)

			rec := post(h, "/notify",
				`{"title":"Disk Full","body":"Resolved","source":"gatus/api","dedupe_key":"disk-neo2","clear":true}`,
				map[string]string{"Authorization": "Bearer tok-neo2"})
			requireStatus(t, rec, http.StatusOK)
			msgs := requireMessages(t, sender, 1)
			requireData(t, msgs[0].Data, map[string]string{
				"clear":          "true",
				"schema_version": "1",
				"server_id":      tc.wantID,
			})

			ctx, cancel := context.WithCancel(context.Background())
			hbSender := &channelFCMSender{ch: make(chan FCMMessage, 2)}
			var wg sync.WaitGroup
			wg.Add(1)
			go func() {
				defer wg.Done()
				runHeartbeat(ctx, hbSender, "alerts", cfg.serverID, 12*time.Hour)
			}()
			select {
			case msg := <-hbSender.ch:
				requireData(t, msg.Data, map[string]string{
					"schema_version": "1",
					"server_id":      tc.wantID,
				})
			case <-time.After(time.Second):
				cancel()
				wg.Wait()
				t.Fatal("timed out waiting for heartbeat message")
			}
			cancel()
			wg.Wait()
		})
	}
}

func TestNotify_SchemaVersionAndServerIDCountToward4096ByteBudget(t *testing.T) {
	serverID := strings.Repeat("s", 32)
	sender := &fakeFCMSender{}
	h := newHandler(testPolicy(), sender, serverID)

	stamped := func(body string) map[string]string {
		return map[string]string{
			"title":          "Big",
			"body":           body,
			"priority":       "normal",
			"source":         "gatus/api",
			"label":          "neo2",
			"url":            "",
			"schema_version": "1",
			"server_id":      serverID,
		}
	}
	unstamped := func(body string) map[string]string {
		m := stamped(body)
		delete(m, "schema_version")
		delete(m, "server_id")
		return m
	}

	// Pick the largest body that fits only when schema_version and server_id are not counted.
	baseBytes, _ := json.Marshal(unstamped(""))
	body := strings.Repeat("b", 4096-len(baseBytes))
	if raw, _ := json.Marshal(unstamped(body)); len(raw) > 4096 {
		t.Fatalf("test setup: unstamped payload %d bytes exceeds 4096", len(raw))
	}
	if raw, _ := json.Marshal(stamped(body)); len(raw) <= 4096 {
		t.Fatalf("test setup: stamped payload %d bytes should exceed 4096", len(raw))
	}

	payload, _ := json.Marshal(map[string]string{
		"title":  "Big",
		"body":   body,
		"source": "gatus/api",
	})
	rec := post(h, "/notify", string(payload), map[string]string{"Authorization": "Bearer tok-neo2"})
	requireStatus(t, rec, http.StatusOK)
	msg := requireMessages(t, sender, 1)[0]
	requireData(t, msg.Data, map[string]string{
		"schema_version": "1",
		"server_id":      serverID,
		"label":          "neo2",
	})
	if !strings.HasSuffix(msg.Data["body"], "…") {
		t.Errorf("expected body truncated to make room for schema_version and server_id")
	}
	if !utf8.ValidString(msg.Data["body"]) {
		t.Errorf("truncated body is not valid UTF-8")
	}
	raw, _ := json.Marshal(msg.Data)
	if len(raw) > 4096 {
		t.Errorf("serialized data payload %d bytes exceeds 4096", len(raw))
	}
}
