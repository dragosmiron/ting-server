package main

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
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

func TestHealthz_Returns200WithoutAuth(t *testing.T) {
	sender := &fakeFCMSender{}
	h := NewHandler(Config{
		Secret: "super-secret",
		Topic:  "alerts",
	}, sender)

	req := httptest.NewRequest(http.MethodGet, "/healthz", nil)
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)

	if rec.Code != http.StatusOK {
		t.Fatalf("expected status 200, got %d", rec.Code)
	}
}

func TestNotify_RejectsMissingOrInvalidCredentials(t *testing.T) {
	cases := []struct {
		name   string
		target string
		auth   string
	}{
		{name: "no credentials", target: "/notify"},
		{name: "wrong bearer token", target: "/notify", auth: "Bearer wrong"},
		{name: "non-bearer scheme", target: "/notify", auth: "Basic c2VjcmV0"},
		{name: "wrong query token", target: "/notify?token=wrong"},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			sender := &fakeFCMSender{}
			h := NewHandler(Config{Secret: "super-secret"}, sender)

			req := httptest.NewRequest(http.MethodPost, tc.target, strings.NewReader(`{"title":"Hi","body":"There"}`))
			if tc.auth != "" {
				req.Header.Set("Authorization", tc.auth)
			}
			rec := httptest.NewRecorder()
			h.ServeHTTP(rec, req)

			if rec.Code != http.StatusUnauthorized {
				t.Fatalf("expected 401, got %d", rec.Code)
			}
			if len(sender.messages) != 0 {
				t.Fatalf("expected 0 sent messages, got %d", len(sender.messages))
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
		{name: "bearer header", target: "/notify", auth: "Bearer super-secret"},
		{name: "query token", target: "/notify?token=super-secret"},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			sender := &fakeFCMSender{}
			h := NewHandler(Config{Secret: "super-secret"}, sender)

			body := `{"title":"Gatus: API","body":"502 Bad Gateway","source":"gatus","url":"https://gatus.example.com"}`
			req := httptest.NewRequest(http.MethodPost, tc.target, strings.NewReader(body))
			if tc.auth != "" {
				req.Header.Set("Authorization", tc.auth)
			}
			rec := httptest.NewRecorder()
			h.ServeHTTP(rec, req)

			if rec.Code != http.StatusOK && rec.Code != http.StatusAccepted {
				t.Fatalf("expected 2xx, got %d (%s)", rec.Code, rec.Body.String())
			}
			if len(sender.messages) != 1 {
				t.Fatalf("expected 1 sent message, got %d", len(sender.messages))
			}

			msg := sender.messages[0]
			if msg.Topic != "alerts" {
				t.Errorf("expected default topic 'alerts', got %q", msg.Topic)
			}
			if msg.Android.Priority != "high" {
				t.Errorf("expected android.priority 'high', got %q", msg.Android.Priority)
			}
			if msg.Data["title"] != "Gatus: API" {
				t.Errorf("unexpected title: %q", msg.Data["title"])
			}
			if msg.Data["body"] != "502 Bad Gateway" {
				t.Errorf("unexpected body: %q", msg.Data["body"])
			}
			if msg.Data["priority"] != "normal" {
				t.Errorf("expected omitted priority to default to 'normal', got %q", msg.Data["priority"])
			}
			if msg.Data["source"] != "gatus" {
				t.Errorf("unexpected source: %q", msg.Data["source"])
			}
			if msg.Data["url"] != "https://gatus.example.com" {
				t.Errorf("unexpected url: %q", msg.Data["url"])
			}
		})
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
		{name: "unknown field", body: `{"title":"a","message":"apprise"}`},
		{name: "unknown priority", body: `{"title":"a","priority":"critical"}`},
		{name: "uppercase priority", body: `{"title":"a","priority":"HIGH"}`},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			sender := &fakeFCMSender{}
			h := NewHandler(Config{Secret: "super-secret"}, sender)

			req := httptest.NewRequest(http.MethodPost, "/notify", strings.NewReader(tc.body))
			req.Header.Set("Authorization", "Bearer super-secret")
			rec := httptest.NewRecorder()
			h.ServeHTTP(rec, req)

			if rec.Code != http.StatusBadRequest {
				t.Fatalf("expected 400, got %d (%s)", rec.Code, rec.Body.String())
			}
			if len(sender.messages) != 0 {
				t.Fatalf("expected 0 sent messages, got %d", len(sender.messages))
			}
		})
	}
}

func TestNotify_CustomTopicAndExplicitPriorities(t *testing.T) {
	for _, prio := range []string{"low", "normal", "high", "urgent"} {
		t.Run("priority_"+prio, func(t *testing.T) {
			sender := &fakeFCMSender{}
			h := NewHandler(Config{Secret: "super-secret", Topic: "homelab-alerts"}, sender)

			req := httptest.NewRequest(http.MethodPost, "/notify", strings.NewReader(`{"title":"T","priority":"`+prio+`"}`))
			req.Header.Set("Authorization", "Bearer super-secret")
			rec := httptest.NewRecorder()
			h.ServeHTTP(rec, req)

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
			if msg.Android.Priority != "high" {
				t.Errorf("expected android.priority 'high', got %q", msg.Android.Priority)
			}
		})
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
			h := NewHandler(Config{Secret: "super-secret"}, sender)

			payload, _ := json.Marshal(map[string]string{
				"title":  "Disk Full",
				"body":   tc.body,
				"source": "gatus",
				"url":    "https://gatus.example.com/endpoints/nas",
			})
			req := httptest.NewRequest(http.MethodPost, "/notify", strings.NewReader(string(payload)))
			req.Header.Set("Authorization", "Bearer super-secret")
			rec := httptest.NewRecorder()
			h.ServeHTTP(rec, req)

			if rec.Code != http.StatusOK {
				t.Fatalf("expected 200, got %d (%s)", rec.Code, rec.Body.String())
			}
			msg := sender.messages[0]
			gotBody := msg.Data["body"]
			if !strings.HasSuffix(gotBody, "…") {
				t.Errorf("expected truncated body to end with '…', got tail %q", gotBody[max(0, len(gotBody)-10):])
			}
			if !utf8.ValidString(gotBody) {
				t.Errorf("truncated body is not valid UTF-8")
			}

			raw, err := json.Marshal(msg.Data)
			if err != nil {
				t.Fatalf("marshal data: %v", err)
			}
			if len(raw) > 4096 {
				t.Errorf("serialized data payload %d bytes exceeds 4096", len(raw))
			}
			if len(raw) < 3900 {
				t.Errorf("serialized data payload %d bytes was over-truncated", len(raw))
			}
		})
	}
}

func TestLoadConfig_RequiresSecretAndCredentialsAndAppliesDefaults(t *testing.T) {
	_, _, err := loadConfig(func(k string) string {
		if k == "FIREBASE_CREDENTIALS_FILE" {
			return "/tmp/sa.json"
		}
		return ""
	})
	if err == nil || !strings.Contains(err.Error(), "TING_SECRET") {
		t.Fatalf("expected TING_SECRET error, got %v", err)
	}

	_, _, err = loadConfig(func(k string) string {
		if k == "TING_SECRET" {
			return "sec"
		}
		return ""
	})
	if err == nil || !strings.Contains(err.Error(), "FIREBASE_CREDENTIALS_FILE") {
		t.Fatalf("expected FIREBASE_CREDENTIALS_FILE error, got %v", err)
	}

	cfg, creds, err := loadConfig(func(k string) string {
		switch k {
		case "TING_SECRET":
			return "sec"
		case "FIREBASE_CREDENTIALS_FILE":
			return "/tmp/sa.json"
		default:
			return ""
		}
	})
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if cfg.Topic != "alerts" || cfg.Port != "8080" || creds != "/tmp/sa.json" {
		t.Fatalf("unexpected config: %+v creds=%q", cfg, creds)
	}
}

func TestNotify_RejectsEmptyServerSecretAndNonBodyOverflowAndUpstreamFailure(t *testing.T) {
	t.Run("empty server secret fails closed", func(t *testing.T) {
		sender := &fakeFCMSender{}
		h := NewHandler(Config{Secret: ""}, sender)

		req := httptest.NewRequest(http.MethodPost, "/notify", strings.NewReader(`{"title":"Hi"}`))
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, req)

		if rec.Code != http.StatusUnauthorized {
			t.Fatalf("expected 401, got %d", rec.Code)
		}
	})

	t.Run("non-body fields exceeding 4096 bytes return 400", func(t *testing.T) {
		sender := &fakeFCMSender{}
		h := NewHandler(Config{Secret: "super-secret"}, sender)

		payload, _ := json.Marshal(map[string]string{
			"title": strings.Repeat("T", 4100),
			"body":  "short",
		})
		req := httptest.NewRequest(http.MethodPost, "/notify", strings.NewReader(string(payload)))
		req.Header.Set("Authorization", "Bearer super-secret")
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, req)

		if rec.Code != http.StatusBadRequest {
			t.Fatalf("expected 400, got %d", rec.Code)
		}
		if len(sender.messages) != 0 {
			t.Fatalf("expected 0 sent messages, got %d", len(sender.messages))
		}
	})

	t.Run("upstream fcm failure returns 502", func(t *testing.T) {
		sender := &fakeFCMSender{err: errors.New("fcm down")}
		h := NewHandler(Config{Secret: "super-secret"}, sender)

		req := httptest.NewRequest(http.MethodPost, "/notify", strings.NewReader(`{"title":"Hi"}`))
		req.Header.Set("Authorization", "Bearer super-secret")
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, req)

		if rec.Code != http.StatusBadGateway {
			t.Fatalf("expected 502, got %d", rec.Code)
		}
	})
}

func TestNotify_ImageURLSerializationAnd4KBBudget(t *testing.T) {
	t.Run("serializes optional image URL to FCM data map", func(t *testing.T) {
		sender := &fakeFCMSender{}
		h := NewHandler(Config{Secret: "super-secret"}, sender)

		body := `{"title":"Snapshot","body":"Motion detected","image":"https://cam.example.com/snap.jpg"}`
		req := httptest.NewRequest(http.MethodPost, "/notify", strings.NewReader(body))
		req.Header.Set("Authorization", "Bearer super-secret")
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, req)

		if rec.Code != http.StatusOK {
			t.Fatalf("expected 200, got %d (%s)", rec.Code, rec.Body.String())
		}
		if len(sender.messages) != 1 {
			t.Fatalf("expected 1 sent message, got %d", len(sender.messages))
		}
		if got := sender.messages[0].Data["image"]; got != "https://cam.example.com/snap.jpg" {
			t.Errorf("expected data[image] = %q, got %q", "https://cam.example.com/snap.jpg", got)
		}
	})

	t.Run("omits image key when not provided", func(t *testing.T) {
		sender := &fakeFCMSender{}
		h := NewHandler(Config{Secret: "super-secret"}, sender)

		req := httptest.NewRequest(http.MethodPost, "/notify", strings.NewReader(`{"title":"Ping"}`))
		req.Header.Set("Authorization", "Bearer super-secret")
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, req)

		if rec.Code != http.StatusOK {
			t.Fatalf("expected 200, got %d", rec.Code)
		}
		if _, exists := sender.messages[0].Data["image"]; exists {
			t.Errorf("expected data[image] to be omitted when empty, got %q", sender.messages[0].Data["image"])
		}
	})

	t.Run("rejects oversized image exceeding 4096 bytes", func(t *testing.T) {
		sender := &fakeFCMSender{}
		h := NewHandler(Config{Secret: "super-secret"}, sender)

		payload, _ := json.Marshal(map[string]string{
			"title": "Snapshot",
			"image": "https://cam.example.com/" + strings.Repeat("a", 4100),
		})
		req := httptest.NewRequest(http.MethodPost, "/notify", strings.NewReader(string(payload)))
		req.Header.Set("Authorization", "Bearer super-secret")
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, req)

		if rec.Code != http.StatusBadRequest {
			t.Fatalf("expected 400, got %d (%s)", rec.Code, rec.Body.String())
		}
		if len(sender.messages) != 0 {
			t.Fatalf("expected 0 sent messages, got %d", len(sender.messages))
		}
	})

	t.Run("truncates body to fit image within 4096 bytes", func(t *testing.T) {
		sender := &fakeFCMSender{}
		h := NewHandler(Config{Secret: "super-secret"}, sender)

		imgURL := "https://cam.example.com/" + strings.Repeat("x", 500)
		payload, _ := json.Marshal(map[string]string{
			"title": "Snapshot",
			"body":  strings.Repeat("b", 4000),
			"image": imgURL,
		})
		req := httptest.NewRequest(http.MethodPost, "/notify", strings.NewReader(string(payload)))
		req.Header.Set("Authorization", "Bearer super-secret")
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, req)

		if rec.Code != http.StatusOK {
			t.Fatalf("expected 200, got %d (%s)", rec.Code, rec.Body.String())
		}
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
		h := NewHandler(Config{Secret: "super-secret"}, sender)

		body := `{"title":"Disk Full","body":"Resolved","dedupe_key":"disk-neo2","clear":true}`
		req := httptest.NewRequest(http.MethodPost, "/notify", strings.NewReader(body))
		req.Header.Set("Authorization", "Bearer super-secret")
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, req)

		if rec.Code != http.StatusOK {
			t.Fatalf("expected 200, got %d (%s)", rec.Code, rec.Body.String())
		}
		if len(sender.messages) != 1 {
			t.Fatalf("expected 1 sent message, got %d", len(sender.messages))
		}
		data := sender.messages[0].Data
		if data["dedupe_key"] != "disk-neo2" {
			t.Errorf("expected data[dedupe_key] = %q, got %q", "disk-neo2", data["dedupe_key"])
		}
		if data["clear"] != "true" {
			t.Errorf("expected data[clear] = %q, got %q", "true", data["clear"])
		}
	})

	t.Run("omits dedupe_key and clear when empty or false", func(t *testing.T) {
		sender := &fakeFCMSender{}
		h := NewHandler(Config{Secret: "super-secret"}, sender)

		req := httptest.NewRequest(http.MethodPost, "/notify", strings.NewReader(`{"title":"Ping","clear":false}`))
		req.Header.Set("Authorization", "Bearer super-secret")
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, req)

		if rec.Code != http.StatusOK {
			t.Fatalf("expected 200, got %d (%s)", rec.Code, rec.Body.String())
		}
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
		h := NewHandler(Config{Secret: "super-secret"}, sender)

		payload, _ := json.Marshal(map[string]any{
			"title":      "Alert",
			"dedupe_key": strings.Repeat("k", 4100),
		})
		req := httptest.NewRequest(http.MethodPost, "/notify", strings.NewReader(string(payload)))
		req.Header.Set("Authorization", "Bearer super-secret")
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, req)

		if rec.Code != http.StatusBadRequest {
			t.Fatalf("expected 400, got %d (%s)", rec.Code, rec.Body.String())
		}
		if len(sender.messages) != 0 {
			t.Fatalf("expected 0 sent messages, got %d", len(sender.messages))
		}
	})

	t.Run("truncates body to fit dedupe_key and clear within 4096 bytes", func(t *testing.T) {
		sender := &fakeFCMSender{}
		h := NewHandler(Config{Secret: "super-secret"}, sender)

		dedupeKey := "incident-" + strings.Repeat("x", 500)
		payload, _ := json.Marshal(map[string]any{
			"title":      "Incident",
			"body":       strings.Repeat("b", 4000),
			"dedupe_key": dedupeKey,
			"clear":      true,
		})
		req := httptest.NewRequest(http.MethodPost, "/notify", strings.NewReader(string(payload)))
		req.Header.Set("Authorization", "Bearer super-secret")
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, req)

		if rec.Code != http.StatusOK {
			t.Fatalf("expected 200, got %d (%s)", rec.Code, rec.Body.String())
		}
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
}

func TestGotifyMessage_Auth(t *testing.T) {
	t.Run("accepts Bearer, X-Gotify-Key, and query token", func(t *testing.T) {
		cases := []struct {
			name   string
			target string
			header string
			value  string
		}{
			{name: "bearer", target: "/gotify/message", header: "Authorization", value: "Bearer super-secret"},
			{name: "x-gotify-key", target: "/gotify/message", header: "X-Gotify-Key", value: "super-secret"},
			{name: "query token", target: "/gotify/message?token=super-secret"},
		}
		for _, tc := range cases {
			t.Run(tc.name, func(t *testing.T) {
				sender := &fakeFCMSender{}
				h := NewHandler(Config{Secret: "super-secret"}, sender)

				req := httptest.NewRequest(http.MethodPost, tc.target, strings.NewReader(`{"title":"Proxmox","message":"Backup ok"}`))
				if tc.header != "" {
					req.Header.Set(tc.header, tc.value)
				}
				rec := httptest.NewRecorder()
				h.ServeHTTP(rec, req)

				if rec.Code != http.StatusOK {
					t.Fatalf("expected 200, got %d (%s)", rec.Code, rec.Body.String())
				}
				if len(sender.messages) != 1 {
					t.Fatalf("expected 1 sent message, got %d", len(sender.messages))
				}
			})
		}
	})

	t.Run("rejects missing or invalid credentials", func(t *testing.T) {
		cases := []struct {
			name   string
			target string
			header string
			value  string
		}{
			{name: "no credentials", target: "/gotify/message"},
			{name: "wrong bearer", target: "/gotify/message", header: "Authorization", value: "Bearer wrong"},
			{name: "wrong x-gotify-key", target: "/gotify/message", header: "X-Gotify-Key", value: "wrong"},
			{name: "wrong query token", target: "/gotify/message?token=wrong"},
		}
		for _, tc := range cases {
			t.Run(tc.name, func(t *testing.T) {
				sender := &fakeFCMSender{}
				h := NewHandler(Config{Secret: "super-secret"}, sender)

				req := httptest.NewRequest(http.MethodPost, tc.target, strings.NewReader(`{"title":"Hi"}`))
				if tc.header != "" {
					req.Header.Set(tc.header, tc.value)
				}
				rec := httptest.NewRecorder()
				h.ServeHTTP(rec, req)

				if rec.Code != http.StatusUnauthorized {
					t.Fatalf("expected 401, got %d", rec.Code)
				}
				if len(sender.messages) != 0 {
					t.Fatalf("expected 0 sent messages, got %d", len(sender.messages))
				}
			})
		}
	})
}

func TestGotifyMessage_PayloadMappingAndResponse(t *testing.T) {
	t.Run("decodes Gotify payload, ignores unknown fields, extracts extras, and returns Gotify JSON", func(t *testing.T) {
		sender := &fakeFCMSender{}
		h := NewHandler(Config{Secret: "super-secret", Topic: "homelab"}, sender)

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
		req := httptest.NewRequest(http.MethodPost, "/gotify/message", strings.NewReader(body))
		req.Header.Set("X-Gotify-Key", "super-secret")
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, req)

		if rec.Code != http.StatusOK {
			t.Fatalf("expected 200, got %d (%s)", rec.Code, rec.Body.String())
		}
		if len(sender.messages) != 1 {
			t.Fatalf("expected 1 sent message, got %d", len(sender.messages))
		}

		msg := sender.messages[0]
		if msg.Topic != "homelab" {
			t.Errorf("expected topic 'homelab', got %q", msg.Topic)
		}
		if msg.Data["title"] != "Proxmox Backup" {
			t.Errorf("unexpected title: %q", msg.Data["title"])
		}
		if msg.Data["body"] != "vzdump 101 completed" {
			t.Errorf("unexpected body: %q", msg.Data["body"])
		}
		if msg.Data["priority"] != "high" {
			t.Errorf("expected priority 'high', got %q", msg.Data["priority"])
		}
		if msg.Data["source"] != "gotify" {
			t.Errorf("expected source 'gotify', got %q", msg.Data["source"])
		}
		if msg.Data["url"] != "https://pve.example.com/101" {
			t.Errorf("unexpected url: %q", msg.Data["url"])
		}
		if msg.Data["image"] != "https://pve.example.com/chart.png" {
			t.Errorf("unexpected image: %q", msg.Data["image"])
		}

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
			{name: "0 -> low", body: `{"title":"T","priority":0}`, want: "low"},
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
				h := NewHandler(Config{Secret: "super-secret"}, sender)

				req := httptest.NewRequest(http.MethodPost, "/gotify/message", strings.NewReader(tc.body))
				req.Header.Set("Authorization", "Bearer super-secret")
				rec := httptest.NewRecorder()
				h.ServeHTTP(rec, req)

				if rec.Code != http.StatusOK {
					t.Fatalf("expected 200, got %d (%s)", rec.Code, rec.Body.String())
				}
				if got := sender.messages[0].Data["priority"]; got != tc.want {
					t.Errorf("expected priority %q, got %q", tc.want, got)
				}
			})
		}
	})

	t.Run("allows empty message and supports ?source= override", func(t *testing.T) {
		sender := &fakeFCMSender{}
		h := NewHandler(Config{Secret: "super-secret"}, sender)

		req := httptest.NewRequest(http.MethodPost, "/gotify/message?source=proxmox", strings.NewReader(`{"title":"Ping"}`))
		req.Header.Set("Authorization", "Bearer super-secret")
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, req)

		if rec.Code != http.StatusOK {
			t.Fatalf("expected 200, got %d (%s)", rec.Code, rec.Body.String())
		}
		msg := sender.messages[0]
		if msg.Data["source"] != "proxmox" {
			t.Errorf("expected source 'proxmox', got %q", msg.Data["source"])
		}
		if msg.Data["body"] != "" {
			t.Errorf("expected empty body, got %q", msg.Data["body"])
		}
	})

	t.Run("rejects malformed JSON with 400", func(t *testing.T) {
		for _, body := range []string{"", "null", "{bad", `{"title":"a"}{"title":"b"}`} {
			sender := &fakeFCMSender{}
			h := NewHandler(Config{Secret: "super-secret"}, sender)

			req := httptest.NewRequest(http.MethodPost, "/gotify/message", strings.NewReader(body))
			req.Header.Set("Authorization", "Bearer super-secret")
			rec := httptest.NewRecorder()
			h.ServeHTTP(rec, req)

			if rec.Code != http.StatusBadRequest {
				t.Fatalf("expected 400 for %q, got %d", body, rec.Code)
			}
			if len(sender.messages) != 0 {
				t.Fatalf("expected 0 sent messages, got %d", len(sender.messages))
			}
		}
	})
}

func TestNotify_TopicOverrideFallbackAndValidation(t *testing.T) {
	t.Run("falls back to configured topic when omitted", func(t *testing.T) {
		sender := &fakeFCMSender{}
		h := NewHandler(Config{Secret: "super-secret", Topic: "homelab"}, sender)

		req := httptest.NewRequest(http.MethodPost, "/notify", strings.NewReader(`{"title":"Hi"}`))
		req.Header.Set("Authorization", "Bearer super-secret")
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, req)

		if rec.Code != http.StatusOK {
			t.Fatalf("expected 200, got %d (%s)", rec.Code, rec.Body.String())
		}
		if sender.messages[0].Topic != "homelab" {
			t.Errorf("expected topic 'homelab', got %q", sender.messages[0].Topic)
		}
	})

	t.Run("JSON topic overrides default topic", func(t *testing.T) {
		sender := &fakeFCMSender{}
		h := NewHandler(Config{Secret: "super-secret", Topic: "homelab"}, sender)

		req := httptest.NewRequest(http.MethodPost, "/notify", strings.NewReader(`{"title":"Hi","topic":"proxmox-01_prod.eu~%20"}`))
		req.Header.Set("Authorization", "Bearer super-secret")
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, req)

		if rec.Code != http.StatusOK {
			t.Fatalf("expected 200, got %d (%s)", rec.Code, rec.Body.String())
		}
		if sender.messages[0].Topic != "proxmox-01_prod.eu~%20" {
			t.Errorf("expected topic 'proxmox-01_prod.eu~%%20', got %q", sender.messages[0].Topic)
		}
	})

	t.Run("query topic overrides default topic", func(t *testing.T) {
		sender := &fakeFCMSender{}
		h := NewHandler(Config{Secret: "super-secret", Topic: "homelab"}, sender)

		req := httptest.NewRequest(http.MethodPost, "/notify?topic=backups", strings.NewReader(`{"title":"Hi"}`))
		req.Header.Set("Authorization", "Bearer super-secret")
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, req)

		if rec.Code != http.StatusOK {
			t.Fatalf("expected 200, got %d (%s)", rec.Code, rec.Body.String())
		}
		if sender.messages[0].Topic != "backups" {
			t.Errorf("expected topic 'backups', got %q", sender.messages[0].Topic)
		}
	})

	for _, tc := range []struct {
		name   string
		target string
		body   string
	}{
		{name: "slash in JSON topic", target: "/notify", body: `{"title":"Hi","topic":"bad/topic"}`},
		{name: "space in query topic", target: "/notify?topic=bad%20topic", body: `{"title":"Hi"}`},
		{name: "over 900 chars", target: "/notify", body: `{"title":"Hi","topic":"` + strings.Repeat("a", 901) + `"}`},
	} {
		t.Run("rejects invalid topic: "+tc.name, func(t *testing.T) {
			sender := &fakeFCMSender{}
			h := NewHandler(Config{Secret: "super-secret"}, sender)

			req := httptest.NewRequest(http.MethodPost, tc.target, strings.NewReader(tc.body))
			req.Header.Set("Authorization", "Bearer super-secret")
			rec := httptest.NewRecorder()
			h.ServeHTTP(rec, req)

			if rec.Code != http.StatusBadRequest {
				t.Fatalf("expected 400, got %d (%s)", rec.Code, rec.Body.String())
			}
			if !strings.Contains(rec.Body.String(), "invalid topic") {
				t.Errorf("expected body to contain 'invalid topic', got %q", rec.Body.String())
			}
			if len(sender.messages) != 0 {
				t.Fatalf("expected 0 sent messages, got %d", len(sender.messages))
			}
		})
	}
}
