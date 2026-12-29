package main

import (
	"context"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/json"
	"io"
	"log/slog"
	"mime"
	"net/http"
	"net/url"
	"slices"
	"strings"
	"time"
)

const dispatchTimeout = 15 * time.Second

type AndroidConfig struct {
	Priority string `json:"priority"`
}

type FCMMessage struct {
	Topic   string            `json:"topic"`
	Data    map[string]string `json:"data"`
	Android AndroidConfig     `json:"android"`
}

type FCMSender interface {
	Send(ctx context.Context, msg FCMMessage) error
}

type Alert struct {
	Title     string `json:"title"`
	Body      string `json:"body"`
	Priority  string `json:"priority"`
	Source    string `json:"source"`
	URL       string `json:"url"`
	Image     string `json:"image"`
	Topic     string `json:"topic"`
	DedupeKey string `json:"dedupe_key"`
	Clear     bool   `json:"clear"`
}

type handler struct {
	sender   FCMSender
	policy   Policy
	serverID string
}

func NewHandler(policy Policy, sender FCMSender) http.Handler {
	return newHandler(policy, sender, defaultServerID)
}

func newHandler(policy Policy, sender FCMSender, serverID string) http.Handler {
	h := &handler{
		sender:   sender,
		policy:   policy,
		serverID: serverID,
	}

	mux := http.NewServeMux()
	mux.HandleFunc("GET /healthz", func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte("ok\n"))
	})
	mux.HandleFunc("POST /notify", h.notify)
	mux.HandleFunc("POST /gotify/message", h.gotifyMessage)
	mux.HandleFunc("POST /ntfy", h.ntfy)
	mux.HandleFunc("PUT /ntfy", h.ntfy)
	mux.HandleFunc("POST /ntfy/{topic}", h.ntfy)
	mux.HandleFunc("PUT /ntfy/{topic}", h.ntfy)
	mux.HandleFunc("POST /trigger/{id}", h.trigger)
	return requestLogMiddleware(mux)
}

type statusRecorder struct {
	http.ResponseWriter
	status int
}

func (r *statusRecorder) WriteHeader(code int) {
	r.status = code
	r.ResponseWriter.WriteHeader(code)
}

func requestLogMiddleware(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		start := time.Now()
		rec := &statusRecorder{ResponseWriter: w, status: http.StatusOK}
		next.ServeHTTP(rec, r)
		slog.Info("http request",
			"method", r.Method,
			"path", r.URL.Path,
			"status", rec.status,
			"duration_ms", time.Since(start).Milliseconds(),
		)
	})
}

type ingestInput struct {
	alert         Alert
	bodySource    string
	topic         string
	encodedTopic  string
	writeResponse func(w http.ResponseWriter)
}

type ingestRoute struct {
	acceptGotifyKey bool
	acceptNtfyAuth  bool
	queryTopic      string
	decodeErr       string
	decode          func(r *http.Request) (*ingestInput, bool)
}

func writeError(w http.ResponseWriter, msg string, status int) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(struct {
		Error string `json:"error"`
	}{Error: msg})
}

func (h *handler) ingest(w http.ResponseWriter, r *http.Request, route ingestRoute) {
	tok, ok := h.authenticate(r, route.acceptGotifyKey, route.acceptNtfyAuth)
	if !ok {
		writeError(w, "unauthorized", http.StatusUnauthorized)
		return
	}

	in, ok := route.decode(r)
	if !ok || in == nil {
		writeError(w, route.decodeErr, http.StatusBadRequest)
		return
	}

	encodedSource := r.Header.Get("X-Source")
	if encodedSource == "" {
		encodedSource = in.bodySource
	}
	source, err := resolveRequestField(r, "source", encodedSource, "")
	if err != nil {
		writeError(w, "invalid source", http.StatusBadRequest)
		return
	}
	if source != "" && !validSourceRe.MatchString(source) {
		writeError(w, "invalid source", http.StatusBadRequest)
		return
	}
	source, status, msg := resolveTokenSource(tok, source)
	if status != 0 {
		writeError(w, msg, status)
		return
	}
	in.alert.Source = source

	topic, err := resolveRequestField(r, route.queryTopic, in.encodedTopic, in.topic)
	if err != nil {
		writeError(w, "invalid topic", http.StatusBadRequest)
		return
	}

	if status, msg := h.dispatchAlert(r.Context(), topic, in.alert, tok.label); status != 0 {
		writeError(w, msg, status)
		return
	}

	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(http.StatusOK)
	in.writeResponse(w)
}

func (h *handler) notify(w http.ResponseWriter, r *http.Request) {
	h.ingest(w, r, ingestRoute{
		queryTopic: "topic",
		decodeErr:  "invalid json",
		decode: func(r *http.Request) (*ingestInput, bool) {
			var alert *Alert
			if !decodeJSON(r, &alert, true) || alert == nil {
				return nil, false
			}
			return &ingestInput{
				alert:      *alert,
				bodySource: alert.Source,
				topic:      alert.Topic,
				writeResponse: func(w http.ResponseWriter) {
					_, _ = w.Write([]byte(`{"status":"sent"}` + "\n"))
				},
			}, true
		},
	})
}

func (h *handler) gotifyMessage(w http.ResponseWriter, r *http.Request) {
	h.ingest(w, r, ingestRoute{
		acceptGotifyKey: true,
		queryTopic:      "topic",
		decodeErr:       "invalid json",
		decode: func(r *http.Request) (*ingestInput, bool) {
			var req *gotifyRequest
			if !decodeJSON(r, &req, false) || req == nil {
				return nil, false
			}
			alert := Alert{
				Title:    req.Title,
				Body:     req.Message,
				Priority: mapGotifyPriority(req.Priority),
			}
			if req.Extras.Notification != nil {
				if req.Extras.Notification.Click != nil {
					alert.URL = req.Extras.Notification.Click.URL
				}
				alert.Image = req.Extras.Notification.BigImageURL
			}
			respPriority := 0
			if req.Priority != nil {
				respPriority = *req.Priority
			}
			return &ingestInput{
				alert:        alert,
				encodedTopic: r.Header.Get("X-Topic"),
				writeResponse: func(w http.ResponseWriter) {
					_ = json.NewEncoder(w).Encode(gotifyResponse{
						ID:       1,
						AppID:    1,
						Title:    req.Title,
						Message:  req.Message,
						Priority: respPriority,
					})
				},
			}, true
		},
	})
}

type gotifyRequest struct {
	Title    string `json:"title"`
	Message  string `json:"message"`
	Priority *int   `json:"priority"`
	Extras   struct {
		Notification *struct {
			Click *struct {
				URL string `json:"url"`
			} `json:"click"`
			BigImageURL string `json:"bigImageUrl"`
		} `json:"client::notification"`
	} `json:"extras"`
}

type gotifyResponse struct {
	ID       int    `json:"id"`
	AppID    int    `json:"appid"`
	Title    string `json:"title"`
	Message  string `json:"message"`
	Priority int    `json:"priority"`
}

func decodeJSON(r *http.Request, dst any, disallowUnknown bool) bool {
	dec := json.NewDecoder(io.LimitReader(r.Body, 1<<20))
	if disallowUnknown {
		dec.DisallowUnknownFields()
	}
	if err := dec.Decode(dst); err != nil {
		return false
	}
	return dec.Decode(&struct{}{}) == io.EOF
}

func (h *handler) ntfy(w http.ResponseWriter, r *http.Request) {
	h.ingest(w, r, ingestRoute{
		acceptNtfyAuth: true,
		decodeErr:      "invalid ntfy payload",
		decode: func(r *http.Request) (*ingestInput, bool) {
			req, ok := decodeNtfyRequest(r)
			if !ok || req == nil {
				return nil, false
			}
			topic := r.PathValue("topic")
			if topic == "" {
				topic = req.Topic
			}
			return &ingestInput{
				alert: Alert{
					Title:    req.Title,
					Body:     req.Message,
					Priority: mapNtfyPriority(req.Priority.raw),
					URL:      req.Click,
					Image:    req.Attach,
				},
				topic: topic,
				writeResponse: func(w http.ResponseWriter) {
					_ = json.NewEncoder(w).Encode(ntfyResponse{ID: "1", Event: "message"})
				},
			}, true
		},
	})
}

type ntfyPayload struct {
	Topic    string       `json:"topic"`
	Title    string       `json:"title"`
	Message  string       `json:"message"`
	Priority ntfyPriority `json:"priority"`
	Click    string       `json:"click"`
	Attach   string       `json:"attach"`
}

type ntfyPriority struct {
	raw string
}

func (p *ntfyPriority) UnmarshalJSON(data []byte) error {
	trimmed := strings.TrimSpace(string(data))
	if trimmed == "" || trimmed == "null" {
		return nil
	}
	if trimmed[0] == '"' {
		var s string
		if err := json.Unmarshal(data, &s); err != nil {
			return err
		}
		p.raw = s
		return nil
	}
	var n json.Number
	if err := json.Unmarshal(data, &n); err != nil {
		return err
	}
	p.raw = n.String()
	return nil
}

type ntfyResponse struct {
	ID    string `json:"id"`
	Event string `json:"event"`
}

func decodeNtfyRequest(r *http.Request) (*ntfyPayload, bool) {
	if strings.HasPrefix(strings.ToLower(strings.TrimSpace(r.Header.Get("Content-Type"))), "application/json") {
		var req *ntfyPayload
		if !decodeJSON(r, &req, false) || req == nil {
			return nil, false
		}
		return req, true
	}

	body, err := io.ReadAll(io.LimitReader(r.Body, 1<<20))
	if err != nil {
		return nil, false
	}
	return &ntfyPayload{
		Title:    decodedNtfyHeader(r, "Title", "X-Title"),
		Message:  string(body),
		Priority: ntfyPriority{raw: decodedNtfyHeader(r, "Priority", "X-Priority")},
		Click:    decodedNtfyHeader(r, "Click", "X-Click"),
		Attach:   decodedNtfyHeader(r, "Attach", "X-Attach"),
	}, true
}

func decodedNtfyHeader(r *http.Request, names ...string) string {
	for _, name := range names {
		value := r.Header.Get(name)
		if value == "" {
			continue
		}
		if decoded, err := (&mime.WordDecoder{}).DecodeHeader(value); err == nil {
			return decoded
		}
		return value
	}
	return ""
}

func mapNtfyPriority(raw string) string {
	switch strings.ToLower(strings.TrimSpace(raw)) {
	case "", "3", "default":
		return "normal"
	case "min":
		return "info"
	case "1", "2", "low":
		return "low"
	case "4", "high":
		return "high"
	case "5", "urgent", "max":
		return "urgent"
	default:
		return "invalid"
	}
}

func mapGotifyPriority(p *int) string {
	if p == nil {
		return "normal"
	}
	switch {
	case *p < 0:
		return "invalid"
	case *p == 0:
		return "info"
	case *p <= 3:
		return "low"
	case *p <= 6:
		return "normal"
	case *p <= 8:
		return "high"
	default:
		return "urgent"
	}
}

func (h *handler) dispatchAlert(ctx context.Context, topic string, alert Alert, label string) (int, string) {
	if topic == "" {
		topic = h.policy.DefaultTopic
	}
	if !validTopicRe.MatchString(topic) {
		return http.StatusBadRequest, "invalid topic"
	}
	if !h.policy.allowedTopics[topic] {
		return http.StatusForbidden, "topic not allowed"
	}

	if alert.Clear && strings.TrimSpace(alert.DedupeKey) == "" {
		return http.StatusBadRequest, "missing dedupe_key"
	}

	if alert.Priority == "" {
		alert.Priority = "normal"
	}
	if !isValidPriority(alert.Priority) {
		return http.StatusBadRequest, "invalid priority"
	}

	data := map[string]string{
		"title":          alert.Title,
		"body":           alert.Body,
		"priority":       alert.Priority,
		"source":         alert.Source,
		"label":          label,
		"url":            alert.URL,
		"schema_version": schemaVersion,
		"server_id":      h.serverID,
	}
	if alert.Image != "" {
		data["image"] = alert.Image
	}
	if alert.DedupeKey != "" {
		data["dedupe_key"] = alert.DedupeKey
	}
	if alert.Clear {
		data["clear"] = "true"
	}
	if !fitDataLimit(data, 4096) {
		return http.StatusBadRequest, "alert payload exceeds 4096 bytes"
	}

	fcmPriority := "high"
	if alert.Priority == "info" {
		fcmPriority = "normal"
	}
	msg := FCMMessage{
		Topic:   topic,
		Data:    data,
		Android: AndroidConfig{Priority: fcmPriority},
	}
	sendCtx, cancel := context.WithTimeout(ctx, dispatchTimeout)
	defer cancel()
	if err := h.sender.Send(sendCtx, msg); err != nil {
		slog.Error("send alert failed", "label", label, "err", err)
		return http.StatusBadGateway, "failed to send alert"
	}
	return 0, ""
}

func resolveTokenSource(tok *authToken, declared string) (string, int, string) {
	if declared == "" {
		if len(tok.sources) != 1 {
			return "", http.StatusBadRequest, "missing source"
		}
		return tok.sources[0], 0, ""
	}
	if !slices.Contains(tok.sources, declared) {
		return "", http.StatusForbidden, "source not allowed"
	}
	return declared, 0, ""
}

func (h *handler) authenticate(r *http.Request, acceptGotifyKey, acceptNtfyAuth bool) (*authToken, bool) {
	var presented string
	if auth := r.Header.Get("Authorization"); len(auth) > 7 && strings.EqualFold(auth[:7], "Bearer ") {
		presented = auth[7:]
	} else if acceptGotifyKey && r.Header.Get("X-Gotify-Key") != "" {
		presented = r.Header.Get("X-Gotify-Key")
	} else if acceptNtfyAuth && r.URL.Query().Get("auth") != "" {
		presented = r.URL.Query().Get("auth")
	} else {
		presented = r.URL.Query().Get("token")
	}
	if presented == "" {
		return nil, false
	}
	digest := sha256.Sum256([]byte(presented))
	var matched *authToken
	for i := range h.policy.tokens {
		// Compare against every configured token so neither match nor length leaks via timing.
		if subtle.ConstantTimeCompare(digest[:], h.policy.tokens[i].digest[:]) == 1 {
			matched = &h.policy.tokens[i]
		}
	}
	return matched, matched != nil
}

// resolveRequestField resolves a request field, preferring the named query parameter
// (query-unescaped), then the percent-encoded header/body value (path-unescaped),
// then the literal fallback.
func resolveRequestField(r *http.Request, queryName, encoded, fallback string) (string, error) {
	if queryName != "" {
		q, err := queryParam(r, queryName)
		if err != nil {
			return "", err
		}
		if q != "" {
			return q, nil
		}
	}
	if encoded != "" {
		return url.PathUnescape(encoded)
	}
	return fallback, nil
}

// queryParam decodes the first occurrence of name in the raw query. It parses
// pair-by-pair instead of url.ParseQuery on the whole string so a malformed
// percent-escape in one parameter is reported for that parameter rather than
// failing every parameter or being silently dropped by r.URL.Query().
//
// Query and header values are percent-decoded. Topics in JSON bodies and config
// are literal, whereas Source values are percent-decoded in resolveRequestField. A
// topic containing a literal %XX therefore needs %25-doubling in a query or
// header.
func queryParam(r *http.Request, name string) (string, error) {
	for _, pair := range strings.Split(r.URL.RawQuery, "&") {
		if pair == "" {
			continue
		}
		rawKey, rawValue, hasValue := strings.Cut(pair, "=")
		key, keyErr := url.QueryUnescape(rawKey)
		if keyErr != nil || key != name {
			continue
		}
		if !hasValue {
			return "", nil
		}
		value, err := url.QueryUnescape(rawValue)
		if err != nil {
			return "", err
		}
		return value, nil
	}
	return "", nil
}

func fitDataLimit(data map[string]string, maxBytes int) bool {
	if encodedLen(data) <= maxBytes {
		return true
	}

	runes := []rune(data["body"])
	lo, hi := 0, len(runes)
	best := -1
	for lo <= hi {
		mid := lo + (hi-lo)/2
		data["body"] = string(runes[:mid]) + "…"
		if encodedLen(data) <= maxBytes {
			best = mid
			lo = mid + 1
		} else {
			hi = mid - 1
		}
	}
	if best >= 0 {
		data["body"] = string(runes[:best]) + "…"
		return true
	}

	return false
}

func encodedLen(data map[string]string) int {
	b, _ := json.Marshal(data)
	return len(b)
}
