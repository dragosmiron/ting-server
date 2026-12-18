package main

import (
	"context"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/json"
	"io"
	"log"
	"net/http"
	"net/url"
	"regexp"
	"strings"
)

type Token struct {
	Label   string   `json:"label"`
	Token   string   `json:"token"`
	Sources []string `json:"sources"`
}

type Config struct {
	Topic  string
	Port   string
	Tokens []Token
}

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

var (
	validTopicRe  = regexp.MustCompile(`^[a-zA-Z0-9-_.~%]{1,900}$`)
	validSourceRe = regexp.MustCompile(`^[A-Za-z0-9_./-]{1,64}$`)
	validLabelRe  = regexp.MustCompile(`^[A-Za-z0-9_.-]{1,64}$`)
)

type authToken struct {
	label   string
	digest  [sha256.Size]byte
	sources []string
}

type handler struct {
	sender FCMSender
	topic  string
	tokens []authToken
}

func NewHandler(cfg Config, sender FCMSender) http.Handler {
	topic := cfg.Topic
	if topic == "" {
		topic = "alerts"
	}

	h := &handler{sender: sender, topic: topic}
	for _, t := range cfg.Tokens {
		h.tokens = append(h.tokens, authToken{
			label:   t.Label,
			digest:  sha256.Sum256([]byte(t.Token)),
			sources: t.Sources,
		})
	}

	mux := http.NewServeMux()
	mux.HandleFunc("GET /healthz", func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte("ok\n"))
	})
	mux.HandleFunc("POST /notify", h.notify)
	mux.HandleFunc("POST /gotify/message", h.gotifyMessage)
	return mux
}

func (h *handler) notify(w http.ResponseWriter, r *http.Request) {
	tok, ok := h.authenticate(r, false)
	if !ok {
		http.Error(w, "unauthorized", http.StatusUnauthorized)
		return
	}

	var alert *Alert
	if !decodeJSON(r, &alert, true) || alert == nil {
		http.Error(w, "invalid json", http.StatusBadRequest)
		return
	}

	targetTopic := alert.Topic
	if qTopic := r.URL.Query().Get("topic"); qTopic != "" {
		targetTopic = qTopic
	}

	querySource, queryOK := decodedQuerySource(r)
	if !queryOK {
		http.Error(w, "invalid source", http.StatusBadRequest)
		return
	}
	source, status, msg := resolveSource(tok, querySource, r.Header.Get("X-Source"), alert.Source)
	if status != 0 {
		http.Error(w, msg, status)
		return
	}
	alert.Source = source

	if status, msg := dispatchAlert(r.Context(), h.sender, h.topic, targetTopic, *alert, tok.label); status != 0 {
		http.Error(w, msg, status)
		return
	}

	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(http.StatusOK)
	_, _ = w.Write([]byte(`{"status":"sent"}` + "\n"))
}

func (h *handler) gotifyMessage(w http.ResponseWriter, r *http.Request) {
	tok, ok := h.authenticate(r, true)
	if !ok {
		http.Error(w, "unauthorized", http.StatusUnauthorized)
		return
	}

	var req *gotifyRequest
	if !decodeJSON(r, &req, false) || req == nil {
		http.Error(w, "invalid json", http.StatusBadRequest)
		return
	}

	querySource, queryOK := decodedQuerySource(r)
	if !queryOK {
		http.Error(w, "invalid source", http.StatusBadRequest)
		return
	}
	source, status, msg := resolveSource(tok, querySource, r.Header.Get("X-Source"), "")
	if status != 0 {
		http.Error(w, msg, status)
		return
	}

	alert := Alert{
		Title:    req.Title,
		Body:     req.Message,
		Priority: mapGotifyPriority(req.Priority),
		Source:   source,
	}
	if req.Extras.Notification != nil {
		if req.Extras.Notification.Click != nil {
			alert.URL = req.Extras.Notification.Click.URL
		}
		alert.Image = req.Extras.Notification.BigImageURL
	}

	if status, msg := dispatchAlert(r.Context(), h.sender, h.topic, "", alert, tok.label); status != 0 {
		http.Error(w, msg, status)
		return
	}

	respPriority := 0
	if req.Priority != nil {
		respPriority = *req.Priority
	}
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(http.StatusOK)
	_ = json.NewEncoder(w).Encode(gotifyResponse{
		ID:       1,
		AppID:    1,
		Title:    req.Title,
		Message:  req.Message,
		Priority: respPriority,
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

func mapGotifyPriority(p *int) string {
	if p == nil {
		return "normal"
	}
	switch {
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

func dispatchAlert(ctx context.Context, sender FCMSender, defaultTopic, topic string, alert Alert, label string) (int, string) {
	if topic == "" {
		topic = defaultTopic
	}
	if !validTopicRe.MatchString(topic) {
		return http.StatusBadRequest, "invalid topic"
	}

	if alert.Priority == "" {
		alert.Priority = "normal"
	}
	switch alert.Priority {
	case "low", "normal", "high", "urgent":
	default:
		return http.StatusBadRequest, "invalid priority"
	}

	data := map[string]string{
		"title":    alert.Title,
		"body":     alert.Body,
		"priority": alert.Priority,
		"source":   alert.Source,
		"label":    label,
		"url":      alert.URL,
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

	msg := FCMMessage{
		Topic:   topic,
		Data:    data,
		Android: AndroidConfig{Priority: "high"},
	}
	if err := sender.Send(ctx, msg); err != nil {
		log.Printf("send alert failed (label=%s): %v", label, err)
		return http.StatusBadGateway, "failed to send alert"
	}
	return 0, ""
}

func (h *handler) authenticate(r *http.Request, acceptGotifyKey bool) (*authToken, bool) {
	presented := presentedToken(r, acceptGotifyKey)
	if presented == "" {
		return nil, false
	}
	digest := sha256.Sum256([]byte(presented))
	var matched *authToken
	for i := range h.tokens {
		// Compare against every configured token so neither match nor length leaks via timing.
		if subtle.ConstantTimeCompare(digest[:], h.tokens[i].digest[:]) == 1 {
			matched = &h.tokens[i]
		}
	}
	return matched, matched != nil
}

func presentedToken(r *http.Request, acceptGotifyKey bool) string {
	if auth := r.Header.Get("Authorization"); strings.HasPrefix(auth, "Bearer ") {
		return strings.TrimPrefix(auth, "Bearer ")
	}
	if acceptGotifyKey {
		if v := r.Header.Get("X-Gotify-Key"); v != "" {
			return v
		}
	}
	return r.URL.Query().Get("token")
}

// decodedQuerySource reads ?source=. url.Values would silently drop a malformed
// escape, so parse the raw query explicitly and report bad percent-encoding.
func decodedQuerySource(r *http.Request) (string, bool) {
	values, err := url.ParseQuery(r.URL.RawQuery)
	if err != nil {
		return "", false
	}
	return values.Get("source"), true
}

// resolveSource picks the request's Source, preferring the already-decoded query value over
// the percent-encoded header over the percent-encoded body, then the token's only linked Source.
// It authorizes the result against the token's linked Sources; 0 means accepted.
func resolveSource(tok *authToken, queryValue, headerValue, bodyValue string) (string, int, string) {
	source := queryValue
	if source == "" {
		encoded := headerValue
		if encoded == "" {
			encoded = bodyValue
		}
		if encoded != "" {
			decoded, err := url.PathUnescape(encoded)
			if err != nil {
				return "", http.StatusBadRequest, "invalid source"
			}
			source = decoded
		}
	}
	if source == "" {
		if len(tok.sources) == 1 {
			return tok.sources[0], 0, ""
		}
		return "", http.StatusBadRequest, "missing source"
	}
	if !validSourceRe.MatchString(source) {
		return "", http.StatusBadRequest, "invalid source"
	}
	for _, s := range tok.sources {
		if s == source {
			return source, 0, ""
		}
	}
	return "", http.StatusForbidden, "source not allowed"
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

	data["body"] = ""
	return encodedLen(data) <= maxBytes
}

func encodedLen(data map[string]string) int {
	b, _ := json.Marshal(data)
	return len(b)
}
