package main

import (
	"context"
	"crypto/subtle"
	"encoding/json"
	"io"
	"log"
	"net/http"
	"regexp"
	"strings"
)

type Config struct {
	Secret string
	Topic  string
	Port   string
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

var validTopicRe = regexp.MustCompile(`^[a-zA-Z0-9-_.~%]{1,900}$`)

func NewHandler(cfg Config, sender FCMSender) http.Handler {
	topic := cfg.Topic
	if topic == "" {
		topic = "alerts"
	}

	mux := http.NewServeMux()
	mux.HandleFunc("GET /healthz", func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte("ok\n"))
	})

	mux.HandleFunc("POST /notify", func(w http.ResponseWriter, r *http.Request) {
		if !authorized(r, cfg.Secret) {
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
		if status, msg := dispatchAlert(r.Context(), sender, topic, targetTopic, *alert); status != 0 {
			http.Error(w, msg, status)
			return
		}

		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte(`{"status":"sent"}` + "\n"))
	})

	mux.HandleFunc("POST /gotify/message", func(w http.ResponseWriter, r *http.Request) {
		if !authorizedRequest(r, cfg.Secret, []string{"X-Gotify-Key"}, []string{"token"}) {
			http.Error(w, "unauthorized", http.StatusUnauthorized)
			return
		}

		var req *gotifyRequest
		if !decodeJSON(r, &req, false) || req == nil {
			http.Error(w, "invalid json", http.StatusBadRequest)
			return
		}

		source := r.URL.Query().Get("source")
		if source == "" {
			source = "gotify"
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

		if status, msg := dispatchAlert(r.Context(), sender, topic, "", alert); status != 0 {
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
	})

	return mux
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

func dispatchAlert(ctx context.Context, sender FCMSender, defaultTopic, topic string, alert Alert) (int, string) {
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
		log.Printf("send alert failed: %v", err)
		return http.StatusBadGateway, "failed to send alert"
	}
	return 0, ""
}

func authorized(r *http.Request, secret string) bool {
	return authorizedRequest(r, secret, nil, []string{"token"})
}

func authorizedRequest(r *http.Request, secret string, headerNames, queryNames []string) bool {
	if secret == "" {
		return false
	}
	token := ""
	if auth := r.Header.Get("Authorization"); strings.HasPrefix(auth, "Bearer ") {
		token = strings.TrimPrefix(auth, "Bearer ")
	} else {
		for _, h := range headerNames {
			if v := r.Header.Get(h); v != "" {
				token = v
				break
			}
		}
		if token == "" {
			q := r.URL.Query()
			for _, k := range queryNames {
				if v := q.Get(k); v != "" {
					token = v
					break
				}
			}
		}
	}
	return subtle.ConstantTimeCompare([]byte(token), []byte(secret)) == 1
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
