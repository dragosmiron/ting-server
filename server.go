package main

import (
	"context"
	"crypto/subtle"
	"encoding/json"
	"io"
	"log"
	"net/http"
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
	DedupeKey string `json:"dedupe_key"`
	Clear     bool   `json:"clear"`
}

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
		dec := json.NewDecoder(io.LimitReader(r.Body, 1<<20))
		dec.DisallowUnknownFields()
		if err := dec.Decode(&alert); err != nil || alert == nil {
			http.Error(w, "invalid json", http.StatusBadRequest)
			return
		}
		if err := dec.Decode(&struct{}{}); err != io.EOF {
			http.Error(w, "invalid json", http.StatusBadRequest)
			return
		}

		if alert.Priority == "" {
			alert.Priority = "normal"
		}
		switch alert.Priority {
		case "low", "normal", "high":
		default:
			http.Error(w, "invalid priority", http.StatusBadRequest)
			return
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
			http.Error(w, "alert payload exceeds 4096 bytes", http.StatusBadRequest)
			return
		}

		msg := FCMMessage{
			Topic:   topic,
			Data:    data,
			Android: AndroidConfig{Priority: "high"},
		}
		if err := sender.Send(r.Context(), msg); err != nil {
			log.Printf("send alert failed: %v", err)
			http.Error(w, "failed to send alert", http.StatusBadGateway)
			return
		}

		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte(`{"status":"sent"}` + "\n"))
	})

	return mux
}

func authorized(r *http.Request, secret string) bool {
	if secret == "" {
		return false
	}
	token := ""
	if auth := r.Header.Get("Authorization"); strings.HasPrefix(auth, "Bearer ") {
		token = strings.TrimPrefix(auth, "Bearer ")
	} else {
		token = r.URL.Query().Get("token")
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
