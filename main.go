package main

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log"
	"net/http"
	"os"
	"os/signal"
	"strings"
	"syscall"
	"time"
)

type fileConfig struct {
	DefaultTopic string   `json:"default_topic"`
	Topics       []string `json:"topics"`
	Sources      []struct {
		Name string `json:"name"`
	} `json:"sources"`
	Tokens []Token `json:"tokens"`
}

func loadConfig(getenv func(string) string) (Config, string, error) {
	configPath := getenv("TING_CONFIG")
	if configPath == "" {
		return Config{}, "", errors.New("missing required environment variable: TING_CONFIG")
	}
	credsFile := getenv("FIREBASE_CREDENTIALS_FILE")
	if credsFile == "" {
		return Config{}, "", errors.New("missing required environment variable: FIREBASE_CREDENTIALS_FILE")
	}

	raw, err := os.ReadFile(configPath) // #nosec G304 -- path is the operator-configured TING_CONFIG file
	if err != nil {
		return Config{}, "", fmt.Errorf("read TING_CONFIG %s: %w", configPath, err)
	}
	var parsed fileConfig
	if err := json.Unmarshal(raw, &parsed); err != nil {
		return Config{}, "", fmt.Errorf("invalid TING_CONFIG JSON: %w", err)
	}

	registry := make(map[string]bool, len(parsed.Sources))
	for _, s := range parsed.Sources {
		if !validSourceRe.MatchString(s.Name) {
			return Config{}, "", fmt.Errorf("invalid source name %q", s.Name)
		}
		if registry[s.Name] {
			return Config{}, "", fmt.Errorf("duplicate source name %q", s.Name)
		}
		registry[s.Name] = true
	}

	if len(parsed.Tokens) == 0 {
		return Config{}, "", errors.New("TING_CONFIG must define at least one token")
	}
	seenTokens := make(map[string]bool, len(parsed.Tokens))
	tokens := make([]Token, 0, len(parsed.Tokens))
	for _, t := range parsed.Tokens {
		if !validLabelRe.MatchString(t.Label) {
			return Config{}, "", fmt.Errorf("invalid token label %q", t.Label)
		}
		if t.Token == "" {
			return Config{}, "", fmt.Errorf("token with label %q is empty", t.Label)
		}
		if seenTokens[t.Token] {
			return Config{}, "", fmt.Errorf("duplicate token for label %q", t.Label)
		}
		seenTokens[t.Token] = true
		if len(t.Sources) == 0 {
			return Config{}, "", fmt.Errorf("token %q links no source", t.Label)
		}
		seenSources := make(map[string]bool, len(t.Sources))
		linkedSources := make([]string, 0, len(t.Sources))
		for _, name := range t.Sources {
			if !registry[name] {
				return Config{}, "", fmt.Errorf("token %q links unknown source %q", t.Label, name)
			}
			if seenSources[name] {
				continue
			}
			seenSources[name] = true
			linkedSources = append(linkedSources, name)
		}
		tokens = append(tokens, Token{Label: t.Label, Token: t.Token, Sources: linkedSources})
	}

	if len(parsed.Topics) == 0 {
		return Config{}, "", errors.New("TING_CONFIG requires a non-empty topics allowlist")
	}
	allowedTopics := make(map[string]bool, len(parsed.Topics))
	for _, t := range parsed.Topics {
		if !validTopicRe.MatchString(t) {
			return Config{}, "", fmt.Errorf("invalid topic name %q", t)
		}
		if allowedTopics[t] {
			return Config{}, "", fmt.Errorf("duplicate topic name %q", t)
		}
		allowedTopics[t] = true
	}
	defaultTopic := parsed.DefaultTopic
	if defaultTopic == "" {
		return Config{}, "", errors.New("TING_CONFIG requires default_topic")
	}
	if !validTopicRe.MatchString(defaultTopic) {
		return Config{}, "", fmt.Errorf("invalid default_topic name %q", defaultTopic)
	}
	if !allowedTopics[defaultTopic] {
		return Config{}, "", fmt.Errorf("default_topic %q is not in the topics allowlist", defaultTopic)
	}

	port := getenv("PORT")
	if port == "" {
		port = "8080"
	}
	return Config{
		Topic:         defaultTopic,
		Topics:        parsed.Topics,
		Port:          port,
		Tokens:        tokens,
		allowedTopics: allowedTopics,
	}, credsFile, nil
}

func main() {
	cfg, credsFile, err := loadConfig(os.Getenv)
	if err != nil {
		log.Fatalf("startup error: %v", err)
	}
	labels := make([]string, len(cfg.Tokens))
	for i, t := range cfg.Tokens {
		labels[i] = t.Label
	}
	log.Printf("loaded %d token(s): %s", len(cfg.Tokens), strings.Join(labels, ", "))

	sender, err := NewHTTPFCMSender(credsFile)
	if err != nil {
		log.Fatalf("startup error: %v", err)
	}

	srv := &http.Server{
		Addr:              ":" + cfg.Port,
		Handler:           NewHandler(cfg, sender),
		ReadHeaderTimeout: 5 * time.Second,
		ReadTimeout:       10 * time.Second,
		WriteTimeout:      20 * time.Second,
		IdleTimeout:       60 * time.Second,
	}

	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
	defer stop()

	go runHeartbeat(ctx, sender, heartbeatTopic, serverIDFromEnv(os.Getenv), heartbeatInterval)

	go func() {
		log.Printf("ting-server listening on :%s (default_topic=%s topics=[%s])", cfg.Port, cfg.Topic, strings.Join(cfg.Topics, ", "))
		if err := srv.ListenAndServe(); err != nil && !errors.Is(err, http.ErrServerClosed) {
			log.Fatalf("server error: %v", err)
		}
	}()

	<-ctx.Done()
	shutdownCtx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	if err := srv.Shutdown(shutdownCtx); err != nil {
		fmt.Fprintf(os.Stderr, "shutdown error: %v\n", err)
	}
}

const (
	heartbeatInterval = 12 * time.Hour
	heartbeatSource   = "ting-server/heartbeat"
	heartbeatTopic    = "ting_heartbeat"
	defaultServerID   = "ting-server"
)

func serverIDFromEnv(getenv func(string) string) string {
	if id := strings.TrimSpace(getenv("TING_SERVER_ID")); id != "" {
		return id
	}
	return defaultServerID
}

func runHeartbeat(ctx context.Context, sender FCMSender, topic, serverID string, interval time.Duration) {
	send := func() {
		msg := FCMMessage{
			Topic: topic,
			Data: map[string]string{
				"title":     "Heartbeat",
				"body":      "Ting server heartbeat",
				"priority":  "info",
				"source":    heartbeatSource,
				"server_id": serverID,
				"url":       "",
				"heartbeat": "true",
			},
			Android: AndroidConfig{Priority: "normal"},
		}
		if err := sender.Send(ctx, msg); err != nil && !errors.Is(err, context.Canceled) {
			log.Printf("send heartbeat failed (server_id=%s): %v", serverID, err)
		}
	}

	if ctx.Err() != nil {
		return
	}
	send()

	ticker := time.NewTicker(interval)
	defer ticker.Stop()

	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
			send()
		}
	}
}
