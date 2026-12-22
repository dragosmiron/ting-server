package main

import (
	"context"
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

var version = "dev"

type bootstrapConfig struct {
	policy    Policy
	port      string
	credsFile string
}

func loadConfig(getenv func(string) string) (bootstrapConfig, error) {
	configPath := getenv("TING_CONFIG")
	if configPath == "" {
		return bootstrapConfig{}, errors.New("missing required environment variable: TING_CONFIG")
	}
	credsFile := getenv("FIREBASE_CREDENTIALS_FILE")
	if credsFile == "" {
		return bootstrapConfig{}, errors.New("missing required environment variable: FIREBASE_CREDENTIALS_FILE")
	}

	raw, err := os.ReadFile(configPath) // #nosec G304 -- path is the operator-configured TING_CONFIG file
	if err != nil {
		return bootstrapConfig{}, fmt.Errorf("read TING_CONFIG %s: %w", configPath, err)
	}
	policy, err := parseConfig(raw)
	if err != nil {
		return bootstrapConfig{}, err
	}

	port := getenv("PORT")
	if port == "" {
		port = "8080"
	}
	return bootstrapConfig{
		policy:    policy,
		port:      port,
		credsFile: credsFile,
	}, nil
}

func main() {
	if len(os.Args) > 1 && (os.Args[1] == "--version" || os.Args[1] == "-version") {
		fmt.Println(version)
		return
	}

	cfg, err := loadConfig(os.Getenv)
	if err != nil {
		log.Fatalf("startup error: %v", err)
	}
	labels := cfg.policy.TokenLabels()
	log.Printf("loaded %d token(s): %s", len(labels), strings.Join(labels, ", "))

	sender, err := NewHTTPFCMSender(cfg.credsFile)
	if err != nil {
		log.Fatalf("startup error: %v", err)
	}

	srv := &http.Server{
		Addr:              ":" + cfg.port,
		Handler:           NewHandler(cfg.policy, sender),
		ReadHeaderTimeout: 5 * time.Second,
		ReadTimeout:       10 * time.Second,
		WriteTimeout:      20 * time.Second,
		IdleTimeout:       60 * time.Second,
	}

	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
	defer stop()

	go runHeartbeat(ctx, sender, heartbeatTopic, serverIDFromEnv(os.Getenv), heartbeatInterval)

	go func() {
		log.Printf("ting-server %s listening on :%s (default_topic=%s topics=[%s])", version, cfg.port, cfg.policy.DefaultTopic, strings.Join(cfg.policy.Topics, ", "))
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
