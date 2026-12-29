package main

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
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
	serverID  string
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

	serverID := strings.TrimSpace(getenv("TING_SERVER_ID"))
	if serverID == "" {
		serverID = defaultServerID
	}
	if !validServerIDRe.MatchString(serverID) {
		return bootstrapConfig{}, fmt.Errorf("invalid TING_SERVER_ID %q: must match [A-Za-z0-9_.-]{1,32}", serverID)
	}

	port := getenv("PORT")
	if port == "" {
		port = "8080"
	}
	return bootstrapConfig{
		policy:    policy,
		port:      port,
		credsFile: credsFile,
		serverID:  serverID,
	}, nil
}

func main() {
	if len(os.Args) > 1 && (os.Args[1] == "--version" || os.Args[1] == "-version") {
		fmt.Println(version)
		return
	}

	cfg, err := loadConfig(os.Getenv)
	if err != nil {
		slog.Error("startup error", "err", err)
		os.Exit(1)
	}
	labels := cfg.policy.TokenLabels()
	slog.Info("loaded tokens", "count", len(labels), "labels", strings.Join(labels, ", "))

	sender, err := NewHTTPFCMSender(cfg.credsFile)
	if err != nil {
		slog.Error("startup error", "err", err)
		os.Exit(1)
	}

	srv := &http.Server{
		Addr:              ":" + cfg.port,
		Handler:           newHandler(cfg.policy, sender, cfg.serverID),
		ReadHeaderTimeout: 5 * time.Second,
		ReadTimeout:       10 * time.Second,
		WriteTimeout:      20 * time.Second,
		IdleTimeout:       60 * time.Second,
	}

	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
	defer stop()

	go runHeartbeat(ctx, sender, heartbeatTopic, cfg.serverID, heartbeatInterval)

	go func() {
		slog.Info("listening", "version", version, "port", cfg.port, "default_topic", cfg.policy.DefaultTopic, "topics", strings.Join(cfg.policy.Topics, ", "))
		if err := srv.ListenAndServe(); err != nil && !errors.Is(err, http.ErrServerClosed) {
			slog.Error("server error", "err", err)
			os.Exit(1)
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
	schemaVersion     = "1"
)

func runHeartbeat(ctx context.Context, sender FCMSender, topic, serverID string, interval time.Duration) {
	send := func() {
		msg := FCMMessage{
			Topic: topic,
			Data: map[string]string{
				"title":          "Heartbeat",
				"body":           "Ting server heartbeat",
				"priority":       "info",
				"source":         heartbeatSource,
				"server_id":      serverID,
				"url":            "",
				"heartbeat":      "true",
				"schema_version": schemaVersion,
			},
			Android: AndroidConfig{Priority: "normal"},
		}
		if err := sender.Send(ctx, msg); err != nil && !errors.Is(err, context.Canceled) {
			slog.Error("send heartbeat failed", "server_id", serverID, "err", err)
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
