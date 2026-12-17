package main

import (
	"context"
	"errors"
	"fmt"
	"log"
	"net/http"
	"os"
	"os/signal"
	"syscall"
	"time"
)

func loadConfig(getenv func(string) string) (Config, string, error) {
	secret := getenv("TING_SECRET")
	if secret == "" {
		return Config{}, "", errors.New("missing required environment variable: TING_SECRET")
	}
	credsFile := getenv("FIREBASE_CREDENTIALS_FILE")
	if credsFile == "" {
		return Config{}, "", errors.New("missing required environment variable: FIREBASE_CREDENTIALS_FILE")
	}
	topic := getenv("FCM_TOPIC")
	if topic == "" {
		topic = "alerts"
	}
	port := getenv("PORT")
	if port == "" {
		port = "8080"
	}
	return Config{
		Secret: secret,
		Topic:  topic,
		Port:   port,
	}, credsFile, nil
}

func main() {
	cfg, credsFile, err := loadConfig(os.Getenv)
	if err != nil {
		log.Fatalf("startup error: %v", err)
	}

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

	go func() {
		log.Printf("ting-server listening on :%s (topic=%s)", cfg.Port, cfg.Topic)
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
