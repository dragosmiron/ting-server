package main

import (
	"context"
	"crypto"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

func writeTestServiceAccount(t *testing.T, dir, projectID, tokenURI string) (string, *rsa.PrivateKey) {
	t.Helper()
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatalf("generate rsa key: %v", err)
	}
	der, err := x509.MarshalPKCS8PrivateKey(key)
	if err != nil {
		t.Fatalf("marshal pkcs8: %v", err)
	}
	pemBytes := pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: der})

	sa := map[string]string{
		"type":         "service_account",
		"project_id":   projectID,
		"private_key":  string(pemBytes),
		"client_email": "firebase-adminsdk@example.iam.gserviceaccount.com",
		"token_uri":    tokenURI,
	}
	raw, err := json.Marshal(sa)
	if err != nil {
		t.Fatalf("marshal service account: %v", err)
	}
	path := filepath.Join(dir, "service-account.json")
	if err := os.WriteFile(path, raw, 0600); err != nil {
		t.Fatalf("write service account: %v", err)
	}
	return path, key
}

func verifyJWT(t *testing.T, jwt string, pub *rsa.PublicKey, expectedAud string) {
	t.Helper()
	parts := strings.Split(jwt, ".")
	if len(parts) != 3 {
		t.Fatalf("expected 3 JWT parts, got %d", len(parts))
	}
	sig, err := base64.RawURLEncoding.DecodeString(parts[2])
	if err != nil {
		t.Fatalf("decode jwt signature: %v", err)
	}
	h := sha256.Sum256([]byte(parts[0] + "." + parts[1]))
	if err := rsa.VerifyPKCS1v15(pub, crypto.SHA256, h[:], sig); err != nil {
		t.Fatalf("invalid jwt signature: %v", err)
	}

	claimsJSON, err := base64.RawURLEncoding.DecodeString(parts[1])
	if err != nil {
		t.Fatalf("decode claims: %v", err)
	}
	var claims struct {
		Iss   string `json:"iss"`
		Scope string `json:"scope"`
		Aud   string `json:"aud"`
	}
	if err := json.Unmarshal(claimsJSON, &claims); err != nil {
		t.Fatalf("unmarshal claims: %v", err)
	}
	if claims.Aud != expectedAud {
		t.Errorf("expected aud %q, got %q", expectedAud, claims.Aud)
	}
	if claims.Scope != "https://www.googleapis.com/auth/firebase.messaging" {
		t.Errorf("unexpected scope %q", claims.Scope)
	}
	if claims.Iss == "" {
		t.Errorf("expected non-empty iss")
	}
}

func TestHTTPFCMSender_OAuth2TokenCachingRefreshAndSend(t *testing.T) {
	var tokenCalls atomic.Int32
	var fcmCalls atomic.Int32
	var lastAuthHeader string
	var lastPath string
	var lastBody map[string]any

	var pubKey *rsa.PublicKey
	var oauthURL string

	oauthSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		n := tokenCalls.Add(1)
		if err := r.ParseForm(); err != nil {
			t.Fatalf("parse form: %v", err)
		}
		if got := r.Form.Get("grant_type"); got != "urn:ietf:params:oauth:grant-type:jwt-bearer" {
			t.Fatalf("unexpected grant_type %q", got)
		}
		verifyJWT(t, r.Form.Get("assertion"), pubKey, oauthURL)

		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(map[string]any{
			"access_token": "tok-" + string(rune('0'+n)),
			"expires_in":   3600,
			"token_type":   "Bearer",
		})
	}))
	defer oauthSrv.Close()
	oauthURL = oauthSrv.URL

	fcmSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		fcmCalls.Add(1)
		lastAuthHeader = r.Header.Get("Authorization")
		lastPath = r.URL.Path
		if err := json.NewDecoder(r.Body).Decode(&lastBody); err != nil {
			t.Fatalf("decode fcm body: %v", err)
		}
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte(`{"name":"projects/ting-test/messages/1"}`))
	}))
	defer fcmSrv.Close()

	credsPath, key := writeTestServiceAccount(t, t.TempDir(), "ting-test", oauthSrv.URL)
	pubKey = &key.PublicKey

	now := time.Date(2026, 1, 1, 12, 0, 0, 0, time.UTC)
	sender, err := NewHTTPFCMSender(credsPath)
	if err != nil {
		t.Fatalf("NewHTTPFCMSender: %v", err)
	}
	sender.fcmBaseURL = fcmSrv.URL
	sender.now = func() time.Time { return now }

	msg := FCMMessage{
		Topic:   "alerts",
		Data:    map[string]string{"title": "Test", "body": "Hello", "priority": "high"},
		Android: AndroidConfig{Priority: "high"},
	}

	if err := sender.Send(context.Background(), msg); err != nil {
		t.Fatalf("first Send: %v", err)
	}
	if lastPath != "/v1/projects/ting-test/messages:send" {
		t.Errorf("unexpected FCM path %q", lastPath)
	}
	if lastAuthHeader != "Bearer tok-1" {
		t.Errorf("unexpected auth header %q", lastAuthHeader)
	}
	if _, ok := lastBody["message"]; !ok {
		t.Errorf("expected top-level 'message' key in FCM payload")
	}

	// Second call 10 minutes later should reuse cached token.
	now = now.Add(10 * time.Minute)
	if err := sender.Send(context.Background(), msg); err != nil {
		t.Fatalf("second Send: %v", err)
	}
	if tokenCalls.Load() != 1 {
		t.Errorf("expected 1 token call (cached), got %d", tokenCalls.Load())
	}

	// Third call 59 minutes after initial issue (within 60s refresh window) should refresh.
	now = now.Add(49*time.Minute + 30*time.Second)
	if err := sender.Send(context.Background(), msg); err != nil {
		t.Fatalf("third Send: %v", err)
	}
	if tokenCalls.Load() != 2 {
		t.Errorf("expected 2 token calls (refreshed), got %d", tokenCalls.Load())
	}
	if lastAuthHeader != "Bearer tok-2" {
		t.Errorf("expected refreshed token 'Bearer tok-2', got %q", lastAuthHeader)
	}
	if fcmCalls.Load() != 3 {
		t.Errorf("expected 3 fcm calls, got %d", fcmCalls.Load())
	}
}

func TestNewHTTPFCMSender_RejectsMissingOrInvalidCredentials(t *testing.T) {
	if _, err := NewHTTPFCMSender(filepath.Join(t.TempDir(), "does-not-exist.json")); err == nil {
		t.Fatalf("expected error for missing file")
	}

	badPath := filepath.Join(t.TempDir(), "bad.json")
	if err := os.WriteFile(badPath, []byte(`{"project_id":"only-id"}`), 0600); err != nil {
		t.Fatal(err)
	}
	if _, err := NewHTTPFCMSender(badPath); err == nil {
		t.Fatalf("expected error for incomplete service account JSON")
	}
}
