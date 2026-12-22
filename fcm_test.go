package main

import (
	"context"
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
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
		t.Errorf("expected 3 JWT parts, got %d", len(parts))
		return
	}
	sig, err := base64.RawURLEncoding.DecodeString(parts[2])
	if err != nil {
		t.Errorf("decode jwt signature: %v", err)
		return
	}
	h := sha256.Sum256([]byte(parts[0] + "." + parts[1]))
	if err := rsa.VerifyPKCS1v15(pub, crypto.SHA256, h[:], sig); err != nil {
		t.Errorf("invalid jwt signature: %v", err)
		return
	}

	claimsJSON, err := base64.RawURLEncoding.DecodeString(parts[1])
	if err != nil {
		t.Errorf("decode claims: %v", err)
		return
	}
	var claims struct {
		Iss   string `json:"iss"`
		Scope string `json:"scope"`
		Aud   string `json:"aud"`
	}
	if err := json.Unmarshal(claimsJSON, &claims); err != nil {
		t.Errorf("unmarshal claims: %v", err)
		return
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
			t.Errorf("parse form: %v", err)
			http.Error(w, "bad form", http.StatusBadRequest)
			return
		}
		if got := r.Form.Get("grant_type"); got != "urn:ietf:params:oauth:grant-type:jwt-bearer" {
			t.Errorf("unexpected grant_type %q", got)
			http.Error(w, "bad grant_type", http.StatusBadRequest)
			return
		}
		verifyJWT(t, r.Form.Get("assertion"), pubKey, oauthURL)

		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(map[string]any{
			"access_token": fmt.Sprintf("tok-%d", n),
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
			t.Errorf("decode fcm body: %v", err)
			http.Error(w, "bad body", http.StatusBadRequest)
			return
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

	badKeyPath := filepath.Join(t.TempDir(), "bad-key.json")
	if err := os.WriteFile(badKeyPath, []byte(`{"project_id":"p","client_email":"e@x","private_key":"not-pem"}`), 0600); err != nil {
		t.Fatal(err)
	}
	if _, err := NewHTTPFCMSender(badKeyPath); err == nil {
		t.Fatalf("expected error for invalid private_key PEM")
	}
}

func TestHTTPFCMSender_RetriesOnceOn401AndErrorsOn500(t *testing.T) {
	var tokenCalls atomic.Int32
	var fcmCalls atomic.Int32

	oauthSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		n := tokenCalls.Add(1)
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(map[string]any{
			"access_token": fmt.Sprintf("tok-%d", n),
			"expires_in":   3600,
		})
	}))
	defer oauthSrv.Close()

	fcmSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		n := fcmCalls.Add(1)
		if n == 1 {
			w.WriteHeader(http.StatusUnauthorized)
			_, _ = w.Write([]byte(`{"error":"invalid token"}`))
			return
		}
		if n == 2 {
			w.WriteHeader(http.StatusOK)
			_, _ = w.Write([]byte(`{"name":"projects/ting-test/messages/2"}`))
			return
		}
		w.WriteHeader(http.StatusInternalServerError)
		_, _ = w.Write([]byte(`internal error`))
	}))
	defer fcmSrv.Close()

	credsPath, _ := writeTestServiceAccount(t, t.TempDir(), "ting-test", oauthSrv.URL)
	sender, err := NewHTTPFCMSender(credsPath)
	if err != nil {
		t.Fatalf("NewHTTPFCMSender: %v", err)
	}
	sender.fcmBaseURL = fcmSrv.URL

	msg := FCMMessage{Topic: "alerts", Data: map[string]string{"title": "T"}, Android: AndroidConfig{Priority: "high"}}
	if err := sender.Send(context.Background(), msg); err != nil {
		t.Fatalf("expected 401 retry to succeed, got %v", err)
	}
	if tokenCalls.Load() != 2 || fcmCalls.Load() != 2 {
		t.Fatalf("expected 2 token calls and 2 fcm calls, got token=%d fcm=%d", tokenCalls.Load(), fcmCalls.Load())
	}

	err = sender.Send(context.Background(), msg)
	if err == nil || !strings.Contains(err.Error(), "500") {
		t.Fatalf("expected 500 error on third call, got %v", err)
	}
}

func TestParseRSAPrivateKey(t *testing.T) {
	rsaKey, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatalf("generate rsa key: %v", err)
	}
	pkcs1PEM := string(pem.EncodeToMemory(&pem.Block{
		Type:  "RSA PRIVATE KEY",
		Bytes: x509.MarshalPKCS1PrivateKey(rsaKey),
	}))

	ecKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("generate ecdsa key: %v", err)
	}
	ecDER, err := x509.MarshalPKCS8PrivateKey(ecKey)
	if err != nil {
		t.Fatalf("marshal ecdsa key: %v", err)
	}
	ecPEM := string(pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: ecDER}))
	badDERPEM := string(pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: []byte("not-der")}))

	for _, tc := range []struct {
		name    string
		pem     string
		wantErr string
	}{
		{name: "accepts PKCS1 RSA key", pem: pkcs1PEM},
		{name: "rejects non-PEM", pem: "not-pem", wantErr: "no PEM block"},
		{name: "rejects non-RSA PKCS8 key", pem: ecPEM, wantErr: "not RSA"},
		{name: "rejects corrupt DER", pem: badDERPEM, wantErr: "failed to parse"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			got, err := parseRSAPrivateKey(tc.pem)
			if tc.wantErr != "" {
				if err == nil || !strings.Contains(err.Error(), tc.wantErr) {
					t.Fatalf("expected error containing %q, got %v", tc.wantErr, err)
				}
				return
			}
			if err != nil || !got.PublicKey.Equal(&rsaKey.PublicKey) {
				t.Fatalf("unexpected parse result: got=%v err=%v", got, err)
			}
		})
	}
}

func TestHTTPFCMSender_SingleFlightRefreshAndContextCancel(t *testing.T) {
	var tokenCalls atomic.Int32
	refreshStarted := make(chan struct{}, 1)
	releaseRefresh := make(chan struct{})

	oauthSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		n := tokenCalls.Add(1)
		select {
		case refreshStarted <- struct{}{}:
		default:
		}
		<-releaseRefresh
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(map[string]any{
			"access_token": fmt.Sprintf("tok-%d", n),
			"expires_in":   3600,
		})
	}))
	defer oauthSrv.Close()

	fcmSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte(`{"name":"projects/ting-test/messages/1"}`))
	}))
	defer fcmSrv.Close()

	credsPath, _ := writeTestServiceAccount(t, t.TempDir(), "ting-test", oauthSrv.URL)
	sender, err := NewHTTPFCMSender(credsPath)
	if err != nil {
		t.Fatalf("NewHTTPFCMSender: %v", err)
	}
	sender.fcmBaseURL = fcmSrv.URL

	msg := FCMMessage{Topic: "alerts", Data: map[string]string{"title": "T"}, Android: AndroidConfig{Priority: "high"}}

	var wg sync.WaitGroup
	errs := make([]error, 2)
	for i := range 2 {
		wg.Add(1)
		go func(idx int) {
			defer wg.Done()
			errs[idx] = sender.Send(context.Background(), msg)
		}(i)
	}

	<-refreshStarted

	cancelCtx, cancel := context.WithTimeout(context.Background(), 20*time.Millisecond)
	defer cancel()
	cancelErr := sender.Send(cancelCtx, msg)
	if cancelErr == nil || !strings.Contains(cancelErr.Error(), context.DeadlineExceeded.Error()) {
		t.Fatalf("expected cancelled caller to return deadline exceeded, got %v", cancelErr)
	}

	close(releaseRefresh)
	wg.Wait()

	for i, err := range errs {
		if err != nil {
			t.Errorf("concurrent caller %d failed: %v", i, err)
		}
	}
	if got := tokenCalls.Load(); got != 1 {
		t.Errorf("expected single coalesced token refresh, got %d", got)
	}
}

type roundTripFunc func(*http.Request) (*http.Response, error)

func (f roundTripFunc) RoundTrip(r *http.Request) (*http.Response, error) { return f(r) }

func TestHTTPFCMSender_FetchTokenCases(t *testing.T) {
	now := time.Date(2026, 1, 1, 12, 0, 0, 0, time.UTC)
	credsPath, _ := writeTestServiceAccount(t, t.TempDir(), "ting-test", "https://oauth.example.test/token")

	cases := []struct {
		name       string
		status     int
		body       io.ReadCloser
		wantErr    string
		wantExpiry time.Time
	}{
		{
			name:    "non-2xx status",
			status:  http.StatusUnauthorized,
			body:    io.NopCloser(strings.NewReader("invalid_grant")),
			wantErr: "token endpoint returned 401: invalid_grant",
		},
		{
			name:    "malformed json",
			status:  http.StatusOK,
			body:    io.NopCloser(strings.NewReader("{bad")),
			wantErr: "decode token response",
		},
		{
			name:    "missing access_token",
			status:  http.StatusOK,
			body:    io.NopCloser(strings.NewReader(`{"expires_in":120}`)),
			wantErr: "missing access_token",
		},
		{
			name:    "body read error",
			status:  http.StatusOK,
			body:    io.NopCloser(errReader{}),
			wantErr: "read token response",
		},
		{
			name:       "non-positive expires_in defaults to 3600s",
			status:     http.StatusOK,
			body:       io.NopCloser(strings.NewReader(`{"access_token":"tok-ok","expires_in":0}`)),
			wantExpiry: now.Add(3600 * time.Second),
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			sender, err := NewHTTPFCMSender(credsPath)
			if err != nil {
				t.Fatalf("NewHTTPFCMSender: %v", err)
			}
			sender.httpClient = &http.Client{
				Transport: roundTripFunc(func(_ *http.Request) (*http.Response, error) {
					return &http.Response{
						StatusCode: tc.status,
						Header:     make(http.Header),
						Body:       tc.body,
					}, nil
				}),
			}

			tok, expiry, err := sender.fetchToken(context.Background(), now)
			if tc.wantErr != "" {
				if err == nil || !strings.Contains(err.Error(), tc.wantErr) {
					t.Fatalf("expected error containing %q, got %v", tc.wantErr, err)
				}
				return
			}
			if err != nil {
				t.Fatalf("unexpected error: %v", err)
			}
			if tok != "tok-ok" {
				t.Errorf("expected token tok-ok, got %q", tok)
			}
			if !expiry.Equal(tc.wantExpiry) {
				t.Errorf("expected expiry %v, got %v", tc.wantExpiry, expiry)
			}
		})
	}
}

func TestHTTPFCMSender_PostFCMReadError(t *testing.T) {
	credsPath, _ := writeTestServiceAccount(t, t.TempDir(), "ting-test", "https://oauth.example.test/token")
	sender, err := NewHTTPFCMSender(credsPath)
	if err != nil {
		t.Fatalf("NewHTTPFCMSender: %v", err)
	}
	sender.httpClient = &http.Client{
		Transport: roundTripFunc(func(_ *http.Request) (*http.Response, error) {
			return &http.Response{
				StatusCode: http.StatusOK,
				Header:     make(http.Header),
				Body:       io.NopCloser(errReader{}),
			}, nil
		}),
	}

	_, _, err = sender.postFCM(context.Background(), "tok", []byte(`{"message":{"topic":"alerts"}}`))
	if err == nil || !strings.Contains(err.Error(), "read fcm response") {
		t.Fatalf("expected read fcm response error, got %v", err)
	}
}
