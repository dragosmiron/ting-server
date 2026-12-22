package main

import (
	"bytes"
	"context"
	"crypto"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"strings"
	"sync"
	"time"
)

const (
	defaultFCMBaseURL = "https://fcm.googleapis.com"
	defaultTokenURI   = "https://oauth2.googleapis.com/token" //nolint:gosec // public OAuth2 token endpoint URL
	fcmScope          = "https://www.googleapis.com/auth/firebase.messaging"
)

type serviceAccountJSON struct {
	ProjectID   string `json:"project_id"`
	PrivateKey  string `json:"private_key"`
	ClientEmail string `json:"client_email"`
	TokenURI    string `json:"token_uri"`
}

type HTTPFCMSender struct {
	projectID   string
	clientEmail string
	privateKey  *rsa.PrivateKey
	tokenURI    string
	fcmBaseURL  string
	httpClient  *http.Client
	now         func() time.Time

	mu          sync.Mutex
	accessToken string
	tokenExpiry time.Time
	refreshing  *tokenRefreshCall
}

type tokenRefreshCall struct {
	done  chan struct{}
	token string
	err   error
}

func NewHTTPFCMSender(credentialsPath string) (*HTTPFCMSender, error) {
	raw, err := os.ReadFile(credentialsPath) //nolint:gosec // path is operator-configured via GOOGLE_APPLICATION_CREDENTIALS
	if err != nil {
		return nil, fmt.Errorf("read firebase credentials %q: %w", credentialsPath, err)
	}

	var sa serviceAccountJSON
	if err := json.Unmarshal(raw, &sa); err != nil {
		return nil, fmt.Errorf("parse firebase credentials %q: %w", credentialsPath, err)
	}
	if sa.ProjectID == "" || sa.ClientEmail == "" || sa.PrivateKey == "" {
		return nil, fmt.Errorf("firebase credentials %q missing required fields (project_id, client_email, private_key)", credentialsPath)
	}

	key, err := parseRSAPrivateKey(sa.PrivateKey)
	if err != nil {
		return nil, fmt.Errorf("parse private_key in %q: %w", credentialsPath, err)
	}

	tokenURI := sa.TokenURI
	if tokenURI == "" {
		tokenURI = defaultTokenURI
	}

	return &HTTPFCMSender{
		projectID:   sa.ProjectID,
		clientEmail: sa.ClientEmail,
		privateKey:  key,
		tokenURI:    tokenURI,
		fcmBaseURL:  defaultFCMBaseURL,
		httpClient:  &http.Client{Timeout: 15 * time.Second},
		now:         time.Now,
	}, nil
}

func (s *HTTPFCMSender) Send(ctx context.Context, msg FCMMessage) error {
	payload, err := json.Marshal(struct {
		Message FCMMessage `json:"message"`
	}{Message: msg})
	if err != nil {
		return fmt.Errorf("marshal fcm message: %w", err)
	}

	for attempt := 0; ; attempt++ {
		token, err := s.getToken(ctx)
		if err != nil {
			return fmt.Errorf("oauth2 token: %w", err)
		}

		status, body, err := s.postFCM(ctx, token, payload)
		if err != nil {
			return err
		}
		if status == http.StatusUnauthorized {
			s.invalidateToken(token)
			if attempt == 0 {
				continue
			}
		}
		if status < 200 || status >= 300 {
			return fmt.Errorf("fcm returned %d: %s", status, strings.TrimSpace(string(body)))
		}
		return nil
	}
}

func (s *HTTPFCMSender) postFCM(ctx context.Context, token string, payload []byte) (int, []byte, error) {
	endpoint := fmt.Sprintf("%s/v1/projects/%s/messages:send", strings.TrimRight(s.fcmBaseURL, "/"), url.PathEscape(s.projectID))
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, endpoint, bytes.NewReader(payload)) //nolint:gosec // endpoint is operator-configured FCM base URL
	if err != nil {
		return 0, nil, err
	}
	req.Header.Set("Authorization", "Bearer "+token)
	req.Header.Set("Content-Type", "application/json")

	resp, err := s.httpClient.Do(req) //nolint:gosec // endpoint is operator-configured FCM base URL
	if err != nil {
		return 0, nil, fmt.Errorf("fcm request: %w", err)
	}
	defer func() { _ = resp.Body.Close() }()

	body, err := io.ReadAll(io.LimitReader(resp.Body, 4096))
	if err != nil {
		return 0, nil, fmt.Errorf("read fcm response: %w", err)
	}
	return resp.StatusCode, body, nil
}

func (s *HTTPFCMSender) invalidateToken(failedToken string) {
	s.mu.Lock()
	if s.accessToken == failedToken {
		s.accessToken = ""
		s.tokenExpiry = time.Time{}
	}
	s.mu.Unlock()
}

func (s *HTTPFCMSender) getToken(ctx context.Context) (string, error) {
	s.mu.Lock()
	now := s.now()
	if s.accessToken != "" && now.Add(60*time.Second).Before(s.tokenExpiry) {
		token := s.accessToken
		s.mu.Unlock()
		return token, nil
	}

	call := s.refreshing
	if call == nil {
		call = &tokenRefreshCall{done: make(chan struct{})}
		s.refreshing = call
		go func() {
			token, expiry, err := s.fetchToken(context.WithoutCancel(ctx), now)
			s.mu.Lock()
			if err == nil {
				s.accessToken = token
				s.tokenExpiry = expiry
			}
			call.token = token
			call.err = err
			s.refreshing = nil
			close(call.done)
			s.mu.Unlock()
		}()
	}
	s.mu.Unlock()

	select {
	case <-call.done:
		return call.token, call.err
	case <-ctx.Done():
		return "", ctx.Err()
	}
}

func (s *HTTPFCMSender) fetchToken(ctx context.Context, now time.Time) (string, time.Time, error) {
	jwt, err := s.signJWT(now)
	if err != nil {
		return "", time.Time{}, err
	}

	form := url.Values{
		"grant_type": {"urn:ietf:params:oauth:grant-type:jwt-bearer"},
		"assertion":  {jwt},
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, s.tokenURI, strings.NewReader(form.Encode())) //nolint:gosec // tokenURI comes from operator's service account JSON
	if err != nil {
		return "", time.Time{}, err
	}
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")

	resp, err := s.httpClient.Do(req) //nolint:gosec // tokenURI comes from operator's service account JSON
	if err != nil {
		return "", time.Time{}, err
	}
	defer func() { _ = resp.Body.Close() }()

	raw, err := io.ReadAll(io.LimitReader(resp.Body, 16384))
	if err != nil {
		return "", time.Time{}, fmt.Errorf("read token response: %w", err)
	}
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return "", time.Time{}, fmt.Errorf("token endpoint returned %d: %s", resp.StatusCode, strings.TrimSpace(string(raw)))
	}

	var tokResp struct {
		AccessToken string `json:"access_token"`
		ExpiresIn   int64  `json:"expires_in"`
	}
	if err := json.Unmarshal(raw, &tokResp); err != nil {
		return "", time.Time{}, fmt.Errorf("decode token response: %w", err)
	}
	if tokResp.AccessToken == "" {
		return "", time.Time{}, errors.New("token response missing access_token")
	}

	expiresIn := tokResp.ExpiresIn
	if expiresIn <= 0 {
		expiresIn = 3600
	}
	return tokResp.AccessToken, now.Add(time.Duration(expiresIn) * time.Second), nil
}

func (s *HTTPFCMSender) signJWT(now time.Time) (string, error) {
	headerBytes, err := json.Marshal(map[string]string{
		"alg": "RS256",
		"typ": "JWT",
	})
	if err != nil {
		return "", err
	}
	claimsBytes, err := json.Marshal(map[string]any{
		"iss":   s.clientEmail,
		"scope": fcmScope,
		"aud":   s.tokenURI,
		"iat":   now.Unix(),
		"exp":   now.Add(time.Hour).Unix(),
	})
	if err != nil {
		return "", err
	}

	signingInput := base64.RawURLEncoding.EncodeToString(headerBytes) + "." + base64.RawURLEncoding.EncodeToString(claimsBytes)
	digest := sha256.Sum256([]byte(signingInput))
	sig, err := rsa.SignPKCS1v15(rand.Reader, s.privateKey, crypto.SHA256, digest[:])
	if err != nil {
		return "", err
	}
	return signingInput + "." + base64.RawURLEncoding.EncodeToString(sig), nil
}

func parseRSAPrivateKey(pemStr string) (*rsa.PrivateKey, error) {
	block, _ := pem.Decode([]byte(pemStr))
	if block == nil {
		return nil, errors.New("no PEM block found")
	}
	if k, err := x509.ParsePKCS8PrivateKey(block.Bytes); err == nil {
		rsaKey, ok := k.(*rsa.PrivateKey)
		if !ok {
			return nil, errors.New("PKCS8 key is not RSA")
		}
		return rsaKey, nil
	}
	if k, err := x509.ParsePKCS1PrivateKey(block.Bytes); err == nil {
		return k, nil
	}
	return nil, errors.New("failed to parse RSA private key")
}
