package auth

import (
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"html/template"
	"net"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"time"
)

const (
	accessTokenTTL  = 24 * time.Hour
	refreshTokenTTL = 90 * 24 * time.Hour
	authCodeTTL     = 5 * time.Minute
	csrfTokenTTL    = 10 * time.Minute
	maxClients      = 100
	maxTokens       = 200
)

type Provider struct {
	publicURL     string
	statePath     string
	bearerHash    [32]byte
	hasBearer     bool
	passwordHash  [32]byte
	hasPassword   bool
	mu            sync.Mutex
	state         persistedState
	authCodes     map[string]authCodeRecord
	csrfTokens    map[string]time.Time
	failedLogins  map[string][]time.Time
	regAttempts   map[string][]time.Time
}

type persistedState struct {
	Clients       map[string]OAuthClient  `json:"clients"`
	AccessTokens  map[string]TokenRecord  `json:"access_tokens"`  // key = sha256 hex of token
	RefreshTokens map[string]TokenRecord  `json:"refresh_tokens"` // key = sha256 hex of token
}

type OAuthClient struct {
	ClientID                string   `json:"client_id"`
	ClientSecretHash        string   `json:"client_secret_hash,omitempty"`
	ClientName              string   `json:"client_name,omitempty"`
	RedirectURIs            []string `json:"redirect_uris"`
	TokenEndpointAuthMethod string   `json:"token_endpoint_auth_method"`
	CreatedAt               int64    `json:"created_at"`
}

type TokenRecord struct {
	ClientID  string `json:"client_id"`
	Scope     string `json:"scope"`
	ExpiresAt int64  `json:"expires_at"`
}

type authCodeRecord struct {
	ClientID      string
	RedirectURI   string
	CodeChallenge string
	Scope         string
	ExpiresAt     time.Time
}

func NewProvider(publicURL, stateDir, bearerToken, oauthPassword string) (*Provider, error) {
	if err := os.MkdirAll(stateDir, 0700); err != nil {
		return nil, fmt.Errorf("create auth state dir: %w", err)
	}
	p := &Provider{
		publicURL:    strings.TrimRight(publicURL, "/"),
		statePath:    filepath.Join(stateDir, "oauth.json"),
		authCodes:    make(map[string]authCodeRecord),
		csrfTokens:   make(map[string]time.Time),
		failedLogins: make(map[string][]time.Time),
		regAttempts:  make(map[string][]time.Time),
		state: persistedState{
			Clients:       make(map[string]OAuthClient),
			AccessTokens:  make(map[string]TokenRecord),
			RefreshTokens: make(map[string]TokenRecord),
		},
	}
	if bearerToken != "" {
		p.bearerHash = sha256.Sum256([]byte(bearerToken))
		p.hasBearer = true
	}
	if oauthPassword != "" {
		p.passwordHash = sha256.Sum256([]byte(oauthPassword))
		p.hasPassword = true
	}
	if err := p.loadStateLocked(); err != nil {
		return nil, err
	}
	return p, nil
}

// Middleware protects an HTTP handler using either static Bearer token or OAuth 2.1 access token.
func (p *Provider) Middleware(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method == http.MethodOptions {
			next.ServeHTTP(w, r)
			return
		}
		authHeader := strings.TrimSpace(r.Header.Get("Authorization"))
		if !strings.HasPrefix(authHeader, "Bearer ") {
			p.writeUnauthorized(w, "missing bearer token")
			return
		}
		token := strings.TrimSpace(strings.TrimPrefix(authHeader, "Bearer "))
		if !p.VerifyToken(token) {
			p.writeUnauthorized(w, "invalid or expired token")
			return
		}
		next.ServeHTTP(w, r)
	})
}

func (p *Provider) VerifyToken(token string) bool {
	if token == "" {
		return false
	}
	sum := sha256.Sum256([]byte(token))

	// 1. Static Bearer token (for CLI / IDE / Tailscale / custom agents)
	if p.hasBearer && subtle.ConstantTimeCompare(sum[:], p.bearerHash[:]) == 1 {
		return true
	}

	// 2. OAuth 2.1 access token (for Claude.ai / ChatGPT / OAuth clients)
	key := hex.EncodeToString(sum[:])
	now := time.Now().Unix()

	p.mu.Lock()
	defer p.mu.Unlock()
	rec, ok := p.state.AccessTokens[key]
	if !ok {
		return false
	}
	if rec.ExpiresAt > 0 && now > rec.ExpiresAt {
		delete(p.state.AccessTokens, key)
		_ = p.saveStateLocked()
		return false
	}
	return true
}

func (p *Provider) RegisterRoutes(mux *http.ServeMux) {
	mux.HandleFunc("/.well-known/oauth-protected-resource", p.handleProtectedResourceMetadata)
	mux.HandleFunc("/.well-known/oauth-protected-resource/mcp", p.handleProtectedResourceMetadata)
	mux.HandleFunc("/.well-known/oauth-authorization-server", p.handleAuthServerMetadata)
	mux.HandleFunc("/oauth/register", p.handleRegister)
	mux.HandleFunc("/oauth/authorize", p.handleAuthorize)
	mux.HandleFunc("/oauth/token", p.handleToken)
	mux.HandleFunc("/oauth/revoke", p.handleRevoke)
}

func (p *Provider) writeUnauthorized(w http.ResponseWriter, desc string) {
	metaURL := p.publicURL + "/.well-known/oauth-protected-resource"
	w.Header().Set("WWW-Authenticate", fmt.Sprintf(`Bearer resource_metadata="%s", error="invalid_token", error_description="%s"`, metaURL, desc))
	writeJSON(w, http.StatusUnauthorized, map[string]string{
		"error":             "unauthorized",
		"error_description": desc,
	})
}

func (p *Provider) handleProtectedResourceMetadata(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet && r.Method != http.MethodHead {
		w.WriteHeader(http.StatusMethodNotAllowed)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"resource":                 p.publicURL + "/mcp",
		"authorization_servers":    []string{p.publicURL},
		"bearer_methods_supported": []string{"header"},
		"scopes_supported":         []string{"obsidian:read", "obsidian:inbox:write"},
	})
}

func (p *Provider) handleAuthServerMetadata(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet && r.Method != http.MethodHead {
		w.WriteHeader(http.StatusMethodNotAllowed)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"issuer":                                p.publicURL,
		"authorization_endpoint":                p.publicURL + "/oauth/authorize",
		"token_endpoint":                        p.publicURL + "/oauth/token",
		"registration_endpoint":                 p.publicURL + "/oauth/register",
		"revocation_endpoint":                   p.publicURL + "/oauth/revoke",
		"response_types_supported":              []string{"code"},
		"grant_types_supported":                 []string{"authorization_code", "refresh_token"},
		"token_endpoint_auth_methods_supported": []string{"none", "client_secret_post", "client_secret_basic"},
		"code_challenge_methods_supported":      []string{"S256"},
		"scopes_supported":                      []string{"obsidian:read", "obsidian:inbox:write"},
	})
}

func (p *Provider) handleRegister(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		w.WriteHeader(http.StatusMethodNotAllowed)
		return
	}
	if !p.hasPassword {
		writeOAuthError(w, http.StatusServiceUnavailable, "server_error", "OAuth password is not configured")
		return
	}

	ip := clientIP(r)
	p.mu.Lock()
	if !allowRateLocked(p.regAttempts, ip, 15, time.Hour) {
		p.mu.Unlock()
		writeOAuthError(w, http.StatusTooManyRequests, "temporarily_unavailable", "too many client registrations")
		return
	}
	p.mu.Unlock()

	var req struct {
		ClientName              string   `json:"client_name"`
		RedirectURIs            []string `json:"redirect_uris"`
		TokenEndpointAuthMethod string   `json:"token_endpoint_auth_method"`
	}
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 16*1024)).Decode(&req); err != nil {
		writeOAuthError(w, http.StatusBadRequest, "invalid_client_metadata", "invalid JSON body")
		return
	}
	if len(req.RedirectURIs) == 0 || len(req.RedirectURIs) > 10 {
		writeOAuthError(w, http.StatusBadRequest, "invalid_redirect_uri", "1 to 10 redirect_uris are required")
		return
	}
	for _, ru := range req.RedirectURIs {
		if !isValidRedirectURI(ru) {
			writeOAuthError(w, http.StatusBadRequest, "invalid_redirect_uri", fmt.Sprintf("invalid redirect_uri: %s", ru))
			return
		}
	}

	authMethod := strings.TrimSpace(req.TokenEndpointAuthMethod)
	if authMethod == "" {
		authMethod = "none"
	}
	switch authMethod {
	case "none", "client_secret_post", "client_secret_basic":
	default:
		writeOAuthError(w, http.StatusBadRequest, "invalid_client_metadata", "unsupported token_endpoint_auth_method")
		return
	}

	clientID := "obs_" + randomToken(16)
	var clientSecret, secretHash string
	if authMethod != "none" {
		clientSecret = "obsec_" + randomToken(24)
		sum := sha256.Sum256([]byte(clientSecret))
		secretHash = hex.EncodeToString(sum[:])
	}

	now := time.Now().Unix()
	client := OAuthClient{
		ClientID:                clientID,
		ClientSecretHash:        secretHash,
		ClientName:              strings.TrimSpace(req.ClientName),
		RedirectURIs:            req.RedirectURIs,
		TokenEndpointAuthMethod: authMethod,
		CreatedAt:               now,
	}

	p.mu.Lock()
	p.pruneClientsLocked()
	p.state.Clients[clientID] = client
	err := p.saveStateLocked()
	p.mu.Unlock()
	if err != nil {
		writeOAuthError(w, http.StatusInternalServerError, "server_error", "failed to persist client")
		return
	}

	resp := map[string]any{
		"client_id":                  clientID,
		"client_id_issued_at":        now,
		"client_name":                client.ClientName,
		"redirect_uris":              client.RedirectURIs,
		"token_endpoint_auth_method": client.TokenEndpointAuthMethod,
		"grant_types":                []string{"authorization_code", "refresh_token"},
		"response_types":             []string{"code"},
	}
	if clientSecret != "" {
		resp["client_secret"] = clientSecret
		resp["client_secret_expires_at"] = 0
	}
	writeJSON(w, http.StatusCreated, resp)
}

var authorizeTmpl = template.Must(template.New("authorize").Parse(`<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>Authorize Obsidian MCP</title>
<style>
  body { font-family: system-ui, -apple-system, sans-serif; background: #111827; color: #f3f4f6; display: flex; justify-content: center; align-items: center; min-height: 100vh; margin: 0; padding: 16px; }
  .card { background: #1f2937; border: 1px solid #374151; border-radius: 12px; padding: 24px; max-width: 420px; width: 100%; box-shadow: 0 10px 25px rgba(0,0,0,0.4); }
  h1 { margin: 0 0 8px; font-size: 1.25rem; }
  p { color: #9ca3af; font-size: 0.9rem; line-height: 1.5; }
  .meta { background: #111827; padding: 12px; border-radius: 8px; font-size: 0.85rem; margin: 16px 0; }
  .meta div { margin: 4px 0; }
  label { display: block; font-size: 0.85rem; margin-bottom: 6px; color: #d1d5db; }
  input[type=password] { width: 100%; box-sizing: border-box; padding: 10px 12px; border-radius: 8px; border: 1px solid #4b5563; background: #111827; color: #fff; font-size: 1rem; margin-bottom: 16px; }
  .actions { display: flex; gap: 10px; }
  button { flex: 1; padding: 10px 14px; border: none; border-radius: 8px; font-weight: 600; cursor: pointer; font-size: 0.95rem; }
  .approve { background: #7c3aed; color: #fff; }
  .deny { background: #374151; color: #e5e7eb; }
  .err { background: #7f1d1d; color: #fecaca; padding: 10px; border-radius: 8px; font-size: 0.85rem; margin-bottom: 14px; }
</style>
</head>
<body>
<div class="card">
  <h1>Authorize Obsidian MCP</h1>
  <p>An AI agent is requesting access to your Obsidian vault.</p>
  <div class="meta">
    <div><strong>Client:</strong> {{.ClientName}}</div>
    <div><strong>Permissions:</strong> Read all notes; create new notes &amp; attachments in <code>Inbox/</code> only</div>
  </div>
  {{if .Error}}<div class="err">{{.Error}}</div>{{end}}
  <form method="POST" action="/oauth/authorize">
    <input type="hidden" name="csrf_token" value="{{.CSRF}}">
    <input type="hidden" name="client_id" value="{{.ClientID}}">
    <input type="hidden" name="redirect_uri" value="{{.RedirectURI}}">
    <input type="hidden" name="state" value="{{.State}}">
    <input type="hidden" name="code_challenge" value="{{.CodeChallenge}}">
    <input type="hidden" name="code_challenge_method" value="{{.CodeChallengeMethod}}">
    <input type="hidden" name="scope" value="{{.Scope}}">
    <label for="password">Admin Approval Password</label>
    <input id="password" name="password" type="password" autocomplete="current-password" required autofocus>
    <div class="actions">
      <button type="submit" name="decision" value="deny" class="deny" formnovalidate>Deny</button>
      <button type="submit" name="decision" value="approve" class="approve">Approve</button>
    </div>
  </form>
</div>
</body>
</html>`))

func (p *Provider) handleAuthorize(w http.ResponseWriter, r *http.Request) {
	if !p.hasPassword {
		http.Error(w, "OAuth approval password not configured", http.StatusServiceUnavailable)
		return
	}

	var params url.Values
	if r.Method == http.MethodGet {
		params = r.URL.Query()
	} else if r.Method == http.MethodPost {
		if err := r.ParseForm(); err != nil {
			http.Error(w, "invalid form", http.StatusBadRequest)
			return
		}
		params = r.PostForm
	} else {
		w.WriteHeader(http.StatusMethodNotAllowed)
		return
	}

	clientID := strings.TrimSpace(params.Get("client_id"))
	redirectURI := strings.TrimSpace(params.Get("redirect_uri"))
	state := params.Get("state")
	codeChallenge := strings.TrimSpace(params.Get("code_challenge"))
	challengeMethod := strings.TrimSpace(params.Get("code_challenge_method"))
	scope := strings.TrimSpace(params.Get("scope"))
	if scope == "" {
		scope = "obsidian:read obsidian:inbox:write"
	}

	p.mu.Lock()
	client, ok := p.state.Clients[clientID]
	p.mu.Unlock()
	if !ok || !containsRedirect(client.RedirectURIs, redirectURI) {
		http.Error(w, "invalid client_id or redirect_uri", http.StatusBadRequest)
		return
	}

	if r.Method == http.MethodGet {
		if params.Get("response_type") != "code" {
			redirectOAuthError(w, r, redirectURI, state, "unsupported_response_type", "response_type must be code")
			return
		}
		if codeChallenge == "" || challengeMethod != "S256" {
			redirectOAuthError(w, r, redirectURI, state, "invalid_request", "PKCE S256 code_challenge is required")
			return
		}
		p.renderConsentForm(w, client, redirectURI, state, codeChallenge, challengeMethod, scope, "")
		return
	}

	// POST approval
	if codeChallenge == "" || challengeMethod != "S256" {
		redirectOAuthError(w, r, redirectURI, state, "invalid_request", "PKCE S256 code_challenge is required")
		return
	}
	csrf := strings.TrimSpace(params.Get("csrf_token"))
	if !p.consumeCSRF(csrf) {
		p.renderConsentForm(w, client, redirectURI, state, codeChallenge, challengeMethod, scope, "Session expired. Please submit again.")
		return
	}
	if params.Get("decision") != "approve" {
		redirectOAuthError(w, r, redirectURI, state, "access_denied", "user denied authorization")
		return
	}

	ip := clientIP(r)
	p.mu.Lock()
	if tooManyFailuresLocked(p.failedLogins, ip, 5, 15*time.Minute) {
		p.mu.Unlock()
		p.renderConsentForm(w, client, redirectURI, state, codeChallenge, challengeMethod, scope, "Too many failed attempts. Wait 15 minutes.")
		return
	}
	p.mu.Unlock()

	pwSum := sha256.Sum256([]byte(params.Get("password")))
	if subtle.ConstantTimeCompare(pwSum[:], p.passwordHash[:]) != 1 {
		p.mu.Lock()
		recordFailureLocked(p.failedLogins, ip)
		p.mu.Unlock()
		p.renderConsentForm(w, client, redirectURI, state, codeChallenge, challengeMethod, scope, "Incorrect password.")
		return
	}

	code := randomToken(32)
	p.mu.Lock()
	p.pruneAuthCodesLocked()
	p.authCodes[code] = authCodeRecord{
		ClientID:      clientID,
		RedirectURI:   redirectURI,
		CodeChallenge: codeChallenge,
		Scope:         scope,
		ExpiresAt:     time.Now().Add(authCodeTTL),
	}
	p.mu.Unlock()

	u, _ := url.Parse(redirectURI)
	q := u.Query()
	q.Set("code", code)
	if state != "" {
		q.Set("state", state)
	}
	u.RawQuery = q.Encode()
	http.Redirect(w, r, u.String(), http.StatusFound)
}

func (p *Provider) renderConsentForm(w http.ResponseWriter, client OAuthClient, redirectURI, state, codeChallenge, challengeMethod, scope, errMsg string) {
	csrf := randomToken(24)
	p.mu.Lock()
	p.csrfTokens[csrf] = time.Now().Add(csrfTokenTTL)
	p.mu.Unlock()

	name := client.ClientName
	if name == "" {
		name = client.ClientID
	}
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("X-Frame-Options", "DENY")
	_ = authorizeTmpl.Execute(w, map[string]string{
		"ClientName":          name,
		"ClientID":            client.ClientID,
		"RedirectURI":         redirectURI,
		"State":               state,
		"CodeChallenge":       codeChallenge,
		"CodeChallengeMethod": challengeMethod,
		"Scope":               scope,
		"CSRF":                csrf,
		"Error":               errMsg,
	})
}

func (p *Provider) handleToken(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		w.WriteHeader(http.StatusMethodNotAllowed)
		return
	}
	if err := r.ParseForm(); err != nil {
		writeOAuthError(w, http.StatusBadRequest, "invalid_request", "invalid form body")
		return
	}

	grantType := r.PostForm.Get("grant_type")
	clientID, clientSecret := extractClientCreds(r)

	p.mu.Lock()
	defer p.mu.Unlock()

	client, ok := p.state.Clients[clientID]
	if !ok {
		writeOAuthError(w, http.StatusUnauthorized, "invalid_client", "unknown client_id")
		return
	}
	if !verifyClientSecret(client, clientSecret) {
		writeOAuthError(w, http.StatusUnauthorized, "invalid_client", "invalid client_secret")
		return
	}

	switch grantType {
	case "authorization_code":
		code := r.PostForm.Get("code")
		redirectURI := r.PostForm.Get("redirect_uri")
		verifier := r.PostForm.Get("code_verifier")

		rec, ok := p.authCodes[code]
		if !ok {
			writeOAuthError(w, http.StatusBadRequest, "invalid_grant", "invalid or already-used authorization code")
			return
		}
		delete(p.authCodes, code) // single-use

		if time.Now().After(rec.ExpiresAt) || rec.ClientID != clientID || rec.RedirectURI != redirectURI {
			writeOAuthError(w, http.StatusBadRequest, "invalid_grant", "authorization code mismatch or expired")
			return
		}
		if !verifyPKCES256(verifier, rec.CodeChallenge) {
			writeOAuthError(w, http.StatusBadRequest, "invalid_grant", "PKCE verification failed")
			return
		}

		p.issueTokensLocked(w, clientID, rec.Scope)

	case "refresh_token":
		rt := r.PostForm.Get("refresh_token")
		if rt == "" {
			writeOAuthError(w, http.StatusBadRequest, "invalid_request", "refresh_token is required")
			return
		}
		rtHash := sha256Hex(rt)
		rec, ok := p.state.RefreshTokens[rtHash]
		if !ok || rec.ClientID != clientID || time.Now().Unix() > rec.ExpiresAt {
			writeOAuthError(w, http.StatusBadRequest, "invalid_grant", "invalid or expired refresh_token")
			return
		}
		delete(p.state.RefreshTokens, rtHash) // rotate refresh token
		p.issueTokensLocked(w, clientID, rec.Scope)

	default:
		writeOAuthError(w, http.StatusBadRequest, "unsupported_grant_type", "supported grant types: authorization_code, refresh_token")
	}
}

func (p *Provider) issueTokensLocked(w http.ResponseWriter, clientID, scope string) {
	p.pruneTokensLocked()

	accessToken := "obtok_" + randomToken(32)
	refreshToken := "obref_" + randomToken(32)
	now := time.Now()

	p.state.AccessTokens[sha256Hex(accessToken)] = TokenRecord{
		ClientID:  clientID,
		Scope:     scope,
		ExpiresAt: now.Add(accessTokenTTL).Unix(),
	}
	p.state.RefreshTokens[sha256Hex(refreshToken)] = TokenRecord{
		ClientID:  clientID,
		Scope:     scope,
		ExpiresAt: now.Add(refreshTokenTTL).Unix(),
	}
	if err := p.saveStateLocked(); err != nil {
		writeOAuthError(w, http.StatusInternalServerError, "server_error", "failed to save tokens")
		return
	}

	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("Pragma", "no-cache")
	writeJSON(w, http.StatusOK, map[string]any{
		"access_token":  accessToken,
		"token_type":    "Bearer",
		"expires_in":    int(accessTokenTTL.Seconds()),
		"refresh_token": refreshToken,
		"scope":         scope,
	})
}

func (p *Provider) handleRevoke(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		w.WriteHeader(http.StatusMethodNotAllowed)
		return
	}
	if err := r.ParseForm(); err != nil {
		w.WriteHeader(http.StatusBadRequest)
		return
	}
	tok := strings.TrimSpace(r.PostForm.Get("token"))
	if tok != "" {
		h := sha256Hex(tok)
		p.mu.Lock()
		delete(p.state.AccessTokens, h)
		delete(p.state.RefreshTokens, h)
		_ = p.saveStateLocked()
		p.mu.Unlock()
	}
	w.WriteHeader(http.StatusOK)
}

func (p *Provider) consumeCSRF(tok string) bool {
	if tok == "" {
		return false
	}
	p.mu.Lock()
	defer p.mu.Unlock()
	now := time.Now()
	for k, exp := range p.csrfTokens {
		if now.After(exp) {
			delete(p.csrfTokens, k)
		}
	}
	exp, ok := p.csrfTokens[tok]
	if !ok {
		return false
	}
	delete(p.csrfTokens, tok)
	return !now.After(exp)
}

func (p *Provider) loadStateLocked() error {
	data, err := os.ReadFile(p.statePath)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return nil
		}
		return fmt.Errorf("read oauth state: %w", err)
	}
	var loaded persistedState
	if err := json.Unmarshal(data, &loaded); err != nil {
		return fmt.Errorf("parse oauth state: %w", err)
	}
	if loaded.Clients != nil {
		p.state.Clients = loaded.Clients
	}
	if loaded.AccessTokens != nil {
		p.state.AccessTokens = loaded.AccessTokens
	}
	if loaded.RefreshTokens != nil {
		p.state.RefreshTokens = loaded.RefreshTokens
	}
	return nil
}

func (p *Provider) saveStateLocked() error {
	data, err := json.MarshalIndent(p.state, "", "  ")
	if err != nil {
		return err
	}
	tmp := p.statePath + ".tmp"
	if err := os.WriteFile(tmp, data, 0600); err != nil {
		return err
	}
	return os.Rename(tmp, p.statePath)
}

func (p *Provider) pruneAuthCodesLocked() {
	now := time.Now()
	for k, v := range p.authCodes {
		if now.After(v.ExpiresAt) {
			delete(p.authCodes, k)
		}
	}
}

func (p *Provider) pruneTokensLocked() {
	now := time.Now().Unix()
	for k, v := range p.state.AccessTokens {
		if v.ExpiresAt > 0 && now > v.ExpiresAt {
			delete(p.state.AccessTokens, k)
		}
	}
	for k, v := range p.state.RefreshTokens {
		if v.ExpiresAt > 0 && now > v.ExpiresAt {
			delete(p.state.RefreshTokens, k)
		}
	}
	// Cap total stored tokens to keep state file tiny
	for len(p.state.AccessTokens) > maxTokens {
		for k := range p.state.AccessTokens {
			delete(p.state.AccessTokens, k)
			break
		}
	}
}

func (p *Provider) pruneClientsLocked() {
	if len(p.state.Clients) < maxClients {
		return
	}
	var oldestID string
	var oldestTS int64 = 1<<62 - 1
	for id, c := range p.state.Clients {
		if c.CreatedAt < oldestTS {
			oldestTS = c.CreatedAt
			oldestID = id
		}
	}
	if oldestID != "" {
		delete(p.state.Clients, oldestID)
	}
}

func verifyPKCES256(verifier, challenge string) bool {
	if len(verifier) < 43 || len(verifier) > 128 {
		return false
	}
	sum := sha256.Sum256([]byte(verifier))
	computed := base64.RawURLEncoding.EncodeToString(sum[:])
	return subtle.ConstantTimeCompare([]byte(computed), []byte(challenge)) == 1
}

func extractClientCreds(r *http.Request) (string, string) {
	if id, sec, ok := r.BasicAuth(); ok {
		return id, sec
	}
	return r.PostForm.Get("client_id"), r.PostForm.Get("client_secret")
}

func verifyClientSecret(c OAuthClient, secret string) bool {
	if c.TokenEndpointAuthMethod == "none" || c.ClientSecretHash == "" {
		return true
	}
	if secret == "" {
		return false
	}
	got := sha256Hex(secret)
	return subtle.ConstantTimeCompare([]byte(got), []byte(c.ClientSecretHash)) == 1
}

func isValidRedirectURI(raw string) bool {
	u, err := url.Parse(raw)
	if err != nil || u.Scheme == "" {
		return false
	}
	scheme := strings.ToLower(u.Scheme)
	if scheme == "javascript" || scheme == "data" || scheme == "file" {
		return false
	}
	if scheme == "https" {
		return u.Host != ""
	}
	if scheme == "http" {
		host := strings.ToLower(u.Hostname())
		return host == "localhost" || host == "127.0.0.1" || host == "::1"
	}
	// Custom native app schemes (e.g., cursor://, claude://)
	return true
}

func containsRedirect(list []string, target string) bool {
	for _, s := range list {
		if s == target {
			return true
		}
	}
	return false
}

func redirectOAuthError(w http.ResponseWriter, r *http.Request, redirectURI, state, code, desc string) {
	u, err := url.Parse(redirectURI)
	if err != nil {
		writeOAuthError(w, http.StatusBadRequest, code, desc)
		return
	}
	q := u.Query()
	q.Set("error", code)
	q.Set("error_description", desc)
	if state != "" {
		q.Set("state", state)
	}
	u.RawQuery = q.Encode()
	http.Redirect(w, r, u.String(), http.StatusFound)
}

func writeOAuthError(w http.ResponseWriter, status int, code, desc string) {
	writeJSON(w, status, map[string]string{
		"error":             code,
		"error_description": desc,
	})
}

func writeJSON(w http.ResponseWriter, status int, v any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(v)
}

func randomToken(nBytes int) string {
	b := make([]byte, nBytes)
	if _, err := rand.Read(b); err != nil {
		panic(err)
	}
	return base64.RawURLEncoding.EncodeToString(b)
}

func sha256Hex(s string) string {
	sum := sha256.Sum256([]byte(s))
	return hex.EncodeToString(sum[:])
}

func clientIP(r *http.Request) string {
	if xff := r.Header.Get("X-Forwarded-For"); xff != "" {
		parts := strings.Split(xff, ",")
		return strings.TrimSpace(parts[0])
	}
	host, _, err := net.SplitHostPort(r.RemoteAddr)
	if err != nil {
		return r.RemoteAddr
	}
	return host
}

func allowRateLocked(bucket map[string][]time.Time, ip string, max int, window time.Duration) bool {
	now := time.Now()
	cutoff := now.Add(-window)
	var kept []time.Time
	for _, ts := range bucket[ip] {
		if ts.After(cutoff) {
			kept = append(kept, ts)
		}
	}
	if len(kept) >= max {
		bucket[ip] = kept
		return false
	}
	bucket[ip] = append(kept, now)
	return true
}

func tooManyFailuresLocked(bucket map[string][]time.Time, ip string, max int, window time.Duration) bool {
	cutoff := time.Now().Add(-window)
	var kept []time.Time
	for _, ts := range bucket[ip] {
		if ts.After(cutoff) {
			kept = append(kept, ts)
		}
	}
	bucket[ip] = kept
	return len(kept) >= max
}

func recordFailureLocked(bucket map[string][]time.Time, ip string) {
	bucket[ip] = append(bucket[ip], time.Now())
}
