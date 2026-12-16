package auth

import (
	"bytes"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"net/url"
	"regexp"
	"strings"
	"testing"
)

func TestBearerAndFullOAuth21Flow(t *testing.T) {
	stateDir := t.TempDir()
	prov, err := NewProvider("https://northstar.tail5306d3.ts.net", stateDir, "static-secret-token", "admin-pass-123")
	if err != nil {
		t.Fatal(err)
	}

	mux := http.NewServeMux()
	prov.RegisterRoutes(mux)
	mux.Handle("/mcp", prov.Middleware(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte("ok"))
	})))

	// 1. Unauthenticated /mcp returns 401 + RFC 9728 WWW-Authenticate
	req := httptest.NewRequest(http.MethodPost, "/mcp", nil)
	rec := httptest.NewRecorder()
	mux.ServeHTTP(rec, req)
	if rec.Code != http.StatusUnauthorized {
		t.Fatalf("want 401, got %d", rec.Code)
	}
	if !strings.Contains(rec.Header().Get("WWW-Authenticate"), "resource_metadata=") {
		t.Fatalf("missing resource_metadata in WWW-Authenticate: %s", rec.Header().Get("WWW-Authenticate"))
	}

	// 2. Static Bearer token works immediately
	req = httptest.NewRequest(http.MethodPost, "/mcp", nil)
	req.Header.Set("Authorization", "Bearer static-secret-token")
	rec = httptest.NewRecorder()
	mux.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("static bearer failed: %d", rec.Code)
	}

	// 3. Dynamic Client Registration (DCR)
	regBody := `{"client_name":"Claude","redirect_uris":["https://claude.ai/api/mcp/auth_callback"],"token_endpoint_auth_method":"none"}`
	req = httptest.NewRequest(http.MethodPost, "/oauth/register", strings.NewReader(regBody))
	rec = httptest.NewRecorder()
	mux.ServeHTTP(rec, req)
	if rec.Code != http.StatusCreated {
		t.Fatalf("register failed: %d %s", rec.Code, rec.Body.String())
	}
	var regResp struct {
		ClientID string `json:"client_id"`
	}
	_ = json.Unmarshal(rec.Body.Bytes(), &regResp)

	// 4. GET /oauth/authorize -> extracts CSRF token
	verifier := "a-very-long-pkce-code-verifier-string-that-is-over-43-characters-long"
	sum := sha256.Sum256([]byte(verifier))
	challenge := base64.RawURLEncoding.EncodeToString(sum[:])

	q := url.Values{
		"client_id":             {regResp.ClientID},
		"redirect_uri":          {"https://claude.ai/api/mcp/auth_callback"},
		"response_type":         {"code"},
		"state":                 {"xyz"},
		"code_challenge":        {challenge},
		"code_challenge_method": {"S256"},
	}
	req = httptest.NewRequest(http.MethodGet, "/oauth/authorize?"+q.Encode(), nil)
	rec = httptest.NewRecorder()
	mux.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("GET authorize failed: %d %s", rec.Code, rec.Body.String())
	}
	reCSRF := regexp.MustCompile(`name="csrf_token" value="([^"]+)"`)
	m := reCSRF.FindStringSubmatch(rec.Body.String())
	if len(m) < 2 {
		t.Fatal("csrf_token not found in approval form")
	}

	// 5. POST /oauth/authorize with password
	form := url.Values{
		"csrf_token":            {m[1]},
		"client_id":             {regResp.ClientID},
		"redirect_uri":          {"https://claude.ai/api/mcp/auth_callback"},
		"state":                 {"xyz"},
		"code_challenge":        {challenge},
		"code_challenge_method": {"S256"},
		"password":              {"admin-pass-123"},
		"decision":              {"approve"},
	}
	req = httptest.NewRequest(http.MethodPost, "/oauth/authorize", strings.NewReader(form.Encode()))
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	rec = httptest.NewRecorder()
	mux.ServeHTTP(rec, req)
	if rec.Code != http.StatusFound {
		t.Fatalf("POST authorize failed: %d %s", rec.Code, rec.Body.String())
	}
	loc, _ := url.Parse(rec.Header().Get("Location"))
	code := loc.Query().Get("code")
	if code == "" || loc.Query().Get("state") != "xyz" {
		t.Fatalf("unexpected redirect: %s", loc.String())
	}

	// 6. Exchange code at /oauth/token with PKCE verifier
	tokForm := url.Values{
		"grant_type":    {"authorization_code"},
		"client_id":     {regResp.ClientID},
		"redirect_uri":  {"https://claude.ai/api/mcp/auth_callback"},
		"code":          {code},
		"code_verifier": {verifier},
	}
	req = httptest.NewRequest(http.MethodPost, "/oauth/token", strings.NewReader(tokForm.Encode()))
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	rec = httptest.NewRecorder()
	mux.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("token exchange failed: %d %s", rec.Code, rec.Body.String())
	}
	var tokResp struct {
		AccessToken  string `json:"access_token"`
		RefreshToken string `json:"refresh_token"`
	}
	_ = json.Unmarshal(rec.Body.Bytes(), &tokResp)

	// 7. Reload provider from disk (simulates idle shutdown + socket restart) and verify token still works!
	prov2, err := NewProvider("https://northstar.tail5306d3.ts.net", stateDir, "static-secret-token", "admin-pass-123")
	if err != nil {
		t.Fatal(err)
	}
	if !prov2.VerifyToken(tokResp.AccessToken) {
		t.Fatal("OAuth access token did not survive reload from disk")
	}

	// 8. Refresh token rotation works on reloaded provider
	mux2 := http.NewServeMux()
	prov2.RegisterRoutes(mux2)
	refForm := url.Values{
		"grant_type":    {"refresh_token"},
		"client_id":     {regResp.ClientID},
		"refresh_token": {tokResp.RefreshToken},
	}
	req = httptest.NewRequest(http.MethodPost, "/oauth/token", bytes.NewBufferString(refForm.Encode()))
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	rec = httptest.NewRecorder()
	mux2.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("refresh token failed: %d %s", rec.Code, rec.Body.String())
	}
}
