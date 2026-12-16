package auth

import (
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestKeyAutoRotationGraceAndBroadcast(t *testing.T) {
	dir := t.TempDir()
	stateDir := filepath.Join(dir, "state")
	envFile := filepath.Join(dir, "env")
	broadcastFile := filepath.Join(dir, "broadcast.txt")

	initialKey := "initial-secret-bearer-key-123"
	if err := os.WriteFile(envFile, []byte("FOO=bar\nOBSIDIAN_MCP_BEARER_TOKEN="+initialKey+"\nOTHER=1\n"), 0600); err != nil {
		t.Fatal(err)
	}

	now := time.Date(2026, 12, 1, 12, 0, 0, 0, time.UTC)
	prov, err := NewProvider("https://example.ts.net", stateDir, initialKey, "pw")
	if err != nil {
		t.Fatal(err)
	}
	prov.SetClockForTesting(func() time.Time { return now })

	if err := prov.ConfigureKeyPolicy(KeyPolicy{
		AutoRotate:    true,
		RotationDays:  30,
		WarnDays:      7,
		GraceHours:    48,
		EnvFilePath:   envFile,
		BroadcastFile: broadcastFile,
	}); err != nil {
		t.Fatal(err)
	}

	// Day 10: valid, no notices
	now = now.Add(10 * 24 * time.Hour)
	ok, _, notices := prov.verifyRequestToken(initialKey)
	if !ok || len(notices) != 0 {
		t.Fatalf("day 10: want ok & 0 notices, got ok=%v notices=%+v", ok, notices)
	}

	// Day 25 (5 days remaining <= 7 warn days): api_key_expiring warning
	now = now.Add(15 * 24 * time.Hour)
	ok, _, notices = prov.verifyRequestToken(initialKey)
	if !ok || len(notices) != 1 || notices[0].Code != "api_key_expiring" || !strings.Contains(notices[0].Message, "5 days") {
		t.Fatalf("day 25: expected 5-day expiry warning, got ok=%v notices=%+v", ok, notices)
	}

	// Write live broadcast file -> appears alongside key warning without restart
	_ = os.WriteFile(broadcastFile, []byte("Maintenance tonight at 23:00 UTC"), 0644)
	ok, _, notices = prov.verifyRequestToken(initialKey)
	if !ok || len(notices) != 2 || notices[1].Code != "broadcast" {
		t.Fatalf("expected expiry + broadcast notices, got %+v", notices)
	}
	_ = os.Remove(broadcastFile)

	// Day 30: triggers auto-rotation! Old key succeeds in 48h grace window with URGENT notice.
	now = now.Add(5 * 24 * time.Hour)
	ok, _, notices = prov.verifyRequestToken(initialKey)
	if !ok || len(notices) != 1 || notices[0].Code != "api_key_rotated_grace" || notices[0].Level != "urgent" {
		t.Fatalf("day 30 grace: expected urgent rotation notice, got ok=%v notices=%+v", ok, notices)
	}

	// Verify env file was atomically updated with new key while preserving other vars & 0600 perms
	info, err := os.Stat(envFile)
	if err != nil || info.Mode().Perm() != 0600 {
		t.Fatalf("expected 0600 perms on env file, got %v err=%v", info.Mode().Perm(), err)
	}
	envRaw, _ := os.ReadFile(envFile)
	envText := string(envRaw)
	if !strings.Contains(envText, "FOO=bar") || !strings.Contains(envText, "OTHER=1") {
		t.Fatalf("other env lines were lost:\n%s", envText)
	}
	var rotatedKey string
	for _, line := range strings.Split(envText, "\n") {
		if strings.HasPrefix(line, "OBSIDIAN_MCP_BEARER_TOKEN=") {
			rotatedKey = strings.TrimPrefix(line, "OBSIDIAN_MCP_BEARER_TOKEN=")
		}
	}
	if rotatedKey == "" || rotatedKey == initialKey {
		t.Fatalf("expected new rotated key in env file, got %q", rotatedKey)
	}

	// New rotated key authenticates cleanly with 0 notices
	ok, _, notices = prov.verifyRequestToken(rotatedKey)
	if !ok || len(notices) != 0 {
		t.Fatalf("new rotated key should authenticate cleanly, got ok=%v notices=%+v", ok, notices)
	}

	// Day 33 (past 48h grace window): old key rejected with 401
	now = now.Add(49 * time.Hour)
	handler := prov.Middleware(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { w.WriteHeader(http.StatusOK) }))
	req := httptest.NewRequest(http.MethodPost, "/mcp", nil)
	req.Header.Set("Authorization", "Bearer "+initialKey)
	rec := httptest.NewRecorder()
	handler.ServeHTTP(rec, req)
	if rec.Code != http.StatusUnauthorized || !strings.Contains(rec.Body.String(), "expired after rotation") {
		t.Fatalf("expected 401 after grace window, got %d %s", rec.Code, rec.Body.String())
	}
}
