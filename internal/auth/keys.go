package auth

import (
	"context"
	"crypto/subtle"
	"encoding/json"
	"errors"
	"fmt"
	"log"
	"math"
	"os"
	"path/filepath"
	"strings"
	"time"
)

type NoticeItem struct {
	Level   string `json:"level"` // "info", "warning", "urgent"
	Code    string `json:"code"`  // "api_key_expiring", "api_key_rotated_grace", "api_key_rotation_failed", "broadcast"
	Message string `json:"message"`
}

type KeyPolicy struct {
	AutoRotate      bool
	RotationDays    int
	WarnDays        int
	GraceHours      int
	EnvFilePath     string
	BroadcastNotice string
	BroadcastFile   string
}

type keyState struct {
	CurrentHash       string `json:"current_hash,omitempty"`
	CreatedAt         int64  `json:"created_at,omitempty"`
	ExpiresAt         int64  `json:"expires_at,omitempty"`
	PreviousHash      string `json:"previous_hash,omitempty"`
	PreviousExpiresAt int64  `json:"previous_expires_at,omitempty"`
}

type noticesCtxKey struct{}

func WithNotices(ctx context.Context, notices []NoticeItem) context.Context {
	if len(notices) == 0 {
		return ctx
	}
	return context.WithValue(ctx, noticesCtxKey{}, notices)
}

func NoticesFromContext(ctx context.Context) []NoticeItem {
	if v, ok := ctx.Value(noticesCtxKey{}).([]NoticeItem); ok {
		return v
	}
	return nil
}

// ConfigureKeyPolicy enables key auto-rotation metadata tracking and broadcast notices.
func (p *Provider) ConfigureKeyPolicy(policy KeyPolicy) error {
	p.mu.Lock()
	defer p.mu.Unlock()

	if policy.RotationDays <= 0 {
		policy.RotationDays = 30
	}
	if policy.WarnDays < 0 {
		policy.WarnDays = 0
	}
	if policy.GraceHours < 0 {
		policy.GraceHours = 0
	}
	p.keyPolicy = policy
	p.keysPath = filepath.Join(filepath.Dir(p.statePath), "keys.json")

	if err := p.loadKeyStateLocked(); err != nil {
		return err
	}

	if p.hasBearer {
		envHash := p.bearerHashHex
		now := p.now()
		rotDur := time.Duration(policy.RotationDays) * 24 * time.Hour

		// First run OR user manually changed OBSIDIAN_MCP_BEARER_TOKEN in env file:
		// adopt the env key and start a fresh rotation window.
		if p.keyState.CurrentHash == "" || (p.keyState.CurrentHash != envHash && p.keyState.PreviousHash != envHash) {
			p.keyState = keyState{
				CurrentHash: envHash,
				CreatedAt:   now.Unix(),
				ExpiresAt:   now.Add(rotDur).Unix(),
			}
			if err := p.saveKeyStateLocked(); err != nil {
				return fmt.Errorf("save initial key state: %w", err)
			}
		} else if p.keyState.ExpiresAt == 0 && policy.AutoRotate {
			p.keyState.CreatedAt = now.Unix()
			p.keyState.ExpiresAt = now.Add(rotDur).Unix()
			if err := p.saveKeyStateLocked(); err != nil {
				return fmt.Errorf("update key expiry: %w", err)
			}
		}
	}
	return nil
}

// SetClockForTesting overrides the internal clock in unit tests.
func (p *Provider) SetClockForTesting(fn func() time.Time) {
	p.mu.Lock()
	defer p.mu.Unlock()
	p.nowFn = fn
}

func (p *Provider) now() time.Time {
	if p.nowFn != nil {
		return p.nowFn()
	}
	return time.Now()
}

// verifyRequestToken validates a Bearer or OAuth token, performs lazy auto-rotation if due,
// and returns (ok, errorDesc, activeNotices).
func (p *Provider) verifyRequestToken(token string) (bool, string, []NoticeItem) {
	if token == "" {
		return false, "missing token", nil
	}
	gotHash := sha256Hex(token)
	now := p.now()

	p.mu.Lock()
	defer p.mu.Unlock()

	var notices []NoticeItem

	// 1. Check Bearer key (with optional flag-driven auto-rotation + grace window)
	if p.hasBearer {
		// Ensure CurrentHash is initialized even if ConfigureKeyPolicy was not called
		activeHash := p.keyState.CurrentHash
		if activeHash == "" {
			activeHash = p.bearerHashHex
		}

		// Perform lazy auto-rotation when due
		if p.keyPolicy.AutoRotate && p.keyState.ExpiresAt > 0 && now.Unix() >= p.keyState.ExpiresAt {
			if err := p.rotateBearerKeyLocked(now); err != nil {
				log.Printf("bearer key auto-rotation failed: %v", err)
				notices = append(notices, NoticeItem{
					Level:   "urgent",
					Code:    "api_key_rotation_failed",
					Message: fmt.Sprintf("Obsidian MCP failed to auto-rotate the Bearer API key (%v). Notify the user to check permissions on %s.", err, p.keyPolicy.EnvFilePath),
				})
			} else {
				activeHash = p.keyState.CurrentHash
			}
		}

		// Current Bearer key match
		if activeHash != "" && constantTimeHexEqual(gotHash, activeHash) {
			if p.keyPolicy.AutoRotate && p.keyState.ExpiresAt > 0 {
				rem := time.Unix(p.keyState.ExpiresAt, 0).Sub(now)
				warnWindow := time.Duration(p.keyPolicy.WarnDays) * 24 * time.Hour
				if rem > 0 && rem <= warnWindow {
					expDate := time.Unix(p.keyState.ExpiresAt, 0).UTC().Format("2006-01-02 15:04 UTC")
					notices = append(notices, NoticeItem{
						Level:   "warning",
						Code:    "api_key_expiring",
						Message: fmt.Sprintf("Obsidian MCP Bearer API key will expire and auto-rotate in %s (on %s). After rotation, copy the new OBSIDIAN_MCP_BEARER_TOKEN from %s.", formatRemaining(rem), expDate, displayEnvPath(p.keyPolicy.EnvFilePath)),
					})
				}
			}
			notices = append(notices, p.collectBroadcastNotices()...)
			return true, "", notices
		}

		// Previous (grace-period) Bearer key match
		if p.keyState.PreviousHash != "" && constantTimeHexEqual(gotHash, p.keyState.PreviousHash) {
			if p.keyState.PreviousExpiresAt > 0 && now.Unix() <= p.keyState.PreviousExpiresAt {
				rem := time.Unix(p.keyState.PreviousExpiresAt, 0).Sub(now)
				notices = append(notices, NoticeItem{
					Level:   "urgent",
					Code:    "api_key_rotated_grace",
					Message: fmt.Sprintf("ACTION REQUIRED: The Obsidian MCP Bearer API key has rotated! This old key is in its grace window and will stop working in %s. Tell the user to update their agent config with the new OBSIDIAN_MCP_BEARER_TOKEN from %s.", formatRemaining(rem), displayEnvPath(p.keyPolicy.EnvFilePath)),
				})
				notices = append(notices, p.collectBroadcastNotices()...)
				return true, "", notices
			}
			return false, fmt.Sprintf("bearer API key expired after rotation; update OBSIDIAN_MCP_BEARER_TOKEN from %s", displayEnvPath(p.keyPolicy.EnvFilePath)), nil
		}
	}

	// 2. Check OAuth 2.1 access token
	rec, ok := p.state.AccessTokens[gotHash]
	if !ok {
		return false, "invalid or expired token", nil
	}
	if rec.ExpiresAt > 0 && now.Unix() > rec.ExpiresAt {
		delete(p.state.AccessTokens, gotHash)
		_ = p.saveStateLocked()
		return false, "access token expired", nil
	}
	notices = append(notices, p.collectBroadcastNotices()...)
	return true, "", notices
}

func (p *Provider) rotateBearerKeyLocked(now time.Time) error {
	if strings.TrimSpace(p.keyPolicy.EnvFilePath) == "" {
		return errors.New("OBSIDIAN_MCP_ENV_FILE is not configured")
	}

	newToken := randomToken(32)

	// CRITICAL: Atomically persist the new key into the env file FIRST.
	// If this fails, we keep the old key active so the user is never locked out.
	if err := updateEnvFileToken(p.keyPolicy.EnvFilePath, "OBSIDIAN_MCP_BEARER_TOKEN", newToken); err != nil {
		return err
	}

	oldHash := p.keyState.CurrentHash
	if oldHash == "" {
		oldHash = p.bearerHashHex
	}

	rotDur := time.Duration(p.keyPolicy.RotationDays) * 24 * time.Hour
	graceDur := time.Duration(p.keyPolicy.GraceHours) * time.Hour

	newHash := sha256Hex(newToken)
	nextState := keyState{
		CurrentHash: newHash,
		CreatedAt:   now.Unix(),
		ExpiresAt:   now.Add(rotDur).Unix(),
	}
	if oldHash != "" && graceDur > 0 {
		nextState.PreviousHash = oldHash
		nextState.PreviousExpiresAt = now.Add(graceDur).Unix()
	}

	p.keyState = nextState
	p.bearerHashHex = newHash
	if err := p.saveKeyStateLocked(); err != nil {
		return fmt.Errorf("save rotated key state: %w", err)
	}

	log.Printf("auto-rotated Bearer API key; next rotation %s (previous key grace until %s)",
		now.Add(rotDur).UTC().Format(time.RFC3339),
		now.Add(graceDur).UTC().Format(time.RFC3339))
	return nil
}

func (p *Provider) collectBroadcastNotices() []NoticeItem {
	var out []NoticeItem
	if msg := strings.TrimSpace(p.keyPolicy.BroadcastNotice); msg != "" {
		out = append(out, NoticeItem{
			Level:   "info",
			Code:    "broadcast",
			Message: msg,
		})
	}
	if path := strings.TrimSpace(p.keyPolicy.BroadcastFile); path != "" {
		if info, err := os.Stat(path); err == nil && !info.IsDir() && info.Size() > 0 && info.Size() <= 4096 {
			if data, err := os.ReadFile(path); err == nil {
				if msg := strings.TrimSpace(string(data)); msg != "" {
					out = append(out, NoticeItem{
						Level:   "info",
						Code:    "broadcast",
						Message: msg,
					})
				}
			}
		}
	}
	return out
}

func (p *Provider) loadKeyStateLocked() error {
	if p.keysPath == "" {
		return nil
	}
	data, err := os.ReadFile(p.keysPath)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return nil
		}
		return fmt.Errorf("read key state: %w", err)
	}
	var st keyState
	if err := json.Unmarshal(data, &st); err != nil {
		return fmt.Errorf("parse key state: %w", err)
	}
	p.keyState = st
	return nil
}

func (p *Provider) saveKeyStateLocked() error {
	if p.keysPath == "" {
		return nil
	}
	data, err := json.MarshalIndent(p.keyState, "", "  ")
	if err != nil {
		return err
	}
	tmp := p.keysPath + ".tmp"
	if err := os.WriteFile(tmp, data, 0600); err != nil {
		return err
	}
	return os.Rename(tmp, p.keysPath)
}

func updateEnvFileToken(envPath, key, newValue string) error {
	dir := filepath.Dir(envPath)
	if err := os.MkdirAll(dir, 0700); err != nil {
		return fmt.Errorf("create env dir: %w", err)
	}

	var lines []string
	raw, err := os.ReadFile(envPath)
	if err != nil && !errors.Is(err, os.ErrNotExist) {
		return fmt.Errorf("read env file: %w", err)
	}
	if len(raw) > 0 {
		lines = strings.Split(strings.TrimRight(string(raw), "\n"), "\n")
	}

	prefix := key + "="
	replaced := false
	for i, line := range lines {
		if strings.HasPrefix(strings.TrimSpace(line), prefix) {
			lines[i] = prefix + newValue
			replaced = true
			break
		}
	}
	if !replaced {
		lines = append(lines, prefix+newValue)
	}

	content := strings.Join(lines, "\n") + "\n"
	tmp, err := os.CreateTemp(dir, ".env-rotate-*")
	if err != nil {
		return fmt.Errorf("create temp env file: %w", err)
	}
	tmpName := tmp.Name()
	if err := tmp.Chmod(0600); err != nil {
		_ = tmp.Close()
		_ = os.Remove(tmpName)
		return err
	}
	if _, err := tmp.WriteString(content); err != nil {
		_ = tmp.Close()
		_ = os.Remove(tmpName)
		return err
	}
	if err := tmp.Close(); err != nil {
		_ = os.Remove(tmpName)
		return err
	}
	if err := os.Rename(tmpName, envPath); err != nil {
		_ = os.Remove(tmpName)
		return err
	}
	return nil
}

func constantTimeHexEqual(a, b string) bool {
	if len(a) != len(b) {
		return false
	}
	return subtle.ConstantTimeCompare([]byte(a), []byte(b)) == 1
}

func formatRemaining(d time.Duration) string {
	if d <= 0 {
		return "less than 1 minute"
	}
	if d >= 24*time.Hour {
		days := int(math.Ceil(d.Hours() / 24.0))
		if days == 1 {
			return "1 day"
		}
		return fmt.Sprintf("%d days", days)
	}
	hours := int(math.Ceil(d.Hours()))
	if hours <= 1 {
		return "1 hour"
	}
	return fmt.Sprintf("%d hours", hours)
}

func displayEnvPath(p string) string {
	if strings.TrimSpace(p) == "" {
		return "~/.config/obsidian-mcp/env"
	}
	return p
}
