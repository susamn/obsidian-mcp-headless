package config

import (
	"fmt"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"time"
)

const (
	DefaultMaxImageBytes int64 = 2 * 1024 * 1024  // 2 MiB
	DefaultMaxAudioBytes int64 = 10 * 1024 * 1024 // 10 MiB
)

type Config struct {
	VaultPath     string
	ListenAddr    string
	PublicURL     string
	StateDir      string
	BearerToken   string
	OAuthPassword string
	IdleTimeout   time.Duration
	MaxImageBytes int64
	MaxAudioBytes int64
}

func Load() (Config, error) {
	home, err := os.UserHomeDir()
	if err != nil {
		return Config{}, fmt.Errorf("resolve home dir: %w", err)
	}

	vaultPath := envOr("OBSIDIAN_VAULT_PATH", filepath.Join(home, "workspace", "docs", "obsidian"))
	absVault, err := filepath.Abs(vaultPath)
	if err != nil {
		return Config{}, fmt.Errorf("resolve vault path: %w", err)
	}
	if realVault, err := filepath.EvalSymlinks(absVault); err == nil {
		absVault = realVault
	}

	stateDir := envOr("OBSIDIAN_MCP_STATE_DIR", filepath.Join(home, ".local", "state", "obsidian-mcp"))
	listenAddr := envOr("OBSIDIAN_MCP_LISTEN", "127.0.0.1:8765")
	publicURL := strings.TrimRight(os.Getenv("OBSIDIAN_MCP_PUBLIC_URL"), "/")
	if publicURL == "" {
		publicURL = "http://" + listenAddr
	}

	idleTimeout := 5 * time.Minute
	if raw := strings.TrimSpace(os.Getenv("OBSIDIAN_MCP_IDLE_TIMEOUT")); raw != "" {
		d, err := time.ParseDuration(raw)
		if err != nil {
			return Config{}, fmt.Errorf("invalid OBSIDIAN_MCP_IDLE_TIMEOUT %q: %w", raw, err)
		}
		idleTimeout = d
	}

	maxImg, err := envInt64("OBSIDIAN_MCP_MAX_IMAGE_BYTES", DefaultMaxImageBytes)
	if err != nil {
		return Config{}, err
	}
	maxAud, err := envInt64("OBSIDIAN_MCP_MAX_AUDIO_BYTES", DefaultMaxAudioBytes)
	if err != nil {
		return Config{}, err
	}

	cfg := Config{
		VaultPath:     absVault,
		ListenAddr:    listenAddr,
		PublicURL:     publicURL,
		StateDir:      stateDir,
		BearerToken:   strings.TrimSpace(os.Getenv("OBSIDIAN_MCP_BEARER_TOKEN")),
		OAuthPassword: strings.TrimSpace(os.Getenv("OBSIDIAN_MCP_OAUTH_PASSWORD")),
		IdleTimeout:   idleTimeout,
		MaxImageBytes: maxImg,
		MaxAudioBytes: maxAud,
	}

	info, err := os.Stat(cfg.VaultPath)
	if err != nil || !info.IsDir() {
		return Config{}, fmt.Errorf("vault path %q is not an accessible directory", cfg.VaultPath)
	}

	return cfg, nil
}

func envOr(key, fallback string) string {
	if v := strings.TrimSpace(os.Getenv(key)); v != "" {
		return v
	}
	return fallback
}

func envInt64(key string, fallback int64) (int64, error) {
	raw := strings.TrimSpace(os.Getenv(key))
	if raw == "" {
		return fallback, nil
	}
	n, err := strconv.ParseInt(raw, 10, 64)
	if err != nil || n <= 0 {
		return 0, fmt.Errorf("invalid %s=%q: must be positive integer", key, raw)
	}
	return n, nil
}
