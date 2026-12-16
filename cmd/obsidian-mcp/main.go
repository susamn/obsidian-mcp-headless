package main

import (
	"context"
	"encoding/json"
	"errors"
	"log"
	"net"
	"net/http"
	"os"
	"os/signal"
	"strconv"
	"sync/atomic"
	"syscall"
	"time"

	"obsidian-mcp/internal/auth"
	"obsidian-mcp/internal/config"
	"obsidian-mcp/internal/inbox"
	"obsidian-mcp/internal/mcp"
	"obsidian-mcp/internal/vault"
)

func main() {
	log.SetFlags(log.LstdFlags | log.Lmsgprefix)
	log.SetPrefix("[obsidian-mcp] ")

	cfg, err := config.Load()
	if err != nil {
		log.Fatalf("config error: %v", err)
	}
	if cfg.BearerToken == "" && cfg.OAuthPassword == "" {
		log.Fatal("refusing to start without auth: set OBSIDIAN_MCP_BEARER_TOKEN and/or OBSIDIAN_MCP_OAUTH_PASSWORD")
	}

	authProvider, err := auth.NewProvider(cfg.PublicURL, cfg.StateDir, cfg.BearerToken, cfg.OAuthPassword)
	if err != nil {
		log.Fatalf("auth init error: %v", err)
	}
	if err := authProvider.ConfigureKeyPolicy(auth.KeyPolicy{
		AutoRotate:      cfg.KeyAutoRotate,
		RotationDays:    cfg.KeyRotationDays,
		WarnDays:        cfg.KeyWarnDays,
		GraceHours:      cfg.KeyGraceHours,
		EnvFilePath:     cfg.EnvFilePath,
		BroadcastNotice: cfg.BroadcastNotice,
		BroadcastFile:   cfg.BroadcastFile,
	}); err != nil {
		log.Fatalf("key policy init error: %v", err)
	}

	vaultReader := vault.NewReader(cfg.VaultPath)
	inboxWriter := inbox.NewWriter(cfg.VaultPath, cfg.StateDir, cfg.MaxImageBytes, cfg.MaxAudioBytes)
	mcpServer := mcp.NewServer(vaultReader, inboxWriter)

	mux := http.NewServeMux()
	mux.HandleFunc("/health", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(map[string]string{"status": "ok"})
	})
	authProvider.RegisterRoutes(mux)
	mux.Handle("/mcp", authProvider.Middleware(mcpServer))

	var inFlight atomic.Int64
	var lastActivity atomic.Int64
	lastActivity.Store(time.Now().UnixNano())

	handler := withCORS(withActivityTracker(mux, &inFlight, &lastActivity))

	ln, socketActivated, err := listenSocketOrTCP(cfg.ListenAddr)
	if err != nil {
		log.Fatalf("listen error: %v", err)
	}

	srv := &http.Server{
		Handler:           handler,
		ReadHeaderTimeout: 10 * time.Second,
		ReadTimeout:       60 * time.Second,
		WriteTimeout:      60 * time.Second,
		IdleTimeout:       60 * time.Second,
		MaxHeaderBytes:    64 * 1024,
	}

	shutdownCh := make(chan string, 1)

	sigCh := make(chan os.Signal, 1)
	signal.Notify(sigCh, syscall.SIGINT, syscall.SIGTERM)
	go func() {
		sig := <-sigCh
		shutdownCh <- "signal " + sig.String()
	}()

	// When socket-activated by systemd, exit cleanly after idle timeout so idle RAM drops to 0 MiB.
	if socketActivated && cfg.IdleTimeout > 0 {
		go func() {
			checkInterval := 30 * time.Second
			if cfg.IdleTimeout < checkInterval {
				checkInterval = cfg.IdleTimeout / 2
				if checkInterval < time.Second {
					checkInterval = time.Second
				}
			}
			ticker := time.NewTicker(checkInterval)
			defer ticker.Stop()
			for range ticker.C {
				if inFlight.Load() == 0 {
					idleFor := time.Since(time.Unix(0, lastActivity.Load()))
					if idleFor >= cfg.IdleTimeout {
						shutdownCh <- "idle timeout (" + cfg.IdleTimeout.String() + ")"
						return
					}
				}
			}
		}()
	}

	go func() {
		reason := <-shutdownCh
		log.Printf("shutting down cleanly (%s)", reason)
		ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
		defer cancel()
		_ = srv.Shutdown(ctx)
	}()

	log.Printf("ready addr=%s public=%s vault=%s socket_activated=%t idle_timeout=%s",
		ln.Addr().String(), cfg.PublicURL, cfg.VaultPath, socketActivated, cfg.IdleTimeout)

	if err := srv.Serve(ln); err != nil && !errors.Is(err, http.ErrServerClosed) {
		log.Fatalf("server error: %v", err)
	}
}

func listenSocketOrTCP(addr string) (net.Listener, bool, error) {
	if os.Getenv("LISTEN_PID") == strconv.Itoa(os.Getpid()) {
		if fds, err := strconv.Atoi(os.Getenv("LISTEN_FDS")); err == nil && fds >= 1 {
			f := os.NewFile(3, "systemd-socket")
			if f == nil {
				return nil, false, errors.New("systemd passed invalid fd 3")
			}
			ln, err := net.FileListener(f)
			_ = f.Close()
			if err != nil {
				return nil, false, err
			}
			return ln, true, nil
		}
	}
	ln, err := net.Listen("tcp", addr)
	return ln, false, err
}

func withActivityTracker(next http.Handler, inFlight, lastActivity *atomic.Int64) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		inFlight.Add(1)
		lastActivity.Store(time.Now().UnixNano())
		defer func() {
			lastActivity.Store(time.Now().UnixNano())
			inFlight.Add(-1)
		}()
		next.ServeHTTP(w, r)
	})
}

func withCORS(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		origin := r.Header.Get("Origin")
		if origin != "" {
			w.Header().Set("Access-Control-Allow-Origin", origin)
			w.Header().Set("Vary", "Origin")
		} else {
			w.Header().Set("Access-Control-Allow-Origin", "*")
		}
		w.Header().Set("Access-Control-Allow-Methods", "GET, POST, DELETE, OPTIONS")
		w.Header().Set("Access-Control-Allow-Headers", "Authorization, Content-Type, Accept, Mcp-Session-Id, MCP-Protocol-Version")
		w.Header().Set("Access-Control-Expose-Headers", "Mcp-Session-Id, WWW-Authenticate")

		if r.Method == http.MethodOptions {
			w.WriteHeader(http.StatusNoContent)
			return
		}
		next.ServeHTTP(w, r)
	})
}
