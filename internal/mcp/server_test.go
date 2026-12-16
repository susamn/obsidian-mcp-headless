package mcp

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"obsidian-mcp/internal/auth"
	"obsidian-mcp/internal/inbox"
	"obsidian-mcp/internal/vault"
)

func TestMCPStreamableHTTPFlow(t *testing.T) {
	vaultDir := t.TempDir()
	stateDir := t.TempDir()
	_ = os.WriteFile(filepath.Join(vaultDir, "Dashboard.md"), []byte("---\nid: q7x0\n---\n# Home\nWelcome to vault.\n"), 0644)
	_ = os.MkdirAll(filepath.Join(vaultDir, "Inbox/attachments"), 0755)
	_ = os.WriteFile(filepath.Join(vaultDir, "Inbox/attachments/pic.png"), []byte{0x89, 'P', 'N', 'G', 0x0d, 0x0a, 0x1a, 0x0a, 0x00, 0x00, 0x00, 0x0d}, 0644)

	srv := NewServer(vault.NewReader(vaultDir), inbox.NewWriter(vaultDir, stateDir, 2*1024*1024, 10*1024*1024))

	// Initialize
	rec := postJSON(srv, `{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2025-03-26"}}`)
	if rec.Code != http.StatusOK || rec.Header().Get("Mcp-Session-Id") == "" {
		t.Fatalf("initialize failed: code=%d session=%q body=%s", rec.Code, rec.Header().Get("Mcp-Session-Id"), rec.Body.String())
	}

	// Tools list
	rec = postJSON(srv, `{"jsonrpc":"2.0","id":2,"method":"tools/list"}`)
	if rec.Code != http.StatusOK {
		t.Fatalf("tools/list failed: %d", rec.Code)
	}
	var listResp struct {
		Result struct {
			Tools []toolDefinition `json:"tools"`
		} `json:"result"`
	}
	_ = json.Unmarshal(rec.Body.Bytes(), &listResp)
	if len(listResp.Result.Tools) != 20 {
		t.Fatalf("expected 20 tools, got %d", len(listResp.Result.Tools))
	}

	// Read note by exact frontmatter id
	rec = postJSON(srv, `{"jsonrpc":"2.0","id":25,"method":"tools/call","params":{"name":"read_note_by_id","arguments":{"id":"q7x0"}}}`)
	if rec.Code != http.StatusOK || !strings.Contains(rec.Body.String(), "Welcome to vault.") || !strings.Contains(rec.Body.String(), "q7x0") {
		t.Fatalf("read_note_by_id failed: %d %s", rec.Code, rec.Body.String())
	}

	// Read image returns native MCP image content block
	rec = postJSON(srv, `{"jsonrpc":"2.0","id":5,"method":"tools/call","params":{"name":"read_image","arguments":{"path":"pic.png"}}}`)
	if rec.Code != http.StatusOK || !strings.Contains(rec.Body.String(), `"type":"image"`) || !strings.Contains(rec.Body.String(), `"mimeType":"image/png"`) {
		t.Fatalf("read_image MCP block failed: %d %s", rec.Code, rec.Body.String())
	}

	// Read note
	rec = postJSON(srv, `{"jsonrpc":"2.0","id":3,"method":"tools/call","params":{"name":"read_note","arguments":{"path":"Dashboard"}}}`)
	if rec.Code != http.StatusOK || !strings.Contains(rec.Body.String(), "Welcome to vault.") {
		t.Fatalf("read_note failed: %d %s", rec.Code, rec.Body.String())
	}

	// Create inbox note
	rec = postJSON(srv, `{"jsonrpc":"2.0","id":4,"method":"tools/call","params":{"name":"create_inbox_note","arguments":{"content_type":"clipping","title":"MCP Spec","content":"Great spec.","source_url":"https://modelcontextprotocol.io"}}}`)
	if rec.Code != http.StatusOK || !strings.Contains(rec.Body.String(), "Inbox/Clippings/MCP Spec.md") {
		t.Fatalf("create_inbox_note failed: %d %s", rec.Code, rec.Body.String())
	}
	// Verify notice injection inside MCP tool response payload
	req := httptest.NewRequest(http.MethodPost, "/mcp", strings.NewReader(`{"jsonrpc":"2.0","id":6,"method":"tools/call","params":{"name":"read_note","arguments":{"path":"Dashboard"}}}`))
	req = req.WithContext(auth.WithNotices(req.Context(), []auth.NoticeItem{
		{Level: "warning", Code: "api_key_expiring", Message: "Key expires in 3 days"},
	}))
	rec = httptest.NewRecorder()
	srv.ServeHTTP(rec, req)
	var toolResp struct {
		Result struct {
			Content []struct {
				Text string `json:"text"`
			} `json:"content"`
		} `json:"result"`
	}
	_ = json.Unmarshal(rec.Body.Bytes(), &toolResp)
	if rec.Code != http.StatusOK || len(toolResp.Result.Content) == 0 || !strings.Contains(toolResp.Result.Content[0].Text, `"notice"`) || !strings.Contains(toolResp.Result.Content[0].Text, "Key expires in 3 days") {
		t.Fatalf("expected notice block in MCP tool response, got %d %s", rec.Code, rec.Body.String())
	}
}

func postJSON(h http.Handler, body string) *httptest.ResponseRecorder {
	req := httptest.NewRequest(http.MethodPost, "/mcp", strings.NewReader(body))
	req.Header.Set("Content-Type", "application/json")
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	return rec
}
