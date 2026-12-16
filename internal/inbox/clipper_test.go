package inbox

import (
	"context"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestClipURLAndTemplateAndExternalTag(t *testing.T) {
	var ts *httptest.Server
	ts = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/post":
			w.Header().Set("Content-Type", "text/html; charset=utf-8")
			_, _ = w.Write([]byte(`<!doctype html><html><head>
				<title>Distributed Systems 101</title>
				<meta name="author" content="Jane Doe">
				<meta name="description" content="Intro to consensus">
			</head><body>
				<nav>Ignore nav</nav>
				<article>
					<h1>Distributed Systems</h1>
					<p>Read this <strong>important</strong> guide.</p>
					<img src="/img/diagram.png" alt="Raft">
					<pre><code>func main() {}</code></pre>
				</article>
				<footer>Ignore footer</footer>
			</body></html>`))
		case "/img/diagram.png":
			w.Header().Set("Content-Type", "image/png")
			_, _ = w.Write(minimalPNG(256))
		default:
			w.WriteHeader(http.StatusNotFound)
		}
	}))
	defer ts.Close()

	vaultDir := t.TempDir()
	stateDir := t.TempDir()
	_ = os.MkdirAll(filepath.Join(vaultDir, "Templates"), 0755)
	_ = os.WriteFile(filepath.Join(vaultDir, "Templates/Compare.md"), []byte("---\nfoo: bar\n---\n## Comparison\n"), 0644)

	w := NewWriterWithClient(vaultDir, stateDir, 2*1024*1024, 10*1024*1024, ts.Client())

	res, err := w.ClipURL(context.Background(), ClipURLRequest{
		URL:         ts.URL + "/post",
		ContentType: "clipping",
		Notes:       "Worth reading later",
	})
	if err != nil {
		t.Fatalf("ClipURL failed: %v", err)
	}
	if !strings.HasPrefix(res.Path, "Inbox/Clippings/") {
		t.Fatalf("expected Inbox/Clippings path, got %s", res.Path)
	}
	if len(res.Attachments) != 1 {
		t.Fatalf("expected 1 localized image, got %+v", res.Attachments)
	}

	raw, _ := os.ReadFile(filepath.Join(vaultDir, filepath.FromSlash(res.Path)))
	text := string(raw)
	for _, want := range []string{"external", "clippings", "Jane Doe", "Agent Notes", "**important**", res.Attachments[0].Embed} {
		if !strings.Contains(text, want) {
			t.Fatalf("expected clipped note to contain %q, got:\n%s", want, text)
		}
	}
	if strings.Contains(text, "Ignore nav") || strings.Contains(text, "Ignore footer") {
		t.Fatalf("nav/footer should have been stripped:\n%s", text)
	}

	// Test template loading in create_inbox_note
	tRes, err := w.CreateNote(context.Background(), CreateNoteRequest{
		ContentType: "note",
		Title:       "DB Choice",
		Template:    "Compare",
		Content:     "Postgres vs SQLite",
	})
	if err != nil {
		t.Fatalf("CreateNote with template failed: %v", err)
	}
	tRaw, _ := os.ReadFile(filepath.Join(vaultDir, filepath.FromSlash(tRes.Path)))
	if !strings.Contains(string(tRaw), "## Comparison") || !strings.Contains(string(tRaw), "Postgres vs SQLite") {
		t.Fatalf("template body missing:\n%s", string(tRaw))
	}
}
