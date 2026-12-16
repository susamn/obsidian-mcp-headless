package inbox

import (
	"bytes"
	"context"
	"encoding/base64"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func minimalPNG(padBytes int) []byte {
	hdr := []byte{0x89, 'P', 'N', 'G', 0x0d, 0x0a, 0x1a, 0x0a, 0x00, 0x00, 0x00, 0x0d}
	if padBytes <= len(hdr) {
		return hdr
	}
	out := make([]byte, padBytes)
	copy(out, hdr)
	return out
}

func minimalWAV(padBytes int) []byte {
	hdr := []byte{'R', 'I', 'F', 'F', 0x24, 0x00, 0x00, 0x00, 'W', 'A', 'V', 'E'}
	if padBytes <= len(hdr) {
		return hdr
	}
	out := make([]byte, padBytes)
	copy(out, hdr)
	return out
}

func TestInboxRoutingAndNoOverwrite(t *testing.T) {
	vaultDir := t.TempDir()
	stateDir := t.TempDir()
	w := NewWriter(vaultDir, stateDir, 2*1024*1024, 10*1024*1024)

	cases := map[string]string{
		"clipping": "Inbox/Clippings/",
		"ingest":   "Inbox/Ingest/",
		"article":  "Inbox/Ingest/Articles/",
		"note":     "Inbox/Ingest/Notes/",
	}

	for cType, wantPrefix := range cases {
		res, err := w.CreateNote(context.Background(), CreateNoteRequest{
			ContentType: cType,
			Title:       "Test Entry",
			Content:     "Hello world.",
		})
		if err != nil {
			t.Fatalf("create %s failed: %v", cType, err)
		}
		if !strings.HasPrefix(res.Path, wantPrefix) {
			t.Fatalf("content_type=%s got path %q, want prefix %q", cType, res.Path, wantPrefix)
		}
	}

	// Duplicate title must NOT overwrite existing note
	firstPath := filepath.Join(vaultDir, "Inbox/Ingest/Notes/Test Entry.md")
	firstBytes, _ := os.ReadFile(firstPath)

	res2, err := w.CreateNote(context.Background(), CreateNoteRequest{
		ContentType: "note",
		Title:       "Test Entry",
		Content:     "Second version.",
	})
	if err != nil {
		t.Fatalf("second create failed: %v", err)
	}
	if res2.Path != "Inbox/Ingest/Notes/Test Entry-2.md" {
		t.Fatalf("expected suffixed filename, got %q", res2.Path)
	}
	afterBytes, _ := os.ReadFile(firstPath)
	if !bytes.Equal(firstBytes, afterBytes) {
		t.Fatal("existing note was modified!")
	}
}

func TestAttachmentSizeAndTypeLimits(t *testing.T) {
	vaultDir := t.TempDir()
	stateDir := t.TempDir()
	maxImg := int64(2 * 1024 * 1024)
	maxAud := int64(10 * 1024 * 1024)
	w := NewWriter(vaultDir, stateDir, maxImg, maxAud)

	// Valid small PNG
	att, err := w.SaveAttachment(context.Background(), SaveAttachmentRequest{
		Filename:   "diagram.png",
		DataBase64: base64.StdEncoding.EncodeToString(minimalPNG(1024)),
	})
	if err != nil {
		t.Fatalf("valid png failed: %v", err)
	}
	if !strings.HasPrefix(att.Path, "Inbox/attachments/") || att.Embed != "![[diagram.png]]" {
		t.Fatalf("unexpected attachment result: %+v", att)
	}

	// Oversized PNG (> 2 MiB) rejected
	_, err = w.SaveAttachment(context.Background(), SaveAttachmentRequest{
		Filename:   "huge.png",
		DataBase64: base64.StdEncoding.EncodeToString(minimalPNG(int(maxImg) + 10)),
	})
	if err == nil {
		t.Fatal("expected oversized photo to be rejected")
	}

	// Valid 3 MiB WAV audio allowed (under 10 MiB audio cap, even though > 2 MiB photo cap)
	aud, err := w.SaveAttachment(context.Background(), SaveAttachmentRequest{
		Filename:   "voice.wav",
		DataBase64: base64.StdEncoding.EncodeToString(minimalWAV(3 * 1024 * 1024)),
	})
	if err != nil {
		t.Fatalf("valid 3 MiB audio failed: %v", err)
	}
	if aud.Category != "audio" || !strings.HasPrefix(aud.Path, "Inbox/attachments/") {
		t.Fatalf("unexpected audio result: %+v", aud)
	}

	// Oversized WAV (> 10 MiB) rejected
	_, err = w.SaveAttachment(context.Background(), SaveAttachmentRequest{
		Filename:   "huge.wav",
		DataBase64: base64.StdEncoding.EncodeToString(minimalWAV(int(maxAud) + 10)),
	})
	if err == nil {
		t.Fatal("expected oversized audio to be rejected")
	}

	// Spoofed .png containing HTML rejected
	_, err = w.SaveAttachment(context.Background(), SaveAttachmentRequest{
		Filename:   "evil.png",
		DataBase64: base64.StdEncoding.EncodeToString([]byte("<html><script>alert(1)</script></html>")),
	})
	if err == nil {
		t.Fatal("expected spoofed HTML file to be rejected")
	}
}

func TestArticleImageAutoDownloadAndRewrite(t *testing.T) {
	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/ok.png":
			w.Header().Set("Content-Type", "image/png")
			_, _ = w.Write(minimalPNG(256))
		case "/big.png":
			w.Header().Set("Content-Type", "image/png")
			_, _ = w.Write(minimalPNG(2048)) // exceeds test 1024B cap
		default:
			w.WriteHeader(http.StatusNotFound)
		}
	}))
	defer ts.Close()

	vaultDir := t.TempDir()
	stateDir := t.TempDir()
	w := NewWriterWithClient(vaultDir, stateDir, 1024, 4096, ts.Client())

	res, err := w.CreateNote(context.Background(), CreateNoteRequest{
		ContentType: "article",
		Title:       "Go Systems",
		SourceURL:   "https://example.com/go",
		Content:     "Intro\n\n![ok](" + ts.URL + "/ok.png)\n\n![big](" + ts.URL + "/big.png)\n",
	})
	if err != nil {
		t.Fatalf("create article failed: %v", err)
	}
	if len(res.Attachments) != 1 {
		t.Fatalf("expected 1 downloaded attachment, got %+v", res.Attachments)
	}
	if len(res.Warnings) != 1 {
		t.Fatalf("expected 1 warning for oversized image, got %+v", res.Warnings)
	}

	savedNote, _ := os.ReadFile(filepath.Join(vaultDir, filepath.FromSlash(res.Path)))
	text := string(savedNote)
	if !strings.Contains(text, res.Attachments[0].Embed) {
		t.Fatalf("expected note to contain wikilink %s, got:\n%s", res.Attachments[0].Embed, text)
	}
	if !strings.Contains(text, ts.URL+"/big.png") {
		t.Fatalf("expected oversized image link to remain intact, got:\n%s", text)
	}
}

func TestSSRFIPBlocking(t *testing.T) {
	blocked := []string{"127.0.0.1", "10.0.0.1", "172.16.5.4", "192.168.1.10", "100.112.82.34", "169.254.169.254", "::1", "fc00::1"}
	for _, s := range blocked {
		if !isBlockedIP(net.ParseIP(s)) {
			t.Fatalf("expected IP %s to be blocked", s)
		}
	}
	if isBlockedIP(net.ParseIP("93.184.216.34")) {
		t.Fatal("expected public IP 93.184.216.34 to be allowed")
	}
}
