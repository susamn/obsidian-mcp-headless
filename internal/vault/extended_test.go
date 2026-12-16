package vault

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestExtendedVaultTools(t *testing.T) {
	root := setupTestVault(t)

	// Add Navigate.md, Templates/Compare.md, an Excalidraw note, a multi-section note with tasks, and a real PNG
	mustWrite := func(rel string, data []byte) {
		full := filepath.Join(root, filepath.FromSlash(rel))
		_ = os.MkdirAll(filepath.Dir(full), 0755)
		if err := os.WriteFile(full, data, 0644); err != nil {
			t.Fatal(err)
		}
	}

	mustWrite("Navigate.md", []byte("Use #VIP and #external tags.\n"))
	mustWrite("Templates/Compare.md", []byte("---\ntags:\n  - template\n---\n## Pros\n## Cons\n"))
	mustWrite("Excalidraw/Arch.excalidraw.md", []byte("# Text Elements\nKafka -> Consumer\n%%\n# Drawing\n```compressed-json\nHUGEBLOB\n```\n%%\n## Drawing\nSECRETJSON\n"))
	mustWrite("Learn/Go.md", []byte("# Overview\nIntro text.\n## Concurrency\n- [ ] Learn channels\n- [x] Learn goroutines\n## Memory\nKeep RSS low.\n"))
	mustWrite("Inbox/attachments/real.png", []byte{0x89, 'P', 'N', 'G', 0x0d, 0x0a, 0x1a, 0x0a, 0x00, 0x00, 0x00, 0x0d})

	r := NewReader(root)

	// 1. Vault overview
	ov, err := r.GetVaultOverview()
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(ov.NavigationNote, "#VIP") || len(ov.Templates) != 1 || ov.Templates[0] != "Compare" {
		t.Fatalf("unexpected overview: %+v", ov)
	}

	// 2. Excalidraw stripped
	ex, err := r.ReadNote("Excalidraw/Arch.excalidraw.md", false)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(ex.Content, "Kafka -> Consumer") || strings.Contains(ex.Content, "HUGEBLOB") || strings.Contains(ex.Content, "SECRETJSON") {
		t.Fatalf("excalidraw drawing JSON not properly stripped:\n%s", ex.Content)
	}

	// 3. Batch read
	batch, err := r.ReadNotesBatch([]string{"Dashboard", "Learn/Go.md", "DoesNotExist"}, 50)
	if err != nil || len(batch) != 3 || batch[2].Error == "" || !batch[0].Truncated {
		t.Fatalf("unexpected batch result: %+v err=%v", batch, err)
	}

	// 4. Outline & Section
	outline, err := r.GetNoteOutline("Learn/Go.md")
	if err != nil || len(outline.Headings) != 3 {
		t.Fatalf("expected 3 headings, got %+v err=%v", outline, err)
	}
	sec, err := r.ReadSection("Learn/Go.md", "Concurrency")
	if err != nil || !strings.Contains(sec.Content, "Learn channels") || strings.Contains(sec.Content, "Keep RSS low") {
		t.Fatalf("unexpected section: %+v err=%v", sec, err)
	}

	// 5. Tasks
	openTasks, err := r.FindTasks("open", "Learn", "", 20)
	if err != nil || len(openTasks) != 1 || openTasks[0].Text != "Learn channels" {
		t.Fatalf("unexpected open tasks: %+v err=%v", openTasks, err)
	}

	// 6. Graph
	g, err := r.GetNoteGraph("Dashboard", 2)
	if err != nil || len(g.Neighbors) < 2 {
		t.Fatalf("expected graph neighbors, got %+v err=%v", g, err)
	}

	// 7. Templates
	tpls, err := r.ListTemplates()
	if err != nil || len(tpls) != 1 || tpls[0].Name != "Compare" {
		t.Fatalf("unexpected templates: %+v err=%v", tpls, err)
	}

	// 8. ReadImage
	img, err := r.ReadImage("real.png", 1024*1024)
	if err != nil || img.MimeType != "image/png" || img.Base64 == "" {
		t.Fatalf("unexpected ReadImage result: %+v err=%v", img, err)
	}

	// 9. ReadNoteByID (exact match, case-insensitive, missing, duplicate)
	mustWrite("Learn/Exact.md", []byte("---\nid: q7x0\n---\nExact ID note.\n"))
	mustWrite("Learn/Other.md", []byte("---\nid: q7x01\n---\nLonger ID must NOT fuzzy-match q7x0.\n"))
	byID, err := r.ReadNoteByID("Q7X0", false)
	if err != nil || byID.Path != "Learn/Exact.md" || byID.ID != "q7x0" || !strings.Contains(byID.Content, "Exact ID note.") {
		t.Fatalf("ReadNoteByID exact match failed: %+v err=%v", byID, err)
	}
	if _, err := r.ReadNoteByID("missing", false); err == nil {
		t.Fatal("expected error for missing note id")
	}
	mustWrite("Learn/Dup.md", []byte("---\nid: q7x0\n---\nDuplicate.\n"))
	if _, err := r.ReadNoteByID("q7x0", false); err == nil || !strings.Contains(err.Error(), "duplicate") {
		t.Fatalf("expected duplicate id error, got %v", err)
	}
}
