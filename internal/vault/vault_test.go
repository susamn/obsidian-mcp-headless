package vault

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func setupTestVault(t *testing.T) string {
	t.Helper()
	dir := t.TempDir()

	mustWrite := func(rel, content string) {
		full := filepath.Join(dir, filepath.FromSlash(rel))
		if err := os.MkdirAll(filepath.Dir(full), 0755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(full, []byte(content), 0644); err != nil {
			t.Fatal(err)
		}
	}

	mustWrite(".obsidian/.sync.lock/lock", "secret")
	mustWrite("Dashboard.md", "---\npinned?: true\ntags:\n  - home\n---\nLinks to [[Linux Fingerprint]] and [[Inbox/Ingest/Notes/Quick Note|Quick]].\n#overview\n")
	mustWrite("Inbox/Ingest/Articles/Linux Fingerprint.md", "---\ntracked?: true\nprogress: New\n---\nSetup fprintd on Linux.\n```\n#not-a-tag\n```\n")
	mustWrite("Inbox/Ingest/Notes/Quick Note.md", "---\nprogress: Done\n---\nRemember to check [[Dashboard]]. #ideas/mcp\n")
	mustWrite("Inbox/attachments/sample.png", "fake")

	return dir
}

func TestVaultSecurityAndReadOnly(t *testing.T) {
	root := setupTestVault(t)
	r := NewReader(root)

	if _, err := r.ReadNote(".obsidian/.sync.lock/lock", false); err == nil {
		t.Fatal("expected error reading hidden .obsidian path")
	}
	if _, err := r.ReadNote("../etc/passwd", false); err == nil {
		t.Fatal("expected error on path traversal")
	}

	folders, err := r.ListFolders("")
	if err != nil {
		t.Fatal(err)
	}
	for _, f := range folders {
		if strings.Contains(f.Path, ".obsidian") {
			t.Fatalf("hidden folder leaked: %s", f.Path)
		}
	}

	// Shortest-path lookup + backlinks
	note, err := r.ReadNote("Linux Fingerprint", true)
	if err != nil {
		t.Fatalf("read shortest-path note failed: %v", err)
	}
	if note.Path != "Inbox/Ingest/Articles/Linux Fingerprint.md" {
		t.Fatalf("unexpected path: %s", note.Path)
	}
	if len(note.Backlinks) != 1 || note.Backlinks[0].SourcePath != "Dashboard.md" {
		t.Fatalf("expected backlink from Dashboard.md, got %+v", note.Backlinks)
	}

	// Code block tag ignored
	tags, err := r.ListTags()
	if err != nil {
		t.Fatal(err)
	}
	for _, tc := range tags {
		if tc.Tag == "not-a-tag" {
			t.Fatal("code block tag should have been ignored")
		}
	}

	// Search & frontmatter query
	hits, err := r.SearchNotes("fprintd", "", "", 10)
	if err != nil || len(hits) != 1 || hits[0].Path != "Inbox/Ingest/Articles/Linux Fingerprint.md" {
		t.Fatalf("unexpected search hits: %+v err=%v", hits, err)
	}

	fmHits, err := r.QueryFrontmatter("progress", "New", "", 10)
	if err != nil || len(fmHits) != 1 {
		t.Fatalf("expected 1 progress=New note, got %+v err=%v", fmHits, err)
	}
}
