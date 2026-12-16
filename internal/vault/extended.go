package vault

import (
	"bytes"
	"encoding/base64"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"strings"
)

const (
	maxBatchNotes       = 10
	defaultBatchChars   = 8000
	defaultMaxReadImage = 2 * 1024 * 1024 // 2 MiB
)

var (
	reHeadingLine      = regexp.MustCompile(`^(#{1,6})\s+(.+?)\s*#*$`)
	reExcalidrawBlock  = regexp.MustCompile(`(?s)##\s+Drawing\s*\n.*$`)
	reObsidianComment  = regexp.MustCompile(`(?s)%%.*?%%`)
)

type BatchNoteItem struct {
	Path        string         `json:"path"`
	Title       string         `json:"title,omitempty"`
	Frontmatter map[string]any `json:"frontmatter,omitempty"`
	Tags        []string       `json:"tags,omitempty"`
	Content     string         `json:"content,omitempty"`
	Truncated   bool           `json:"truncated,omitempty"`
	Error       string         `json:"error,omitempty"`
}

type OutlineHeading struct {
	Level     int    `json:"level"`
	Text      string `json:"text"`
	Line      int    `json:"line"`
	CharCount int    `json:"char_count"`
}

type NoteOutline struct {
	Path        string           `json:"path"`
	Title       string           `json:"title"`
	TotalLines  int              `json:"total_lines"`
	TotalChars  int              `json:"total_chars"`
	Frontmatter map[string]any   `json:"frontmatter,omitempty"`
	Headings    []OutlineHeading `json:"headings"`
}

type SectionResult struct {
	Path      string `json:"path"`
	Heading   string `json:"heading"`
	Level     int    `json:"level"`
	StartLine int    `json:"start_line"`
	EndLine   int    `json:"end_line"`
	Content   string `json:"content"`
}

type ImageData struct {
	Path      string `json:"path"`
	Filename  string `json:"filename"`
	MimeType  string `json:"mime_type"`
	SizeBytes int64  `json:"size_bytes"`
	Base64    string `json:"-"`
}

func stripExcalidrawDrawingData(content string) string {
	cleaned := reExcalidrawBlock.ReplaceAllString(content, "## Drawing\n\n*(Excalidraw binary/JSON drawing data omitted for brevity)*\n")
	cleaned = reObsidianComment.ReplaceAllString(cleaned, "")
	return strings.TrimSpace(cleaned) + "\n"
}

func (r *Reader) ReadNotesBatch(paths []string, maxChars int) ([]BatchNoteItem, error) {
	if len(paths) == 0 {
		return nil, errors.New("paths array is required")
	}
	if len(paths) > maxBatchNotes {
		paths = paths[:maxBatchNotes]
	}
	if maxChars <= 0 {
		maxChars = defaultBatchChars
	}
	if maxChars > 50000 {
		maxChars = 50000
	}

	out := make([]BatchNoteItem, 0, len(paths))
	for _, p := range paths {
		detail, err := r.ReadNote(p, false)
		if err != nil {
			out = append(out, BatchNoteItem{Path: p, Error: err.Error()})
			continue
		}
		content := detail.Content
		truncated := false
		if len(content) > maxChars {
			content = content[:maxChars] + "\n...[truncated]..."
			truncated = true
		}
		out = append(out, BatchNoteItem{
			Path:        detail.Path,
			Title:       detail.Title,
			Frontmatter: detail.Frontmatter,
			Tags:        detail.Tags,
			Content:     content,
			Truncated:   truncated,
		})
	}
	return out, nil
}

func (r *Reader) GetNoteOutline(noteRef string) (NoteOutline, error) {
	detail, err := r.ReadNote(noteRef, false)
	if err != nil {
		return NoteOutline{}, err
	}
	lines := strings.Split(detail.Content, "\n")
	var headings []OutlineHeading
	inFence := false

	for i, line := range lines {
		trimmed := strings.TrimSpace(line)
		if strings.HasPrefix(trimmed, "```") {
			inFence = !inFence
			continue
		}
		if inFence {
			continue
		}
		if m := reHeadingLine.FindStringSubmatch(trimmed); len(m) == 3 {
			headings = append(headings, OutlineHeading{
				Level: len(m[1]),
				Text:  strings.TrimSpace(m[2]),
				Line:  i + 1,
			})
		}
	}

	// Estimate char count of each heading's immediate section
	for i := range headings {
		startLine := headings[i].Line - 1
		endLine := len(lines)
		for j := i + 1; j < len(headings); j++ {
			if headings[j].Level <= headings[i].Level {
				endLine = headings[j].Line - 1
				break
			}
		}
		chars := 0
		for k := startLine; k < endLine; k++ {
			chars += len(lines[k]) + 1
		}
		headings[i].CharCount = chars
	}

	return NoteOutline{
		Path:        detail.Path,
		Title:       detail.Title,
		TotalLines:  len(lines),
		TotalChars:  len(detail.Content),
		Frontmatter: detail.Frontmatter,
		Headings:    headings,
	}, nil
}

func (r *Reader) ReadSection(noteRef, heading string) (SectionResult, error) {
	want := strings.ToLower(strings.TrimSpace(strings.TrimLeft(heading, "# ")))
	if want == "" {
		return SectionResult{}, errors.New("heading is required")
	}
	detail, err := r.ReadNote(noteRef, false)
	if err != nil {
		return SectionResult{}, err
	}

	lines := strings.Split(detail.Content, "\n")
	inFence := false
	startIdx := -1
	startLevel := 0
	matchedText := ""

	// First pass: exact case-insensitive heading match; second pass: substring match
	for pass := 0; pass < 2 && startIdx == -1; pass++ {
		inFence = false
		for i, line := range lines {
			trimmed := strings.TrimSpace(line)
			if strings.HasPrefix(trimmed, "```") {
				inFence = !inFence
				continue
			}
			if inFence {
				continue
			}
			m := reHeadingLine.FindStringSubmatch(trimmed)
			if len(m) != 3 {
				continue
			}
			hText := strings.TrimSpace(m[2])
			hLower := strings.ToLower(hText)
			if (pass == 0 && hLower == want) || (pass == 1 && strings.Contains(hLower, want)) {
				startIdx = i
				startLevel = len(m[1])
				matchedText = hText
				break
			}
		}
	}

	if startIdx == -1 {
		return SectionResult{}, fmt.Errorf("heading %q not found in %s", heading, detail.Path)
	}

	endIdx := len(lines)
	inFence = false
	for i := startIdx + 1; i < len(lines); i++ {
		trimmed := strings.TrimSpace(lines[i])
		if strings.HasPrefix(trimmed, "```") {
			inFence = !inFence
			continue
		}
		if inFence {
			continue
		}
		if m := reHeadingLine.FindStringSubmatch(trimmed); len(m) == 3 && len(m[1]) <= startLevel {
			endIdx = i
			break
		}
	}

	return SectionResult{
		Path:      detail.Path,
		Heading:   matchedText,
		Level:     startLevel,
		StartLine: startIdx + 1,
		EndLine:   endIdx,
		Content:   strings.TrimSpace(strings.Join(lines[startIdx:endIdx], "\n")),
	}, nil
}

func (r *Reader) ReadImage(relPath string, maxBytes int64) (ImageData, error) {
	if maxBytes <= 0 {
		maxBytes = defaultMaxReadImage
	}
	full, err := r.resolveSafe(relPath)
	if err != nil {
		return ImageData{}, err
	}
	info, err := os.Stat(full)
	if err != nil {
		// Shortest-path fallback inside Inbox/attachments and attachments
		base := filepath.Base(strings.TrimSpace(relPath))
		found := ""
		for _, dir := range []string{"Inbox/attachments", "attachments", "Inbox/Ingest"} {
			cand, cErr := r.resolveSafe(filepath.Join(dir, base))
			if cErr == nil {
				if st, sErr := os.Stat(cand); sErr == nil && !st.IsDir() {
					found = cand
					info = st
					break
				}
			}
		}
		if found == "" {
			return ImageData{}, fmt.Errorf("image not found: %s", relPath)
		}
		full = found
	}
	if info.IsDir() {
		return ImageData{}, errors.New("path is a directory, not an image")
	}
	if info.Size() > maxBytes {
		return ImageData{}, fmt.Errorf("image (%d bytes) exceeds read limit of %d bytes", info.Size(), maxBytes)
	}
	data, err := os.ReadFile(full)
	if err != nil {
		return ImageData{}, err
	}
	mime, ok := sniffImageMime(data)
	if !ok {
		return ImageData{}, errors.New("file is not a supported photo/image (png, jpg, webp, gif, avif)")
	}
	rel, _ := filepath.Rel(r.root, full)
	return ImageData{
		Path:      filepath.ToSlash(rel),
		Filename:  filepath.Base(full),
		MimeType:  mime,
		SizeBytes: int64(len(data)),
		Base64:    base64.StdEncoding.EncodeToString(data),
	}, nil
}

func sniffImageMime(data []byte) (string, bool) {
	if len(data) >= 8 && bytes.Equal(data[:8], []byte{0x89, 'P', 'N', 'G', 0x0d, 0x0a, 0x1a, 0x0a}) {
		return "image/png", true
	}
	if len(data) >= 3 && data[0] == 0xff && data[1] == 0xd8 && data[2] == 0xff {
		return "image/jpeg", true
	}
	if len(data) >= 6 && (bytes.HasPrefix(data, []byte("GIF87a")) || bytes.HasPrefix(data, []byte("GIF89a"))) {
		return "image/gif", true
	}
	if len(data) >= 12 && bytes.Equal(data[:4], []byte("RIFF")) && bytes.Equal(data[8:12], []byte("WEBP")) {
		return "image/webp", true
	}
	if len(data) >= 12 && bytes.Equal(data[4:8], []byte("ftyp")) {
		brand := string(data[8:12])
		if brand == "avif" || brand == "avis" {
			return "image/avif", true
		}
	}
	return "", false
}
