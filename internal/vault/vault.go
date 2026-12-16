package vault

import (
	"bytes"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strings"
	"time"

	"gopkg.in/yaml.v3"
)

const maxNoteReadBytes = 2 * 1024 * 1024 // 2 MiB cap per markdown read

var (
	reWikiLink   = regexp.MustCompile(`(!)?\[\[([^\]|#]+)(?:#[^\]|]+)?(?:\|[^\]]+)?\]\]`)
	reInlineTag  = regexp.MustCompile(`(?:^|[\s(])#([A-Za-z][A-Za-z0-9_/-]*)`)
	reCodeFence  = regexp.MustCompile("(?s)```.*?```")
	reInlineCode = regexp.MustCompile("`[^`]*`")
)

type Reader struct {
	root string
}

func NewReader(root string) *Reader {
	return &Reader{root: filepath.Clean(root)}
}

type FolderInfo struct {
	Path      string `json:"path"`
	NoteCount int    `json:"note_count"`
}

type NoteSummary struct {
	ID          string         `json:"id,omitempty"`
	Path        string         `json:"path"`
	Title       string         `json:"title"`
	ModifiedAt  string         `json:"modified_at"`
	SizeBytes   int64          `json:"size_bytes"`
	Tags        []string       `json:"tags,omitempty"`
	Frontmatter map[string]any `json:"frontmatter,omitempty"`
}

type NoteDetail struct {
	ID          string         `json:"id,omitempty"`
	Path        string         `json:"path"`
	Title       string         `json:"title"`
	ModifiedAt  string         `json:"modified_at"`
	SizeBytes   int64          `json:"size_bytes"`
	Frontmatter map[string]any `json:"frontmatter,omitempty"`
	Tags        []string       `json:"tags,omitempty"`
	Links       []string       `json:"outgoing_links,omitempty"`
	Backlinks   []BacklinkHit  `json:"backlinks,omitempty"`
	Content     string         `json:"content"`
}

type SearchHit struct {
	ID         string   `json:"id,omitempty"`
	Path       string   `json:"path"`
	Title      string   `json:"title"`
	Score      int      `json:"score"`
	ModifiedAt string   `json:"modified_at"`
	Tags       []string `json:"tags,omitempty"`
	Snippet    string   `json:"snippet"`
}

type BacklinkHit struct {
	SourcePath string `json:"source_path"`
	Title      string `json:"title"`
	Snippet    string `json:"snippet"`
}

type TagCount struct {
	Tag   string `json:"tag"`
	Count int    `json:"count"`
}

type AttachmentInfo struct {
	Path       string `json:"path"`
	Name       string `json:"name"`
	SizeBytes  int64  `json:"size_bytes"`
	ModifiedAt string `json:"modified_at"`
	Extension  string `json:"extension"`
}

// resolveSafe ensures the path stays inside root and never touches hidden dotfiles/dirs (e.g. .obsidian).
func (r *Reader) resolveSafe(rel string) (string, error) {
	cleaned := filepath.Clean(strings.TrimSpace(rel))
	if cleaned == "." || cleaned == "" {
		return r.root, nil
	}
	if filepath.IsAbs(cleaned) || strings.HasPrefix(cleaned, "..") {
		return "", errors.New("path must be relative to the vault root")
	}
	for _, part := range strings.Split(filepath.ToSlash(cleaned), "/") {
		if strings.HasPrefix(part, ".") {
			return "", errors.New("hidden files and directories (such as .obsidian) are not accessible")
		}
	}
	full := filepath.Join(r.root, cleaned)
	relCheck, err := filepath.Rel(r.root, full)
	if err != nil || strings.HasPrefix(relCheck, "..") {
		return "", errors.New("path escapes vault root")
	}
	if real, err := filepath.EvalSymlinks(full); err == nil {
		if realRel, err := filepath.Rel(r.root, real); err != nil || strings.HasPrefix(realRel, "..") {
			return "", errors.New("symlink escapes vault root")
		}
	}
	return full, nil
}

func (r *Reader) walkMarkdown(subFolder string, fn func(relPath string, d fs.DirEntry) error) error {
	startDir, err := r.resolveSafe(subFolder)
	if err != nil {
		return err
	}
	info, err := os.Stat(startDir)
	if err != nil {
		return fmt.Errorf("folder not found: %s", subFolder)
	}
	if !info.IsDir() {
		return fmt.Errorf("not a directory: %s", subFolder)
	}

	return filepath.WalkDir(startDir, func(path string, d fs.DirEntry, err error) error {
		if err != nil {
			return nil
		}
		name := d.Name()
		if path != r.root && strings.HasPrefix(name, ".") {
			if d.IsDir() {
				return filepath.SkipDir
			}
			return nil
		}
		if d.IsDir() {
			return nil
		}
		if !strings.EqualFold(filepath.Ext(name), ".md") {
			return nil
		}
		rel, err := filepath.Rel(r.root, path)
		if err != nil {
			return nil
		}
		return fn(filepath.ToSlash(rel), d)
	})
}

func (r *Reader) ListFolders(subPath string) ([]FolderInfo, error) {
	startDir, err := r.resolveSafe(subPath)
	if err != nil {
		return nil, err
	}
	if info, err := os.Stat(startDir); err != nil || !info.IsDir() {
		return nil, fmt.Errorf("folder not found: %s", subPath)
	}

	counts := make(map[string]int)
	err = filepath.WalkDir(startDir, func(path string, d fs.DirEntry, err error) error {
		if err != nil {
			return nil
		}
		if path != r.root && strings.HasPrefix(d.Name(), ".") {
			if d.IsDir() {
				return filepath.SkipDir
			}
			return nil
		}
		rel, err := filepath.Rel(r.root, path)
		if err != nil {
			return nil
		}
		slash := filepath.ToSlash(rel)
		if d.IsDir() {
			if slash == "." {
				slash = ""
			}
			if _, ok := counts[slash]; !ok {
				counts[slash] = 0
			}
			return nil
		}
		if strings.EqualFold(filepath.Ext(d.Name()), ".md") {
			dir := filepath.ToSlash(filepath.Dir(rel))
			if dir == "." {
				dir = ""
			}
			counts[dir]++
		}
		return nil
	})
	if err != nil {
		return nil, err
	}

	out := make([]FolderInfo, 0, len(counts))
	for p, c := range counts {
		out = append(out, FolderInfo{Path: p, NoteCount: c})
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Path < out[j].Path })
	return out, nil
}

func (r *Reader) ListNotes(folder, tagFilter string, limit, offset int) ([]NoteSummary, int, error) {
	if limit <= 0 {
		limit = 50
	}
	if limit > 200 {
		limit = 200
	}
	if offset < 0 {
		offset = 0
	}
	tagFilter = normalizeTag(tagFilter)

	var all []NoteSummary
	err := r.walkMarkdown(folder, func(relPath string, d fs.DirEntry) error {
		info, err := d.Info()
		if err != nil {
			return nil
		}
		data, err := readLimited(filepath.Join(r.root, filepath.FromSlash(relPath)), maxNoteReadBytes)
		if err != nil {
			return nil
		}
		fm, body := parseFrontmatter(data)
		tags := extractTags(fm, body)
		if tagFilter != "" && !hasTag(tags, tagFilter) {
			return nil
		}
		all = append(all, NoteSummary{
			ID:          noteID(fm),
			Path:        relPath,
			Title:       noteTitle(relPath, fm),
			ModifiedAt:  info.ModTime().UTC().Format(time.RFC3339),
			SizeBytes:   info.Size(),
			Tags:        tags,
			Frontmatter: fm,
		})
		return nil
	})
	if err != nil {
		return nil, 0, err
	}

	sort.Slice(all, func(i, j int) bool {
		if all[i].ModifiedAt != all[j].ModifiedAt {
			return all[i].ModifiedAt > all[j].ModifiedAt
		}
		return all[i].Path < all[j].Path
	})

	total := len(all)
	if offset >= total {
		return []NoteSummary{}, total, nil
	}
	end := offset + limit
	if end > total {
		end = total
	}
	return all[offset:end], total, nil
}

// resolveNotePath accepts an exact relative path (with or without .md) or an Obsidian shortest-path note name.
func (r *Reader) resolveNotePath(query string) (string, error) {
	q := strings.TrimSpace(query)
	if q == "" {
		return "", errors.New("note path is required")
	}

	candidates := []string{q}
	if !strings.HasSuffix(strings.ToLower(q), ".md") {
		candidates = append(candidates, q+".md")
	}
	for _, cand := range candidates {
		full, err := r.resolveSafe(cand)
		if err != nil {
			continue
		}
		if info, err := os.Stat(full); err == nil && !info.IsDir() && strings.EqualFold(filepath.Ext(full), ".md") {
			rel, _ := filepath.Rel(r.root, full)
			return filepath.ToSlash(rel), nil
		}
	}

	// Shortest-path fallback by basename (case-insensitive)
	want := strings.TrimSuffix(strings.ToLower(filepath.Base(q)), ".md")
	var matches []string
	_ = r.walkMarkdown("", func(relPath string, d fs.DirEntry) error {
		base := strings.TrimSuffix(strings.ToLower(d.Name()), ".md")
		if base == want {
			matches = append(matches, relPath)
		}
		return nil
	})
	if len(matches) == 1 {
		return matches[0], nil
	}
	if len(matches) > 1 {
		sort.Strings(matches)
		return "", fmt.Errorf("ambiguous note name %q; matches: %s", query, strings.Join(matches, ", "))
	}
	return "", fmt.Errorf("note not found: %s", query)
}

func (r *Reader) ReadNote(noteRef string, includeBacklinks bool) (NoteDetail, error) {
	relPath, err := r.resolveNotePath(noteRef)
	if err != nil {
		return NoteDetail{}, err
	}
	full := filepath.Join(r.root, filepath.FromSlash(relPath))
	info, err := os.Stat(full)
	if err != nil {
		return NoteDetail{}, err
	}
	data, err := readLimited(full, maxNoteReadBytes)
	if err != nil {
		return NoteDetail{}, err
	}
	fm, body := parseFrontmatter(data)
	content := string(data)
	if strings.HasSuffix(strings.ToLower(relPath), ".excalidraw.md") {
		content = stripExcalidrawDrawingData(content)
	}
	detail := NoteDetail{
		ID:          noteID(fm),
		Path:        relPath,
		Title:       noteTitle(relPath, fm),
		ModifiedAt:  info.ModTime().UTC().Format(time.RFC3339),
		SizeBytes:   info.Size(),
		Frontmatter: fm,
		Tags:        extractTags(fm, body),
		Links:       extractWikiLinks(body),
		Content:     content,
	}
	if includeBacklinks {
		bl, _ := r.GetBacklinks(relPath)
		detail.Backlinks = bl
	}
	return detail, nil
}

// ReadNoteByID finds and reads the exact markdown note whose YAML frontmatter `id` matches wantID.
// Scans only the frontmatter header prefix of each file for fast, low-memory exact lookup.
func (r *Reader) ReadNoteByID(wantID string, includeBacklinks bool) (NoteDetail, error) {
	want := strings.ToLower(strings.TrimSpace(wantID))
	if want == "" {
		return NoteDetail{}, errors.New("note id is required")
	}

	var matches []string
	err := r.walkMarkdown("", func(relPath string, d fs.DirEntry) error {
		header, err := readLimited(filepath.Join(r.root, filepath.FromSlash(relPath)), 4096)
		if err != nil {
			return nil
		}
		fm, _ := parseFrontmatter(header)
		if len(fm) == 0 {
			return nil
		}
		if strings.ToLower(noteID(fm)) == want {
			matches = append(matches, relPath)
		}
		return nil
	})
	if err != nil {
		return NoteDetail{}, err
	}
	if len(matches) == 0 {
		return NoteDetail{}, fmt.Errorf("no note found with frontmatter id %q", wantID)
	}
	if len(matches) > 1 {
		sort.Strings(matches)
		return NoteDetail{}, fmt.Errorf("duplicate note id %q found in multiple notes: %s", wantID, strings.Join(matches, ", "))
	}
	return r.ReadNote(matches[0], includeBacklinks)
}

func (r *Reader) SearchNotes(query, folder, tagFilter string, limit int) ([]SearchHit, error) {
	q := strings.TrimSpace(query)
	if q == "" {
		return nil, errors.New("search query is required")
	}
	if limit <= 0 {
		limit = 20
	}
	if limit > 100 {
		limit = 100
	}
	tagFilter = normalizeTag(tagFilter)

	qLower := strings.ToLower(q)
	terms := strings.Fields(qLower)

	var hits []SearchHit
	err := r.walkMarkdown(folder, func(relPath string, d fs.DirEntry) error {
		info, err := d.Info()
		if err != nil {
			return nil
		}
		data, err := readLimited(filepath.Join(r.root, filepath.FromSlash(relPath)), maxNoteReadBytes)
		if err != nil {
			return nil
		}
		fm, body := parseFrontmatter(data)
		tags := extractTags(fm, body)
		if tagFilter != "" && !hasTag(tags, tagFilter) {
			return nil
		}

		title := noteTitle(relPath, fm)
		titleLower := strings.ToLower(title)
		pathLower := strings.ToLower(relPath)
		contentLower := strings.ToLower(string(data))

		score := 0
		if strings.Contains(titleLower, qLower) {
			score += 50
		}
		if strings.Contains(pathLower, qLower) {
			score += 20
		}
		if strings.Contains(contentLower, qLower) {
			score += 30
		}

		matchedTerms := 0
		for _, t := range terms {
			tScore := 0
			if strings.Contains(titleLower, t) {
				tScore += 15
			}
			if c := strings.Count(contentLower, t); c > 0 {
				if c > 10 {
					c = 10
				}
				tScore += c * 3
			}
			if tScore > 0 {
				matchedTerms++
				score += tScore
			}
		}

		if score == 0 || (len(terms) > 1 && matchedTerms == 0) {
			return nil
		}
		if matchedTerms == len(terms) && len(terms) > 1 {
			score += 25
		}

		hits = append(hits, SearchHit{
			ID:         noteID(fm),
			Path:       relPath,
			Title:      title,
			Score:      score,
			ModifiedAt: info.ModTime().UTC().Format(time.RFC3339),
			Tags:       tags,
			Snippet:    makeSnippet(body, qLower, terms),
		})
		return nil
	})
	if err != nil {
		return nil, err
	}

	sort.Slice(hits, func(i, j int) bool {
		if hits[i].Score != hits[j].Score {
			return hits[i].Score > hits[j].Score
		}
		return hits[i].ModifiedAt > hits[j].ModifiedAt
	})
	if len(hits) > limit {
		hits = hits[:limit]
	}
	return hits, nil
}

func (r *Reader) QueryFrontmatter(field, value, folder string, limit int) ([]NoteSummary, error) {
	field = strings.TrimSpace(field)
	if field == "" {
		return nil, errors.New("frontmatter field is required")
	}
	if limit <= 0 {
		limit = 50
	}
	if limit > 200 {
		limit = 200
	}
	wantVal := strings.ToLower(strings.TrimSpace(value))

	var results []NoteSummary
	err := r.walkMarkdown(folder, func(relPath string, d fs.DirEntry) error {
		info, err := d.Info()
		if err != nil {
			return nil
		}
		data, err := readLimited(filepath.Join(r.root, filepath.FromSlash(relPath)), maxNoteReadBytes)
		if err != nil {
			return nil
		}
		fm, body := parseFrontmatter(data)
		if len(fm) == 0 {
			return nil
		}
		rawVal, ok := fm[field]
		if !ok {
			return nil
		}
		if wantVal != "" && !matchesFrontmatterValue(rawVal, wantVal) {
			return nil
		}
		results = append(results, NoteSummary{
			ID:          noteID(fm),
			Path:        relPath,
			Title:       noteTitle(relPath, fm),
			ModifiedAt:  info.ModTime().UTC().Format(time.RFC3339),
			SizeBytes:   info.Size(),
			Tags:        extractTags(fm, body),
			Frontmatter: fm,
		})
		return nil
	})
	if err != nil {
		return nil, err
	}

	sort.Slice(results, func(i, j int) bool { return results[i].ModifiedAt > results[j].ModifiedAt })
	if len(results) > limit {
		results = results[:limit]
	}
	return results, nil
}

func (r *Reader) GetBacklinks(noteRef string) ([]BacklinkHit, error) {
	targetRel, err := r.resolveNotePath(noteRef)
	if err != nil {
		return nil, err
	}
	targetNoExt := strings.ToLower(strings.TrimSuffix(targetRel, ".md"))
	targetBase := strings.ToLower(strings.TrimSuffix(filepath.Base(targetRel), ".md"))

	var hits []BacklinkHit
	err = r.walkMarkdown("", func(relPath string, d fs.DirEntry) error {
		if relPath == targetRel {
			return nil
		}
		data, err := readLimited(filepath.Join(r.root, filepath.FromSlash(relPath)), maxNoteReadBytes)
		if err != nil {
			return nil
		}
		fm, body := parseFrontmatter(data)
		lines := strings.Split(body, "\n")
		for _, line := range lines {
			matches := reWikiLink.FindAllStringSubmatch(line, -1)
			for _, m := range matches {
				linkTarget := strings.ToLower(strings.TrimSuffix(strings.TrimSpace(m[2]), ".md"))
				if linkTarget == targetNoExt || linkTarget == targetBase {
					snippet := strings.TrimSpace(line)
					if len(snippet) > 180 {
						snippet = snippet[:180] + "..."
					}
					hits = append(hits, BacklinkHit{
						SourcePath: relPath,
						Title:      noteTitle(relPath, fm),
						Snippet:    snippet,
					})
					return nil
				}
			}
		}
		return nil
	})
	if err != nil {
		return nil, err
	}
	sort.Slice(hits, func(i, j int) bool { return hits[i].SourcePath < hits[j].SourcePath })
	return hits, nil
}

func (r *Reader) ListTags() ([]TagCount, error) {
	counts := make(map[string]int)
	err := r.walkMarkdown("", func(relPath string, d fs.DirEntry) error {
		data, err := readLimited(filepath.Join(r.root, filepath.FromSlash(relPath)), maxNoteReadBytes)
		if err != nil {
			return nil
		}
		fm, body := parseFrontmatter(data)
		for _, tag := range extractTags(fm, body) {
			counts[tag]++
		}
		return nil
	})
	if err != nil {
		return nil, err
	}

	out := make([]TagCount, 0, len(counts))
	for t, c := range counts {
		out = append(out, TagCount{Tag: t, Count: c})
	}
	sort.Slice(out, func(i, j int) bool {
		if out[i].Count != out[j].Count {
			return out[i].Count > out[j].Count
		}
		return out[i].Tag < out[j].Tag
	})
	return out, nil
}

func (r *Reader) ListAttachments(folder string, limit int) ([]AttachmentInfo, error) {
	if strings.TrimSpace(folder) == "" {
		folder = "Inbox/attachments"
	}
	if limit <= 0 {
		limit = 50
	}
	if limit > 200 {
		limit = 200
	}
	startDir, err := r.resolveSafe(folder)
	if err != nil {
		return nil, err
	}
	info, err := os.Stat(startDir)
	if err != nil || !info.IsDir() {
		return nil, fmt.Errorf("folder not found: %s", folder)
	}

	var out []AttachmentInfo
	err = filepath.WalkDir(startDir, func(path string, d fs.DirEntry, err error) error {
		if err != nil {
			return nil
		}
		if path != r.root && strings.HasPrefix(d.Name(), ".") {
			if d.IsDir() {
				return filepath.SkipDir
			}
			return nil
		}
		if d.IsDir() || strings.EqualFold(filepath.Ext(d.Name()), ".md") {
			return nil
		}
		fi, err := d.Info()
		if err != nil {
			return nil
		}
		rel, _ := filepath.Rel(r.root, path)
		out = append(out, AttachmentInfo{
			Path:       filepath.ToSlash(rel),
			Name:       d.Name(),
			SizeBytes:  fi.Size(),
			ModifiedAt: fi.ModTime().UTC().Format(time.RFC3339),
			Extension:  strings.ToLower(strings.TrimPrefix(filepath.Ext(d.Name()), ".")),
		})
		return nil
	})
	if err != nil {
		return nil, err
	}
	sort.Slice(out, func(i, j int) bool { return out[i].ModifiedAt > out[j].ModifiedAt })
	if len(out) > limit {
		out = out[:limit]
	}
	return out, nil
}

func readLimited(path string, maxBytes int64) ([]byte, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	buf := make([]byte, 0, 4096)
	tmp := make([]byte, 4096)
	var total int64
	for {
		n, err := f.Read(tmp)
		if n > 0 {
			total += int64(n)
			if total > maxBytes {
				buf = append(buf, tmp[:n-int(total-maxBytes)]...)
				return buf, nil
			}
			buf = append(buf, tmp[:n]...)
		}
		if err != nil {
			break
		}
	}
	return buf, nil
}

func parseFrontmatter(data []byte) (map[string]any, string) {
	trimmed := bytes.TrimPrefix(data, []byte("\xef\xbb\xbf"))
	if !bytes.HasPrefix(trimmed, []byte("---\n")) && !bytes.HasPrefix(trimmed, []byte("---\r\n")) {
		return nil, string(trimmed)
	}
	rest := trimmed[4:]
	if bytes.HasPrefix(trimmed, []byte("---\r\n")) {
		rest = trimmed[5:]
	}
	idx := bytes.Index(rest, []byte("\n---"))
	if idx == -1 {
		return nil, string(trimmed)
	}
	yamlBlock := rest[:idx]
	after := rest[idx+4:]
	if bytes.HasPrefix(after, []byte("\r\n")) {
		after = after[2:]
	} else if bytes.HasPrefix(after, []byte("\n")) {
		after = after[1:]
	}

	var fm map[string]any
	if err := yaml.Unmarshal(yamlBlock, &fm); err != nil {
		return nil, string(trimmed)
	}
	normalizeYAMLValues(fm)
	return fm, string(after)
}

func normalizeYAMLValues(m map[string]any) {
	for k, v := range m {
		if t, ok := v.(time.Time); ok {
			m[k] = t.Format("2006-01-02")
		}
	}
}

func noteTitle(relPath string, fm map[string]any) string {
	if fm != nil {
		if t, ok := fm["title"].(string); ok && strings.TrimSpace(t) != "" {
			return strings.TrimSpace(t)
		}
	}
	return strings.TrimSuffix(filepath.Base(relPath), filepath.Ext(relPath))
}

func noteID(fm map[string]any) string {
	if fm == nil {
		return ""
	}
	for _, key := range []string{"id", "ID", "Id"} {
		if raw, ok := fm[key]; ok && raw != nil {
			s := strings.TrimSpace(fmt.Sprint(raw))
			if s != "" && s != "<nil>" {
				return s
			}
		}
	}
	return ""
}

func normalizeTag(tag string) string {
	return strings.ToLower(strings.TrimPrefix(strings.TrimSpace(tag), "#"))
}

func extractTags(fm map[string]any, body string) []string {
	seen := make(map[string]struct{})
	add := func(t string) {
		t = normalizeTag(t)
		if t != "" {
			seen[t] = struct{}{}
		}
	}

	if fm != nil {
		for _, key := range []string{"tags", "tag"} {
			if raw, ok := fm[key]; ok {
				switch v := raw.(type) {
				case string:
					for _, part := range strings.FieldsFunc(v, func(r rune) bool { return r == ',' || r == ' ' }) {
						add(part)
					}
				case []any:
					for _, item := range v {
						if s, ok := item.(string); ok {
							add(s)
						}
					}
				}
			}
		}
	}

	cleaned := reCodeFence.ReplaceAllString(body, "")
	cleaned = reInlineCode.ReplaceAllString(cleaned, "")
	for _, m := range reInlineTag.FindAllStringSubmatch(cleaned, -1) {
		add(m[1])
	}

	if len(seen) == 0 {
		return nil
	}
	out := make([]string, 0, len(seen))
	for t := range seen {
		out = append(out, t)
	}
	sort.Strings(out)
	return out
}

func hasTag(tags []string, want string) bool {
	for _, t := range tags {
		if t == want || strings.HasPrefix(t, want+"/") {
			return true
		}
	}
	return false
}

func extractWikiLinks(body string) []string {
	seen := make(map[string]struct{})
	var out []string
	for _, m := range reWikiLink.FindAllStringSubmatch(body, -1) {
		target := strings.TrimSpace(m[2])
		if target == "" {
			continue
		}
		if _, ok := seen[target]; !ok {
			seen[target] = struct{}{}
			out = append(out, target)
		}
	}
	return out
}

func matchesFrontmatterValue(raw any, wantLower string) bool {
	switch v := raw.(type) {
	case string:
		return strings.Contains(strings.ToLower(v), wantLower)
	case bool:
		return fmt.Sprintf("%t", v) == wantLower
	case int, int64, float64:
		return strings.ToLower(fmt.Sprintf("%v", v)) == wantLower
	case []any:
		for _, item := range v {
			if matchesFrontmatterValue(item, wantLower) {
				return true
			}
		}
	}
	return false
}

func makeSnippet(body, qLower string, terms []string) string {
	compact := strings.Join(strings.Fields(body), " ")
	if compact == "" {
		return ""
	}
	lower := strings.ToLower(compact)
	idx := strings.Index(lower, qLower)
	if idx == -1 {
		for _, t := range terms {
			if i := strings.Index(lower, t); i != -1 {
				idx = i
				break
			}
		}
	}
	if idx == -1 {
		if len(compact) > 200 {
			return compact[:200] + "..."
		}
		return compact
	}
	start := idx - 70
	if start < 0 {
		start = 0
	}
	end := idx + 150
	if end > len(compact) {
		end = len(compact)
	}
	snippet := compact[start:end]
	if start > 0 {
		snippet = "..." + snippet
	}
	if end < len(compact) {
		snippet = snippet + "..."
	}
	return snippet
}
