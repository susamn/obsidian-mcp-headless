package inbox

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"syscall"
	"time"

	"gopkg.in/yaml.v3"
)

const (
	maxImagesPerNote = 25
	httpFetchTimeout = 20 * time.Second
)

var (
	// Hardcoded routing table matching the vault's exact Inbox layout.
	ContentFolders = map[string]string{
		"clipping": "Inbox/Clippings",
		"ingest":   "Inbox/Ingest",
		"article":  "Inbox/Ingest/Articles",
		"note":     "Inbox/Ingest/Notes",
	}

	AttachmentsFolder = "Inbox/attachments"

	reMarkdownImage = regexp.MustCompile(`!\[([^\]]*)\]\((https?://[^\s)]+)(?:\s+"[^"]*")?\)`)
	reHTMLImage     = regexp.MustCompile(`(?i)<img\b[^>]*\bsrc=["'](https?://[^"']+)["'][^>]*>`)
	reUnsafeChars   = regexp.MustCompile(`[<>:"/\\|?*\x00-\x1f]`)
	reMultiSpace    = regexp.MustCompile(`\s+`)

	cgnatCIDR = mustParseCIDR("100.64.0.0/10") // Tailscale / CGNAT
)

type Writer struct {
	vaultRoot     string
	stagingDir    string
	maxImageBytes int64
	maxAudioBytes int64
	httpClient    *http.Client
}

func NewWriter(vaultRoot, stateDir string, maxImageBytes, maxAudioBytes int64) *Writer {
	staging := filepath.Join(stateDir, "staging")
	return &Writer{
		vaultRoot:     filepath.Clean(vaultRoot),
		stagingDir:    staging,
		maxImageBytes: maxImageBytes,
		maxAudioBytes: maxAudioBytes,
		httpClient:    newSafeHTTPClient(),
	}
}

// NewWriterWithClient allows injecting a custom http.Client in tests.
func NewWriterWithClient(vaultRoot, stateDir string, maxImageBytes, maxAudioBytes int64, client *http.Client) *Writer {
	w := NewWriter(vaultRoot, stateDir, maxImageBytes, maxAudioBytes)
	if client != nil {
		w.httpClient = client
	}
	return w
}

type CreateNoteRequest struct {
	ContentType    string
	Title          string
	Content        string
	SourceURL      string
	Author         string
	Published      string
	Description    string
	Tags           []string
	Template       string
	DownloadImages *bool
}

type SavedAttachment struct {
	Path      string `json:"path"`
	Filename  string `json:"filename"`
	MediaType string `json:"media_type"`
	Category  string `json:"category"` // "image" or "audio"
	SizeBytes int64  `json:"size_bytes"`
	Embed     string `json:"embed"`
}

type CreateNoteResult struct {
	Path        string            `json:"path"`
	ContentType string            `json:"content_type"`
	Title       string            `json:"title"`
	Attachments []SavedAttachment `json:"downloaded_attachments,omitempty"`
	Warnings    []string          `json:"warnings,omitempty"`
}

func (w *Writer) CreateNote(ctx context.Context, req CreateNoteRequest) (CreateNoteResult, error) {
	cType := strings.ToLower(strings.TrimSpace(req.ContentType))
	targetRelDir, ok := ContentFolders[cType]
	if !ok {
		return CreateNoteResult{}, fmt.Errorf("invalid content_type %q: must be one of clipping, ingest, article, note", req.ContentType)
	}

	title := strings.TrimSpace(req.Title)
	if title == "" {
		return CreateNoteResult{}, errors.New("title is required")
	}

	body := strings.TrimSpace(req.Content)
	if body == "" {
		return CreateNoteResult{}, errors.New("content is required")
	}

	if tpl := strings.TrimSpace(req.Template); tpl != "" {
		tplBody, err := w.loadTemplateBody(tpl)
		if err != nil {
			return CreateNoteResult{}, err
		}
		if tplBody != "" {
			body = tplBody + "\n\n" + body
		}
	}

	// Default download_images to true so articles/clippings load locally from Inbox/attachments.
	downloadImages := true
	if req.DownloadImages != nil {
		downloadImages = *req.DownloadImages
	}

	var saved []SavedAttachment
	var warnings []string
	if downloadImages {
		body, saved, warnings = w.localizeMarkdownImages(ctx, slugify(title, 40), body)
	}

	fm := buildFrontmatter(cType, title, req)
	fmBytes, err := yaml.Marshal(fm)
	if err != nil {
		return CreateNoteResult{}, fmt.Errorf("marshal frontmatter: %w", err)
	}

	var doc bytes.Buffer
	doc.WriteString("---\n")
	doc.Write(fmBytes)
	doc.WriteString("---\n\n")
	doc.WriteString(body)
	if !strings.HasSuffix(body, "\n") {
		doc.WriteByte('\n')
	}

	targetDir := filepath.Join(w.vaultRoot, filepath.FromSlash(targetRelDir))
	baseName := sanitizeFilename(title, 120)
	createdFull, err := w.writeNewFileExclusive(targetDir, baseName, ".md", doc.Bytes())
	if err != nil {
		return CreateNoteResult{}, err
	}

	relPath, _ := filepath.Rel(w.vaultRoot, createdFull)
	return CreateNoteResult{
		Path:        filepath.ToSlash(relPath),
		ContentType: cType,
		Title:       title,
		Attachments: saved,
		Warnings:    warnings,
	}, nil
}

type SaveAttachmentRequest struct {
	Filename   string
	DataBase64 string
	SourceURL  string
}

func (w *Writer) SaveAttachment(ctx context.Context, req SaveAttachmentRequest) (SavedAttachment, error) {
	hasB64 := strings.TrimSpace(req.DataBase64) != ""
	hasURL := strings.TrimSpace(req.SourceURL) != ""
	if hasB64 == hasURL {
		return SavedAttachment{}, errors.New("provide exactly one of data_base64 or source_url")
	}

	var data []byte
	var contentTypeHint string
	var filenameHint string

	if hasB64 {
		raw := strings.TrimSpace(req.DataBase64)
		// Strip optional data URI prefix (e.g. data:image/png;base64,...)
		if idx := strings.Index(raw, ","); strings.HasPrefix(raw, "data:") && idx != -1 {
			meta := raw[5:idx]
			if semi := strings.Index(meta, ";"); semi != -1 {
				contentTypeHint = meta[:semi]
			}
			raw = raw[idx+1:]
		}
		// Reject clearly oversized base64 before decoding (audio max is 10 MiB => ~14 MB base64)
		maxB64 := ((w.maxAudioBytes + 3) / 3) * 4
		if int64(len(raw)) > maxB64+64 {
			return SavedAttachment{}, fmt.Errorf("attachment exceeds maximum allowed size (max %d bytes for audio, %d bytes for images)", w.maxAudioBytes, w.maxImageBytes)
		}
		decoded, err := base64.StdEncoding.DecodeString(raw)
		if err != nil {
			decoded, err = base64.RawStdEncoding.DecodeString(raw)
			if err != nil {
				return SavedAttachment{}, fmt.Errorf("invalid base64 data: %w", err)
			}
		}
		data = decoded
		filenameHint = req.Filename
	} else {
		// Stream with hard cap at maxAudioBytes; per-category limit checked immediately after sniffing.
		fetched, ct, err := w.fetchURL(ctx, strings.TrimSpace(req.SourceURL), w.maxAudioBytes)
		if err != nil {
			return SavedAttachment{}, err
		}
		data = fetched
		contentTypeHint = ct
		filenameHint = req.Filename
		if strings.TrimSpace(filenameHint) == "" {
			if u, err := url.Parse(req.SourceURL); err == nil {
				filenameHint = filepath.Base(u.Path)
			}
		}
	}

	return w.validateAndWriteAttachment(filenameHint, contentTypeHint, data, "")
}

func (w *Writer) validateAndWriteAttachment(filenameHint, contentTypeHint string, data []byte, requiredCategory string) (SavedAttachment, error) {
	if len(data) == 0 {
		return SavedAttachment{}, errors.New("attachment data is empty")
	}

	info, err := detectMedia(data, filenameHint, contentTypeHint)
	if err != nil {
		return SavedAttachment{}, err
	}
	if requiredCategory != "" && info.category != requiredCategory {
		return SavedAttachment{}, fmt.Errorf("expected %s attachment, got %s (%s)", requiredCategory, info.category, info.mime)
	}

	size := int64(len(data))
	switch info.category {
	case "image":
		if size > w.maxImageBytes {
			return SavedAttachment{}, fmt.Errorf("image attachment (%d bytes) exceeds maximum photo limit of %d bytes (2 MiB)", size, w.maxImageBytes)
		}
	case "audio":
		if size > w.maxAudioBytes {
			return SavedAttachment{}, fmt.Errorf("audio attachment (%d bytes) exceeds maximum audio limit of %d bytes (10 MiB)", size, w.maxAudioBytes)
		}
	default:
		return SavedAttachment{}, fmt.Errorf("unsupported attachment category: %s", info.category)
	}

	base := strings.TrimSuffix(strings.TrimSpace(filenameHint), filepath.Ext(strings.TrimSpace(filenameHint)))
	if base == "" || base == "." || base == "/" {
		sum := sha256.Sum256(data)
		base = info.category + "-" + hex.EncodeToString(sum[:6])
	}
	base = sanitizeFilename(base, 100)

	attachDir := filepath.Join(w.vaultRoot, filepath.FromSlash(AttachmentsFolder))
	createdFull, err := w.writeNewFileExclusive(attachDir, base, info.ext, data)
	if err != nil {
		return SavedAttachment{}, err
	}

	relPath, _ := filepath.Rel(w.vaultRoot, createdFull)
	fname := filepath.Base(createdFull)
	return SavedAttachment{
		Path:      filepath.ToSlash(relPath),
		Filename:  fname,
		MediaType: info.mime,
		Category:  info.category,
		SizeBytes: size,
		Embed:     fmt.Sprintf("![[%s]]", fname),
	}, nil
}

func (w *Writer) localizeMarkdownImages(ctx context.Context, noteSlug, body string) (string, []SavedAttachment, []string) {
	urlToSaved := make(map[string]SavedAttachment)
	var savedList []SavedAttachment
	var warnings []string

	downloadOne := func(rawURL string) (SavedAttachment, bool) {
		if existing, ok := urlToSaved[rawURL]; ok {
			return existing, true
		}
		if len(savedList) >= maxImagesPerNote {
			warnings = append(warnings, fmt.Sprintf("skipped %s: reached max %d auto-downloaded images per note", rawURL, maxImagesPerNote))
			return SavedAttachment{}, false
		}
		data, ct, err := w.fetchURL(ctx, rawURL, w.maxImageBytes)
		if err != nil {
			warnings = append(warnings, fmt.Sprintf("skipped image %s: %v", rawURL, err))
			return SavedAttachment{}, false
		}
		sum := sha256.Sum256([]byte(rawURL))
		hint := fmt.Sprintf("%s-%s", noteSlug, hex.EncodeToString(sum[:4]))
		if u, err := url.Parse(rawURL); err == nil {
			if ext := strings.ToLower(filepath.Ext(u.Path)); ext != "" && len(ext) <= 6 {
				hint += ext
			}
		}
		att, err := w.validateAndWriteAttachment(hint, ct, data, "image")
		if err != nil {
			warnings = append(warnings, fmt.Sprintf("skipped image %s: %v", rawURL, err))
			return SavedAttachment{}, false
		}
		urlToSaved[rawURL] = att
		savedList = append(savedList, att)
		return att, true
	}

	// Rewrite Markdown images ![alt](https://...) -> ![[filename]]
	rewritten := reMarkdownImage.ReplaceAllStringFunc(body, func(match string) string {
		sub := reMarkdownImage.FindStringSubmatch(match)
		if len(sub) < 3 {
			return match
		}
		rawURL := sub[2]
		if att, ok := downloadOne(rawURL); ok {
			return att.Embed
		}
		return match
	})

	// Rewrite HTML <img src="https://..."> -> ![[filename]]
	rewritten = reHTMLImage.ReplaceAllStringFunc(rewritten, func(match string) string {
		sub := reHTMLImage.FindStringSubmatch(match)
		if len(sub) < 2 {
			return match
		}
		rawURL := sub[1]
		if att, ok := downloadOne(rawURL); ok {
			return att.Embed
		}
		return match
	})

	return rewritten, savedList, warnings
}

func (w *Writer) fetchURL(ctx context.Context, rawURL string, maxBytes int64) ([]byte, string, error) {
	parsed, err := url.Parse(rawURL)
	if err != nil || (parsed.Scheme != "http" && parsed.Scheme != "https") || parsed.Host == "" {
		return nil, "", errors.New("source_url must be a valid http(s) URL")
	}

	req, err := http.NewRequestWithContext(ctx, http.MethodGet, rawURL, nil)
	if err != nil {
		return nil, "", err
	}
	req.Header.Set("User-Agent", "obsidian-mcp/1.0")

	resp, err := w.httpClient.Do(req)
	if err != nil {
		return nil, "", fmt.Errorf("fetch failed: %w", err)
	}
	defer resp.Body.Close()

	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return nil, "", fmt.Errorf("remote server returned HTTP %d", resp.StatusCode)
	}
	if resp.ContentLength > maxBytes {
		return nil, "", fmt.Errorf("remote file (%d bytes) exceeds limit of %d bytes", resp.ContentLength, maxBytes)
	}

	data, err := io.ReadAll(io.LimitReader(resp.Body, maxBytes+1))
	if err != nil {
		return nil, "", fmt.Errorf("read response: %w", err)
	}
	if int64(len(data)) > maxBytes {
		return nil, "", fmt.Errorf("remote file exceeds maximum allowed size of %d bytes", maxBytes)
	}
	return data, resp.Header.Get("Content-Type"), nil
}

// writeNewFileExclusive writes a brand-new file atomically without ever overwriting an existing file.
// It stages outside the vault and hardlinks into Inbox so Obsidian Sync never sees a partial file.
func (w *Writer) writeNewFileExclusive(targetDir, baseName, ext string, data []byte) (string, error) {
	if err := os.MkdirAll(targetDir, 0755); err != nil {
		return "", fmt.Errorf("ensure target directory: %w", err)
	}

	// Verify destination stays strictly under vault/Inbox
	inboxRoot := filepath.Join(w.vaultRoot, "Inbox")
	relToInbox, err := filepath.Rel(inboxRoot, targetDir)
	if err != nil || strings.HasPrefix(relToInbox, "..") {
		return "", errors.New("write blocked: destination must be inside Inbox")
	}

	// Stage file outside the synced vault when possible
	var stagedPath string
	if w.stagingDir != "" {
		if err := os.MkdirAll(w.stagingDir, 0700); err == nil {
			if tmp, err := os.CreateTemp(w.stagingDir, "stage-*"); err == nil {
				stagedPath = tmp.Name()
				_, wErr := tmp.Write(data)
				cErr := tmp.Close()
				if wErr != nil || cErr != nil {
					_ = os.Remove(stagedPath)
					stagedPath = ""
				} else {
					_ = os.Chmod(stagedPath, 0644)
				}
			}
		}
	}
	if stagedPath != "" {
		defer os.Remove(stagedPath)
	}

	for i := 1; i <= 500; i++ {
		name := baseName + ext
		if i > 1 {
			name = fmt.Sprintf("%s-%d%s", baseName, i, ext)
		}
		dest := filepath.Join(targetDir, name)

		if stagedPath != "" {
			err := os.Link(stagedPath, dest)
			if err == nil {
				return dest, nil
			}
			if errors.Is(err, os.ErrExist) {
				continue
			}
			// Cross-device link (EXDEV): fall through to direct O_EXCL create
			if !errors.Is(err, syscall.EXDEV) {
				// Any other link error: also fall back cleanly
				_ = err
			}
		}

		f, err := os.OpenFile(dest, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0644)
		if err != nil {
			if errors.Is(err, os.ErrExist) {
				continue
			}
			return "", fmt.Errorf("create file %s: %w", name, err)
		}
		if _, err := f.Write(data); err != nil {
			_ = f.Close()
			_ = os.Remove(dest)
			return "", fmt.Errorf("write file %s: %w", name, err)
		}
		if err := f.Close(); err != nil {
			return "", fmt.Errorf("close file %s: %w", name, err)
		}
		return dest, nil
	}
	return "", errors.New("could not find a unique filename after 500 attempts")
}

type mediaInfo struct {
	category string // "image" or "audio"
	mime     string
	ext      string
}

func detectMedia(data []byte, filenameHint, contentTypeHint string) (mediaInfo, error) {
	// 1. Magic-byte detection (authoritative)
	if len(data) >= 8 && bytes.Equal(data[:8], []byte{0x89, 'P', 'N', 'G', 0x0d, 0x0a, 0x1a, 0x0a}) {
		return mediaInfo{"image", "image/png", ".png"}, nil
	}
	if len(data) >= 3 && data[0] == 0xff && data[1] == 0xd8 && data[2] == 0xff {
		return mediaInfo{"image", "image/jpeg", ".jpg"}, nil
	}
	if len(data) >= 6 && (bytes.HasPrefix(data, []byte("GIF87a")) || bytes.HasPrefix(data, []byte("GIF89a"))) {
		return mediaInfo{"image", "image/gif", ".gif"}, nil
	}
	if len(data) >= 12 && bytes.Equal(data[:4], []byte("RIFF")) && bytes.Equal(data[8:12], []byte("WEBP")) {
		return mediaInfo{"image", "image/webp", ".webp"}, nil
	}
	if len(data) >= 12 && bytes.Equal(data[:4], []byte("RIFF")) && bytes.Equal(data[8:12], []byte("WAVE")) {
		return mediaInfo{"audio", "audio/wav", ".wav"}, nil
	}
	if len(data) >= 4 && bytes.Equal(data[:4], []byte("fLaC")) {
		return mediaInfo{"audio", "audio/flac", ".flac"}, nil
	}
	if len(data) >= 4 && bytes.Equal(data[:4], []byte("OggS")) {
		ext := ".ogg"
		if strings.EqualFold(filepath.Ext(filenameHint), ".opus") {
			ext = ".opus"
		}
		return mediaInfo{"audio", "audio/ogg", ext}, nil
	}
	if len(data) >= 4 && bytes.Equal(data[:4], []byte{0x1a, 0x45, 0xdf, 0xa3}) {
		// Matroska / WebM container (only allow if audio hint/ext)
		ext := strings.ToLower(filepath.Ext(filenameHint))
		ct := strings.ToLower(contentTypeHint)
		if ext == ".webm" || ext == ".weba" || strings.Contains(ct, "audio/webm") || strings.Contains(ct, "webm") {
			return mediaInfo{"audio", "audio/webm", ".webm"}, nil
		}
	}
	// ISO Base Media File Format (ftyp box): AVIF image vs M4A/MP4 audio
	if len(data) >= 12 && bytes.Equal(data[4:8], []byte("ftyp")) {
		brand := string(data[8:12])
		switch brand {
		case "avif", "avis":
			return mediaInfo{"image", "image/avif", ".avif"}, nil
		case "M4A ", "M4B ", "mp42", "isom", "iso2":
			ext := strings.ToLower(filepath.Ext(filenameHint))
			ct := strings.ToLower(contentTypeHint)
			if brand == "M4A " || brand == "M4B " || ext == ".m4a" || strings.HasPrefix(ct, "audio/") {
				return mediaInfo{"audio", "audio/mp4", ".m4a"}, nil
			}
		}
	}
	// MP3 (ID3 tag or MPEG frame sync)
	if len(data) >= 3 && bytes.Equal(data[:3], []byte("ID3")) {
		return mediaInfo{"audio", "audio/mpeg", ".mp3"}, nil
	}
	if len(data) >= 2 && data[0] == 0xff {
		// ADTS AAC: 0xFF 0xF1 or 0xFF 0xF9
		if data[1] == 0xf1 || data[1] == 0xf9 {
			return mediaInfo{"audio", "audio/aac", ".aac"}, nil
		}
		// MPEG-1 Layer 3 frame sync: 0xFF 0xFB / 0xFA / 0xF3 / 0xF2 / 0xE3
		if (data[1] & 0xe0) == 0xe0 {
			ext := strings.ToLower(filepath.Ext(filenameHint))
			ct := strings.ToLower(contentTypeHint)
			if ext == ".mp3" || strings.Contains(ct, "audio/mpeg") || strings.Contains(ct, "audio/mp3") {
				return mediaInfo{"audio", "audio/mpeg", ".mp3"}, nil
			}
		}
	}

	return mediaInfo{}, errors.New("unsupported or unrecognized file type: only photos (png, jpg, webp, gif, avif) and audio (mp3, m4a, wav, ogg, opus, flac, aac, webm) are allowed")
}

func buildFrontmatter(cType, title string, req CreateNoteRequest) map[string]any {
	today := time.Now().Format("2006-01-02")
	tags := cleanTags(req.Tags)
	if strings.TrimSpace(req.SourceURL) != "" && !containsString(tags, "external") {
		tags = append(tags, "external")
	}

	if cType == "clipping" {
		if !containsString(tags, "clippings") {
			tags = append([]string{"clippings"}, tags...)
		}
		fm := map[string]any{
			"title":   title,
			"created": today,
			"updated": today,
			"tags":    tags,
		}
		if s := strings.TrimSpace(req.SourceURL); s != "" {
			fm["source"] = s
		}
		if a := strings.TrimSpace(req.Author); a != "" {
			fm["author"] = a
		}
		if p := strings.TrimSpace(req.Published); p != "" {
			fm["published"] = p
		}
		if d := strings.TrimSpace(req.Description); d != "" {
			fm["description"] = d
		}
		return fm
	}

	// Matches existing Inbox/Ingest/Articles and Inbox/Ingest/Notes schema
	fm := map[string]any{
		"tracked?": true,
		"pinned?":  false,
		"created":  today,
		"updated":  today,
		"progress": "New",
	}
	if s := strings.TrimSpace(req.SourceURL); s != "" {
		fm["source"] = s
	}
	if a := strings.TrimSpace(req.Author); a != "" {
		fm["author"] = a
	}
	if d := strings.TrimSpace(req.Description); d != "" {
		fm["description"] = d
	}
	if len(tags) > 0 {
		fm["tags"] = tags
	}
	return fm
}

func cleanTags(tags []string) []string {
	var out []string
	seen := make(map[string]struct{})
	for _, t := range tags {
		t = strings.TrimPrefix(strings.TrimSpace(t), "#")
		if t == "" {
			continue
		}
		low := strings.ToLower(t)
		if _, ok := seen[low]; !ok {
			seen[low] = struct{}{}
			out = append(out, t)
		}
	}
	return out
}

func containsString(list []string, target string) bool {
	for _, s := range list {
		if strings.EqualFold(s, target) {
			return true
		}
	}
	return false
}

func sanitizeFilename(name string, maxLen int) string {
	s := reUnsafeChars.ReplaceAllString(strings.TrimSpace(name), " ")
	s = strings.Trim(s, ". ")
	s = reMultiSpace.ReplaceAllString(s, " ")
	if s == "" {
		s = "untitled-" + time.Now().Format("20060102-150405")
	}
	if len(s) > maxLen {
		s = strings.TrimSpace(s[:maxLen])
	}
	return s
}

func slugify(s string, maxLen int) string {
	s = strings.ToLower(strings.TrimSpace(s))
	var b strings.Builder
	lastDash := false
	for _, r := range s {
		if (r >= 'a' && r <= 'z') || (r >= '0' && r <= '9') {
			b.WriteRune(r)
			lastDash = false
		} else if !lastDash && b.Len() > 0 {
			b.WriteByte('-')
			lastDash = true
		}
		if b.Len() >= maxLen {
			break
		}
	}
	out := strings.Trim(b.String(), "-")
	if out == "" {
		return "asset"
	}
	return out
}

// SSRF-safe HTTP client for fetching external URLs.
func newSafeHTTPClient() *http.Client {
	dialer := &net.Dialer{Timeout: 8 * time.Second}
	transport := &http.Transport{
		DialContext: func(ctx context.Context, network, addr string) (net.Conn, error) {
			host, port, err := net.SplitHostPort(addr)
			if err != nil {
				return nil, err
			}
			ips, err := net.DefaultResolver.LookupIPAddr(ctx, host)
			if err != nil {
				return nil, err
			}
			for _, ipAddr := range ips {
				if isBlockedIP(ipAddr.IP) {
					return nil, fmt.Errorf("blocked connection to non-public IP %s", ipAddr.IP.String())
				}
			}
			if len(ips) == 0 {
				return nil, errors.New("no IP addresses resolved")
			}
			return dialer.DialContext(ctx, network, net.JoinHostPort(ips[0].IP.String(), port))
		},
		MaxIdleConns:        10,
		IdleConnTimeout:     30 * time.Second,
		TLSHandshakeTimeout: 8 * time.Second,
	}
	return &http.Client{
		Transport: transport,
		Timeout:   httpFetchTimeout,
		CheckRedirect: func(req *http.Request, via []*http.Request) error {
			if len(via) >= 5 {
				return errors.New("too many redirects")
			}
			if req.URL.Scheme != "http" && req.URL.Scheme != "https" {
				return errors.New("redirect to non-http(s) scheme blocked")
			}
			return nil
		},
	}
}

func isBlockedIP(ip net.IP) bool {
	if ip == nil {
		return true
	}
	if ip.IsLoopback() || ip.IsPrivate() || ip.IsLinkLocalUnicast() || ip.IsLinkLocalMulticast() || ip.IsMulticast() || ip.IsUnspecified() {
		return true
	}
	if ip4 := ip.To4(); ip4 != nil {
		if cgnatCIDR.Contains(ip4) {
			return true
		}
	}
	return false
}

func mustParseCIDR(s string) *net.IPNet {
	_, n, err := net.ParseCIDR(s)
	if err != nil {
		panic(err)
	}
	return n
}
