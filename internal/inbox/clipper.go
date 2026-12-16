package inbox

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"strings"

	"golang.org/x/net/html"
)

const maxHTMLFetchBytes = 2 * 1024 * 1024 // 2 MiB HTML cap

var reBlankLines = regexp.MustCompile(`\n{3,}`)

type ClipURLRequest struct {
	URL            string
	ContentType    string // "clipping" (default) or "article"
	Title          string // optional override
	Tags           []string
	Notes          string // optional agent summary/commentary prepended above article
	DownloadImages *bool
}

func (w *Writer) ClipURL(ctx context.Context, req ClipURLRequest) (CreateNoteResult, error) {
	rawURL := strings.TrimSpace(req.URL)
	if rawURL == "" {
		return CreateNoteResult{}, errors.New("url is required")
	}
	baseURL, err := url.Parse(rawURL)
	if err != nil || (baseURL.Scheme != "http" && baseURL.Scheme != "https") || baseURL.Host == "" {
		return CreateNoteResult{}, errors.New("url must be a valid http(s) URL")
	}

	cType := strings.ToLower(strings.TrimSpace(req.ContentType))
	if cType == "" {
		cType = "clipping"
	}
	if cType != "clipping" && cType != "article" {
		return CreateNoteResult{}, errors.New("clip_url content_type must be 'clipping' or 'article'")
	}

	rawBytes, ct, err := w.fetchURL(ctx, rawURL, maxHTMLFetchBytes)
	if err != nil {
		return CreateNoteResult{}, err
	}
	if ct != "" && !strings.Contains(strings.ToLower(ct), "html") && !strings.Contains(strings.ToLower(ct), "text/") && !strings.Contains(strings.ToLower(ct), "xml") {
		return CreateNoteResult{}, fmt.Errorf("URL returned non-text content-type %q (use save_attachment for images/audio)", ct)
	}

	meta, md := htmlToMarkdown(rawBytes, baseURL)
	title := strings.TrimSpace(req.Title)
	if title == "" {
		title = meta.title
	}
	if title == "" {
		title = baseURL.Host + strings.TrimRight(baseURL.Path, "/")
	}

	if strings.TrimSpace(md) == "" {
		return CreateNoteResult{}, errors.New("could not extract readable content from URL")
	}

	var body strings.Builder
	if n := strings.TrimSpace(req.Notes); n != "" {
		body.WriteString("> [!note] Agent Notes\n")
		for _, line := range strings.Split(n, "\n") {
			body.WriteString("> " + line + "\n")
		}
		body.WriteString("\n")
	}
	body.WriteString(md)

	return w.CreateNote(ctx, CreateNoteRequest{
		ContentType:    cType,
		Title:          title,
		Content:        body.String(),
		SourceURL:      rawURL,
		Author:         meta.author,
		Published:      meta.published,
		Description:    meta.description,
		Tags:           req.Tags,
		DownloadImages: req.DownloadImages,
	})
}

func (w *Writer) loadTemplateBody(name string) (string, error) {
	clean := filepath.Base(strings.TrimSpace(name))
	if clean == "" || clean == "." || clean == "/" || strings.HasPrefix(clean, ".") {
		return "", fmt.Errorf("invalid template name: %q", name)
	}
	if !strings.HasSuffix(strings.ToLower(clean), ".md") {
		clean += ".md"
	}
	tplDir := filepath.Join(w.vaultRoot, "Templates")
	full := filepath.Join(tplDir, clean)
	rel, err := filepath.Rel(tplDir, full)
	if err != nil || strings.HasPrefix(rel, "..") {
		return "", fmt.Errorf("invalid template path: %q", name)
	}
	data, err := os.ReadFile(full)
	if err != nil {
		return "", fmt.Errorf("template %q not found in Templates/", name)
	}
	// Strip template's own frontmatter so CreateNote generates clean unified frontmatter
	trimmed := bytes.TrimPrefix(data, []byte("\xef\xbb\xbf"))
	if bytes.HasPrefix(trimmed, []byte("---\n")) || bytes.HasPrefix(trimmed, []byte("---\r\n")) {
		rest := trimmed[4:]
		if bytes.HasPrefix(trimmed, []byte("---\r\n")) {
			rest = trimmed[5:]
		}
		if idx := bytes.Index(rest, []byte("\n---")); idx != -1 {
			after := rest[idx+4:]
			trimmed = bytes.TrimLeft(after, "\r\n")
		}
	}
	return strings.TrimSpace(string(trimmed)), nil
}

type pageMeta struct {
	title       string
	description string
	author      string
	published   string
}

func htmlToMarkdown(raw []byte, baseURL *url.URL) (pageMeta, string) {
	doc, err := html.Parse(bytes.NewReader(raw))
	if err != nil {
		return pageMeta{}, ""
	}
	meta := extractPageMeta(doc)
	root := findMainContentNode(doc)
	if root == nil {
		root = doc
	}

	var b strings.Builder
	renderNode(&b, root, baseURL, 0, false)
	out := strings.TrimSpace(b.String())
	out = reBlankLines.ReplaceAllString(out, "\n\n")
	return meta, out
}

func extractPageMeta(n *html.Node) pageMeta {
	var m pageMeta
	var walk func(*html.Node)
	walk = func(cur *html.Node) {
		if cur.Type == html.ElementNode {
			switch cur.Data {
			case "title":
				if m.title == "" && cur.FirstChild != nil {
					m.title = strings.TrimSpace(textContent(cur))
				}
			case "meta":
				name := strings.ToLower(getAttr(cur, "name"))
				prop := strings.ToLower(getAttr(cur, "property"))
				content := strings.TrimSpace(getAttr(cur, "content"))
				if content == "" {
					break
				}
				switch {
				case prop == "og:title":
					m.title = content
				case (name == "description" || prop == "og:description") && m.description == "":
					m.description = content
				case (name == "author" || prop == "article:author") && m.author == "":
					m.author = content
				case (prop == "article:published_time" || name == "date" || name == "pubdate") && m.published == "":
					if len(content) >= 10 {
						m.published = content[:10]
					} else {
						m.published = content
					}
				}
			}
		}
		for c := cur.FirstChild; c != nil; c = c.NextSibling {
			walk(c)
		}
	}
	walk(n)
	return m
}

func findMainContentNode(doc *html.Node) *html.Node {
	for _, want := range []string{"article", "main", "body"} {
		if found := findFirstTag(doc, want); found != nil {
			return found
		}
	}
	return nil
}

func findFirstTag(n *html.Node, tag string) *html.Node {
	if n.Type == html.ElementNode && n.Data == tag {
		return n
	}
	for c := n.FirstChild; c != nil; c = c.NextSibling {
		if found := findFirstTag(c, tag); found != nil {
			return found
		}
	}
	return nil
}

func renderNode(b *strings.Builder, n *html.Node, baseURL *url.URL, listDepth int, inPre bool) {
	if n.Type == html.TextNode {
		if inPre {
			b.WriteString(n.Data)
		} else {
			txt := collapseSpaces(n.Data)
			if txt != "" {
				b.WriteString(txt)
			}
		}
		return
	}
	if n.Type != html.ElementNode {
		for c := n.FirstChild; c != nil; c = c.NextSibling {
			renderNode(b, c, baseURL, listDepth, inPre)
		}
		return
	}

	switch n.Data {
	case "script", "style", "noscript", "svg", "nav", "footer", "aside", "form", "iframe", "button", "template":
		return
	case "h1", "h2", "h3", "h4", "h5", "h6":
		level := int(n.Data[1] - '0')
		txt := strings.TrimSpace(collapseSpaces(textContent(n)))
		if txt != "" {
			b.WriteString("\n\n" + strings.Repeat("#", level) + " " + txt + "\n\n")
		}
		return
	case "p":
		var inner strings.Builder
		for c := n.FirstChild; c != nil; c = c.NextSibling {
			renderNode(&inner, c, baseURL, listDepth, false)
		}
		if s := strings.TrimSpace(inner.String()); s != "" {
			b.WriteString("\n\n" + s + "\n\n")
		}
		return
	case "br":
		b.WriteString("\n")
		return
	case "hr":
		b.WriteString("\n\n---\n\n")
		return
	case "strong", "b":
		txt := strings.TrimSpace(collapseSpaces(textContent(n)))
		if txt != "" {
			b.WriteString("**" + txt + "**")
		}
		return
	case "em", "i":
		txt := strings.TrimSpace(collapseSpaces(textContent(n)))
		if txt != "" {
			b.WriteString("*" + txt + "*")
		}
		return
	case "code":
		if inPre {
			for c := n.FirstChild; c != nil; c = c.NextSibling {
				renderNode(b, c, baseURL, listDepth, true)
			}
		} else {
			txt := strings.TrimSpace(textContent(n))
			if txt != "" {
				b.WriteString("`" + txt + "`")
			}
		}
		return
	case "pre":
		code := strings.Trim(textContent(n), "\n")
		if code != "" {
			b.WriteString("\n\n```\n" + code + "\n```\n\n")
		}
		return
	case "blockquote":
		var inner strings.Builder
		for c := n.FirstChild; c != nil; c = c.NextSibling {
			renderNode(&inner, c, baseURL, listDepth, false)
		}
		s := strings.TrimSpace(inner.String())
		if s != "" {
			b.WriteString("\n\n")
			for _, line := range strings.Split(s, "\n") {
				b.WriteString("> " + line + "\n")
			}
			b.WriteString("\n")
		}
		return
	case "a":
		href := resolveURL(baseURL, getAttr(n, "href"))
		var inner strings.Builder
		for c := n.FirstChild; c != nil; c = c.NextSibling {
			renderNode(&inner, c, baseURL, listDepth, false)
		}
		label := strings.TrimSpace(inner.String())
		if label == "" {
			return
		}
		if href != "" && !strings.HasPrefix(href, "javascript:") {
			b.WriteString("[" + label + "](" + href + ")")
		} else {
			b.WriteString(label)
		}
		return
	case "img":
		src := getAttr(n, "src")
		if src == "" {
			src = getAttr(n, "data-src")
		}
		resolved := resolveURL(baseURL, src)
		if resolved != "" && (strings.HasPrefix(resolved, "http://") || strings.HasPrefix(resolved, "https://")) {
			alt := strings.TrimSpace(getAttr(n, "alt"))
			alt = strings.ReplaceAll(alt, "]", "")
			b.WriteString("\n\n![" + alt + "](" + resolved + ")\n\n")
		}
		return
	case "ul", "ol":
		b.WriteString("\n")
		idx := 1
		for c := n.FirstChild; c != nil; c = c.NextSibling {
			if c.Type == html.ElementNode && c.Data == "li" {
				var item strings.Builder
				for lc := c.FirstChild; lc != nil; lc = lc.NextSibling {
					renderNode(&item, lc, baseURL, listDepth+1, false)
				}
				txt := strings.TrimSpace(item.String())
				if txt != "" {
					indent := strings.Repeat("  ", listDepth)
					bullet := "- "
					if n.Data == "ol" {
						bullet = fmt.Sprintf("%d. ", idx)
						idx++
					}
					b.WriteString(indent + bullet + strings.ReplaceAll(txt, "\n\n", "\n"+indent+"  ") + "\n")
				}
			}
		}
		b.WriteString("\n")
		return
	default:
		for c := n.FirstChild; c != nil; c = c.NextSibling {
			renderNode(b, c, baseURL, listDepth, inPre)
		}
	}
}

func getAttr(n *html.Node, key string) string {
	for _, a := range n.Attr {
		if strings.EqualFold(a.Key, key) {
			return a.Val
		}
	}
	return ""
}

func textContent(n *html.Node) string {
	var b strings.Builder
	var walk func(*html.Node)
	walk = func(cur *html.Node) {
		if cur.Type == html.TextNode {
			b.WriteString(cur.Data)
		}
		for c := cur.FirstChild; c != nil; c = c.NextSibling {
			walk(c)
		}
	}
	walk(n)
	return b.String()
}

func collapseSpaces(s string) string {
	if strings.TrimSpace(s) == "" {
		if strings.ContainsAny(s, " \t\n\r") {
			return " "
		}
		return ""
	}
	lead := strings.HasPrefix(s, " ") || strings.HasPrefix(s, "\n") || strings.HasPrefix(s, "\t")
	trail := strings.HasSuffix(s, " ") || strings.HasSuffix(s, "\n") || strings.HasSuffix(s, "\t")
	joined := strings.Join(strings.Fields(s), " ")
	if lead {
		joined = " " + joined
	}
	if trail {
		joined = joined + " "
	}
	return joined
}

func resolveURL(base *url.URL, raw string) string {
	raw = strings.TrimSpace(raw)
	if raw == "" || strings.HasPrefix(raw, "#") {
		return ""
	}
	u, err := url.Parse(raw)
	if err != nil {
		return ""
	}
	if base != nil {
		return base.ResolveReference(u).String()
	}
	return u.String()
}
