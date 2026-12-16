package vault

import (
	"io/fs"
	"path/filepath"
	"regexp"
	"sort"
	"strings"
	"time"
)

var reTaskLine = regexp.MustCompile(`^\s*[-*+]\s+\[([ xX])\]\s+(.+)$`)

type VaultOverview struct {
	TotalNotes     int           `json:"total_notes"`
	TopFolders     []FolderInfo  `json:"top_folders"`
	TopTags        []TagCount    `json:"top_tags"`
	RecentNotes    []NoteSummary `json:"recent_notes"`
	Templates      []string      `json:"templates,omitempty"`
	NavigationNote string        `json:"navigation_guide,omitempty"`
}

type TaskItem struct {
	Path   string `json:"path"`
	Title  string `json:"title"`
	Line   int    `json:"line"`
	Done   bool   `json:"done"`
	Text   string `json:"text"`
}

type GraphNeighbor struct {
	Path     string `json:"path"`
	Title    string `json:"title"`
	Relation string `json:"relation"` // "outgoing", "backlink", "shared_tag"
	Hop      int    `json:"hop"`
	Via      string `json:"via,omitempty"`
}

type NoteGraph struct {
	Center    NoteSummary     `json:"center"`
	Outgoing  []string        `json:"outgoing_links,omitempty"`
	Backlinks []BacklinkHit   `json:"backlinks,omitempty"`
	Neighbors []GraphNeighbor `json:"neighbors,omitempty"`
}

type TemplateItem struct {
	Name    string `json:"name"`
	Path    string `json:"path"`
	Content string `json:"content"`
}

func (r *Reader) GetVaultOverview() (VaultOverview, error) {
	topCounts := make(map[string]int)
	tagCounts := make(map[string]int)
	var allNotes []NoteSummary
	var templates []string

	err := r.walkMarkdown("", func(relPath string, d fs.DirEntry) error {
		info, err := d.Info()
		if err != nil {
			return nil
		}
		parts := strings.Split(relPath, "/")
		top := "(root)"
		if len(parts) > 1 {
			top = parts[0]
		}
		topCounts[top]++

		if strings.HasPrefix(relPath, "Templates/") {
			templates = append(templates, strings.TrimSuffix(filepath.Base(relPath), ".md"))
		}

		data, err := readLimited(filepath.Join(r.root, filepath.FromSlash(relPath)), maxNoteReadBytes)
		if err != nil {
			return nil
		}
		fm, body := parseFrontmatter(data)
		tags := extractTags(fm, body)
		for _, t := range tags {
			tagCounts[t]++
		}
		allNotes = append(allNotes, NoteSummary{
			ID:         noteID(fm),
			Path:       relPath,
			Title:      noteTitle(relPath, fm),
			ModifiedAt: info.ModTime().UTC().Format(time.RFC3339),
			SizeBytes:  info.Size(),
			Tags:       tags,
		})
		return nil
	})
	if err != nil {
		return VaultOverview{}, err
	}

	topFolders := make([]FolderInfo, 0, len(topCounts))
	for k, c := range topCounts {
		topFolders = append(topFolders, FolderInfo{Path: k, NoteCount: c})
	}
	sort.Slice(topFolders, func(i, j int) bool {
		if topFolders[i].NoteCount != topFolders[j].NoteCount {
			return topFolders[i].NoteCount > topFolders[j].NoteCount
		}
		return topFolders[i].Path < topFolders[j].Path
	})

	topTags := make([]TagCount, 0, len(tagCounts))
	for t, c := range tagCounts {
		topTags = append(topTags, TagCount{Tag: t, Count: c})
	}
	sort.Slice(topTags, func(i, j int) bool {
		if topTags[i].Count != topTags[j].Count {
			return topTags[i].Count > topTags[j].Count
		}
		return topTags[i].Tag < topTags[j].Tag
	})
	if len(topTags) > 25 {
		topTags = topTags[:25]
	}

	sort.Slice(allNotes, func(i, j int) bool { return allNotes[i].ModifiedAt > allNotes[j].ModifiedAt })
	recent := allNotes
	if len(recent) > 15 {
		recent = recent[:15]
	}

	sort.Strings(templates)

	navContent := ""
	if nav, err := r.ReadNote("Navigate.md", false); err == nil {
		navContent = nav.Content
		if len(navContent) > 3000 {
			navContent = navContent[:3000] + "\n...[truncated]..."
		}
	}

	return VaultOverview{
		TotalNotes:     len(allNotes),
		TopFolders:     topFolders,
		TopTags:        topTags,
		RecentNotes:    recent,
		Templates:      templates,
		NavigationNote: navContent,
	}, nil
}

func (r *Reader) FindTasks(status, folder, tagFilter string, limit int) ([]TaskItem, error) {
	status = strings.ToLower(strings.TrimSpace(status))
	if status == "" {
		status = "open"
	}
	if limit <= 0 {
		limit = 50
	}
	if limit > 200 {
		limit = 200
	}
	tagFilter = normalizeTag(tagFilter)

	var tasks []TaskItem
	err := r.walkMarkdown(folder, func(relPath string, d fs.DirEntry) error {
		if len(tasks) >= limit {
			return nil
		}
		data, err := readLimited(filepath.Join(r.root, filepath.FromSlash(relPath)), maxNoteReadBytes)
		if err != nil {
			return nil
		}
		fm, body := parseFrontmatter(data)
		if tagFilter != "" && !hasTag(extractTags(fm, body), tagFilter) {
			return nil
		}
		title := noteTitle(relPath, fm)
		lines := strings.Split(body, "\n")
		inFence := false
		for i, line := range lines {
			if strings.HasPrefix(strings.TrimSpace(line), "```") {
				inFence = !inFence
				continue
			}
			if inFence {
				continue
			}
			m := reTaskLine.FindStringSubmatch(line)
			if len(m) != 3 {
				continue
			}
			done := m[1] == "x" || m[1] == "X"
			if status == "open" && done {
				continue
			}
			if status == "done" && !done {
				continue
			}
			tasks = append(tasks, TaskItem{
				Path:  relPath,
				Title: title,
				Line:  i + 1,
				Done:  done,
				Text:  strings.TrimSpace(m[2]),
			})
			if len(tasks) >= limit {
				break
			}
		}
		return nil
	})
	if err != nil {
		return nil, err
	}
	return tasks, nil
}

func (r *Reader) GetNoteGraph(noteRef string, depth int) (NoteGraph, error) {
	if depth < 1 {
		depth = 1
	}
	if depth > 2 {
		depth = 2
	}

	center, err := r.ReadNote(noteRef, true)
	if err != nil {
		return NoteGraph{}, err
	}

	seen := map[string]bool{center.Path: true}
	var neighbors []GraphNeighbor
	var hop1Paths []string

	// Hop 1: resolved outgoing links
	for _, link := range center.Links {
		if targetPath, err := r.resolveNotePath(link); err == nil && !seen[targetPath] {
			seen[targetPath] = true
			hop1Paths = append(hop1Paths, targetPath)
			neighbors = append(neighbors, GraphNeighbor{
				Path:     targetPath,
				Title:    strings.TrimSuffix(filepath.Base(targetPath), ".md"),
				Relation: "outgoing",
				Hop:      1,
			})
		}
	}

	// Hop 1: backlinks
	for _, bl := range center.Backlinks {
		if !seen[bl.SourcePath] {
			seen[bl.SourcePath] = true
			hop1Paths = append(hop1Paths, bl.SourcePath)
			neighbors = append(neighbors, GraphNeighbor{
				Path:     bl.SourcePath,
				Title:    bl.Title,
				Relation: "backlink",
				Hop:      1,
			})
		}
	}

	// Hop 2: outgoing links of hop-1 neighbors (capped at 25 total neighbors)
	if depth == 2 {
		for _, p1 := range hop1Paths {
			if len(neighbors) >= 25 {
				break
			}
			n1, err := r.ReadNote(p1, false)
			if err != nil {
				continue
			}
			for _, link := range n1.Links {
				if len(neighbors) >= 25 {
					break
				}
				if targetPath, err := r.resolveNotePath(link); err == nil && !seen[targetPath] {
					seen[targetPath] = true
					neighbors = append(neighbors, GraphNeighbor{
						Path:     targetPath,
						Title:    strings.TrimSuffix(filepath.Base(targetPath), ".md"),
						Relation: "outgoing",
						Hop:      2,
						Via:      p1,
					})
				}
			}
		}
	}

	// Related notes sharing tags with center (up to 10)
	if len(center.Tags) > 0 {
		centerTags := make(map[string]bool, len(center.Tags))
		for _, t := range center.Tags {
			centerTags[t] = true
		}
		sharedCount := 0
		_ = r.walkMarkdown("", func(relPath string, d fs.DirEntry) error {
			if seen[relPath] || sharedCount >= 10 {
				return nil
			}
			data, err := readLimited(filepath.Join(r.root, filepath.FromSlash(relPath)), maxNoteReadBytes)
			if err != nil {
				return nil
			}
			fm, body := parseFrontmatter(data)
			for _, t := range extractTags(fm, body) {
				if centerTags[t] {
					seen[relPath] = true
					sharedCount++
					neighbors = append(neighbors, GraphNeighbor{
						Path:     relPath,
						Title:    noteTitle(relPath, fm),
						Relation: "shared_tag",
						Hop:      1,
						Via:      "#" + t,
					})
					break
				}
			}
			return nil
		})
	}

	return NoteGraph{
		Center: NoteSummary{
			ID:          center.ID,
			Path:        center.Path,
			Title:       center.Title,
			ModifiedAt:  center.ModifiedAt,
			SizeBytes:   center.SizeBytes,
			Tags:        center.Tags,
			Frontmatter: center.Frontmatter,
		},
		Outgoing:  center.Links,
		Backlinks: center.Backlinks,
		Neighbors: neighbors,
	}, nil
}

func (r *Reader) ListTemplates() ([]TemplateItem, error) {
	var items []TemplateItem
	err := r.walkMarkdown("Templates", func(relPath string, d fs.DirEntry) error {
		data, err := readLimited(filepath.Join(r.root, filepath.FromSlash(relPath)), 64*1024)
		if err != nil {
			return nil
		}
		items = append(items, TemplateItem{
			Name:    strings.TrimSuffix(filepath.Base(relPath), ".md"),
			Path:    relPath,
			Content: string(data),
		})
		return nil
	})
	if err != nil {
		return nil, err
	}
	sort.Slice(items, func(i, j int) bool { return items[i].Name < items[j].Name })
	return items, nil
}
