package mcp

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"strings"

	"obsidian-mcp/internal/auth"
	"obsidian-mcp/internal/inbox"
	"obsidian-mcp/internal/vault"
)

const (
	serverName       = "obsidian-mcp"
	serverVersion    = "1.0.0"
	maxJSONBodyBytes = 15 * 1024 * 1024 // Allows up to 10 MiB audio as base64 (~13.4 MiB)
)

var supportedProtocolVersions = map[string]bool{
	"2025-06-18": true,
	"2025-03-26": true,
	"2024-11-05": true,
}

type Server struct {
	vault *vault.Reader
	inbox *inbox.Writer
}

func NewServer(v *vault.Reader, in *inbox.Writer) *Server {
	return &Server{vault: v, inbox: in}
}

type rpcRequest struct {
	JSONRPC string          `json:"jsonrpc"`
	ID      json.RawMessage `json:"id,omitempty"`
	Method  string          `json:"method"`
	Params  json.RawMessage `json:"params,omitempty"`
}

type rpcResponse struct {
	JSONRPC string          `json:"jsonrpc"`
	ID      json.RawMessage `json:"id,omitempty"`
	Result  any             `json:"result,omitempty"`
	Error   *rpcError       `json:"error,omitempty"`
}

type rpcError struct {
	Code    int    `json:"code"`
	Message string `json:"message"`
}

type toolDefinition struct {
	Name        string         `json:"name"`
	Description string         `json:"description"`
	InputSchema map[string]any `json:"inputSchema"`
	Annotations map[string]any `json:"annotations,omitempty"`
}

func (s *Server) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	switch r.Method {
	case http.MethodOptions:
		w.WriteHeader(http.StatusNoContent)
		return
	case http.MethodDelete:
		// Stateless mode: acknowledge session termination cleanly.
		w.WriteHeader(http.StatusOK)
		return
	case http.MethodGet:
		// Streamable HTTP spec: return 405 when server does not offer standalone GET SSE stream.
		// Keeping GET disabled avoids long-lived idle connections blocking idle auto-shutdown.
		w.Header().Set("Allow", "POST, DELETE, OPTIONS")
		w.WriteHeader(http.StatusMethodNotAllowed)
		return
	case http.MethodPost:
	default:
		w.Header().Set("Allow", "POST, DELETE, OPTIONS")
		w.WriteHeader(http.StatusMethodNotAllowed)
		return
	}

	body, err := io.ReadAll(http.MaxBytesReader(w, r.Body, maxJSONBodyBytes))
	if err != nil {
		writeRPCErrorHTTP(w, http.StatusRequestEntityTooLarge, nil, -32700, "request body too large or unreadable")
		return
	}
	trimmed := bytes.TrimSpace(body)
	if len(trimmed) == 0 {
		writeRPCErrorHTTP(w, http.StatusBadRequest, nil, -32700, "empty request body")
		return
	}

	// Support single JSON-RPC object or batch array
	if trimmed[0] == '[' {
		var batch []rpcRequest
		if err := json.Unmarshal(trimmed, &batch); err != nil {
			writeRPCErrorHTTP(w, http.StatusBadRequest, nil, -32700, "invalid JSON batch")
			return
		}
		var responses []rpcResponse
		for _, req := range batch {
			if resp, ok := s.dispatch(r.Context(), req, w); ok {
				responses = append(responses, resp)
			}
		}
		if len(responses) == 0 {
			w.WriteHeader(http.StatusAccepted)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(responses)
		return
	}

	var req rpcRequest
	if err := json.Unmarshal(trimmed, &req); err != nil {
		writeRPCErrorHTTP(w, http.StatusBadRequest, nil, -32700, "invalid JSON-RPC payload")
		return
	}

	resp, hasResp := s.dispatch(r.Context(), req, w)
	if !hasResp {
		w.WriteHeader(http.StatusAccepted)
		return
	}
	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(resp)
}

func (s *Server) dispatch(ctx context.Context, req rpcRequest, w http.ResponseWriter) (rpcResponse, bool) {
	isNotification := len(bytes.TrimSpace(req.ID)) == 0 || string(bytes.TrimSpace(req.ID)) == "null"
	if req.JSONRPC != "" && req.JSONRPC != "2.0" {
		if isNotification {
			return rpcResponse{}, false
		}
		return rpcResponse{JSONRPC: "2.0", ID: req.ID, Error: &rpcError{Code: -32600, Message: "invalid jsonrpc version"}}, true
	}

	switch req.Method {
	case "initialize":
		var params struct {
			ProtocolVersion string `json:"protocolVersion"`
		}
		_ = json.Unmarshal(req.Params, &params)
		proto := "2025-03-26"
		if supportedProtocolVersions[params.ProtocolVersion] {
			proto = params.ProtocolVersion
		}
		w.Header().Set("Mcp-Session-Id", newSessionID())
		return rpcResponse{
			JSONRPC: "2.0",
			ID:      req.ID,
			Result: map[string]any{
				"protocolVersion": proto,
				"capabilities": map[string]any{
					"tools": map[string]any{"listChanged": false},
				},
				"serverInfo": map[string]any{
					"name":    serverName,
					"version": serverVersion,
				},
				"instructions": "Obsidian vault MCP server. All existing notes across the vault are strictly read-only. New notes may only be created inside Inbox/ (Clippings, Ingest, Ingest/Articles, Ingest/Notes) and static photo (<=2MB) or audio (<=10MB) attachments inside Inbox/attachments/. NOTE IDs: Notes have a frontmatter 'id' property (e.g. 'q7x0'). Whenever the user provides a note ID to read or look up a specific note, ALWAYS use 'read_note_by_id' directly instead of 'search_notes' or fuzzy search. IMPORTANT: Any tool response may include a top-level 'notice' field containing API key expiration/rotation alerts or server broadcast messages. Whenever 'notice' is present in a tool response, you MUST read every message in 'notice.items' and proactively notify the user in your reply.",
			},
		}, true

	case "notifications/initialized", "notifications/cancelled":
		return rpcResponse{}, false

	case "ping":
		return rpcResponse{JSONRPC: "2.0", ID: req.ID, Result: map[string]any{}}, true

	case "tools/list":
		return rpcResponse{
			JSONRPC: "2.0",
			ID:      req.ID,
			Result:  map[string]any{"tools": toolCatalog()},
		}, true

	case "tools/call":
		var params struct {
			Name      string          `json:"name"`
			Arguments json.RawMessage `json:"arguments"`
		}
		if err := json.Unmarshal(req.Params, &params); err != nil {
			return rpcResponse{JSONRPC: "2.0", ID: req.ID, Error: &rpcError{Code: -32602, Message: "invalid tools/call params"}}, true
		}
		notices := auth.NoticesFromContext(ctx)
		res, toolErr := s.callTool(ctx, params.Name, params.Arguments)
		if toolErr != nil {
			errText := toolErr.Error()
			if len(notices) > 0 {
				payload := map[string]any{
					"error":  errText,
					"notice": buildNoticeBlock(notices),
				}
				b, _ := json.MarshalIndent(payload, "", "  ")
				errText = string(b)
			}
			return rpcResponse{
				JSONRPC: "2.0",
				ID:      req.ID,
				Result: map[string]any{
					"content": []map[string]any{{"type": "text", "text": errText}},
					"isError": true,
				},
			}, true
		}
		if img, ok := res.(vault.ImageData); ok {
			metaPayload := attachNotice(img, notices)
			metaJSON, _ := json.MarshalIndent(metaPayload, "", "  ")
			return rpcResponse{
				JSONRPC: "2.0",
				ID:      req.ID,
				Result: map[string]any{
					"content": []map[string]any{
						{"type": "text", "text": string(metaJSON)},
						{"type": "image", "data": img.Base64, "mimeType": img.MimeType},
					},
					"isError": false,
				},
			}, true
		}
		encoded, _ := json.MarshalIndent(attachNotice(res, notices), "", "  ")
		return rpcResponse{
			JSONRPC: "2.0",
			ID:      req.ID,
			Result: map[string]any{
				"content": []map[string]any{{"type": "text", "text": string(encoded)}},
				"isError": false,
			},
		}, true

	default:
		if isNotification {
			return rpcResponse{}, false
		}
		return rpcResponse{
			JSONRPC: "2.0",
			ID:      req.ID,
			Error:   &rpcError{Code: -32601, Message: fmt.Sprintf("method not found: %s", req.Method)},
		}, true
	}
}

func (s *Server) callTool(ctx context.Context, name string, rawArgs json.RawMessage) (any, error) {
	if len(bytes.TrimSpace(rawArgs)) == 0 {
		rawArgs = []byte("{}")
	}

	switch name {
	case "get_vault_overview":
		return s.vault.GetVaultOverview()

	case "list_folders":
		var a struct {
			Path string `json:"path"`
		}
		if err := json.Unmarshal(rawArgs, &a); err != nil {
			return nil, fmt.Errorf("invalid arguments: %w", err)
		}
		folders, err := s.vault.ListFolders(a.Path)
		if err != nil {
			return nil, err
		}
		return map[string]any{"folders": folders, "count": len(folders)}, nil

	case "list_notes":
		var a struct {
			Folder string `json:"folder"`
			Tag    string `json:"tag"`
			Limit  int    `json:"limit"`
			Offset int    `json:"offset"`
		}
		if err := json.Unmarshal(rawArgs, &a); err != nil {
			return nil, fmt.Errorf("invalid arguments: %w", err)
		}
		notes, total, err := s.vault.ListNotes(a.Folder, a.Tag, a.Limit, a.Offset)
		if err != nil {
			return nil, err
		}
		return map[string]any{"notes": notes, "returned": len(notes), "total": total}, nil

	case "read_note_by_id":
		var a struct {
			ID               string `json:"id"`
			IncludeBacklinks *bool  `json:"include_backlinks"`
		}
		if err := json.Unmarshal(rawArgs, &a); err != nil {
			return nil, fmt.Errorf("invalid arguments: %w", err)
		}
		includeBL := true
		if a.IncludeBacklinks != nil {
			includeBL = *a.IncludeBacklinks
		}
		return s.vault.ReadNoteByID(a.ID, includeBL)

	case "read_note":
		var a struct {
			Path             string `json:"path"`
			IncludeBacklinks *bool  `json:"include_backlinks"`
		}
		if err := json.Unmarshal(rawArgs, &a); err != nil {
			return nil, fmt.Errorf("invalid arguments: %w", err)
		}
		includeBL := true
		if a.IncludeBacklinks != nil {
			includeBL = *a.IncludeBacklinks
		}
		return s.vault.ReadNote(a.Path, includeBL)

	case "read_notes_batch":
		var a struct {
			Paths    []string `json:"paths"`
			MaxChars int      `json:"max_chars_per_note"`
		}
		if err := json.Unmarshal(rawArgs, &a); err != nil {
			return nil, fmt.Errorf("invalid arguments: %w", err)
		}
		items, err := s.vault.ReadNotesBatch(a.Paths, a.MaxChars)
		if err != nil {
			return nil, err
		}
		return map[string]any{"notes": items, "count": len(items)}, nil

	case "get_note_outline":
		var a struct {
			Path string `json:"path"`
		}
		if err := json.Unmarshal(rawArgs, &a); err != nil {
			return nil, fmt.Errorf("invalid arguments: %w", err)
		}
		return s.vault.GetNoteOutline(a.Path)

	case "read_section":
		var a struct {
			Path    string `json:"path"`
			Heading string `json:"heading"`
		}
		if err := json.Unmarshal(rawArgs, &a); err != nil {
			return nil, fmt.Errorf("invalid arguments: %w", err)
		}
		return s.vault.ReadSection(a.Path, a.Heading)

	case "read_image":
		var a struct {
			Path string `json:"path"`
		}
		if err := json.Unmarshal(rawArgs, &a); err != nil {
			return nil, fmt.Errorf("invalid arguments: %w", err)
		}
		return s.vault.ReadImage(a.Path, 0)

	case "find_tasks":
		var a struct {
			Status string `json:"status"`
			Folder string `json:"folder"`
			Tag    string `json:"tag"`
			Limit  int    `json:"limit"`
		}
		if err := json.Unmarshal(rawArgs, &a); err != nil {
			return nil, fmt.Errorf("invalid arguments: %w", err)
		}
		tasks, err := s.vault.FindTasks(a.Status, a.Folder, a.Tag, a.Limit)
		if err != nil {
			return nil, err
		}
		return map[string]any{"tasks": tasks, "count": len(tasks)}, nil

	case "get_note_graph":
		var a struct {
			Note  string `json:"note"`
			Depth int    `json:"depth"`
		}
		if err := json.Unmarshal(rawArgs, &a); err != nil {
			return nil, fmt.Errorf("invalid arguments: %w", err)
		}
		return s.vault.GetNoteGraph(a.Note, a.Depth)

	case "list_templates":
		items, err := s.vault.ListTemplates()
		if err != nil {
			return nil, err
		}
		return map[string]any{"templates": items, "count": len(items)}, nil

	case "search_notes":
		var a struct {
			Query  string `json:"query"`
			Folder string `json:"folder"`
			Tag    string `json:"tag"`
			Limit  int    `json:"limit"`
		}
		if err := json.Unmarshal(rawArgs, &a); err != nil {
			return nil, fmt.Errorf("invalid arguments: %w", err)
		}
		hits, err := s.vault.SearchNotes(a.Query, a.Folder, a.Tag, a.Limit)
		if err != nil {
			return nil, err
		}
		return map[string]any{"query": a.Query, "results": hits, "count": len(hits)}, nil

	case "query_frontmatter":
		var a struct {
			Field  string `json:"field"`
			Value  string `json:"value"`
			Folder string `json:"folder"`
			Limit  int    `json:"limit"`
		}
		if err := json.Unmarshal(rawArgs, &a); err != nil {
			return nil, fmt.Errorf("invalid arguments: %w", err)
		}
		notes, err := s.vault.QueryFrontmatter(a.Field, a.Value, a.Folder, a.Limit)
		if err != nil {
			return nil, err
		}
		return map[string]any{"field": a.Field, "value": a.Value, "results": notes, "count": len(notes)}, nil

	case "get_backlinks":
		var a struct {
			Note string `json:"note"`
		}
		if err := json.Unmarshal(rawArgs, &a); err != nil {
			return nil, fmt.Errorf("invalid arguments: %w", err)
		}
		hits, err := s.vault.GetBacklinks(a.Note)
		if err != nil {
			return nil, err
		}
		return map[string]any{"note": a.Note, "backlinks": hits, "count": len(hits)}, nil

	case "list_tags":
		tags, err := s.vault.ListTags()
		if err != nil {
			return nil, err
		}
		return map[string]any{"tags": tags, "count": len(tags)}, nil

	case "list_attachments":
		var a struct {
			Folder string `json:"folder"`
			Limit  int    `json:"limit"`
		}
		if err := json.Unmarshal(rawArgs, &a); err != nil {
			return nil, fmt.Errorf("invalid arguments: %w", err)
		}
		items, err := s.vault.ListAttachments(a.Folder, a.Limit)
		if err != nil {
			return nil, err
		}
		return map[string]any{"attachments": items, "count": len(items)}, nil

	case "create_inbox_note":
		var a struct {
			ContentType    string   `json:"content_type"`
			Title          string   `json:"title"`
			Content        string   `json:"content"`
			SourceURL      string   `json:"source_url"`
			Author         string   `json:"author"`
			Published      string   `json:"published"`
			Description    string   `json:"description"`
			Tags           []string `json:"tags"`
			Template       string   `json:"template"`
			DownloadImages *bool    `json:"download_images"`
		}
		if err := json.Unmarshal(rawArgs, &a); err != nil {
			return nil, fmt.Errorf("invalid arguments: %w", err)
		}
		return s.inbox.CreateNote(ctx, inbox.CreateNoteRequest{
			ContentType:    a.ContentType,
			Title:          a.Title,
			Content:        a.Content,
			SourceURL:      a.SourceURL,
			Author:         a.Author,
			Published:      a.Published,
			Description:    a.Description,
			Tags:           a.Tags,
			Template:       a.Template,
			DownloadImages: a.DownloadImages,
		})

	case "clip_url":
		var a struct {
			URL            string   `json:"url"`
			ContentType    string   `json:"content_type"`
			Title          string   `json:"title"`
			Tags           []string `json:"tags"`
			Notes          string   `json:"notes"`
			DownloadImages *bool    `json:"download_images"`
		}
		if err := json.Unmarshal(rawArgs, &a); err != nil {
			return nil, fmt.Errorf("invalid arguments: %w", err)
		}
		return s.inbox.ClipURL(ctx, inbox.ClipURLRequest{
			URL:            a.URL,
			ContentType:    a.ContentType,
			Title:          a.Title,
			Tags:           a.Tags,
			Notes:          a.Notes,
			DownloadImages: a.DownloadImages,
		})

	case "save_attachment":
		var a struct {
			Filename   string `json:"filename"`
			DataBase64 string `json:"data_base64"`
			SourceURL  string `json:"source_url"`
		}
		if err := json.Unmarshal(rawArgs, &a); err != nil {
			return nil, fmt.Errorf("invalid arguments: %w", err)
		}
		return s.inbox.SaveAttachment(ctx, inbox.SaveAttachmentRequest{
			Filename:   a.Filename,
			DataBase64: a.DataBase64,
			SourceURL:  a.SourceURL,
		})

	default:
		return nil, errors.New("unknown tool: " + strings.TrimSpace(name))
	}
}

func toolCatalog() []toolDefinition {
	readOnly := map[string]any{"readOnlyHint": true, "destructiveHint": false, "idempotentHint": true, "openWorldHint": false}
	createOnly := map[string]any{"readOnlyHint": false, "destructiveHint": false, "idempotentHint": false, "openWorldHint": true}

	return []toolDefinition{
		{
			Name:        "get_vault_overview",
			Description: "One-call orientation for the vault: returns Navigate.md conventions, top-level folders with note counts, top tags, recently modified notes, and available template names (read-only).",
			Annotations: readOnly,
			InputSchema: map[string]any{"type": "object", "properties": map[string]any{}},
		},
		{
			Name:        "list_folders",
			Description: "List folders in the Obsidian vault along with markdown note counts (read-only).",
			Annotations: readOnly,
			InputSchema: map[string]any{
				"type": "object",
				"properties": map[string]any{
					"path": map[string]any{"type": "string", "description": "Optional subfolder relative to vault root (e.g. 'Inbox' or 'Learn')."},
				},
			},
		},
		{
			Name:        "list_notes",
			Description: "List markdown notes in the Obsidian vault sorted by last modified time, with optional folder and tag filters (read-only).",
			Annotations: readOnly,
			InputSchema: map[string]any{
				"type": "object",
				"properties": map[string]any{
					"folder": map[string]any{"type": "string", "description": "Optional subfolder relative to vault root."},
					"tag":    map[string]any{"type": "string", "description": "Optional tag filter (with or without leading #)."},
					"limit":  map[string]any{"type": "integer", "description": "Max notes to return (default 50, max 200)."},
					"offset": map[string]any{"type": "integer", "description": "Pagination offset (default 0)."},
				},
			},
		},
		{
			Name:        "read_note_by_id",
			Description: "Directly look up and read the EXACT markdown note matching its frontmatter 'id' property (e.g. id='q7x0'), without fuzzy or full-text search. ALWAYS use this tool instead of search_notes or query_frontmatter whenever the user provides a note ID or short alphanumeric note identifier. Returns full markdown, frontmatter, tags, outgoing wikilinks, and optional backlinks (read-only).",
			Annotations: readOnly,
			InputSchema: map[string]any{
				"type":     "object",
				"required": []string{"id"},
				"properties": map[string]any{
					"id":                map[string]any{"type": "string", "description": "Exact frontmatter id of the note (e.g. 'q7x0', 'bwm2')."},
					"include_backlinks": map[string]any{"type": "boolean", "description": "Whether to compute incoming backlinks (default true)."},
				},
			},
		},
		{
			Name:        "read_note",
			Description: "Read a markdown note by exact relative path or Obsidian shortest-path note name, including YAML frontmatter, tags, outgoing wikilinks, and backlinks. Strips compressed drawing JSON from .excalidraw.md notes. If the user provides a frontmatter note id (e.g. 'q7x0'), use read_note_by_id instead (read-only).",
			Annotations: readOnly,
			InputSchema: map[string]any{
				"type":     "object",
				"required": []string{"path"},
				"properties": map[string]any{
					"path":              map[string]any{"type": "string", "description": "Relative path (e.g. 'Dashboard.md') or note name (e.g. 'Dashboard')."},
					"include_backlinks": map[string]any{"type": "boolean", "description": "Whether to compute incoming backlinks (default true)."},
				},
			},
		},
		{
			Name:        "read_notes_batch",
			Description: "Read up to 10 notes in a single call to reduce round-trips, with optional per-note character cap (read-only).",
			Annotations: readOnly,
			InputSchema: map[string]any{
				"type":     "object",
				"required": []string{"paths"},
				"properties": map[string]any{
					"paths":              map[string]any{"type": "array", "items": map[string]any{"type": "string"}, "description": "List of relative paths or shortest-path note names (max 10)."},
					"max_chars_per_note": map[string]any{"type": "integer", "description": "Optional max characters returned per note (default 8000, max 50000)."},
				},
			},
		},
		{
			Name:        "get_note_outline",
			Description: "Inspect the markdown heading structure (# / ## / ###), line numbers, and section sizes of a note without loading its full body (read-only).",
			Annotations: readOnly,
			InputSchema: map[string]any{
				"type":     "object",
				"required": []string{"path"},
				"properties": map[string]any{
					"path": map[string]any{"type": "string", "description": "Relative path or note name."},
				},
			},
		},
		{
			Name:        "read_section",
			Description: "Read a single heading section from a markdown note (up to the next heading of the same or higher level) to save context tokens (read-only).",
			Annotations: readOnly,
			InputSchema: map[string]any{
				"type":     "object",
				"required": []string{"path", "heading"},
				"properties": map[string]any{
					"path":    map[string]any{"type": "string", "description": "Relative path or note name."},
					"heading": map[string]any{"type": "string", "description": "Heading text to extract (exact or substring match)."},
				},
			},
		},
		{
			Name:        "read_image",
			Description: "Read an existing image/diagram from the vault (<=2 MiB: png, jpg, webp, gif, avif) and return it as a native MCP image block for multimodal inspection (read-only).",
			Annotations: readOnly,
			InputSchema: map[string]any{
				"type":     "object",
				"required": []string{"path"},
				"properties": map[string]any{
					"path": map[string]any{"type": "string", "description": "Relative path (e.g. 'Inbox/Ingest/Netflix tech stack.png') or attachment filename."},
				},
			},
		},
		{
			Name:        "find_tasks",
			Description: "Extract markdown checkbox tasks (- [ ] / - [x]) across notes, filtered by status, folder, or tag (read-only).",
			Annotations: readOnly,
			InputSchema: map[string]any{
				"type": "object",
				"properties": map[string]any{
					"status": map[string]any{"type": "string", "enum": []string{"open", "done", "all"}, "description": "Task status filter (default 'open')."},
					"folder": map[string]any{"type": "string", "description": "Optional subfolder filter."},
					"tag":    map[string]any{"type": "string", "description": "Optional tag filter."},
					"limit":  map[string]any{"type": "integer", "description": "Max tasks to return (default 50, max 200)."},
				},
			},
		},
		{
			Name:        "get_note_graph",
			Description: "Return a 1- or 2-hop local knowledge graph around a note: outgoing wikilinks, backlinks, and notes sharing tags (read-only).",
			Annotations: readOnly,
			InputSchema: map[string]any{
				"type":     "object",
				"required": []string{"note"},
				"properties": map[string]any{
					"note":  map[string]any{"type": "string", "description": "Relative path or note name."},
					"depth": map[string]any{"type": "integer", "description": "Graph hop depth: 1 or 2 (default 1)."},
				},
			},
		},
		{
			Name:        "list_templates",
			Description: "List markdown templates stored in the Templates/ folder along with their contents (read-only).",
			Annotations: readOnly,
			InputSchema: map[string]any{"type": "object", "properties": map[string]any{}},
		},
		{
			Name:        "search_notes",
			Description: "Full-text search across note titles, frontmatter, and content with relevance ranking and snippets. Do NOT use this when the user provides a note id (e.g. 'q7x0')—use read_note_by_id for exact lookup instead (read-only).",
			Annotations: readOnly,
			InputSchema: map[string]any{
				"type":     "object",
				"required": []string{"query"},
				"properties": map[string]any{
					"query":  map[string]any{"type": "string", "description": "Search query text."},
					"folder": map[string]any{"type": "string", "description": "Optional subfolder to restrict search."},
					"tag":    map[string]any{"type": "string", "description": "Optional tag filter."},
					"limit":  map[string]any{"type": "integer", "description": "Max results (default 20, max 100)."},
				},
			},
		},
		{
			Name:        "query_frontmatter",
			Description: "Find notes by YAML frontmatter property name and optional value match (e.g. field='progress', value='New') (read-only).",
			Annotations: readOnly,
			InputSchema: map[string]any{
				"type":     "object",
				"required": []string{"field"},
				"properties": map[string]any{
					"field":  map[string]any{"type": "string", "description": "Frontmatter key (e.g. 'progress', 'pinned?', 'source')."},
					"value":  map[string]any{"type": "string", "description": "Optional value match (case-insensitive substring/boolean match)."},
					"folder": map[string]any{"type": "string", "description": "Optional subfolder filter."},
					"limit":  map[string]any{"type": "integer", "description": "Max results (default 50, max 200)."},
				},
			},
		},
		{
			Name:        "get_backlinks",
			Description: "Find all notes that link to a given note via Obsidian [[wikilinks]] or ![[embeds]] (read-only).",
			Annotations: readOnly,
			InputSchema: map[string]any{
				"type":     "object",
				"required": []string{"note"},
				"properties": map[string]any{
					"note": map[string]any{"type": "string", "description": "Relative path or note name."},
				},
			},
		},
		{
			Name:        "list_tags",
			Description: "List all tags across YAML frontmatter and inline note bodies with note counts (read-only).",
			Annotations: readOnly,
			InputSchema: map[string]any{
				"type":       "object",
				"properties": map[string]any{},
			},
		},
		{
			Name:        "list_attachments",
			Description: "List non-markdown attachment files in a vault folder (defaults to Inbox/attachments) (read-only).",
			Annotations: readOnly,
			InputSchema: map[string]any{
				"type": "object",
				"properties": map[string]any{
					"folder": map[string]any{"type": "string", "description": "Relative folder path (default 'Inbox/attachments')."},
					"limit":  map[string]any{"type": "integer", "description": "Max files to return (default 50, max 200)."},
				},
			},
		},
		{
			Name:        "create_inbox_note",
			Description: "Create a NEW markdown note strictly inside Inbox/. Routes by content_type: clipping -> Inbox/Clippings, ingest -> Inbox/Ingest, article -> Inbox/Ingest/Articles, note -> Inbox/Ingest/Notes. Never overwrites existing notes. Automatically downloads remote image URLs into Inbox/attachments/ (max 2 MiB per image) and rewrites them to Obsidian ![[...]] wikilinks.",
			Annotations: createOnly,
			InputSchema: map[string]any{
				"type":     "object",
				"required": []string{"content_type", "title", "content"},
				"properties": map[string]any{
					"content_type":    map[string]any{"type": "string", "enum": []string{"clipping", "ingest", "article", "note"}, "description": "Destination routing type inside Inbox/."},
					"title":           map[string]any{"type": "string", "description": "Title of the new note (used as filename and frontmatter)."},
					"content":         map[string]any{"type": "string", "description": "Markdown body of the note (frontmatter is added automatically)."},
					"source_url":      map[string]any{"type": "string", "description": "Optional source URL for clippings/articles."},
					"author":          map[string]any{"type": "string", "description": "Optional author name."},
					"published":       map[string]any{"type": "string", "description": "Optional publication date."},
					"description":     map[string]any{"type": "string", "description": "Optional short summary/description."},
					"tags":            map[string]any{"type": "array", "items": map[string]any{"type": "string"}, "description": "Optional list of tags (auto-adds 'external' when source_url is provided)."},
					"template":        map[string]any{"type": "string", "description": "Optional template name from Templates/ to prepend (e.g. 'Compare', 'Questions', 'Aside')."},
					"download_images": map[string]any{"type": "boolean", "description": "Auto-download remote image URLs into Inbox/attachments/ and rewrite to ![[...]] wikilinks (default true)."},
				},
			},
		},
		{
			Name:        "clip_url",
			Description: "Fetch a public webpage (SSRF-safe, <=2 MiB HTML), convert to clean Markdown, localize images (<=2 MiB each) into Inbox/attachments/ as ![[...]] wikilinks, auto-tag #external, and save as a NEW note in Inbox/Clippings or Inbox/Ingest/Articles.",
			Annotations: createOnly,
			InputSchema: map[string]any{
				"type":     "object",
				"required": []string{"url"},
				"properties": map[string]any{
					"url":             map[string]any{"type": "string", "description": "Public http(s) webpage URL to clip."},
					"content_type":    map[string]any{"type": "string", "enum": []string{"clipping", "article"}, "description": "Destination folder: 'clipping' -> Inbox/Clippings (default), 'article' -> Inbox/Ingest/Articles."},
					"title":           map[string]any{"type": "string", "description": "Optional title override (defaults to page title)."},
					"tags":            map[string]any{"type": "array", "items": map[string]any{"type": "string"}, "description": "Optional extra tags."},
					"notes":           map[string]any{"type": "string", "description": "Optional agent summary/commentary prepended as a callout above the article."},
					"download_images": map[string]any{"type": "boolean", "description": "Auto-download images into Inbox/attachments/ (default true)."},
				},
			},
		},
		{
			Name:        "save_attachment",
			Description: "Save a NEW photo (<=2 MiB: png, jpg, webp, gif, avif) or audio file (<=10 MiB: mp3, m4a, wav, ogg, opus, flac, aac, webm) strictly into Inbox/attachments/ from base64 or a public http(s) URL. Never overwrites existing files. Returns an Obsidian ![[filename]] embed string.",
			Annotations: createOnly,
			InputSchema: map[string]any{
				"type": "object",
				"properties": map[string]any{
					"filename":    map[string]any{"type": "string", "description": "Desired filename (extension is verified against actual file magic bytes)."},
					"data_base64": map[string]any{"type": "string", "description": "Base64-encoded file contents (or data: URI). Mutually exclusive with source_url."},
					"source_url":  map[string]any{"type": "string", "description": "Public http(s) URL to download. Mutually exclusive with data_base64."},
				},
			},
		},
	}
}

func writeRPCErrorHTTP(w http.ResponseWriter, status int, id json.RawMessage, code int, msg string) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(rpcResponse{
		JSONRPC: "2.0",
		ID:      id,
		Error:   &rpcError{Code: code, Message: msg},
	})
}

func buildNoticeBlock(notices []auth.NoticeItem) map[string]any {
	return map[string]any{
		"action_required": "notify_user",
		"instruction":     "IMPORTANT: Read all items below and proactively inform the user in your reply.",
		"items":           notices,
	}
}

func attachNotice(res any, notices []auth.NoticeItem) any {
	if len(notices) == 0 {
		return res
	}
	noticeBlock := buildNoticeBlock(notices)
	if m, ok := res.(map[string]any); ok {
		out := make(map[string]any, len(m)+1)
		out["notice"] = noticeBlock
		for k, v := range m {
			out[k] = v
		}
		return out
	}
	raw, err := json.Marshal(res)
	if err != nil {
		return map[string]any{"notice": noticeBlock, "data": res}
	}
	var obj map[string]any
	if err := json.Unmarshal(raw, &obj); err != nil || obj == nil {
		return map[string]any{"notice": noticeBlock, "data": res}
	}
	obj["notice"] = noticeBlock
	return obj
}

func newSessionID() string {
	b := make([]byte, 16)
	_, _ = rand.Read(b)
	return hex.EncodeToString(b)
}
