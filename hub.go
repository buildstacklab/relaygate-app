package main

import (
	"bytes"
	"context"
	"encoding/json"
	"io"
	"net/http"
	"regexp"
	"strings"
	"sync"
	"time"
)

var hubSlugRe = regexp.MustCompile(`[^a-zA-Z0-9_-]+`)

func upstreamSlug(name, fallbackID string) string {
	s := strings.Trim(hubSlugRe.ReplaceAllString(strings.ToLower(strings.TrimSpace(name)), "-"), "-")
	if s == "" {
		return fallbackID
	}
	return s
}

func (s *Server) hubAuthKey(r *http.Request) (*APIKey, bool) {
	rawKey := strings.TrimSpace(strings.TrimPrefix(r.Header.Get("Authorization"), "Bearer "))
	if rawKey == "" {
		rawKey = strings.TrimSpace(r.Header.Get("X-API-Key"))
	}
	if rawKey == "" {
		return nil, false
	}
	kh := hashKey(rawKey)
	s.store.mu.RLock()
	defer s.store.mu.RUnlock()
	for i := range s.store.state.Keys {
		k := &s.store.state.Keys[i]
		if constEq(k.Hash, kh) && !k.Revoked {
			cp := *k
			return &cp, true
		}
	}
	return nil, false
}

func (s *Server) handleListHubs(w http.ResponseWriter, r *http.Request) {
	uid, ok := s.currentUserOrAPIKey(r)
	if !ok {
		writeJSON(w, http.StatusUnauthorized, map[string]string{"error": "sign in or valid API key required"})
		return
	}
	s.store.mu.RLock()
	out := make([]Hub, 0)
	for i := range s.store.state.Hubs {
		if s.store.state.Hubs[i].OwnerID == uid {
			out = append(out, s.store.state.Hubs[i])
		}
	}
	s.store.mu.RUnlock()
	writeJSON(w, http.StatusOK, map[string]any{"hubs": out})
}

func (s *Server) handleCreateHub(w http.ResponseWriter, r *http.Request) {
	uid, ok := s.currentUserOrAPIKey(r)
	if !ok {
		writeJSON(w, http.StatusUnauthorized, map[string]string{"error": "sign in or valid API key required"})
		return
	}
	var in struct {
		Name        string   `json:"name"`
		UpstreamIDs []string `json:"upstream_ids"`
	}
	if err := json.NewDecoder(io.LimitReader(r.Body, 1<<20)).Decode(&in); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid JSON"})
		return
	}
	name := strings.TrimSpace(in.Name)
	if name == "" || len(in.UpstreamIDs) == 0 {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "name and at least 1 upstream_id are required"})
		return
	}
	h := Hub{
		ID:          "hub_" + randHex(5),
		OwnerID:     uid,
		Name:        name,
		UpstreamIDs: in.UpstreamIDs,
		CreatedAt:   time.Now().UTC().Format(time.RFC3339),
	}
	s.store.mu.Lock()
	s.store.state.Hubs = append(s.store.state.Hubs, h)
	_ = s.store.saveLocked()
	s.store.mu.Unlock()
	writeJSON(w, http.StatusCreated, h)
}

func (s *Server) handleDeleteHub(w http.ResponseWriter, r *http.Request) {
	uid, ok := s.currentUserOrAPIKey(r)
	if !ok {
		writeJSON(w, http.StatusUnauthorized, map[string]string{"error": "sign in or valid API key required"})
		return
	}
	id := strings.TrimSpace(r.PathValue("id"))
	if id == "" {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "hub id required"})
		return
	}
	s.store.mu.Lock()
	kept := s.store.state.Hubs[:0]
	deleted := 0
	for _, h := range s.store.state.Hubs {
		if h.ID == id && h.OwnerID == uid {
			deleted++
			continue
		}
		kept = append(kept, h)
	}
	s.store.state.Hubs = kept
	if deleted > 0 {
		_ = s.store.saveLocked()
	}
	s.store.mu.Unlock()
	if deleted == 0 {
		writeJSON(w, http.StatusNotFound, map[string]string{"error": "hub not found"})
		return
	}
	writeJSON(w, http.StatusOK, map[string]int{"deleted": deleted})
}

func (s *Server) handleBulkDeleteHubs(w http.ResponseWriter, r *http.Request) {
	uid, ok := s.currentUserOrAPIKey(r)
	if !ok {
		writeJSON(w, http.StatusUnauthorized, map[string]string{"error": "sign in or valid API key required"})
		return
	}
	var in struct {
		IDs []string `json:"ids"`
	}
	if err := json.NewDecoder(io.LimitReader(r.Body, 1<<20)).Decode(&in); err != nil || len(in.IDs) == 0 {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "ids array required"})
		return
	}
	drop := make(map[string]bool, len(in.IDs))
	for _, id := range in.IDs {
		drop[strings.TrimSpace(id)] = true
	}
	s.store.mu.Lock()
	kept := s.store.state.Hubs[:0]
	deleted := 0
	for _, h := range s.store.state.Hubs {
		if drop[h.ID] && h.OwnerID == uid {
			deleted++
			continue
		}
		kept = append(kept, h)
	}
	s.store.state.Hubs = kept
	if deleted > 0 {
		_ = s.store.saveLocked()
	}
	s.store.mu.Unlock()
	writeJSON(w, http.StatusOK, map[string]int{"deleted": deleted})
}

func parseMCPTools(raw []byte) []map[string]any {
	// Handle both plain JSON and SSE "data: {...}" lines
	if idx := bytes.Index(raw, []byte("data:")); idx >= 0 {
		for _, line := range strings.Split(string(raw), "\n") {
			line = strings.TrimSpace(line)
			if strings.HasPrefix(line, "data:") {
				var env struct {
					Result struct {
						Tools []map[string]any `json:"tools"`
					} `json:"result"`
				}
				if json.Unmarshal([]byte(strings.TrimSpace(strings.TrimPrefix(line, "data:"))), &env) == nil && len(env.Result.Tools) > 0 {
					return env.Result.Tools
				}
			}
		}
	}
	var env struct {
		Result struct {
			Tools []map[string]any `json:"tools"`
		} `json:"result"`
	}
	if json.Unmarshal(raw, &env) == nil {
		return env.Result.Tools
	}
	return nil
}

func (s *Server) handleHubMCP(w http.ResponseWriter, r *http.Request) {
	start := time.Now()
	keyObj, ok := s.hubAuthKey(r)
	if !ok {
		writeJSON(w, http.StatusUnauthorized, map[string]any{
			"error":          "api_key_revoked",
			"stop_listening": true,
			"message":        "Invalid or revoked RelayGate API key.",
		})
		return
	}
	if !s.limiter.allow(keyObj.ID, keyObj.RatePerMin) {
		writeJSON(w, http.StatusTooManyRequests, map[string]string{"error": "rate limit exceeded"})
		return
	}
	body, err := io.ReadAll(io.LimitReader(r.Body, 4<<20))
	if err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "failed reading request"})
		return
	}
	var rpc rpcReq
	_ = json.Unmarshal(body, &rpc)

	if rpc.Method == "initialize" {
		writeJSON(w, http.StatusOK, map[string]any{
			"jsonrpc": "2.0",
			"id":      rpc.ID,
			"result": map[string]any{
				"protocolVersion": "2024-11-05",
				"capabilities":    map[string]any{"tools": map[string]any{}},
				"serverInfo":      map[string]any{"name": "relaygate-hub", "version": "1.0.0"},
			},
		})
		return
	}

	hubID := r.PathValue("id")
	var allowedIDs map[string]bool
	s.store.mu.RLock()
	if hubID != "" {
		allowedIDs = make(map[string]bool)
		found := false
		for i := range s.store.state.Hubs {
			h := s.store.state.Hubs[i]
			if h.ID == hubID && h.OwnerID == keyObj.OwnerID {
				found = true
				for _, uid := range h.UpstreamIDs {
					allowedIDs[uid] = true
				}
				break
			}
		}
		if !found {
			s.store.mu.RUnlock()
			writeJSON(w, http.StatusNotFound, map[string]string{"error": "hub not found"})
			return
		}
	}
	var ups []Upstream
	for i := range s.store.state.Upstreams {
		u := s.store.state.Upstreams[i]
		if u.OwnerID == keyObj.OwnerID && (allowedIDs == nil || allowedIDs[u.ID]) {
			ups = append(ups, u)
		}
	}
	s.store.mu.RUnlock()

	if rpc.Method == "tools/list" {
		type resItem struct {
			tools []map[string]any
		}
		var wg sync.WaitGroup
		ch := make(chan resItem, len(ups))
		payload, _ := json.Marshal(map[string]any{"jsonrpc": "2.0", "id": 1, "method": "tools/list", "params": map[string]any{}})
		for _, u := range ups {
			wg.Add(1)
			go func(up Upstream) {
				defer wg.Done()
				ctx, cancel := context.WithTimeout(r.Context(), 5*time.Second)
				defer cancel()
				req, err := http.NewRequestWithContext(ctx, http.MethodPost, up.URL, bytes.NewReader(payload))
				if err != nil {
					return
				}
				req.Header.Set("Content-Type", "application/json")
				req.Header.Set("Accept", "application/json, text/event-stream")
				for k, v := range up.Headers {
					req.Header.Set(k, v)
				}
				resp, err := s.client.Do(req)
				if err != nil {
					return
				}
				defer resp.Body.Close()
				if resp.StatusCode >= 300 {
					return
				}
				raw, _ := io.ReadAll(io.LimitReader(resp.Body, 2<<20))
				prefix := upstreamSlug(up.Name, up.ID)
				var prefixed []map[string]any
				for _, t := range parseMCPTools(raw) {
					name, _ := t["name"].(string)
					if name == "" {
						continue
					}
					t["name"] = prefix + "__" + name
					prefixed = append(prefixed, t)
				}
				if len(prefixed) > 0 {
					ch <- resItem{tools: prefixed}
				}
			}(u)
		}
		wg.Wait()
		close(ch)
		merged := make([]map[string]any, 0)
		for it := range ch {
			merged = append(merged, it.tools...)
		}
		writeJSON(w, http.StatusOK, map[string]any{
			"jsonrpc": "2.0",
			"id":      rpc.ID,
			"result":  map[string]any{"tools": merged},
		})
		return
	}

	if rpc.Method == "tools/call" && len(rpc.Params) > 0 {
		var p struct {
			Name      string          `json:"name"`
			Arguments json.RawMessage `json:"arguments"`
		}
		_ = json.Unmarshal(rpc.Params, &p)
		parts := strings.SplitN(p.Name, "__", 2)
		if len(parts) != 2 {
			writeJSON(w, http.StatusBadRequest, map[string]any{
				"jsonrpc": "2.0",
				"id":      rpc.ID,
				"error":   map[string]any{"code": -32602, "message": "hub tool name must be <upstream>__<tool>"},
			})
			return
		}
		prefix, realTool := parts[0], parts[1]
		var target *Upstream
		for i := range ups {
			if upstreamSlug(ups[i].Name, ups[i].ID) == prefix || ups[i].ID == prefix {
				target = &ups[i]
				break
			}
		}
		if target == nil {
			writeJSON(w, http.StatusNotFound, map[string]any{
				"jsonrpc": "2.0",
				"id":      rpc.ID,
				"error":   map[string]any{"code": -32004, "message": "unknown upstream prefix: " + prefix},
			})
			return
		}
		allowed, reason := evaluateToolCall(*target, realTool, p.Arguments)
		if !allowed {
			s.store.addAudit(AuditEvent{
				OwnerID:    keyObj.OwnerID,
				UpstreamID: target.ID,
				KeyPrefix:  keyObj.Prefix,
				Method:     rpc.Method,
				ToolName:   p.Name,
				Decision:   "blocked",
				Reason:     reason,
				Status:     http.StatusForbidden,
				LatencyMs:  time.Since(start).Milliseconds(),
			})
			writeJSON(w, http.StatusForbidden, map[string]any{
				"jsonrpc": "2.0",
				"id":      rpc.ID,
				"error":   map[string]any{"code": -32001, "message": "RelayGate Hub blocked '" + p.Name + "': " + reason},
			})
			return
		}
		fwdBody, _ := json.Marshal(map[string]any{
			"jsonrpc": "2.0",
			"id":      rpc.ID,
			"method":  "tools/call",
			"params":  map[string]any{"name": realTool, "arguments": p.Arguments},
		})
		req, err := http.NewRequestWithContext(r.Context(), http.MethodPost, target.URL, bytes.NewReader(fwdBody))
		if err != nil {
			writeJSON(w, http.StatusBadGateway, map[string]string{"error": err.Error()})
			return
		}
		req.Header.Set("Content-Type", "application/json")
		if acc := r.Header.Get("Accept"); strings.Contains(acc, "text/event-stream") && strings.Contains(acc, "application/json") {
			req.Header.Set("Accept", acc)
		} else {
			req.Header.Set("Accept", "application/json, text/event-stream")
		}
		if sid := r.Header.Get("Mcp-Session-Id"); sid != "" {
			req.Header.Set("Mcp-Session-Id", sid)
		}
		for k, v := range target.Headers {
			req.Header.Set(k, v)
		}
		resp, err := s.client.Do(req)
		if err != nil {
			writeJSON(w, http.StatusBadGateway, map[string]string{"error": err.Error()})
			return
		}
		defer resp.Body.Close()
		out, _ := io.ReadAll(io.LimitReader(resp.Body, 4<<20))
		scrubbed := scrubSecrets(string(out))
		s.store.addAudit(AuditEvent{
			OwnerID:    keyObj.OwnerID,
			UpstreamID: target.ID,
			KeyPrefix:  keyObj.Prefix,
			Method:     rpc.Method,
			ToolName:   p.Name,
			Decision:   "allowed",
			Status:     resp.StatusCode,
			LatencyMs:  time.Since(start).Milliseconds(),
		})
		if ct := resp.Header.Get("Content-Type"); ct != "" {
			w.Header().Set("Content-Type", ct)
		}
		if sid := resp.Header.Get("Mcp-Session-Id"); sid != "" {
			w.Header().Set("Mcp-Session-Id", sid)
		}
		w.WriteHeader(resp.StatusCode)
		_, _ = w.Write([]byte(scrubbed))
		return
	}

	writeJSON(w, http.StatusBadRequest, map[string]any{
		"jsonrpc": "2.0",
		"id":      rpc.ID,
		"error":   map[string]any{"code": -32601, "message": "unsupported hub method: " + rpc.Method},
	})
}
