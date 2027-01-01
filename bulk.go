package main

import (
	"encoding/json"
	"io"
	"net/http"
	"net/url"
	"strings"
	"time"
)

func deriveUpstreamName(rawURL string) string {
	u, err := url.Parse(strings.TrimSpace(rawURL))
	if err != nil || u.Host == "" {
		return "upstream"
	}
	host := strings.ToLower(u.Hostname())
	host = strings.TrimPrefix(host, "www.")
	host = strings.TrimPrefix(host, "docs.")
	host = strings.TrimPrefix(host, "mcp.")
	parts := strings.Split(host, ".")
	name := parts[0]
	if name == "" {
		return "upstream"
	}
	return upstreamSlug(name, "")
}

func (s *Server) handleBulkCreateUpstreams(w http.ResponseWriter, r *http.Request) {
	uid, ok := s.currentUserOrAPIKey(r)
	if !ok {
		writeJSON(w, http.StatusUnauthorized, map[string]string{"error": "sign in or valid API key required"})
		return
	}
	var in struct {
		URLs       []string `json:"urls"`
		BlockRules []string `json:"block_rules"`
		ArgRules   []string `json:"arg_rules"`
		HubName    string   `json:"hub_name"`
	}
	if err := json.NewDecoder(io.LimitReader(r.Body, 1<<20)).Decode(&in); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid JSON"})
		return
	}
	cleaned := make([]string, 0, len(in.URLs))
	seenInput := make(map[string]bool)
	for _, raw := range in.URLs {
		uStr := strings.TrimSpace(raw)
		if uStr == "" {
			continue
		}
		parsed, err := url.Parse(uStr)
		if err != nil || (parsed.Scheme != "http" && parsed.Scheme != "https") || parsed.Host == "" {
			writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid URL: " + uStr})
			return
		}
		if seenInput[uStr] {
			continue
		}
		seenInput[uStr] = true
		cleaned = append(cleaned, uStr)
	}
	if len(cleaned) == 0 {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "at least 1 valid http(s) URL is required"})
		return
	}
	if len(in.BlockRules) == 0 {
		in.BlockRules = []string{"delete_*", "drop_*", "exec_*"}
	}

	s.store.mu.Lock()
	owned := 0
	existingByURL := make(map[string]Upstream)
	for i := range s.store.state.Upstreams {
		up := s.store.state.Upstreams[i]
		if up.OwnerID == uid {
			owned++
			existingByURL[up.URL] = up
		}
	}

	created := make([]Upstream, 0)
	reused := make([]Upstream, 0)
	allIDs := make([]string, 0, len(cleaned))
	now := time.Now().UTC().Format(time.RFC3339)

	for _, uStr := range cleaned {
		if ex, ok := existingByURL[uStr]; ok {
			ex.Headers = nil
			reused = append(reused, ex)
			allIDs = append(allIDs, ex.ID)
			continue
		}
		if owned >= 100 {
			s.store.mu.Unlock()
			writeJSON(w, http.StatusTooManyRequests, map[string]string{"error": "upstream limit reached (max 100 per account)"})
			return
		}
		u := Upstream{
			ID:         "up_" + randHex(5),
			OwnerID:    uid,
			Name:       deriveUpstreamName(uStr),
			URL:        uStr,
			BlockRules: in.BlockRules,
			ArgRules:   in.ArgRules,
			CreatedAt:  now,
		}
		s.store.state.Upstreams = append(s.store.state.Upstreams, u)
		existingByURL[uStr] = u
		owned++
		u.Headers = nil
		created = append(created, u)
		allIDs = append(allIDs, u.ID)
	}

	var hub *Hub
	if hName := strings.TrimSpace(in.HubName); hName != "" && len(allIDs) > 0 {
		h := Hub{
			ID:          "hub_" + randHex(5),
			OwnerID:     uid,
			Name:        hName,
			UpstreamIDs: allIDs,
			CreatedAt:   now,
		}
		s.store.state.Hubs = append(s.store.state.Hubs, h)
		hub = &h
	}
	_ = s.store.saveLocked()
	s.store.mu.Unlock()

	writeJSON(w, http.StatusCreated, map[string]any{
		"created": created,
		"reused":  reused,
		"hub":     hub,
	})
}

func (s *Server) deleteUpstreamsByIDs(uid string, drop map[string]bool) int {
	s.store.mu.Lock()
	defer s.store.mu.Unlock()
	kept := s.store.state.Upstreams[:0]
	deleted := 0
	for _, u := range s.store.state.Upstreams {
		if drop[u.ID] && u.OwnerID == uid {
			deleted++
			continue
		}
		kept = append(kept, u)
	}
	s.store.state.Upstreams = kept
	if deleted > 0 {
		for i := range s.store.state.Hubs {
			if s.store.state.Hubs[i].OwnerID != uid {
				continue
			}
			filtered := s.store.state.Hubs[i].UpstreamIDs[:0]
			for _, id := range s.store.state.Hubs[i].UpstreamIDs {
				if !drop[id] {
					filtered = append(filtered, id)
				}
			}
			s.store.state.Hubs[i].UpstreamIDs = filtered
		}
		_ = s.store.saveLocked()
	}
	return deleted
}

func (s *Server) handleDeleteUpstream(w http.ResponseWriter, r *http.Request) {
	uid, ok := s.currentUserOrAPIKey(r)
	if !ok {
		writeJSON(w, http.StatusUnauthorized, map[string]string{"error": "sign in or valid API key required"})
		return
	}
	id := strings.TrimSpace(r.PathValue("id"))
	if id == "" {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "upstream id required"})
		return
	}
	deleted := s.deleteUpstreamsByIDs(uid, map[string]bool{id: true})
	if deleted == 0 {
		writeJSON(w, http.StatusNotFound, map[string]string{"error": "upstream not found"})
		return
	}
	writeJSON(w, http.StatusOK, map[string]int{"deleted": deleted})
}

func (s *Server) handleBulkDeleteUpstreams(w http.ResponseWriter, r *http.Request) {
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
	deleted := s.deleteUpstreamsByIDs(uid, drop)
	writeJSON(w, http.StatusOK, map[string]int{"deleted": deleted})
}
