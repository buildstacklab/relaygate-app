package main

import (
	"encoding/json"
	"os"
	"path"
	"path/filepath"
	"strings"
	"sync"
	"time"
)

type Upstream struct {
	ID         string            `json:"id"`
	OwnerID    string            `json:"owner_id,omitempty"`
	Name       string            `json:"name"`
	URL        string            `json:"url"`
	Headers    map[string]string `json:"headers,omitempty"`
	BlockRules []string          `json:"block_rules"`
	AllowRules []string          `json:"allow_rules"`
	ArgRules   []string          `json:"arg_rules,omitempty"`
	CreatedAt  string            `json:"created_at"`
}

type APIKey struct {
	ID         string `json:"id"`
	OwnerID    string `json:"owner_id,omitempty"`
	Name       string `json:"name"`
	Prefix     string `json:"prefix"`
	Hash       string `json:"hash"`
	UpstreamID string `json:"upstream_id"`
	RatePerMin int    `json:"rate_per_min"`
	Revoked    bool   `json:"revoked"`
	CreatedAt  string `json:"created_at"`
}

type AuditEvent struct {
	ID         string `json:"id"`
	OwnerID    string `json:"owner_id,omitempty"`
	Timestamp  string `json:"timestamp"`
	UpstreamID string `json:"upstream_id"`
	KeyPrefix  string `json:"key_prefix"`
	Method     string `json:"method"`
	ToolName   string `json:"tool_name,omitempty"`
	Decision   string `json:"decision"`
	Reason     string `json:"reason,omitempty"`
	Status     int    `json:"status"`
	LatencyMs  int64  `json:"latency_ms"`
}

type Hub struct {
	ID          string   `json:"id"`
	OwnerID     string   `json:"owner_id,omitempty"`
	Name        string   `json:"name"`
	UpstreamIDs []string `json:"upstream_ids"`
	CreatedAt   string   `json:"created_at"`
}

type State struct {
	Upstreams []Upstream   `json:"upstreams"`
	Hubs      []Hub        `json:"hubs,omitempty"`
	Keys      []APIKey     `json:"keys"`
	Logs      []AuditEvent `json:"logs"`
}

type Store struct {
	mu    sync.RWMutex
	path  string
	state State
}

func newStore(p string) (*Store, error) {
	s := &Store{path: p}
	if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil {
		return nil, err
	}
	b, err := os.ReadFile(p)
	if err == nil {
		_ = json.Unmarshal(b, &s.state)
	}
	return s, nil
}

func (s *Store) saveLocked() error {
	tmp := s.path + ".tmp"
	b, err := json.MarshalIndent(s.state, "", "  ")
	if err != nil {
		return err
	}
	if err := os.WriteFile(tmp, b, 0o600); err != nil {
		return err
	}
	return os.Rename(tmp, s.path)
}

func matchToolRule(pattern, tool string) bool {
	pattern = strings.TrimSpace(strings.ToLower(pattern))
	tool = strings.TrimSpace(strings.ToLower(tool))
	if pattern == "" || tool == "" {
		return false
	}
	ok, err := path.Match(pattern, tool)
	if err != nil {
		return strings.Contains(tool, pattern)
	}
	return ok
}

func checkToolPolicy(u Upstream, tool string) (allowed bool, reason string) {
	for _, pat := range u.BlockRules {
		if matchToolRule(pat, tool) {
			return false, "blocked by rule: " + pat
		}
	}
	if len(u.AllowRules) > 0 {
		for _, pat := range u.AllowRules {
			if matchToolRule(pat, tool) {
				return true, ""
			}
		}
		return false, "not in allow_rules"
	}
	return true, ""
}

func (s *Store) addAudit(ev AuditEvent) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if ev.ID == "" {
		ev.ID = "ev_" + randHex(5)
	}
	if ev.Timestamp == "" {
		ev.Timestamp = time.Now().UTC().Format(time.RFC3339)
	}
	s.state.Logs = append([]AuditEvent{ev}, s.state.Logs...)
	if len(s.state.Logs) > 300 {
		s.state.Logs = s.state.Logs[:300]
	}
	_ = s.saveLocked()
}
