package main

import (
	"bytes"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"testing"
)

func TestDeriveUpstreamName(t *testing.T) {
	cases := map[string]string{
		"https://mcp.context7.com/mcp":       "context7",
		"https://docs.mcp.cloudflare.com/x":  "cloudflare",
		"https://www.example.io/mcp":         "example",
	}
	for in, want := range cases {
		if got := deriveUpstreamName(in); got != want {
			t.Fatalf("deriveUpstreamName(%q) = %q, want %q", in, got, want)
		}
	}
}

func TestBulkCreateUpstreamsE2E(t *testing.T) {
	dir := t.TempDir()
	st, err := newStore(filepath.Join(dir, "state.json"))
	if err != nil {
		t.Fatalf("newStore: %v", err)
	}
	rawKey := "rg_live_test_bulk_key"
	st.state.Keys = append(st.state.Keys, APIKey{
		ID:      "key_test",
		OwnerID: "user_1",
		Name:    "test",
		Hash:    hashKey(rawKey),
	})
	srv := &Server{store: st}

	// 1. Unauthenticated -> 401
	req := httptest.NewRequest(http.MethodPost, "/api/upstreams/bulk", bytes.NewBufferString(`{"urls":["https://mcp.context7.com/mcp"]}`))
	rec := httptest.NewRecorder()
	srv.handleBulkCreateUpstreams(rec, req)
	if rec.Code != http.StatusUnauthorized {
		t.Fatalf("unauth expected 401, got %d", rec.Code)
	}

	// 2. Invalid URL -> 400
	req = httptest.NewRequest(http.MethodPost, "/api/upstreams/bulk", bytes.NewBufferString(`{"urls":["not-a-url"]}`))
	req.Header.Set("Authorization", "Bearer "+rawKey)
	rec = httptest.NewRecorder()
	srv.handleBulkCreateUpstreams(rec, req)
	if rec.Code != http.StatusBadRequest {
		t.Fatalf("invalid url expected 400, got %d", rec.Code)
	}

	// 3. Create 2 new + Named Hub -> 201
	req = httptest.NewRequest(http.MethodPost, "/api/upstreams/bulk", bytes.NewBufferString(`{"urls":["https://mcp.context7.com/mcp","https://mcp.deepwiki.com/mcp"],"hub_name":"docs-hub"}`))
	req.Header.Set("Authorization", "Bearer "+rawKey)
	rec = httptest.NewRecorder()
	srv.handleBulkCreateUpstreams(rec, req)
	if rec.Code != http.StatusCreated {
		t.Fatalf("create expected 201, got %d: %s", rec.Code, rec.Body.String())
	}
	var res1 struct {
		Created []Upstream `json:"created"`
		Reused  []Upstream `json:"reused"`
		Hub     *Hub       `json:"hub"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &res1); err != nil {
		t.Fatalf("unmarshal res1: %v", err)
	}
	if len(res1.Created) != 2 || len(res1.Reused) != 0 || res1.Hub == nil || len(res1.Hub.UpstreamIDs) != 2 {
		t.Fatalf("unexpected res1: %+v", res1)
	}

	// 4. Re-send same 2 + 1 new -> reused: 2, created: 1
	req = httptest.NewRequest(http.MethodPost, "/api/upstreams/bulk", bytes.NewBufferString(`{"urls":["https://mcp.context7.com/mcp","https://mcp.deepwiki.com/mcp","https://mcp.semgrep.ai/mcp"]}`))
	req.Header.Set("Authorization", "Bearer "+rawKey)
	rec = httptest.NewRecorder()
	srv.handleBulkCreateUpstreams(rec, req)
	if rec.Code != http.StatusCreated {
		t.Fatalf("dedupe expected 201, got %d: %s", rec.Code, rec.Body.String())
	}
	var res2 struct {
		Created []Upstream `json:"created"`
		Reused  []Upstream `json:"reused"`
		Hub     *Hub       `json:"hub"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &res2); err != nil {
		t.Fatalf("unmarshal res2: %v", err)
	}
	if len(res2.Created) != 1 || len(res2.Reused) != 2 || res2.Hub != nil {
		t.Fatalf("unexpected res2: %+v", res2)
	}
}
