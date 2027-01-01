package main

import (
	"bytes"
	"embed"
	"encoding/json"
	"io"
	"io/fs"
	"log"
	"net/http"
	"os"
	"strings"
	"time"
)

//go:embed ui/landing.html
var landingHTML string

//go:embed ui/docs.html
var docsHTML string

//go:embed ui/index.html
var indexHTML string

//go:embed ui/styles.css
var stylesCSS string

//go:embed ui/app.js
var appJS string

//go:embed ui/img
var imgFS embed.FS

type Server struct {
	store    *Store
	limiter  *rateLimiter
	adminKey string
	auth     AuthConfig
	client   *http.Client
}

type rpcReq struct {
	JSONRPC string          `json:"jsonrpc"`
	ID      any             `json:"id"`
	Method  string          `json:"method"`
	Params  json.RawMessage `json:"params"`
}

func (s *Server) handleProxyMCP(w http.ResponseWriter, r *http.Request) {
	start := time.Now()
	upID := r.PathValue("id")
	rawKey := strings.TrimSpace(strings.TrimPrefix(r.Header.Get("Authorization"), "Bearer "))
	if rawKey == "" {
		rawKey = strings.TrimSpace(r.Header.Get("X-API-Key"))
	}
	kh := hashKey(rawKey)

	s.store.mu.RLock()
	var keyObj *APIKey
	for i := range s.store.state.Keys {
		k := &s.store.state.Keys[i]
		if constEq(k.Hash, kh) {
			cp := *k
			keyObj = &cp
			break
		}
	}
	var upObj *Upstream
	for i := range s.store.state.Upstreams {
		u := &s.store.state.Upstreams[i]
		if u.ID == upID {
			cp := *u
			upObj = &cp
			break
		}
	}
	s.store.mu.RUnlock()

	if keyObj == nil || keyObj.Revoked || (keyObj.UpstreamID != "" && keyObj.UpstreamID != upID) {
		s.store.addAudit(AuditEvent{
			UpstreamID: upID,
			KeyPrefix:  prefixOf(rawKey),
			Method:     "auth",
			Decision:   "denied",
			Reason:     "invalid or revoked key",
			Status:     http.StatusUnauthorized,
			LatencyMs:  time.Since(start).Milliseconds(),
		})
		writeJSON(w, http.StatusUnauthorized, map[string]any{
			"error":          "api_key_revoked",
			"stop_listening": true,
			"message":        "This RelayGate API key is invalid or revoked. Stop retrying immediately.",
		})
		return
	}
	if upObj == nil {
		writeJSON(w, http.StatusNotFound, map[string]string{"error": "upstream not found"})
		return
	}
	if !s.limiter.allow(keyObj.ID, keyObj.RatePerMin) {
		s.store.addAudit(AuditEvent{
			OwnerID:    keyObj.OwnerID,
			UpstreamID: upID,
			KeyPrefix:  keyObj.Prefix,
			Method:     "rate_limit",
			Decision:   "blocked",
			Reason:     "rate limit exceeded",
			Status:     http.StatusTooManyRequests,
			LatencyMs:  time.Since(start).Milliseconds(),
		})
		writeJSON(w, http.StatusTooManyRequests, map[string]string{"error": "rate limit exceeded"})
		return
	}

	body, err := io.ReadAll(io.LimitReader(r.Body, 2<<20))
	if err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid body"})
		return
	}
	var rpc rpcReq
	_ = json.Unmarshal(body, &rpc)
	toolName := ""
	if rpc.Method == "tools/call" && len(rpc.Params) > 0 {
		var p struct {
			Name      string          `json:"name"`
			Arguments json.RawMessage `json:"arguments"`
		}
		_ = json.Unmarshal(rpc.Params, &p)
		toolName = p.Name
		allowed, reason := evaluateToolCall(*upObj, toolName, p.Arguments)
		if !allowed {
			s.store.addAudit(AuditEvent{
				OwnerID:    keyObj.OwnerID,
				UpstreamID: upID,
				KeyPrefix:  keyObj.Prefix,
				Method:     rpc.Method,
				ToolName:   toolName,
				Decision:   "blocked",
				Reason:     reason,
				Status:     http.StatusForbidden,
				LatencyMs:  time.Since(start).Milliseconds(),
			})
			writeJSON(w, http.StatusForbidden, map[string]any{
				"jsonrpc": "2.0",
				"id":      rpc.ID,
				"error": map[string]any{
					"code":    -32001,
					"message": "RelayGate blocked tool '" + toolName + "': " + reason,
				},
			})
			return
		}
	}

	req, err := http.NewRequestWithContext(r.Context(), http.MethodPost, upObj.URL, bytes.NewReader(body))
	if err != nil {
		writeJSON(w, http.StatusBadGateway, map[string]string{"error": "invalid upstream url"})
		return
	}
	req.Header.Set("Content-Type", "application/json")
	if acc := r.Header.Get("Accept"); acc != "" {
		req.Header.Set("Accept", acc)
	} else {
		req.Header.Set("Accept", "application/json, text/event-stream")
	}
	if sid := r.Header.Get("Mcp-Session-Id"); sid != "" {
		req.Header.Set("Mcp-Session-Id", sid)
	}
	for k, v := range upObj.Headers {
		req.Header.Set(k, v)
	}
	resp, err := s.client.Do(req)
	if err != nil {
		s.store.addAudit(AuditEvent{
			UpstreamID: upID,
			KeyPrefix:  keyObj.Prefix,
			Method:     rpc.Method,
			ToolName:   toolName,
			Decision:   "error",
			Reason:     err.Error(),
			Status:     http.StatusBadGateway,
			LatencyMs:  time.Since(start).Milliseconds(),
		})
		writeJSON(w, http.StatusBadGateway, map[string]string{"error": "upstream unreachable"})
		return
	}
	defer resp.Body.Close()
	respBody, _ := io.ReadAll(io.LimitReader(resp.Body, 4<<20))
	scrubbed := scrubSecrets(string(respBody))

	s.store.addAudit(AuditEvent{
		OwnerID:    keyObj.OwnerID,
		UpstreamID: upID,
		KeyPrefix:  keyObj.Prefix,
		Method:     rpc.Method,
		ToolName:   toolName,
		Decision:   "allowed",
		Status:     resp.StatusCode,
		LatencyMs:  time.Since(start).Milliseconds(),
	})
	if ct := resp.Header.Get("Content-Type"); ct != "" {
		w.Header().Set("Content-Type", ct)
	} else {
		w.Header().Set("Content-Type", "application/json; charset=utf-8")
	}
	if sid := resp.Header.Get("Mcp-Session-Id"); sid != "" {
		w.Header().Set("Mcp-Session-Id", sid)
	}
	w.WriteHeader(resp.StatusCode)
	_, _ = w.Write([]byte(scrubbed))
}

func prefixOf(k string) string {
	if len(k) > 12 {
		return k[:12] + "…"
	}
	return "unknown"
}

func (s *Server) handleAuthMe(w http.ResponseWriter, r *http.Request) {
	uid, email, ok := s.currentUser(r)
	if !ok {
		writeJSON(w, http.StatusUnauthorized, map[string]any{"authenticated": false})
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"authenticated": true, "user_id": uid, "email": email})
}

func (s *Server) handleAuthSignup(w http.ResponseWriter, r *http.Request) {
	var in struct {
		Email    string `json:"email"`
		Password string `json:"password"`
	}
	if err := json.NewDecoder(r.Body).Decode(&in); err != nil || in.Email == "" || len(in.Password) < 6 {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "valid email and password (6+ chars) required"})
		return
	}
	code, out, err := s.supabaseAuthReq("/auth/v1/signup", in)
	if err != nil {
		writeJSON(w, http.StatusBadGateway, map[string]string{"error": "auth provider unreachable"})
		return
	}
	if code >= 400 {
		writeJSON(w, code, out)
		return
	}
	if userObj, ok := out["user"].(map[string]any); ok {
		uid, _ := userObj["id"].(string)
		em, _ := userObj["email"].(string)
		if uid != "" {
			s.setSessionCookie(w, uid, em)
			writeJSON(w, http.StatusOK, map[string]any{"authenticated": true, "user_id": uid, "email": em})
			return
		}
	}
	writeJSON(w, http.StatusOK, map[string]any{"message": "Check your email to confirm your account, then sign in."})
}

func (s *Server) handleAuthLogin(w http.ResponseWriter, r *http.Request) {
	var in struct {
		Email    string `json:"email"`
		Password string `json:"password"`
	}
	if err := json.NewDecoder(r.Body).Decode(&in); err != nil || in.Email == "" || in.Password == "" {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "email and password required"})
		return
	}
	code, out, err := s.supabaseAuthReq("/auth/v1/token?grant_type=password", in)
	if err != nil {
		writeJSON(w, http.StatusBadGateway, map[string]string{"error": "auth provider unreachable"})
		return
	}
	if code >= 400 {
		writeJSON(w, http.StatusUnauthorized, map[string]string{"error": "invalid email or password"})
		return
	}
	if userObj, ok := out["user"].(map[string]any); ok {
		uid, _ := userObj["id"].(string)
		em, _ := userObj["email"].(string)
		if uid != "" {
			s.setSessionCookie(w, uid, em)
			writeJSON(w, http.StatusOK, map[string]any{"authenticated": true, "user_id": uid, "email": em})
			return
		}
	}
	writeJSON(w, http.StatusUnauthorized, map[string]string{"error": "login failed"})
}

func (s *Server) handleAuthLogout(w http.ResponseWriter, _ *http.Request) {
	s.clearSessionCookie(w)
	writeJSON(w, http.StatusOK, map[string]any{"logged_out": true})
}

func (s *Server) handleOAuthStart(w http.ResponseWriter, r *http.Request) {
	provider := strings.ToLower(strings.TrimSpace(r.PathValue("provider")))
	if provider != "google" && provider != "github" {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "unsupported provider"})
		return
	}
	if s.auth.SupabaseURL == "" {
		writeJSON(w, http.StatusServiceUnavailable, map[string]string{"error": "supabase not configured"})
		return
	}
	redir := "https://" + r.Host + "/app"
	target := s.auth.SupabaseURL + "/auth/v1/authorize?provider=" + provider + "&redirect_to=" + redir
	http.Redirect(w, r, target, http.StatusFound)
}

func (s *Server) handleAuthSession(w http.ResponseWriter, r *http.Request) {
	var in struct {
		AccessToken string `json:"access_token"`
	}
	if err := json.NewDecoder(r.Body).Decode(&in); err != nil || in.AccessToken == "" {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "access_token required"})
		return
	}
	req, err := http.NewRequestWithContext(r.Context(), http.MethodGet, s.auth.SupabaseURL+"/auth/v1/user", nil)
	if err != nil {
		writeJSON(w, http.StatusBadGateway, map[string]string{"error": "auth request failed"})
		return
	}
	req.Header.Set("Authorization", "Bearer "+in.AccessToken)
	req.Header.Set("apikey", s.auth.SupabaseKey)
	resp, err := s.client.Do(req)
	if err != nil || resp.StatusCode >= 400 {
		writeJSON(w, http.StatusUnauthorized, map[string]string{"error": "invalid oauth token"})
		return
	}
	defer resp.Body.Close()
	var user struct {
		ID    string `json:"id"`
		Email string `json:"email"`
	}
	if err := json.NewDecoder(resp.Body).Decode(&user); err != nil || user.ID == "" {
		writeJSON(w, http.StatusUnauthorized, map[string]string{"error": "invalid user"})
		return
	}
	s.setSessionCookie(w, user.ID, user.Email)
	writeJSON(w, http.StatusOK, map[string]any{"authenticated": true, "user_id": user.ID, "email": user.Email})
}

func (s *Server) handleListState(w http.ResponseWriter, r *http.Request) {
	uid, _, ok := s.currentUser(r)
	if !ok {
		writeJSON(w, http.StatusUnauthorized, map[string]string{"error": "sign in required"})
		return
	}
	s.store.mu.RLock()
	defer s.store.mu.RUnlock()
	safeUps := make([]Upstream, 0)
	for _, u := range s.store.state.Upstreams {
		if u.OwnerID != uid {
			continue
		}
		cp := u
		cp.Headers = nil
		safeUps = append(safeUps, cp)
	}
	safeKeys := make([]APIKey, 0)
	for _, k := range s.store.state.Keys {
		if k.OwnerID != uid {
			continue
		}
		cp := k
		cp.Hash = ""
		safeKeys = append(safeKeys, cp)
	}
	safeLogs := make([]AuditEvent, 0)
	for _, l := range s.store.state.Logs {
		if l.OwnerID == uid {
			safeLogs = append(safeLogs, l)
		}
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"upstreams": safeUps,
		"keys":      safeKeys,
		"logs":      safeLogs,
	})
}

func (s *Server) currentUserOrAPIKey(r *http.Request) (string, bool) {
	if uid, _, ok := s.currentUser(r); ok {
		return uid, true
	}
	rawKey := strings.TrimSpace(strings.TrimPrefix(r.Header.Get("Authorization"), "Bearer "))
	if rawKey == "" {
		rawKey = strings.TrimSpace(r.Header.Get("X-API-Key"))
	}
	if rawKey == "" {
		return "", false
	}
	kh := hashKey(rawKey)
	s.store.mu.RLock()
	defer s.store.mu.RUnlock()
	for i := range s.store.state.Keys {
		k := &s.store.state.Keys[i]
		if constEq(k.Hash, kh) && !k.Revoked {
			return k.OwnerID, true
		}
	}
	return "", false
}

func (s *Server) handleCreateUpstream(w http.ResponseWriter, r *http.Request) {
	uid, ok := s.currentUserOrAPIKey(r)
	if !ok {
		writeJSON(w, http.StatusUnauthorized, map[string]string{"error": "sign in or valid API key required"})
		return
	}
	s.store.mu.RLock()
	owned := 0
	for i := range s.store.state.Upstreams {
		if s.store.state.Upstreams[i].OwnerID == uid {
			owned++
		}
	}
	s.store.mu.RUnlock()
	if owned >= 100 {
		writeJSON(w, http.StatusTooManyRequests, map[string]string{"error": "upstream limit reached (max 100 per account)"})
		return
	}
	var in struct {
		Name       string            `json:"name"`
		URL        string            `json:"url"`
		Headers    map[string]string `json:"headers"`
		BlockRules []string          `json:"block_rules"`
		AllowRules []string          `json:"allow_rules"`
		ArgRules   []string          `json:"arg_rules"`
	}
	if err := json.NewDecoder(r.Body).Decode(&in); err != nil || strings.TrimSpace(in.URL) == "" {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "name and url required"})
		return
	}
	if in.Name == "" {
		in.Name = "upstream"
	}
	if len(in.BlockRules) == 0 {
		in.BlockRules = []string{"delete_*", "drop_*", "exec_*"}
	}
	u := Upstream{
		ID:         "up_" + randHex(5),
		OwnerID:    uid,
		Name:       strings.TrimSpace(in.Name),
		URL:        strings.TrimSpace(in.URL),
		Headers:    in.Headers,
		BlockRules: in.BlockRules,
		AllowRules: in.AllowRules,
		ArgRules:   in.ArgRules,
		CreatedAt:  time.Now().UTC().Format(time.RFC3339),
	}
	s.store.mu.Lock()
	s.store.state.Upstreams = append(s.store.state.Upstreams, u)
	_ = s.store.saveLocked()
	s.store.mu.Unlock()
	u.Headers = nil
	writeJSON(w, http.StatusCreated, u)
}

func (s *Server) handleCreateKey(w http.ResponseWriter, r *http.Request) {
	uid, _, ok := s.currentUser(r)
	if !ok {
		writeJSON(w, http.StatusUnauthorized, map[string]string{"error": "sign in required"})
		return
	}
	var in struct {
		Name       string `json:"name"`
		UpstreamID string `json:"upstream_id"`
		RatePerMin int    `json:"rate_per_min"`
	}
	if err := json.NewDecoder(r.Body).Decode(&in); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid json"})
		return
	}
	if in.Name == "" {
		in.Name = "agent-key"
	}
	if in.RatePerMin <= 0 {
		in.RatePerMin = 60
	}
	raw := "tg_live_" + randHex(16)
	k := APIKey{
		ID:         "key_" + randHex(5),
		OwnerID:    uid,
		Name:       strings.TrimSpace(in.Name),
		Prefix:     raw[:14] + "…",
		Hash:       hashKey(raw),
		UpstreamID: strings.TrimSpace(in.UpstreamID),
		RatePerMin: in.RatePerMin,
		CreatedAt:  time.Now().UTC().Format(time.RFC3339),
	}
	s.store.mu.Lock()
	s.store.state.Keys = append(s.store.state.Keys, k)
	_ = s.store.saveLocked()
	s.store.mu.Unlock()
	k.Hash = ""
	writeJSON(w, http.StatusCreated, map[string]any{"key": k, "api_key": raw})
}

func (s *Server) handleRevokeKey(w http.ResponseWriter, r *http.Request) {
	uid, _, ok := s.currentUser(r)
	if !ok {
		writeJSON(w, http.StatusUnauthorized, map[string]string{"error": "sign in required"})
		return
	}
	id := r.PathValue("id")
	s.store.mu.Lock()
	defer s.store.mu.Unlock()
	for i := range s.store.state.Keys {
		if s.store.state.Keys[i].ID == id && s.store.state.Keys[i].OwnerID == uid {
			s.store.state.Keys[i].Revoked = true
			_ = s.store.saveLocked()
			writeJSON(w, http.StatusOK, map[string]any{"revoked": true, "id": id})
			return
		}
	}
	writeJSON(w, http.StatusNotFound, map[string]string{"error": "key not found"})
}

func main() {
	port := os.Getenv("PORT")
	if port == "" {
		port = "8094"
	}
	dataPath := os.Getenv("DATA_PATH")
	if dataPath == "" {
		dataPath = "data/state.json"
	}
	st, err := newStore(dataPath)
	if err != nil {
		log.Fatalf("store init failed: %v", err)
	}
	srv := &Server{
		store:    st,
		limiter:  newRateLimiter(time.Minute),
		adminKey: os.Getenv("ADMIN_KEY"),
		auth:     loadAuthConfig(),
		client:   &http.Client{Timeout: 30 * time.Second},
	}

	mux := http.NewServeMux()
	mux.HandleFunc("GET /api/health", func(w http.ResponseWriter, _ *http.Request) {
		writeJSON(w, http.StatusOK, map[string]any{"ok": true, "service": "relaygate"})
	})
	mux.HandleFunc("GET /llms.txt", func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "text/plain; charset=utf-8")
		_, _ = w.Write([]byte(`# RelayGate — Firewall & Audit Proxy for MCP Servers

Use RelayGate in front of any JSON-RPC or Streamable HTTP (SSE) MCP server to block destructive tools, scan SQL/shell arguments, scrub secrets, enforce rate limits, and audit every call.

## Connecting an AI Client
1. Replace the upstream MCP server URL with your RelayGate proxy URL:
   POST https://relaygate.buildstacklab.space/mcp/<upstream_id>
2. Send your scoped RelayGate API key in the Authorization header:
   Authorization: Bearer <tg_live_key>
3. Always include Accept: application/json, text/event-stream for Streamable HTTP servers.

## Unified & Named MCP Hubs
- All Upstreams Hub: POST https://relaygate.buildstacklab.space/mcp/hub
- Named Hub (scoped subset): POST https://relaygate.buildstacklab.space/mcp/hub/<hub_id>
Authorization: Bearer <tg_live_key>
- tools/list fans out across included upstreams in parallel and prefixes tools (<upstream>__<tool>)
- tools/call strips the prefix, enforces all RelayGate guards, and routes to the right upstream

## Creating Proxies & Hubs Programmatically (AI Agents)
Single upstream:
POST https://relaygate.buildstacklab.space/api/upstreams
Authorization: Bearer <tg_live_key>
Content-Type: application/json
{"name":"my-mcp","url":"https://example.com/mcp","block_rules":["delete_*","drop_*","exec_*"],"arg_rules":["allow delete_file path=/tmp/*","deny delete_* table=prod_*"]}

Bulk URL import (+ optional Named Hub):
POST https://relaygate.buildstacklab.space/api/upstreams/bulk
{"urls":["https://mcp.context7.com/mcp","https://mcp.deepwiki.com/mcp"],"hub_name":"docs-hub","block_rules":["delete_*","drop_*","exec_*"],"arg_rules":[]}

Manage Hubs & Upstreams:
- GET/POST /api/hubs | DELETE /api/hubs/{id} | POST /api/hubs/bulk-delete
- DELETE /api/upstreams/{id} | POST /api/upstreams/bulk-delete

## Always-On Protection
- Scoped argument rules (arg_rules): allow/deny <tool_glob> <arg_key>=<value_glob> (supports nested dot paths like filter.env=production)
- Tool-name glob block/allow rules (default blocks: delete_*, drop_*, exec_*)
- Deep argument scanning (blocks DROP TABLE/DATABASE, TRUNCATE, DELETE FROM, ALTER, GRANT/REVOKE, rm -rf, sudo, mkfs., dd if=)
- Automatic secret redaction on upstream responses
- Per-key rate limiting (HTTP 429) & instant revoke (HTTP 401/403)
- Live Audit Log of every proxied call

## Links
- Console: https://relaygate.buildstacklab.space/app
- Docs: https://relaygate.buildstacklab.space/docs
- Source (MIT): https://github.com/buildstacklab/relaygate-app
`))
	})
	mux.HandleFunc("GET /api/auth/me", srv.handleAuthMe)
	mux.HandleFunc("POST /api/auth/signup", srv.handleAuthSignup)
	mux.HandleFunc("POST /api/auth/login", srv.handleAuthLogin)
	mux.HandleFunc("POST /api/auth/logout", srv.handleAuthLogout)
	mux.HandleFunc("GET /auth/oauth/{provider}", srv.handleOAuthStart)
	mux.HandleFunc("POST /api/auth/session", srv.handleAuthSession)
	mux.HandleFunc("POST /mcp/hub", srv.handleHubMCP)
	mux.HandleFunc("POST /mcp/hub/{id}", srv.handleHubMCP)
	mux.HandleFunc("GET /api/hubs", srv.handleListHubs)
	mux.HandleFunc("POST /api/hubs", srv.handleCreateHub)
	mux.HandleFunc("POST /api/hubs/bulk-delete", srv.handleBulkDeleteHubs)
	mux.HandleFunc("DELETE /api/hubs/{id}", srv.handleDeleteHub)
	mux.HandleFunc("POST /mcp/{id}", srv.handleProxyMCP)
	mux.HandleFunc("GET /api/state", srv.handleListState)
	mux.HandleFunc("POST /api/upstreams/bulk", srv.handleBulkCreateUpstreams)
	mux.HandleFunc("POST /api/upstreams/bulk-delete", srv.handleBulkDeleteUpstreams)
	mux.HandleFunc("DELETE /api/upstreams/{id}", srv.handleDeleteUpstream)
	mux.HandleFunc("POST /api/upstreams", srv.handleCreateUpstream)
	mux.HandleFunc("POST /api/keys", srv.handleCreateKey)
	mux.HandleFunc("POST /api/keys/{id}/revoke", srv.handleRevokeKey)
	mux.HandleFunc("GET /", func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/" {
			http.NotFound(w, r)
			return
		}
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		_, _ = w.Write([]byte(landingHTML))
	})
	mux.HandleFunc("GET /app", func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		_, _ = w.Write([]byte(indexHTML))
	})
	mux.HandleFunc("GET /docs", func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		_, _ = w.Write([]byte(docsHTML))
	})
	mux.HandleFunc("GET /styles.css", func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "text/css; charset=utf-8")
		_, _ = w.Write([]byte(stylesCSS))
	})
	mux.HandleFunc("GET /app.js", func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "application/javascript; charset=utf-8")
		_, _ = w.Write([]byte(appJS))
	})
	if sub, err := fs.Sub(imgFS, "ui/img"); err == nil {
		imgHandler := http.StripPrefix("/img/", http.FileServer(http.FS(sub)))
		mux.HandleFunc("GET /img/", func(w http.ResponseWriter, r *http.Request) {
			w.Header().Set("Cache-Control", "public, max-age=14400")
			imgHandler.ServeHTTP(w, r)
		})
	}

	hs := &http.Server{
		Addr:              ":" + port,
		Handler:           securityHeaders(mux),
		ReadHeaderTimeout: 10 * time.Second,
		ReadTimeout:       30 * time.Second,
		WriteTimeout:      60 * time.Second,
		IdleTimeout:       120 * time.Second,
		MaxHeaderBytes:    1 << 20,
	}
	log.Printf("[relaygate v1.0] listening on :%s", port)
	log.Fatal(hs.ListenAndServe())
}
