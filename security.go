package main

import (
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/hex"
	"encoding/json"
	"net"
	"net/http"
	"regexp"
	"strings"
	"sync"
	"time"
)

func securityHeaders(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		h := w.Header()
		h.Set("X-Content-Type-Options", "nosniff")
		h.Set("X-Frame-Options", "DENY")
		h.Set("Referrer-Policy", "strict-origin-when-cross-origin")
		h.Set("Strict-Transport-Security", "max-age=31536000; includeSubDomains")
		h.Set("Permissions-Policy", "camera=(), microphone=(), geolocation=()")
		h.Set("X-XSS-Protection", "0")
		h.Set("Content-Security-Policy", "default-src 'self'; script-src 'self'; style-src 'self'; font-src 'self' data:; img-src 'self' data: https:; connect-src 'self'; frame-ancestors 'none'; base-uri 'self'; form-action 'self'")
		h.Set("Cross-Origin-Opener-Policy", "same-origin")
		h.Set("Cross-Origin-Resource-Policy", "same-origin")
		next.ServeHTTP(w, r)
	})
}

func writeJSON(w http.ResponseWriter, code int, v any) {
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.WriteHeader(code)
	_ = json.NewEncoder(w).Encode(v)
}

func hashKey(raw string) string {
	sum := sha256.Sum256([]byte(raw))
	return hex.EncodeToString(sum[:])
}

func randHex(n int) string {
	b := make([]byte, n)
	_, _ = rand.Read(b)
	return hex.EncodeToString(b)
}

func constEq(a, b string) bool {
	if len(a) == 0 || len(a) != len(b) {
		return false
	}
	return subtle.ConstantTimeCompare([]byte(a), []byte(b)) == 1
}

func clientIP(r *http.Request) string {
	if cf := strings.TrimSpace(r.Header.Get("CF-Connecting-IP")); cf != "" {
		return cf
	}
	if xff := strings.TrimSpace(r.Header.Get("X-Forwarded-For")); xff != "" {
		if i := strings.IndexByte(xff, ','); i > 0 {
			return strings.TrimSpace(xff[:i])
		}
		return xff
	}
	host, _, err := net.SplitHostPort(r.RemoteAddr)
	if err == nil && host != "" {
		return host
	}
	return r.RemoteAddr
}

type bucket struct {
	count   int
	resetAt time.Time
}

type rateLimiter struct {
	mu      sync.Mutex
	buckets map[string]bucket
	window  time.Duration
}

func newRateLimiter(window time.Duration) *rateLimiter {
	return &rateLimiter{buckets: make(map[string]bucket), window: window}
}

func (rl *rateLimiter) allow(key string, limit int) bool {
	if limit <= 0 {
		limit = 60
	}
	now := time.Now()
	rl.mu.Lock()
	defer rl.mu.Unlock()
	if len(rl.buckets) > 4000 {
		for k, b := range rl.buckets {
			if now.After(b.resetAt) {
				delete(rl.buckets, k)
			}
		}
	}
	b, ok := rl.buckets[key]
	if !ok || now.After(b.resetAt) {
		rl.buckets[key] = bucket{count: 1, resetAt: now.Add(rl.window)}
		return true
	}
	if b.count >= limit {
		return false
	}
	b.count++
	rl.buckets[key] = b
	return true
}

var secretPatterns = []*regexp.Regexp{
	regexp.MustCompile(`(?i)\b(rc_live_|tg_live_|sk-|ghp_|gho_|xoxb-|xoxp-|AIza)[A-Za-z0-9_\-]{12,}\b`),
	regexp.MustCompile(`(?i)(bearer\s+)[A-Za-z0-9_\-\.]{16,}`),
	regexp.MustCompile(`(?i)("(?:api_key|apikey|token|secret|password|authorization)"\s*:\s*")[^"]{6,}(")`),
}

func scrubSecrets(s string) string {
	out := secretPatterns[0].ReplaceAllString(s, "[REDACTED_SECRET]")
	out = secretPatterns[1].ReplaceAllString(out, "${1}[REDACTED_TOKEN]")
	out = secretPatterns[2].ReplaceAllString(out, "${1}[REDACTED]${2}")
	return out
}

type argRule struct {
	name string
	re   *regexp.Regexp
}

var dangerousArgRules = []argRule{
	{"sql_drop", regexp.MustCompile(`(?i)\bDROP\s+(TABLE|DATABASE|SCHEMA|INDEX|VIEW)\b`)},
	{"sql_truncate", regexp.MustCompile(`(?i)\bTRUNCATE\s+(TABLE\s+)?\w+`)},
	{"sql_delete_from", regexp.MustCompile(`(?i)\bDELETE\s+FROM\s+\w+`)},
	{"sql_alter", regexp.MustCompile(`(?i)\bALTER\s+(TABLE|DATABASE|SCHEMA|ROLE|USER)\b`)},
	{"sql_grant_revoke", regexp.MustCompile(`(?i)\b(GRANT|REVOKE)\s+\w+`)},
	{"shell_rm_rf", regexp.MustCompile(`(?i)\brm\s+-[a-z]*r[a-z]*f|\brm\s+-[a-z]*f[a-z]*r`)},
	{"shell_sudo", regexp.MustCompile(`(?i)\bsudo\s+`)},
	{"shell_mkfs_dd", regexp.MustCompile(`(?i)\b(mkfs\.|dd\s+if=)`)},
}

// checkArgumentsPolicy scans serialized tool arguments for dangerous SQL or shell mutations.
func checkArgumentsPolicy(rawArgs json.RawMessage) (bool, string) {
	if len(rawArgs) == 0 {
		return true, ""
	}
	s := string(rawArgs)
	for _, r := range dangerousArgRules {
		if r.re.MatchString(s) {
			return false, "arg_policy:" + r.name
		}
	}
	return true, ""
}
