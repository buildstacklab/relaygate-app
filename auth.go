package main

import (
	"bytes"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"io"
	"net/http"
	"os"
	"strings"
	"time"
)

type AuthConfig struct {
	SupabaseURL  string
	SupabaseKey  string
	SessionKey   []byte
	SecureCookie bool
}

func loadAuthConfig() AuthConfig {
	secret := os.Getenv("SESSION_SECRET")
	if secret == "" {
		secret = randHex(32)
	}
	return AuthConfig{
		SupabaseURL:  strings.TrimRight(os.Getenv("SUPABASE_URL"), "/"),
		SupabaseKey:  strings.TrimSpace(os.Getenv("SUPABASE_ANON_KEY")),
		SessionKey:   []byte(secret),
		SecureCookie: os.Getenv("INSECURE_COOKIE") != "true",
	}
}

func (a AuthConfig) signSession(userID, email string) string {
	exp := time.Now().Add(7 * 24 * time.Hour).Unix()
	payload, _ := json.Marshal(map[string]any{"uid": userID, "email": email, "exp": exp})
	b64 := base64.RawURLEncoding.EncodeToString(payload)
	mac := hmac.New(sha256.New, a.SessionKey)
	mac.Write([]byte(b64))
	sig := base64.RawURLEncoding.EncodeToString(mac.Sum(nil))
	return b64 + "." + sig
}

func (a AuthConfig) verifySession(tok string) (userID, email string, ok bool) {
	parts := strings.Split(tok, ".")
	if len(parts) != 2 {
		return "", "", false
	}
	mac := hmac.New(sha256.New, a.SessionKey)
	mac.Write([]byte(parts[0]))
	want := base64.RawURLEncoding.EncodeToString(mac.Sum(nil))
	if !constEq(parts[1], want) {
		return "", "", false
	}
	raw, err := base64.RawURLEncoding.DecodeString(parts[0])
	if err != nil {
		return "", "", false
	}
	var p struct {
		UID   string `json:"uid"`
		Email string `json:"email"`
		Exp   int64  `json:"exp"`
	}
	if err := json.Unmarshal(raw, &p); err != nil || p.UID == "" || time.Now().Unix() > p.Exp {
		return "", "", false
	}
	return p.UID, p.Email, true
}

func (s *Server) setSessionCookie(w http.ResponseWriter, uid, email string) {
	http.SetCookie(w, &http.Cookie{
		Name:     "tg_session",
		Value:    s.auth.signSession(uid, email),
		Path:     "/",
		MaxAge:   7 * 24 * 3600,
		HttpOnly: true,
		Secure:   s.auth.SecureCookie,
		SameSite: http.SameSiteLaxMode,
	})
}

func (s *Server) clearSessionCookie(w http.ResponseWriter) {
	http.SetCookie(w, &http.Cookie{
		Name:     "tg_session",
		Value:    "",
		Path:     "/",
		MaxAge:   -1,
		HttpOnly: true,
		Secure:   s.auth.SecureCookie,
		SameSite: http.SameSiteLaxMode,
	})
}

func (s *Server) currentUser(r *http.Request) (uid, email string, ok bool) {
	c, err := r.Cookie("tg_session")
	if err != nil {
		return "", "", false
	}
	return s.auth.verifySession(c.Value)
}

func (s *Server) supabaseAuthReq(path string, body any) (int, map[string]any, error) {
	b, _ := json.Marshal(body)
	req, err := http.NewRequest(http.MethodPost, s.auth.SupabaseURL+path, bytes.NewReader(b))
	if err != nil {
		return 0, nil, err
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("apikey", s.auth.SupabaseKey)
	resp, err := s.client.Do(req)
	if err != nil {
		return 0, nil, err
	}
	defer resp.Body.Close()
	raw, _ := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
	var out map[string]any
	_ = json.Unmarshal(raw, &out)
	return resp.StatusCode, out, nil
}
