package web

import (
	"crypto/hmac"
	"crypto/pbkdf2"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"log"
	"net"
	"net/http"
	"net/url"
	"os"
	"strconv"
	"strings"
	"sync"
	"time"
)

const sessionCookieName = "mikromon_session"

const (
	// pbkdf2Iterations follows the OWASP recommendation for
	// PBKDF2-HMAC-SHA256 (>= 210000).
	pbkdf2Iterations = 210000
	minPasswordLen   = 8
)

func (s *Server) ensureAuthSeed() {
	// The store layer normally creates auth_secret at startup; this is a
	// safety net. If it still cannot be created, session signing will fail
	// loudly instead of falling back to a known secret.
	if s.store.GetSetting("auth_secret") == "" {
		b := make([]byte, 32)
		if _, err := rand.Read(b); err != nil {
			log.Printf("auth: generate auth_secret failed: %v", err)
		} else if err := s.store.SetSetting("auth_secret", hex.EncodeToString(b)); err != nil {
			log.Printf("auth: persist auth_secret failed: %v", err)
		}
	}
	envPass := os.Getenv("MIKROMON_ADMIN_PASS")
	if envPass != "" && s.store.GetSetting("auth_pass_hash") == "" {
		user := os.Getenv("MIKROMON_ADMIN_USER")
		if user == "" {
			user = "admin"
		}
		_ = s.saveAdminCredentials(user, envPass)
	}
}

// hashPassword returns a PBKDF2-HMAC-SHA256 hash in the format
// pbkdf2-sha256$<iterations>$<saltHex>$<hashHex>.
func hashPassword(saltHex, pass string) string {
	salt, err := hex.DecodeString(saltHex)
	if err != nil {
		salt = []byte(saltHex)
	}
	key, err := pbkdf2.Key(sha256.New, pass, salt, pbkdf2Iterations, 32)
	if err != nil {
		// pbkdf2.Key only errors on invalid parameters, which are constants here.
		log.Printf("auth: pbkdf2 failed: %v", err)
		return ""
	}
	return fmt.Sprintf("pbkdf2-sha256$%d$%s$%s", pbkdf2Iterations, saltHex, hex.EncodeToString(key))
}

// legacyHashPassword is the pre-hardening format: saltHex$hex(sha256^10001).
// Kept only to verify old hashes so they can be upgraded on next login.
func legacyHashPassword(saltHex, pass string) string {
	h := sha256.Sum256([]byte(saltHex + ":" + pass))
	for i := 0; i < 10000; i++ {
		h = sha256.Sum256(h[:])
	}
	return saltHex + "$" + hex.EncodeToString(h[:])
}

func verifyPassword(stored, pass string) bool {
	if strings.HasPrefix(stored, "pbkdf2-sha256$") {
		parts := strings.Split(stored, "$")
		if len(parts) != 4 {
			return false
		}
		iter, err := strconv.Atoi(parts[1])
		if err != nil || iter <= 0 {
			return false
		}
		salt, err := hex.DecodeString(parts[2])
		if err != nil {
			return false
		}
		expected, err := hex.DecodeString(parts[3])
		if err != nil || len(expected) == 0 {
			return false
		}
		key, err := pbkdf2.Key(sha256.New, pass, salt, iter, len(expected))
		if err != nil {
			return false
		}
		return subtle.ConstantTimeCompare(key, expected) == 1
	}
	// Legacy format.
	parts := strings.SplitN(stored, "$", 2)
	if len(parts) != 2 || parts[0] == "" {
		return false
	}
	expected := legacyHashPassword(parts[0], pass)
	return subtle.ConstantTimeCompare([]byte(expected), []byte(stored)) == 1
}

// passwordHashNeedsUpgrade reports whether a stored hash uses the legacy
// format or fewer PBKDF2 iterations than currently required.
func passwordHashNeedsUpgrade(stored string) bool {
	if !strings.HasPrefix(stored, "pbkdf2-sha256$") {
		return stored != ""
	}
	parts := strings.Split(stored, "$")
	if len(parts) != 4 {
		return true
	}
	iter, err := strconv.Atoi(parts[1])
	return err != nil || iter < pbkdf2Iterations
}

func (s *Server) saveAdminCredentials(user, pass string) error {
	user = strings.TrimSpace(user)
	if user == "" {
		user = "admin"
	}
	salt := make([]byte, 16)
	if _, err := rand.Read(salt); err != nil {
		return err
	}
	h := hashPassword(hex.EncodeToString(salt), pass)
	if err := s.store.SetSetting("auth_user", user); err != nil {
		return err
	}
	return s.store.SetSetting("auth_pass_hash", h)
}

// authSecretBytes returns the session signing secret. There is deliberately
// no hardcoded fallback: without a persisted secret, signing must fail.
func (s *Server) authSecretBytes() ([]byte, error) {
	sec := s.store.GetSetting("auth_secret")
	if sec == "" {
		return nil, fmt.Errorf("auth_secret is not initialized")
	}
	return []byte(sec), nil
}

func (s *Server) signSessionToken(user string, exp int64) (string, error) {
	secret, err := s.authSecretBytes()
	if err != nil {
		return "", err
	}
	payload := base64.RawURLEncoding.EncodeToString([]byte(fmt.Sprintf("%s|%d", user, exp)))
	mac := hmac.New(sha256.New, secret)
	mac.Write([]byte(payload))
	sig := base64.RawURLEncoding.EncodeToString(mac.Sum(nil))
	return payload + "." + sig, nil
}

func (s *Server) verifySessionToken(tok string) (string, bool) {
	parts := strings.SplitN(tok, ".", 2)
	if len(parts) != 2 {
		return "", false
	}
	secret, err := s.authSecretBytes()
	if err != nil {
		return "", false
	}
	mac := hmac.New(sha256.New, secret)
	mac.Write([]byte(parts[0]))
	expectedSig := mac.Sum(nil)
	gotSig, err := base64.RawURLEncoding.DecodeString(parts[1])
	if err != nil || !hmac.Equal(gotSig, expectedSig) {
		return "", false
	}
	raw, err := base64.RawURLEncoding.DecodeString(parts[0])
	if err != nil {
		return "", false
	}
	fields := strings.SplitN(string(raw), "|", 2)
	if len(fields) != 2 {
		return "", false
	}
	exp, err := strconv.ParseInt(fields[1], 10, 64)
	if err != nil || time.Now().Unix() > exp {
		return "", false
	}
	return fields[0], true
}

func (s *Server) currentAuthUser(r *http.Request) (string, bool) {
	if os.Getenv("MIKROMON_AUTH_DISABLED") == "true" {
		return "admin", true
	}
	c, err := r.Cookie(sessionCookieName)
	if err != nil || c.Value == "" {
		return "", false
	}
	return s.verifySessionToken(c.Value)
}

// requestIsHTTPS reports whether the request arrived over HTTPS, either
// directly or via a reverse proxy that sets X-Forwarded-Proto.
func requestIsHTTPS(r *http.Request) bool {
	if r.TLS != nil {
		return true
	}
	proto := r.Header.Get("X-Forwarded-Proto")
	if idx := strings.IndexByte(proto, ','); idx >= 0 {
		proto = proto[:idx]
	}
	return strings.EqualFold(strings.TrimSpace(proto), "https")
}

func (s *Server) setSessionCookie(w http.ResponseWriter, r *http.Request, user string, remember bool) error {
	ttl := 24 * time.Hour
	if remember {
		ttl = 7 * 24 * time.Hour
	}
	exp := time.Now().Add(ttl).Unix()
	token, err := s.signSessionToken(user, exp)
	if err != nil {
		return err
	}
	http.SetCookie(w, &http.Cookie{
		Name:     sessionCookieName,
		Value:    token,
		Path:     "/",
		HttpOnly: true,
		Secure:   requestIsHTTPS(r),
		SameSite: http.SameSiteLaxMode,
		MaxAge:   int(ttl.Seconds()),
	})
	return nil
}

// sameOriginWrite reports whether a state-changing request is same-origin.
// Browsers always send Origin on cross-origin writes; requests without
// Origin/Referer (curl, scripts) are allowed through.
func sameOriginWrite(r *http.Request) bool {
	src := r.Header.Get("Origin")
	if src == "" {
		src = r.Header.Get("Referer")
	}
	if src == "" {
		return true
	}
	u, err := url.Parse(src)
	if err != nil || u.Host == "" {
		return false
	}
	host := r.Host
	if fh := r.Header.Get("X-Forwarded-Host"); fh != "" {
		host = strings.Split(fh, ",")[0]
	}
	return strings.EqualFold(u.Host, strings.TrimSpace(host))
}

func (s *Server) authMiddleware(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodGet && r.Method != http.MethodHead && r.Method != http.MethodOptions {
			if strings.HasPrefix(r.URL.Path, "/api/") && !sameOriginWrite(r) {
				writeJSON(w, http.StatusForbidden, map[string]string{"error": "cross-origin request blocked"})
				return
			}
			if r.Body != nil {
				r.Body = http.MaxBytesReader(w, r.Body, 1<<20)
			}
		}
		if !strings.HasPrefix(r.URL.Path, "/api/") ||
			r.URL.Path == "/api/auth/status" ||
			r.URL.Path == "/api/auth/login" ||
			r.URL.Path == "/api/auth/setup" ||
			r.URL.Path == "/api/auth/logout" {
			next.ServeHTTP(w, r)
			return
		}
		if _, ok := s.currentAuthUser(r); !ok {
			writeJSON(w, http.StatusUnauthorized, map[string]string{"error": "unauthorized"})
			return
		}
		next.ServeHTTP(w, r)
	})
}

func (s *Server) handleAuthStatus(w http.ResponseWriter, r *http.Request) {
	disabled := os.Getenv("MIKROMON_AUTH_DISABLED") == "true"
	needsSetup := !disabled && s.store.GetSetting("auth_pass_hash") == ""
	user, authed := s.currentAuthUser(r)
	if needsSetup {
		authed = false
	}
	storedUser := s.store.GetSetting("auth_user")
	if storedUser == "" {
		storedUser = "admin"
	}
	writeJSON(w, 200, map[string]any{
		"authenticated": authed,
		"needs_setup":   needsSetup,
		"auth_disabled": disabled,
		"username":      user,
		"admin_user":    storedUser,
	})
}

func (s *Server) handleAuthSetup(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		w.WriteHeader(405)
		return
	}
	if s.store.GetSetting("auth_pass_hash") != "" {
		writeJSON(w, 403, map[string]string{"error": "already initialized"})
		return
	}
	var req struct {
		Username string `json:"username"`
		Password string `json:"password"`
	}
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		writeJSON(w, 400, map[string]string{"error": err.Error()})
		return
	}
	if len(req.Password) < minPasswordLen {
		writeJSON(w, 400, map[string]string{"error": "password must be at least 8 characters"})
		return
	}
	user := strings.TrimSpace(req.Username)
	if user == "" {
		user = "admin"
	}
	if err := s.saveAdminCredentials(user, req.Password); err != nil {
		writeJSON(w, 500, map[string]string{"error": err.Error()})
		return
	}
	if err := s.setSessionCookie(w, r, user, true); err != nil {
		writeJSON(w, 500, map[string]string{"error": err.Error()})
		return
	}
	writeJSON(w, 200, map[string]any{"ok": true, "username": user})
}

// --- Login rate limiting (per client IP, in-memory) ---

const (
	loginMaxFailures = 10
	loginWindow      = 5 * time.Minute
	loginBlockFor    = 5 * time.Minute
)

type loginAttempt struct {
	failures     []time.Time
	blockedUntil time.Time
}

var (
	loginMu       sync.Mutex
	loginAttempts = map[string]*loginAttempt{}
)

// clientIP returns the best-effort client IP. Behind a reverse proxy the
// first X-Forwarded-For entry is the real client; direct deployments fall
// back to RemoteAddr.
func clientIP(r *http.Request) string {
	if xff := r.Header.Get("X-Forwarded-For"); xff != "" {
		first := strings.TrimSpace(strings.Split(xff, ",")[0])
		if first != "" {
			return first
		}
	}
	host, _, err := net.SplitHostPort(r.RemoteAddr)
	if err != nil {
		return r.RemoteAddr
	}
	return host
}

// loginBlocked reports whether ip is currently locked out, and for how long.
func loginBlocked(ip string) (time.Duration, bool) {
	loginMu.Lock()
	defer loginMu.Unlock()
	a := loginAttempts[ip]
	if a == nil {
		return 0, false
	}
	if remain := time.Until(a.blockedUntil); remain > 0 {
		return remain, true
	}
	return 0, false
}

func recordLoginFailure(ip string) {
	now := time.Now()
	loginMu.Lock()
	defer loginMu.Unlock()
	a := loginAttempts[ip]
	if a == nil {
		a = &loginAttempt{}
		loginAttempts[ip] = a
	}
	// Drop failures outside the window.
	cutoff := now.Add(-loginWindow)
	kept := a.failures[:0]
	for _, t := range a.failures {
		if t.After(cutoff) {
			kept = append(kept, t)
		}
	}
	a.failures = append(kept, now)
	if len(a.failures) >= loginMaxFailures {
		a.blockedUntil = now.Add(loginBlockFor)
		a.failures = nil
	}
	// Opportunistic cleanup so the map cannot grow unboundedly.
	if len(loginAttempts) > 4096 {
		for k, v := range loginAttempts {
			if now.After(v.blockedUntil) && len(v.failures) == 0 {
				delete(loginAttempts, k)
			}
		}
	}
}

func recordLoginSuccess(ip string) {
	loginMu.Lock()
	defer loginMu.Unlock()
	delete(loginAttempts, ip)
}

func (s *Server) handleAuthLogin(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		w.WriteHeader(405)
		return
	}
	var req struct {
		Username string `json:"username"`
		Password string `json:"password"`
		Remember bool   `json:"remember"`
	}
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		writeJSON(w, 400, map[string]string{"error": err.Error()})
		return
	}
	storedUser := s.store.GetSetting("auth_user")
	if storedUser == "" {
		storedUser = "admin"
	}
	storedHash := s.store.GetSetting("auth_pass_hash")
	if storedHash == "" {
		writeJSON(w, 400, map[string]string{"error": "setup required"})
		return
	}
	ip := clientIP(r)
	if remain, blocked := loginBlocked(ip); blocked {
		w.Header().Set("Retry-After", strconv.Itoa(int(remain.Seconds())+1))
		writeJSON(w, 429, map[string]string{"error": "too many failed login attempts, try again later"})
		return
	}
	if strings.TrimSpace(req.Username) != storedUser || !verifyPassword(storedHash, req.Password) {
		recordLoginFailure(ip)
		writeJSON(w, 401, map[string]string{"error": "invalid username or password"})
		return
	}
	recordLoginSuccess(ip)
	// Transparently upgrade legacy / low-iteration hashes to PBKDF2.
	if passwordHashNeedsUpgrade(storedHash) {
		if err := s.saveAdminCredentials(storedUser, req.Password); err != nil {
			log.Printf("auth: upgrade password hash failed: %v", err)
		}
	}
	if err := s.setSessionCookie(w, r, storedUser, req.Remember); err != nil {
		writeJSON(w, 500, map[string]string{"error": err.Error()})
		return
	}
	writeJSON(w, 200, map[string]any{"ok": true, "username": storedUser})
}

func (s *Server) handleAuthLogout(w http.ResponseWriter, r *http.Request) {
	http.SetCookie(w, &http.Cookie{
		Name:     sessionCookieName,
		Value:    "",
		Path:     "/",
		HttpOnly: true,
		Secure:   requestIsHTTPS(r),
		SameSite: http.SameSiteLaxMode,
		MaxAge:   -1,
	})
	writeJSON(w, 200, map[string]string{"status": "ok"})
}

func (s *Server) handleAuthPassword(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		w.WriteHeader(405)
		return
	}
	var req struct {
		OldPassword string `json:"old_password"`
		NewUsername string `json:"new_username"`
		NewPassword string `json:"new_password"`
	}
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		writeJSON(w, 400, map[string]string{"error": err.Error()})
		return
	}
	storedHash := s.store.GetSetting("auth_pass_hash")
	if storedHash != "" && !verifyPassword(storedHash, req.OldPassword) {
		writeJSON(w, 400, map[string]string{"error": "current password incorrect"})
		return
	}
	if len(req.NewPassword) < minPasswordLen {
		writeJSON(w, 400, map[string]string{"error": "new password must be at least 8 characters"})
		return
	}
	user := strings.TrimSpace(req.NewUsername)
	if user == "" {
		user = s.store.GetSetting("auth_user")
		if user == "" {
			user = "admin"
		}
	}
	if err := s.saveAdminCredentials(user, req.NewPassword); err != nil {
		writeJSON(w, 500, map[string]string{"error": err.Error()})
		return
	}
	if err := s.setSessionCookie(w, r, user, true); err != nil {
		writeJSON(w, 500, map[string]string{"error": err.Error()})
		return
	}
	writeJSON(w, 200, map[string]any{"ok": true, "username": user})
}
