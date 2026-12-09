package httpapi

import (
	"context"
	"crypto/ed25519"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"\n\t"database/sql"\n\t"time"
	"strings"
	"sync"
	"time"

	"github.com/hunterkritik-byte/dropvault-api/internal/config"
)

type identityClaims struct {
	Subject string `json:"sub"`
	Email string `json:"email"`
	EmailVerified bool `json:"email_verified"`
	Issuer string `json:"iss"`
	ExpiresAt int64 `json:"exp"`
	NotBefore int64 `json:"nbf"`
}

type neonVerifier struct {
	jwksURL string
	issuer string
	client *http.Client
	mu sync.Mutex
	keys map[string]ed25519.PublicKey
	expires time.Time
}

type jwksDocument struct {
	Keys []struct {
		KeyType string `json:"kty"`
		Curve string `json:"crv"`
		KeyID string `json:"kid"`
		X string `json:"x"`
		Algorithm string `json:"alg"`
	} `json:"keys"`
}

func newNeonVerifier(cfg config.Config) *neonVerifier {
	return &neonVerifier{
		jwksURL: cfg.NeonAuthJWKSURL,
		issuer: strings.TrimRight(cfg.NeonAuthBaseURL, "/"),
		client: &http.Client{Timeout: 5 * time.Second},
		keys: make(map[string]ed25519.PublicKey),
	}
}

func (v *neonVerifier) publicKey(ctx context.Context, kid string) (ed25519.PublicKey, error) {
	v.mu.Lock()
	defer v.mu.Unlock()
	if time.Now().After(v.expires) || len(v.keys) == 0 {
		req, err := http.NewRequestWithContext(ctx, http.MethodGet, v.jwksURL, nil)
		if err != nil { return nil, err }
		resp, err := v.client.Do(req)
		if err != nil { return nil, fmt.Errorf("fetch auth signing keys: %w", err) }
		defer resp.Body.Close()
		if resp.StatusCode != http.StatusOK { return nil, fmt.Errorf("auth signing keys returned HTTP %d", resp.StatusCode) }
		var document jwksDocument
		if err := json.NewDecoder(http.MaxBytesReader(nil, resp.Body, 1<<20)).Decode(&document); err != nil { return nil, fmt.Errorf("decode auth signing keys: %w", err) }
		keys := make(map[string]ed25519.PublicKey)
		for _, item := range document.Keys {
			if item.KeyType != "OKP" || item.Curve != "Ed25519" || item.KeyID == "" { continue }
			raw, err := base64.RawURLEncoding.DecodeString(item.X)
			if err != nil || len(raw) != ed25519.PublicKeySize { continue }
			keys[item.KeyID] = ed25519.PublicKey(raw)
		}
		if len(keys) == 0 { return nil, errors.New("no supported Ed25519 signing keys were returned") }
		v.keys = keys
		v.expires = time.Now().Add(5 * time.Minute)
	}
	key, ok := v.keys[kid]
	if !ok { return nil, errors.New("unknown token signing key") }
	return key, nil
}

func (v *neonVerifier) verify(ctx context.Context, token string) (identityClaims, error) {
	var claims identityClaims
	parts := strings.Split(token, ".")
	if len(parts) != 3 { return claims, errors.New("malformed bearer token") }
	headerBytes, err := base64.RawURLEncoding.DecodeString(parts[0])
	if err != nil { return claims, errors.New("malformed token header") }
	var header struct { Algorithm string `json:"alg"`; KeyID string `json:"kid"` }
	if err := json.Unmarshal(headerBytes, &header); err != nil || header.Algorithm != "EdDSA" || header.KeyID == "" {
		return claims, errors.New("unsupported token signature")
	}
	key, err := v.publicKey(ctx, header.KeyID)
	if err != nil { return claims, err }
	signature, err := base64.RawURLEncoding.DecodeString(parts[2])
	if err != nil || !ed25519.Verify(key, []byte(parts[0]+"."+parts[1]), signature) {
		return claims, errors.New("invalid token signature")
	}
	payload, err := base64.RawURLEncoding.DecodeString(parts[1])
	if err != nil || json.Unmarshal(payload, &claims) != nil { return claims, errors.New("invalid token claims") }
	now := time.Now().Unix()
	if claims.Subject == "" || claims.Email == "" || claims.Issuer != v.issuer || claims.ExpiresAt <= now || (claims.NotBefore != 0 && claims.NotBefore > now) {
		return claims, errors.New("token is expired or has invalid identity claims")
	}
	return claims, nil
}

type userContextKey struct{}

func userIDFrom(r *http.Request) string {
	id, _ := r.Context().Value(userContextKey{}).(string)
	return id
}

func (s *Server) requireAuth(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		header := strings.TrimSpace(r.Header.Get("Authorization"))
		if !strings.HasPrefix(header, "Bearer ") {
			writeError(w, http.StatusUnauthorized, "authentication_required", "Please sign in to continue")
			return
		}
		claims, err := s.auth.verify(r.Context(), strings.TrimSpace(strings.TrimPrefix(header, "Bearer ")))
		if err != nil {
			writeError(w, http.StatusUnauthorized, "invalid_session", "Your session is invalid or expired. Please sign in again.")
			return
		}
		userID, err := s.resolveIdentity(r.Context(), claims)
		if err != nil {
			writeError(w, http.StatusForbidden, "account_link_required", "This account could not be linked safely. Contact DropVault support.")
			return
		}
		next.ServeHTTP(w, r.WithContext(context.WithValue(r.Context(), userContextKey{}, userID)))
	})
}

func (s *Server) resolveIdentity(ctx context.Context, claims identityClaims) (string, error) {
	email := strings.ToLower(strings.TrimSpace(claims.Email))
	var id string
	err := s.db.QueryRowContext(ctx, "SELECT id::text FROM users WHERE auth_subject=$1", claims.Subject).Scan(&id)
	if err == nil { return id, nil }
	if !errors.Is(err, sql.ErrNoRows) { return "", err }

	// Link an existing legacy account only after Neon Auth confirms control of its email.
	if claims.EmailVerified {
		result, updateErr := s.db.ExecContext(ctx, "UPDATE users SET auth_subject=$1 WHERE lower(email)=lower($2) AND auth_subject IS NULL", claims.Subject, email)
		if updateErr != nil { return "", updateErr }
		rows, _ := result.RowsAffected()
		if rows > 0 {
			if err := s.db.QueryRowContext(ctx, "SELECT id::text FROM users WHERE auth_subject=$1", claims.Subject).Scan(&id); err == nil { return id, nil }
		}
	}
	newIDValue, err := newID()
	if err != nil { return "", err }
	_, err = s.db.ExecContext(ctx, "INSERT INTO users(id,email,password_hash,auth_subject) VALUES($1,$2,'NEON_AUTH_MANAGED',$3)", newIDValue, email, claims.Subject)
	if err != nil {
		// Resolve a concurrent first request for this same Neon identity.
		if queryErr := s.db.QueryRowContext(ctx, "SELECT id::text FROM users WHERE auth_subject=$1", claims.Subject).Scan(&id); queryErr == nil { return id, nil }
		return "", err
	}
	return newIDValue, nil
}

func (s *Server) me(w http.ResponseWriter, r *http.Request) {
	var user userResponse
	err := s.db.QueryRowContext(r.Context(), "SELECT id::text,email,created_at FROM users WHERE id=$1", userIDFrom(r)).Scan(&user.ID, &user.Email, &user.CreatedAt)
	if err != nil { writeError(w, http.StatusUnauthorized, "authentication_required", "Please sign in again"); return }
	writeJSON(w, http.StatusOK, user)
}

type userResponse struct {
	ID string `json:"id"`
	Email string `json:"email"`
	CreatedAt time.Time `json:"created_at"`
}
