package httpapi

import (
	"context"
	"database/sql"
	"encoding/json"
	"io"
	"net/http"
	"time"

	"github.com/hunterkritik-byte/dropvault-api/internal/config"
	"github.com/hunterkritik-byte/dropvault-api/internal/storage"
	"github.com/hunterkritik-byte/dropvault-api/internal/dvse"
)

func allowedOrigin(allowed []string, origin string) bool { for _,item:=range allowed { if item==origin { return true } }; return false }

type malwareScanner interface { Scan(context.Context, io.Reader) error }

func NewCleanupRunner(db *sql.DB, store *storage.S3) *Server { return &Server{db: db, store: store} }
func NewLocalCleanupRunner(db *sql.DB, local *dvse.Engine) *Server { return &Server{db: db, local: local} }

type Server struct {
	db *sql.DB
	store *storage.S3
	local *dvse.Engine
	scanner malwareScanner
	limiter *rateLimiter
	cfg config.Config
	auth *neonVerifier
}

func New(db *sql.DB, store *storage.S3, scan malwareScanner, cfg config.Config) http.Handler {
	return newServer(db, store, nil, scan, cfg)
}

func NewWithDVSE(db *sql.DB, local *dvse.Engine, scan malwareScanner, cfg config.Config) http.Handler {
	return newServer(db, nil, local, scan, cfg)
}

func newServer(db *sql.DB, store *storage.S3, local *dvse.Engine, scan malwareScanner, cfg config.Config) http.Handler {
	s := &Server{db: db, store: store, local: local, scanner: scan, cfg: cfg, limiter: newRateLimiter(), auth: newNeonVerifier(cfg)}
	mux := http.NewServeMux()
	mux.HandleFunc("GET /api/v1/health", s.health)
	mux.HandleFunc("GET /api/v1/ready", s.ready)
	mux.Handle("POST /api/v1/auth/register", s.limiter.limit(5,time.Minute,http.HandlerFunc(s.register)))
	mux.Handle("POST /api/v1/auth/login", s.limiter.limit(10,time.Minute,http.HandlerFunc(s.login)))
	mux.HandleFunc("POST /api/v1/auth/logout", s.logout)
	mux.Handle("GET /api/v1/auth/me", s.requireAuth(http.HandlerFunc(s.me)))
	mux.Handle("POST /api/v1/uploads", s.requireAuth(s.limiter.limit(20,time.Minute,http.HandlerFunc(s.createUpload))))
	mux.Handle("PUT /api/v1/uploads/{id}/content", s.requireAuth(s.limiter.limit(20,time.Minute,http.HandlerFunc(s.uploadLocalContent))))
	mux.Handle("POST /api/v1/uploads/{id}/complete", s.requireAuth(s.limiter.limit(30,time.Minute,http.HandlerFunc(s.completeUpload))))
	mux.Handle("GET /api/v1/files", s.requireAuth(http.HandlerFunc(s.listFiles)))
	mux.Handle("DELETE /api/v1/files/{id}", s.requireAuth(http.HandlerFunc(s.deleteFile)))
	mux.Handle("POST /api/v1/files/{id}/shares", s.requireAuth(s.limiter.limit(20,time.Minute,http.HandlerFunc(s.createShare))))
	mux.Handle("DELETE /api/v1/shares/{id}", s.requireAuth(http.HandlerFunc(s.revokeShare)))
	mux.Handle("GET /api/v1/shares/{token}", s.limiter.limit(120,time.Minute,http.HandlerFunc(s.getShare)))
	mux.Handle("GET /api/v1/shares/{token}/download", s.limiter.limit(60,time.Minute,http.HandlerFunc(s.downloadShare)))
	return s.cors(securityHeaders(mux))
}

func (s *Server) health(w http.ResponseWriter, _ *http.Request) {
	writeJSON(w, http.StatusOK, map[string]string{"status":"ok","service":"dropvault-api","version":"0.2.0","timestamp":time.Now().UTC().Format(time.RFC3339)})
}
func (s *Server) ready(w http.ResponseWriter, r *http.Request) {
	if err := s.db.PingContext(r.Context()); err != nil { writeError(w,http.StatusServiceUnavailable,"database_unavailable","Database is unavailable"); return }
	writeJSON(w,http.StatusOK,map[string]string{"status":"ready"})
}
func (s *Server) cors(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter,r *http.Request) {
		origin:=r.Header.Get("Origin")
		if origin!="" {
			if !allowedOrigin(s.cfg.AllowedOrigins,origin) { writeError(w,403,"origin_not_allowed","Origin is not allowed"); return }
			w.Header().Set("Access-Control-Allow-Origin",origin)
			w.Header().Set("Access-Control-Allow-Credentials","true")
			w.Header().Set("Vary","Origin")
			w.Header().Set("Access-Control-Allow-Headers","Content-Type, Authorization")
			w.Header().Set("Access-Control-Allow-Methods","GET, POST, PUT, DELETE, OPTIONS")
		}
		if r.Method==http.MethodOptions { w.WriteHeader(http.StatusNoContent); return }
		next.ServeHTTP(w,r)
	})
}
func decodeJSON(w http.ResponseWriter,r *http.Request,target any) bool {
	r.Body=http.MaxBytesReader(w,r.Body,1<<20)
	decoder:=json.NewDecoder(r.Body)
	decoder.DisallowUnknownFields()
	if err:=decoder.Decode(target);err!=nil { writeError(w,400,"invalid_json","Request body is invalid");return false }
	var extra any
	if err:=decoder.Decode(&extra);err!=io.EOF { writeError(w,400,"invalid_json","Request must contain one JSON object");return false }
	return true
}
func writeJSON(w http.ResponseWriter,status int,value any) {
	w.Header().Set("Content-Type","application/json; charset=utf-8")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(value)
}
func writeError(w http.ResponseWriter,status int,code,message string) {
	writeJSON(w,status,map[string]string{"error":code,"message":message})
}
func securityHeaders(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter,r *http.Request) {
		w.Header().Set("X-Content-Type-Options","nosniff")
		w.Header().Set("Referrer-Policy","strict-origin-when-cross-origin")
		w.Header().Set("X-Frame-Options","DENY")
		w.Header().Set("Cache-Control","no-store")
		w.Header().Set("Permissions-Policy","camera=(), microphone=(), geolocation=()")
		next.ServeHTTP(w,r)
	})
}
