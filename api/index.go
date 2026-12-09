package handler

import (
	"context"
	"encoding/json"
	"log"
	"net/http"
	"sync"
	"time"

	"github.com/hunterkritik-byte/dropvault-api/internal/config"
	"github.com/hunterkritik-byte/dropvault-api/internal/database"
	"github.com/hunterkritik-byte/dropvault-api/internal/dvse"
	"github.com/hunterkritik-byte/dropvault-api/internal/httpapi"
	"github.com/hunterkritik-byte/dropvault-api/internal/scanner"
	"github.com/hunterkritik-byte/dropvault-api/internal/storage"
)

var (
	initOnce sync.Once
	apiHandler http.Handler
	initErr error
)

func Handler(w http.ResponseWriter, r *http.Request) {
	if route := r.URL.Query().Get("route"); route != "" {
		r.URL.Path = route
		r.URL.RawQuery = ""
	}

	// Health is deliberately independent of database and storage configuration,
	// so deployment checks can verify that the API function is reachable.
	if r.Method == http.MethodGet && r.URL.Path == "/api/v1/health" {
		w.Header().Set("Content-Type", "application/json; charset=utf-8")
		w.Header().Set("Cache-Control", "no-store")
		_ = json.NewEncoder(w).Encode(map[string]string{
			"status": "ok",
			"service": "dropvault-api",
			"runtime": "vercel-functions",
			"timestamp": time.Now().UTC().Format(time.RFC3339),
		})
		return
	}

	initOnce.Do(initialize)
	if initErr != nil {
		w.Header().Set("Content-Type", "application/json; charset=utf-8")
		w.Header().Set("Cache-Control", "no-store")
		w.WriteHeader(http.StatusServiceUnavailable)
		_ = json.NewEncoder(w).Encode(map[string]string{
			"error": "api_not_configured",
			"message": "The API function is deployed, but its database and service environment variables are not configured yet.",
		})
		log.Printf("DropVault API initialization: %v", initErr)
		return
	}
	apiHandler.ServeHTTP(w, r)
}

func initialize() {
	cfg, err := config.Load()
	if err != nil {
		initErr = err
		return
	}

	ctx, cancel := context.WithTimeout(context.Background(), 25*time.Second)
	defer cancel()

	db, err := database.Open(ctx, cfg.DatabaseURL)
	if err != nil {
		initErr = err
		return
	}

	av := scanner.ClamAV{Address: cfg.ClamAVAddress, Timeout: 3 * time.Minute}
	if cfg.StorageBackend == "dvse" {
		local, err := dvse.New(dvse.Config{
			RootDir: cfg.DVSERootDir,
			MaxObjectSize: cfg.MaxFileBytes,
			MaxStorageBytes: cfg.DVSEMaxStorageBytes,
		})
		if err != nil {
			_ = db.Close()
			initErr = err
			return
		}
		apiHandler = httpapi.NewWithDVSE(db, local, av, cfg)
		return
	}

	objects, err := storage.NewS3(cfg.S3Endpoint, cfg.S3AccessKey, cfg.S3SecretKey, cfg.S3Bucket, cfg.S3Region, cfg.S3UseSSL)
	if err != nil {
		_ = db.Close()
		initErr = err
		return
	}
	apiHandler = httpapi.New(db, objects, av, cfg)
}
