package main

import (
	"context"
	"errors"
	"log"
	"net/http"
	"os"
	"os/signal"
	"syscall"
	"time"

	"github.com/hunterkritik-byte/dropvault-api/internal/config"
	"github.com/hunterkritik-byte/dropvault-api/internal/database"
	"github.com/hunterkritik-byte/dropvault-api/internal/dvse"
	"github.com/hunterkritik-byte/dropvault-api/internal/httpapi"
	"github.com/hunterkritik-byte/dropvault-api/internal/scanner"
	"github.com/hunterkritik-byte/dropvault-api/internal/storage"
)

func main() {
	cfg, err := config.Load()
	if err != nil { log.Fatalf("configuration: %v", err) }

	startupCtx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	db, err := database.Open(startupCtx, cfg.DatabaseURL)
	if err != nil { log.Fatalf("database startup: %v", err) }
	defer db.Close()

	var av scanner.Scanner = scanner.ClamAV{Address:cfg.ClamAVAddress,Timeout:3*time.Minute}
	if cfg.UploadScanMode == "text-only" { av = scanner.TextOnly{MaxBytes:5<<20} }
	var handler http.Handler
	var cleanupServer *httpapi.Server
	if cfg.StorageBackend == "dvse" {
		local, err := dvse.New(dvse.Config{RootDir:cfg.DVSERootDir,MaxObjectSize:cfg.MaxFileBytes,MaxStorageBytes:cfg.DVSEMaxStorageBytes})
		if err != nil { log.Fatalf("DVSE startup: %v",err) }
		used, capacity := local.Usage()
		log.Printf("DVSE local storage active: %d/%d bytes used",used,capacity)
		handler = httpapi.NewWithDVSE(db,local,av,cfg)
		cleanupServer = httpapi.NewLocalCleanupRunner(db,local)
	} else {
		objects, err := storage.NewS3(cfg.S3Endpoint,cfg.S3AccessKey,cfg.S3SecretKey,cfg.S3Bucket,cfg.S3Region,cfg.S3UseSSL)
		if err != nil { log.Fatalf("object storage setup: %v",err) }
		if err := objects.EnsureBucket(startupCtx,cfg.S3Region); err != nil { log.Fatalf("object storage bucket: %v",err) }
		handler = httpapi.New(db,objects,av,cfg)
		cleanupServer = httpapi.NewCleanupRunner(db,objects)
	}
	server := &http.Server{Addr:cfg.Addr,Handler:handler,ReadHeaderTimeout:5*time.Second,ReadTimeout:4*time.Minute,WriteTimeout:4*time.Minute,IdleTimeout:90*time.Second,MaxHeaderBytes:1<<20}

	ctx, stop := signal.NotifyContext(context.Background(),os.Interrupt,syscall.SIGTERM)
	defer stop()
	go cleanupServer.RunCleanup(ctx)

	go func() {
		log.Printf("DropVault API listening on %s",cfg.Addr)
		if err:=server.ListenAndServe(); err!=nil && !errors.Is(err,http.ErrServerClosed) { log.Fatalf("HTTP server: %v",err) }
	}()
	<-ctx.Done()
	shutdownCtx, shutdownCancel := context.WithTimeout(context.Background(),15*time.Second)
	defer shutdownCancel()
	if err:=server.Shutdown(shutdownCtx);err!=nil { log.Printf("HTTP shutdown: %v",err) }
}
