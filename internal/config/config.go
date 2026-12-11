package config

import (
	"fmt"
	"net/url"
	"os"
	"strconv"
	"strings"
)

type Config struct {
	Addr string
	DatabaseURL string
	NeonAuthBaseURL string
	NeonAuthJWKSURL string
	S3Endpoint string
	S3AccessKey string
	S3SecretKey string
	S3Bucket string
	S3Region string
	S3UseSSL bool
	ClamAVAddress string
	UploadScanMode string
	PublicAppURL string
	AllowedOrigins []string
	CookieSecure bool
	MaxFileBytes int64
	StorageBackend string
	DVSERootDir string
	DVSEMaxStorageBytes int64
}

func Load() (Config,error) {
	origins:=strings.Split(os.Getenv("ALLOWED_ORIGINS"),",")
	allowed:=make([]string,0,len(origins))
	for _,origin:=range origins {
		origin=strings.TrimRight(strings.TrimSpace(origin),"/")
		if origin!="" { allowed=append(allowed,origin) }
	}
	cfg:=Config{
		Addr:env("DROPVAULT_ADDR",":8080"),
		DatabaseURL:os.Getenv("DATABASE_URL"),
		NeonAuthBaseURL:strings.TrimRight(os.Getenv("NEON_AUTH_BASE_URL"),"/"),
		NeonAuthJWKSURL:os.Getenv("NEON_AUTH_JWKS_URL"),
		S3Endpoint:os.Getenv("S3_ENDPOINT"),
		S3AccessKey:os.Getenv("S3_ACCESS_KEY"),
		S3SecretKey:os.Getenv("S3_SECRET_KEY"),
		S3Bucket:env("S3_BUCKET","dropvault"),
		S3Region:env("S3_REGION","us-east-1"),
		S3UseSSL:envBool("S3_USE_SSL",true),
		ClamAVAddress:os.Getenv("CLAMAV_ADDRESS"),
		// Preview branch defaults to restricted UTF-8 text validation; production must explicitly configure ClamAV.
		UploadScanMode:env("UPLOAD_SCAN_MODE","text-only"),
		PublicAppURL:strings.TrimRight(os.Getenv("PUBLIC_APP_URL"),"/"),
		AllowedOrigins:allowed,
		CookieSecure:envBool("COOKIE_SECURE",true),
		MaxFileBytes:100<<20,
		StorageBackend:env("STORAGE_BACKEND","s3"),
		DVSERootDir:env("DVSE_ROOT_DIR","./data/dropvault"),
		DVSEMaxStorageBytes:10<<30,
	}
	if cfg.DatabaseURL=="" { return Config{},fmt.Errorf("DATABASE_URL is required") }
	if cfg.NeonAuthBaseURL=="" || cfg.NeonAuthJWKSURL=="" { return Config{},fmt.Errorf("NEON_AUTH_BASE_URL and NEON_AUTH_JWKS_URL are required") }
	if cfg.StorageBackend!="s3" && cfg.StorageBackend!="dvse" { return Config{},fmt.Errorf("STORAGE_BACKEND must be s3 or dvse") }
	if cfg.UploadScanMode!="clamav" && cfg.UploadScanMode!="text-only" { return Config{},fmt.Errorf("UPLOAD_SCAN_MODE must be clamav or text-only") }
	if cfg.StorageBackend=="s3" && (cfg.S3Endpoint=="" || cfg.S3AccessKey=="" || cfg.S3SecretKey=="") { return Config{},fmt.Errorf("S3_ENDPOINT, S3_ACCESS_KEY and S3_SECRET_KEY are required when STORAGE_BACKEND=s3") }
	if raw:=os.Getenv("DVSE_MAX_STORAGE_BYTES"); raw!="" {
		parsed,err:=strconv.ParseInt(raw,10,64)
		if err!=nil || parsed<=0 { return Config{},fmt.Errorf("DVSE_MAX_STORAGE_BYTES must be a positive integer") }
		cfg.DVSEMaxStorageBytes=parsed
	}
	// ClamAV is optional for account-preview deployments. Upload completion still fails closed when no scanner is reachable.
	if cfg.PublicAppURL=="" { return Config{},fmt.Errorf("PUBLIC_APP_URL is required") }
	if len(cfg.AllowedOrigins)==0 { return Config{},fmt.Errorf("ALLOWED_ORIGINS is required") }
	u,err:=url.Parse(cfg.PublicAppURL)
	if err!=nil || u.Scheme=="" || u.Host=="" { return Config{},fmt.Errorf("PUBLIC_APP_URL must be an absolute URL") }
	for _,origin:=range cfg.AllowedOrigins {
		parsed,err:=url.Parse(origin)
		if err!=nil || (parsed.Scheme!="http" && parsed.Scheme!="https") || parsed.Host=="" || (parsed.Path!="" && parsed.Path!="/") || parsed.RawQuery!="" || parsed.Fragment!="" { return Config{},fmt.Errorf("ALLOWED_ORIGINS must contain only exact http(s) origins") }
	}
	return cfg,nil
}
func env(key,fallback string) string { if value:=os.Getenv(key);value!="" { return value };return fallback }
func envBool(key string,fallback bool) bool { value:=os.Getenv(key);if value==""{return fallback};parsed,err:=strconv.ParseBool(value);return err==nil&&parsed }
