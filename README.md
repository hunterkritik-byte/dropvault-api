# DropVault API

Standalone Go API for [DropVault](https://github.com/hunterkritik-byte/dropvault). This repository owns authentication, file metadata, uploads, downloads, share links, PostgreSQL migrations, ClamAV scanning integration, and the DropVault Virtual Storage Engine (DVSE).

## Routes

- `GET /api/v1/health` — liveness check.
- `GET /api/v1/ready` — database readiness.
- `POST /api/v1/auth/register`, `POST /api/v1/auth/login`, `POST /api/v1/auth/logout`.
- `GET /api/v1/auth/me`.
- `POST /api/v1/uploads` — reserve upload and enforce account quota.
- `PUT /api/v1/uploads/{id}/content` — authenticated streaming upload for DVSE.
- `POST /api/v1/uploads/{id}/complete` — scan and publish.
- `GET /api/v1/files`, `DELETE /api/v1/files/{id}`.
- `POST /api/v1/files/{id}/shares`, `DELETE /api/v1/shares/{id}`.
- `GET /api/v1/shares/{token}`, `GET /api/v1/shares/{token}/download`.

## Local development

Requires Go 1.24+ and PostgreSQL. Full file uploads require a private ClamAV daemon on TCP 3310. A limited free `UPLOAD_SCAN_MODE=text-only` mode is also available for `.txt`, `.md`, and `.json` files up to 5 MiB; it validates UTF-8 text and rejects binary control characters but is **not antivirus scanning**.

```bash
cp .env.example .env
go mod tidy
go test ./...
go vet ./...
go run ./cmd/api
```

Migrations are embedded and applied at startup. The server listens on :8080 by default.

## Configuration and storage

Set `DATABASE_URL`, `PUBLIC_APP_URL`, `ALLOWED_ORIGINS`, and (for full file uploads) `CLAMAV_ADDRESS`. Set `UPLOAD_SCAN_MODE=clamav` for normal uploads or `UPLOAD_SCAN_MODE=text-only` for the restricted free text mode. The frontend must set `VITE_API_BASE_URL` to this API's HTTPS origin. Set `ALLOWED_ORIGINS` to the exact frontend origin (no wildcard) and `COOKIE_SECURE=true` for HTTPS. Text-only mode is a limited content check, not malware detection; do not use it for binaries, archives, documents with active content, or executable files.

With `STORAGE_BACKEND=dvse`, objects are stored beneath `DVSE_ROOT_DIR`. The default 10 GiB is a logical shared quota, **not disk provisioned by the application**. The host must supply persistent disk. DVSE is currently single-process/single-node; do not run multiple API replicas against one storage directory. Back up the data volume and PostgreSQL.

With `STORAGE_BACKEND=s3`, provide the `S3_*` credentials for private S3-compatible object storage.

## Vercel API deployment

The `api/index.go` entrypoint adapts the Go API to Vercel's Go Functions runtime, and `vercel.json` rewrites `/api/v1/*` to that handler. The health endpoint works without service credentials. Authentication and other application routes require the database, scanner, storage, CORS, and cookie environment variables to be configured in the Vercel project.

**Do not set `STORAGE_BACKEND=dvse` on Vercel Functions.** Their local filesystem is temporary and cannot safely hold user files. The Vercel adapter intentionally refuses local DVSE mode to prevent accidental data loss. We will add a remote/persistent DVSE storage adapter separately. Vercel Functions are request-driven, not an always-running Go process.

## Container

```bash
docker build -t dropvault-api .
docker run --env-file .env -p 8080:8080 -v dropvault-data:/var/lib/dropvault dropvault-api
```

Provision PostgreSQL and ClamAV separately. Keep all credentials out of Git.
