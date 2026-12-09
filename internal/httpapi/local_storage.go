package httpapi

import (
	"errors"
		"io"
	"mime"
	"net/http"
	"strconv"

	"github.com/hunterkritik-byte/dropvault-api/internal/dvse"
)

// uploadLocalContent accepts the raw file body and streams it directly into DVSE.
// The API's authenticated upload ticket reserves the expected byte count first.
func (s *Server) uploadLocalContent(w http.ResponseWriter, r *http.Request) {
	if s.local == nil {
		writeError(w, http.StatusNotFound, "local_storage_disabled", "Local storage uploads are not enabled")
		return
	}
	id := r.PathValue("id")
	var expected int64
	err := s.db.QueryRowContext(r.Context(), "SELECT size_bytes FROM files WHERE id=$1 AND owner_id=$2 AND scan_status='pending_scan'", id, userIDFrom(r)).Scan(&expected)
	if err != nil {
		writeError(w, http.StatusNotFound, "upload_not_found", "Pending upload was not found")
		return
	}
	if r.ContentLength >= 0 && r.ContentLength != expected {
		writeError(w, http.StatusBadRequest, "size_mismatch", "Upload size does not match the reserved size")
		return
	}
	r.Body = http.MaxBytesReader(w, r.Body, s.cfg.MaxFileBytes)
	object, err := s.local.Put(r.Context(), r.Body)
	var maxBytesErr *http.MaxBytesError
	if errors.Is(err, dvse.ErrTooLarge) || errors.Is(err, dvse.ErrStorageFull) || errors.As(err, &maxBytesErr) {
		status := http.StatusInsufficientStorage
		code := "storage_quota_exceeded"
		message := "DropVault's shared storage capacity is full"
		if errors.Is(err, dvse.ErrTooLarge) || errors.As(err, &maxBytesErr) {
			status, code, message = http.StatusRequestEntityTooLarge, "file_too_large", "File exceeds the maximum allowed size"
		}
		writeError(w, status, code, message)
		return
	}
	if err != nil {
		writeError(w, http.StatusBadRequest, "upload_failed", "Could not store uploaded file")
		return
	}
	if object.Size != expected {
		writeError(w, http.StatusBadRequest, "size_mismatch", "Upload size does not match the reserved size")
		return
	}

	tx, err := s.db.BeginTx(r.Context(), nil)
	if err != nil {
		writeError(w, http.StatusInternalServerError, "database_error", "Could not finalize upload metadata")
		return
	}
	defer tx.Rollback()
	if _, err = tx.ExecContext(r.Context(), "SELECT pg_advisory_xact_lock(hashtextextended($1,0))", "dvse-object:"+object.Digest); err != nil {
		writeError(w, http.StatusInternalServerError, "database_error", "Could not lock stored object")
		return
	}
	result, err := tx.ExecContext(r.Context(), "UPDATE files SET object_key=$1 WHERE id=$2 AND owner_id=$3 AND scan_status='pending_scan'", object.Digest, id, userIDFrom(r))
	if err != nil {
		writeError(w, http.StatusInternalServerError, "database_error", "Could not save uploaded object")
		return
	}
	rows, _ := result.RowsAffected()
	if rows == 0 {
		writeError(w, http.StatusConflict, "upload_not_pending", "Upload is no longer pending")
		return
	}
	if err := tx.Commit(); err != nil {
		writeError(w, http.StatusInternalServerError, "database_error", "Could not commit uploaded object")
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"status": "uploaded", "size_bytes": object.Size, "storage_used_bytes": func() int64 { used, _ := s.local.Usage(); return used }()})
}

func (s *Server) streamLocalDownload(w http.ResponseWriter, r *http.Request, key, name, contentType string) {
	reader, object, err := s.local.Open(key)
	if err != nil {
		writeError(w, http.StatusNotFound, "file_unavailable", "Stored file is unavailable")
		return
	}
	defer reader.Close()
	if contentType == "" {
		contentType = "application/octet-stream"
	}
	w.Header().Set("Content-Type", contentType)
	w.Header().Set("Content-Length", strconv.FormatInt(object.Size, 10))
	w.Header().Set("Content-Disposition", mime.FormatMediaType("attachment", map[string]string{"filename": cleanFilename(name)}))
	w.Header().Set("X-Content-Type-Options", "nosniff")
	if _, err := io.Copy(w, reader); err != nil {
		// The response may already be committed; log-free termination is safest.
		return
	}
}

