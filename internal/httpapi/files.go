package httpapi

import (
	"context"
	"database/sql"
	"errors"
	"log"
	"mime"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"time"
	"unicode"

	malware "github.com/hunterkritik-byte/dropvault-api/internal/scanner"

)

const maxShareHours = 24 * 30
const maxPlatformStorageBytes int64 = 10 << 30
const uploadURLLifetime = 10 * time.Minute

type uploadRequest struct {
	Name string `json:"name"`
	ContentType string `json:"content_type"`
	SizeBytes int64 `json:"size_bytes"`
	ExpiresInHours int `json:"expires_in_hours"`
}
type fileRecord struct {
	ID string `json:"id"`
	Name string `json:"name"`
	ContentType string `json:"content_type"`
	SizeBytes int64 `json:"size_bytes"`
	Status string `json:"status"`
	CreatedAt time.Time `json:"created_at"`
	ExpiresAt *time.Time `json:"expires_at,omitempty"`
}
type shareRequest struct { ExpiresInHours int `json:"expires_in_hours"` }

func cleanFilename(name string) string {
	name = strings.ReplaceAll(name, "\\", "/")
	name = filepath.Base(strings.TrimSpace(name))
	var b strings.Builder
	for _, r := range name {
		if unicode.IsControl(r) || r == '/' || r == '\\' { continue }
		b.WriteRune(r)
	}
	name = strings.TrimSpace(strings.ReplaceAll(b.String(), `"` , ""))
	if len(name) > 180 { name = name[:180] }
	return name
}

func (s *Server) createUpload(w http.ResponseWriter,r *http.Request) {
	if s.cfg.ClamAVAddress == "" && s.cfg.UploadScanMode != "text-only" {
		writeError(w, http.StatusServiceUnavailable, "uploads_temporarily_disabled", "Uploads are paused in this preview until malware scanning is configured")
		return
	}
	var input uploadRequest
	if !decodeJSON(w,r,&input) { return }
	name:=cleanFilename(input.Name)
	if name=="" || name=="." { writeError(w,400,"invalid_filename","A valid file name is required");return }
	if s.cfg.UploadScanMode=="text-only" {
		ext:=strings.ToLower(filepath.Ext(name))
		if ext!=".txt" && ext!=".md" && ext!=".json" { writeError(w,http.StatusUnsupportedMediaType,"text_only_file_type","Free text-only mode accepts .txt, .md, and .json files only");return }
		if input.SizeBytes<1 || input.SizeBytes>5<<20 { writeError(w,http.StatusRequestEntityTooLarge,"text_only_size_limit","Free text-only mode has a 5 MB per-file limit");return }
	}
	if input.SizeBytes<1 || input.SizeBytes>s.cfg.MaxFileBytes { writeError(w,413,"file_too_large","File size must be between 1 byte and 100 MB");return }
	contentType:="application/octet-stream"
	if s.cfg.UploadScanMode!="text-only" {
		if parsed,_,err:=mime.ParseMediaType(input.ContentType);err==nil && len(parsed)<=127 { contentType=parsed }
	}
	if input.ExpiresInHours==0 { input.ExpiresInHours=24*30 }
	if input.ExpiresInHours<1 || input.ExpiresInHours>maxShareHours { writeError(w,400,"invalid_expiry","File expiration must be between 1 hour and 30 days");return }
	id,err:=newID();if err!=nil { writeError(w,500,"internal_error","Could not create upload");return }
	key:=randomObjectKey(id)
	expires:=time.Now().Add(time.Duration(input.ExpiresInHours)*time.Hour)
	tx,err:=s.db.BeginTx(r.Context(),nil)
	if err!=nil { writeError(w,500,"database_error","Could not create upload");return }
	defer tx.Rollback()
	if _,err=tx.ExecContext(r.Context(),"SELECT pg_advisory_xact_lock(hashtextextended($1,0))","dropvault-global-storage-quota");err!=nil { writeError(w,500,"database_error","Could not reserve storage quota");return }
	var used int64
	if err=tx.QueryRowContext(r.Context(),"SELECT COALESCE(SUM(size_bytes),0)::BIGINT FROM files WHERE scan_status<>'rejected' AND (expires_at IS NULL OR expires_at>NOW())").Scan(&used);err!=nil { writeError(w,500,"database_error","Could not check storage quota");return }
	if used+input.SizeBytes>maxPlatformStorageBytes { writeError(w,413,"storage_quota_exceeded","DropVault has reached its shared 10 GB storage limit");return }
	_,err=tx.ExecContext(r.Context(),`INSERT INTO files(id,owner_id,original_name,object_key,content_type,size_bytes,scan_status,expires_at) VALUES($1,$2,$3,$4,$5,$6,'pending_scan',$7)`,id,userIDFrom(r),name,key,contentType,input.SizeBytes,expires)
	if err!=nil { writeError(w,500,"database_error","Could not create upload");return }
	if err=tx.Commit();err!=nil { writeError(w,500,"database_error","Could not reserve upload");return }
	if s.local != nil {
		writeJSON(w,http.StatusCreated,map[string]any{"file_id":id,"upload_url":"/api/v1/uploads/"+id+"/content","upload_method":"PUT","upload_fields":map[string]string{},"expires_at":expires,"max_file_bytes":s.cfg.MaxFileBytes})
		return
	}
	uploadURL,uploadFields,err:=s.store.PresignUpload(r.Context(),key,contentType,input.SizeBytes,uploadURLLifetime)
	if err!=nil { _,_=s.db.ExecContext(r.Context(),"DELETE FROM files WHERE id=$1",id);writeError(w,503,"storage_unavailable","File storage is temporarily unavailable");return }
	writeJSON(w,http.StatusCreated,map[string]any{"file_id":id,"upload_url":uploadURL.String(),"upload_method":"PUT","upload_fields":uploadFields,"expires_at":expires,"upload_url_expires_in_seconds":int(uploadURLLifetime.Seconds()),"max_file_bytes":s.cfg.MaxFileBytes})
}

func (s *Server) completeUpload(w http.ResponseWriter,r *http.Request) {
	id:=r.PathValue("id")
	var key string
	var expected int64
	err:=s.db.QueryRowContext(r.Context(),"SELECT object_key,size_bytes FROM files WHERE id=$1 AND owner_id=$2 AND scan_status='pending_scan'",id,userIDFrom(r)).Scan(&key,&expected)
	if errors.Is(err,sql.ErrNoRows) { writeError(w,404,"upload_not_found","Pending upload was not found");return }
	if err!=nil { writeError(w,500,"database_error","Could not verify upload");return }
	if s.local != nil {
		reader, object, openErr := s.local.Open(key)
		if openErr != nil || object.Size != expected {
			if reader != nil { _ = reader.Close() }
			writeError(w,422,"upload_incomplete","Uploaded object is missing or its size does not match")
			return
		}
		scanErr := s.scanner.Scan(r.Context(), reader)
		closeErr := reader.Close()
		if scanErr != nil {
			log.Printf("upload scan failed for file %s: %v", id, scanErr)
			if errors.Is(scanErr,malware.ErrInfected) || errors.Is(scanErr,malware.ErrUnsafeContent) {
				_,_ = s.db.ExecContext(r.Context(),"UPDATE files SET scan_status='rejected' WHERE id=$1 AND owner_id=$2",id,userIDFrom(r))
				writeError(w,422,"file_rejected","The file did not pass DropVault's file safety checks")
				return
			}
			if errors.Is(scanErr, malware.ErrSourceRead) {
				writeError(w,503,"storage_unavailable","The uploaded file could not be read from storage for scanning")
				return
			}
			writeError(w,503,"scanner_unavailable","The file is quarantined because its safety scan could not complete")
			return
		}
		if closeErr != nil { writeError(w,503,"storage_unavailable","Could not finish reading uploaded file"); return }
		result, updateErr := s.db.ExecContext(r.Context(),"UPDATE files SET scan_status='available' WHERE id=$1 AND owner_id=$2 AND scan_status='pending_scan' AND (expires_at IS NULL OR expires_at>NOW())",id,userIDFrom(r))
		if updateErr != nil { writeError(w,500,"database_error","Could not complete upload"); return }
		rows,_ := result.RowsAffected()
		if rows == 0 { writeError(w,409,"upload_expired","Upload expired or is no longer pending"); return }
		writeJSON(w,200,map[string]string{"status":"available","file_id":id})
		return
	}
	info,err:=s.store.Stat(r.Context(),key)
	if err!=nil || info.Size!=expected { writeError(w,422,"upload_incomplete","Uploaded object is missing or its size does not match");return }
	quarantineKey:=key+".scan"
	if err:=s.store.Snapshot(r.Context(),key,quarantineKey);err!=nil { writeError(w,503,"storage_unavailable","Could not snapshot uploaded file for scanning");return }
	object,err:=s.store.Open(r.Context(),quarantineKey)
	if err!=nil { writeError(w,503,"storage_unavailable","Could not read uploaded file");return }
	scanErr:=s.scanner.Scan(r.Context(),object)
	closeErr:=object.Close()
	if scanErr!=nil {
		log.Printf("upload scan failed for file %s: %v", id, scanErr)
		if errors.Is(scanErr,malware.ErrInfected) || errors.Is(scanErr,malware.ErrUnsafeContent) {
			_ = s.store.Delete(r.Context(),quarantineKey)
			_ = s.store.Delete(r.Context(),key)
			_,_=s.db.ExecContext(r.Context(),"UPDATE files SET scan_status='rejected' WHERE id=$1 AND owner_id=$2",id,userIDFrom(r))
			writeError(w,422,"file_rejected","The file did not pass DropVault's file safety checks");return
		}
		if errors.Is(scanErr, malware.ErrSourceRead) {
			writeError(w,503,"storage_unavailable","The uploaded file could not be read from storage for scanning");return
		}
		writeError(w,503,"scanner_unavailable","The file is quarantined because its safety scan could not complete");return
	}
	if closeErr!=nil { writeError(w,503,"storage_unavailable","Could not finish reading uploaded file");return }
	finalKey:="files/"+id
	if err:=s.store.Promote(r.Context(),quarantineKey,finalKey);err!=nil { writeError(w,503,"storage_unavailable","Could not finalize scanned file");return }
	_ = s.store.Delete(r.Context(),key)
	result,err:=s.db.ExecContext(r.Context(),"UPDATE files SET object_key=$1,scan_status='available' WHERE id=$2 AND owner_id=$3 AND scan_status='pending_scan' AND (expires_at IS NULL OR expires_at>NOW())",finalKey,id,userIDFrom(r))
	if err!=nil { _=s.store.Delete(r.Context(),finalKey);writeError(w,500,"database_error","Could not complete upload");return }
	rows,_:=result.RowsAffected()
	if rows==0 { _=s.store.Delete(r.Context(),finalKey);writeError(w,409,"upload_expired","Upload expired or is no longer pending");return }
	writeJSON(w,200,map[string]string{"status":"available","file_id":id})
}

func (s *Server) listFiles(w http.ResponseWriter,r *http.Request) {
	rows,err:=s.db.QueryContext(r.Context(),`SELECT id::text,original_name,content_type,size_bytes,scan_status,created_at,expires_at FROM files WHERE owner_id=$1 ORDER BY created_at DESC LIMIT 200`,userIDFrom(r))
	if err!=nil { writeError(w,500,"database_error","Could not list files");return }
	defer rows.Close()
	files:=make([]fileRecord,0)
	for rows.Next() {
		var f fileRecord
		if err:=rows.Scan(&f.ID,&f.Name,&f.ContentType,&f.SizeBytes,&f.Status,&f.CreatedAt,&f.ExpiresAt);err!=nil { writeError(w,500,"database_error","Could not list files");return }
		files=append(files,f)
	}
	if err:=rows.Err();err!=nil { writeError(w,500,"database_error","Could not list files");return }
	writeJSON(w,200,map[string]any{"files":files})
}

func (s *Server) deleteFile(w http.ResponseWriter,r *http.Request) {
	id:=r.PathValue("id")
	var key string
	err:=s.db.QueryRowContext(r.Context(),"SELECT object_key FROM files WHERE id=$1 AND owner_id=$2",id,userIDFrom(r)).Scan(&key)
	if errors.Is(err,sql.ErrNoRows) { writeError(w,404,"file_not_found","File was not found");return }
	if err!=nil { writeError(w,500,"database_error","Could not find file");return }
	if s.local != nil {
		tx, txErr := s.db.BeginTx(r.Context(),nil)
		if txErr != nil { writeError(w,500,"database_error","Could not delete file"); return }
		defer tx.Rollback()
		if _,txErr=tx.ExecContext(r.Context(),"SELECT pg_advisory_xact_lock(hashtextextended($1,0))","dvse-object:"+key); txErr != nil { writeError(w,500,"database_error","Could not lock stored object"); return }
		if _,txErr=tx.ExecContext(r.Context(),"DELETE FROM files WHERE id=$1 AND owner_id=$2",id,userIDFrom(r)); txErr != nil { writeError(w,500,"database_error","Could not delete file metadata"); return }
		var refs int64
		if txErr=tx.QueryRowContext(r.Context(),"SELECT COUNT(*) FROM files WHERE object_key=$1",key).Scan(&refs); txErr != nil { writeError(w,500,"database_error","Could not check shared object references"); return }
		if txErr=tx.Commit(); txErr != nil { writeError(w,500,"database_error","Could not commit file deletion"); return }
		if refs==0 { if txErr=s.local.Delete(key); txErr!=nil && !errors.Is(txErr,os.ErrNotExist) { writeError(w,503,"storage_unavailable","Metadata deleted but stored bytes could not be reclaimed"); return } }
	} else {
		if err:=s.store.Delete(r.Context(),key);err!=nil { writeError(w,503,"storage_unavailable","Could not delete stored file; try again");return }
		if _,err:=s.db.ExecContext(r.Context(),"DELETE FROM files WHERE id=$1 AND owner_id=$2",id,userIDFrom(r));err!=nil { writeError(w,500,"database_error","Object deleted but metadata cleanup failed");return }
	}
	writeJSON(w,200,map[string]string{"status":"deleted"})
}

func (s *Server) createShare(w http.ResponseWriter,r *http.Request) {
	var input shareRequest
	if r.ContentLength>0 && !decodeJSON(w,r,&input) { return }
	if input.ExpiresInHours==0 { input.ExpiresInHours=24 }
	if input.ExpiresInHours<1 || input.ExpiresInHours>maxShareHours { writeError(w,400,"invalid_expiry","Share expiration must be between 1 hour and 30 days");return }
	fileID:=r.PathValue("id")
	var fileExpiry sql.NullTime
	err:=s.db.QueryRowContext(r.Context(),"SELECT expires_at FROM files WHERE id=$1 AND owner_id=$2 AND scan_status='available'",fileID,userIDFrom(r)).Scan(&fileExpiry)
	if errors.Is(err,sql.ErrNoRows) { writeError(w,404,"file_not_available","File is unavailable or not owned by this account");return }
	if err!=nil { writeError(w,500,"database_error","Could not create share link");return }
	expires:=time.Now().Add(time.Duration(input.ExpiresInHours)*time.Hour)
	if fileExpiry.Valid && expires.After(fileExpiry.Time) { expires=fileExpiry.Time }
	if !expires.After(time.Now()) { writeError(w,409,"file_expired","File has expired");return }
	id,err:=newID();if err!=nil { writeError(w,500,"internal_error","Could not create share link");return }
	token,hash,err:=newToken();if err!=nil { writeError(w,500,"internal_error","Could not create share link");return }
	_,err=s.db.ExecContext(r.Context(),"INSERT INTO share_links(id,file_id,token_hash,expires_at) VALUES($1,$2,$3,$4)",id,fileID,hash,expires)
	if err!=nil { writeError(w,500,"database_error","Could not create share link");return }
	writeJSON(w,201,map[string]any{"id":id,"url":s.cfg.PublicAppURL+"/share/"+token,"expires_at":expires})
}

func (s *Server) getShare(w http.ResponseWriter,r *http.Request) {
	token:=r.PathValue("token")
	var name,contentType string
	var size int64
	var expires time.Time
	err:=s.db.QueryRowContext(r.Context(),`SELECT f.original_name,f.content_type,f.size_bytes,sl.expires_at FROM share_links sl JOIN files f ON f.id=sl.file_id WHERE sl.token_hash=$1 AND sl.revoked_at IS NULL AND sl.expires_at>NOW() AND f.scan_status='available' AND (f.expires_at IS NULL OR f.expires_at>NOW())`,tokenHash(token)).Scan(&name,&contentType,&size,&expires)
	if errors.Is(err,sql.ErrNoRows) { writeError(w,404,"share_unavailable","This share link is expired, revoked, or unavailable");return }
	if err!=nil { writeError(w,500,"database_error","Could not load share link");return }
	writeJSON(w,200,map[string]any{"name":name,"content_type":contentType,"size_bytes":size,"expires_at":expires})
}

func (s *Server) downloadShare(w http.ResponseWriter,r *http.Request) {
	token:=r.PathValue("token")
	var id,key,name,contentType string
	err:=s.db.QueryRowContext(r.Context(),`SELECT sl.id::text,f.object_key,f.original_name,f.content_type FROM share_links sl JOIN files f ON f.id=sl.file_id WHERE sl.token_hash=$1 AND sl.revoked_at IS NULL AND sl.expires_at>NOW() AND f.scan_status='available' AND (f.expires_at IS NULL OR f.expires_at>NOW())`,tokenHash(token)).Scan(&id,&key,&name,&contentType)
	if errors.Is(err,sql.ErrNoRows) { writeError(w,404,"share_unavailable","This share link is expired, revoked, or unavailable");return }
	if err!=nil { writeError(w,500,"database_error","Could not prepare download");return }
	if s.local != nil { if _,err:=s.db.ExecContext(r.Context(),"UPDATE share_links SET access_count=access_count+1 WHERE id=$1",id); err!=nil { writeError(w,500,"database_error","Could not record download"); return }; s.streamLocalDownload(w,r,key,name,contentType); return }
	url,err:=s.store.PresignGet(r.Context(),key,cleanFilename(name),60*time.Second)
	if err!=nil { writeError(w,503,"storage_unavailable","Download is temporarily unavailable");return }
	if _,err:=s.db.ExecContext(r.Context(),"UPDATE share_links SET access_count=access_count+1 WHERE id=$1",id);err!=nil { writeError(w,500,"database_error","Could not record download");return }
	http.Redirect(w,r,url.String(),http.StatusFound)
}

func (s *Server) revokeShare(w http.ResponseWriter,r *http.Request) {
	result,err:=s.db.ExecContext(r.Context(),`UPDATE share_links sl SET revoked_at=NOW() FROM files f WHERE sl.file_id=f.id AND sl.id=$1 AND f.owner_id=$2 AND sl.revoked_at IS NULL`,r.PathValue("id"),userIDFrom(r))
	if err!=nil { writeError(w,500,"database_error","Could not revoke share link");return }
	rows,_:=result.RowsAffected()
	if rows==0 { writeError(w,404,"share_not_found","Active share link was not found");return }
	writeJSON(w,200,map[string]string{"status":"revoked"})
}

func (s *Server) cleanupExpired(ctx context.Context) error {
	rows,err:=s.db.QueryContext(ctx,"SELECT id::text,object_key FROM files WHERE scan_status='rejected' OR (expires_at IS NOT NULL AND expires_at<=NOW()) ORDER BY expires_at NULLS FIRST LIMIT 100")
	if err!=nil{return err}
	type expired struct{id,key string}
	var items []expired
	for rows.Next(){var item expired;if err:=rows.Scan(&item.id,&item.key);err!=nil{rows.Close();return err};items=append(items,item)}
	if err:=rows.Err();err!=nil{rows.Close();return err}
	rows.Close()
	for _,item:=range items{
		if s.local != nil {
			tx,err:=s.db.BeginTx(ctx,nil); if err!=nil{return err}
			if _,err=tx.ExecContext(ctx,"SELECT pg_advisory_xact_lock(hashtextextended($1,0))","dvse-object:"+item.key); err!=nil { _=tx.Rollback(); return err }
			if _,err=tx.ExecContext(ctx,"DELETE FROM files WHERE id=$1 AND (scan_status='rejected' OR (expires_at IS NOT NULL AND expires_at<=NOW()))",item.id); err!=nil { _=tx.Rollback(); return err }
			var refs int64; if err=tx.QueryRowContext(ctx,"SELECT COUNT(*) FROM files WHERE object_key=$1",item.key).Scan(&refs); err!=nil { _=tx.Rollback(); return err }
			if err=tx.Commit(); err!=nil{return err}
			if refs==0 && len(item.key)==64 { if err:=s.local.Delete(item.key); err!=nil && !errors.Is(err,os.ErrNotExist) { log.Printf("dropvault DVSE object cleanup %s: %v",item.key,err) } }
			continue
		}
		if err:=s.store.Delete(ctx,item.key);err!=nil{continue}
		_ = s.store.Delete(ctx,item.key+".scan")
		if _,err:=s.db.ExecContext(ctx,"DELETE FROM files WHERE id=$1 AND (scan_status='rejected' OR (expires_at IS NOT NULL AND expires_at<=NOW()))",item.id);err!=nil{return err}
	}
	_,err=s.db.ExecContext(ctx,"DELETE FROM sessions WHERE expires_at<=NOW()")
	return err
}

func (s *Server) RunCleanup(ctx context.Context) {
	cleanupCtx,cancel:=context.WithTimeout(ctx,2*time.Minute)
	if err:=s.cleanupExpired(cleanupCtx);err!=nil{log.Printf("dropvault cleanup: %v",err)}
	cancel()
	ticker:=time.NewTicker(time.Hour)
	defer ticker.Stop()
	for {
		select {
		case <-ctx.Done(): return
		case <-ticker.C:
			cleanupCtx,cancel:=context.WithTimeout(ctx,2*time.Minute)
			if err:=s.cleanupExpired(cleanupCtx);err!=nil{log.Printf("dropvault cleanup: %v\n",err)}
			cancel()
		}
	}
}
