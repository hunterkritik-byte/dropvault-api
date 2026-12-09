// Package dvse implements DropVault's local, content-addressed blob store.
package dvse

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
)

var (
	ErrTooLarge      = errors.New("object exceeds configured maximum size")
	ErrStorageFull   = errors.New("DropVault storage capacity is full")
	ErrInvalidDigest = errors.New("invalid SHA-256 digest")
	ErrCorruptObject = errors.New("stored object failed integrity verification")
	ErrUnsafePath    = errors.New("storage path is not a regular directory or file")
)

const (
	DefaultMaxObjectSize  int64 = 1 << 30 // 1 GiB
	DefaultMaxStorageBytes int64 = 10 << 30 // 10 GiB shared capacity
)

type Config struct {
	RootDir         string
	MaxObjectSize   int64
	MaxStorageBytes int64
}

type Object struct {
	Digest string `json:"digest"`
	Size   int64  `json:"size"`
}

type Engine struct {
	root       string
	maxSize    int64
	maxStorage int64
	mu         sync.Mutex
	used       int64
}

func New(cfg Config) (*Engine, error) {
	if strings.TrimSpace(cfg.RootDir) == "" {
		return nil, errors.New("storage root directory is required")
	}
	if cfg.MaxObjectSize <= 0 {
		cfg.MaxObjectSize = DefaultMaxObjectSize
	}
	if cfg.MaxStorageBytes <= 0 {
		cfg.MaxStorageBytes = DefaultMaxStorageBytes
	}
	root, err := filepath.Abs(cfg.RootDir)
	if err != nil {
		return nil, fmt.Errorf("resolve storage root: %w", err)
	}
	if err := ensureDirectory(root, 0o700); err != nil {
		return nil, fmt.Errorf("prepare storage root: %w", err)
	}
	for _, name := range []string{"objects", ".staging"} {
		if err := ensureDirectory(filepath.Join(root, name), 0o700); err != nil {
			return nil, fmt.Errorf("prepare %s directory: %w", name, err)
		}
	}
	e := &Engine{root: root, maxSize: cfg.MaxObjectSize, maxStorage: cfg.MaxStorageBytes}
	used, err := scanUsage(filepath.Join(root, "objects"))
	if err != nil {
		return nil, fmt.Errorf("scan existing storage: %w", err)
	}
	if used > e.maxStorage {
		return nil, fmt.Errorf("%w: existing data uses %d bytes; configured capacity is %d bytes", ErrStorageFull, used, e.maxStorage)
	}
	e.used = used
	return e, nil
}

func ensureDirectory(path string, mode os.FileMode) error {
	if err := os.MkdirAll(path, mode); err != nil {
		return err
	}
	info, err := os.Lstat(path)
	if err != nil {
		return err
	}
	if !info.IsDir() || info.Mode()&os.ModeSymlink != 0 {
		return ErrUnsafePath
	}
	return nil
}

// scanUsage reconstructs committed usage at startup so a process restart cannot
// reset the global quota. Staging files are deliberately excluded.
func scanUsage(objectsRoot string) (int64, error) {
	var used int64
	err := filepath.WalkDir(objectsRoot, func(path string, entry os.DirEntry, walkErr error) error {
		if walkErr != nil {
			return walkErr
		}
		if entry.Type()&os.ModeSymlink != 0 {
			return ErrUnsafePath
		}
		if entry.IsDir() {
			return nil
		}
		info, err := entry.Info()
		if err != nil {
			return err
		}
		if !info.Mode().IsRegular() {
			return ErrUnsafePath
		}
		used += info.Size()
		return nil
	})
	return used, err
}

func (e *Engine) Usage() (used, capacity int64) {
	e.mu.Lock()
	defer e.mu.Unlock()
	return e.used, e.maxStorage
}

// Put streams to a private staging file, hashes bytes as they arrive, fsyncs,
// then atomically publishes the completed object under its SHA-256 digest.
// The global quota is checked under the same lock as publication.
func (e *Engine) Put(ctx context.Context, src io.Reader) (Object, error) {
	if src == nil {
		return Object{}, errors.New("object reader is required")
	}
	tmp, err := os.CreateTemp(filepath.Join(e.root, ".staging"), "upload-*")
	if err != nil {
		return Object{}, fmt.Errorf("create staging object: %w", err)
	}
	tmpName := tmp.Name()
	defer os.Remove(tmpName)
	if err := tmp.Chmod(0o600); err != nil {
		_ = tmp.Close()
		return Object{}, fmt.Errorf("secure staging object: %w", err)
	}

	hasher := sha256.New()
	limited := io.LimitReader(&contextReader{ctx: ctx, r: src}, e.maxSize+1)
	size, err := io.Copy(io.MultiWriter(tmp, hasher), limited)
	if err != nil {
		_ = tmp.Close()
		return Object{}, fmt.Errorf("write staging object: %w", err)
	}
	if size > e.maxSize {
		_ = tmp.Close()
		return Object{}, ErrTooLarge
	}
	if err := ctx.Err(); err != nil {
		_ = tmp.Close()
		return Object{}, err
	}
	if err := tmp.Sync(); err != nil {
		_ = tmp.Close()
		return Object{}, fmt.Errorf("sync staging object: %w", err)
	}
	if err := tmp.Close(); err != nil {
		return Object{}, fmt.Errorf("close staging object: %w", err)
	}

	digest := hex.EncodeToString(hasher.Sum(nil))
	dest, err := e.objectPath(digest)
	if err != nil {
		return Object{}, err
	}
	if err := ensureDirectory(filepath.Dir(dest), 0o700); err != nil {
		return Object{}, fmt.Errorf("prepare object shard: %w", err)
	}

	e.mu.Lock()
	defer e.mu.Unlock()
	if existing, verifyErr := e.Verify(digest); verifyErr == nil {
		if existing.Size != size {
			return Object{}, fmt.Errorf("%w: size mismatch for %s", ErrCorruptObject, digest)
		}
		return Object{Digest: digest, Size: size}, nil
	} else if !errors.Is(verifyErr, os.ErrNotExist) {
		return Object{}, fmt.Errorf("%w: existing object %s: %v", ErrCorruptObject, digest, verifyErr)
	}
	if size > e.maxStorage-e.used {
		return Object{}, ErrStorageFull
	}

	// Staging and objects share a filesystem. Link atomically publishes without
	// replacing an existing content-addressed key.
	if err := os.Link(tmpName, dest); err != nil {
		if errors.Is(err, os.ErrExist) {
			existing, verifyErr := e.Verify(digest)
			if verifyErr != nil || existing.Size != size {
				return Object{}, fmt.Errorf("%w: conflicting object %s", ErrCorruptObject, digest)
			}
			return Object{Digest: digest, Size: size}, nil
		}
		return Object{}, fmt.Errorf("publish object: %w", err)
	}
	if err := syncDirectory(filepath.Dir(dest)); err != nil {
		_ = os.Remove(dest)
		return Object{}, fmt.Errorf("sync object directory: %w", err)
	}
	e.used += size
	return Object{Digest: digest, Size: size}, nil
}

func (e *Engine) Open(digest string) (io.ReadCloser, Object, error) {
	path, err := e.objectPath(digest)
	if err != nil {
		return nil, Object{}, err
	}
	info, err := os.Lstat(path)
	if err != nil {
		return nil, Object{}, err
	}
	if !info.Mode().IsRegular() {
		return nil, Object{}, ErrUnsafePath
	}
	f, err := os.Open(path)
	if err != nil {
		return nil, Object{}, err
	}
	return f, Object{Digest: digest, Size: info.Size()}, nil
}

func (e *Engine) Verify(digest string) (Object, error) {
	f, obj, err := e.Open(digest)
	if err != nil {
		return Object{}, err
	}
	defer f.Close()
	h := sha256.New()
	n, err := io.Copy(h, f)
	if err != nil {
		return Object{}, fmt.Errorf("read object for verification: %w", err)
	}
	if hex.EncodeToString(h.Sum(nil)) != digest || n != obj.Size {
		return Object{}, ErrCorruptObject
	}
	return obj, nil
}

func (e *Engine) Delete(digest string) error {
	path, err := e.objectPath(digest)
	if err != nil {
		return err
	}
	e.mu.Lock()
	defer e.mu.Unlock()
	info, err := os.Lstat(path)
	if err != nil {
		return err
	}
	if !info.Mode().IsRegular() {
		return ErrUnsafePath
	}
	if err := os.Remove(path); err != nil {
		return err
	}
	e.used -= info.Size()
	if e.used < 0 {
		e.used = 0
	}
	return syncDirectory(filepath.Dir(path))
}

func (e *Engine) objectPath(digest string) (string, error) {
	if len(digest) != sha256.Size*2 {
		return "", ErrInvalidDigest
	}
	if _, err := hex.DecodeString(digest); err != nil || strings.ToLower(digest) != digest {
		return "", ErrInvalidDigest
	}
	return filepath.Join(e.root, "objects", digest[:2], digest[2:]), nil
}

func syncDirectory(path string) error {
	if runtime.GOOS == "windows" {
		return nil
	}
	dir, err := os.Open(path)
	if err != nil {
		return err
	}
	defer dir.Close()
	return dir.Sync()
}

type contextReader struct {
	ctx context.Context
	r   io.Reader
}

func (r *contextReader) Read(p []byte) (int, error) {
	if err := r.ctx.Err(); err != nil {
		return 0, err
	}
	return r.r.Read(p)
}
