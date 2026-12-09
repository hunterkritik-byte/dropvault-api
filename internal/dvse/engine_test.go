package dvse

import (
	"bytes"
	"context"
	"errors"
	"os"
	"path/filepath"
	"testing"
)

func newTestEngine(t *testing.T, maxObject, maxStorage int64) *Engine {
	t.Helper()
	e, err := New(Config{RootDir: filepath.Join(t.TempDir(), "store"), MaxObjectSize: maxObject, MaxStorageBytes: maxStorage})
	if err != nil {
		t.Fatal(err)
	}
	return e
}

func TestPutOpenVerifyAndDelete(t *testing.T) {
	e := newTestEngine(t, 1024, 4096)
	want := []byte("DropVault local storage engine")
	obj, err := e.Put(context.Background(), bytes.NewReader(want))
	if err != nil { t.Fatal(err) }
	if obj.Size != int64(len(want)) || len(obj.Digest) != 64 { t.Fatalf("unexpected object metadata: %+v", obj) }
	reader, opened, err := e.Open(obj.Digest)
	if err != nil { t.Fatal(err) }
	defer reader.Close()
	if opened != obj { t.Fatalf("opened metadata = %+v, want %+v", opened, obj) }
	got := new(bytes.Buffer)
	if _, err := got.ReadFrom(reader); err != nil { t.Fatal(err) }
	if !bytes.Equal(got.Bytes(), want) { t.Fatalf("read %q, want %q", got.Bytes(), want) }
	if _, err := e.Verify(obj.Digest); err != nil { t.Fatal(err) }
	used, capacity := e.Usage()
	if used != obj.Size || capacity != 4096 { t.Fatalf("Usage() = %d/%d, want %d/4096", used, capacity, obj.Size) }
	if err := e.Delete(obj.Digest); err != nil { t.Fatal(err) }
	used, _ = e.Usage()
	if used != 0 { t.Fatalf("used after delete = %d, want 0", used) }
	if _, _, err := e.Open(obj.Digest); !errors.Is(err, os.ErrNotExist) { t.Fatalf("Open after Delete error = %v, want not-exist", err) }
}

func TestGlobalQuotaRejectsNewObjectsButAllowsDeduplication(t *testing.T) {
	e := newTestEngine(t, 1024, 5)
	first, err := e.Put(context.Background(), bytes.NewReader([]byte("12345")))
	if err != nil { t.Fatal(err) }
	if _, err := e.Put(context.Background(), bytes.NewReader([]byte("12345"))); err != nil { t.Fatalf("duplicate should not consume quota: %v", err) }
	if _, err := e.Put(context.Background(), bytes.NewReader([]byte("x"))); !errors.Is(err, ErrStorageFull) { t.Fatalf("Put error = %v, want ErrStorageFull", err) }
	if err := e.Delete(first.Digest); err != nil { t.Fatal(err) }
	if _, err := e.Put(context.Background(), bytes.NewReader([]byte("x"))); err != nil { t.Fatalf("Put after freeing quota: %v", err) }
}

func TestQuotaIsRebuiltAfterRestart(t *testing.T) {
	root := filepath.Join(t.TempDir(), "store")
	cfg := Config{RootDir: root, MaxObjectSize: 1024, MaxStorageBytes: 5}
	first, err := New(cfg)
	if err != nil { t.Fatal(err) }
	if _, err := first.Put(context.Background(), bytes.NewReader([]byte("1234"))); err != nil { t.Fatal(err) }
	restarted, err := New(cfg)
	if err != nil { t.Fatal(err) }
	used, capacity := restarted.Usage()
	if used != 4 || capacity != 5 { t.Fatalf("Usage after restart = %d/%d, want 4/5", used, capacity) }
	if _, err := restarted.Put(context.Background(), bytes.NewReader([]byte("xx"))); !errors.Is(err, ErrStorageFull) { t.Fatalf("Put error = %v, want ErrStorageFull", err) }
}

func TestPutRejectsOversizedObjectAndCleansStaging(t *testing.T) {
	e := newTestEngine(t, 4, 10)
	if _, err := e.Put(context.Background(), bytes.NewReader([]byte("12345"))); !errors.Is(err, ErrTooLarge) { t.Fatalf("Put error = %v, want ErrTooLarge", err) }
	entries, err := os.ReadDir(filepath.Join(e.root, ".staging"))
	if err != nil { t.Fatal(err) }
	if len(entries) != 0 { t.Fatalf("staging directory contains %d leftover files", len(entries)) }
}

func TestRejectsInvalidDigest(t *testing.T) {
	e := newTestEngine(t, 1024, 4096)
	for _, digest := range []string{"", "../etc/passwd", string(bytes.Repeat([]byte("A"), 64)), string(bytes.Repeat([]byte("z"), 64))} {
		if _, _, err := e.Open(digest); !errors.Is(err, ErrInvalidDigest) { t.Errorf("Open(%q) error = %v, want ErrInvalidDigest", digest, err) }
	}
}

func TestVerifyDetectsModifiedBlob(t *testing.T) {
	e := newTestEngine(t, 1024, 4096)
	obj, err := e.Put(context.Background(), bytes.NewReader([]byte("original")))
	if err != nil { t.Fatal(err) }
	path, err := e.objectPath(obj.Digest)
	if err != nil { t.Fatal(err) }
	if err := os.WriteFile(path, []byte("modified"), 0o600); err != nil { t.Fatal(err) }
	if _, err := e.Verify(obj.Digest); !errors.Is(err, ErrCorruptObject) { t.Fatalf("Verify error = %v, want ErrCorruptObject", err) }
}
