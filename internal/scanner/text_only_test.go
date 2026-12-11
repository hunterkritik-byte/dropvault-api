package scanner

import (
	"context"
	"errors"
	"io"
	"strings"
	"testing"
)

func TestTextOnlyAcceptsPlainUTF8(t *testing.T) {
	if err := (TextOnly{MaxBytes:32}).Scan(context.Background(), strings.NewReader("hello\nDropVault")); err != nil {
		t.Fatalf("expected plain UTF-8 text to pass, got %v", err)
	}
}

func TestTextOnlyRejectsBinaryControlCharacters(t *testing.T) {
	err := (TextOnly{MaxBytes:32}).Scan(context.Background(), strings.NewReader("hello\x00world"))
	if !errors.Is(err, ErrUnsafeContent) {
		t.Fatalf("expected ErrUnsafeContent, got %v", err)
	}
}

func TestTextOnlyRejectsInvalidUTF8(t *testing.T) {
	err := (TextOnly{MaxBytes:32}).Scan(context.Background(), strings.NewReader(string([]byte{0xff, 0xfe})))
	if !errors.Is(err, ErrUnsafeContent) {
		t.Fatalf("expected ErrUnsafeContent, got %v", err)
	}
}

func TestTextOnlyRejectsOversizedInput(t *testing.T) {
	err := (TextOnly{MaxBytes:4}).Scan(context.Background(), strings.NewReader("12345"))
	if !errors.Is(err, ErrUnsafeContent) {
		t.Fatalf("expected ErrUnsafeContent, got %v", err)
	}
}

type failingReader struct{}
func (failingReader) Read([]byte) (int, error) { return 0, io.ErrUnexpectedEOF }

func TestTextOnlyReportsSourceReadFailure(t *testing.T) {
	err := (TextOnly{MaxBytes:32}).Scan(context.Background(), failingReader{})
	if !errors.Is(err, ErrSourceRead) {
		t.Fatalf("expected ErrSourceRead, got %v", err)
	}
}
