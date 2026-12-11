package scanner

import (
	"context"
	"errors"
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
