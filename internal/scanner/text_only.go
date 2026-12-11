package scanner

import (
	"context"
	"errors"
	"io"
	"strings"
	"unicode"
	"unicode/utf8"
)

type Scanner interface {
	Scan(context.Context, io.Reader) error
}

var ErrUnsafeContent = errors.New("file rejected by text-only safety checks")

// TextOnly is a restricted content validator, not an antivirus scanner.
// It accepts UTF-8 text and rejects binary/control characters.
type TextOnly struct {
	MaxBytes int64
}

func (s TextOnly) Scan(ctx context.Context, source io.Reader) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	limit := s.MaxBytes
	if limit <= 0 {
		limit = 5 << 20
	}
	data, err := io.ReadAll(io.LimitReader(source, limit+1))
	if err != nil {
		return err
	}
	if int64(len(data)) > limit || !utf8.Valid(data) {
		return ErrUnsafeContent
	}
	for _, r := range string(data) {
		if unicode.IsControl(r) && !strings.ContainsRune("\n\r\t", r) {
			return ErrUnsafeContent
		}
	}
	return ctx.Err()
}
