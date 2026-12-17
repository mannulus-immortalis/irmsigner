package app

import (
	"os"
	"path/filepath"
	"testing"
	"time"
)

func TestUniqueSignedFilename(t *testing.T) {
	dir := t.TempDir()
	timestamp := time.Date(2026, 12, 17, 12, 43, 0, 0, time.UTC)

	tests := []struct {
		input string
		want  string
	}{
		{"document.pdf", "document.signed.2026-12-17-124300.pdf"},
		{"document", "document.signed.2026-12-17-124300"},
		{"archive.part.final.pdf", "archive.part.final.signed.2026-12-17-124300.pdf"},
	}

	for _, tt := range tests {
		t.Run(tt.input, func(t *testing.T) {
			input := filepath.Join(dir, tt.input)
			got, err := UniqueSignedFilename(input, timestamp)
			if err != nil {
				t.Fatalf("UniqueSignedFilename() error = %v", err)
			}
			if filepath.Base(got) != tt.want {
				t.Fatalf("UniqueSignedFilename() = %q, want %q", filepath.Base(got), tt.want)
			}
		})
	}
}

func TestUniqueSignedFilenameSkipsCollisions(t *testing.T) {
	dir := t.TempDir()
	input := filepath.Join(dir, "document.pdf")
	timestamp := time.Date(2026, 12, 17, 12, 43, 0, 0, time.UTC)
	for _, name := range []string{
		"document.signed.2026-12-17-124300.pdf",
		"document.signed.2026-12-17-124300-1.pdf",
		"document.signed.2026-12-17-124300-2.pdf",
	} {
		if err := os.WriteFile(filepath.Join(dir, name), nil, 0600); err != nil {
			t.Fatalf("create collision file: %v", err)
		}
	}

	got, err := UniqueSignedFilename(input, timestamp)
	if err != nil {
		t.Fatalf("UniqueSignedFilename() error = %v", err)
	}
	want := filepath.Join(dir, "document.signed.2026-12-17-124300-3.pdf")
	if got != want {
		t.Fatalf("UniqueSignedFilename() = %q, want %q", got, want)
	}
}
