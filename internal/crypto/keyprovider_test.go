package crypto

import (
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func writeFileKey(t *testing.T, dir, name, content string) {
	t.Helper()
	if err := os.WriteFile(filepath.Join(dir, name+".key"), []byte(content), 0o600); err != nil {
		t.Fatal(err)
	}
}

func TestFileKeyProvider_RetrieveHexKey_K3(t *testing.T) {
	dir := t.TempDir()
	raw := strings.Repeat("ab", 32) // 64 hex chars -> 32 bytes
	writeFileKey(t, dir, KeyNameRecoveryCodes, raw+"\n")
	p := NewFileKeyProvider(dir)
	got, err := p.Retrieve(KeyNameRecoveryCodes)
	if err != nil {
		t.Fatal(err)
	}
	if len(got) != KeyLen {
		t.Fatalf("key must decode to %d bytes, got %d", KeyLen, len(got))
	}
}

func TestFileKeyProvider_MissingFileIsKeyNotFound_K3(t *testing.T) {
	p := NewFileKeyProvider(t.TempDir())
	if _, err := p.Retrieve(KeyNameRecoveryCodes); !errors.Is(err, ErrKeyNotFound) {
		t.Fatalf("want ErrKeyNotFound, got %v", err)
	}
}

func TestFileKeyProvider_RejectsBadHex_K3(t *testing.T) {
	dir := t.TempDir()
	writeFileKey(t, dir, KeyNameRecoveryCodes, "not-hex!!")
	p := NewFileKeyProvider(dir)
	if _, err := p.Retrieve(KeyNameRecoveryCodes); err == nil {
		t.Fatal("non-hex key file must be rejected")
	}
}

func TestFileKeyProvider_RejectsWrongLength_K3(t *testing.T) {
	dir := t.TempDir()
	writeFileKey(t, dir, KeyNameRecoveryCodes, "abcd") // 2 bytes
	p := NewFileKeyProvider(dir)
	if _, err := p.Retrieve(KeyNameRecoveryCodes); err == nil {
		t.Fatal("short key file must be rejected")
	}
}

func TestFileKeyProvider_ReadError(t *testing.T) {
	dir := t.TempDir()
	// Create a directory named anything.key so os.ReadFile fails with a read error, not NotExist.
	if err := os.Mkdir(filepath.Join(dir, "anything.key"), 0o700); err != nil {
		t.Fatal(err)
	}
	p := NewFileKeyProvider(dir)
	if _, err := p.Retrieve("anything"); err == nil || errors.Is(err, ErrKeyNotFound) {
		t.Fatalf("expected non-NotFound file read error, got %v", err)
	}
}
