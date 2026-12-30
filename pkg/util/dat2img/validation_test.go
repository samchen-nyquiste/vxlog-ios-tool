package dat2img

import (
	"crypto/aes"
	"encoding/binary"
	"os"
	"path/filepath"
	"testing"
)

func TestWeakImagePrefixRejected(t *testing.T) {
	plain := make([]byte, 16)
	copy(plain, "BM")
	if looksLikeImage(plain) {
		t.Fatal("two-byte BMP prefix accepted as verified image")
	}
}

func TestXorNeedsObservedSample(t *testing.T) {
	if _, err := ScanAndSetXorKey(t.TempDir()); err == nil {
		t.Fatal("default XOR reported as discovered")
	}
}

func TestMalformedXorLengthDoesNotPanic(t *testing.T) {
	data := make([]byte, 32)
	copy(data, V4Format2.Header)
	binary.LittleEndian.PutUint32(data[10:14], 1000)
	dir := t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, "bad_t.dat"), data, 0600); err != nil {
		t.Fatal(err)
	}
	if _, err := ScanAndSetXorKey(dir); err == nil {
		t.Fatal("malformed sample accepted")
	}
}

func TestDerivedKeyVerifiesRealPNGStructure(t *testing.T) {
	_, key := DeriveV4ImageKey("123456789", "wxid_fixture")
	// PNG signature, IHDR length and chunk name fit exactly in one block.
	plain := []byte{137, 80, 78, 71, 13, 10, 26, 10, 0, 0, 0, 13, 'I', 'H', 'D', 'R'}
	block, _ := aes.NewCipher(key)
	enc := make([]byte, 16)
	block.Encrypt(enc, plain)
	if _, ok := VerifyUin("123456789", "wxid_fixture", enc); !ok {
		t.Fatal("correct derived key rejected")
	}
	if _, ok := VerifyUin("987654321", "wxid_fixture", enc); ok {
		t.Fatal("wrong UIN accepted")
	}
}

func TestEveryImageSampleMustVerify(t *testing.T) {
	_, key := DeriveV4ImageKey("123456789", "wxid_fixture")
	block, _ := aes.NewCipher(key)
	samples := make([]byte, 32)
	plain := []byte{137, 80, 78, 71, 13, 10, 26, 10, 0, 0, 0, 13, 'I', 'H', 'D', 'R'}
	block.Encrypt(samples[:16], plain)
	block.Encrypt(samples[16:], make([]byte, 16))
	if _, ok := VerifyUin("123456789", "wxid_fixture", samples); ok {
		t.Fatal("accepted first image while second sample failed")
	}
}

func TestObservedXorKeyCanBeZero(t *testing.T) {
	dir := t.TempDir()
	data := make([]byte, 19)
	copy(data, V4Format2.Header)
	binary.LittleEndian.PutUint32(data[10:14], 4)
	copy(data[17:], []byte{0xff, 0xd9})
	if err := os.WriteFile(filepath.Join(dir, "sample_t.dat"), data, 0600); err != nil {
		t.Fatal(err)
	}
	got, err := ScanAndSetXorKey(dir)
	if err != nil || got != 0 {
		t.Fatalf("got %x,%v; want observed zero key", got, err)
	}
}
