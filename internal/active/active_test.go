package active

import (
	"context"
	"crypto/aes"
	"crypto/cipher"
	"crypto/hmac"
	"crypto/sha512"
	"encoding/binary"
	"encoding/hex"
	"os"
	"path/filepath"
	"testing"

	"golang.org/x/crypto/pbkdf2"
)

// Fixture uses the SQLCipher4 page layout, with a high-entropy body so that
// correctness cannot depend on plaintext entropy or the page's SQLite role.
func encryptedPage() ([]byte, []byte) {
	key := sha512.Sum512([]byte("synthetic fixture key"))
	salt := []byte("synthetic salt!!")
	page := make([]byte, 4096)
	copy(page, salt)
	body := make([]byte, 4000)
	for i := 0; i < len(body); i += 64 {
		sum := sha512.Sum512([]byte{byte(i), byte(i >> 8)})
		copy(body[i:], sum[:])
	}
	iv := []byte("synthetic iv!!!!")
	block, _ := aes.NewCipher(key[:32])
	cipher.NewCBCEncrypter(block, iv).CryptBlocks(page[16:4016], body)
	copy(page[4016:4032], iv)
	macSalt := append([]byte(nil), salt...)
	for i := range macSalt {
		macSalt[i] ^= 0x3a
	}
	macKey := pbkdf2.Key(key[:32], macSalt, 2, 32, sha512.New)
	mac := hmac.New(sha512.New, macKey)
	mac.Write(page[16:4032])
	var pn [4]byte
	binary.LittleEndian.PutUint32(pn[:], 1)
	mac.Write(pn[:])
	copy(page[4032:], mac.Sum(nil))
	return page, key[:32]
}

func TestRawKeyAuthenticatesPage(t *testing.T) {
	page, key := encryptedPage()
	if !validateRawKey(page, key) {
		t.Fatal("correct authenticated key rejected")
	}
	wrong := append([]byte(nil), key...)
	wrong[0] ^= 1
	if validateRawKey(page, wrong) {
		t.Fatal("wrong key accepted")
	}
	for _, offset := range []int{0, 100, 4016, 4095} {
		corrupt := append([]byte(nil), page...)
		corrupt[offset] ^= 1
		if validateRawKey(corrupt, key) {
			t.Fatalf("tampering at %d accepted", offset)
		}
	}
	if validateRawKey(page[:100], key) {
		t.Fatal("short page accepted")
	}
}

func TestCandidateDatabaseMappingAndCoverage(t *testing.T) {
	dir := t.TempDir()
	page, key := encryptedPage()
	paths := map[string][]byte{
		"db_storage/message/message_0.db": page,
		"db_storage/contact/contact.db":   page,
		"db_storage/message/unmatched.db": append([]byte(nil), page...),
		"plain.db":                        append([]byte("SQLite format 3\x00"), make([]byte, 4080)...),
		"short.db":                        []byte("short"),
	}
	paths["db_storage/message/unmatched.db"][4095] ^= 1
	for name, data := range paths {
		path := filepath.Join(dir, name)
		if err := os.MkdirAll(filepath.Dir(path), 0700); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(path, data, 0600); err != nil {
			t.Fatal(err)
		}
	}
	got, err := verifyCandidates(context.Background(), dir, [][]byte{key}, 99)
	if err != nil {
		t.Fatal(err)
	}
	if len(got.DBKeys) != 2 || len(got.SaltKeys) != 1 || got.PID != 99 || got.DataKeyHex != hex.EncodeToString(key) {
		t.Fatal("incorrect verified mapping")
	}
	if len(got.Unmatched) != 1 || len(got.Unreadable) != 1 {
		t.Fatal("coverage omitted an unmatched or unreadable database")
	}
	if err := os.Remove(filepath.Join(dir, "db_storage/message/message_0.db")); err != nil {
		t.Fatal(err)
	}
	got, err = verifyCandidates(context.Background(), dir, [][]byte{key}, 99)
	if err != nil {
		t.Fatal(err)
	}
	if got.DataKeyHex != "" || len(got.DBKeys) == 0 {
		t.Fatal("another database's key was substituted for message_0")
	}
}

func TestUnauthenticatedLowEntropyPageRejected(t *testing.T) {
	page, key := encryptedPage()
	block, _ := aes.NewCipher(key)
	// Replace the ciphertext with an encryption of all zeroes, retaining the old
	// MAC. The former entropy heuristic accepted this unauthenticated page.
	cipher.NewCBCEncrypter(block, page[4016:4032]).CryptBlocks(page[16:4016], make([]byte, 4000))
	if validateRawKey(page, key) {
		t.Fatal("low-entropy plaintext bypassed page authentication")
	}
}
