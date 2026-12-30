package dat2img

// Deterministic derivation of the WeChat v4 image AES key.
//
// The v4 *.dat image key is NOT random and does NOT require scanning process
// memory. It is derived purely from two values that live in plaintext on the
// machine:
//
//	keyStr = first 16 hex characters of md5( str(uin) + wxid )
//	aesKey = []byte(keyStr)            // the 16 ASCII characters, used as-is
//
// This matches the hard-coded sample keys in dat2img.go, e.g.
// V4Format1.AesKey = []byte("cfcd208495d565ef") which is the first 16 hex
// characters of md5("0"). The same scheme is verified against the local thumbnail at runtime.
//
// Because the derivation is deterministic, we can VERIFY a candidate key (and
// therefore a candidate uin) offline: decrypt the first AES block of a real
// V4Format2 "_t.dat" thumbnail and check whether the plaintext begins with a
// known image header (JPEG/PNG/GIF/BMP/TIFF). No memory access, no SIP needed.

import (
	"bytes"
	"crypto/aes"
	"crypto/md5"
	"encoding/binary"
	"encoding/hex"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"sort"
	"strings"
)

// DeriveV4ImageKey returns the v4 image AES key for the given uin and wxid.
// keyStr is the 16-character hex prefix (what you would paste as a human-readable
// key); aesKey is the 16 raw bytes used by AES-128-ECB.
func DeriveV4ImageKey(uin, wxid string) (keyStr string, aesKey []byte) {
	sum := md5.Sum([]byte(uin + wxid))
	keyStr = hex.EncodeToString(sum[:])[:16]
	aesKey = []byte(keyStr)
	return keyStr, aesKey
}

// ImgKeyForConfig returns the value to store in wechatlog's img_key setting.
// wechatlog's SetAesKey hex-decodes its input back to 16 bytes, so we hand it the
// hex encoding of the 16 ASCII key bytes (32 hex characters).
func ImgKeyForConfig(aesKey []byte) string {
	return hex.EncodeToString(aesKey)
}

// Check format structure inside the first AES block, not a two-byte magic.
func looksLikeImage(p []byte) bool {
	if len(p) < 16 {
		return false
	}
	if bytes.Equal(p[:8], []byte{137, 80, 78, 71, 13, 10, 26, 10}) {
		return binary.BigEndian.Uint32(p[8:12]) == 13 && string(p[12:16]) == "IHDR"
	}
	if p[0] == 0xff && p[1] == 0xd8 && p[2] == 0xff {
		marker := p[3]
		// Ordinary APPn, quantization, or frame segment; each has a length.
		return (marker >= 0xe0 && marker <= 0xef || marker == 0xdb || marker == 0xc0 || marker == 0xc2) && binary.BigEndian.Uint16(p[4:6]) >= 2
	}
	if string(p[:6]) == "GIF87a" || string(p[:6]) == "GIF89a" {
		return binary.LittleEndian.Uint16(p[6:8]) > 0 && binary.LittleEndian.Uint16(p[8:10]) > 0
	}
	if string(p[:2]) == "BM" {
		size, offset := binary.LittleEndian.Uint32(p[2:6]), binary.LittleEndian.Uint32(p[10:14])
		return binary.LittleEndian.Uint32(p[6:10]) == 0 && offset >= 26 && size > offset
	}
	if string(p[:4]) == "II\x2a\x00" {
		return binary.LittleEndian.Uint32(p[4:8]) >= 8
	}
	if string(p[:4]) == "MM\x00\x2a" {
		return binary.BigEndian.Uint32(p[4:8]) >= 8
	}
	return string(p[:4]) == "wxgf" && p[4] >= 5
}

// sampleV4Block holds distinct first AES blocks from up to three V4Format2
// files, used to verify each candidate against multiple image structures.
type sampleV4Block struct {
	Path string
	Enc  []byte // up to three distinct encrypted blocks, concatenated
}

// findSampleV4Block walks dir for a V4Format2 ".dat" file and returns the first
// 16 bytes of its AES-encrypted region. These files carry the per-account key;
// V4Format1 files use a fixed key and are skipped.
func findSampleV4Block(dir string) (*sampleV4Block, error) {
	var out *sampleV4Block
	seen := map[string]bool{}
	err := filepath.Walk(dir, func(path string, info os.FileInfo, err error) error {
		if err != nil || info.IsDir() {
			return nil
		}
		if !strings.HasSuffix(info.Name(), ".dat") {
			return nil
		}
		f, err := os.Open(path)
		if err != nil {
			return nil
		}
		data := make([]byte, 15+aes.BlockSize)
		_, readErr := io.ReadFull(f, data)
		f.Close()
		if readErr != nil {
			return nil
		}
		if !bytes.Equal(data[:4], V4Format2.Header) {
			return nil
		}
		fileData := data[15:]
		if len(fileData) < aes.BlockSize {
			return nil
		}
		enc := make([]byte, aes.BlockSize)
		copy(enc, fileData[:aes.BlockSize])
		if seen[string(enc)] {
			return nil
		}
		seen[string(enc)] = true
		if out == nil {
			out = &sampleV4Block{Path: path}
		}
		out.Enc = append(out.Enc, enc...)
		if len(out.Enc) >= 3*aes.BlockSize {
			return filepath.SkipAll
		}
		return nil
	})
	if err != nil && err != filepath.SkipAll {
		return nil, err
	}
	if out == nil {
		return nil, fmt.Errorf("no V4Format2 .dat sample found under %s", dir)
	}
	return out, nil
}

func verifyKeyOnBlock(aesKey, enc []byte) bool {
	block, err := aes.NewCipher(aesKey)
	if err != nil || len(enc) == 0 || len(enc)%aes.BlockSize != 0 {
		return false
	}
	dec := make([]byte, aes.BlockSize)
	for off := 0; off < len(enc); off += aes.BlockSize {
		block.Decrypt(dec, enc[off:off+aes.BlockSize])
		if !looksLikeImage(dec) {
			return false
		}
	}
	return true
}

// VerifyV4ImageKey reports whether aesKey correctly decrypts a real thumbnail
// under dir. It also returns the sample file used, for logging.
func VerifyV4ImageKey(dir string, aesKey []byte) (ok bool, sample string, err error) {
	s, err := findSampleV4Block(dir)
	if err != nil {
		return false, "", err
	}
	return verifyKeyOnBlock(aesKey, s.Enc), s.Path, nil
}

// SampleV4EncBlock returns up to three distinct AES blocks concatenated, plus
// the first sample path. VerifyUin checks every block before accepting a key.
func SampleV4EncBlock(dir string) (enc []byte, sample string, err error) {
	s, err := findSampleV4Block(dir)
	if err != nil {
		return nil, "", err
	}
	return s.Enc, s.Path, nil
}

// VerifyUin derives the image key for uin+wxid and tests it against a sample
// encrypted block (from SampleV4EncBlock). On success it returns the 16-char key
// string and true.
func VerifyUin(uin, wxid string, enc []byte) (keyStr string, ok bool) {
	ks, aesKey := DeriveV4ImageKey(uin, wxid)
	if verifyKeyOnBlock(aesKey, enc) {
		return ks, true
	}
	return "", false
}

// digitRun matches ASCII digit sequences of length minUin..maxUin inside raw
// (possibly binary) file content.
const (
	minUinLen = 8
	maxUinLen = 12
)

func collectDigitRuns(data []byte, into map[string]struct{}) {
	start := -1
	for i := 0; i <= len(data); i++ {
		isDigit := i < len(data) && data[i] >= '0' && data[i] <= '9'
		if isDigit {
			if start < 0 {
				start = i
			}
			continue
		}
		if start >= 0 {
			run := data[start:i]
			if len(run) >= minUinLen && len(run) <= maxUinLen && run[0] != '0' {
				into[string(run)] = struct{}{}
			}
			start = -1
		}
	}
}

// DiscoverUin scans the given files/dirs for candidate uin values (8-12 digit
// runs) and returns the first one whose derived key decrypts a thumbnail under
// sampleDir. Returns the verified uin, the derived key string, and the sample
// file used. If nothing verifies, ok is false.
func DiscoverUin(wxid string, candidateSources []string, sampleDir string) (uin, keyStr, sample string, ok bool, err error) {
	s, err := findSampleV4Block(sampleDir)
	if err != nil {
		return "", "", "", false, err
	}

	candidates := map[string]struct{}{}
	for _, src := range candidateSources {
		info, statErr := os.Stat(src)
		if statErr != nil {
			continue
		}
		if info.IsDir() {
			_ = filepath.Walk(src, func(path string, fi os.FileInfo, werr error) error {
				if werr != nil || fi.IsDir() {
					return nil
				}
				// Skip large files (the uin lives in small config/key files).
				if fi.Size() > 1<<20 {
					return nil
				}
				if data, rerr := os.ReadFile(path); rerr == nil {
					collectDigitRuns(data, candidates)
				}
				return nil
			})
			continue
		}
		if data, rerr := os.ReadFile(src); rerr == nil {
			collectDigitRuns(data, candidates)
		}
	}

	ordered := make([]string, 0, len(candidates))
	for cand := range candidates {
		ordered = append(ordered, cand)
	}
	sort.Strings(ordered)
	for _, cand := range ordered {
		_, aesKey := DeriveV4ImageKey(cand, wxid)
		if verifyKeyOnBlock(aesKey, s.Enc) {
			ks, _ := DeriveV4ImageKey(cand, wxid)
			return cand, ks, s.Path, true, nil
		}
	}
	return "", "", s.Path, false, nil
}
