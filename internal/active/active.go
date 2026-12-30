// Package active implements "active" data-key extraction for WeChat builds
// (roughly >= 4.1.10) that no longer keep the SQLCipher key resident in
// scannable memory. We observe the key as WeChat actually uses it by breaking
// on the platform crypto routine the WCDB layer calls, and confirm each
// captured 32-byte candidate by actually decrypting a database page.
//
// Verified on macOS WeChat 4.1.15 (Intel): the key is captured at
// CCCryptorCreate with op == kCCDecrypt (1) and keyLength == 32; the 32 bytes
// are used DIRECTLY as the AES-256 key (no PBKDF2), pages are AES-256-CBC with
// page size 4096 and reserve 80 (IV = first 16 bytes of each page's reserve;
// page 1 skips its 16-byte salt). Each database has its own key -> map db->key.
package active

import (
	"bytes"
	"context"
	"encoding/hex"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"runtime"
	"sort"
	"strings"

	"github.com/samchen-nyquiste/keytool-ios/internal/uistream"
	"github.com/samchen-nyquiste/keytool-ios/internal/wechat/decrypt/darwin"
)

// Threshold: WeChat version at/after which passive scanning stops working.
var Threshold = [3]int{4, 1, 10}

// NeedsActive reports whether a version string (e.g. "4.1.15") is >= Threshold.
func NeedsActive(fullVersion string) bool {
	v, ok := parseVersion(fullVersion)
	if !ok {
		return false
	}
	return compareVersion(v, Threshold) >= 0
}

func parseVersion(s string) ([3]int, bool) {
	var out [3]int
	n, _ := fmt.Sscanf(s, "%d.%d.%d", &out[0], &out[1], &out[2])
	return out, n > 0
}

func compareVersion(a, b [3]int) int {
	for i := 0; i < 3; i++ {
		if a[i] != b[i] {
			if a[i] < b[i] {
				return -1
			}
			return 1
		}
	}
	return 0
}

// Params describes a target for active extraction.
type Params struct {
	Platform string
	Version  int
	PID      uint32
	ExePath  string
	DataDir  string // searched recursively for *.db
	WaitSec  int    // capture window (click around WeChat meanwhile)
	Relogin  bool   // attach at next WeChat launch (--waitfor) to catch login-time decrypts

	// OnEvent, when set, receives progress events (waiting-for-login, attached,
	// candidates captured, verifying). It never receives key material. nil is a
	// no-op, so the capture path works unchanged for callers that don't set it.
	OnEvent uistream.Emit
}

// Result holds the verified data key(s).
type Result struct {
	DataKeyHex string            // reference message_0.db key, empty if unmatched
	Method     string            // how it was captured
	DBKeys     map[string]string // db file (relative) -> 64-hex key, HMAC verified
	SaltKeys   map[string]string // database salt -> raw key
	PID        uint32            // actual attached process, including after relogin
	Unreadable []string          // files that could not be read
	Unmatched  []string          // encrypted databases without a verified key
}

// ExtractDataKey captures candidate keys from the process and returns those that
// actually decrypt a local database.
func ExtractDataKey(ctx context.Context, p Params) (*Result, error) {
	if p.WaitSec <= 0 {
		p.WaitSec = 180
	}
	capture, err := collectCandidates(ctx, p)
	if err != nil {
		return nil, err
	}
	candidates := capture.Candidates
	if len(candidates) == 0 {
		return nil, fmt.Errorf("未从进程捕获到任何候选密钥(抓取时请在微信里翻聊天记录/点开会话)")
	}

	p.OnEvent.Call(uistream.Event{Phase: uistream.PhaseVerifying, Count: len(candidates)})
	return verifyCandidates(ctx, p.DataDir, candidates, capture.PID)
}

func verifyCandidates(ctx context.Context, dataDir string, candidates [][]byte, pid uint32) (*Result, error) {
	dbs := findDBs(dataDir)
	if len(dbs) == 0 {
		return nil, fmt.Errorf("在 %s 下未找到任何 .db 文件", dataDir)
	}

	dbKeys := map[string]string{}
	saltKeys := map[string]string{}
	var unmatched, unreadable []string
	for _, db := range dbs {
		if err := ctx.Err(); err != nil {
			return nil, err
		}
		data, rerr := readPage1(db)
		if rerr != nil {
			rel, _ := filepath.Rel(dataDir, db)
			unreadable = append(unreadable, rel)
			continue
		}
		if bytes.HasPrefix(data, []byte("SQLite format 3\x00")) {
			continue
		}
		matched := false
		for _, k := range candidates {
			if validateRawKey(data, k) {
				rel := db
				if r, e := filepath.Rel(dataDir, db); e == nil {
					rel = r
				}
				dbKeys[rel] = hex.EncodeToString(k)
				salt := hex.EncodeToString(data[:16])
				encoded := hex.EncodeToString(k)
				if previous := saltKeys[salt]; previous != "" && previous != encoded {
					return nil, fmt.Errorf("different keys share one database salt; cannot export an unambiguous salt mapping")
				}
				saltKeys[salt] = encoded
				matched = true
				break
			}
		}
		if !matched {
			rel, _ := filepath.Rel(dataDir, db)
			unmatched = append(unmatched, rel)
		}
	}
	if len(dbKeys) == 0 {
		return nil, fmt.Errorf("捕获了 %d 个候选密钥,但无一能解开数据库(可延长 -wait 或多翻聊天记录)", len(candidates))
	}

	res := &Result{Method: "CCCryptorCreate (raw key, SQLCipher4 HMAC verified)", DBKeys: dbKeys, SaltKeys: saltKeys, Unmatched: unmatched, PID: pid, Unreadable: unreadable}
	// A per-DB key must never be presented as the reference database's key.
	res.DataKeyHex = dbKeys[filepath.Join("db_storage", "message", "message_0.db")]
	sort.Strings(res.Unmatched)

	return res, nil
}

func readPage1(path string) ([]byte, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	page := make([]byte, sqlPageSize)
	_, err = io.ReadFull(f, page)
	return page, err
}

func findDBs(dir string) []string {
	var out []string
	_ = filepath.Walk(dir, func(path string, info os.FileInfo, err error) error {
		if err != nil || info.IsDir() {
			return nil
		}
		if strings.HasSuffix(strings.ToLower(info.Name()), ".db") {
			out = append(out, path)
		}
		return nil
	})
	return out
}

const (
	sqlPageSize = 4096
)

// validateRawKey authenticates SQLCipher4 page 1, including its IV and page
// number. It does not infer correctness from the entropy of decrypted content.
func validateRawKey(data, key []byte) bool {
	return darwin.NewV4Decryptor().ValidateRaw(data, key)
}

// collectCandidates is implemented per platform (active_<goos>.go).
func collectCandidates(ctx context.Context, p Params) (*captureSession, error) {
	switch runtime.GOOS {
	case "darwin":
		return collectDarwin(ctx, p)
	default:
		return nil, fmt.Errorf("主动抓取暂不支持该平台: %s", runtime.GOOS)
	}
}
