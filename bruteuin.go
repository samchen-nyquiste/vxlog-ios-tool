package main

// Brute-force discovery of the WeChat uin from process memory.
//
// WeChat 4.1.x does not store the uin as plaintext on disk, but the running
// process holds it in memory as a decimal number. We stream the process memory
// (via the same lldb-based reader used for the data key), collect every 8-12
// digit run, and test each candidate against a real thumbnail block: the uin
// whose derived key md5(uin+wxid)[:16] decrypts the thumbnail to a valid image
// header is the correct one. Requires SIP disabled + sudo (same as data-key
// scanning). No disk uin needed.

import (
	"context"
	"os"
	"time"

	"github.com/samchen-nyquiste/keytool-ios/internal/wechat/key/darwin/glance"
	"github.com/samchen-nyquiste/keytool-ios/pkg/util/dat2img"
)

// bruteForceUin scans the process memory of pid for candidate uins and returns
// the first one whose image key verifies against encBlock. wxid is the login
// wxid; encBlock is a sample V4Format2 AES block (see dat2img.SampleV4EncBlock).
func bruteForceUin(parent context.Context, pid uint32, wxid string, encBlock []byte) (uin, keyStr string, ok bool, err error) {
	// uin can live in any heap zone, so scan them all.
	os.Setenv("KEYTOOL_WIDE_SCAN", "1")

	ctx, cancel := context.WithTimeout(parent, 10*time.Minute)
	defer cancel()

	memCh := make(chan []byte, 64)
	g := glance.NewGlance(pid)
	errCh := make(chan error, 1)

	go func() {
		defer close(memCh)
		errCh <- g.Read2Chan(ctx, memCh)
	}()

	tried := make(map[string]struct{})
	for chunk := range memCh {
		for _, cand := range digitRuns(chunk) {
			if _, seen := tried[cand]; seen {
				continue
			}
			tried[cand] = struct{}{}
			if ks, good := dat2img.VerifyUin(cand, wxid, encBlock); good {
				cancel() // stop the producer
				// Drain remaining chunks so the reader goroutine can exit.
				go func() {
					for range memCh {
					}
				}()
				return cand, ks, true, nil
			}
		}
	}
	return "", "", false, <-errCh
}

// digitRuns extracts ASCII decimal runs of length 8-12 (no leading zero) from a
// byte slice.
func digitRuns(data []byte) []string {
	var out []string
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
			if len(run) >= 8 && len(run) <= 12 && run[0] != '0' {
				out = append(out, string(run))
			}
			start = -1
		}
	}
	return out
}
