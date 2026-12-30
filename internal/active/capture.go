package active

import (
	"bufio"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"strings"
)

type captureSession struct {
	PID        uint32
	Arch       string
	Pending    bool
	Candidates [][]byte
}

type captureEvent struct {
	Type    string `json:"type"`
	PID     uint32 `json:"pid"`
	Arch    string `json:"arch"`
	Pending bool   `json:"pending"`
	Key     string `json:"key"`
	Stage   string `json:"stage"`
	Message string `json:"message"`
}

// Each candidate is one complete event; partial memory reads cannot be joined
// to an unrelated subsequent key. Raw debugger text is never treated as a key.
func parseCapture(r io.Reader, progress func(captureEvent)) (*captureSession, error) {
	out := &captureSession{}
	seen := map[string]bool{}
	done := false
	var diagnostics []string
	var captureErr error
	scanner := bufio.NewScanner(r)
	scanner.Buffer(make([]byte, 4096), 1<<20)
	for scanner.Scan() {
		line := scanner.Text()
		const prefix = "KEYTOOL_EVENT "
		if !strings.HasPrefix(line, prefix) {
			// Only retain debugger error/exception text, not command echoes or keys.
			if strings.Contains(line, "error:") || strings.Contains(line, "Error:") || strings.Contains(line, "Exception:") {
				if len(line) > 512 {
					line = line[:512]
				}
				diagnostics = append(diagnostics, line)
				if len(diagnostics) > 4 {
					diagnostics = diagnostics[1:]
				}
			}
			continue
		}
		var e captureEvent
		if err := json.Unmarshal([]byte(strings.TrimPrefix(line, prefix)), &e); err != nil {
			captureErr = fmt.Errorf("invalid capture event")
			continue
		}
		switch e.Type {
		case "ready":
			if e.PID == 0 || (e.Arch != "arm64" && e.Arch != "x86_64") {
				captureErr = fmt.Errorf("invalid target metadata")
				continue
			}
			out.PID, out.Arch = e.PID, e.Arch
			out.Pending = e.Pending
		case "candidate":
			key, err := hex.DecodeString(e.Key)
			if err != nil || len(key) != 32 {
				captureErr = fmt.Errorf("incomplete candidate event")
				continue
			}
			if e.PID != out.PID || out.PID == 0 {
				captureErr = fmt.Errorf("candidate target mismatch")
				continue
			}
			h := hex.EncodeToString(key)
			if !seen[h] {
				out.Candidates = append(out.Candidates, key)
				seen[h] = true
				// Drive a live "captured N" counter. Only newly-seen candidates
				// fire, and the callback is told the count, never the key hex.
				if progress != nil {
					progress(captureEvent{Type: "candidate", PID: out.PID})
				}
			}
		case "error":
			captureErr = fmt.Errorf("LLDB %s: %s", e.Stage, e.Message)
		case "done":
			if e.PID == 0 || e.PID != out.PID {
				captureErr = fmt.Errorf("completed target mismatch")
				continue
			}
			done = true
		}
		if progress != nil && (e.Type == "ready" || e.Type == "waiting") {
			progress(captureEvent{Type: e.Type, PID: e.PID, Arch: e.Arch, Pending: e.Pending})
		}
	}
	if err := scanner.Err(); err != nil {
		return nil, fmt.Errorf("read LLDB events: %w", err)
	}
	if captureErr != nil {
		return nil, captureErr
	}
	if !done {
		return nil, fmt.Errorf("LLDB capture never completed; check debugger attachment permissions and timeout: %s", strings.Join(diagnostics, "; "))
	}
	if out.PID == 0 {
		return nil, fmt.Errorf("LLDB did not report an attached target")
	}
	return out, nil
}
