//go:build darwin

package active

import (
	"context"
	_ "embed"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"time"

	"github.com/samchen-nyquiste/keytool-ios/internal/uistream"
)

//go:embed capture_lldb.py
var captureScript string

func collectDarwin(ctx context.Context, p Params) (*captureSession, error) {
	return collectDarwinSymbol(ctx, p, "CCCryptorCreate")
}

// A separate symbol parameter lets integration tests exercise a late-loaded
// synthetic routine without relying on system-library startup timing.
func collectDarwinSymbol(ctx context.Context, p Params, symbol string) (*captureSession, error) {
	if p.ExePath == "" {
		return nil, fmt.Errorf("missing WeChat executable path")
	}
	dir, err := os.MkdirTemp("", "keytool-lldb-*")
	if err != nil {
		return nil, err
	}
	defer os.RemoveAll(dir)
	scriptPath := filepath.Join(dir, "keytool_capture.py")
	if err := os.WriteFile(scriptPath, []byte(captureScript), 0600); err != nil {
		return nil, err
	}
	deadline := time.Now().Add(time.Duration(p.WaitSec) * time.Second)
	runCtx, cancel := context.WithDeadline(ctx, deadline.Add(3*time.Second))
	defer cancel()
	args := []string{"--no-lldbinit", "-b", "-o", "command script import " + strconv.Quote(scriptPath)}
	if p.Relogin {
		args = append(args, "-o", "script keytool_capture.emit('waiting')", "-o", "process attach --name "+strconv.Quote(filepath.Base(p.ExePath))+" --waitfor")
	} else {
		args = append(args, "-o", fmt.Sprintf("process attach --pid %d", p.PID))
	}
	cancelPath := filepath.Join(dir, "stop")
	args = append(args, "-o", fmt.Sprintf("script keytool_capture.install(lldb.debugger, %s, %.6f, %s, %s)", strconv.Quote(p.ExePath), float64(deadline.UnixNano())/1e9, strconv.Quote(cancelPath), strconv.Quote(symbol)),
		"-o", "continue", "-o", "script keytool_capture.finish(lldb.debugger)", "-o", "quit")
	cmd := exec.CommandContext(runCtx, "lldb", args...)
	// The Python monitor interrupts 'continue' at the deadline or when this
	// private cancellation marker appears. Batch execution then detaches cleanly.
	// WaitDelay remains a hard bound if the debugger itself stops responding.
	cmd.Cancel = func() error { return os.WriteFile(cancelPath, nil, 0600) }
	cmd.WaitDelay = 5 * time.Second
	stdout, err := cmd.StdoutPipe()
	if err != nil {
		return nil, err
	}
	cmd.Stderr = cmd.Stdout
	if err := cmd.Start(); err != nil {
		return nil, fmt.Errorf("start LLDB: %w", err)
	}
	captured := 0
	out, parseErr := parseCapture(stdout, func(e captureEvent) {
		switch e.Type {
		case "waiting":
			fmt.Fprintln(os.Stderr, "LLDB 正在等待新进程：请完全退出微信（⌘Q），重新打开并登录。")
			p.OnEvent.Call(uistream.Event{Phase: uistream.PhaseWaitingLogin})
		case "ready":
			fmt.Fprintf(os.Stderr, "LLDB 已附加 pid=%d，架构=%s。\n", e.PID, e.Arch)
			if e.Pending {
				fmt.Fprintln(os.Stderr, "断点尚未解析，等待加密库加载后自动捕获候选。")
			} else {
				fmt.Fprintln(os.Stderr, "断点已解析，正在捕获候选。")
			}
			p.OnEvent.Call(uistream.Event{Phase: uistream.PhaseAttached, PID: e.PID, Arch: e.Arch, Pending: e.Pending})
		case "candidate":
			captured++
			p.OnEvent.Call(uistream.Event{Phase: uistream.PhaseCapturing, Count: captured, PID: e.PID})
		}
	})
	waitErr := cmd.Wait()
	if ctx.Err() != nil {
		return nil, ctx.Err()
	}
	if runCtx.Err() != nil && parseErr != nil {
		return nil, fmt.Errorf("LLDB timeout before clean detach: %w", parseErr)
	}
	if parseErr != nil {
		return nil, parseErr
	}
	if waitErr != nil && !(errors.Is(waitErr, context.DeadlineExceeded) && runCtx.Err() != nil) {
		return nil, fmt.Errorf("LLDB exited unsuccessfully: %w", waitErr)
	}
	fmt.Fprintf(os.Stderr, "候选捕获结束：%d 个不同候选，正在做数据库 HMAC 校验。\n", len(out.Candidates))
	return out, nil
}
