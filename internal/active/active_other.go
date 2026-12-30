//go:build !darwin

package active

import (
	"context"
	"fmt"
	"runtime"
)

// collectDarwin stub for non-darwin builds. keytool targets macOS; on other
// platforms active capture is unavailable.
func collectDarwin(ctx context.Context, p Params) (*captureSession, error) {
	return nil, fmt.Errorf("主动抓取仅支持 macOS（当前 %s）", runtime.GOOS)
}
