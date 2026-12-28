package active

import (
	"strings"
	"testing"
)

func TestCaptureProtocolKeepsKeysSeparate(t *testing.T) {
	const key = "000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f"
	input := "lldb banner\n" +
		`KEYTOOL_EVENT {"type":"ready","pid":99,"arch":"arm64"}` + "\n" +
		`KEYTOOL_EVENT {"type":"candidate","pid":99,"key":"` + key + `"}` + "\n" +
		`KEYTOOL_EVENT {"type":"candidate","pid":99,"key":"` + key + `"}` + "\n" +
		`KEYTOOL_EVENT {"type":"done","pid":99}` + "\n"
	got, err := parseCapture(strings.NewReader(input), nil)
	if err != nil {
		t.Fatal(err)
	}
	if got.PID != 99 || got.Arch != "arm64" || len(got.Candidates) != 1 {
		t.Fatalf("bad capture metadata: pid=%d arch=%s count=%d", got.PID, got.Arch, len(got.Candidates))
	}
}

func TestCaptureFailuresAreDistinct(t *testing.T) {
	tests := []struct{ name, input, want string }{
		{"attach", `KEYTOOL_EVENT {"type":"error","stage":"attach","message":"permission denied"}`, "attach"},
		{"missing breakpoint", `KEYTOOL_EVENT {"type":"error","stage":"breakpoint","message":"no locations"}`, "breakpoint"},
		{"truncated candidate", "KEYTOOL_EVENT {\"type\":\"candidate\",\"key\":\"1234\"}\n", "candidate"},
		{"unfinished", "(lldb) error: attach failed\n", "completed"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			_, err := parseCapture(strings.NewReader(tt.input), nil)
			if err == nil || !strings.Contains(err.Error(), tt.want) {
				t.Fatalf("got %v; want %s", err, tt.want)
			}
		})
	}
}
