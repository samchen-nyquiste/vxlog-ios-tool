package webui

import (
	"bufio"
	"context"
	"io"
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/samchen-nyquiste/keytool-ios/internal/uistream"
)

// startTest starts a server and returns its base URL (with token) and token.
func startTest(t *testing.T) (*Server, string, string) {
	t.Helper()
	s, err := New()
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	url, err := s.Start()
	if err != nil {
		t.Fatalf("Start: %v", err)
	}
	t.Cleanup(func() {
		ctx, cancel := context.WithTimeout(context.Background(), time.Second)
		defer cancel()
		s.Shutdown(ctx)
	})
	base := strings.SplitN(url, "/?", 2)[0]
	return s, base, s.token
}

func TestDownloadRequiresToken(t *testing.T) {
	s, base, token := startTest(t)
	s.SetResult([]byte(`{"ok":true}`), "done")

	// Wrong token is rejected.
	resp, err := http.Get(base + "/keys.json?t=wrong")
	if err != nil {
		t.Fatalf("get: %v", err)
	}
	resp.Body.Close()
	if resp.StatusCode != http.StatusForbidden {
		t.Fatalf("bad token: want 403, got %d", resp.StatusCode)
	}

	// Right token downloads the bytes with an attachment disposition.
	resp, err = http.Get(base + "/keys.json?t=" + token)
	if err != nil {
		t.Fatalf("get: %v", err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("good token: want 200, got %d", resp.StatusCode)
	}
	if cd := resp.Header.Get("Content-Disposition"); !strings.Contains(cd, "attachment") {
		t.Fatalf("missing attachment disposition: %q", cd)
	}
	body, _ := io.ReadAll(resp.Body)
	if string(body) != `{"ok":true}` {
		t.Fatalf("body = %q", body)
	}
}

func TestDownloadBeforeReady(t *testing.T) {
	_, base, token := startTest(t)
	resp, err := http.Get(base + "/keys.json?t=" + token)
	if err != nil {
		t.Fatalf("get: %v", err)
	}
	resp.Body.Close()
	if resp.StatusCode != http.StatusNotFound {
		t.Fatalf("want 404 before ready, got %d", resp.StatusCode)
	}
}

func TestEventsReplayAndLive(t *testing.T) {
	s, base, token := startTest(t)
	s.Emit(uistream.Event{Phase: uistream.PhaseWaitingLogin}) // emitted before anyone connects

	req, _ := http.NewRequest(http.MethodGet, base+"/events?t="+token, nil)
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatalf("events: %v", err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("events status %d", resp.StatusCode)
	}

	r := bufio.NewReader(resp.Body)
	// The pre-connect event must be replayed to this late subscriber.
	if got := readData(t, r); !strings.Contains(got, uistream.PhaseWaitingLogin) {
		t.Fatalf("replay missing waiting_login: %q", got)
	}
	// A live event after connect must stream through.
	s.Emit(uistream.Event{Phase: uistream.PhaseDone, DBKeys: 3})
	if got := readData(t, r); !strings.Contains(got, uistream.PhaseDone) {
		t.Fatalf("live missing done: %q", got)
	}
}

func TestEventsRejectsBadToken(t *testing.T) {
	_, base, _ := startTest(t)
	resp, err := http.Get(base + "/events?t=nope")
	if err != nil {
		t.Fatalf("get: %v", err)
	}
	resp.Body.Close()
	if resp.StatusCode != http.StatusForbidden {
		t.Fatalf("want 403, got %d", resp.StatusCode)
	}
}

func TestRetryAndClose(t *testing.T) {
	s, base, token := startTest(t)
	if _, err := http.Post(base+"/retry?t="+token, "", nil); err != nil {
		t.Fatalf("retry: %v", err)
	}
	select {
	case <-s.Retry():
	case <-time.After(time.Second):
		t.Fatal("retry signal not delivered")
	}
	if _, err := http.Post(base+"/close?t="+token, "", nil); err != nil {
		t.Fatalf("close: %v", err)
	}
	select {
	case <-s.Closed():
	case <-time.After(time.Second):
		t.Fatal("close signal not delivered")
	}
}

// readData reads SSE lines until a "data:" line and returns its payload.
func readData(t *testing.T, r *bufio.Reader) string {
	t.Helper()
	deadline := time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline) {
		line, err := r.ReadString('\n')
		if err != nil {
			t.Fatalf("read sse: %v", err)
		}
		if strings.HasPrefix(line, "data:") {
			return strings.TrimSpace(strings.TrimPrefix(line, "data:"))
		}
	}
	t.Fatal("no data line within deadline")
	return ""
}
