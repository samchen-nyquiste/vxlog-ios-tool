// Package webui serves a small, local, single-page interface that walks the
// user through the "quit WeChat and log in again" capture and then offers the
// resulting keys.json for download or copy.
//
// Safety model: the server binds to 127.0.0.1 only, on a random port, and every
// request must carry a one-time token minted at startup (compared in constant
// time). It serves the captured keys only through that gate, and the caller
// shuts it down as soon as the user is done. No key material is ever placed in a
// progress Event; keys leave only through the authenticated download endpoint.
package webui

import (
	"context"
	"crypto/rand"
	"crypto/subtle"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"net"
	"net/http"
	"sync"
	"time"

	"github.com/samchen-nyquiste/keytool-ios/internal/uistream"
)

// Server is a running local web UI. Create it with New, then Start.
type Server struct {
	token string
	ln    net.Listener
	http  *http.Server

	mu       sync.Mutex
	history  []uistream.Event // replayed to each new SSE subscriber
	subs     map[chan uistream.Event]struct{}
	keys     []byte // wxkeydump-format keys.json, served by /keys.json
	filename string
	summary  string
	savedTo  string // where the file was also written on disk (for the one-click hint)
	ready    bool
	errMsg   string

	retryCh chan struct{}
	closeCh chan struct{}
}

// New returns an unstarted server with a fresh token.
func New() (*Server, error) {
	b := make([]byte, 16)
	if _, err := rand.Read(b); err != nil {
		return nil, fmt.Errorf("generate token: %w", err)
	}
	return &Server{
		token:    hex.EncodeToString(b),
		subs:     map[chan uistream.Event]struct{}{},
		filename: "keys.json",
		retryCh:  make(chan struct{}, 1),
		closeCh:  make(chan struct{}, 1),
	}, nil
}

// Start binds 127.0.0.1 on a random port and serves in the background. It
// returns the URL (with the token) the user should open.
func (s *Server) Start() (string, error) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		return "", fmt.Errorf("listen: %w", err)
	}
	s.ln = ln
	mux := http.NewServeMux()
	mux.HandleFunc("/", s.handleIndex)
	mux.HandleFunc("/events", s.guard(s.handleEvents))
	mux.HandleFunc("/result", s.guard(s.handleResult))
	mux.HandleFunc("/keys.json", s.guard(s.handleDownload))
	mux.HandleFunc("/retry", s.guard(s.handleRetry))
	mux.HandleFunc("/close", s.guard(s.handleClose))
	s.http = &http.Server{Handler: mux, ReadHeaderTimeout: 5 * time.Second}
	go func() { _ = s.http.Serve(ln) }()
	port := ln.Addr().(*net.TCPAddr).Port
	return fmt.Sprintf("http://127.0.0.1:%d/?t=%s", port, s.token), nil
}

// guard rejects any request whose ?t= does not match the token.
func (s *Server) guard(h http.HandlerFunc) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		got := r.URL.Query().Get("t")
		if subtle.ConstantTimeCompare([]byte(got), []byte(s.token)) != 1 {
			http.Error(w, "forbidden", http.StatusForbidden)
			return
		}
		h(w, r)
	}
}

// Emit records a progress event and fans it out to connected browsers.
func (s *Server) Emit(e uistream.Event) {
	s.mu.Lock()
	s.history = append(s.history, e)
	subs := make([]chan uistream.Event, 0, len(s.subs))
	for c := range s.subs {
		subs = append(subs, c)
	}
	s.mu.Unlock()
	for _, c := range subs {
		select {
		case c <- e:
		default: // a slow browser never blocks the capture
		}
	}
}

// SetResult stores the keys.json bytes (wxkeydump format) and a one-line
// summary, making the download and copy actions available in the UI.
func (s *Server) SetResult(keys []byte, summary string) {
	s.mu.Lock()
	s.keys = append([]byte(nil), keys...)
	s.summary = summary
	s.ready = true
	s.errMsg = ""
	s.mu.Unlock()
}

// SetError marks the current run as failed; the UI shows msg and offers retry.
func (s *Server) SetError(msg string) {
	s.mu.Lock()
	s.ready = false
	s.errMsg = msg
	s.mu.Unlock()
}

// SetSavedPath records where the keys.json was also written on disk, so the UI
// can tell the user they can just click 一键开始 in WXLog.
func (s *Server) SetSavedPath(path string) {
	s.mu.Lock()
	s.savedTo = path
	s.mu.Unlock()
}

// Reset clears per-run state before a retry so the UI starts the steps afresh.
func (s *Server) Reset() {
	s.mu.Lock()
	s.history = nil
	s.keys = nil
	s.ready = false
	s.errMsg = ""
	s.summary = ""
	s.savedTo = ""
	s.mu.Unlock()
}

// Retry fires when the user asks to run the capture again.
func (s *Server) Retry() <-chan struct{} { return s.retryCh }

// Closed fires when the user is done and the tool should exit.
func (s *Server) Closed() <-chan struct{} { return s.closeCh }

// Shutdown stops serving.
func (s *Server) Shutdown(ctx context.Context) {
	if s.http != nil {
		_ = s.http.Shutdown(ctx)
	}
}

func (s *Server) handleIndex(w http.ResponseWriter, r *http.Request) {
	if r.URL.Path != "/" {
		http.NotFound(w, r)
		return
	}
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	w.Header().Set("Cache-Control", "no-store")
	_, _ = w.Write(indexHTML)
}

func (s *Server) handleEvents(w http.ResponseWriter, r *http.Request) {
	flusher, ok := w.(http.Flusher)
	if !ok {
		http.Error(w, "stream unsupported", http.StatusInternalServerError)
		return
	}
	w.Header().Set("Content-Type", "text/event-stream")
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("Connection", "keep-alive")

	ch := make(chan uistream.Event, 64)
	s.mu.Lock()
	for _, e := range s.history { // replay so a late browser catches up
		select {
		case ch <- e:
		default:
		}
	}
	s.subs[ch] = struct{}{}
	s.mu.Unlock()
	defer func() {
		s.mu.Lock()
		delete(s.subs, ch)
		s.mu.Unlock()
	}()

	ping := time.NewTicker(15 * time.Second)
	defer ping.Stop()
	for {
		select {
		case <-r.Context().Done():
			return
		case <-ping.C:
			fmt.Fprint(w, ": ping\n\n")
			flusher.Flush()
		case e := <-ch:
			b, _ := json.Marshal(e)
			fmt.Fprintf(w, "data: %s\n\n", b)
			flusher.Flush()
		}
	}
}

func (s *Server) handleResult(w http.ResponseWriter, r *http.Request) {
	s.mu.Lock()
	resp := struct {
		Ready    bool   `json:"ready"`
		Error    string `json:"error,omitempty"`
		Summary  string `json:"summary,omitempty"`
		Filename string `json:"filename"`
		SavedTo  string `json:"saved_to,omitempty"`
	}{Ready: s.ready, Error: s.errMsg, Summary: s.summary, Filename: s.filename, SavedTo: s.savedTo}
	s.mu.Unlock()
	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("Cache-Control", "no-store")
	_ = json.NewEncoder(w).Encode(resp)
}

func (s *Server) handleDownload(w http.ResponseWriter, r *http.Request) {
	s.mu.Lock()
	keys := s.keys
	name := s.filename
	s.mu.Unlock()
	if len(keys) == 0 {
		http.Error(w, "keys not ready", http.StatusNotFound)
		return
	}
	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("Content-Disposition", fmt.Sprintf("attachment; filename=%q", name))
	_, _ = w.Write(keys)
}

func (s *Server) handleRetry(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	select {
	case s.retryCh <- struct{}{}:
	default:
	}
	w.WriteHeader(http.StatusNoContent)
}

func (s *Server) handleClose(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	select {
	case s.closeCh <- struct{}{}:
	default:
	}
	w.WriteHeader(http.StatusNoContent)
}
