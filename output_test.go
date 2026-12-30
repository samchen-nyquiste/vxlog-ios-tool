package main

import (
	"bytes"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/samchen-nyquiste/keytool-ios/internal/wechat"
)

func TestWXKeydumpContract(t *testing.T) {
	r := result{Account: "fixture", Version: 4, Platform: "darwin", DBKeys: map[string]string{"db_storage/message/message_0.db": "raw"}, DBKeysBySalt: map[string]string{"salt": "raw"}, ImageKeyHex: "unverified"}
	var b bytes.Buffer
	if err := encodeResult(&b, r, "wxkeydump"); err != nil {
		t.Fatal(err)
	}
	var got importKeyFile
	if err := json.Unmarshal(b.Bytes(), &got); err != nil {
		t.Fatal(err)
	}
	if len(got.Accounts) != 1 || got.GeneratedAt == "" || got.Accounts[0].DBKeys["salt"] != "raw" || got.Accounts[0].ImgKey != "" {
		t.Fatal("invalid import contract")
	}
}

func TestKeyFileReplacesPermissiveMode(t *testing.T) {
	path := filepath.Join(t.TempDir(), "keys.json")
	if err := os.WriteFile(path, []byte("old"), 0644); err != nil {
		t.Fatal(err)
	}
	if err := writeKeyFile(path, result{}, "native"); err != nil {
		t.Fatal(err)
	}
	info, err := os.Stat(path)
	if err != nil {
		t.Fatal(err)
	}
	if info.Mode().Perm() != 0600 {
		t.Fatalf("permissions %o; want 600", info.Mode().Perm())
	}
}

func TestReloginDoesNotChooseAnotherAccount(t *testing.T) {
	accounts := []*wechat.Account{
		{Name: "other", DataDir: "/accounts/other", PID: 12},
		{Name: "selected", DataDir: "/accounts/selected", PID: 99},
	}
	if got := selectAccount(accounts, "selected", "/accounts/selected"); got == nil || got.PID != 99 {
		t.Fatal("wrong relogin account selected")
	}
	if got := selectAccount(accounts, "selected", "/accounts/wrong"); got != nil {
		t.Fatal("account with a different data directory accepted")
	}
}

func TestMachineOutputIncludesFailureDiagnostics(t *testing.T) {
	var b bytes.Buffer
	r := result{Notes: "LLDB attach failed", DataKey: "must-not-appear-in-diagnostics"}
	if err := writeDiagnostics(&b, r); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(b.String(), "LLDB attach failed") || strings.Contains(b.String(), r.DataKey) {
		t.Fatal("missing failure reason or leaked key")
	}
}

func TestFailedCapturePreservesExistingOutput(t *testing.T) {
	path := filepath.Join(t.TempDir(), "keys.json")
	original := []byte(`{"previous":"result"}`)
	if err := os.WriteFile(path, original, 0600); err != nil {
		t.Fatal(err)
	}
	if err := writeRequestedKeyFile(path, result{}, "wxkeydump", false); err == nil {
		t.Fatal("empty database result reported as successful export")
	}
	got, err := os.ReadFile(path)
	if err != nil || !bytes.Equal(got, original) {
		t.Fatal("failed capture replaced previous output")
	}
}
