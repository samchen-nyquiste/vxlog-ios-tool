//go:build darwin

package active

import (
	"context"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// Explicit opt-in: attach only to synthetic children, never the user's WeChat.
func TestLLDBSyntheticChild(t *testing.T) {
	if os.Getenv("KEYTOOL_LLDB_TEST") != "1" {
		t.Skip("set KEYTOOL_LLDB_TEST=1 to attach to synthetic children")
	}
	dir := t.TempDir()
	source := filepath.Join(dir, "fixture.c")
	program := `#include <CommonCrypto/CommonCryptor.h>
#include <unistd.h>
int main(void) {
 unsigned char key[32]; for(int i=0;i<32;i++) key[i]=(unsigned char)i;
 unsigned char iv[16]={0};
 for(int i=0;i<600;i++) {
  CCCryptorRef ref=0;
  if(CCCryptorCreate(kCCDecrypt,kCCAlgorithmAES,0,key,32,iv,&ref)==kCCSuccess) CCCryptorRelease(ref);
  usleep(100000);
 }
 return 0;
}`
	if err := os.WriteFile(source, []byte(program), 0600); err != nil {
		t.Fatal(err)
	}
	binary := filepath.Join(dir, "keytool-fixture")
	if out, err := exec.Command("clang", source, "-o", binary).CombinedOutput(); err != nil {
		t.Fatalf("compile fixture: %v %s", err, out)
	}
	for _, mode := range []string{"attach", "relogin", "cancel"} {
		t.Run(mode, func(t *testing.T) {
			child := exec.Command(binary)
			started := make(chan error, 1)
			if mode == "relogin" {
				go func() { time.Sleep(time.Second); started <- child.Start() }()
			} else {
				started <- child.Start()
			}
			received := false
			var startErr error
			ensureStarted := func() error {
				if !received {
					startErr = <-started
					received = true
				}
				return startErr
			}
			defer func() {
				// A delayed launch must also be reaped when capture fails early.
				err := ensureStarted()
				if err != nil {
					t.Errorf("start fixture: %v", err)
					return
				}
				child.Process.Kill()
				child.Wait()
			}()
			pid := uint32(0)
			if mode != "relogin" {
				if child.Process == nil {
					t.Fatal("fixture not started")
				}
				pid = uint32(child.Process.Pid)
			}
			ctx, cancel := context.WithCancel(context.Background())
			defer cancel()
			wait := 4
			if mode == "cancel" {
				wait = 20
				go func() { time.Sleep(time.Second); cancel() }()
			}
			got, err := collectDarwin(ctx, Params{PID: pid, ExePath: binary, WaitSec: wait, Relogin: mode == "relogin"})
			if startErr := ensureStarted(); startErr != nil {
				t.Fatal(startErr)
			}
			if mode == "cancel" {
				if !errors.Is(err, context.Canceled) {
					t.Fatalf("got %v; want cancellation", err)
				}
			} else {
				if err != nil {
					t.Fatal(err)
				}
				if child.Process == nil || got.PID != uint32(child.Process.Pid) {
					t.Fatal("wrong target PID after attach/relogin")
				}
				found := false
				for _, key := range got.Candidates {
					good := true
					for i, b := range key {
						if b != byte(i) {
							good = false
						}
					}
					found = found || good
				}
				if !found {
					t.Fatal("synthetic AES key was not captured")
				}
			}
			if child.Process != nil {
				state, err := exec.Command("ps", "-p", fmt.Sprint(child.Process.Pid), "-o", "state=").Output()
				if err != nil || strings.Contains(string(state), "T") {
					t.Fatalf("target not resumed after detach: %q (%v)", state, err)
				}
			}
		})
	}
}

func TestLLDBLateLoadedCrypto(t *testing.T) {
	if os.Getenv("KEYTOOL_LLDB_TEST") != "1" {
		t.Skip("opt-in LLDB integration")
	}
	dir := t.TempDir()
	libSource := filepath.Join(dir, "crypto.c")
	// Same signature and register layout as CCCryptorCreate, unique symbol so
	// libSystem cannot accidentally resolve it before our library is loaded.
	if err := os.WriteFile(libSource, []byte(`#include <stddef.h>
int keytool_delayed_cryptor(unsigned op,unsigned alg,unsigned opts,const void *key,size_t len,const void *iv,void **out) {return 0;}`), 0600); err != nil {
		t.Fatal(err)
	}
	lib := filepath.Join(dir, "delayed.dylib")
	if out, err := exec.Command("clang", "-dynamiclib", libSource, "-o", lib).CombinedOutput(); err != nil {
		t.Fatalf("compile library: %v %s", err, out)
	}
	source := filepath.Join(dir, "driver.c")
	if err := os.WriteFile(source, []byte(`#include <dlfcn.h>
#include <unistd.h>
#include <stddef.h>
typedef int (*cryptor)(unsigned,unsigned,unsigned,const void *,size_t,const void *,void **);
int main(int argc,char **argv) {
 sleep(2);
 void *lib=dlopen(argv[1],RTLD_NOW);
 if(!lib)return 1;
 cryptor call=(cryptor)dlsym(lib,"keytool_delayed_cryptor");
 if(!call)return 2;
 unsigned char key[32];for(int i=0;i<32;i++)key[i]=(unsigned char)i;
 for(int i=0;i<200;i++){call(1,0,0,key,32,0,0);usleep(100000);}
 return 0;
}`), 0600); err != nil {
		t.Fatal(err)
	}
	binary := filepath.Join(dir, "keytool-delayed")
	if out, err := exec.Command("clang", source, "-o", binary).CombinedOutput(); err != nil {
		t.Fatalf("compile driver: %v %s", err, out)
	}
	child := exec.Command(binary, lib)
	if err := child.Start(); err != nil {
		t.Fatal(err)
	}
	defer func() { child.Process.Kill(); child.Wait() }()
	got, err := collectDarwinSymbol(context.Background(), Params{PID: uint32(child.Process.Pid), ExePath: binary, WaitSec: 5}, "keytool_delayed_cryptor")
	if err != nil {
		t.Fatal(err)
	}
	if !got.Pending {
		t.Fatal("fixture did not exercise a pending breakpoint")
	}
	if len(got.Candidates) != 1 {
		t.Fatalf("got %d candidates; want synthetic key after dlopen", len(got.Candidates))
	}
	for i, b := range got.Candidates[0] {
		if b != byte(i) {
			t.Fatal("wrong synthetic key")
		}
	}
}
