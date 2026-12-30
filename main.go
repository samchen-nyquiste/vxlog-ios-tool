// Command keytool-ios extracts WeChat decryption keys on the local machine.
//
// Image keys are derived from UIN + wxid and checked against local image
// samples. UIN discovery may require process-memory access. Modern database
// keys are captured through LLDB, then authenticated against SQLCipher pages.
// Use -o for private JSON files or -format wxkeydump for the import contract.
package main

import (
	"bytes"
	"context"
	"flag"
	"fmt"
	"os"
	"os/exec"
	"os/signal"
	"os/user"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"syscall"
	"time"

	"github.com/samchen-nyquiste/keytool-ios/internal/active"
	"github.com/samchen-nyquiste/keytool-ios/internal/uistream"
	"github.com/samchen-nyquiste/keytool-ios/internal/webui"
	"github.com/samchen-nyquiste/keytool-ios/internal/wechat"
	"github.com/samchen-nyquiste/keytool-ios/pkg/util/dat2img"
)

type result struct {
	Account       string            `json:"account"`
	PID           uint32            `json:"pid"`
	Platform      string            `json:"platform"`
	Version       int               `json:"version"`
	FullVersion   string            `json:"full_version"`
	DataDir       string            `json:"data_dir"`
	Wxid          string            `json:"wxid"`
	Uin           string            `json:"uin,omitempty"`
	DataKey       string            `json:"data_key,omitempty"`
	DataKeyMethod string            `json:"data_key_method,omitempty"`
	DBKeys        map[string]string `json:"db_keys,omitempty"`
	DBKeysBySalt  map[string]string `json:"db_keys_by_salt,omitempty"`
	UnmatchedDBs  []string          `json:"unmatched_databases,omitempty"`
	UnreadableDBs []string          `json:"unreadable_databases,omitempty"`
	ImageKeyHex   string            `json:"image_key,omitempty"`     // paste into wechatlog img_key
	ImageKeyRaw   string            `json:"image_key_raw,omitempty"` // 16-char md5 prefix
	ImageKeyOK    bool              `json:"image_key_verified"`
	ImageSample   string            `json:"image_verify_sample,omitempty"`
	XorKey        string            `json:"xor_key,omitempty"`
	Notes         string            `json:"notes,omitempty"`
}

// options are the parsed command-line flags, shared by the CLI and web-UI paths.
type options struct {
	pid                                                  int
	uin, wxid, dataDir, scanDir                          string
	imgOnly, wide, noBruteUin, forceActive, forcePassive bool
	waitSec                                              int
	relogin, asJSON                                      bool
	outputFormat, outputPath                             string
	ui, uiDemo                                           bool
}

func main() {
	var o options
	flag.IntVar(&o.pid, "p", 0, "target WeChat process PID")
	flag.StringVar(&o.uin, "uin", "", "WeChat uin (decimal); if empty, auto-discover")
	flag.StringVar(&o.wxid, "wxid", "", "override wxid (default: from data dir)")
	flag.StringVar(&o.dataDir, "datadir", "", "override account data dir")
	flag.StringVar(&o.scanDir, "scan", "", "extra dir to search for the uin")
	flag.BoolVar(&o.imgOnly, "img-only", false, "only compute the image key; skip data-key memory scan")
	flag.BoolVar(&o.wide, "wide", false, "scan all MALLOC_* memory zones for the data key (slower)")
	flag.BoolVar(&o.noBruteUin, "no-brute-uin", false, "skip scanning process memory for the uin (image key may be unavailable)")
	flag.BoolVar(&o.forceActive, "active", false, "force active data-key capture (crypto-hook) regardless of version")
	flag.BoolVar(&o.forcePassive, "passive", false, "force passive memory scan for the data key")
	flag.IntVar(&o.waitSec, "wait", 180, "active capture window in seconds")
	flag.BoolVar(&o.relogin, "relogin", false, "attach at next WeChat launch; capture keys used during login")
	flag.BoolVar(&o.asJSON, "json", false, "output JSON")
	flag.StringVar(&o.outputFormat, "format", "native", "JSON format: native or wxkeydump")
	flag.StringVar(&o.outputPath, "o", "", "write JSON atomically to a file with mode 0600")
	flag.BoolVar(&o.ui, "ui", false, "open a local web page that walks through capture and offers keys.json to download")
	flag.BoolVar(&o.uiDemo, "ui-demo", false, "run the web UI against scripted sample data (no WeChat needed), for previewing the interface")
	flag.Parse()

	if o.forcePassive && (o.forceActive || o.relogin) {
		fail("-passive conflicts with -active/-relogin")
	}
	if o.relogin && o.imgOnly {
		fail("-relogin requires database capture")
	}
	if o.waitSec <= 0 {
		fail("-wait must be positive")
	}
	if o.outputFormat != "native" && o.outputFormat != "wxkeydump" {
		fail("-format must be native or wxkeydump")
	}
	// Default destination: WXLog's canonical key file (~/.chatlog/keys.json),
	// so the user only has to click 一键开始 and WXLog auto-imports it — no
	// upload. An explicit -o overrides the location; -json/-img-only opt out.
	set := map[string]bool{}
	flag.Visit(func(f *flag.Flag) { set[f.Name] = true })
	if o.outputPath == "" && !o.imgOnly && !o.asJSON {
		o.outputPath = defaultKeyFilePath()
		if !set["format"] {
			o.outputFormat = "wxkeydump" // the format WXLog reads
		}
	}

	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()

	if o.ui || o.uiDemo {
		runUI(ctx, o)
		return
	}
	runCLI(ctx, o)
}

// extract performs the full key extraction, emitting progress through emit (a
// nil emit is a no-op). It returns an error only when no target account can be
// selected; per-key failures are recorded in result.Notes, as before.
func extract(ctx context.Context, o options, emit uistream.Emit) (result, error) {
	emit.Call(uistream.Event{Phase: uistream.PhasePreparing})
	acc, err := pickAccount(o.pid)
	if err != nil {
		return result{}, err
	}
	res := result{
		Account:     acc.Name,
		PID:         acc.PID,
		Platform:    acc.Platform,
		Version:     acc.Version,
		FullVersion: acc.FullVersion,
		DataDir:     acc.DataDir,
	}

	base := acc.DataDir
	if o.dataDir != "" {
		base = o.dataDir
		res.DataDir = base
	}

	res.Wxid = o.wxid
	if res.Wxid == "" {
		res.Wxid = cleanWxidFromPath(base, acc.Name)
	}

	// ---- Image key (deterministic) ----
	if res.Wxid != "" && base != "" {
		thumbDir := base
		loginDir, docRoot := locateLoginDir(base, res.Wxid)

		if o.uin != "" {
			ks, _ := dat2img.DeriveV4ImageKey(o.uin, res.Wxid)
			ok, sample, err := dat2img.VerifyV4ImageKey(thumbDir, []byte(ks))
			if ok {
				setImageKey(&res, o.uin, ks, true, sample)
			} else {
				note := "指定 UIN 未通过图片样本验证"
				if err != nil {
					note += ": " + err.Error()
				}
				res.Notes = appendNote(res.Notes, note)
			}
		} else {
			sources := []string{}
			if loginDir != "" {
				sources = append(sources, loginDir)
			}
			if docRoot != "" {
				sources = append(sources, filepath.Join(docRoot, "app_data", "login"))
			}
			if o.scanDir != "" {
				sources = append(sources, o.scanDir)
			}
			sources = append(sources, base)
			foundUin, ks, sample, ok, _ := dat2img.DiscoverUin(res.Wxid, sources, thumbDir)
			if ok {
				setImageKey(&res, foundUin, ks, true, sample)
			} else if o.noBruteUin {
				res.ImageSample = sample
				res.Notes = appendNote(res.Notes, "已通过 -no-brute-uin 跳过 uin 内存匹配;图片密钥不可用。可用 -uin <数字> 手动指定")
			} else if o.relogin {
				// Defer: WeChat will be quit for relogin. We capture the uin from
				// the freshly-logged-in process AFTER the data-key capture.
				res.ImageSample = sample
			} else {
				res.ImageSample = sample // Memory scan runs after database capture.
			}
		}

		if res.Version == 4 {
			if b, err := dat2img.ScanAndSetXorKey(thumbDir); err == nil {
				res.XorKey = fmt.Sprintf("0x%X", b)
			} else {
				res.Notes = appendNote(res.Notes, "未验证 XOR 密钥: "+err.Error())
			}
		}
	} else {
		res.Notes = appendNote(res.Notes, "无法确定 wxid 或数据目录,跳过图片密钥;可用 -wxid 和 -datadir 指定")
	}

	// ---- Data key (version-dispatched: passive memory scan vs active hook) ----
	if !o.imgOnly {
		useActive := o.forceActive || o.relogin
		if !o.forcePassive && !useActive {
			// Auto: >= ~4.1.10 keeps the key out of scannable memory.
			useActive = active.NeedsActive(acc.FullVersion)
		}

		if !useActive {
			// Passive memory scan (works on WeChat < ~4.1.10).
			if o.wide {
				os.Setenv("KEYTOOL_WIDE_SCAN", "1")
			}
			dataKey, imgKeyMem, err := acc.GetKey(ctx)
			if err != nil {
				res.Notes = appendNote(res.Notes, "被动内存扫描失败: "+err.Error())
				// Fall back to observing crypto calls unless passive was pinned.
				if !o.forcePassive {
					useActive = true
				}
			} else {
				res.DataKey = dataKey
				res.DataKeyMethod = "被动内存扫描"
				if res.ImageKeyHex == "" && imgKeyMem != "" {
					res.ImageKeyHex = imgKeyMem
					res.ImageKeyOK = true
				}
			}
		}

		if useActive && res.DataKey == "" {
			fmt.Fprintln(os.Stderr, "正在启动 LLDB；附加成功后会报告目标 PID 和架构。")
			out, err := active.ExtractDataKey(ctx, active.Params{
				Platform: acc.Platform,
				Version:  acc.Version,
				PID:      acc.PID,
				ExePath:  acc.ExePath,
				DataDir:  base,
				WaitSec:  o.waitSec,
				Relogin:  o.relogin,
				OnEvent:  emit,
			})
			if err != nil {
				res.Notes = appendNote(res.Notes, "主动抓取: "+err.Error())
			} else {
				res.DataKey = out.DataKeyHex
				res.DataKeyMethod = out.Method
				res.DBKeys = out.DBKeys
				res.DBKeysBySalt = out.SaltKeys
				res.UnmatchedDBs = out.Unmatched
				res.UnreadableDBs = out.Unreadable
				res.PID = out.PID
			}
		}
	}

	// Re-detect the same account, never arbitrarily select another logged-in one.
	if o.relogin {
		if current := currentAccount(acc.Name, acc.DataDir); current != nil {
			res.PID = current.PID
			res.Platform = current.Platform
			res.Version = current.Version
			res.FullVersion = current.FullVersion
		} else {
			res.PID = 0
			res.Notes = appendNote(res.Notes, "重新登录后未找到原账号，跳过图片内存扫描")
		}
	}
	if !o.noBruteUin && o.uin == "" && res.ImageKeyHex == "" && res.Wxid != "" && res.PID != 0 && ctx.Err() == nil {
		emit.Call(uistream.Event{Phase: uistream.PhaseScanningImage})
		tryBruteImageKey(ctx, &res, res.PID, base)
	}
	return res, nil
}

// runCLI runs the extraction and writes the result as before (file, JSON, or
// human-readable), exiting non-zero on cancellation or when nothing was found.
func runCLI(ctx context.Context, o options) {
	res, err := extract(ctx, o, nil)
	if err != nil {
		fail("%v", err)
	}
	if o.outputPath != "" || o.asJSON || o.outputFormat == "wxkeydump" {
		if err := writeDiagnostics(os.Stderr, res); err != nil {
			fail("write diagnostics: %v", err)
		}
	}
	if ctx.Err() != nil && o.outputPath != "" {
		fail("操作已取消，未创建或覆盖输出文件")
	}
	if o.outputPath != "" {
		ensureKeyDir(o.outputPath)
		if err := writeRequestedKeyFile(o.outputPath, res, o.outputFormat, o.imgOnly); err != nil {
			fail("write output: %v", err)
		}
		dropFileOwnership(o.outputPath)
		if o.outputPath == defaultKeyFilePath() && o.outputFormat == "wxkeydump" {
			fmt.Fprintf(os.Stderr, "已写入 %s —— 回到 WXLog 点「一键开始」即可自动导入，无需上传。\n", o.outputPath)
		} else {
			fmt.Fprintf(os.Stderr, "已写入 %s\n", o.outputPath)
		}
	} else if o.asJSON || o.outputFormat == "wxkeydump" {
		if err := encodeResult(os.Stdout, res, o.outputFormat); err != nil {
			fail("write JSON: %v", err)
		}
	} else {
		printHuman(res, o.imgOnly)
	}
	if ctx.Err() != nil || !requestSucceeded(res, o.imgOnly) {
		os.Exit(1)
	}
}

// runUI serves the local web page, drives one or more capture runs through it
// (the user may retry), and offers the keys.json for download. It blocks until
// the user chooses "完成" or the process is interrupted.
func runUI(ctx context.Context, o options) {
	srv, err := webui.New()
	if err != nil {
		fail("启动界面失败: %v", err)
	}
	url, err := srv.Start()
	if err != nil {
		fail("启动界面失败: %v", err)
	}
	fmt.Fprintf(os.Stderr, "本地取密钥界面已启动：%s\n（没有自动打开浏览器就手动打开这个地址）\n", url)
	openBrowser(url)

	for {
		srv.Reset()
		var res result
		var runErr error
		if o.uiDemo {
			res, runErr = demoRun(ctx, srv.Emit)
		} else {
			res, runErr = extract(ctx, o, srv.Emit)
		}

		if runErr != nil {
			srv.Emit(uistream.Event{Phase: uistream.PhaseError, Message: runErr.Error()})
			srv.SetError(runErr.Error())
		} else {
			var buf bytes.Buffer
			if err := encodeResult(&buf, res, "wxkeydump"); err != nil {
				srv.Emit(uistream.Event{Phase: uistream.PhaseError, Message: err.Error()})
				srv.SetError(err.Error())
			} else {
				// Write to WXLog's canonical location (or -o) so the user can
				// just click 一键开始; the download button stays as a fallback.
				// The demo must never touch the real key file.
				if !o.uiDemo && o.outputPath != "" {
					ensureKeyDir(o.outputPath)
					if err := writeRequestedKeyFile(o.outputPath, res, o.outputFormat, o.imgOnly); err == nil {
						dropFileOwnership(o.outputPath)
						srv.SetSavedPath(o.outputPath)
					}
				}
				srv.SetResult(buf.Bytes(), summaryOf(res))
				srv.Emit(doneEvent(res))
			}
		}

		select {
		case <-srv.Retry():
			continue
		case <-srv.Closed():
		case <-ctx.Done():
		}
		break
	}
	sctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	srv.Shutdown(sctx)
}

// doneEvent summarizes a finished result for the UI, carrying counts only.
func doneEvent(r result) uistream.Event {
	return uistream.Event{
		Phase:      uistream.PhaseDone,
		DBKeys:     len(r.DBKeys),
		Unmatched:  len(r.UnmatchedDBs),
		Unreadable: len(r.UnreadableDBs),
		ImageOK:    r.ImageKeyOK,
	}
}

// summaryOf builds the one-line result shown above the download button. It uses
// only counts and fixed strings, never account-controlled text, so the small
// amount of markup it carries is safe to render.
func summaryOf(r result) string {
	var b strings.Builder
	fmt.Fprintf(&b, "抓到 <b>%d</b> 个数据库密钥。", len(r.DBKeys))
	if r.ImageKeyOK {
		b.WriteString(` <span class="pill ok">图片密钥 ✓</span>`)
	}
	if n := len(r.UnmatchedDBs); n > 0 {
		fmt.Fprintf(&b, ` <span class="pill warn">%d 个库未覆盖</span>`, n)
	}
	return b.String()
}

// demoRun feeds the UI a scripted capture so the interface can be previewed
// without a real WeChat (e.g. on a non-macOS machine). It produces placeholder
// keys, never real ones.
func demoRun(ctx context.Context, emit uistream.Emit) (result, error) {
	steps := []struct {
		e uistream.Event
		d time.Duration
	}{
		{uistream.Event{Phase: uistream.PhasePreparing}, 600 * time.Millisecond},
		{uistream.Event{Phase: uistream.PhaseWaitingLogin}, 1500 * time.Millisecond},
		{uistream.Event{Phase: uistream.PhaseAttached, PID: 2533, Arch: "x86_64"}, 800 * time.Millisecond},
		{uistream.Event{Phase: uistream.PhaseCapturing, Count: 3, PID: 2533}, 400 * time.Millisecond},
		{uistream.Event{Phase: uistream.PhaseCapturing, Count: 7, PID: 2533}, 400 * time.Millisecond},
		{uistream.Event{Phase: uistream.PhaseVerifying, Count: 7}, 700 * time.Millisecond},
	}
	for _, s := range steps {
		emit.Call(s.e)
		select {
		case <-ctx.Done():
			return result{}, ctx.Err()
		case <-time.After(s.d):
		}
	}
	return result{
		Account: "demo", Platform: "darwin", Version: 4, FullVersion: "4.1.15",
		DataKey:       "2128e175ec028db33c030fa7355bf309ce6047d7c2fa42216ddc46e66941215c",
		DataKeyMethod: "演示数据",
		DBKeys: map[string]string{
			"db_storage/message/message_0.db": "2128e175ec028db33c030fa7355bf309ce6047d7c2fa42216ddc46e66941215c",
			"db_storage/session/session.db":   "2719600b9421ccaa1ddb32ec367d48834e39b2038dd7f8450b45bb5e5f003cc8",
			"db_storage/contact/contact.db":   "e6ebd7d8b6abe0fff0e49c397d130bf1977c3d4360a7cae1375eba0dec11f73e",
		},
		DBKeysBySalt: map[string]string{
			"00112233445566778899aabbccddeeff": "2128e175ec028db33c030fa7355bf309ce6047d7c2fa42216ddc46e66941215c",
			"ffeeddccbbaa99887766554433221100": "2719600b9421ccaa1ddb32ec367d48834e39b2038dd7f8450b45bb5e5f003cc8",
		},
		ImageKeyHex: "32313362643366653432316562363631", ImageKeyOK: true,
		UnmatchedDBs: []string{"db_storage/message/message_9.db"},
	}, nil
}

// openBrowser opens url in the user's default browser. Under sudo it opens as
// the invoking user (SUDO_USER) so the page lands in that user's browser, not
// root's session. Failure is non-fatal: the URL is already printed to stderr.
func openBrowser(url string) {
	var cmd *exec.Cmd
	switch runtime.GOOS {
	case "darwin":
		if u := os.Getenv("SUDO_USER"); u != "" && os.Geteuid() == 0 {
			cmd = exec.Command("sudo", "-u", u, "open", url)
		} else {
			cmd = exec.Command("open", url)
		}
	case "linux":
		cmd = exec.Command("xdg-open", url)
	default:
		return
	}
	_ = cmd.Start()
}

// dropFileOwnership hands a sudo-created output file back to the invoking user,
// so they can read and upload it without a separate chown. No-op when not root.
func dropFileOwnership(path string) {
	if path == "" || os.Geteuid() != 0 {
		return
	}
	name := os.Getenv("SUDO_USER")
	if name == "" {
		return
	}
	u, err := user.Lookup(name)
	if err != nil {
		return
	}
	uid, err1 := strconv.Atoi(u.Uid)
	gid, err2 := strconv.Atoi(u.Gid)
	if err1 != nil || err2 != nil {
		return
	}
	_ = os.Chown(path, uid, gid)
}

// invokingHome returns the home directory of the human user running the tool.
// Under sudo it resolves SUDO_USER so files land in that user's home, not
// root's; WXLog, run as that user, reads keys.json from there.
func invokingHome() string {
	if name := os.Getenv("SUDO_USER"); name != "" && os.Geteuid() == 0 {
		if u, err := user.Lookup(name); err == nil && u.HomeDir != "" {
			return u.HomeDir
		}
	}
	if u, err := user.Current(); err == nil && u.HomeDir != "" {
		return u.HomeDir
	}
	home, _ := os.UserHomeDir()
	return home
}

// defaultKeyFilePath is WXLog's canonical key file for the invoking user,
// ~/.chatlog/keys.json. It mirrors WXLog's own CanonicalKeyFile so the one-click
// flow finds the file this tool writes.
func defaultKeyFilePath() string {
	home := invokingHome()
	if home == "" {
		return "keys.json"
	}
	return filepath.Join(home, ".chatlog", "keys.json")
}

// ensureKeyDir creates the output file's parent directory (0700) and, under
// sudo, hands it to the invoking user so WXLog can read what lands inside.
func ensureKeyDir(path string) {
	dir := filepath.Dir(path)
	if dir == "" || dir == "." {
		return
	}
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return
	}
	dropFileOwnership(dir)
}

// setImageKey fills the image-key fields of res from a derived key.
func setImageKey(res *result, uin, keyStr string, ok bool, sample string) {
	res.Uin = uin
	res.ImageKeyRaw = keyStr
	res.ImageKeyHex = dat2img.ImgKeyForConfig([]byte(keyStr))
	res.ImageKeyOK = ok
	if sample != "" {
		res.ImageSample = sample
	}
}

// tryBruteImageKey scans the memory of the given pid for the uin, verifies it
// against a real thumbnail, and fills res's image-key fields on success.
func tryBruteImageKey(ctx context.Context, res *result, pid uint32, thumbDir string) {
	if res.ImageKeyRaw != "" || res.Wxid == "" || pid == 0 {
		return
	}
	enc, s2, err := dat2img.SampleV4EncBlock(thumbDir)
	if err != nil {
		res.Notes = appendNote(res.Notes, "无法取得缩略图样本用于验证: "+err.Error())
		return
	}
	res.ImageSample = s2
	fmt.Fprintln(os.Stderr, "正在扫描微信内存暴力匹配 uin(可能需要几分钟)...")
	bu, bks, bok, scanErr := bruteForceUin(ctx, pid, res.Wxid, enc)
	if scanErr != nil {
		res.Notes = appendNote(res.Notes, "图片内存扫描: "+scanErr.Error())
		return
	}
	if bok {
		setImageKey(res, bu, bks, true, s2)
	} else {
		res.Notes = appendNote(res.Notes, "内存中未匹配到 uin(可能内存布局不同或图片密钥公式有差异)")
	}
}

func selectAccount(accounts []*wechat.Account, name, dataDir string) *wechat.Account {
	for _, a := range accounts {
		if a.Name == name && filepath.Clean(a.DataDir) == filepath.Clean(dataDir) {
			return a
		}
	}
	return nil
}

func currentAccount(name, dataDir string) *wechat.Account {
	mgr := wechat.NewManager()
	if err := mgr.Load(); err != nil {
		return nil
	}
	return selectAccount(mgr.GetAccounts(), name, dataDir)
}

func pickAccount(pid int) (*wechat.Account, error) {
	mgr := wechat.NewManager()
	if err := mgr.Load(); err != nil {
		return nil, fmt.Errorf("failed to scan for WeChat processes: %v", err)
	}
	accounts := mgr.GetAccounts()
	if len(accounts) == 0 {
		return nil, fmt.Errorf("没有找到运行中的微信，请先打开微信并登录")
	}
	if pid != 0 {
		for _, a := range accounts {
			if a.PID == uint32(pid) {
				return a, nil
			}
		}
		return nil, fmt.Errorf("no WeChat process with PID %d", pid)
	}
	if len(accounts) == 1 {
		return accounts[0], nil
	}
	var b strings.Builder
	b.WriteString("找到多个微信进程，请用 -p <pid> 指定：")
	for _, a := range accounts {
		fmt.Fprintf(&b, "\n  PID %d  %s  [%s, %s]", a.PID, a.Name, a.FullVersion, a.DataDir)
	}
	return nil, fmt.Errorf("%s", b.String())
}

// cleanWxidFromPath derives the login wxid (e.g. wxid_abc123) from an account
// dir name like "wxid_abc123_ed62" (strip the trailing short suffix).
func cleanWxidFromPath(base, accName string) string {
	name := accName
	if name == "" {
		name = filepath.Base(base)
	}
	if !strings.HasPrefix(strings.ToLower(name), "wxid_") {
		// Try to find a wxid_ component in the path.
		for _, part := range strings.Split(base, string(filepath.Separator)) {
			if strings.HasPrefix(strings.ToLower(part), "wxid_") {
				name = part
				break
			}
		}
	}
	if !strings.HasPrefix(strings.ToLower(name), "wxid_") {
		return ""
	}
	rest := name[len("wxid_"):]
	if idx := strings.IndexByte(rest, '_'); idx >= 0 {
		return name[:len("wxid_")+idx]
	}
	return name
}

// locateLoginDir finds .../app_data/login/<wxid> and the Documents root by
// walking up from base until a dir containing "xwechat_files" is found.
func locateLoginDir(base, wxid string) (loginDir, docRoot string) {
	dir := base
	for i := 0; i < 8 && dir != "" && dir != string(filepath.Separator); i++ {
		if _, err := os.Stat(filepath.Join(dir, "xwechat_files")); err == nil {
			docRoot = dir
			break
		}
		parent := filepath.Dir(dir)
		if parent == dir {
			break
		}
		dir = parent
	}
	if docRoot != "" && wxid != "" {
		cand := filepath.Join(docRoot, "app_data", "login", wxid)
		if _, err := os.Stat(cand); err == nil {
			loginDir = cand
		}
	}
	return loginDir, docRoot
}

func appendNote(existing, note string) string {
	if existing == "" {
		return note
	}
	return existing + "; " + note
}

func printHuman(r result, imgOnly bool) {
	fmt.Printf("Account:     %s (PID %d, %s)\n", r.Account, r.PID, r.FullVersion)
	fmt.Printf("wxid:        %s\n", r.Wxid)
	if r.Uin != "" {
		fmt.Printf("uin:         %s\n", r.Uin)
	}
	fmt.Println()
	fmt.Println("=== 图片密钥 (image key) ===")
	if r.ImageKeyRaw != "" {
		status := "未验证"
		if r.ImageKeyOK {
			status = "已用本机缩略图验证通过 ✓"
		}
		fmt.Printf("Image Key (md5 prefix): %s\n", r.ImageKeyRaw)
		fmt.Printf("img_key (填入 wechatlog): %s\n", r.ImageKeyHex)
		fmt.Printf("验证状态: %s\n", status)
		if r.ImageSample != "" {
			fmt.Printf("验证样本: %s\n", r.ImageSample)
		}
	} else {
		fmt.Println("未能计算图片密钥(缺少 uin)。")
	}
	if r.XorKey != "" {
		fmt.Printf("Xor Key:     %s\n", r.XorKey)
	}
	fmt.Println()
	if !imgOnly {
		fmt.Println("=== 数据库密钥 (data key) ===")
		if r.DataKey != "" || len(r.DBKeys) > 0 {
			if r.DataKey != "" {
				fmt.Printf("Data Key (message_0.db): %s\n", r.DataKey)
			}
			if r.DataKeyMethod != "" {
				fmt.Printf("方法:        %s\n", r.DataKeyMethod)
			}
			if len(r.DBKeys) > 0 {
				fmt.Println("各数据库密钥:")
				for db, k := range r.DBKeys {
					fmt.Printf("  %-40s %s\n", db, k)
				}
			}
		} else {
			fmt.Println("未取得(见下方说明)。")
		}
		fmt.Println()
	}
	if len(r.UnmatchedDBs) > 0 {
		fmt.Printf("未匹配数据库: %d\n", len(r.UnmatchedDBs))
	}
	if len(r.UnreadableDBs) > 0 {
		fmt.Printf("无法读取数据库: %d\n", len(r.UnreadableDBs))
	}
	if r.Notes != "" {
		fmt.Println("说明:", r.Notes)
	}
	if r.ImageKeyRaw == "" || r.Uin == "" {
		fmt.Println()
		fmt.Println("找 uin 的办法:在另一个终端运行")
		fmt.Println("  strings ~/Library/Containers/com.tencent.xinWeChat/Data/Documents/app_data/login/*/key_info.dat | grep -E '^[0-9]{8,12}$'")
		fmt.Println("默认已尝试从内存匹配 uin;若失败,确认 SIP 关闭 + sudo,或用 -uin <数字> 手动指定。")
	}
}

func fail(format string, args ...any) {
	fmt.Fprintf(os.Stderr, "keytool-ios: "+format+"\n", args...)
	os.Exit(1)
}
