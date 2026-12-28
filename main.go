// Command keytool-ios extracts WeChat decryption keys on the local machine.
//
// Image keys are derived from UIN + wxid and checked against local image
// samples. UIN discovery may require process-memory access. Modern database
// keys are captured through LLDB, then authenticated against SQLCipher pages.
// Use -o for private JSON files or -format wxkeydump for the import contract.
package main

import (
	"context"
	"flag"
	"fmt"
	"os"
	"os/signal"
	"path/filepath"
	"strings"
	"syscall"

	"github.com/samchen-nyquiste/keytool-ios/internal/active"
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

func main() {
	var (
		pid          = flag.Int("p", 0, "target WeChat process PID")
		uinFlag      = flag.String("uin", "", "WeChat uin (decimal); if empty, auto-discover")
		wxidFlag     = flag.String("wxid", "", "override wxid (default: from data dir)")
		dataDir      = flag.String("datadir", "", "override account data dir")
		scanDir      = flag.String("scan", "", "extra dir to search for the uin")
		imgOnly      = flag.Bool("img-only", false, "only compute the image key; skip data-key memory scan")
		wide         = flag.Bool("wide", false, "scan all MALLOC_* memory zones for the data key (slower)")
		noBruteUin   = flag.Bool("no-brute-uin", false, "skip scanning process memory for the uin (image key may be unavailable)")
		forceActive  = flag.Bool("active", false, "force active data-key capture (crypto-hook) regardless of version")
		forcePassive = flag.Bool("passive", false, "force passive memory scan for the data key")
		waitSec      = flag.Int("wait", 180, "active capture window in seconds")
		relogin      = flag.Bool("relogin", false, "attach at next WeChat launch; capture keys used during login")
		asJSON       = flag.Bool("json", false, "output JSON")
		outputFormat = flag.String("format", "native", "JSON format: native or wxkeydump")
		outputPath   = flag.String("o", "", "write JSON atomically to a file with mode 0600")
	)
	flag.Parse()
	if *forcePassive && (*forceActive || *relogin) {
		fail("-passive conflicts with -active/-relogin")
	}
	if *relogin && *imgOnly {
		fail("-relogin requires database capture")
	}
	if *waitSec <= 0 {
		fail("-wait must be positive")
	}
	if *outputFormat != "native" && *outputFormat != "wxkeydump" {
		fail("-format must be native or wxkeydump")
	}
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()

	acc := pickAccount(*pid)
	res := result{
		Account:     acc.Name,
		PID:         acc.PID,
		Platform:    acc.Platform,
		Version:     acc.Version,
		FullVersion: acc.FullVersion,
		DataDir:     acc.DataDir,
	}

	base := acc.DataDir
	if *dataDir != "" {
		base = *dataDir
		res.DataDir = base
	}

	res.Wxid = *wxidFlag
	if res.Wxid == "" {
		res.Wxid = cleanWxidFromPath(base, acc.Name)
	}

	// ---- Image key (deterministic) ----
	if res.Wxid != "" && base != "" {
		thumbDir := base
		loginDir, docRoot := locateLoginDir(base, res.Wxid)

		if *uinFlag != "" {
			ks, _ := dat2img.DeriveV4ImageKey(*uinFlag, res.Wxid)
			ok, sample, err := dat2img.VerifyV4ImageKey(thumbDir, []byte(ks))
			if ok {
				setImageKey(&res, *uinFlag, ks, true, sample)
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
			if *scanDir != "" {
				sources = append(sources, *scanDir)
			}
			sources = append(sources, base)
			foundUin, ks, sample, ok, _ := dat2img.DiscoverUin(res.Wxid, sources, thumbDir)
			if ok {
				setImageKey(&res, foundUin, ks, true, sample)
			} else if *noBruteUin {
				res.ImageSample = sample
				res.Notes = appendNote(res.Notes, "已通过 -no-brute-uin 跳过 uin 内存匹配;图片密钥不可用。可用 -uin <数字> 手动指定")
			} else if *relogin {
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
	if !*imgOnly {
		useActive := *forceActive || *relogin
		if !*forcePassive && !useActive {
			// Auto: >= ~4.1.10 keeps the key out of scannable memory.
			useActive = active.NeedsActive(acc.FullVersion)
		}

		if !useActive {
			// Passive memory scan (works on WeChat < ~4.1.10).
			if *wide {
				os.Setenv("KEYTOOL_WIDE_SCAN", "1")
			}
			dataKey, imgKeyMem, err := acc.GetKey(ctx)
			if err != nil {
				res.Notes = appendNote(res.Notes, "被动内存扫描失败: "+err.Error())
				// Fall back to observing crypto calls unless passive was pinned.
				if !*forcePassive {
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
				WaitSec:  *waitSec,
				Relogin:  *relogin,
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
	if *relogin {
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
	if !*noBruteUin && *uinFlag == "" && res.ImageKeyHex == "" && res.Wxid != "" && res.PID != 0 && ctx.Err() == nil {
		tryBruteImageKey(ctx, &res, res.PID, base)
	}
	if *outputPath != "" || *asJSON || *outputFormat == "wxkeydump" {
		if err := writeDiagnostics(os.Stderr, res); err != nil {
			fail("write diagnostics: %v", err)
		}
	}
	if ctx.Err() != nil && *outputPath != "" {
		fail("操作已取消，未创建或覆盖输出文件")
	}
	if *outputPath != "" {
		if err := writeRequestedKeyFile(*outputPath, res, *outputFormat, *imgOnly); err != nil {
			fail("write output: %v", err)
		}
	} else if *asJSON || *outputFormat == "wxkeydump" {
		if err := encodeResult(os.Stdout, res, *outputFormat); err != nil {
			fail("write JSON: %v", err)
		}
	} else {
		printHuman(res, *imgOnly)
	}
	if ctx.Err() != nil || !requestSucceeded(res, *imgOnly) {
		os.Exit(1)
	}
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

func pickAccount(pid int) *wechat.Account {
	mgr := wechat.NewManager()
	if err := mgr.Load(); err != nil {
		fail("failed to scan for WeChat processes: %v", err)
	}
	accounts := mgr.GetAccounts()
	if len(accounts) == 0 {
		fail("no running WeChat process found (open WeChat and log in)")
	}
	if pid != 0 {
		for _, a := range accounts {
			if a.PID == uint32(pid) {
				return a
			}
		}
		fail("no WeChat process with PID %d", pid)
	}
	if len(accounts) == 1 {
		return accounts[0]
	}
	fmt.Fprintln(os.Stderr, "Multiple WeChat processes; re-run with -p <pid>:")
	for _, a := range accounts {
		fmt.Fprintf(os.Stderr, "  PID %d  %s  [%s, %s]\n", a.PID, a.Name, a.FullVersion, a.DataDir)
	}
	os.Exit(1)
	return nil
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
