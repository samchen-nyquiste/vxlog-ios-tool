package main

import (
	"encoding/json"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"time"
)

type importAccount struct {
	Name        string            `json:"name"`
	Platform    string            `json:"platform"`
	Version     int               `json:"version"`
	FullVersion string            `json:"full_version"`
	DataDir     string            `json:"data_dir"`
	PID         uint32            `json:"pid"`
	DataKey     string            `json:"data_key"`
	ImgKey      string            `json:"img_key"`
	DBKeys      map[string]string `json:"db_keys"`
}

type importKeyFile struct {
	GeneratedAt string          `json:"generated_at"`
	Accounts    []importAccount `json:"accounts"`
}

func encodeResult(w io.Writer, r result, format string) error {
	var value any = r
	if format == "wxkeydump" {
		imageKey := ""
		if r.ImageKeyOK {
			imageKey = r.ImageKeyHex
		}
		value = importKeyFile{
			GeneratedAt: time.Now().Format(time.RFC3339),
			Accounts:    []importAccount{{Name: r.Account, Platform: r.Platform, Version: r.Version, FullVersion: r.FullVersion, DataDir: r.DataDir, PID: r.PID, DataKey: r.DataKey, ImgKey: imageKey, DBKeys: r.DBKeysBySalt}},
		}
	} else if format != "native" {
		return fmt.Errorf("unsupported output format: %s", format)
	}
	enc := json.NewEncoder(w)
	enc.SetIndent("", "  ")
	return enc.Encode(value)
}

// Replace atomically: an existing permissive file must not keep its mode.
func writeKeyFile(path string, r result, format string) error {
	f, err := os.CreateTemp(filepath.Dir(path), ".keytool-*")
	if err != nil {
		return err
	}
	tmp := f.Name()
	defer os.Remove(tmp)
	defer f.Close()
	if err := encodeResult(f, r, format); err != nil {
		return err
	}
	if err := f.Sync(); err != nil {
		return err
	}
	if err := f.Close(); err != nil {
		return err
	}
	return os.Rename(tmp, path)
}

func writeDiagnostics(w io.Writer, r result) error {
	if r.Notes != "" {
		if _, err := fmt.Fprintln(w, "说明:", r.Notes); err != nil {
			return err
		}
	}
	_, err := fmt.Fprintf(w, "结果：数据库映射 %d 个，未匹配 %d 个，无法读取 %d 个；图片验证=%t。\n", len(r.DBKeys), len(r.UnmatchedDBs), len(r.UnreadableDBs), r.ImageKeyOK)
	return err
}

func requestSucceeded(r result, imageOnly bool) bool {
	if imageOnly {
		return r.ImageKeyOK
	}
	return r.DataKey != "" || len(r.DBKeys) > 0
}

func writeRequestedKeyFile(path string, r result, format string, imageOnly bool) error {
	if !requestSucceeded(r, imageOnly) {
		return fmt.Errorf("未取得请求的有效密钥，未创建或覆盖输出文件")
	}
	return writeKeyFile(path, r, format)
}
