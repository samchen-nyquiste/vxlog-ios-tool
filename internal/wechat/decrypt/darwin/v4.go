package darwin

import (
	"context"
	"crypto/sha512"
	"encoding/hex"
	"hash"
	"io"
	"os"

	"github.com/samchen-nyquiste/keytool-ios/internal/errors"
	"github.com/samchen-nyquiste/keytool-ios/internal/wechat/decrypt/common"

	"golang.org/x/crypto/pbkdf2"
)

// Darwin (macOS) 微信 4.x 解密器

// V4 版本特定常量
const (
	V4PageSize     = 4096
	V4IterCount    = 256000
	HmacSHA512Size = 64
)

// V4Decryptor 实现 macOS 微信 4.x 的解密器
type V4Decryptor struct {
	// V4 特定参数
	iterCount int
	hmacSize  int
	hashFunc  func() hash.Hash
	reserve   int
	pageSize  int
	version   string
}

// NewV4Decryptor 创建 macOS 微信 4.x 解密器
func NewV4Decryptor() *V4Decryptor {
	hashFunc := sha512.New
	hmacSize := HmacSHA512Size
	reserve := common.IVSize + hmacSize
	if reserve%common.AESBlockSize != 0 {
		reserve = ((reserve / common.AESBlockSize) + 1) * common.AESBlockSize
	}

	return &V4Decryptor{
		iterCount: V4IterCount,
		hmacSize:  hmacSize,
		hashFunc:  hashFunc,
		reserve:   reserve,
		pageSize:  V4PageSize,
		version:   "macOS v4",
	}
}

// deriveKeys 派生加密密钥和MAC密钥
func (d *V4Decryptor) deriveKeys(key []byte, salt []byte) ([]byte, []byte) {
	// 生成加密密钥
	encKey := pbkdf2.Key(key, salt, d.iterCount, common.KeySize, d.hashFunc)

	// 生成MAC密钥
	macSalt := common.XorBytes(salt, 0x3a)
	macKey := pbkdf2.Key(encKey, macSalt, 2, common.KeySize, d.hashFunc)

	return encKey, macKey
}

// Validate 验证密钥是否有效
// deriveKeysRaw 把 key 直接当作已派生的 enc_key（raw key），兼容 Config.Cipher / 第三方工具的 4.1+ 密钥。
func (d *V4Decryptor) deriveKeysRaw(key []byte, salt []byte) ([]byte, []byte) {
	encKey := key
	macSalt := common.XorBytes(salt, 0x3a)
	macKey := pbkdf2.Key(encKey, macSalt, 2, common.KeySize, d.hashFunc)
	return encKey, macKey
}

// resolveKeys 自动判断 key 是口令还是已派生 raw key，返回能通过页1校验的那组。
func (d *V4Decryptor) resolveKeys(key []byte, page1 []byte, salt []byte) ([]byte, []byte, bool) {
	if len(page1) < d.pageSize || len(key) != common.KeySize {
		return nil, nil, false
	}
	if common.ValidateKey(page1, key, salt, d.hashFunc, d.hmacSize, d.reserve, d.pageSize, d.deriveKeys) {
		e, m := d.deriveKeys(key, salt)
		return e, m, true
	}
	if common.ValidateKey(page1, key, salt, d.hashFunc, d.hmacSize, d.reserve, d.pageSize, d.deriveKeysRaw) {
		e, m := d.deriveKeysRaw(key, salt)
		return e, m, true
	}
	return nil, nil, false
}

func (d *V4Decryptor) Validate(page1 []byte, key []byte) bool {
	if len(page1) < d.pageSize || len(key) != common.KeySize {
		return false
	}
	salt := page1[:common.SaltSize]
	_, _, ok := d.resolveKeys(key, page1, salt)
	return ok
}

// ValidateRaw authenticates a page using an already-derived AES key.
// Only the two-iteration MAC-key derivation is needed.
func (d *V4Decryptor) ValidateRaw(page1, key []byte) bool {
	if len(page1) < d.pageSize || len(key) != common.KeySize {
		return false
	}
	return common.ValidateKey(page1, key, page1[:common.SaltSize], d.hashFunc, d.hmacSize, d.reserve, d.pageSize, d.deriveKeysRaw)
}

// Decrypt 解密数据库
func (d *V4Decryptor) Decrypt(ctx context.Context, dbfile string, hexKey string, output io.Writer) error {
	// 解码密钥
	key, err := hex.DecodeString(hexKey)
	if err != nil {
		return errors.DecodeKeyFailed(err)
	}

	// 打开数据库文件并读取基本信息
	dbInfo, err := common.OpenDBFile(dbfile, d.pageSize)
	if err != nil {
		return err
	}

	// 自动识别 口令 / raw key
	encKey, macKey, ok := d.resolveKeys(key, dbInfo.FirstPage, dbInfo.Salt)
	if !ok {
		return errors.ErrDecryptIncorrectKey
	}

	// 打开数据库文件
	dbFile, err := os.Open(dbfile)
	if err != nil {
		return errors.OpenFileFailed(dbfile, err)
	}
	defer dbFile.Close()

	// 写入SQLite头
	_, err = output.Write([]byte(common.SQLiteHeader))
	if err != nil {
		return errors.WriteOutputFailed(err)
	}

	// 处理每一页
	pageBuf := make([]byte, d.pageSize)

	for curPage := int64(0); curPage < dbInfo.TotalPages; curPage++ {
		// 检查是否取消
		select {
		case <-ctx.Done():
			return errors.ErrDecryptOperationCanceled
		default:
			// 继续处理
		}

		// 读取一页
		n, err := io.ReadFull(dbFile, pageBuf)
		if err != nil {
			if err == io.EOF || err == io.ErrUnexpectedEOF {
				// 处理最后一部分页面
				if n > 0 {
					break
				}
			}
			return errors.ReadFileFailed(dbfile, err)
		}

		// 检查页面是否全为零
		allZeros := true
		for _, b := range pageBuf {
			if b != 0 {
				allZeros = false
				break
			}
		}

		if allZeros {
			// 写入零页面
			_, err = output.Write(pageBuf)
			if err != nil {
				return errors.WriteOutputFailed(err)
			}
			continue
		}

		// 解密页面
		decryptedData, err := common.DecryptPage(pageBuf, encKey, macKey, curPage, d.hashFunc, d.hmacSize, d.reserve, d.pageSize)
		if err != nil {
			return err
		}

		// 写入解密后的页面
		_, err = output.Write(decryptedData)
		if err != nil {
			return errors.WriteOutputFailed(err)
		}
	}

	return nil
}

// GetPageSize 返回页面大小
func (d *V4Decryptor) GetPageSize() int {
	return d.pageSize
}

// GetReserve 返回保留字节数
func (d *V4Decryptor) GetReserve() int {
	return d.reserve
}

// GetHMACSize 返回HMAC大小
func (d *V4Decryptor) GetHMACSize() int {
	return d.hmacSize
}

// GetVersion 返回解密器版本
func (d *V4Decryptor) GetVersion() string {
	return d.version
}

// GetIterCount 返回 PBKDF2 迭代次数
func (d *V4Decryptor) GetIterCount() int {
	return d.iterCount
}
