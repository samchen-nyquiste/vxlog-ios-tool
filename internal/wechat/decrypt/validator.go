package decrypt

import (
	"path/filepath"

	"github.com/samchen-nyquiste/keytool-ios/internal/wechat/decrypt/common"
	"github.com/samchen-nyquiste/keytool-ios/pkg/util/dat2img"
)

type Validator struct {
	platform        string
	version         int
	dbPath          string
	decryptor       Decryptor
	dbFile          *common.DBFile
	imgKeyValidator *dat2img.AesKeyValidator
}

// NewValidator 创建一个仅用于验证的验证器
func NewValidator(platform string, version int, dataDir string) (*Validator, error) {
	return NewValidatorWithFile(platform, version, dataDir)
}

func NewValidatorWithFile(platform string, version int, dataDir string) (*Validator, error) {
	dbFile := GetSimpleDBFile(platform, version)
	dbPath := filepath.Join(dataDir, dbFile)
	decryptor, err := NewDecryptor(platform, version)
	if err != nil {
		return nil, err
	}
	d, err := common.OpenDBFile(dbPath, decryptor.GetPageSize())
	if err != nil {
		return nil, err
	}

	validator := &Validator{
		platform:  platform,
		version:   version,
		dbPath:    dbPath,
		decryptor: decryptor,
		dbFile:    d,
	}

	if version == 4 {
		validator.imgKeyValidator = dat2img.NewImgKeyValidator(dataDir)
	}

	return validator, nil
}

func (v *Validator) Validate(key []byte) bool {
	return v.decryptor.Validate(v.dbFile.FirstPage, key)
}

// ReferencePage1 返回样本数据库的第 1 页（已加密），供需要自行校验 raw key 的提取器使用。
func (v *Validator) ReferencePage1() []byte {
	if v.dbFile == nil {
		return nil
	}
	return v.dbFile.FirstPage
}

// ValidateRaw 把 key 当作“已派生的 raw enc_key”校验（Config.Cipher / 第三方工具的 4.1+ 密钥）。
// 仅对 v4 有意义；复用解密器的 Validate（它内部已支持口令/raw 双模式自动识别）。
func (v *Validator) ValidateRaw(key []byte) bool {
	if v.version != 4 || v.dbFile == nil {
		return false
	}
	return v.decryptor.Validate(v.dbFile.FirstPage, key)
}

func (v *Validator) ValidateImgKey(key []byte) bool {
	if v.imgKeyValidator == nil {
		return false
	}
	return v.imgKeyValidator.Validate(key)
}

func GetSimpleDBFile(platform string, version int) string {
	switch {
	case platform == "darwin" && version == 3:
		return "Message/msg_0.db"
	case platform == "darwin" && version == 4:
		return "db_storage/message/message_0.db"
	}
	return ""

}
