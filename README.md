# vxlog-ios-tool

本仓库用于**发布 macOS 取密钥工具 keytool-ios 的预编译版**，供 WechatLog 官网提供「取密钥工具（macOS）」的长期下载直链。名称中的 `ios` 不表示支持 iPhone，它是 macOS 桌面微信的取密钥工具。

- 永久下载直链（指向最新 Release）：
  `https://github.com/samchen-nyquiste/vxlog-ios-tool/releases/latest/download/keytool-ios-macos-universal.zip`
- 构建方式：`v*` tag 触发 GitHub Actions，在 macOS runner 上构建 arm64 + x86_64 的 universal 二进制并打成 zip，见 `.github/workflows/release.yml`。

## 最简单：双击 `keytool-ios.command`

解压后，zip 里带了一个 **`keytool-ios.command`**。**双击它**即可：它会打开终端、请你输入一次开机密码，然后浏览器自动打开一个引导页，一步步带你退出微信、重新登录、取出密钥，并把 `keys.json` 存到 WXLog 能自动读取的位置——回 WXLog 点「一键开始」就导入了，无需手动下载或上传。

- 取密钥需要管理员权限，所以那一次开机密码去不掉。
- 首次双击若被 macOS 拦下，在 Finder 里**右键 `keytool-ios.command` →「打开」**确认一次即可（之后不再提示）。
- 仍需先装 Xcode 命令行工具（见下方第 1 步），工具运行时要用系统 `lldb`。

想手动在终端里跑、或了解全部参数，见下面。

## 下载与首次运行（macOS）

**1. 前置依赖（必须）**：本工具运行时调用系统 `lldb`，需先安装 Xcode 命令行工具：

```bash
xcode-select --install
```

**2. 解压并解除下载隔离**：zip 未做付费签名/公证（只带免费 ad-hoc 标记以便在 Apple Silicon 启动），从网上下载的二进制会被 Gatekeeper 拦下。解压后执行一次：

```bash
xattr -dr com.apple.quarantine ./keytool-ios-macos/keytool-ios
```

（或在 Finder 里右键该文件 →「打开」确认一次，效果相同。）

**3. 运行**（需要 `sudo`，微信需按提示重新登录以触发捕获）：

```bash
sudo ./keytool-ios-macos/keytool-ios -relogin -format wxkeydump -o keys.json
```

产出的 `keys.json` 按 wxkeydump v1 契约，可直接导入 WXLog。完整参数、支持范围与验证说明见下方原始文档。

**推荐：带引导的浏览器界面。** 加 `-ui` 会在本机打开一个网页，一步步提示你退出微信、重新登录，实时显示抓取进度，完成后用一个按钮把 `keys.json` 下载成你自己的文件（无需 `sudo chown`），再上传回 WXLog：

```bash
sudo ./keytool-ios-macos/keytool-ios -relogin -ui
```

界面只监听 `127.0.0.1`，带一次性校验串，用完即关。想先看界面长什么样（无需微信）可用 `-ui-demo`。

> 为什么不做正式签名：正式签名需要付费的 Apple Developer ID 并做公证。这里只用免费的 ad-hoc 标记满足 Apple Silicon 对 arm64 可执行文件的最低要求，因此会有上面的一次性 Gatekeeper 提示。

---

# keytool-ios

macOS 桌面微信密钥提取工具，仅处理本人账号的本地数据。名称中的 `ios` 不表示支持 iPhone。

- 数据库：捕获候选 raw AES-256 key，用 SQLCipher4 第 1 页 HMAC 校验后输出。
- 图片：由 `md5(uin+wxid)` 十六进制文本前 16 个字符推导 AES key，以最多三个不同图片样本验证格式结构。
- XOR：仅在实际缩略图尾部验证成功后输出；没有样本时不输出默认值。

## 环境与构建

需要 Go 1.24+、Xcode Command Line Tools（`lldb`）。读取微信文件需要相应的 macOS 隐私权限；调试附加通常需要 `sudo` 和允许调试的系统/应用配置。SIP 开启时旧版被动路径会直接拒绝。

```bash
go mod download
make build
```

## 使用

```bash
# 带引导界面：浏览器里一步步完成，结束后下载 keys.json（推荐）
sudo ./bin/keytool-ios -relogin -ui

# 等待重新登录，获取数据库和图片密钥，原子写入 0600 文件
sudo ./bin/keytool-ios -relogin -o keys.json
```

`-ui` 启动一个本地网页（仅 `127.0.0.1` + 一次性校验串），把下面的“退出微信并重新登录”提示做成醒目的分步界面，实时显示抓取进度，完成后提供“下载 keys.json / 复制”按钮；下载的文件归当前用户所有。仍可同时用 `-o` 落盘，`sudo` 下落盘文件会自动归还给当前用户。`-ui` 也可与 `-active`、`-no-brute-uin` 等组合，`-ui-demo` 用样例数据预览界面（无需微信）。

看到“LLDB 正在等待新进程”后，完全退出微信（⌘Q），重新打开并登录。`-wait` 是包括等待启动在内的数据库捕获总窗口，默认 180 秒。启动阶段加密库可能尚未加载，此时会显示“断点尚未解析”，工具继续等待并在库加载后自动解析；只有整个窗口结束仍未解析时才报告断点错误。捕获期间调试断点会频繁暂停进程，实测可能造成明显卡顿；窗口结束或取消时移除断点并分离。随后可能进行图片 UIN 内存扫描，最长 10 分钟。

```bash
# 只先验证数据库捕获，跳过图片 UIN 内存扫描
sudo ./bin/keytool-ios -relogin -no-brute-uin -o keys.json

# 不重启微信，在捕获期间打开会话、联系人等触发数据库读取
sudo ./bin/keytool-ios -active -wait 180 -o keys.json

# 仅获取图片密钥；已知 UIN 时无需进行 UIN 内存扫描
sudo ./bin/keytool-ios -img-only -uin 123456789 -o image-keys.json

# WXLog / wxkeydump v1 导入格式
sudo ./bin/keytool-ios -relogin -format wxkeydump -o keys.json
```

也可用 `--json` 输出原生 JSON 到 stdout。进度和诊断写入 stderr。终端重定向/`tee` 的文件权限由 shell 决定；建议使用 `-o`。通过 `sudo` 写出的文件归 root 所有；若普通用户的消费程序需要读取，可执行 `sudo chown "$USER" keys.json`，文件权限仍保持 `0600`。

原生 JSON 的 `db_keys` 保持「相对数据库路径 → key」，新增 `db_keys_by_salt` 为「salt hex → raw key」。`unmatched_databases` 和 `unreadable_databases` 报告未覆盖文件，不能仅凭登录时命中若干库宣称已抓全。`data_key` 在主动路径中只代表 `db_storage/message/message_0.db` 的密钥，该库未命中时留空，其余有效密钥仍在映射内。

`-format wxkeydump` 输出 `generated_at`、`accounts`、`img_key` 及按 salt 索引的 `db_keys`，可按 wxkeydump v1 契约消费。未通过图片验证的候选不会导出。

机器输出和 `-o` 模式也会将失败说明写入 stderr。数据库目标未获取到有效密钥、图片单独模式验证失败或操作被取消时，退出码为 1；`-o` 不会用空结果或取消的结果覆盖已有文件。部分数据库命中时仍输出结果和未覆盖列表。

## 支持范围

微信 ≥4.1.10 默认主动捕获；旧版先被动扫描，失败后可回退主动。`-passive` 禁止回退，与 `-active` / `-relogin` 互斥。

主动捕获读取目标进程的实际架构，支持 ARM64 和 x86_64 的 `CCCryptorCreate` 参数布局。本次已在 Apple Silicon / macOS 27.2 / 微信 4.1.15 上完成实机验证：

- 重新登录捕获 43 个不同候选，30 个数据库全部通过第 1 页 HMAC 校验，未匹配及无法读取均为 0。
- 一个消息主库快照共 971 页，全部完成 HMAC 校验及解密，SQLite `integrity_check` 返回 `ok`。此验证不包含 WAL，其余数据库尚未逐页解密验证。
- 图片 AES key 通过三个不同样本验证，并在两个不同 `Message` 目录中完整解码图片；XOR key 也通过样本验证。

LLDB 附加、等待新进程、取消恢复，以及延迟加载库后的断点解析均有合成进程集成测试。以上结果不等于已覆盖其他版本、所有历史图片或所有会话；图片格式验证仍是结构检查，不是密码学认证。

## 验证

```bash
go test ./...
go vet ./...

# 可选：LLDB 实际附加合成子进程，验证捕获、重新启动及取消后的恢复
# 不访问微信或真实密钥。需要本机允许调试附加。
KEYTOOL_LLDB_TEST=1 go test ./internal/active -run 'TestLLDB(SyntheticChild|LateLoadedCrypto)' -v -count=1
```

所有密钥文件均为明文，请保持私密，不要提交到版本库。

## License

Apache-2.0
