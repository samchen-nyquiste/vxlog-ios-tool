#!/bin/bash
# keytool-ios 取密钥引导（双击启动）
#
# 双击此文件会打开终端、请你输入一次开机密码，然后在浏览器里一步步引导你
# 退出微信、重新登录并取出密钥，最后把 keys.json 存到 WXLog 能自动读取的位置。
# 取密钥需要管理员权限，所以必须输一次密码，这一步去不掉。

cd "$(dirname "$0")" || exit 1
BIN="./keytool-ios"

if [ ! -f "$BIN" ]; then
  echo "❌ 找不到 keytool-ios，请确认它和本文件在同一个文件夹里。"
  echo "按回车键关闭。"
  read -r _
  exit 1
fi

# 解除“从网上下载”的隔离标记，否则 macOS 会拦下来。失败也继续。
xattr -dr com.apple.quarantine "$BIN" 2>/dev/null
chmod +x "$BIN" 2>/dev/null

echo "即将启动取密钥引导页。"
echo "下一步会让你输入这台电脑的开机密码（输入时屏幕不显示字符，输完回车）。"
echo "之后浏览器会自动打开，按页面提示操作即可。"
echo

sudo "$BIN" -relogin -ui "$@"
status=$?

echo
if [ "$status" -eq 0 ]; then
  echo "✅ 已结束。可以关闭此窗口，回到 WXLog 点「一键开始」。"
else
  echo "结束（退出码 $status）。如果没走完，可以重新双击本文件再试一次。"
fi
echo "按回车键关闭。"
read -r _
