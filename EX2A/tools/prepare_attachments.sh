#!/usr/bin/env bash
# 预处理附件：给样本补执行位，并生成 ret2shellcode 的可执行数据段副本
set -eu
cd "$(dirname "$0")/.."
chmod +x attachments/ret2text attachments/ret2shellcode attachments/ret2syscall \
         attachments/ret2libc1 attachments/ret2libc2 attachments/ret2libc3 \
         attachments/smallest 2>/dev/null || true
cp -f attachments/ret2shellcode attachments/ret2shellcode_rwx
python3 tools/mkrwx.py attachments/ret2shellcode_rwx
chmod +x attachments/ret2shellcode_rwx
echo '--- 复核段权限 ---'
readelf -lW attachments/ret2shellcode_rwx | grep -E 'LOAD|GNU_STACK'
