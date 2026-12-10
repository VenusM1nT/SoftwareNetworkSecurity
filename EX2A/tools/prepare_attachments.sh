#!/usr/bin/env bash
# 预处理附件：生成 ret2shellcode 的可执行数据段副本（不改动原始样本）。
set -eu
cd "$(dirname "$0")/.."
cp -f attachments/ret2shellcode attachments/ret2shellcode_rwx
python3 tools/mkrwx.py attachments/ret2shellcode_rwx
chmod +x attachments/ret2shellcode_rwx
echo '--- 复核段权限 ---'
readelf -lW attachments/ret2shellcode_rwx | grep -E 'LOAD|GNU_STACK'
