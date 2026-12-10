#!/usr/bin/env bash
# 打印实验环境信息（供报告与 evidence 引用）
echo "== host =="
uname -srm
grep PRETTY /etc/os-release
echo "== compiler =="
gcc --version | head -1
echo "== libc =="
/lib/i386-linux-gnu/libc.so.6 | head -1
/lib/x86_64-linux-gnu/libc.so.6 | head -1
echo "== python/pwntools =="
python3 --version
python3 -c 'import pwnlib; print("pwntools", pwnlib.version)'
echo "== tools =="
gdb --version | head -1
objdump --version | head -1
echo "== aslr =="
cat /proc/sys/kernel/randomize_va_space
echo "== cpu =="
grep -m1 'model name' /proc/cpuinfo
