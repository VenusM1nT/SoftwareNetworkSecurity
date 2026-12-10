#!/usr/bin/env bash
# 打印各案例的防护状态（checksec），供报告与 evidence 引用
cd "$(dirname "$0")/.." || exit 1
python3 - <<'PY'
from pwn import context, ELF
context.log_level = 'error'
names = ['ret2text', 'ret2shellcode', 'ret2shellcode_rwx', 'ret2syscall',
         'ret2libc1', 'ret2libc2', 'ret2libc3', 'smallest']
print('%-20s %-8s %-7s %-6s %-7s %-8s' % ('二进制', 'arch', 'NX', 'PIE', 'Canary', 'RELRO'))
for n in names:
    e = ELF('attachments/' + n, checksec=False)
    print('%-20s %-8s %-7s %-6s %-7s %-8s' % (
        n, e.arch, 'off' if e.nx is False else 'on', e.pie, e.canary, e.relro))
PY
