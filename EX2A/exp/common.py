#!/usr/bin/env python3
"""实验 2A 六个课堂案例的公共设施。

目标二进制来自 ctf-wiki/ctf-challenges 仓库（见 attachments/SOURCES.md），
本文件只负责装载、打印防护状态、起进程和验证 shell。
"""
import os
import re
import sys
import time
import warnings

warnings.filterwarnings("ignore", category=BytesWarning)

from pwn import (ELF, ROP, asm, constants, context, log, p32, p64, process,
                 shellcraft, SigreturnFrame, u32, u64)

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
ATT = os.path.join(ROOT, "attachments")
LOCAL_LIBC = "/lib/i386-linux-gnu/libc.so.6"   # 运行时装进进程的 32 位 glibc

# 六个案例的 main 都是 char buf1[100]，gdb 在 call gets 处实测
# ebp - buf1 = 0x6c，因此缓冲区首地址到保存的返回地址是 0x6c + 4 字节。
RET_OFFSET = 0x6C + 4


def load(name, arch="i386"):
    path = os.path.join(ATT, name)
    # 从 ZIP 解包时可能丢失执行位，这里补一次，保证脚本可以直接运行
    if not os.access(path, os.X_OK):
        try:
            os.chmod(path, 0o755)
        except OSError:
            pass
    context.clear(arch=arch)
    context.binary = elf = ELF(path, checksec=False)
    log.info("目标 %s", os.path.relpath(path, ROOT))
    log.info("防护 arch=%s NX=%s PIE=%s Canary=%s RELRO=%s",
             elf.arch, "off" if elf.nx is False else "on", elf.pie,
             elf.canary, elf.relro)
    return elf


def spawn(name, **kw):
    return process([os.path.join(ATT, name)], cwd=ATT, **kw)


def gadgets(elf, *specs):
    """specs: (名字, [助记符...])，返回 {名字: 地址}。"""
    rop = ROP(elf)
    out = {}
    for name, insns in specs:
        g = rop.find_gadget(insns)
        if g is None:
            raise RuntimeError(f"未找到 gadget: {insns}")
        out[name] = g.address
        log.info("gadget %-10s %-28s %#x", name, " ; ".join(insns), g.address)
    return out


def pwned(io, case, cmd=b"echo PWNED-$(id -un) uid=$(id -u); exit"):
    time.sleep(0.3)          # 等 system() fork 出来的 shell 就绪
    io.sendline(cmd)
    try:
        out = io.recvrepeat(3)
    finally:
        io.close()
    text = out.decode("utf-8", "replace")
    m = re.search(r"PWNED-(\S+) uid=(\d+)", text)
    if m is None:
        raise RuntimeError(f"{case}: 未拿到 shell，输出 {text!r}")
    log.success("%s 利用成功，shell 中 id -un = %s，uid = %s",
                case, m.group(1), m.group(2))
    return text


def run(fn):
    try:
        fn()
    except Exception as exc:  # noqa: BLE001
        log.failure("%s", exc)
        sys.exit(1)
