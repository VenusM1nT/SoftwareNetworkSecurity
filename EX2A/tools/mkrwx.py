#!/usr/bin/env python3
"""把 ELF32 程序头中 RW 的 LOAD 段标记为 RWE。

官方 ret2shellcode 样本是在旧版 binutils 下链接的，当年 .data/.bss 所在
LOAD 段带执行权限（checksec 显示 "has RWX segments"），现在同样的链接器
只给 RW，于是经典的"把 shellcode 写进 buf2 再跳过去"会直接 SIGSEGV。
本脚本只在 ELF 程序头里给该段补上 PF_X，不改变段的大小、地址和文件内容，
从而在当前的 Ubuntu 24.04 上还原课堂案例的初始条件。
"""
import struct
import sys

PT_LOAD = 1
PF_X, PF_W, PF_R = 0x1, 0x2, 0x4


def main(path: str) -> int:
    data = bytearray(open(path, "rb").read())
    if data[:4] != b"\x7fELF" or data[4] != 1:
        raise SystemExit(f"{path}: 不是 ELF32")
    e_phoff, = struct.unpack_from("<I", data, 0x1C)
    e_phentsize, e_phnum = struct.unpack_from("<HH", data, 0x2A)
    patched = 0
    for i in range(e_phnum):
        off = e_phoff + i * e_phentsize
        if struct.unpack_from("<I", data, off)[0] != PT_LOAD:
            continue
        flags, = struct.unpack_from("<I", data, off + 24)
        if flags == (PF_R | PF_W):
            struct.pack_into("<I", data, off + 24, flags | PF_X)
            patched += 1
    if patched != 1:
        raise SystemExit(f"{path}: 期望恰好 1 个 RW LOAD 段，实际 {patched}")
    open(path, "wb").write(data)
    print(f"{path}: RW LOAD -> RWE，已恢复可执行数据段")
    return 0


if __name__ == "__main__":
    if len(sys.argv) != 2:
        raise SystemExit("用法: mkrwx.py <elf32>")
    sys.exit(main(sys.argv[1]))
