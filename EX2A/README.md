# 实验 2A：栈溢出与 ROP 利用

本目录是实验 2A 的源码与复现材料，对应报告 `../楼云韬_202628013229010_ex2A_report.pdf`
与演示视频 `../楼云韬_202628013229010_ex2A_play.mp4`。全部实验在 WSL2 的
Ubuntu 24.04（x86_64 内核 6.6）中完成，目标为 32 位 ELF 与一个 64 位 SROP 样本。

## 目录结构

| 路径 | 内容 |
|---|---|
| `attachments/` | 课堂六个案例的官方样本二进制、`smallest`（SROP）、随附 libc；`attachments/orig/` 为官方源码与参考 exp，仅作对照 |
| `exp/` | 七个利用脚本（`exp_*.py`）与公共模块 `common.py` |
| `tools/` | `prepare_attachments.sh` 生成可执行数据段副本；`checksec.sh` 打印防护状态；`run_all.sh` 批量运行并记录日志；`mkrwx.py` 恢复 RWX 段 |
| `evidence/` | 批量运行的原始日志（报告引用的观测数据来源） |

## 复现命令

在 WSL 的 Ubuntu 中执行（需要 `python3`、`pwntools`、32 位运行库
`libc6:i386`、`gcc-multilib`）：

```bash
bash tools/prepare_attachments.sh   # 生成 ret2shellcode_rwx（不改动原始样本）
bash tools/checksec.sh              # 打印七个目标的防护状态
bash tools/run_all.sh               # 依次运行全部 exp，日志写入 evidence/
```

也可以单独运行某一个案例，例如 `python3 exp/exp_ret2libc3.py`。脚本会自动
打印目标的防护状态、关键地址、payload 长度，并在拿到 shell 后执行 `id` 作为验证。

## 说明

- 六个课堂案例的样本取自 ctf-wiki/ctf-challenges 仓库，来源、提交版本与
  SHA256 见 `attachments/SOURCES.md`。
- 官方 `ret2shellcode` 样本在旧版链接器下 `.data/.bss` 所在 LOAD 段可执行；
  在当前 binutils 下该段只有 RW，直接利用会 SIGSEGV。`tools/prepare_attachments.sh`
  用 `tools/mkrwx.py` 仅修改程序头的段标志位，生成 `ret2shellcode_rwx` 副本以还原
  课堂案例的初始条件，原始样本保持不变。
- `ret2libc3` 的 libc 偏移取自运行环境实际加载的 32 位 glibc 2.39，
  仓库里随附的 `libc-2.23-i386.so` 只用于说明老题目的历史环境。
- 源码仓库：<https://github.com/VenusM1nT/SoftwareNetworkSecurity>
