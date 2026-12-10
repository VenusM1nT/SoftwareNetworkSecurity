# 附件来源与版本

## 仓库与提交

- 仓库：<https://github.com/ctf-wiki/ctf-challenges>
- 路径：`pwn/linux/user-mode/stackoverflow/`
- 抓取时该目录最新提交：`047935a8cd4020c78bf84c36e761cf6d19421e1f`（2025-05-01，`Addjust the directory layout of pwn and add new.`）
- 抓取时间：2026-12-10，通过 `raw.githubusercontent.com` 按 `master` 分支下载
- 课程讲义：`实验 2 讲解 2026.pdf`，第 17--70 页给出 ret2text、ret2shellcode、ret2syscall、ret2libc1--3 的原理与覆盖示意；SROP 取自 ctf-wiki 高级 ROP 章节的 smallest 样本

## 文件清单（SHA-256）

| 文件 | 字节 | SHA-256 |
|---|---:|---|
| `ret2text` | 9915 | `edf54bc12bb24c98527541034f447569b432e49433f386ec066b9c8b9435e2c5` |
| `ret2shellcode` | 9708 | `ef0b9645c0c5609d88865f831bf2deeb3ab96348ef48fe369f14c8725b17152d` |
| `ret2shellcode_rwx` | 9708 | `2815c4e76c071578e1b1bcabca7e5085895addfcc8beb00c20a0eed247359560` |
| `ret2syscall` | 735740 | `d0886c2165237b999c74266dae44eeb1e206c7f4deeb25687b20e95b830d86fe` |
| `ret2libc1` | 9989 | `c5603c89e49279a685d515b16721a7a219e8c4b99884aa6ae1a7899619389344` |
| `ret2libc2` | 9968 | `dbad0d8698945060f287b6ffc685c6bb9802a6da04064e22af94771fad08b238` |
| `ret2libc3` | 9937 | `f3683777aae2eb2851f94abd00ebfb9def8eadaeac93fbafb06cbeb274003814` |
| `smallest` | 408 | `a8d58b7f5d884af50ea57c4e2f9b7b61d54493bf7a7a4984a45b99621c618e68` |
| `libc-2.23-i386.so` | 1786484 | `e57fa6bf382a5c8d20895a434317f3f6767e7f5b6485bc47970bd9a1cc5d471d` |

`ret2shellcode_rwx` 由 `ret2shellcode` 经 `tools/mkrwx.py` 生成：只把 RW 的
LOAD 段程序头标志改为 RWE，其余字节与原始样本相同（文件大小不变）。

## 原始源码与参考 exp

`attachments/orig/` 保留仓库中的原始源码与作者参考 exp，仅用于对照课堂讲解，
不作为提交的利用代码：

- `ret2text.c`、`ret2shellcode.c`、`rop.c`、`ret2libc1.c`、`ret2libc2.c`、`ret2libc3.c`
- `exploit_*_ref.py`：仓库自带的参考利用脚本（其中 `ret2libc3` 依赖 `LibcSearcher`，
  本机未安装，报告中的 exp 改为直接用运行时 libc 的符号偏移计算）
