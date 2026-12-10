#!/usr/bin/env bash
# 演示视频用：逐案例运行，保留完整输出，并留出阅读时间
set -u
cd "$(dirname "$0")/.." || exit 1
titles=(
  "案例 1  ret2text      : 跳到程序内现成的 system(\"/bin/sh\")"
  "案例 2  ret2shellcode : 把 shellcode 写进可执行的 .bss 再跳过去"
  "案例 3  ret2syscall   : 用 pop 系列 gadget 配寄存器后 int 0x80"
  "案例 4  ret2libc1     : system@plt + \"/bin/sh\"，只差一个栈帧"
  "案例 5  ret2libc2     : gets 把 \"/bin/sh\" 写进 .bss 再调 system"
  "案例 6  ret2libc3     : 先泄露 __libc_start_main，再二次溢出"
  "高级     SROP         : rt_sigreturn 恢复任意寄存器上下文"
)
exps=(exp/exp_ret2text.py exp/exp_ret2shellcode.py exp/exp_ret2syscall.py \
      exp/exp_ret2libc1.py exp/exp_ret2libc2.py exp/exp_ret2libc3.py exp/exp_srop.py)

echo '$ bash tools/checksec.sh'
bash tools/checksec.sh
sleep 1.5
for i in "${!exps[@]}"; do
  echo
  echo "============================================================"
  echo "  ${titles[$i]}"
  echo "============================================================"
  echo "\$ python3 ${exps[$i]}"
  python3 "${exps[$i]}" 2>&1 | grep -vE 'Starting local|Stopped process|Loading gadgets|Loaded .* gadgets|stopped with exit code'
  sleep 2
done
echo
echo "============================================================"
echo " 七个案例全部拿到 shell"
echo "============================================================"
