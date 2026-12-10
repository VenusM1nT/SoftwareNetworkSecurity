#!/usr/bin/env bash
# 依次运行全部 exp，日志写入 evidence/，用于报告与录屏复核。
set -u
cd "$(dirname "$0")/.." || exit 1
mkdir -p evidence
rc=0
for e in exp/exp_*.py; do
  name=$(basename "$e" .py)
  echo "================ $name ================"
  python3 "$e" 2>&1 | tee "evidence/$name.log"
  if grep -q '\[+\]' "evidence/$name.log"; then
    echo "---- $name OK ----"
  else
    echo "---- $name FAILED ----"
    rc=1
  fi
done
echo "全部案例结果：$([ $rc -eq 0 ] && echo 成功 || echo 存在失败)"
exit $rc
