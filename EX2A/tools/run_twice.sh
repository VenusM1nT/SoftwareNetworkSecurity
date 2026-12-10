#!/usr/bin/env bash
# 连续运行两遍全部 exp，检查稳定性
cd "$(dirname "$0")/.." || exit 1
for i in 1 2; do
  echo "######## 第 $i 轮 ########"
  bash tools/run_all.sh 2>&1 | grep -E '====|PWNED|FAILED|全部案例'
done
