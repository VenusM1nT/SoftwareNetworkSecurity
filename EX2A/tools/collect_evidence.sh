#!/usr/bin/env bash
# 采集报告所需的全部证据：环境、防护状态、各案例运行日志
set -u
cd "$(dirname "$0")/.." || exit 1
mkdir -p evidence
bash tools/env.sh   > evidence/environment.txt 2>&1
bash tools/checksec.sh > evidence/checksec.txt 2>&1
bash tools/run_all.sh > evidence/run_all.txt 2>&1
echo '=== environment.txt ==='
cat evidence/environment.txt
echo '=== checksec.txt ==='
cat evidence/checksec.txt
echo '=== 关键日志行 ==='
grep -hE '^\[' evidence/exp_*.log | grep -vE 'Starting local|Stopped process|Loaded .* gadgets|Loading gadgets'
echo '=== 结果 ==='
grep -E 'PWNED|FAILED|全部案例' evidence/run_all.txt
