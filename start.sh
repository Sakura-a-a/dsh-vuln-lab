#!/bin/bash
# vuln-lab 扩展启动器 —— 以 vuln-lab profile 启动 DSH Web UI（带全部漏洞复现技能）
# 关闭扩展：直接用原来的方式启动（dsh web / DeepSeek Harness.app）即可，两者互不影响。
# 注意：两个 profile 默认都用 3080 端口，不能同时开；要并行请加 --port 3081
set -euo pipefail
exec dsh --profile vuln-lab "$@"
