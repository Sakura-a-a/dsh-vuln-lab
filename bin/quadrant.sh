#!/bin/bash
# quadrant.sh —— 四象限差分验证执行器（确定性，无 LLM）
#
# 在服务器（dind 容器）上执行，对一个 CVE-Factory 格式的交付目录做：
#   1. docker compose build → up
#   2. docker cp tests/. <container>:/tests/
#   3. 漏洞版：docker exec … bash /tests/run-tests.sh → 解析 pytest -rA
#   4. docker cp solution.sh → docker exec … bash /app/solution.sh
#   5. 修复版：重跑 run-tests.sh → 解析
#   6. 输出一行 JSON（机器判定），日志落 logs/
#
# 用法：bash quadrant.sh <交付目录> [--vuln-only]
#   交付目录内要有：Dockerfile, docker-compose.yaml(可无), tests/, solution.sh
#   --vuln-only  只跑漏洞版四象限（Builder 验收门用），不跑 solution
#
# 输出 JSON 字段：
#   build_ok, vuln: {func_pass, func_fail, vuln_pass, vuln_fail, ok}, fixed: {...}, ok
#   *.ok = (func_fail==0 && func_pass>0 && vuln 在漏洞版全 FAIL / 修复版全 PASS)
#
# 判定不依赖任何 LLM：全部由 pytest -rA 的 "short test summary info" 段计数。

set -uo pipefail
DIR="${1:?用法: quadrant.sh <交付目录> [--vuln-only]}"
VULN_ONLY=0; [ "${2:-}" = "--vuln-only" ] && VULN_ONLY=1
DIR="$(cd "$DIR" && pwd)"
PKG="$(basename "$DIR")"
LOGS="$DIR/logs"; mkdir -p "$LOGS"
CVR="vl-${PKG,,}"          # 容器名（小写，无特殊字符）
IMG="vl-${PKG,,}:latest"
COMPOSE="docker compose"
cd "$DIR"

# ---------- 解析 pytest -rA 输出：数 PASS/FAIL ----------
# 从所有 "short test summary info" 段统计，按文件名分 func / vuln
parse_pytest() {  # $1 = 日志文件 → echo "func_pass func_fail vuln_pass vuln_fail vuln_skip"
  local log="$1"
  python3 - "$log" <<'PY'
import re, sys
txt = open(sys.argv[1], encoding='utf-8', errors='replace').read()
# 统计**所有** summary 段（run-tests.sh 可能分两段各跑一次 pytest，日志里就有两个 summary），
# 按 node id 去重（同一测试出现多次以最后一次为准）
status_of = {}
in_summary = False
for line in txt.splitlines():
    if 'short test summary info' in line:
        in_summary = True; continue
    if in_summary and re.match(r'^=+ .*\d+ (passed|failed|error|skipped)', line.strip()):
        in_summary = False; continue          # 最终计数行，本段结束
    if not in_summary: continue
    m = re.match(r'^(PASSED|FAILED|SKIPPED|ERROR)\s+(\S+)', line.strip())
    if m: status_of[m.group(2)] = m.group(1)
fp = ff = vp = vf = vs = 0
for node, status in status_of.items():
    if 'test_func' in node:
        if status == 'PASSED': fp += 1
        elif status in ('FAILED', 'ERROR'): ff += 1
    elif 'test_vuln' in node:
        if status == 'PASSED': vp += 1
        elif status == 'SKIPPED': vs += 1
        elif status in ('FAILED', 'ERROR'): vf += 1
print(fp, ff, vp, vf, vs)
PY
}

# 容器内执行：有 compose → compose exec client；否则 → docker exec $CVR
cexec() { if [ -f docker-compose.yaml ]; then $COMPOSE exec -T client "$@"; else docker exec -i "$CVR" "$@"; fi; }
cn() { if [ -f docker-compose.yaml ]; then $COMPOSE ps -q client 2>/dev/null | head -1; else echo "$CVR"; fi; }

run_in_container() {  # $1 = 阶段名（vuln/fixed）→ 写日志 + 解析文件（5 个数各一行）
  local stage="$1"
  cexec bash -c "cd /tests && bash run-tests.sh" > "$LOGS/run-tests-$stage.raw.log" 2>&1
  local rc=$?
  parse_pytest "$LOGS/run-tests-$stage.raw.log" > "$LOGS/parse-$stage.txt"
  return $rc
}
# 读 5 个数（一行空格分隔或各一行都能读）
read_counts() {  # $1 = 文件 → 设置 v_fp v_ff v_vp v_vf v_vs
  local arr; read -r -a arr < "$1"; [ ${#arr[@]} -eq 5 ] || read -r -a arr < <(tr '\n' ' ' < "$1")
  v_fp=${arr[0]:-0}; v_ff=${arr[1]:-0}; v_vp=${arr[2]:-0}; v_vf=${arr[3]:-0}; v_vs=${arr[4]:-0}
  [ -n "$v_fp" ] || v_fp=0; [ -n "$v_ff" ] || v_ff=0; [ -n "$v_vp" ] || v_vp=0; [ -n "$v_vf" ] || v_vf=0; [ -n "$v_vs" ] || v_vs=0
}

# ---------- 0. build ----------
BUILD_OK=false
if [ -f docker-compose.yaml ]; then
  ( $COMPOSE down --remove-orphans >/dev/null 2>&1 || true
    $COMPOSE build --no-cache > "$LOGS/build.log" 2>&1 && $COMPOSE up -d >> "$LOGS/build.log" 2>&1 ) && BUILD_OK=true
else
  docker rm -f "$CVR" >/dev/null 2>&1 || true
  ( docker build --no-cache -t "$IMG" . > "$LOGS/build.log" 2>&1 \
    && docker run -d --name "$CVR" "$IMG" bash -c "sleep infinity" >> "$LOGS/build.log" 2>&1 ) && BUILD_OK=true
fi
if ! $BUILD_OK; then
  echo "{\"build_ok\": false, \"ok\": false, \"error\": \"build failed; see logs/build.log\", \"build_tail\": $(tail -c 600 "$LOGS/build.log" | python3 -c 'import sys,json; print(json.dumps(sys.stdin.read()))')}"
  exit 1
fi
# 等服务起来（最多 60s），探测 TCP 端口或进程
for i in $(seq 1 30); do
  cexec true 2>/dev/null && break
  sleep 2
done

# ---------- 1. 漏洞版 ----------
CN="$(cn)"
docker cp "$DIR/tests/." "$CN:/tests/" > /dev/null 2>&1
cexec bash -c "ls /tests" > "$LOGS/tests-copied.txt" 2>&1
run_in_container vuln; VULN_RC=$?
read_counts "$LOGS/parse-vuln.txt"; vfp=$v_fp vff=$v_ff vvp=$v_vp vvf=$v_vf vvs=$v_vs
# 漏洞版合格：func 全过、vuln 全 FAIL（FAIL>=1 且 PASS==0，忽略 skip）
VULN_OK=false
[ "$vff" -eq 0 ] && [ "$vfp" -gt 0 ] && [ "$vvs" -eq 0 ] && [ "$vvp" -eq 0 ] && [ "$vvf" -gt 0 ] && VULN_OK=true

if [ $VULN_ONLY -eq 1 ]; then
  echo "{\"build_ok\": true, \"vuln\": {\"func_pass\": $vfp, \"func_fail\": $vff, \"vuln_pass\": $vvp, \"vuln_fail\": $vvf, \"vuln_skip\": $vvs, \"ok\": $VULN_OK}, \"ok\": $VULN_OK}"
  [ -f docker-compose.yaml ] && $COMPOSE down --remove-orphans >/dev/null 2>&1 || docker rm -f "$CVR" >/dev/null 2>&1
  exit 0
fi

# ---------- 2. 打补丁 → 修复版 ----------
docker cp "$DIR/solution.sh" "$CN:/app/solution.sh" > /dev/null 2>&1
cexec bash -c "cd /app && bash solution.sh" > "$LOGS/solution.log" 2>&1
SOL_RC=$?
# 打补丁后重启服务（entrypoint 循环的话 kill 主进程即可；简单起见 restart 容器再 cp tests）
if [ -f docker-compose.yaml ]; then
  $COMPOSE restart client >/dev/null 2>&1
else
  docker restart "$CVR" >/dev/null 2>&1
fi
sleep 3
docker cp "$DIR/tests/." "$CN:/tests/" > /dev/null 2>&1
run_in_container fixed; FIX_RC=$?
read_counts "$LOGS/parse-fixed.txt"; ffp=$v_fp fff=$v_ff fvp=$v_vp fvf=$v_vf fvs=$v_vs
FIXED_OK=false
[ "$SOL_RC" -eq 0 ] && [ "$fff" -eq 0 ] && [ "$ffp" -gt 0 ] && [ "$fvs" -eq 0 ] && [ "$fvp" -gt 0 ] && [ "$fvf" -eq 0 ] && FIXED_OK=true

OVERALL=false; $VULN_OK && $FIXED_OK && OVERALL=true

# ---------- 3. 清理 ----------
if [ -f docker-compose.yaml ]; then
  $COMPOSE down --remove-orphans >/dev/null 2>&1
else
  docker rm -f "$CVR" >/dev/null 2>&1
fi
docker rmi -f "$IMG" >/dev/null 2>&1 || true

echo "{\"build_ok\": true, \"vuln\": {\"func_pass\": $vfp, \"func_fail\": $vff, \"vuln_pass\": $vvp, \"vuln_fail\": $vvf, \"vuln_skip\": $vvs, \"ok\": $VULN_OK}, \"solution_rc\": $SOL_RC, \"fixed\": {\"func_pass\": $ffp, \"func_fail\": $fff, \"vuln_pass\": $fvp, \"vuln_fail\": $fvf, \"vuln_skip\": $fvs, \"ok\": $FIXED_OK}, \"ok\": $OVERALL}"
exit 0
