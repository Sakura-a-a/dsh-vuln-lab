#!/bin/bash
# vuln-lab 一键卸载：把 DeepSeek Harness 恢复到安装前的状态。与 install.sh 完全对称。
#
#   bash ~/vuln-lab/uninstall.sh          # 卸载插件 + 还原 ssh 配置（保留 ~/vuln-lab 数据，可重装）
#   bash ~/vuln-lab/uninstall.sh --purge  # 同上，并删除 ~/vuln-lab 和 ~/.dsh/vuln-lab.json
#
# 做什么（全部先备份再改，备份带 .bak-vulnlab-<时间戳> 后缀）：
#   1. desktop profile：从 package.json 的 dependencies / bundles 移除两个插件，pnpm install 收回 node_modules
#   2. 删除 vuln-lab profile（网页端独立 profile，整个目录）
#   3. ~/.ssh/config：删掉 install.sh 加的 ControlMaster 块（其余配置一字不动）
#   4. 不碰：~/.dsh/skills（我们从没往全局技能目录放东西）、会话历史、.mantis-state 产物
#
# 卸载后重启 DeepSeek Harness 客户端即完全干净。

set -euo pipefail

DSH_HOME="${DSH_HOME:-$HOME/.dsh}"
DESKTOP="$DSH_HOME/profiles/desktop"
SSH_CONFIG="$HOME/.ssh/config"
ROOT="$HOME/vuln-lab"
PURGE=0
[ "${1:-}" = "--purge" ] && PURGE=1

# Host 名从 config.sh 读（--purge 时也先读，再删文件）
SSH_HOSTS=()
if [ -f "$ROOT/config.sh" ]; then
  # shellcheck source=/dev/null
  . "$ROOT/config.sh"
  [ -n "${VULNLAB_SSH_HOST:-}" ] && SSH_HOSTS+=("$VULNLAB_SSH_HOST")
  [ -n "${VULNLAB_SSH_JUMP:-}" ] && SSH_HOSTS+=("$VULNLAB_SSH_JUMP")
fi

say() { printf '%s\n' "$*"; }
backup() { [ -f "$1" ] && cp "$1" "$1.bak-vulnlab-$(date +%Y%m%d-%H%M%S)"; return 0; }

say "=== vuln-lab 卸载 ==="

# ---- 1. desktop profile ----
if [ -f "$DESKTOP/package.json" ]; then
  backup "$DESKTOP/package.json"
  backup "$DESKTOP/pnpm-lock.yaml"
  python3 - "$DESKTOP/package.json" <<'PY'
import json, sys
p = sys.argv[1]
d = json.load(open(p))
before = (len(d.get('dependencies', {})), len(d.get('dsh', {}).get('profile', {}).get('bundles', [])))
d['dependencies'] = {k: v for k, v in d.get('dependencies', {}).items() if not k.startswith('vuln-lab')}
b = d.get('dsh', {}).get('profile', {}).get('bundles', [])
d['dsh']['profile']['bundles'] = [x for x in b if not x.startswith('vuln-lab')]
json.dump(d, open(p, 'w'), indent=2, ensure_ascii=False)
print(f"  desktop package.json: dependencies {before[0]}→{len(d['dependencies'])}, bundles {before[1]}→{len(d['dsh']['profile']['bundles'])}")
PY
  (cd "$DESKTOP" && pnpm install --no-frozen-lockfile >/dev/null 2>&1 && say "  desktop node_modules 已收回 pnpm") || say "  ⚠ pnpm install 失败，请手动到 $DESKTOP 跑一次 pnpm install"
  for d in vuln-lab-toggle vuln-lab-command; do
    if [ -d "$DESKTOP/node_modules/$d" ]; then rm -rf "$DESKTOP/node_modules/$d"; say "  删除 node_modules/$d"; fi
  done
else
  say "  desktop profile 不存在，跳过"
fi

# ---- 2. vuln-lab profile ----
if [ -d "$DSH_HOME/profiles/vuln-lab" ]; then
  rm -rf "$DSH_HOME/profiles/vuln-lab"
  say "  删除 profile: $DSH_HOME/profiles/vuln-lab"
fi

# ---- 3. ~/.ssh/config：只删 install.sh 加的 ControlMaster 块 ----
if [ -f "$SSH_CONFIG" ] && grep -q "ControlPath ~/.ssh/cm/%C" "$SSH_CONFIG"; then
  backup "$SSH_CONFIG"
  python3 - "$SSH_CONFIG" <<'PY'
import sys, re
p = sys.argv[1]
s = open(p).read()
# install.sh 写入的整块（注释行措辞可变）：
#     # 连接复用（vuln-lab 加）：…
#     ControlMaster auto / ControlPath ~/.ssh/cm/%C / ControlPersist 8h / ServerAliveInterval 10|30 / ServerAliveCountMax 3|6
with_comment = r"\n    # [^\n]*vuln-lab 加[^\n]*\n    ControlMaster auto\n    ControlPath ~/.ssh/cm/%C\n    ControlPersist 8h\n    ServerAliveInterval (?:30|10)\n    ServerAliveCountMax (?:6|3)\n"
without_comment = r"\n    ControlMaster auto\n    ControlPath ~/.ssh/cm/%C\n    ControlPersist 8h\n    ServerAliveInterval (?:30|10)\n    ServerAliveCountMax (?:6|3)\n"
s, n1 = re.subn(with_comment, "\n", s)
s, n2 = re.subn(without_comment, "\n", s)
s = re.sub(r"\n{3,}", "\n\n", s)
open(p, 'w').write(s)
print(f"  ~/.ssh/config: 已移除 {n1 + n2} 处 ControlMaster 块（其余配置不变）")
PY
else
  say "  ~/.ssh/config 没有 vuln-lab 的 ControlMaster 配置，跳过"
fi
for h in "${SSH_HOSTS[@]:-}"; do [ -n "$h" ] && ssh -O exit "$h" 2>/dev/null || true; done
rm -rf "$HOME/.ssh/cm"

# ---- 4. 可选：彻底删除数据 ----
if [ $PURGE -eq 1 ]; then
  rm -rf "$HOME/vuln-lab"
  rm -f "$DSH_HOME/vuln-lab.json"
  say "  --purge: 已删除 ~/vuln-lab 和 ~/.dsh/vuln-lab.json"
else
  say "  保留 ~/vuln-lab（技能/脚本/数据）和 ~/.dsh/vuln-lab.json —— 重装只需 bash ~/vuln-lab/install.sh"
fi

say ""
say "=== 完成 ==="
say "重启 DeepSeek Harness 客户端后生效。"
