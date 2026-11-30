#!/bin/bash
# vuln-lab 一键安装（卸载后重装、或在新机器上首次部署都用这个）
#
#   bash ~/vuln-lab/install.sh
#
# 做什么（与 uninstall.sh 完全对称）：
#   1. desktop profile：把两个本地插件加进 dependencies / bundles，pnpm install 链进 node_modules
#   2. 不碰 vuln-lab profile（它是 start.sh 用的独立 profile；需要的话见下方可选步骤）
#   3. ~/.ssh/config：给 config.sh 里的 VULNLAB_SSH_HOST / VULNLAB_SSH_JUMP 加 ControlMaster（持久会话）
#   4. 校验：dump 配置、技能格式、provider 能发现技能
#
# 前提：~/vuln-lab/ 下已有 dsh-plugin-vuln-lab/ 和 dsh-plugin-vuln-lab-command/（卸载时默认保留），
#       且已 cp config.example.sh config.sh 并填好 VULNLAB_SSH_HOST

set -euo pipefail

DSH_HOME="${DSH_HOME:-$HOME/.dsh}"
DESKTOP="$DSH_HOME/profiles/desktop"
SSH_CONFIG="$HOME/.ssh/config"
ROOT="$HOME/vuln-lab"

say() { printf '%s\n' "$*"; }
die() { say "✗ $*" >&2; exit 1; }

say "=== vuln-lab 安装 ==="
[ -d "$ROOT/dsh-plugin-vuln-lab" ] || die "缺 $ROOT/dsh-plugin-vuln-lab"
[ -d "$ROOT/dsh-plugin-vuln-lab-command" ] || die "缺 $ROOT/dsh-plugin-vuln-lab-command"
[ -f "$DESKTOP/package.json" ] || die "找不到 desktop profile：$DESKTOP/package.json"
[ -f "$ROOT/config.sh" ] || die "缺 $ROOT/config.sh —— 先 cp config.example.sh config.sh 并填写服务器别名"
# shellcheck source=config.sh
. "$ROOT/config.sh"
SSH_HOSTS=(); [ -n "${VULNLAB_SSH_HOST:-}" ] && SSH_HOSTS+=("$VULNLAB_SSH_HOST"); [ -n "${VULNLAB_SSH_JUMP:-}" ] && SSH_HOSTS+=("$VULNLAB_SSH_JUMP")
[ ${#SSH_HOSTS[@]} -gt 0 ] || die "config.sh 里 VULNLAB_SSH_HOST 为空"

# ---- 1. desktop profile ----
backup() { [ -f "$1" ] && cp "$1" "$1.bak-vulnlab-$(date +%Y%m%d-%H%M%S)"; return 0; }
backup "$DESKTOP/package.json"
python3 - "$DESKTOP/package.json" "$ROOT" <<'PY'
import json, sys, os, platform
p, root = sys.argv[1], sys.argv[2]
d = json.load(open(p))
d.setdefault('dependencies', {})
d['dependencies']['vuln-lab-toggle'] = 'file:../../../vuln-lab/dsh-plugin-vuln-lab'
d['dependencies']['vuln-lab-command'] = 'file:../../../vuln-lab/dsh-plugin-vuln-lab-command'
b = d.setdefault('dsh', {}).setdefault('profile', {}).setdefault('bundles', [])
for name in ('vuln-lab-toggle', 'vuln-lab-command'):
    if name not in b: b.append(name)
json.dump(d, open(p, 'w'), indent=2, ensure_ascii=False)
print(f"  desktop package.json: dependencies={len(d['dependencies'])}, bundles={len(b)}")
PY
(cd "$DESKTOP" && pnpm install --no-frozen-lockfile >/dev/null 2>&1 && say "  pnpm install 完成") || die "pnpm install 失败，请手动到 $DESKTOP 跑一次"
for d in vuln-lab-toggle vuln-lab-command; do
  [ -d "$DESKTOP/node_modules/$d" ] || die "插件未链入 node_modules: $d"
done
say "  两个插件已链入 desktop node_modules"

# ---- 2. ~/.ssh/config：ControlMaster ----
if ! grep -q "ControlPath ~/.ssh/cm/%C" "$SSH_CONFIG" 2>/dev/null; then
  backup "$SSH_CONFIG"
  mkdir -p "$HOME/.ssh/cm" && chmod 700 "$HOME/.ssh/cm"
  python3 - "$SSH_CONFIG" "${SSH_HOSTS[@]}" <<'PY'
import sys, re
p, hosts = sys.argv[1], sys.argv[2:]
s = open(p).read()
block = ("    # 连接复用（vuln-lab 加）：建连后每次 ~100ms，不受跳板机抖动影响\n"
         "    ControlMaster auto\n    ControlPath ~/.ssh/cm/%C\n    ControlPersist 8h\n"
         "    ServerAliveInterval 30\n    ServerAliveCountMax 6\n")
for host in hosts:
    m = re.search(rf"(Host {re.escape(host)}\n(?:    [^\n]*\n)+)", s)
    if m is None:
        print(f"  ⚠ ~/.ssh/config 里没有 Host {host}，跳过（请确认 ssh 别名）"); continue
    if 'ControlMaster' not in m.group(1):
        s = s[:m.end()] + block + s[m.end():]
open(p, 'w').write(s)
print(f"  ~/.ssh/config: {' / '.join(hosts)} 已加 ControlMaster")
PY
else
  say "  ~/.ssh/config 已有 ControlMaster，跳过"
fi

# ---- 3. 重建 vuln-lab profile（网页端 / start.sh 用的独立 profile）----
if [ ! -d "$DSH_HOME/profiles/vuln-lab" ]; then
  mkdir -p "$DSH_HOME/profiles/vuln-lab"
  cat > "$DSH_HOME/profiles/vuln-lab/package.json" <<JSON
{"name":"dsh-profile-vuln-lab","private":true,
 "dependencies":{"vuln-lab-toggle":"file:$ROOT/dsh-plugin-vuln-lab","vuln-lab-command":"file:$ROOT/dsh-plugin-vuln-lab-command"},
 "dsh":{"profile":{"bundles":["@deepseek-ai/dsh-base","@deepseek-ai/dsh-web-app","vuln-lab-toggle","vuln-lab-command"],"patchReload":"live"}}}
JSON
  cp "$DSH_HOME/profiles/web/cordis.patch.yml" "$DSH_HOME/profiles/vuln-lab/cordis.patch.yml" 2>/dev/null || echo "[]" > "$DSH_HOME/profiles/vuln-lab/cordis.patch.yml"
  say "  已重建 vuln-lab profile（网页端）"
else
  say "  vuln-lab profile 已存在"
fi
if command -v dsh >/dev/null 2>&1; then
  (dsh plugin --profile vuln-lab install >/dev/null 2>&1 && say "  vuln-lab profile 依赖已安装") || say "  ⚠ vuln-lab profile pnpm 安装失败，稍后可手动跑：cd $DSH_HOME/profiles/vuln-lab && dsh plugin install"
fi

# ---- 4. 校验 ----
say ""
say "=== 校验 ==="
if command -v dsh >/dev/null 2>&1 && [ -d "$DSH_HOME/profiles/vuln-lab" ]; then
  ERR="$(mktemp)"
  if (dsh --profile vuln-lab --dump-config >/dev/null 2>"$ERR"); then say "  配置树校验 ✓"; else say "  ✗ 配置树校验失败："; head -5 "$ERR"; fi
  rm -f "$ERR"
fi
python3 - "$ROOT/.dsh/skills" <<'PY'
import sys, os, re
root = sys.argv[1]; ok = 0
for d in sorted(os.listdir(root)):
    t = open(os.path.join(root, d, 'SKILL.md'), encoding='utf-8').read()
    m = re.match(r'^---\n(.*?)\n---', t, re.S)
    if m and re.search(r'^name:\s*\S+', m.group(1), re.M) and re.search(r'^description:', m.group(1), re.M): ok += 1
    else: print(f"  ✗ 技能 {d} frontmatter 不合法")
print(f"  技能格式 {ok} 个通过")
PY

say ""
say "=== 完成 ==="
say "重启 DeepSeek Harness 客户端后生效。使用：新会话 → 预设「漏洞复现模式」→ 权限「完全权限」→ /vuln-lab CVE-XXXX-XXXXX"
