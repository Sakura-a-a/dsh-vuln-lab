---
name: vuln-server-ops
description: >-
  【执行手册】在远端服务器上操作 CVE 复现环境的具体命令：ssh 链路、抗断连模式、弹药库快路径、
  主链路启动/轮询、DinD 容器路径、已知坑。当需要真正执行服务器命令时加载
  （通常由 vuln-env-build 编排者委派的子智能体使用，或用户直接要求"去服务器上跑/查/启动"）。
  不含方法论，只含操作细节。
---

# 服务器操作手册（执行层）

## §0 服务器访问：用 `rs` 助手（不要手写 ssh！）

**所有服务器操作都通过 `~/vuln-lab/bin/rs`**。它走持久 SSH 会话（ControlMaster，建连后每次 ~100ms，
不受跳板机抖动影响），命令 base64 传输（无引号地狱），断连自动重试（6 次退避）。

```bash
RS=~/vuln-lab/bin/rs
$RS '命令'                 # 在目标环境执行（主链路/shared/cve-genie 都在这里；默认是服务器上的容器）
$RS -h '命令'              # 在宿主机执行
$RS -f 本地脚本.sh          # 把本地脚本送到目标环境执行
$RS -b '长任务命令'         # 后台分离执行，立即返回 BG_ID=rs-xxx
$RS -L rs-xxx             # 看后台日志（tail -40）
$RS -W rs-xxx             # 等后台任务完成（轮询到 EXIT=，10s 间隔）
```

**不要做的事**：不要自己写 `for i in 1 2 3; do ssh ...`、不要 `cat > /tmp/chkN.sh` + base64 手动传——
这些 `rs` 都做了，自己写只会浪费 token 和轮次。

- 服务器工作根目录 = `~/vuln-lab/config.sh` 里的 `VULNLAB_ROOT`（下面记作 `$ROOT`）；`/shared` 软链 → `$ROOT/shared`
- 先 `source ~/vuln-lab/config.sh` 拿到 `VULNLAB_ROOT`，拼命令时用 `\$VULNLAB_ROOT` 或绝对路径
- 第一次调用若报连接失败，`rs` 会自动重建 master；真不通时它会明确报 `放弃`，不要自己再循环重试

## §1 快路径：先查弹药库（省掉整个构建）

拿到 CVE 先查三处命中：
```bash
ls /shared/<CVE-ID>/                                    # 我们已复现过的产物
ls $VULNLAB_ROOT/cve-genie/results/reproduced_cves/<CVE-ID>/   # 论文 429 条成功记录
```
第三处：公开 PoC 聚合仓库（GitHub 搜 `<CVE-ID>` poc）/ Vulhub（Web 老 CVE）。
命中 → 直接用现成的 `scripts/exploit.py + verifier.py`，只做适配和验证。
`reproduced_cves/<CVE>/conversations/cve_info.json` 可重建主链路输入 JSON（字段 `cwe` 要改名 `cwes`）。

## §2 主链路（自动化全流程）

```bash
RS=~/vuln-lab/bin/rs; source ~/vuln-lab/config.sh; R=$VULNLAB_ROOT
# 启动（后台），立即返回 BG_ID
$RS -b 'cd $VULNLAB_ROOT/cve-genie/src && ENV_PATH=.env MODEL=qwen4max_run $VULNLAB_ROOT/env/bin/python main.py --cve CVE-XXXX-XXXX --json /path/to/input.json --run-type build,exploit,verify > $VULNLAB_ROOT/runs/CVE-XXXX-XXXX.log 2>&1'
$RS -L <BG_ID>              # 看进度（tail -40）
$RS -W <BG_ID>              # 等它跑完（10s 轮询，主链路 6–70 分钟）
# 成功标志：日志出现 Results: {'success': 'True' 且释放 flag 3xploit66full
$RS "grep -E 'Results:|FLAG' $VULNLAB_ROOT/runs/CVE-XXXX-XXXX.log | tail -3"
```
- 模型：Qwen4-Max（`.env` 指向 ISRC 网关；**模型名大小写敏感必须是 `Qwen4-Max`**）。
  备用 glm-5.3-flash：改 8 个 `src/agents/*.py` 的 `__LLM_MODEL__` 一行切换。
- 输入 JSON 生成：`cd data && $VULNLAB_ROOT/env/bin/python scripts/cve_data.py --cve_id X --output_path y.json`
  （版本范围解析是已知弱点，失败时按 §3 手工定位）。
- 阶段可拆：`--run-type verify` 只跑验证（读 `/shared` 缓存断点续跑）。
- 成功标志：`Results: {'success': 'True'` 且释放 flag `3xploit66full`。
- 典型耗时：最简题 6 分钟，Web/C 项目 40-70 分钟。超时上限 90 分钟。
- 产物：`/shared/<CVE>/scripts/{exploit.py, verifier.py}` + `conversations/`（完整 trace）。

## §3 手工路径（两段式，主链路失败或题目特殊时）

**版本定位**：
- 情报源优先级：OSV API（`api.osv.dev/v1/vulns/<CVE>`）> GHSA > cvelistV5
- 修复 commit → `git tag --contains <fix_sha>`，最老 tag = 首个修复版，前一版即受影响上界
- 代码指纹核验：patch 删除的代码段在候选版本 `git show <tag>:<file> | grep '<片段>'` 必须存在、修复版必须不存在
- 选受影响范围内最高稳定版

**环境求解**：先在活环境试错装通（装依赖/编译/起服务），全程留日志；
再蒸馏成 Dockerfile（不要盲写），`docker build` 干净构建 → 容器内复跑 PoC 必须同样触发。

## §4 验证链（四象限）

| | test_func（功能正常） | test_vuln（可被利用） |
|---|---|---|
| 漏洞版镜像 | PASS | 触发成功 |
| 修复版镜像 | PASS | 不触发 |
外加栈归因：崩溃/行为签名必须落在 CVE 描述的具体函数/文件上。

## §5 已知坑
- DinD 里 bind mount 路径由守护进程解析：容器内外路径必须**完全一致**
- 容器缺 unzip/tree 时先 `apt-get install -y`；`/shared` 是硬编码目录
- 批量队列脚本 `/workspace/datacon/run_batch.sh`（顺序跑，防共享目录冲突）
- 并行跑多条 CVE 时每条需要独立 src 副本（流水线用相对路径 `simulation_environments/`）
