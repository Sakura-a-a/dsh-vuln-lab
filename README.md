# vuln-lab — DeepSeek Harness 的漏洞复现扩展

把 **CVE-GENIE**（[arXiv 2509.01835](https://arxiv.org/abs/2509.01835)）和 **Mantis** 的方法论装进 [DeepSeek Harness](https://github.com/deepseek-ai/deepseek-harness)，做成一个可开关、可卸载的插件：
给一个 CVE 编号，DSH 里的 agent 自己 ssh 到你的服务器，从零搭出漏洞环境、写 PoC、做对抗验证，产出可复现的证据链。

```
/vuln-lab CVE-2024-12720
   │  同秒返回：🚀 流水线已启动（后台任务）
   ▼
recon 弹药库检查 ──► analyze 情报分析 ──► plan 环境规划 ──► build 执行复现 ──► verify 对抗验证
  → recon.md          → analysis.md        → env-plan.md     → run-log.md+poc   → verdict.md
                                            ▲                                     │
                                            └──────── REJECT 带反馈重做 ◄──────────┘ (≤3 轮)
```

## 它解决什么

- **独立于 CVE-GENIE**：自己定位版本、搭环境、写测试、写补丁，不依赖任何外部复现工具
- **CVE-Factory 格式交付**：`task.yaml` / `Dockerfile` / `tests/{test_func,test_vuln,run-tests.sh}` / `solution.sh` / `writeup.md` / `logs/` / `trace/`（agent trace）
- **四象限差分验证（机器判定）**：漏洞版必须 `func PASS + vuln FAIL`，修复版必须 `func PASS + vuln PASS`——由服务器端 `quadrant.sh` 解析 `pytest -rA` 判定，不是 agent 自评
- **盲构建**：Builder 看不到 tests/ 和 fix.patch，防止它为通过测试"定制"环境
- **按需 Validator/Solver**：四象限不达标才唤醒 agent 修（各 ≤3 轮），不白烧 token
- **PoC 质量分级 P1–P5** + 24 类 CWE 的 payload 表与运行时判定标准（禁 `open().read()` 源码匹配冒充 PoC）
- **Critic 对抗审查**：四象限通过后再查"测试是否太松 / 补丁是否作弊 / 环境是否造假 / task.yaml 是否泄露 CVE"
- **断点续跑**：产物落盘，超时后再跑一次命令接着做
- **持久 SSH 会话**：内置 `rs` 助手（ControlMaster，~100ms/次）；远端命令分离执行 + 轮询取回——断连不丢、不重跑，退出码原样返回

```
/vuln-lab CVE-2024-4340
   │
   ▼
① Analyzer   → public.md / for_generator.md / for_builder.md
② Generator  → test_vuln.py（漏洞版 FAIL/修复版 PASS）+ test_func.py + run-tests.sh + fix.patch + task.yaml
③ Builder    → Dockerfile (+compose)         【盲构建】
     验收门 A ─ quadrant.sh --vuln-only ──► func 全 PASS + vuln 全 FAIL？否 → Validator（≤3）
④ Patcher    → solution.sh
     验收门 B ─ quadrant.sh ─────────────► 修复版 func 全 PASS + vuln 全 PASS？否 → Solver（≤3）
                                           Solver 判定是测试预期错了 → 回炉 Generator（1 次），重验 A/B
⑤ Critic     → verdict.md                   （对抗审查；REJECT → 按 rejectStage 回炉重做 ≤2 次，下游验收门重验，再审）
⑥ Packager   → writeup.md + 清单核对
   收尾（host，无模型）→ bin/export-trace.py 把各阶段子智能体的完整会话导出到 trace/
```

`--v1` 保留早期版本（调 CVE-GENIE 主链路 / 手工两段式 / flag 验证）作 fallback。

交付包 `~/vuln-lab/deliverables/<CVE>/`：

```
task.yaml  Dockerfile [docker-compose.yaml]  solution.sh
tests/{test_vuln.py, test_func.py, run-tests.sh, fix.patch}
logs/      服务器上的 build / pytest -rA / solution 日志（四象限数字的出处）
trace/     agent trace：README.md 索引 + NN-<阶段>.md 可读版 + raw/*.jsonl 原始事件
verdict.md  writeup.md  public.md  for_generator.md  for_builder.md
```

`trace/` 由 `bin/export-trace.py <CVE>` 从 DSH 会话文件确定性导出（提示词、每次工具调用及结果、结构化返回），流水线结束后自动执行；也可单独重跑。

## 安装

```bash
git clone https://github.com/Sakura-a-a/dsh-vuln-lab.git ~/vuln-lab
cp ~/vuln-lab/config.example.sh ~/vuln-lab/config.sh   # 填你的服务器 ssh 别名 / 容器 / 工作目录
bash ~/vuln-lab/install.sh
# 重启 DeepSeek Harness
```

前提：已装 DeepSeek Harness（`dsh` CLI + 桌面客户端）、`pnpm`、服务器能 `ssh <别名>` 免密登录。服务器上需已部署 CVE-GENIE（见 `skills/vuln-server-ops` 里的路径约定，都在 `VULNLAB_ROOT` 下）。

## 用法

1. 新会话 → 预设选 **「漏洞复现模式」** → 权限 **「完全权限」**（workflow 引擎硬要求）
2. 输入 `/vuln-lab CVE-YYYY-NNNNN`
3. 会话立刻出现在侧栏（标题 = CVE 编号），进度看侧栏「后台任务」，完成后结果自动投递到会话

可选项：`/vuln-lab CVE-YYYY-NNNNN --scale 1.5`（阶段上限整体放大，模型慢时用）、`--budget Builder=30,Critic=20`（单独调某阶段）、`--redo 2`（Critic 驳回最多回炉几次）。阶段上限也可以在 `config.sh` 里用 `VULNLAB_BUDGET_*` 固定下来（见 `config.example.sh`）。启动文案会列出本次生效的上限。

产物：`~/vuln-lab/deliverables/<CVE>/`（`--v1` 时是 `.mantis-state/<CVE>/`）；服务器上还有搭好的环境。

## 卸载

任选其一：
- **设置页** → 「漏洞复现扩展」 → 「卸载 vuln-lab」 → 确认 → 重启客户端
- `bash ~/vuln-lab/uninstall.sh`（加 `--purge` 连 `~/vuln-lab` 数据一起删）

卸载做什么：从 desktop profile 移除两个插件、删 `vuln-lab` profile、还原 `~/.ssh/config`（只删我们加的行）。**不碰**会话历史、`~/.dsh/skills`、`.mantis-state` 产物。所有改动先备份。

只想暂停技能、不卸载：设置页开关关掉即可（命令和预设会保留）。

## 目录

```
vuln-lab/
├── config.example.sh         # 服务器配置模板（复制为 config.sh）
├── install.sh / uninstall.sh # 一键安装 / 卸载，完全对称
├── bin/rs                    # 远程执行助手（持久会话；分离执行 + 轮询；-b/-W 后台任务）
├── bin/push-dir              # 本地目录 → 服务器（打包走 rs 的 stdin 通道）
├── bin/export-trace.py        # 子智能体会话 → trace/（agent trace）
├── bin/quadrant.sh           # 四象限执行器（服务器端跑：build → cp tests → pytest -rA → 解析 → JSON）
├── .dsh/skills/              # 12 个技能：cve-test-generator（测试写法/P1-P5/CWE 表）、vuln-env-build、vuln-server-ops、mantis-* ×9
└── dsh-plugin-vuln-lab/          # 插件 1：skill provider + 设置页开关
    dsh-plugin-vuln-lab-command/  # 插件 2：/vuln-lab 命令 + 流水线脚本 + 「漏洞复现模式」预设
```

## 安全说明（如实）

- 卸载路由有跨站栅栏（`Origin` / `Sec-Fetch-Site: cross-site` → 403），**能挡跨站网页，不挡本地进程**（curl 可伪造这些头）。能跑本地代码的攻击者本来就能直接删插件目录，这不是安全边界。
- 流水线子智能体在你的服务器上以 **完全权限** 跑命令（它要装依赖、编译、起服务）。请只对隔离的复现服务器用，别指向生产机。
- `config.sh` 含你的服务器别名和路径，已在 `.gitignore`。

## 实测记录（2026-12-01，DeepSeek V4.1 Flash，服务器 DinD）

| CVE | 类型 | 结果 | 备注 |
|---|---|---|---|
| CVE-2024-4340 sqlparse 递归 DoS | 库 / P3 | ✅ 一次通过 | 35 分钟，Critic ACCEPT |
| CVE-2024-12720 transformers Nougat ReDoS | 库 / P3 | ✅ | 首轮被 rs 重试风暴拖垮，修基础设施后续跑通过 |
| CVE-2024-4343 privateGPT 命令注入 | 服务 / P3 | ✅ | 重依赖镜像一次 build 3-5 分钟，续跑通过 |
| CVE-2024-12910 llama_index KnowledgeBaseWebReader 递归 DoS | 库 / P3 | ✅ 回炉后通过 | 首轮 Critic 驳回"假通过"（测试靠 `max_depth` 形参是否存在区分版本）；加了回炉机制后，经 Solver→Generator、Critic→Generator 两轮回炉，第 3 轮审查 ACCEPT：6 条漏洞测试失败原因全部是真实利用（965 次 new_page、RecursionError） |
| CVE-2024-39903 solara 静态文件路径穿越 | Web / P2 | ❌ 验收门 A | 8 个 PoC 只有 1 个在漏洞版触发 |

4/5 交付。失败的那条（39903）在交付包里保留了完整 trace（`deliverables/<CVE>/trace/`）；12910 的 trace 里能看到 Critic 驳回"假通过"、再经回炉被接受的全过程，值得看。

这一夜暴露并修掉的基础设施问题（都在 trace 里定位）：`rs` 把非零退出当连接失败重试并杀共享 master；`push-dir` 的 `$VULNLAB_ROOT` 被引号吃掉推错目录；`quadrant.sh` 只解析最后一个 pytest summary 段；agent 没用 `structured_output` 交卷被判失败；模型自己展开 `~` 写错目录；DSH 没有子智能体步数/时长上限（Builder 跑过 58 分钟 163 次调用）。对应的机制：分离执行 + 轮询、md5 校验、收卷员、绝对路径、产物检查两步复核、阶段看门狗。

## 已知限制

- 需要 DSH ≥ 0.2.2-rc（用了 `workflowEngine` / `jobs` / `commands` 服务和 `settings.section` 槽位）
- 单条流水线 20–40 分钟（视镜像构建重量）；模型越弱越慢。阶段看门狗保证单个阶段不会吃光全局预算；上限默认值是按 DeepSeek V4.1 Flash 估的，换模型请用 `--scale` 或 `VULNLAB_BUDGET_*` 调
- Critic 回炉最多 2 次（`--redo`），每次回炉都要重跑下游验收门，重依赖镜像会明显拉长总时间（总上限默认 120 分钟）
- 续跑（再执行一次命令）时验收门 A/B 一律**真跑一遍** `quadrant.sh` 重验（不读服务器上的旧结果——tests 可能已被重写），所以续跑至少要一次镜像构建的时间
- 客户端默认「标准」视图会折叠命令反馈——想看"已启动"文案：设置 → 通用设置 → 工具调用细节 → 「详细」
- `workflowEngine` 只在预设的 `delegation` 组内可用，所以命令必须挂在预设里（我们自带了预设声明）

## 致谢

CVE-GENIE（UCSB，CCS'26）、[CVE-Factory](https://github.com/livecvebench/CVE-Factory)（交付格式、盲构建/Validator 机制、P1-P5 分级与 CWE 参考，MIT）、Google Mantis（skills 方法论，Apache-2.0）、DeepSeek Harness 的插件机制。本仓库 MIT。
