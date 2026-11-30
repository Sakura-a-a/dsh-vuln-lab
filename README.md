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

- **代码编排，不靠模型自觉**：四阶段由 JS 流水线驱动，每个阶段是独立的子智能体，必须返回 JSON Schema 校验过的结构化结果
- **断点续跑**：产物落盘 `.mantis-state/<CVE>/`，超时后再跑一次命令接着做；已有 ACCEPT 结论则 1 次探测直接返回
- **收敛控制**：每阶段有完成标准 + 工具调用上限；整条流水线 25 分钟墙钟；子智能体禁止 `send_message` 拉主模型下水
- **持久 SSH 会话**：内置 `rs` 助手（ControlMaster，~100ms/次），agent 不再手写 ssh 重试循环
- **可开关、可卸载**：设置页一个开关；不要了点「卸载」或跑脚本，DSH 恢复原状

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

产物：`.mantis-state/<CVE>/` 下五个 md + PoC；在服务器上还有搭好的环境。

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
├── bin/rs                    # 远程执行助手（持久会话 + base64 + 自动重试 + 后台任务）
├── .dsh/skills/              # 11 个技能：vuln-env-build（编排）、vuln-server-ops（服务器手册）、mantis-* ×9
└── dsh-plugin-vuln-lab/          # 插件 1：skill provider + 设置页开关
    dsh-plugin-vuln-lab-command/  # 插件 2：/vuln-lab 命令 + 流水线脚本 + 「漏洞复现模式」预设
```

## 安全说明（如实）

- 卸载路由有跨站栅栏（`Origin` / `Sec-Fetch-Site: cross-site` → 403），**能挡跨站网页，不挡本地进程**（curl 可伪造这些头）。能跑本地代码的攻击者本来就能直接删插件目录，这不是安全边界。
- 流水线子智能体在你的服务器上以 **完全权限** 跑命令（它要装依赖、编译、起服务）。请只对隔离的复现服务器用，别指向生产机。
- `config.sh` 含你的服务器别名和路径，已在 `.gitignore`。

## 已知限制

- 需要 DSH ≥ 0.2.2-rc（用了 `workflowEngine` / `jobs` / `commands` 服务和 `settings.section` 槽位）
- 单条流水线 10–15 分钟（首跑）；模型越弱越慢
- 客户端默认「标准」视图会折叠命令反馈——想看"已启动"文案：设置 → 通用设置 → 工具调用细节 → 「详细」
- `workflowEngine` 只在预设的 `delegation` 组内可用，所以命令必须挂在预设里（我们自带了预设声明）

## 致谢

CVE-GENIE（UCSB，CCS'26）、Google Mantis（skills 方法论，Apache-2.0）、DeepSeek Harness 的插件机制。本仓库 MIT。
