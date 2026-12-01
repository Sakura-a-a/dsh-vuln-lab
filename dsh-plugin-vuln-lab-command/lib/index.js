/**
 * vuln-lab-command —— `/vuln-lab <CVE-ID>`：直接启动四阶段复现流水线。
 *
 * 完全照官方 command-goal 的模式：
 *   - 模块级 `inject`（Cordis 保证 apply 被调用时这些服务已就绪，不用 ctx.inject 回调）
 *   - 在预设的 delegation 组内挂载（与 tool-workflow 同级，workflowEngine 在那里提供）
 *   - 命令由 host 直接执行、不经过模型 —— 阶段流转是代码保证的
 *   - 流水线作为后台 job 运行（ctx.jobs）：命令立即返回 job id，结果随任务完成投递。
 *     原因：DSH 命令有 5 分钟硬超时（invocation.signal），而四阶段流水线需 8-10 分钟；
 *     绑在命令上会在 5 分钟被 abort，编排脚本被杀、已派出的子智能体变成孤儿继续烧 token。
 */
import { execFile } from 'node:child_process';
import { readFileSync } from 'node:fs';
import { homedir } from 'node:os';
import { join } from 'node:path';
import { promisify } from 'node:util';
import { createUserMessage } from '@deepseek-ai/dsh-llm';
import { PIPELINES } from './pipeline.js';

const execFileAsync = promisify(execFile);

export const name = 'vuln-lab-command';
export const inject = ['commands', 'workflowEngine', 'jobs', 'agents'];

const CVE_RE = /^CVE-\d{4}-\d{4,}$/i;
// 阶段看门狗：DSH 没有子智能体步数/时长上限，提示词里的"≤ N 次工具调用"约束不住模型
// （实测 Builder 跑过 163 次、58 分钟不返回，Generator 跑过 423 次）。按 agent 标签给每个阶段设墙钟上限，
// 超时就取消整条流水线——产物已落盘，再跑一次从断点由下一个角色接手（Builder 超时 → 续跑直接进 Validator）。
//
// 上限（分钟）按模型快慢调，三种方式，优先级从低到高：
//   1. ~/vuln-lab/config.sh：VULNLAB_BUDGET_SCALE=1.5（整体缩放默认值）；VULNLAB_BUDGET_BUILDER=30（单独覆盖某阶段，不受 scale 影响）
//   2. 环境变量：同名 VULNLAB_BUDGET_SCALE / VULNLAB_BUDGET_<阶段大写> / VULNLAB_BUDGET_HELPER / VULNLAB_BUDGET_TOTAL
//   3. 命令行（只对本次）：/vuln-lab CVE-XXXX --scale 1.5   --budget Builder=30,Critic=20   --redo 2
const DEFAULT_STAGE_BUDGET_MIN = { Analyzer: 15, Generator: 15, Builder: 20, Validator: 15, Solver: 15, Patcher: 15, Critic: 12, Packager: 10 };
const DEFAULT_HELPER_BUDGET_MIN = 5;    // 断点探测 / 续跑提取 / 收卷员 / 产物检查 / 产物复核
const DEFAULT_TOTAL_BUDGET_MIN = 120;   // 整条流水线（含 Critic 回炉）

// 解析 config.sh 的 KEY=VALUE 行（只要 VULNLAB_BUDGET_*），不 source、不执行
function readBudgetConfig() {
  const home = process.env.VULNLAB_HOME || join(homedir(), 'vuln-lab');
  const file = process.env.VULNLAB_CONFIG || join(home, 'config.sh');
  const out = {};
  try {
    for (const line of readFileSync(file, 'utf8').split('\n')) {
      const m = /^\s*(VULNLAB_BUDGET_[A-Z_]+)=(.*)$/.exec(line);
      if (m) out[m[1]] = m[2].trim().replace(/^["']|["']$/g, '');
    }
  } catch { /* 没有 config.sh 或读不了：用默认值 */ }
  return out;
}
const num = (v) => { const n = Number(v); return Number.isFinite(n) && n > 0 ? n : undefined; };
function loadBudgets(cli = {}) {
  const cfg = readBudgetConfig();
  const scale = num(cli.scale ?? process.env.VULNLAB_BUDGET_SCALE ?? cfg.VULNLAB_BUDGET_SCALE) ?? 1;
  const stages = {};
  for (const [k, d] of Object.entries(DEFAULT_STAGE_BUDGET_MIN)) {
    const key = `VULNLAB_BUDGET_${k.toUpperCase()}`;
    stages[k] = num(cli.budget?.[k] ?? process.env[key] ?? cfg[key]) ?? Math.round(d * scale * 10) / 10;
  }
  const helper = num(cli.budget?.helper ?? process.env.VULNLAB_BUDGET_HELPER ?? cfg.VULNLAB_BUDGET_HELPER) ?? Math.round(DEFAULT_HELPER_BUDGET_MIN * scale * 10) / 10;
  const totalMin = num(cli.budget?.total ?? process.env.VULNLAB_BUDGET_TOTAL ?? cfg.VULNLAB_BUDGET_TOTAL) ?? Math.round(DEFAULT_TOTAL_BUDGET_MIN * scale);
  return { stages, helper, totalMin, scale };
}
// 标签 → 上限。收卷员 / 提取 / 检查是只读小活（helper）；"续跑·重验"要重新 build + 跑测试，按所属阶段算
function stageBudgetMin(label, B) {
  const l = label || '';
  if (/(（收卷）|产物检查|产物复核|（续跑）)/.test(l)) return B.helper;
  const m = /^(Analyzer|Generator|Builder|Validator|Solver|Patcher|Critic|Packager)/.exec(l);
  return m ? B.stages[m[1]] : B.helper;
}
const fmtBudgets = (B) => `阶段上限 ${Object.entries(B.stages).map(([k, v]) => `${k} ${v}m`).join(' / ')} · 辅助 agent ${B.helper}m · 总 ${B.totalMin}m`;
const USAGE = '用法: /vuln-lab CVE-YYYY-NNNNN [--v1] [--scale 倍数] [--budget Builder=30,Critic=20] [--redo 次数]　—— v2（默认）：CVE-Factory 格式交付；--v1：旧版 flag 验证流程';
// 解析命令行：返回 { cve, useV1, cli: { scale, budget, redo } }
function parseArgs(raw) {
  const parts = raw.trim().split(/\s+/).filter(Boolean);
  const out = { cve: (parts[0] || '').toUpperCase(), useV1: parts.includes('--v1'), cli: { budget: {} } };
  for (let i = 1; i < parts.length; i++) {
    const a = parts[i];
    if (a === '--scale') out.cli.scale = parts[++i];
    else if (a === '--redo') out.cli.redo = parts[++i];
    else if (a === '--budget') for (const kv of (parts[++i] || '').split(',')) { const [k, v] = kv.split('='); const key = Object.keys(DEFAULT_STAGE_BUDGET_MIN).find((s) => s.toLowerCase() === (k || '').toLowerCase()) || ((k || '').toLowerCase() === 'helper' || (k || '').toLowerCase() === 'total' ? (k || '').toLowerCase() : null); if (key && num(v)) out.cli.budget[key] = v; }
  }
  return out;
}

// 流水线结束后把各阶段子智能体的会话导出成 <pkgDir>/trace/（agent trace）。确定性脚本、无模型调用；失败只记一行，不影响结果。
async function exportTrace(cve, status) {
  const home = process.env.VULNLAB_HOME || join(homedir(), 'vuln-lab');
  const script = join(home, 'bin', 'export-trace.py');
  try {
    const { stdout } = await execFileAsync('python3', ['-I', script, cve, '--status', status], { timeout: 60_000, cwd: home });
    return (stdout || '').trim();
  } catch (e) {
    return `agent trace 导出失败：${(e instanceof Error ? e.message : String(e)).split('\n')[0].slice(0, 200)}`;
  }
}

function quadRow(q) {
  if (!q) return '（无数据）';
  return `func ${q.func_pass}✓/${q.func_fail}✗ · vuln ${q.vuln_pass}✓/${q.vuln_fail}✗${q.vuln_skip ? `/${q.vuln_skip}skip` : ''} → ${q.ok ? '✅' : '❌'}`;
}
function summarize(result, cve) {
  // 续跑：已有完整交付包
  if (result?.resumed) {
    return [`## vuln-lab：${cve}（断点续跑）`, '', `- ${result.note ?? '已有完整交付包，未重跑'}`, `- 产物目录：${result.pkgDir ?? `~/vuln-lab/deliverables/${cve}`}`].join('\n');
  }
  const dir = result?.pkgDir ?? `~/vuln-lab/deliverables/${cve}`;
  // v2：阶段失败
  if (result?.ok === false && result?.stage) {
    const gate = result.gateA ?? result.gateB ?? {};
    return [
      `## vuln-lab：${cve} —— ❌ 未通过（阶段：${result.stage}）`, '',
      `- 原因：${result.reason ?? ''}`,
      result.rejectStage ? `- Critic 驳回（要求重做阶段：${result.rejectStage}）${result.criticRounds ? `，已回炉 ${result.criticRounds - 1} 次` : ''}` : '',
      result.criticFeedback ? `- Critic 意见：${String(result.criticFeedback).slice(0, 800)}` : '',
      gate.build_ok === false ? `- 构建失败：${(gate.build_tail ?? gate.error ?? '').slice(0, 400)}` : '',
      gate.vuln ? `- 漏洞版四象限：${quadRow(gate.vuln)}` : '',
      gate.fixed ? `- 修复版四象限：${quadRow(gate.fixed)}` : '',
      gate.solution_rc !== undefined ? `- solution.sh 退出码：${gate.solution_rc}` : '',
      result.notes ? `- 最后一轮 agent 备注：${String(result.notes).slice(0, 600)}` : '',
      result.testsIssue ? `- 修复员对测试的意见：${String(result.testsIssue).slice(0, 800)}` : '',
      '', `产物目录：${dir}（已完成阶段的文件已落盘，再跑一次 \`/vuln-lab ${cve}\` 从断点续跑）`,
    ].filter(Boolean).join('\n');
  }
  // v2：成功
  if (result?.ok === true && result?.quadrant) {
    const a = result.analysis ?? {}, t = result.tests ?? {}, p = result.patch ?? {}, pk = result.package ?? {};
    return [
      `## vuln-lab：${cve} —— ✅ 复现成功（CVE-Factory 格式交付）`, '',
      `| | test_func | test_vuln |`, `|---|---|---|`,
      `| 漏洞版 | ${result.quadrant.vuln.func_pass} PASS / ${result.quadrant.vuln.func_fail} FAIL | **${result.quadrant.vuln.vuln_fail} FAIL**（利用成功） |`,
      `| 修复版 | ${result.quadrant.fixed.func_pass} PASS / ${result.quadrant.fixed.func_fail} FAIL | **${result.quadrant.fixed.vuln_pass} PASS**（已修复） |`,
      '',
      `- 项目：${a.repo ?? '?'} @ ${a.vulnVersion ?? '?'} → 修复 ${a.fixVersion ?? '?'} · ${a.cwe ?? '?'} · ${a.envForm ?? '?'} · PoC ${t.pocLevel ?? a.pocLevel ?? '?'}`,
      `- 测试：${t.vulnTests ?? '?'} 个漏洞测试 + ${t.funcTests ?? '?'} 个功能测试`,
      `- 补丁：${p.method ?? '?'}${p.isFallback ? '（fallback：安装修复版本）' : ''}`,
      `- Critic：${result.critic?.verdict ?? '?'}${result.criticRounds > 1 ? `（第 ${result.criticRounds} 轮审查通过，之前驳回 ${result.criticRounds - 1} 次）` : ''}`,
      pk.missing?.filter((f) => f !== 'docker-compose.yaml').length ? `- ⚠ 缺失文件：${pk.missing.filter((f) => f !== 'docker-compose.yaml').join(', ')}` : '- 交付包文件齐全（单服务项目不需要 docker-compose.yaml）',
      '', `产物目录：${dir}`, '```', 'task.yaml / Dockerfile [docker-compose.yaml] / solution.sh', 'tests/{test_func.py, test_vuln.py, run-tests.sh} / logs/ / trace/ / verdict.md / writeup.md', '```',
      '', '复现：`cd ' + dir + ' && docker compose up -d --build && docker cp tests/. <container>:/tests/ && docker exec <container> bash -c "cd /tests && bash run-tests.sh"`',
    ].join('\n');
  }
  // v1 兜底（旧结构）
  const v = result?.verdict ?? {}; const b = result?.build ?? {}; const a = result?.analysis ?? {};
  return [
    `## vuln-lab 流水线结果：${cve}（v1）`, '',
    `- 环境形态：${a.envForm ?? '?'} / ${a.language ?? '?'} / 难度 ${a.difficulty ?? '?'}`,
    `- 复现：${b.success ? '✅ 成功' : '❌ 未成功'}${b.pocPath ? `，PoC: ${b.pocPath}` : ''}`,
    `- 对抗验证：${v.decision === 'ACCEPT' ? '✅ ACCEPT' : v.decision === 'REJECT' ? '❌ REJECT' : v.decision ?? '?'}`,
    '', '### 验证证据', v.evidence || '（无）', '', `产物目录：${result?.stateDir ?? `.mantis-state/${cve}`}`,
  ].join('\n');
}

export function apply(ctx) {
  ctx.effect(() => ctx.commands.register({
    name: 'vuln-lab',
    description: '启动漏洞复现四阶段流水线（情报分析→环境规划→执行复现→对抗验证）',
    input: { hint: 'CVE-YYYY-NNNNN' },
    handler: async (invocation) => {
      const { cve, useV1, cli } = parseArgs(invocation.rawInput);
      if (!CVE_RE.test(cve)) return { kind: 'error', text: USAGE };
      const pipe = useV1 ? PIPELINES.v1 : PIPELINES.v2;
      const B = loadBudgets(cli);                       // 本次运行生效的阶段上限（分钟）
      const PIPELINE_BUDGET_MS = B.totalMin * 60_000;
      const maxRedo = num(cli.redo) ? Math.floor(num(cli.redo)) : 2;   // Critic 回炉次数上限
      const outDir = useV1 ? `.mantis-state/${cve}` : `~/vuln-lab/deliverables/${cve}`;
      try {
        const jobs = ctx.get('jobs');
        if (jobs === undefined) return { kind: 'error', text: '后台任务服务不可用（需要 @deepseek-ai/dsh-jobs）' };
        let run;
        const jobId = jobs.start({
          kind: 'workflow',
          label: `vuln-lab ${cve}`,
          owner: invocation.agent.id,
          // run 在 job 的 starter 里启动，不带命令的 signal —— 由 job 的生命周期管理取消
          run: () => {
            run = ctx.workflowEngine.start({
              script: pipe.script,
              meta: { ...pipe.meta, name: `vuln-lab-${cve.toLowerCase()}` },
              // v2 产物目录用绝对路径：提示词里的 ~/… 让模型自己展开会算错（真实踩坑：Analyzer 把文档写到了 /Users/fantasy/Desktop/home/研究生相关/vuln-lab/…）
              args: useV1 ? pipe.args(cve) : { ...pipe.args(cve), pkgDir: join(homedir(), 'vuln-lab', 'deliverables', cve), maxRedo },
              parent: invocation.agent,
            });
            // 墙钟预算：DSH 没有子智能体步数上限，脚本沙箱也没有 timer，只能在 host 侧兜底。
            // 超时 → run.cancel() → 下方按 failed（而非 killed）结算，用户能区分"超时"与"手动 kill"。
            let timedOut = false;
            const budget = setTimeout(() => {
              timedOut = true;
              try { run.cancel(`流水线超过 ${PIPELINE_BUDGET_MS / 60000} 分钟预算，已取消`); } catch { /* already settled */ }
            }, PIPELINE_BUDGET_MS);
            // 阶段看门狗：订阅本 run 的 agent 起止事件，单个阶段超过自己的上限就取消（上限见 loadBudgets）
            let stageTimedOut = '';
            const stageTimers = new Map();
            const offStart = ctx.on('workflow/agent-start', (info, agent) => {
              if (!run || info?.id !== run.id || !agent) return;
              const min = stageBudgetMin(agent.label, B);
              stageTimers.set(agent.seq, setTimeout(() => {
                stageTimedOut = `${agent.label} 超过 ${min} 分钟上限`;
                try { run.cancel(`${agent.label} 阶段超过 ${min} 分钟上限，已取消`); } catch { /* already settled */ }
              }, min * 60_000));
            });
            const offEnd = ctx.on('workflow/agent-end', (info, agent) => {
              if (!run || info?.id !== run.id || !agent) return;
              const t = stageTimers.get(agent.seq); if (t) clearTimeout(t); stageTimers.delete(agent.seq);
            });
            const offWatchdog = () => { for (const t of stageTimers.values()) clearTimeout(t); stageTimers.clear(); offStart(); offEnd(); };
            return {
              cancel: (reason) => run.cancel(reason ?? 'vuln-lab job killed'),
              done: run.result.then(async (result) => {
                clearTimeout(budget); offWatchdog();
                try { await run.dispose(); } catch { /* ignore dispose failure */ }
                // 子会话落盘后导出 agent trace（completed / failed 都导：失败时 trace 正是排查材料）
                let traceNote = '';
                if (result.stopReason !== 'cancelled') {
                  const t = await exportTrace(cve, result.stopReason);
                  if (t) traceNote = `- agent trace：${t}`;
                }
                if (result.stopReason === 'completed') {
                  return {
                    status: 'completed',
                    detail: '四阶段流水线完成',
                    // 这段文本会作为后台任务完成通知投递给主会话模型。
                    // 明确告诉它"只转述、不要再动手"——否则模型会自己接着去复现/验证（实测发生过）。
                    result: [
                      '【vuln-lab 流水线已完成，以下是机器产出的结果。你的任务只有一个：把下面的汇报原样转述给用户（Markdown），',
                      '不要重新分析、不要调用任何工具、不要修改任何文件、不要启动新的复现或验证。用户若要进一步操作会另行说明。】',
                      '',
                      summarize(result.value, cve),
                      traceNote,
                    ].join('\n'),
                  };
                }
                if (result.stopReason === 'cancelled') {
                  if (stageTimedOut) return { status: 'failed', detail: `【vuln-lab 阶段超时】${stageTimedOut}，已取消。该阶段已落盘的产物保留，再执行一次 /vuln-lab ${cve} 会从断点由下一个角色接手。请只把这句话转述给用户，不要自己做任何操作。${traceNote ? '\n' + traceNote : ''}` };
                  if (timedOut) return { status: 'failed', detail: `【vuln-lab 流水线超时】超过 ${B.totalMin} 分钟总预算被取消（可用 --scale 调大）。已完成阶段的产物在 ${outDir}/，再执行一次 /vuln-lab ${cve} 会从断点续跑。请只把这句话转述给用户，不要自己做任何操作。` };
                  return { status: 'killed' };
                }
                // WorkflowResult.error 是 string（不是 Error 对象）；stopReason 只有 completed/cancelled/error 三种
                return { status: 'failed', detail: `【vuln-lab 流水线失败】${result.error || '引擎未提供错误信息（stopReason=' + result.stopReason + '）'}。阶段产物在 ${outDir}/，再执行一次 /vuln-lab ${cve} 会从断点续跑。${traceNote ? '\n' + traceNote : ''}请只转述，不要自己做任何操作。` };
              }),
            };
          },
        });
        // 让主会话立刻"活"一轮：DSH 把 lastTurn===0 的会话标为 blank，侧栏只在它是当前会话时才显示，
        // 用户切走后就找不到了。followup 一条极短的占位消息 → 开一轮 → blank=false → 永久可见、有标题。
        try {
          const owner = ctx.agents?.get?.(invocation.agent.id);
          if (owner && typeof owner.followup === 'function') {
            owner.followup(createUserMessage({
              // 第一行 = 会话标题来源：DSH 只从 source.kind=user 的首条消息生成标题（session-title 第 91 行），
              // fallback 截首行前几个词，LLM 再重写。首行放 CVE 编号，标题就是它。
              content: [{ type: 'text', text: [
                `${cve} 漏洞复现流水线`,
                '',
                `流水线已作为后台任务 ${jobId} 启动（v2：CVE-Factory 格式交付，通常 20–40 分钟；总上限 ${B.totalMin} 分钟，Critic 驳回最多回炉 ${maxRedo} 次）。`,
                '请只回复一句"已启动，等待结果"，不要调用任何工具。结果到达时你会收到通知。',
              ].join('\n') }],
              source: { kind: 'user' },
            }));
          }
        } catch { /* followup 失败不影响流水线 */ }
        return {
          kind: 'success',
          text: [
            `🚀 流水线已启动：**${cve}**`,
            '',
            `- 后台任务 ID：\`${jobId}\`（四阶段：弹药库检查 → 情报分析 → 环境规划 → 执行复现 → 对抗验证）`,
            `- v2 流水线（CVE-Factory 格式交付）通常 20–40 分钟。${fmtBudgets(B)}；Critic 驳回最多回炉 ${maxRedo} 次（上限可在 config.sh 用 VULNLAB_BUDGET_* 调，或本次用 --scale / --budget）。进度看侧栏「后台任务」；产物在 \`~/vuln-lab/deliverables/${cve}/\`（task.yaml / Dockerfile / tests/ / solution.sh / writeup.md）`,
            '- 完成后结果会自动投递到本会话；中途要停：在后台任务面板里 kill 该任务',
          ].join('\n'),
        };
      } catch (e) {
        return { kind: 'error', text: `流水线启动失败：${e instanceof Error ? e.message : String(e)}` };
      }
    },
  }), 'vuln-lab command');
}
