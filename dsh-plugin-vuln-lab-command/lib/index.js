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
const STAGE_BUDGET_MIN = { Analyzer: 15, Generator: 15, Builder: 20, Validator: 15, Solver: 15, Patcher: 15, Critic: 12, Packager: 10 };
const HELPER_BUDGET_MIN = 5;   // 断点探测 / 续跑提取 / 收卷员 / 产物检查 / 产物复核
function stageBudgetMin(label) {
  if (/(（收卷）|产物检查|产物复核|（续跑）|^断点探测)/.test(label || '')) return HELPER_BUDGET_MIN;
  const key = Object.keys(STAGE_BUDGET_MIN).find((k) => (label || '').startsWith(k));
  return key ? STAGE_BUDGET_MIN[key] : HELPER_BUDGET_MIN;
}
const PIPELINE_BUDGET_MS = 60 * 60 * 1000; // 整条流水线墙钟上限（v2 含多轮 docker build + 四象限；重依赖项目单次 build 就要 3-5 分钟）
const USAGE = '用法: /vuln-lab CVE-YYYY-NNNNN [--v1]　—— v2（默认）：CVE-Factory 格式交付（Dockerfile+tests+solution+writeup）；--v1：旧版 flag 验证流程';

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
      result.rejectStage ? `- Critic 要求重做阶段：${result.rejectStage}` : '',
      gate.build_ok === false ? `- 构建失败：${(gate.build_tail ?? gate.error ?? '').slice(0, 400)}` : '',
      gate.vuln ? `- 漏洞版四象限：${quadRow(gate.vuln)}` : '',
      gate.fixed ? `- 修复版四象限：${quadRow(gate.fixed)}` : '',
      gate.solution_rc !== undefined ? `- solution.sh 退出码：${gate.solution_rc}` : '',
      result.notes ? `- 最后一轮 agent 备注：${String(result.notes).slice(0, 600)}` : '',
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
      `- Critic：${result.critic?.verdict ?? '?'}`,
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
      const parts = invocation.rawInput.trim().split(/\s+/);
      const cve = (parts[0] || '').toUpperCase();
      const useV1 = parts.includes('--v1');
      if (!CVE_RE.test(cve)) return { kind: 'error', text: USAGE };
      const pipe = useV1 ? PIPELINES.v1 : PIPELINES.v2;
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
              args: useV1 ? pipe.args(cve) : { ...pipe.args(cve), pkgDir: join(homedir(), 'vuln-lab', 'deliverables', cve) },
              parent: invocation.agent,
            });
            // 墙钟预算：DSH 没有子智能体步数上限，脚本沙箱也没有 timer，只能在 host 侧兜底。
            // 超时 → run.cancel() → 下方按 failed（而非 killed）结算，用户能区分"超时"与"手动 kill"。
            let timedOut = false;
            const budget = setTimeout(() => {
              timedOut = true;
              try { run.cancel(`流水线超过 ${PIPELINE_BUDGET_MS / 60000} 分钟预算，已取消`); } catch { /* already settled */ }
            }, PIPELINE_BUDGET_MS);
            // 阶段看门狗：订阅本 run 的 agent 起止事件，单个阶段超过自己的上限就取消（见 STAGE_BUDGET_MIN）
            let stageTimedOut = '';
            const stageTimers = new Map();
            const offStart = ctx.on('workflow/agent-start', (info, agent) => {
              if (!run || info?.id !== run.id || !agent) return;
              const min = stageBudgetMin(agent.label);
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
                  if (timedOut) return { status: 'failed', detail: `【vuln-lab 流水线超时】超过 ${PIPELINE_BUDGET_MS / 60000} 分钟预算被取消。已完成阶段的产物在 ${outDir}/，再执行一次 /vuln-lab ${cve} 会从断点续跑。请只把这句话转述给用户，不要自己做任何操作。` };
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
                `流水线已作为后台任务 ${jobId} 启动（v2：CVE-Factory 格式交付，预计 20–40 分钟，硬上限 60 分钟）。`,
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
            '- v2 流水线（CVE-Factory 格式交付）预计 20–40 分钟，硬上限 60 分钟。进度看侧栏「后台任务」；产物在 `~/vuln-lab/deliverables/' + cve + '/`（task.yaml / Dockerfile / tests/ / solution.sh / writeup.md）',
            '- 完成后结果会自动投递到本会话；中途要停：在后台任务面板里 kill 该任务',
          ].join('\n'),
        };
      } catch (e) {
        return { kind: 'error', text: `流水线启动失败：${e instanceof Error ? e.message : String(e)}` };
      }
    },
  }), 'vuln-lab command');
}
