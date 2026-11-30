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
import { createUserMessage } from '@deepseek-ai/dsh-llm';
import { PIPELINE_SCRIPT, PIPELINE_META } from './pipeline.js';

export const name = 'vuln-lab-command';
export const inject = ['commands', 'workflowEngine', 'jobs', 'agents'];

const CVE_RE = /^CVE-\d{4}-\d{4,}$/i;
const PIPELINE_BUDGET_MS = 25 * 60 * 1000; // 整条流水线墙钟上限（含驳回重做轮次）
const USAGE = '用法: /vuln-lab CVE-YYYY-NNNNN　—— 启动四阶段复现流水线（情报分析→环境规划→执行复现→对抗验证）';

function summarize(result, cve) {
  // 续跑分支只返回 { cve, stateDir, resumed, note, verdict }，没有 analysis/plan/build —— 单独渲染，别显示成 "?" / "未成功"
  if (result?.resumed) {
    return [
      `## vuln-lab 流水线结果：${cve}（断点续跑）`,
      '',
      `- ${result.note ?? '检测到已有结论，未重跑'}`,
      `- 对抗验证：${result.verdict?.decision === 'ACCEPT' ? '✅ ACCEPT' : result.verdict?.decision === 'REJECT' ? '❌ REJECT' : '⚠️ ' + (result.verdict?.decision ?? '未知')}`,
      result.verdict?.evidence ? `- 证据摘要：${result.verdict.evidence}` : '',
      '',
      `产物目录：${result.stateDir ?? `.mantis-state/${cve}`}（完整过程见 recon.md / analysis.md / env-plan.md / run-log.md / verdict.md）`,
    ].filter(Boolean).join('\n');
  }
  const v = result?.verdict ?? {};
  const b = result?.build ?? {};
  const a = result?.analysis ?? {};
  const lines = [
    `## vuln-lab 流水线结果：${cve}`,
    '',
    `- 环境形态：${a.envForm ?? '?'} / ${a.language ?? '?'} / 难度 ${a.difficulty ?? '?'}`,
    `- 规划：版本 ${result?.plan?.version ?? '?'}，路线 ${result?.plan?.route ?? '?'}`,
    `- 复现：${b.success ? '✅ 成功' : '❌ 未成功'}${b.pocPath ? `，PoC: ${b.pocPath}` : ''}${b.failureReason ? `，原因: ${b.failureReason}` : ''}`,
    `- 对抗验证：${v.decision === 'ACCEPT' ? '✅ ACCEPT' : '❌ REJECT'}（${v.attempts ?? '?'} 轮）`,
    '',
    '### 验证证据',
    v.evidence || '（无）',
    '',
    `产物目录：${result?.stateDir ?? `.mantis-state/${cve}`}（recon.md / analysis.md / env-plan.md / run-log.md / verdict.md）`,
  ];
  return lines.join('\n');
}

export function apply(ctx) {
  ctx.effect(() => ctx.commands.register({
    name: 'vuln-lab',
    description: '启动漏洞复现四阶段流水线（情报分析→环境规划→执行复现→对抗验证）',
    input: { hint: 'CVE-YYYY-NNNNN' },
    handler: async (invocation) => {
      const cve = invocation.rawInput.trim().toUpperCase();
      if (!CVE_RE.test(cve)) return { kind: 'error', text: USAGE };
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
              script: PIPELINE_SCRIPT,
              meta: { ...PIPELINE_META, name: `vuln-lab-${cve.toLowerCase()}` },
              args: { cve, stateDir: `.mantis-state/${cve}` },
              parent: invocation.agent,
            });
            // 墙钟预算：DSH 没有子智能体步数上限，脚本沙箱也没有 timer，只能在 host 侧兜底。
            // 超时 → run.cancel() → 下方按 failed（而非 killed）结算，用户能区分"超时"与"手动 kill"。
            let timedOut = false;
            const budget = setTimeout(() => {
              timedOut = true;
              try { run.cancel(`流水线超过 ${PIPELINE_BUDGET_MS / 60000} 分钟预算，已取消`); } catch { /* already settled */ }
            }, PIPELINE_BUDGET_MS);
            return {
              cancel: (reason) => run.cancel(reason ?? 'vuln-lab job killed'),
              done: run.result.then(async (result) => {
                clearTimeout(budget);
                try { await run.dispose(); } catch { /* ignore dispose failure */ }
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
                    ].join('\n'),
                  };
                }
                if (result.stopReason === 'cancelled') {
                  if (timedOut) return { status: 'failed', detail: `【vuln-lab 流水线超时】超过 ${PIPELINE_BUDGET_MS / 60000} 分钟预算被取消。已完成阶段的产物在 .mantis-state/${cve}/，再执行一次 /vuln-lab ${cve} 会从断点续跑。请只把这句话转述给用户，不要自己做任何操作。` };
                  return { status: 'killed' };
                }
                // WorkflowResult.error 是 string（不是 Error 对象）；stopReason 只有 completed/cancelled/error 三种
                return { status: 'failed', detail: `【vuln-lab 流水线失败】${result.error || '引擎未提供错误信息（stopReason=' + result.stopReason + '）'}。阶段产物在 .mantis-state/${cve}/，再执行一次 /vuln-lab ${cve} 会从断点续跑。请只转述，不要自己做任何操作。` };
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
                `流水线已作为后台任务 ${jobId} 启动（预计 10–15 分钟，硬上限 25 分钟）。`,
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
            '- 预计 10–15 分钟（硬上限 25 分钟，超时自动取消并保留已完成阶段）。进度看侧栏「后台任务」，或查看工作区 `.mantis-state/' + cve + '/` 下的阶段产物',
            '- 完成后结果会自动投递到本会话；中途要停：在后台任务面板里 kill 该任务',
          ].join('\n'),
        };
      } catch (e) {
        return { kind: 'error', text: `流水线启动失败：${e instanceof Error ? e.message : String(e)}` };
      }
    },
  }), 'vuln-lab command');
}
