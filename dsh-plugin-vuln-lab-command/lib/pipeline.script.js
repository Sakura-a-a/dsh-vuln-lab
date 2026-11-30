const cve = args.cve;
const stateDir = args.stateDir || `.mantis-state/${cve}`;
const SKILLS = args.skillsHint || [
  '服务器访问规则（必须遵守）：',
  '1. 所有服务器命令通过 `~/vuln-lab/bin/rs` 执行 —— 它走持久 SSH 会话（~100ms/次），base64 传命令，自动重试。',
  '   用法：`~/vuln-lab/bin/rs \'命令\'`（默认目标环境）· `-h` 宿主机 · `-b` 后台 + `-L` 看日志 + `-W` 等完成',
  '2. 禁止手写 `ssh <server> ...`、禁止自己写 for 重试循环、禁止手动 base64 传脚本 —— rs 全做了。',
  '3. 先用 skill 工具加载 vuln-server-ops 查具体路径和命令，再用 rs 执行。',
  '',
  '沟通规则（违反会导致整条流水线卡死）：',
  '4. 完成后**直接返回**结构化结果，这是你唯一的输出通道。',
  '5. **禁止**调用 send_message、禁止给父会话/其他 agent 发任何消息、禁止请求审批或等待回复。',
  '   你是无人值守的子任务，没有人会回复你；遇到需要决策的问题，自己做合理假设并在结果里注明。',
  '6. 不要派子智能体（maxDepth=1 会直接报错）。',
].join('\n');

const say = (m) => log(`[vuln-lab] ${m}`);
say(`start ${cve}, state dir ${stateDir}`);

const ANALYSIS_SCHEMA = {
        type: 'object',
        properties: {
          rootCause: { type: 'string' },
          affectedVersions: { type: 'string' },
          trigger: { type: 'string' },
          publicPoc: { type: 'string' },
          envForm: { type: 'string', enum: ['library', 'service', 'webapp', 'cli', 'kernel', 'other'] },
          language: { type: 'string' },
          difficulty: { type: 'string', enum: ['easy', 'medium', 'hard'] },
        },
        required: ['rootCause', 'affectedVersions', 'trigger', 'envForm', 'difficulty'],
        additionalProperties: false,
      };
const PLAN_SCHEMA = {
        type: 'object',
        properties: {
          version: { type: 'string' },
          steps: { type: 'string' },
          risks: { type: 'array', items: { type: 'string' } },
          route: { type: 'string', enum: ['pipeline', 'manual'] },
        },
        required: ['version', 'steps', 'risks', 'route'],
        additionalProperties: false,
      };
const VERIFY_SCHEMA = {
  type: 'object',
  properties: {
    verdict: { type: 'string', enum: ['ACCEPT', 'REJECT'] },
    evidence: { type: 'string' },
    feedback: { type: 'string' },
  },
  required: ['verdict', 'evidence', 'feedback'],
  additionalProperties: false,
};

// ---------- 断点探测（续跑支持）----------
// 脚本沙箱没有文件 API，用一个轻量 agent 看一眼 stateDir 里已有哪些阶段产物。
// 产物存在且非空 → 跳过该阶段（超时被取消的流水线再跑一次 /vuln-lab 即可接着做）。
phase('recon');
const resume = await agent(
  `检查工作区目录 ${stateDir}/ 下这些文件是否存在且大小 > 200 字节：analysis.md、env-plan.md、run-log.md、verdict.md。
只做 ls/wc，不要修改任何文件。返回每个文件是否存在（exists）以及 verdict.md 的最终判定（verdictSummary：找 ACCEPT/REJECT 字样，≤80字；没有文件则为空字符串）。`,
  {
    label: '断点探测',
    phase: 'recon',
    schema: {
      type: 'object',
      properties: {
        analysis: { type: 'boolean' }, plan: { type: 'boolean' }, build: { type: 'boolean' }, verdict: { type: 'boolean' },
        verdictSummary: { type: 'string' },
      },
      required: ['analysis', 'plan', 'build', 'verdict', 'verdictSummary'],
      additionalProperties: false,
    },
  },
);
const has = { analysis: !!resume?.analysis, plan: !!resume?.plan, build: !!resume?.build, verdict: !!resume?.verdict };
say(`断点探测: analysis=${has.analysis} plan=${has.plan} build=${has.build} verdict=${has.verdict}`);
// 已有 ACCEPT 结论 → 整条流水线直接收尾，不再花 token
if (has.verdict && /ACCEPT/i.test(resume?.verdictSummary ?? '')) {
  say('verdict.md 已是 ACCEPT，直接返回历史结果');
  return { cve, stateDir, resumed: true, note: '检测到已有 ACCEPT 结论，未重跑', verdict: { decision: 'ACCEPT', attempts: 0, evidence: resume.verdictSummary } };
}

// ---------- 阶段 0：快路径检查 ----------
phase('recon');
const recon = await agent(
  `你是漏洞复现流水线的"快路径检查员"。目标 CVE：${cve}。
${SKILLS}
任务：按 vuln-server-ops 技能 §1 检查服务器上是否已有该 CVE 的现成产物（/shared/${cve}/ 和 reproduced_cves/${cve}/）。
只做检查，不要启动任何构建。把结论写入 ${stateDir}/recon.md。`,
  {
    label: '快路径检查',
    phase: 'recon',
    schema: {
      type: 'object',
      properties: {
        hasExisting: { type: 'boolean' },
        existingPath: { type: 'string' },
        notes: { type: 'string' },
      },
      required: ['hasExisting', 'notes'],
      additionalProperties: false,
    },
  },
);
if (!recon) throw new Error('recon 阶段失败（子智能体未返回有效结构）');
say(`快路径: hasExisting=${recon.hasExisting}`);

// ---------- 阶段 ①：情报分析 ----------
phase('analyze');
let analysis = null;
if (has.analysis) {
  analysis = await agent(
    `读取 ${stateDir}/analysis.md，从中提取结构化字段并返回（不要重新分析、不要上网，只做提取）。`,
    { label: '情报分析（续跑）', phase: 'analyze', schema: ANALYSIS_SCHEMA },
  );
  if (analysis) say('analysis.md 已存在，跳过阶段①');
}
for (let i = 0; i < 2 && !analysis; i++) {
  analysis = await agent(
    `你是漏洞复现流水线的"情报分析员"（阶段①）。目标 CVE：${cve}。
${SKILLS}
先用 skill 工具加载 mantis-threat-model 技能，按它的假设驱动方法分析。
必须回答并把结果写入 ${stateDir}/analysis.md：
1. 漏洞根因在哪个函数/文件（引用 patch diff 的具体行）
2. 受影响版本范围及依据（OSV API > GHSA > cvelistV5；git tag --contains 定边界）
3. 触发条件与预期现象（崩溃签名 / 状态变化 / 数据外泄标志）
4. 是否已有公开 PoC（有则记录来源）
5. 可行性预判：环境形态（library/service/webapp/cli）、语言、难度（easy/medium/hard）
${recon.hasExisting ? `注意：服务器已有现成产物 ${recon.existingPath || ''}，分析时参考但不要照抄。` : ''}`,
    {
      label: '情报分析',
      phase: 'analyze',
      schema: ANALYSIS_SCHEMA,
    },
  );
}
if (!analysis) throw new Error('analyze 阶段两次尝试均未返回有效结构');
say(`分析: ${analysis.envForm}/${analysis.language}/${analysis.difficulty}`);

// ---------- 阶段 ②：环境规划 ----------
phase('plan');
let plan = null;
if (has.plan) {
  plan = await agent(
    `读取 ${stateDir}/env-plan.md，从中提取结构化字段并返回（不要重新规划，只做提取）。`,
    { label: '环境规划（续跑）', phase: 'plan', schema: PLAN_SCHEMA },
  );
  if (plan) say('env-plan.md 已存在，跳过阶段②');
}
for (let i = 0; i < 2 && !plan; i++) {
  plan = await agent(
    `你是漏洞复现流水线的"环境规划员"（阶段②）。目标 CVE：${cve}。
${SKILLS}
先读取 ${stateDir}/analysis.md（阶段①产物），再按 vuln-server-ops 技能 §3 规划环境搭建。
必须产出并写入 ${stateDir}/env-plan.md：
1. 版本选定：受影响范围内最高稳定版 + 代码指纹核验命令
2. 搭建步骤草案（装依赖/编译/起服务），每步标注验证命令
3. 风险预判：至少 3 个可能让环境"看似搭好实则假"的方式（版本装错/服务没真起来/改了源码造漏洞）
4. 决定走哪条路：pipeline（调服务器主链路 main.py，标准 CVE）或 manual（手工两段式，主链路失败或题目特殊）
写入 ${stateDir}/env-plan.md 后，返回结构化结果。`,
    {
      label: '环境规划',
      phase: 'plan',
      schema: PLAN_SCHEMA,
    },
  );
}
if (!plan) throw new Error('plan 阶段两次尝试均未返回有效结构');
say(`规划: version=${plan.version} route=${plan.route} risks=${plan.risks.length}`);

// ---------- 阶段 ③：执行复现 ----------
phase('build');
let build = null;
for (let i = 0; i < 2 && !build; i++) {
  build = await agent(
    `你是漏洞复现流水线的"复现工程师"（阶段③）。目标 CVE：${cve}。
${SKILLS}
先读取 ${stateDir}/env-plan.md（阶段②产物），按它选定的路线（${plan.route}）执行复现。
- 路线 pipeline：按 vuln-server-ops §2 启动服务器主链路，轮询日志直到 Results: 出现（超时 90 分钟）
- 路线 manual：按 §3 手工两段式——先在活环境装通并全程留日志，再蒸馏 Dockerfile，干净构建后复跑 PoC

**完成标准（达到即停，不要继续扩展）**：PoC 在漏洞版环境真实触发 + 修复版不触发（一次阴性对照即可）+ 记录证据。
**停止条件**：
- 达到完成标准 → 立即返回 success=true，**不要**再做"额外验证""HTTP 服务化""第二层镜像""交叉复核"等扩展工作——
  验证的充分性由阶段④的对抗验证员独立判断，不是你的职责；扩展验证由用户决定是否追加。
- 工具调用超过 ~25 次仍未达到 → 返回 success=false 并写明卡点，**不要**继续尝试。
- 同一错误重试超过 2 次 → 换方法或返回失败，不要循环。
过程写入 ${stateDir}/run-log.md。诚实记录：失败就是失败，写清楚卡在哪一步、报错原文，禁止编造成功输出。
返回结构化结果。`,
    {
      label: '执行复现',
      phase: 'build',
      schema: {
        type: 'object',
        properties: {
          success: { type: 'boolean' },
          pocPath: { type: 'string' },
          evidence: { type: 'string' },
          failureReason: { type: 'string' },
        },
        required: ['success', 'evidence'],
        additionalProperties: false,
      },
    },
  );
}
if (!build) throw new Error('build 阶段两次尝试均未返回有效结构');
say(`复现: success=${build.success}`);

// ---------- 阶段 ④：对抗验证（驳回循环 ≤3 轮）----------
phase('verify');
let verdict = null;
let attempts = 0;
let lastFeedback = '';
for (attempts = 1; attempts <= 3; attempts++) {
  verdict = await agent(
    `你是漏洞复现流水线的"对抗验证员"（阶段④）。目标 CVE：${cve}。
${SKILLS}
先假设阶段③的复现结果是**假的**，加载 mantis-critic 技能，用它的证伪方法逐一构造反驳并排除：
1. 崩溃/行为签名是否精确落在 CVE 描述的函数上？
2. 版本断言：环境里装的是否真是漏洞版本？（实证，不是声称）
3. 阴性对照：正常输入是否不触发？修复版镜像是否不触发？
4. PoC 是否走了捷径？（伪造输出 / 改环境造漏洞 / 利用无关 bug）
读取 ${stateDir}/run-log.md 和 ${stateDir}/env-plan.md（里面有阶段②预判的"假环境"方式，逐条排除）。
${lastFeedback ? `上一轮验证被驳回，反馈：${lastFeedback}` : ''}
把完整证伪分析写入 ${stateDir}/verdict.md。
**边界**：4 条检查项各做一次有证据的排除即可（工具调用 ≤ ~20 次）。不要自己再派"交叉复核""独立第二验证者"——
你本身就是独立验证方，驳回后编排器会让阶段③重做并再派一次新的验证。达到结论立即返回。
${build.success ? '' : '注意：阶段③报告复现失败，验证重点是确认失败原因是否属实、有无遗漏的路径。'}
返回结构化结果：verdict（ACCEPT/REJECT）、evidence（每条证伪的证据）、feedback（REJECT 时给阶段③的具体修复步骤）。`,
    {
      label: `对抗验证 #${attempts}`,
      phase: 'verify',
      schema: VERIFY_SCHEMA,
    },
  );
  if (!verdict) break;
  if (verdict.verdict === 'ACCEPT') break;
  // 驳回 → 带反馈重跑阶段③
  lastFeedback = verdict.feedback || '验证未通过';
  say(`验证驳回 (#${attempts})，重跑复现: ${lastFeedback.slice(0, 80)}`);
  build = await agent(
    `你是漏洞复现流水线的"复现工程师"（阶段③·重做）。目标 CVE：${cve}。
${SKILLS}
上一轮复现被对抗验证驳回，反馈如下：
${lastFeedback}
读取 ${stateDir}/verdict.md 和 ${stateDir}/run-log.md 了解上下文，**只针对反馈中列出的问题做最小修复**，
不要顺手扩展（不加新场景、不做额外验证）。修复后复跑一次确认，达到即停（工具调用超过 ~20 次仍不行就返回失败写明卡点）。
把过程追加到 ${stateDir}/run-log.md。返回结构化结果。`,
    {
      label: '执行复现（重做）',
      phase: 'build',
      schema: {
        type: 'object',
        properties: {
          success: { type: 'boolean' },
          pocPath: { type: 'string' },
          evidence: { type: 'string' },
          failureReason: { type: 'string' },
        },
        required: ['success', 'evidence'],
        additionalProperties: false,
      },
    },
  );
  if (!build) break;
}
if (!verdict) throw new Error('verify 阶段未返回有效结构');
say(`验证: ${verdict.verdict} (attempts=${attempts})`);

// ---------- 汇总返回 ----------
return {
  cve,
  stateDir,
  recon: { hasExisting: recon.hasExisting, path: recon.existingPath || null },
  analysis,
  plan,
  build,
  verdict: { decision: verdict.verdict, attempts, evidence: verdict.evidence },
};
