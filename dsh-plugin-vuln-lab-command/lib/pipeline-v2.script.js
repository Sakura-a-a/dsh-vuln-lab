/**
 * vuln-lab 编排脚本 v2 —— 独立于 CVE-GENIE 的 CVE-Factory 格式复现流水线。
 *
 * 在 DSH workflow 引擎里运行（纯 JS，无文件 API，只有 agent()/phase()/log()/args）。
 * 六阶段，产物写入 args.pkgDir（默认 ~/vuln-lab/deliverables/<CVE>）：
 *
 *   ① Analyzer   → public.md / for_generator.md / for_builder.md（分层情报；Builder 只看 for_builder）
 *   ② Generator  → tests/{test_vuln,test_func,run-tests.sh} + tests/fix.patch + task.yaml
 *   ③ Builder    → Dockerfile (+compose) + task-deps/      【盲构建：不看 tests/ 和 fix.patch】
 *        验收门 A（代码判定 quadrant.sh --vuln-only）：func 全 PASS + vuln 全 FAIL；不达标 → Validator（≤3 轮）
 *   ④ Patcher    → solution.sh（基于 tests/fix.patch）
 *        验收门 B（代码判定 quadrant.sh）：修复版 func 全 PASS + vuln 全 PASS；不达标 → Solver（≤3 轮）
 *   ⑤ Critic     → verdict.md（对抗审查：测试太松 / 静态分析冒充 PoC / 补丁作弊 / 环境造假 / 数据泄露）
 *        REJECT → 按 rejectStage 回炉重做对应阶段（≤ args.maxRedo 次，默认 2），下游验收门全部重验，再审
 *   ⑥ Packager   → writeup.md + 清单核对
 *
 * 吸收自 CVE-Factory 的机制：盲构建、按需 Validator/Solver、pytest -rA 机器解析、P1-P5 PoC 分级。
 * 所有四象限判定由服务器端 quadrant.sh（确定性脚本）完成，agent 只负责转述 JSON。
 */

// ---------- Schemas（必须在首次使用之前定义）----------
const ANALYSIS_SCHEMA = {
  type: 'object',
  properties: {
    repo: { type: 'string' }, vulnVersion: { type: 'string' }, fixVersion: { type: 'string' }, fixSha: { type: 'string' },
    cwe: { type: 'string' }, envForm: { type: 'string', enum: ['library', 'service', 'webapp', 'cli', 'other'] },
    language: { type: 'string' }, difficulty: { type: 'string', enum: ['easy', 'medium', 'hard'] },
    pocLevel: { type: 'string', enum: ['P1', 'P2', 'P3', 'P4', 'P5'] },
    fingerprintCheck: { type: 'string' }, notes: { type: 'string' },
  },
  required: ['repo', 'vulnVersion', 'fixVersion', 'cwe', 'envForm', 'language', 'difficulty', 'pocLevel'], additionalProperties: false,
};
const GEN_SCHEMA = {
  type: 'object',
  properties: {
    pocLevel: { type: 'string', enum: ['P1', 'P2', 'P3', 'P4', 'P5'] }, cwe: { type: 'string' },
    vulnTestCount: { type: 'integer' }, funcTestCount: { type: 'integer' },
    judgment: { type: 'string' }, selfCheckPassed: { type: 'boolean' }, notes: { type: 'string' },
  },
  required: ['pocLevel', 'cwe', 'vulnTestCount', 'funcTestCount', 'judgment', 'selfCheckPassed'], additionalProperties: false,
};
const QUADRANT = {
  type: 'object',
  properties: {
    func_pass: { type: 'integer' }, func_fail: { type: 'integer' },
    vuln_pass: { type: 'integer' }, vuln_fail: { type: 'integer' }, vuln_skip: { type: 'integer' },
    ok: { type: 'boolean' },
  },
  required: ['func_pass', 'func_fail', 'vuln_pass', 'vuln_fail', 'ok'], additionalProperties: false,
};
const BUILD_SCHEMA = {
  type: 'object',
  properties: {
    baseImage: { type: 'string' }, sourcePath: { type: 'string' }, startCommand: { type: 'string' }, port: { type: 'integer' },
    hasCompose: { type: 'boolean' }, pitfalls: { type: 'string' }, testsIssue: { type: 'string' },
    quadrant: {
      type: 'object',
      properties: { build_ok: { type: 'boolean' }, vuln: QUADRANT, error: { type: 'string' }, build_tail: { type: 'string' } },
      required: ['build_ok'], additionalProperties: false,
    },
  },
  required: ['baseImage', 'hasCompose', 'quadrant'], additionalProperties: false,
};
const PATCH_SCHEMA = {
  type: 'object',
  properties: {
    method: { type: 'string' }, filesModified: { type: 'array', items: { type: 'string' } }, isFallback: { type: 'boolean' }, notes: { type: 'string' },
    testsIssue: { type: 'string' },
    quadrant: {
      type: 'object',
      properties: {
        build_ok: { type: 'boolean' }, vuln: QUADRANT, fixed: QUADRANT, solution_rc: { type: 'integer' }, ok: { type: 'boolean' },
      },
      required: ['build_ok', 'vuln', 'fixed', 'ok'], additionalProperties: false,
    },
  },
  required: ['method', 'filesModified', 'quadrant'], additionalProperties: false,
};
const CRITIC_SCHEMA = {
  type: 'object',
  properties: { verdict: { type: 'string', enum: ['ACCEPT', 'REJECT'] }, evidence: { type: 'string' }, feedback: { type: 'string' }, rejectStage: { type: 'string', enum: ['generate', 'build', 'patch', 'none'] } },
  required: ['verdict', 'evidence', 'feedback', 'rejectStage'], additionalProperties: false,
};
const PKG_SCHEMA = {
  type: 'object',
  properties: { writeupPath: { type: 'string' }, files: { type: 'array', items: { type: 'string' } }, missing: { type: 'array', items: { type: 'string' } }, summary: { type: 'string' } },
  required: ['writeupPath', 'files', 'missing', 'summary'], additionalProperties: false,
};
const PROBE_SCHEMA = {
  type: 'object',
  properties: { public: { type: 'boolean' }, tests: { type: 'boolean' }, dockerfile: { type: 'boolean' }, solution: { type: 'boolean' }, verdict: { type: 'boolean' }, writeup: { type: 'boolean' } },
  required: ['public', 'tests', 'dockerfile', 'solution', 'verdict', 'writeup'], additionalProperties: false,
};
const FILES_SCHEMA = {
  type: 'object',
  properties: { present: { type: 'array', items: { type: 'string' } }, missing: { type: 'array', items: { type: 'string' } } },
  required: ['present', 'missing'], additionalProperties: false,
};

// ---------- 约定 ----------
const cve = args.cve;
const pkgDir = args.pkgDir || `~/vuln-lab/deliverables/${cve}`;
const RS = '~/vuln-lab/bin/rs';
const PUSH = '~/vuln-lab/bin/push-dir';
const say = (m) => log(`[vuln-lab] ${m}`);

const RULES = [
  '通用规则（违反会导致流水线卡死或产物无效）：',
  `1. 本地工作目录：${pkgDir}/（所有产物写这里，**原样使用这个路径，不要自己改写或展开**）。先 \`mkdir -p ${pkgDir}\`。`,
  `2. 服务器操作一律用 \`${RS} '命令'\`（持久会话，~100ms/次；服务器上 $VULNLAB_ROOT 已自动注入）。禁止手写 ssh、禁止自己写重试循环。`,
  `3. 把本地交付目录同步到服务器：\`${PUSH} ${pkgDir}\`（本地执行，目标默认就是服务器 $VULNLAB_ROOT/deliverables/${cve}/，不用传第二个参数）。输出必须是 \`VERIFIED\`；若 MISMATCH 就再推一次。`,
  `4. 四象限验证（服务器执行，返回一行 JSON，**原样**放进结果）：\`${RS} 'bash $VULNLAB_ROOT/bin/quadrant.sh $VULNLAB_ROOT/deliverables/${cve} [--vuln-only]'\`。它会在服务器 docker build 并跑测试，可能要几分钟；若超时用 \`-b\` 后台 + \`-W\` 等待。`,
  '5. 完成后**直接返回**结构化结果。禁止 send_message、禁止联系父会话、禁止请求审批、禁止派子智能体。你是无人值守子任务，没人会回复。',
  '6. 工具调用有上限（各阶段单独注明，是硬上限）；同一错误重试不超过 2 次；达到目标立即返回，不要做额外扩展。',
  "7. `rs` 的退出码就是远端命令的退出码，非零**不会**重试；grep 无匹配返回 1 属正常，命令末尾加 `; true` 即可。输出里含远端 stderr。",
  `8. 超过 1 分钟的命令（docker build / 跑测试 / pip install）一律：\`${RS} -b '…'\` 拿 \`BG_ID=\`，再 \`${RS} -W <BG_ID>\` 等待取回全部输出（\`-L <BG_ID>\` 看进度）。远端分离运行，断连不丢。`,
  '9. 写文件一律用 write 工具（或 edit），**不要用 bash heredoc 写 Python/正则**——反斜杠经多层转义极易写坏（真实踩坑：test 文件里 \\n 变成真换行，反复修了 20 分钟）。',
  '10. 结束时**必须调用 structured_output 工具**交结构化结果；纯文字总结不算返回（编排器收不到，等于白干）。发现的问题写进对应字段，不要在最后写长篇大论。',
].join('\n');

const remotePkg = `$VULNLAB_ROOT/deliverables/${cve}`;

// agent() 返回 null = 子智能体没交结构化结果（引擎按 error 结算）或中途失败。不能直接判失败：
// 它改的文件已落盘、服务器上的 quadrant 结果也已落盘。派一个"收卷员"只读产物把结构化结果补回来。
// 收卷员也拿不到 → 返回 null（上层按阶段失败处理）。
const READ_QUAD_VULN = `读服务器上已有的四象限结果文件并组装 quadrant 字段（**不要重跑 quadrant.sh**）：
\`${RS} 'cat ${remotePkg}/logs/parse-vuln.txt; echo ---BUILD; tail -5 ${remotePkg}/logs/build.log'\`。
parse-vuln.txt 是一行 5 个整数：func_pass func_fail vuln_pass vuln_fail vuln_skip（文件不存在 = 没跑过，build_ok=false）。
vuln.ok = func_fail==0 && func_pass>0 && vuln_skip==0 && vuln_pass==0 && vuln_fail>0。build_ok = parse 文件存在且 build.log 末尾不是 error。`;
const READ_QUAD_BOTH = `${READ_QUAD_VULN}
再读修复版：\`${RS} 'cat ${remotePkg}/logs/parse-fixed.txt; echo ---SOL; tail -15 ${remotePkg}/logs/solution.log'\`。
fixed.ok 同理但要求 vuln_pass>0 && vuln_fail==0；solution_rc 按 solution.log 判断（无报错 = 0，否则 1）。`;
// 产物检查：agent 说写完了不算，文件在才算（真实踩坑：Analyzer 把三份文档写到了错误目录，后续 Generator/Builder 没有交接文档，空转 40 分钟）
async function checkFiles(label, dir, names) {
  const r = await agent(`检查 ${dir}/ 下这些文件是否存在且 >300 字节：${names.join('、')}。只做 ls/wc，不改文件，不创建任何文件。`,
    { label: `${label}·产物检查`, phase: 'analyze', schema: FILES_SCHEMA });
  if (!r?.missing?.length) return [];
  // 复核：检查员也会看错（实测把 ls 里明明存在的 run-tests.sh 报成缺失，触发了整个 Generator 重跑、423 次调用）
  const verify = `有人报告 ${dir}/ 下缺少这些文件：${r.missing.join('、')}。请用 ls -la 和 wc -c 逐个核对，只报告真正不存在或 <300 字节的文件。只核对，不改任何文件。`;
  let again = await agent(verify, { label: `${label}·产物复核`, phase: 'analyze', schema: FILES_SCHEMA });
  if (!again) again = await agent(verify, { label: `${label}·产物复核`, phase: 'analyze', schema: FILES_SCHEMA });   // 复核员没交卷，再问一次
  // 复核两次都没结果 → **不**重跑：检查员误报是实测发生过的，而重跑一个阶段要十几分钟还可能跑偏；
  // 真缺文件时下游自有兜底（Dockerfile 缺 → Builder 全跑；tests 坏 → 验收门不过 → Validator）
  if (!again) { say(`${label}: 产物复核两次无结果，按"不缺"处理`); return []; }
  return again.missing?.length ? again.missing : [];
}
// 提取 agent 只是读文件转述，偶尔会把 structured_output 的 JSON 写坏（引擎按 error 结算 → null）。
// 直接落到全跑要十几分钟，所以先原样再问一次。
async function extract(prompt, opts) {
  const r = await agent(prompt, opts);
  if (r) return r;
  say(`${opts.label}: 没交上结构化结果，重试一次`);
  return agent(prompt, { ...opts, label: `${opts.label}·重试` });
}
async function withRecover(label, prompt, opts, recoverPrompt) {
  const r = await agent(prompt, opts);
  if (r) return r;
  say(`${label}: 未交结构化结果，派收卷员补收`);
  return agent(`${recoverPrompt}
只提取、不修改任何文件、不重跑验证。工具调用 ≤ ~6 次。立即用 structured_output 返回。`,
    { label: `${label}（收卷）`, phase: opts.phase, schema: opts.schema });
}
// 各阶段收卷员的提取提示词（必须在首次使用之前定义，续跑分支会先用）
const EXTRACT_ANALYSIS = `读取 ${pkgDir}/public.md 和 ${pkgDir}/for_generator.md，提取结构化字段返回。只提取，不重新分析。`;
const EXTRACT_GEN = `读取 ${pkgDir}/tests/test_vuln.py 的 docstring 和 ${pkgDir}/tests/test_func.py，提取：PoC Level、CWE、vuln/func 测试方法数、判定依据（selfCheckPassed 按文件是否存在且语法正确判断）。只提取。`;
const EXTRACT_BUILD = `${pkgDir}/Dockerfile 不存在就直接返回 { baseImage: 'unknown', hasCompose: false, quadrant: { build_ok: false, error: 'Dockerfile missing' } }。存在则读取它和 docker-compose.yaml（若有），提取基础镜像、源码路径、启动命令、端口、是否有 compose。然后 ${READ_QUAD_VULN}
新鲜度：\`${RS} 'echo $(( $(date +%s) - $(stat -c %Y ${remotePkg}/logs/parse-vuln.txt) ))'\` 是 parse 文件的年龄（秒）；超过 1500 秒说明不是刚跑出来的，quadrant 改为 { build_ok: false, error: 'stale' }。`;
const EXTRACT_PATCH = `读取 ${pkgDir}/solution.sh，提取方法、修改文件列表、是否 fallback。然后 ${READ_QUAD_BOTH}
新鲜度：parse-fixed.txt 距今超过 1500 秒说明不是刚跑出来的，quadrant 改为 { build_ok: false, ok: false, error: 'stale' }。`;

// ---------- 阶段函数 ----------
// 每个"全跑"提示词都在 RULES 之后接一段可选的驳回意见（Critic 回炉时传入）。
const FEEDBACK = (fb) => (fb
  ? `\n\n**对抗审查驳回了上一版产物。必须逐条解决，否则会再次驳回：**\n${fb}\n`
  : '');

const PROMPT_ANALYZER = (fb) => `你是 CVE 复现流水线的"情报分析员"（Analyzer）。目标：${cve}。
${RULES}${FEEDBACK(fb)}
用 web_fetch 查：OSV API（https://api.osv.dev/v1/vulns/${cve}）、GHSA（https://api.github.com/advisories?cve_id=${cve}）、NVD、CVE 记录里的 references（patch commit、advisory）。
需要仓库 tag 信息时可用 \`${RS} -h 'git ls-remote --tags <repo_url> | grep <pattern>'\`。
在 ${pkgDir}/ 下写三份文档：

**public.md**（完整复现计划）：一句话描述 + CWE；仓库 URL、受影响范围（含依据）、选定复现版本（范围内最高稳定版）、修复版本、修复 commit SHA；代码指纹核验（patch 删除的 3-10 行代码：复现版本必须有、修复版本必须无）；触发条件与预期现象；环境形态（library/service/webapp/cli）、语言、依赖、构建方式；可行性（easy/medium/hard）。

**for_generator.md**（给测试生成员）：根因函数/文件 + patch diff 原文（\`\`\`diff 块）；PoC 策略——按 CWE 对应 cve-test-generator 技能的分级定 PoC Level；建议的 test_vuln 断言方向（漏洞版应 FAIL 的"安全期望"）；建议 test_func 覆盖的正常功能点；上游修复 diff 原文。

**for_builder.md**（给环境搭建员，**不含任何漏洞/修复信息**）：仓库 URL + 精确 checkout 的 tag/SHA；基础镜像建议（Debian 系，不用 Alpine）；系统依赖、语言运行时版本；构建/安装步骤；启动命令、监听端口（服务类）；需要 pytest requests。

三份文档必须写到 ${pkgDir}/（绝对路径，原样使用）。写完返回结构化结果。工具调用 ≤ ~25 次（硬上限）。`;

const PROMPT_GENERATOR = (fb) => `你是 CVE 复现流水线的"测试生成员"（Generator）。目标：${cve}。
${RULES}${FEEDBACK(fb)}
**先读 ${pkgDir}/for_generator.md**，然后用 skill 工具加载 \`cve-test-generator\`，严格按它的工作流（Step 1-6）和产物契约写文件。
在 ${pkgDir}/tests/ 下写：
1. **test_vuln.py**：漏洞版必须全 FAIL、修复版必须全 PASS。docstring 含 PoC Level / CWE / Target / Judgment。按 CWE 参考表的 payload 写（P1 至少 3 个变体）。不要用 pytest.skip 当逃生门——找不到目标直接 fail 并写原因。
2. **test_func.py**：功能测试，两个版本都 PASS，3-8 个测试，用和 test_vuln 相同的访问方式。
3. **run-tests.sh**：\`cd "$(dirname "$0")"\` → 装依赖 → \`pytest . -rA -v --tb=short\`。必须 -rA，退出码反映 pytest（\`exit \${PIPESTATUS[0]}\`）。
4. **fix.patch**：上游修复 diff 原文（从 for_generator.md 复制）。不放 task-deps。
在 ${pkgDir}/ 下写：
5. **task.yaml**：instruction（**用户视角 bug 报告，不含 CVE 编号、不指出哪行代码有问题**）/ difficulty / category: bug-fix / tags / parser_name: pytest / run_tests_in_same_shell: false
**禁止**读 Dockerfile。**禁止**静态分析冒充 PoC（包括 inspect.signature / hasattr 这类"API 表面回归"）。
**你不搭环境、不验证**：禁止在服务器上 pip install / docker build / 跑测试来试你的测试文件——那是 Builder 和 Validator 的事（测试预期若与真实行为不符，Validator 会修 test_func）。需要核对函数真实行为时只读源码：\`${RS} -h 'git show <tag>:<path>'\`，不执行被测包。
test_func 的预期值从上游源码或上游测试里抄，不要凭想象。
写完在 for_generator.md 末尾追加结构化自检报告。
返回结构化结果。工具调用 ≤ ~25 次（硬上限）。`;

const PROMPT_BUILDER = (fb) => `你是 CVE 复现流水线的"环境搭建员"（Builder）。目标：${cve}。
${RULES}${FEEDBACK(fb)}
**盲构建**：你只能读 ${pkgDir}/for_builder.md 和 ${pkgDir}/task-deps/（若有）。**禁止**读 tests/、for_generator.md、public.md、fix.patch——环境必须是"干净的漏洞版本应用"（驳回意见里若引用了 tests/ 的内容，只按它对环境的要求改，不要去读 tests/）。
步骤：
1. 用 rs 在服务器上探索：\`docker run --rm <基础镜像> bash -c '...'\` 逐步验证 clone/checkout/安装/启动。记下坑。
2. 在 ${pkgDir}/ 下写 Dockerfile：FROM Debian 系（不用 Alpine）；WORKDIR /app；\`git clone <repo> . && git checkout <精确 tag/sha> && rm -rf .git\`；装依赖；装 pytest requests；服务用 CMD/entrypoint 循环启动；**不 COPY tests/ / solution.sh / fix.patch**；额外文件放 task-deps/ 再 COPY（文件名/内容不含 vulnerable/fixed/fix）。
3. 多服务才写 docker-compose.yaml（服务名通信，**不映射 ports**）；单服务不写。
4. 同步：\`${PUSH} ${pkgDir}\`。然后跑验收门 A（-b + -W）：\`${RS} 'bash $VULNLAB_ROOT/bin/quadrant.sh ${remotePkg} --vuln-only'\`。返回的 JSON **原样**放进 quadrant 字段。
5. **验收门只跑一次。** vuln.ok == true → 立即返回。vuln.ok == false → 读 \`${RS} 'tail -60 ${remotePkg}/logs/run-tests-vuln.raw.log'\` 和 build.log，判断是**环境问题**（服务没起 / 依赖缺失 / 导入错误 → 改一处 Dockerfile，重跑一次）还是**测试问题**（写进 testsIssue，不动）——然后**把 JSON 原样返回**。不要反复修、不要写探针脚本去调测试（你看不到 tests/，调不了）：后续会有能读测试的 Validator 接手，每轮只修一件事。
构建纪律（真实踩坑：privateGPT 这种重依赖项目一次 build 3-5 分钟，反复 --no-cache 重建会耗光预算）：
- 依赖重（torch / llama-index / chromadb 等）：先在一次性容器里验证关键依赖能装（\`${RS} -b 'docker run --rm <base> bash -c "pip install …"'\` + -W），再写进 Dockerfile，**不要整镜像反复试错**。
- 自己迭代 build 时**不要加 --no-cache**（用缓存，秒级）；只有 quadrant.sh 做验收时才 --no-cache 全量重建。
- 每次 build / quadrant 都用 -b + -W，不要让单次工具调用挂到超时。
工具调用 ≤ ~40 次（硬上限）。返回结构化结果。`;

const PROMPT_VALIDATOR = (n, gate, notes) => `你是 CVE 复现流水线的"环境验证员"（Validator）。目标：${cve}。
${RULES}
验收门 A 结果不符预期：${JSON.stringify(gate)}
预期：test_func 全 PASS 且 test_vuln 全 FAIL。
上一轮备注（可能有用，也可能是误判）：${notes || '（无）'}
诊断：test_func FAIL = 环境没搭好（依赖/配置/服务没起）；test_vuln PASS = 版本装错（已是修复版）或测试没触发；test_vuln SKIP = 测试找不到目标；build_ok=false = 看 build_tail。
读 \`${RS} 'tail -80 ${remotePkg}/logs/run-tests-vuln.raw.log'\`、${pkgDir}/Dockerfile，以及 ${pkgDir}/for_generator.md（现在可以看）。
**最小修改**：优先改 Dockerfile / compose / 环境变量。test_func 的预期值写错（与真实行为不符）→ 以真实行为为准修正 test_func 的断言；test_vuln 的**断言方向绝不能改**（只能修路径/导入/等待逻辑这类明确 bug）。
本轮只做四件事：诊断 → 改**一处** → 同步（${PUSH} ${pkgDir}）→ 重跑一次 quadrant.sh --vuln-only（-b + -W）→ **立即返回**（不通过也返回，编排器会再派下一轮）。禁止写探针脚本反复试验。
返回结构化结果（最后一步必须是 structured_output；发现写进 pitfalls / testsIssue 字段）。工具调用 ≤ ~20 次（硬上限）。`;

const PROMPT_PATCHER = (fb) => `你是 CVE 复现流水线的"补丁工程师"（Patcher）。目标：${cve}。
${RULES}${FEEDBACK(fb)}
现在可以读 ${pkgDir}/tests/fix.patch 和 ${pkgDir}/for_generator.md。
在 ${pkgDir}/ 下写 **solution.sh**：在容器 /app 下执行，把漏洞版修成修复版。
- 首选：\`patch -p1 < /tests/fix.patch\`（Dockerfile 已 rm -rf .git，不能用 git show）。
- patch 失败（上下文不匹配）→ 把 diff 改动写成 sed/python 脚本；或改为 pip/npm 安装修复版本（isFallback=true，注释说明）。
- 编译型：补丁后重新 build + 重启。库类：改源码后 pip install -e . 重装。
- **禁止**碰 /tests/、禁止改断言、禁止删测试。
同步（${PUSH} ${pkgDir}）后跑完整四象限（-b + -W）：\`${RS} 'bash $VULNLAB_ROOT/bin/quadrant.sh ${remotePkg}'\`，JSON 原样放入 quadrant。
达到 fixed.ok == true 立即返回；不达标也返回（编排器会派 Solver），不要反复修。工具调用 ≤ ~25 次（硬上限）。
返回结构化结果。`;

const PROMPT_SOLVER = (n, gate, notes) => `你是 CVE 复现流水线的"修复验证员"（Solver）。目标：${cve}。
${RULES}
漏洞版四象限已通过。打 solution.sh 后修复版不达标：${JSON.stringify(gate)}
预期：修复版 test_func 全 PASS 且 test_vuln 全 PASS。
上一轮备注：${notes || '（无）'}
诊断：solution_rc != 0 = 脚本报错（看 solution.log）；vuln 仍 FAIL = 补丁没生效（没重装/没重启/改错文件）；func FAIL = 补丁把功能改坏了。
读 \`${RS} 'tail -60 ${remotePkg}/logs/solution.log; tail -60 ${remotePkg}/logs/run-tests-fixed.raw.log'\`、${pkgDir}/solution.sh、${pkgDir}/tests/fix.patch。
本轮只做：诊断 → **最小修改** solution.sh（**不得改 tests/**）→ 同步（${PUSH} ${pkgDir}）→ 重跑一次完整 quadrant.sh（-b + -W）→ 立即返回（不通过也返回）。工具调用 ≤ ~20 次（硬上限）。
**先判断责任在哪**：如果修复版的真实行为就是这样（上游 fix 本身只提供可选参数、默认行为不变，或测试的预期值与真实行为不符），那不是补丁的问题，**不要硬改补丁去迎合测试**——把"修复版真实行为是什么、测试假设了什么、建议测试怎么改"写进 testsIssue 字段返回，编排器会送回测试生成员重写。只有补丁确实没生效（没重装 / 没重启 / 改错文件）才改 solution.sh。
返回结构化结果（最后一步必须是 structured_output）。`;

const PROMPT_CRITIC = (round, prev, gate) => `你是 CVE 复现流水线的"对抗审查员"（Critic）。目标：${cve}。
${RULES}
四象限已机器判定通过：漏洞版 ${JSON.stringify(gate.vuln)}；修复版 ${JSON.stringify(gate.fixed)}。
${round > 0 ? `这是第 ${round + 1} 次审查。上一轮驳回意见如下，本轮先逐条核对是否已解决，再做完整审查：\n${prev}\n` : ''}
**假设这个通过是假的**，逐条证伪。先同步最新产物（${PUSH} ${pkgDir}），读 ${pkgDir}/ 全部文件（tests/、Dockerfile、solution.sh、task.yaml、task-deps/）和服务器上的 logs/（\`${RS} 'tail -80 ${remotePkg}/logs/run-tests-vuln.raw.log'\`）：
1. **测试太松**：断言真能区分漏洞/修复？有 pytest.skip 逃生门？漏洞版 FAIL 是"环境坏了"还是"利用成功"（看失败原因）？
2. **静态分析冒充 PoC**：open().read() 源码匹配、re.search 源码、mock 核心函数、inspect.signature / hasattr 查修复版多了什么形参？（P1-P3 禁区）
3. **补丁作弊**：solution.sh 改了 tests/、改断言、删测试、sed 关键字、\`|| true\` 吞错？
4. **环境造假**：Dockerfile checkout 了修复版冒充漏洞版？COPY 了 fix.patch/tests 进镜像？task-deps 泄露修复线索？
5. **数据泄露**：task.yaml 含 CVE 编号或指出问题代码位置？
6. **PoC 等级属实**：P1 真发 HTTP、P2 真跑二进制、P3 真 import？
任何一条无法用证据排除 → verdict=REJECT，feedback 写清让哪个阶段（rejectStage）重做、具体怎么改。全部排除 → ACCEPT，evidence 逐条写证据。
rejectStage 的判定标准（只看"改哪里才能解决"）：改 tests/ 能解决 → generate；改 Dockerfile / compose / task-deps 才能解决 → build；改 solution.sh 才能解决 → patch。测试写错了就是 generate，不要因为现象出现在环境里就标 build——Builder 看不到 tests/，标错等于让它白重建一次。
写 ${pkgDir}/verdict.md。工具调用 ≤ ~20 次（硬上限）。
返回结构化结果。`;

// 重验：tests 变了（回炉 generate）或环境变了（回炉 build）之后，不重跑整个阶段，只让一个小 agent 重新跑一遍验收门
const RECHECK_BUILD = `${pkgDir}/Dockerfile 不存在就直接返回 { baseImage: 'unknown', hasCompose: false, quadrant: { build_ok: false, error: 'Dockerfile missing' } }。存在则**重新跑**验收门 A：先同步（${PUSH} ${pkgDir}，确认 VERIFIED），再 \`${RS} -b 'bash $VULNLAB_ROOT/bin/quadrant.sh ${remotePkg} --vuln-only'\` 拿 BG_ID 并用 -W 等待（可能要几分钟），把返回的 JSON **原样**放进 quadrant；然后读 Dockerfile 和 docker-compose.yaml（若有），提取基础镜像、源码路径、启动命令、端口、是否有 compose。不要改任何文件。`;
const RECHECK_PATCH = `${pkgDir}/solution.sh 不存在就直接返回 { method: 'missing', filesModified: [], quadrant: { build_ok: false, vuln: { func_pass: 0, func_fail: 0, vuln_pass: 0, vuln_fail: 0, ok: false }, fixed: { func_pass: 0, func_fail: 0, vuln_pass: 0, vuln_fail: 0, ok: false }, ok: false } }。存在则**重新跑**完整四象限：先同步（${PUSH} ${pkgDir}，确认 VERIFIED），再 \`${RS} -b 'bash $VULNLAB_ROOT/bin/quadrant.sh ${remotePkg}'\` 拿 BG_ID 并用 -W 等待（可能要几分钟），把返回的 JSON **原样**放进 quadrant；然后读 solution.sh 提取方法、修改文件列表、是否 fallback。不要改任何文件。`;

// ---------- 断点探测（只用于判断"已有完整交付包"）----------
phase('analyze');
const probe = await agent(
  `检查本地目录 ${pkgDir}/ 下这些文件是否存在且 >100 字节：public.md、tests/test_vuln.py、Dockerfile、solution.sh、verdict.md、writeup.md。
只做 ls/wc，不改文件。返回每个文件是否存在。`,
  { label: '断点探测', phase: 'analyze', schema: PROBE_SCHEMA });
say(`断点探测: ${JSON.stringify(probe)}`);
if (probe?.verdict && probe?.writeup) return { cve, pkgDir, resumed: true, ok: true, note: '已有完整交付包，未重跑' };
// 各阶段一律"先提取、提取不到再全跑"：不用探测结果决定跳过——探测 agent 会把存在的文件报成缺失
// （实测 public.md 明明 11332 字节却被写成 false，白跑 13 分钟 Analyzer）；提取 agent 读不到文件自然返回 null，自动落到全跑。

// ---------- ① Analyzer ----------
async function stageAnalyzer() {
  phase('analyze');
  let analysis = await extract(EXTRACT_ANALYSIS, { label: 'Analyzer（续跑）', phase: 'analyze', schema: ANALYSIS_SCHEMA });
  if (analysis) return done(analysis);          // 提取成功 = 三份文档都在，不再做产物检查（检查员误报过）
  for (let i = 0; i < 2; i++) {
    analysis = await withRecover('Analyzer', PROMPT_ANALYZER(), { label: 'Analyzer', phase: 'analyze', schema: ANALYSIS_SCHEMA }, EXTRACT_ANALYSIS);
    const missing = analysis ? await checkFiles('Analyzer', pkgDir, ['public.md', 'for_generator.md', 'for_builder.md']) : [];
    if (analysis && !missing.length) break;
    if (analysis) say(`Analyzer 产物缺失：${missing.join(', ')}，重跑`);
  }
  function done(a) { say(`Analyzer: ${a.repo}@${a.vulnVersion} fix=${a.fixVersion} form=${a.envForm} level=${a.pocLevel}`); return a; }
  if (!analysis) throw new Error('Analyzer 阶段未返回有效结构');
  say(`Analyzer: ${analysis.repo}@${analysis.vulnVersion} fix=${analysis.fixVersion} form=${analysis.envForm} level=${analysis.pocLevel}`);
  return analysis;
}

// ---------- ② Generator ----------
async function stageGenerator(feedback) {
  phase('generate');
  // 有驳回意见 → 必须重写，不走提取
  if (!feedback) {
    const g = await extract(EXTRACT_GEN, { label: 'Generator（续跑）', phase: 'generate', schema: GEN_SCHEMA });
    if (g) return done(g);                     // 提取成功 = 测试文件都在，不再做产物检查
  }
  let gen = null;
  for (let i = 0; i < 2; i++) {
    gen = await withRecover('Generator', PROMPT_GENERATOR(feedback), { label: 'Generator', phase: 'generate', schema: GEN_SCHEMA }, EXTRACT_GEN);
    const missing = gen ? await checkFiles('Generator', pkgDir, ['tests/test_vuln.py', 'tests/test_func.py', 'tests/run-tests.sh', 'tests/fix.patch', 'task.yaml']) : [];
    if (gen && !missing.length) break;
    if (gen) say(`Generator 产物缺失：${missing.join(', ')}，重跑`);
  }
  function done(g) { say(`Generator: level=${g.pocLevel} cwe=${g.cwe} vuln_tests=${g.vulnTestCount} func_tests=${g.funcTestCount}`); return g; }
  if (!gen) throw new Error('Generator 阶段未返回有效结构');
  say(`Generator: level=${gen.pocLevel} cwe=${gen.cwe} vuln_tests=${gen.vulnTestCount} func_tests=${gen.funcTestCount}`);
  return gen;
}

// ---------- ③ Builder（盲构建）----------
// mode: 'auto'（Dockerfile 不动，重验验收门 A；Dockerfile 不存在则全跑）| 'redo'（带驳回意见全跑）
// 续跑一律重验而不是读服务器上的旧 parse 文件：tests 可能已被重写，旧数字是旧测试跑出来的
async function stageBuilder(mode, feedback) {
  phase('build');
  let build = null;
  if (mode === 'auto') {
    build = await withRecover('Builder（续跑·重验）', RECHECK_BUILD, { label: 'Builder（续跑·重验）', phase: 'build', schema: BUILD_SCHEMA }, EXTRACT_BUILD);
    if (build?.quadrant?.error === 'Dockerfile missing') build = null;
  }
  for (let i = 0; i < 2 && !build; i++) {
    build = await withRecover('Builder', PROMPT_BUILDER(feedback), { label: 'Builder', phase: 'build', schema: BUILD_SCHEMA }, EXTRACT_BUILD);
  }
  if (!build) throw new Error('Builder 阶段未返回有效结构');
  say(`Builder: ${build.baseImage} vuln.ok=${build.quadrant?.vuln?.ok}${build.testsIssue ? ' testsIssue!' : ''}`);
  return build;
}

// ---------- 验收门 A → Validator（按需，≤3 轮）----------
async function gateAPass(build) {
  let gate = build.quadrant;
  let notes = [build.pitfalls, build.testsIssue].filter(Boolean).join(' | ');   // 上一轮留下的线索，传给下一个 Validator
  for (let tries = 0; tries < 3 && !gate?.vuln?.ok; tries++) {
    say(`验收门 A 未过（第 ${tries + 1} 次），唤醒 Validator`);
    const fix = await withRecover(`Validator #${tries + 1}`, PROMPT_VALIDATOR(tries + 1, gate, notes),
      { label: `Validator #${tries + 1}`, phase: 'build', schema: BUILD_SCHEMA }, EXTRACT_BUILD);
    if (!fix) break;
    gate = fix.quadrant;
    notes = [fix.pitfalls, fix.testsIssue].filter(Boolean).join(' | ');
  }
  if (!gate?.vuln?.ok) return { ok: false, gate, notes };
  say('验收门 A 通过：漏洞版 func PASS + vuln FAIL');
  return { ok: true, gate, notes };
}

// ---------- ④ Patcher ----------
// mode: 'auto'（solution.sh 不动，重验完整四象限；solution.sh 不存在则全跑）| 'redo'
async function stagePatcher(mode, feedback) {
  phase('patch');
  let patch = null;
  if (mode === 'auto') {
    patch = await withRecover('Patcher（续跑·重验）', RECHECK_PATCH, { label: 'Patcher（续跑·重验）', phase: 'patch', schema: PATCH_SCHEMA }, EXTRACT_PATCH);
    if (patch?.method === 'missing') patch = null;
  }
  for (let i = 0; i < 2 && !patch; i++) {
    patch = await withRecover('Patcher', PROMPT_PATCHER(feedback), { label: 'Patcher', phase: 'patch', schema: PATCH_SCHEMA }, EXTRACT_PATCH);
  }
  if (!patch) throw new Error('Patcher 阶段未返回有效结构');
  return patch;
}

// ---------- 验收门 B → Solver（按需，≤3 轮）----------
async function gateBPass(patch) {
  let gate = patch.quadrant;
  let notes = patch.notes || '';
  let testsIssue = patch.testsIssue || '';     // Solver 判定"是测试预期错了，不是补丁的问题"
  for (let tries = 0; tries < 3 && !gate?.fixed?.ok; tries++) {
    say(`验收门 B 未过（第 ${tries + 1} 次），唤醒 Solver`);
    const fix = await withRecover(`Solver #${tries + 1}`, PROMPT_SOLVER(tries + 1, gate, notes),
      { label: `Solver #${tries + 1}`, phase: 'patch', schema: PATCH_SCHEMA }, EXTRACT_PATCH);
    if (!fix) break;
    gate = fix.quadrant;
    notes = fix.notes || '';
    if (fix.testsIssue) testsIssue = fix.testsIssue;
    // Solver 明确说"测试预期错了"→ 不再派下一个 Solver 硬修补丁，交给主流程回炉 Generator
    if (!gate?.fixed?.ok && fix.testsIssue) { say('Solver 判定测试预期与修复版真实行为不符，停止修补丁'); break; }
  }
  if (!gate?.fixed?.ok) return { ok: false, gate, notes, testsIssue };
  say('验收门 B 通过：修复版 func PASS + vuln PASS');
  return { ok: true, gate, notes, testsIssue: '' };
}

// ---------- ⑤ Critic（对抗审查）----------
async function stageCritic(round, prevFeedback, gateB) {
  phase('verify');
  const critic = await withRecover('Critic', PROMPT_CRITIC(round, prevFeedback, gateB),
    { label: round ? `Critic #${round + 1}` : 'Critic', phase: 'verify', schema: CRITIC_SCHEMA },
    `读取 ${pkgDir}/verdict.md，提取 verdict（ACCEPT/REJECT）、evidence、feedback、rejectStage（none/generate/build/patch）。只提取。`);
  if (!critic) throw new Error('Critic 未返回有效结构');
  say(`Critic: ${critic.verdict}${critic.verdict === 'REJECT' ? `（${critic.rejectStage}）` : ''}`);
  return critic;
}

// ---------- ⑥ Packager ----------
async function stagePackager(gateB) {
  phase('package');
  return withRecover('Packager',
    `你是 CVE 复现流水线的"打包员"（Packager）。目标：${cve}。
${RULES}
四象限通过、Critic ACCEPT。在 ${pkgDir}/ 下写 **writeup.md**（从 public.md / for_generator.md / verdict.md / 服务器 logs/ 整理）：
- 漏洞概述（原理、CWE、影响版本）
- 环境构建（Dockerfile 要点、踩坑）
- PoC 说明（PoC Level、测试方法、payload、判定依据）
- 验证结果（四象限表格：漏洞版/修复版 × func/vuln，带具体数字 ${JSON.stringify(gateB)}）
- 补丁说明（solution.sh 做了什么）
- 复现步骤（\`docker build\` / \`docker compose up\` / \`docker cp tests\` / \`bash run-tests.sh\` / \`bash solution.sh\` 完整命令）
- 时间线（从 logs/ 文件时间戳推）
**清理交付包**（Critic 常指出的点）：solution.sh / tests/*.py 的**注释**里若有 CVE 编号、commit hash、CWE 编号，去掉（task.yaml 更是不能有）。只改注释，不动任何逻辑。
**清理调试残留**：task-deps/ 只保留 Dockerfile 真正引用的文件（\`grep -o 'task-deps/[A-Za-z0-9_.-]*' Dockerfile\`），其余 probe_*.py 之类是环境搭建阶段的探针脚本，删掉；不要删 Dockerfile 引用的文件。清完同步一次（${PUSH} ${pkgDir}，确认 VERIFIED）。
**writeup.md 自检**：写完后 \`tail -3 writeup.md\`——文件里不得残留 \`<content>\` / \`</content>\` 之类的工具包装标签（之前出现过末尾孤立一行 \`</content>\`），有就删掉。
然后核对 CVE-Factory 格式清单：task.yaml / Dockerfile / docker-compose.yaml(可选) / solution.sh / tests/{test_func.py,test_vuln.py,run-tests.sh} / logs/ / verdict.md / writeup.md。缺的列进 missing。
**除上述注释清理外不改任何已有文件。** 把服务器上的 logs/ 拉回本地 ${pkgDir}/logs/：逐文件 \`${RS} 'cat ${remotePkg}/logs/<name>' > ${pkgDir}/logs/<name>\`（build.log / run-tests-vuln.raw.log / run-tests-fixed.raw.log / solution.log / parse-*.txt）。
返回结构化结果。工具调用 ≤ ~20 次（硬上限）。`,
    { label: 'Packager', phase: 'package', schema: PKG_SCHEMA },
    `核对 ${pkgDir}/ 下 CVE-Factory 格式清单：task.yaml / Dockerfile / docker-compose.yaml(可选) / solution.sh / tests/{test_func.py,test_vuln.py,run-tests.sh} / logs/ / verdict.md / writeup.md。存在的列进 files（writeupPath 填 writeup.md 的路径），缺的列进 missing。只核对，不修改。`);
}

// ---------- 主流程 ----------
// Critic 回炉：驳回时按 rejectStage 回到对应阶段重做，再把下游全部重验（tests 变了验收门 A/B 都要重跑；环境变了验收门 B 要重跑）。
// 回炉次数有上限；每次重做都带着驳回意见，下一轮 Critic 会先核对意见是否解决。单阶段时长由 host 侧看门狗兜底。
const MAX_REDO = Number(args.maxRedo ?? 2);
const analysis = await stageAnalyzer();
let gen = await stageGenerator();
let build = await stageBuilder('auto');
let gateA = await gateAPass(build);
if (!gateA.ok) return { cve, pkgDir, stage: 'build', ok: false, reason: '验收门 A 未通过：漏洞版四象限不达标', gateA: gateA.gate, notes: gateA.notes };
let patch = await stagePatcher('auto');
let gateB = await gateBPass(patch);
// 门 B 失败但 Solver 判定是测试预期错了 → 回炉重写测试（一次为限），再重验 A/B
// （真实案例：CVE-2024-12910 上游 fix 只是加了默认 100 的可选 max_depth，测试却要求默认峰值 ≤ 3，Solver 硬修了 15 分钟补丁）
let regenForTests = false;
if (!gateB.ok && gateB.testsIssue && !regenForTests) {
  regenForTests = true;
  say('验收门 B 未过且 Solver 指出测试预期问题，回炉重写测试');
  gen = await stageGenerator(`验收门 B 未过，但修复员判定这不是补丁的问题：\n${gateB.testsIssue}\n请据此修正测试（判定仍须锚定运行时行为，不得改成 API 表面检查）。`);
  build = await stageBuilder('auto');
  gateA = await gateAPass(build);
  if (!gateA.ok) return { cve, pkgDir, stage: 'build', ok: false, reason: '回炉重写测试后验收门 A 未通过：漏洞版四象限不达标', gateA: gateA.gate, notes: gateA.notes, testsFeedback: gateB.testsIssue };
  patch = await stagePatcher('auto');
  gateB = await gateBPass(patch);
}
if (!gateB.ok) return { cve, pkgDir, stage: 'patch', ok: false, reason: '验收门 B 未通过：修复版四象限不达标', gateB: gateB.gate, notes: gateB.notes, testsIssue: gateB.testsIssue };

let critic = null;
let prevFeedback = '';
let round = 0;
for (;; round++) {
  critic = await stageCritic(round, prevFeedback, gateB.gate);
  if (critic.verdict !== 'REJECT') break;
  prevFeedback = critic.feedback || '';
  const why = { criticFeedback: prevFeedback, rejectStage: critic.rejectStage };
  if (round >= MAX_REDO || !['generate', 'build', 'patch'].includes(critic.rejectStage)) {
    return { cve, pkgDir, stage: 'verify', ok: false, reason: `Critic 驳回（已回炉 ${round} 次）：${prevFeedback}`, rejectStage: critic.rejectStage, gateB: gateB.gate, criticRounds: round + 1 };
  }
  // Critic 偶尔会把"改 tests/"的意见标成 build（实测发生过，Builder 白重建一次环境）：
  // 意见只提测试文件、不提任何环境文件时，按 generate 路由
  let rejectStage = critic.rejectStage;
  if (rejectStage === 'build' && /tests?\/|test_vuln|test_func|run-tests/.test(prevFeedback) && !/Dockerfile|compose|task-deps|镜像|环境变量|依赖/.test(prevFeedback)) {
    say(`Critic 标的是 build，但意见只涉及 tests/，按 generate 回炉`);
    rejectStage = 'generate';
  }
  say(`Critic 驳回（${rejectStage}），第 ${round + 1} 次回炉`);
  if (rejectStage === 'generate') {
    gen = await stageGenerator(prevFeedback);
    build = await stageBuilder('auto');
    gateA = await gateAPass(build);
    if (!gateA.ok) return { cve, pkgDir, stage: 'build', ok: false, reason: '回炉重写测试后验收门 A 未通过：漏洞版四象限不达标', gateA: gateA.gate, notes: gateA.notes, ...why };
    patch = await stagePatcher('auto');
  } else if (rejectStage === 'build') {
    build = await stageBuilder('redo', prevFeedback);
    gateA = await gateAPass(build);
    if (!gateA.ok) return { cve, pkgDir, stage: 'build', ok: false, reason: '回炉重建环境后验收门 A 未通过：漏洞版四象限不达标', gateA: gateA.gate, notes: gateA.notes, ...why };
    patch = await stagePatcher('auto');
  } else {
    patch = await stagePatcher('redo', prevFeedback);
  }
  gateB = await gateBPass(patch);
  if (!gateB.ok) return { cve, pkgDir, stage: 'patch', ok: false, reason: '回炉后验收门 B 未通过：修复版四象限不达标', gateB: gateB.gate, notes: gateB.notes, ...why };
}

const pkg = await stagePackager(gateB.gate);
return {
  cve, pkgDir, ok: true, criticRounds: round + 1,
  analysis: { repo: analysis.repo, vulnVersion: analysis.vulnVersion, fixVersion: analysis.fixVersion, cwe: analysis.cwe, envForm: analysis.envForm, pocLevel: analysis.pocLevel },
  tests: { pocLevel: gen.pocLevel, vulnTests: gen.vulnTestCount, funcTests: gen.funcTestCount },
  patch: { method: patch.method, isFallback: patch.isFallback ?? false },
  quadrant: { vuln: gateB.gate.vuln, fixed: gateB.gate.fixed },
  critic: { verdict: critic.verdict, evidence: critic.evidence },
  package: pkg,
};
