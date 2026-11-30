/**
 * vuln-lab 流水线定义。两套脚本，都以文本读入交给 workflow 引擎（顶层 await、以 return 结束）。
 *
 *   v2（默认）—— 独立于 CVE-GENIE 的 CVE-Factory 格式流水线：
 *     Analyzer → Generator → Builder(盲构建) → [Validator] → Patcher → [Solver] → Critic → Packager
 *     产物：task.yaml / Dockerfile / tests/{test_func,test_vuln,run-tests.sh} / solution.sh / verdict.md / writeup.md
 *     四象限由服务器端 quadrant.sh 机器判定。
 *
 *   v1（--v1）—— 早期版本：调 CVE-GENIE 主链路或手工两段式，flag 验证。保留作 fallback。
 */
import { readFileSync } from 'node:fs';
import { fileURLToPath } from 'node:url';
import path from 'node:path';

const HERE = path.dirname(fileURLToPath(import.meta.url));
const read = (f) => readFileSync(path.join(HERE, f), 'utf8');

export const PIPELINES = {
  v2: {
    script: read('pipeline-v2.script.js'),
    meta: {
      name: 'vuln-lab-pipeline-v2',
      description: 'CVE-Factory 格式复现：Analyzer → Generator → Builder(盲构建) → Patcher → Critic → Packager，四象限机器判定',
      whenToUse: '用户要求复现某个 CVE、构建漏洞环境、交付 Dockerfile+PoC+验证脚本时',
      phases: [
        { title: 'analyze', detail: '情报分析 → public/for_generator/for_builder' },
        { title: 'generate', detail: '生成测试 test_vuln/test_func/run-tests.sh' },
        { title: 'build', detail: '盲构建 Dockerfile + 验收门 A（漏洞版四象限）' },
        { title: 'patch', detail: 'solution.sh + 验收门 B（修复版四象限）' },
        { title: 'verify', detail: 'Critic 对抗审查' },
        { title: 'package', detail: 'writeup + 清单' },
      ],
    },
    args: (cve) => ({ cve, pkgDir: `~/vuln-lab/deliverables/${cve}` }),
  },
  v1: {
    script: read('pipeline.script.js'),
    meta: {
      name: 'vuln-lab-pipeline',
      description: '从 CVE 编号四阶段复现漏洞环境：情报分析 → 环境规划 → 执行复现 → 对抗验证',
      whenToUse: '--v1 时使用：调 CVE-GENIE 主链路或手工两段式',
      phases: [
        { title: 'recon', detail: '弹药库快路径检查' },
        { title: 'analyze', detail: '情报分析' },
        { title: 'plan', detail: '环境规划' },
        { title: 'build', detail: '执行复现' },
        { title: 'verify', detail: '对抗验证' },
      ],
    },
    args: (cve) => ({ cve, stateDir: `.mantis-state/${cve}` }),
  },
};

// 向后兼容：旧名指向 v1
export const PIPELINE_SCRIPT = PIPELINES.v1.script;
export const PIPELINE_META = PIPELINES.v1.meta;
