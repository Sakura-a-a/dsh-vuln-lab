/**
 * vuln-lab 流水线定义。
 * - pipeline.script.js 是交给 workflow 引擎的"纯脚本体"（顶层 await、以 return 结束，
 *   运行时由引擎注入 args/agent/phase/log 全局）。它不是 ES 模块，所以以文本方式读入。
 * - PIPELINE_META 是工作流身份块（引擎校验形状）。
 */
import { readFileSync } from 'node:fs';
import { fileURLToPath } from 'node:url';
import path from 'node:path';

const HERE = path.dirname(fileURLToPath(import.meta.url));
export const PIPELINE_SCRIPT = readFileSync(path.join(HERE, 'pipeline.script.js'), 'utf8');

export const PIPELINE_META = {
  name: 'vuln-lab-pipeline',
  description: '从 CVE 编号四阶段复现漏洞环境：情报分析 → 环境规划 → 执行复现 → 对抗验证',
  whenToUse: '用户要求复现某个 CVE、构建漏洞环境、或验证已有复现结果时',
  phases: [
    { title: 'recon', detail: '弹药库快路径检查' },
    { title: 'analyze', detail: '情报分析' },
    { title: 'plan', detail: '环境规划' },
    { title: 'build', detail: '执行复现' },
    { title: 'verify', detail: '对抗验证' },
  ],
};
