/**
 * vuln-lab-toggle —— DSH 的"漏洞复现扩展"可视化开关插件（host 侧）。
 *
 * 结构照 dsh-plugin-memory 的成熟做法：
 *   - 技能提供：自己是 skill provider，直接扫描技能目录（不依赖被 web-app 禁用的宿主 skill-filesystem）
 *   - 开关存储：独立 JSON 文件 ~/.dsh/vuln-lab.json（settings 服务只服务白名单命名空间，第三方进不去）
 *   - 数据通道：自建 HTTP 路由 /api/vuln-lab/config（GET 读 / POST 写），client 面板直连
 *   - 热生效：写入后 provider 立即按新状态响应，并 invalidate 技能注册表缓存，无需重启
 */
import fs from 'node:fs';
import path from 'node:path';
import os from 'node:os';
import { execFile } from 'node:child_process';
import { fileURLToPath } from 'node:url';

export const name = 'vuln-lab-toggle';
export const inject = ['skills'];

const CONFIG_PATH = path.join(process.env.DSH_HOME || path.join(os.homedir(), '.dsh'), 'vuln-lab.json');
const CONFIG_ROUTE = '/api/vuln-lab/config';
const UNINSTALL_ROUTE = '/api/vuln-lab/uninstall';
// 卸载脚本位置：与 config.sh 同级（默认 ~/vuln-lab/uninstall.sh）。不能用 import.meta.url 相对定位——
// pnpm 对 file: 依赖是拷贝，运行时文件在 node_modules/vuln-lab-toggle/lib/ 下，../.. 到不了 ~/vuln-lab。
const VULNLAB_HOME = process.env.VULNLAB_HOME || path.join(os.homedir(), 'vuln-lab');
const UNINSTALL_SCRIPT = path.join(VULNLAB_HOME, 'uninstall.sh');

/**
 * 本地路由的跨站防护（照 dsh-client-connection 的 browser-trust fence）：
 *   - Host 必须是 loopback（DSH 默认只绑 127.0.0.1；绑定非回环地址的场景见 README）
 *   - Sec-Fetch-Site 不能是 cross-site（浏览器自动加，页面脚本无法伪造）
 *   - 有 Origin 时必须与 Host 同源
 * 边界如实说明：Sec-Fetch-Site 由浏览器强制添加、页面脚本无法伪造，所以这层**能挡跨站网页**；
 * 但 curl / 本地程序可以随意伪造这些头 —— 这层**不防本地进程**。能跑本地代码的攻击者本来就能直接
 * rm 掉插件目录，所以这不是安全边界。真正防误操作的是面板里的二次确认。
 */
function isLoopbackHostname(h) {
  return h === 'localhost' || h === '127.0.0.1' || h === '::1' || h === '[::1]' || /^127\./.test(h);
}
function requestIsTrusted(req) {
  const host = (req.headers.host || '').toString();
  if (!host) return false;
  const hostname = host.replace(/:\d+$/, '').replace(/^\[(.*)\]$/, '$1');
  if (!isLoopbackHostname(hostname)) return false;
  if ((req.headers['sec-fetch-site'] || '').toString() === 'cross-site') return false;
  const origin = req.headers.origin;
  if (origin === undefined) return true;
  try {
    const u = new URL(origin);
    // 比较时忽略协议差异（HTTPS 反代场景）与默认端口
    const strip = (x) => x.replace(/:\d+$/, '').replace(/^\[(.*)\]$/, '$1');
    const oPort = u.port || (u.protocol === 'https:' ? '443' : '80');
    const hPort = (host.match(/:(\d+)$/) || [])[1] || '80';
    return strip(u.hostname) === hostname && oPort === hPort;
  } catch { return false; }
}

const PROVIDER_NAME = 'vuln-lab';

/** 读开关状态；文件缺失/损坏都回退到 enabled=true。 */
function readConfig() {
  try {
    const raw = JSON.parse(fs.readFileSync(CONFIG_PATH, 'utf8'));
    return { enabled: raw.enabled !== false, skillsDir: typeof raw.skillsDir === 'string' ? raw.skillsDir : DEFAULT_SKILLS_DIR };
  } catch {
    return { enabled: true, skillsDir: DEFAULT_SKILLS_DIR };
  }
}
function writeConfig(next) {
  fs.writeFileSync(CONFIG_PATH, JSON.stringify(next, null, 2));
}

/** 极简 frontmatter 解析（与 DSH 发现规则一致：目录型 SKILL.md，必含 name/description）。 */
function parseFrontmatter(text) {
  const m = /^---\r?\n([\s\S]*?)\r?\n---/.exec(text);
  if (!m) return undefined;
  const fm = m[1];
  const nameM = /^name:\s*(.+?)\s*$/m.exec(fm);
  const lines = fm.split(/\r?\n/);
  const descIdx = lines.findIndex((l) => /^description:/.test(l));
  let description;
  if (descIdx >= 0) {
    const first = lines[descIdx].replace(/^description:\s*/, '');
    const parts = [first.replace(/^[>|][-+]?\s*/, '')];
    for (let i = descIdx + 1; i < lines.length && /^\s+/.test(lines[i]); i++) parts.push(lines[i].trim());
    description = parts.filter(Boolean).join(' ').trim();
  }
  const nm = nameM ? nameM[1].replace(/^["']|["']$/g, '') : undefined;
  if (!nm || !description) return undefined;
  // 调用策略（对齐 DSH parseInvocationPolicy）：frontmatter 可声明 disable-model-invocation / user-invocable
  const boolField = (key) => {
    const r = new RegExp(`^${key}:\\s*(true|false)\\s*$`, 'm').exec(fm);
    return r ? r[1] === 'true' : undefined;
  };
  const invocation = {
    modelInvocable: boolField('disable-model-invocation') !== true,
    userInvocable: boolField('user-invocable') !== false,
  };
  return { name: nm, description, invocation, content: text };
}

class VulnLabProvider {
  constructor(control) { this.control = control; this.name = PROVIDER_NAME; }
  async list(options) {
    const cfg = readConfig();
    if (!cfg.enabled) return [];
    const out = [];
    let entries = [];
    try { entries = await fs.promises.readdir(cfg.skillsDir); } catch { return []; }
    for (const d of entries) {
      options?.signal?.throwIfAborted();
      const file = path.join(cfg.skillsDir, d, 'SKILL.md');
      let text;
      try { text = await fs.promises.readFile(file, 'utf8'); } catch { continue; }
      const parsed = parseFrontmatter(text);
      if (!parsed) continue;
      out.push({
        name: parsed.name, description: parsed.description, invocation: parsed.invocation,
        provider: this.name, source: 'custom', rank: 0,
        locator: { path: file, directory: path.join(cfg.skillsDir, d) },
        resourceBase: { kind: 'directory', path: path.join(cfg.skillsDir, d) },
        path: file,
      });
    }
    return out;
  }
  async get(candidate, options) {
    const cfg = readConfig();
    if (!cfg.enabled) return undefined;
    const file = candidate?.locator?.path;
    if (!file) return undefined;
    let text;
    try { text = await fs.promises.readFile(file, 'utf8'); } catch { return undefined; }
    const parsed = parseFrontmatter(text);
    if (!parsed) return undefined;
    return {
      name: parsed.name, description: parsed.description, invocation: parsed.invocation,
      source: 'custom', provider: this.name, resourceBase: candidate.resourceBase,
      path: file, content: parsed.content,
    };
  }
}

export function apply(ctx) {
  let provider;
  ctx.skills.registerProvider((control) => { provider = new VulnLabProvider(control); return provider; });

  // 技能目录变化 → 缓存失效（改 SKILL.md 即时生效）
  const skillsDir = readConfig().skillsDir;
  try {
    let timer;
    const w = fs.watch(skillsDir, { recursive: true }, () => { clearTimeout(timer); timer = setTimeout(() => provider?.control.invalidate(), 200); });
    ctx.effect(() => () => w.close(), 'vuln-lab skills watcher');
  } catch { /* 目录不存在时静默 */ }

  // 浏览器配置路由（无 webServer 的部署自动跳过）
  ctx.inject(['webServer'], (webCtx) => {
    const dispose = webCtx.webServer.register({
      kind: 'exact',
      path: CONFIG_ROUTE,
      handler: async (req, res) => {
        const json = (code, obj) => { res.writeHead(code, { 'content-type': 'application/json; charset=utf-8' }); res.end(JSON.stringify(obj)); };
        if (!requestIsTrusted(req)) return json(403, { error: 'forbidden: untrusted origin' });
        try {
          if (req.method === 'GET') return json(200, readConfig());
          if (req.method === 'POST') {
            const chunks = [];
            for await (const chunk of req) chunks.push(chunk);
            let patch;
            try { patch = JSON.parse(Buffer.concat(chunks).toString('utf8')); } catch { return json(400, { error: 'body must be JSON' }); }
            const next = readConfig();
            if (typeof patch?.enabled === 'boolean') next.enabled = patch.enabled;
            if (typeof patch?.skillsDir === 'string' && patch.skillsDir.trim()) next.skillsDir = patch.skillsDir;
            writeConfig(next);
            provider?.control.invalidate();  // 热生效
            return json(200, next);
          }
          return json(405, { error: 'method not allowed' });
        } catch (e) { return json(400, { error: e instanceof Error ? e.message : String(e) }); }
      },
    });
    webCtx.effect(() => dispose, 'vuln-lab.config-route()');

    // 卸载路由：POST → 跑 ~/vuln-lab/uninstall.sh（不带 --purge，保留数据可重装）→ 返回 stdout 尾部
    const disposeUninstall = webCtx.webServer.register({
      kind: 'exact',
      path: UNINSTALL_ROUTE,
      handler: async (req, res) => {
        const json = (code, obj) => { res.writeHead(code, { 'content-type': 'application/json; charset=utf-8' }); res.end(JSON.stringify(obj)); };
        if (!requestIsTrusted(req)) return json(403, { error: 'forbidden: untrusted origin' });
        if (req.method !== 'POST') return json(405, { error: 'method not allowed' });
        if (!fs.existsSync(UNINSTALL_SCRIPT)) return json(404, { error: `找不到卸载脚本: ${UNINSTALL_SCRIPT}` });
        try {
          const out = await new Promise((resolve) => {
            execFile('bash', [UNINSTALL_SCRIPT], { timeout: 180000, env: { ...process.env, HOME: os.homedir() } }, (err, stdout, stderr) =>
              resolve({ code: err ? (err.code ?? 1) : 0, stdout: String(stdout), stderr: String(stderr) }));
          });
          if (out.code !== 0) return json(500, { error: `卸载脚本退出码 ${out.code}`, output: (out.stderr || out.stdout).slice(-1500) });
          return json(200, { ok: true, output: out.stdout.slice(-1500) });
        } catch (e) { return json(500, { error: e instanceof Error ? e.message : String(e) }); }
      },
    });
    webCtx.effect(() => disposeUninstall, 'vuln-lab.uninstall-route()');
    ctx.logger?.info(`vuln-lab: config route at ${CONFIG_ROUTE} (${CONFIG_PATH})`);
  });
}
