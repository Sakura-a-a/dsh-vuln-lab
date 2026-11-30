#!/usr/bin/env python3
"""export-trace.py —— 把一次 /vuln-lab 流水线的子智能体轨迹导出成交付包里的 agent trace。

DSH 会把每个子智能体的完整会话落盘（提示词、每次工具调用及结果），但散在 ~/.dsh/sessions 下，
交付包里看不到。本脚本把它们收拢到 <pkgDir>/trace/：

  trace/
  ├── README.md            索引：阶段 / 起止时间 / 工具调用数 / 结束状态 + 编排器汇报
  ├── NN-<阶段>.md         可读版：任务提示词 → 每步的工具调用（参数截断）+ 结果（截断）→ 最终返回
  └── raw/NN-<阶段>.jsonl  原始事件（zstd 解压后的完整记录，不截断）

用法：export-trace.py CVE-2024-4340 [--pkg-dir DIR] [--sessions DIR] [--max-chars 1500]
只读 ~/.dsh/sessions，只写 pkgDir/trace/。不做任何模型调用。
"""
import argparse, glob, json, os, re, subprocess, sys, time

ap = argparse.ArgumentParser()
ap.add_argument("cve")
ap.add_argument("--pkg-dir", default=None, help="默认 ~/vuln-lab/deliverables/<CVE>")
ap.add_argument("--sessions", default=None, help="DSH 会话目录（默认：工作区 agentic 的会话目录）")
ap.add_argument("--max-chars", type=int, default=1500, help="工具结果在可读版里的截断长度")
ap.add_argument("--status", default="", help="写进 README 的流水线状态（由调用方传入）")
a = ap.parse_args()

CVE = a.cve.upper()
PKG = os.path.expanduser(a.pkg_dir or f"~/vuln-lab/deliverables/{CVE}")
SESS = os.path.expanduser(a.sessions or "~/.dsh/sessions/--Users-fantasy-Desktop-home-~7814~7A76~751F~76F8~5173-~6BD4~8D5B-datacon-agentic--")
OUT = os.path.join(PKG, "trace")
os.makedirs(os.path.join(OUT, "raw"), exist_ok=True)
for old in glob.glob(f"{OUT}/[0-9][0-9]-*") + glob.glob(f"{OUT}/raw/[0-9][0-9]-*"):
    os.remove(old)


def dec(path):
    """zstd 解压一个会话文件 → 事件列表（解析失败的行跳过）。"""
    try:
        txt = subprocess.run(["zstd", "-dc", path], capture_output=True, text=True, timeout=120).stdout
    except Exception:
        return []
    ev = []
    for line in txt.splitlines():
        try:
            ev.append(json.loads(line))
        except Exception:
            pass
    return ev


def hm(ms):
    return time.strftime("%H:%M:%S", time.localtime(ms / 1000)) if ms else "?"


def dur(ms):
    s = int(ms // 1000)
    return f"{s // 60}m{s % 60:02d}s" if s >= 60 else f"{s}s"


def clip(s, n):
    return s if len(s) <= n else s[:n] + f"\n…[截断，共 {len(s)} 字符；完整内容见 raw/]"


# ---------- 1. 找主会话 + 本次 workflow job ----------
# DSH 会复用空白会话，同一个会话文件里可能有多条 /vuln-lab 命令（甚至不同 CVE）；
# 以"标签 = vuln-lab <CVE> 的 workflow job"为准，取 startedAt 最新的那个。
cands = []
for f in glob.glob(f"{SESS}/session-*/session.v4.jsonl.zstd"):
    ev = dec(f)
    if not any(e.get("type") == "command/run" and (e.get("data") or {}).get("name") == "vuln-lab"
              and ((e.get("data") or {}).get("args") or "").split()[0:1] == [CVE] for e in ev):
        continue
    for e in ev:
        d = e.get("data") or {}
        if e.get("type") == "job/registered" and d.get("kind") == "workflow" and d.get("label") == f"vuln-lab {CVE}":
            cands.append((d.get("startedAt") or 0, f, ev, d))
if not cands:
    sys.exit(f"未找到 /vuln-lab {CVE} 的主会话（{SESS}）")
cands.sort()
# 一次 CVE 可能有多次运行（超时后续跑）：全部导出，按时间编号 R1/R2…
runs = []   # (startedAt, 主会话文件, 事件, job, 结算状态, 汇报文本)
for started, f, ev, job in cands:
    settled = next((e["data"] for e in reversed(ev) if e.get("type") == "job/settled" and (e.get("data") or {}).get("jobId") == job["jobId"]), None)
    report = next((c.get("text", "") for e in ev if e.get("type") == "user/message"
                   for c in (e.get("data") or {}).get("content", []) if isinstance(c, dict) and "background job" in c.get("text", "") and job["jobId"] in c.get("text", "")), "")
    runs.append((started, f, ev, job, settled, report))
t_first = runs[0][0]
job, mev = runs[-1][3], runs[-1][2]        # 最新一次运行（状态 / 汇报用它）

# ---------- 2. 各次运行派出的子智能体（会话可能被复用，按创建时间过滤到这个 CVE 的首次运行之后）----------
kids = []   # 每项多一个 run 字段：属于第几次运行
seen = set()
for ri, (started, f, ev, job, _, _) in enumerate(runs, 1):
    for e in ev:
        if e.get("type") != "subagent/catalog":
            continue
        d = dict(e.get("data") or {})
        if CVE.lower() not in (d.get("label") or "").lower() or (d.get("childCreatedAt") or 0) < started - 1000:
            continue
        if d.get("childId") in seen:
            continue
        seen.add(d.get("childId"))
        d["run"] = ri
        kids.append(d)
kids.sort(key=lambda d: d.get("childCreatedAt") or 0)

STAGES = [  # (阶段名, 识别子串) —— 顺序即匹配优先级
    ("probe", "检查本地目录"), ("Analyzer", "（Analyzer）"), ("Generator", "（Generator）"), ("Builder", "（Builder）"),
    ("Validator", "（Validator）"), ("Patcher", "（Patcher）"), ("Solver", "（Solver）"), ("Critic", "（Critic）"), ("Packager", "（Packager）"),
]


def stage_of(prompt):
    for name, needle in STAGES:
        if needle in prompt:
            return name
    return "agent"


def render_toolcall(name, args_raw):
    """工具调用一行摘要：bash 显示 description + command，其它工具显示关键参数。"""
    try:
        args = json.loads(args_raw) if isinstance(args_raw, str) else (args_raw or {})
    except Exception:
        return f"**{name}** `{str(args_raw)[:300]}`"
    if name == "bash":
        head = f"_{args.get('description') or ''}_\n" if args.get("description") else ""
        return f"**bash** {head}```bash\n{clip(args.get('command', ''), 1200)}\n```"
    keys = [k for k in ("path", "file_path", "command", "pattern", "query", "content", "old_string", "new_string", "text") if k in args]
    body = "\n".join(f"- `{k}`: ```\n{clip(str(args[k]), 800)}\n```" if k in ("content", "new_string", "old_string", "text") else f"- `{k}`: `{str(args[k])[:300]}`" for k in keys)
    return f"**{name}**\n{body}" if body else f"**{name}** `{json.dumps(args, ensure_ascii=False)[:300]}`"


# ---------- 3. 逐个子智能体渲染 ----------
rows = []
for i, k in enumerate(kids, 1):
    cid = k.get("childId")
    f = os.path.join(SESS, cid, "session.v4.jsonl.zstd") if cid else None
    ev = dec(f) if f and os.path.exists(f) else []
    ri = f"R{k.get('run', '?')}"
    if not ev:
        rows.append((i, ri, k.get("name", f"child{i}"), None, "会话文件缺失", "", "", 0))
        continue
    # 只认 source.kind == "user" 的消息；runtime-context / skill-catalog / time-context 等是 DSH 注入的上下文
    def user_texts(e):
        d = e.get("data") or {}
        if e.get("type") != "user/message" or (d.get("source") or {}).get("kind") != "user":
            return []
        return [c.get("text", "") for c in d.get("content", []) if isinstance(c, dict) and c.get("type") == "text"]
    first_user = next((t for e in ev for t in user_texts(e)), "")
    stage = stage_of(first_user)
    model = next(((e.get("data") or {}).get("model") for e in ev if e.get("type") == "request/context"), "")
    times = [e.get("time") for e in ev if e.get("time")]
    start, end = (min(times), max(times)) if times else (None, None)
    end_ev = next((e for e in reversed(ev) if e.get("type") == "turn/end"), None)
    reason = (end_ev.get("data") or {}).get("reason") if end_ev else None
    if isinstance(reason, dict) and reason.get("error"):
        # 出错时 reason 里带整段参数，只留错误码和首行
        err = reason["error"]
        reason = {"kind": reason.get("kind"), "code": err.get("code") if isinstance(err, dict) else None, "message": str(err.get("message") if isinstance(err, dict) else err).split("\n")[0][:80]}
    status = json.dumps(reason, ensure_ascii=False)[:160] if reason is not None else "（未结束）"

    results = {}   # callId → 结果文本
    for e in ev:
        if e.get("type") == "tool/result":
            d = e.get("data") or {}
            txt = "\n".join(c.get("text", "") for c in (d.get("message") or {}).get("content", []) if isinstance(c, dict))
            results[d.get("toolCallId") or (d.get("message") or {}).get("toolCallId")] = txt

    steps, calls, final_texts, nstep, structured = [], 0, [], 0, None
    for e in ev:
        t, d = e.get("type"), e.get("data") or {}
        if t == "step/start":
            nstep = d.get("step", nstep + 1)
            steps.append(f"\n### 步骤 {nstep} · {hm(e.get('time'))}\n")
        elif t == "assistant/message":
            for c in (d.get("message") or {}).get("content", []):
                if c.get("type") == "text" and c.get("text", "").strip():
                    steps.append(f"\n> {c['text'].strip()}\n")
                elif c.get("type") == "tool-call":
                    calls += 1
                    if c.get("name") == "structured_output":
                        structured = c.get("arguments")   # 结构化返回（workflow 的 schema 输出）
                    steps.append("\n" + render_toolcall(c.get("name"), c.get("arguments")) + "\n")
                    res = results.get(c.get("id"))
                    if res is not None:
                        steps.append(f"\n<details><summary>结果（{len(res)} 字符）</summary>\n\n```\n{clip(res, a.max_chars)}\n```\n</details>\n")
        elif t == "user/message":
            # 续派/追加指令（非首条）
            for txt in user_texts(e):
                if txt != first_user:
                    steps.append(f"\n---\n**追加指令：**\n\n{clip(txt, 1500)}\n")
    # 最终返回：优先 structured_output（按 schema 返回的 JSON），否则最后一条纯文本 assistant 消息
    if structured is not None:
        try:
            structured = json.dumps(json.loads(structured), ensure_ascii=False, indent=2)
        except Exception:
            pass
    else:
        for e in reversed(ev):
            if e.get("type") == "assistant/message":
                texts = [c.get("text", "") for c in (e.get("data") or {}).get("message", {}).get("content", []) if c.get("type") == "text"]
                if texts:
                    final_texts = texts
                break

    fname = f"{i:02d}-{stage}"
    md = [f"# {i:02d} · {stage}（{ri}）", "",
          f"- 子智能体：`{k.get('name', '')}`（会话 `{cid}`）  · 模型：{model or '?'}",
          f"- 时间：{hm(start)} → {hm(end)}（{dur(end - start) if start and end else '?'}）  · 工具调用：{calls}  · 结束：{status}", "",
          "## 任务提示词", "", "```text", clip(first_user, 6000), "```", ""]
    md += steps
    if structured is not None:
        md += ["", "## 最终返回（structured_output）", "", "```json", str(structured), "```"]
    elif final_texts:
        md += ["", "## 最终返回", ""] + final_texts
    with open(os.path.join(OUT, f"{fname}.md"), "w", encoding="utf-8") as fh:
        fh.write("\n".join(md) + "\n")
    with open(os.path.join(OUT, "raw", f"{fname}.jsonl"), "w", encoding="utf-8") as fh:
        fh.write("\n".join(json.dumps(e, ensure_ascii=False) for e in ev) + "\n")
    rows.append((i, ri, stage, hm(start), status, dur(end - start) if start and end else "?", hm(end), calls))

# ---------- 4. 索引 ----------
latest_status = a.status or (runs[-1][4] or {}).get("status") or "（未结算）"
latest_report = runs[-1][5]
readme = [f"# agent trace —— {CVE}", "",
          "- 运行记录（超时 / 失败后再执行一次命令会断点续跑，每次运行记为一轮 R#）：", "",
          "| 轮 | 后台任务 | 启动 | 状态 |", "|---|---|---|---|"]
for ri, (started, _, _, job, settled, _) in enumerate(runs, 1):
    st = settled or {}
    readme.append(f"| R{ri} | `{job.get('jobId')}` | {hm(started)} | {st.get('status') or '（未结算）'} {(st.get('detail') or '').strip()[:80]} |")
readme += ["", f"- 子智能体共 {len(rows)} 个（下表的 R# 列标明属于哪一轮）",
           "- 可读版：`NN-<阶段>.md`；完整事件：`raw/NN-<阶段>.jsonl`（未截断）", "",
           "| # | 轮 | 阶段 | 开始 | 耗时 | 工具调用 | 结束 |", "|---|---|---|---|---|---|---|"]
for i, ri, st, s, status, d, e, c in rows:
    readme.append(f"| {i:02d} | {ri} | {st} | {s} | {d} | {c} | {status} |")
if latest_report:
    readme += ["", f"## 编排器汇报（{runs[-1][3].get('jobId')}）", "", re.sub(r"^background job [^\n]*\n", "", latest_report).strip(), ""]
with open(os.path.join(OUT, "README.md"), "w", encoding="utf-8") as fh:
    fh.write("\n".join(readme) + "\n")
print(f"trace → {OUT}（{len(runs)} 轮运行，{len(rows)} 个子智能体，{sum(r[7] for r in rows)} 次工具调用）")
