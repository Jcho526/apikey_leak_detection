#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
stats.py —— 扫描器运行统计与日报

用法：
    python3 stats.py                # 打印当前统计
    python3 stats.py --json         # 输出 JSON
    python3 stats.py --push         # 推送到企微群

数据来源：data/ 目录下的 JSONL 台账 + systemd journal
"""
import argparse
import json
import os
import subprocess
import sys
import time
from collections import Counter
from datetime import datetime, timedelta, timezone
from pathlib import Path

DATA_DIR = os.getenv("DSSCAN_DATA_DIR", "/data" if os.path.exists("/data") else "./data")
SERVICE = "deepseek-scanner"


def _load_jsonl(path):
    out = []
    p = Path(path)
    if not p.exists():
        return out
    with p.open("r", encoding="utf-8") as f:
        for line in f:
            line = line.strip()
            if not line:
                continue
            try:
                out.append(json.loads(line))
            except json.JSONDecodeError:
                continue
    return out


def _service_info():
    """从 systemd 取服务状态。非 systemd 环境返回空。"""
    info = {}
    try:
        out = subprocess.run(
            ["systemctl", "show", SERVICE, "--no-pager",
             "-p", "ActiveState", "-p", "ActiveEnterTimestamp",
             "-p", "NRestarts", "-p", "MemoryCurrent"],
            capture_output=True, text=True, timeout=5).stdout
        for line in out.splitlines():
            if "=" in line:
                k, v = line.split("=", 1)
                info[k] = v
    except (FileNotFoundError, subprocess.TimeoutExpired):
        pass
    return info


def _journal_lines(since="24 hours ago"):
    """从 journal 取日志。失败时返回空列表。"""
    try:
        out = subprocess.run(
            ["journalctl", "-u", SERVICE, "--no-pager", "--since", since],
            capture_output=True, text=True, timeout=15).stdout
        return out.splitlines()
    except (FileNotFoundError, subprocess.TimeoutExpired):
        return []


def collect():
    seen_repos = _load_jsonl(os.path.join(DATA_DIR, "seen_repos.jsonl"))
    seen_keys = _load_jsonl(os.path.join(DATA_DIR, "seen_keys.jsonl"))
    seen_files = _load_jsonl(os.path.join(DATA_DIR, "seen_files.jsonl"))
    alerts = _load_jsonl(os.path.join(DATA_DIR, "sent_alerts.jsonl"))

    # 按天分桶（用写入时间戳 t）
    def by_day(records):
        buckets = Counter()
        for r in records:
            ts = r.get("t")
            if not ts:
                continue
            day = datetime.fromtimestamp(ts, timezone.utc).strftime("%Y-%m-%d")
            buckets[day] += 1
        return dict(sorted(buckets.items()))

    repo_by_day = by_day(seen_repos)
    key_by_day = by_day(seen_keys)

    # 从日志统计轮次和配额
    lines = _journal_lines("7 days ago")
    rounds_done = sum(1 for l in lines if "轮完成" in l)
    rounds_start = sum(1 for l in lines if "轮扫描开始" in l)
    invalid_keys = sum(1 for l in lines if "无效 Key" in l)
    unpaid_keys = sum(1 for l in lines if "欠费 Key" in l)
    valid_keys = sum(1 for l in lines if "可用 Key" in l)
    code_search = sum(1 for l in lines if "代码搜索:" in l)

    svc = _service_info()
    mem_raw = svc.get("MemoryCurrent", "")
    try:
        mem_mb = int(mem_raw) / 1048576 if mem_raw.isdigit() else 0
    except (ValueError, TypeError):
        mem_mb = 0

    return {
        "generated_at": datetime.now(timezone.utc).isoformat(timespec="seconds"),
        "service": {
            "state": svc.get("ActiveState", "unknown"),
            "started_at": svc.get("ActiveEnterTimestamp", ""),
            "restarts": int(svc.get("NRestarts", 0) or 0),
            "memory_mb": round(mem_mb, 1),
        },
        "totals": {
            "repos": len(seen_repos),
            "files": len(seen_files),
            "keys": len(seen_keys),
            "alerts": len(alerts),
            "rounds": rounds_done,
        },
        "last_7d": {
            "rounds_started": rounds_start,
            "rounds_done": rounds_done,
            "code_searches": code_search,
            "keys_usable": valid_keys,
            "keys_unpaid": unpaid_keys,
            "keys_invalid": invalid_keys,
        },
        "by_day": {
            "repos": repo_by_day,
            "keys": key_by_day,
        },
    }


def render_text(st):
    L = []
    L.append("═" * 46)
    L.append(f" DeepSeek Key 扫描统计  {st['generated_at'][:19]} UTC")
    L.append("═" * 46)

    svc = st["service"]
    L.append("")
    L.append("【服务】")
    L.append(f"  状态     {svc['state']}")
    L.append(f"  启动于   {svc['started_at']}")
    L.append(f"  重启     {svc['restarts']} 次")
    L.append(f"  内存     {svc['memory_mb']} MB")

    t = st["totals"]
    L.append("")
    L.append("【累计】")
    L.append(f"  扫描仓库   {t['repos']:,}")
    L.append(f"  扫描文件   {t['files']:,}  (代码搜索)")
    L.append(f"  捕获 Key   {t['keys']:,}")
    L.append(f"  有效告警   {t['alerts']:,}")
    L.append(f"  完成轮次   {t['rounds']:,}")

    d = st["last_7d"]
    L.append("")
    L.append("【近 7 天】")
    L.append(f"  启动轮次   {d['rounds_started']}")
    L.append(f"  完成轮次   {d['rounds_done']}")
    L.append(f"  代码搜索   {d['code_searches']} 次")
    L.append(f"  可用 Key   {d['keys_usable']}")
    L.append(f"  欠费 Key   {d['keys_unpaid']}")
    L.append(f"  无效 Key   {d['keys_invalid']}")

    if st["by_day"]["repos"]:
        L.append("")
        L.append("【每日新增仓库】")
        for day, n in list(st["by_day"]["repos"].items())[-7:]:
            bar = "█" * min(int(n / max(st["by_day"]["repos"].values()) * 20), 20)
            L.append(f"  {day}  {n:>6,}  {bar}")

    L.append("")
    L.append("═" * 46)
    return "\n".join(L)


def render_markdown(st):
    t, d, svc = st["totals"], st["last_7d"], st["service"]
    today = datetime.now().strftime("%Y-%m-%d")
    lines = [
        f"📊 **扫描日报 {today}**",
        f"> 服务: {svc['state']} | 内存 {svc['memory_mb']}MB | 重启 {svc['restarts']}次",
        f"> 累计仓库: **{t['repos']:,}** | 文件: **{t['files']:,}**",
        f"> 捕获 Key: **{t['keys']}** | 有效: **{t['alerts']}**",
        f"> 完成轮次: **{t['rounds']}**",
    ]
    lines.append(
        f"> 近7天验证: ✅可用{d['keys_usable']} / 💰欠费{d['keys_unpaid']} / ❌无效{d['keys_invalid']}")
    return "\n".join(lines)


def push(st):
    url = os.getenv("WECOM_LOG_WEBHOOK", "").strip()
    if not url:
        print("未配置 WECOM_LOG_WEBHOOK，跳过推送")
        return
    try:
        import urllib.request
        body = json.dumps({
            "msgtype": "markdown",
            "markdown": {"content": render_markdown(st)},
        }).encode()
        req = urllib.request.Request(
            url, data=body, headers={"Content-Type": "application/json"})
        with urllib.request.urlopen(req, timeout=10) as r:
            resp = json.loads(r.read())
            if resp.get("errcode") == 0:
                print("推送成功")
            else:
                print(f"推送失败: {resp}")
    except Exception as e:
        print(f"推送异常: {type(e).__name__}: {e}")


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--json", action="store_true", help="输出 JSON")
    ap.add_argument("--push", action="store_true", help="推送到企微")
    args = ap.parse_args()

    st = collect()
    if args.json:
        print(json.dumps(st, ensure_ascii=False, indent=2))
    else:
        print(render_text(st))
    if args.push:
        push(st)


if __name__ == "__main__":
    main()
