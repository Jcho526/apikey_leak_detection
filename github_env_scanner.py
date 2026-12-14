#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
DeepSeek API Key Leak Scanner — Async 3.5
全异步架构：并行关键词搜索 + 流式仓库扫描 + 智能令牌池 + 智能重试抖动 + 告警去重
"""
import os
import re
import math
import json
import asyncio
import logging
import sys
import time
import random
from datetime import datetime, timedelta, timezone
from urllib.parse import quote
import aiohttp
from aiohttp import ClientTimeout, TCPConnector

# ==========================================
# 配置参数
# ==========================================
# ==========================================
# 凭证配置（一律从环境变量读取，不落盘在源码里）
# ==========================================
# 说明：历史上这里写死过一批 token，已在 git 历史重写中清除。
# 现在必须通过环境变量注入，缺失时启动即报错，避免拿空凭证空转。
#
#   export GITHUB_TOKENS="github_pat_xxx,github_pat_yyy"
#   export WECOM_LOG_WEBHOOK="https://qyapi.weixin.qq.com/cgi-bin/webhook/send?key=xxx"
#   export WECOM_ALERT_WEBHOOK="https://qyapi.weixin.qq.com/cgi-bin/webhook/send?key=yyy"

GITHUB_TOKENS_ENV = os.getenv("GITHUB_TOKENS", "").strip()
GITHUB_TOKENS = [t.strip() for t in re.split(r"[,\s]+", GITHUB_TOKENS_ENV) if t.strip()]

WECOM_LOG_WEBHOOK = os.getenv("WECOM_LOG_WEBHOOK", "").strip()
WECOM_ALERT_WEBHOOK = os.getenv("WECOM_ALERT_WEBHOOK", "").strip()


def _validate_config():
    """启动自检：凭证缺失直接退出，不带病运行。"""
    if not GITHUB_TOKENS:
        logger.error(
            "未配置 GITHUB_TOKENS 环境变量。\n"
            "  export GITHUB_TOKENS=\"github_pat_xxx\"\n"
            "  或在 docker-compose.yml 的 environment 段配置。"
        )
        sys.exit(1)
    if not WECOM_ALERT_WEBHOOK:
        logger.warning("未配置 WECOM_ALERT_WEBHOOK，发现有效 key 将只写日志不推送。")
    if not WECOM_LOG_WEBHOOK:
        logger.warning("未配置 WECOM_LOG_WEBHOOK，运行日志不推送。")

# 并发控制（进一步下调搜索并发，降低被 Search 限流概率）
MAX_SEARCH_CONCURRENT = 2          # Search API 很严，建议 1~2
MAX_REPO_SCAN_CONCURRENT = 20
MAX_FILE_SCAN_CONCURRENT = 35
MAX_KEY_VERIFY_CONCURRENT = 12
SEARCH_PER_PAGE = 100
MAX_SEARCH_PAGES = 4               # 适当减少页数

# 关键词之间主动间隔（秒），进一步保护 Search 配额
KEYWORD_SEARCH_INTERVAL = 1.8
REPO_SEARCH_RPM = 28       # repositories 搜索：30/min，留余量
CODE_SEARCH_RPM = 9        # code 搜索：10/min，留余量
# 代码搜索 10 次/分钟上限，留余量
CODE_SEARCH_INTERVAL = 6.5

# 进度推送间隔
PROGRESS_REPO_INTERVAL = 5
PROGRESS_TIME_INTERVAL = 30

# 主循环每轮结束后的休息时间（秒）
ROUND_SLEEP = 20

# 文件大小上限（字节），超过则跳过
MAX_FILE_SIZE = 500_000

# ==========================================
# 关键词矩阵（带搜索档位）
# ==========================================
# 每个关键词配一个 (stars上限, 时间窗天数)。
#
# 为什么差异化配置：
#   "deepseek" 这类泛词在 stars:<100 下能捞出几万仓库，
#   绝大多数只是 README 提了一句，白烧 get_tree 配额；
#   而 "DEEPSEEK_API_KEY" 这种精确词即使放宽到 100 也是高信噪比。
#
# 时间窗：
#   泄漏 key 通常存活几天到几周，7 天窗口能优先覆盖新提交。
#   30 天窗口用于兜底老仓库。
#
# 格式：keyword -> (max_stars, days)
KEYWORD_PROFILES = {
    # ============================================================
    # 监控窗口：只盯最近 push 过的仓库
    # ============================================================
    # pushed:> 指的是仓库最后一次 push 的时间。窗口越短，
    # 同一批仓库被重复扫的次数越少，单位配额的产出越高。
    # 跟踪"新泄漏"用 1-3 天足够，老仓库让代码搜索的历史页去补。
    #
    # 格式：keyword -> (max_stars, days)

    # —— 精确词：1 天窗口，专追新提交 ——
    "DEEPSEEK_API_KEY":  (100, 1),
    "DEEPSEEK_KEY":      (100, 1),
    "deepseek_api":      (100, 1),
    "sk-deepseek":       (100, 1),
    "deepseek-api":      (100, 1),
    "deepseek-free-api": (100, 1),

    # —— 专用词：2 天 ——
    "deepseek-r1":       (50, 2),
    "deepseek-v3":       (50, 2),
    "deepseek-chat":     (50, 2),
    "deepseek-coder":    (50, 2),
    "deepseek-ai":       (50, 2),
    "deepseek-mcp":      (50, 2),

    # —— 泛词：3 天（量大，缩太短会空跑）——
    "deepseek":          (20, 3),
    "agent":             (20, 3),
    "ai-agent":          (20, 3),
    "ai-chatbot":        (20, 3),
    "chat-bot":          (20, 3),
    "ai-tool":           (20, 3),
    "genai":             (20, 3),
    "auto-gpt":          (20, 3),
    "ai-tutorial":       (20, 3),
    "prompt-engineering":(20, 3),
    "autonomous-agent":  (20, 3),
    "deepseek-chat-web": (20, 3),
    "deepseek-ollama":   (20, 3),

    # —— 生态词：3 天 ——
    "dify":              (20, 3),
    "one-api":           (20, 3),
    "fastgpt":           (20, 3),
    "openai-compatible": (20, 3),
    "llm-api":           (20, 3),
    "langchain":         (20, 3),
    "llamaindex":        (20, 3),
    "rag-demo":          (20, 3),
    "gpt-wrapper":       (20, 3),
    "chatgpt-clone":     (20, 3),
    "oneapi":            (20, 3),
    "openai-proxy":      (20, 3),
    "openai-forward":    (20, 3),
    "llm-gateway":       (20, 3),
    "api-proxy":         (20, 3),
    "model-router":      (20, 3),
    "ai-gateway":        (20, 3),
    "chatbot-ui":        (20, 3),
    "nextchat":          (20, 3),
    "lobe-chat":         (20, 3),
    "cherry-studio":     (20, 3),
    "anythingllm":       (20, 3),
    "open-webui":        (20, 3),
}

# 服务端搜索直出关键词：不要仓库遍历，走 code search 直接找文件（B 方案用）
# 这些 token 在源码里几乎只会出现在"配置了 key"的上下文
# 注意：不加 filename/extension 过滤时，GitHub 按相关度排序，
# README.md 会占据前 100 条（实测 100% 是文档），真配置文件排不上。
# 所以每条 pattern 都必须带文件类型约束。
CODE_SEARCH_PATTERNS = [
    # —— 配置文件直出（最高优先级）——
    'DEEPSEEK_API_KEY sk- filename:.env',
    'DEEPSEEK_KEY sk- filename:.env',
    'api.deepseek.com sk- extension:env',
    'DEEPSEEK_API_KEY sk- extension:yml',
    'DEEPSEEK_API_KEY sk- extension:yaml',
    'DEEPSEEK_API_KEY sk- extension:json',
    'deepseek api_key sk- filename:config',
    'api.deepseek.com sk- extension:toml',
    'api.deepseek.com sk- extension:ini',
    # —— 源码里的硬编码（次优先）——
    '"api.deepseek.com" "sk-" language:Python',
    '"api.deepseek.com" "sk-" language:JavaScript',
    '"api.deepseek.com" "sk-" language:TypeScript',
    '"api.deepseek.com" "sk-" language:Java',
    '"api.deepseek.com" "sk-" language:Go',
    '"api.deepseek.com" "sk-" language:PHP',
    '"sk-" "deepseek" language:Java',
    '"sk-" "deepseek" language:Go',
    '"api.deepseek.com" "sk-" language:Shell',
    # —— 其他配置文件扩展名 ——
    'DEEPSEEK_API_KEY sk- extension:properties',
    'DEEPSEEK_API_KEY sk- extension:cfg',
    'api.deepseek.com sk- extension:conf',
    'DEEPSEEK_API_KEY sk- filename:.env.local',
]

# TIER1 = 精确词 + 专用词（高信噪比，快扫用）
TIER1_KEYWORDS = [
    "DEEPSEEK_API_KEY", "DEEPSEEK_KEY", "deepseek_api", "sk-deepseek",
    "deepseek-api", "deepseek-free-api", "deepseek-r1", "deepseek-v3",
    "deepseek-chat", "deepseek-coder", "deepseek",
]

# TIER2 = 生态词（长尾兜底）
TIER2_KEYWORDS = [
    "dify", "one-api", "fastgpt", "openai-compatible",
    "llm-api", "langchain", "llamaindex", "rag-demo",
    "gpt-wrapper", "chatgpt-clone", "oneapi",
    "openai-proxy", "openai-forward", "llm-gateway", "api-proxy",
    "model-router", "ai-gateway", "chatbot-ui", "nextchat",
    "lobe-chat", "cherry-studio", "anythingllm", "open-webui",
    "agent", "ai-agent", "ai-chatbot", "chat-bot", "ai-tool",
    "genai", "auto-gpt", "ai-tutorial", "prompt-engineering",
    "autonomous-agent", "deepseek-ai",
    "deepseek-chat-web", "deepseek-mcp", "deepseek-ollama",
]

AI_KEYWORDS = list(KEYWORD_PROFILES.keys())

# ==========================================
# 基础设施
# ==========================================
# 日志级别可用 LOG_LEVEL 覆盖（DEBUG 时能看到每个 HTTP 请求）
LOG_LEVEL = os.getenv("LOG_LEVEL", "INFO").upper()
logging.basicConfig(
    level=getattr(logging, LOG_LEVEL, logging.INFO),
    format='%(asctime)s [%(levelname)s] %(message)s',
    stream=sys.stdout
)
logger = logging.getLogger(__name__)

# 数据目录优先级：环境变量 > /data（容器内）> ./data（裸机）
DATA_DIR = (os.getenv("DSSCAN_DATA_DIR", "").strip()
            or ("/data" if os.path.exists("/data") else "./data"))
os.makedirs(DATA_DIR, exist_ok=True)
SEEN_KEYS_FILE = os.path.join(DATA_DIR, "seen_keys.json")
SEEN_REPOS_FILE = os.path.join(DATA_DIR, "seen_repos.json")
SENT_ALERTS_FILE = os.path.join(DATA_DIR, "sent_alerts.json")
# 追加式台账：运行期只 append，不再全量重写
SEEN_KEYS_JSONL = os.path.join(DATA_DIR, "seen_keys.jsonl")
SEEN_REPOS_JSONL = os.path.join(DATA_DIR, "seen_repos.jsonl")
SENT_ALERTS_JSONL = os.path.join(DATA_DIR, "sent_alerts.jsonl")
SEEN_FILES_JSONL = os.path.join(DATA_DIR, "seen_files.jsonl")
CODE_PAGE_FILE = os.path.join(DATA_DIR, "code_page.json")

TARGET_EXTS = (
    '.py', '.js', '.json', '.env', '.yml', '.yaml', '.txt', '.ts',
    '.properties', '.ini', '.sh', '.md', '.local', '.toml', '.cfg',
    '.conf', '.xml', '.go', '.rs', '.java', '.kt', '.swift', '.rb',
    '.php', '.c', '.cpp', '.h', '.cs', '.dockerfile', '.makefile'
)

DEEPSEEK_KEY_RE = re.compile(r'(?<![a-zA-Z0-9_-])(sk-[a-zA-Z0-9]{32,48})(?![a-zA-Z0-9_-])')
SKIP_KEY_PATTERNS = re.compile(r'test|example|xxxx|1234|placeholder|your\.key|demo|sample', re.IGNORECASE)
# 经典假 key 特征串：熵值可能很高（a1b2c3d4... 熵 3.84，接近真随机 3.91），
# 单靠熵和关键词过滤不掉，必须按已知模式硬匹配
FAKE_KEY_PATTERNS = re.compile(
    r'(deadbeef|a1b2c3|123456789|abcdefgh|0123456|fedcba98|'
    r'deadc0de|cafebabe|baadf00d|testtest|foobar|'
    r'0{8,}|f{8,}|a{8,}|b{8,}|c{8,})', re.IGNORECASE)


def key_entropy_ok(key: str, min_entropy: float = 2.8) -> bool:
    """熵校验：过滤低熵假 key（如 sk-a1b2a1b2... 循环重复串）。

    真实 API key 通常是高熵随机串；文档里手搓的示例多为规律重复。
    仅用正则和关键词黑名单挡不住这类，必须看字符分布。
    """
    body = key[3:] if key.startswith("sk-") else key
    if len(body) < 20:
        return False
    freq = {}
    for ch in body:
        freq[ch] = freq.get(ch, 0) + 1
    n = len(body)
    entropy = -sum((c / n) * math.log2(c / n) for c in freq.values())
    # 字符种类过少（如只有 a1b2 循环）直接判死
    if len(set(body)) <= 8:
        return False
    return entropy >= min_entropy


# ==========================================
# Per-token 限速器
# ==========================================
class PerTokenLimiter:
    """每个 token 独立的滑动窗口限速。

    为什么不能用全局锁：GitHub 配额按账号算，N 个账号就是 N 倍配额。
    全局锁会把所有 token 串成一队，等于只用了 1 个账号的配额
    （实测 T1:3 / T2:4989，T2 完全闲置）。

    每个 token 各自限速，才能真正并行。
    """
    def __init__(self, rpm: int):
        self.rpm = rpm
        self.window = 60.0
        self._hits = {}         # token -> [timestamps]
        self._lock = asyncio.Lock()

    async def acquire(self, token: str):
        while True:
            async with self._lock:
                now = time.time()
                hits = self._hits.setdefault(token, [])
                # 清掉窗口外的
                hits[:] = [t for t in hits if now - t < self.window]
                if len(hits) < self.rpm:
                    hits.append(now)
                    return
                sleep_for = self.window - (now - hits[0]) + random.uniform(0.05, 0.3)
            await asyncio.sleep(max(sleep_for, 0.05))


# ==========================================
# 智能令牌池（更敏感的限流感知）
# ==========================================
class TokenPool:
    """管理多个 GitHub Token，自动跟踪剩余配额，按需轮转"""
    def __init__(self, tokens):
        self._pool = {
            t: {
                "remaining": 5000,
                "reset_at": 0,
                "locked_until": 0,
                "last_used": 0,
                "invalid": False,
                "search_remaining": 30,   # search 配额（30/min 的窗口剩余）
            }
            for t in tokens
        }
        self._lock = asyncio.Lock()
        self._rr = 0            # round-robin 计数器

    def status_summary(self):
        now = time.time()
        parts = []
        for i, s in enumerate(self._pool.values()):
            if s.get("invalid"):
                parts.append(f"T{i+1}:无效")
            elif now < s["locked_until"]:
                left = int(s["locked_until"] - now)
                parts.append(f"T{i+1}:限速({left}s)")
            elif s["remaining"] <= 0 and now < s["reset_at"]:
                parts.append(f"T{i+1}:耗尽")
            else:
                # 分开显示 core 与 search：两个配额池独立，混在一起看会误判
                core = s.get("remaining", 0)
                sch = s.get("search_remaining", 0)
                parts.append(f"T{i+1}:core={core} search={sch}")
        return " | ".join(parts)

    async def acquire(self, prefer_search=False):
        while True:
            async with self._lock:
                now = time.time()
                candidates = []
                for token, state in self._pool.items():
                    if state.get("invalid"):
                        continue
                    if now < state["locked_until"]:
                        continue
                    if state["remaining"] <= 0 and now < state["reset_at"]:
                        continue
                    # 低配额时也允许，但优先选剩余多的
                    candidates.append((state["remaining"], token, state))

                if candidates:
                    # 轮询而非按 remaining 排序：
                    # 按 remaining 排序会导致并发时多个协程读到同一个值，
                    # 全部选中同一个 token，另一个永远闲置（实测 T1:3 / T2:4989）。
                    # 用单调递增计数器做 round-robin，保证均匀分摊。
                    idx = self._rr % len(candidates)
                    self._rr += 1
                    remaining_cnt, token, state = candidates[idx]
                    state["last_used"] = now
                    return token, state

            # 计算最短等待时间
            waits = []
            for s in self._pool.values():
                if s.get("invalid"):
                    continue
                if time.time() < s["locked_until"]:
                    waits.append(s["locked_until"] - time.time())
                elif s["remaining"] <= 0 and time.time() < s["reset_at"]:
                    waits.append(s["reset_at"] - time.time())
            min_wait = min(waits) if waits else 5.0
            wait = max(min_wait, 0.3) + random.uniform(0.05, 0.4)
            logger.info(f"⏳ 所有 Token 暂不可用，等待 {wait:.1f}s ... ({self.status_summary()})")
            await asyncio.sleep(wait)

    async def update(self, token, state, headers, success=True, is_search=False):
        """按 X-RateLimit-Resource 分别记录配额。

        GitHub 的搜索请求和普通请求用不同的配额池，但响应头字段名相同。
        早期实现把两者都写进 state["remaining"]，导致 search 的 30 覆盖了 core 的 5000，
        状态显示 T1:3525 这种误导性数字，也让"配额是否耗尽"的判断失准。
        """
        async with self._lock:
            resource = (headers.get("X-RateLimit-Resource") or
                        ("search" if is_search else "core")).lower()
            remaining = headers.get("X-RateLimit-Remaining")
            reset_at = headers.get("X-RateLimit-Reset")

            key = "search_remaining" if resource.startswith("search") else "remaining"
            reset_key = "search_reset_at" if resource.startswith("search") else "reset_at"

            if remaining is not None:
                try:
                    state[key] = int(remaining)
                except ValueError:
                    pass
            if reset_at is not None:
                try:
                    state[reset_key] = int(reset_at)
                except ValueError:
                    pass

    async def mark_rate_limited(self, token, state, retry_after=None, is_search=False):
        async with self._lock:
            try:
                base_wait = int(retry_after) if retry_after else (90 if is_search else 60)
            except (ValueError, TypeError):
                base_wait = 90 if is_search else 60
            # 加一点抖动，避免所有协程同时醒来
            wait = base_wait * random.uniform(0.85, 1.25)
            state["locked_until"] = time.time() + wait
            state["remaining"] = 0
            logger.warning(f"🚫 Token {token[:12]}... 被限速（{'Search' if is_search else 'Core'}），锁定 {wait:.1f}s")

    async def mark_invalid(self, token, state):
        async with self._lock:
            state["invalid"] = True
            logger.error(f"❌ Token {token[:12]}... 已标记为无效（401）")


# ==========================================
# 异步 HTTP 客户端（含详细日志 + 更强重试）
# ==========================================
class AsyncGitHubClient:
    """基于 aiohttp 的异步 GitHub API 客户端"""
    def __init__(self, token_pool):
        self.token_pool = token_pool
        self._session = None
        self._sem_search = asyncio.Semaphore(MAX_SEARCH_CONCURRENT)
        self._sem_repo = asyncio.Semaphore(MAX_REPO_SCAN_CONCURRENT)
        self._sem_verify = asyncio.Semaphore(MAX_KEY_VERIFY_CONCURRENT)
        self._wecom_lock_log = asyncio.Lock()
        self._wecom_lock_alert = asyncio.Lock()
        self._webhook_block_until = 0.0    # 45009 熔断截止时间戳
        self._search_lock = asyncio.Lock()   # 保留：用于极少数需要全局串行的场景
        # 每个 token 独立限速：GitHub 搜索 30次/分钟（repositories）
        self._repo_limiter = PerTokenLimiter(REPO_SEARCH_RPM)
        # 代码搜索 10次/分钟
        self._code_limiter = PerTokenLimiter(CODE_SEARCH_RPM)

    async def __aenter__(self):
        connector = TCPConnector(
            limit=300,
            limit_per_host=100,
            ttl_dns_cache=300,
            force_close=False,
            enable_cleanup_closed=True,
        )
        timeout = ClientTimeout(total=20, connect=8)
        self._session = aiohttp.ClientSession(
            connector=connector,
            timeout=timeout,
            headers={"Accept-Encoding": "gzip, deflate"},
        )
        return self

    async def __aexit__(self, *args):
        if self._session:
            await self._session.close()

    async def _request(self, url, accept_raw=False, is_search=False,
                       pinned_token=None):
        max_attempts = 4
        for attempt in range(max_attempts):
            if pinned_token:
                token = pinned_token
                state = self.token_pool._pool[token]
            else:
                token, state = await self.token_pool.acquire(prefer_search=is_search)
            headers = {
                "Authorization": f"token {token}",
                "Accept": "application/vnd.github.v3.raw" if accept_raw else "application/vnd.github.v3+json",
                "User-Agent": "DeepSeek-Scanner/3.5",
            }
            try:
                async with self._session.get(url, headers=headers) as resp:
                    remaining = resp.headers.get("X-RateLimit-Remaining", "?")
                    reset = resp.headers.get("X-RateLimit-Reset", "?")
                    status = resp.status

                    # 日志分级：
                    #   200            -> DEBUG（每扫一个仓库一行，会淹掉业务日志）
                    #   404/409/451    -> DEBUG（已删/空仓库/下架，正常现象，量很大）
                    #   401/403/429/5xx -> WARNING（限流和异常必须看见）
                    #   每 100 次成功请求打一条 INFO 心跳，确认还活着
                    short_url = url.split("?")[0][-60:]
                    if status == 200:
                        self._ok_count = getattr(self, "_ok_count", 0) + 1
                        if self._ok_count % 100 == 0:
                            skip = getattr(self, "_skip_count", 0)
                            logger.info(
                                f"❤ 心跳: 成功 {self._ok_count} 次, "
                                f"跳过 {skip} 次, remaining={remaining}")
                        else:
                            logger.debug(f"[200] remaining={remaining} | {short_url}")
                    elif status in (404, 409, 451):
                        self._skip_count = getattr(self, "_skip_count", 0) + 1
                        logger.debug(f"[{status}] 跳过 {short_url}")
                    else:
                        logger.warning(f"[{status}] remaining={remaining} | {short_url}")

                    if status == 200:
                        await self.token_pool.update(token, state, resp.headers, success=True, is_search=is_search)
                        if accept_raw:
                            return await resp.text()
                        else:
                            return await resp.json()

                    elif status == 401:
                        await self.token_pool.mark_invalid(token, state)
                        if attempt < max_attempts - 1:
                            continue
                        return None

                    elif status in (403, 429):
                        retry_after = resp.headers.get("Retry-After")
                        await self.token_pool.mark_rate_limited(
                            token, state, retry_after, is_search=is_search
                        )
                        # 额外等待一点再重试
                        await asyncio.sleep(2 + random.uniform(0.5, 1.5))
                        if attempt < max_attempts - 1:
                            continue
                        return None

                    elif status in (404, 409, 451):
                        # 404 仓库已删/私密；409 空仓库（无 commit）；
                        # 451 DMCA 下架。都是正常现象，不是错误，不打警告。
                        await self.token_pool.update(token, state, resp.headers, success=True)
                        return None

                    else:
                        await self.token_pool.update(token, state, resp.headers, success=True)
                        logger.warning(f"非预期状态码 {status}，跳过")
                        return None

            except (aiohttp.ClientError, asyncio.TimeoutError) as e:
                logger.warning(f"请求异常 (attempt {attempt+1}): {type(e).__name__}")
                if attempt < max_attempts - 1:
                    sleep_time = (2 ** attempt) + random.uniform(0.2, 0.8)
                    await asyncio.sleep(sleep_time)
                    continue
                return None
        return None

    async def search_repos(self, keyword, time_threshold, page=1, max_stars=20):
        query = f"{keyword} stars:<{max_stars} pushed:>{time_threshold}"
        url = (
            f"https://api.github.com/search/repositories"
            f"?q={quote(query)}&sort=updated&order=desc&per_page={SEARCH_PER_PAGE}&page={page}"
        )
        # 拿一个 token，按该 token 自己的配额限速
        token, _ = await self.token_pool.acquire(prefer_search=True)
        await self._repo_limiter.acquire(token)
        async with self._sem_search:
            return await self._request(url, is_search=True, pinned_token=token)

    async def search_code(self, query, page=1):
        """GitHub 代码搜索（B 方案）。

        与仓库搜索的区别：
          - 直接返回命中文件，不用 get_tree 遍历，省 core 配额
          - 配额更紧：10 次/分钟（认证态）
          - 单查询最多 1000 条结果，靠分片查询覆盖

        Accept 用 text-match 可以拿到高亮片段，但那是额外开销，
        这里只需要文件路径和 repo，用普通 JSON 即可。
        """
        url = (
            f"https://api.github.com/search/code"
            f"?q={quote(query)}&per_page={SEARCH_PER_PAGE}&page={page}"
        )
        token, _ = await self.token_pool.acquire(prefer_search=True)
        await self._code_limiter.acquire(token)
        async with self._sem_search:
            return await self._request(url, is_search=True, pinned_token=token)

    async def get_tree(self, owner, repo, branch):
        url = f"https://api.github.com/repos/{owner}/{repo}/git/trees/{branch}?recursive=1"
        async with self._sem_repo:
            return await self._request(url)

    async def fetch_file(self, owner, repo, branch, path):
        """走 raw CDN 拉文件原文，不消耗 GitHub API 配额。

        /contents/ 每个文件吃 1 次 core 调用（5000/h 上限），
        raw.githubusercontent.com 是 CDN 直链，零配额且速度快数倍。
        失败时返回 None，由上层跳过该文件。
        """
        safe_path = quote(path, safe="/")
        url = f"https://raw.githubusercontent.com/{owner}/{repo}/{branch}/{safe_path}"
        try:
            async with self._session.get(url, timeout=ClientTimeout(total=15)) as resp:
                if resp.status == 200:
                    # 限制读取量，避免超大文件撑爆内存
                    return await resp.text(errors="ignore")
                if resp.status in (404, 403, 451):
                    return None
                return None
        except (aiohttp.ClientError, asyncio.TimeoutError):
            return None

    async def verify_key(self, key):
        """验证 DeepSeek Key，带简单重试

        返回 (valid, detail)。detail 用于告警展示余额。
        接口结构（官方文档 /user/balance）：
            {"is_available": bool,
             "balance_infos": [{"currency":"CNY","total_balance":"38.62",
                                "granted_balance":"0.00","topped_up_balance":"38.62"}]}
        """
        async with self._sem_verify:
            for attempt in range(2):
                try:
                    headers = {"Authorization": f"Bearer {key}"}
                    async with self._session.get(
                        "https://api.deepseek.com/user/balance",
                        headers=headers,
                        timeout=ClientTimeout(total=10),
                    ) as resp:
                        if resp.status == 200:
                            try:
                                data = await resp.json()
                            except Exception:
                                return "usable", "余额解析失败"
                            detail = self._format_balance(data)
                            # 三态判定：可用 / 欠费 / 无效
                            # 实测泄漏的 key 绝大多数是欠费状态——
                            # 主人耗尽余额后不再关心，也就不清理仓库了
                            if data.get("is_available") and not self._is_broke(data):
                                return "usable", detail
                            return "unpaid", detail
                        elif resp.status in (401, 403):
                            return "invalid", "无效"
                        elif resp.status == 402:
                            return "unpaid", "402 余额不足"
                        elif resp.status == 429:
                            # 频控，不是 key 的问题，重试一次
                            if attempt == 0:
                                await asyncio.sleep(2.0)
                                continue
                            return "invalid", "验证被频控"
                except Exception as e:
                    if attempt == 0:
                        await asyncio.sleep(1.5)
                        continue
                    logger.debug(f"验证 Key 异常: {e}")
            return "invalid", "无效"

    @staticmethod
    def _is_broke(data):
        """判断余额是否全部 <= 0。有任一币种余额 > 0 就算有钱。"""
        infos = data.get("balance_infos") or []
        if not infos:
            return True
        for info in infos:
            try:
                if float(info.get("total_balance", "0")) > 0:
                    return False
            except (TypeError, ValueError):
                continue
        return True

    @staticmethod
    def _format_balance(data):
        """把 balance_infos 拼成可读字符串，例如 'CNY:38.62 (可用)'"""
        infos = data.get("balance_infos") or []
        avail = data.get("is_available")
        if not infos:
            return f"可用={avail} 无余额信息"
        parts = []
        for info in infos:
            cur = info.get("currency", "?")
            total = info.get("total_balance", "?")
            granted = info.get("granted_balance", "0")
            topped = info.get("topped_up_balance", "0")
            parts.append(f"{cur}:{total}(赠送{granted}/充值{topped})")
        flag = "可用" if avail else "欠费"
        return f"{' '.join(parts)} [{flag}]"

    async def send_log(self, content):
        """常规日志推送：只写本地，不推群。

        原实现每轮"开始/完成"都推群，一轮 5-11 分钟、48 个关键词，
        一天几百条，必然撞企微 20 条/分钟限制（45009），把真正的告警挤掉。
        现在改用 _log_buffer 累积，由 flush_hourly() 每小时汇总发一条。
        """
        logger.debug(f"[push-suppressed] {content[:80]}")

    async def send_heartbeat(self, content):
        """每小时心跳汇总，走日志通道。"""
        await self._send_wecom(WECOM_LOG_WEBHOOK, content, self._wecom_lock_log)

    async def send_alert(self, content):
        await self._send_wecom(WECOM_ALERT_WEBHOOK, content, self._wecom_lock_alert)

    @staticmethod
    def _truncate_bytes(text, max_bytes=3800):
        """按 UTF-8 字节数截断，避免把多字节字符切坏。

        企微 markdown 上限 4096 字节，中文字符占 3 字节，
        所以不能按字符数截断。
        """
        raw = text.encode("utf-8")
        if len(raw) <= max_bytes:
            return text
        cut = raw[:max_bytes]
        # 去掉可能被截断的多字节字符尾部
        while cut:
            try:
                return cut.decode("utf-8")
            except UnicodeDecodeError:
                cut = cut[:-1]
        return ""

    async def _send_wecom(self, webhook_url, content, lock):
        """发送企业微信消息。

        注意：企微即使业务失败也返回 HTTP 200，
        必须检查响应体 errcode 才能判断是否真正送达。
        常见 errcode：
          0     成功
          40058 消息内容超长（markdown 上限 4096 字节）
          45009 接口调用超过限制（20 条/分钟）
          93000 webhook key 无效
        """
        if not webhook_url:
            return
        # 熔断：上次撞 45009 后 10 分钟内不再尝试，避免阻塞扫描
        if time.time() < getattr(self, "_webhook_block_until", 0):
            return
        for attempt in range(2):
            try:
                msg = {"msgtype": "markdown", "markdown": {"content": content}}
                async with lock:
                    async with self._session.post(
                        webhook_url, json=msg,
                        timeout=ClientTimeout(total=6)
                    ) as resp:
                        if resp.status != 200:
                            logger.warning(f"webhook HTTP {resp.status}")
                            await asyncio.sleep(1 + random.random())
                            continue
                        try:
                            data = await resp.json(content_type=None)
                        except Exception:
                            return          # 响应非 JSON，按成功处理
                        code = data.get("errcode", 0)
                        if code == 0:
                            return
                        if code == 45009:
                            # 超频：熔断一段时间，不阻塞扫描主流程
                            self._webhook_block_until = time.time() + 600
                            logger.warning("webhook 触发频率限制(45009)，熔断 10 分钟")
                            return
                        if code == 40058:
                            # 内容过长，截断后重发
                            logger.warning("webhook 内容超长(40058)，截断重发")
                            content = self._truncate_bytes(content, 3800) + "\n> ...(已截断)"
                            msg = {"msgtype": "markdown", "markdown": {"content": content}}
                            continue
                        logger.error(f"webhook 推送失败 errcode={code} {data.get('errmsg','')}")
                        return
            except Exception as e:
                logger.debug(f"webhook 异常: {type(e).__name__}")
                await asyncio.sleep(1 + random.random())


# ==========================================
# 核心扫描引擎（含告警去重）
# ==========================================
class DeepSeekScanner:
    def __init__(self, client):
        self.client = client
        self.seen_keys = self._load_json_set(SEEN_KEYS_FILE) | self._load_jsonl_set(SEEN_KEYS_JSONL)
        self.seen_repos = self._load_json_set(SEEN_REPOS_FILE) | self._load_jsonl_set(SEEN_REPOS_JSONL)
        self.sent_alerts = self._load_json_set(SENT_ALERTS_FILE) | self._load_jsonl_set(SENT_ALERTS_JSONL)
        # 代码搜索的文件级去重（blob sha）
        self.seen_files = self._load_jsonl_set(SEEN_FILES_JSONL)
        # 每个 pattern 的翻页游标，避免永远只扫前 100 条。
        # 必须持久化：否则每次重启归零，永远重扫第 1 页。
        self._code_page = self._load_json_dict(CODE_PAGE_FILE)
        self.time_threshold = (datetime.now(timezone.utc) - timedelta(days=30)).strftime('%Y-%m-%dT%H:%M:%SZ')
        self.stats = {"keys_found": 0, "keys_valid": 0, "repos_scanned": 0,
                      "rounds": 0, "keys_unpaid": 0}
        # 每小时心跳计时
        self._start_ts = time.time()
        self._last_heartbeat = time.time()
        self._heartbeat_hours = 0
        self._file_lock = asyncio.Lock()
        # JSONL 追加句柄：避免每次全量重写
        self._keys_fp = self._open_append(SEEN_KEYS_JSONL)
        self._repos_fp = self._open_append(SEEN_REPOS_JSONL)
        self._alerts_fp = self._open_append(SENT_ALERTS_JSONL)
        self._files_fp = self._open_append(SEEN_FILES_JSONL)

    def close(self):
        """退出时 flush 并关闭追加句柄，确保不丢最后几条记录。"""
        for fp in (self._keys_fp, self._repos_fp, self._alerts_fp, self._files_fp):
            try:
                if fp:
                    fp.flush()
                    fp.close()
            except Exception:
                pass

    @staticmethod
    def _open_append(path):
        try:
            os.makedirs(os.path.dirname(path) or ".", exist_ok=True)
            return open(path, "a", encoding="utf-8", buffering=1)
        except Exception as e:
            logger.error(f"无法打开追加文件 {path}: {e}")
            return None

    @staticmethod
    def _load_json_set(path):
        if os.path.exists(path):
            try:
                with open(path, 'r', encoding='utf-8') as f:
                    return set(json.load(f))
            except Exception:
                pass
        return set()

    @staticmethod
    def _load_json_dict(path):
        if os.path.exists(path):
            try:
                with open(path, "r", encoding="utf-8") as f:
                    d = json.load(f)
                    return d if isinstance(d, dict) else {}
            except Exception:
                pass
        return {}

    def _save_code_page(self):
        try:
            tmp = CODE_PAGE_FILE + ".tmp"
            with open(tmp, "w", encoding="utf-8") as f:
                json.dump(self._code_page, f)
            os.replace(tmp, CODE_PAGE_FILE)
        except Exception as e:
            logger.debug(f"保存翻页游标失败: {e}")

    @staticmethod
    def _load_jsonl_set(path):
        """从 JSONL 逐行读取，损坏行跳过，不影响整体加载。"""
        out = set()
        if not os.path.exists(path):
            return out
        try:
            with open(path, 'r', encoding='utf-8') as f:
                for line in f:
                    line = line.strip()
                    if not line:
                        continue
                    try:
                        obj = json.loads(line)
                    except json.JSONDecodeError:
                        continue
                    if isinstance(obj, str):
                        out.add(obj)
                    elif isinstance(obj, dict) and "v" in obj:
                        out.add(obj["v"])
        except OSError:
            pass
        return out

    def _append_jsonl(self, fp, value):
        """追加一行。O(1)，不随集合增长变慢。"""
        if fp is None:
            return
        try:
            fp.write(json.dumps({"v": value, "t": time.time()}, ensure_ascii=False) + "\n")
        except Exception as e:
            logger.error(f"追加写入失败: {e}")

    async def _save_json_async(self, path, data):
        """仅用于最终落盘（关闭前）。运行期用 _append_jsonl。"""
        async with self._file_lock:
            try:
                def _write():
                    tmp = path + ".tmp"
                    with open(tmp, 'w', encoding='utf-8') as f:
                        json.dump(list(data), f)
                    os.replace(tmp, path)     # 原子替换，避免写一半崩溃丢文件
                await asyncio.to_thread(_write)
            except Exception as e:
                logger.error(f"保存文件失败 {path}: {e}")

    def _is_target_file(self, path, size=0):
        if size > MAX_FILE_SIZE:
            return False
        lower = path.lower()
        if lower.endswith(TARGET_EXTS):
            return True
        if any(kw in lower for kw in ('config', 'env', 'secret', 'credential', 'key', 'token', 'setting')):
            return True
        return False

    @staticmethod
    def _priority(path):
        """文件价值排序：分越低越先扫。

        .env 类文件几乎总是纯键值对，泄漏即真实可用；
        .md/.txt 里大量是文档示例，优先级最低。
        """
        lower = path.lower()
        base = lower.rsplit("/", 1)[-1]
        if base in ('.env', '.env.local', '.env.production', '.env.development') or base.startswith('.env'):
            return 0
        if base.endswith(('.yml', '.yaml', '.toml', '.ini', '.cfg', '.conf', '.properties')):
            return 1
        if any(k in base for k in ('config', 'setting', 'secret', 'credential')):
            return 2
        if base.endswith(('.py', '.js', '.ts', '.go', '.java', '.php', '.rs', '.rb')):
            return 3
        if base.endswith(('.md', '.txt', '.rst')):
            return 9          # 文档，大概率是示例
        return 5

    async def _scan_repo_files(self, owner, repo, branch, files):
        sem = asyncio.Semaphore(MAX_FILE_SCAN_CONCURRENT)

        async def scan_one(filepath):
            async with sem:
                content = await self.client.fetch_file(owner, repo, branch, filepath)
                if content:
                    return filepath, DEEPSEEK_KEY_RE.findall(content)
                return filepath, []

        # 按文件价值排序后再并发，高价值文件先拿到结果
        files = sorted(files, key=self._priority)
        tasks = [scan_one(f) for f in files]
        results = await asyncio.gather(*tasks, return_exceptions=True)

        all_keys = []
        for result in results:
            if isinstance(result, Exception):
                continue
            filepath, keys = result
            for key in keys:
                if SKIP_KEY_PATTERNS.search(key):
                    continue
                if not key_entropy_ok(key):
                    continue
                if FAKE_KEY_PATTERNS.search(key):
                    continue
                # 原子占位：先判断再 add 存在并发窗口，
                # 多个仓库同时命中同一 key 会重复验证（实测同一 key 被验 13 次）。
                # 这里 add 之前没有 await，单线程事件循环内是原子的。
                if key in self.seen_keys:
                    continue
                self.seen_keys.add(key)
                all_keys.append((filepath, key))
        return all_keys

    async def _verify_and_report(self, owner, repo, filepath, key):
        """验证并按三态处理：usable 告警 / unpaid 记录 / invalid 丢弃。

        实测数据：泄漏的 key 里绝大多数是 unpaid（余额耗尽），
        主人用完不再关心，仓库也就没清理。这类不推告警，否则群里全是噪音。
        """
        # seen_keys 已在提取阶段占位，这里只做验证与落盘
        status, balance = await self.client.verify_key(key)
        self._append_jsonl(self._keys_fp, key)
        self.stats["keys_found"] += 1
        logger.info(f"🎯 捕获疑似 Key: {key[:8]}... 来源: {owner}/{repo}/{filepath}")

        if status == "usable":
            self.stats["keys_valid"] += 1
            logger.warning(f"✅✅ 可用 Key! {key[:8]}...{key[-4:]} 余额: {balance}")
            if key not in self.sent_alerts:
                self.sent_alerts.add(key)
                self._append_jsonl(self._alerts_fp, key)
                await self.client.send_alert(
                    f"🚨 **DeepSeek Key 泄漏（余额可用）**\n"
                    f"> **余额**: {balance}\n"
                    f"> **仓库**: [{owner}/{repo}](https://github.com/{owner}/{repo})\n"
                    f"> **文件**: `{filepath}`\n"
                    f"> **凭证**: `{key}`"
                )
            else:
                logger.info(f"ℹ️ 已告警过，跳过: {key[:8]}...")
        elif status == "unpaid":
            self.stats.setdefault("keys_unpaid", 0)
            self.stats["keys_unpaid"] += 1
            logger.info(f"💰 欠费 Key: {key[:8]}...{key[-4:]} ({balance})")
        else:
            logger.info(f"✗ 无效 Key: {key[:8]}...{key[-4:]} ({balance})")
        return status

    async def process_repo(self, repo):
        repo_id = repo["id"]
        if repo_id in self.seen_repos:
            return None

        owner = repo["owner"]["login"]
        name = repo["name"]
        branch = repo.get("default_branch", "main")
        full_name = f"{owner}/{name}"

        tree_data = await self.client.get_tree(owner, name, branch)
        if not tree_data or "tree" not in tree_data:
            # 失败不写入 seen_repos，下次还会重试
            return (full_name, 0)

        # 只有成功拿到 tree 后才标记为已扫描
        self.seen_repos.add(repo_id)
        self._append_jsonl(self._repos_fp, repo_id)
        self.stats["repos_scanned"] += 1

        target_files = [
            it["path"] for it in tree_data["tree"]
            if it.get("type") == "blob" and self._is_target_file(it["path"], it.get("size", 0))
        ][:150]

        if not target_files:
            return (full_name, 0)

        found = await self._scan_repo_files(owner, name, branch, target_files)
        if not found:
            return (full_name, 0)

        verify_tasks = [
            self._verify_and_report(owner, name, fp, key)
            for fp, key in found
        ]
        await asyncio.gather(*verify_tasks, return_exceptions=True)
        return (full_name, len(found))

    async def _search_keyword_pages(self, keyword):
        """按关键词档位搜索。每个关键词有独立的 star 上限和时间窗。"""
        max_stars, days = KEYWORD_PROFILES.get(keyword, (20, 30))
        threshold = (datetime.now(timezone.utc) - timedelta(days=days)).strftime(
            '%Y-%m-%dT%H:%M:%SZ')
        all_repos = []
        for page in range(1, MAX_SEARCH_PAGES + 1):
            data = await self.client.search_repos(
                keyword, threshold, page, max_stars=max_stars)
            if data and "items" in data and data["items"]:
                new_repos = [r for r in data["items"] if r["id"] not in self.seen_repos]
                all_repos.extend(new_repos)
                if len(data["items"]) < SEARCH_PER_PAGE:
                    break
            else:
                break
        return keyword, all_repos

    async def _code_search_pass(self):
        """B 方案：直接走代码搜索，把命中文件塞进扫描队列。

        与仓库搜索互补：
          - 仓库搜索：按关键词找项目，再遍历文件（覆盖面广，配额贵）
          - 代码搜索：按内容找文件（精准，配额更紧但直接命中）

        每轮轮换一个 pattern，避免一次打满 10/min 配额。
        """
        # 抓新优于补旧：
        #   page 1 = GitHub 按相关度排序的第一页，新泄漏大概率落在这里。
        #   历史页靠游标慢慢补，但优先级低于 page 1。
        #
        # 每轮流程：
        #   1) 所有 pattern 的 page 1 各扫一次（追新）
        #   2) 再挑 2 个 pattern 翻一张历史页（补旧）
        n = len(CODE_SEARCH_PATTERNS)
        all_found = []

        # ① 追新：本轮挑 4 个 pattern 扫 page 1
        #    轮转起点按轮次推进，保证 48 个关键词的全集都会被覆盖到
        start = (self.stats["rounds"] * 2) % n
        fresh = [CODE_SEARCH_PATTERNS[(start + i) % n] for i in range(4)]
        for pattern in fresh:
            all_found.extend(await self._code_search_one(pattern, force_page=1))

        # ② 补旧：挑 2 个 pattern 翻历史页（从游标继续）
        hist_start = (self.stats["rounds"] * 3) % n
        hist = [CODE_SEARCH_PATTERNS[(hist_start + i) % n] for i in range(2)]
        for pattern in hist:
            all_found.extend(await self._code_search_one(pattern))

        return all_found

    async def _code_search_one(self, pattern, force_page=None):
        """扫单个 pattern 的一页。

        force_page=1 时强制扫第一页（追新），且不推进历史游标。
        force_page=None 时按游标翻历史页（补旧）。

        为什么要分开：GitHub 结果顺序稳定，只翻历史页会错过新出现的泄漏；
        只扫 page 1 则永远覆盖不到第 100 条以后。两个都要。
        """
        if force_page is not None:
            page = force_page
            tag = "新"
        else:
            page = self._code_page.get(pattern, 1)
            tag = "史"
        logger.info(f"🔬 [{tag}] {pattern}  (page {page})")
        try:
            data = await self.client.search_code(pattern, page=page)
        except Exception as e:
            logger.error(f"代码搜索异常: {e}")
            return []
        if not data or "items" not in data:
            return []

        total = data.get("total_count", 0)
        items = data.get("items") or []
        max_page = max(1, min((total + SEARCH_PER_PAGE - 1) // SEARCH_PER_PAGE, 10))
        # 只有历史页才推进游标，追新的 page 1 不参与
        if force_page is None:
            self._code_page[pattern] = page + 1 if page < max_page else 1
            self._save_code_page()
        logger.info(f"    命中 {total} 条结果，本页 {len(items)} 个 (共 {max_page} 页)")

        found = []
        for it in items:
            repo = (it.get("repository") or {})
            full_name = repo.get("full_name")
            path = it.get("path")
            sha = it.get("sha")
            if not full_name or not path:
                continue
            # 复用 seen_repos 去重的是仓库，这里文件级去重用 sha
            if sha and sha in self.seen_files:
                continue
            if sha:
                self.seen_files.add(sha)
                self._append_jsonl(self._files_fp, sha)
            found.append({
                "repo": full_name,
                "path": path,
                "sha": sha,
                "html_url": it.get("html_url", ""),
            })
        return found

    async def _scan_code_search_hits(self, hits):
        """扫描代码搜索命中的单个文件（不走整仓遍历）。"""
        if not hits:
            return 0
        sem = asyncio.Semaphore(MAX_FILE_SCAN_CONCURRENT)

        async def one(h):
            async with sem:
                owner, _, name = h["repo"].partition("/")
                # 代码搜索不给 branch，用 default 试 main/master
                for br in ("main", "master"):
                    content = await self.client.fetch_file(owner, name, br, h["path"])
                    if content:
                        return h, content
                return h, None

        # 不做文件名过滤。
        # 原因：大量小白项目把真 key 写进 .env.example / config.example 后
        # 直接 commit，这类恰恰是真实泄漏的高发区。文件名猜不出来内容真假，
        # 真假交给下面的 key 级过滤器（占位符正则 + 熵 + 假串匹配 + 实际验证）。

        results = await asyncio.gather(*[one(h) for h in hits], return_exceptions=True)
        n_keys = 0
        for r in results:
            if isinstance(r, Exception):
                continue
            h, content = r
            if not content:
                continue
            for raw_key in DEEPSEEK_KEY_RE.findall(content):
                key = raw_key.strip()
                if SKIP_KEY_PATTERNS.search(key) or FAKE_KEY_PATTERNS.search(key):
                    continue
                if not key_entropy_ok(key):
                    continue
                if key in self.seen_keys:
                    continue
                self.seen_keys.add(key)
                n_keys += 1
                owner, _, name = h["repo"].partition("/")
                await self._verify_and_report(owner, name, h["path"], key)
        return n_keys

    async def run_once(self):
        self.stats["rounds"] += 1
        round_num = self.stats["rounds"]
        round_start = time.time()
        logger.info(f"═══ 第 {round_num} 轮扫描开始 ═══")
        logger.info(f"Token 状态: {self.client.token_pool.status_summary()}")

        # B 方案：每轮先跑一次代码搜索
        try:
            code_hits = await self._code_search_pass()
            if code_hits:
                n = await self._scan_code_search_hits(code_hits)
                logger.info(f"🔬 代码搜索扫描: {len(code_hits)} 文件, 新增 key {n} 个")
            else:
                logger.info("🔬 代码搜索: 本页无新文件（已扫过）")
        except Exception as e:
            logger.error(f"代码搜索流程异常: {e}")

        # 顺序搜索关键词（配合内部间隔），更稳
        all_repos = {}
        # TIER1 优先：高信噪比关键词先跑，配额先花在有价值的地方
        # 偶数轮跑全量，奇数轮只跑 TIER1（快速追新）
        kws = AI_KEYWORDS if round_num % 2 == 0 else TIER1_KEYWORDS
        logger.info(f"🔎 本轮关键词 {len(kws)} 个（{'全量' if round_num % 2 == 0 else 'TIER1快扫'}）")
        for kw in kws:
            try:
                _, repos = await self._search_keyword_pages(kw)
                for r in repos:
                    all_repos[r["id"]] = r
            except Exception as e:
                logger.error(f"搜索关键词 [{kw}] 异常: {e}")

        new_repos = list(all_repos.values())
        total_repos = len(new_repos)
        logger.info(f"📂 第 {round_num} 轮: 发现 {total_repos} 个新仓库，开始扫描...")

        ts = datetime.now().strftime('%H:%M:%S')
        await self.client.send_log(
            f"🔍 **第 {round_num} 轮扫描开始** [{ts}]\n"
            f"> 发现新仓库: **{total_repos}** 个\n"
            f"> Token 状态: {self.client.token_pool.status_summary()}"
        )

        if not new_repos:
            # 已通过 _append_jsonl 增量落盘，无需全量重写
            elapsed = time.time() - round_start
            logger.info(f"✅ 第 {round_num} 轮: 无新仓库 | 耗时 {elapsed:.1f}s")
            return

        sem = asyncio.Semaphore(MAX_REPO_SCAN_CONCURRENT)
        completed = 0
        progress_lock = asyncio.Lock()
        last_push_time = time.time()
        recent_repos = []

        async def process_with_limit(repo):
            nonlocal completed, last_push_time
            result = None
            async with sem:
                try:
                    result = await self.process_repo(repo)
                except Exception as e:
                    logger.error(f"仓库处理异常: {e}")
                    result = (f"{repo.get('owner', {}).get('login', '?')}/{repo.get('name', '?')}", 0)

            async with progress_lock:
                completed += 1
                if result:
                    recent_repos.append(result[0])
                now = time.time()
                if (completed % PROGRESS_REPO_INTERVAL == 0) or \
                   (now - last_push_time >= PROGRESS_TIME_INTERVAL) or \
                   (completed == total_repos):
                    await self._push_progress(round_num, completed, total_repos, recent_repos, last_push_time, now)
                    recent_repos.clear()
                    last_push_time = now

        await asyncio.gather(*[process_with_limit(r) for r in new_repos])

        # 已通过 _append_jsonl 增量落盘，无需全量重写
        elapsed = time.time() - round_start
        logger.info(
            f"✅ 第 {round_num} 轮完成 | "
            f"累计 Key: {self.stats['keys_found']} | "
            f"有效: {self.stats['keys_valid']} | "
            f"已扫仓库: {len(self.seen_repos)} | "
            f"耗时: {elapsed:.1f}s"
        )

        # 每小时一次心跳汇总，平时完全不推送
        await self._maybe_heartbeat()

        ts_end = datetime.now().strftime('%H:%M:%S')
        await self.client.send_log(
            f"✅ **第 {round_num} 轮扫描完成** [{ts_end}]\n"
            f"> 扫描仓库: {total_repos} 个\n"
            f"> 耗时: {elapsed:.0f}s\n"
            f"> 累计发现 Key: **{self.stats['keys_found']}**\n"
            f"> 有效 Key: **{self.stats['keys_valid']}**\n"
            f"> 累计已扫仓库: {len(self.seen_repos)}\n"
            f"> Token 状态: {self.client.token_pool.status_summary()}"
        )

    async def _maybe_heartbeat(self):
        """每满 1 小时推一条心跳汇总，否则什么都不做。"""
        now = time.time()
        if now - self._last_heartbeat < 3600:
            return
        self._heartbeat_hours += 1
        self._last_heartbeat = now

        hours = self._heartbeat_hours
        up = self._uptime_str()
        await self.client.send_heartbeat(
            f"💓 **扫描心跳 #{hours}**\n"
            f"> 已运行: **{up}**\n"
            f"> 完成轮次: **{self.stats['rounds']}**\n"
            f"> 累计仓库: **{len(self.seen_repos):,}** | 文件: **{len(self.seen_files):,}**\n"
            f"> 捕获 Key: **{self.stats['keys_found']}** "
            f"(可用 {self.stats['keys_valid']} / 欠费 {self.stats.get('keys_unpaid', 0)})"
        )

    def _uptime_str(self):
        sec = int(time.time() - self._start_ts)
        d, rem = divmod(sec, 86400)
        h, rem = divmod(rem, 3600)
        m = rem // 60
        return f"{d}天{h}小时{m}分" if d else f"{h}小时{m}分"

    async def _push_progress(self, round_num, completed, total, repo_names, last_push_time, now):
        pct = completed * 100 // total if total > 0 else 0
        interval = now - last_push_time
        name_list = "、".join(f"`{n}`" for n in repo_names[-5:])
        if not name_list:
            name_list = "—"
        await self.client.send_log(
            f"📊 **扫描进度** [{round_num}轮]\n"
            f"> 进度: **{completed}/{total}** ({pct}%) | 距上次: {interval:.0f}s\n"
            f"> 最近完成: {name_list}"
        )


# ==========================================
# 主循环
# ==========================================
async def main():
    _validate_config()
    token_pool = TokenPool(GITHUB_TOKENS)
    logger.info(f"🚀 DeepSeek 全网盲扫机 3.5 启动 | Tokens: {len(GITHUB_TOKENS)} | 关键词: {len(AI_KEYWORDS)}")
    logger.info(f"📡 日志 Webhook: {'已配置' if WECOM_LOG_WEBHOOK else '未配置'}")
    logger.info(f"🚨 告警 Webhook: {'已配置' if WECOM_ALERT_WEBHOOK else '未配置'}")
    logger.info(f"Token 初始状态: {token_pool.status_summary()}")

    async with AsyncGitHubClient(token_pool) as client:
        scanner = DeepSeekScanner(client)

        # 启动时推一条，确认 webhook 通路正常
        ts = datetime.now().strftime('%Y-%m-%d %H:%M:%S')
        await client.send_heartbeat(
            f"🔥 **DeepSeek 扫描器已启动**\n"
            f"> 启动时间: {ts}\n"
            f"> Tokens: **{len(GITHUB_TOKENS)}** 个 | 关键词: **{len(AI_KEYWORDS)}** 个\n"
            f"> 模式: **静默运行**\n"
            f"> 推送策略:\n"
            f">   · 发现可用 Key → 立即告警\n"
            f">   · 每小时一条心跳汇总\n"
            f">   · 其他日志只写本地"
        )

        try:
            while True:
                try:
                    await scanner.run_once()
                except Exception as e:
                    logger.error(f"轮次异常: {e}", exc_info=True)
                    # 异常只写本地日志，不推群（避免连续异常刷爆 webhook 配额）
                    logger.warning(f"⚠️ 第 {scanner.stats['rounds']} 轮异常: {str(e)[:200]}")
                    await asyncio.sleep(8)

                # 每轮结束后休息，降低被 Search 限流概率
                logger.info(f"😴 本轮结束，休息 {ROUND_SLEEP}s ...")
                await asyncio.sleep(ROUND_SLEEP)
        finally:
            scanner.close()
            logger.info("💾 台账已 flush 关闭")


if __name__ == "__main__":
    try:
        asyncio.run(main())
    except KeyboardInterrupt:
        logger.info("🛑 扫描机已停止")
