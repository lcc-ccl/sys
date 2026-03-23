# ============================================================
# 外部威胁情报同步器 - Intel Syncer
# 定时从外部权威情报源拉取最新黑名单并同步至本地 Redis
# ============================================================

import os
import re
import time
import asyncio
import logging
import hashlib
from typing import (
    Any, Dict, List, Optional, Set,
    Callable, Awaitable
)
from dataclasses import dataclass, field
from enum import Enum
from urllib.parse import urlparse
from datetime import datetime, timezone
import json

import aiohttp
import redis.asyncio as redis

logger = logging.getLogger(__name__)


# ============================================================
# 数据结构定义
# ============================================================

class IntelSourceType(Enum):
    """情报来源类型"""
    PHISHTANK = "phishtank"       # PhishTank 钓鱼数据库
    OPENPHISH = "openphish"       # OpenPhish 开源情报
    GOOGLE_SB = "google_sb"       # Google Safe Browsing API
    VIRUSTOTAL = "virustotal"     # VirusTotal API
    URLHAUS = "urlhaus"           # Abuse.ch URLhaus
    HYPERQUACK = "hyperquack"     # Google Safe Browsing Lookup API
    LOCAL_FILE = "local_file"      # 本地黑名单文件


@dataclass
class IntelSource:
    """
    情报来源配置

    封装每个外部情报源的基本信息、拉取间隔和信誉权重
    """
    name: str                              # 来源名称
    source_type: IntelSourceType           # 来源类型
    url: str                               # 数据端点（API / RSS / 文件）
    api_key: Optional[str] = None          # API密钥
    enabled: bool = True                  # 是否启用
    pull_interval_seconds: int = 3600     # 拉取间隔（秒），默认1小时
    ttl_seconds: int = 86400               # Redis中TTL（秒），默认24小时
    weight: float = 1.0                   # 在ScoringEngine中的信誉权重（0.0-1.0）
    false_positive_rate: float = 0.0       # 近期的误报率（由AdaptiveTuner更新）
    last_pull_at: Optional[float] = None  # 上次拉取时间戳
    entries_pulled: int = 0               # 累计拉取条目数
    reliability_score: float = 0.95        # 可靠性评分（1.0为最高）

    def is_due_for_sync(self) -> bool:
        """判断是否到了下次拉取时间"""
        if not self.enabled:
            return False
        if self.last_pull_at is None:
            return True
        elapsed = time.time() - self.last_pull_at
        return elapsed >= self.pull_interval_seconds


@dataclass
class IntelEntry:
    """
    单条情报条目

    代表从外部情报源获取的一个威胁指标
    """
    url: Optional[str] = None              # 恶意URL
    domain: Optional[str] = None           # 恶意域名
    ip: Optional[str] = None               # 恶意IP地址
    md5: Optional[str] = None              # 恶意文件MD5
    source: str = ""                       # 来源名称
    source_type: IntelSourceType = IntelSourceType.PHISHTANK
    threat_type: str = "malicious_url"     # 威胁类型
    first_seen: Optional[str] = None       # 首次发现时间
    tags: List[str] = field(default_factory=list)  # 标签
    raw_data: Dict[str, Any] = field(default_factory=dict)  # 原始数据
    pulled_at: float = field(default_factory_factory=time.time)
    expires_at: Optional[float] = None    # 到期时间（TTL）

    def get_redis_key(self) -> str:
        """生成Redis存储键"""
        if self.url:
            key_base = hashlib.md5(self.url.encode()).hexdigest()
            return f"intel:url:{key_base}"
        elif self.domain:
            key_base = hashlib.md5(self.domain.encode()).hexdigest()
            return f"intel:domain:{key_base}"
        elif self.ip:
            return f"intel:ip:{self.ip}"
        elif self.md5:
            return f"intel:md5:{self.md5}"
        return f"intel:unknown:{hashlib.md5(str(time.time()).encode()).hexdigest()}"

    def to_json(self) -> str:
        """序列化为JSON"""
        return json.dumps({
            'url': self.url,
            'domain': self.domain,
            'ip': self.ip,
            'md5': self.md5,
            'source': self.source,
            'source_type': self.source_type.value,
            'threat_type': self.threat_type,
            'first_seen': self.first_seen,
            'tags': self.tags,
            'pulled_at': self.pulled_at,
            'expires_at': self.expires_at,
        }, ensure_ascii=False)

    @classmethod
    def from_json(cls, json_str: str) -> 'IntelEntry':
        """从JSON反序列化"""
        data = json.loads(json_str)
        data['source_type'] = IntelSourceType(data.get('source_type', 'phishtank'))
        return cls(**data)


# ============================================================
# 各来源的具体拉取器
# ============================================================

class PhishTankPuller:
    """
    PhishTank 数据拉取器

    PhishTank 提供免费 API，需注册获取 API Key
    数据格式: JSON，包含 URL、phish_id、phish_detail_url 等
    """

    PHISHTANK_API_URL = "https://checkurl.entsrc.com/api/v3/getdata"
    # 备选免费端点（仅供演示，实际使用时建议申请正式 API Key）
    PHISHTANK_CSV_URL = "https://data.phishtank.com/data/online-valid.csv"

    def __init__(self, api_key: Optional[str] = None):
        self.api_key = api_key or os.getenv("PHISHTANK_API_KEY", "")

    async def pull(self, session: aiohttp.ClientSession) -> List[IntelEntry]:
        """
        从 PhishTank 拉取最新钓鱼 URL

        Returns:
            IntelEntry 列表
        """
        entries: List[IntelEntry] = []

        if self.api_key:
            # 使用正式 API（带 API Key）
            try:
                params = {'format': 'json', 'app_name': 'malicious_site_detector'}
                headers = {'Authorization': f'Token {self.api_key}'}

                async with session.get(
                    self.PHISHTANK_API_URL,
                    params=params,
                    headers=headers,
                    timeout=aiohttp.ClientTimeout(total=30)
                ) as resp:
                    if resp.status == 200:
                        data = await resp.json()
                        entries = self._parse_phishtank_response(data)
                    else:
                        logger.warning(f"PhishTank API 返回状态码: {resp.status}")
            except Exception as e:
                logger.error(f"PhishTank API 请求失败: {e}")
        else:
            # 免费 CSV 端点（直接从公开数据文件拉取）
            logger.info("使用 PhishTank 免费 CSV 端点（无 API Key）")
            entries = await self._pull_from_csv(session)

        return entries

    async def _pull_from_csv(self, session: aiohttp.ClientSession) -> List[IntelEntry]:
        """从 CSV 文件拉取数据（无需 API Key）"""
        entries: List[IntelEntry] = []
        try:
            async with session.get(
                self.PHISHTANK_CSV_URL,
                timeout=aiohttp.ClientTimeout(total=60)
            ) as resp:
                if resp.status == 200:
                    content = await resp.text()
                    for line in content.splitlines():
                        if not line or line.startswith('#'):
                            continue
                        parts = line.split(',')
                        if len(parts) >= 2:
                            url = parts[1].strip().strip('"')
                            if url.startswith('http'):
                                entries.append(IntelEntry(
                                    url=url,
                                    source="phishtank",
                                    source_type=IntelSourceType.PHISHTANK,
                                    threat_type="phishing"
                                ))
        except Exception as e:
            logger.error(f"PhishTank CSV 拉取失败: {e}")
        return entries

    def _parse_phishtank_response(self, data: Dict) -> List[IntelEntry]:
        """解析 PhishTank JSON 响应"""
        entries: List[IntelEntry] = []
        for item in data.get('urls', []):
            url = item.get('url', '')
            if url:
                entries.append(IntelEntry(
                    url=url,
                    source="phishtank",
                    source_type=IntelSourceType.PHISHTANK,
                    threat_type=item.get('phish_detail_page', {}).get('phish_type', 'phishing'),
                    first_seen=item.get('phish_detail_page', {}).get('submission_time'),
                    raw_data=item
                ))
        return entries


class OpenPhishPuller:
    """
    OpenPhish 数据拉取器

    OpenPhish 提供免费的威胁情报 feed，无需注册
    数据格式: 每行一个恶意 URL
    """

    OPENPHISH_FEED_URL = "https://openphish.com/feed.txt"

    async def pull(self, session: aiohttp.ClientSession) -> List[IntelEntry]:
        """
        从 OpenPhish 拉取最新钓鱼 URL

        Returns:
            IntelEntry 列表
        """
        entries: List[IntelEntry] = []
        try:
            async with session.get(
                self.OPENPHISH_FEED_URL,
                timeout=aiohttp.ClientTimeout(total=30)
            ) as resp:
                if resp.status == 200:
                    content = await resp.text()
                    for line in content.splitlines():
                        line = line.strip()
                        if line and line.startswith('http'):
                            # OpenPhish 每行是一个 URL
                            parsed = urlparse(line)
                            entries.append(IntelEntry(
                                url=line,
                                domain=parsed.netloc,
                                source="openphish",
                                source_type=IntelSourceType.OPENPHISH,
                                threat_type="phishing"
                            ))
                else:
                    logger.warning(f"OpenPhish 返回状态码: {resp.status}")
        except Exception as e:
            logger.error(f"OpenPhish 拉取失败: {e}")
        return entries


class GoogleSafeBrowsingSyncer:
    """
    Google Safe Browsing API v4 拉取器

    需要 API Key，支持 Lookup API（本地比对）和 Update API（推送更新）
    """

    GSB_LOOKUP_URL = "https://safebrowsing.googleapis.com/v4/threatMatches:find"

    def __init__(self, api_key: Optional[str] = None):
        self.api_key = api_key or os.getenv("GSB_API_KEY", "")

    async def pull(self, session: aiohttp.ClientSession, urls: List[str]) -> List[IntelEntry]:
        """
        使用 Google Safe Browsing Lookup API 检查 URL

        注意：实际生产中通常是先本地缓存 hash prefix，
        这里演示如何将已知的恶意 URL 从 GSB 拉取回来后同步

        Args:
            session: aiohttp 会话
            urls: 待检查的 URL 列表

        Returns:
            发现的恶意 URL 列表
        """
        entries: List[IntelEntry] = []
        if not self.api_key:
            logger.debug("未配置 GSB API Key，跳过")
            return entries

        if not urls:
            return entries

        # Google Safe Browsing Lookup API 一次最多查询 500 个
        for i in range(0, min(len(urls), 500), 500):
            batch = urls[i:i + 500]
            payload = {
                "client": {
                    "clientId": "malicious_site_detector_feedback",
                    "clientVersion": "1.0"
                },
                "threatInfo": {
                    "threatTypes": [
                        "MALWARE", "SOCIAL_ENGINEERING",
                        "UNWANTED_SOFTWARE", "POTENTIALLY_HARMFUL_APPLICATION"
                    ],
                    "platformTypes": ["ANY_PLATFORM"],
                    "threatEntryTypes": ["URL"],
                    "threatEntries": [{"url": url} for url in batch]
                }
            }

            try:
                async with session.post(
                    f"{self.GSB_LOOKUP_URL}?key={self.api_key}",
                    json=payload,
                    timeout=aiohttp.ClientTimeout(total=15)
                ) as resp:
                    if resp.status == 200:
                        data = await resp.json()
                        matches = data.get('matches', [])
                        for match in matches:
                            threat_url = match.get('threat', {}).get('url', '')
                            if threat_url:
                                entries.append(IntelEntry(
                                    url=threat_url,
                                    source="google_safe_browsing",
                                    source_type=IntelSourceType.GOOGLE_SB,
                                    threat_type=match.get('threatType', 'unknown'),
                                    raw_data=match
                                ))
            except Exception as e:
                logger.error(f"GSB Lookup 失败（batch {i}）: {e}")

        return entries


class VirusTotalPuller:
    """
    VirusTotal API v3 拉取器

    需要 API Key，免费 Key 有速率限制（每分钟 4 次，每天 500 次）
    """

    VT_URL_TEMPLATE = "https://www.virustotal.com/api/v3/urls/{url_id}"

    def __init__(self, api_key: Optional[str] = None):
        self.api_key = api_key or os.getenv("VT_API_KEY", "")

    async def pull(self, session: aiohttp.ClientSession, urls: List[str]) -> List[IntelEntry]:
        """
        从 VirusTotal 拉取 URL 信誉数据

        Args:
            session: aiohttp 会话
            urls: 待查询 URL 列表

        Returns:
            发现的恶意 URL 列表
        """
        entries: List[IntelEntry] = []
        if not self.api_key:
            logger.debug("未配置 VT API Key，跳过")
            return entries

        import xxhash
        headers = {"x-apikey": self.api_key}

        for url in urls[:50]:  # VT 免费 Key 限制每分钟查询数
            try:
                url_id = xxhash.xxh64(url).hexdigest()
                async with session.get(
                    self.VT_URL_TEMPLATE.format(url_id=url_id),
                    headers=headers,
                    timeout=aiohttp.ClientTimeout(total=10)
                ) as resp:
                    if resp.status == 200:
                        data = await resp.json()
                        attrs = data.get('data', {}).get('attributes', {})
                        stats = attrs.get('last_analysis_stats', {})
                        malicious = stats.get('malicious', 0) + stats.get('suspicious', 0)
                        total = sum(stats.values())

                        if malicious > 0 and malicious / max(total, 1) > 0.3:
                            entries.append(IntelEntry(
                                url=url,
                                source="virustotal",
                                source_type=IntelSourceType.VIRUSTOTAL,
                                threat_type="malicious",
                                raw_data={'stats': stats, 'malicious_count': malicious}
                            ))
            except Exception as e:
                logger.debug(f"VT 查询失败 ({url}): {e}")

            await asyncio.sleep(1.5)  # VT 免费 Key 限速：每分钟 4 次

        return entries


class URLhausPuller:
    """
    Abuse.ch URLhaus 拉取器

    URLhaus 提供多种格式的恶意软件 URL 数据，完全免费
    """

    URLHAUS_URL = "https://urlhaus.abuse.ch/downloads/json/"

    async def pull(self, session: aiohttp.ClientSession) -> List[IntelEntry]:
        """
        从 URLhaus 拉取最新恶意软件 URL

        Returns:
            IntelEntry 列表
        """
        entries: List[IntelEntry] = []
        try:
            async with session.get(
                self.URLHAUS_URL,
                timeout=aiohttp.ClientTimeout(total=60)
            ) as resp:
                if resp.status == 200:
                    data = await resp.json()
                    for item in data:
                        url = item.get('url', '')
                        if url:
                            entries.append(IntelEntry(
                                url=url,
                                domain=item.get('domain'),
                                ip=item.get('ip'),
                                source="urlhaus",
                                source_type=IntelSourceType.URLHAUS,
                                threat_type=item.get('threat', 'malware_download'),
                                first_seen=item.get('date_added'),
                                tags=item.get('tags', []),
                                raw_data=item
                            ))
        except Exception as e:
            logger.error(f"URLhaus 拉取失败: {e}")
        return entries


class LocalFilePuller:
    """
    本地黑名单文件拉取器

    支持 txt（一行一个 URL）和 jsonl 格式
    """

    def __init__(self, file_path: str):
        self.file_path = file_path

    async def pull(self) -> List[IntelEntry]:
        """从本地文件拉取黑名单"""
        entries: List[IntelEntry] = []
        try:
            with open(self.file_path, 'r', encoding='utf-8') as f:
                content = f.read()

            # 尝试 JSONL 格式
            if self.file_path.endswith('.jsonl'):
                for line in content.splitlines():
                    line = line.strip()
                    if not line:
                        continue
                    try:
                        item = json.loads(line)
                        url = item.get('url') or item.get('domain')
                        if url:
                            entries.append(IntelEntry(
                                url=url if '://' in url else None,
                                domain=url if '://' not in url else None,
                                source="local_file",
                                source_type=IntelSourceType.LOCAL_FILE,
                                threat_type=item.get('threat_type', 'malicious'),
                                tags=item.get('tags', []),
                                raw_data=item
                            ))
                    except json.JSONDecodeError:
                        continue
            else:
                # 普通文本格式（每行一个 URL）
                for line in content.splitlines():
                    line = line.strip()
                    if line and not line.startswith('#'):
                        if line.startswith('http'):
                            entries.append(IntelEntry(
                                url=line,
                                source="local_file",
                                source_type=IntelSourceType.LOCAL_FILE,
                                threat_type="malicious"
                            ))
                        else:
                            entries.append(IntelEntry(
                                domain=line,
                                source="local_file",
                                source_type=IntelSourceType.LOCAL_FILE,
                                threat_type="malicious"
                            ))
        except Exception as e:
            logger.error(f"本地文件拉取失败 ({self.file_path}): {e}")
        return entries


# ============================================================
# 情报同步引擎
# ============================================================

class IntelSyncer:
    """
    外部威胁情报同步引擎

    核心职责：
    1. 维护多个外部情报源的配置和连接
    2. 定时（可配置间隔）从各源拉取最新数据
    3. 清洗、标准化情报数据
    4. 写入 Redis 快速通道缓存（供 FastPathEvaluator 使用）
    5. 动态调整各来源的信誉权重

    工作流程：
    ┌─────────────────────────────────────────┐
    │  IntelSyncer (主调度器)                  │
    │  - APScheduler 定时触发                 │
    │  - 维护 IntelSource 配置列表             │
    └──────────┬──────────────────────────────┘
                │
    ┌───────────▼──────────────────────────────┐
    │  并行拉取各情报源                         │
    │  PhishTank / OpenPhish / URLhaus / GSB   │
    └──────────┬──────────────────────────────┘
                │
    ┌───────────▼──────────────────────────────┐
    │  情报清洗与标准化                         │
    │  - 去重、URL规范化、字段映射               │
    └──────────┬──────────────────────────────┘
                │
    ┌───────────▼──────────────────────────────┐
    │  写入 Redis 快速通道                      │
    │  intel:url:{hash} / intel:domain:{hash}  │
    │  设置 TTL（按来源配置）                    │
    └──────────┬──────────────────────────────┘
                │
    ┌───────────▼──────────────────────────────┐
    │  更新 ScoringEngine 权重                 │
    │  根据误报率动态调整各来源权重              │
    └─────────────────────────────────────────┘
    """

    # Redis 键前缀
    REDIS_KEY_INTEL_URL = "intel:url:"
    REDIS_KEY_INTEL_DOMAIN = "intel:domain:"
    REDIS_KEY_INTEL_IP = "intel:ip:"
    REDIS_KEY_WEIGHT_PREFIX = "intel:weight:"
    REDIS_KEY_STATS_PREFIX = "intel:stats:"
    REDIS_KEY_LAST_SYNC = "intel:last_sync:"

    def __init__(
        self,
        redis_host: str = "localhost",
        redis_port: int = 6379,
        redis_db: int = 0,
        password: Optional[str] = None,
        http_session: Optional[aiohttp.ClientSession] = None,
    ):
        """
        初始化情报同步引擎

        Args:
            redis_host: Redis 主机
            redis_port: Redis 端口
            redis_db: Redis 数据库编号
            password: Redis 认证密码
            http_session: 共享的 aiohttp 会话
        """
        self.redis_host = redis_host
        self.redis_port = redis_port
        self.redis_db = redis_db
        self.redis_password = password

        self._redis_pool: Optional[redis.ConnectionPool] = None
        self._redis: Optional[redis.Redis] = None
        self._http_session = http_session
        self._owns_session = False

        # 情报源列表
        self._sources: Dict[str, IntelSource] = {}
        self._pullers: Dict[str, Any] = {}

        # 调度器（延迟初始化，避免与 FastAPI 等框架冲突）
        self._scheduler: Optional[Any] = None
        self._scheduler_initialized = False

        # 回调函数：权重变更时通知 ScoringEngine
        self._weight_change_callbacks: List[Callable[[str, float], Awaitable]] = []

        # 统计
        self._stats = {
            'total_syncs': 0,
            'total_entries_synced': 0,
            'source_stats': {},
        }

        self.logger = logging.getLogger(f"{__name__}.IntelSyncer")

    # ============================================================
    # 生命周期管理
    # ============================================================

    async def initialize(self) -> 'IntelSyncer':
        """初始化连接"""
        # Redis 连接
        self._redis_pool = redis.ConnectionPool(
            host=self.redis_host,
            port=self.redis_port,
            db=self.redis_db,
            password=self.redis_password,
            max_connections=20,
            decode_responses=False
        )
        self._redis = redis.Redis(connection_pool=self._redis_pool)
        await self._redis.ping()
        self.logger.info(f"IntelSyncer Redis 连接成功: {self.redis_host}:{self.redis_port}")

        # HTTP 会话
        if self._http_session is None:
            self._http_session = aiohttp.ClientSession(
                timeout=aiohttp.ClientTimeout(total=30),
                connector=aiohttp.TCPConnector(limit=50)
            )
            self._owns_session = True

        # 注册默认情报源
        self._register_default_sources()

        return self

    async def close(self):
        """关闭连接"""
        if self._redis:
            await self._redis.close()
        if self._redis_pool:
            await self._redis_pool.disconnect()
        if self._owns_session and self._http_session:
            await self._http_session.close()
        if self._scheduler:
            self._scheduler.shutdown(wait=False)
        self.logger.info("IntelSyncer 已关闭")

    def add_weight_change_callback(
        self,
        callback: Callable[[str, float], Awaitable]
    ):
        """
        添加权重变更回调

        当某情报源的信誉权重发生变化时，通知 ScoringEngine
        """
        self._weight_change_callbacks.append(callback)

    # ============================================================
    # 情报源注册
    # ============================================================

    def _register_default_sources(self):
        """注册默认情报源"""
        # PhishTank（需 API Key，可选启用）
        phishtank_source = IntelSource(
            name="PhishTank",
            source_type=IntelSourceType.PHISHTANK,
            url="https://data.phishtank.com/data/online-valid.csv",
            api_key=os.getenv("PHISHTANK_API_KEY"),
            enabled=bool(os.getenv("PHISHTANK_API_KEY")),
            pull_interval_seconds=3600,
            ttl_seconds=86400,
            weight=0.95,
            reliability_score=0.95
        )
        self.register_source(phishtank_source)
        self._pullers['phishtank'] = PhishTankPuller(phishtank_source.api_key)

        # OpenPhish（免费，始终启用）
        openphish_source = IntelSource(
            name="OpenPhish",
            source_type=IntelSourceType.OPENPHISH,
            url="https://openphish.com/feed.txt",
            enabled=True,
            pull_interval_seconds=1800,  # 每30分钟
            ttl_seconds=43200,          # 12小时
            weight=0.90,
            reliability_score=0.90
        )
        self.register_source(openphish_source)
        self._pullers['openphish'] = OpenPhishPuller()

        # URLhaus（免费，始终启用）
        urlhaus_source = IntelSource(
            name="URLhaus",
            source_type=IntelSourceType.URLHAUS,
            url="https://urlhaus.abuse.ch/downloads/json/",
            enabled=True,
            pull_interval_seconds=7200,  # 每2小时
            ttl_seconds=86400,
            weight=0.95,
            reliability_score=0.92
        )
        self.register_source(urlhaus_source)
        self._pullers['urlhaus'] = URLhausPuller()

        # Google Safe Browsing（需 API Key）
        gsb_source = IntelSource(
            name="GoogleSafeBrowsing",
            source_type=IntelSourceType.GOOGLE_SB,
            url="https://safebrowsing.googleapis.com/v4/threatMatches:find",
            api_key=os.getenv("GSB_API_KEY"),
            enabled=bool(os.getenv("GSB_API_KEY")),
            pull_interval_seconds=3600,
            ttl_seconds=86400,
            weight=0.98,
            reliability_score=0.98
        )
        self.register_source(gsb_source)
        self._pullers['gsb'] = GoogleSafeBrowsingSyncer(gsb_source.api_key)

        # VirusTotal（需 API Key）
        vt_source = IntelSource(
            name="VirusTotal",
            source_type=IntelSourceType.VIRUSTOTAL,
            url="https://www.virustotal.com/api/v3/urls",
            api_key=os.getenv("VT_API_KEY"),
            enabled=False,  # VT 有严格速率限制，默认关闭
            pull_interval_seconds=300,
            ttl_seconds=43200,
            weight=0.92,
            reliability_score=0.92
        )
        self.register_source(vt_source)
        self._pullers['vt'] = VirusTotalPuller(vt_source.api_key)

        self.logger.info(
            f"已注册 {len(self._sources)} 个情报源: "
            f"{', '.join(s.name for s in self._sources.values())}"
        )

    def register_source(self, source: IntelSource):
        """注册一个情报源"""
        self._sources[source.source_type.value] = source
        self.logger.info(f"情报源已注册: {source.name} (权重={source.weight})")

    def register_local_file(self, file_path: str, name: str = "local"):
        """注册本地文件作为情报源"""
        source = IntelSource(
            name=name,
            source_type=IntelSourceType.LOCAL_FILE,
            url=file_path,
            enabled=True,
            pull_interval_seconds=300,  # 本地文件可以更频繁
            ttl_seconds=3600,
            weight=0.85,
            reliability_score=0.85
        )
        self.register_source(source)
        self._pullers[f'local_{name}'] = LocalFilePuller(file_path)

    def enable_source(self, source_type: str, enabled: bool = True):
        """启用/禁用情报源"""
        if source_type in self._sources:
            self._sources[source_type].enabled = enabled
            self.logger.info(f"情报源 {'启用' if enabled else '禁用'}: {source_type}")

    # ============================================================
    # 核心同步逻辑
    # ============================================================

    async def sync_all(self, force: bool = False) -> Dict[str, int]:
        """
        同步所有到期的情报源（主同步入口）

        Args:
            force: 是否强制同步（忽略时间间隔）

        Returns:
            各来源同步的条目数量
        """
        self._stats['total_syncs'] += 1
        results = {}

        # 并行同步所有启用的情报源
        tasks = []
        source_names = []

        for src_type, source in self._sources.items():
            if source.enabled and (force or source.is_due_for_sync()):
                tasks.append(self._sync_single_source(source))
                source_names.append(src_type)

        if not tasks:
            self.logger.debug("没有需要同步的情报源")
            return results

        self.logger.info(f"开始同步 {len(tasks)} 个情报源...")

        # 并行执行所有拉取任务
        sync_results = await asyncio.gather(*tasks, return_exceptions=True)

        for name, result in zip(source_names, sync_results):
            if isinstance(result, Exception):
                self.logger.error(f"同步失败 [{name}]: {result}")
                results[name] = 0
            else:
                results[name] = result

        total_entries = sum(results.values())
        self._stats['total_entries_synced'] += total_entries
        self._stats['source_stats'].update(results)

        self.logger.info(f"情报同步完成，共获取 {total_entries} 条新条目")

        # 更新 Redis 中的最后同步时间
        await self._update_last_sync_timestamp()

        return results

    async def _sync_single_source(self, source: IntelSource) -> int:
        """
        同步单个情报源

        Args:
            source: 情报源配置

        Returns:
            同步的条目数量
        """
        start_time = time.time()
        source_type_key = source.source_type.value

        try:
            # 调用对应的拉取器
            if source_type_key not in self._pullers:
                self.logger.warning(f"没有找到 {source.name} 的拉取器")
                return 0

            puller = self._pullers[source_type_key]

            # 根据拉取器类型调用
            if isinstance(puller, LocalFilePuller):
                entries = await puller.pull()
            else:
                entries = await puller.pull(self._http_session)

            if not entries:
                self.logger.info(f"{source.name} 未获取到新数据")
                return 0

            # 清洗和标准化
            entries = self._clean_entries(entries)

            # 去重（基于 URL/Domain/IP）
            seen: Set[str] = set()
            deduped_entries = []
            for entry in entries:
                key = entry.url or entry.domain or entry.ip or ""
                if key and key not in seen:
                    seen.add(key)
                    deduped_entries.append(entry)

            entries = deduped_entries

            # 写入 Redis
            synced_count = await self._write_to_redis(entries, source)

            # 更新情报源统计
            source.last_pull_at = time.time()
            source.entries_pulled += len(entries)

            elapsed = time.time() - start_time
            self.logger.info(
                f"同步完成 [{source.name}]: "
                f"获取 {len(entries)} 条，写入 Redis {synced_count} 条，"
                f"耗时 {elapsed:.1f}s"
            )

            return synced_count

        except Exception as e:
            self.logger.error(f"同步情报源 [{source.name}] 时出错: {e}", exc_info=True)
            return 0

    def _clean_entries(self, entries: List[IntelEntry]) -> List[IntelEntry]:
        """
        清洗情报条目

        标准化 URL 格式，过滤无效条目
        """
        cleaned: List[IntelEntry] = []

        for entry in entries:
            # 标准化 URL
            if entry.url:
                entry.url = self._normalize_url(entry.url)
                if not self._is_valid_url(entry.url):
                    entry.url = None

            # 标准化域名
            if entry.domain:
                entry.domain = entry.domain.lower().strip()
                if not entry.url and entry.domain:
                    entry.url = f"http://{entry.domain}"

            # 设置 TTL
            if entry.expires_at is None:
                entry.expires_at = time.time() + 86400  # 默认24小时

            cleaned.append(entry)

        return [e for e in cleaned if e.url or e.domain or e.ip]

    def _normalize_url(self, url: str) -> str:
        """标准化 URL 格式"""
        url = url.strip()
        # 确保有协议
        if not url.startswith(('http://', 'https://')):
            url = 'http://' + url
        # 移除 fragment
        if '#' in url:
            url = url.split('#')[0]
        return url

    def _is_valid_url(self, url: str) -> bool:
        """验证 URL 格式"""
        try:
            result = urlparse(url)
            return bool(result.scheme in ('http', 'https') and result.netloc)
        except Exception:
            return False

    async def _write_to_redis(
        self,
        entries: List[IntelEntry],
        source: IntelSource
    ) -> int:
        """
        将情报条目写入 Redis

        写入位置：
        - URL: intel:url:{md5}
        - Domain: intel:domain:{md5}
        - IP: intel:ip:{ip}

        Args:
            entries: 情报条目列表
            source: 来源配置

        Returns:
            实际写入的条目数量
        """
        if not self._redis:
            raise RuntimeError("Redis 未连接")

        pipe = self._redis.pipeline()
        write_count = 0

        for entry in entries:
            # 根据条目类型选择 Redis 键
            if entry.url:
                key = f"{self.REDIS_KEY_INTEL_URL}{hashlib.md5(entry.url.encode()).hexdigest()}"
            elif entry.domain:
                key = f"{self.REDIS_KEY_INTEL_DOMAIN}{hashlib.md5(entry.domain.encode()).hexdigest()}"
            elif entry.ip:
                key = f"{self.REDIS_KEY_INTEL_IP}{entry.ip}"
            else:
                continue

            # 写入数据
            metadata = {
                'source': entry.source,
                'source_type': entry.source_type.value,
                'threat_type': entry.threat_type,
                'tags': entry.tags,
                'pulled_at': entry.pulled_at,
                'weight': source.weight,
                'first_seen': entry.first_seen,
            }

            pipe.set(key, json.dumps(metadata).encode(), ex=source.ttl_seconds)
            write_count += 1

            # 批量执行（每100条提交一次）
            if write_count % 100 == 0:
                await pipe.execute()
                pipe = self._redis.pipeline()

        # 最终提交
        if write_count % 100 != 0:
            await pipe.execute()

        return write_count

    async def _update_last_sync_timestamp(self):
        """更新最后同步时间戳"""
        if self._redis:
            await self._redis.set(
                f"{self.REDIS_KEY_LAST_SYNC}all",
                str(time.time()).encode(),
                ex=86400
            )

    # ============================================================
    # 动态权重调整
    # ============================================================

    async def adjust_source_weight(
        self,
        source_type: str,
        new_weight: float,
        reason: str = ""
    ):
        """
        动态调整情报源的信誉权重

        当 AdaptiveTuner 发现某来源误报率过高时，自动降低其权重

        Args:
            source_type: 来源类型键
            new_weight: 新的权重值（0.0 - 1.0）
            reason: 调整原因
        """
        if source_type not in self._sources:
            self.logger.warning(f"未知情报源: {source_type}")
            return

        source = self._sources[source_type]
        old_weight = source.weight
        source.weight = max(0.0, min(1.0, new_weight))

        self.logger.info(
            f"调整情报源权重 [{source.name}]: "
            f"{old_weight:.2f} → {new_weight:.2f} "
            f"(原因: {reason})"
        )

        # 同步到 Redis（供 ScoringEngine 查询）
        if self._redis:
            weight_key = f"{self.REDIS_KEY_WEIGHT_PREFIX}{source_type}"
            await self._redis.set(
                weight_key,
                str(new_weight).encode(),
                ex=86400
            )

        # 通知所有回调
        for callback in self._weight_change_callbacks:
            try:
                await callback(source.name, new_weight)
            except Exception as e:
                self.logger.error(f"权重变更回调执行失败: {e}")

    async def get_source_weight(self, source_type: str) -> float:
        """获取情报源当前权重"""
        if source_type in self._sources:
            return self._sources[source_type].weight
        return 0.5  # 默认权重

    # ============================================================
    # 调度管理
    # ============================================================

    def start_scheduler(self, check_interval: int = 60):
        """
        启动 APScheduler 定时调度

        Args:
            check_interval: 检查间隔（秒）
        """
        if self._scheduler_initialized:
            self.logger.warning("调度器已启动，跳过")
            return

        try:
            from apscheduler.schedulers.asyncio import AsyncIOScheduler
            from apscheduler.triggers.interval import IntervalTrigger

            self._scheduler = AsyncIOScheduler()

            # 定时同步任务
            self._scheduler.add_job(
                self._scheduled_sync,
                IntervalTrigger(seconds=check_interval),
                id='intel_sync_job',
                name='外部情报同步任务',
                replace_existing=True
            )

            self._scheduler.start()
            self._scheduler_initialized = True
            self.logger.info(f"情报同步调度器已启动，检查间隔: {check_interval}s")

        except ImportError:
            self.logger.warning(
                "APScheduler 未安装，使用 asyncio 定时循环替代"
            )
            self._start_async_loop_scheduler(check_interval)

    async def _scheduled_sync(self):
        """定时同步任务（由 APScheduler 调用）"""
        try:
            await self.sync_all(force=False)
        except Exception as e:
            self.logger.error(f"定时同步任务失败: {e}")

    def _start_async_loop_scheduler(self, check_interval: int = 60):
        """使用 asyncio 定时循环作为 APScheduler 的替代方案"""
        async def loop():
            while True:
                await asyncio.sleep(check_interval)
                try:
                    await self.sync_all(force=False)
                except Exception as e:
                    self.logger.error(f"异步定时同步失败: {e}")

        async def run():
            loop_task = asyncio.create_task(loop())
            try:
                await asyncio.Event().wait()
            except asyncio.CancelledError:
                loop_task.cancel()

        # 注意：在实际应用中需要在外部处理此任务的取消
        asyncio.create_task(run())
        self._scheduler_initialized = True

    # ============================================================
    # 查询接口
    # ============================================================

    async def lookup_intel(self, url: str) -> Optional[Dict[str, Any]]:
        """
        查询某 URL 在情报库中的记录

        Args:
            url: 目标 URL

        Returns:
            情报记录或 None
        """
        if not self._redis:
            return None

        url_hash = hashlib.md5(url.encode()).hexdigest()

        # 并行查询 URL 和 Domain
        domain = urlparse(url).netloc
        domain_hash = hashlib.md5(domain.encode()).hexdigest()

        pipe = self._redis.pipeline()
        pipe.get(f"{self.REDIS_KEY_INTEL_URL}{url_hash}")
        pipe.get(f"{self.REDIS_KEY_INTEL_DOMAIN}{domain_hash}")
        results = await pipe.execute()

        for result in results:
            if result:
                try:
                    return json.loads(result)
                except json.JSONDecodeError:
                    pass
        return None

    async def is_intel_matched(self, url: str) -> bool:
        """快速检查 URL 是否匹配已知威胁情报"""
        result = await self.lookup_intel(url)
        return result is not None

    # ============================================================
    # 统计与监控
    # ============================================================

    def get_statistics(self) -> Dict[str, Any]:
        """获取同步统计信息"""
        return {
            'total_syncs': self._stats['total_syncs'],
            'total_entries_synced': self._stats['total_entries_synced'],
            'source_stats': self._stats['source_stats'],
            'sources': {
                name: {
                    'enabled': src.enabled,
                    'weight': src.weight,
                    'false_positive_rate': src.false_positive_rate,
                    'last_pull_at': src.last_pull_at,
                    'entries_pulled': src.entries_pulled,
                    'reliability_score': src.reliability_score,
                }
                for name, src in {
                    k: v for k, v in self._sources.items()
                }.items()
            }
        }


# ============================================================
# 便捷函数
# ============================================================

async def create_intel_syncer(
    redis_host: str = "localhost",
    redis_port: int = 6379,
    redis_db: int = 0,
    password: Optional[str] = None,
    http_session: Optional[aiohttp.ClientSession] = None,
) -> IntelSyncer:
    """
    创建情报同步器

    Args:
        redis_host: Redis 主机
        redis_port: Redis 端口
        redis_db: Redis 数据库编号
        password: Redis 密码
        http_session: 共享 HTTP 会话

    Returns:
        配置好的 IntelSyncer 实例
    """
    syncer = IntelSyncer(
        redis_host=redis_host,
        redis_port=redis_port,
        redis_db=redis_db,
        password=password,
        http_session=http_session,
    )
    await syncer.initialize()
    return syncer
