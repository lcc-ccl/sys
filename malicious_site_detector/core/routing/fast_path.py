# ============================================================
# 快速通道模块 - Fast Path
# 实现 O(1) 极速黑名单查询、异步信誉API调用、LSH近似检索
# 目标：毫秒级响应，过滤掉明显恶意/正常的流量
# ============================================================

import os
import re
import time
import asyncio
import hashlib
import logging
from typing import (
    Any, Dict, List, Optional, Set, Tuple, Callable
)
from dataclasses import dataclass, field
from enum import Enum
from urllib.parse import urlparse
import json

import aiohttp
import redis.asyncio as redis
import xxhash

from ..scoring.base_rule import RuleHit

logger = logging.getLogger(__name__)


# ============================================================
# 数据结构定义
# ============================================================

class Decision(Enum):
    """快速通道决策结果"""
    BLOCK = "block"           # 直接拦截
    PASS = "pass"            # 直接放行
    UNKNOWN = "unknown"      # 无法确定，进入主判通道


@dataclass
class FastPathResult:
    """
    快速通道评估结果
    """
    decision: Decision
    confidence: float          # 0.0 - 1.0
    source: str              # 决策来源：redis_lru / api_lookup / lsh_search / unknown
    evidence: str = ""      # 决策依据
    similarity_score: float = 0.0  # LSH相似度
    api_response: Optional[Dict] = None  # 外部API原始响应
    latency_ms: float = 0.0  # 处理耗时

    @property
    def is_decisive(self) -> bool:
        """是否做出了明确决策"""
        return self.decision in (Decision.BLOCK, Decision.PASS)


@dataclass
class ReputationAPIResponse:
    """
    外部信誉API响应
    """
    is_malicious: bool
    threat_type: Optional[str] = None
    confidence: float = 0.0
    api_name: str = ""
    raw_response: Optional[Dict] = None
    error: Optional[str] = None


@dataclass
class LSHQueryResult:
    """
    LSH检索结果
    """
    similar_hashes: List[Tuple[str, float]]  # [(hash_id, similarity_score), ...]
    max_similarity: float = 0.0
    count: int = 0


# ============================================================
# Redis 缓存管理器
# ============================================================

class RedisCacheManager:
    """
    Redis 缓存管理器
    提供 O(1) 复杂度的黑名单/白名单查询
    """

    # 键前缀
    KEY_BLACKLIST_URL = "malware:bl:url:"
    KEY_BLACKLIST_DOMAIN = "malware:bl:domain:"
    KEY_BLACKLIST_IP = "malware:bl:ip:"
    KEY_WHITELIST_URL = "malware:wl:url:"
    KEY_WHITELIST_DOMAIN = "malware:wl:domain:"
    KEY_LSH_BUCKET = "malware:lsh:"
    KEY_LSH_HASH_INDEX = "malware:lsh:idx:"
    KEY_RESULT_CACHE = "malware:result:"
    KEY_RATE_LIMIT = "malware:ratelimit:"

    # TTL 配置
    DEFAULT_TTL = 3600  # 1小时
    LSH_TTL = 86400     # 24小时

    def __init__(
        self,
        host: str = "localhost",
        port: int = 6379,
        db: int = 0,
        password: Optional[str] = None,
        pool_size: int = 20,
        socket_timeout: float = 5.0
    ):
        """
        初始化 Redis 连接池

        Args:
            host: Redis 主机
            port: Redis 端口
            db: 数据库编号
            password: 认证密码
            pool_size: 连接池大小
            socket_timeout: socket 超时
        """
        self.host = host
        self.port = port
        self.db = db
        self.password = password
        self.pool_size = pool_size
        self.socket_timeout = socket_timeout
        self._pool: Optional[redis.ConnectionPool] = None
        self._client: Optional[redis.Redis] = None

    async def connect(self) -> 'RedisCacheManager':
        """建立 Redis 连接"""
        try:
            self._pool = redis.ConnectionPool(
                host=self.host,
                port=self.port,
                db=self.db,
                password=self.password,
                max_connections=self.pool_size,
                socket_timeout=self.socket_timeout,
                decode_responses=False  # 保持二进制兼容
            )
            self._client = redis.Redis(connection_pool=self._pool)

            # 测试连接
            await self._client.ping()
            logger.info(f"Redis连接成功: {self.host}:{self.port}/{self.db}")

        except redis.ConnectionError as e:
            logger.error(f"Redis连接失败: {e}")
            raise

        return self

    async def close(self):
        """关闭连接"""
        if self._client:
            await self._client.close()
        if self._pool:
            await self._pool.disconnect()
        logger.info("Redis连接已关闭")

    @property
    def client(self) -> redis.Redis:
        """获取 Redis 客户端"""
        if not self._client:
            raise RuntimeError("Redis未连接，请先调用connect()")
        return self._client

    # ----- 黑名单操作 -----

    async def add_to_blacklist(
        self,
        url: Optional[str] = None,
        domain: Optional[str] = None,
        ip: Optional[str] = None,
        reason: str = "",
        ttl: int = DEFAULT_TTL
    ) -> bool:
        """
        添加到黑名单

        Args:
            url: URL（精确匹配）
            domain: 域名（精确匹配）
            ip: IP地址
            reason: 标记原因
            ttl: 过期时间（秒）

        Returns:
            是否成功
        """
        try:
            pipe = self.client.pipeline()
            current_time = time.time()
            metadata = json.dumps({
                'reason': reason,
                'added_at': current_time
            })

            if url:
                key = f"{self.KEY_BLACKLIST_URL}{self._hash_key(url)}"
                pipe.set(key, metadata, ex=ttl)

            if domain:
                key = f"{self.KEY_BLACKLIST_DOMAIN}{self._hash_key(domain)}"
                pipe.set(key, metadata, ex=ttl)

            if ip:
                key = f"{self.KEY_BLACKLIST_IP}{self._hash_key(ip)}"
                pipe.set(key, metadata, ex=ttl)

            await pipe.execute()
            return True

        except Exception as e:
            logger.error(f"添加黑名单失败: {e}")
            return False

    async def is_blacklisted(
        self,
        url: Optional[str] = None,
        domain: Optional[str] = None,
        ip: Optional[str] = None
    ) -> Tuple[bool, Optional[str]]:
        """
        检查是否在黑名单中（O(1) 复杂度）

        Returns:
            (是否在黑名单, 原因)
        """
        try:
            # 并行查询所有可能的黑名单键
            keys_to_check = []

            if url:
                keys_to_check.append((f"{self.KEY_BLACKLIST_URL}{self._hash_key(url)}", 'url'))
            if domain:
                keys_to_check.append((f"{self.KEY_BLACKLIST_DOMAIN}{self._hash_key(domain)}", 'domain'))
            if ip:
                keys_to_check.append((f"{self.KEY_BLACKLIST_IP}{self._hash_key(ip)}", 'ip'))

            if not keys_to_check:
                return False, None

            # 使用管道并行查询
            pipe = self.client.pipeline()
            for key, _ in keys_to_check:
                pipe.exists(key)
                pipe.get(key)

            results = await pipe.execute()

            # 检查每个键
            for i in range(0, len(results), 2):
                exists = results[i]
                data = results[i + 1]

                if exists and data:
                    try:
                        metadata = json.loads(data)
                        return True, metadata.get('reason', 'in_blacklist')
                    except json.JSONDecodeError:
                        return True, 'in_blacklist'

            return False, None

        except Exception as e:
            logger.error(f"黑名单查询失败: {e}")
            return False, None

    # ----- LSH 近似匹配 -----

    async def add_lsh_fingerprint(
        self,
        url: str,
        hash_vector: bytes,
        metadata: Optional[Dict] = None,
        ttl: int = LSH_TTL
    ) -> bool:
        """
        添加 URL 的 LSH 指纹

        Args:
            url: 原始URL
            hash_vector: LSH哈希向量（二进制）
            metadata: 元数据
            ttl: 过期时间

        Returns:
            是否成功
        """
        try:
            url_hash = self._hash_key(url)

            # 存储指纹
            key = f"{self.KEY_LSH_HASH_INDEX}{url_hash}"
            pipe = self.client.pipeline()

            # 存储元数据
            meta_key = f"{self.KEY_LSH_BUCKET}meta:{url_hash}"
            meta_data = json.dumps({
                'url': url,
                'metadata': metadata or {}
            })

            pipe.set(key, hash_vector, ex=ttl)
            pipe.set(meta_key, meta_data.encode('utf-8'), ex=ttl)

            await pipe.execute()

            return True

        except Exception as e:
            logger.error(f"添加LSH指纹失败: {e}")
            return False

    async def query_lsh_similar(
        self,
        hash_vector: bytes,
        threshold: float = 0.7,
        max_results: int = 10
    ) -> LSHQueryResult:
        """
        使用 LSH 检索相似的 URL

        注意：标准的 LSH 需要向量索引，这里使用简化的 MinHash 方法：
        - 将哈希向量分成多个band
        - 每个band存储候选集
        - 实际相似度通过Jaccard系数计算

        Args:
            hash_vector: 查询的哈希向量
            threshold: 相似度阈值
            max_results: 最大返回数量

        Returns:
            LSH检索结果
        """
        try:
            result = LSHQueryResult(similar_hashes=[], max_similarity=0.0)

            # 将哈希向量分成 bands
            band_size = 16  # 每个band的大小
            bands = self._split_into_bands(hash_vector, band_size)

            # 收集候选URL的哈希
            candidates: Set[str] = set()

            pipe = self.client.pipeline()

            # 查询每个band的候选集
            for band_idx, band in enumerate(bands):
                band_key = self._hash_key(band)
                key = f"{self.KEY_LSH_BUCKET}band:{band_idx}:{band_key}"
                pipe.smembers(key)

            band_results = await pipe.execute()

            # 合并候选集
            for band_candidates in band_results:
                if band_candidates:
                    if isinstance(band_candidates, (set, frozenset)):
                        candidates.update(candidate.decode() if isinstance(candidate, bytes) else candidate
                        for candidate in band_candidates:
                            candidates.add(candidate.decode() if isinstance(candidate, bytes) else candidate)

            # 计算与每个候选的相似度
            for candidate_hash in candidates:
                candidate_key = f"{self.KEY_LSH_HASH_INDEX}{candidate_hash}"
                stored_vector = await self.client.get(candidate_key)

                if stored_vector:
                    similarity = self._calculate_similarity(hash_vector, stored_vector)

                    if similarity >= threshold:
                        result.similar_hashes.append((candidate_hash, similarity))
                        result.max_similarity = max(result.max_similarity, similarity)

            # 按相似度排序并截取
            result.similar_hashes.sort(key=lambda x: x[1], reverse=True)
            result.similar_hashes = result.similar_hashes[:max_results]
            result.count = len(result.similar_hashes)

            return result

        except Exception as e:
            logger.error(f"LSH检索失败: {e}")
            return LSHQueryResult()

    # ----- 结果缓存 -----

    async def cache_result(
        self,
        url: str,
        result_data: Dict[str, Any],
        ttl: int = 300
    ) -> bool:
        """缓存评估结果"""
        try:
            url_hash = self._hash_key(url)
            key = f"{self.KEY_RESULT_CACHE}{url_hash}"
            await self.client.set(key, json.dumps(result_data), ex=ttl)
            return True
        except Exception as e:
            logger.error(f"缓存结果失败: {e}")
            return False

    async def get_cached_result(self, url: str) -> Optional[Dict[str, Any]]:
        """获取缓存的评估结果"""
        try:
            url_hash = self._hash_key(url)
            key = f"{self.KEY_RESULT_CACHE}{url_hash}"
            data = await self.client.get(key)

            if data:
                return json.loads(data)
            return None

        except Exception as e:
            logger.error(f"获取缓存失败: {e}")
            return None

    # ----- 工具方法 -----

    def _hash_key(self, key: str) -> str:
        """对键进行哈希（防止键过长或包含特殊字符）"""
        return xxhash.xxh64(key.encode()).hexdigest()

    def _split_into_bands(self, data: bytes, band_size: int) -> List[bytes]:
        """将数据分成多个band"""
        bands = []
        for i in range(0, len(data), band_size):
            band = data[i:i + band_size]
            if band:
                bands.append(band)
        return bands

    def _calculate_similarity(self, vec1: bytes, vec2: bytes) -> float:
        """计算两个哈希向量的相似度（Jaccard系数近似）"""
        if len(vec1) != len(vec2):
            # 长度不同，按短的那个来算
            min_len = min(len(vec1), len(vec2))
            vec1 = vec1[:min_len]
            vec2 = vec2[:min_len]

        # 计算位相等的比例
        matches = sum(b1 == b2 for b1, b2 in zip(vec1, vec2))
        return matches / max(len(vec1), 1)


# ============================================================
# 信誉 API 客户端
# ============================================================

class ReputationAPIClient:
    """
    外部信誉 API 异步客户端
    支持 Google Safe Browsing、VirusTotal 等
    """

    # Google Safe Browsing API v4 端点
    GSB_LOOKUP_URL = "https://safebrowsing.googleapis.com/v4/threatMatches:find"
    GSB_API_KEY = os.getenv("GSB_API_KEY", "")

    # 默认超时
    DEFAULT_TIMEOUT = 0.1  # 100ms

    def __init__(
        self,
        timeout: float = DEFAULT_TIMEOUT,
        max_concurrent: int = 100
    ):
        """
        初始化 API 客户端

        Args:
            timeout: 单次请求超时（秒）
            max_concurrent: 最大并发请求数
        """
        self.timeout = timeout
        self._semaphore = asyncio.Semaphore(max_concurrent)
        self._session: Optional[aiohttp.ClientSession] = None

        # API 配置
        self.apis = {
            'gsb': {
                'enabled': bool(self.GSB_API_KEY),
                'url': self.GSB_LOOKUP_URL,
                'key': self.GSB_API_KEY,
            },
            'vt': {
                'enabled': bool(os.getenv("VT_API_KEY", "")),
                'url': "https://www.virustotal.com/api/v3/urls",
                'key': os.getenv("VT_API_KEY", ""),
            }
        }

    async def __aenter__(self):
        """异步上下文管理器入口"""
        self._session = aiohttp.ClientSession(
            timeout=aiohttp.ClientTimeout(total=self.timeout),
            connector=aiohttp.TCPConnector(limit=100)
        )
        return self

    async def __aexit__(self, exc_type, exc_val, exc_tb):
        """异步上下文管理器退出"""
        if self._session:
            await self._session.close()

    async def lookup(self, url: str) -> ReputationAPIResponse:
        """
        查询 URL 信誉

        Args:
            url: 目标 URL

        Returns:
            信誉 API 响应
        """
        async with self._semaphore:
            # 并行查询多个 API
            tasks = []

            if self.apis['gsb']['enabled']:
                tasks.append(self._lookup_gsb(url))

            if self.apis['vt']['enabled']:
                tasks.append(self._lookup_virustotal(url))

            if not tasks:
                return ReputationAPIResponse(
                    is_malicious=False,
                    api_name="none",
                    error="无可用的信誉API"
                )

            # 并行执行所有查询
            results = await asyncio.gather(*tasks, return_exceptions=True)

            # 综合判断
            for result in results:
                if isinstance(result, ReputationAPIResponse):
                    if result.is_malicious:
                        return result

            # 返回第一个有效的非恶意结果
            for result in results:
                if isinstance(result, ReputationAPIResponse):
                    return result

            return ReputationAPIResponse(is_malicious=False)

    async def _lookup_gsb(self, url: str) -> ReputationAPIResponse:
        """查询 Google Safe Browsing"""
        try:
            payload = {
                "client": {
                    "clientId": "malicious_site_detector",
                    "clientVersion": "1.0"
                },
                "threatInfo": {
                    "threatTypes": [
                        "MALWARE", "SOCIAL_ENGINEERING",
                        "UNWANTED_SOFTWARE", "POTENTIALLY_HARMFUL_APPLICATION"
                    ],
                    "platformTypes": ["ANY_PLATFORM"],
                    "threatEntryTypes": ["URL"],
                    "threatEntries": [{"url": url}]
                }
            }

            api_config = self.apis['gsb']
            params = {"key": api_config['key']}

            async with self._session.post(
                api_config['url'],
                json=payload,
                params=params
            ) as response:

                if response.status == 200:
                    data = await response.json()

                    if 'matches' in data and data['matches']:
                        return ReputationAPIResponse(
                            is_malicious=True,
                            threat_type=data['matches'][0].get('threatType', 'UNKNOWN'),
                            confidence=0.95,
                            api_name='google_safe_browsing',
                            raw_response=data
                        )

                return ReputationAPIResponse(
                    is_malicious=False,
                    api_name='google_safe_browsing'
                )

        except asyncio.TimeoutError:
            return ReputationAPIResponse(
                is_malicious=False,
                api_name='google_safe_browsing',
                error='timeout'
            )
        except Exception as e:
            logger.debug(f"GSB查询失败: {e}")
            return ReputationAPIResponse(
                is_malicious=False,
                api_name='google_safe_browsing',
                error=str(e)
            )

    async def _lookup_virustotal(self, url: str) -> ReputationAPIResponse:
        """查询 VirusTotal"""
        try:
            # 先查询 URL ID
            url_id = xxhash.xxh64(url).hexdigest()
            api_config = self.apis['vt']

            headers = {"x-apikey": api_config['key']}

            # 查询
            async with self._session.get(
                f"{api_config['url']}/{url_id}",
                headers=headers
            ) as response:

                if response.status == 200:
                    data = await response.json()
                    attributes = data.get('data', {}).get('attributes', {})
                    stats = attributes.get('last_analysis_stats', {})

                    malicious_count = stats.get('malicious', 0) + stats.get('suspicious', 0)
                    total_count = sum(stats.values())

                    if malicious_count > 0 and malicious_count / max(total_count, 1) > 0.0.3:
                        return ReputationAPIResponse(
                            is_malicious=True,
                            threat_type='malware',
                            confidence=malicious_count / max(total_count, 1),
                            api_name='virustotal',
                            raw_response=attributes
                        )

                return ReputationAPIResponse(
                    is_malicious=False,
                    api_name='virustotal'
                )

        except asyncio.TimeoutError:
            return ReputationAPIResponse(
                is_malicious=False,
                api_name='virustotal',
                error='timeout'
            )
        except Exception as e:
            logger.debug(f"VT查询失败: {e}")
            return ReputationAPIResponse(
                is_malicious=False,
                api_name='virustotal',
                error=str(e)
            )


# ============================================================
# LSH 指纹生成器
# ============================================================

class LSHFingerprintGenerator:
    """
    局部敏感哈希（LSH）指纹生成器
    用于 URL 的语义相似度检测
    """

    def __init__(self, num_hashes: int = 128, num_bands: int = 16):
        """
        初始化 LSH 生成器

        Args:
            num_hashes: 哈希数量（越大越精确但越慢）
            num_bands: 分 band 数量
        """
        self.num_hashes = num_hashes
        self.num_bands = num_bands
        self.band_size = num_hashes // num_bands

    def generate(self, url: str) -> bytes:
        """
        为 URL 生成 LSH 指纹

        算法：
        1. 将 URL 分解成 n-gram
        2. 对每个 gram 计算哈希
        3. 取每个 band 的最小哈希值
        4. 连接所有 band 的最小值作为指纹

        Args:
            url: 目标 URL

        Returns:
            LSH 指纹向量（二进制）
        """
        # 标准化 URL
        normalized = self._normalize_url(url)

        # 生成 n-gram
        grams = self._generate_ngrams(normalized, n=3)

        # 计算每个 gram 的哈希
        gram_hashes = [xxhash.xxh64(g.encode()).intdigest() for g in grams]

        # 构建 fingerprint
        fingerprint = bytearray()

        for band_idx in range(self.num_bands):
            start = band_idx * self.band_size
            end = start + self.band_size

            if start < len(gram_hashes):
                # 取该 band 的最小哈希值
                min_hash = min(gram_hashes[start:end] + [0])
                fingerprint.extend(min_hash.to_bytes(8, 'big'))
            else:
                fingerprint.extend((0).to_bytes(8, 'big'))

        return bytes(fingerprint)

    def _normalize_url(self, url: str) -> str:
        """标准化 URL"""
        try:
            parsed = urlparse(url)

            # 移除 fragment、规范化协议和域名
            normalized = f"{parsed.scheme}://{parsed.netloc.lower()}{parsed.path}"

            # 移除常见无关参数
            params_to_remove = [
                'utm_source', 'utm_medium', 'utm_campaign',
                'fbclid', 'gclid', 'ref', 'source'
            ]

            if '?' in normalized:
                base, query = normalized.split('?', 1)
                params = query.split('&')
                filtered_params = [
                    p for p in params
                    if not any(p.startswith(rm) for rm in params_to_remove)
                ]
                normalized = f"{base}?{'&'.join(filtered_params)}" if filtered_params else base

            return normalized

        except Exception:
            return url.lower()

    def _generate_ngrams(self, text: str, n: int = 3) -> List[str]:
        """生成 n-gram"""
        text = text.lower()
        grams = []

        for i in range(len(text) - n + 1):
            grams.append(text[i:i + n])

        # 确保至少有数据
        if not grams:
            grams = [text[:n]] if len(text) >= n else [text]

        return grams

    def calculate_similarity(self, url1: str, url2: str) -> float:
        """
        计算两个 URL 的相似度

        Args:
            url1: URL 1
            url2: URL 2

        Returns:
            相似度 (0.0 - 1.0)
        """
        hash1 = self.generate(url1)
        hash2 = self.generate(url2)

        # 计算 Jaccard 相似度（基于 MinHash）
        matches = sum(b1 == b2 for b1, b2 in zip(hash1, hash2))
        return matches / len(hash1)


# ============================================================
# 快速通道评估器
# ============================================================

class FastPathEvaluator:
    """
    快速通道评估器
    整合 Redis 缓存、信誉 API 和 LSH 检索
    目标：毫秒级响应，决定是否可以直接放行或拦截
    """

    # 相似度阈值
    HIGH_SIMILARITY = 0.9   # > 0.9 直接拦截
    MEDIUM_SIMILARITY = 0.7  # 0.7-0.9 进入主判通道

    def __init__(
        self,
        redis_manager: Optional[RedisCacheManager] = None,
        api_timeout: float = 0.1
    ):
        """
        初始化快速通道

        Args:
            redis_manager: Redis 缓存管理器
            api_timeout: API 超时时间（秒）
        """
        self.redis = redis_manager
        self.api_timeout = api_timeout
        self.lsh_generator = LSHFingerprintGenerator()
        self._api_client: Optional[ReputationAPIClient] = None

    async def evaluate(self, url: str) -> FastPathResult:
        """
        执行快速通道评估

        评估流程：
        1. 先查 Redis 缓存结果（O(1)）
        2. 查黑名单（O(1)）
        3. 异步调用信誉 API
        4. LSH 相似度检索

        Args:
            url: 目标 URL

        Returns:
            快速通道评估结果
        """
        start_time = time.time()
        result = FastPathResult(
            decision=Decision.UNKNOWN,
            confidence=0.0,
            source='fast_path'
        )

        try:
            # 提取 URL 组件
            parsed = urlparse(url)
            domain = parsed.netloc.lower()
            ip = self._extract_ip(domain)

            # ===== 步骤1：查缓存结果 =====
            cached = await self._check_cached_result(url)
            if cached:
                result.decision = Decision(cached.get('decision', 'unknown'))
                result.confidence = cached.get('confidence', 0.8)
                result.source = 'redis_cache'
                result.latency_ms = (time.time() - start_time) * 1000
                return result

            # ===== 步骤2：O(1) 黑名单查询 =====
            if self.redis:
                is_bl, reason = await self.redis.is_blacklisted(
                    url=url,
                    domain=domain,
                    ip=ip
                )

                if is_bl:
                    result.decision = Decision.BLOCK
                    result.confidence = 1.0
                    result.source = 'redis_blacklist'
                    result.evidence = reason or 'in_blacklist'
                    result.latency_ms = (time.time() - start_time) * 1000

                    # 缓存结果
                    await self._cache_result(url, result)
                    return result

            # ===== 步骤3：信誉 API 异步查询 =====
            api_result = await self._check_reputation(url)

            if api_result.is_malicious:
                result.decision = Decision.BLOCK
                result.confidence = api_result.confidence
                result.source = f"api:{api_result.api_name}"
                result.evidence = f"威胁类型: {api_result.threat_type}"
                result.api_response = api_result.raw_response
                result.latency_ms = (time.time() - start_time) * 1000

                # 添加到黑名单
                if self.redis:
                    await self.redis.add_to_blacklist(
                        url=url,
                        domain=domain,
                        reason=f"api:{api_result.api_name}"
                    )

                await self._cache_result(url, result)
                return result

            # ===== 步骤4：LSH 近似检索 =====
            lsh_result = await self._check_lsh_similarity(url)

            if lsh_result.max_similarity > self.HIGH_SIMILARITY:
                # 极高相似度，直接拦截
                result.decision = Decision.BLOCK
                result.confidence = lsh_result.max_similarity
                result.source = 'lsh_high_similarity'
                result.similarity_score = lsh_result.max_similarity
                result.evidence = f"与已知恶意URL相似度: {lsh_result.max_similarity:.2%}"
                result.latency_ms = (time.time() - start_time) * 1000

                await self._cache_result(url, result)
                return result

            elif lsh_result.max_similarity > self.MEDIUM_SIMILARITY:
                # 中等相似度，标记但不拦截
                result.decision = Decision.UNKNOWN
                result.confidence = lsh_result.max_similarity
                result.source = 'lsh_medium_similarity'
                result.similarity_score = lsh_result.max_similarity
                result.evidence = f"与已知恶意URL相似度: {lsh_result.max_similarity:.2%}"
                result.latency_ms = (time.time() - start_time) * 1000
                return result

            # ===== 无法确定，进入主判通道 =====
            result.decision = Decision.UNKNOWN
            result.confidence = 0.5
            result.source = 'fast_path'
            result.latency_ms = (time.time() - start_time) * 1000

            return result

        except Exception as e:
            logger.error(f"快速通道评估异常: {e}")
            result.decision = Decision.UNKNOWN
            result.confidence = 0.0
            result.evidence = f"评估异常: {str(e)}"
            result.latency_ms = (time.time() - start_time) * 1000
            return result

    async def _check_cached_result(self, url: str) -> Optional[Dict]:
        """检查缓存的评估结果"""
        if not self.redis:
            return None

        try:
            return await self.redis.get_cached_result(url)
        except Exception:
            return None

    async def _check_reputation(self, url: str) -> ReputationAPIResponse:
        """查询信誉 API"""
        if not self._api_client:
            self._api_client = ReputationAPIClient(timeout=self.api_timeout)

        async with self._api_client:
            return await self._api_client.lookup(url)

    async def _check_lsh_similarity(self, url: str) -> LSHQueryResult:
        """检查 LSH 相似度"""
        if not self.redis:
            return LSHQueryResult()

        try:
            # 生成 URL 的 LSH 指纹
            fingerprint = self.lsh_generator.generate(url)

            # 查询相似指纹
            return await self.redis.query_lsh_similar(
                hash_vector=fingerprint,
                threshold=self.MEDIUM_SIMILARITY
            )

        except Exception as e:
            logger.error(f"LSH检索失败: {e}")
            return LSHQueryResult()

    async def _cache_result(self, url: str, result: FastPathResult):
        """缓存评估结果"""
        if not self.redis:
            return

        try:
            await self.redis.cache_result(url, {
                'decision': result.decision.value,
                'confidence': result.confidence,
                'source': result.source,
                'evidence': result.evidence,
                'timestamp': time.time()
            })
        except Exception:
            pass

    def _extract_ip(self, domain: str) -> Optional[str]:
        """从域名提取 IP 地址"""
        import ipaddress
        try:
            # 如果是 IP 地址
            ipaddress.ip_address(domain)
            return domain
        except ValueError:
            return None


# ============================================================
# 便捷函数
# ============================================================

async def create_fast_path_evaluator(
    redis_host: str = "localhost",
    redis_port: int = 6379
) -> FastPathEvaluator:
    """
    创建快速通道评估器

    Args:
        redis_host: Redis 主机
        redis_port: Redis 端口

    Returns:
        配置好的评估器
    """
    redis_manager = RedisCacheManager(host=redis_host, port=redis_port)
    await redis_manager.connect()

    return FastPathEvaluator(redis_manager=redis_manager)
