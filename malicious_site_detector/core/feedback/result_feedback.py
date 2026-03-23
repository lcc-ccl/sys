# ============================================================
# 规则结果反向反馈处理器 - Result Feedback
# 监听主判通道与复核通道的高危判定结果
# 将威胁转化为系统自身的防御"抗体"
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
import xxhash

logger = logging.getLogger(__name__)


# ============================================================
# 数据结构定义
# ============================================================

class FeedbackSource(Enum):
    """反馈来源通道"""
    FAST_PATH = "fast_path"       # 快速通道
    MAIN_PATH = "main_path"       # 主判通道（ScoringEngine）
    REVIEW_PATH = "review_path"   # 复核通道


@dataclass
class HighRiskResult:
    """
    高危判定结果

    封装从各通道产生的高危判定结果，作为反向反馈链的输入
    """
    # 基础信息
    url: str                               # 目标 URL
    source: FeedbackSource                 # 判定来源通道
    total_score: int                      # 综合评分
    confidence: float                      # 置信度
    risk_level: str                        # 风险等级

    # 命中规则详情
    hit_rules: List[Dict[str, Any]] = field(default_factory=list)
    strong_hits: int = 0                  # 强规则命中数
    medium_hits: int = 0                  # 中规则命中数
    weak_hits: int = 0                     # 弱规则命中数

    # 分类得分
    url_score: int = 0                    # URL 维度得分
    infra_score: int = 0                  # 基础设施维度得分
    html_score: int = 0                   # HTML 维度得分

    # HTML 指纹信息
    html_content: Optional[str] = None    # HTML 源码（用于指纹提取）
    html_fingerprint: Optional[bytes] = None  # LSH 指纹向量
    page_title: Optional[str] = None       # 页面标题
    page_screenshot_path: Optional[str] = None  # 截图路径

    # 上下文信息
    detected_at: float = field(default_factory=time.time)
    processing_duration_ms: float = 0.0
    probe_data: Dict[str, Any] = field(default_factory=dict)  # 探测原始数据
    intel_source: Optional[str] = None    # 匹配的外部情报来源

    # 元数据
    tags: List[str] = field(default_factory=list)  # 自动打标签
    notes: str = ""                        # 备注
    reported: bool = False                 # 是否已上报外部平台
    reported_at: Optional[float] = None

    def get_fingerprint_key(self) -> str:
        """生成指纹库存储键"""
        if not self.html_fingerprint:
            return ""
        fp_hash = xxhash.xxh64(self.html_fingerprint).hexdigest()
        return f"fp:html:{fp_hash}"

    def to_feedback_dict(self) -> Dict[str, Any]:
        """转换为可序列化的字典"""
        return {
            'url': self.url,
            'source': self.source.value,
            'total_score': self.total_score,
            'confidence': self.confidence,
            'risk_level': self.risk_level,
            'hit_rules': self.hit_rules,
            'strong_hits': self.strong_hits,
            'medium_hits': self.strong_hits,
            'weak_hits': self.weak_hits,
            'url_score': self.url_score,
            'infra_score': self.infra_score,
            'html_score': self.html_score,
            'html_fingerprint': self.html_fingerprint.hex() if self.html_fingerprint else None,
            'page_title': self.page_title,
            'detected_at': self.detected_at,
            'processing_duration_ms': self.processing_duration_ms,
            'tags': self.tags,
            'notes': self.notes,
            'reported': self.reported,
            'reported_at': self.reported_at,
            'intel_source': self.intel_source,
        }


@dataclass
class ThreatIntelReport:
    """
    威胁情报上报数据

    格式化为可向外部开源社区（如 PhishTank、URLhaus）提交的标准格式
    """
    url: str                               # 恶意 URL
    threat_type: str                       # 威胁类型
    description: str                       # 描述
    confidence: float                       # 置信度
    tags: List[str]                        # 标签

    # 来源信息
    discovered_by: str = "malicious_site_detector"  # 发现系统
    discovery_time: str = ""              # 发现时间（ISO 8601）

    # 上下文
    hit_rules: List[Dict[str, Any]] = field(default_factory=list)  # 命中规则
    related_urls: List[str] = field(default_factory=list)  # 相关 URL
    html_fingerprint: Optional[str] = None # HTML 指纹（十六进制）

    def to_phishTank_format(self) -> Dict[str, Any]:
        """
        格式化为 PhishTank 提交格式
        PhishTank 接受 URL、phish_detail_url 等字段
        """
        return {
            'url': self.url,
            'phish_detail_url': self.url,
            'submission': {
                'description': self.description,
                'confidence': self.confidence,
                'tags': self.tags,
                'threat_type': self.threat_type,
                'discovered_by': self.discovered_by,
                'discovery_time': self.discovery_time,
                'hit_rules': self.hit_rules,
            }
        }

    def to_urlhaus_format(self) -> Dict[str, Any]:
        """
        格式化为 URLhaus 提交格式
        URLhaus 接受 JSONL 格式
        """
        return {
            'url': self.url,
            'threat': self.threat_type,
            'tags': self.tags,
            'description': self.description,
            'discovered_by': self.discovered_by,
            'discovery_time': self.discovery_time,
            'confidence': self.confidence,
            'html_fingerprint': self.html_fingerprint,
        }

    def to_generic_ioc_format(self) -> Dict[str, Any]:
        """
        通用 IOC（Indicator of Compromise）格式
        STIX/MAEC 等标准格式的简化版
        """
        return {
            'type': 'url',
            'value': self.url,
            'threat_type': self.threat_type,
            'confidence': self.confidence,
            'tags': self.tags,
            'description': self.description,
            'metadata': {
                'discovered_by': self.discovered_by,
                'discovery_time': self.discovery_time,
                'hit_rules': self.hit_rules,
                'related_urls': self.related_urls,
                'html_fingerprint': self.html_fingerprint,
            },
            'valid_until': self.discovery_time,  # 可延展为实际有效期
        }


# ============================================================
# HTML 指纹缓存
# ============================================================

class FingerprintCache:
    """
    HTML 语义指纹缓存

    使用 LSH（局部敏感哈希）将相似页面的 HTML 指纹归为一组
    当新 URL 触发高危时，其 HTML 指纹会被存入指纹库
    后续相似页面可通过 LSH 检索快速匹配，实现"一网打尽"
    """

    # Redis 键前缀
    KEY_HTML_FP = "fp:html:"           # 指纹数据
    KEY_HTML_FP_META = "fp:html:meta:" # 指纹元数据
    KEY_HTML_FP_URL_INDEX = "fp:html:urlidx:"  # URL → 指纹索引
    KEY_HTML_FP_BAND = "fp:html:band:" # LSH Band 候选集
    KEY_HTML_FP_COUNT = "fp:html:count"  # 指纹总数

    # LSH 参数
    NUM_BANDS = 16                      # Band 数量
    BAND_SIZE = 8                      # 每个 band 的大小（128/16=8）

    def __init__(
        self,
        redis_client: redis.Redis,
        ttl_seconds: int = 2592000,    # 默认 30 天
        similarity_threshold: float = 0.75  # 相似度阈值
    ):
        """
        初始化指纹缓存

        Args:
            redis_client: Redis 客户端
            ttl_seconds: 指纹过期时间
            similarity_threshold: 相似度阈值
        """
        self._redis = redis_client
        self._ttl = ttl_seconds
        self._threshold = similarity_threshold

    async def add_fingerprint(
        self,
        url: str,
        html_content: str,
        metadata: Optional[Dict[str, Any]] = None
    ) -> bool:
        """
        添加 URL 的 HTML 指纹

        Args:
            url: 原始 URL
            html_content: HTML 源码
            metadata: 关联的元数据（如风险评分、来源等）

        Returns:
            是否成功添加
        """
        try:
            # 生成 LSH 指纹向量
            fingerprint = self._generate_lsh_fingerprint(html_content)
            fp_hash = xxhash.xxh64(fingerprint).hexdigest()

            # 存储指纹向量
            fp_key = f"{self.KEY_HTML_FP}{fp_hash}"
            meta_data = {
                'url': url,
                'fp_hash': fp_hash,
                'html_length': len(html_content),
                'metadata': metadata or {},
                'created_at': time.time(),
            }

            pipe = self._redis.pipeline()
            pipe.set(fp_key, fingerprint, ex=self._ttl)
            pipe.set(
                f"{self.KEY_HTML_FP_META}{fp_hash}",
                json.dumps(meta_data).encode(),
                ex=self._ttl
            )
            pipe.set(f"{self.KEY_HTML_FP_URL_INDEX}{url}", fp_hash.encode(), ex=self._ttl)
            pipe.incr(self.KEY_HTML_FP_COUNT)
            await pipe.execute()

            # 写入 LSH Band 索引（用于快速相似度检索）
            await self._index_fingerprint(fp_hash, fingerprint)

            logger.debug(f"HTML 指纹已添加: {url} (hash={fp_hash[:8]}...)")
            return True

        except Exception as e:
            logger.error(f"添加 HTML 指纹失败: {e}")
            return False

    async def _index_fingerprint(self, fp_hash: str, fingerprint: bytes):
        """将指纹写入 LSH Band 索引"""
        bands = self._split_into_bands(fingerprint, self.BAND_SIZE)
        pipe = self._redis.pipeline()

        for band_idx, band in enumerate(bands):
            band_hash = xxhash.xxh64(band).hexdigest()
            band_key = f"{self.KEY_HTML_FP_BAND}{band_idx}:{band_hash}"
            pipe.sadd(band_key, fp_hash)
            pipe.expire(band_key, self._ttl)

        await pipe.execute()

    def _generate_lsh_fingerprint(self, html_content: str) -> bytes:
        """
        生成 HTML 内容的 LSH 指纹

        算法：对 HTML 文本提取文本块，计算 MinHash，
        取每个 band 的最小哈希值作为指纹
        """
        # 预处理：移除脚本、样式、注释，保留结构化文本
        text = self._preprocess_html(html_content)

        # 提取 n-gram
        grams = self._extract_ngrams(text, n=5)

        # 计算每个 gram 的哈希
        gram_hashes = [xxhash.xxh64(g.encode()).intdigest() for g in grams]

        # 构建 fingerprint（每个 band 取最小值）
        fingerprint = bytearray()
        for band_idx in range(self.NUM_BANDS):
            start = band_idx * self.BAND_SIZE
            end = start + self.BAND_SIZE
            band_values = gram_hashes[start:end] if start < len(gram_hashes) else [0]
            min_val = min(band_values) if band_values else 0
            fingerprint.extend(min_val.to_bytes(8, 'big'))

        return bytes(fingerprint)

    def _preprocess_html(self, html: str) -> str:
        """预处理 HTML：移除无关内容，保留文本结构"""
        # 移除 <script> 标签
        text = re.sub(r'<script[^>]*>.*?</script>', ' ', html, flags=re.DOTALL | re.IGNORECASE)
        # 移除 <style> 标签
        text = re.sub(r'<style[^>]*>.*?</style>', ' ', text, flags=re.DOTALL | re.IGNORECASE)
        # 移除 HTML 注释
        text = re.sub(r'<!--.*?-->', ' ', text, flags=re.DOTALL)
        # 移除 HTML 标签
        text = re.sub(r'<[^>]+>', ' ', text, flags=re.IGNORECASE)
        # 移除多余空格
        text = re.sub(r'\s+', ' ', text).strip()
        return text

    def _extract_ngrams(self, text: str, n: int = 5) -> List[str]:
        """提取 n-gram"""
        grams = []
        text = text.lower()
        for i in range(len(text) - n + 1):
            grams.append(text[i:i + n])
        if not grams:
            grams = [text[:n]] if len(text) >= n else [text]
        return grams

    def _split_into_bands(self, data: bytes, band_size: int) -> List[bytes]:
        """将数据分成多个 band"""
        bands = []
        for i in range(0, len(data), band_size):
            band = data[i:i + band_size]
            if band:
                bands.append(band)
        return bands

    async def find_similar(
        self,
        html_content: str,
        max_results: int = 10
    ) -> List[Dict[str, Any]]:
        """
        查找与给定 HTML 相似的已知恶意页面

        Args:
            html_content: 待查询的 HTML 内容
            max_results: 最大返回数量

        Returns:
            相似结果列表，包含 url、fingerprint、similarity 等字段
        """
        try:
            # 生成查询指纹
            query_fp = self._generate_lsh_fingerprint(html_content)

            # 收集候选集（从所有 band 合并）
            candidates: Set[str] = set()
            bands = self._split_into_bands(query_fp, self.BAND_SIZE)

            pipe = self._redis.pipeline()
            for band_idx, band in enumerate(bands):
                band_hash = xxhash.xxh64(band).hexdigest()
                pipe.smembers(f"{self.KEY_HTML_FP_BAND}{band_idx}:{band_hash}")

            band_results = await pipe.execute()

            for band_candidates in band_results:
                if band_candidates:
                    if isinstance(band_candidates, (set, frozenset)):
                        for c in band_candidates:
                            candidates.add(c.decode() if isinstance(c, bytes) else c)

            # 计算与每个候选的相似度
            similar: List[Dict[str, Any]] = []
            for candidate_hash in candidates:
                fp_key = f"{self.KEY_HTML_FP}{candidate_hash}"
                stored_fp = await self._redis.get(fp_key)

                if stored_fp:
                    similarity = self._calculate_similarity(query_fp, bytes(stored_fp))
                    if similarity >= self._threshold:
                        # 获取元数据
                        meta_key = f"{self.KEY_HTML_FP_META}{candidate_hash}"
                        meta_raw = await self._redis.get(meta_key)

                        result = {
                            'fingerprint_hash': candidate_hash,
                            'similarity': similarity,
                            'url': None,
                            'metadata': {},
                        }

                        if meta_raw:
                            try:
                                meta = json.loads(meta_raw)
                                result['url'] = meta.get('url')
                                result['metadata'] = meta.get('metadata', {})
                            except json.JSONDecodeError:
                                pass

                        similar.append(result)

            # 按相似度排序
            similar.sort(key=lambda x: x['similarity'], reverse=True)
            return similar[:max_results]

        except Exception as e:
            logger.error(f"相似度查询失败: {e}")
            return []

    def _calculate_similarity(self, fp1: bytes, fp2: bytes) -> float:
        """计算两个指纹的相似度"""
        if len(fp1) != len(fp2):
            min_len = min(len(fp1), len(fp2))
            fp1, fp2 = fp1[:min_len], fp2[:min_len]
        matches = sum(b1 == b2 for b1, b2 in zip(fp1, fp2))
        return matches / max(len(fp1), 1)

    async def get_statistics(self) -> Dict[str, Any]:
        """获取指纹库统计"""
        try:
            count = await self._redis.get(self.KEY_HTML_FP_COUNT)
            return {
                'total_fingerprints': int(count) if count else 0,
                'ttl_seconds': self._ttl,
                'similarity_threshold': self._threshold,
                'num_bands': self.NUM_BANDS,
                'band_size': self.BAND_SIZE,
            }
        except Exception as e:
            logger.error(f"获取指纹统计失败: {e}")
            return {}


# ============================================================
# 外部情报上报器
# ============================================================

class ExternalReporter:
    """
    外部情报批量上报器

    核心职责：
    1. 将本地发现的高危威胁批量上报至外部开源社区
    2. 实现"发现 → 阻断 → 情报扩散"的快速响应链
    3. 支持多种格式（PhishTank、URLhaus、通用 IOC）

    技术要点：
    - 批量异步上报，避免阻塞核心业务
    - 本地队列持久化，重启不丢数据
    - 上报失败自动重试，指数退避
    """

    # 上报平台配置
    PLATFORMS = {
        'phishtank': {
            'url': 'https://checkurl.entsrc.com/api/v3/getdata',  # PhishTank 提交 API
            'enabled': False,  # 需审核，默认关闭
            'rate_limit': 10,  # 每分钟最多 10 条
        },
        'urlhaus': {
            'url': 'https://urlhaus.abuse.ch/v1/urls/submission/',  # URLhaus 提交
            'enabled': True,   # 直接公开，默认启用
            'rate_limit': 60,  # 每分钟最多 60 条
        },
    }

    def __init__(
        self,
        redis_client: redis.Redis,
        http_session: Optional[aiohttp.ClientSession] = None,
        queue_key: str = "feedback:report_queue:pending",
        max_batch_size: int = 50,
    ):
        """
        初始化外部上报器

        Args:
            redis_client: Redis 客户端（用于持久化待上报队列）
            http_session: aiohttp 会话
            queue_key: 待上报队列的 Redis 键
            max_batch_size: 每批最大上报数量
        """
        self._redis = redis_client
        self._http_session = http_session
        self._owns_session = False
        self._queue_key = queue_key
        self._max_batch_size = max_batch_size

        # 速率限制追踪
        self._rate_limit_trackers: Dict[str, List[float]] = {}

        # 上报回调（上报成功后回调）
        self._success_callbacks: List[Callable[[ThreatIntelReport], Awaitable]] = []

        self.logger = logging.getLogger(f"{__name__}.ExternalReporter")

    async def __aenter__(self):
        """异步上下文管理器入口"""
        if self._http_session is None:
            self._http_session = aiohttp.ClientSession(
                timeout=aiohttp.ClientTimeout(total=30),
                connector=aiohttp.TCPConnector(limit=20)
            )
            self._owns_session = True
        return self

    async def __aexit__(self, exc_type, exc_val, exc_tb):
        """异步上下文管理器退出"""
        if self._owns_session and self._http_session:
            await self._http_session.close()

    def add_success_callback(self, callback: Callable[[ThreatIntelReport], Awaitable]):
        """添加上报成功回调"""
        self._success_callbacks.append(callback)

    async def enqueue(self, report: ThreatIntelReport) -> bool:
        """
        将情报加入待上报队列

        Args:
            report: 威胁情报上报数据

        Returns:
            是否成功入队
        """
        try:
            data = json.dumps(report.__dict__, default=str).encode()
            await self._redis.rpush(self._queue_key, data)
            self.logger.debug(f"情报已入队: {report.url}")
            return True
        except Exception as e:
            self.logger.error(f"情报入队失败: {e}")
            return False

    async def process_queue(self) -> Dict[str, int]:
        """
        批量处理待上报队列（主上报入口）

        流程：
        1. 从 Redis 队列批量取出待上报数据
        2. 按平台分组
        3. 并行异步上报
        4. 成功/失败分流（失败留在队列等待重试）

        Returns:
            各平台成功上报数量
        """
        results = {}
        batch: List[ThreatIntelReport] = []

        # 批量取出
        for _ in range(self._max_batch_size):
            data = await self._redis.lpop(self._queue_key)
            if data is None:
                break
            try:
                parsed = json.loads(data)
                # 转换 discovery_time
                if 'discovery_time' in parsed and isinstance(parsed['discovery_time'], str):
                    parsed['discovery_time'] = parsed['discovery_time']
                report = ThreatIntelReport(**parsed)
                batch.append(report)
            except Exception as e:
                self.logger.error(f"解析上报数据失败: {e}")

        if not batch:
            return results

        self.logger.info(f"开始批量上报 {len(batch)} 条情报...")

        # 按平台分组
        by_platform: Dict[str, List[ThreatIntelReport]] = {}
        for report in batch:
            # 简单策略：所有都上报到 urlhaus（PhishTank 需审核）
            platform = 'urlhaus'
            if platform not in by_platform:
                by_platform[platform] = []
            by_platform[platform].append(report)

        # 并行上报到各平台
        tasks = []
        platform_names = []
        for platform, reports in by_platform.items():
            if self.PLATFORMS.get(platform, {}).get('enabled', False):
                tasks.append(self._report_to_platform(platform, reports))
                platform_names.append(platform)

        if tasks:
            platform_results = await asyncio.gather(*tasks, return_exceptions=True)
            for name, result in zip(platform_names, platform_results):
                if isinstance(result, Exception):
                    self.logger.error(f"平台上报失败 [{name}]: {result}")
                    results[name] = 0
                else:
                    results[name] = result
        else:
            self.logger.info("没有已启用的上报平台，情报保留在队列中")

        # 对于未启用平台的数据，重新入队
        for platform, reports in by_platform.items():
            if not self.PLATFORMS.get(platform, {}).get('enabled', False):
                for report in reports:
                    await self.enqueue(report)

        return results

    async def _report_to_platform(
        self,
        platform: str,
        reports: List[ThreatIntelReport]
    ) -> int:
        """
        向指定平台批量上报

        Args:
            platform: 平台名称
            reports: 情报列表

        Returns:
            成功上报数量
        """
        if not self._http_session:
            self.logger.error("HTTP 会话未初始化")
            return 0

        # 速率限制检查
        if not await self._check_rate_limit(platform):
            self.logger.warning(f"平台 {platform} 触发速率限制，延迟上报")
            # 重新入队
            for report in reports:
                await self.enqueue(report)
            return 0

        platform_config = self.PLATFORMS.get(platform, {})
        endpoint = platform_config.get('url', '')

        success_count = 0

        if platform == 'urlhaus':
            success_count = await self._report_to_urlhaus(reports)
        elif platform == 'phishtank':
            success_count = await self._report_to_phishtank(reports)

        # 更新速率限制追踪
        await self._update_rate_tracker(platform)

        # 上报成功的触发回调
        if success_count > 0:
            for report in reports[:success_count]:
                report.reported = True
                report.reported_at = time.time()
                for callback in self._success_callbacks:
                    try:
                        await callback(report)
                    except Exception as e:
                        self.logger.error(f"上报成功回调执行失败: {e}")

        return success_count

    async def _report_to_urlhaus(self, reports: List[ThreatIntelReport]) -> int:
        """向 URLhaus 批量上报"""
        success_count = 0
        endpoint = self.PLATFORMS['urlhaus']['url']

        for report in reports:
            try:
                payload = report.to_urlhaus_format()
                async with self._http_session.post(
                    endpoint,
                    data=payload,
                    timeout=aiohttp.ClientTimeout(total=15)
                ) as resp:
                    if resp.status == 200:
                        text = await resp.text()
                        if 'success' in text.lower() or 'added' in text.lower():
                            success_count += 1
                            self.logger.info(f"URLhaus 上报成功: {report.url}")
                    elif resp.status == 429:
                        self.logger.warning("URLhaus 速率限制，停止本批次上报")
                        # 剩余的重新入队
                        for r in reports[success_count:]:
                            await self.enqueue(r)
                        break
                    else:
                        self.logger.warning(f"URLhaus 上报失败 [{resp.status}]: {report.url}")
            except Exception as e:
                self.logger.error(f"URLhaus 上报异常: {e}")
                # 失败重试入队
                await self.enqueue(report)

        return success_count

    async def _report_to_phishtank(self, reports: List[ThreatIntelReport]) -> int:
        """向 PhishTank 批量上报"""
        # PhishTank API 需要 Token 认证，这里演示格式
        success_count = 0
        endpoint = self.PLATFORMS['phishtank']['url']
        api_key = os.getenv("PHISHTANK_API_KEY", "")

        if not api_key:
            self.logger.warning("PhishTank API Key 未配置，跳过上报")
            return 0

        for report in reports:
            try:
                payload = report.to_phishTank_format()
                headers = {'Authorization': f'Token {api_key}'}
                async with self._http_session.post(
                    endpoint,
                    json=payload,
                    headers=headers,
                    timeout=aiohttp.ClientTimeout(total=15)
                ) as resp:
                    if resp.status in (200, 201):
                        success_count += 1
                        self.logger.info(f"PhishTank 上报成功: {report.url}")
            except Exception as e:
                self.logger.error(f"PhishTank 上报异常: {e}")
                await self.enqueue(report)

        return success_count

    async def _check_rate_limit(self, platform: str) -> bool:
        """检查速率限制"""
        now = time.time()
        tracker = self._rate_limit_trackers.get(platform, [])
        limit = self.PLATFORMS.get(platform, {}).get('rate_limit', 60)

        # 清理一分钟前的记录
        tracker = [t for t in tracker if now - t < 60]
        self._rate_limit_trackers[platform] = tracker

        return len(tracker) < limit

    async def _update_rate_tracker(self, platform: str):
        """更新速率限制追踪器"""
        if platform not in self._rate_limit_trackers:
            self._rate_limit_trackers[platform] = []
        self._rate_limit_trackers[platform].append(time.time())

    async def get_queue_size(self) -> int:
        """获取待上报队列长度"""
        return await self._redis.llen(self._queue_key)


# ============================================================
# 结果反馈处理器
# ============================================================

class ResultFeedbackProcessor:
    """
    规则结果反向反馈处理器（主类）

    核心职责：
    1. 监听阶段二（主判通道 ScoringEngine）和阶段三（复核通道 ReviewPath）
       输出的高危判定结果
    2. 自动将高危 URL 写入本地 Redis 黑名单（供快速通道拦截）
    3. 提取 HTML 语义指纹存入 LSH 指纹库（实现"一网打尽"）
    4. 异步批量向外部情报平台扩散上报

    数据流：
    ┌──────────────────────────────────────────────────────────┐
    │        ScoringEngine / ReviewPath 输出高危结果           │
    │        RoutingResult (total_score ≥ 80, risk_level = High)│
    └───────────────────────┬──────────────────────────────────┘
                            │
    ┌───────────────────────▼──────────────────────────────────┐
    │  ResultFeedbackProcessor 接收并处理                       │
    │  1. 构造 HighRiskResult                                  │
    │  2. 提取 HTML 指纹（如果 HTML 可用）                      │
    └───────────┬──────────────────────────────────┬───────────┘
                │                                   │
    ┌───────────▼───────────┐       ┌───────────────▼──────────┐
    │  Redis 黑名单写入     │       │  LSH 指纹库写入           │
    │  malware:bl:url:{hash}│       │  fp:html:{hash}          │
    └───────────┬───────────┘       └───────────────+────────┘
                │                               │
    ┌───────────▼─────────────────────────────────▼──────────┐
    │  外部情报上报（异步批量）                                │
    │  - URLhaus / PhishTank / 通用 IOC                      │
    │  - 失败自动重试，不阻塞主流程                            │
    └───────────────────────────────────────────────────────┘
    """

    # Redis 键前缀（与 fast_path.py 保持一致）
    KEY_BLACKLIST_URL = "malware:bl:url:"
    KEY_BLACKLIST_DOMAIN = "malware:bl:domain:"
    KEY_HIGH_RISK_LOG = "feedback:high_risk:log"
    KEY_FEEDBACK_STATS = "feedback:stats"

    # 高危阈值
    HIGH_RISK_SCORE_THRESHOLD = 80

    def __init__(
        self,
        redis_host: str = "localhost",
        redis_port: int = 6379,
        redis_db: int = 0,
        password: Optional[str] = None,
        http_session: Optional[aiohttp.ClientSession] = None,
    ):
        """
        初始化结果反馈处理器

        Args:
            redis_host: Redis 主机
            redis_port: Redis 端口
            redis_db: Redis 数据库编号
            password: Redis 密码
            http_session: 共享的 aiohttp 会话
        """
        self._redis_pool: Optional[redis.ConnectionPool] = None
        self._redis: Optional[redis.Redis] = None
        self._http_session = http_session
        self._owns_session = False

        # 子组件
        self._fingerprint_cache: Optional[FingerprintCache] = None
        self._reporter: Optional[ExternalReporter] = None

        # 回调函数列表
        self._high_risk_callbacks: List[Callable[[HighRiskResult], Awaitable]] = []

        # 统计
        self._stats = {
            'total_high_risk_processed': 0,
            'blacklist_added': 0,
            'fingerprint_added': 0,
            'reported_to_external': 0,
        }

        self.logger = logging.getLogger(f"{__name__}.ResultFeedbackProcessor")

    async def initialize(self) -> 'ResultFeedbackProcessor':
        """初始化连接和子组件"""
        # Redis 连接
        self._redis_pool = redis.ConnectionPool(
            host=redis_host,
            port=redis_port,
            db=redis_db,
            max_connections=20,
            decode_responses=False
        )
        self._redis = redis.Redis(connection_pool=self._redis_pool)
        await self._redis.ping()

        # HTTP 会话
        if self._http_session is None:
            self._http_session = aiohttp.ClientSession(
                timeout=aiohttp.ClientTimeout(total=30)
            )
            self._owns_session = True

        # 指纹缓存
        self._fingerprint_cache = FingerprintCache(self._redis)

        # 外部上报器
        self._reporter = ExternalReporter(
            redis_client=self._redis,
            http_session=self._http_session
        )

        self.logger.info("ResultFeedbackProcessor 初始化完成")
        return self

    async def close(self):
        """关闭连接"""
        if self._redis:
            await self._redis.close()
        if self._redis_pool:
            await self._redis_pool.disconnect()
        if self._owns_session and self._http_session:
            await self._http_session.close()
        self.logger.info("ResultFeedbackProcessor 已关闭")

    def add_high_risk_callback(self, callback: Callable[[HighRiskResult], Awaitable]):
        """添加高危结果回调"""
        self._high_risk_callbacks.append(callback)

    # ============================================================
    # 核心处理方法
    # ============================================================

    async def process_result(self, routing_result: Dict[str, Any]) -> bool:
        """
        处理来自 RouterEngine 的路由结果

        这是被 RouterEngine 调用的主入口方法。
        判断是否为高危，如果是，则触发完整反馈链。

        Args:
            routing_result: 路由结果字典，包含：
                - target_url: 目标 URL
                - final_decision: 最终决策
                - total_score: 综合评分
                - confidence: 置信度
                - risk_level: 风险等级
                - main_path_result: 主判通道结果（含 hit_rules）
                - review_result: 复核通道结果（可选）

        Returns:
            是否为高危且已处理
        """
        url = routing_result.get('target_url', '')
        total_score = routing_result.get('total_score', 0)
        risk_level = routing_result.get('risk_level', 'Unknown')

        # 过滤非高危结果
        if total_score < self.HIGH_RISK_SCORE_THRESHOLD:
            self.logger.debug(f"非高危结果，跳过反馈: {url} (score={total_score})")
            return False

        self.logger.info(
            f"检测到高危结果: {url} "
            f"(score={total_score}, level={risk_level})"
        )

        try:
            # 构造 HighRiskResult
            high_risk = self._construct_high_risk_result(routing_result)

            # 触发完整反馈链
            await self._process_high_risk(high_risk)

            # 更新统计
            self._stats['total_high_risk_processed'] += 1
            await self._update_stats()

            # 触发回调
            for callback in self._high_risk_callbacks:
                try:
                    await callback(high_risk)
                except Exception as e:
                    self.logger.error(f"高危回调执行失败: {e}")

            return True

        except Exception as e:
            self.logger.error(f"处理高危结果失败: {e}", exc_info=True)
            return False

    def _construct_high_risk_result(self, routing_result: Dict[str, Any]) -> HighRiskResult:
        """从路由结果构造 HighRiskResult"""
        # 提取主判通道的命中规则
        hit_rules = []
        main_result = routing_result.get('main_path_result')
        if main_result and isinstance(main_result, dict):
            scoring_result = main_result.get('scoring_result')
            if scoring_result:
                hit_rules = scoring_result.get('hit_rules', [])

        # 提取 HTML 内容（如果有）
        html_content = None
        page_title = None
        probe_data = routing_result.get('probe_data', {})
        if isinstance(probe_data, dict):
            html_content = probe_data.get('html_content')
            page_title = probe_data.get('page_title')

        return HighRiskResult(
            url=routing_result.get('target_url', ''),
            source=FeedbackSource.MAIN_PATH,
            total_score=routing_result.get('total_score', 0),
            confidence=routing_result.get('confidence', 0.0),
            risk_level=routing_result.get('risk_level', 'Unknown'),
            hit_rules=hit_rules,
            strong_hits=sum(1 for r in hit_rules if r.get('severity') == 'strong'),
            medium_hits=sum(1 for r in hit_rules if r.get('severity') == 'medium'),
            weak_hits=sum(1 for r in hit_rules if r.get('severity') == 'weak'),
            html_content=html_content,
            page_title=page_title,
            detected_at=time.time(),
            tags=self._auto_generate_tags(hit_rules),
            probe_data=routing_result,
        )

    def _auto_generate_tags(self, hit_rules: List[Dict[str, Any]]) -> List[str]:
        """根据命中规则自动生成标签"""
        tags: Set[str] = set()

        rule_keywords = {
            'phishing': ['phish', 'login', 'credential', 'password', 'signin'],
            'malware': ['malware', 'exploit', 'payload', 'virus', 'trojan'],
            'suspicious_redirect': ['redirect', 'chain', 'hop'],
            'ssl_issue': ['ssl', 'certificate', 'tls', 'https'],
            'dns_issue': ['dns', 'nameserver', 'a_record'],
            'suspicious_domain': ['typosquat', 'homograph', 'punycode', 'similar'],
            'cloaking': ['cloaking', 'ua_check', 'ip_check'],
        }

        for rule in hit_rules:
            rule_name = rule.get('rule_name', '').lower()
            description = rule.get('description', '').lower()

            for tag, keywords in rule_keywords.items():
                if any(kw in rule_name or kw in description for kw in keywords):
                    tags.add(tag)

        return list(tags)

    async def _process_high_risk(self, high_risk: HighRiskResult):
        """
        执行完整的高危反馈处理链

        依次执行：
        1. 写入 Redis 黑名单
        2. 提取并存储 HTML 指纹
        3. 写入高危日志
        4. 加入外部上报队列
        """
        url = high_risk.url
        domain = urlparse(url).netloc

        # ===== 1. 写入 Redis 黑名单 =====
        added_to_bl = await self._add_to_blacklist(high_risk)
        if added_to_bl:
            self._stats['blacklist_added'] += 1
            self.logger.debug(f"已写入黑名单: {url}")

        # ===== 2. 提取并存储 HTML 指纹 =====
        if high_risk.html_content:
            fp_added = await self._add_fingerprint(high_risk)
            if fp_added:
                self._stats['fingerprint_added'] += 1
                self.logger.debug(f"已存储 HTML 指纹: {url}")

        # ===== 3. 写入高危日志 =====
        await self._log_high_risk(high_risk)

        # ===== 4. 加入外部上报队列 =====
        if self._reporter:
            report = self._create_intel_report(high_risk)
            enqueued = await self._reporter.enqueue(report)
            if enqueued:
                self.logger.info(f"已加入外部上报队列: {url}")

    async def _add_to_blacklist(self, high_risk: HighRiskResult) -> bool:
        """将高危 URL 添加到本地 Redis 黑名单"""
        try:
            url_hash = hashlib.md5(high_risk.url.encode()).hexdigest()
            domain = urlparse(high_risk.url).netloc
            domain_hash = hashlib.md5(domain.encode()).hexdigest()

            metadata = {
                'url': high_risk.url,
                'domain': domain,
                'source': high_risk.source.value,
                'score': high_risk.total_score,
                'confidence': high_risk.confidence,
                'risk_level': high_risk.risk_level,
                'hit_rules': high_risk.hit_rules,
                'detected_at': high_risk.detected_at,
                'tags': high_risk.tags,
                'reported': high_risk.reported,
            }

            pipe = self._redis.pipeline()

            # URL 黑名单
            pipe.set(
                f"{self.KEY_BLACKLIST_URL}{url_hash}",
                json.dumps(metadata).encode(),
                ex=86400 * 7  # 黑名单 TTL 7 天
            )

            # Domain 黑名单
            pipe.set(
                f"{self.KEY_BLACKLIST_DOMAIN}{domain_hash}",
                json.dumps(metadata).encode(),
                ex=86400 * 7
            )

            await pipe.execute()
            return True

        except Exception as e:
            self.logger.error(f"添加黑名单失败: {e}")
            return False

    async def _add_fingerprint(self, high_risk: HighRiskResult) -> bool:
        """存储 HTML 语义指纹"""
        if not self._fingerprint_cache or not high_risk.html_content:
            return False

        metadata = {
            'url': high_risk.url,
            'score': high_risk.total_score,
            'confidence': high_risk.confidence,
            'risk_level': high_risk.risk_level,
            'tags': high_risk.tags,
            'detected_at': high_risk.detected_at,
            'source': high_risk.source.value,
        }

        return await self._fingerprint_cache.add_fingerprint(
            url=high_risk.url,
            html_content=high_risk.html_content,
            metadata=metadata
        )

    async def _log_high_risk(self, high_risk: HighRiskResult):
        """写入高危结果日志（用于后续分析）"""
        try:
            log_entry = high_risk.to_feedback_dict()
            await self._redis.lpush(
                self.KEY_HIGH_RISK_LOG,
                json.dumps(log_entry).encode()
            )
            # 限制日志长度（只保留最近 10000 条）
            await self._redis.ltrim(self.KEY_HIGH_RISK_LOG, 0, 9999)
        except Exception as e:
            self.logger.error(f"写入高危日志失败: {e}")

    def _create_intel_report(self, high_risk: HighRiskResult) -> ThreatIntelReport:
        """从高危结果创建情报上报数据"""
        # 确定威胁类型
        threat_type = "malicious_url"
        if 'phishing' in high_risk.tags:
            threat_type = "phishing"
        elif 'malware' in high_risk.tags:
            threat_type = "malware_download"

        # 生成描述
        hit_summary = ", ".join(r.get('rule_name', '') for r in high_risk.hit_rules[:3])
        description = (
            f"风险评分 {high_risk.total_score}，置信度 {high_risk.confidence:.0%}。"
            f"命中规则: {hit_summary or '无'}"
        )

        # 生成 HTML 指纹
        fp_hex = None
        if high_risk.html_fingerprint:
            fp_hex = high_risk.html_fingerprint.hex()
        elif high_risk.html_content and self._fingerprint_cache:
            # 实时生成指纹
            import xxhash
            raw_fp = self._fingerprint_cache._generate_lsh_fingerprint(high_risk.html_content)
            fp_hex = raw_fp.hex()

        return ThreatIntelReport(
            url=high_risk.url,
            threat_type=threat_type,
            description=description,
            confidence=high_risk.confidence,
            tags=high_risk.tags,
            discovery_time=datetime.fromtimestamp(
                high_risk.detected_at, tz=timezone.utc
            ).isoformat(),
            hit_rules=high_risk.hit_rules[:10],  # 最多10条规则
            html_fingerprint=fp_hex,
        )

    async def _update_stats(self):
        """更新统计到 Redis"""
        try:
            stats_json = json.dumps(self._stats)
            await self._redis.set(
                self.KEY_FEEDBACK_STATS,
                stats_json.encode(),
                ex=86400
            )
        except Exception as e:
            self.logger.error(f"更新统计失败: {e}")

    # ============================================================
    # 批量上报处理
    # ============================================================

    async def process_report_queue(self) -> Dict[str, int]:
        """批量处理外部上报队列"""
        if not self._reporter:
            return {}
        return await self._reporter.process_queue()

    # ============================================================
    # 查询接口
    # ============================================================

    async def get_recent_high_risk(self, limit: int = 100) -> List[Dict[str, Any]]:
        """获取最近的高危记录"""
        results = []
        try:
            logs = await self._redis.lrange(self.KEY_HIGH_RISK_LOG, 0, limit - 1)
            for log in logs:
                if log:
                    try:
                        results.append(json.loads(log))
                    except json.JSONDecodeError:
                        continue
        except Exception as e:
            self.logger.error(f"获取高危记录失败: {e}")
        return results

    def get_statistics(self) -> Dict[str, Any]:
        """获取处理统计"""
        return {
            **self._stats,
            'high_risk_threshold': self.HIGH_RISK_SCORE_THRESHOLD,
        }


# ============================================================
# 便捷函数
# ============================================================

async def create_result_feedback_processor(
    redis_host: str = "localhost",
    redis_port: int = 6379,
    redis_db: int = 0,
    password: Optional[str] = None,
    http_session: Optional[aiohttp.ClientSession] = None,
) -> ResultFeedbackProcessor:
    """
    创建结果反馈处理器

    Args:
        redis_host: Redis 主机
        redis_port: Redis 端口
        redis_db: Redis 数据库编号
        password: Redis 密码
        http_session: 共享 HTTP 会话

    Returns:
        配置好的 ResultFeedbackProcessor 实例
    """
    processor = ResultFeedbackProcessor(
        redis_host=redis_host,
        redis_port=redis_port,
        redis_db=redis_db,
        password=password,
        http_session=http_session,
    )
    await processor.initialize()
    return processor
