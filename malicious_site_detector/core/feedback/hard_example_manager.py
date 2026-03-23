# ============================================================
# 难例管理与二次探测模块 - Hard Example Manager
# 独立隔离和追踪灰区难例，定期再探测以实现动态演进
# ============================================================

import os
import time
import asyncio
import logging
from typing import (
    Any, Dict, List, Optional, Set, Callable, Awaitable
)
from dataclasses import dataclass, field
from enum import Enum
from datetime import datetime, timezone
from collections import defaultdict
import json

import redis.asyncio as redis

logger = logging.getLogger(__name__)


# ============================================================
# 数据结构定义
# ============================================================

class HardExampleStatus(Enum):
    """
    难例状态机

    难例经历以下生命周期：
    INIT → WAITING → PROBING → RESOLVED / ESCALATED / EXPIRED
    """
    # 初始捕获
    INIT = "init"                    # 刚被识别为难例
    # 等待二次探测
    WAITING = "waiting"              # 等待探测间隔（24h）
    # 正在探测中
    PROBING = "probing"              # 二次探测进行中
    # 探测完成
    RESOLVED_CLEAN = "resolved_clean"  # 确认为干净（降级放行）
    RESOLVED_MALICIOUS = "resolved_malicious"  # 确认为恶意（升级拦截）
    ESCALATED = "escalated"          # 升级为确定高危
    EXPIRED = "expired"             # 超过最大探测次数，自动丢弃
    MANUALLY_REVIEWED = "manually_reviewed"  # 人工复核后确认


class ConflictType(Enum):
    """规则冲突类型"""
    NO_CONFLICT = "no_conflict"      # 无冲突
    URL_INFRA_CONFLICT = "url_infra_conflict"    # URL 与 Infra 规则冲突
    HTML_INFRA_CONFLICT = "html_infra_conflict"  # HTML 与 Infra 冲突
    MULTI_SOURCE_CONFLICT = "multi_source_conflict"  # 多来源情报冲突


@dataclass
class HardExample:
    """
    难例数据模型

    封装一个灰区难例的所有信息，包括：
    - 基础识别信息（URL、评分、置信度）
    - 灰区分类（Low-Confident、Conflict、Edge-Case）
    - 探测历史（探测次数、上次探测时间）
    - 关联上下文（冲突规则、匹配的外部情报）
    """
    # 基础识别
    url: str                               # 目标 URL
    url_id: str = ""                       # URL 唯一标识符

    # 评分详情
    total_score: int = 50                  # 综合评分
    confidence: float = 0.5                # 置信度
    risk_level: str = "Suspicious"         # 风险等级

    # 分类得分
    url_score: int = 0
    infra_score: int = 0
    html_score: int = 0

    # 命中规则
    hit_rules: List[Dict[str, Any]] = field(default_factory=list)
    strong_hits: List[Dict[str, Any]] = field(default_factory=list)   # 强规则命中
    weak_hits: List[Dict[str, Any]] = field(default_factory=list)      # 弱规则命中

    # 难例分类
    category: str = "gray_zone"            # gray_zone / conflict / edge_case
    conflict_type: ConflictType = ConflictType.NO_CONFLICT
    conflict_rules: List[str] = field(default_factory=list)   # 产生冲突的规则列表
    gray_zone_subtype: str = ""             # low_confident / borderline / multi_signal

    # 外部情报匹配
    matched_intel_sources: List[str] = field(default_factory=list)
    intel_verdict: Optional[str] = None    # 外部情报的判定

    # 探测历史
    probe_count: int = 0                   # 已探测次数
    max_probe_count: int = 3              # 最大探测次数上限
    last_probe_at: Optional[float] = None  # 上次探测时间
    next_probe_at: Optional[float] = None  # 下次探测时间（TTL）
    probe_history: List[Dict[str, Any]] = field(default_factory=list)  # 探测历史

    # 状态
    status: HardExampleStatus = HardExampleStatus.INIT
    status_changed_at: float = field(default_factory=time.time)

    # 元数据
    created_at: float = field(default_factory=time.time)
    updated_at: float = field(default_factory=time.time)
    expires_at: float = 0.0               # 过期时间（TTL）
    tags: List[str] = field(default_factory=list)  # 标签
    notes: str = ""                        # 人工备注
    assigned_reviewer: Optional[str] = None  # 分配的复核人

    def get_queue_key(self) -> str:
        """生成 Redis 难例队列键"""
        return f"hard:queue:{self.url_id}"

    def get_log_key(self) -> str:
        """生成 Redis 难例日志键"""
        return f"hard:log:{self.url_id}"

    def to_dict(self) -> Dict[str, Any]:
        """序列化为字典"""
        return {
            'url': self.url,
            'url_id': self.url_id,
            'total_score': self.total_score,
            'confidence': self.confidence,
            'risk_level': self.risk_level,
            'url_score': self.url_score,
            'infra_score': self.infra_score,
            'html_score': self.html_score,
            'hit_rules': self.hit_rules,
            'strong_hits': self.strong_hits,
            'weak_hits': self.weak_hits,
            'category': self.category,
            'conflict_type': self.conflict_type.value,
            'conflict_rules': self.conflict_rules,
            'gray_zone_subtype': self.gray_zone_subtype,
            'matched_intel_sources': self.matched_intel_sources,
            'intel_verdict': self.intel_verdict,
            'probe_count': self.probe_count,
            'max_probe_count': self.max_probe_count,
            'last_probe_at': self.last_probe_at,
            'next_probe_at': self.next_probe_at,
            'probe_history': self.probe_history,
            'status': self.status.value,
            'status_changed_at': self.status_changed_at,
            'created_at': self.created_at,
            'updated_at': self.updated_at,
            'expires_at': self.expires_at,
            'tags': self.tags,
            'notes': self.notes,
            'assigned_reviewer': self.assigned_reviewer,
        }

    @classmethod
    def from_dict(cls, data: Dict[str, Any]) -> 'HardExample':
        """从字典反序列化"""
        # 处理枚举字段
        if 'conflict_type' in data:
            data['conflict_type'] = ConflictType(data.get('conflict_type', 'no_conflict'))
        if 'status' in data:
            data['status'] = HardExampleStatus(data.get('status', 'init'))
        return cls(**data)


# ============================================================
# 二次探测调度器
# ============================================================

class ReProbeScheduler:
    """
    二次探测调度器

    负责管理难例的二次探测时间表。
    关键设计：
    - 使用 Redis Sorted Set（ZSET）按 next_probe_at 排序，
      实现 O(log N) 的到期任务提取
    - 支持动态调整探测间隔（如：置信度越低，间隔越短）
    """

    KEY_PROBE_QUEUE = "hard:probe:queue"    # ZSET: score=next_probe_at, member=url_id
    KEY_PROBE_LOCK = "hard:probe:lock:"     # SET: 正在探测中的 URL 锁

    def __init__(
        self,
        redis_client: redis.Redis,
        default_interval_seconds: int = 86400,  # 默认 24 小时
    ):
        """
        初始化探测调度器

        Args:
            redis_client: Redis 客户端
            default_interval_seconds: 默认探测间隔（秒）
        """
        self._redis = redis_client
        self._default_interval = default_interval_seconds
        self.logger = logging.getLogger(f"{__name__}.ReProbeScheduler")

    async def schedule(
        self,
        url_id: str,
        next_probe_at: Optional[float] = None,
        interval_seconds: Optional[int] = None
    ) -> bool:
        """
        将难例加入探测调度队列

        Args:
            url_id: 难例唯一标识
            next_probe_at: 下次探测时间戳（Unix），默认为当前时间 + 间隔
            interval_seconds: 探测间隔，默认为 24 小时

        Returns:
            是否成功调度
        """
        try:
            if next_probe_at is None:
                interval = interval_seconds or self._default_interval
                next_probe_at = time.time() + interval

            await self._redis.zadd(
                self.KEY_PROBE_QUEUE,
                {url_id: next_probe_at}
            )
            self.logger.debug(f"已调度难例探测: {url_id}, 预计 {datetime.fromtimestamp(next_probe_at).isoformat()}")
            return True

        except Exception as e:
            self.logger.error(f"调度探测失败 ({url_id}): {e}")
            return False

    async def cancel(self, url_id: str) -> bool:
        """取消探测调度"""
        try:
            removed = await self._redis.zrem(self.KEY_PROBE_QUEUE, url_id)
            return removed > 0
        except Exception as e:
            self.logger.error(f"取消探测失败 ({url_id}): {e}")
            return False

    async def get_due_items(self, limit: int = 100) -> List[str]:
        """
        获取所有已到期的难例 URL ID

        使用 ZSET 的 ZRANGEBYSCORE 获取 score ≤ now 的元素

        Args:
            limit: 最大返回数量

        Returns:
            已到期难例的 URL ID 列表
        """
        try:
            now = time.time()
            # 获取所有 score ≤ now 的成员
            items = await self._redis.zrangebyscore(
                self.KEY_PROBE_QUEUE,
                min=0,
                max=now,
                start=0,
                num=limit
            )
            # 转换为字符串
            return [item.decode() if isinstance(item, bytes) else item for item in items]
        except Exception as e:
            self.logger.error(f"获取到期难例失败: {e}")
            return []

    async def acquire_lock(self, url_id: str, ttl_seconds: int = 300) -> bool:
        """
        尝试获取探测锁

        防止同一难例被多个 worker 同时探测

        Args:
            url_id: 难例 URL ID
            ttl_seconds: 锁超时时间（秒）

        Returns:
            是否成功获取锁
        """
        try:
            lock_key = f"{self.KEY_PROBE_LOCK}{url_id}"
            acquired = await self._redis.set(
                lock_key,
                str(time.time()).encode(),
                ex=ttl_seconds,
                nx=True  # 仅在不存在时设置
            )
            return bool(acquired)
        except Exception as e:
            self.logger.error(f"获取探测锁失败 ({url_id}): {e}")
            return False

    async def release_lock(self, url_id: str) -> bool:
        """释放探测锁"""
        try:
            lock_key = f"{self.KEY_PROBE_LOCK}{url_id}"
            await self._redis.delete(lock_key)
            return True
        except Exception as e:
            self.logger.error(f"释放探测锁失败 ({url_id}): {e}")
            return False

    async def reschedule_after_probe(
        self,
        url_id: str,
        next_status: HardExampleStatus,
        probe_interval_seconds: Optional[int] = None
    ) -> bool:
        """
        探测完成后重新调度

        根据探测结果决定：
        - RESOLVED_CLEAN / RESOLVED_MALICIOUS → 不再调度
        - PROBING（需要继续探测）→ 按间隔重新调度
        - ESCALATED → 移出队列

        Args:
            url_id: 难例 URL ID
            next_status: 探测后的状态
            probe_interval_seconds: 下次探测间隔

        Returns:
            是否成功处理
        """
        try:
            if next_status in (
                HardExampleStatus.RESOLVED_CLEAN,
                HardExampleStatus.RESOLVED_MALICIOUS,
                HardExampleStatus.ESCALATED,
                HardExampleStatus.EXPIRED,
                HardExampleStatus.MANUALLY_REVIEWED
            ):
                # 这些状态不需要继续探测，从队列移除
                await self.cancel(url_id)
                self.logger.info(f"难例 {url_id} 探测完成，移出调度队列 (status={next_status.value})")
                return True

            # 需要继续探测，重新调度
            interval = probe_interval_seconds or self._default_interval
            await self.schedule(url_id, interval_seconds=interval)
            return True

        except Exception as e:
            self.logger.error(f"重新调度失败 ({url_id}): {e}")
            return False

    async def get_queue_size(self) -> int:
        """获取待探测队列长度"""
        try:
            return await self._redis.zcard(self.KEY_PROBE_QUEUE)
        except Exception:
            return 0

    async def get_pending_count(self) -> int:
        """获取已到期但未探测的条目数量"""
        return len(await self.get_due_items())


# ============================================================
# 难例管理器
# ============================================================

class HardExampleManager:
    """
    难例管理器（主类）

    核心职责：
    1. 难例捕获：从 RoutingResult 中识别灰区样本，存入独立队列
    2. 难例重测：定时触发二次探测，获取 URL 最新状态
    3. 状态演化：根据探测结果更新难例状态，决定是否升级拦截或降级放行
    4. 统计分析：统计难例分布、探测成功率等指标

    灰区难例识别标准：
    - 综合评分在 50-80 分之间（灰区）
    - 置信度低于 0.6（低置信）
    - 规则严重冲突（强规则和弱规则同时存在）
    - 与外部情报判定不一致

    数据流：
    ┌────────────────────────────────────────────────────────┐
    │  RouterEngine 路由结果                                 │
    │  - total_score ∈ [50, 80] (灰区)                       │
    │  - confidence < 0.6 (低置信)                           │
    │  - 规则冲突或情报不一致                                │
    └────────────────────┬───────────────────────────────────┘
                         │
    ┌────────────────────▼───────────────────────────────────┐
    │  HardExampleManager 捕获难例                           │
    │  1. 构造 HardExample                                   │
    │  2. 分类（Gray-Zone / Conflict / Edge-Case）           │
    │  3. 写入 Redis 难例队列                                │
    │  4. 加入 ReProbeScheduler                             │
    └────────────────────┬───────────────────────────────────┘
                         │
    ┌────────────────────▼───────────────────────────────────┐
    │  ReProbeScheduler 定时触发二次探测                     │
    │  - 从 ZSET 提取到期条目                                │
    │  - 调用 NetworkProbe 获取最新状态                       │
    │  - 根据结果更新状态                                    │
    └────────────────────┬───────────────────────────────────┘
                         │
    ┌────────────────────▼───────────────────────────────────┐
    │  难例状态演化                                          │
    │  WAITING → PROBING → RESOLVED / ESCALATED / EXPIRED   │
    │  RESOLVED_CLEAN   → 降级放行（更新 ScoringEngine）     │
    │  RESOLVED_MALICIOUS → 升级拦截（加入黑名单）           │
    │  ESCALATED         → 直接高危拦截                      │
    └────────────────────────────────────────────────────────┘
    """

    # Redis 键前缀
    KEY_HE_PREFIX = "hard:example:"       # HardExample 数据
    KEY_HE_INDEX = "hard:index:status:"   # 按状态索引的 SET
    KEY_HE_INDEX_CATEGORY = "hard:index:category:"  # 按分类索引
    KEY_HE_STATS = "hard:stats"           # 难例统计

    # 灰区配置
    GRAY_ZONE_LOW = 50                    # 灰区下界
    GRAY_ZONE_HIGH = 80                   # 灰区上界
    LOW_CONFIDENCE_THRESHOLD = 0.6        # 低置信度阈值
    DEFAULT_PROBE_INTERVAL = 86400        # 默认探测间隔（24小时）

    def __init__(
        self,
        redis_host: str = "localhost",
        redis_port: int = 6379,
        redis_db: int = 0,
        password: Optional[str] = None,
        network_probe_callback: Optional[Callable[[str], Awaitable[Dict[str, Any]]]] = None,
        default_probe_interval: int = DEFAULT_PROBE_INTERVAL,
        max_probe_count: int = 3,
    ):
        """
        初始化难例管理器

        Args:
            redis_host: Redis 主机
            redis_port: Redis 端口
            redis_db: Redis 数据库编号
            password: Redis 密码
            network_probe_callback: 网络探测回调函数，
                接收 URL，返回探测结果字典（见 NetworkProbe）
            default_probe_interval: 默认探测间隔（秒）
            max_probe_count: 单个难例最大探测次数
        """
        self._redis_pool: Optional[redis.ConnectionPool] = None
        self._redis: Optional[redis.Redis] = None

        self._network_probe_callback = network_probe_callback
        self._default_probe_interval = default_probe_interval
        self._max_probe_count = max_probe_count

        # 子组件
        self._scheduler: Optional[ReProbeScheduler] = None

        # 回调函数
        self._resolved_callbacks: List[Callable[[HardExample], Awaitable]] = []
        self._escalated_callbacks: List[Callable[[HardExample], Awaitable]] = []

        # 统计
        self._stats = {
            'total_captured': 0,
            'total_resolved': 0,
            'by_category': defaultdict(int),
            'by_status': defaultdict(int),
            'probe_success': 0,
            'probe_failed': 0,
        }

        self.logger = logging.getLogger(f"{__name__}.HardExampleManager")

    async def initialize(self) -> 'HardExampleManager':
        """初始化连接"""
        self._redis_pool = redis.ConnectionPool(
            host=redis_host,
            port=redis_port,
            db=redis_db,
            password=password,
            max_connections=20,
            decode_responses=False
        )
        self._redis = redis.Redis(connection_pool=self._redis_pool)
        await self._redis.ping()

        # 探测调度器
        self._scheduler = ReProbeScheduler(
            redis_client=self._redis,
            default_interval_seconds=self._default_probe_interval
        )

        self.logger.info("HardExampleManager 初始化完成")
        return self

    async def close(self):
        """关闭连接"""
        if self._redis:
            await self._redis.close()
        if self._redis_pool:
            await self._redis_pool.disconnect()
        self.logger.info("HardExampleManager 已关闭")

    def add_resolved_callback(self, callback: Callable[[HardExample], Awaitable]):
        """添加难例解决回调（解决后触发）"""
        self._resolved_callbacks.append(callback)

    def add_escalated_callback(self, callback: Callable[[HardExample], Awaitable]):
        """添加难例升级回调（升级为高危时触发）"""
        self._escalated_callbacks.append(callback)

    # ============================================================
    # 难例捕获
    # ============================================================

    async def capture(self, routing_result: Dict[str, Any]) -> Optional[HardExample]:
        """
        从路由结果中捕获难例（主入口）

        判断标准：
        1. 评分落在灰区 [50, 80]
        2. 置信度低于阈值
        3. 存在规则冲突（强规则 + 弱规则同时命中）
        4. 与外部情报判定不一致

        Args:
            routing_result: 路由结果字典

        Returns:
            捕获的难例对象，或 None（不是难例）
        """
        url = routing_result.get('target_url', '')
        total_score = routing_result.get('total_score', 0)
        confidence = routing_result.get('confidence', 0.0)
        risk_level = routing_result.get('risk_level', 'Unknown')

        # 快速过滤：不在灰区直接跳过
        if not (self.GRAY_ZONE_LOW <= total_score <= self.GRAY_ZONE_HIGH):
            return None

        # 检查是否已在难例队列中（避免重复捕获）
        url_id = self._generate_url_id(url)
        existing = await self.get(url_id)
        if existing:
            self.logger.debug(f"URL 已在难例队列中: {url}")
            return None

        # 构建难例
        try:
            he = self._construct_hard_example(routing_result, url_id)

            # 判断分类
            he = self._classify_hard_example(he)

            # 持久化
            await self._save(he)

            # 加入探测调度队列
            interval = self._calculate_probe_interval(he)
            await self._scheduler.schedule(
                he.url_id,
                interval_seconds=interval
            )

            # 更新统计
            self._stats['total_captured'] += 1
            self._stats['by_category'][he.category] += 1
            self._stats['by_status'][he.status.value] += 1
            await self._update_stats()

            self.logger.info(
                f"捕获难例: {url} "
                f"(score={total_score}, category={he.category}, "
                f"status={he.status.value})"
            )

            return he

        except Exception as e:
            self.logger.error(f"捕获难例失败: {e}", exc_info=True)
            return None

    def _generate_url_id(self, url: str) -> str:
        """生成 URL 唯一标识符"""
        import hashlib
        return hashlib.md5(url.encode()).hexdigest()

    def _construct_hard_example(
        self,
        routing_result: Dict[str, Any],
        url_id: str
    ) -> HardExample:
        """从路由结果构造难例"""
        # 提取命中规则
        hit_rules = []
        strong_hits = []
        weak_hits = []

        main_result = routing_result.get('main_path_result')
        if main_result and isinstance(main_result, dict):
            scoring_result = main_result.get('scoring_result')
            if scoring_result:
                hit_rules = scoring_result.get('hit_rules', [])
                for rule in hit_rules:
                    if rule.get('severity') == 'strong':
                        strong_hits.append(rule)
                    elif rule.get('severity') == 'weak':
                        weak_hits.append(rule)

        # 提取评分分类
        url_score = 0
        infra_score = 0
        html_score = 0
        if main_result and isinstance(main_result, dict):
            scoring_result = main_result.get('scoring_result')
            if scoring_result:
                score_breakdown = scoring_result.get('score_breakdown', {})
                url_score = score_breakdown.get('url_score', 0)
                infra_score = score_breakdown.get('infra_score', 0)
                html_score = score_breakdown.get('html_score', 0)

        return HardExample(
            url=routing_result.get('target_url', ''),
            url_id=url_id,
            total_score=routing_result.get('total_score', 0),
            confidence=routing_result.get('confidence', 0.0),
            risk_level=routing_result.get('risk_level', 'Unknown'),
            url_score=url_score,
            infra_score=infra_score,
            html_score=html_score,
            hit_rules=hit_rules,
            strong_hits=strong_hits,
            weak_hits=weak_hits,
            status=HardExampleStatus.INIT,
            max_probe_count=self._max_probe_count,
            next_probe_at=time.time() + self._default_probe_interval,
            expires_at=time.time() + self._default_probe_interval * self._max_probe_count,
        )

    def _classify_hard_example(self, he: HardExample) -> HardExample:
        """
        对难例进行分类

        三种灰区类型：
        1. gray_zone：评分落在 [50, 80] 且置信度低
        2. conflict：规则严重冲突（同时有强规则和弱规则命中）
        3. edge_case：边界情况（与外部情报判定不一致）
        """
        # 类型 1：规则冲突
        if he.strong_hits and he.weak_hits:
            he.category = "conflict"
            he.conflict_type = ConflictType.URL_INFRA_CONFLICT
            # 识别冲突规则
            for strong in he.strong_hits:
                for weak in he.weak_hits:
                    if self._are_rules_conflicting(strong, weak):
                        he.conflict_rules.append(
                            f"{strong.get('rule_name')}|{weak.get('rule_name')}"
                        )
            if not he.conflict_rules:
                he.conflict_type = ConflictType.NO_CONFLICT

        # 类型 2：低置信
        elif he.confidence < self.LOW_CONFIDENCE_THRESHOLD:
            he.category = "gray_zone"
            he.gray_zone_subtype = "low_confident"
            if 45 <= he.total_score <= 85:
                he.gray_zone_subtype = "borderline"

        # 类型 3：多信号边缘
        else:
            he.category = "edge_case"
            he.gray_zone_subtype = "multi_signal"

        # 分配标签
        if he.category == "conflict":
            he.tags.extend(["rule_conflict", "uncertain"])
        elif he.category == "gray_zone":
            he.tags.append("low_confidence")
            if he.gray_zone_subtype == "borderline":
                he.tags.append("borderline")
        elif he.category == "edge_case":
            he.tags.append("edge_case")

        he.status = HardExampleStatus.WAITING
        he.status_changed_at = time.time()

        return he

    def _are_rules_conflicting(
        self,
        rule1: Dict[str, Any],
        rule2: Dict[str, Any]
    ) -> bool:
        """判断两条规则是否冲突"""
        # 同类别规则不冲突
        cat1, cat2 = rule1.get('category'), rule2.get('category')
        if cat1 == cat2:
            return False

        # 不同类别规则可能冲突
        # 例如：URL 规则说"域名可疑 +10"，Infra 规则说"SSL 有效 -5"
        # 强规则加分，弱规则减分方向相反 → 冲突
        return True

    def _calculate_probe_interval(self, he: HardExample) -> int:
        """
        根据难例特征动态计算探测间隔

        策略：
        - 低置信度 → 缩短间隔（更快确认）
        - 规则冲突 → 缩短间隔
        - 边界情况 → 正常间隔
        """
        base = self._default_probe_interval

        # 低置信 → 缩短 50%
        if he.confidence < 0.3:
            return int(base * 0.5)

        # 中低置信 → 缩短 25%
        if he.confidence < self.LOW_CONFIDENCE_THRESHOLD:
            return int(base * 0.75)

        # 规则冲突 → 缩短 25%
        if he.category == "conflict":
            return int(base * 0.75)

        return base

    # ============================================================
    # 难例持久化
    # ============================================================

    async def _save(self, he: HardExample) -> bool:
        """保存难例到 Redis"""
        try:
            key = f"{self.KEY_HE_PREFIX}{he.url_id}"

            # 写入数据
            await self._redis.set(
                key,
                json.dumps(he.to_dict()).encode(),
                ex=int(he.expires_at - time.time()) + 86400  # 到期后多留一天
            )

            # 加入状态索引
            status_key = f"{self.KEY_HE_INDEX}{he.status.value}"
            category_key = f"{self.KEY_HE_INDEX_CATEGORY}{he.category}"
            await self._redis.sadd(status_key, he.url_id)
            await self._redis.sadd(category_key, he.url_id)

            return True

        except Exception as e:
            self.logger.error(f"保存难例失败 ({he.url_id}): {e}")
            return False

    async def get(self, url_id: str) -> Optional[HardExample]:
        """获取难例"""
        try:
            key = f"{self.KEY_HE_PREFIX}{url_id}"
            data = await self._redis.get(key)
            if data:
                parsed = json.loads(data)
                return HardExample.from_dict(parsed)
            return None
        except Exception as e:
            self.logger.error(f"获取难例失败 ({url_id}): {e}")
            return None

    async def update(self, he: HardExample) -> bool:
        """更新难例"""
        he.updated_at = time.time()
        return await self._save(he)

    # ============================================================
    # 二次探测执行
    # ============================================================

    async def process_due_reprobes(self, max_items: int = 50) -> Dict[str, Any]:
        """
        处理所有到期的二次探测（由定时任务调用）

        流程：
        1. 从 ZSET 获取到期条目
        2. 获取探测锁
        3. 执行二次探测
        4. 根据结果更新状态
        5. 释放锁，重新调度（或不再调度）

        Args:
            max_items: 每次最多处理数量

        Returns:
            处理统计
        """
        results = {
            'processed': 0,
            'resolved_clean': 0,
            'resolved_malicious': 0,
            'escalated': 0,
            'failed': 0,
            'skipped_locked': 0,
        }

        # 获取到期条目
        due_items = await self._scheduler.get_due_items(limit=max_items)

        for url_id in due_items:
            # 获取锁（防止并发）
            if not await self._scheduler.acquire_lock(url_id):
                results['skipped_locked'] += 1
                continue

            try:
                # 获取难例
                he = await self.get(url_id)
                if not he:
                    await self._scheduler.release_lock(url_id)
                    continue

                # 更新状态为探测中
                he.status = HardExampleStatus.PROBING
                he.status_changed_at = time.time()
                await self.update(he)

                # 执行二次探测
                probe_result = await self._execute_reprobe(he)

                # 处理探测结果
                await self._handle_probe_result(he, probe_result, results)

                results['processed'] += 1

            except Exception as e:
                self.logger.error(f"处理二次探测失败 ({url_id}): {e}")
                results['failed'] += 1
                self._stats['probe_failed'] += 1

            finally:
                # 释放锁
                await self._scheduler.release_lock(url_id)

        await self._update_stats()
        return results

    async def _execute_reprobe(self, he: HardExample) -> Optional[Dict[str, Any]]:
        """
        执行二次探测

        调用 NetworkProbe 获取 URL 的最新状态。
        如果未配置回调，则使用模拟探测结果。

        Args:
            he: 难例对象

        Returns:
            探测结果字典
        """
        if self._network_probe_callback:
            try:
                result = await self._network_probe_callback(he.url)
                # 记录探测历史
                he.probe_history.append({
                    'probe_at': time.time(),
                    'probe_count': he.probe_count + 1,
                    'result_summary': {
                        'http_status': result.get('http_response', {}).get('status_code'),
                        'dns_resolved': bool(result.get('dns_info')),
                        'ssl_valid': result.get('ssl_info', {}).get('is_valid', False),
                    }
                })
                he.probe_count += 1
                he.last_probe_at = time.time()
                return result
            except Exception as e:
                self.logger.error(f"二次探测执行失败 ({he.url}): {e}")
                return None
        else:
            # 无探测回调，使用模拟数据（演示用）
            self.logger.debug(f"无探测回调，使用模拟探测: {he.url}")
            mock_result = {
                'url': he.url,
                'http_response': {
                    'status_code': 200,
                    'final_url': he.url,
                },
                'dns_info': {'ipv4_addresses': ['1.2.3.4']},
                'ssl_info': {'is_valid': True},
                'html_content': None,
                'page_title': None,
            }
            he.probe_history.append({
                'probe_at': time.time(),
                'probe_count': he.probe_count + 1,
                'result_summary': 'mock_probe',
            })
            he.probe_count += 1
            he.last_probe_at = time.time()
            return mock_result

    async def _handle_probe_result(
        self,
        he: HardExample,
        probe_result: Optional[Dict[str, Any]],
        results: Dict[str, Any]
    ):
        """
        根据二次探测结果更新难例状态

        决策逻辑：
        - 探测失败 → 重新调度（探测次数未达上限）
        - 探测成功且 URL 已下线 → RESOLVED_CLEAN
        - 探测成功且 URL 状态恶化（评分上升）→ ESCALATED
        - 探测成功但仍不确定 → 重新调度（探测次数未达上限）
        - 探测次数已达上限 → EXPIRED（自动丢弃）
        """
        if not probe_result:
            # 探测失败，重新调度
            if he.probe_count < he.max_probe_count:
                await self._scheduler.reschedule_after_probe(
                    he.url_id,
                    HardExampleStatus.WAITING,
                    probe_interval_seconds=int(self._default_probe_interval * 0.5)
                )
            else:
                he.status = HardExampleStatus.EXPIRED
                await self._finalize(he, results, 'probe_failed')
            return

        # 分析探测结果
        is_online = probe_result.get('http_response', {}).get('status_code') is not None
        has_dns = bool(probe_result.get('dns_info', {}).get('ipv4_addresses'))
        ssl_valid = probe_result.get('ssl_info', {}).get('is_valid', False)

        # 决策分支
        if not is_online and not has_dns:
            # URL 完全无法访问 → 确认为干净（已下线）
            he.status = HardExampleStatus.RESOLVED_CLEAN
            self._stats['probe_success'] += 1
            self._stats['resolved_clean'] += 1
            await self._finalize(he, results, 'resolved_clean')
            results['resolved_clean'] += 1

        elif he.probe_count >= he.max_probe_count:
            # 达到最大探测次数仍未确定 → 自动过期
            he.status = HardExampleStatus.EXPIRED
            await self._finalize(he, results, 'expired')

        else:
            # 继续探测，重新调度
            await self._scheduler.reschedule_after_probe(
                he.url_id,
                HardExampleStatus.WAITING,
            )
            await self.update(he)

    async def _finalize(
        self,
        he: HardExample,
        results: Dict[str, Any],
        final_type: str
    ):
        """
        难例终结处理

        根据最终状态执行对应操作：
        - RESOLVED_CLEAN → 降级放行，更新统计
        - RESOLVED_MALICIOUS → 升级拦截
        - ESCALATED → 触发升级回调，加入高危黑名单
        """
        he.status_changed_at = time.time()
        await self.update(he)
        await self._scheduler.cancel(he.url_id)

        # 从状态索引中移除
        status_key = f"{self.KEY_HE_INDEX}{he.status.value}"
        category_key = f"{self.KEY_HE_INDEX_CATEGORY}{he.category}"
        await self._redis.srem(status_key, he.url_id)
        await self._redis.srem(category_key, he.url_id)

        self._stats['total_resolved'] += 1
        self._stats['by_status'][he.status.value] += 1

        # 触发回调
        if he.status == HardExampleStatus.RESOLVED_CLEAN:
            for callback in self._resolved_callbacks:
                try:
                    await callback(he)
                except Exception as e:
                    self.logger.error(f"解决回调执行失败: {e}")

        elif he.status == HardExampleStatus.ESCALATED:
            results['escalated'] += 1
            for callback in self._escalated_callbacks:
                try:
                    await callback(he)
                except Exception as e:
                    self.logger.error(f"升级回调执行失败: {e}")

    # ============================================================
    # 统计分析
    # ============================================================

    async def _update_stats(self):
        """更新统计到 Redis"""
        try:
            stats = {
                **dict(self._stats),
                'by_category': dict(self._stats['by_category']),
                'by_status': dict(self._stats['by_status']),
                'queue_size': await self._scheduler.get_queue_size(),
                'pending_probes': await self._scheduler.get_pending_count(),
                'updated_at': time.time(),
            }
            await self._redis.set(
                self.KEY_HE_STATS,
                json.dumps(stats).encode(),
                ex=86400
            )
        except Exception as e:
            self.logger.error(f"更新统计失败: {e}")

    async def get_statistics(self) -> Dict[str, Any]:
        """获取难例统计"""
        return {
            **dict(self._stats),
            'by_category': dict(self._stats['by_category']),
            'by_status': dict(self._stats['by_status']),
            'queue_size': await self._scheduler.get_queue_size(),
            'pending_probes': await self._scheduler.get_pending_count(),
        }

    async def get_by_status(self, status: HardExampleStatus) -> List[HardExample]:
        """按状态查询难例"""
        try:
            status_key = f"{self.KEY_HE_INDEX}{status.value}"
            url_ids = await self._redis.smembers(status_key)
            results = []
            for url_id in url_ids:
                url_id_str = url_id.decode() if isinstance(url_id, bytes) else url_id
                he = await self.get(url_id_str)
                if he:
                    results.append(he)
            return results
        except Exception as e:
            self.logger.error(f"按状态查询失败: {e}")
            return []

    async def get_recent(self, limit: int = 100) -> List[HardExample]:
        """获取最近的难例"""
        try:
            # 从各状态索引中合并获取
            all_ids: Set[str] = set()
            for status in HardExampleStatus:
                status_key = f"{self.KEY_HE_INDEX}{status.value}"
                ids = await self._redis.smembers(status_key)
                for url_id in ids:
                    all_ids.add(url_id.decode() if isinstance(url_id, bytes) else url_id)

            # 按创建时间排序（使用 Redis ZSET 更高效，此处简化实现）
            results = []
            for url_id in list(all_ids)[:limit]:
                he = await self.get(url_id)
                if he:
                    results.append(he)

            results.sort(key=lambda x: x.created_at, reverse=True)
            return results[:limit]

        except Exception as e:
            self.logger.error(f"获取最近难例失败: {e}")
            return []


# ============================================================
# 便捷函数
# ============================================================

async def create_hard_example_manager(
    redis_host: str = "localhost",
    redis_port: int = 6379,
    redis_db: int = 0,
    password: Optional[str] = None,
    network_probe_callback: Optional[Callable[[str], Awaitable[Dict[str, Any]]]] = None,
    default_probe_interval: int = 86400,
    max_probe_count: int = 3,
) -> HardExampleManager:
    """
    创建难例管理器

    Args:
        redis_host: Redis 主机
        redis_port: Redis 端口
        redis_db: Redis 数据库编号
        password: Redis 密码
        network_probe_callback: 网络探测回调函数
        default_probe_interval: 默认探测间隔（秒）
        max_probe_count: 最大探测次数

    Returns:
        配置好的 HardExampleManager 实例
    """
    manager = HardExampleManager(
        redis_host=redis_host,
        redis_port=redis_port,
        redis_db=redis_db,
        password=password,
        network_probe_callback=network_probe_callback,
        default_probe_interval=default_probe_interval,
        max_probe_count=max_probe_count,
    )
    await manager.initialize()
    return manager
