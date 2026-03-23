# ============================================================
# 路由引擎模块 - Router Engine
# 三级漏斗式路由架构主控引擎
# 串联快速通道、主判通道、复核通道
# ============================================================

import time
import asyncio
import logging
from typing import Any, Dict, List, Optional, Callable, Awaitable
from dataclasses import dataclass, field
from enum import Enum
from datetime import datetime
import random

from ..scoring.scoring_engine import ScoringEngine

from .fast_path import (
    FastPathEvaluator, FastPathResult, Decision as FastDecision,
    create_fast_path_evaluator
)
from .main_path import (
    MainPathEvaluator, MainPathResult, RouteDecision,
    MainPathConfig, create_main_path_evaluator
)
from .review_path import (
    ReviewPathProcessor, ReviewResult, ReviewDecision,
    create_review_processor, ReviewTaskQueue
)
from .dynamic_controller import (
    DynamicController, MetricsCollector, DynamicThresholds,
    LoadState, ThresholdContext, create_dynamic_controller
)

logger = logging.getLogger(__name__)


# ============================================================
# 数据结构定义
# ============================================================

class FinalDecision(Enum):
    """最终决策"""
    BLOCK = "block"       # 直接拦截
    PASS = "pass"         # 直接放行
    REVIEW = "review"     # 需要复核
    UNKNOWN = "unknown"    # 无法确定


@dataclass
class RoutingResult:
    """
    路由评估最终结果
    """
    target_url: str
    final_decision: FinalDecision
    confidence: float

    # 通道结果
    fast_path_result: Optional[FastPathResult] = None
    main_path_result: Optional[MainPathResult] = None
    review_result: Optional[ReviewResult] = None

    # 综合信息
    total_score: float = 0.0
    risk_level: str = "Unknown"
    processing_time_ms: float = 0.0

    # 路由详情
    routes_taken: List[str] = field(default_factory=list)
    reasons: List[str] = field(default_factory=list)

    # 负载状态
    load_state: str = "normal"
    thresholds_used: Dict[str, Any] = field(default_factory=dict)

    @property
    def is_decisive(self) -> bool:
        """是否做出了明确决策"""
        return self.final_decision in (FinalDecision.BLOCK, FinalDecision.PASS)


@dataclass
class RouterConfig:
    """
    路由引擎配置
    """
    # 通道启用
    enable_fast_path: bool = True
    enable_main_path: bool = True
    enable_review_path: bool = True

    # 超时配置
    fast_path_timeout_ms: float = 50.0     # 快速通道超时（毫秒）
    main_path_timeout_ms: float = 500.0    # 主判通道超时
    review_path_timeout_ms: float = 5000.0 # 复核通道超时

    # 动态控制器
    enable_dynamic_control: bool = True
    dynamic_update_interval: float = 5.0   # 阈值更新间隔

    # 降级策略
    fail_open_on_error: bool = True        # 出错时是否放行

    # 并发
    max_concurrent_reviews: int = 10       # 最大并发复核


@dataclass
class RouterStatistics:
    """
    路由统计
    """
    total_requests: int = 0
    fast_path_hits: int = 0
    main_path_hits: int = 0
    review_path_hits: int = 0

    block_count: int = 0
    pass_count: int = 0
    review_count: int = 0

    avg_latency_ms: float = 0.0
    p95_latency_ms: float = 0.0
    p99_latency_ms: float = 0.0

    load_state: str = "normal"

    def to_dict(self) -> Dict[str, Any]:
        return {
            'total_requests': self.total_requests,
            'fast_path_hits': self.fast_path_hits,
            'main_path_hits': self.main_path_hits,
            'review_path_hits': self.review_path_hits,
            'block_count': self.block_count,
            'pass_count': self.pass_count,
            'review_count': self.review_count,
            'avg_latency_ms': round(self.avg_latency_ms, 2),
            'p95_latency_ms': round(self.p95_latency_ms, 2),
            'p99_latency_ms': round(self.p99_latency_ms, 2),
            'load_state': self.load_state
        }


# ============================================================
# 漏斗式路由引擎
# ============================================================

class RouterEngine:
    """
    漏斗式路由引擎

    三级通道架构：
    1. 快速通道（Fast Path）: O(1) 黑名单 + 信誉API + LSH → 毫秒级响应
    2. 主判通道（Main Path）: ScoringEngine 多维打分 → 规则决策
    3. 复核通道（Review Path）: 异步深度检查 → 高精度确认

    流量过滤漏斗：
    ┌─────────────────────────────────────┐
    │          所有流量入口               │
    └──────────────┬──────────────────────┘
                   │
    ┌──────────────▼──────────────────────┐
    │     快速通道（Redis/API/LSH）        │ ← ~20ms
    │   命中黑名单/高相似 → BLOCK          │
    │   明确安全 → PASS                    │
    │   不确定 → 进入主判                  │
    └──────────────┬──────────────────────┘
                   │
    ┌──────────────▼──────────────────────┐
    │     主判通道（ScoringEngine）        │ ← ~200ms
    │   高分高置信 → BLOCK                 │
    │   低分高置信 → PASS                  │
    │   灰区/低置信 → 复核                 │
    └──────────────┬──────────────────────┘
                   │
    ┌──────────────▼──────────────────────┐
    │     复核通道（异步深度检查）          │ ← ~2s
    │   DOM分析 / 截图比对 / 重定向追踪      │
    │   确认/推翻主判结果                   │
    └─────────────────────────────────────┘
    """

    def __init__(self, config: Optional[RouterConfig] = None):
        """
        初始化路由引擎

        Args:
            config: 路由引擎配置
        """
        self.config = config or RouterConfig()
        self.logger = logging.getLogger(f"{__name__}.RouterEngine")

        # 初始化各通道
        self._fast_path: Optional[FastPathEvaluator] = None
        self._main_path: Optional[MainPathEvaluator] = None
        self._review_path: Optional[ReviewPathProcessor] = None
        self._dynamic_controller: Optional[DynamicController] = None
        self._metrics_collector: Optional[MetricsCollector] = None

        # 阈值上下文
        self._threshold_context: Optional[ThresholdContext] = None

        # 统计
        self._stats = RouterStatistics()
        self._latencies: List[float] = []
        self._stats_lock = asyncio.Lock()

        # 运行状态
        self._running = False

        # 回调函数
        self._decision_callbacks: List[Callable[[RoutingResult], Awaitable]] = []

    # ============================================================
    # 生命周期管理
    # ============================================================

    async def initialize(
        self,
        redis_host: str = "localhost",
        redis_port: int = 6379
    ):
        """
        初始化所有组件

        Args:
            redis_host: Redis 主机
            redis_port: Redis 端口
        """
        self.logger.info("初始化路由引擎...")

        # 初始化快速通道
        if self.config.enable_fast_path:
            self.logger.info("初始化快速通道...")
            self._fast_path = await create_fast_path_evaluator(
                redis_host=redis_host,
                redis_port=redis_port
            )

        # 初始化主判通道
        if self.config.enable_main_path:
            self.logger.info("初始化主判通道...")
            self._main_path = create_main_path_evaluator()

        # 初始化复核通道
        if self.config.enable_review_path:
            self.logger.info("初始化复核通道...")
            self._review_path = await create_review_processor(
                result_callback=self._on_review_complete
            )

        # 初始化动态控制器
        if self.config.enable_dynamic_control:
            self.logger.info("初始化动态控制器...")
            self._metrics_collector = MetricsCollector()
            self._dynamic_controller = create_dynamic_controller(
                update_interval=self.config.dynamic_update_interval,
                queue_length_provider=self._get_queue_length,
                active_workers_provider=self._get_active_workers
            )
            self._threshold_context = ThresholdContext(self._dynamic_controller)

            # 添加阈值变更回调
            self._dynamic_controller.add_callback(self._on_threshold_change)

        self._running = True
        self.logger.info("路由引擎初始化完成")

    async def start(self):
        """启动路由引擎（启动后台任务）"""
        if not self._running:
            await self.initialize()

        # 启动动态控制器
        if self._dynamic_controller:
            await self._dynamic_controller.start()
            self.logger.info("动态控制器已启动")

    async def shutdown(self):
        """关闭路由引擎"""
        self.logger.info("关闭路由引擎...")

        # 停止动态控制器
        if self._dynamic_controller:
            await self._dynamic_controller.stop()

        self._running = False
        self.logger.info("路由引擎已关闭")

    # ============================================================
    # 核心路由方法
    # ============================================================

    async def evaluate(self, target_data: Dict[str, Any]) -> RoutingResult:
        """
        执行完整的漏斗式评估（主入口）

        评估流程：
        1. 快速通道（Fast Path）→ O(1) 决策
        2. 主判通道（Main Path）→ 规则打分
        3. 复核通道（Review Path）→ 深度检查（异步）

        Args:
            target_data: 目标数据，包含：
                {
                    'url': '...',
                    'url_info': {...},
                    'dns_record': {...},
                    'whois_record': {...},
                    'ssl_record': {...},
                    'html_content': '...',
                    'page_content': {...},
                    'screenshot_path': '...'
                }

        Returns:
            最终路由结果
        """
        start_time = time.time()

        # 提取 URL
        url = target_data.get('url', 'unknown')

        # 创建结果对象
        result = RoutingResult(
            target_url=url,
            final_decision=FinalDecision.UNKNOWN,
            confidence=0.0,
            routes_taken=[]
        )

        # 获取当前阈值（动态调整后）
        if self._threshold_context:
            result.load_state = self._threshold_context.load_state.value
            result.thresholds_used = {
                'lsh_high': self._threshold_context.thresholds.fast_path_lsh_high,
                'lsh_low': self._threshold_context.thresholds.fast_path_lsh_low,
                'block_threshold': self._threshold_context.thresholds.main_block_threshold,
                'pass_threshold': self._threshold_context.thresholds.main_pass_threshold,
                'review_rate': self._threshold_context.thresholds.review_trigger_rate
            }

        try:
            # ===== 第一级：快速通道 =====
            if self.config.enable_fast_path and self._fast_path:
                result = await self._route_fast_path(target_data, result)

                # 记录延迟
                if result.fast_path_result:
                    await self._record_latency(result.fast_path_result.latency_ms)

                # 如果快速通道已经做出明确决策
                if result.fast_path_result and result.fast_path_result.is_decisive:
                    result.processing_time_ms = (time.time() - start_time) * 1000
                    result.total_score = self._estimate_score_from_fast_path(result.fast_path_result)

                    await self._notify_decision_callbacks(result)
                    return result

                result.routes_taken.append('main_path')

            # ===== 第二级：主判通道 =====
            if self.config.enable_main_path and self._main_path:
                result = await self._route_main_path(target_data, result)

                # 记录延迟
                if result.main_path_result:
                    await self._record_latency(result.main_path_result.processing_time_ms)

                # 检查是否需要复核
                should_review = self._should_review(result)

                if not should_review:
                    # 不需要复核，直接返回
                    result.processing_time_ms = (time.time() - start_time) * 1000
                    result.routes_taken.append('completed')

                    await self._notify_decision_callbacks(result)
                    return result

                result.routes_taken.append('review_path')

                # ===== 第三级：复核通道（异步）=====
                if self.config.enable_review_path and self._review_path:
                    # 异步提交复核任务
                    await self._submit_review(target_data, result)

                    # 复核是异步的，先返回中间结果
                    result.final_decision = FinalDecision.REVIEW
                    result.processing_time_ms = (time.time() - start_time) * 1000
                    result.reasons.append("已提交异步复核")

                    await self._notify_decision_callbacks(result)
                    return result

        except Exception as e:
            self.logger.error(f"路由评估异常: {e}", exc_info=True)

            # 降级策略
            if self.config.fail_open_on_error:
                result.final_decision = FinalDecision.PASS
                result.confidence = 0.0
                result.reasons.append(f"错误降级放行: {str(e)}")
            else:
                result.final_decision = FinalDecision.UNKNOWN
                result.reasons.append(f"评估异常: {str(e)}")

        finally:
            result.processing_time_ms = (time.time() - start_time) * 1000

        await self._notify_decision_callbacks(result)
        return result

    async def evaluate_sync(self, target_data: Dict[str, Any]) -> RoutingResult:
        """
        同步评估（等待复核完成）

        Args:
            target_data: 目标数据

        Returns:
            最终路由结果（包含复核结果）
        """
        # 先触发异步评估
        result = await self.evaluate(target_data)

        # 如果不需要复核，直接返回
        if result.final_decision != FinalDecision.REVIEW:
            return result

        # 等待复核结果
        if self._review_path and result.target_url:
            max_wait = self.config.review_path_timeout_ms / 1000.0
            waited = 0.0
            interval = 0.1

            while waited < max_wait:
                await asyncio.sleep(interval)
                waited += interval

                review_result = self._review_path.task_queue.get_result(
                    f"review_{hash(result.target_url) % 10000}"
                )

                if review_result:
                    result.review_result = review_result
                    result.final_decision = self._convert_review_decision(review_result)
                    result.confidence = review_result.final_confidence
                    result.total_score = review_result.final_score
                    result.risk_level = review_result.final_risk_level
                    break

        return result

    # ============================================================
    # 通道路由
    # ============================================================

    async def _route_fast_path(
        self,
        target_data: Dict[str, Any],
        result: RoutingResult
    ) -> RoutingResult:
        """
        执行快速通道路由

        快速通道使用 O(1) 查询：
        1. Redis 黑名单查询
        2. 信誉 API 查询（异步）
        3. LSH 相似度检索

        阈值由动态控制器调整：
        - 高负载时：LSH 高阈值收紧，低阈值放松
        - 低负载时：恢复正常阈值
        """
        try:
            url = target_data.get('url', '')

            # 使用超时限制
            fast_result = await asyncio.wait_for(
                self._fast_path.evaluate(url),
                timeout=self.config.fast_path_timeout_ms / 1000.0
            )

            result.fast_path_result = fast_result

            # 根据决策更新结果
            if fast_result.decision == FastDecision.BLOCK:
                result.final_decision = FinalDecision.BLOCK
                result.confidence = fast_result.confidence
                result.reasons.append(f"快速通道拦截: {fast_result.source}")
                result.reasons.append(f"证据: {fast_result.evidence}")
                result.routes_taken.append('fast_path')
                await self._update_stats(block=True)

            elif fast_result.decision == FastDecision.PASS:
                result.final_decision = FinalDecision.PASS
                result.confidence = fast_result.confidence
                result.reasons.append(f"快速通道放行: {fast_result.source}")
                result.routes_taken.append('fast_path')
                await self._update_stats(pass=True)

            # UNKNOWN 或无可用数据 → 进入主判
            else:
                result.routes_taken.append('fast_path_passed')

        except asyncio.TimeoutError:
            self.logger.warning(f"快速通道超时: {target_data.get('url', '')}")
            result.reasons.append("快速通道超时，进入主判")
            result.routes_taken.append('fast_path_timeout')

        return result

    async def _route_main_path(
        self,
        target_data: Dict[str, Any],
        result: RoutingResult
    ) -> RoutingResult:
        """
        执行主判通道路由

        主判通道调用 ScoringEngine：
        1. 执行所有规则打分
        2. 根据阈值决定 BLOCK / PASS / REVIEW

        阈值由动态控制器调整：
        - 高负载时：拦截阈值提高，放行阈值提高
        - 低负载时：恢复正常阈值
        """
        try:
            # 使用超时限制
            main_result = await asyncio.wait_for(
                self._main_path.evaluate(target_data),
                timeout=self.config.main_path_timeout_ms / 1000.0
            )

            result.main_path_result = main_result

            # 应用动态阈值
            if self._threshold_context:
                thresholds = self._threshold_context.thresholds

                # 临时覆盖主判通道配置
                original_block = self._main_path.config.block_threshold
                original_pass = self._main_path.config.pass_threshold

                self._main_path.config.block_threshold = thresholds.main_block_threshold
                self._main_path.config.pass_threshold = thresholds.main_pass_threshold

                # 重新评估
                main_result = await self._main_path.evaluate(target_data)
                result.main_path_result = main_result

                # 恢复原配置
                self._main_path.config.block_threshold = original_block
                self._main_path.config.pass_threshold = original_pass

            # 提取评分信息
            if main_result.scoring_result:
                result.total_score = main_result.scoring_result.total_score
                result.risk_level = main_result.scoring_result.risk_level
                result.confidence = main_result.confidence

            # 根据决策更新结果
            if main_result.decision == RouteDecision.BLOCK:
                result.final_decision = FinalDecision.BLOCK
                result.reasons.append(f"主判通道拦截: {main_result.evidence}")
                result.reasons.append(f"评分: {result.total_score}, 置信度: {result.confidence:.1%}")
                result.routes_taken.append('main_path')
                await self._update_stats(block=True)

            elif main_result.decision == RouteDecision.PASS:
                result.final_decision = FinalDecision.PASS
                result.reasons.append(f"主判通道放行: {main_result.evidence}")
                result.reasons.append(f"评分: {result.total_score}, 置信度: {result.confidence:.1%}")
                result.routes_taken.append('main_path')
                await self._update_stats(pass=True)

            # REVIEW 或 UNKNOWN → 进入复核
            else:
                result.final_decision = FinalDecision.REVIEW
                result.reasons.append(f"进入复核通道: {main_result.evidence}")
                result.routes_taken.append('main_path')
                await self._update_stats(review=True)

        except asyncio.TimeoutError:
            self.logger.warning(f"主判通道超时: {target_data.get('url', '')}")

            if self.config.fail_open_on_error:
                result.final_decision = FinalDecision.PASS
                result.reasons.append("主判超时降级放行")
                await self._update_stats(pass=True)
            else:
                result.final_decision = FinalDecision.REVIEW
                result.reasons.append("主判超时进入复核")
                await self._update_stats(review=True)

        return result

    async def _submit_review(
        self,
        target_data: Dict[str, Any],
        result: RoutingResult
    ) -> str:
        """
        提交复核任务

        Args:
            target_data: 目标数据
            result: 当前路由结果

        Returns:
            任务ID
        """
        try:
            # 构建主判结果摘要
            main_path_summary = {}
            if result.main_path_result and result.main_path_result.scoring_result:
                sr = result.main_path_result.scoring_result
                main_path_summary = {
                    'total_score': sr.total_score,
                    'confidence': sr.confidence,
                    'risk_level': sr.risk_level,
                    'hit_rules': [
                        {
                            'rule_name': r.get('rule_name'),
                            'score': r.get('score'),
                            'severity': r.get('severity')
                        }
                        for r in (sr.hit_rules or [])[:10]  # 最多10条
                    ]
                }

            # 确定优先级
            priority = self._calculate_review_priority(result)

            # 提交任务
            task_id = await self._review_path.submit_task(
                url=target_data.get('url', ''),
                original_data=target_data,
                main_path_result=main_path_summary,
                priority=priority
            )

            result.reasons.append(f"复核任务已提交: {task_id}")

            return task_id

        except Exception as e:
            self.logger.error(f"提交复核任务失败: {e}")
            result.reasons.append(f"复核提交失败: {str(e)}")
            return ""

    def _should_review(self, result: RoutingResult) -> bool:
        """
        判断是否应该进入复核通道

        复核条件：
        1. 主判结果为 REVIEW
        2. 置信度低于阈值
        3. 评分落在灰区
        4. 随机采样（根据复核触发率）
        """
        # 1. 主判明确进入复核
        if result.main_path_result and result.main_path_result.decision == RouteDecision.REVIEW:
            return True

        # 2. 检查动态阈值
        if self._threshold_context:
            thresholds = self._threshold_context.thresholds

            # 置信度不足
            if result.confidence < thresholds.main_confidence_threshold:
                return True

            # 根据复核触发率采样
            if self._threshold_context.should_review():
                return True

        # 3. 灰区判断
        if 50 <= result.total_score <= 80:
            return True

        return False

    def _calculate_review_priority(self, result: RoutingResult) -> int:
        """计算复核优先级（1-10）"""
        priority = 5

        # 高评分 → 高优先级
        if result.total_score > 80:
            priority += 3
        elif result.total_score > 60:
            priority += 2

        # 高置信度 → 高优先级
        if result.confidence >= 0.9:
            priority += 1

        # 有复核结果 → 中优先级
        if result.review_result:
            priority = 5

        return min(priority, 10)

    # ============================================================
    # 回调处理
    # ============================================================

    async def _on_review_complete(self, review_result: ReviewResult):
        """
        复核完成回调

        更新主判通道缓存和本地缓存
        """
        self.logger.info(
            f"复核完成: {review_result.task_id}, "
            f"决策: {review_result.decision.value}, "
            f"最终评分: {review_result.final_score}"
        )

        # 更新主判通道缓存
        if self._main_path:
            # 缓存复核确认的结果
            pass

    async def _on_threshold_change(
        self,
        thresholds: DynamicThresholds,
        state: LoadState
    ):
        """
        阈值变更回调

        当动态控制器调整阈值时触发
        """
        self.logger.info(
            f"阈值变更: 状态={state.value}, "
            f"LSH高={thresholds.fast_path_lsh_high}, "
            f"拦截阈值={thresholds.main_block_threshold}, "
            f"复核率={thresholds.review_trigger_rate:.0%}"
        )

        self._stats.load_state = state.value

    def add_decision_callback(
        self,
        callback: Callable[[RoutingResult], Awaitable]
    ):
        """添加决策回调"""
        self._decision_callbacks.append(callback)

    async def _notify_decision_callbacks(self, result: RoutingResult):
        """通知所有决策回调"""
        for callback in self._decision_callbacks:
            try:
                await callback(result)
            except Exception as e:
                self.logger.error(f"决策回调执行失败: {e}")

    # ============================================================
    # 辅助方法
    # ============================================================

    async def _record_latency(self, latency_ms: float):
        """记录延迟"""
        async with self._stats_lock:
            self._latencies.append(latency_ms)

            # 只保留最近1000条
            if len(self._latencies) > 1000:
                self._latencies = self._latencies[-1000:]

            # 更新统计
            if self._latencies:
                sorted_latencies = sorted(self._latencies)
                n = len(sorted_latencies)

                self._stats.avg_latency_ms = sum(sorted_latencies) / n
                self._stats.p95_latency_ms = sorted_latencies[int(n * 0.95)]
                self._stats.p99_latency_ms = sorted_latencies[int(n * 0.99)]

    async def _update_stats(
        self,
        block: bool = False,
        pass_result: bool = False,
        review: bool = False
    ):
        """更新统计"""
        async with self._stats_lock:
            self._stats.total_requests += 1

            if block:
                self._stats.block_count += 1
            elif pass_result:
                self._stats.pass_count += 1
            elif review:
                self._stats.review_count += 1

    def _get_queue_length(self) -> int:
        """获取复核队列长度"""
        if self._review_path:
            return self._review_path.task_queue.get_pending_count()
        return 0

    def _get_active_workers(self) -> int:
        """获取活跃工作器数"""
        return 0  # 由外部维护

    def _estimate_score_from_fast_path(self, result: FastPathResult) -> float:
        """从快速通道结果估算评分"""
        if result.decision == FastDecision.BLOCK:
            return 85.0  # 快速通道拦截，估算高分
        elif result.decision == FastDecision.PASS:
            return 20.0  # 快速通道放行，估算低分
        else:
            return 50.0  # 无法确定，返回中间值

    def _convert_review_decision(self, review: ReviewResult) -> FinalDecision:
        """转换复核决策"""
        if review.decision == ReviewDecision.CONFIRM_BLOCK:
            return FinalDecision.BLOCK
        elif review.decision == ReviewDecision.CONFIRM_PASS:
            return FinalDecision.PASS
        elif review.decision == ReviewDecision.ESCALATE:
            return FinalDecision.REVIEW
        else:
            return FinalDecision.UNKNOWN

    # ============================================================
    # 公共接口
    # ============================================================

    def get_statistics(self) -> Dict[str, Any]:
        """获取路由统计"""
        return self._stats.to_dict()

    async def get_metrics(self) -> Dict[str, Any]:
        """获取性能指标"""
        metrics = {
            'stats': self._stats.to_dict()
        }

        if self._dynamic_controller:
            metrics['dynamic'] = {
                'load_state': self._dynamic_controller.get_current_state().value,
                'thresholds': {
                    'lsh_high': self._dynamic_controller.get_current_thresholds().fast_path_lsh_high,
                    'lsh_low': self._dynamic_controller.get_current_thresholds().fast_path_lsh_low,
                    'block_threshold': self._dynamic_controller.get_current_thresholds().main_block_threshold,
                    'pass_threshold': self._dynamic_controller.get_current_thresholds().main_pass_threshold,
                    'review_rate': self._dynamic_controller.get_current_thresholds().review_trigger_rate,
                    'fail_open': self._dynamic_controller.get_current_thresholds().fail_open
                },
                'adjustment_history': self._dynamic_controller.get_adjustment_history(limit=5)
            }

        if self._review_path:
            metrics['review_queue'] = self._review_path.task_queue.get_statistics()

        return metrics

    def force_load_state(self, state: str):
        """强制设置负载状态（手动降级）"""
        if self._dynamic_controller:
            state_map = {
                'normal': LoadState.NORMAL,
                'elevated': LoadState.ELEVATED,
                'high': LoadState.HIGH,
                'critical': LoadState.CRITICAL
            }
            target_state = state_map.get(state.lower(), LoadState.NORMAL)
            self._dynamic_controller.force_adjust(target_state)


# ============================================================
# 便捷函数
# ============================================================

async def create_router_engine(
    redis_host: str = "localhost",
    redis_port: int = 6379,
    config: Optional[RouterConfig] = None
) -> RouterEngine:
    """
    创建路由引擎

    Args:
        redis_host: Redis 主机
        redis_port: Redis 端口
        config: 路由配置

    Returns:
        配置好的路由引擎
    """
    engine = RouterEngine(config=config)
    await engine.initialize(redis_host=redis_host, redis_port=redis_port)
    return engine


async def evaluate_url(
    url: str,
    target_data: Dict[str, Any],
    engine: Optional[RouterEngine] = None
) -> RoutingResult:
    """
    便捷函数：评估单个 URL

    Args:
        url: 目标 URL
        target_data: 探测数据
        engine: 路由引擎实例

    Returns:
        路由结果
    """
    if engine is None:
        engine = await create_router_engine()

    target_data['url'] = url
    return await engine.evaluate(target_data)
