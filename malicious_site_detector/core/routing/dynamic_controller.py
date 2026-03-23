# ============================================================
# 动态阈值控制器模块 - Dynamic Controller
# 实时监控 QPS、P95 延迟，动态调节阈值
# 实现降级策略（高负载）与恢复策略（低负载）
# ============================================================

import os
import re
import time
import asyncio
import logging
from typing import Any, Dict, List, Optional, Callable
from dataclasses import dataclass, field
from enum import Enum
from collections import deque
from datetime import datetime
import threading

logger = logging.getLogger(__name__)


# ============================================================
# 数据结构定义
# ============================================================

class LoadState(Enum):
    """系统负载状态"""
    NORMAL = "normal"       # 正常负载
    ELEVATED = "elevated"  # 负载升高
    HIGH = "high"         # 高负载
    CRITICAL = "critical" # 临界负载


@dataclass
class LatencyMetrics:
    """
    延迟指标
    """
    timestamp: float
    latency_ms: float      # 单次请求延迟
    endpoint: str = ""     # 接口名称


@dataclass
class SystemMetrics:
    """
    系统性能指标
    """
    timestamp: float
    qps: float                     # 每秒查询数
    p50_latency: float            # P50 延迟
    p95_latency: float            # P95 延迟
    p99_latency: float            # P99 延迟
    avg_latency: float            # 平均延迟
    queue_length: int            # 任务队列长度
    active_workers: int           # 活跃工作器数
    load_state: LoadState = LoadState.NORMAL


@dataclass
class DynamicThresholds:
    """
    动态阈值配置
    系统根据负载状态动态调整这些阈值
    """
    # 快速通道阈值
    fast_path_lsh_high: float = 0.9    # LSH 相似度 > 此值 → 直接拦截
    fast_path_lsh_low: float = 0.7     # LSH 相似度 < 此值 → 放行
    fast_path_api_timeout_ms: float = 100.0  # API 超时

    # 主判通道阈值
    main_block_threshold: float = 80.0   # 拦截阈值
    main_pass_threshold: float = 50.0    # 放行阈值
    main_confidence_threshold: float = 0.8  # 置信度阈值

    # 复核通道触发率
    review_trigger_rate: float = 1.0     # 复核触发率（0-1）
    review_max_concurrent: int = 10      # 最大并发复核数

    # 降级策略
    fail_open: bool = False             # 高负载时是否 Fail-Open
    skip_deep_checks: bool = False       # 是否跳过深度检查


# ============================================================
# 指标收集器
# ============================================================

class MetricsCollector:
    """
    指标收集器
    使用滑动窗口计算 QPS 和延迟分位数
    """

    # 滑动窗口大小（秒）
    WINDOW_SIZE = 60

    def __init__(self, window_size: int = WINDOW_SIZE):
        """
        初始化指标收集器

        Args:
            window_size: 滑动窗口大小（秒）
        """
        self.window_size = window_size
        self._lock = threading.Lock()
        self._latencies: deque[LatencyMetrics] = deque(maxlen=10000)
        self._request_count = 0
        self._window_start = time.time()

    def record_request(self, latency_ms: float, endpoint: str = ""):
        """
        记录一次请求

        Args:
            latency_ms: 请求延迟（毫秒）
            endpoint: 接口名称
        """
        with self._lock:
            now = time.time()

            # 清理过期数据
            self._cleanup(now)

            # 记录延迟
            self._latencies.append(LatencyMetrics(
                timestamp=now,
                latency_ms=latency_ms,
                endpoint=endpoint
            ))

            self._request_count += 1

    def record_batch(self, latencies: List[float], endpoint: str = ""):
        """
        批量记录延迟

        Args:
            latencies: 延迟列表
            endpoint: 接口名称
        """
        with self._lock:
            now = time.time()

            for latency in latencies:
                self._latencies.append(LatencyMetrics(
                    timestamp=now,
                    latency_ms=latency,
                    endpoint=endpoint
                ))

            self._request_count += len(latencies)

    def _cleanup(self, now: float):
        """清理过期的数据"""
        cutoff = now - self.window_size

        while self._latencies and self._latencies[0].timestamp < cutoff:
            self._latencies.popleft()

        # 重置计数器和窗口
        if now - self._window_start >= self.window_size:
            self._window_start = now

    def get_metrics(self) -> SystemMetrics:
        """
        获取当前系统指标

        Returns:
            系统性能指标
        """
        with self._lock:
            now = time.time()
            self._cleanup(now)

            if not self._latencies:
                return SystemMetrics(
                    timestamp=now,
                    qps=0.0,
                    p50_latency=0.0,
                    p95_latency=0.0,
                    p99_latency=0.0,
                    avg_latency=0.0,
                    queue_length=0,
                    active_workers=0
                )

            # 提取延迟值
            latency_values = [m.latency_ms for m in self._latencies]
            latency_values.sort()

            # 计算 QPS
            elapsed = now - self._window_start
            qps = self._request_count / max(elapsed, 1.0)

            # 计算分位数
            n = len(latency_values)
            p50_idx = int(n * 0.50)
            p95_idx = int(n * 0.95)
            p99_idx = int(n * 0.99)

            return SystemMetrics(
                timestamp=now,
                qps=qps,
                p50_latency=latency_values[p50_idx] if n > 0 else 0.0,
                p95_latency=latency_values[p95_idx] if n > 0 else 0.0,
                p99_latency=latency_values[p99_idx] if n > 0 else 0.0,
                avg_latency=sum(latency_values) / n if n > 0 else 0.0,
                queue_length=self._latencies.__len__(),
                active_workers=0,  # 由外部设置
                load_state=LoadState.NORMAL
            )

    def get_latency_percentile(self, percentile: float) -> float:
        """
        获取指定百分位的延迟

        Args:
            percentile: 百分位 (0-1)

        Returns:
            延迟值
        """
        with self._lock:
            if not self._latencies:
                return 0.0

            latency_values = sorted([m.latency_ms for m in self._latencies])
            idx = int(len(latency_values) * percentile)
            return latency_values[min(idx, len(latency_values) - 1)]


# ============================================================
# 阈值调节器
# ============================================================

class ThresholdAdjuster:
    """
    阈值调节器
    根据系统负载状态动态调整阈值
    """

    # 负载状态阈值
    P95_ELEVATED = 200.0    # P95 延迟 > 200ms → 负载升高
    P95_HIGH = 500.0        # P95 延迟 > 500ms → 高负载
    P95_CRITICAL = 1000.0  # P95 延迟 > 1000ms → 临界

    QPS_ELEVATED = 100.0    # QPS > 100 → 负载升高
    QPS_HIGH = 200.0        # QPS > 200 → 高负载
    QPS_CRITICAL = 500.0    # QPS > 500 → 临界

    def __init__(self):
        """初始化阈值调节器"""
        self._current_thresholds = DynamicThresholds()
        self._load_state = LoadState.NORMAL

        # 调节参数
        self._adjustment_rate = 0.1  # 每次调整幅度 10%
        self._min_review_rate = 0.1  # 最低复核触发率

    def determine_load_state(self, metrics: SystemMetrics) -> LoadState:
        """
        根据指标判断负载状态

        判断逻辑：
        1. P95 延迟是主要指标
        2. QPS 是辅助指标
        3. 两者取较严重的状态
        """
        # 基于 P95 延迟判断
        p95_state: LoadState
        if metrics.p95_latency > self.P95_CRITICAL:
            p95_state = LoadState.CRITICAL
        elif metrics.p95_latency > self.P95_HIGH:
            p95_state = LoadState.HIGH
        elif metrics.p95_latency > self.P95_ELEVATED:
            p95_state = LoadState.ELEVATED
        else:
            p95_state = LoadState.NORMAL

        # 基于 QPS 判断
        qps_state: LoadState
        if metrics.qps > self.QPS_CRITICAL:
            qps_state = LoadState.CRITICAL
        elif metrics.qps > self.QPS_HIGH:
            qps_state = LoadState.HIGH
        elif metrics.qps > self.QPS_ELEVATED:
            qps_state = LoadState.ELEVATED
        else:
            qps_state = LoadState.NORMAL

        # 取较严重的状态
        state_order = {
            LoadState.NORMAL: 0,
            LoadState.ELEVATED: 1,
            LoadState.HIGH: 2,
            LoadState.CRITICAL: 3
        }

        if state_order[p95_state] >= state_order[qps_state]:
            return p95_state
        else:
            return qps_state

    def adjust_thresholds(
        self,
        metrics: SystemMetrics,
        previous_state: Optional[LoadState] = None
    ) -> DynamicThresholds:
        """
        根据系统指标调整阈值

        降级策略（高负载）：
        - 提高拦截阈值（减少拦截）
        - 降低复核触发率（减少深度检查）
        - 缩短 API 超时
        - 启用 Fail-Open

        恢复策略（低负载）：
        - 降低拦截阈值（提高检测精度）
        - 提高复核触发率
        - 恢复正常 API 超时
        - 禁用 Fail-Open

        Args:
            metrics: 当前系统指标
            previous_state: 上一次负载状态

        Returns:
            调整后的阈值
        """
        new_state = self.determine_load_state(metrics)

        # 如果状态没有变化，渐进调整
        if new_state == previous_state and previous_state is not None:
            return self._gradual_adjust(new_state)

        # 状态变化，进行快速调整
        self._load_state = new_state

        if new_state == LoadState.NORMAL:
            return self._apply_normal_thresholds()
        elif new_state == LoadState.ELEVATED:
            return self._apply_elevated_thresholds()
        elif new_state == LoadState.HIGH:
            return self._apply_high_thresholds()
        else:  # CRITICAL
            return self._apply_critical_thresholds()

    def _gradual_adjust(self, state: LoadState) -> DynamicThresholds:
        """渐进式调整阈值"""
        # 根据当前状态决定调整方向
        if state == LoadState.NORMAL:
            # 向正常阈值调整
            return self._interpolate_thresholds(self._current_thresholds, self._apply_normal_thresholds(), 0.1)
        elif state == LoadState.ELEVATED:
            # 保持当前水平
            return self._current_thresholds
        elif state == LoadState.HIGH:
            # 略微收紧
            return self._interpolate_thresholds(self._current_thresholds, self._apply_high_thresholds(), 0.2)
        else:  # CRITICAL
            # 快速收紧
            return self._interpolate_thresholds(self._current_thresholds, self._apply_critical_thresholds(), 0.3)

    def _interpolate_thresholds(
        self,
        from_thresh: DynamicThresholds,
        to_thresh: DynamicThresholds,
        factor: float
    ) -> DynamicThresholds:
        """线性插值"""
        return DynamicThresholds(
            fast_path_lsh_high=from_thresh.fast_path_lsh_high + (to_thresh.fast_path_lsh_high - from_thresh.fast_path_lsh_high) * factor,
            fast_path_lsh_low=from_thresh.fast_path_lsh_low + (to_thresh.fast_path_lsh_low - from_thresh.fast_path_lsh_low) * factor,
            fast_path_api_timeout_ms=from_thresh.fast_path_api_timeout_ms + (to_thresh.fast_path_api_timeout_ms - from_thresh.fast_path_api_timeout_ms) * factor,
            main_block_threshold=from_thresh.main_block_threshold + (to_thresh.main_block_threshold - from_thresh.main_block_threshold) * factor,
            main_pass_threshold=from_thresh.main_pass_threshold + (to_thresh.main_pass_threshold - from_thresh.main_pass_threshold) * factor,
            main_confidence_threshold=from_thresh.main_confidence_threshold + (to_thresh.main_confidence_threshold - from_thresh.main_confidence_threshold) * factor,
            review_trigger_rate=from_thresh.review_trigger_rate + (to_thresh.review_trigger_rate - from_thresh.review_trigger_rate) * factor,
            review_max_concurrent=max(from_thresh.review_max_concurrent, to_thresh.review_max_concurrent),
            fail_open=to_thresh.fail_open,
            skip_deep_checks=to_thresh.skip_deep_checks
        )

    def _apply_normal_thresholds(self) -> DynamicThresholds:
        """恢复正常阈值（高精度模式）"""
        return DynamicThresholds(
            fast_path_lsh_high=0.9,
            fast_path_lsh_low=0.7,
            fast_path_api_timeout_ms=100.0,
            main_block_threshold=80.0,
            main_pass_threshold=50.0,
            main_confidence_threshold=0.8,
            review_trigger_rate=1.0,
            review_max_concurrent=10,
            fail_open=False,
            skip_deep_checks=False
        )

    def _apply_elevated_thresholds(self) -> DynamicThresholds:
        """应用升高阈值（平衡模式）"""
        return DynamicThresholds(
            fast_path_lsh_high=0.92,   # 略微提高拦截阈值
            fast_path_lsh_low=0.68,    # 略微降低放行阈值
            fast_path_api_timeout_ms=80.0,  # 缩短超时
            main_block_threshold=82.0,    # 略微提高拦截阈值
            main_pass_threshold=48.0,     # 略微提高放行阈值
            main_confidence_threshold=0.8,
            review_trigger_rate=0.8,      # 降低复核率
            review_max_concurrent=8,
            fail_open=False,
            skip_deep_checks=False
        )

    def _apply_high_thresholds(self) -> DynamicThresholds:
        """应用高负载阈值（快速模式）"""
        return DynamicThresholds(
            fast_path_lsh_high=0.95,   # 提高拦截阈值（更严格）
            fast_path_lsh_low=0.65,    # 降低放行阈值（更容易放行）
            fast_path_api_timeout_ms=50.0,  # 显著缩短超时
            main_block_threshold=85.0,    # 显著提高拦截阈值
            main_pass_threshold=45.0,     # 显著提高放行阈值
            main_confidence_threshold=0.85,
            review_trigger_rate=0.5,      # 大幅降低复核率
            review_max_concurrent=5,
            fail_open=True,               # 高负载启用 Fail-Open
            skip_deep_checks=True         # 跳过部分深度检查
        )

    def _apply_critical_thresholds(self) -> DynamicThresholds:
        """应用临界阈值（最小化延迟模式）"""
        return DynamicThresholds(
            fast_path_lsh_high=0.98,   # 极高阈值才拦截
            fast_path_lsh_low=0.6,     # 极低阈值就放行
            fast_path_api_timeout_ms=30.0,  # 极短超时
            main_block_threshold=90.0,    # 极高阈值才拦截
            main_pass_threshold=40.0,     # 极高阈值才复核
            main_confidence_threshold=0.9,
            review_trigger_rate=0.2,      # 极少复核
            review_max_concurrent=2,
            fail_open=True,               # 必须 Fail-Open
            skip_deep_checks=True         # 跳过所有深度检查
        )

    @property
    def current_thresholds(self) -> DynamicThresholds:
        """获取当前阈值"""
        return self._current_thresholds

    @property
    def load_state(self) -> LoadState:
        """获取当前负载状态"""
        return self._load_state


# ============================================================
# 动态控制器
# ============================================================

class DynamicController:
    """
    动态阈值控制器
    后台定时监控系统负载并动态调整阈值
    """

    def __init__(
        self,
        metrics_collector: Optional[MetricsCollector] = None,
        threshold_adjuster: Optional[ThresholdAdjuster] = None,
        update_interval: float = 5.0,  # 更新间隔（秒）
        queue_length_provider: Optional[Callable[[], int]] = None,
        active_workers_provider: Optional[Callable[[], int]] = None
    ):
        """
        初始化动态控制器

        Args:
            metrics_collector: 指标收集器
            threshold_adjuster: 阈值调节器
            update_interval: 阈值更新间隔（秒）
            queue_length_provider: 队列长度获取函数
            active_workers_provider: 活跃工作器数获取函数
        """
        self.metrics_collector = metrics_collector or MetricsCollector()
        self.threshold_adjuster = threshold_adjuster or ThresholdAdjuster()
        self.update_interval = update_interval
        self.queue_length_provider = queue_length_provider
        self.active_workers_provider = active_workers_provider

        # 后台任务
        self._task: Optional[asyncio.Task] = None
        self._running = False
        self._lock = threading.Lock()

        # 回调函数
        self._callbacks: List[Callable[[DynamicThresholds, LoadState], None]] = []

        # 统计
        self.adjustment_history: List[Dict[str, Any]] = []

    def add_callback(
        self,
        callback: Callable[[DynamicThresholds, LoadState], None]
    ):
        """
        添加阈值变更回调

        Args:
            callback: 回调函数，签名为 (thresholds, load_state)
        """
        self._callbacks.append(callback)

    async def start(self):
        """启动控制器（后台任务）"""
        if self._running:
            return

        self._running = True
        self._task = asyncio.create_task(self._run())
        logger.info(f"动态控制器已启动，更新间隔: {self.update_interval}秒")

    async def stop(self):
        """停止控制器"""
        self._running = False

        if self._task:
            self._task.cancel()
            try:
                await self._task
            except asyncio.CancelledError:
                pass

        logger.info("动态控制器已停止")

    async def _run(self):
        """后台运行循环"""
        previous_state = LoadState.NORMAL

        while self._running:
            try:
                # 获取当前指标
                metrics = self.metrics_collector.get_metrics()

                # 如果有外部提供者，补充指标
                if self.queue_length_provider:
                    metrics.queue_length = self.queue_length_provider()

                if self.active_workers_provider:
                    metrics.active_workers = self.active_workers_provider()

                # 判断负载状态
                current_state = self.threshold_adjuster.determine_load_state(metrics)
                metrics.load_state = current_state

                # 调整阈值
                new_thresholds = self.threshold_adjuster.adjust_thresholds(
                    metrics,
                    previous_state
                )

                # 如果阈值发生变化
                if new_thresholds != self.threshold_adjuster.current_thresholds:
                    self._notify_callbacks(new_thresholds, current_state)
                    self._record_adjustment(metrics, current_state, new_thresholds)

                previous_state = current_state

                # 等待下一个周期
                await asyncio.sleep(self.update_interval)

            except asyncio.CancelledError:
                break
            except Exception as e:
                logger.error(f"动态控制器运行异常: {e}")
                await asyncio.sleep(self.update_interval)

    def _notify_callbacks(
        self,
        thresholds: DynamicThresholds,
        state: LoadState
    ):
        """通知阈值变更回调"""
        for callback in self._callbacks:
            try:
                callback(thresholds, state)
            except Exception as e:
                logger.error(f"回调执行失败: {e}")

    def _record_adjustment(
        self,
        metrics: SystemMetrics,
        state: LoadState,
        thresholds: DynamicThresholds
    ):
        """记录阈值调整历史"""
        with self._lock:
            record = {
                'timestamp': datetime.fromtimestamp(metrics.timestamp).isoformat(),
                'load_state': state.value,
                'qps': round(metrics.qps, 2),
                'p95_latency': round(metrics.p95_latency, 2),
                'thresholds': {
                    'lsh_high': round(thresholds.fast_path_lsh_high, 3),
                    'lsh_low': round(thresholds.fast_path_lsh_low, 3),
                    'api_timeout': round(thresholds.fast_path_api_timeout_ms, 1),
                    'block_threshold': round(thresholds.main_block_threshold, 1),
                    'pass_threshold': round(thresholds.main_pass_threshold, 1),
                    'review_rate': round(thresholds.review_trigger_rate, 2),
                    'fail_open': thresholds.fail_open
                }
            }

            self.adjustment_history.append(record)

            # 只保留最近 100 条
            if len(self.adjustment_history) > 100:
                self.adjustment_history = self.adjustment_history[-100:]

            logger.info(
                f"阈值调整 [{state.value}]: "
                f"QPS={metrics.qps:.1f}, P95={metrics.p95_latency:.0f}ms, "
                f"拦截阈值={thresholds.main_block_threshold:.1f}, "
                f"复核率={thresholds.review_trigger_rate:.0%}, "
                f"FailOpen={thresholds.fail_open}"
            )

    def get_current_thresholds(self) -> DynamicThresholds:
        """获取当前阈值"""
        return self.threshold_adjuster.current_thresholds

    def get_current_state(self) -> LoadState:
        """获取当前负载状态"""
        return self.threshold_adjuster.load_state

    def get_metrics(self) -> SystemMetrics:
        """获取当前系统指标"""
        return self.metrics_collector.get_metrics()

    def get_adjustment_history(
        self,
        limit: int = 10
    ) -> List[Dict[str, Any]]:
        """获取阈值调整历史"""
        with self._lock:
            return self.adjustment_history[-limit:]

    def force_adjust(self, state: LoadState):
        """
        强制调整到指定状态

        Args:
            state: 目标负载状态
        """
        if state == LoadState.NORMAL:
            new_thresholds = self.threshold_adjuster._apply_normal_thresholds()
        elif state == LoadState.ELEVATED:
            new_thresholds = self.threshold_adjuster._apply_elevated_thresholds()
        elif state == LoadState.HIGH:
            new_thresholds = self.threshold_adjuster._apply_high_thresholds()
        else:  # CRITICAL
            new_thresholds = self.threshold_adjuster._apply_critical_thresholds()

        self._notify_callbacks(new_thresholds, state)
        self._record_adjustment(
            self.metrics_collector.get_metrics(),
            state,
            new_thresholds
        )


# ============================================================
# 上下文管理器
# ============================================================

class ThresholdContext:
    """
    阈值上下文
    用于在请求处理中访问当前阈值
    """

    def __init__(self, controller: DynamicController):
        """
        初始化上下文

        Args:
            controller: 动态控制器
        """
        self.controller = controller

    @property
    def thresholds(self) -> DynamicThresholds:
        """获取当前阈值"""
        return self.controller.get_current_thresholds()

    @property
    def load_state(self) -> LoadState:
        """获取当前负载状态"""
        return self.controller.get_current_state()

    def should_review(self, random_factor: float = 1.0) -> bool:
        """
        判断是否应该进行复核

        Args:
            random_factor: 随机因子（0-1），用于采样

        Returns:
            是否应该复核
        """
        threshold = self.thresholds.review_trigger_rate * random_factor
        import random
        return random.random() < threshold

    def should_skip_deep_checks(self) -> bool:
        """判断是否应跳过深度检查"""
        return self.thresholds.skip_deep_checks

    def should_fail_open(self) -> bool:
        """判断是否应 Fail-Open"""
        return self.thresholds.fail_open


# ============================================================
# 便捷函数
# ============================================================

def create_dynamic_controller(
    update_interval: float = 5.0,
    queue_length_provider: Optional[Callable[[], int]] = None,
    active_workers_provider: Optional[Callable[[], int]] = None
) -> DynamicController:
    """
    创建动态控制器

    Args:
        update_interval: 更新间隔（秒）
        queue_length_provider: 队列长度获取函数
        active_workers_provider: 活跃工作器数获取函数

    Returns:
        配置好的动态控制器
    """
    return DynamicController(
        update_interval=update_interval,
        queue_length_provider=queue_length_provider,
        active_workers_provider=active_workers_provider
    )
